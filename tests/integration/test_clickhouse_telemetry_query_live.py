"""Live: the Telemetry tab gives the same answers from ClickHouse as from Redis
(docs/specs/clickhouse-telemetry-query.md).

The same random rows are written to a fake Redis, as the audit log stores
them, and to a real ClickHouse through the production row builder. Then every
filter combination is asked in both modes and the responses must match.

Skipped unless SHIELD_CLICKHOUSE_TEST_URL is set, for example:

    docker compose -f docker-compose.clickhouse.yml up -d
    SHIELD_CLICKHOUSE_TEST_URL=http://localhost:8123 \
    SHIELD_CLICKHOUSE_TEST_USER=shield SHIELD_CLICKHOUSE_TEST_PASSWORD=shield-local-only \
    python -m pytest tests/integration/test_clickhouse_telemetry_query_live.py -v
"""

import copy
import json
import os
import random
import secrets
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

URL = os.environ.get("SHIELD_CLICKHOUSE_TEST_URL", "").rstrip("/")
USER = os.environ.get("SHIELD_CLICKHOUSE_TEST_USER", "default")
PASSWORD = os.environ.get("SHIELD_CLICKHOUSE_TEST_PASSWORD", "")

pytestmark = pytest.mark.skipif(not URL, reason="set SHIELD_CLICKHOUSE_TEST_URL to run against a real ClickHouse")

TENANT = "chtq-" + secrets.token_hex(4)
KEY = "sk-chtq-tenant-" + secrets.token_hex(8)
HDR = {"X-API-Key": KEY}
NOW = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)

DIRECTORY = {
    "u1": {"email": "alice@bank.co", "display": "Alice Ng", "department": "Finance"},
    "u2": {"email": "bob@bank.co", "display": "Bob Roy", "department": "Engineering"},
    "u3": {"email": "cara@bank.co", "display": "Cara Lim", "department": "finance"},
}


def _admin(sql: str, body: bytes = b"") -> str:
    r = httpx.post(f"{URL}/", params={"query": sql} if body else None, content=body or sql.encode(),
                   timeout=30, headers={"X-ClickHouse-User": USER, "X-ClickHouse-Key": PASSWORD})
    assert r.status_code == 200, f"{r.status_code}: {r.text[:300]}"
    return r.text


class FakeAuditRedis:
    def __init__(self):
        self.z = {}

    def zadd(self, key, mapping):
        self.z.setdefault(key, {}).update(mapping)

    def zrevrangebyscore(self, key, hi, lo, offset=0, count=None, start=None, num=None):
        hi = float("inf") if hi == "+inf" else float(hi)
        lo = float("-inf") if lo == "-inf" else float(lo)
        z = self.z.get(key, {})
        rows = [m for m, s in sorted(z.items(), key=lambda kv: -kv[1]) if lo <= s <= hi]
        o = start if start is not None else (offset or 0)
        c = num if num is not None else count
        return rows[o:o + c] if c is not None else rows[o:]

    def zrevrange(self, key, start, stop):
        rows = [m for m, _ in sorted(self.z.get(key, {}).items(), key=lambda kv: -kv[1])]
        return rows[start:stop + 1]


# ── data ─────────────────────────────────────────────────────────────────

def _entries(n=360, seed=7):
    """Audit entries with distinct millisecond timestamps (chat rows never tie
    with each other; ties are a coding-row matter, tested by the merge)."""
    rnd = random.Random(seed)
    words = ["payroll", "Quarterly", "ÉCOLE", "margin", "hello", "crm", "Alice"]
    used, out = set(), []
    for i in range(n):
        while True:
            ms = rnd.randrange(1000, 20 * 86_400_000)
            if i % 9 == 0:                  # a whole second: isoformat drops the fraction
                ms -= ms % 1000
            if ms not in used:
                used.add(ms)
                break
        when = NOW - timedelta(milliseconds=ms)
        scope = rnd.choice(["absent", None, {"rule": "tenant1", "value": "x", "header": "h"},
                            {"rule": "ops", "value": "y", "header": "h"}, {"value": "no-rule"},
                            "not-an-object", {"rule": "global", "value": "(missing)", "header": None}])
        tools = []
        for _ in range(rnd.randrange(0, 4)):
            tc = {"tool_name": rnd.choice(["crm.lookup", "Bash", "email.send"])}
            if rnd.random() < 0.8:
                tc["rbac"] = {"allowed": rnd.random() < 0.6,
                              "message": rnd.choice(["ok", "denied: Payroll export", ""])}
            tools.append(tc)
        meta = {"kind": "agent_chat_telemetry", "tenant_id": TENANT,
                "stage": rnd.choice(["input", "output"]),
                "blocked": rnd.random() < 0.3, "tool_calls": tools,
                "user_role": rnd.choice(["", "analyst", "admin"]),
                "block_reason": rnd.choice([None, "custom policy: margin disclosed", "PII"])}
        if scope != "absent":
            meta["policy_scope"] = scope
        # Its own generator, so the rows above stay the same for a given seed.
        own = random.Random(seed * 1000 + i)
        if own.random() < 0.4:
            broke = [{"id": f"p{k}", "name": own.choice(["No tax advice", "Kein ÄRGER", "Say \"no\", twice"]),
                      "action": "block"} for k in range(own.randrange(0, 3))]
            meta[own.choice(["input_guardrails", "output_guardrails"])] = [
                {"guardrail": "keyword", "passed": True, "action": "pass", "message": ""},
                {"guardrail": "custom_policy_input", "passed": False, "action": "block", "message": "",
                 **({"policies": broke} if broke else {})}]
        if rnd.random() < 0.5:
            meta["device_id"] = rnd.choice(["dev_1", "dev_2", "dev_3"])
            meta["device_user"] = {"key": rnd.choice(["u1", "u2", "u3", "u4"]),
                                   "name": rnd.choice(["alice", "bob", "cara", "dan"])}
            meta["device_prompt"] = {"input_sha256": "ab" * 32, "input_len": 12,
                                     "capture": "full", "source": "device-agent"}
        out.append((when, {
            "agent_key": rnd.choice(["", "fin", "hr"]), "endpoint": "/guardrails/input",
            "input_text": f"msg {i} {rnd.choice(words)} {rnd.choice(words)}",
            "action_taken": rnd.choice(["pass", "warn", "block", "monitor", "redact"]),
            "guardrails_triggered": rnd.sample(["pii", "custom_policy_input", "keyword"], rnd.randrange(0, 3)),
            "latency_ms": float(rnd.randrange(1, 900)), "metadata": meta}))
    # Rows the read must leave out: another kind, another tenant.
    noise = [(NOW - timedelta(seconds=5), {"agent_key": "fin", "endpoint": "/guardrails/input",
                                           "input_text": "payroll other kind", "action_taken": "block",
                                           "guardrails_triggered": [], "latency_ms": 1.0,
                                           "metadata": {"kind": "guardrail_check", "tenant_id": TENANT}})]
    return out, noise


def _coding_decisions(chat_times, seed=11):
    """Coding-agent decisions; some share a chat row's exact timestamp."""
    rnd = random.Random(seed)
    out = []
    for i in range(40):
        when = rnd.choice(chat_times) if i % 4 == 0 else NOW - timedelta(milliseconds=rnd.randrange(1, 20 * 86_400_000))
        out.append({"timestamp": when.isoformat(), "tenant_id": TENANT, "action": rnd.choice(["block", "pass"]),
                    "guardrail": "runtime_boundary", "agent_key": "claude-code", "tool_name": None,
                    "user_role": None, "session_id": f"s{i}", "reason": f"coding-agent {rnd.choice(['Bash', 'payroll'])}",
                    "source_ip": "", "metadata": {"source": "claude_code",
                                                  "detail": {"hook": rnd.choice(["UserPromptSubmit", "PreToolUse"]),
                                                             "tool": rnd.choice(["Bash", "Edit"]),
                                                             "verdict": rnd.choice(["block", "allow", "redact"])}}})
    return out


# ── fixtures ─────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def db():
    from storage import clickhouse_sink as sink
    name = "shield_tq_" + secrets.token_hex(4)
    for stmt in sink.schema_sql(name).split(";\n"):
        body = "\n".join(line for line in stmt.splitlines() if not line.startswith("--")).strip()
        if body:
            _admin(body)
    yield name
    _admin(f"DROP DATABASE IF EXISTS {name}")


@pytest.fixture(scope="module")
def data(db):
    from storage import clickhouse_sink as sink, telemetry_rows
    os.environ["SHIELD_CLICKHOUSE_STORE_INPUT_TEXT"] = "on"
    try:
        chat, noise = _entries()
        redis = FakeAuditRedis()
        lines = []
        for i, (when, entry) in enumerate(chat + noise):
            ts = when.replace(tzinfo=timezone.utc).timestamp()
            rec = dict(copy.deepcopy(entry), id=f"r{i}", timestamp=when.isoformat(), ts=ts)
            redis.zadd(f"audit:{TENANT}", {json.dumps(rec): ts})
            row = telemetry_rows.audit_row(copy.deepcopy(entry), TENANT, {}, when.replace(tzinfo=timezone.utc))
            lines.append(sink._row_json("request_audit", row, sink._Stats()))
        _admin(f"INSERT INTO {db}.request_audit FORMAT JSONEachRow", ("\n".join(lines) + "\n").encode())
    finally:
        os.environ.pop("SHIELD_CLICKHOUSE_STORE_INPUT_TEXT", None)
    return {"redis": redis, "coding": _coding_decisions([w for w, _ in chat])}


@pytest.fixture
def client(db, data, monkeypatch):
    import config.schema as cs
    import core.middleware as mw
    import storage.audit_log as al
    import storage.tenant_store as ts
    from core.directory import enrich
    from core.dlp import devices as dv
    from storage import clickhouse_sink as sink, decision_audit

    for k in list(os.environ):
        if k.startswith(("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_")) and not k.startswith("SHIELD_CLICKHOUSE_TEST"):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    for name in ("SHIELD_CONFIG_WRITE_SCOPE", "SHIELD_GUARD_REQUIRE_KEY", "REDIS_URL",
                 "UPSTASH_REDIS_REST_URL", "CONFIG_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "chtq-root-" + secrets.token_hex(8))
    ts._fallback_store.clear()
    ts._cache.clear()
    mw._tenant_cache.clear()
    ts.create_tenant(TENANT, {"name": "CHTQ"}, api_keys=[KEY])

    monkeypatch.setattr(al, "_get_redis", lambda: data["redis"])

    def query_decisions(tenant_id=None, agent_key=None, since=None, until=None, **_):
        out = []
        for d in data["coding"]:
            if agent_key and d["agent_key"] != agent_key:
                continue
            if since and d["timestamp"] < since.replace("Z", "")[:26]:
                continue
            out.append(copy.deepcopy(d))
        return out
    monkeypatch.setattr(decision_audit, "query_decisions", query_decisions)

    monkeypatch.setattr(enrich, "active", lambda tenant_id: True)
    monkeypatch.setattr(enrich, "lookup", lambda tenant_id, users: {
        u["key"]: dict(DIRECTORY[u["key"]], match="upn") for u in users
        if isinstance(u, dict) and u.get("key") in DIRECTORY})
    monkeypatch.setattr(dv, "users_for", lambda tenant_id, pairs: {
        p: {"name": p[1], "upn": f"{p[1]}@bank.co"} for p in pairs if p[1] != "u4"})
    monkeypatch.setattr(dv, "records_for", lambda tenant_id, ids: {
        d: {"hostname": f"host-{d}"} for d in ids if d != "dev_3"})

    def mode(m):
        for k in ("SHIELD_TELEMETRY_BACKEND", "SHIELD_CLICKHOUSE_URL", "SHIELD_CLICKHOUSE_USER",
                  "SHIELD_CLICKHOUSE_PASSWORD", "SHIELD_CLICKHOUSE_DATABASE"):
            os.environ.pop(k, None)
        if m == "clickhouse":
            os.environ.update(SHIELD_TELEMETRY_BACKEND="clickhouse", SHIELD_CLICKHOUSE_URL=URL,
                              SHIELD_CLICKHOUSE_USER=USER, SHIELD_CLICKHOUSE_PASSWORD=PASSWORD,
                              SHIELD_CLICKHOUSE_DATABASE=db)
        sink.reset_for_tests()

    original = cs.config
    cfg = original if original is not None else cs.load_config()
    with patch("core.app.load_config", return_value=cfg):
        from core.app import create_app
        app = create_app()
    c = TestClient(app)
    c.mode = mode
    yield c
    mode("redis")
    for k in ("SHIELD_TELEMETRY_BACKEND", "SHIELD_CLICKHOUSE_URL", "SHIELD_CLICKHOUSE_USER",
              "SHIELD_CLICKHOUSE_PASSWORD", "SHIELD_CLICKHOUSE_DATABASE"):
        os.environ.pop(k, None)
    sink.reset_for_tests()
    cs.config = original
    ts._fallback_store.clear()
    ts._cache.clear()
    mw._tenant_cache.clear()


# ── the comparison ───────────────────────────────────────────────────────

def _ask(client, m, params):
    client.mode(m)
    r = client.get("/v1/tenant/me/telemetry", headers=HDR, params=params)
    assert r.status_code == 200, (m, params, r.status_code, r.text[:300])
    body = r.json()
    for e in body["entries"]:
        e.pop("id", None)           # Redis ids vs ClickHouse event ids
    method = body["summary"].pop("method")
    return body, method


SINCE = (NOW - timedelta(days=30)).isoformat() + "Z"
UNTIL = (NOW + timedelta(minutes=1)).isoformat() + "Z"

CASES = [
    {}, {"status": "block"}, {"status": "monitor"}, {"agent_key": "fin"}, {"tool_name": "Bash"},
    {"team": "tenant1"}, {"team": "ops"}, {"team": "(none)"}, {"team": "global"},
    {"q": "payroll"}, {"q": "PAYROLL"}, {"q": "école"}, {"q": "alice"}, {"q": "finance"},
    {"q": "crm.lookup"}, {"q": "margin disclosed"}, {"q": "dev_2"}, {"q": "nothing-matches-this"},
    {"q": "tax advice"}, {"q": "kein ärger"}, {"q": 'say "no", TWICE'},
    {"department": "finance"}, {"department": "Engineering"}, {"department": "nobody"},
    {"source": "chat"}, {"source": "coding-agent"}, {"source": "coding-agent", "q": "payroll"},
    {"status": "block", "team": "tenant1", "q": "msg"}, {"tool_name": "crm.lookup", "agent_key": "hr"},
    {"department": "finance", "q": "payroll", "status": "pass"},
]


@pytest.mark.parametrize("filters", CASES, ids=[json.dumps(c, ensure_ascii=False) for c in CASES])
def test_same_answers_as_redis(client, filters):
    base = dict(filters, since=SINCE, until=UNTIL)
    pages = [(0, 50), (50, 50), (0, 200), (150, 200), (390, 50)]
    for offset, limit in pages:
        params = dict(base, offset=offset, limit=limit)
        want, m1 = _ask(client, "redis", params)
        got, m2 = _ask(client, "clickhouse", params)
        assert (m1, m2) == ("scan", "clickhouse")
        assert got["total"] == want["total"], params
        assert got["summary"] == want["summary"], params
        assert got["entries"] == want["entries"], params


def test_the_page_reads_one_page(client, db):
    """No 1,000,000-row read: the page query is bounded by the page size."""
    client.mode("clickhouse")
    _admin("SYSTEM FLUSH LOGS")
    r = client.get("/v1/tenant/me/telemetry", headers=HDR,
                   params={"since": SINCE, "until": UNTIL, "limit": 50, "offset": 100, "source": "chat"})
    assert r.status_code == 200 and r.json()["count"] == 50
    _admin("SYSTEM FLUSH LOGS")
    sql = _admin(
        "SELECT query FROM system.query_log WHERE type = 'QueryFinish' AND query LIKE '%request_audit%' "
        f"AND has(databases, '{db}') AND event_time > now() - 60 ORDER BY event_time DESC LIMIT 10 FORMAT JSONEachRow")
    assert "1000000" not in sql
    assert "IN (SELECT ts, event_id FROM request_audit" in sql
    # ClickHouse logs LIMIT n OFFSET m as LIMIT m, n with the bound values cast.
    assert "LIMIT _CAST(100, 'UInt32'), _CAST(50, 'UInt32')" in sql
