"""The Telemetry tab in ClickHouse mode filters, counts and pages in SQL
(docs/specs/clickhouse-telemetry-query.md). Against a fake ClickHouse; the
same answers as the Redis path are checked live in
tests/integration/test_clickhouse_telemetry_query_live.py."""

import asyncio
import json
import os
import pathlib
import random
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from api import routes_tenant_self as rts
from storage import clickhouse_sink as sink, telemetry_queries as tq
from storage.telemetry_queries import TelemetryQueryError

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FakeCH:
    def __init__(self):
        self.queries = []
        self.answers = []
        self.status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query, keep_blank_values=True).items()}
        sql = request.content.decode()
        self.queries.append((sql, qs))
        if self.status != 200:
            return httpx.Response(self.status)
        for needle, rows in self.answers:
            if needle in sql:
                return httpx.Response(200, text="".join(json.dumps(r) + "\n" for r in rows))
        return httpx.Response(200, text="")


@pytest.fixture
def ch(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith(("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "clickhouse")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "off")
    fake = FakeCH()
    sink.reset_for_tests(httpx.MockTransport(fake))
    yield fake
    sink.reset_for_tests()


# ── SQL ──────────────────────────────────────────────────────────────────

HOSTILE = "x' OR 1=1 --"


def test_every_filter_is_a_bound_parameter(ch):
    filters = {"since": "2026-12-01T00:00:00Z", "until": "2026-12-15T00:00:00Z",
               "agent_key": HOSTILE, "status": HOSTILE, "tool_name": HOSTILE, "team": HOSTILE,
               "q": HOSTILE, "q_keys": [HOSTILE], "department_keys": [HOSTILE]}
    tq.chat_summary("t1", filters)
    tq.chat_page("t1", filters, 50, 100)
    for sql, qs in ch.queries:
        assert HOSTILE not in sql
        assert qs["param_tenant_id"] == "t1" and "{tenant_id:String}" in sql
        assert "kind = 'agent_chat_telemetry'" in sql
        for p in ("agent_key", "status", "tool_name", "team", "q"):
            assert qs[f"param_{p}"] == HOSTILE
        assert json.loads(qs["param_q_keys"]) == [HOSTILE]
        assert json.loads(qs["param_department_keys"]) == [HOSTILE]


def test_the_page_reads_one_page(ch):
    tq.chat_page("t1", {"since": "2026-12-01T00:00:00Z"}, 200, 400)
    sql, qs = ch.queries[-1]
    assert "1000000" not in sql and "LIMIT {limit:UInt32} OFFSET {offset:UInt32}" in sql
    assert (qs["param_limit"], qs["param_offset"]) == ("200", "400")
    assert "ORDER BY ts DESC, event_id DESC" in sql


def test_the_page_sorts_ids_then_reads_wide_columns(ch):
    """Sorting wide rows held ~3 GB per page at 9M rows; the inner query sorts
    (ts, event_id) only and the outer one reads the 200 picked rows."""
    tq.chat_page("t1", {"q": "payroll"}, 200, 0)
    sql, _ = ch.queries[-1]
    inner = sql[sql.index("IN (SELECT"):]
    assert inner.startswith("IN (SELECT ts, event_id FROM request_audit WHERE")
    assert "input_text" in sql[:sql.index("IN (SELECT")]          # wide columns: outer only
    assert "LIMIT {limit:UInt32}" in inner


def test_team_none_means_no_rule_recorded(ch):
    tq.chat_summary("t1", {"team": "(none)"})
    assert ch.queries[-1][1]["param_team"] == ""


def test_department_with_no_keys_matches_nothing(ch):
    tq.chat_summary("t1", {"department_keys": []})
    assert json.loads(ch.queries[-1][1]["param_department_keys"]) == []


def test_q_without_directory_keys_searches_the_row_only(ch):
    tq.chat_summary("t1", {"q": "payroll", "q_keys": []})
    assert "q_keys" not in ch.queries[-1][0]


def test_summary_adds_up_the_groups(ch):
    ch.answers.append(("GROUP BY action_taken", [
        {"st": "pass", "n": "7", "tc": "3", "btc": "1"},
        {"st": "block", "n": "2", "tc": "4", "btc": "4"}]))
    assert tq.chat_summary("t1", {}) == {"total": 9, "by_status": {"pass": 7, "block": 2},
                                         "tool_calls": 7, "blocked_tool_calls": 5}


def test_page_rows_carry_the_event_id(ch):
    ch.answers.append(("ORDER BY ts DESC", [{
        "event_id": "6f1c", "ts_text": "2026-12-15 17:12:41.521", "ts_ms": "1765818761521",
        "agent_id": "", "endpoint": "/guardrails/input", "input_text": "", "action_taken": "pass",
        "guardrails_triggered": [], "latency_ms": 1.5, "metadata": "{}"}]))
    rows = tq.chat_page("t1", {}, 10, 0)
    assert rows[0]["id"] == "6f1c" and rows[0]["timestamp"] == "2026-12-15T17:12:41.521000"


def test_deep_offset_and_bad_time_are_400(ch):
    with pytest.raises(TelemetryQueryError):
        tq.chat_page("t1", {}, 50, tq.MAX_OFFSET + 1)
    with pytest.raises(TelemetryQueryError):
        tq.chat_summary("t1", {"since": "soon"})


def test_store_down_is_unavailable(ch):
    ch.status = 500
    with pytest.raises(sink.TelemetryStoreUnavailable):
        tq.chat_summary("t1", {})


def test_too_many_laptop_users_is_400(ch, monkeypatch):
    monkeypatch.setattr(tq, "MAX_DEVICE_USERS", 2)
    ch.answers.append(("SELECT DISTINCT", [{"d": f"dev{i}", "k": f"u{i}"} for i in range(3)]))
    with pytest.raises(TelemetryQueryError):
        tq.chat_device_users("t1", {"q": "payroll", "q_keys": ["u1"]})
    sql, qs = ch.queries[-1]
    assert "param_q" not in qs and "q_keys" not in sql        # the directory filters are left out


# ── merging coding-agent rows ────────────────────────────────────────────

def _reference(chat, coding, offset, limit):
    """The Redis path: every row, one stable sort, then the slice."""
    rows = list(chat) + list(coding)
    rows.sort(key=lambda e: e.get("timestamp") or "", reverse=True)
    return rows[offset:offset + limit]


def test_merge_matches_sort_then_slice():
    rnd = random.Random(3)
    for trial in range(400):
        stamps = [f"2026-12-15T10:{rnd.randrange(0, 60):02d}:{rnd.randrange(0, 60):02d}"
                  for _ in range(rnd.randrange(0, 80))]
        chat = sorted(({"timestamp": s, "src": "chat", "n": i} for i, s in enumerate(set(stamps))),
                      key=lambda e: e["timestamp"], reverse=True)
        coding = [{"timestamp": rnd.choice(stamps) if stamps and rnd.random() < 0.4 else
                   f"2026-12-15T10:{rnd.randrange(0, 60):02d}:{rnd.randrange(0, 60):02d}",
                   "src": "coding", "n": j} for j in range(rnd.randrange(0, 30))]
        coding.sort(key=lambda e: e["timestamp"], reverse=True)
        limit = rnd.choice([1, 5, 50, 200])
        for offset in range(0, len(chat) + len(coding) + 3, rnd.choice([1, 3, 7])):
            c0 = max(0, offset - len(coding))
            fetched = chat[c0:offset + limit]
            got = rts._merge_page(fetched, c0, coding, offset, limit)
            assert got == _reference(chat, coding, offset, limit), (trial, offset, limit)


# ── the route ────────────────────────────────────────────────────────────

def _row(i, ts, action="pass", tools=()):
    return {"event_id": f"e{i}", "ts_text": ts, "ts_ms": "0", "agent_id": "fin",
            "endpoint": "/guardrails/input", "input_text": f"msg {i}", "action_taken": action,
            "guardrails_triggered": [], "latency_ms": 2.0,
            "metadata": json.dumps({"kind": "agent_chat_telemetry", "tenant_id": "t1",
                                    "tool_calls": list(tools), "policy_scope": {"rule": "ops"}})}


def _call(**kw):
    args = dict(limit=50, offset=0, agent_key=None, status=None, tool_name=None, source=None,
                q=None, since="2026-12-01T00:00:00Z", until="2026-12-15T18:00:00Z", team=None,
                department=None)
    args.update(kw)
    return asyncio.run(rts._clickhouse_telemetry("t1", **args))


def test_route_takes_tiles_and_total_from_the_aggregate(ch, monkeypatch):
    monkeypatch.setattr(rts, "_add_device_hostnames", lambda tenant_id, rows: None)
    ch.answers += [("GROUP BY action_taken", [{"st": "block", "n": "4200", "tc": "10", "btc": "3"},
                                               {"st": "pass", "n": "800", "tc": "5", "btc": "0"}]),
                   ("ORDER BY ts DESC", [_row(1, "2026-12-15 17:00:00.000", "block"),
                                         _row(2, "2026-12-15 16:00:00.500")])]
    body = _call(limit=2, offset=10)
    assert body["total"] == 5000 and body["summary"]["messages"] == 5000
    assert body["summary"]["by_status"] == {"pass": 800, "warn": 0, "block": 4200, "monitor": 0}
    assert (body["summary"]["tool_calls"], body["summary"]["blocked_tool_calls"]) == (15, 3)
    assert body["summary"]["method"] == "clickhouse"
    assert [e["id"] for e in body["entries"]] == ["e1", "e2"]
    e = body["entries"][0]
    assert e["source"] == "chat" and e["status"] == "block" and e["policy_scope"]["rule"] == "ops"
    page_qs = next(qs for sql, qs in ch.queries if "ORDER BY ts DESC" in sql)
    assert (page_qs["param_limit"], page_qs["param_offset"]) == ("2", "10")


def test_route_merges_coding_rows(ch, monkeypatch):
    monkeypatch.setenv("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "on")
    monkeypatch.setattr(rts, "_add_device_hostnames", lambda tenant_id, rows: None)
    coding = [{"timestamp": "2026-12-15T16:30:00", "status": "block", "stage": "tool",
               "source": "coding-agent", "id": "c1"}]
    monkeypatch.setattr(rts, "_coding_agent_rows", lambda *a, **k: list(coding))
    ch.answers += [("GROUP BY action_taken", [{"st": "pass", "n": "2", "tc": "0", "btc": "0"}]),
                   ("ORDER BY ts DESC", [_row(1, "2026-12-15 17:00:00.000"),
                                         _row(2, "2026-12-15 16:00:00.000")])]
    body = _call()
    assert [e["id"] for e in body["entries"]] == ["e1", "c1", "e2"]
    assert body["total"] == 3 and body["summary"]["by_status"]["block"] == 1
    assert (body["summary"]["tool_calls"], body["summary"]["blocked_tool_calls"]) == (1, 1)


def test_directory_filters_become_keys(ch, monkeypatch):
    from core.directory import enrich
    from core.dlp import devices as dv
    monkeypatch.setattr(enrich, "active", lambda t: True)
    monkeypatch.setattr(dv, "users_for", lambda t, pairs: {p: {"upn": p[1] + "@x"} for p in pairs})
    monkeypatch.setattr(enrich, "lookup", lambda t, users: {
        "u1": {"email": "alice@bank.co", "display": "Alice", "department": "Finance"},
        "u2": {"email": "bob@bank.co", "display": "Bob", "department": "Ops"}})
    ch.answers.append(("SELECT DISTINCT", [{"d": "dev1", "k": "u1"}, {"d": "dev2", "k": "u2"}]))
    keys = rts._clickhouse_directory_keys("t1", {"q": "alice"}, "alice", "finance")
    assert keys == {"department": ["u1"], "q": ["u1"]}


def test_no_directory_means_department_matches_nothing(ch, monkeypatch):
    from core.directory import enrich
    monkeypatch.setattr(enrich, "active", lambda t: False)
    assert rts._clickhouse_directory_keys("t1", {}, None, "finance") == {"department": [], "q": []}
    assert ch.queries == []


def test_route_uses_clickhouse_only_in_clickhouse_mode():
    src = (ROOT / "api" / "routes_tenant_self.py").read_text()
    fn = src[src.index('@router.get("/me/telemetry")'):]
    fn = fn[:fn.index("\n@router.")]
    i = fn.index("if clickhouse_sink.read_enabled():")
    assert "return await _clickhouse_telemetry(" in fn[i:i + 300]
    assert i < fn.index("audit_logger.query(")          # before the whole-range read
