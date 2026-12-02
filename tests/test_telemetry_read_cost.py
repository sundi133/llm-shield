"""Telemetry read cost, phase 1 (docs/specs/telemetry-read-cost.md, tasks 1 and 5).

Phase 1 rule: no write changes and every read returns exactly what it returned
before. So these tests pin three things:

- query_decisions returns the SAME list as the code it replaced (copied below
  verbatim from main) over many seeded lists and filter combinations, on both
  Redis client shapes, while reading less;
- telemetry reads never send a Redis write command;
- telemetry reads run on the dedicated read pool, so a slow Redis read no
  longer blocks other admin requests, and never on the default executor.
"""
import asyncio
import json
import random
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from storage import audit_log, decision_audit
from storage.tenant_store import _fallback_store


# ---------------------------------------------------------------- fakes

_WRITES = {"set", "setnx", "setex", "delete", "expire", "lpush", "rpush", "ltrim",
           "zadd", "zrem", "zremrangebyscore", "zremrangebyrank", "hset", "hdel",
           "hincrby", "hincrbyfloat", "incr", "incrby", "pipeline", "multi", "eval"}


class _Recorder:
    """Records every command; refuses write commands outright."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        if name in _WRITES:
            raise AssertionError(f"a telemetry read sent the write command {name}")
        raise AttributeError(name)


class FakeRedisPy(_Recorder):
    """redis-py shape: zrevrangebyscore takes start/num."""

    def __init__(self, lists=None, zsets=None, fail_lrange_at=None, delay=0.0):
        super().__init__()
        self.lists = lists or {}
        self.zsets = zsets or {}         # key -> [(member, score)]
        self.fail_lrange_at = fail_lrange_at
        self.delay = delay

    def lrange(self, key, start, stop):
        self.calls.append(("lrange", key, start, stop))
        if self.fail_lrange_at is not None and start >= self.fail_lrange_at:
            raise ConnectionError("boom")
        items = self.lists.get(key, [])
        return items[start:] if stop == -1 else items[start:stop + 1]

    def _range(self, key, max_score, min_score):
        if self.delay:
            time.sleep(self.delay)       # a blocking HTTPS round trip
        lo = float("-inf") if min_score == "-inf" else float(min_score)
        hi = float("inf") if max_score == "+inf" else float(max_score)
        rows = [(m, s) for m, s in self.zsets.get(key, []) if lo <= s <= hi]
        return [m for m, _ in sorted(rows, key=lambda x: -x[1])]

    def zrevrangebyscore(self, key, max_score, min_score, start=None, num=None):
        self.calls.append(("zrevrangebyscore", key, start, num))
        rows = self._range(key, max_score, min_score)
        return rows[start:start + num] if num is not None else rows

    def zrevrange(self, key, start, stop):
        self.calls.append(("zrevrange", key, start, stop))
        rows = self._range(key, "+inf", "-inf")
        return rows[start:] if stop == -1 else rows[start:stop + 1]

    def zrangebyscore(self, key, min_score, max_score):
        self.calls.append(("zrangebyscore", key))
        return list(reversed(self._range(key, max_score, min_score)))

    def zrange(self, key, start, stop):
        self.calls.append(("zrange", key, start, stop))
        return list(reversed(self._range(key, "+inf", "-inf")))


class FakeUpstash(FakeRedisPy):
    """upstash_redis shape: zrevrangebyscore takes offset/count."""

    def zrevrangebyscore(self, key, max_score, min_score, offset=None, count=None):
        self.calls.append(("zrevrangebyscore", key, offset, count))
        rows = self._range(key, max_score, min_score)
        return rows[offset:offset + count] if count is not None else rows


SHAPES = [FakeRedisPy, FakeUpstash]


# ------------------------------------------- the code task 5 replaced (main)

def _old_query_decisions(r, tenant_id=None, action=None, guardrail=None, agent_key=None,
                         tool_name=None, since=None, until=None, limit=100, offset=0):
    """storage/decision_audit.query_decisions as on main before this change,
    Redis and fallback branches, verbatim apart from taking `r` as an argument."""
    key = f"decisions:{tenant_id}" if tenant_id else "decisions:global"
    if r:
        try:
            fetch_count = (offset + limit) * 4
            raw = r.lrange(key, 0, fetch_count - 1)
        except Exception:
            return []
    else:
        raw_json = _fallback_store.get(key, "[]")
        all_entries = json.loads(raw_json)
        raw = [json.dumps(e) for e in all_entries[:((offset + limit) * 4)]]

    results = []
    skipped = 0
    for item in raw:
        if isinstance(item, bytes):
            item = item.decode()
        entry = json.loads(item) if isinstance(item, str) else item
        if action and entry.get("action") != action:
            continue
        if guardrail and entry.get("guardrail") != guardrail:
            continue
        if agent_key and entry.get("agent_key") != agent_key:
            continue
        if tool_name and entry.get("tool_name") != tool_name:
            continue
        if since and entry.get("timestamp", "") < since:
            continue
        if until and entry.get("timestamp", "") > until:
            continue
        if skipped < offset:
            skipped += 1
            continue
        results.append(entry)
        if len(results) >= limit:
            break
    return results


# ---------------------------------------------------------------- seeding

T0 = datetime(2026, 11, 1, tzinfo=timezone.utc)


def _iso(minutes):
    return (T0 + timedelta(minutes=minutes)).isoformat()


def _seed_decisions(n, rnd, jitter=3, odd_timestamps=False):
    """n entries, newest first as LPUSH leaves them, one per minute, with
    neighbours swapped up to `jitter` places (concurrent writers)."""
    entries = []
    for i in range(n):
        e = {"timestamp": _iso(n - i), "tenant_id": "t1",
             "action": rnd.choice(["block", "pass", "warn", "audit"]),
             "guardrail": rnd.choice(["runtime_boundary", "pii", "tool_allowlist"]),
             "agent_key": rnd.choice(["a1", "a2"]),
             "tool_name": rnd.choice([None, "tool_x", "tool_y"]),
             "reason": "r", "metadata": {"source": "claude_code"}}
        if odd_timestamps and rnd.random() < 0.02:
            e["timestamp"] = rnd.choice([None, "", 5])
            if e["timestamp"] == 5:
                e.pop("timestamp")
        entries.append(e)
    for i in range(len(entries)):
        j = min(len(entries) - 1, i + rnd.randint(0, jitter))
        entries[i], entries[j] = entries[j], entries[i]
    return [json.dumps(e) for e in entries]


def _cases(n, rnd):
    yield {}
    for _ in range(25):
        c = {"limit": rnd.choice([1, 5, 50, 100, 250, 1000]),
             "offset": rnd.choice([0, 0, 3, 40, 300])}
        if rnd.random() < 0.5:
            c["action"] = rnd.choice(["block", "pass", "nope"])
        if rnd.random() < 0.5:
            c["guardrail"] = rnd.choice(["runtime_boundary", "pii"])
        if rnd.random() < 0.3:
            c["agent_key"] = "a1"
        if rnd.random() < 0.3:
            c["tool_name"] = rnd.choice(["tool_x", "tool_y"])
        if rnd.random() < 0.7:
            c["since"] = _iso(rnd.randint(-5, n + 5))
        if rnd.random() < 0.3:
            c["until"] = _iso(rnd.randint(0, n + 5))
        yield c


def _new(r, **kw):
    with patch.object(decision_audit, "_get_redis", return_value=r), \
            patch.object(decision_audit.clickhouse_sink, "read_enabled", return_value=False):
        return decision_audit.query_decisions(tenant_id="t1", **kw)


# ------------------------------------------------------- task 5: same answers

@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("n", [0, 1, 999, 1000, 1001, 2600, 4500])
def test_query_decisions_returns_exactly_what_the_old_read_did(shape, n):
    rnd = random.Random(n)
    seeded = _seed_decisions(n, rnd, odd_timestamps=n > 1000)
    for case in _cases(n, rnd):
        old = _outcome(_old_query_decisions, shape({"decisions:t1": list(seeded)}),
                       tenant_id="t1", **case)
        new = _outcome(_new, shape({"decisions:t1": list(seeded)}), **case)
        assert new == old, case


def _outcome(fn, *a, **k):
    """The result, or the exception type: a null timestamp makes the old read
    raise TypeError when `since` is set, and the new read must do the same."""
    try:
        return fn(*a, **k)
    except Exception as e:      # noqa: BLE001
        return type(e)


@pytest.mark.parametrize("shape", SHAPES)
def test_limit_zero_still_matches_the_old_read(shape):
    seeded = _seed_decisions(30, random.Random(1))
    assert _new(shape({"decisions:t1": seeded}), limit=0) == \
        _old_query_decisions(shape({"decisions:t1": seeded}), tenant_id="t1", limit=0)


def test_fallback_store_branch_unchanged():
    rnd = random.Random(7)
    entries = [json.loads(s) for s in _seed_decisions(1500, rnd)]
    _fallback_store["decisions:t1"] = json.dumps(entries)
    try:
        for case in _cases(1500, rnd):
            assert _new(None, **case) == _old_query_decisions(None, tenant_id="t1", **case), case
    finally:
        _fallback_store.pop("decisions:t1", None)


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("fail_at", [0, 1000, 3000])
def test_a_failed_read_returns_nothing_as_before(shape, fail_at):
    seeded = _seed_decisions(4000, random.Random(3))
    r = shape({"decisions:t1": seeded}, fail_lrange_at=fail_at)
    assert _new(r, guardrail="nope", limit=1000) == []
    assert _old_query_decisions(shape({"decisions:t1": seeded}, fail_lrange_at=fail_at),
                                tenant_id="t1", guardrail="nope", limit=1000) == []


# ---------------------------------------------------- task 5: reads less

@pytest.mark.parametrize("shape", SHAPES)
def test_stops_reading_once_a_page_is_older_than_since(shape):
    """The Telemetry tab's call: limit=1000, so up to 4,000 entries. A window
    that ends inside the first page reads two pages, not four."""
    seeded = _seed_decisions(4000, random.Random(5), jitter=0)
    r = shape({"decisions:t1": seeded})
    _new(r, guardrail="runtime_boundary", since=_iso(4000 - 300), limit=1000)
    ranges = [(c[2], c[3]) for c in r.calls if c[0] == "lrange"]
    assert ranges == [(0, 999), (1000, 1999)]


@pytest.mark.parametrize("shape", SHAPES)
def test_stops_reading_once_limit_is_met(shape):
    seeded = _seed_decisions(4000, random.Random(5))
    r = shape({"decisions:t1": seeded})
    _new(r, limit=100)                      # old read: one LRANGE 0..399
    assert [(c[2], c[3]) for c in r.calls if c[0] == "lrange"] == [(0, 399)]
    r = shape({"decisions:t1": seeded})
    _new(r, limit=1000)                     # first page has 1,000 entries, all match
    assert [(c[2], c[3]) for c in r.calls if c[0] == "lrange"] == [(0, 999)]


@pytest.mark.parametrize("shape", SHAPES)
def test_never_reads_past_the_old_span(shape):
    seeded = _seed_decisions(6000, random.Random(9))
    r = shape({"decisions:t1": seeded})
    _new(r, guardrail="nope", limit=1000)   # nothing matches: reads the whole span
    ranges = [(c[2], c[3]) for c in r.calls if c[0] == "lrange"]
    assert ranges == [(0, 999), (1000, 1999), (2000, 2999), (3000, 3999)]


# ----------------------------------------------- task 1: audit log reads

def _seed_audit(n, tenant="t1"):
    zs = []
    for i in range(n):
        ts = (T0 + timedelta(minutes=i)).timestamp()
        zs.append((json.dumps({"ts": ts, "agent_key": f"a{i % 3}", "action_taken": "pass",
                               "input_text": f"m{i}", "latency_ms": 1.0,
                               "guardrails_triggered": ["pii"] if i % 5 == 0 else [],
                               "metadata": {"kind": "agent_chat_telemetry",
                                            "tenant_id": tenant}}), ts))
    return {f"audit:{tenant}": zs}


@pytest.mark.parametrize("shape", SHAPES)
def test_audit_reads_send_no_writes_and_run_on_the_read_pool(shape):
    """query() and get_stats() return what their Redis body returns when called
    directly, run on a telemetry-read thread, and send no write command (the
    fakes refuse every write command)."""
    r = shape(zsets=_seed_audit(300))
    seen = []

    def spy(fn):
        def inner(*a, **k):
            seen.append(threading.current_thread().name)
            return fn(*a, **k)
        return inner

    lg = audit_log.AuditLogger()
    cases = [dict(filters=None, limit=50, offset=10),
             dict(filters={"since": (T0 + timedelta(minutes=100)).isoformat()}, limit=50, offset=0),
             dict(filters={"since": T0.isoformat(), "until": (T0 + timedelta(minutes=9)).isoformat(),
                           "agent_key": "a1"}, limit=5, offset=0)]
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        for c in cases:
            direct = lg._query_redis(c["filters"], c["limit"], c["offset"], "t1")
            with patch.object(lg, "_query_redis", spy(lg._query_redis)):
                assert asyncio.run(lg.query(tenant_id="t1", **c)) == direct
        since = T0 + timedelta(minutes=150)
        direct = lg._stats_redis(since, "t1")
        assert direct["total_requests"] == 150
        with patch.object(lg, "_stats_redis", spy(lg._stats_redis)):
            assert asyncio.run(lg.get_stats(since=since, tenant_id="t1")) == direct
            assert asyncio.run(lg.get_stats(tenant_id="t1"))["total_requests"] == 300
    assert seen and all(n.startswith("telemetry-read") for n in seen), seen


def test_redis_down_still_reads_as_empty():
    lg = audit_log.AuditLogger()
    with patch.object(audit_log, "_get_redis", return_value=None), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        assert asyncio.run(lg.query(filters={"since": T0.isoformat()}, tenant_id="t1")) == []
        assert asyncio.run(lg.get_stats(tenant_id="t1"))["total_requests"] == 0


def test_clickhouse_reads_keep_their_own_path():
    """read_enabled() still sends query/get_stats to ClickHouse, not the pool."""
    lg = audit_log.AuditLogger()
    with patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=True), \
            patch("storage.telemetry_queries.audit", return_value=["ch"]) as q, \
            patch("storage.telemetry_queries.audit_stats", return_value={"ch": 1}) as s, \
            patch.object(audit_log, "run_read", side_effect=AssertionError("pool used")):
        assert asyncio.run(lg.query(tenant_id="t1", limit=7)) == ["ch"]
        assert asyncio.run(lg.get_stats(tenant_id="t1")) == {"ch": 1}
    assert q.call_args.args[:4] == ("t1", None, 7, 0)
    s.assert_called_once()


def test_run_read_keeps_contextvars_and_errors():
    import contextvars
    cv = contextvars.ContextVar("cv", default="unset")

    async def go():
        cv.set("request")
        assert await audit_log.run_read(cv.get) == "request"
        with pytest.raises(ZeroDivisionError):
            await audit_log.run_read(lambda: 1 / 0)
    asyncio.run(go())


# --------------------------------------- task 1: the event loop stays free

@pytest.fixture(scope="module")
def app():
    """The admin plane: it serves the portal (and is the only app that mounts
    the AIBOM routes the Overview tab calls)."""
    import admin_app
    return admin_app.app


def test_a_slow_telemetry_read_no_longer_blocks_other_requests(app):
    """The Redis read behind /v1/tenant/me/telemetry takes 0.6 s (a blocking
    call, like an Upstash HTTPS round trip). While it runs, /health answers.
    Before task 1 the read ran on the event loop and /health waited for it."""
    import httpx
    from storage.tenant_store import create_tenant

    tid = "trc" + uuid.uuid4().hex[:8]
    key = "sk-trc-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    slow = FakeUpstash(zsets=_seed_audit(20, tenant=tid), delay=0.6)

    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            done = {}

            async def telemetry():
                rsp = await c.get("/v1/tenant/me/telemetry",
                                  params={"since": T0.isoformat(), "source": "chat"},
                                  headers={"X-API-Key": key})
                done["telemetry"] = time.monotonic()
                return rsp

            async def health():
                await asyncio.sleep(0.1)         # let the telemetry read start
                rsp = await c.get("/health")
                done["health"] = time.monotonic()
                return rsp

            t_rsp, h_rsp = await asyncio.gather(telemetry(), health())
            return t_rsp, h_rsp, done

    with patch.object(audit_log, "_get_redis", return_value=slow), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        t_rsp, h_rsp, done = asyncio.run(go())

    assert h_rsp.status_code == 200
    assert t_rsp.status_code == 200, t_rsp.text
    assert t_rsp.json()["total"] == 20                 # same answer as before
    assert done["health"] < done["telemetry"]


def test_every_overview_read_runs_on_the_read_pool(app, monkeypatch):
    """The Overview tab fires six requests at once (telemetry, usage, governance
    agents, unowned agents, AIBOM drift, posture). Each Redis read behind them
    goes through run_read, so none of them holds the event loop; posture reads
    no store. The answers are covered by each route's own tests."""
    from starlette.testclient import TestClient
    import api.routes_aibom as aibom
    import api.routes_governance as gov
    import api.routes_tenant_self as rts
    from storage.tenant_store import create_tenant

    ran = []
    real = audit_log.run_read

    async def spy(fn, *a, **k):
        ran.append(getattr(fn, "__name__", repr(fn)))
        return await real(fn, *a, **k)
    for mod in (audit_log, rts, gov, aibom):
        monkeypatch.setattr(mod, "run_read", spy)

    tid = "trc" + uuid.uuid4().hex[:8]
    key = "sk-trc-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key})
    since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
    with patch.object(audit_log, "_get_redis", return_value=FakeRedisPy()), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        for path, want in [(f"/v1/tenant/me/telemetry?limit=200&since={since}", 200),
                           ("/v1/tenant/me/usage", 200),
                           ("/v1/governance/agents", 200),
                           ("/v1/governance/agents/unowned", 200),
                           ("/v1/tenant/me/aibom/drift", 404),   # no snapshot yet
                           ("/v1/tenant/me/posture", 200)]:
            assert c.get(path).status_code == want, path
    assert {"_query_redis", "_coding_agent_rows", "_add_device_hostnames", "get_usage",
            "_agents_inventory", "get_redis_data", "compute_drift"} <= set(ran), ran
