"""Telemetry read cost, phase 2 (docs/specs/telemetry-read-cost.md).

Hour counts make the Telemetry/Overview default view read a page of rows and a
few small hashes instead of the whole window. The rules pinned here:

- OFF by default: no new Redis command anywhere, and the route answers exactly
  as before;
- ON: the audit write sends exactly the commands it sent before (the count is
  in memory), and the batched send is one MULTI/EXEC;
- the route's answer with counts equals its answer from the full read, for
  every window shape, on both Redis client shapes;
- counts that do not add up (crash, a plane not counting, double send) send
  the read back to the full window, never to a wrong number.
"""
import json
import random
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from storage import audit_log
from storage.tenant_store import _fallback_store


# ---------------------------------------------------------------- fake Redis

def _bound(v, upper):
    """(value, exclusive) for a ZSET score bound as both clients send it."""
    if isinstance(v, str):
        if v in ("-inf", "+inf", "inf"):
            return (float("-inf") if v == "-inf" else float("inf")), False
        if v.startswith("("):
            return float(v[1:]), True
        return float(v), False
    return float(v), False


def _in(score, lo, hi):
    (a, ax), (b, bx) = _bound(lo, False), _bound(hi, True)
    return (score > a if ax else score >= a) and (score < b if bx else score <= b)


class _Store:
    def __init__(self):
        self.z = {}          # key -> {member: score}
        self.h = {}          # key -> {field: str(int)}
        self.ttl = {}
        self.log = []        # (command, key, extra)
        self.fail = set()    # command names that raise

    def _rec(self, cmd, key, extra=None):
        self.log.append((cmd, key, extra))
        if cmd in self.fail:
            raise ConnectionError(f"{cmd} failed")

    # writes the audit writer sends
    def zadd(self, key, mapping):
        self._rec("zadd", key)
        self.z.setdefault(key, {}).update(mapping)
        return len(mapping)

    def zremrangebyscore(self, key, lo, hi):
        self._rec("zremrangebyscore", key)
        zs = self.z.get(key, {})
        for m in [m for m, s in zs.items() if _in(s, lo, hi)]:
            del zs[m]

    def zcard(self, key):
        self._rec("zcard", key)
        return len(self.z.get(key, {}))

    def expire(self, key, ttl):
        self._rec("expire", key, ttl)
        self.ttl[key] = ttl
        return True

    def delete(self, key):
        self._rec("delete", key)
        return 1 if self.h.pop(key, None) is not None else 0

    def hincrby(self, key, field, n):
        self._rec("hincrby", key, (field, n))
        h = self.h.setdefault(key, {})
        h[field] = str(int(h.get(field, 0)) + int(n))
        return int(h[field])

    # reads
    def hgetall(self, key):
        self._rec("hgetall", key)
        return dict(self.h.get(key, {}))

    def zcount(self, key, lo, hi):
        self._rec("zcount", key, (lo, hi))
        return sum(1 for s in self.z.get(key, {}).values() if _in(s, lo, hi))

    def _sorted(self, key, lo, hi, rev):
        rows = [(m, s) for m, s in self.z.get(key, {}).items() if _in(s, lo, hi)]
        rows.sort(key=lambda x: (x[1], x[0]), reverse=rev)
        return [m for m, _ in rows]

    def zrangebyscore(self, key, lo, hi):
        out = self._sorted(key, lo, hi, False)
        self._rec("zrangebyscore", key, len(out))
        return out

    def _zrev(self, key, hi, lo, off, cnt):
        rows = self._sorted(key, lo, hi, True)
        out = rows[off:off + cnt] if cnt is not None else rows
        self._rec("zrevrangebyscore", key, (off, cnt, len(out)))
        return out

    def zrevrange(self, key, start, stop):
        rows = self._sorted(key, "-inf", "+inf", True)
        out = rows[start:] if stop == -1 else rows[start:stop + 1]
        self._rec("zrevrange", key, len(out))
        return out

    def zrange(self, key, start, stop):
        return list(reversed(self.zrevrange(key, start, stop)))

    def lrange(self, key, start, stop):
        return []


class _Queue:
    """A pipeline: queues calls on the store, runs them on exec/execute."""

    def __init__(self, store):
        self._s, self._q = store, []

    def __getattr__(self, name):
        fn = getattr(self._s, name)

        def queue(*a, **k):
            self._q.append((fn, a, k))
            return self
        return queue

    def _run(self):
        self._s._rec("EXEC", None, len(self._q))
        out = [fn(*a, **k) for fn, a, k in self._q]
        self._q = []
        return out


class _PyPipe(_Queue):
    def execute(self):
        return self._run()


class _UpstashPipe(_Queue):
    """As upstash_redis: exec() runs; execute(cmd) only queues one more."""

    def exec(self):
        return self._run()

    def execute(self, command):
        raise AssertionError("execute() only queues on upstash; run_pipeline must call exec()")


class FakeRedisPy(_Store):
    """redis-py: pipeline(transaction=...).execute(); start/num."""

    def pipeline(self, transaction=True):
        return _PyPipe(self)

    def zrevrangebyscore(self, key, hi, lo, start=None, num=None):
        return self._zrev(key, hi, lo, start or 0, num)


class FakeUpstash(_Store):
    """upstash_redis: pipeline() takes no args, multi().exec(); offset/count."""

    def pipeline(self):
        raise AssertionError("use multi()")

    def multi(self):
        return _UpstashPipe(self)

    def zrevrangebyscore(self, key, hi, lo, offset=None, count=None):
        return self._zrev(key, hi, lo, offset or 0, count)


SHAPES = [FakeRedisPy, FakeUpstash]


# ---------------------------------------------------------------- seeding

NOW = time.time()
STATUSES = ["pass"] * 6 + ["block", "warn", "monitor", "redact", None]


def _record(tid, ts, rnd):
    kind = rnd.choices(["agent_chat_telemetry", "guardrail_check"], [9, 1])[0]
    owner = tid if rnd.random() > 0.01 else "someone-else"
    tool_calls = [{"tool_name": rnd.choice(["search", "email", "db"]),
                   "rbac": {"allowed": rnd.random() > 0.2}} for _ in range(rnd.randint(0, 3))]
    if tool_calls and rnd.random() < 0.1:
        tool_calls[0].pop("rbac")
    return {
        "timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None).isoformat(),
        "ts": ts, "agent_key": rnd.choice(["a1", "a2", "a3"]), "endpoint": "/x",
        "input_text": "x" * rnd.choice([20, 200, 2000]),
        "action_taken": rnd.choice(STATUSES), "guardrails_triggered": [],
        "latency_ms": 12.0,
        "metadata": {"kind": kind, "tenant_id": owner, "stage": "input",
                     "tool_calls": tool_calls,
                     "policy_scope": {"rule": "eng", "value": "x", "header": "h"}
                     if rnd.random() < 0.3 else None},
    }


def _seed(r, tid, n, days, rnd, count=True, skip=()):
    """n entries spread over `days` up to a minute ago, written the way
    _write_sync writes them: ZADD the JSON, then the in-memory count."""
    span = days * 86400
    stamps = sorted(NOW - 60 - rnd.random() * span for _ in range(n))
    for i, ts in enumerate(stamps):
        rec = _record(tid, ts, rnd)
        r.z.setdefault(f"audit:{tid}", {})[json.dumps(rec)] = ts
        if count and i not in skip:
            audit_log.hour_counts.add(tid, ts, rec)
    return stamps


# ---------------------------------------------------------------- fixtures

@pytest.fixture(scope="module")
def app():
    import admin_app
    return admin_app.app


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv("SHIELD_TELEMETRY_COUNTERS", raising=False)
    monkeypatch.setattr(audit_log, "hour_counts", audit_log._HourCounts())
    # No daemon thread in tests: flush() is called explicitly.
    monkeypatch.setattr(audit_log._HourCounts, "_ensure_thread", lambda self: None)
    for k in [k for k in _fallback_store if k.startswith("decisions:")]:
        del _fallback_store[k]
    yield


def _tenant(app):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    tid = "tc" + uuid.uuid4().hex[:10]
    key = "sk-tc-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    return SimpleNamespace(id=tid, c=TestClient(app, headers={"X-API-Key": key}))


def _get(t, r, monkeypatch, counters, **params):
    if counters:
        monkeypatch.setenv("SHIELD_TELEMETRY_COUNTERS", "on")
    else:
        monkeypatch.delenv("SHIELD_TELEMETRY_COUNTERS", raising=False)
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        rsp = t.c.get("/v1/tenant/me/telemetry", params=params)
    assert rsp.status_code == 200, rsp.text
    return rsp.json()


def _without_method(body):
    body = json.loads(json.dumps(body))
    body["summary"].pop("method")
    return body


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _push_coding(tid, ts, verdict):
    key = f"decisions:{tid}"
    cur = json.loads(_fallback_store.get(key, "[]"))
    cur.insert(0, {"timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
                   "tenant_id": tid, "action": "block", "guardrail": "runtime_boundary",
                   "agent_key": "hooks", "tool_name": "runtime:dlp", "user_role": None,
                   "session_id": "s", "reason": f"coding-agent {verdict}", "source_ip": "",
                   "metadata": {"source": "claude_code",
                                "detail": {"hook": "PreToolUse", "verdict": verdict,
                                           "tool": "Bash", "tool_policy_ms": 5}}})
    _fallback_store[key] = json.dumps(cur)


# ------------------------------------------------- off by default: no change

@pytest.mark.parametrize("shape", SHAPES)
def test_off_by_default_the_write_sends_what_it_always_sent(shape):
    r = shape()
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "mode", return_value="off"):
        audit_log.AuditLogger()._write_sync(
            {"input_text": "hi", "metadata": {"kind": "agent_chat_telemetry", "tenant_id": "t1"}})
    assert [c[0] for c in r.log] == ["zadd", "zremrangebyscore", "zcard", "expire"]
    assert audit_log.hour_counts._pending == {}


@pytest.mark.parametrize("shape", SHAPES)
def test_on_the_write_still_sends_only_those_commands(shape, monkeypatch):
    """The count is an in-memory tally: no extra Redis command per write."""
    monkeypatch.setenv("SHIELD_TELEMETRY_COUNTERS", "on")
    r = shape()
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "mode", return_value="off"):
        audit_log.AuditLogger()._write_sync(
            {"input_text": "hi", "action_taken": "block",
             "metadata": {"kind": "agent_chat_telemetry", "tenant_id": "t1",
                          "tool_calls": [{"rbac": {"allowed": False}}]}})
    assert [c[0] for c in r.log] == ["zadd", "zremrangebyscore", "zcard", "expire"]
    (member, ts), = r.z["audit:t1"].items()
    (slot_key, tally), = audit_log.hour_counts._pending.items()
    assert slot_key == ("t1", int(ts // 3600))
    assert tally == audit_log.telemetry_counts(json.loads(member), "t1") == {
        "entries": 1, "messages": 1, 'st:"block"': 1, "tool_calls": 1, "blocked_tool_calls": 1}


def test_global_and_clickhouse_only_writes_are_not_counted(monkeypatch):
    monkeypatch.setenv("SHIELD_TELEMETRY_COUNTERS", "on")
    r = FakeRedisPy()
    lg = audit_log.AuditLogger()
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "mode", return_value="off"):
        lg._write_sync({"input_text": "no tenant"})
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "mode", return_value="clickhouse"), \
            patch.object(audit_log.clickhouse_sink, "enqueue"):
        lg._write_sync({"input_text": "ch", "metadata": {"tenant_id": "t1"}})
    assert audit_log.hour_counts._pending == {}


def test_a_count_that_cannot_be_made_never_affects_the_write(monkeypatch):
    monkeypatch.setenv("SHIELD_TELEMETRY_COUNTERS", "on")
    r = FakeRedisPy()
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "mode", return_value="off"):
        audit_log.AuditLogger()._write_sync(
            {"input_text": "x", "metadata": {"kind": "agent_chat_telemetry", "tenant_id": "t1",
                                             "tool_calls": ["not-a-dict"]}})
    assert [c[0] for c in r.log] == ["zadd", "zremrangebyscore", "zcard", "expire"]
    assert audit_log.hour_counts._pending == {}


# ---------------------------------------------------------- the batched send

def _exec_sizes(r):
    return [c[2] for c in r.log if c[0] == "EXEC"]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("n,days", [(20, 0.5), (3000, 9)])
def test_send_is_multi_exec_batches_of_hincrby_and_expire(shape, n, days):
    r = shape()
    rnd = random.Random(1)
    _seed(r, "t1", n, days, rnd)
    r.log.clear()
    with patch.object(audit_log, "_get_redis", return_value=r):
        assert audit_log.hour_counts.flush() is True
    cmds = [c[0] for c in r.log]
    assert cmds[0] == "EXEC" and set(cmds) == {"EXEC", "hincrby", "expire"}
    sizes = _exec_sizes(r)
    assert all(0 < k <= audit_log._BATCH for k in sizes), sizes
    assert (len(sizes) == 1) == (n == 20)
    assert all(c[2] == audit_log._STATS_TTL for c in r.log if c[0] == "expire")
    assert audit_log.hour_counts._pending == {}
    # Everything sent adds up to one "entries" per ZSET member.
    total = sum(int(h.get("entries", 0)) for h in r.h.values())
    assert total == len(r.z["audit:t1"])


def test_a_failed_send_is_kept_and_sent_next_time():
    r = FakeRedisPy()
    _seed(r, "t1", 50, 1, random.Random(2))
    r.fail.add("EXEC")
    with patch.object(audit_log, "_get_redis", return_value=r):
        assert audit_log.hour_counts.flush() is False
        assert audit_log.hour_counts._pending
        r.fail.clear()
        assert audit_log.hour_counts.flush() is True
    assert sum(int(h.get("entries", 0)) for h in r.h.values()) == 50


def test_pending_tally_is_bounded(monkeypatch):
    monkeypatch.setattr(audit_log, "_PENDING_MAX", 3)
    for h in range(10):
        audit_log.hour_counts.add("t1", h * 3600.0, {"metadata": {}})
    assert len(audit_log.hour_counts._pending) == 3


# --------------------------------------- the route: same answer, less read

WINDOWS = [
    dict(days=1), dict(days=7), dict(days=14), dict(days=30),
    dict(days=7, until_ago=3 * 3600 + 1234),       # explicit until, mid-hour
    dict(days=7, until_ago=60),                     # until inside the settle window
    dict(days=7, offset=150), dict(days=7, limit=7), dict(days=7, source="chat"),
]


@pytest.mark.parametrize("shape", SHAPES)
def test_counted_view_equals_the_full_read(app, shape, monkeypatch):
    rnd = random.Random(42)
    t = _tenant(app)
    r = shape()
    _seed(r, t.id, 6000, 31, rnd)
    for k in range(40):
        _push_coding(t.id, NOW - rnd.random() * 8 * 86400, rnd.choice(["block", "allow", "redact"]))
    with patch.object(audit_log, "_get_redis", return_value=r):
        assert audit_log.hour_counts.flush()

    for w in WINDOWS:
        # since lands mid-hour, so the first-hour edge is exercised
        params = {"since": _iso(NOW - w["days"] * 86400 - 1717),
                  "limit": w.get("limit", 200), "offset": w.get("offset", 0)}
        if "until_ago" in w:
            params["until"] = _iso(NOW - w["until_ago"])
        if "source" in w:
            params["source"] = w["source"]
        full = _get(t, r, monkeypatch, False, **params)
        fast = _get(t, r, monkeypatch, True, **params)
        assert full["summary"]["method"] == "scan"
        assert fast["summary"]["method"] == "counts", w
        assert _without_method(fast) == _without_method(full), w
        assert full["summary"]["messages"] > 0


@pytest.mark.parametrize("shape", SHAPES)
def test_counted_view_reads_a_page_not_the_window(app, shape, monkeypatch):
    rnd = random.Random(7)
    t = _tenant(app)
    r = shape()
    _seed(r, t.id, 10000, 7, rnd)
    with patch.object(audit_log, "_get_redis", return_value=r):
        audit_log.hour_counts.flush()
    params = {"since": _iso(NOW - 7 * 86400 - 600), "limit": 200}

    r.log.clear()
    _get(t, r, monkeypatch, False, **params)
    full_members = sum(c[2] if isinstance(c[2], int) else c[2][2]
                       for c in r.log if c[0] in ("zrevrangebyscore", "zrangebyscore"))
    r.log.clear()
    fast = _get(t, r, monkeypatch, True, **params)
    assert fast["summary"]["method"] == "counts"
    pages = [c[2] for c in r.log if c[0] == "zrevrangebyscore"]
    edges = [c[2] for c in r.log if c[0] == "zrangebyscore"]
    fast_members = sum(p[2] for p in pages) + sum(edges)
    assert full_members == 10000
    assert all(p[1] == audit_log._ROW_PAGE for p in pages)        # never the window
    assert len(pages) == 1                                         # 250 rows fit one page
    assert fast_members < 800, fast_members                        # page + ~1h edges
    sizes = _exec_sizes(r)                                         # HGETALL + ZCOUNT per hour
    assert len(sizes) == 2 and sum(sizes) // 2 in range(160, 170), sizes
    assert all(k <= audit_log._BATCH for k in sizes)


# ------------------------------------------ counts that do not add up: fall back

@pytest.mark.parametrize("break_it", ["crash_lost_one", "counting_started_late",
                                      "sent_twice", "hgetall_fails", "lost_and_doubled"])
def test_untrustworthy_counts_fall_back_to_the_full_read(app, monkeypatch, break_it):
    rnd = random.Random(11)
    t = _tenant(app)
    r = FakeUpstash()
    if break_it == "crash_lost_one":
        _seed(r, t.id, 3000, 7, rnd, skip={1500})
    elif break_it == "counting_started_late":
        stamps = _seed(r, t.id, 3000, 7, rnd, count=False)
        cut = stamps[1000]
        for member, ts in r.z[f"audit:{t.id}"].items():
            if ts >= cut:
                audit_log.hour_counts.add(t.id, ts, json.loads(member))
    else:
        _seed(r, t.id, 3000, 7, rnd)
    with patch.object(audit_log, "_get_redis", return_value=r):
        audit_log.hour_counts.flush()
    if break_it == "sent_twice":
        for h in r.h.values():
            h["entries"] = str(int(h["entries"]) * 2)
    if break_it == "lost_and_doubled":
        # One hour one short, another one over: the window total still adds up,
        # which is why each hour is checked on its own.
        a, b = sorted(k for k, h in r.h.items() if int(h["entries"]) > 1)[10:12]
        r.h[a]["entries"] = str(int(r.h[a]["entries"]) - 1)
        r.h[b]["entries"] = str(int(r.h[b]["entries"]) + 1)
    if break_it == "hgetall_fails":
        r.fail.add("hgetall")
    params = {"since": _iso(NOW - 7 * 86400 - 100)}
    fast = _get(t, r, monkeypatch, True, **params)
    r.fail.clear()
    full = _get(t, r, monkeypatch, False, **params)
    assert fast["summary"]["method"] == "scan"
    assert _without_method(fast) == _without_method(full)


@pytest.mark.parametrize("params", [
    {"q": "x"}, {"status": "block"}, {"agent_key": "a1"}, {"tool_name": "email"},
    {"team": "eng"}, {"source": "coding-agent"}, {},            # {} = no since
])
def test_views_counts_cannot_answer_use_the_full_read(app, monkeypatch, params):
    rnd = random.Random(5)
    t = _tenant(app)
    r = FakeRedisPy()
    _seed(r, t.id, 500, 3, rnd)
    with patch.object(audit_log, "_get_redis", return_value=r):
        audit_log.hour_counts.flush()
    if params != {}:
        params = {"since": _iso(NOW - 3 * 86400), **params}
    fast = _get(t, r, monkeypatch, True, **params)
    full = _get(t, r, monkeypatch, False, **params)
    assert fast["summary"]["method"] == "scan"
    assert fast == full


def test_clickhouse_reads_never_take_the_counted_view(app, monkeypatch):
    from api import routes_tenant_self as rts
    monkeypatch.setenv("SHIELD_TELEMETRY_COUNTERS", "on")
    with patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=True):
        assert rts._counted_view_ok("2026-01-01", None, None, None, None, None) is False
    with patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        assert rts._counted_view_ok("2026-01-01", None, None, None, None, None) is True
    monkeypatch.setenv("SHIELD_TELEMETRY_COUNTERS", "off")
    with patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        assert rts._counted_view_ok("2026-01-01", None, None, None, None, None) is False


def test_a_short_window_has_no_settled_hour_and_reads_everything(app, monkeypatch):
    t = _tenant(app)
    r = FakeRedisPy()
    _seed(r, t.id, 50, 0.02, random.Random(3))
    with patch.object(audit_log, "_get_redis", return_value=r):
        audit_log.hour_counts.flush()
    body = _get(t, r, monkeypatch, True, since=_iso(NOW - 1800))
    assert body["summary"]["method"] == "scan"


def test_a_30_day_read_batches_its_hashes(app, monkeypatch):
    t = _tenant(app)
    r = FakeUpstash()
    _seed(r, t.id, 2000, 31, random.Random(4))
    with patch.object(audit_log, "_get_redis", return_value=r):
        audit_log.hour_counts.flush()
    r.log.clear()
    body = _get(t, r, monkeypatch, True, since=_iso(NOW - 30 * 86400 - 99))
    assert body["summary"]["method"] == "counts"
    sizes = _exec_sizes(r)
    assert len(sizes) == 6 and all(k <= audit_log._BATCH for k in sizes), sizes


# ------------------------------------------------------- repair from a full read

def _wait_for_repair():
    """The repair runs on the read pool after the response; wait for it."""
    from storage.audit_log import _get_read_pool
    _get_read_pool().submit(lambda: None).result(timeout=10)
    time.sleep(0.05)
    _get_read_pool().submit(lambda: None).result(timeout=10)


@pytest.fixture
def _no_repair_cooldown(monkeypatch):
    from api import routes_tenant_self as rts
    monkeypatch.setattr(rts, "_count_repaired_at", {})


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("how", ["crash_lost_one", "counting_started_late", "never_counted",
                                 "sent_twice"])
def test_a_full_read_repairs_the_counts_for_the_next_load(app, monkeypatch, shape, how,
                                                          _no_repair_cooldown):
    rnd = random.Random(21)
    t = _tenant(app)
    r = shape()
    if how == "crash_lost_one":
        _seed(r, t.id, 3000, 8, rnd, skip={1200})
    elif how == "counting_started_late":
        stamps = _seed(r, t.id, 3000, 8, rnd, count=False)
        for member, ts in r.z[f"audit:{t.id}"].items():
            if ts >= stamps[1500]:
                audit_log.hour_counts.add(t.id, ts, json.loads(member))
    elif how == "never_counted":
        _seed(r, t.id, 3000, 8, rnd, count=False)
    else:
        _seed(r, t.id, 3000, 8, rnd)
    with patch.object(audit_log, "_get_redis", return_value=r):
        audit_log.hour_counts.flush()
    if how == "sent_twice":
        for h in r.h.values():
            h["entries"] = str(int(h["entries"]) * 2)
    params = {"since": _iso(NOW - 7 * 86400 - 321)}
    full = _get(t, r, monkeypatch, False, **params)

    first = _get(t, r, monkeypatch, True, **params)
    assert first["summary"]["method"] == "scan"
    assert _without_method(first) == _without_method(full)
    with patch.object(audit_log, "_get_redis", return_value=r):
        _wait_for_repair()
    second = _get(t, r, monkeypatch, True, **params)
    assert second["summary"]["method"] == "counts"
    assert _without_method(second) == _without_method(full)


def test_repair_is_once_per_interval_per_tenant(app, monkeypatch, _no_repair_cooldown):
    t = _tenant(app)
    r = FakeRedisPy()
    _seed(r, t.id, 400, 3, random.Random(8), count=False)
    r.fail.add("hgetall")                       # counts unreadable: every load is a full read
    calls = []
    monkeypatch.setattr(audit_log.AuditLogger, "repair_hours",
                        lambda self, *a: calls.append(a) or 0)
    for _ in range(3):
        _get(t, r, monkeypatch, True, since=_iso(NOW - 3 * 86400))
    with patch.object(audit_log, "_get_redis", return_value=r):
        _wait_for_repair()
    assert len(calls) == 1


def test_repair_never_runs_with_counting_off(app, monkeypatch, _no_repair_cooldown):
    t = _tenant(app)
    r = FakeRedisPy()
    _seed(r, t.id, 300, 3, random.Random(9), count=False)
    _get(t, r, monkeypatch, False, since=_iso(NOW - 3 * 86400))
    with patch.object(audit_log, "_get_redis", return_value=r):
        _wait_for_repair()
    assert not [c for c in r.log if c[0] in ("hincrby", "delete", "EXEC", "hgetall", "zcount")]
    assert r.h == {}


def test_repair_rewrites_only_settled_whole_hours_inside_the_window(monkeypatch):
    # The asserts below are relative to NOW (taken at import); _settled_hours
    # reads the clock. Freeze it at NOW, or an hour boundary passing between
    # import and this test (minutes in a full run) settles one extra hour.
    monkeypatch.setattr(audit_log.time, "time", lambda: NOW)
    r = FakeRedisPy()
    stamps = _seed(r, "t1", 800, 2, random.Random(10), count=False)
    entries = [json.loads(m) for m in r.z["audit:t1"]]
    since = NOW - 86400 - 1000
    with patch.object(audit_log, "_get_redis", return_value=r):
        n = audit_log.AuditLogger().repair_hours("t1", {"since": _iso(since)}, entries)
    hours = sorted(int(k.rsplit(":", 1)[1]) for k in r.h)
    h0, he = audit_log._settled_hours(since, "+inf")
    assert n == (he - h0) // 3600
    assert hours and hours[0] * 3600 >= since and (hours[-1] + 1) * 3600 <= NOW - 300
    in_range = [ts for ts in stamps if h0 <= ts < he]
    assert sum(int(h["entries"]) for h in r.h.values()) == len(in_range)
