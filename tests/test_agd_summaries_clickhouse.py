"""Request summaries to ClickHouse: the write path (docs/specs/agd-separate-redis.md
section 10, phase 2 task 8; tests 13 to 15 of 10.8).

Pins: with SHIELD_AGD_SUMMARIES_STORE=clickhouse and ClickHouse configured, each
record of a `/r` batch becomes one agd_requests row with no IP key and no IP
value, decoy key and breadcrumb as flags only, and `proof` set from intake; no
XADD; the batch counts go to the daily stats hash. Redis mode stores exactly
what it stored before. ClickHouse down or slow never changes the 204 and never
costs a proof, and nothing talks to ClickHouse on the request thread. The flag
without ClickHouse stays on redis with one error log.
"""
import json
import logging
import threading
import time

import fakeredis
import httpx
import pytest

from core.agent_detection import decoys, indicators as ind, summaries, traps
from storage import clickhouse_sink as sink
from tests.test_agd_tagless_proof import (A_IP, A_UA, ACME, B_IP, B_UA, _code, _hits, _rec, _send,  # noqa: F401
                                          env, site)
from tests.test_clickhouse_sink import _ENV, FakeCH, wait_for

FLAG = "SHIELD_AGD_SUMMARIES_STORE"


class RecordingCH(FakeCH):
    """FakeCH that also notes which thread made every call."""

    def __init__(self):
        super().__init__()
        self.threads = []

    def __call__(self, request):
        self.threads.append(threading.get_ident())
        return super().__call__(request)


@pytest.fixture
def ch(monkeypatch, tmp_path):
    for k in _ENV:
        monkeypatch.delenv(k, raising=False)
    fake = RecordingCH()
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "50")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_RETRY_MAX", "1")
    monkeypatch.setattr(sink, "_BACKOFF_BASE_S", 0)
    monkeypatch.setattr(sink, "FIRST_HEARTBEAT_S", float("inf"))
    sink.reset_for_tests(httpx.MockTransport(fake))
    yield fake
    fake.block.set()
    sink.reset_for_tests()


@pytest.fixture(autouse=True)
def _fresh_summaries():
    summaries._reset_memory_for_tests()          # trim throttle and the one-time warning
    yield
    summaries._reset_memory_for_tests()


@pytest.fixture
def no_ch(monkeypatch):
    for k in _ENV:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv("SHIELD_CLICKHOUSE_URL", raising=False)
    sink.reset_for_tests()
    summaries._reset_memory_for_tests()
    yield
    sink.reset_for_tests()


def _t6_key(plan, owner="ab" * 12):
    d3 = traps.code(traps.tenant_key(ACME), owner, "D3", traps.day())
    traps.record(ACME, [d3], owner)
    return decoys.session_key(plan, d3)


# ── test 13: write path ──────────────────────────────────────────────────

def test_clickhouse_mode_writes_one_row_per_record_without_ip(ch, site, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    col, key, secret, plan = site
    dk = _t6_key(plan)
    recs = [_rec(ip=B_IP, ua=B_UA, dk=dk, st=401), _rec(p="/api/v1/orders", lab=["sqli", "nope"], rb=3),
            _rec(st=404, bs=1)]
    _send(col, key, secret, recs)
    assert wait_for(lambda: len(ch.rows("agd_requests")) == 3)
    rows = ch.rows("agd_requests")
    for r in rows:
        assert "ip" not in r and "_ip" not in r and "inserted" not in r and "dk" not in r and "bc" not in r
        assert A_IP not in json.dumps(r) and B_IP not in json.dumps(r)
        assert r["tenant_id"] == ACME and r["site_key"] == key and r["cid"] and r["net"]
    t6, plain, shown = rows
    assert t6["proof"] == "t6" and t6["dk_present"] == 1 and t6["st"] == 401 and dk not in json.dumps(t6)
    assert plain["proof"] == "" and plain["dk_present"] == 0 and plain["lab"] == ["sqli"] and plain["rb"] == 3
    assert shown["bs"] == 1 and shown["bc_present"] == 0
    assert plain["p"] == "/api/v1/orders" and plain["m"] == "GET" and plain["rt"] == "api"
    # no XADD: nothing in the summaries stream (memory mode stands in for Redis here)
    assert summaries.memory_entries(ACME) == []
    # proof still lands on the beacon stream as a decoy hit
    (hit,) = _hits()
    assert hit["decoy"]["decoy"] == "T6"


def test_a_breadcrumb_brought_back_is_recorded_as_t7(ch, site, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    col, key, secret, _ = site
    code = _code(secret)
    _send(col, key, secret, [_rec(st=403, bs=1), _rec(p="/api/v1/orders", bc=code)])
    assert wait_for(lambda: len(ch.rows("agd_requests")) == 2)
    shown, back = ch.rows("agd_requests")
    assert back["proof"] == "t7" and back["bc_present"] == 1 and code not in json.dumps(back)
    assert shown["proof"] == ""


def test_row_times_and_fields():
    rec = summaries.clean(_rec(ts=1_767_052_800_123, ch={"ua": '"Chromium";v="131"', "pf": "macOS", "mo": "?0"}),
                          1_767_052_800.5, "salt")
    r = summaries.row(ACME, "shs_sk_x", rec, 1_767_052_801.25, proof="t6")
    assert r["ts"] == pytest.approx(1_767_052_800.123) and r["recv"] == 1_767_052_801.25
    assert (r["ch_ua"], r["ch_pf"], r["ch_mo"]) == ('"Chromium";v="131"', "macOS", "?0")
    assert r["proof"] == "t6" and "inserted" not in r and "event_id" not in r
    assert set(r) == {c for c, k, _ in sink.TABLES["agd_requests"] if k not in ("ddl", "uuid")}
    assert summaries.row(ACME, "k", rec, 1.0, proof="T9")["proof"] == ""
    line = sink._row_json("agd_requests", r, sink._Stats())
    assert json.loads(line)["ts"] == "2025-12-30 00:00:00.123"


def test_clickhouse_mode_counts_the_batch_in_the_daily_stats(ch, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    r = fakeredis.FakeRedis()
    now = time.time()
    recs = [summaries.clean(_rec(), now, "salt"), summaries.clean(_rec(p="/b"), now, "salt")]
    assert summaries.append(ACME, "shs_sk_x", recs, 3, now=now, r=r, skipped=1, proofs={1: "t7"}) is None
    day = f"agd:{ACME}:stats:{time.strftime('%Y%m%d', time.gmtime(now))}"
    assert {k.decode(): int(v) for k, v in r.hgetall(day).items()} == \
        {"req_in": 2, "req_dropped": 3, "req_skipped": 1}
    assert 0 < r.ttl(day) <= summaries.STATS_TTL_S
    assert not r.exists(summaries.key(ACME))                        # no XADD
    assert wait_for(lambda: len(ch.rows("agd_requests")) == 2)
    assert [x["proof"] for x in ch.rows("agd_requests")] == ["", "t7"]


def test_a_counter_failure_never_fails_intake(ch, monkeypatch, caplog):
    monkeypatch.setenv(FLAG, "clickhouse")

    class Broken:
        def pipeline(self):
            raise ConnectionError("redis down")

    now = time.time()
    with caplog.at_level(logging.WARNING):
        assert summaries.append(ACME, "k", [summaries.clean(_rec(), now, "s")], 0, now=now, r=Broken()) is None
    assert "counters not written" in caplog.text
    assert wait_for(lambda: len(ch.rows("agd_requests")) == 1)


def test_redis_mode_is_unchanged(ch, monkeypatch):
    """Default: XADD of exactly the old entry, `proofs` ignored, no ClickHouse row."""
    monkeypatch.delenv(FLAG, raising=False)
    r = fakeredis.FakeRedis()
    now = 1_767_052_800.0
    recs = [summaries.clean(_rec(ts=int(now * 1000)), now, "salt")]
    sid = summaries.append(ACME, "shs_sk_x", recs, 2, now=now, r=r, skipped=1, proofs={0: "t6"})
    ((got_id, fields),) = r.xrange(summaries.key(ACME))
    assert got_id.decode() == sid
    stored = {k: v for k, v in recs[0].items() if k != "_ip"}
    assert fields[b"b"].decode() == json.dumps({"site_key": "shs_sk_x", "recv": now, "recs": [stored],
                                                 "dropped": 2, "skipped": 1}, separators=(",", ":"))
    assert not [k for k in r.keys() if b":stats:" in k]
    sink.enqueue("sink_heartbeat", {"pid": 1})               # a marker: once it lands, the queue is drained
    assert wait_for(lambda: ch.rows("sink_heartbeat"))
    assert ch.rows("agd_requests") == []


@pytest.mark.parametrize("value", ["", "redis", "dual", "yes", "click house"])
def test_other_flag_values_mean_redis(ch, monkeypatch, value):
    monkeypatch.setenv(FLAG, value)
    assert summaries.store() == "redis"


def test_flag_is_case_and_space_tolerant(ch, monkeypatch):
    monkeypatch.setenv(FLAG, " ClickHouse ")
    assert summaries.store() == "clickhouse"


# ── test 14: fail open ───────────────────────────────────────────────────

def test_clickhouse_down_still_answers_204_and_keeps_both_proofs(ch, site, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    ch.fail = True
    col, key, secret, plan = site
    main = threading.get_ident()
    _send(col, key, secret, [_rec(st=403, bs=1)])
    _send(col, key, secret, [_rec(p="/api/v1/orders", bc=_code(secret)),
                             _rec(ip=B_IP, ua=B_UA, dk=_t6_key(plan), st=401)])
    kinds = sorted(h["decoy"]["decoy"] for h in _hits())
    assert kinds == ["T6", "T7"]
    assert ind.proof_ips(ACME, _hits()[0]["shs"])["ips"]
    assert wait_for(lambda: len(ch.threads) >= 1)                    # the writer did try...
    assert main not in ch.threads                                    # ...never on the request thread
    assert summaries.memory_entries(ACME) == []                      # and no fallback XADD


def test_clickhouse_slow_never_slows_the_request(ch, site, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    ch.block.clear()                                                 # every ClickHouse call hangs
    col, key, secret, plan = site
    t0 = time.monotonic()
    for _ in range(3):
        _send(col, key, secret, [_rec(ip=B_IP, ua=B_UA, dk=_t6_key(plan), st=401)])
    assert time.monotonic() - t0 < 3.0
    assert [h["decoy"]["decoy"] for h in _hits()][:1] == ["T6"]
    ch.block.set()


# ── test 15: the flag without ClickHouse ─────────────────────────────────

def test_flag_without_clickhouse_stays_on_redis_with_one_error(no_ch, monkeypatch, caplog):
    monkeypatch.setenv(FLAG, "clickhouse")
    r = fakeredis.FakeRedis()
    now = time.time()
    with caplog.at_level(logging.ERROR, logger="core.agent_detection.summaries"):
        for _ in range(3):
            assert summaries.store() == "redis"
            summaries.append(ACME, "k", [summaries.clean(_rec(), now, "s")], 0, now=now, r=r)
    errors = [x for x in caplog.records if x.levelno >= logging.ERROR and "SHIELD_AGD_SUMMARIES_STORE" in x.getMessage()]
    assert len(errors) == 1 and "stay in Redis" in errors[0].getMessage()
    assert r.xlen(summaries.key(ACME)) == 3


def test_clickhouse_mode_still_trims_the_old_stream(ch, monkeypatch):
    """Spec 10.5: entries left in agd:{t}:requests from before the switch age out
    within retain_s. Trimming used to run only on XADD, which clickhouse mode
    no longer does, so the clickhouse path trims too (once a minute per tenant)."""
    r = fakeredis.FakeRedis()
    calls = []
    real = r.xtrim
    monkeypatch.setattr(r, "xtrim", lambda *a, **kw: calls.append(kw.get("minid")) or real(*a, **kw))
    now = round(time.time(), 3)                                     # append() keeps ms, as recv
    for days in (3, 2):                                               # left from before the switch
        r.xadd(summaries.key(ACME), {"b": "{}"}, id=f"{int((now - days * 86_400) * 1000)}-0")
    monkeypatch.setenv(FLAG, "clickhouse")
    rec = summaries.clean(_rec(), now, "s")
    summaries.append(ACME, "k", [rec], 0, now=now, r=r)
    summaries.append(ACME, "k", [rec], 0, now=now + 1, r=r)          # throttled: no second trim
    assert calls == [f"{int((now - summaries.retain_s()) * 1000)}-0"]
    assert r.xlen(summaries.key(ACME)) == 0
