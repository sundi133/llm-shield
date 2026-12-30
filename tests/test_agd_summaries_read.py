"""Request summaries: the reader and the worker's summaries cycle
(docs/specs/agd-separate-redis.md 10.4, phase 2 task 9; tests 16 and 17 of 10.8).

Pins: read_since() binds the tenant, uses the (inserted, event_id) tuple cursor,
the lag and the retention filter; paging across rows that share one `inserted`
value returns every row exactly once; the cap holds; a ClickHouse error leaves
the cursor where it was. The worker drains the Redis stream first (entries from
before a switch), then reads ClickHouse; idle tenants cause no query, but rows
held back by the lag are never stranded. Both stores give the same records.
Nothing is read until a consumer is registered.

The SQL itself ran against a real ClickHouse engine when this was written (chdb
4.6: paging across one insert block, tenant isolation, lag); CI uses the fake
below, which applies the same cursor rules.
"""
import re
import time
import uuid
from urllib.parse import parse_qs, urlparse

import fakeredis
import httpx
import pytest

from core.agent_detection import summaries, worker
from storage import clickhouse_sink as sink
from tests.test_agd_tagless_proof import _rec
from tests.test_clickhouse_sink import _ENV

FLAG = "SHIELD_AGD_SUMMARIES_STORE"
T1, T2 = "acme", "other"


class ReadCH:
    """A ClickHouse HTTP endpoint holding agd_requests rows. Answers the
    reader's SELECT with the same cursor rules as READ_SQL."""

    def __init__(self):
        self.rows = []              # dicts with tenant_id, ins (ms), id, and the row columns
        self.queries = []           # (sql, params)
        self.fail = False

    def add(self, tenant, rec, ins, proof="", site_key="sk"):
        r = summaries.row(tenant, site_key, summaries.clean(rec, time.time(), "salt"), 1_767_052_800.5, proof)
        r.update({"ins": ins, "id": str(uuid.uuid4()), "recv": 1_767_052_800_500, "ts": rec["ts"]})
        self.rows.append(r)
        return r

    def __call__(self, request: httpx.Request) -> httpx.Response:
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        sql = request.content.decode()
        if (qs.get("query") or "").startswith("INSERT"):
            return httpx.Response(200)
        self.queries.append((sql, qs))
        if self.fail:
            return httpx.Response(503, text="down")
        p = {k[len("param_"):]: v for k, v in qs.items() if k.startswith("param_")}
        c = (int(p["c_ms"]), p["c_id"])
        newest = int(time.time() * 1000) - int(p["lag"]) * 1000
        oldest = int(time.time() * 1000) - int(p["retain"]) * 1000
        hit = sorted((r for r in self.rows if r["tenant_id"] == p["tenant_id"] and r["ins"] >= c[0]
                      and (r["ins"], r["id"]) > c and oldest <= r["ins"] <= newest),
                     key=lambda r: (r["ins"], r["id"]))[:int(p["max"])]
        import json
        return httpx.Response(200, text="".join(json.dumps(r) + "\n" for r in hit))


@pytest.fixture
def ch(monkeypatch, tmp_path):
    for k in _ENV:
        monkeypatch.delenv(k, raising=False)
    fake = ReadCH()
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_READ_LAG_S", "0")
    monkeypatch.setattr(sink, "FIRST_HEARTBEAT_S", float("inf"))
    sink.reset_for_tests(httpx.MockTransport(fake))
    summaries._reset_memory_for_tests()
    worker._reset_memory_for_tests()
    yield fake
    sink.reset_for_tests()
    worker._reset_memory_for_tests()


def _now_ms():
    return int(time.time() * 1000)


# ── test 16: the reader ──────────────────────────────────────────────────

def test_the_sql_binds_tenant_tuple_cursor_lag_and_retention(ch, monkeypatch):
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_READ_LAG_S", "7")
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_READ_MAX", "1234")
    summaries.read_since(T1, None, source="clickhouse")
    ((sql, qs),) = ch.queries
    assert "WHERE tenant_id = {tenant_id:String}" in sql
    assert "(inserted, event_id) > (fromUnixTimestamp64Milli({c_ms:Int64}, 'UTC'), toUUID({c_id:String}))" in sql
    assert "inserted <= now64(3) - toIntervalSecond({lag:UInt32})" in sql
    assert "inserted >= now64(3) - toIntervalSecond({retain:UInt32})" in sql
    assert "ORDER BY inserted, event_id" in sql and "LIMIT {max:UInt32}" in sql
    assert qs["param_tenant_id"] == T1 and qs["param_lag"] == "7" and qs["param_max"] == "1234"
    assert qs["param_retain"] == str(summaries.retain_s()) and qs["param_c_id"] == summaries.ZERO_ID
    assert abs(int(qs["param_c_ms"]) - (_now_ms() - summaries.retain_s() * 1000)) < 5_000
    assert T1 not in sql                                   # values travel as parameters, never SQL text


def test_paging_across_one_inserted_value_returns_every_row_once(ch):
    ins = _now_ms() - 60_000
    added = [ch.add(T1, _rec(p=f"/p{i}"), ins) for i in range(7)] + [ch.add(T2, _rec(p="/x"), ins)]
    seen, cur = [], None
    for _ in range(10):
        recs, cur2 = summaries.read_since(T1, cur, source="clickhouse", limit=3)
        if not recs:
            assert cur2 == cur
            break
        seen += recs
        cur = cur2
    assert sorted(r["p"] for r in seen) == sorted(a["p"] for a in added if a["tenant_id"] == T1)
    assert len(seen) == 7 and cur.startswith(f"{ins}|")


def test_the_cap_holds_and_the_rest_waits(ch):
    for i in range(5):
        ch.add(T1, _rec(p=f"/p{i}"), _now_ms() - 60_000 + i)
    recs, cur = summaries.read_since(T1, None, source="clickhouse", limit=2)
    assert [r["p"] for r in recs] == ["/p0", "/p1"]
    recs, _ = summaries.read_since(T1, cur, source="clickhouse", limit=10)
    assert [r["p"] for r in recs] == ["/p2", "/p3", "/p4"]


def test_a_malformed_cursor_starts_at_the_retention_window(ch):
    for bad in ("nope", "123|not-a-uuid", "|", "12a|" + summaries.ZERO_ID):
        summaries.read_since(T1, bad, source="clickhouse")
        assert ch.queries[-1][1]["param_c_id"] == summaries.ZERO_ID


def test_both_stores_give_the_same_records(ch, monkeypatch):
    r = fakeredis.FakeRedis()
    rec = _rec(p="/api/login", st=401, lab=["sqli"], dk="acme_pk_x", ch={"ua": "x", "pf": "macOS", "mo": "?0"})
    monkeypatch.delenv(FLAG, raising=False)
    summaries.append(T1, "sk", [summaries.clean(rec, time.time(), "salt")], 0, now=1_767_052_800.5, r=r)
    (from_stream,), _ = summaries.read_since(T1, None, source="redis", r=r)
    ch.add(T1, rec, _now_ms() - 60_000)
    (from_ch,), _ = summaries.read_since(T1, None, source="clickhouse")
    assert from_stream == from_ch
    assert set(from_ch) == set(summaries.RECORD_KEYS)
    assert from_ch["dk_present"] == 1 and "dk" not in from_stream and "_ip" not in from_stream


def test_the_stream_reader_pages_whole_batches(ch):
    r = fakeredis.FakeRedis()
    now = time.time()
    for b in range(5):
        summaries.append(T1, "sk", [summaries.clean(_rec(p=f"/b{b}/{i}"), now, "s") for i in range(3)], 0, r=r)
    recs, cur = summaries.read_since(T1, None, source="redis", r=r, limit=4)
    assert len(recs) == 6                                  # two whole batches, never split
    recs2, cur2 = summaries.read_since(T1, cur, source="redis", r=r, limit=100)
    assert len(recs2) == 9 and summaries.read_since(T1, cur2, source="redis", r=r) == ([], cur2)


def test_clickhouse_unavailable_raises_and_keeps_the_cursor(ch, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    ch.fail = True
    with pytest.raises(sink.TelemetryStoreUnavailable):
        summaries.read_since(T1, None, source="clickhouse")
    r = fakeredis.FakeRedis()
    r.set(f"agd:{T1}:cursor:requests_ch", f"5|{summaries.ZERO_ID}")
    got = []
    worker.register_summary_consumer(lambda t, recs: got.extend(recs))
    out = worker.process_summaries(T1, r=r)
    assert out["error"] == "clickhouse_unavailable" and got == []
    assert r.get(f"agd:{T1}:cursor:requests_ch").decode() == f"5|{summaries.ZERO_ID}"


# ── test 17: the worker cycle and the mode switch ────────────────────────

def test_mode_switch_reads_the_stream_once_then_clickhouse(ch, monkeypatch):
    r = fakeredis.FakeRedis()
    now = time.time()
    monkeypatch.delenv(FLAG, raising=False)                # before the switch: Redis stream
    summaries.append(T1, "sk", [summaries.clean(_rec(p="/old1"), now, "s"),
                                summaries.clean(_rec(p="/old2"), now, "s")], 0, r=r)
    monkeypatch.setenv(FLAG, "clickhouse")                 # after: ClickHouse rows
    ch.add(T1, _rec(p="/new1"), _now_ms() - 60_000)
    ch.add(T1, _rec(p="/new2"), _now_ms() - 59_000)
    got = []
    worker.register_summary_consumer(lambda t, recs: got.append((t, [x["p"] for x in recs])))
    out = worker.process_summaries(T1, r=r)
    assert got == [(T1, ["/old1", "/old2"]), (T1, ["/new1", "/new2"])]
    assert out["stream"] == 2 and out["clickhouse"] == 2
    got.clear()
    worker.process_summaries(T1, r=r)
    assert got == []                                       # each record handed on once
    assert r.get(f"agd:{T1}:cursor:requests").decode() == r.xrange(summaries.key(T1))[-1][0].decode()


def test_redis_mode_reads_only_the_stream(ch, monkeypatch):
    monkeypatch.delenv(FLAG, raising=False)
    r = fakeredis.FakeRedis()
    summaries.append(T1, "sk", [summaries.clean(_rec(), time.time(), "s")], 0, r=r)
    got = []
    worker.register_summary_consumer(lambda t, recs: got.extend(recs))
    out = worker.process_summaries(T1, r=r)
    assert out["stream"] == 1 and out["clickhouse"] == 0 and ch.queries == []


def test_idle_tenants_cause_no_query_but_lagged_rows_are_not_stranded(ch, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_READ_LAG_S", "10")
    r = fakeredis.FakeRedis()
    day = f"agd:{T1}:stats:{time.strftime('%Y%m%d', time.gmtime(time.time()))}"
    worker.register_summary_consumer(lambda t, recs: None)
    clock = [time.time()]
    monkeypatch.setattr(worker.time, "time", lambda: clock[0])
    r.hincrby(day, "req_in", 3)
    worker.process_summaries(T1, now=clock[0], r=r)        # counter moved: read
    clock[0] += 30
    worker.process_summaries(T1, now=clock[0], r=r)        # unchanged, but the first read began
    n = len(ch.queries)                                    # inside the lag: read again, then settle
    assert n == 2
    clock[0] += 30
    out = worker.process_summaries(T1, now=clock[0], r=r)
    assert out["idle"] == 1 and len(ch.queries) == n        # idle: no ClickHouse query
    r.hincrby(day, "req_in", 1)                            # new traffic: read again
    clock[0] += 30
    worker.process_summaries(T1, now=clock[0], r=r)
    assert len(ch.queries) == n + 1


def test_a_capped_read_never_settles(ch, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_READ_MAX", "100")
    r = fakeredis.FakeRedis()
    for i in range(250):
        ch.add(T1, _rec(p=f"/p{i}"), _now_ms() - 60_000 + i)
    got = []
    worker.register_summary_consumer(lambda t, recs: got.extend(recs))
    clock = [time.time()]
    monkeypatch.setattr(worker.time, "time", lambda: clock[0])
    for _ in range(4):
        clock[0] += 60
        worker.process_summaries(T1, now=clock[0], r=r)
    assert len(got) == 250 and len({x["p"] for x in got}) == 250


def test_a_consumer_error_keeps_the_cursor(ch, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    r = fakeredis.FakeRedis()
    ch.add(T1, _rec(p="/a"), _now_ms() - 60_000)

    def boom(t, recs):
        raise RuntimeError("scorer failed")

    worker.register_summary_consumer(boom)
    with pytest.raises(RuntimeError):
        worker.process_summaries(T1, r=r)
    assert r.get(f"agd:{T1}:cursor:requests_ch") is None


def test_the_worker_reads_nothing_without_a_consumer(ch, monkeypatch):
    """Until the tagless scorer registers, the cycle never queries ClickHouse."""
    monkeypatch.setenv(FLAG, "clickhouse")
    ch.add(T1, _rec(), _now_ms() - 60_000)
    monkeypatch.setattr(worker, "_summaries_on", lambda t: True)
    monkeypatch.setattr(worker, "_tagless_on", lambda t: True)
    store = worker.RedisStore(fakeredis.FakeRedis())
    out = worker.process_tenant(store, T1)
    assert "summaries" not in out and ch.queries == []
    worker.register_summary_consumer(lambda t, recs: None)
    out = worker.process_tenant(store, T1)
    assert out["summaries"]["clickhouse"] == 1


def test_only_tenants_with_a_summaries_key_are_read(ch, monkeypatch):
    monkeypatch.setenv(FLAG, "clickhouse")
    monkeypatch.setattr(worker.sitekeys, "list_for", lambda t: [{"summaries": False}])
    worker.register_summary_consumer(lambda t, recs: None)
    out = worker.process_tenant(worker.RedisStore(fakeredis.FakeRedis()), T1)
    assert "summaries" not in out and ch.queries == []


def test_cursor_keys_are_hot(ch):
    from core.agent_detection import hot_store
    for k in (f"agd:{T1}:cursor:requests", f"agd:{T1}:cursor:requests_ch"):
        assert hot_store.key_class(k) == "hot", k
    assert re.search(r"cursor:requests_ch", worker.__doc__)
