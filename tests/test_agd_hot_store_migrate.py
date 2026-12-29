"""The AGD store migration tool, task 4 (docs/specs/agd-separate-redis.md 4.4, 5.2 to 5.4; test 9).

Pins: `plan` and a copy without --apply write nothing; `copy --apply` brings
every listed hot family across with its value and TTL (streams, trap codes,
the cursor and the lock stay behind); `--reverse` copies back; purge-shared
refuses unless split and the AGD store answers, then deletes only hot keys
(config keys and `kya:*` untouched); all of it on redis-py and on the real
Upstash client (no DUMP/RESTORE there).
"""
from __future__ import annotations

import base64
import json

import fakeredis
import httpx
import pytest
import redis
import upstash_redis.http as upstash_http

from core.agent_detection import hot_store, hot_store_migrate as mig, sitekeys
from storage import tenant_store as ts

ACME = "acme"
SHS = "0123456789abcdef01234567"
FID = "f1"
NOW = 1_767_000_000.0
DAY = "20251229"                                    # NOW as yyyymmdd (UTC)
_RealHttpxClient = httpx.Client
_REAL_BUILD = hot_store._build


class _Down:
    def __getattr__(self, name):
        def fail(*a, **k):
            raise redis.exceptions.ConnectionError("down")
        return fail


@pytest.fixture
def stores(monkeypatch):
    for k in ("SHIELD_AGD_UPSTASH_REDIS_REST_URL", "SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN", "SHIELD_AGD_REDIS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    main, agd = fakeredis.FakeRedis(decode_responses=True), fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(ts, "_get_redis", lambda: main)
    monkeypatch.setattr(hot_store, "_build", lambda: agd)
    monkeypatch.setattr(hot_store, "_refresh_marker", lambda c: None)   # keep the stores to the test's keys
    monkeypatch.setattr(hot_store, "_check_marker", lambda: None)
    hot_store._reset_for_tests()
    sitekeys._reset_memory_for_tests()
    yield monkeypatch, main, agd
    hot_store._reset_for_tests()


def _seed(r):
    p = f"agd:{ACME}:"
    r.set(p + f"sess:{SHS}", json.dumps({"band": "clear_agent"}), ex=86_400)
    r.zadd(p + "sessions", {SHS: NOW})
    r.set(p + f"ntf:{SHS}", '{"r":3}', ex=86_400)
    r.set(p + f"fleet:{FID}", json.dumps({"id": FID}), ex=86_400)
    r.zadd(p + "fleets", {FID: NOW})
    r.hset(p + f"stats:{DAY}", mapping={"beacons": "12", "clear_agent": "1"})
    r.expire(p + f"stats:{DAY}", 35 * 86_400)
    r.hset(p + "ind", mapping={"i1": json.dumps({"type": "shs"})})
    r.zadd(p + "indicators", {"i1": NOW + 3600})
    r.zadd(p + "revoked", {"i0": NOW + 600})
    r.set(p + f"proofip:{SHS}", json.dumps({"ips": ["8.8.8.8/32"]}), ex=900)
    r.zadd(p + "proofips", {SHS: NOW + 900})
    r.zadd(p + "humannets", {"net1": NOW})
    r.expire(p + "humannets", 86_400)
    r.set(p + "fleet_sigs", "{}")
    r.rpush(p + "notify_queue", '{"a":1}', '{"b":2}')
    r.set(p + "notify_count", "2", ex=120)
    # stay behind: streams, trap codes, cursor, lock
    r.xadd(p + "beacons", {"b": "{}"})
    r.xadd(p + "requests", {"b": "{}"})
    r.set(p + "trapcode:abcdef0123", SHS, ex=86_400)
    r.set(p + "cursor:beacons", "1-0")
    r.set(p + "worker_lock", "w", ex=120)
    # config and other products: never touched
    sitekeys.create(ACME, origins=["https://shop.acme.test"])
    r.set(p + "enforcement", "{}")
    r.set("kya:policy:acme", "{}")


COPIED = [f"agd:{ACME}:{k}" for k in (f"sess:{SHS}", "sessions", f"ntf:{SHS}", f"fleet:{FID}", "fleets",
                                       f"stats:{DAY}", "ind", "indicators", "revoked", f"proofip:{SHS}",
                                       "proofips", "humannets", "fleet_sigs", "notify_queue", "notify_count")]
STAY = [f"agd:{ACME}:{k}" for k in ("beacons", "requests", "trapcode:abcdef0123", "cursor:beacons", "worker_lock")]


def _snapshot(r) -> dict:
    out = {}
    for k in sorted(r.keys("*")):
        t = r.type(k)
        out[k] = (t, r.dump(k))
    return out


def _quiet(*a, **k):
    pass


def test_plan_writes_nothing(stores):
    _, main, agd = stores
    _seed(main)
    before = _snapshot(main)
    rep = mig.run("plan", now=NOW, out=_quiet)
    assert rep["tenants"][ACME]["keys"] == len(COPIED)
    assert _snapshot(main) == before and agd.keys("*") == []


def test_copy_without_apply_writes_nothing(stores):
    _, main, agd = stores
    _seed(main)
    mig.run("copy", now=NOW, out=_quiet)
    assert agd.keys("*") == []


def test_copy_brings_values_and_ttls_and_leaves_streams_codes_cursor_and_lock(stores):
    _, main, agd = stores
    _seed(main)
    rep = mig.run("copy", apply=True, now=NOW, out=_quiet)
    assert rep["tenants"][ACME]["copied"] == len(COPIED)
    for k in COPIED:
        assert agd.type(k) == main.type(k), k
        assert agd.dump(k) == main.dump(k), k                             # same value, same encoding
        mt, at = main.pttl(k), agd.pttl(k)
        assert (mt < 0 and at < 0) or abs(mt - at) < 2_000, (k, mt, at)
    for k in STAY:
        assert agd.exists(k) == 0, k
    assert not any(k.startswith(("agd:sitekey:", "kya:")) for k in agd.keys("*"))
    assert "agd:acme:enforcement" not in agd.keys("*") and "agd:tag_tenants" not in agd.keys("*")


def test_copy_replaces_what_the_agd_store_had(stores):
    _, main, agd = stores
    _seed(main)
    agd.zadd("agd:acme:sessions", {"stale": 1.0})
    mig.run("copy", apply=True, now=NOW, out=_quiet)
    assert agd.zrange("agd:acme:sessions", 0, -1) == [SHS]


def test_reverse_copies_back(stores):
    _, main, agd = stores
    _seed(agd)
    for k in COPIED:
        main.delete(k)
    mig.run("copy", reverse=True, apply=True, now=NOW, out=_quiet)
    for k in COPIED:
        assert main.dump(k) == agd.dump(k), k


def test_purge_removes_only_hot_keys(stores):
    _, main, agd = stores
    _seed(main)
    mig.run("copy", apply=True, now=NOW, out=_quiet)
    dry = mig.run("purge-shared", now=NOW, out=_quiet)
    assert dry["tenants"][ACME]["removed"] == 0 and main.exists(*COPIED) == len(COPIED)
    rep = mig.run("purge-shared", apply=True, now=NOW, out=_quiet)
    left = set(main.keys("*"))
    assert not left & set(COPIED)
    for k in ("agd:acme:beacons", "agd:acme:requests", "agd:acme:cursor:beacons", "agd:acme:worker_lock"):
        assert k not in left, k
    assert "agd:acme:trapcode:abcdef0123" in left                         # no index: expires on its own
    assert {"agd:acme:enforcement", "agd:tag_tenants", "kya:policy:acme", "agd:acme:sitekeys"} <= left
    assert any(k.startswith("agd:sitekey:") for k in left)
    assert rep["tenants"][ACME]["removed"] == len(COPIED) + 4
    assert agd.exists(*COPIED) == len(COPIED)                             # the AGD store keeps its copy


def test_purge_refuses_when_not_split(stores):
    mp, main, _ = stores
    _seed(main)
    mp.delenv("SHIELD_AGD_REDIS_URL")
    with pytest.raises(SystemExit):
        mig.run("purge-shared", apply=True, now=NOW, out=_quiet)
    assert main.exists(*COPIED) == len(COPIED)


def test_purge_refuses_when_the_agd_store_does_not_answer(stores):
    mp, main, _ = stores
    _seed(main)
    mp.setattr(hot_store, "_build", lambda: _Down())
    hot_store._reset_for_tests()
    with pytest.raises((SystemExit, hot_store.AgdStoreUnavailable)):
        mig.run("purge-shared", apply=True, now=NOW, out=_quiet)
    assert main.exists(*COPIED) == len(COPIED)


def test_every_key_the_tool_touches_is_hot(stores):
    _, main, _ = stores
    _seed(main)
    keys = mig.keys_for(main, ACME, purge=True, now=NOW)
    assert keys and all(hot_store.key_class(k) == "hot" for k in keys)


def test_streams_are_never_copied(stores):
    _, main, agd = stores
    main.xadd("agd:acme:beacons", {"b": "{}"})
    with pytest.raises(ValueError):
        mig.copy_key(main, agd, "agd:acme:beacons")


def test_the_cli(stores, capsys):
    _, main, agd = stores
    _seed(main)
    assert mig.main(["copy", "--tenant", ACME]) == 0
    assert "dry run" in capsys.readouterr().out and agd.keys("*") == []
    with pytest.raises(SystemExit):
        mig.main(["purge-shared", "--reverse"])


# ── the real Upstash client as the AGD store (HTTP routed to a fakeredis server) ──


def _b64(result):
    if isinstance(result, str):
        return "OK" if result == "OK" else base64.b64encode(result.encode()).decode()
    if isinstance(result, list):
        return [_b64(x) for x in result]
    return result


def test_copy_and_purge_with_an_upstash_agd_store(stores):
    mp, main, _ = stores
    _seed(main)
    server = fakeredis.FakeServer()
    backend = fakeredis.FakeRedis(server=server, decode_responses=True, protocol=2)
    backend.response_callbacks.clear()                                  # raw replies, as Upstash's REST API returns

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        batch = request.url.path.rstrip("/").endswith("/pipeline")
        replies = []
        for c in (body if batch else [body]):
            try:
                res = backend.execute_command(*c)
                if isinstance(res, bytes):
                    res = res.decode()
                replies.append({"result": _b64(res) if request.headers.get("Upstash-Encoding") == "base64"
                                else res})
            except redis.ResponseError as e:
                replies.append({"error": str(e)})
        return httpx.Response(200, json=replies if batch else replies[0])

    mp.setattr(upstash_http.httpx, "Client",
               lambda **kw: _RealHttpxClient(transport=httpx.MockTransport(handler), **kw))
    mp.delenv("SHIELD_AGD_REDIS_URL")
    mp.setenv("SHIELD_AGD_UPSTASH_REDIS_REST_URL", "https://agd-test.upstash.io")
    mp.setenv("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN", "agd-test-token")
    mp.setattr(hot_store, "_build", _REAL_BUILD)                        # the real client factory
    hot_store._reset_for_tests()
    assert mig._upstash(hot_store.hot())

    mig.run("copy", apply=True, now=NOW, out=_quiet)
    plain = fakeredis.FakeRedis(server=server, decode_responses=True)    # same server, normal reply parsing
    for k in COPIED:
        assert plain.type(k) == main.type(k), k
    assert plain.hgetall(f"agd:acme:stats:{DAY}") == {"beacons": "12", "clear_agent": "1"}
    assert plain.zrange("agd:acme:sessions", 0, -1, withscores=True) == [(SHS, NOW)]
    assert plain.lrange("agd:acme:notify_queue", 0, -1) == ['{"a":1}', '{"b":2}']
    assert 0 < plain.ttl(f"agd:acme:proofip:{SHS}") <= 900

    mig.run("copy", reverse=True, apply=True, now=NOW, out=_quiet)      # and back, reading from Upstash
    assert main.hgetall(f"agd:acme:stats:{DAY}") == {"beacons": "12", "clear_agent": "1"}
    mig.run("purge-shared", apply=True, now=NOW, out=_quiet)
    assert not set(main.keys("*")) & set(COPIED)

