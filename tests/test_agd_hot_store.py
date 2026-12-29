"""Agent detection's own Redis, task 1 (docs/specs/agd-separate-redis.md).

Pins (spec section 8, tests 1, 4, 5, 8):
- with no AGD store var, hot() and config() are the shared client, as today;
- with one, hot families go to the guarded AGD client and config families
  stay on the shared one;
- both clients work through the guard: the Upstash client is still seen as
  Upstash (XADD arguments, exec() pipelines), redis-py pipelines run with
  execute(); the Upstash client is built with no retry sleep and a timeout;
- a lost connection opens the breaker; while open, calls fail at once without
  touching the client; bad commands (WRONGTYPE, OOM) pass through and leave it
  closed;
- a misconfigured AGD store raises, never falls back to shared or memory;
- the kill switch pauses the feed even when the AGD store is down.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import secrets

import httpx
import pytest
import redis
import upstash_redis.http as upstash_http

from core.agent_detection import hot_store, indicators as ind, sitekeys, stream, traps
from storage import tenant_store as ts

_RealHttpxClient = httpx.Client
AGD_VARS = ("SHIELD_AGD_REDIS_URL", "SHIELD_AGD_UPSTASH_REDIS_REST_URL", "SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN",
            "SHIELD_AGD_REDIS", "SHIELD_AGD_REDIS_TIMEOUT_S", "SHIELD_AGD_REDIS_BREAKER_S")


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for k in AGD_VARS:
        monkeypatch.delenv(k, raising=False)
    hot_store._reset_for_tests()
    ind._reset_memory_for_tests()
    yield monkeypatch
    hot_store._reset_for_tests()
    ind._reset_memory_for_tests()


class _Rec:
    """A redis-py-shaped fake that records the keys it was asked about."""

    def __init__(self, fail=None):
        self.keys: list[str] = []
        self.calls = 0
        self.fail = fail
        self.kv: dict = {}

    def _hit(self, k):
        self.calls += 1
        if self.fail:
            raise self.fail
        self.keys.append(k)

    def get(self, k):
        self._hit(k)
        return self.kv.get(k)

    def set(self, k, v, nx=False, ex=None, **kw):
        self._hit(k)
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True

    def smembers(self, k):
        self._hit(k)
        return set()


# ── test 1: shared mode is today's behavior ──────────────────────────────


def test_no_var_means_one_shared_client(clean):
    shared = object()
    clean.setattr(ts, "_get_redis", lambda: shared)
    assert not hot_store.split()
    assert hot_store.hot() is shared and hot_store.config() is shared
    assert hot_store.mode() == {"mode": "shared", "backend": "shared", "breaker_open": False}


def test_memory_mode_stays_memory(clean):
    clean.setattr(ts, "_get_redis", lambda: None)
    assert hot_store.hot() is None and hot_store.config() is None


def test_shared_override_wins_over_the_store_vars(clean):
    shared = object()
    clean.setattr(ts, "_get_redis", lambda: shared)
    clean.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    clean.setenv("SHIELD_AGD_REDIS", "shared")
    assert not hot_store.split() and hot_store.hot() is shared


# ── routing: hot vs config ───────────────────────────────────────────────


def test_hot_families_go_to_the_agd_store_and_config_stays(clean):
    main, agd = _Rec(), _Rec()
    clean.setattr(ts, "_get_redis", lambda: main)
    clean.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    clean.setattr(hot_store, "_build", lambda: agd)
    traps.record("acme", ["abcdef0123"], "s" * 24)                        # hot
    sitekeys.tag_tenants()                                                # config
    ind.get_json("acme", "fleet_sigs", {})                                # hot by name
    ind.get_json("acme", "enforcement", {})                               # config by name
    marker = {hot_store.STORE_ID_KEY, hot_store.MARKER_KEY}                # task 3: the split-mode marker
    assert [k for k in agd.keys if k not in marker] == ["agd:acme:trapcode:abcdef0123", "agd:acme:fleet_sigs"]
    assert [k for k in main.keys if k not in marker] == ["agd:tag_tenants", "agd:acme:enforcement"]


def test_an_unclassified_json_name_is_refused():
    with pytest.raises(KeyError):
        hot_store.json_class("something_new")


# ── test 5: the breaker ──────────────────────────────────────────────────


def _split_with(clean, client):
    clean.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    clean.setattr(hot_store, "_build", lambda: client)
    return hot_store.hot()


def test_a_lost_connection_opens_the_breaker_and_then_nothing_is_called(clean):
    fake = _Rec(fail=redis.exceptions.ConnectionError("refused"))
    r = _split_with(clean, fake)
    with pytest.raises(hot_store.AgdStoreUnavailable):
        r.get("agd:acme:sessions")
    assert fake.calls == 1 and hot_store.mode()["breaker_open"]
    with pytest.raises(hot_store.AgdStoreUnavailable):
        r.get("agd:acme:sessions")
    with pytest.raises(hot_store.AgdStoreUnavailable):
        hot_store.hot()
    assert fake.calls == 1                                                # no network wait while open


def test_after_the_breaker_time_one_call_goes_through(clean):
    fake = _Rec(fail=TimeoutError("slow"))
    r = _split_with(clean, fake)
    with pytest.raises(hot_store.AgdStoreUnavailable):
        r.get("k")
    hot_store._breaker.open_until = 0.0                                   # the breaker time passed
    fake.fail = None
    assert r.get("k") is None and fake.calls == 2


@pytest.mark.parametrize("err", [redis.exceptions.ResponseError("WRONGTYPE Operation against a key"),
                                 redis.exceptions.ResponseError("OOM command not allowed")])
def test_bad_commands_pass_through_and_keep_the_breaker_closed(clean, err):
    fake = _Rec(fail=err)
    r = _split_with(clean, fake)
    with pytest.raises(redis.exceptions.ResponseError):
        r.get("k")
    assert not hot_store.mode()["breaker_open"]


def test_an_unreachable_redis_fails_fast_through_the_real_client(clean):
    clean.setenv("SHIELD_AGD_REDIS_URL", "redis://127.0.0.1:1/0")         # nothing listens on port 1
    clean.setenv("SHIELD_AGD_REDIS_TIMEOUT_S", "0.5")
    r = hot_store.hot()
    assert type(hot_store.unwrap(r)).__module__.startswith("redis")
    with pytest.raises(hot_store.AgdStoreUnavailable):
        r.set("agd:acme:worker_lock", "x", nx=True, ex=120)
    pipe = None
    with pytest.raises(hot_store.AgdStoreUnavailable):                    # open: even pipeline() refuses
        pipe = r.pipeline()
    assert pipe is None


def test_a_redis_py_pipeline_runs_with_execute_and_trips_the_breaker(clean):
    clean.setenv("SHIELD_AGD_REDIS_URL", "redis://127.0.0.1:1/0")
    clean.setenv("SHIELD_AGD_REDIS_TIMEOUT_S", "0.5")
    clean.setattr(hot_store, "_refresh_marker", lambda c: None)          # its write would trip the breaker first
    pipe = hot_store.hot().pipeline()
    assert not callable(getattr(type(pipe), "exec", None))                # run_pipeline picks execute()
    pipe.get("a")
    with pytest.raises(hot_store.AgdStoreUnavailable):
        ts.run_pipeline(pipe)
    assert hot_store.mode()["breaker_open"]


# ── test 4: the Upstash client through the guard (HTTP mocked) ───────────


def _upstash(clean, answer):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        batch = request.url.path.rstrip("/").endswith("/pipeline")
        replies = answer(body if batch else [body])
        if request.headers.get("Upstash-Encoding") == "base64":         # as Upstash answers the client
            replies = [r if "error" in r or not isinstance(r.get("result"), str) or r["result"] == "OK"
                       else {"result": base64.b64encode(r["result"].encode()).decode()} for r in replies]
        return httpx.Response(200, json=replies if batch else replies[0])
    clean.setattr(upstash_http.httpx, "Client",
                  lambda **kw: _RealHttpxClient(transport=httpx.MockTransport(handler), **kw))
    clean.setenv("SHIELD_AGD_UPSTASH_REDIS_REST_URL", "https://agd-test.upstash.io")
    clean.setenv("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN", "agd-test-token")
    return hot_store.hot()


def test_the_guarded_upstash_client_is_still_upstash(clean):
    seen: list[list[str]] = []

    def answer(cmds):
        seen.extend(cmds)
        return [{"result": "1700000000000-0" if c[0].upper() == "XADD" else None} for c in cmds]

    r = _upstash(clean, answer)
    raw = hot_store.unwrap(r)
    assert stream._is_upstash(r)
    assert raw._http._retries == 0                                        # no 3 s sleep-and-retry
    assert raw._http._client.timeout.read == hot_store.DEFAULT_TIMEOUT_S
    assert raw._http._client.timeout.connect == 1.0
    stream.append("acme", {"kind": "t"}, r=r)
    xadd = next(c for c in seen if c[0].upper() == "XADD")
    assert xadd[1] == "agd:acme:beacons" and "MAXLEN" in [x.upper() for x in xadd]
    pipe = r.pipeline()
    assert callable(getattr(type(pipe), "exec", None))                    # run_pipeline picks exec()
    pipe.get("a")
    pipe.get("b")
    assert ts.run_pipeline(pipe) == [None, None]


def test_an_upstash_transport_error_opens_the_breaker(clean):
    def answer(cmds):
        raise httpx.ConnectError("refused")

    r = _upstash(clean, answer)
    with pytest.raises(hot_store.AgdStoreUnavailable):
        r.get("k")
    assert hot_store.mode()["breaker_open"]


# ── test 8: misconfiguration ─────────────────────────────────────────────


@pytest.mark.parametrize("env", [
    {"SHIELD_AGD_UPSTASH_REDIS_REST_URL": "https://agd.upstash.io"},                     # half a pair
    {"SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN": "tok"},
    {"SHIELD_AGD_UPSTASH_REDIS_REST_URL": "agd.upstash.io", "SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN": "tok"},
    {"SHIELD_AGD_REDIS_URL": "agd.internal:6379"},                                         # no scheme
])
def test_a_misconfigured_store_never_falls_back(clean, env, caplog):
    shared = _Rec()
    clean.setattr(ts, "_get_redis", lambda: shared)
    for k, v in env.items():
        clean.setenv(k, v)
    assert hot_store.split()
    with caplog.at_level(logging.ERROR, logger="shield.agent_detection.hot_store"):
        for _ in range(3):
            with pytest.raises(hot_store.AgdStoreUnavailable):
                hot_store.hot()
    assert len([r for r in caplog.records if "misconfigured" in r.getMessage()]) == 1   # logged once
    assert hot_store.config() is shared and shared.calls == 0
    assert hot_store.mode()["error"] and "tok" not in json.dumps(hot_store.mode())


def test_mode_names_no_host_or_token(clean):
    clean.setenv("SHIELD_AGD_REDIS_URL", "rediss://user:s3cret@agd.internal:6379/0")
    assert "s3cret" not in json.dumps(hot_store.mode()) and "agd.internal" not in json.dumps(hot_store.mode())
    assert hot_store._host("rediss://user:s3cret@agd.internal:6379/0") == "agd.internal:6379"


# ── the kill switch with the AGD store down ──────────────────────────────


def test_the_kill_switch_pauses_the_feed_even_when_the_agd_store_is_down(clean):
    clean.setattr(ts, "_get_redis", lambda: None)                         # config in memory
    clean.setattr(ind, "_rh", lambda: (_ for _ in ()).throw(hot_store.AgdStoreUnavailable("down")))
    with pytest.raises(hot_store.AgdStoreUnavailable):
        ind.clear("acme")
    assert ind.settings("acme")["paused"] is True
    assert ind.feed("acme") == []


# ── live: both real clients through the guard (CI job `redis clients`) ───

LIVE_URL = os.environ.get("SHIELD_TEST_REDIS_URL", "").strip()


@pytest.mark.skipif(not LIVE_URL, reason="set SHIELD_TEST_REDIS_URL to a throwaway Redis")
def test_live_redis_py_through_the_guard(clean):
    clean.setenv("SHIELD_AGD_REDIS_URL", LIVE_URL)
    r = hot_store.hot()
    t = "agdhs" + secrets.token_hex(4)
    try:
        sid = stream.append(t, {"kind": "t"}, r=r)
        assert sid and r.xrange(stream.key(t), "-", "+")
        r.xtrim(stream.key(t), minid="0-1", approximate=True)
        assert r.set(f"agd:{t}:worker_lock", "a", nx=True, ex=60) and not r.set(f"agd:{t}:worker_lock", "b", nx=True)
        pipe = r.pipeline()
        pipe.get(f"agd:{t}:worker_lock")
        pipe.ttl(f"agd:{t}:worker_lock")
        got, ttl = ts.run_pipeline(pipe)
        assert got == "a" and 0 < ttl <= 60
    finally:
        r.delete(stream.key(t), f"agd:{t}:worker_lock")
