"""Agent detection's own Redis, task 2 (docs/specs/agd-separate-redis.md section 8).

Test 2, routing: two in-memory Redis servers (fakeredis), the shared one and
the AGD store. A full run (collector /t /b /v /r /decoy with a proof, a worker
cycle that publishes, notify bookkeeping, feed tokens and every portal read)
leaves only config families on the shared store and only hot families on the
AGD store.

Test 3, drift guard: every `agd:` key template in core/agent_detection and
every get_json/set_json and notify key name is classified exactly once.

Test 6, fail open: with the AGD store down, the collector answers as usual
(/b /r /v 204, /t a layout, /decoy its decoy body, including the cases that
used to 500) and config-only portal routes still answer.
"""
from __future__ import annotations

import json
import pathlib
import re
import time

import fakeredis
import pytest
import redis
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, hot_store, indicators as ind, notify, sitekeys, stream
from core.agent_detection import summaries, tagless, traps, worker
from storage import tenant_store as ts

ACME = "acme"
SHOP = "https://shop.acme.test"
ADMIN = "sk-acme-admin-key-aaaaaaaaaaaa"
A = "0123456789abcdef01234567"
IP, UA = "8.8.8.8", "python-requests/2.32.3"
MULTI_KEY = {"delete", "unlink", "exists", "mget", "touch"}


class _RecPipe:
    def __init__(self, pipe, seen):
        self._p, self._seen = pipe, seen

    def execute(self, *a, **k):
        return self._p.execute(*a, **k)

    def __getattr__(self, name):
        fn = getattr(self._p, name)

        def queue(*args, **kw):
            _note(self._seen, name, args)
            fn(*args, **kw)
            return self
        return queue


def _note(seen: set, name: str, args: tuple) -> None:
    if name in MULTI_KEY:
        seen.update(a for a in args if isinstance(a, str))
    elif args and isinstance(args[0], str):
        seen.add(args[0])


class _Rec:
    """A redis-py client (fakeredis) that remembers every key it was asked about."""

    def __init__(self):
        self.r = fakeredis.FakeRedis(decode_responses=True)
        self.seen: set[str] = set()

    def pipeline(self, *a, **k):
        return _RecPipe(self.r.pipeline(*a, **k), self.seen)

    def __getattr__(self, name):
        fn = getattr(self.r, name)
        if not callable(fn):
            return fn

        def call(*args, **kw):
            _note(self.seen, name, args)
            return fn(*args, **kw)
        return call

    def agd(self) -> set[str]:
        return {k for k in self.seen if k.startswith("agd:")}


class _Down:
    def __getattr__(self, name):
        def fail(*a, **k):
            raise redis.exceptions.ConnectionError("agd store down")
        return fail


MODS = (decoys, sitekeys, summaries, tagless, traps, stream, ind, worker, notify)


@pytest.fixture
def two_stores(monkeypatch):
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGENT_DETECTION_COLLECTOR", "SHIELD_AGD_TAGLESS",
              "SHIELD_AGD_UPSTASH_REDIS_REST_URL", "SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN", "SHIELD_AGD_REDIS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "salt-for-tests")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "trap-for-tests")
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "root-key-for-tests-aaaaaaaa")
    monkeypatch.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    main, agd = _Rec(), _Rec()
    monkeypatch.setattr(ts, "_get_redis", lambda: main)
    monkeypatch.setattr(ts, "_cache", {})
    monkeypatch.setattr(hot_store, "_build", lambda: agd)
    hot_store._reset_for_tests()
    for m in MODS:
        m._reset_memory_for_tests()
    ts.create_tenant(ACME, {"name": ACME, "plan": "pro"})
    ts.add_api_key(ACME, ADMIN, scope=ts.SCOPE_ADMIN)
    decoys.save(ACME, {"enabled": True, "key_prefix": "acme_pk_"})
    key = sitekeys.create(ACME, origins=[SHOP], summaries=True, decoys_via_app=True)["site_key"]
    tagless.save(ACME, {"enabled": True, "breadcrumbs": {"enabled": True}})
    ind.save_settings(ACME, {"modes": {"shs": "monitor", "client": "monitor", "ip": "monitor"}})
    col = TestClient(collector.create_app(), base_url="https://collect.example", raise_server_exceptions=False)
    yield monkeypatch, main, agd, col, key
    hot_store._reset_for_tests()
    for m in MODS:
        m._reset_memory_for_tests()


def _visitor(key, path, ip=IP, ua=UA):
    secret, now = sitekeys.get(key)["forward_secret"], int(time.time())
    return {"X-Shield-Site": key, "User-Agent": ua, "X-Shield-Visitor": ip,
            "X-Shield-Visitor-Sig": f"{now}.{decoys.visitor_sig(secret, now, key, ip, path)}"}


def _rec(**kw):
    r = {"ts": int(time.time() * 1000), "m": "GET", "p": "/api/v1/users/{id}", "ph": "9f2c", "st": 200, "rb": 0,
         "rt": "api", "shs": "", "ua": UA, "ch": {"ua": "", "pf": "", "mo": ""}, "al": 0, "sf": 0, "ip": IP,
         "ja4": "", "lab": [], "dk": "", "bc": "", "bs": 0, "auth": "none"}
    r.update(kw)
    return r


def _beacon(key, **over):
    b = {"v": 1, "site_key": key, "shs": A, "page": "/signup", "t": 1200, "kind": "load",
         "device": {"renderer": "ANGLE (Apple M2)", "cores": 8, "tz": "Europe/Berlin"},
         "automation": {"webdriver": False}, "interaction": {"keys": 12, "inputs": 3, "clicks": 2}}
    b.update(over)
    return b


def _drive_collector(col, key, plan):
    h = {"origin": SHOP, "content-type": "text/plain", "user-agent": "Mozilla/5.0 test"}
    statuses = {}
    statuses["t"] = col.get("/t", params={"k": key, "s": A}, headers={"origin": SHOP}).status_code
    statuses["b"] = col.post("/b", content=json.dumps(_beacon(key)), headers=h).status_code
    c2 = traps.code(traps.tenant_key(ACME), A, "T2", traps.day())
    statuses["v"] = col.get(f"/v/{c2}", params={"k": key}).status_code
    secret = sitekeys.get(key)["forward_secret"]
    code = summaries.breadcrumb_code(secret, IP, UA, "", hour=int(time.time() // 3600))
    statuses["r"] = col.post("/r", content=json.dumps([_rec(st=403, bs=1), _rec(p="/api/v1/orders", bc=code)]),
                             headers={"X-Shield-Site": key, "X-Shield-Edge": secret}).status_code
    # decoys: own code (proof), another session's code, another session's key, a breadcrumb
    path = plan["api"] + "/users"
    tkey = traps.tenant_key(ACME)
    who = _pseudo(key, path)
    own = traps.code(tkey, who, "D", traps.day())
    other_code = traps.code(tkey, "ab" * 12, "D", traps.day())
    other_key = decoys.session_key(plan, traps.code(tkey, "ab" * 12, "D3", traps.day()))
    statuses["decoy_own"] = col.get(f"/decoy{path}", headers={**_visitor(key, path), plan["header"]: own})
    statuses["decoy_other_code"] = col.get(f"/decoy{path}", headers={**_visitor(key, path), plan["header"]: other_code})
    statuses["decoy_other_key"] = col.get(f"/decoy{path}", headers={**_visitor(key, path),
                                                                     "Authorization": "Bearer " + other_key})
    diag = plan["api"] + "/diag"
    statuses["decoy_crumb"] = col.get(f"/decoy{diag}", params={"c": code}, headers=_visitor(key, diag))
    cfg = plan["configs"][0]
    statuses["decoy_config"] = col.get(f"/decoy{cfg}", headers=_visitor(key, cfg))
    return statuses


def _pseudo(key, path):
    from core.agent_detection import beacons, tagless_proof
    req = beacons.request_block({"user-agent": UA}, IP, "salt-for-tests")
    return tagless_proof.pseudo_session(ACME, req["net_hash"], req.get("ua", ""), req.get("hints") or {})


def _admin_app(monkeypatch):
    import config.schema as cs
    from config.schema import AuthConfig, PipelineConfig, RBACConfig, ShieldConfig
    monkeypatch.setattr(cs, "config", ShieldConfig(
        rbac=RBACConfig(), pipeline=PipelineConfig(),
        auth=AuthConfig(enabled=True, api_keys=["sk-some-global-key"]), telemetry={}, llm_backend={}))
    import admin_app
    return TestClient(admin_app.app, base_url="https://testserver", raise_server_exceptions=False)


PORTAL_READS = ("/v1/agent-detection/sitekeys", "/v1/agent-detection/indicators/preview",
                "/v1/agent-detection/enforcement", "/v1/agent-detection/enforcement/log",
                "/v1/agent-detection/feed-tokens", "/v1/agent-detection/detections",
                f"/v1/agent-detection/sessions/{A}", "/v1/agent-detection/fleets", "/v1/agent-detection/stats",
                "/v1/agent-detection/tag", "/v1/agent-detection/decoys", "/v1/agent-detection/tagless",
                "/v1/agent-detection/decoys/edge", "/v1/agent-detection/notifications", "/v1/kya/agents")


# ── test 2: routing ──────────────────────────────────────────────────────


def test_a_full_run_keeps_hot_keys_on_the_agd_store_and_config_on_the_shared_one(two_stores):
    mp, main, agd, col, key = two_stores
    plan = decoys.plan(ACME)
    got = _drive_collector(col, key, plan)
    assert {k: (v if isinstance(v, int) else v.status_code) for k, v in got.items()} == {
        "t": 200, "b": 204, "v": 204, "r": 204, "decoy_own": 200, "decoy_other_code": 401,
        "decoy_other_key": 401, "decoy_crumb": 200, "decoy_config": 200}

    worker.run_cycle(worker.store_for_env())                              # scores, publishes, fleet pass
    now = time.time()
    notify._enqueue(ACME, {"t": "x"}, now)
    notify._set_rank(ACME, f"ntf:{A}", 1, now)
    notify._take_queue(ACME, now)
    notify._save_state(ACME, {"last": now})
    ind.get_json(ACME, "notify", {})
    _rec_tok, token = ind.mint_token(ACME, "edge")

    admin = _admin_app(mp)
    for path in PORTAL_READS:
        r = admin.get(path, headers={"X-API-Key": ADMIN})
        assert r.status_code < 500, (path, r.status_code, r.text[:200])
    assert admin.get("/v1/agent-detection/indicators", headers={"X-Shield-Feed-Token": token}).status_code == 200

    assert ind.active(ACME), "the worker published nothing: the run did not reach the hot indicator keys"
    hot_seen = {k: hot_store.key_class(k) for k in agd.agd()}
    cfg_seen = {k: hot_store.key_class(k) for k in main.agd()}
    assert {k for k, c in hot_seen.items() if c != "hot"} == set(), hot_seen
    assert {k for k, c in cfg_seen.items() if c != "config"} == set(), cfg_seen
    # the run touched the families that matter on each side
    for must in ("agd:acme:beacons", "agd:acme:requests", "agd:acme:sessions", "agd:acme:ind",
                 "agd:acme:cursor:beacons", "agd:acme:worker_lock", "agd:acme:notify_queue"):
        assert must in agd.agd(), must
    assert any(k.startswith("agd:acme:trapcode:") for k in agd.agd())
    assert any(k.startswith("agd:acme:proofip:") for k in agd.agd())
    for must in ("agd:tag_tenants", "agd:acme:sitekeys", "agd:acme:decoys", "agd:acme:tagless",
                 "agd:acme:enforcement", "agd:acme:feedtokens"):
        assert must in main.agd(), must
    assert any(k.startswith("agd:sitekey:") for k in main.agd())


# ── test 3: drift guard ──────────────────────────────────────────────────

SRC = pathlib.Path(__file__).resolve().parent.parent / "core" / "agent_detection"
TEMPLATE = re.compile(r"""f?["'](agd:[^"']*)["']""")
NAME_LITERAL = re.compile(r"""(?:_key\(tenant,\s*|(?:get|set)_json\(tenant,\s*|^\s*name\s*=\s*)f?["']([a-z_][a-z_:]*)""",
                          re.M)


def _normalize(t: str) -> str:
    t = t.replace("{tenant}", "{t}")
    i = t.find("{", len("agd:{t}:") if t.startswith("agd:{t}:") else 4)
    return t if i < 0 else t[:i]


def _templates():
    out = set()
    for f in SRC.glob("*.py"):
        if f.name == "hot_store.py":
            continue
        for m in TEMPLATE.finditer(f.read_text()):
            t = _normalize(m.group(1))
            if t not in ("agd:{t}:", "agd:"):                           # generic helpers: checked by name below
                out.add(t)
    return out


def _names():
    out = set()
    for f in ("indicators.py", "notify.py", "worker.py"):
        for m in NAME_LITERAL.finditer((SRC / f).read_text()):
            out.add(m.group(1))
    return out


def test_every_agd_key_template_is_classified_exactly_once():
    found = _templates()
    assert len(found) >= 20, found                                        # the scan itself works
    sample = {t: t.replace("{t}", "acme") + ("x" if t.endswith(":") else "") for t in found}
    bad = {t: hot_store.key_class(k) for t, k in sample.items() if hot_store.key_class(k) is None}
    assert bad == {}, f"classify these in hot_store.HOT_FAMILIES or CONFIG_FAMILIES: {bad}"


def test_every_named_key_is_classified_exactly_once():
    names = _names()
    assert {"notify_queue", "notify_count", "fleet_sigs", "notify"} <= names, names
    for n in names:
        k = "agd:acme:" + n + ("x" if n.endswith(":") else "")
        assert hot_store.key_class(k) is not None, f"classify agd:{{t}}:{n} in hot_store"
    for n in names & (hot_store.HOT_JSON | hot_store.CONFIG_JSON):
        assert hot_store.json_class(n) == hot_store.key_class("agd:acme:" + n)


def test_no_family_is_in_both_tables():
    assert not set(hot_store.HOT_FAMILIES) & set(hot_store.CONFIG_FAMILIES)
    assert not hot_store.HOT_JSON & hot_store.CONFIG_JSON


# ── test 6: fail open with the AGD store down ────────────────────────────


def test_the_collector_answers_as_usual_with_the_agd_store_down(two_stores):
    mp, main, agd, col, key = two_stores
    mp.setattr(hot_store, "_build", lambda: _Down())
    hot_store._reset_for_tests()
    plan = decoys.plan(ACME)
    t0 = time.monotonic()
    got = _drive_collector(col, key, plan)
    assert time.monotonic() - t0 < 5                                      # no waits: the breaker opens at once
    codes = {k: (v if isinstance(v, int) else v.status_code) for k, v in got.items()}
    assert codes == {"t": 200, "b": 204, "v": 204, "r": 204, "decoy_own": 200, "decoy_other_code": 401,
                     "decoy_other_key": 401, "decoy_crumb": 200, "decoy_config": 200}, codes
    assert "unauthorized" in got["decoy_other_code"].text and got["decoy_config"].text
    assert hot_store.mode()["breaker_open"]
    assert agd.agd() == set()


def test_config_routes_and_the_kill_switch_work_with_the_agd_store_down(two_stores):
    mp, main, agd, col, key = two_stores
    mp.setattr(hot_store, "_build", lambda: _Down())
    hot_store._reset_for_tests()
    admin = _admin_app(mp)
    for path in ("/v1/agent-detection/sitekeys", "/v1/agent-detection/tagless", "/v1/agent-detection/decoys",
                 "/v1/agent-detection/enforcement", "/v1/agent-detection/feed-tokens"):
        assert admin.get(path, headers={"X-API-Key": ADMIN}).status_code == 200, path
    with pytest.raises(hot_store.AgdStoreUnavailable):
        ind.clear(ACME)
    assert ind.settings(ACME)["paused"] is True and ind.feed(ACME) == []
