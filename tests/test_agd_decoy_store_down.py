"""The collector's decoy route fails open when Redis errors.

Before this fix the trap-code lookups (a code typed from another session, a
decoy key from another session, a returned breadcrumb) and the decoy
settings load ran outside any `try`: a Redis error answered the customer's
edge with a 500 instead of the decoy. Pins: those lookups count as "not
issued"; a breadcrumb valid by HMAC is still proof (only the link to the
issuing session is lost); a settings load that fails uses the last known
settings, else answers 404 as for "no decoy".
"""
import json
import time

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, indicators as ind, sitekeys, stream, summaries, tagless
from core.agent_detection import tagless_proof, traps, worker
from storage import tenant_store as ts

ACME = "acme"
SHOP = "https://shop.acme.test"
A_IP, A_UA = "8.8.8.8", "python-requests/2.32.3"


class _Down:
    """A Redis client whose every command fails as a lost connection does."""

    def __getattr__(self, name):
        def fail(*a, **k):
            raise ConnectionError("redis down")
        return fail


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "salt-for-tests")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "trap-for-tests")
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGENT_DETECTION_COLLECTOR", "SHIELD_AGD_TAGLESS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    mods = (decoys, sitekeys, summaries, tagless, traps, stream, ind, worker)
    for m in mods:
        m._reset_memory_for_tests()
    ts.create_tenant(ACME, {"name": ACME, "plan": "pro"})
    decoys.save(ACME, {"enabled": True, "key_prefix": "acme_pk_"})
    key = sitekeys.create(ACME, origins=[SHOP], summaries=True, decoys_via_app=True)["site_key"]
    tagless.save(ACME, {"enabled": True})
    col = TestClient(collector.create_app(), base_url="https://collect.example", raise_server_exceptions=False)
    yield monkeypatch, col, key, decoys.plan(ACME)
    for m in mods:
        m._reset_memory_for_tests()


def _visitor(key, path, ip=A_IP, ua=A_UA):
    secret, now = sitekeys.get(key)["forward_secret"], int(time.time())
    return {"X-Shield-Site": key, "User-Agent": ua, "X-Shield-Visitor": ip,
            "X-Shield-Visitor-Sig": f"{now}.{decoys.visitor_sig(secret, now, key, ip, path)}"}


def test_a_code_from_another_session_answers_the_decoy_when_redis_is_down(site):
    mp, col, key, plan = site
    mp.setattr(traps, "_r", lambda: _Down())
    other = traps.code(traps.tenant_key(ACME), "ab" * 12, "D", traps.day())
    path = plan["api"] + "/users"
    r = col.get(f"/decoy{path}", headers={**_visitor(key, path), plan["header"]: other})
    assert r.status_code == 401 and "unauthorized" in r.text           # the unfollowed decoy, not a 500


def test_a_decoy_key_from_another_session_answers_the_decoy_when_redis_is_down(site):
    mp, col, key, plan = site
    mp.setattr(traps, "_r", lambda: _Down())
    other_d3 = traps.code(traps.tenant_key(ACME), "ab" * 12, "D3", traps.day())
    path = plan["api"] + "/users"
    hdr = {**_visitor(key, path), "Authorization": "Bearer " + decoys.session_key(plan, other_d3)}
    r = col.get(f"/decoy{path}", headers=hdr)
    assert r.status_code == 401


def test_a_valid_breadcrumb_is_still_proof_when_redis_is_down(site):
    mp, col, key, plan = site
    mp.setattr(traps, "_r", lambda: _Down())
    secret = sitekeys.get(key)["forward_secret"]
    code = summaries.breadcrumb_code(secret, "1.1.1.1", "curl/8.7.1", "", hour=int(time.time() // 3600))
    path = plan["api"] + "/diag"
    r = col.get(f"/decoy{path}", params={"c": code}, headers=_visitor(key, path))
    assert r.status_code == 200 and json.loads(r.text)["ok"] is True   # the followed answer
    hit = tagless_proof.breadcrumb_hit(ACME, secret, code, "cd" * 12, "GET", True)
    assert hit["decoy"] == "T7" and hit["followed"] is True and "code_from" not in hit


def test_settings_load_failing_uses_the_last_known_settings(site):
    mp, col, key, plan = site
    path = plan["configs"][0]
    assert col.get(f"/decoy{path}", headers=_visitor(key, path)).status_code == 200
    mp.setattr(collector, "SITEKEY_CACHE_S", 0)                          # force a reload
    mp.setattr(decoys, "load", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("redis down")))
    assert col.get(f"/decoy{path}", headers=_visitor(key, path)).status_code == 200


def test_settings_load_failing_with_nothing_cached_is_no_decoy(site):
    mp, _, key, plan = site
    mp.setattr(decoys, "load", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("redis down")))
    fresh = TestClient(collector.create_app(), base_url="https://collect.example", raise_server_exceptions=False)
    path = plan["configs"][0]
    assert fresh.get(f"/decoy{path}", headers=_visitor(key, path)).status_code == 404
