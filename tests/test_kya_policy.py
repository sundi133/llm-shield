"""Know Your Agent task 3 (docs/specs/know-your-agent.md, 3.2, 3.6, 4.1):
the agent policy and its validation, the /v1/kya routes, tenant operators,
and the feed's `agents` block."""

from __future__ import annotations

import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.kya import policy, registry
from tests.test_agent_detection_indicators import (  # noqa: F401 - fixtures
    ACME, ACME_ADMIN, ACME_RUNTIME, GLOBEX, GLOBEX_ADMIN, _feed, _k, _token, admin, env)
from tests.test_kya_verify import LAB

SEED = "https://seed.agents.example"
MINE = "https://mine.agents.example"
KEY = Ed25519PrivateKey.generate()
JWK = LAB.public_jwk(KEY.public_key())
KID = LAB.thumbprint(JWK)


def _directory(*jwks):
    return json.dumps({"keys": list(jwks)}).encode()


@pytest.fixture(autouse=True)
def kya_state(monkeypatch):
    monkeypatch.delenv("SHIELD_KYA", raising=False)
    monkeypatch.setattr(registry, "SEED_OPERATORS", {SEED: "Seed agent"})
    monkeypatch.delenv("SHIELD_KYA_OPERATORS", raising=False)
    monkeypatch.setattr(registry, "_http_get", lambda url: _directory(JWK))
    registry._reset_memory_for_tests()
    policy._reset_memory_for_tests()
    yield monkeypatch
    registry._reset_memory_for_tests()
    policy._reset_memory_for_tests()


# ── validation ───────────────────────────────────────────────────────


def test_an_empty_policy_fills_the_defaults():
    assert policy.validate({}) == {"challenge_url": "", "consent_url": "", "action_paths": {},
                                   "default_verified": "allow", "unverified_claim": "detect",
                                   "forged": "detect", "operators": {}}


def test_forged_defaults_to_challenge_once_there_is_a_step_up_page():
    assert policy.validate({"challenge_url": "/verify"})["forged"] == "challenge"
    assert policy.validate({"challenge_url": "https://shop.example/verify", "forged": "block"})["forged"] == "block"


def test_a_full_policy_is_normalized():
    p = policy.validate({
        "default_verified": "agent_lane",
        "operators": {"https://ChatGPT.com/": {"action": "limit", "per_minute": 120},
                      "https://other.example": {"action": "block"}},
        "action_paths": {"checkout": ["/checkout*", "/api/orders*", "/checkout*"]},
        "challenge_url": "/verify", "unverified_claim": "challenge"})
    assert p["operators"] == {"https://chatgpt.com": {"action": "limit", "per_minute": 120},
                              "https://other.example": {"action": "block"}}
    assert p["action_paths"] == {"checkout": ["/checkout*", "/api/orders*"]}
    assert p["forged"] == "challenge" and p["unverified_claim"] == "challenge"


def test_an_operator_without_an_action_takes_the_default():
    p = policy.validate({"default_verified": "agent_lane", "operators": {"https://a.example": {}}})
    assert p["operators"]["https://a.example"] == {"action": "agent_lane"}


@pytest.mark.parametrize("raw,words", [
    ([], "JSON object"),
    ({"surprise": 1}, "unknown field: surprise"),
    ({"default_verified": "maybe"}, "default_verified must be one of"),
    ({"default_verified": "limit"}, "default_verified can't be limit"),
    ({"unverified_claim": "allow"}, "unverified_claim must be one of: detect, challenge, block"),
    ({"forged": "agent_lane"}, "forged must be one of"),
    ({"forged": "challenge"}, "challenge needs challenge_url"),
    ({"operators": {"http://a.example": {}}}, "must be an https origin"),
    ({"operators": {"https://a.example/path": {}}}, "must be an https origin"),
    ({"operators": {"https://a.example": {"action": "limit"}}}, "limit needs per_minute"),
    ({"operators": {"https://a.example": {"action": "limit", "per_minute": 0}}}, "limit needs per_minute"),
    ({"operators": {"https://a.example": {"action": "limit", "per_minute": True}}}, "limit needs per_minute"),
    ({"operators": {"https://a.example": {"action": "allow", "per_minute": 5}}}, "per_minute only goes with"),
    ({"operators": {"https://a.example": {"color": "red"}}}, "unknown field color"),
    ({"operators": {"https://a.example": {"require_grant_for": ["checkout"]}},
      "action_paths": {"checkout": ["/checkout*"]}}, "require_grant_for needs grants"),
    ({"operators": {"https://a.example": "allow"}}, "settings must be an object"),
    ({"action_paths": {"Checkout": ["/c"]}}, "lower-case letters"),
    ({"action_paths": {"checkout": []}}, "give a list of paths"),
    ({"action_paths": {"checkout": ["checkout"]}}, "must start with /"),
    ({"action_paths": {"checkout": ["/a*b"]}}, "may end with *"),
    ({"action_paths": {"checkout": ["/a b"]}}, "must start with /"),
    ({"challenge_url": "javascript:alert(1)"}, "challenge_url must be a path"),
    ({"challenge_url": "//evil.example/x"}, "challenge_url must be a path"),
    ({"challenge_url": "http://shop.example/verify"}, "challenge_url must be a path"),
    ({"consent_url": 5}, "consent_url must be text"),
    ({"operators": {f"https://a{i}.example": {} for i in range(201)}}, "at most 200 operators"),
    ({"action_paths": {"g": ["/" + "a" * 199] * 400}}, "larger than 64 KB"),
])
def test_bad_policies_say_what_to_fix(raw, words):
    with pytest.raises(ValueError) as e:
        policy.validate(raw)
    assert words in str(e.value)


def test_no_stored_policy_means_none():
    assert policy.get(ACME) == {} and policy.load(ACME) is None
    rec = policy.save(ACME, {"challenge_url": "/verify"}, who="ops", now=1000.0)
    assert rec["updated_by"] == "ops" and policy.get(ACME)["forged"] == "challenge"
    assert policy.get(GLOBEX) == {}
    assert policy.clear(ACME) is True and policy.get(ACME) == {}


# ── routes ───────────────────────────────────────────────────────────


def test_policy_routes_read_set_and_clear(admin):
    r = admin.get("/v1/kya/policy", headers=_k(ACME_ADMIN))
    assert r.status_code == 200 and r.json()["policy"] == {} and r.json()["configured"] is False
    assert "limit" in r.json()["verified_actions"] and r.json()["claim_actions"] == ["detect", "challenge", "block"]
    body = {"operators": {"https://chatgpt.com": {"action": "agent_lane"}}, "challenge_url": "/verify"}
    r = admin.put("/v1/kya/policy", json=body, headers=_k(ACME_ADMIN))
    assert r.status_code == 200, r.text
    assert r.json()["configured"] is True and r.json()["policy"]["forged"] == "challenge"
    assert admin.get("/v1/kya/policy", headers=_k(GLOBEX_ADMIN)).json()["configured"] is False
    r = admin.delete("/v1/kya/policy", headers=_k(ACME_ADMIN))
    assert r.status_code == 200 and r.json()["configured"] is False
    assert admin.get("/v1/kya/policy", headers=_k(ACME_ADMIN)).json()["policy"] == {}


def test_a_bad_policy_is_a_400_with_the_reason(admin):
    r = admin.put("/v1/kya/policy", json={"forged": "challenge"}, headers=_k(ACME_ADMIN))
    assert r.status_code == 400 and "challenge needs challenge_url" in r.json()["detail"]
    assert policy.load(ACME) is None


def test_writes_pass_the_config_write_gate_and_reads_need_a_tenant(admin):
    assert admin.put("/v1/kya/policy", json={}, headers=_k(ACME_RUNTIME)).status_code == 403
    assert admin.delete("/v1/kya/policy", headers=_k(ACME_RUNTIME)).status_code == 403
    assert admin.post("/v1/kya/operators", json={"origin": MINE}, headers=_k(ACME_RUNTIME)).status_code == 403
    assert admin.delete("/v1/kya/operators/mine.agents.example", headers=_k(ACME_RUNTIME)).status_code == 403
    for path in ("/v1/kya/policy", "/v1/kya/operators"):
        assert admin.get(path).status_code == 401


def test_shield_kya_off_hides_the_routes(admin, kya_state):
    kya_state.setenv("SHIELD_KYA", "off")
    for method, path in (("get", "/v1/kya/policy"), ("put", "/v1/kya/policy"), ("delete", "/v1/kya/policy"),
                         ("get", "/v1/kya/operators"), ("post", "/v1/kya/operators"),
                         ("delete", "/v1/kya/operators/x.example")):
        kw = {"json": {"origin": MINE}} if method in ("put", "post") else {}
        assert getattr(admin, method)(path, headers=_k(ACME_ADMIN), **kw).status_code == 404


def test_a_tenant_adds_its_own_operator(admin):
    r = admin.get("/v1/kya/operators", headers=_k(ACME_ADMIN))
    assert [(o["origin"], o["added_by"], o["removed"]) for o in r.json()["operators"]] == [(SEED, "votal", False)]
    r = admin.post("/v1/kya/operators", json={"origin": MINE + "/", "name": "Our agent"}, headers=_k(ACME_ADMIN))
    assert r.status_code == 201, r.text
    assert r.json() == {"origin": MINE, "name": "Our agent", "added_by": "tenant", "keys": 1}
    mine = [o for o in admin.get("/v1/kya/operators", headers=_k(ACME_ADMIN)).json()["operators"] if o["origin"] == MINE]
    assert mine and mine[0]["keys"] == 1 and mine[0]["added_by"] == "tenant" and mine[0]["name"] == "Our agent"
    assert MINE not in [o["origin"] for o in admin.get("/v1/kya/operators", headers=_k(GLOBEX_ADMIN)).json()["operators"]]
    assert MINE in registry._extra_origins()
    assert MINE in registry.refresh_all(fetch=lambda url: _directory(JWK))


def test_an_operator_whose_directory_has_no_keys_is_refused(admin, kya_state):
    kya_state.setattr(registry, "_http_get", lambda url: (_ for _ in ()).throw(ValueError("status 404")))
    r = admin.post("/v1/kya/operators", json={"origin": MINE}, headers=_k(ACME_ADMIN))
    assert r.status_code == 400 and "couldn't read Ed25519 keys" in r.json()["detail"] and "status 404" in r.json()["detail"]
    r = admin.post("/v1/kya/operators", json={"origin": "http://mine.agents.example"}, headers=_k(ACME_ADMIN))
    assert r.status_code == 400 and "https origin" in r.json()["detail"]
    assert registry._tenant_rows(ACME) == {}


def test_removing_operators(admin):
    admin.post("/v1/kya/operators", json={"origin": MINE}, headers=_k(ACME_ADMIN))
    admin.post("/v1/kya/operators", json={"origin": MINE}, headers=_k(GLOBEX_ADMIN))
    r = admin.delete("/v1/kya/operators/https://mine.agents.example", headers=_k(ACME_ADMIN))
    assert r.status_code == 200 and r.json()["added_by"] == "tenant"
    assert registry._extra_origins()[MINE] == [GLOBEX]          # still refreshed for globex
    assert admin.delete("/v1/kya/operators/mine.agents.example", headers=_k(ACME_ADMIN)).status_code == 404
    admin.delete("/v1/kya/operators/mine.agents.example", headers=_k(GLOBEX_ADMIN))
    assert MINE not in registry._extra_origins()


def test_a_tenant_can_opt_out_of_a_votal_operator_and_back(admin):
    r = admin.delete("/v1/kya/operators/seed.agents.example", headers=_k(ACME_ADMIN))
    assert r.status_code == 200 and r.json() == {"origin": SEED, "removed": True, "added_by": "votal"}
    rows = admin.get("/v1/kya/operators", headers=_k(ACME_ADMIN)).json()["operators"]
    assert rows == [{**rows[0], "origin": SEED, "removed": True}]
    assert SEED not in registry.operators_for(ACME) and SEED in registry.operators_for(GLOBEX)
    r = admin.post("/v1/kya/operators", json={"origin": SEED}, headers=_k(ACME_ADMIN))
    assert r.status_code == 201 and r.json()["restored"] is True
    assert SEED in registry.operators_for(ACME)


def test_the_tenant_snapshot_adds_and_removes_operators():
    now = time.time()
    registry.refresh_one(SEED, now=now, fetch=lambda url: _directory(JWK))
    registry.add_tenant_operator(ACME, MINE, now=now, fetch=lambda url: _directory(JWK))
    registry.remove_tenant_operator(ACME, SEED)
    acme, globex = registry.tenant_snapshot(ACME, now), registry.tenant_snapshot(GLOBEX, now)
    assert set(acme["keys"]) == {MINE} and acme["keys"][MINE] == {KID: JWK}
    assert set(globex["keys"]) == {SEED}
    # cached a minute; a change forgets the tenant's copy at once
    registry.remove_tenant_operator(ACME, MINE)
    assert MINE not in registry.tenant_snapshot(ACME, now)["keys"]


def test_a_tenant_has_at_most_200_operators(kya_state):
    kya_state.setattr(registry, "MAX_TENANT_OPERATORS", 2)
    for n in range(2):
        registry.add_tenant_operator(ACME, f"https://op{n}.example", fetch=lambda url: _directory(JWK))
    with pytest.raises(ValueError, match="at most 2 operators"):
        registry.add_tenant_operator(ACME, "https://op9.example", fetch=lambda url: _directory(JWK))


# ── the feed's agents block ──────────────────────────────────────────


def test_the_json_feed_carries_keys_and_policy(admin):
    token = _token(admin)
    doc = _feed(admin, token).json()
    assert doc["agents"] == {"operators": {}, "policy": {}, "grant_jwks": {"keys": []}}
    admin.post("/v1/kya/operators", json={"origin": MINE, "name": "Our agent"}, headers=_k(ACME_ADMIN))
    admin.put("/v1/kya/policy", json={"operators": {MINE: {"action": "agent_lane"}}}, headers=_k(ACME_ADMIN))
    registry._forget_tenant_snapshot(ACME)
    agents = _feed(admin, token).json()["agents"]
    assert agents["operators"] == {MINE: {"name": "Our agent", "keys": {KID: JWK}}}
    assert agents["policy"]["operators"] == {MINE: {"action": "agent_lane"}}
    assert _feed(admin, _token(admin, GLOBEX_ADMIN)).json()["agents"]["operators"] == {}


def test_a_policy_change_changes_the_etag(admin):
    token = _token(admin)
    first = _feed(admin, token)
    etag = first.headers["etag"]
    assert _feed(admin, token, **{"If-None-Match": etag}).status_code == 304
    admin.put("/v1/kya/policy", json={"default_verified": "agent_lane"}, headers=_k(ACME_ADMIN))
    again = _feed(admin, token, **{"If-None-Match": etag})
    assert again.status_code == 200 and again.headers["etag"] != etag
    assert again.json()["agents"]["policy"]["default_verified"] == "agent_lane"


def test_the_kill_switch_and_kya_off_empty_the_policy(admin, kya_state):
    token = _token(admin)
    admin.put("/v1/kya/policy", json={"default_verified": "block"}, headers=_k(ACME_ADMIN))
    assert _feed(admin, token).json()["agents"]["policy"]["default_verified"] == "block"
    assert admin.post("/v1/agent-detection/indicators/clear", headers=_k(ACME_ADMIN)).status_code == 200
    assert _feed(admin, token).json()["agents"]["policy"] == {}
    admin.post("/v1/agent-detection/indicators/resume", headers=_k(ACME_ADMIN))
    kya_state.setenv("SHIELD_KYA", "off")
    assert _feed(admin, token).json()["agents"] == {"operators": {}, "policy": {}, "grant_jwks": {"keys": []}}


def test_csv_and_nginx_feeds_are_unchanged(admin):
    token = _token(admin)
    admin.put("/v1/kya/policy", json={"default_verified": "block"}, headers=_k(ACME_ADMIN))
    assert "agents" not in _feed(admin, token, "csv").text and "block" not in _feed(admin, token, "nginx").text


def test_a_broken_registry_still_serves_the_indicators(admin, kya_state):
    token = _token(admin)
    kya_state.setattr(registry, "tenant_snapshot", lambda t: (_ for _ in ()).throw(RuntimeError("redis down")))
    r = _feed(admin, token)
    assert r.status_code == 200 and r.json()["agents"]["policy"] == {} and "indicators" in r.json()


# ── the Agents tab (task 4) ──────────────────────────────────────────


def _put(tenant, sessions, now=None):
    from core.agent_detection import worker
    now = time.time() if now is None else now
    worker.store_for_env().put_sessions(tenant, sessions, now, {})


def _sess(shs, last, *, op=None, verified=False, reasons=(), ua=None, pages=("/",)):
    s = {"shs": shs, "last": last, "pages": list(pages), "verdict": {"band": "human_like"}}
    if op:
        s["sig_status"] = {"operator": op, "verified": verified, "reason": "ok" if verified else (reasons or ["x"])[0]}
        s["sig_reasons"] = ["ok"] if verified else list(reasons)
    if ua:
        s["verdict"]["declared"] = {"by": "ua", "name": ua, "verified": False}
    return s


@pytest.fixture
def agd_store(env):
    from core.agent_detection import worker
    worker._MEMORY = None
    yield
    worker._MEMORY = None


def test_the_agents_tab_counts_verified_claimed_and_forged(admin, agd_store):
    now = time.time()
    _put(ACME, {
        "a" * 24: _sess("a" * 24, now - 60, op=SEED, verified=True, pages=("/shop", "/cart")),
        "b" * 24: _sess("b" * 24, now - 120, op=SEED, verified=True, pages=("/shop",)),
        "c" * 24: _sess("c" * 24, now - 180, op=SEED, reasons=["bad_signature"]),
        "d" * 24: _sess("d" * 24, now - 240, op=SEED, reasons=["unknown_key"]),
        "e" * 24: _sess("e" * 24, now - 300, ua="Google Antigravity"),
        "f" * 24: _sess("f" * 24, now - 300),                                   # no agent named
        "0" * 24: _sess("0" * 24, now - 7200, op=SEED, verified=True),         # outside since= below
    })
    _put(GLOBEX, {"9" * 24: _sess("9" * 24, now, op=SEED, verified=True)})
    r = admin.get(f"/v1/kya/agents?since={now - 3600}", headers=_k(ACME_ADMIN))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["policy_set"] is False and body["scanned"] == 7
    seed = next(a for a in body["agents"] if a["operator"] == SEED)
    assert (seed["verified"], seed["unverified"], seed["forged"]) == (2, 1, 1)
    assert seed["name"] == "Seed agent" and seed["by"] == "signature" and seed["policy_action"] is None
    assert seed["pages"][0] == ["/shop", 2] and seed["reasons"]["bad_signature"] == 1
    ua = next(a for a in body["agents"] if a["by"] == "ua")
    assert ua["name"] == "Google Antigravity" and ua["unverified"] == 1 and ua["reasons"] == {"browser_name": 1}
    assert len(body["agents"]) == 2
    whole = admin.get("/v1/kya/agents", headers=_k(ACME_ADMIN)).json()
    assert whole["window_s"] == 86400 and whole["agents"][0]["verified"] == 3      # the last 24 hours


def test_the_agents_tab_shows_what_the_policy_tells_the_edge(admin, agd_store):
    now = time.time()
    _put(ACME, {"a" * 24: _sess("a" * 24, now, op=SEED, verified=True),
                "b" * 24: _sess("b" * 24, now, op=MINE, verified=True)})
    admin.put("/v1/kya/policy", json={"default_verified": "agent_lane", "challenge_url": "/verify",
                                      "operators": {SEED: {"action": "limit", "per_minute": 30}}}, headers=_k(ACME_ADMIN))
    body = admin.get("/v1/kya/agents", headers=_k(ACME_ADMIN)).json()
    by = {a["operator"]: a for a in body["agents"]}
    assert by[SEED]["policy_action"] == "limit" and by[SEED]["per_minute"] == 30
    assert by[MINE]["policy_action"] == "agent_lane"
    assert body["policy_set"] and body["forged_action"] == "challenge" and body["unverified_action"] == "detect"


def test_the_agents_tab_needs_a_tenant_and_kya_on(admin, agd_store, kya_state):
    assert admin.get("/v1/kya/agents").status_code == 401
    kya_state.setenv("SHIELD_KYA", "off")
    assert admin.get("/v1/kya/agents", headers=_k(ACME_ADMIN)).status_code == 404
