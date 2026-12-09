"""Workload Authorization Grant at /oauth/token (task 1).

Every check the token endpoint runs on a WAG, in the order of
docs/specs/workload-authz-grant.md §4.1, plus the flag-off behaviour.
Case ids (G1..) match the spec's test table §8.1.
"""

from __future__ import annotations

import time

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import storage.wip_store as wip_store
from api.routes_oauth import router as oauth_router
from core.oauth import wag
from tests.wag_helpers import (GATEWAY, GRANT, JWKS_URI, SHIELD, FakeFetch, Platform,
                               register, resource)


@pytest.fixture
def fetch(monkeypatch):
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", SHIELD)
    monkeypatch.setenv("SHIELD_PUBLIC_GATEWAY_URL", GATEWAY)
    monkeypatch.delenv("SHIELD_WAG_JTI_REPLAY", raising=False)
    monkeypatch.delenv("SHIELD_WAG_ALLOW_PRIVATE_JWKS", raising=False)
    monkeypatch.setattr(wip_store, "_get_redis", lambda: None)
    import storage.principal_store as ps
    monkeypatch.setattr(ps, "_get_redis", lambda: None)
    wip_store.clear_for_tests()
    wag.clear_cache_for_tests()
    f = FakeFetch()
    monkeypatch.setattr(wag, "_http_get_json", f)
    yield f
    wip_store.clear_for_tests()
    wag.clear_cache_for_tests()


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(oauth_router)
    return TestClient(app)


@pytest.fixture
def platform(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register(platform=p)
    return p


def _grant(client, assertion, res=None, **extra):
    data = {"grant_type": GRANT, "assertion": assertion}
    if res is not False:
        data["resource"] = res or resource()
    data.update(extra)
    return client.post("/oauth/token", data=data)


def _err(r):
    return r.json().get("error")


def _claims(r):
    return jwt.decode(r.json()["access_token"], options={"verify_signature": False})


# ── flag and happy path ──────────────────────────────────────────────────


def test_g1_flag_off_is_unsupported_and_writes_nothing(client, platform, monkeypatch):
    monkeypatch.delenv("SHIELD_WAG_ENABLED")
    before = dict(wip_store._fallback_store)
    r = _grant(client, platform.wag())
    assert r.status_code == 400 and _err(r) == "unsupported_grant_type"
    assert dict(wip_store._fallback_store) == before


def test_g2_valid_wag_gets_a_token_bound_to_the_resource(client, platform):
    r = _grant(client, platform.wag(nickname="nightly triage"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert "refresh_token" not in body
    assert body["token_type"] == "Bearer" and body["scope"] == "mcp"
    assert r.headers.get("cache-control") == "no-store"
    c = _claims(r)
    wip_id = wip_store.list_wips("acme")[0]["id"]
    assert c["aud"] == resource()
    assert c["tenant_id"] == "acme"
    assert c["sub"].startswith("wag_")          # the agent's principal (task 2)
    assert c["ptype"] == "workload_agent"
    assert c["client_id"] == f"wag:{wip_id}"
    assert c["wip"] == wip_id and c["wag_sub"] == "agent-001"
    assert c["nickname"] == "nightly triage"


def test_g2_token_is_accepted_by_the_gateway_on_that_url_only(client, platform):
    from api.routes_mcp_server import _oauth_claims
    token = _grant(client, platform.wag()).json()["access_token"]
    assert _oauth_claims(f"Bearer {token}", ("shield-oauth", resource()))["tenant_id"] == "acme"
    assert _oauth_claims(f"Bearer {token}", ("shield-oauth", resource(route="other"))) is None
    assert _oauth_claims(f"Bearer {token}") is None      # not a tenant-wide token


@pytest.mark.parametrize("alg", ["ES384", "RS256", "PS256", "EdDSA"])
def test_g3_other_algorithms(client, fetch, alg):
    p = Platform(alg=alg)
    fetch.docs[JWKS_URI] = p.jwks()
    register(platform=p)
    r = _grant(client, p.wag())
    assert r.status_code == 200, r.text


# ── header ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("typ", [None, "JWT", "oauth-wag+jwt ", "OAUTH-WAG+JWT"])
def test_g4_typ_must_be_exact(client, platform, typ):
    r = _grant(client, platform.wag(header={"typ": typ}))
    assert _err(r) == "invalid_grant"


def test_g5_alg_none_is_refused(client, platform):
    now = int(time.time())
    token = jwt.encode({"iss": platform.issuer, "sub": "a", "aud": SHIELD, "iat": now,
                        "exp": now + 60, "jti": "x"}, None, algorithm="none",
                       headers={"typ": "oauth-wag+jwt"})
    assert _err(_grant(client, token)) == "invalid_grant"


def test_g5_hs256_with_public_key_as_secret_is_refused(client, platform):
    secret = platform.jwk()["x"]
    token = platform.wag(key=secret, alg="HS256")
    assert _err(_grant(client, token)) == "invalid_grant"


@pytest.mark.parametrize("name", ["jku", "x5u", "jwk", "x5c"])
def test_g6_assertion_may_not_name_its_own_key(client, platform, name):
    attacker = Platform()
    value = attacker.jwk() if name == "jwk" else (["MIIB"] if name == "x5c" else "https://evil/k")
    r = _grant(client, attacker.wag(header={name: value}))
    assert _err(r) == "invalid_grant"


def test_crit_header_is_refused(client, platform):
    r = _grant(client, platform.wag(header={"crit": ["exp"]}))
    assert _err(r) == "invalid_grant"


# ── trust and signature ─────────────────────────────────────────────────


def test_g7_wrong_signing_key(client, platform):
    forged = Platform().wag()        # same issuer and kid, different key
    assert _err(_grant(client, forged)) == "invalid_grant"


def test_g8_unregistered_issuer_does_not_list_trusted_ones(client, platform):
    other = Platform(issuer="https://other.example.com")
    r = _grant(client, other.wag())
    assert _err(r) == "invalid_grant"
    assert "wip.example.com" not in r.text


@pytest.mark.parametrize("iss", ["https://wip.example.com/", "https://WIP.example.com"])
def test_g9_issuer_match_is_exact(client, platform, iss):
    assert _err(_grant(client, platform.wag(iss=iss))) == "invalid_grant"


# ── claims ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("aud", [SHIELD, SHIELD + "/oauth/token", ["https://x", SHIELD]])
def test_g10_accepted_audiences(client, platform, aud):
    assert _grant(client, platform.wag(aud=aud)).status_code == 200


@pytest.mark.parametrize("aud", ["https://other-as.example.com", None])
def test_g11_wrong_or_missing_audience(client, platform, aud):
    token = platform.wag(aud=aud) if aud else platform.wag(drop=("aud",))
    assert _err(_grant(client, token)) == "invalid_grant"


def test_g12_expired(client, platform):
    now = int(time.time())
    assert _err(_grant(client, platform.wag(iat=now - 600, exp=now - 120))) == "invalid_grant"


def test_g12_issued_in_future(client, platform):
    now = int(time.time())
    assert _err(_grant(client, platform.wag(iat=now + 300, exp=now + 600))) == "invalid_grant"


def test_g12_lives_longer_than_the_platform_allows(client, platform):
    now = int(time.time())
    assert _err(_grant(client, platform.wag(iat=now, exp=now + 7200))) == "invalid_grant"


def test_g12_within_skew_is_accepted(client, platform):
    now = int(time.time())
    assert _grant(client, platform.wag(iat=now + 30, exp=now + 300)).status_code == 200


@pytest.mark.parametrize("missing", ["jti", "sub", "iat", "exp"])
def test_g13_required_claims(client, platform, missing):
    assert _err(_grant(client, platform.wag(drop=(missing,)))) == "invalid_grant"


def test_g13_overlong_sub(client, platform):
    assert _err(_grant(client, platform.wag(sub="a" * 300))) == "invalid_grant"


# ── replay ───────────────────────────────────────────────────────────────


def test_g14_an_assertion_is_used_once(client, platform):
    token = platform.wag()
    assert _grant(client, token).status_code == 200
    r = _grant(client, token)
    assert _err(r) == "invalid_grant" and "already used" in r.json()["error_description"]


def test_g15_replay_check_can_be_turned_off(client, platform, monkeypatch):
    monkeypatch.setenv("SHIELD_WAG_JTI_REPLAY", "off")
    token = platform.wag()
    assert _grant(client, token).status_code == 200
    assert _grant(client, token).status_code == 200


def test_a_refused_request_does_not_burn_the_assertion(client, platform):
    token = platform.wag()
    assert _err(_grant(client, token, res=resource(tenant="other"))) == "invalid_target"
    assert _grant(client, token).status_code == 200


# ── resource ─────────────────────────────────────────────────────────────


def test_g16_resource_is_required(client, platform):
    assert _err(_grant(client, platform.wag(), res=False)) == "invalid_target"


@pytest.mark.parametrize("res", [
    "https://gw.example.com/gateway/t/globex/tools/mcp",   # another tenant
    "https://evil.example.com/gateway/t/acme/tools/mcp",  # another host
    "https://gw.example.com/not-a-gateway",
])
def test_g17_resource_must_be_this_tenants_gateway(client, platform, res):
    assert _err(_grant(client, platform.wag(), res=res)) == "invalid_target"


def test_g17_allowed_resources_ceiling(client, fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register(platform=p, allowed_resources=[resource(route="tools")])
    assert _grant(client, p.wag(), res=resource(route="tools")).status_code == 200
    assert _err(_grant(client, p.wag(), res=resource(route="admin"))) == "invalid_target"


# ── scope ────────────────────────────────────────────────────────────────


def test_g18_scope_is_capped(client, platform):
    r = _grant(client, platform.wag(scope="mcp admin"))
    assert r.status_code == 200 and r.json()["scope"] == "mcp" and _claims(r)["scope"] == "mcp"


def test_g19_no_allowed_scope(client, platform):
    assert _err(_grant(client, platform.wag(scope="admin"))) == "invalid_scope"


def test_g20_scope_parameter_is_ignored(client, platform):
    r = _grant(client, platform.wag(scope="mcp"), scope="admin")
    assert r.status_code == 200 and r.json()["scope"] == "mcp"


def test_default_scope_when_the_assertion_has_none(client, platform):
    r = _grant(client, platform.wag(drop=("scope",)))
    assert r.status_code == 200 and r.json()["scope"] == "mcp"


# ── token lifetime, size, availability, configuration ───────────────────


def test_g21_token_does_not_outlive_the_assertion(client, platform):
    now = int(time.time())
    r = _grant(client, platform.wag(iat=now, exp=now + 90))
    assert r.status_code == 200 and r.json()["expires_in"] <= 90
    assert _claims(r)["exp"] <= now + 91


def test_g22_oversized_assertion(client, platform):
    r = _grant(client, platform.wag(pad="x" * 20000))
    assert _err(r) == "invalid_request"


def test_garbage_assertion(client, platform):
    assert _err(_grant(client, "not.a.jwt")) == "invalid_grant"
    assert _err(_grant(client, "")) == "invalid_request"


def test_g23_replay_store_down_fails_closed(client, platform, monkeypatch):
    class Broken:
        def set(self, *a, **k):
            raise ConnectionError("redis down")
    # Registration reads still work (the matched platform is in hand); only the
    # one-time marker write fails, as when Redis drops mid-request.
    monkeypatch.setattr(wip_store, "_set_nx",
                        lambda key, value, ttl: Broken().set(key, value, ex=ttl, nx=True))
    r = _grant(client, platform.wag())
    assert r.status_code == 503 and _err(r) == "temporarily_unavailable"


def test_registry_down_fails_closed(client, platform, monkeypatch):
    def down(issuer):
        raise ConnectionError("redis down")
    monkeypatch.setattr(wip_store, "candidates_for_issuer", down)
    r = _grant(client, platform.wag())
    assert r.status_code == 503 and _err(r) == "temporarily_unavailable"


def test_g24_issuer_url_not_configured(client, platform, monkeypatch):
    monkeypatch.delenv("SHIELD_OAUTH_ISSUER_URL")
    r = _grant(client, platform.wag())
    assert _err(r) == "invalid_grant" and "SHIELD_OAUTH_ISSUER_URL" in r.json()["error_description"]


def test_g25_client_credentials_are_ignored(client, platform):
    r = _grant(client, platform.wag(), client_id="whatever", client_secret="nope")
    assert r.status_code == 200


def test_json_body_is_accepted(client, platform):
    r = client.post("/oauth/token", json={"grant_type": GRANT, "assertion": platform.wag(),
                                          "resource": resource()})
    assert r.status_code == 200


def test_non_string_parameters_are_refused_cleanly(client, platform):
    r = client.post("/oauth/token", json={"grant_type": GRANT, "assertion": {"x": 1},
                                          "resource": ["a"]})
    assert r.status_code == 400 and _err(r) == "invalid_request"


# ── existing grants are untouched ───────────────────────────────────────


def test_other_grants_unchanged_with_flag_on(client, platform):
    r = client.post("/oauth/token", data={"grant_type": "client_credentials"})
    assert r.status_code == 401 and _err(r) == "invalid_client"
    r = client.post("/oauth/token", data={"grant_type": "bogus"})
    assert _err(r) == "unsupported_grant_type"
