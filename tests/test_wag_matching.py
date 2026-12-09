"""Which registered platform a WAG belongs to, and where its keys come from (task 1).

Case ids (M1..) match docs/specs/workload-authz-grant.md §8.2.
"""

from __future__ import annotations

import asyncio
import time

import jwt
import pytest

import storage.wip_store as wip_store
from core.oauth import wag
from tests.wag_helpers import (GATEWAY, ISSUER, JWKS_URI, SHIELD, FakeFetch, Platform,
                               register, resource)


@pytest.fixture
def fetch(monkeypatch):
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", SHIELD)
    monkeypatch.setenv("SHIELD_PUBLIC_GATEWAY_URL", GATEWAY)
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


def _exchange(token, res=None):
    return asyncio.run(wag.exchange(token, res or resource()))


def _tenant(result):
    return jwt.decode(result["access_token"], options={"verify_signature": False})["tenant_id"]


def _refused(token, res=None, error="invalid_grant"):
    with pytest.raises(wag.WAGError) as e:
        _exchange(token, res)
    assert e.value.error == error
    return e.value


def test_m1_shared_issuer_split_by_tenant_claim(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p, tenant_claim={"name": "tenant", "value": "org_a"})
    register("globex", p, tenant_claim={"name": "tenant", "value": "org_b"})
    assert _tenant(_exchange(p.wag(tenant="org_a"), resource("acme"))) == "acme"
    assert _tenant(_exchange(p.wag(tenant="org_b"), resource("globex"))) == "globex"
    # org_a's agent cannot reach globex's gateway
    _refused(p.wag(tenant="org_a"), resource("globex"), "invalid_target")


def test_m2_second_registration_without_tenant_claims_is_refused(fetch):
    register("acme")
    with pytest.raises(wip_store.WIPConflict):
        register("globex")
    with pytest.raises(wip_store.WIPConflict):
        register("acme", tenant_claim={"name": "tenant", "value": "x"})


def test_m2_ambiguity_forced_into_storage_is_refused_at_the_grant(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    a = register("acme", p)
    b = dict(a, id="wip_forced0000", tenant_id="globex")
    import json
    wip_store._put(wip_store._key("globex", b["id"]), json.dumps(b))
    wip_store._add_member(wip_store._iss_key(ISSUER), f"globex:{b['id']}")
    err = _refused(p.wag())
    assert "ambiguous" in err.description


def test_m3_tenant_claim_required_when_configured(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p, tenant_claim={"name": "tenant", "value": "org_a"})
    _refused(p.wag())
    _refused(p.wag(tenant="org_x"))


def test_m4_disabled_registration(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = register("acme", p)
    wip_store.set_wip_status("acme", doc["id"], "disabled")
    _refused(p.wag())
    wip_store.set_wip_status("acme", doc["id"], "active")
    assert _exchange(p.wag())["access_token"]


def test_m5_tenant_claim_never_picks_the_tenant(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p)
    assert _tenant(_exchange(p.wag(tenant="globex"))) == "acme"
    _refused(p.wag(tenant="globex"), resource("globex"), "invalid_target")


def test_deleted_registration(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = register("acme", p)
    assert wip_store.delete_wip("acme", doc["id"])
    _refused(p.wag())
    assert wip_store.candidates_for_issuer(ISSUER) == []


def test_m6_stale_keys_are_used_when_a_refetch_fails(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p)
    assert _exchange(p.wag())
    wag._key_cache[JWKS_URI]["fetched_at"] -= wag._KEYS_TTL + 1   # cache now due a refetch
    fetch.fail = True
    assert _exchange(p.wag())


def test_m7_no_keys_at_all(fetch):
    p = Platform()
    register("acme", p)
    fetch.fail = True
    err = _refused(p.wag())
    assert "keys" in err.description


def test_m8_unknown_kid_forces_one_refetch_then_rate_limits(fetch):
    old = Platform(kid="k1")
    fetch.docs[JWKS_URI] = old.jwks()
    register("acme", old)
    assert _exchange(old.wag())
    assert fetch.calls == [JWKS_URI]
    rotated = Platform(kid="k2")
    fetch.docs[JWKS_URI] = {"keys": [old.jwk(), rotated.jwk()]}
    assert _exchange(rotated.wag())                  # forced refresh found k2
    assert fetch.calls == [JWKS_URI, JWKS_URI]
    _refused(Platform(kid="k3").wag())               # unknown again, within 60 s
    assert fetch.calls == [JWKS_URI, JWKS_URI]       # no third fetch


def test_m8_known_kid_with_bad_signature_does_not_refetch(fetch):
    p = Platform(kid="k1")
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p)
    _refused(Platform(kid="k1").wag())
    assert fetch.calls == [JWKS_URI]


def test_m9_discovery_mode(fetch):
    p = Platform()
    fetch.docs[ISSUER + "/.well-known/oauth-authorization-server"] = {
        "issuer": ISSUER, "jwks_uri": JWKS_URI}
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p, keys={"mode": "discovery"})
    assert _exchange(p.wag())


def test_m9_discovery_falls_back_to_openid_configuration(fetch):
    p = Platform()
    fetch.docs[ISSUER + "/.well-known/openid-configuration"] = {
        "issuer": ISSUER, "jwks_uri": JWKS_URI}
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p, keys={"mode": "discovery"})
    assert _exchange(p.wag())


def test_m9_discovery_issuer_mismatch(fetch):
    p = Platform()
    fetch.docs[ISSUER + "/.well-known/oauth-authorization-server"] = {
        "issuer": "https://someone-else.example.com", "jwks_uri": JWKS_URI}
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p, keys={"mode": "discovery"})
    err = _refused(p.wag())
    assert "different issuer" in err.description


def test_m10_keys_cached_by_url_not_issuer(fetch):
    a, b = Platform(), Platform()
    fetch.docs["https://keys-a.example.com/jwks"] = a.jwks()
    fetch.docs["https://keys-b.example.com/jwks"] = b.jwks()
    register("acme", a, keys={"mode": "jwks_uri", "jwks_uri": "https://keys-a.example.com/jwks"},
             tenant_claim={"name": "tenant", "value": "a"})
    register("globex", b, keys={"mode": "jwks_uri", "jwks_uri": "https://keys-b.example.com/jwks"},
             tenant_claim={"name": "tenant", "value": "b"})
    assert _tenant(_exchange(a.wag(tenant="a"), resource("acme"))) == "acme"
    assert _tenant(_exchange(b.wag(tenant="b"), resource("globex"))) == "globex"
    _refused(a.wag(tenant="b"), resource("globex"))     # a's key is not globex's


def test_inline_jwks_mode_needs_no_fetch(fetch):
    p = Platform()
    register("acme", p, keys={"mode": "jwks", "jwks": p.jwks()})
    assert _exchange(p.wag())
    _refused(Platform().wag())
    assert fetch.calls == []


def test_validate_without_consuming_leaves_the_assertion_usable(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p)
    token = p.wag()
    assert asyncio.run(wag.validate(token, resource(), consume=False))["sub"] == "agent-001"
    assert _exchange(token)
    _refused(token)


def test_fetch_refuses_private_addresses(monkeypatch):
    monkeypatch.delenv("SHIELD_WAG_ALLOW_PRIVATE_JWKS", raising=False)
    monkeypatch.setattr(wag, "_resolves_private", lambda host: True)
    with pytest.raises(ValueError, match="private"):
        asyncio.run(wag._http_get_json("https://internal.example.com/jwks"))
    with pytest.raises(ValueError, match="https"):
        asyncio.run(wag._http_get_json("http://wip.example.com/jwks"))


def test_resolves_private_on_literal_addresses():
    assert wag._resolves_private("127.0.0.1")
    assert wag._resolves_private("169.254.169.254")
    assert wag._resolves_private("10.1.2.3")
    assert not wag._resolves_private("8.8.8.8")


# ── what is read before the signature is checked ─────────────────────────


def test_only_issuer_and_string_claims_are_read_before_the_signature():
    p = Platform()
    header, sel = wag._parse(p.wag(tenant="org_a", roles=["admin"], scope="mcp"))
    assert header["typ"] == wag.WAG_TYP
    assert sel.iss == ISSUER and sel.claim("tenant") == "org_a"
    names = dict(sel.strings)
    assert "roles" not in names and "exp" not in names and "iat" not in names
    assert not hasattr(sel, "get")             # not a claims dict


@pytest.mark.parametrize("token", [
    "", "abc", "a.b", "a.b.c.d",
    "e30.e30.",                                # empty signature
    "bm90LWpzb24.e30.c2ln",                    # header is not JSON
    "W10.e30.c2ln",                            # header is a list
])
def test_malformed_assertions_are_refused_before_any_lookup(fetch, token):
    with pytest.raises(wag.WAGError) as e:
        wag._parse(token)
    assert e.value.error == "invalid_grant" and "not a valid JWT" in e.value.description


def test_a_forged_tenant_claim_does_not_survive_the_signature(fetch):
    """The tenant claim picks the registration before the signature is
    checked; a payload swapped after signing fails the signature."""
    import base64
    import json as _json
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register("acme", p, tenant_claim={"name": "tenant", "value": "org_a"})
    register("globex", p, tenant_claim={"name": "tenant", "value": "org_b"})
    head, body, sig = p.wag(tenant="org_a").split(".")
    claims = _json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["tenant"] = "org_b"
    forged_body = base64.urlsafe_b64encode(_json.dumps(claims).encode()).rstrip(b"=").decode()
    e = _refused(f"{head}.{forged_body}.{sig}", resource("globex"))
    assert "signature" in e.description
