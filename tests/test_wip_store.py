"""Registering a trusted agent platform: input checks (task 1 store; task 3
puts the admin API in front of it). docs/specs/workload-authz-grant.md §3.1, §4.3.
"""

from __future__ import annotations

import pytest

import storage.wip_store as wip_store
from tests.wag_helpers import ISSUER, JWKS_URI, Platform, register


@pytest.fixture(autouse=True)
def _store(monkeypatch):
    monkeypatch.delenv("SHIELD_WAG_ALLOW_PRIVATE_JWKS", raising=False)
    monkeypatch.setattr(wip_store, "_get_redis", lambda: None)
    wip_store.clear_for_tests()
    yield
    wip_store.clear_for_tests()


def test_create_list_get_and_defaults():
    doc = register("acme")
    assert doc["id"].startswith("wip_") and doc["status"] == "active"
    assert doc["allowed_scopes"] == ["mcp"] and doc["new_agents"] == "active"
    assert doc["max_agents"] == 1000 and doc["max_assertion_ttl"] == 3600
    assert wip_store.get_wip("acme", doc["id"]) == doc
    assert [d["id"] for d in wip_store.list_wips("acme")] == [doc["id"]]
    assert wip_store.list_wips("globex") == []
    assert wip_store.get_wip("globex", doc["id"]) is None


@pytest.mark.parametrize("issuer", [
    "http://wip.example.com",            # not https
    "https://wip.example.com/?a=1",      # query
    "https://wip.example.com/#x",        # fragment
    "https://user:pw@wip.example.com",   # credentials
    "https://" + "a" * 600 + ".com",     # too long
    "",
    "https://127.0.0.1",                 # private, flag off
])
def test_bad_issuers(issuer):
    with pytest.raises(ValueError):
        register("acme", issuer=issuer)


@pytest.mark.parametrize("uri", [
    "http://wip.example.com/jwks", "https://10.0.0.5/jwks",
    "https://169.254.169.254/latest", "https://localhost/jwks", "https://[::1]/jwks",
])
def test_bad_jwks_uris(uri):
    with pytest.raises(ValueError):
        register("acme", keys={"mode": "jwks_uri", "jwks_uri": uri})


def test_private_addresses_with_escape_hatch(monkeypatch):
    monkeypatch.setenv("SHIELD_WAG_ALLOW_PRIVATE_JWKS", "on")
    doc = register("acme", issuer="http://localhost:8790",
                   keys={"mode": "jwks_uri", "jwks_uri": "https://10.0.0.5/jwks"})
    assert doc["issuer"] == "http://localhost:8790"
    with pytest.raises(ValueError):          # plain http still only for a private host
        register("acme", issuer="http://public.example.com")


def test_inline_jwks_public_only():
    p = Platform()
    priv = dict(p.jwk(), d="secret")
    with pytest.raises(ValueError, match="public"):
        register("acme", keys={"mode": "jwks", "jwks": {"keys": [priv]}})
    with pytest.raises(ValueError, match="public"):
        register("acme", keys={"mode": "jwks", "jwks": {"keys": [{"kty": "oct", "k": "abc"}]}})
    with pytest.raises(ValueError, match="more than"):
        register("acme", keys={"mode": "jwks", "jwks": {"keys": [p.jwk()] * 21}})
    with pytest.raises(ValueError):
        register("acme", keys={"mode": "jwks", "jwks": {"keys": []}})
    assert register("acme", keys={"mode": "jwks", "jwks": p.jwks()})


@pytest.mark.parametrize("bad", [
    {"keys": {"mode": "pem"}},
    {"keys": "https://x"},
    {"tenant_claim": {"name": "tenant"}},
    {"new_agents": "maybe"},
    {"max_agents": 0},
    {"max_agents": True},
    {"max_assertion_ttl": 10},
    {"allowed_scopes": "mcp"},
    {"default_roles": [""]},
    {"surprise": 1},
    {"name": ""},
])
def test_bad_options(bad):
    with pytest.raises(ValueError):
        register("acme", **bad)


def test_conflict_rules():
    register("acme", tenant_claim={"name": "tenant", "value": "a"})
    register("globex", tenant_claim={"name": "tenant", "value": "b"})
    with pytest.raises(wip_store.WIPConflict):
        register("initech", tenant_claim={"name": "tenant", "value": "a"})
    with pytest.raises(wip_store.WIPConflict):
        register("initech")
    # a different issuer never conflicts
    assert register("initech", issuer="https://other.example.com")


def test_status_and_delete():
    doc = register("acme")
    assert wip_store.set_wip_status("acme", doc["id"], "disabled")["status"] == "disabled"
    with pytest.raises(ValueError):
        wip_store.set_wip_status("acme", doc["id"], "paused")
    assert wip_store.set_wip_status("acme", "wip_nope", "active") is None
    assert wip_store.delete_wip("acme", doc["id"])
    assert not wip_store.delete_wip("acme", doc["id"])
    assert wip_store.list_wips("acme") == [] and wip_store.candidates_for_issuer(ISSUER) == []
    # once deleted, the issuer can be registered again
    assert register("globex")


def test_claim_jti_once_per_platform():
    assert wip_store.claim_jti("acme", "wip_a", "j1", 60)
    assert not wip_store.claim_jti("acme", "wip_a", "j1", 60)
    assert wip_store.claim_jti("acme", "wip_b", "j1", 60)      # scoped to the platform


def test_claim_jti_expires(monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(wip_store.time, "time", lambda: t[0])
    assert wip_store.claim_jti("acme", "wip_a", "j1", 30)
    t[0] += 31
    assert wip_store.claim_jti("acme", "wip_a", "j1", 30)


def test_jwks_uri_constant_is_valid():
    assert register("acme", keys={"mode": "jwks_uri", "jwks_uri": JWKS_URI})
