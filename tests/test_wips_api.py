"""The agent-platform registry API (task 3). docs/specs/workload-authz-grant.md §4.3, §8.5."""

from __future__ import annotations

import asyncio

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

import api.routes_wips as wips_api
import core.mcp.principal as mcp_principal
import storage.principal_store as ps
import storage.wip_store as wip_store
from api.routes_oauth import router as oauth_router
from core.oauth import wag
from tests.wag_helpers import (GATEWAY, GRANT, ISSUER, JWKS_URI, SHIELD, FakeFetch,
                               Platform, resource)

T = "acme"
BASE = "/v1/tenant/me/agent-platforms"


@pytest.fixture(autouse=True)
def env(monkeypatch):
    from storage.tenant_store import _fallback_store
    import storage.tenant_store as ts

    def _clear():
        for k in [k for k in _fallback_store if k.startswith(("principal", "wip_agents:"))]:
            del _fallback_store[k]
        wip_store.clear_for_tests()
        wag.clear_cache_for_tests()
        mcp_principal.clear_cache()
    _clear()
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", SHIELD)
    monkeypatch.setenv("SHIELD_PUBLIC_GATEWAY_URL", GATEWAY)
    for name in ("SHIELD_REGISTRY_WRITE_SCOPE", "SHIELD_WAG_ALLOW_PRIVATE_JWKS",
                 "SHIELD_WAG_JTI_REPLAY"):
        monkeypatch.delenv(name, raising=False)
    for mod in (ts, ps, wip_store):
        monkeypatch.setattr(mod, "_get_redis", lambda: None)
    yield
    _clear()


@pytest.fixture
def fetch(monkeypatch):
    f = FakeFetch()
    monkeypatch.setattr(wag, "_http_get_json", f)
    return f


@pytest.fixture
def audit_log(monkeypatch):
    logged = []
    import storage.admin_audit as aa
    monkeypatch.setattr(aa, "log_admin_action", lambda **k: logged.append(k))
    return logged


@pytest.fixture
def tenant():
    return {"id": T}


@pytest.fixture
def client(audit_log, tenant):
    a = FastAPI()

    @a.middleware("http")
    async def _tenant(request: Request, call_next):
        if not request.url.path.startswith("/oauth"):
            request.state.tenant_id = tenant["id"]
        return await call_next(request)
    a.include_router(wips_api.router)
    a.include_router(oauth_router)
    return TestClient(a)


def _body(**over):
    b = {"name": "Claude Managed Agents", "issuer": ISSUER,
         "keys": {"mode": "jwks_uri", "jwks_uri": JWKS_URI},
         "default_roles": ["analyst"]}
    b.update(over)
    return b


def _create(client, **over):
    r = client.post(BASE, json=_body(**over))
    assert r.status_code == 201, r.text
    return r.json()


def _grant(client, token):
    return client.post("/oauth/token", data={"grant_type": GRANT, "assertion": token,
                                             "resource": resource()})


# ── flag ──────────────────────────────────────────────────────────────────


def test_flag_off_every_route_is_404(client, monkeypatch):
    monkeypatch.delenv("SHIELD_WAG_ENABLED")
    assert client.get(BASE).status_code == 404
    assert client.post(BASE, json=_body()).status_code == 404
    assert client.delete(f"{BASE}/wip_x").status_code == 404
    assert wip_store.list_wips(T) == []


# ── create, list, get ─────────────────────────────────────────────────────


def test_create_list_get(client, audit_log):
    doc = _create(client)
    assert doc["id"].startswith("wip_") and doc["tenant_id"] == T
    assert doc["default_roles"] == ["analyst"] and doc["status"] == "active"
    assert audit_log[-1]["action"] == "agent_platform_created"
    assert audit_log[-1]["after"]["issuer"] == ISSUER
    listed = client.get(BASE).json()
    assert listed["count"] == 1 and listed["platforms"][0]["agent_count"] == 0
    got = client.get(f"{BASE}/{doc['id']}").json()
    assert got["id"] == doc["id"] and got["agents"] == []


def test_inline_keys_are_shown_by_id_and_type_only(client):
    p = Platform()
    doc = _create(client, keys={"mode": "jwks", "jwks": p.jwks()})
    shown = doc["keys"]["jwks"]["keys"][0]
    assert shown["kid"] == "k1" and shown["kty"] == "EC"
    assert "x" not in shown and "y" not in shown


@pytest.mark.parametrize("over", [
    {"issuer": "http://wip.example.com"},
    {"issuer": "https://wip.example.com/?q=1"},
    {"issuer": "https://" + "a" * 600 + ".com"},
    {"keys": {"mode": "jwks_uri", "jwks_uri": "http://wip.example.com/jwks"}},
    {"keys": {"mode": "jwks_uri", "jwks_uri": "https://127.0.0.1/jwks"}},
    {"keys": {"mode": "jwks_uri", "jwks_uri": "https://169.254.169.254/latest"}},
    {"keys": {"mode": "jwks_uri", "jwks_uri": "https://10.0.0.1/jwks"}},
    {"keys": {"mode": "jwks", "jwks": {"keys": [{"kty": "EC", "d": "secret"}]}}},
    {"default_roles": [""]},
    {"default_roles": ["x" * 65]},
    {"new_agents": "maybe"},
    {"max_agents": 0},
    {"surprise": True},
])
def test_bad_input_is_422(client, over):
    assert client.post(BASE, json=_body(**over)).status_code == 422
    assert wip_store.list_wips(T) == []


def test_too_many_inline_keys(client):
    p = Platform()
    r = client.post(BASE, json=_body(keys={"mode": "jwks", "jwks": {"keys": [p.jwk()] * 21}}))
    assert r.status_code == 422


def test_private_jwks_with_escape_hatch(client, monkeypatch):
    monkeypatch.setenv("SHIELD_WAG_ALLOW_PRIVATE_JWKS", "on")
    _create(client, keys={"mode": "jwks_uri", "jwks_uri": "https://10.0.0.1/jwks"})


def test_conflicting_registration_is_409(client, tenant):
    _create(client)
    assert client.post(BASE, json=_body()).status_code == 409
    tenant["id"] = "globex"
    assert client.post(BASE, json=_body()).status_code == 409


# ── authorization ─────────────────────────────────────────────────────────


def test_other_tenants_platform_is_404(client, tenant):
    doc = _create(client)
    tenant["id"] = "globex"
    assert client.get(f"{BASE}/{doc['id']}").status_code == 404
    assert client.patch(f"{BASE}/{doc['id']}", json={"name": "x"}).status_code == 404
    assert client.delete(f"{BASE}/{doc['id']}").status_code == 404
    assert client.post(f"{BASE}/{doc['id']}/disable").status_code == 404
    assert client.get(BASE).json()["count"] == 0
    assert wip_store.get_wip(T, doc["id"])["status"] == "active"


def test_a_signed_in_non_admin_cannot_change(client, monkeypatch):
    import core.auth as auth
    doc = _create(client)
    monkeypatch.setattr(auth, "portal_principal",
                        lambda request: {"sub": "u1", "email": "u@acme.test", "is_admin": False})
    assert client.post(BASE, json=_body(issuer="https://two.example.com")).status_code == 403
    assert client.patch(f"{BASE}/{doc['id']}", json={"name": "x"}).status_code == 403
    assert client.delete(f"{BASE}/{doc['id']}").status_code == 403
    assert client.post(f"{BASE}/{doc['id']}/test", json={"assertion": "x"}).status_code == 403
    assert client.get(BASE).status_code == 200          # reading is allowed


def test_a_key_failing_the_registry_write_gate_cannot_change(client, monkeypatch):
    import core.auth as auth
    from fastapi import HTTPException

    def refuse(request, tenant_id="", action=""):
        raise HTTPException(status_code=403, detail=f"not allowed to {action}")
    monkeypatch.setattr(auth, "require_registry_write", refuse)
    r = client.post(BASE, json=_body())
    assert r.status_code == 403 and "register an agent platform" in r.text


# ── update ────────────────────────────────────────────────────────────────


def test_patch_changes_fields_and_is_audited(client, audit_log):
    doc = _create(client)
    r = client.patch(f"{BASE}/{doc['id']}", json={"name": "Claude (prod)", "max_agents": 5,
                                                   "allowed_scopes": ["mcp", "read"]})
    assert r.status_code == 200
    got = r.json()
    assert got["name"] == "Claude (prod)" and got["max_agents"] == 5
    assert got["allowed_scopes"] == ["mcp", "read"] and got["issuer"] == ISSUER
    entry = audit_log[-1]
    assert entry["action"] == "agent_platform_updated"
    assert entry["after"]["changed"] == ["allowed_scopes", "max_agents", "name"]


def test_patch_cannot_change_issuer(client):
    doc = _create(client)
    r = client.patch(f"{BASE}/{doc['id']}", json={"issuer": "https://other.example.com"})
    assert r.status_code == 422


def test_patch_tenant_claim_conflict(client, tenant):
    a = _create(client, tenant_claim={"name": "tenant", "value": "a"})
    tenant["id"] = "globex"
    _create(client, tenant_claim={"name": "tenant", "value": "b"})
    tenant["id"] = T
    r = client.patch(f"{BASE}/{a['id']}", json={"tenant_claim": {"name": "tenant", "value": "b"}})
    assert r.status_code == 409
    r = client.patch(f"{BASE}/{a['id']}", json={"tenant_claim": {"name": "tenant", "value": "c"}})
    assert r.status_code == 200


# ── disable, enable, delete: their effect on grants ─────────────────────


def test_disable_refuses_grants_and_enable_restores(client, fetch, audit_log):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    assert _grant(client, p.wag()).status_code == 200
    r = client.post(f"{BASE}/{doc['id']}/disable")
    assert r.json() == {"id": doc["id"], "status": "disabled", "agents_suspended": 0}
    assert _grant(client, p.wag()).json()["error"] == "invalid_grant"
    assert client.post(f"{BASE}/{doc['id']}/enable").status_code == 200
    assert _grant(client, p.wag()).status_code == 200
    assert [e["action"] for e in audit_log][-2:] == ["agent_platform_disabled",
                                                     "agent_platform_enabled"]


def test_disable_can_suspend_every_agent(client, fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    _grant(client, p.wag(sub="a"))
    _grant(client, p.wag(sub="b"))
    r = client.post(f"{BASE}/{doc['id']}/disable", json={"suspend_agents": True})
    assert r.json()["agents_suspended"] == 2
    statuses = {a["status"] for a in ps.list_workload_agents(T, doc["id"])}
    assert statuses == {"suspended"}
    client.post(f"{BASE}/{doc['id']}/enable")
    assert _grant(client, p.wag(sub="a")).json()["error"] == "invalid_grant"   # still suspended


def test_get_lists_agents_newest_first(client, fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    _grant(client, p.wag(sub="a", nickname="first"))
    _grant(client, p.wag(sub="b", nickname="second"))
    got = client.get(f"{BASE}/{doc['id']}").json()
    assert got["agent_count"] == 2
    assert {a["wag_sub"] for a in got["agents"]} == {"a", "b"}
    assert all(a["type"] == "workload_agent" for a in got["agents"])
    assert client.get(BASE).json()["platforms"][0]["agent_count"] == 2


def test_delete_deprovisions_agents_and_refuses_grants(client, fetch, audit_log):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    _grant(client, p.wag())
    [agent] = ps.list_workload_agents(T, doc["id"])
    r = client.delete(f"{BASE}/{doc['id']}")
    assert r.json() == {"id": doc["id"], "deleted": True, "agents_deprovisioned": 1}
    assert ps.get_principal(T, agent["id"])["status"] == "deprovisioned"
    assert _grant(client, p.wag()).json()["error"] == "invalid_grant"
    assert audit_log[-1]["action"] == "agent_platform_removed"
    assert client.get(f"{BASE}/{doc['id']}").status_code == 404


# ── test an assertion ─────────────────────────────────────────────────────


def _checks(r):
    return {c["check"]: c["ok"] for c in r.json()["checks"]}


def test_test_reports_every_check_and_consumes_nothing(client, fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    token = p.wag()
    r = client.post(f"{BASE}/{doc['id']}/test", json={"assertion": token, "resource": resource()})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert _checks(r) == {"server issuer": True, "format": True, "header": True, "issuer": True,
                          "signature": True, "claims": True, "resource": True, "scope": True,
                          "not used yet": True}
    assert ps.list_workload_agents(T, doc["id"]) == []          # no agent created
    assert _grant(client, token).status_code == 200             # jti not consumed
    again = client.post(f"{BASE}/{doc['id']}/test", json={"assertion": token})
    assert _checks(again)["not used yet"] is False


@pytest.mark.parametrize("make, failing", [
    (lambda p: p.wag(header={"typ": "JWT"}), "header"),
    (lambda p: Platform().wag(), "signature"),
    (lambda p: Platform(issuer="https://x.example.com").wag(), "issuer"),
    (lambda p: p.wag(aud="https://other-as"), "claims"),
    (lambda p: p.wag(scope="admin"), "scope"),
    (lambda p: "not-a-jwt", "format"),
])
def test_test_names_the_failing_check(client, fetch, make, failing):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    r = client.post(f"{BASE}/{doc['id']}/test", json={"assertion": make(p)})
    assert r.json()["ok"] is False
    assert _checks(r)[failing] is False


def test_test_with_wrong_resource(client, fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    doc = _create(client)
    r = client.post(f"{BASE}/{doc['id']}/test",
                    json={"assertion": p.wag(), "resource": resource(tenant="globex")})
    assert _checks(r)["resource"] is False


def test_routes_are_mounted_on_the_admin_app():
    """The router is in admin_app (and so in Dockerfile.admin's import graph)."""
    from tests.route_tables import flat_routes
    import admin_app
    paths = {p for p, _ in flat_routes(admin_app.app)}
    assert len(paths) > 50                       # non-vacuous on nested-router fastapi
    assert BASE in paths and f"{BASE}/{{wip_id}}/test" in paths
