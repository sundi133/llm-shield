"""A WAG-derived token at the MCP gateway (task 2, end to end in process).

Agent platform -> WAG -> /oauth/token -> token -> tools/call on the real
MCPGatewayRouter with a fake upstream, on a "verified callers only" route.
Case ids (E1..) match docs/specs/workload-authz-grant.md §8.4.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routes_mcp_gateway_server as srv
import core.mcp.principal as mcp_principal
import storage.principal_store as ps
import storage.wip_store as wip_store
from api.routes_oauth import router as oauth_router
from core.mcp.gateway import MCPGatewayRouter
from core.oauth import wag
from storage import mcp_gateway_store as gstore
from tests.wag_helpers import GATEWAY, GRANT, JWKS_URI, SHIELD, FakeFetch, Platform, register, resource

TENANT, ROUTE = "acme", "drive"
URL = resource(TENANT, ROUTE)
PATH = f"/gateway/t/{TENANT}/{ROUTE}/mcp"


@pytest.fixture(autouse=True)
def env(monkeypatch):
    from storage.tenant_store import _fallback_store
    import storage.revocation as rev
    import storage.tenant_store as ts

    def _clear():
        for k in [k for k in _fallback_store if k.startswith(
                ("principal", "shield:", "mcp_gateway:", "wip_agents:"))]:
            del _fallback_store[k]
        wip_store.clear_for_tests()
        wag.clear_cache_for_tests()
        mcp_principal.clear_cache()
    _clear()
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", SHIELD)
    monkeypatch.setenv("SHIELD_PUBLIC_GATEWAY_URL", GATEWAY)
    for name in ("SHIELD_MCP_REQUIRE_VERIFIED", "SHIELD_MCP_AUTH_CHALLENGE",
                 "SHIELD_MCP_AUDIT", "SHIELD_PUBLIC_BASE_URL", "SHIELD_WAG_JTI_REPLAY"):
        monkeypatch.delenv(name, raising=False)
    for mod in (ts, ps, rev, wip_store):
        monkeypatch.setattr(mod, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "resolve_tenant_by_api_key", lambda k: "")
    yield
    _clear()


@pytest.fixture
def platform(monkeypatch):
    f = FakeFetch()
    monkeypatch.setattr(wag, "_http_get_json", f)
    p = Platform()
    f.docs[JWKS_URI] = p.jwks()
    p.reg = register(TENANT, p, default_roles=["analyst"])
    gstore.set_upstream(TENANT, ROUTE, {"route": ROUTE, "transport": "http",
                                        "url": "https://upstream.test/mcp",
                                        "isolation_ack": True,
                                        "require_verified_identity": True})
    return p


class _Upstream:
    def __init__(self):
        self.contacts, self.headers, self.identities = [], [], []

    async def factory(self, cfg, tenant_id):
        self.headers.append(dict(cfg.get("headers") or {}))
        outer = self

        class _Proxy:
            async def call_tool(self, name, arguments, **kw):
                # What the enforced proxy writes to the audit row as "identity"
                # (core/mcp/gateway.py reads current_caller().audit_fields()).
                caller = mcp_principal.current_caller()
                outer.identities.append(caller.audit_fields() if caller else None)
                outer.contacts.append(("tools/call", name))
                return {"content": [{"type": "text", "text": "ok"}], "isError": False}

            async def list_tools(self, **kw):
                return [{"name": "list_recent_files"}]
        return _Proxy()


@pytest.fixture
def upstream(monkeypatch):
    up = _Upstream()
    monkeypatch.setattr(srv, "gateway_router", MCPGatewayRouter(proxy_factory=up.factory))
    return up


@pytest.fixture
def audit(monkeypatch):
    entries = []

    class _Logger:
        async def log(self, entry):
            entries.append(entry)
    import storage.audit_log as al
    monkeypatch.setattr(al, "audit_logger", _Logger())
    return entries


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(srv.router)
    app.include_router(oauth_router)
    return TestClient(app)


def _token(client, platform, res=URL, **claims):
    r = client.post("/oauth/token", data={"grant_type": GRANT, "resource": res,
                                          "assertion": platform.wag(**claims)})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _call(client, token, path=PATH, **headers):
    return client.post(path, headers={"Authorization": f"Bearer {token}", **headers}, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "list_recent_files", "arguments": {}}})


def test_e1_agent_is_a_verified_caller_with_its_own_identity(client, platform, upstream):
    token = _token(client, platform, nickname="nightly")
    r = _call(client, token, **{"X-User-Role": "admin"})
    assert r.status_code == 200, r.text
    assert upstream.contacts == [("tools/call", "list_recent_files")]
    assert upstream.headers[0]["X-User-Role"] == "analyst"      # not the header's "admin"
    ident = upstream.identities[-1]
    assert ident["identity_method"] == "oauth_workload_agent" and ident["verified"] is True
    assert ident["principal_type"] == "workload_agent"
    assert ident["principal_id"].startswith("wag_")
    assert ident["wip_id"] == platform.reg["id"] and ident["wag_sub"] == "agent-001"
    assert ident["agent_nickname"] == "nightly"
    assert ident["role_override_refused"] is True


def test_e2_token_is_refused_on_another_route(client, platform, upstream):
    gstore.set_upstream(TENANT, "other", {"route": "other", "transport": "http",
                                          "url": "https://upstream.test/mcp",
                                          "isolation_ack": True,
                                          "require_verified_identity": True})
    token = _token(client, platform)
    r = _call(client, token, path=f"/gateway/t/{TENANT}/other/mcp")
    assert r.status_code == 401
    assert upstream.contacts == []


def test_e3_suspending_the_agent_refuses_its_token(client, platform, upstream):
    token = _token(client, platform)
    assert _call(client, token).status_code == 200
    pid = ps.find_workload_agent(TENANT, platform.reg["id"], "agent-001")["id"]
    from core.principal_lifecycle import change_status
    asyncio.run(change_status(TENANT, pid, "suspended"))
    mcp_principal.clear_cache()            # the 15 s principal cache has expired
    assert _call(client, token).status_code == 401
    assert upstream.contacts == [("tools/call", "list_recent_files")]


def test_e3_other_agents_of_the_platform_keep_working(client, platform, upstream):
    t1 = _token(client, platform, sub="agent-1")
    t2 = _token(client, platform, sub="agent-2")
    pid = ps.find_workload_agent(TENANT, platform.reg["id"], "agent-1")["id"]
    ps.set_status(TENANT, pid, "suspended")
    mcp_principal.clear_cache()
    assert _call(client, t1).status_code == 401
    assert _call(client, t2).status_code == 200


def test_e4_revoked_token_is_refused(client, platform, upstream):
    token = _token(client, platform)
    r = client.post("/oauth/revoke", data={"token": token, "token_type_hint": "access_token"})
    assert r.status_code == 200
    assert _call(client, token).status_code == 401


def test_e6_existing_principal_tokens_keep_their_method(client, platform, upstream):
    from core.oauth.authz_server import issue_access_token
    sa = ps.create_service_account(TENANT, name="ci", roles=["analyst"])
    tok = issue_access_token(client_id="c", scope="mcp", tenant_id=TENANT, user_sub=sa["id"],
                             audience=URL, extra_claims={"ptype": "service_account",
                                                         "roles": ["analyst"], "email": ""})
    assert _call(client, tok).status_code == 200
    ident = upstream.identities[-1]
    assert ident["identity_method"] == "oauth_service_account"
    assert "wip_id" not in ident
