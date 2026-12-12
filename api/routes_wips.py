"""Trusted agent platforms for the Workload Authorization Grant (admin plane).

    GET    /v1/tenant/me/agent-platforms                  list
    POST   /v1/tenant/me/agent-platforms                  register a platform
    GET    /v1/tenant/me/agent-platforms/{wip_id}         one, with its agents
    PATCH  /v1/tenant/me/agent-platforms/{wip_id}         change (not the issuer)
    POST   /v1/tenant/me/agent-platforms/{wip_id}/disable stop issuing tokens
    POST   /v1/tenant/me/agent-platforms/{wip_id}/enable
    DELETE /v1/tenant/me/agent-platforms/{wip_id}         remove; deprovision its agents
    POST   /v1/tenant/me/agent-platforms/{wip_id}/test    check an assertion, change nothing

A registration is what makes Shield trust an agent platform's WAGs
(core/oauth/wag.py), so changes need a portal administrator when the caller is
a signed-in person and pass the registry write gate when it is a key, exactly
as for service accounts (api/routes_principals.py). Every change is audited.
404 unless SHIELD_WAG_ENABLED=on. Off the guard path.

Spec: docs/specs/workload-authz-grant.md (§4.3, task 3)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from core.auth import get_tenant_from_request


def _require_enabled() -> None:
    from core.oauth.wag import enabled
    if not enabled():
        raise HTTPException(status_code=404, detail="Not Found")


router = APIRouter(prefix="/v1/tenant/me/agent-platforms", tags=["agent-platforms"],
                   dependencies=[Depends(_require_enabled)])

_MAX_ROLES = 20


class _Options(BaseModel):
    model_config = ConfigDict(extra="forbid")

    keys: Optional[dict] = None
    tenant_claim: Optional[dict] = None
    default_roles: Optional[list[str]] = Field(None, max_length=_MAX_ROLES)
    role_claim: Optional[str] = Field(None, max_length=64)
    allowed_roles: Optional[list[str]] = Field(None, max_length=_MAX_ROLES)
    allowed_scopes: Optional[list[str]] = Field(None, max_length=50)
    allowed_resources: Optional[list[str]] = Field(None, max_length=50)
    new_agents: Optional[str] = None
    max_agents: Optional[int] = None
    max_assertion_ttl: Optional[int] = None


class PlatformCreate(_Options):
    name: str = Field(..., min_length=1, max_length=120)
    issuer: str = Field(..., min_length=1, max_length=512)
    keys: dict


class PlatformUpdate(_Options):
    name: Optional[str] = Field(None, min_length=1, max_length=120)


class DisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suspend_agents: bool = False


class TestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assertion: str = Field(..., min_length=1, max_length=16 * 1024)
    resource: str = Field("", max_length=2048)


def _admin(request: Request, action: str) -> str:
    """The tenant, for a change: a signed-in person must be a portal
    administrator, and a key must pass the registry write gate (the same rule
    as service accounts in api/routes_principals.py)."""
    from core.auth import require_portal_admin, require_registry_write
    tenant_id = get_tenant_from_request(request)
    require_portal_admin(request)
    require_registry_write(request, tenant_id, action=action)
    return tenant_id


def _audit(request: Request, tenant_id: str, action: str, after: dict) -> None:
    from api.routes_principals import _audit as principals_audit
    principals_audit(request, tenant_id, action, after)


def _fields(body: BaseModel) -> dict:
    from api.routes_principals import _roles
    data = body.model_dump(exclude_unset=True)
    for name in ("default_roles", "allowed_roles"):
        if data.get(name) is not None:
            data[name] = _roles(data[name])
    return data


def _view(doc: dict) -> dict:
    """The registration, with inline keys shown by id and type only."""
    out = dict(doc)
    keys = dict(doc.get("keys") or {})
    if keys.get("mode") == "jwks":
        keys["jwks"] = {"keys": [{k: v for k, v in (key or {}).items()
                                  if k in ("kid", "kty", "alg", "crv", "use")}
                                 for key in (keys.get("jwks") or {}).get("keys", [])]}
    out["keys"] = keys
    return out


def _get(tenant_id: str, wip_id: str) -> dict:
    from storage.wip_store import get_wip
    doc = get_wip(tenant_id, wip_id)
    if doc is None:
        raise HTTPException(status_code=404, detail="no such agent platform")
    return doc


def _store_errors(fn, *args, **kwargs):
    from storage.wip_store import WIPConflict
    try:
        return fn(*args, **kwargs)
    except WIPConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("")
async def list_platforms(request: Request):
    from storage.principal_store import list_workload_agents
    from storage.wip_store import list_wips
    tenant_id = get_tenant_from_request(request)
    out = []
    for doc in list_wips(tenant_id):
        out.append({**_view(doc),
                    "agent_count": len(list_workload_agents(tenant_id, doc["id"]))})
    out.sort(key=lambda d: d.get("name", "").lower())
    return {"platforms": out, "count": len(out)}


@router.post("", status_code=201)
async def create_platform(body: PlatformCreate, request: Request):
    from core.auth import audit_actor
    from storage.wip_store import create_wip
    tenant_id = _admin(request, "register an agent platform")
    data = _fields(body)
    doc = _store_errors(create_wip, tenant_id, created_by=audit_actor(request, tenant_id), **data)
    _audit(request, tenant_id, "agent_platform_created",
           {"wip_id": doc["id"], "name": doc["name"], "issuer": doc["issuer"],
            "key_mode": doc["keys"]["mode"], "default_roles": doc["default_roles"]})
    return _view(doc)


@router.get("/{wip_id}")
async def get_platform(wip_id: str, request: Request):
    from api.routes_principals import _view as principal_view
    from storage.principal_store import list_workload_agents
    tenant_id = get_tenant_from_request(request)
    doc = _get(tenant_id, wip_id)
    agents = list_workload_agents(tenant_id, wip_id)
    agents.sort(key=lambda d: d.get("last_seen_at") or 0, reverse=True)
    return {**_view(doc), "agent_count": len(agents),
            "agents": [principal_view(a) for a in agents[:20]]}


@router.patch("/{wip_id}")
async def update_platform(wip_id: str, body: PlatformUpdate, request: Request):
    from storage.wip_store import update_wip
    tenant_id = _admin(request, "change an agent platform")
    before = _get(tenant_id, wip_id)
    data = _fields(body)
    doc = _store_errors(update_wip, tenant_id, wip_id, **data)
    _audit(request, tenant_id, "agent_platform_updated",
           {"wip_id": wip_id, "changed": sorted(data),
            "before": {k: before.get(k) for k in data if k != "keys"},
            "after": {k: doc.get(k) for k in data if k != "keys"}})
    return _view(doc)


async def _suspend_agents(tenant_id: str, wip_id: str) -> int:
    from core.principal_lifecycle import change_status
    from storage.principal_store import STATUS_ACTIVE, list_workload_agents
    n = 0
    for agent in list_workload_agents(tenant_id, wip_id):
        if agent.get("status") == STATUS_ACTIVE:
            await change_status(tenant_id, agent["id"], "suspended")
            n += 1
    return n


@router.post("/{wip_id}/disable")
async def disable_platform(wip_id: str, request: Request,
                           body: Optional[DisableRequest] = None):
    """New tokens are refused for every agent of the platform. Tokens already
    issued live out their at most 600 s unless `suspend_agents` is set, which
    also suspends each agent (refused at the gateway within 15 s)."""
    from storage.wip_store import set_wip_status
    tenant_id = _admin(request, "disable an agent platform")
    _get(tenant_id, wip_id)
    set_wip_status(tenant_id, wip_id, "disabled")
    suspended = await _suspend_agents(tenant_id, wip_id) if body and body.suspend_agents else 0
    _audit(request, tenant_id, "agent_platform_disabled",
           {"wip_id": wip_id, "agents_suspended": suspended})
    return {"id": wip_id, "status": "disabled", "agents_suspended": suspended}


@router.post("/{wip_id}/enable")
async def enable_platform(wip_id: str, request: Request):
    """Resumes token issuance. Agents suspended with the platform stay
    suspended; reactivate them in People."""
    from storage.wip_store import set_wip_status
    tenant_id = _admin(request, "enable an agent platform")
    _get(tenant_id, wip_id)
    set_wip_status(tenant_id, wip_id, "active")
    _audit(request, tenant_id, "agent_platform_enabled", {"wip_id": wip_id})
    return {"id": wip_id, "status": "active"}


@router.delete("/{wip_id}")
async def delete_platform(wip_id: str, request: Request):
    """Remove the registration. Its agents are deprovisioned, not deleted, so
    the audit trail still names them."""
    from core.oauth.wag import remove_platform
    tenant_id = _admin(request, "remove an agent platform")
    doc = _get(tenant_id, wip_id)
    out = await remove_platform(tenant_id, wip_id)
    _audit(request, tenant_id, "agent_platform_removed",
           {"wip_id": wip_id, "name": doc.get("name"), "issuer": doc.get("issuer"), **out})
    return {"id": wip_id, **out}


@router.post("/{wip_id}/test")
async def test_assertion(wip_id: str, body: TestRequest, request: Request) -> Any:
    """Check a WAG against this registration and report each check. Consumes
    nothing, creates no agent and issues no token. Administrators only, since
    it can make Shield fetch the platform's keys."""
    from core.oauth.wag import check_assertion
    tenant_id = _admin(request, "test an agent platform assertion")
    doc = _get(tenant_id, wip_id)
    return await check_assertion(doc, body.assertion, body.resource.strip())
