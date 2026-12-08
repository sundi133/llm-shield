"""The AI inventory (admin plane). Spec: docs/specs/ai-discovery.md, section 4.2.

    GET  /v1/tenant/me/discovery/inventory?kind=&governed=&status=&source=&running=&device=&q=&cursor=&limit=
         device=<hostname>: everything seen or running on that laptop
    GET  /v1/tenant/me/discovery/inventory/{entry_id}   adds pair_list: which user ran it on which device
    PUT  /v1/tenant/me/discovery/inventory/{entry_id}   {status, owner, note}
    POST /v1/tenant/me/discovery/inventory/{entry_id}/actions/{action}
         inspect | block | unblock | route_through_gateway | register | sanction | unsanction | ignore
    GET  /v1/tenant/me/discovery/graph?resource=&client=   client -> MCP server -> resource edges
    GET  /v1/tenant/me/discovery/events
    GET  /v1/tenant/me/discovery/catalog
    PUT  /v1/tenant/me/discovery/catalog/custom          {entries: [...]}
    POST /v1/tenant/me/discovery/import?source=dns_log&format=&name=   body: a CSV or JSON log, up to 20 MB
    GET  /v1/tenant/me/discovery/import/{job_id}

Reads need the tenant; writes go through the config write gate, and actions
that change the device policy (inspect, block, unblock) also through the
registry write gate, like the device policy route. Off the guard path.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from core.auth import get_tenant_from_request, require_config_write
from core.discovery import catalog as cat
from core.discovery import inventory

router = APIRouter(prefix="/v1/tenant/me/discovery", tags=["discovery"])


class Review(BaseModel):
    status: Optional[str] = None
    owner: Optional[str] = Field(None, max_length=200)
    note: Optional[str] = Field(None, max_length=1000)


class CustomCatalog(BaseModel):
    entries: list = Field(default_factory=list)


def _actor(request: Request) -> str:
    from core.auth import audit_actor
    try:
        return audit_actor(request)
    except Exception:
        return ""


@router.get("/inventory")
async def list_inventory(request: Request, kind: str = "", governed: str = "", status: str = "",
                         source: str = "", q: str = "", cursor: int = 0, limit: int = 50,
                         running: str = "", device: str = ""):
    tenant_id = get_tenant_from_request(request)
    try:
        inventory.sync_shield(tenant_id)
    except Exception:
        pass
    return inventory.listing(tenant_id, kind=kind, governed=governed, status=status, source=source,
                             q=q, cursor=max(0, cursor), limit=limit, running=running,
                             device=device[:200])


@router.get("/inventory/{entry_id:path}")
async def get_entry(entry_id: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    entry = inventory.get(tenant_id, entry_id)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"no entry '{entry_id}'")
    subs = sorted(inventory.subjects(tenant_id, entry_id).items(), key=lambda kv: -kv[1])
    ran = sorted(inventory.running_subjects(tenant_id, entry_id).items(), key=lambda kv: -kv[1])
    pairs = inventory.pairs(tenant_id, entry_id)
    return {**entry, "subject_list": [{"subject": s, "last_seen": at} for s, at in subs[:200]],
            "subject_total": len(subs),
            "running_list": [{"subject": s, "last_running": at} for s, at in ran[:200]],
            "running_total": len(ran),
            "pair_list": pairs[:200], "pair_total": len(pairs)}


@router.post("/inventory/{entry_id:path}/actions/{action}")
async def entry_action(entry_id: str, action: str, request: Request):
    """Bring an entry under Shield (spec section 4.3). The MCP and agent actions
    change nothing: they return the registration form, prefilled."""
    from core.discovery import actions
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "act on an AI inventory entry")
    if action in actions.POLICY_ACTIONS:
        from core.auth import require_registry_write
        require_registry_write(request, tenant_id, f"{action} an AI service in the device policy")
    try:
        out = actions.apply(tenant_id, entry_id, action, actor=_actor(request))
    except (actions.ActionError, inventory.InventoryError) as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    if action not in ("route_through_gateway", "register"):
        try:
            from storage.admin_audit import log_admin_action
            log_admin_action(action="ai_inventory_action", actor=_actor(request), tenant_id=tenant_id,
                             after={"entry_id": entry_id, "action": action, "hosts": out.get("hosts", []),
                                    "added": out.get("added", []), "removed": out.get("removed", []),
                                    "status": out["entry"].get("status")})
        except Exception:
            pass
    return out


@router.put("/inventory/{entry_id:path}")
async def review_entry(entry_id: str, body: Review, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "review an AI inventory entry")
    try:
        entry = inventory.review(tenant_id, entry_id, status=body.status, owner=body.owner,
                                 note=body.note, actor=_actor(request))
    except inventory.InventoryError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    if body.status is not None:
        from core.discovery.actions import sync_sanctioned
        sync_sanctioned(tenant_id)
    try:
        from storage.admin_audit import log_admin_action
        log_admin_action(action="ai_inventory_reviewed", actor=_actor(request), tenant_id=tenant_id,
                         after={"entry_id": entry_id, "status": entry.get("status"),
                                "owner": entry.get("owner")})
    except Exception:
        pass
    return entry


@router.get("/graph")
async def mcp_graph(request: Request, resource: str = "", client: str = ""):
    """Which clients use which MCP servers, and what those servers reach
    (docs/specs/discovery-running-mcp-graph-posture.md, task 2). Read only."""
    from core.discovery import graph
    tenant_id = get_tenant_from_request(request)
    return graph.edges(inventory.all_entries(tenant_id), resource=resource[:100], client=client[:100])


@router.get("/events")
async def list_events(request: Request, limit: int = 50):
    tenant_id = get_tenant_from_request(request)
    return {"events": inventory.events(tenant_id, max(1, min(int(limit), 500)))}


@router.get("/catalog")
async def get_catalog(request: Request):
    tenant_id = get_tenant_from_request(request)
    entries = cat.entries(tenant_id)
    return {"version": cat.VERSION, "count": len(entries),
            "custom": [e for e in entries if e.get("custom")],
            "entries": entries, "mcp_config_paths": cat.MCP_CONFIG_PATHS}


@router.put("/catalog/custom")
async def put_custom_catalog(body: CustomCatalog, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change the AI catalog")
    try:
        entries = cat.validate_custom(body.entries)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    from storage.tenant_store import kv_set
    kv_set(f"discovery_catalog:{tenant_id}", entries)
    return {"custom": entries, "count": len(entries)}


@router.post("/import", status_code=202)
async def import_log(request: Request, source: str = "dns_log", format: str = "", name: str = ""):
    """A DNS or firewall log, sent as the request body (CSV with a header row,
    or JSON). Read in the background; poll the returned job."""
    from core.discovery import logs
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "import a network log into the AI inventory")
    if source not in ("dns_log", "proxy"):
        raise HTTPException(status_code=400, detail="source: dns_log (DNS or firewall) or proxy")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > logs.MAX_BYTES:
        raise HTTPException(status_code=413, detail="at most 20 MB per import")
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > logs.MAX_BYTES:
            raise HTTPException(status_code=413, detail="at most 20 MB per import")
    if not data.strip():
        raise HTTPException(status_code=400, detail="send the log as the request body")
    try:
        j = logs.start(tenant_id, bytes(data), source=source, fmt=format.lower(), name=name,
                       actor=_actor(request))
    except logs.LogError as e:
        raise HTTPException(status_code=400, detail=str(e))
    try:
        from storage.admin_audit import log_admin_action
        log_admin_action(action="ai_inventory_log_imported", actor=_actor(request), tenant_id=tenant_id,
                         after={"job_id": j["id"], "source": source, "bytes": j["bytes"], "name": j["name"]})
    except Exception:
        pass
    return j


@router.get("/import/{job_id}")
async def import_status(job_id: str, request: Request):
    from core.discovery import logs
    tenant_id = get_tenant_from_request(request)
    j = logs.job(tenant_id, job_id)
    if j is None:
        raise HTTPException(status_code=404, detail=f"no import '{job_id}'")
    return j
