"""Unknown AI sites (admin plane). Spec: docs/specs/unknown-ai-sites.md, task 3.

    GET  /v1/tenant/me/discovery/unknown-ai?status=pending|ai|not_ai|added|blocked
    POST /v1/tenant/me/discovery/unknown-ai/{domain}/decision   {"decision": "add|block|not_ai"}
    GET  /v1/tenant/me/discovery/unknown-ai/settings
    PUT  /v1/tenant/me/discovery/unknown-ai/settings            partial body: only named fields change

Reads need the tenant. Decisions and settings go through the config write
gate; add and block change the device policy, so they also go through the
registry write gate, like the AI Inventory's inspect and block. Each change
is audited and sends policy_changed. Off the guard path.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from core.auth import audit_actor, get_tenant_from_request, require_config_write
from core.discovery import unknown_ai as ua
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/discovery/unknown-ai", tags=["discovery"])


def _settings_view(config: dict) -> dict:
    from core.discovery import classify
    disc = config.get("discovery") if isinstance(config.get("discovery"), dict) else {}
    return {"settings": ua.normalize_settings(disc.get("unknown_ai")), "server_off": ua.kill_switch_on(),
            "probe_off": not classify.probe_enabled()}


def _audit(request: Request, tenant_id: str, action: str, metadata: dict) -> None:
    try:
        log_admin_action(action=action, actor=audit_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "", metadata=metadata)
    except Exception:
        pass


async def _policy_changed(tenant_id: str, payload: dict) -> None:
    try:
        import asyncio
        from core.discovery.notify import _enabled
        if _enabled():
            from core.webhook_dispatcher import dispatch_event
            asyncio.get_running_loop().create_task(dispatch_event(tenant_id, "policy_changed", payload))
    except Exception:
        pass


@router.get("/settings")
async def get_settings(request: Request):
    from storage.tenant_store import get_tenant
    tenant_id = get_tenant_from_request(request)
    config = get_tenant(tenant_id)
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return _settings_view(config)


@router.put("/settings")
async def put_settings(request: Request, body: dict = Body(...)):
    from storage.tenant_store import get_tenant, update_tenant
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change unknown AI discovery")
    current = get_tenant(tenant_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    disc = dict(current.get("discovery") or {}) if isinstance(current.get("discovery"), dict) else {}
    merged = {**ua.normalize_settings(disc.get("unknown_ai")), **(body or {})}
    if isinstance((body or {}).get("sources"), dict):
        merged["sources"] = {**ua.normalize_settings(disc.get("unknown_ai"))["sources"], **body["sources"]}
    settings, errors = ua.validate_settings(merged)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "invalid unknown AI discovery settings",
                                                     "errors": errors})
    config = update_tenant(tenant_id, {"discovery": {**disc, "unknown_ai": settings}})
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    _audit(request, tenant_id, "tenant_set_unknown_ai_discovery", {"settings": settings})
    await _policy_changed(tenant_id, {"what": "unknown_ai_discovery", "enabled": settings["enabled"]})
    return _settings_view(config)


@router.get("")
async def list_sites(request: Request, status: str = ""):
    tenant_id = get_tenant_from_request(request)
    if status and status not in ua.STATUSES:
        raise HTTPException(status_code=422, detail=f"status: one of {', '.join(ua.STATUSES)}")
    return {"rows": ua.listing(tenant_id, status=status), "dropped": ua.dropped_count(tenant_id),
            "server_off": ua.kill_switch_on()}


@router.post("/{domain}/decision")
async def decide(domain: str, request: Request, body: dict = Body(...)):
    tenant_id = get_tenant_from_request(request)
    decision = str((body or {}).get("decision") or "")
    require_config_write(request, tenant_id, "decide on an unknown AI site")
    if decision in ("add", "block"):
        from core.auth import require_registry_write
        require_registry_write(request, tenant_id, f"{decision} an AI site in the device policy")
    try:
        out = ua.decide(tenant_id, domain, decision, actor=audit_actor(request, tenant_id))
    except ua.DecisionError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    _audit(request, tenant_id, "unknown_ai_decision", out)
    if decision in ("add", "block"):
        await _policy_changed(tenant_id, {"what": "unknown_ai_decision", "domain": out["domain"],
                                          "decision": decision, "hosts": out.get("hosts", [])})
    return out
