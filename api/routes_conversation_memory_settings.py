"""Conversation memory settings for the tenant portal (docs/specs/conversation-memory.md, task 4).

  GET /v1/tenant/me/conversation-memory   the tenant's settings, the checks on offer,
                                          and whether the server kill switch is on
  PUT /v1/tenant/me/conversation-memory   save them (configuration write, audited)

Mounted on both planes. Off the hot path: nothing here runs on
/guardrails/*, cap/mint or tools/call; the input route reads the saved block
from the tenant config it already has. Stored turns are never returned. The
tenant always comes from the authenticated caller.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from core import conversation_memory as cm
from core.auth import audit_actor, get_tenant_from_request, require_config_write
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/conversation-memory", tags=["conversation-memory"])

CHECK_LABELS = {
    "sensitive_identifiers": "Sensitive identifiers",
    "regex_pattern": "Regex patterns",
    "source_code_protection": "Source code protection",
    "keyword_blocklist": "Keyword blocklist",
}


def _view(tenant_id: str, config: dict) -> dict:
    configured = config.get("input_guardrails") or {}
    return {"tenant_id": tenant_id,
            "settings": cm.normalize_settings(config.get(cm.CONFIG_KEY)),
            "checks": [{"name": c, "label": CHECK_LABELS[c],
                        "configured": isinstance(configured.get(c), dict)
                                      and configured[c].get("enabled", True) is not False}
                       for c in cm.JOINED_CHECKS],
            "server_off": cm.kill_switch_on()}


@router.get("")
async def get_settings(request: Request):
    from storage.tenant_store import get_tenant
    tenant_id = get_tenant_from_request(request)
    config = get_tenant(tenant_id)
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return _view(tenant_id, config)


@router.put("")
async def put_settings(request: Request, body: dict = Body(...)):
    from storage.tenant_store import get_tenant, update_tenant
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change conversation memory")
    current = get_tenant(tenant_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    # A partial body changes only the fields it names.
    merged = {**cm.normalize_settings(current.get(cm.CONFIG_KEY)), **(body or {})}
    settings, errors = cm.validate_settings(merged)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "invalid conversation memory settings",
                                                     "errors": errors})
    config = update_tenant(tenant_id, {cm.CONFIG_KEY: settings})
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        log_admin_action(action="tenant_set_conversation_memory",
                         actor=audit_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata={"settings": settings})
    except Exception:
        pass
    return _view(tenant_id, config)
