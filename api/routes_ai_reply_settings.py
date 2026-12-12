"""AI reply inspection settings for the tenant portal (docs/specs/ai-reply-inspection.md, task 2).

  GET /v1/tenant/me/ai-reply-inspection   the tenant's settings, the checks on offer,
                                          and whether the server kill switch is on
  PUT /v1/tenant/me/ai-reply-inspection   save them (configuration write, audited)

Mounted on both planes. Off the hot path: the reply check itself is
POST /guardrails/output with context.source "ai_reply"; nothing here runs on
/guardrails/*, cap/mint or tools/call. The tenant always comes from the
authenticated caller.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from core import ai_reply
from core.auth import audit_actor, get_tenant_from_request, require_config_write
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/ai-reply-inspection", tags=["ai-reply-inspection"])


def _view(tenant_id: str, config: dict) -> dict:
    return {"tenant_id": tenant_id,
            "settings": ai_reply.normalize_settings(config.get(ai_reply.CONFIG_KEY)),
            "checks": [{"name": c, "label": ai_reply.CHECK_LABELS[c]} for c in ai_reply.CHECKS],
            "actions": list(ai_reply.ACTIONS),
            "server_off": ai_reply.kill_switch_on()}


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
    require_config_write(request, tenant_id, "change AI reply inspection")
    current = get_tenant(tenant_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    # A partial body changes only the fields it names.
    merged = {**ai_reply.normalize_settings(current.get(ai_reply.CONFIG_KEY)), **(body or {})}
    settings, errors = ai_reply.validate_settings(merged)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "invalid AI reply settings",
                                                     "errors": errors})
    config = update_tenant(tenant_id, {ai_reply.CONFIG_KEY: settings})
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        log_admin_action(action="tenant_set_ai_reply_inspection",
                         actor=audit_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata={"settings": settings})
    except Exception:
        pass
    return _view(tenant_id, config)
