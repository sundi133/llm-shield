"""Copy and paste controls settings (docs/specs/clipboard-copy-controls.md, task 2).

  GET /v1/tenant/me/copy-controls     the tenant's settings and what is on offer
  PUT /v1/tenant/me/copy-controls     save them (configuration write, audited)
      (router: both planes, the portal card)

  GET /v1/tenant/me/download-controls downloads from AI sites
  PUT /v1/tenant/me/download-controls (docs/specs/ai-download-controls.md)
      (download_router: both planes, the portal card)

  GET /v1/shield/extension-settings   what the browser extension needs to know:
                                      copy controls, download controls and
                                      the AI reply settings
      (edge_router: data plane only)

Off the hot path: nothing here runs on /guardrails/*, cap/mint or tools/call,
and the extension caches the settings answer for ttl_s. The tenant always
comes from the authenticated caller. Nothing in the answers is secret.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from core import ai_download as dl
from core import ai_reply
from core import copy_controls as cc
from core.auth import audit_actor, get_tenant_from_request, require_config_write
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/copy-controls", tags=["copy-controls"])
edge_router = APIRouter(prefix="/v1/shield", tags=["copy-controls"])
download_router = APIRouter(prefix="/v1/tenant/me/download-controls", tags=["download-controls"])

SETTINGS_TTL_S = 600
APP_LABELS = {"outlook": "Outlook on the web", "teams": "Teams", "gmail": "Gmail",
              "sharepoint": "SharePoint and OneDrive", "slack": "Slack",
              "atlassian": "Jira and Confluence"}


def _tenant(request: Request) -> tuple[str, dict]:
    from storage.tenant_store import get_tenant
    tenant_id = get_tenant_from_request(request)
    config = get_tenant(tenant_id)
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return tenant_id, config


def _view(tenant_id: str, config: dict) -> dict:
    return {"tenant_id": tenant_id,
            "settings": cc.normalize_settings(config.get(cc.CONFIG_KEY)),
            "actions": list(cc.ACTIONS),
            "apps": [{"name": a, "label": APP_LABELS[a], "hosts": cc.APPS[a]} for a in cc.APPS],
            "server_off": cc.kill_switch_on()}


@router.get("")
async def get_settings(request: Request):
    return _view(*_tenant(request))


@router.put("")
async def put_settings(request: Request, body: dict = Body(...)):
    from storage.tenant_store import update_tenant
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change copy and paste controls")
    _, current = _tenant(request)
    # A partial body changes only what it names, one level deep.
    merged = cc.normalize_settings(current.get(cc.CONFIG_KEY))
    for k, v in (body or {}).items():
        merged[k] = {**merged[k], **v} if isinstance(merged.get(k), dict) and isinstance(v, dict) else v
    settings, errors = cc.validate_settings(merged)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "invalid copy and paste settings",
                                                     "errors": errors})
    config = update_tenant(tenant_id, {cc.CONFIG_KEY: settings})
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        log_admin_action(action="tenant_set_copy_controls",
                         actor=audit_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata={"settings": settings})
    except Exception:
        pass
    return _view(tenant_id, config)


@edge_router.get("/extension-settings")
async def extension_settings(request: Request):
    """The same answer for every caller of a tenant. A switched-off server or
    tenant answers enabled: false."""
    _, config = _tenant(request)
    copy = cc.normalize_settings(config.get(cc.CONFIG_KEY))
    if cc.kill_switch_on():
        copy["enabled"] = False
    reply = ai_reply.normalize_settings(config.get(ai_reply.CONFIG_KEY))
    downloads = dl.normalize_settings(config.get(dl.CONFIG_KEY))
    if dl.kill_switch_on():
        downloads["enabled"] = False
    return {"copy_controls": {**copy, "app_hosts": {a: cc.APPS[a] for a in copy["paste_into_apps"]["apps"]}},
            "download_controls": downloads,
            "ai_reply_inspection": {"enabled": reply["enabled"] and not ai_reply.kill_switch_on(),
                                    "action": reply["action"],
                                    "hold_while_streaming": reply["hold_while_streaming"]},
            "ttl_s": SETTINGS_TTL_S}


# ── Downloads from AI sites (docs/specs/ai-download-controls.md, task 1) ────

def _download_view(tenant_id: str, config: dict) -> dict:
    return {"tenant_id": tenant_id,
            "settings": dl.normalize_settings(config.get(dl.CONFIG_KEY)),
            "actions": list(dl.ACTIONS),
            "kinds": {k: list(v) for k, v in dl.KIND_EXTS.items()},
            "server_off": dl.kill_switch_on()}


@download_router.get("")
async def get_download_settings(request: Request):
    return _download_view(*_tenant(request))


@download_router.put("")
async def put_download_settings(request: Request, body: dict = Body(...)):
    from storage.tenant_store import update_tenant
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change download controls")
    _, current = _tenant(request)
    merged = {**dl.normalize_settings(current.get(dl.CONFIG_KEY)), **(body or {})}
    settings, errors = dl.validate_settings(merged)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "invalid download settings",
                                                     "errors": errors})
    config = update_tenant(tenant_id, {dl.CONFIG_KEY: settings})
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        log_admin_action(action="tenant_set_download_controls",
                         actor=audit_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata={"settings": settings})
    except Exception:
        pass
    return _download_view(tenant_id, config)
