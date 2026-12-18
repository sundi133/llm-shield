"""Webhook management routes — CRUD for webhook endpoint configurations."""

from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel, Field
from typing import Optional, List

from core.auth import require_config_write, verify_tenant_path_access
from core.url_safety import UnsafeURLError, validate_outbound_url
from storage.webhook_store import (
    create_webhook,
    get_webhooks,
    get_webhook,
    update_webhook,
    delete_webhook,
)
from storage.admin_audit import log_admin_action

router = APIRouter(
    prefix="/v1/shield/webhooks",
    tags=["webhooks"],
    dependencies=[Depends(verify_tenant_path_access)],
)


def _validate_webhook_url(url: str) -> None:
    """Reject webhook URLs that target internal/metadata addresses (SSRF).

    Webhooks legitimately call arbitrary external endpoints, so we use
    the network-level filter (block private/loopback/link-local/metadata
    + non-http(s) schemes) rather than the LLM-provider allowlist.

    Boundary check only (resolve_dns=False): catches bad schemes and
    internal IP literals/metadata hosts without depending on DNS being
    reachable. The dispatcher re-validates with full DNS resolution
    immediately before each delivery, which is the real SSRF guarantee.
    """
    try:
        validate_outbound_url(url, purpose="webhook", resolve_dns=False)
    except UnsafeURLError:
        raise HTTPException(
            status_code=400,
            detail="Webhook URL is not allowed (must be a public http(s) endpoint)",
        )

# Supported event types
VALID_EVENTS = [
    # AI agent detection (docs/specs/agent-impersonation-defense.md 5.3):
    # a fleet's indicators were published, and its indicators lapsed.
    # Only sent when an indicator type is in enforce mode.
    "agent_fleet.indicators",
    "agent_fleet.ended",
    # A proven agent's address was published (docs/specs/
    # agent-detection-proof-enforcement.md). Only when ip is enforced; the
    # addresses only with the tenant's events_include_ip setting.
    "agent_detection.indicator",
    # An AI agent was detected (caught by proof, Likely AI agent, a new fleet,
    # optionally Needs review), as one digest per window. Sent in watch mode
    # too, only when the tenant turns notifications on; never an address.
    # Spec: docs/specs/agent-detection-notifications.md
    "agent_detection.detected",
    "guardrail_blocked",
    # A prompt or file the browser extension sent and Shield blocked
    # (core/browser_alerts.py, NDML RFP AG-47).
    "browser_blocked",
    # A file downloaded from an AI site that was warned, blocked, a risky
    # script, or flagged by Defender (core/ai_download.py, NDML RFP AG-26).
    "ai_download_flagged",
    "tool_disabled",
    "tool_enabled",
    "policy_changed",
    "budget_exceeded",
    "shadow_agent_detected",
    "aibom_drift_detected",
    "exception_requested",
    "exception_decided",
    # A tool policy check could not run (model error, timeout, no verdict).
    # At most one per tenant per side per 5 minutes per worker, with a count.
    # Spec: docs/specs/tool-policy-fail-safe.md
    "check_unavailable",
    # A new AI app, agent, MCP server or service that is not under Shield, or
    # one marked unsanctioned seen again. Spec: docs/specs/ai-discovery.md
    "ai_discovered",
    # A model routing target's circuit opened after repeated failures. At most
    # once per target per 10 minutes per process.
    # Spec: docs/specs/gateway-routing-failover.md
    "gateway_target_down",
    # A device DLP agent blocked a prompt. At most one per device and category
    # per 5 minutes; never the prompt. Spec: docs/specs/device-block-and-stop-alerts.md
    "device_dlp_blocked",
    # A device agent was stopped, restarted without a reboot, lost the system
    # proxy setting, or went silent (opt-in); and 'returned' when healthy again.
    "device_agent_alert",
    # An AI site that is not in the catalog was seen and classified as AI.
    # Once per domain per tenant. Spec: docs/specs/unknown-ai-sites.md
    "unknown_ai_detected",
]


def _actor_from_request(request: Request) -> str:
    import hashlib
    key = (
        request.headers.get("X-Admin-Key") or
        request.headers.get("X-API-Key") or
        request.headers.get("Authorization", "").replace("Bearer ", "")
    )
    if not key:
        return "unknown"
    return f"user:{hashlib.sha256(key.encode()).hexdigest()[:12]}"


def _source_ip(request: Request) -> str:
    return request.client.host if request.client else ""


class WebhookCreateRequest(BaseModel):
    url: str = Field(..., description="HTTPS endpoint URL to receive events")
    secret: str = Field("", description="Shared secret for HMAC-SHA256 signature verification")
    events: List[str] = Field(..., description="Event types to subscribe to")
    enabled: bool = Field(True, description="Whether webhook is active")


class WebhookUpdateRequest(BaseModel):
    url: Optional[str] = None
    secret: Optional[str] = None
    events: Optional[List[str]] = None
    enabled: Optional[bool] = None


@router.post("/{tenant_id}")
async def create_webhook_endpoint(tenant_id: str, body: WebhookCreateRequest, request: Request):
    """Create a new webhook for a tenant."""
    require_config_write(request, tenant_id, "create a webhook")
    # Validate event types
    invalid = [e for e in body.events if e not in VALID_EVENTS]
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid event types: {invalid}. Valid: {VALID_EVENTS}"
        )

    _validate_webhook_url(body.url)

    webhook = create_webhook(tenant_id, body.model_dump())

    log_admin_action(
        action="create_webhook",
        actor=_actor_from_request(request),
        tenant_id=tenant_id,
        source_ip=_source_ip(request),
        after={"webhook_id": webhook["webhook_id"], "url": body.url, "events": body.events},
    )

    return {"status": "created", "tenant_id": tenant_id, "webhook": webhook}


@router.get("/{tenant_id}")
async def list_webhooks_endpoint(tenant_id: str):
    """List all webhooks for a tenant."""
    webhooks = get_webhooks(tenant_id)
    # Redact secrets in response
    safe_webhooks = []
    for wh in webhooks:
        wh_copy = dict(wh)
        if wh_copy.get("secret"):
            wh_copy["secret"] = "***"
        safe_webhooks.append(wh_copy)

    return {"tenant_id": tenant_id, "webhooks": safe_webhooks, "count": len(safe_webhooks)}


@router.get("/{tenant_id}/{webhook_id}")
async def get_webhook_endpoint(tenant_id: str, webhook_id: str):
    """Get a specific webhook configuration."""
    webhook = get_webhook(tenant_id, webhook_id)
    if not webhook:
        raise HTTPException(status_code=404, detail=f"Webhook '{webhook_id}' not found")

    # Redact secret
    wh_copy = dict(webhook)
    if wh_copy.get("secret"):
        wh_copy["secret"] = "***"
    return wh_copy


@router.put("/{tenant_id}/{webhook_id}")
async def update_webhook_endpoint(
    tenant_id: str, webhook_id: str, body: WebhookUpdateRequest, request: Request
):
    """Update a webhook configuration."""
    require_config_write(request, tenant_id, "change a webhook")
    if body.events:
        invalid = [e for e in body.events if e not in VALID_EVENTS]
        if invalid:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid event types: {invalid}. Valid: {VALID_EVENTS}"
            )

    if body.url is not None:
        _validate_webhook_url(body.url)

    updates = body.model_dump(exclude_none=True)
    updated = update_webhook(tenant_id, webhook_id, updates)

    if not updated:
        raise HTTPException(status_code=404, detail=f"Webhook '{webhook_id}' not found")

    log_admin_action(
        action="update_webhook",
        actor=_actor_from_request(request),
        tenant_id=tenant_id,
        source_ip=_source_ip(request),
        after={"webhook_id": webhook_id, "updated_fields": list(updates.keys())},
    )

    return {"status": "updated", "tenant_id": tenant_id, "webhook": updated}


@router.delete("/{tenant_id}/{webhook_id}")
async def delete_webhook_endpoint(tenant_id: str, webhook_id: str, request: Request):
    """Delete a webhook configuration."""
    require_config_write(request, tenant_id, "delete a webhook")
    deleted = delete_webhook(tenant_id, webhook_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Webhook '{webhook_id}' not found")

    log_admin_action(
        action="delete_webhook",
        actor=_actor_from_request(request),
        tenant_id=tenant_id,
        source_ip=_source_ip(request),
        after={"webhook_id": webhook_id},
    )

    return {"status": "deleted", "tenant_id": tenant_id, "webhook_id": webhook_id}
