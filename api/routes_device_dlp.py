"""Device DLP policy: tenant API (both planes) and the signed bundle (data plane).

Spec: docs/specs/device-dlp-agent.md §5.1, §6. Off the hot path: nothing here
runs on /guardrails/*, cap/mint or tools/call. Agents poll the bundle with
ETag/304; the decision itself runs on the laptop.

  /v1/tenant/me/dlp-policy            GET, PUT; POST /validate
  /v1/edge/dlp-bundle?fleet=          signed bundle (data plane only)

The tenant always comes from the authenticated key. Writes go through the
registry write gate (SHIELD_REGISTRY_WRITE_SCOPE): a device's own key must not
be able to loosen the policy it is held to.
"""

from __future__ import annotations

import hashlib
import os

from fastapi import APIRouter, Body, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse

from core.auth import get_tenant_from_request, require_registry_write
from core.dlp import device_store
from core.dlp.device_policy import PolicyError, for_fleet, policy_hash, valid_fleet, validate_policy
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/dlp-policy", tags=["device-dlp"])


def _audit(request: Request, action: str, tenant_id: str, metadata: dict) -> None:
    try:
        log_admin_action(action=action, actor=f"tenant:{tenant_id}", tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata=metadata)
    except Exception:
        pass


def _actor(request: Request, tenant_id: str) -> str:
    try:
        from core.auth import portal_principal
        principal = portal_principal(request)
    except Exception:
        principal = None
    if principal:
        return f"user:{principal.get('email') or principal.get('sub') or '?'}"
    return f"tenant:{tenant_id}"


def _load(tenant_id: str) -> tuple[dict, dict]:
    """(policy, meta). 409 when the stored policy no longer validates: laptops
    keep their last good bundle rather than receive a broken one."""
    try:
        rec = device_store.get_record(tenant_id)
    except PolicyError as e:
        raise HTTPException(status_code=409, detail={
            "message": "stored DLP policy no longer validates; save it again", "errors": e.errors})
    if rec is None:
        return device_store.get_policy(tenant_id), {"stored": False}
    return rec["policy"], {"stored": True, "updated_at": rec.get("updated_at"),
                           "updated_by": rec.get("updated_by", "")}


@router.get("")
async def get_dlp_policy(request: Request):
    tenant_id = get_tenant_from_request(request)
    policy, meta = _load(tenant_id)
    return {"tenant_id": tenant_id, "policy": policy, "hash": policy_hash(policy), **meta}


@router.post("/validate")
async def validate_dlp_policy(request: Request, policy: dict = Body(...)):
    get_tenant_from_request(request)
    try:
        normalized = validate_policy(policy)
    except PolicyError as e:
        return {"valid": False, "errors": e.errors, "policy": None}
    return {"valid": True, "errors": [], "policy": normalized, "hash": policy_hash(normalized)}


@router.get("/signing-key")
async def dlp_signing_key(request: Request):
    """The public key laptops pin, for the MDM settings profile (PinnedPublicKey).
    Copied into MDM by an admin, out of band: an agent that fetched its trust
    anchor over the network would trust whoever answered."""
    from core.embodied import bundle as edge_bundle
    get_tenant_from_request(request)
    key = edge_bundle.public_key_hex()
    if key is None:
        raise HTTPException(status_code=503, detail="bundle signing is not configured on this "
                                                    "Shield (SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY)")
    return {"kid": edge_bundle.kid(), "public_key_hex": key,
            "note": "Put this in the MDM settings as PinnedPublicKey. Never fetch it at runtime."}


@router.put("")
async def put_dlp_policy(request: Request, policy: dict = Body(...)):
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "change the device DLP policy")
    try:
        normalized = device_store.save_policy(tenant_id, policy, actor=_actor(request, tenant_id))
    except PolicyError as e:
        raise HTTPException(status_code=422, detail={"message": "invalid DLP policy",
                                                     "errors": e.errors})
    phash = policy_hash(normalized)
    _audit(request, "tenant_set_dlp_policy", tenant_id,
           {"hash": phash, "mode": normalized["mode"], "fleet_modes": normalized["fleet_modes"]})
    return {"tenant_id": tenant_id, "policy": normalized, "hash": phash}


# ── the signed bundle for laptops (data plane) ───────────────────────

edge_router = APIRouter(prefix="/v1/edge", tags=["edge"])


def _valid_s() -> int:
    try:
        return max(300, int(os.environ.get("SHIELD_DLP_BUNDLE_VALID_S", "86400")))
    except ValueError:
        return 86400


def bundle_policy(tenant_id: str, fleet: str) -> dict:
    """What one fleet's agents enforce: the DLP policy with its mode resolved
    for the fleet, plus the tenant's rules and blocklists from the same builder
    as /v1/edge/policy-bundle, so extension, ICAP and agent run one rule set."""
    from api.routes_edge import _build_bundle
    policy, _meta = _load(tenant_id)
    rules = _build_bundle(tenant_id)
    out = {**for_fleet(policy, fleet), "rules": rules["rules"],
           "blocklists": rules["blocklists"], "rules_version": rules["version"]}
    if rules.get("detectors"):
        out["detectors"] = rules["detectors"]
    # The agent offers "Ask for an exception" only where a request can be made
    # (docs/specs/prompt-exception-always.md, task 3). Absent when off, so a
    # tenant without the feature keeps the same bundle.
    from core import prompt_exceptions
    if prompt_exceptions.get_settings(tenant_id)["enabled"]:
        out["exception_requests"] = True
    if (policy.get("discovery") or {}).get("enabled"):
        # What the agent's collector matches against, locally
        # (docs/specs/ai-discovery.md, task 2). Only when discovery is on.
        from core.discovery import catalog
        out["discovery_catalog"] = catalog.device_bundle(tenant_id)
    # Observe mode for unknown AI discovery (docs/specs/unknown-ai-sites.md,
    # task 4). Absent when off, so a tenant without it keeps the same bundle.
    from core.discovery import unknown_ai
    unk = unknown_ai.settings_for(tenant_id)
    if unk and unk["sources"]["device_agent"]:
        out["unknown_ai"] = {"enabled": True, "exclude_domains": unk["exclude_domains"],
                             "common_domains": sorted(unknown_ai.common_domains())}
    # AI replies in desktop apps (docs/specs/ai-reply-inspection.md, task 5):
    # the agent reads replies only when the tenant turned inspection on.
    try:
        from core import ai_reply
        from storage.tenant_store import get_tenant
        rep = ai_reply.tenant_settings(get_tenant(tenant_id))
    except Exception:
        rep = None
    if rep:
        out["ai_reply"] = {"enabled": True, "max_chars": rep["max_chars"]}
    return out


@edge_router.get("/dlp-bundle")
async def dlp_bundle(request: Request,
                     fleet: str = Query(..., description="fleet id the bundle is bound to")):
    """The device DLP policy as a signed bundle in shield-mavlink's format, bound
    to this tenant and fleet, with an expiry. Agents verify it against the key
    pinned at enrollment. ETag/304 for polling."""
    from core.embodied import bundle as edge_bundle
    from core.dlp import devices as dv
    try:
        device = dv.caller_device(request)
    except dv.DeviceError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    tenant_id = device[0] if device else get_tenant_from_request(request)
    if not valid_fleet(fleet):
        raise HTTPException(status_code=400, detail="fleet: lowercase letters, digits, . _ - "
                                                    "(1-64 characters)")
    if device and device[2].get("fleet") != fleet:
        # A laptop gets its own fleet's policy, never a looser fleet's.
        raise HTTPException(status_code=403, detail=f"this device is enrolled in fleet "
                                                    f"'{device[2].get('fleet')}'")
    import time
    policy = bundle_policy(tenant_id, fleet)
    phash = policy_hash(policy)
    now = int(time.time())
    # The bucket changes every half-validity, so an unchanged policy is still
    # re-signed before a laptop's copy expires (see freshness_bucket).
    bucket = edge_bundle.freshness_bucket(_valid_s(), now)
    etag = '"' + hashlib.sha256(f"{phash}|{fleet}|{tenant_id}|{bucket}".encode()
                                ).hexdigest()[:32] + '"'
    if (request.headers.get("if-none-match") or "").strip() == etag:
        return Response(status_code=304, headers={"ETag": etag})
    # The version is the issue time: monotonic, so an agent can refuse an older
    # bundle replayed to it (rules change without touching the stored policy).
    signed = edge_bundle.sign_bundle(policy, tenant_id=tenant_id, fleet_id=fleet,
                                     bundle_version=now, now=now, valid_s=_valid_s())
    if signed is None:
        raise HTTPException(status_code=503, detail="bundle signing is not configured on this "
                            "Shield (SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY); agents only accept "
                            "signed bundles")
    return JSONResponse({**signed, "policy_hash": phash},
                        headers={"ETag": etag, "Cache-Control": "no-cache"})
