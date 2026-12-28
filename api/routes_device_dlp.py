"""Device DLP policy: tenant API (both planes) and the signed bundle (data plane).

Spec: docs/specs/device-dlp-agent.md §5.1, §6. Off the hot path: nothing here
runs on /guardrails/*, cap/mint or tools/call. Agents poll the bundle with
ETag/304; the decision itself runs on the laptop.

  /v1/tenant/me/dlp-policy            GET, PUT; POST /validate
  /v1/tenant/me/dlp-policy/ai-access/preview?fleet=   GET (stored), POST (draft)
  /v1/edge/dlp-bundle?fleet=          signed bundle (data plane only)
  /v1/edge/ai-access?fleet=           approved/denied AI hosts for the extension (data plane only)

The tenant always comes from the authenticated key. Writes go through the
registry write gate (SHIELD_REGISTRY_WRITE_SCOPE): a device's own key must not
be able to loosen the policy it is held to.
"""

from __future__ import annotations

import hashlib
import os
from typing import Optional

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


def _ai_access_preview(tenant_id: str, policy: dict, fleet: str) -> dict:
    from core.dlp import ai_access
    from core.discovery import catalog
    if not valid_fleet(fleet):
        raise HTTPException(status_code=400, detail="fleet: lowercase letters, digits, . _ - "
                                                    "(1-64 characters)")
    out = ai_access.preview(policy, fleet, catalog.entries(tenant_id),
                            ai_hosts=policy.get("ai_hosts"))
    return {"tenant_id": tenant_id, "fleet": fleet, **out}


@router.get("/ai-access/preview")
async def preview_ai_access(request: Request, fleet: str = Query("default")):
    """What one fleet's laptops would allow and refuse under the stored policy
    (docs/specs/ai-access-allowlist.md): approved hosts, denied hosts, and what
    was dropped and why. Read only."""
    tenant_id = get_tenant_from_request(request)
    policy, _meta = _load(tenant_id)
    return _ai_access_preview(tenant_id, policy, fleet)


@router.post("/ai-access/preview")
async def preview_ai_access_draft(request: Request, policy: dict = Body(...),
                                  fleet: str = Query("default")):
    """The same for an unsaved policy, so the portal can show the result
    before Save. Nothing is stored."""
    tenant_id = get_tenant_from_request(request)
    try:
        normalized = validate_policy(policy)
    except PolicyError as e:
        raise HTTPException(status_code=422, detail={"message": "invalid DLP policy",
                                                     "errors": e.errors})
    return _ai_access_preview(tenant_id, normalized, fleet)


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
    exc_settings = prompt_exceptions.get_settings(tenant_id)
    if exc_settings["enabled"]:
        out["exception_requests"] = True
    # Asking to keep values the agent masked
    # (docs/specs/redaction-exception-requests.md). Absent when off.
    red = exc_settings.get("redactions") or {}
    if red.get("enabled"):
        out["redaction_requests"] = {"enabled": True, "notify": bool(red.get("notify", True)),
                                     "non_appealable_rules": list(red.get("non_appealable_rules") or [])}
    # Approved AI services only (docs/specs/ai-access-allowlist.md): the
    # fleet's resolved hosts. Absent when the tenant never set ai_access.
    if policy.get("ai_access"):
        from core.dlp import ai_access
        from core.discovery import catalog as _catalog
        resolved = ai_access.resolve(policy, fleet, _catalog.entries(tenant_id),
                                     ai_hosts=policy.get("ai_hosts"))
        if resolved is not None:
            out["ai_access"] = resolved
    from core.dlp import ai_access as _ai_access
    if _ai_access.blocked_fail_open():
        # Escape hatch: blocked and denied hosts keep the PAC's DIRECT
        # fallback under fail_mode allow, as before.
        out["blocked_fail_open"] = True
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


@edge_router.get("/ai-access")
async def edge_ai_access(request: Request, fleet: str = Query("default")):
    """Approved AI services only, for a browser extension with no device agent
    (docs/specs/ai-access-allowlist.md, task 4): the fleet's resolved approved
    and denied hosts plus the AI inventory's explicit blocks. Host lists only,
    nothing secret. A device key gets its own fleet's, whatever it asks for."""
    from core.dlp import ai_access
    from core.dlp import devices as dv
    from core.discovery import catalog
    try:
        device = dv.caller_device(request)
    except dv.DeviceError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    tenant_id = device[0] if device else get_tenant_from_request(request)
    if device:
        fleet = device[2].get("fleet") or fleet
    if not valid_fleet(fleet):
        raise HTTPException(status_code=400, detail="fleet: lowercase letters, digits, . _ - "
                                                    "(1-64 characters)")
    policy, _meta = _load(tenant_id)
    resolved = ai_access.resolve(policy, fleet, catalog.entries(tenant_id),
                                 ai_hosts=policy.get("ai_hosts")) or {"mode": "open"}
    blocked = list((policy.get("discovery") or {}).get("blocked_hosts") or [])
    body = {"ai_access": {**resolved, "blocked": blocked}, "fleet": fleet}
    etag = '"' + hashlib.sha256(policy_hash(body).encode()).hexdigest()[:32] + '"'
    if (request.headers.get("if-none-match") or "").strip() == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return JSONResponse(body, headers={"ETag": etag, "Cache-Control": "private, max-age=300"})


# ── AI apps and exception settings per signed-in user ───────────────
# docs/specs/identity-ai-access-exceptions.md §4.1. Data plane, off the guard
# path: an agent asks once per sync and after a user change.

PEOPLE_MAX = 20
PEOPLE_MEMO_S = 60
_people_memo: dict = {}


def reported_users(seen: dict) -> list[str]:
    """The user keys a device's heartbeat reported: console, sessions, recent."""
    out: list[str] = []
    console = (seen.get("console_user") or {}).get("key")
    for k in [console] + [s.get("key") for s in seen.get("sessions") or () if isinstance(s, dict)] \
            + [u.get("key") for u in seen.get("recent_users") or () if isinstance(u, dict)]:
        if isinstance(k, str) and k and k not in out:
            out.append(k)
    return out


def people_policy(tenant_id: str, device_id: str, fleet: str, wanted: list[str]) -> Optional[dict]:
    """{device_id, policy_hash, users: {key: {...}}}, or None (answer 204) when
    the tenant has identity layers off or no rule carries the sections."""
    import time
    from core import identity_app_access as iaa
    from core import identity_guard as ig
    from core import identity_scopes as ids
    from storage.tenant_store import get_tenant
    if not iaa.enabled() or not ids.flag_on():
        return None
    config = get_tenant(tenant_id) or {}
    ident = ids.identity_config(config)
    if ident is None or not iaa.any_sections(config):
        return None
    memo_key = (tenant_id, device_id, fleet, tuple(wanted))
    hit = _people_memo.get(memo_key)
    now = time.time()
    if hit and now - hit[0] < PEOPLE_MEMO_S:
        return hit[1]
    seen = ig._json(ig._hget(ig.k_seen(tenant_id), device_id)) or {}
    reported = set(reported_users(seen))
    keys = [k for k in wanted if k in reported][:PEOPLE_MAX]
    sids = [k for k in keys if k.startswith("sid:")]
    stored = dict(zip(sids, ig._hmget(ig.k_chain(tenant_id), sids)))
    from core import prompt_exceptions as pe
    from core.discovery import catalog
    policy, _meta = _load(tenant_id)
    settings = pe.get_settings(tenant_id)
    entries = catalog.entries(tenant_id)
    fleet_links = list(ids.chain_for(ident.get("assignments") or [], fleet=fleet)) if fleet else []
    users: dict = {}
    for k in keys:
        rec = ig._json(stored.get(k)) or {}
        links = fleet_links + [tuple(l) for l in (rec.get("chain") or []) if isinstance(l, (list, tuple))]
        chain = ids.canonical(links)
        if not chain or not iaa.touches(config, chain):
            continue
        exc = iaa.resolve_exceptions(config, chain, settings)
        apps = iaa.resolve_ai_access(config, policy, fleet, chain, entries,
                                     requests_off=not exc["requests"])
        users[k] = {"ai_access": {x: apps[x] for x in ("mode", "approved", "approved_names", "denied",
                                                        "blocked", "request_access") if x in apps},
                    "exception_requests": exc["requests"], "scope": ids.chain_tag(chain)}
    body = {"device_id": device_id, "users": users}
    body["policy_hash"] = policy_hash(body)
    if len(_people_memo) > 10_000:
        _people_memo.clear()
    _people_memo[memo_key] = (now, body)
    return body


@edge_router.get("/ai-access/people")
async def edge_ai_access_people(request: Request, users: str = Query("", max_length=4000)):
    """Per-user AI apps and exception settings for the users this laptop
    reported, signed and bound to its device and fleet. Device key only."""
    import time
    from fastapi.concurrency import run_in_threadpool
    from core.embodied import bundle as edge_bundle
    from core.dlp import devices as dv
    from core.identity_guard import _USER_KEY
    try:
        device = dv.caller_device(request)
    except dv.DeviceError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    if not device:
        raise HTTPException(status_code=401, detail="a device key is required")
    tenant_id, device_id, rec = device
    fleet = rec.get("fleet") or "default"
    wanted: list[str] = []
    for k in (users or "").split(","):
        k = k.strip()
        if k and _USER_KEY.match(k) and k not in wanted:
            wanted.append(k)
    body = await run_in_threadpool(people_policy, tenant_id, device_id, fleet, wanted[:PEOPLE_MAX])
    if body is None:
        return Response(status_code=204)
    now = int(time.time())
    bucket = edge_bundle.freshness_bucket(_valid_s(), now)
    etag = '"' + hashlib.sha256(f"{body['policy_hash']}|{fleet}|{tenant_id}|{device_id}|{bucket}"
                                .encode()).hexdigest()[:32] + '"'
    if (request.headers.get("if-none-match") or "").strip() == etag:
        return Response(status_code=304, headers={"ETag": etag})
    signed = edge_bundle.sign_bundle(body, tenant_id=tenant_id, fleet_id=fleet,
                                     bundle_version=now, now=now, valid_s=_valid_s())
    if signed is None:
        raise HTTPException(status_code=503, detail="bundle signing is not configured on this "
                            "Shield (SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY)")
    return JSONResponse(signed, headers={"ETag": etag, "Cache-Control": "no-cache"})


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
