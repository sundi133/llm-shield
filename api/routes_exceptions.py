"""Prompt exception requests: ask and poll (data plane).

Spec: docs/specs/prompt-exception-requests.md §4. Off the hot path: nothing
here is called by /guardrails/*, cap/mint or tools/call. Creating a request
screens the prompt once, on a call the user is waiting on anyway.

  POST /v1/shield/exceptions                 a blocked prompt, with a reason
  POST /v1/shield/exceptions/file            a blocked upload (multipart: file, reason,
                                             destination); docs/specs/prompt-exception-always.md
  POST /v1/shield/exceptions/redaction       keep values the device agent masked
  GET  /v1/shield/exceptions/redaction-allows  the kept values (hashes), for the agent;
                                             docs/specs/redaction-exception-requests.md
  GET  /v1/shield/exceptions/{request_id}    its status, for the person who asked;
                                             once approved, the signed grant

Data plane only: asking screens the prompt, and the admin image does not ship
the screening pipeline. The tenant's side (settings, review) is
api/routes_exception_review.py, which both planes mount.

The tenant always comes from the authenticated key. The prompt is stored so a
reviewer can read it; webhooks and audit rows never carry it.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Optional

from fastapi import APIRouter, Body, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from api.routes_classify import classify
from api.routes_exception_review import audit as _audit, fail as _fail, scope_fields as _scope_fields, \
    signing_configured, tenant_of as _tenant
from core import prompt_exceptions as pe

router = APIRouter(prefix="/v1/shield/exceptions", tags=["exceptions"])
logger = logging.getLogger("votal.exceptions")

PROMPT_MAX = 200_000
_DESTINATION = re.compile(r"^[\w .:/@-]{1,100}$")


def _who(request: Request) -> tuple[str, str, str]:
    """(user id, device id, device name). A device key is checked against its
    device record on every call here, so a revoked laptop gets 401 at once,
    and its identity is `device:{device_id}` from the key, never a header
    (docs/specs/prompt-exception-always.md, task 3)."""
    from core.dlp import devices as dv
    try:
        found = _device(request)
    except dv.DeviceError as e:
        raise HTTPException(status_code=e.status, detail={"error": "device_key",
                                                          "message": str(e)})
    if found:
        return f"device:{found[1]}"[:256], found[1][:256], str(found[2].get("hostname") or "")[:255]
    user_id, device_id = pe.requester(request)
    return user_id, device_id, ""


_UNSET = object()


def _device(request: Request):
    """caller_device, read once per request. Raises DeviceError."""
    from core.dlp import devices as dv
    state = getattr(request, "state", None)
    hit = getattr(state, "shield_device", _UNSET) if state is not None else _UNSET
    if hit is _UNSET:
        hit = dv.caller_device(request)
        if state is not None:
            state.shield_device = hit
    return hit


def _person(request: Request, tenant_id: str, settings: dict) -> tuple[dict, Optional[dict]]:
    """The requester's own settings and the record's identity fields
    (docs/specs/identity-ai-access-exceptions.md §4.3). A caller that is not a
    live device key keeps the tenant's settings, as before."""
    from core import exception_approvers as xa
    from core.dlp import devices as dv
    try:
        found = _device(request)
    except dv.DeviceError:
        found = None                    # _who answers 401 for it
    if not found:
        return settings, None
    try:
        return xa.person_settings(tenant_id, found[1], request.headers.get("x-shield-user") or "",
                                  settings)
    except Exception:                   # noqa: BLE001 - the tenant's settings, as before
        logger.warning("exception settings by identity failed", exc_info=True)
        return settings, None


def _refuse_for_person(identity: Optional[dict]) -> None:
    """404 naming the account, when a rule set this person's requests off."""
    if identity is not None and identity.get("requests_set"):
        raise HTTPException(status_code=404, detail={
            "error": "exceptions_disabled",
            "message": "Exception requests are not available for your account."})


def _settings_or_404(tenant_id: str, request: Optional[Request] = None
                     ) -> tuple[dict, Optional[dict]]:
    """(settings, identity). Requests on or off per person when identity
    layers set it; otherwise the tenant's switch, as before."""
    settings = pe.get_settings(tenant_id)
    identity = None
    if request is not None:
        settings, identity = _person(request, tenant_id, settings)
    if not settings["enabled"]:
        _refuse_for_person(identity)
        raise HTTPException(status_code=404, detail={
            "error": "exceptions_disabled",
            "message": "Exception requests are not enabled for this tenant."})
    return settings, identity


def _ukey(identity: Optional[dict]) -> str:
    """The person a pending request is reused for (two users share a laptop)."""
    return str((identity or {}).get("user_key") or "")


def _tell_approvers(tenant_id: str, identity: Optional[dict]) -> None:
    """The approvers of the requester's rules, by email, in the background."""
    rules = (identity or {}).get("rules")
    if not rules:
        return
    try:
        from core import exception_approvers as xa
        asyncio.get_running_loop().create_task(xa.notify_approvers(tenant_id, rules))
    except Exception:
        pass


def _notify(tenant_id: str, event: str, rec: dict) -> None:
    """Webhook, in the background. Never the prompt or the reason."""
    try:
        from core.webhook_dispatcher import dispatch_event
        payload = {
            "request_id": rec["request_id"], "status": rec["status"],
            "user_id": rec["user_id"], "device_id": rec["device_id"],
            "destination": rec["destination"], "expires_at": rec["expires_at"],
            "blocked_by": [{"guardrail": b["guardrail"], "policy": b["policy"]}
                           for b in rec["blocked_by"]],
            **_scope_fields(rec),
        }
        asyncio.get_running_loop().create_task(dispatch_event(tenant_id, event, payload))
    except Exception:
        pass


@router.post("")
async def request_exception(request: Request, body: dict = Body(...)):
    tenant_id = _tenant(request)
    settings, identity = _settings_or_404(tenant_id, request)
    if not signing_configured():
        raise HTTPException(status_code=503, detail={
            "error": "approvals_not_configured",
            "message": "Approval signing is not configured on this Shield "
                       "(SHIELD_APPROVAL_TOKEN_PRIVATE_KEY)."})

    prompt = body.get("prompt")
    reason = body.get("reason")
    destination = str(body.get("destination") or
                      request.headers.get("x-shield-destination") or "").strip()
    errors = []
    if not isinstance(prompt, str) or not prompt.strip():
        errors.append("prompt: the blocked prompt")
    elif len(prompt) > PROMPT_MAX:
        errors.append(f"prompt: at most {PROMPT_MAX} characters")
    if not isinstance(reason, str) or len(reason.strip()) < 3:
        errors.append("reason: why this prompt should be allowed")
    elif len(reason) > pe.REASON_MAX:
        errors.append(f"reason: at most {pe.REASON_MAX} characters")
    if not _DESTINATION.match(destination):
        errors.append("destination: the AI tool the prompt was going to (up to 100 characters)")
    user_id, device_id, device_name = _who(request)
    if not user_id:
        errors.append("X-Agent-Key or X-Device-Id: who is asking")
    if errors:
        raise HTTPException(status_code=400, detail={"error": "invalid_request",
                                                     "errors": errors})

    # Cheap checks before the screen: an existing request, then the limit.
    existing = pe.find_pending(tenant_id, user_id, pe.prompt_sha256(prompt), destination,
                               _ukey(identity))
    if existing:
        return pe.for_requester(existing)
    try:
        pe.check_limit(tenant_id, user_id, settings)
    except pe.ExceptionError as e:
        _fail(e)

    # What blocked it comes from Shield, never from the caller: the block
    # /guardrails/input recorded for this user, destination and prompt, or,
    # without one, a fresh screen with the tenant's own policy.
    blocked_by = pe.recent_block(tenant_id, user_id, destination, prompt)
    if blocked_by is None:
        result = await classify(request, {"message": prompt, "agent_key": user_id,
                                          "device_id": device_id,
                                          "context": {"source": "exception_request"}})
        blocked = result.get("safe") is False or result.get("action") in pe.BLOCKING_ACTIONS
        blocked_by = pe.blocking_results(result) if blocked else []
    if not blocked_by:
        raise HTTPException(status_code=409, detail={
            "error": "not_blocked",
            "message": "This prompt is not blocked by the current policy. Send it again."})
    hard = sorted({b["guardrail"] for b in blocked_by} & set(settings["non_appealable"]))
    if hard:
        raise HTTPException(status_code=403, detail={
            "error": "not_appealable", "guardrails": hard,
            "message": "This policy does not accept exception requests."})

    rec = pe.create(tenant_id, user_id=user_id, device_id=device_id, destination=destination,
                    prompt=prompt, reason=reason.strip(), blocked_by=blocked_by,
                    settings=settings, device_name=device_name, identity=identity)
    _audit(request, "prompt_exception_requested", tenant_id, f"user:{user_id}", {
        "request_id": rec["request_id"], "destination": destination,
        "prompt_sha256": rec["prompt_sha256"],
        "blocked_by": [b["guardrail"] for b in blocked_by]})
    _notify(tenant_id, "exception_requested", rec)
    _tell_approvers(tenant_id, identity)
    return JSONResponse(pe.for_requester(rec), status_code=201)


@router.post("/file")
async def request_file_exception(request: Request, file: UploadFile = File(...),
                                 reason: str = Form(""), destination: str = Form("")):
    """A blocked upload, with a reason. The file's identity is the SHA-256 of
    its bytes; the reviewer reads its name, size and the first
    PROMPT_STORE_MAX characters of its text. The bytes are not kept."""
    import hashlib
    from api.routes_classify import (_extract_file_text, _file_extract_max_chars,
                                     _file_max_bytes, screen_file_text)
    tenant_id = _tenant(request)
    settings, identity = _settings_or_404(tenant_id, request)
    if not signing_configured():
        raise HTTPException(status_code=503, detail={
            "error": "approvals_not_configured",
            "message": "Approval signing is not configured on this Shield "
                       "(SHIELD_APPROVAL_TOKEN_PRIVATE_KEY)."})
    max_bytes = _file_max_bytes()
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(status_code=413, detail=f"file exceeds {max_bytes} byte limit")
    destination = (destination or request.headers.get("x-shield-destination") or "").strip()
    filename = (file.filename or "attachment")[:255]
    errors = []
    if not data:
        errors.append("file: the blocked upload")
    if not isinstance(reason, str) or len(reason.strip()) < 3:
        errors.append("reason: why this file should be allowed")
    elif len(reason) > pe.REASON_MAX:
        errors.append(f"reason: at most {pe.REASON_MAX} characters")
    if not _DESTINATION.match(destination):
        errors.append("destination: the AI tool the file was going to (up to 100 characters)")
    user_id, device_id, device_name = _who(request)
    if not user_id:
        errors.append("X-Agent-Key or X-Device-Id: who is asking")
    if errors:
        raise HTTPException(status_code=400, detail={"error": "invalid_request",
                                                     "errors": errors})
    sha = hashlib.sha256(data).hexdigest()
    existing = pe.find_pending(tenant_id, user_id, sha, destination, _ukey(identity))
    if existing:
        return pe.for_requester(existing)
    try:
        pe.check_limit(tenant_id, user_id, settings)
    except pe.ExceptionError as e:
        _fail(e)

    max_chars = _file_extract_max_chars()
    text, _note = await asyncio.to_thread(_extract_file_text, filename, file.content_type or "",
                                          data, max_chars)
    text = text[:max_chars]
    screened = f"filename: {filename}\n\n{text}" if text else f"filename: {filename}"
    blocked_by = pe.recent_block(tenant_id, user_id, destination, screened, sha=sha)
    if blocked_by is None:
        result = await screen_file_text(request, screened)
        blocked = result.get("safe") is False or result.get("action") in pe.BLOCKING_ACTIONS
        blocked_by = pe.blocking_results(result) if blocked else []
    if not blocked_by:
        raise HTTPException(status_code=409, detail={
            "error": "not_blocked",
            "message": "This file is not blocked by the current policy. Upload it again."})
    hard = sorted({b["guardrail"] for b in blocked_by} & set(settings["non_appealable"]))
    if hard:
        raise HTTPException(status_code=403, detail={
            "error": "not_appealable", "guardrails": hard,
            "message": "This policy does not accept exception requests."})

    rec = pe.create(tenant_id, user_id=user_id, device_id=device_id, destination=destination,
                    prompt=text or f"(no text could be read from {filename})",
                    reason=reason.strip(), blocked_by=blocked_by, settings=settings,
                    device_name=device_name, kind="file", file_name=filename,
                    file_size=len(data), sha=sha)
    _audit(request, "prompt_exception_requested", tenant_id, f"user:{user_id}", {
        "request_id": rec["request_id"], "destination": destination, "kind": "file",
        "file_sha256": sha, "file_size": len(data),
        "blocked_by": [b["guardrail"] for b in blocked_by]})
    _notify(tenant_id, "exception_requested", rec)
    _tell_approvers(tenant_id, identity)
    return JSONResponse(pe.for_requester(rec), status_code=201)


_SITE_REFUSED = {
    "request_access_off": (404, "Your company does not take requests for other AI services."),
    "blocked": (403, "Your company has blocked this AI service. It does not accept requests."),
    "not_denied": (409, "This AI service is not blocked for you. Reload the page."),
}


@router.post("/site")
async def request_site_access(request: Request, body: dict = Body(...)):
    """Ask for an AI service that is not approved (docs/specs/ai-access-allowlist.md,
    task 6). {host, reason, fleet?}. The server decides whether the host is
    refused for this person, from the tenant's own policy: a device key's
    fleet is its own, anything else names it (the extension's managed fleet).
    Reviewed in the same queue as prompt exceptions; approving adds the
    service to the approved list. Needs ai_access.request_access, not the
    prompt-exception switch, and no grant signing."""
    from core.discovery import catalog
    from core.dlp import device_store
    from core.dlp import ai_access
    from core.dlp.device_policy import PolicyError, valid_fleet
    from core.dlp import devices as dv
    tenant_id = _tenant(request)
    host, reason = body.get("host"), body.get("reason")
    errors = []
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        errors.append("host: the AI site you were refused")
    if not isinstance(reason, str) or len(reason.strip()) < 3:
        errors.append("reason: why you need this AI service")
    elif len(reason) > pe.REASON_MAX:
        errors.append(f"reason: at most {pe.REASON_MAX} characters")
    user_id, device_id, device_name = _who(request)
    if not user_id:
        errors.append("X-Agent-Key or X-Device-Id: who is asking")
    try:
        device = dv.caller_device(request)
    except dv.DeviceError:
        device = None
    fleet = (device[2].get("fleet") if device else None) or str(body.get("fleet") or "default")
    if not valid_fleet(fleet):
        errors.append("fleet: lowercase letters, digits, . _ - (1-64 characters)")
    if errors:
        raise HTTPException(status_code=400, detail={"error": "invalid_request", "errors": errors})
    settings, identity = _person(request, tenant_id, pe.get_settings(tenant_id))
    if identity is not None and identity.get("requests_set") and not settings["enabled"]:
        _refuse_for_person(identity)
    try:
        policy = device_store.get_policy(tenant_id)
    except PolicyError:
        raise HTTPException(status_code=409, detail={
            "error": "policy_invalid", "message": "Your company's AI policy needs to be saved again."})
    target, why = ai_access.site_target(policy, fleet, catalog.entries(tenant_id), host,
                                        ai_hosts=policy.get("ai_hosts"))
    if target is None:
        status, message = _SITE_REFUSED[why]
        raise HTTPException(status_code=status, detail={"error": why, "message": message})
    sha = ai_access.site_sha(target)
    destination = target["host"]
    existing = pe.find_pending_site(tenant_id, user_id, sha, _ukey(identity))
    if existing:
        return pe.for_requester(existing)
    try:
        pe.check_limit(tenant_id, user_id, settings)
    except pe.ExceptionError as e:
        _fail(e)
    blocked_by = [{"guardrail": "ai_access", "policy": "Approved AI services only",
                   "policy_id": "", "message": f"{target['name']} is not an approved AI service"}]
    rec = pe.create(tenant_id, user_id=user_id, device_id=device_id, destination=destination,
                    prompt=f"Access to {target['name']} ({target['host']}) for fleet {fleet}",
                    reason=reason.strip(), blocked_by=blocked_by, settings=settings,
                    device_name=device_name, kind="site", sha=sha, site=target,
                    identity=identity)
    _audit(request, "ai_access_requested", tenant_id, f"user:{user_id}", {
        "request_id": rec["request_id"], "host": target["host"],
        "entry_id": target["entry_id"], "fleet": fleet})
    _notify(tenant_id, "exception_requested", rec)
    _tell_approvers(tenant_id, identity)
    return JSONResponse(pe.for_requester(rec), status_code=201)


# ── values the device agent masked (docs/specs/redaction-exception-requests.md)

def _redaction_settings_or_404(tenant_id: str) -> dict:
    from core import redaction_exceptions as rx
    settings = rx.settings_for(tenant_id)
    if not settings["enabled"]:
        raise HTTPException(status_code=404, detail={
            "error": "disabled",
            "message": "Requests to keep masked values are not enabled for this tenant."})
    return settings


def _redact_rules(tenant_id: str) -> dict[str, dict]:
    """The tenant's redact rules and redact detectors, id -> {kind, name},
    from the bundle laptops enforce: a request may name only these."""
    from api.routes_edge import _build_bundle
    bundle = _build_bundle(tenant_id)
    out = {r["id"]: {"kind": "rule", "name": r["id"]}
           for r in bundle.get("rules") or () if r.get("id") and r.get("action") == "redact"}
    detectors = bundle.get("detectors")
    items = detectors.get("items") if isinstance(detectors, dict) else detectors
    for d in items or ():
        if isinstance(d, dict) and d.get("id") and d.get("action") == "redact":
            out[f"builtin:{d['id']}"] = {"kind": "detector", "name": f"Built-in: {d['id']}"}
    return out


@router.post("/redaction")
async def request_redaction_exception(request: Request, body: dict = Body(...)):
    """Keep values the device agent masked. {destination, masked_prompt,
    values: [{rule_id, value}], reason}. Shield never saw the values, so it
    cannot check they were in a prompt: the agent is trusted to report what it
    masked, as it is trusted to mask, and an admin approves what they see."""
    from core import redaction_exceptions as rx
    tenant_id = _tenant(request)
    red_settings = _redaction_settings_or_404(tenant_id)
    # Requests off for this person refuses; on does not open redaction requests
    # the tenant has off (docs/specs/identity-ai-access-exceptions.md §3).
    settings, identity = _person(request, tenant_id, pe.get_settings(tenant_id))
    if identity is not None and identity.get("requests_set") and not settings["enabled"]:
        _refuse_for_person(identity)
    destination = str(body.get("destination") or "").strip()
    user_id, device_id, device_name = _who(request)
    errors = []
    if not _DESTINATION.match(destination):
        errors.append("destination: the AI tool the prompt was going to (up to 100 characters)")
    if not user_id:
        errors.append("X-Agent-Key or X-Device-Id: who is asking")
    if errors:
        raise HTTPException(status_code=422, detail={"error": "invalid_request", "errors": errors})
    try:
        known = _redact_rules(tenant_id)
        clean = rx.validate_request(body, known, red_settings)
    except pe.ExceptionError as e:
        _fail(e)
    parts = rx.build_record_parts(tenant_id, clean, known)
    sha = rx.request_sha(destination, [v["h"] for v in parts["values"]])
    existing = pe.find_pending(tenant_id, user_id, sha, destination, _ukey(identity))
    if existing:
        return pe.for_requester(existing)
    try:
        pe.check_limit(tenant_id, user_id, settings)
    except pe.ExceptionError as e:
        _fail(e)
    rec = pe.create(tenant_id, user_id=user_id, device_id=device_id, destination=destination,
                    prompt=parts["masked_prompt"] or "(the prompt was not sent with the request)",
                    reason=clean["reason"], blocked_by=parts["blocked_by"], settings=settings,
                    device_name=device_name, kind="redaction", sha=sha,
                    redaction={"rules": parts["rules"], "values": parts["values"],
                               "masked_prompt": parts["masked_prompt"]}, identity=identity)
    _audit(request, "redaction_exception_requested", tenant_id, f"user:{user_id}", {
        "request_id": rec["request_id"], "destination": destination,
        "rules": [r["rule_id"] for r in parts["rules"]], "values": len(parts["values"])})
    _notify(tenant_id, "exception_requested", rec)
    _tell_approvers(tenant_id, identity)
    return JSONResponse(pe.for_requester(rec), status_code=201)


@router.get("/redaction-allows")
async def redaction_allows(request: Request):
    """This person's kept values, hashes only, for the agent. ETag: the
    version, bumped on every approve and revoke."""
    from fastapi.responses import Response
    from core import redaction_exceptions as rx
    tenant_id = _tenant(request)
    _redaction_settings_or_404(tenant_id)
    user_id, _device, _name = _who(request)
    if not user_id:
        raise HTTPException(status_code=422, detail={
            "error": "invalid_request", "errors": ["X-Agent-Key or X-Device-Id: who is asking"]})
    etag = f'"{rx.version(tenant_id, user_id)}"'
    if (request.headers.get("if-none-match") or "").strip() == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return JSONResponse(rx.for_agent(tenant_id, user_id), headers={"ETag": etag})


@router.get("/{request_id}")
async def exception_status(request_id: str, request: Request):
    tenant_id = _tenant(request)
    user_id, _device, _name = _who(request)
    rec = pe.get(tenant_id, request_id)
    # A site request (task 6 above) needs no prompt-exception switch, and a
    # redaction request has its own.
    if rec and rec.get("kind") == "redaction":
        _redaction_settings_or_404(tenant_id)
    elif not (rec and rec.get("kind") == "site"):
        _settings_or_404(tenant_id, request)
    # One answer for "no such request" and "not yours": no oracle for ids.
    if not rec or not user_id or rec["user_id"] != user_id[:256]:
        raise HTTPException(status_code=404, detail={"error": "not_found",
                                                     "message": "No such exception request."})
    out = pe.for_requester(rec)
    if rec["status"] == "approved" and rec.get("kind") not in ("site", "redaction"):
        # Minted now, not at approval: the grant's short life starts when the
        # person who asked is here to use it.
        try:
            out["grant"], out["grant_expires_at"] = pe.mint_for(rec, pe.get_settings(tenant_id))
        except Exception:
            raise HTTPException(status_code=503, detail={
                "error": "approvals_not_configured",
                "message": "The request is approved, but this Shield cannot sign the grant."})
    return out
