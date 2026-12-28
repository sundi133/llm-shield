"""Prompt exception requests: the tenant's side (both planes).

Spec: docs/specs/prompt-exception-requests.md §4.3. Off the hot path. Mounted
by the admin plane too, so nothing here may import the screening pipeline:
asking and polling live in api/routes_exceptions.py (data plane).

  GET  /v1/tenant/me/exceptions/settings          the tenant's settings
  PUT  /v1/tenant/me/exceptions/settings
  GET  /v1/tenant/me/exceptions                   the review queue, paged, with the prompts
  GET  /v1/tenant/me/exceptions/counts            requests per status, pending per policy
  POST /v1/tenant/me/exceptions/deny              deny up to 100 at once, one reason
  GET  /v1/tenant/me/exceptions/{id}
  POST /v1/tenant/me/exceptions/{id}/approve      {reason?, false_positive?, always?}
  GET  /v1/tenant/me/exceptions/allow-rules       standing exceptions ("Approve always")
  DELETE /v1/tenant/me/exceptions/allow-rules/{rule_id}
  POST /v1/tenant/me/exceptions/{id}/deny         {reason?, false_positive?}

Approving records the decision. The signed grant is minted on the data plane
when the requester collects it, so this module needs no signing key.
"""

from __future__ import annotations

import os

import asyncio

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import Response

from core import exception_approvers as xa
from core import prompt_exception_rules as pxr
from core import prompt_exceptions as pe
from core import redaction_exceptions as rx
from core.auth import get_tenant_from_request, require_registry_write
from storage.admin_audit import log_admin_action

tenant_router = APIRouter(prefix="/v1/tenant/me/exceptions", tags=["exceptions"])


def fail(e: pe.ExceptionError):
    raise HTTPException(status_code=e.status,
                        detail={"error": e.code, "message": e.message, **e.extra})


def tenant_of(request: Request) -> str:
    tenant_id = get_tenant_from_request(request)
    if not tenant_id:
        raise HTTPException(status_code=401, detail="No valid tenant API key provided. "
                                                    "Use X-API-Key header.")
    return tenant_id


def signing_configured() -> bool:
    """Approving a request mints a signed grant. Without a stable key there is
    nothing a request could ever turn into, so refuse it up front."""
    return bool(os.environ.get("SHIELD_APPROVAL_TOKEN_PRIVATE_KEY", "").strip()
                or os.environ.get("SHIELD_SIGNER_BACKEND_APPROVAL", "").strip()
                or os.environ.get("SHIELD_SIGNER_BACKEND", "").strip() not in ("", "local"))


def audit(request: Request, action: str, tenant_id: str, actor: str, metadata: dict) -> None:
    # A decision adds who decided as what: admin, or approver with the rules
    # that gave the right (docs/specs/identity-ai-access-exceptions.md §4.3).
    decider = getattr(getattr(request, "state", None), "shield_decider", None)
    if isinstance(decider, dict):
        metadata = {**metadata, **decider}
    try:
        log_admin_action(action=action, actor=actor, tenant_id=tenant_id,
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


@tenant_router.get("/settings")
async def get_exception_settings(request: Request):
    tenant_id = tenant_of(request)
    return {"tenant_id": tenant_id, "settings": pe.get_settings(tenant_id),
            "signing_configured": signing_configured()}


@tenant_router.put("/settings")
async def put_exception_settings(request: Request, body: dict = Body(...)):
    tenant_id = tenant_of(request)
    require_registry_write(request, tenant_id, "change prompt exception settings")
    try:
        settings = pe.save_settings(tenant_id, body)
    except pe.ExceptionError as e:
        fail(e)
    pxr.invalidate(tenant_id)
    audit(request, "tenant_set_prompt_exception_settings", tenant_id,
           _actor(request, tenant_id), {"settings": settings})
    return {"tenant_id": tenant_id, "settings": settings}


# ── review ───────────────────────────────────────────────────────────

def _for_reviewer(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if k != "changed"}


def scope_fields(rec: dict) -> dict:
    """For webhooks: the requester's chain tag and rule ids, never people."""
    out = {}
    if rec.get("chain_tag"):
        out["scope"] = rec["chain_tag"]
    if rec.get("rules"):
        out["rules"] = list(rec["rules"])
    return out


def _decider(request: Request, tenant_id: str, rec, action: str, *, always: bool = False) -> None:
    who = xa.require_decider(request, tenant_id, rec, action, always=always)
    try:
        request.state.shield_decider = who
    except Exception:
        pass


def _reader(request: Request, tenant_id: str):
    """None: the whole queue (as today). A list: an approver's rules only."""
    return xa.reader_rules(request, tenant_id, pe.get_settings(tenant_id))


def _notify_decided(tenant_id: str, rec: dict) -> None:
    """Webhook, in the background. Never the prompt or either reason."""
    try:
        from core.webhook_dispatcher import dispatch_event
        payload = {
            "request_id": rec["request_id"], "status": rec["status"],
            "user_id": rec["user_id"], "destination": rec["destination"],
            "approver": (rec.get("decision") or {}).get("approver", ""),
            "false_positive": bool((rec.get("decision") or {}).get("false_positive")),
            "blocked_by": [{"guardrail": b["guardrail"], "policy": b["policy"]}
                           for b in rec["blocked_by"]],
            **scope_fields(rec),
        }
        asyncio.get_running_loop().create_task(
            dispatch_event(tenant_id, "exception_decided", payload))
    except Exception:
        pass


@tenant_router.get("")
async def list_exception_requests(
        request: Request, status: str = Query("pending"),
        policy: str = Query(None, max_length=32), user: str = Query(None, max_length=256),
        destination: str = Query(None, max_length=100), q: str = Query(None, max_length=200),
        limit: int = Query(25, ge=1, le=100), cursor: str = Query(None, max_length=120),
        kind: str = Query(None, max_length=16), rule: str = Query(None, max_length=64),
        mine: int = Query(0, ge=0, le=1)):
    """One page. Pending oldest first; the other statuses newest first.
    rule: one team rule's requests. mine=1: the rules the signed-in person
    approves for (docs/specs/identity-ai-access-exceptions.md §4.3)."""
    tenant_id = tenant_of(request)
    allowed = _reader(request, tenant_id)
    rules = None
    if mine:
        rules = xa.may_approve_any(request, tenant_id)
    if rule:
        rules = [rule] if rules is None or rule in rules else []
    if allowed is not None:
        rules = [r for r in (rules if rules is not None else allowed) if r in allowed]
    try:
        page = pe.list_page(tenant_id, status, policy=policy or None, user=user or None,
                            destination=destination or None, q=(q or "").strip() or None,
                            limit=limit, cursor=cursor, kind=kind or None, rules=rules)
    except pe.ExceptionError as e:
        fail(e)
    # by_policy: the all-time counters, as before; /counts has pending per policy.
    # A list row never carries masked values in plaintext; the detail does,
    # while pending (docs/specs/redaction-exception-requests.md §4).
    return {"tenant_id": tenant_id, **page,
            "requests": [rx.scrub(_for_reviewer(r)) if r.get("kind") == "redaction"
                         else _for_reviewer(r) for r in page["requests"]],
            "by_policy": pe.counters(tenant_id)}


@tenant_router.get("/counts")
async def exception_counts(request: Request):
    """`mine`: pending requests the signed-in person approves for (the badge)."""
    tenant_id = tenant_of(request)
    allowed = _reader(request, tenant_id)
    mine = xa.may_approve_any(request, tenant_id)
    if allowed is not None:
        # An approver with reviewers_only on: their own count only.
        return {"tenant_id": tenant_id, "mine": pe.pending_in_rules(tenant_id, allowed)}
    return {"tenant_id": tenant_id, **pe.counts(tenant_id),
            "mine": pe.pending_in_rules(tenant_id, mine)}


@tenant_router.post("/deny")
async def deny_exception_requests(request: Request, body: dict = Body(...)):
    """Deny many at once, one reason. Each is decided exactly as a single deny:
    first decision stands, its own audit row and webhook. There is no bulk
    approve: each approval releases one prompt and is read first."""
    tenant_id = tenant_of(request)
    # An approver is checked per request (not_your_scope for the others);
    # anyone else is gated once, as before.
    per_request = bool(xa.may_approve_any(request, tenant_id))
    if not per_request:
        require_registry_write(request, tenant_id, "decide prompt exception requests")
    ids, reason = body.get("request_ids"), body.get("reason")
    errors = []
    if not isinstance(ids, list) or not ids or len(ids) > 100 \
            or not all(isinstance(i, str) for i in ids):
        errors.append("request_ids: 1 to 100 request ids")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > pe.REASON_MAX:
        errors.append(f"reason: why they are denied (up to {pe.REASON_MAX} characters)")
    if errors:
        raise HTTPException(status_code=400, detail={"error": "invalid_request", "errors": errors})
    actor = _actor(request, tenant_id)
    method = "portal" if actor.startswith("user:") else "tenant_key"
    denied, skipped = [], []
    for rid in dict.fromkeys(ids):               # once each, in the order given
        try:
            current = pe.get(tenant_id, rid)
            if per_request:
                _decider(request, tenant_id, current, "decide prompt exception requests")
            else:
                xa._not_self(tenant_id, current, xa._email(xa._principal(request)))
                request.state.shield_decider = {"as": "admin"}
        except HTTPException as e:
            code = (e.detail or {}).get("error") if isinstance(e.detail, dict) else ""
            skipped.append({"request_id": rid,
                            "status": "self_approval" if code == "self_approval" else "not_your_scope"})
            continue
        try:
            rec = pe.decide(tenant_id, rid, approve=False, approver=actor, method=method,
                            reason=reason.strip(), false_positive=body.get("false_positive") is True)
        except pe.ExceptionError as e:
            skipped.append({"request_id": rid, "status": "not_found" if e.status == 404 else e.code})
            continue
        if not rec["changed"]:
            skipped.append({"request_id": rid, "status": rec["status"]})
            continue
        audit(request, "prompt_exception_denied", tenant_id, actor,
              {"request_id": rid, "user_id": rec["user_id"], "prompt_sha256": rec["prompt_sha256"],
               "false_positive": rec["decision"]["false_positive"], "bulk": True,
               "blocked_by": [b["guardrail"] for b in rec["blocked_by"]]})
        _notify_decided(tenant_id, rec)
        denied.append(rid)
    return {"tenant_id": tenant_id, "denied": denied, "skipped": skipped}


# ── standing exceptions (docs/specs/prompt-exception-always.md) ──────
# Declared before /{request_id} so "allow-rules" is not read as a request id.

@tenant_router.get("/allow-rules")
async def list_allow_rules(request: Request, user: str = Query(None, max_length=256),
                           destination: str = Query(None, max_length=100),
                           limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    """Newest first, one page. `total` counts the matching rules."""
    tenant_id = tenant_of(request)
    if _reader(request, tenant_id) is not None:
        raise HTTPException(status_code=403, detail={
            "error": "admin_only", "message": "Standing exceptions are for workspace admins."})
    rules = pxr.list_rules(tenant_id, user=user or None, destination=destination or None)
    # Kept values (docs/specs/redaction-exception-requests.md), in the same
    # list: `kind: "redaction"`, `rule_id` is the allow's id for Revoke.
    kept = [{**a, "rule_id": a["id"], "uses": None, "last_used_at": None}
            for a in rx.list_allows(tenant_id, user=user or None, destination=destination or None)]
    if kept:
        rules = sorted(rules + kept, key=lambda r: (-r.get("created_at", 0), r["rule_id"]))
    page = rules[offset:offset + limit]
    return {"tenant_id": tenant_id, "rules": page, "total": len(rules),
            "next_offset": offset + len(page) if offset + len(page) < len(rules) else None,
            "max_per_user": pxr.MAX_PER_USER, "revoke_applies_within_s": int(pxr.CACHE_S),
            "redaction_revoke_applies_within_s": rx.REFRESH_S}


@tenant_router.delete("/allow-rules/{rule_id}", status_code=204)
async def revoke_allow_rule(rule_id: str, request: Request):
    tenant_id = tenant_of(request)
    require_registry_write(request, tenant_id, "revoke a standing prompt exception")
    if rx.is_allow_id(rule_id):
        allow = rx.revoke(tenant_id, rule_id)
        if allow is None:
            raise HTTPException(status_code=404, detail={"error": "not_found",
                                                         "message": "No such standing exception."})
        audit(request, "redaction_exception_allow_revoked", tenant_id, _actor(request, tenant_id), {
            "allow_id": rule_id, "request_id": allow.get("request_id", ""),
            "scope": allow.get("scope"), "user_id": allow.get("user_id"),
            "destination": allow.get("destination")})
        return Response(status_code=204)
    rule = pxr.revoke(tenant_id, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail={"error": "not_found",
                                                     "message": "No such standing exception."})
    audit(request, "prompt_exception_rule_revoked", tenant_id, _actor(request, tenant_id), {
        "rule_id": rule_id, "request_id": rule.get("request_id", ""), "scope": rule["scope"],
        "user_id": rule["user_id"], "destination": rule["destination"]})
    return Response(status_code=204)


@tenant_router.get("/{request_id}")
async def get_exception_request(request_id: str, request: Request):
    tenant_id = tenant_of(request)
    allowed = _reader(request, tenant_id)
    rec = pe.get(tenant_id, request_id)
    if rec is not None and allowed is not None and not set(allowed) & set(rec.get("rules") or ()):
        rec = None                       # one answer for "no such" and "not yours"
    if rec is None:
        raise HTTPException(status_code=404, detail={"error": "not_found",
                                                     "message": "No such exception request."})
    return _for_reviewer(rec)


async def _decide(request_id: str, request: Request, body: dict, approve: bool):
    tenant_id = tenant_of(request)
    current = pe.get(tenant_id, request_id)
    _decider(request, tenant_id, current, "decide a prompt exception request",
             always=approve and body.get("always") is not None)
    reason = body.get("reason") or ""
    if not isinstance(reason, str) or len(reason) > pe.REASON_MAX:
        raise HTTPException(status_code=400,
                            detail=f"reason: text of at most {pe.REASON_MAX} characters")
    actor = _actor(request, tenant_id)
    if current is not None and current.get("kind") == "site":
        return await _decide_site(request, tenant_id, current, body, approve, reason, actor)
    if current is not None and current.get("kind") == "redaction":
        return await _decide_redaction(request, tenant_id, current, body, approve, reason, actor)
    # "Approve always" (docs/specs/prompt-exception-always.md): everything that
    # can refuse is checked before the request is decided, so a refusal leaves
    # it pending. The rule is saved only if this decision is the one that stands.
    rule = None
    if approve and body.get("always") is not None:
        try:
            scope, days = pxr.validate_always(body.get("always"))
            if len(reason.strip()) < 3:
                raise pe.ExceptionError(400, "invalid_always",
                                        "reason: why this is allowed every time (at least 3 characters)")
            current = pe.get(tenant_id, request_id)
            if current is None:
                raise pe.ExceptionError(404, "not_found", "No such exception request.")
            if current["status"] == "pending":
                rule = pxr.build(current, scope=scope, days=days, approver=actor,
                                 reason=reason.strip())
        except pe.ExceptionError as e:
            fail(e)
    try:
        rec = pe.decide(tenant_id, request_id, approve=approve, approver=actor,
                        method="portal" if actor.startswith("user:") else "tenant_key",
                        reason=reason, false_positive=body.get("false_positive") is True,
                        always=pxr.summary(rule) if rule else None)
    except pe.ExceptionError as e:
        fail(e)
    if not rec["changed"]:
        # Someone else decided first, or it expired: say what it is now.
        raise HTTPException(status_code=409, detail={
            "error": "not_pending", "status": rec["status"],
            "message": f"This request is already {rec['status']}."})
    if rule:
        pxr.save(rule, tenant_id)
        audit(request, "prompt_exception_rule_created", tenant_id, actor, {
            "rule_id": rule["rule_id"], "request_id": request_id, "scope": rule["scope"],
            "user_id": rule["user_id"], "destination": rule["destination"],
            "guardrails": rule["guardrails"], "expires_at": rule["expires_at"]})
    audit(request, "prompt_exception_approved" if approve else "prompt_exception_denied",
          tenant_id, actor, {"request_id": request_id, "user_id": rec["user_id"],
                             "prompt_sha256": rec["prompt_sha256"],
                             "false_positive": rec["decision"]["false_positive"],
                             **({"always": rule["scope"]} if rule else {}),
                             "blocked_by": [b["guardrail"] for b in rec["blocked_by"]]})
    _notify_decided(tenant_id, rec)
    return _for_reviewer(rec)


async def _decide_site(request: Request, tenant_id: str, rec: dict, body: dict, approve: bool,
                       reason: str, actor: str):
    """A request for an AI service that is not approved
    (docs/specs/ai-access-allowlist.md, task 6). Approving adds the service to
    the approved list, for the requester's fleet or the whole company
    (`site_scope`, default fleet: the narrower grant). The new policy is
    validated before the request is decided, and saved only if this decision
    is the one that stands. Laptops pick it up at their next bundle poll."""
    from core.dlp import ai_access, device_store
    from core.dlp.device_policy import PolicyError, policy_hash, validate_policy
    if body.get("always") is not None:
        raise HTTPException(status_code=400, detail={
            "error": "invalid_always", "message": "An access request is approved for a fleet "
                                                 "or the company, not every time."})
    scope = body.get("site_scope", "fleet")
    if scope not in ai_access.SITE_SCOPES:
        raise HTTPException(status_code=400, detail={
            "error": "invalid_scope", "message": "site_scope: fleet or company"})
    new_policy = None
    if approve and rec["status"] == "pending":
        try:
            new_policy = validate_policy(
                ai_access.grant_site(device_store.get_policy(tenant_id), rec.get("site") or {}, scope))
        except PolicyError as e:
            raise HTTPException(status_code=409, detail={
                "error": "policy_invalid", "errors": e.errors,
                "message": "The device policy could not take this approval. Fix and save it first."})
    try:
        out = pe.decide(tenant_id, rec["request_id"], approve=approve, approver=actor,
                        method="portal" if actor.startswith("user:") else "tenant_key",
                        reason=reason)
    except pe.ExceptionError as e:
        fail(e)
    if not out["changed"]:
        raise HTTPException(status_code=409, detail={
            "error": "not_pending", "status": out["status"],
            "message": f"This request is already {out['status']}."})
    site = rec.get("site") or {}
    meta = {"request_id": rec["request_id"], "user_id": out["user_id"], "host": site.get("host"),
            "entry_id": site.get("entry_id"), "fleet": site.get("fleet")}
    if new_policy is not None:
        saved = device_store.save_policy(tenant_id, new_policy, actor=actor)
        meta.update(scope=scope, hash=policy_hash(saved))
        audit(request, "tenant_set_dlp_policy", tenant_id, actor,
              {"hash": meta["hash"], "via": "ai_access_request", "request_id": rec["request_id"]})
    audit(request, "ai_access_approved" if approve else "ai_access_denied", tenant_id, actor, meta)
    _notify_decided(tenant_id, out)
    return _for_reviewer(out)


async def _decide_redaction(request: Request, tenant_id: str, rec: dict, body: dict,
                            approve: bool, reason: str, actor: str):
    """Values the device agent masked (docs/specs/redaction-exception-requests.md).
    Approving keeps them once, these values every time, or anything these
    rules mask every time, for this person and AI app. The allow is built
    before the decision (so a refusal leaves the request pending) and saved
    only if this decision is the one that stands. Nothing is signed: the
    agent fetches its allows."""
    allow, scope = None, None
    if approve:
        try:
            scope, days = rx.validate_scope(body.get("always"))
            if rec["status"] == "pending":
                allow = rx.build_allow(rec, scope=scope, days=days, approver=actor,
                                       reason=reason.strip())
        except pe.ExceptionError as e:
            fail(e)
    rule_ids = [r.get("rule_id") for r in (rec.get("redaction") or {}).get("rules") or ()]
    try:
        out = pe.decide(tenant_id, rec["request_id"], approve=approve, approver=actor,
                        method="portal" if actor.startswith("user:") else "tenant_key",
                        reason=reason, false_positive=body.get("false_positive") is True,
                        redaction={"scope": scope, "rule_ids": rule_ids,
                                   "allow_id": allow["id"] if allow else None,
                                   "expires_at": allow["expires_at"] if allow else None}
                        if approve else None)
    except pe.ExceptionError as e:
        fail(e)
    if not out["changed"]:
        raise HTTPException(status_code=409, detail={
            "error": "not_pending", "status": out["status"],
            "message": f"This request is already {out['status']}."})
    if allow:
        rx.save_allow(tenant_id, allow)
    elif approve:
        rx.bump_for(tenant_id, out["user_id"])
    audit(request, "redaction_exception_approved" if approve else "redaction_exception_denied",
          tenant_id, actor, {"request_id": rec["request_id"], "user_id": out["user_id"],
                             "destination": out["destination"], "rules": rule_ids,
                             **({"scope": scope} if approve else {}),
                             **({"allow_id": allow["id"]} if allow else {})})
    _notify_decided(tenant_id, out)
    return _for_reviewer(out)


@tenant_router.post("/{request_id}/approve")
async def approve_exception_request(request_id: str, request: Request, body: dict = Body(default={})):
    return await _decide(request_id, request, body, approve=True)


@tenant_router.post("/{request_id}/deny")
async def deny_exception_request(request_id: str, request: Request, body: dict = Body(default={})):
    return await _decide(request_id, request, body, approve=False)
