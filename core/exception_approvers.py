"""Exception requests by user, group and department
(docs/specs/identity-ai-access-exceptions.md §4.3).

  person_settings   the requester's exception settings, from the chain of the
                    user this laptop reported (creation, data plane)
  notify_approvers  one email per approver per rule per NOTICE_EVERY_S, with no
                    prompt, file, reason or requester (background)

Off the guard path: request creation and review only.
"""

from __future__ import annotations

import hashlib
import logging
import os
from typing import Optional

log = logging.getLogger("votal.exception_approvers")

EMAIL_ENV = "SHIELD_EXCEPTION_APPROVER_EMAIL"
NOTICE_EVERY_S = 900


def _flag_off(name: str) -> bool:
    return (os.environ.get(name, "") or "").strip().lower() in ("0", "off", "false", "no")


# ── who is asking (creation) ─────────────────────────────────────────


def _config(tenant_id: str) -> dict:
    from storage.tenant_store import get_tenant
    return get_tenant(tenant_id) or {}


def person_settings(tenant_id: str, device_id: str, header_user: str,
                    settings: dict) -> tuple[dict, Optional[dict]]:
    """(settings for this person, identity fields for the record).

    Only for a device-key caller (`device_id` from the key). The person is the
    `X-Shield-User` this laptop reported (console, a session or recent users
    in device_seen), else nobody; nobody still gets the fleet's rules. With
    identity layers off, the kill switch on or no rule carrying the sections:
    (settings, None), today's behaviour."""
    from core import identity_app_access as iaa
    from core import identity_guard as ig
    from core import identity_scopes as ids
    if not device_id or not iaa.enabled() or not ids.flag_on():
        return settings, None
    config = _config(tenant_id)
    ident = ids.identity_config(config)
    if ident is None or not iaa.any_sections(config):
        return settings, None
    seen = ig._json(ig._hget(ig.k_seen(tenant_id), device_id)) or {}
    header_user = (header_user or "").strip()
    user = header_user if header_user and ig._USER_KEY.match(header_user) \
        and header_user in iaa.reported_users(seen) else ""
    fleet = str(seen.get("fleet") or "")
    links = list(ids.chain_for(ident.get("assignments") or [], fleet=fleet)) if fleet else []
    if user.startswith("sid:"):
        rec = ig._json(ig._hget(ig.k_chain(tenant_id), user)) or {}
        links += [tuple(l) for l in rec.get("chain") or () if isinstance(l, (list, tuple))]
    chain = ids.canonical(links)
    exc = iaa.resolve_exceptions(config, chain, settings)
    person = {**settings, "enabled": exc["requests"], "non_appealable": exc["non_appealable"]}
    # requests_set: a rule on the chain set requests on or off (not inherit).
    # Site and redaction requests, which never needed the tenant's switch,
    # are refused only then.
    return person, {"user_key": user, "rules": exc["rules"], "chain_tag": ids.chain_tag(chain),
                    "rule_layers": [[l[0], l[1]] for l in chain][:20],
                    "requests_set": exc["requests_from"] != "tenant"}


# ── telling approvers (background) ───────────────────────────────────


def _notice_key(tenant_id: str, rule_id: str, email: str) -> str:
    h = hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16]
    return f"prompt_exc_notice:{tenant_id}:{rule_id}:{h}"


def email_on() -> bool:
    from core.agent_detection.notify import email_ready
    return not _flag_off(EMAIL_ENV) and email_ready()


def due_notices(tenant_id: str, rules: list, now_mark=None) -> list[tuple[str, str]]:
    """(rule id, approver) pairs to email for a new request, each marked so
    the next one is at least NOTICE_EVERY_S later. Never raises."""
    from core import identity_app_access as iaa
    from storage.tenant_store import kv_get, kv_set
    out: list[tuple[str, str]] = []
    try:
        for rule_id, people in iaa.approvers_for(_config(tenant_id), rules or ()).items():
            for email in people:
                key = _notice_key(tenant_id, rule_id, email)
                if kv_get(key):
                    continue
                kv_set(key, {"at": 1}, ttl=NOTICE_EVERY_S)
                out.append((rule_id, email))
    except Exception:       # noqa: BLE001
        log.warning("approver notice check failed", exc_info=True)
    return out


def notice_text(rule_id: str, link: str) -> tuple[str, str, str]:
    """(subject, text, html): no prompt, file, reason or requester."""
    import html
    subject = f"Exception requests are waiting for you in {rule_id}"
    text = (f"New exception requests are waiting for your review in team policy {rule_id}.\n\n"
            f"Open Requests I approve: {link}\n")
    body = (f"<p>New exception requests are waiting for your review in team policy "
            f"<b>{html.escape(rule_id)}</b>.</p>"
            f'<p><a href="{html.escape(link, quote=True)}">Open Requests I approve</a></p>')
    return subject, text, body


async def notify_approvers(tenant_id: str, rules: list) -> int:
    """Email the approvers of a new request's rules. Returns how many were
    sent. Never raises; skipped when email is not configured or switched off."""
    if not rules or not email_on():
        return 0
    from core import email_resend
    from core.agent_detection.notify import email_sender
    base = (os.environ.get("SHIELD_PORTAL_BASE_URL", "") or "").rstrip("/")
    link = f"{base}/tenant#exceptions-mine" if base else "your Shield portal, Exceptions, Requests I approve"
    sent = 0
    for rule_id, email in due_notices(tenant_id, rules):
        subject, text, body = notice_text(rule_id, link)
        try:
            await email_resend.send(email, subject, text, body, sender=email_sender())
            sent += 1
        except Exception:       # noqa: BLE001 - the portal badge still shows the count
            log.warning("approver email not sent (%s)", rule_id)
    return sent


# ── deciding and reading (both planes) ───────────────────────────────


def effective_approvers(tenant_config: Optional[dict], rec: dict) -> tuple[list[str], list[str]]:
    """(approvers, the rule ids naming them) for a request: the most specific
    layer of the requester's chain that names any, from current settings, so
    removing someone from a rule removes their rights at once (§5). A record
    without layers counts every rule it holds."""
    from core import identity_app_access as iaa
    from core import identity_scopes as ids
    by_rule = iaa.approvers_for(tenant_config, list(rec.get("rules") or ()))
    if not by_rule:
        return [], []
    pairs = [p for p in rec.get("rule_layers") or () if isinstance(p, (list, tuple)) and len(p) == 2]
    if pairs:
        rank = {layer: i for i, layer in enumerate(ids.LAYERS)}
        named = [(rank.get(layer, -1), rule) for layer, rule in pairs if rule in by_rule]
        best = max((r for r, _ in named), default=None)
        chosen = sorted({rule for r, rule in named if r == best})
    else:
        chosen = sorted(by_rule)
    return sorted({e.strip().lower() for r in chosen for e in by_rule.get(r, ())}), chosen


def requester_names(tenant_id: str, rec: dict) -> set[str]:
    """The requester's directory UPN and mail, and the UPN their laptop
    reported, lowercased. For refusing self-approval only: a forged hint can
    only stop an approver, never let one through."""
    out: set[str] = set()
    key = str(rec.get("user_key") or "")
    if not key:
        return out
    try:
        from core.directory import store as st
        oid = (st.hmget_str(st.k_keys(tenant_id), [key]) or [None])[0]
        user = st.get_user(tenant_id, oid) if oid else None
        for f in ("upn", "mail"):
            if user and isinstance(user.get(f), str) and user[f].strip():
                out.add(user[f].strip().lower())
    except Exception:       # noqa: BLE001
        log.debug("directory lookup for self-approval failed", exc_info=True)
    try:
        from core import identity_guard as ig
        seen = ig._json(ig._hget(ig.k_seen(tenant_id), str(rec.get("device_id") or ""))) or {}
        entries = [seen.get("console_user")] + list(seen.get("sessions") or ()) \
            + list(seen.get("recent_users") or ())
        for e in entries:
            if isinstance(e, dict) and e.get("key") == key and isinstance(e.get("upn"), str):
                out.add(e["upn"].strip().lower())
    except Exception:       # noqa: BLE001
        log.debug("device hint for self-approval failed", exc_info=True)
    return out


def _principal(request):
    from core.auth import portal_principal
    try:
        return portal_principal(request)
    except Exception:       # noqa: BLE001
        return None


def _email(principal) -> str:
    return str((principal or {}).get("email") or "").strip().lower()


def _is_admin(request, principal) -> bool:
    from core.auth import admin_caller
    return admin_caller(request) is not None or bool(principal and principal.get("is_admin"))


def _refuse(status: int, code: str, message: str):
    from fastapi import HTTPException
    raise HTTPException(status_code=status, detail={"error": code, "message": message})


def _not_self(tenant_id: str, rec: Optional[dict], email: str) -> None:
    if rec and email and email in requester_names(tenant_id, rec):
        _refuse(403, "self_approval", "The person who asked cannot decide their own request.")


def require_decider(request, tenant_id: str, rec: Optional[dict], action: str, *,
                    always: bool = False) -> dict:
    """The decide gate (§4.3). Returns {"as": "admin"} or {"as": "approver",
    "rules": [...]}; raises HTTPException otherwise.

      1. an admin caller or a signed-in portal admin: require_registry_write
      2. a signed-in non-admin among the request's effective approvers:
         allowed, except "Approve always" and site requests (403 admin_only)
      3. anyone else: require_registry_write, as today
    """
    from core import identity_app_access as iaa
    from core.auth import require_registry_write
    principal = _principal(request)
    email = _email(principal)
    if not _is_admin(request, principal) and principal is not None and email \
            and rec is not None and iaa.enabled():
        approvers, rules = effective_approvers(_config(tenant_id), rec)
        if email in approvers:
            if always or rec.get("kind") == "site":
                _refuse(403, "admin_only", "Only a workspace admin can approve every time "
                                           "or decide access to an AI service.")
            _not_self(tenant_id, rec, email)
            return {"as": "approver", "rules": rules}
    require_registry_write(request, tenant_id, action)
    _not_self(tenant_id, rec, email)
    return {"as": "admin"}


def may_approve_any(request, tenant_id: str) -> list[str]:
    """The rule ids a signed-in non-admin approves for, else []."""
    from core import identity_app_access as iaa
    principal = _principal(request)
    email = _email(principal)
    if principal is None or not email or _is_admin(request, principal) or not iaa.enabled():
        return []
    return iaa.rules_approved_by(_config(tenant_id), email)


def reader_rules(request, tenant_id: str, settings: dict) -> Optional[list[str]]:
    """Who may read the queue. None: everything, as today. A list: only
    requests in these rules (an approver, with reviewers_only on). Raises 403
    for anyone else when reviewers_only is on."""
    if not settings.get("reviewers_only"):
        return None
    from core.auth import MODE_ENFORCE, scoped_write_allowed
    principal = _principal(request)
    if _is_admin(request, principal) or (principal is None
                                         and scoped_write_allowed(request, tenant_id, MODE_ENFORCE)):
        return None
    mine = may_approve_any(request, tenant_id)
    if mine:
        return mine
    _refuse(403, "reviewers_only", "Only admins and named approvers can read exception requests "
                                   "in this workspace.")
