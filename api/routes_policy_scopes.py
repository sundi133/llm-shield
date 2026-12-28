"""Policy scopes config routes (docs/specs/policy-scopes.md, task 2).

Global + per-team I/O policies selected by a request header. Two routers share
one set of handlers:

- ``/v1/tenant/me/policy-scopes``: the tenant itself (key or portal session).
  Reads need the tenant; writes go through ``require_config_write``, the same
  gate as every other tenant config write.
- ``/v1/admin/tenants/{tenant_id}/policy-scopes``: the platform operator.
  ``/v1/admin/*`` is already admin-authenticated; managed credentials are
  scoped per operation like the rest of ``routes_tenant``.

Off the guard path: these routes only read and write the tenant record. The
guard path reads ``policy_scopes`` from the tenant config it already caches
(task 3), so a change applies within that cache's 60 s, like any policy edit.
``POST .../preview`` reads the store fresh, so it reflects a save at once.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from core.auth import require_config_write
from core.policy_scopes import (
    MISSING, RULE_GLOBAL, STAGE_KEYS, assignment_key, resolve, rules_for_values, scopes_disabled,
)
from storage.admin_audit import log_admin_action
from storage.policy_scopes_store import (
    AmbiguousKeyPrefix, InvalidScopes, KeyPrefixNotFound, TenantNotFound,
    VersionConflict, change_scopes, discovery_enabled, get_scopes, read_seen,
    resolve_key_prefix, stale_warnings,
)

logger = logging.getLogger("votal.policy_scopes_routes")

tenant_router = APIRouter(prefix="/v1/tenant/me/policy-scopes", tags=["policy-scopes"])
admin_router = APIRouter(prefix="/v1/admin/tenants/{tenant_id}/policy-scopes",
                         tags=["policy-scopes"])


class SettingsBody(BaseModel):
    enabled: bool = True
    selectors: list[dict] = Field(default_factory=list)
    missing: str = "global"
    unmatched: Optional[dict] = None
    expected_version: Optional[int] = None


class RuleBody(BaseModel):
    match: dict = Field(default_factory=dict)
    assigned_only: bool = False
    input_guardrails: Optional[dict] = None
    output_guardrails: Optional[dict] = None
    # docs/specs/identity-ai-access-exceptions.md §3: optional, stored only when sent.
    ai_access: Optional[dict] = None
    exceptions: Optional[dict] = None
    expected_version: Optional[int] = None


class KeyBindingBody(BaseModel):
    allowed: list[str] = Field(default_factory=list)
    expected_version: Optional[int] = None


class IdentityBody(BaseModel):
    enabled: bool = False
    assignments: list = Field(default_factory=list)       # each checked by validate_identity
    expected_version: Optional[int] = None


class PreviewBody(BaseModel):
    headers: dict = Field(default_factory=dict)
    key_prefix: Optional[str] = None


# ── Caller resolution ────────────────────────────────────────────────────────

async def _tenant_caller(request: Request, body: Optional[BaseModel] = None,
                         write: bool = False) -> tuple[str, str]:
    """``(tenant_id, actor)`` for the tenant routes."""
    from api.routes_tenant_self import _actor, _reject_tenant_id_spoof, _require_tenant
    await _reject_tenant_id_spoof(request, body.model_dump() if body else None)
    tenant_id = _require_tenant(request)
    if write:
        require_config_write(request, tenant_id, "change the tenant's policy scopes")
    return tenant_id, _actor(request, tenant_id)


def _admin_caller(request: Request, tenant_id: str, write: bool = False) -> str:
    """The actor for the admin routes, after the managed-credential scope check."""
    from core.auth import admin_actor, require_admin_scope
    require_admin_scope(request, "tenants:write" if write else "tenants:read", tenant_id)
    return admin_actor(request)


# ── Shared handlers ──────────────────────────────────────────────────────────

def _errors_to_http(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except TenantNotFound:
        raise HTTPException(status_code=404, detail="Tenant not found")
    except VersionConflict as e:
        raise HTTPException(status_code=409, detail={
            "message": "Policy scopes changed since you loaded them. Reload and retry.",
            "current_version": e.current})
    except InvalidScopes as e:
        raise HTTPException(status_code=422, detail={"errors": e.errors})


def _audit(request: Request, action: str, actor: str, tenant_id: str, metadata: dict) -> None:
    log_admin_action(
        action=action, actor=actor, tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        metadata=metadata,
    )


def _read(tenant_id: str) -> dict:
    tenant, scopes = _errors_to_http(get_scopes, tenant_id)
    return {"tenant_id": tenant_id, "policy_scopes": scopes,
            "warnings": stale_warnings(tenant, scopes),
            "kill_switch": scopes_disabled()}


def _put_settings(request: Request, tenant_id: str, actor: str, body: SettingsBody) -> dict:
    def mutate(s: dict) -> None:
        s["enabled"] = body.enabled
        s["selectors"] = body.selectors
        s["missing"] = body.missing
        if body.unmatched is None:
            s.pop("unmatched", None)
        else:
            s["unmatched"] = body.unmatched
    saved = _errors_to_http(change_scopes, tenant_id, mutate, body.expected_version,
                            only_rules=set(), check_unmatched=True, actor=actor)
    _audit(request, "policy_scopes_settings", actor, tenant_id, {
        "enabled": body.enabled,
        "selectors": [s.get("header") for s in body.selectors if isinstance(s, dict)],
        "missing": body.missing, "unmatched": body.unmatched is not None,
        "version": saved["version"]})
    return {"status": "updated", "policy_scopes": saved}


def _rule_sections(tenant_id: str, rule: dict, body: RuleBody) -> None:
    """The rule's ai_access and exceptions, normalized, with approvers checked
    against the tenant's members. 422 naming every problem."""
    from core import identity_app_access as iaa
    if body.ai_access is None and body.exceptions is None:
        return
    where = f"rules.{rule['id']}"
    errors: list[str] = []
    ai = iaa.normalize_ai_access(body.ai_access, f"{where}.ai_access", errors)
    exc = iaa.normalize_exceptions(body.exceptions, f"{where}.exceptions", errors)
    if ai is not None:
        rule["ai_access"] = ai
    if exc is not None:
        rule["exceptions"] = exc
        from storage import signup_store
        errors += iaa.approver_errors(rule, where,
                                      lambda e: signup_store.member_role(tenant_id, e) is not None)
    if errors:
        raise HTTPException(status_code=422, detail={"errors": errors})


def _put_rule(request: Request, tenant_id: str, actor: str, rule_id: str, body: RuleBody) -> dict:
    rule = {"id": rule_id, "match": body.match}
    if body.assigned_only:
        rule["assigned_only"] = True
    for stage in STAGE_KEYS:
        value = getattr(body, stage)
        if value is not None:
            rule[stage] = value
    _rule_sections(tenant_id, rule, body)
    created = []

    def mutate(s: dict) -> None:
        rules = s.setdefault("rules", [])
        for i, existing in enumerate(rules):
            if isinstance(existing, dict) and existing.get("id") == rule_id:
                # A body that leaves a section out keeps the stored one, so a
                # portal page that predates it cannot drop it by saving; an
                # explicit null removes it.
                sent = getattr(body, "model_fields_set", None) or getattr(body, "__fields_set__", set())
                for sec in ("ai_access", "exceptions"):
                    if sec not in sent and isinstance(existing.get(sec), dict):
                        rule[sec] = existing[sec]
                rules[i] = rule
                return
        rules.append(rule)
        created.append(True)
    saved = _errors_to_http(change_scopes, tenant_id, mutate, body.expected_version,
                            only_rules={rule_id}, actor=actor)
    _audit(request, "policy_scopes_rule_create" if created else "policy_scopes_rule_update",
           actor, tenant_id, {"rule": rule_id, "match": body.match,
                              "input_guardrails": list((body.input_guardrails or {}).keys()),
                              "output_guardrails": list((body.output_guardrails or {}).keys()),
                              **({"ai_access": rule["ai_access"]["mode"]} if "ai_access" in rule else {}),
                              **({"exceptions": rule["exceptions"]["requests"],
                                  "approvers": len(rule["exceptions"]["approvers"])}
                                 if "exceptions" in rule else {}),
                              "version": saved["version"]})
    return {"status": "created" if created else "updated", "rule": rule, "policy_scopes": saved}


def _delete_rule(request: Request, tenant_id: str, actor: str, rule_id: str) -> Response:
    def mutate(s: dict) -> None:
        rules = s.get("rules") or []
        kept = [r for r in rules if not (isinstance(r, dict) and r.get("id") == rule_id)]
        if len(kept) == len(rules):
            raise LookupError(rule_id)
        s["rules"] = kept
    try:
        saved = _errors_to_http(change_scopes, tenant_id, mutate, actor=actor)
    except LookupError:
        raise HTTPException(status_code=404, detail=f"No rule '{rule_id}'")
    _audit(request, "policy_scopes_rule_delete", actor, tenant_id,
           {"rule": rule_id, "version": saved["version"]})
    return Response(status_code=204)


def _put_binding(request: Request, tenant_id: str, actor: str, key_prefix: str,
                 body: KeyBindingBody) -> dict:
    try:
        _errors_to_http(resolve_key_prefix, tenant_id, key_prefix)
    except KeyPrefixNotFound:
        raise HTTPException(status_code=404, detail=f"No key of this tenant starts with '{key_prefix}'")
    except AmbiguousKeyPrefix:
        raise HTTPException(status_code=409, detail=f"More than one key starts with '{key_prefix}'")

    def mutate(s: dict) -> None:
        s.setdefault("key_bindings", {})[key_prefix] = body.allowed
    saved = _errors_to_http(change_scopes, tenant_id, mutate, body.expected_version, actor=actor)
    _audit(request, "policy_scopes_key_binding", actor, tenant_id,
           {"key_prefix": key_prefix, "allowed": body.allowed, "version": saved["version"]})
    return {"status": "updated", "key_prefix": key_prefix, "allowed": body.allowed,
            "policy_scopes": saved}


def _delete_binding(request: Request, tenant_id: str, actor: str, key_prefix: str) -> Response:
    def mutate(s: dict) -> None:
        bindings = s.get("key_bindings") or {}
        if key_prefix not in bindings:
            raise LookupError(key_prefix)
        del bindings[key_prefix]
    try:
        saved = _errors_to_http(change_scopes, tenant_id, mutate, actor=actor)
    except LookupError:
        raise HTTPException(status_code=404, detail=f"No binding for '{key_prefix}'")
    _audit(request, "policy_scopes_key_binding_delete", actor, tenant_id,
           {"key_prefix": key_prefix, "version": saved["version"]})
    return Response(status_code=204)


def _tiers(effective: dict) -> dict:
    """Each effective guardrail's tier, so a slow (LLM) guardrail is visible
    before it is saved. The admin image ships no guardrail registry; there the
    tier reads as unknown rather than failing the preview."""
    try:
        from guardrails.registry import get_guardrail
    except Exception:
        get_guardrail = None
    out = {}
    for stage in STAGE_KEYS:
        for name in effective.get(stage) or {}:
            g = get_guardrail(name) if get_guardrail else None
            out[name] = getattr(g, "tier", None) or "unknown"
    return out


def _preview(tenant_id: str, body: PreviewBody) -> dict:
    """Which rule a request would land in, and the policy it would run.

    Evaluated even while scopes are switched off for the tenant, so an admin
    can test rules before turning them on; ``scopes_active`` says whether live
    traffic would see the same thing.
    """
    tenant, scopes = _errors_to_http(get_scopes, tenant_id)
    active = bool(scopes.get("enabled")) and not scopes_disabled()
    trial = dict(tenant)
    trial["policy_scopes"] = {**scopes, "enabled": True}

    lowered = {}
    for name, value in (body.headers or {}).items():
        values = value if isinstance(value, list) else [value]
        lowered.setdefault(str(name).lower(), []).extend(str(v) for v in values)

    resolution = resolve(trial, lambda n: lowered.get(n.lower(), []),
                         key_prefix=body.key_prefix, memo=False)
    decision = resolution.decision
    effective = {stage: (resolution.config or {}).get(stage) or {} for stage in STAGE_KEYS}
    return {
        "tenant_id": tenant_id,
        "scopes_active": active,
        "kill_switch": scopes_disabled(),
        "value": decision.value if decision else MISSING,
        "source_header": decision.header if decision else None,
        "rule": decision.rule if decision else RULE_GLOBAL,
        "outcome": decision.outcome if decision else "applied",
        "effective": effective,
        "guardrail_tiers": _tiers(effective),
    }


def _discovered(tenant_id: str, limit: int) -> dict:
    """Header values seen on the guard path, and the rule each lands in now.

    ``matched_rule`` is computed against the current rules, not the ones in
    force when the value was seen, so an admin sees what a rule they just
    wrote would catch.
    """
    tenant, _ = _errors_to_http(get_scopes, tenant_id)
    rows = read_seen(tenant_id)
    shown = rows[:limit]
    matched = rules_for_values(tenant, [r["value"] for r in shown])
    for row in shown:
        row["matched_rule"] = matched.get(row["value"])
    return {"tenant_id": tenant_id, "discovery_enabled": discovery_enabled(),
            "total": len(rows), "values": shown}


# ── Identity layers (docs/specs/identity-policy-layers.md) ──────────────────
#
# Admin-plane work only: the directory and chain reads below never run on the
# guard path. core.directory is imported inside the handlers so importing this
# router stays cheap on the data plane.


def _capture_user(tenant_id: str) -> bool:
    try:
        from core.dlp import device_store
        from core.dlp.devices import capture_user_on
        return capture_user_on(device_store.get_policy(tenant_id))
    except Exception:       # noqa: BLE001
        return False


def _dir():
    from core.directory import chains, store
    return store, chains


def _directory_on(tenant_id: str) -> bool:
    store, _c = _dir()
    try:
        return store.enabled() and store.has_directory(tenant_id)
    except Exception:       # noqa: BLE001
        return False


def _identity_of(scopes: dict) -> dict:
    ident = scopes.get("identity")
    return ident if isinstance(ident, dict) else {"enabled": False, "assignments": []}


def _identity_details(tenant_id: str, scopes: dict, ident: dict) -> tuple[list[str], dict]:
    """(warnings, names): what no longer resolves, and display names for the
    users and groups assignments point at."""
    from core import identity_scopes as ids
    warnings: list[str] = []
    names: dict[str, str] = {}
    rules = {r.get("id") for r in scopes.get("rules") or () if isinstance(r, dict)}
    assignments = [a for a in ident.get("assignments") or () if isinstance(a, dict)]
    for a in assignments:
        t, i = assignment_key(a)
        if a.get("rule") not in rules:
            warnings.append(f"{t} {i}: rule '{a.get('rule')}' no longer exists, so this assignment does nothing")
    if ident.get("enabled"):
        if not ids.flag_on():
            warnings.append("Identity policies are off on this server (SHIELD_IDENTITY_SCOPES); "
                            "laptops get the global and team-header policies only")
        if not _capture_user(tenant_id):
            warnings.append("Record the signed-in user is off in the DLP policy, so laptops "
                            "report no user and only fleet assignments apply")
    if not _directory_on(tenant_id):
        if any(assignment_key(a)[0] in ("user", "group", "dept") for a in assignments):
            warnings.append("No directory is connected, so user, group and department "
                            "assignments do nothing yet")
        return warnings, names
    store, _c = _dir()
    users = [assignment_key(a)[1] for a in assignments if assignment_key(a)[0] == "user"]
    groups = [assignment_key(a)[1] for a in assignments if assignment_key(a)[0] == "group"]
    found_u = store.get_users(tenant_id, users)
    graph = store.group_graph(tenant_id)
    dept_names = {d["name"].lower(): d["name"] for d in store.departments(tenant_id)}
    depts = set(dept_names)
    for uid in users:
        u = found_u.get(uid)
        if not u or u.get("removed_at"):
            warnings.append(f"user {uid}: not in the directory")
        else:
            names[f"user:{uid}"] = u.get("display") or u.get("upn") or uid
            if not [k for k in store.join_keys({**u, "id": uid}) if k.startswith("sid:")]:
                warnings.append(f"user {names[f'user:{uid}']}: has no Windows SID in the directory, "
                                f"so a laptop can only match them by UPN and this assignment does not apply")
    for gid in groups:
        g = graph.get(gid)
        if not g:
            warnings.append(f"group {gid}: not in the directory")
        else:
            names[f"group:{gid}"] = g.get("name") or gid
    for a in assignments:
        t, i = assignment_key(a)
        if t == "dept" and i not in depts:
            warnings.append(f"department {i}: no directory user has it")
        elif t == "dept":
            names[f"dept:{i}"] = dept_names[i]
    return warnings, names


def _fleets(tenant_id: str) -> list[str]:
    try:
        from core.dlp import device_index
        return sorted(device_index._smembers(device_index._fleets_key(tenant_id)))[:500]
    except Exception:       # noqa: BLE001
        return []


def _get_identity(tenant_id: str) -> dict:
    _store, chains = _dir()
    from core import identity_scopes as ids
    _tenant, scopes = _errors_to_http(get_scopes, tenant_id)
    ident = _identity_of(scopes)
    warnings, names = _identity_details(tenant_id, scopes, ident)
    return {"tenant_id": tenant_id, "version": int(scopes.get("version") or 0),
            "identity": ident, "warnings": warnings, "names": names,
            "server_flag": ids.flag_on(), "capture_user": _capture_user(tenant_id),
            "directory": _directory_on(tenant_id), "chains": chains.meta(tenant_id),
            "fleets": _fleets(tenant_id),
            "rules": [{"id": r.get("id"), "assigned_only": bool(r.get("assigned_only"))}
                      for r in scopes.get("rules") or () if isinstance(r, dict)]}


def _put_identity(request: Request, tenant_id: str, actor: str, body: IdentityBody) -> dict:
    _store, chains = _dir()
    assignments = []
    for a in body.assignments:
        if isinstance(a, dict) and isinstance(a.get("target"), dict):
            t, i = assignment_key(a)
            out = {"target": {"type": t, "id": i}, "rule": a.get("rule")}
            if a.get("priority"):
                out["priority"] = a["priority"]
            assignments.append(out)
        else:
            assignments.append(a)
    if body.enabled and not _capture_user(tenant_id):
        raise HTTPException(status_code=422, detail={"errors": [
            "Turn on Record the signed-in user (Device DLP > DLP policy) before identity "
            "policies: without it laptops report no user"]})

    def mutate(s: dict) -> None:
        rules = {r.get("id") for r in s.get("rules") or () if isinstance(r, dict)}
        missing = sorted({a.get("rule") for a in assignments if isinstance(a, dict)
                          and isinstance(a.get("rule"), str) and a.get("rule") not in rules})
        if missing:
            raise InvalidScopes([f"identity: no rule '{r}'" for r in missing])
        s["identity"] = {"enabled": body.enabled, "assignments": assignments}
    saved = _errors_to_http(change_scopes, tenant_id, mutate, body.expected_version)
    by_type: dict[str, int] = {}
    for a in assignments:
        if isinstance(a, dict):
            t = (a.get("target") or {}).get("type")
            by_type[t] = by_type.get(t, 0) + 1
    _audit(request, "policy_scopes_identity", actor, tenant_id,
           {"enabled": body.enabled, "assignments": by_type, "version": saved["version"]})
    chains.request(tenant_id)
    return {"status": "updated", "identity": saved.get("identity"), "version": saved["version"]}


def _person(tenant_id: str, who: str) -> tuple[Optional[dict], str, str]:
    """(directory user, how it matched, laptop key) for a directory user id or
    a laptop key (sid:..., local:...)."""
    store, _c = _dir()
    who = (who or "").strip()
    if not who or not _directory_on(tenant_id):
        return None, "", who if who.startswith(("sid:", "local:")) else ""
    if who.startswith(("sid:", "local:")):
        hit = store.resolve(tenant_id, [{"key": who}]).get(who)
        if not hit:
            return None, "", who
        u = store.get_user(tenant_id, hit["id"])
        return ({**u, "id": hit["id"]} if u else None), hit["match"], who
    u = store.get_user(tenant_id, who)
    if not u:
        return None, "", ""
    u = {**u, "id": who}
    sids = [k for k in store.join_keys(u) if k.startswith("sid:")]
    return u, ("sid" if sids else "upn"), (sids[0] if sids else "")


def _effective(tenant_id: str, who: str, fleet: str) -> dict:
    """The policy a laptop user gets, and where each guardrail came from.
    Live from the directory and the current assignments (not the stored
    chains), so it shows a save at once."""
    from core import identity_scopes as ids
    from core.policy_scopes import _STRICTNESS
    store, chains = _dir()
    tenant, scopes = _errors_to_http(get_scopes, tenant_id)
    trial = {**tenant, "policy_scopes": scopes}
    ident = _identity_of(scopes)
    assignments = ident.get("assignments") or []
    user, match, key = _person(tenant_id, who)
    if who and user is None and not key:
        raise HTTPException(status_code=404, detail="No such directory user")
    applies, reason = True, ""
    if user is None and key:
        applies, reason = False, "This laptop user is not in the directory: only fleet assignments apply"
    elif user is not None and match != "sid":
        applies, reason = False, ("Matched by UPN, which the laptop reports itself: only fleet "
                                  "assignments apply. A Windows SID in the directory fixes this")
    groups = store.transitive(tenant_id, list(user.get("groups") or [])) if user and applies else []
    chain = ids.chain_for(assignments, fleet=fleet,
                          dept=str((user or {}).get("department") or "") if applies else "",
                          groups=groups, user=str((user or {}).get("id") or "") if applies else "")
    rules = {r["id"]: r for r in scopes.get("rules") or () if isinstance(r, dict) and r.get("id")}
    eff = ids.merge(trial, chain)
    src = ids.sources(rules, chain)
    overlay = ids.build_overlay(rules, chain)
    stages, raised = {}, []
    for stage in STAGE_KEYS:
        glob = tenant.get(stage) or {}
        rows = {}
        for name, g in (eff.get(stage) or {}).items():
            if isinstance(g, dict):
                rows[name] = {"enabled": g.get("enabled", True), "action": g.get("action"),
                              "from": (src.get(stage) or {}).get(name, "global")}
        stages[stage] = rows
        for name, o in (overlay.get(stage) or {}).items():
            gl = glob.get(name)
            if isinstance(gl, dict) and gl.get("enabled", True) and \
                    _STRICTNESS.get(o.get("action"), -1) < _STRICTNESS.get(gl.get("action"), -1):
                raised.append({"stage": stage, "guardrail": name, "asked": o.get("action"),
                               "kept": gl.get("action"), "by": (src.get(stage) or {}).get(name)})
    stored = chains.get(tenant_id, key) if key.startswith("sid:") else None
    live = [list(l) for l in chain if l[0] != "fleet"]
    apps, exc = _effective_apps(tenant_id, trial, fleet, chain)
    return {
        "ai_access": apps, "exceptions": exc,
        "tenant_id": tenant_id, "identity_enabled": bool(ident.get("enabled")),
        "server_flag": ids.flag_on(), "applies": applies, "reason": reason,
        "user": ({"id": user.get("id"), "display": user.get("display") or "",
                  "email": user.get("mail") or user.get("upn") or "",
                  "department": user.get("department") or "", "key": key,
                  "enabled": user.get("enabled", True) is not False} if user else
                 ({"key": key} if key else None)),
        "match": match, "fleet": fleet,
        "chain": [{"layer": l, "rule": r, "priority": p} for l, r, p in chain],
        "tag": ids.chain_tag(chain),
        "stages": stages, "floor_raised": raised,
        "pending_recompute": applies and bool(key) and (stored or []) != live,
    }


def _effective_apps(tenant_id: str, trial: dict, fleet: str, chain) -> tuple[Optional[dict], Optional[dict]]:
    """This person's AI apps and exception settings
    (docs/specs/identity-ai-access-exceptions.md §4.4), or (None, None) when
    switched off or unreadable: the view never fails over them."""
    from core import identity_app_access as iaa
    if not iaa.enabled():
        return None, None
    try:
        from core import prompt_exceptions as pe
        from core.discovery import catalog
        from core.dlp import device_store
        exc = iaa.resolve_exceptions(trial, chain, pe.get_settings(tenant_id))
        apps = iaa.resolve_ai_access(trial, device_store.get_policy(tenant_id), fleet, chain,
                                     catalog.entries(tenant_id), requests_off=not exc["requests"])
        return apps, exc
    except Exception:       # noqa: BLE001
        logger.warning("effective AI apps failed", exc_info=True)
        return None, None


def _recompute(request: Request, tenant_id: str, actor: str) -> dict:
    _store, chains = _dir()
    chains.request(tenant_id)
    _audit(request, "policy_scopes_identity_recompute", actor, tenant_id, {})
    return {"status": "queued", "chains": chains.meta(tenant_id)}


# ── Tenant routes ────────────────────────────────────────────────────────────

@tenant_router.get("")
async def get_my_policy_scopes(request: Request):
    tenant_id, _ = await _tenant_caller(request)
    return _read(tenant_id)


@tenant_router.put("/settings")
async def put_my_settings(request: Request, body: SettingsBody):
    tenant_id, actor = await _tenant_caller(request, body, write=True)
    return _put_settings(request, tenant_id, actor, body)


@tenant_router.put("/rules/{rule_id}")
async def put_my_rule(request: Request, rule_id: str, body: RuleBody):
    tenant_id, actor = await _tenant_caller(request, body, write=True)
    return _put_rule(request, tenant_id, actor, rule_id, body)


@tenant_router.delete("/rules/{rule_id}", status_code=204)
async def delete_my_rule(request: Request, rule_id: str):
    tenant_id, actor = await _tenant_caller(request, write=True)
    return _delete_rule(request, tenant_id, actor, rule_id)


@tenant_router.put("/key-bindings/{key_prefix}")
async def put_my_binding(request: Request, key_prefix: str, body: KeyBindingBody):
    tenant_id, actor = await _tenant_caller(request, body, write=True)
    return _put_binding(request, tenant_id, actor, key_prefix, body)


@tenant_router.delete("/key-bindings/{key_prefix}", status_code=204)
async def delete_my_binding(request: Request, key_prefix: str):
    tenant_id, actor = await _tenant_caller(request, write=True)
    return _delete_binding(request, tenant_id, actor, key_prefix)


@tenant_router.post("/preview")
async def preview_my_scope(request: Request, body: PreviewBody):
    tenant_id, _ = await _tenant_caller(request, body)
    return _preview(tenant_id, body)


@tenant_router.get("/discovered")
async def my_discovered_values(request: Request, limit: int = Query(200, ge=1, le=2000)):
    tenant_id, _ = await _tenant_caller(request)
    return _discovered(tenant_id, limit)


@tenant_router.get("/identity")
async def get_my_identity(request: Request):
    tenant_id, _ = await _tenant_caller(request)
    return await _thread(_get_identity, tenant_id)


@tenant_router.put("/identity")
async def put_my_identity(request: Request, body: IdentityBody):
    tenant_id, actor = await _tenant_caller(request, body, write=True)
    return await _thread(_put_identity, request, tenant_id, actor, body)


@tenant_router.get("/effective")
async def my_effective(request: Request, user: str = Query("", max_length=300),
                       fleet: str = Query("", max_length=64)):
    tenant_id, _ = await _tenant_caller(request)
    return await _thread(_effective, tenant_id, user, fleet)


@tenant_router.post("/identity/recompute", status_code=202)
async def my_identity_recompute(request: Request):
    tenant_id, actor = await _tenant_caller(request, write=True)
    return await _thread(_recompute, request, tenant_id, actor)


# ── Admin routes ─────────────────────────────────────────────────────────────

@admin_router.get("")
async def admin_get_policy_scopes(request: Request, tenant_id: str):
    _admin_caller(request, tenant_id)
    return _read(tenant_id)


@admin_router.put("/settings")
async def admin_put_settings(request: Request, tenant_id: str, body: SettingsBody):
    actor = _admin_caller(request, tenant_id, write=True)
    return _put_settings(request, tenant_id, actor, body)


@admin_router.put("/rules/{rule_id}")
async def admin_put_rule(request: Request, tenant_id: str, rule_id: str, body: RuleBody):
    actor = _admin_caller(request, tenant_id, write=True)
    return _put_rule(request, tenant_id, actor, rule_id, body)


@admin_router.delete("/rules/{rule_id}", status_code=204)
async def admin_delete_rule(request: Request, tenant_id: str, rule_id: str):
    actor = _admin_caller(request, tenant_id, write=True)
    return _delete_rule(request, tenant_id, actor, rule_id)


@admin_router.put("/key-bindings/{key_prefix}")
async def admin_put_binding(request: Request, tenant_id: str, key_prefix: str,
                            body: KeyBindingBody):
    actor = _admin_caller(request, tenant_id, write=True)
    return _put_binding(request, tenant_id, actor, key_prefix, body)


@admin_router.delete("/key-bindings/{key_prefix}", status_code=204)
async def admin_delete_binding(request: Request, tenant_id: str, key_prefix: str):
    actor = _admin_caller(request, tenant_id, write=True)
    return _delete_binding(request, tenant_id, actor, key_prefix)


@admin_router.post("/preview")
async def admin_preview(request: Request, tenant_id: str, body: PreviewBody):
    _admin_caller(request, tenant_id)
    return _preview(tenant_id, body)


@admin_router.get("/discovered")
async def admin_discovered_values(request: Request, tenant_id: str,
                                  limit: int = Query(200, ge=1, le=2000)):
    _admin_caller(request, tenant_id)
    return _discovered(tenant_id, limit)


@admin_router.get("/identity")
async def admin_get_identity(request: Request, tenant_id: str):
    _admin_caller(request, tenant_id)
    return await _thread(_get_identity, tenant_id)


@admin_router.put("/identity")
async def admin_put_identity(request: Request, tenant_id: str, body: IdentityBody):
    actor = _admin_caller(request, tenant_id, write=True)
    return await _thread(_put_identity, request, tenant_id, actor, body)


@admin_router.get("/effective")
async def admin_effective(request: Request, tenant_id: str, user: str = Query("", max_length=300),
                          fleet: str = Query("", max_length=64)):
    _admin_caller(request, tenant_id)
    return await _thread(_effective, tenant_id, user, fleet)


async def _thread(fn, *args):
    """Directory reads are blocking Redis calls (Upstash is HTTP): run them off
    the event loop."""
    import asyncio
    return await asyncio.to_thread(fn, *args)
