"""Tenant self-service API — read + edit access for a tenant to manage their policies.

Uses the request.state.tenant_id set by ShieldMiddleware (resolved from API key).
Tenants can view and update their own guardrail policies. They cannot modify
RBAC, quota, plan, or API keys — those are admin-only.
"""

from typing import Optional, Union
import copy
import json
import re
import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request, Query
from pydantic import BaseModel, Field, model_validator, validator

from storage.tenant_store import get_tenant, update_tenant, set_tenant_policies, _get_redis
from storage.tenant_models import GuardrailPolicy, effective_quota
from storage.rate_limiter import get_usage
from storage.admin_audit import guardrail_audit, log_admin_action
from storage.audit_log import audit_logger, run_read
from core.policy_mode import ENFORCE, MONITOR, resolve_mode
from storage.custom_policies import (
    save_custom_policy,
    get_custom_policy,
    get_tenant_custom_policies,
    update_custom_policy,
    delete_custom_policy,
    enable_custom_policy,
    disable_custom_policy,
    get_policy_stats,
    validate_policy_prompt,
    max_policies_per_stage,
    sigma_max_policies_per_stage,
)
from core.auth import require_config_write

router = APIRouter(prefix="/v1/tenant", tags=["tenant-self"])


class TenantSelfUpdateRequest(BaseModel):
    """Fields a tenant is allowed to modify on their own config."""
    input_guardrails: Optional[dict[str, GuardrailPolicy]] = None
    output_guardrails: Optional[dict[str, GuardrailPolicy]] = None


class CustomPolicyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100, description="Policy name")
    description: str = Field(..., min_length=1, max_length=500, description="Policy description")
    prompt: Optional[str] = Field(None, min_length=20, max_length=2000, description="Natural language policy definition (format natural_language)")
    format: str = Field("natural_language", description="Policy format: natural_language or sigma")
    sigma_rule: Optional[Union[str, dict]] = Field(None, description="Sigma rule as YAML text or object (format sigma)")
    action: str = Field(..., description="Action to take when policy is violated")
    stage: str = Field("input", description="Policy stage: input or output")
    enabled: Optional[bool] = Field(True, description="Whether policy is enabled")
    confidence_threshold: Optional[float] = Field(0.8, ge=0.5, le=1.0, description="Minimum confidence for violation")
    priority: Optional[int] = Field(100, ge=1, le=1000, description="Policy priority (lower = higher priority)")

    @model_validator(mode="after")
    def _definition_for_format(self):
        if self.format not in ("natural_language", "sigma"):
            raise ValueError("format must be one of: ['natural_language', 'sigma']")
        if self.format == "natural_language" and not (self.prompt or "").strip():
            raise ValueError("prompt is required for a natural_language policy")
        if self.format == "sigma" and not self.sigma_rule:
            raise ValueError("sigma_rule is required for a sigma policy")
        return self

    @validator("stage")
    def validate_stage(cls, v):
        valid_stages = ["input", "output"]
        if v not in valid_stages:
            raise ValueError(f"Stage must be one of: {valid_stages}")
        return v

    @validator("action")
    def validate_action(cls, v):
        valid_actions = ["pass", "warn", "redact", "block"]
        if v not in valid_actions:
            raise ValueError(f"Action must be one of: {valid_actions}")
        return v

    @validator("name")
    def validate_name(cls, v):
        if not v.strip():
            raise ValueError("Policy name cannot be empty or whitespace only")
        return v.strip()

    @validator("prompt")
    def validate_prompt(cls, v):
        if v is None:
            return v
        if not v.strip():
            raise ValueError("Policy prompt cannot be empty or whitespace only")
        return v.strip()


class CustomPolicyUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = Field(None, min_length=1, max_length=500)
    prompt: Optional[str] = Field(None, min_length=20, max_length=2000)
    format: Optional[str] = Field(None, description="natural_language or sigma")
    sigma_rule: Optional[Union[str, dict]] = Field(None, description="Sigma rule as YAML text or object")
    action: Optional[str] = Field(None)
    stage: Optional[str] = Field(None)
    enabled: Optional[bool] = Field(None)
    confidence_threshold: Optional[float] = Field(None, ge=0.5, le=1.0)
    priority: Optional[int] = Field(None, ge=1, le=1000)

    @validator("stage")
    def validate_stage(cls, v):
        if v is not None:
            valid_stages = ["input", "output"]
            if v not in valid_stages:
                raise ValueError(f"Stage must be one of: {valid_stages}")
        return v

    @validator("action")
    def validate_action(cls, v):
        if v is not None:
            valid_actions = ["pass", "warn", "redact", "block"]
            if v not in valid_actions:
                raise ValueError(f"Action must be one of: {valid_actions}")
        return v


class ValidatePromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=2000)


def _actor(request: Request, tenant_id: str) -> str:
    """Who performed this action: the signed-in human, else the tenant.

    Wrapper so the import stays lazy — core.auth imports storage, and a
    module-level import here would make the dependency circular at boot.
    """
    from core.auth import audit_actor
    return audit_actor(request, tenant_id)


def _env_require_sso() -> bool:
    """Deployment-wide SSO-required posture (env), independent of any tenant."""
    import os
    return os.environ.get(
        "SHIELD_PORTAL_REQUIRE_SSO", "").strip().lower() in ("1", "true", "yes", "on")


def _require_sso_enabled(tenant_id: Optional[str] = None) -> bool:
    """Whether API-key auth is refused on the portal routes.

    Two switches, OR'd: the deployment-wide env posture
    (``SHIELD_PORTAL_REQUIRE_SSO``), and a per-tenant flag set by the PLATFORM
    OPERATOR on the admin plane (``PUT /v1/admin/tenants/{id}`` with
    ``require_sso``). The per-tenant flag is deliberately NOT tenant
    self-service: a tenant able to switch off the requirement that they sign in
    has not been required to. Called with no tenant_id (e.g. deployment posture)
    it reports the env switch alone, unchanged from before.

    Store-resilient: ``get_tenant`` returns None if Redis is down, so a blip
    does not escalate the per-tenant flag — and the key just resolved from the
    same store a moment ago, so None here is a rare transient. The guard/API
    path is unaffected either way (it never reaches this check).
    """
    if _env_require_sso():
        return True
    if tenant_id:
        t = get_tenant(tenant_id)
        if t and bool(t.get("require_sso")):
            return True
    return False


def _require_tenant(request: Request) -> str:
    """Ensure request has a resolved tenant, else reject.

    A portal session takes precedence over an API key. A browser holding a
    tenant key in localStorage from before SSO was enabled would otherwise keep
    acting as that key after the user signs in, and every action would stay
    attributed to the tenant rather than to them — the exact problem sessions
    exist to solve.

    Changing this one function gives every /v1/tenant/* handler session support
    at once, which is also why it is the one place this must be correct.
    """
    from core.auth import portal_principal

    principal = portal_principal(request)
    if principal and principal.get("tenant_id"):
        return principal["tenant_id"]

    tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None

    # The last rung of the ladder: once a tenant has verified SSO works, this
    # closes the shared-key path on the PORTAL routes only. Deliberately not a
    # per-tenant setting — it is a deployment posture, and a tenant able to
    # switch off the requirement that they sign in has not been required to.
    if tenant_id and _require_sso_enabled(tenant_id):
        raise HTTPException(
            status_code=403,
            detail="This workspace requires signing in with SSO. An API key "
                   "cannot be used for portal endpoints; sign in instead. "
                   "(API keys still work for the API/guard path.)",
        )

    if not tenant_id:
        raise HTTPException(
            status_code=401,
            detail="Sign in, or provide a tenant API key, to access "
                   "/v1/tenant/* endpoints",
        )
    return tenant_id


async def _reject_tenant_id_spoof(request: Request, body_dict: Optional[dict] = None) -> None:
    """Reject requests that try to set/override tenant_id via header or body.

    IDOR defense per IEMLabs VAPT finding 8.2 (May 2026). The only source
    of truth for tenant_id is the API key resolution in AuthMiddleware /
    ShieldMiddleware. Any caller-supplied tenant_id MUST equal that
    resolved value, else we reject — never silently override.

    Reads the raw request body so the check works even when the pydantic
    model would have silently dropped unknown fields like ``tenant_id``
    that the attacker added.
    """
    # Resolve the same way _require_tenant does. Reading request.state alone
    # would return early for a session-authenticated caller — no API key, so no
    # state.tenant_id — and silently disable this IDOR defence for exactly the
    # callers SSO introduces.
    from core.auth import portal_principal

    principal = portal_principal(request)
    resolved = (principal or {}).get("tenant_id") or (
        getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None)
    if not resolved:
        return  # _require_tenant() will handle the 401

    # 1. Header override attempt
    header_tid = request.headers.get("X-Tenant-Id") or request.headers.get("X-Tenant-ID")
    if header_tid and header_tid != resolved:
        raise HTTPException(
            status_code=403,
            detail="X-Tenant-Id header does not match authenticated tenant",
        )

    # 2. Body override attempt. Check both the model-parsed dict (if
    #    provided) AND the raw request JSON so spoofs in unknown fields
    #    can't sneak past a pydantic model with extras stripped.
    candidates: list[dict] = []
    if isinstance(body_dict, dict):
        candidates.append(body_dict)
    try:
        raw = await request.body()
        if raw:
            import json as _json
            parsed = _json.loads(raw)
            if isinstance(parsed, dict):
                candidates.append(parsed)
    except Exception:
        pass  # non-JSON body or already consumed — fine, header check still runs

    for d in candidates:
        for k in ("tenant_id", "tenantId", "tenant"):
            v = d.get(k)
            if isinstance(v, str) and v and v != resolved:
                raise HTTPException(
                    status_code=403,
                    detail=f"Body field {k!r} does not match authenticated tenant",
                )


@router.get("/me")
async def get_my_tenant(request: Request):
    """Return the current tenant's config (sanitized — no internal fields).

    IEMLabs VAPT finding 8.2 (IDOR, May 2026): the previous response
    enumerated every agent_key in the tenant's registry — a list of
    internal object references the caller can then use to probe other
    endpoints. We now return a count only; callers needing the full
    list go through /me/agents (also tenant-scoped) where each item is
    additionally permission-checked.
    """
    await _reject_tenant_id_spoof(request)
    tenant_id = _require_tenant(request)
    config = get_tenant(tenant_id)
    if not config:
        raise HTTPException(status_code=404, detail="Tenant not found")

    agent_count = 0
    try:
        import json as _json
        r = _get_redis()
        if r:
            raw = r.get(f"agents:{tenant_id}")
            if raw:
                parsed = _json.loads(raw)
                if isinstance(parsed, dict):
                    agent_count = len(parsed)
    except Exception:
        pass

    return {
        "tenant_id": config.get("tenant_id"),
        "name": config.get("name"),
        "plan": config.get("plan"),
        "input_guardrails": list(config.get("input_guardrails", {}).keys()),
        "output_guardrails": list(config.get("output_guardrails", {}).keys()),
        "quota": config.get("quota"),
        "agent_count": agent_count,
        # A self-serve trial's end, for the portal's welcome panel
        # (docs/specs/self-serve-signup.md); absent for every other tenant.
        **({"trial": {"expires_at": config["trial"].get("expires_at")}}
           if isinstance(config.get("trial"), dict) else {}),
    }


@router.get("/me/usage")
async def get_my_usage(request: Request):
    """Return the current tenant's usage against quota."""
    tenant_id = _require_tenant(request)
    config = get_tenant(tenant_id)
    if not config:
        raise HTTPException(status_code=404, detail="Tenant not found")

    # Off the event loop: the Overview tab fires this with five other reads
    # (docs/specs/telemetry-read-cost.md, task 1).
    usage = await run_read(get_usage, tenant_id)
    # The quota as enforced: the per-minute floor may be above the stored number.
    quota = effective_quota(config.get("quota"))
    max_min = quota.get("max_requests_per_minute") or 1
    max_day = quota.get("max_requests_per_day") or 1
    return {
        "tenant_id": tenant_id,
        "plan": config.get("plan"),
        "usage": usage,
        "quota": quota,
        "pct_of_minute_limit": round(100 * (usage.get("requests_this_minute", 0)) / max_min, 1),
        "pct_of_daily_limit": round(100 * (usage.get("requests_today", 0)) / max_day, 1),
    }


@router.get("/me/policies")
async def get_my_policies(request: Request):
    """Return the tenant's current input + output guardrail policies (full detail) including custom policies."""
    tenant_id = _require_tenant(request)
    config = get_tenant(tenant_id)
    if not config:
        raise HTTPException(status_code=404, detail="Tenant not found")

    # Get custom policies from both stages
    custom_input_policies = get_tenant_custom_policies(tenant_id, enabled_only=False, stage="input")
    custom_output_policies = get_tenant_custom_policies(tenant_id, enabled_only=False, stage="output")

    return {
        "tenant_id": tenant_id,
        "input_guardrails": config.get("input_guardrails", {}),
        "output_guardrails": config.get("output_guardrails", {}),
        "custom_policies": {
            "input": custom_input_policies,
            "output": custom_output_policies,
            "total": len(custom_input_policies) + len(custom_output_policies)
        }
    }


@router.put("/me/policies")
async def update_my_policies(request: Request, body: TenantSelfUpdateRequest):
    """Tenant updates their own input/output guardrail policies.

    Tenants cannot modify RBAC, quota, plan, or API keys via this route.
    Changes are logged in the admin audit with actor=tenant:<id>.
    """
    await _reject_tenant_id_spoof(request, body.dict() if body else None)
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "change the tenant's guardrail policies")
    existing = get_tenant(tenant_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Tenant not found")
    # get_tenant returns the cached dict and set_tenant_policies edits that
    # same object, so without a copy the audit's "before" is the new config.
    existing = copy.deepcopy(existing)

    updates = body.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")

    # Full replace (not merge) so removed guardrails are actually deleted
    config = set_tenant_policies(
        tenant_id,
        input_guardrails=updates.get("input_guardrails"),
        output_guardrails=updates.get("output_guardrails"),
        actor=_actor(request, tenant_id),
    )

    log_admin_action(
        action="tenant_self_update_policies",
        actor=_actor(request, tenant_id),
        tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        before={"input_guardrails": list((existing.get("input_guardrails") or {}).keys()),
                "output_guardrails": list((existing.get("output_guardrails") or {}).keys())},
        after={"input_guardrails": list((config.get("input_guardrails") or {}).keys()),
               "output_guardrails": list((config.get("output_guardrails") or {}).keys())},
        metadata={"updated_fields": list(updates.keys()),
                  **guardrail_audit(existing, config)},
    )

    return {
        "status": "updated",
        "tenant_id": tenant_id,
        "input_guardrails": config.get("input_guardrails", {}),
        "output_guardrails": config.get("output_guardrails", {}),
    }


# ── Enforcement mode (monitor / enforce) ─────────────────────────────────────
# Spec: docs/specs/tenant-enforce-mode.md. The platform admin API
# (PUT /v1/admin/tenants/{id}/policy-mode) writes the same field; these let the
# tenant's own SecOps see and change it.

# Where policy_mode takes effect. tests/test_tenant_policy_mode.py checks these
# against the call sites of core.policy_mode, so the portal cannot misstate what
# monitor mode covers.
POLICY_MODE_APPLIES_TO = ["/guardrails/input", "/guardrails/file", "tool and MCP calls",
                          "gateway", "OpenAI-compatible proxy", "agent chat", "LiteLLM",
                          "coding-agent prompts"]
POLICY_MODE_NOT_APPLIED_TO = ["/guardrails/output"]
_MODE_REASON_MAX = 500


def _mode_self_service() -> bool:
    """SHIELD_TENANT_POLICY_MODE_SELF_SERVICE: on unless set off. Read from the
    process, never the request; off keeps the mode admin-only, as before."""
    import os
    value = os.environ.get("SHIELD_TENANT_POLICY_MODE_SELF_SERVICE", "on").strip().lower()
    return value not in ("off", "0", "false", "no")


def _mode_propagation_seconds() -> int:
    """Worst case before every guard-path process uses a new mode: the
    middleware's per-key tenant cache, then tenant_store's cache behind it."""
    from core.middleware import _CACHE_TTL_SECONDS
    from storage import tenant_store
    return int(_CACHE_TTL_SECONDS + tenant_store._CACHE_TTL)


class PolicyModeUpdate(BaseModel):
    mode: str
    reason: Optional[str] = None


@router.get("/me/policy-mode")
async def get_my_policy_mode(request: Request):
    """The tenant's enforcement mode, whether it may change it, and what it covers."""
    tenant_id = _require_tenant(request)
    config = get_tenant(tenant_id)
    if not config:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return {
        "tenant_id": tenant_id,
        "policy_mode": resolve_mode(config),
        "self_service": _mode_self_service(),
        "takes_effect_within_seconds": _mode_propagation_seconds(),
        "applies_to": POLICY_MODE_APPLIES_TO,
        "not_applied_to": POLICY_MODE_NOT_APPLIED_TO,
    }


@router.put("/me/policy-mode")
async def set_my_policy_mode(request: Request, body: PolicyModeUpdate):
    """Switch between monitor (would-be blocks are recorded, not enforced) and
    enforce. Switching to monitor needs a reason; every change is audited."""
    await _reject_tenant_id_spoof(request, body.model_dump())
    tenant_id = _require_tenant(request)
    if not _mode_self_service():
        raise HTTPException(status_code=403,
                            detail="The enforcement mode is managed by your Shield administrator.")
    from core.auth import _store_is_degraded, require_registry_write
    require_registry_write(request, tenant_id, "change the enforcement mode")

    if body.mode not in (MONITOR, ENFORCE):
        raise HTTPException(status_code=400, detail="mode must be 'monitor' or 'enforce'")
    reason = (body.reason or "").strip()
    if len(reason) > _MODE_REASON_MAX:
        raise HTTPException(status_code=400,
                            detail=f"reason must be at most {_MODE_REASON_MAX} characters")
    if body.mode == MONITOR and not reason:
        raise HTTPException(status_code=400,
                            detail="A reason is required to switch to monitor: blocks stop being enforced.")

    existing = get_tenant(tenant_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Tenant not found")
    previous = resolve_mode(existing)
    result = {"tenant_id": tenant_id, "policy_mode": body.mode, "previous": previous,
              "takes_effect_within_seconds": _mode_propagation_seconds()}
    if previous == body.mode:
        return {"status": "unchanged", **result}

    # Without Redis, update_tenant falls back to this process's memory: the
    # change would reach one process and vanish on restart while we reported
    # success. Refuse instead.
    if _store_is_degraded():
        raise HTTPException(status_code=503,
                            detail="The tenant store is unavailable, so the mode was not "
                                   "changed. Try again shortly.")

    update_tenant(tenant_id, {"policy_mode": body.mode}, actor=_actor(request, tenant_id))
    # update_tenant rewrites the whole tenant record, so a write landing at the
    # same moment can replace ours. It also dropped this process's cache entry,
    # so this read comes from the store. It narrows, not closes, the window.
    if resolve_mode(get_tenant(tenant_id)) != body.mode:
        raise HTTPException(status_code=409,
                            detail="The tenant settings changed at the same time and the "
                                   "mode was not kept. Reload and try again.")

    log_admin_action(
        action="tenant_self_set_policy_mode",
        actor=_actor(request, tenant_id),
        tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        before={"policy_mode": previous},
        after={"policy_mode": body.mode},
        metadata={"reason": reason} if reason else {},
    )
    return {"status": "updated", **result}


@router.get("/me/audit")
async def get_my_audit_log(request: Request, limit: int = 50):
    """Return recent admin audit entries scoped to this tenant."""
    tenant_id = _require_tenant(request)
    from storage.admin_audit import query_admin_audit
    entries = query_admin_audit(tenant_id=tenant_id, limit=limit)
    return {"tenant_id": tenant_id, "entries": entries}


@router.get("/me/delegations")
async def get_my_delegations(
    request: Request,
    user_sub: Optional[str] = Query(None, description="Filter to one delegating user"),
    since: Optional[str] = Query(None, description="ISO timestamp"),
    limit: int = Query(200, ge=1, le=1000, description="Telemetry entries scanned"),
):
    """Which agents have acted on behalf of which users.

    Reads the telemetry the guard path already writes rather than a separate
    delegations table. A table would mean a store WRITE on /guardrails/* per
    delegated request, unbounded growth, and a second, less trustworthy copy of
    a record that already exists. See the spec, section 3.

    Aggregated per (user, agent): the reviewer's question is "which agents act
    for alice", not "list every call she made".

    Only entries whose delegation was VERIFIED are counted. An unverified
    X-On-Behalf-Of is a claim that failed, and counting it would put people in
    this report who never successfully delegated anything.
    """
    tenant_id = _require_tenant(request)

    filters = {"since": since} if since else None
    raw_entries = await audit_logger.query(
        limit=limit, offset=0, tenant_id=tenant_id, filters=filters)

    pairs: dict = {}
    scanned = 0
    for entry in raw_entries:
        metadata = entry.get("metadata") or {}
        if metadata.get("kind") != "agent_chat_telemetry":
            continue
        if metadata.get("tenant_id") != tenant_id:
            continue
        scanned += 1

        acting_for = (metadata.get("acting_for") or "").strip()
        if not acting_for or not metadata.get("delegation_verified"):
            continue
        if user_sub and acting_for != user_sub:
            continue

        agent = entry.get("agent_key") or "unknown"
        ts = entry.get("timestamp")
        key = (acting_for, agent)
        row = pairs.get(key)
        if row is None:
            pairs[key] = {"user_sub": acting_for, "agent_id": agent,
                          "decisions": 1, "first_seen": ts, "last_seen": ts}
        else:
            row["decisions"] += 1
            # Telemetry comes back newest-first, so the oldest seen so far is
            # the earliest. Compared as strings: ISO-8601 UTC sorts correctly.
            if ts and (not row["first_seen"] or ts < row["first_seen"]):
                row["first_seen"] = ts
            if ts and (not row["last_seen"] or ts > row["last_seen"]):
                row["last_seen"] = ts

    rows = sorted(pairs.values(), key=lambda r: r["decisions"], reverse=True)
    return {
        "tenant_id": tenant_id,
        "user_sub": user_sub,
        # Say what was looked at. A caller that does not know the window was
        # capped will read an empty result as "nobody delegated" rather than
        # "look further back".
        "entries_scanned": scanned,
        "scan_limit": limit,
        "truncated": scanned >= limit,
        "delegations": rows,
    }


# docs/specs/unified-agent-telemetry.md: the Telemetry tab also shows
# coding-agent hook decisions (prompt checks, tool-call checks, result
# redactions). They live in the decisions store (decisions:{tenant}), written
# by the hook routes via log_decision, with metadata.source == "claude_code".
# This is a read-side merge: nothing new is recorded.
_CODING_AGENT_SOURCE = "claude_code"
_VERDICT_STATUS = {"block": "block", "redact": "redact", "warn": "warn",
                   "monitor": "monitor", "allow": "pass"}
_ACTION_STATUS = {"block": "block", "deny": "block", "warn": "warn", "ask": "warn",
                  "audit": "warn", "allow": "pass", "pass": "pass"}


def _coding_agent_telemetry_enabled() -> bool:
    import os
    return os.environ.get("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "on").strip().lower() \
        not in ("0", "off", "false", "no")


def _coding_agent_row(entry: dict) -> dict:
    """One decisions-store entry as a telemetry row. The message is the entry's
    summary (docs/specs/unified-agent-telemetry.md relies on the #473 summary,
    e.g. 'coding-agent prompt block: <policy>'); never the prompt or result."""
    meta = entry.get("metadata") or {}
    detail = meta.get("detail") or {}
    verdict = detail.get("verdict")
    st = _VERDICT_STATUS.get(verdict) or _ACTION_STATUS.get(entry.get("action"), "block")
    hook = detail.get("hook")
    stage = "input" if hook == "UserPromptSubmit" else "tool"
    latency = detail.get("prompt_check_ms")
    if latency is None:
        latency = detail.get("tool_policy_ms")
    return {
        "id": entry.get("id") or f"{entry.get('timestamp')}:{entry.get('session_id')}",
        "timestamp": entry.get("timestamp"),
        "agent_key": entry.get("agent_key"),
        "message": entry.get("reason"),
        "status": st,
        "latency_ms": latency,
        "stage": stage,
        "source": "coding-agent",
        "blocked": st == "block",
        "block_reason": entry.get("reason") if st == "block" else None,
        "user_role": entry.get("user_role") or "",
        "session_id": entry.get("session_id"),
        "tool_name": detail.get("tool") or "",
        "tool_calls": [],
        "tool_call_count": 0,
        "tool_statuses": [],
        "input_guardrails": [],
        "output_guardrails": [],
        "usage": {},
        "policy_scope": None,
    }


def _coding_agent_rows(tenant_id: str, *, agent_key, status, tool_name, q,
                       since, until) -> list[dict]:
    """Coding-agent hook decisions for this tenant, as telemetry rows, with the
    same filters as the chat side applied."""
    from storage.decision_audit import query_decisions
    try:
        from core.runtime_policy.check import GUARDRAIL as RUNTIME_GUARDRAIL
    except Exception:       # noqa: BLE001
        RUNTIME_GUARDRAIL = "runtime_boundary"
    try:
        decisions = query_decisions(tenant_id=tenant_id, guardrail=RUNTIME_GUARDRAIL,
                                    agent_key=agent_key, since=since, until=until, limit=1000)
    except Exception as e:      # noqa: BLE001 - never fail the whole endpoint
        import logging
        logging.getLogger("votal.telemetry").warning("coding-agent rows unavailable: %s", e)
        return []
    out = []
    for e in decisions:
        # runtime_boundary also carries infra (OpenShell) and robot events;
        # metadata.source isolates the coding-agent ones.
        if (e.get("metadata") or {}).get("source") != _CODING_AGENT_SOURCE:
            continue
        row = _coding_agent_row(e)
        if status and row["status"] != status:
            continue
        if tool_name and row["tool_name"] != tool_name:
            continue
        if q and q.lower() not in f"{row['message'] or ''} {row['agent_key'] or ''}".lower():
            continue
        out.append(row)
    return out


# docs/specs/telemetry-team-filter.md: filter by the team (policy scope rule)
# each chat row recorded. Reserved words are "global" and "unmatched" (the
# policy-scopes validator refuses them as rule ids) and "(none)", which can't
# be a rule id, for rows with no team recorded.
TEAM_NONE = "(none)"
_TEAM_RULE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _row_scope(metadata: dict) -> Optional[dict]:
    """The row's recorded team decision, or None when there is none usable
    (absent, null, not an object, or no string rule)."""
    scope = metadata.get("policy_scope")
    if isinstance(scope, dict) and isinstance(scope.get("rule"), str) and scope["rule"]:
        return {"rule": scope["rule"], "value": scope.get("value"),
                "header": scope.get("header")}
    return None


def _team_matches(scope: Optional[dict], team: str) -> bool:
    if team == TEAM_NONE:
        return scope is None
    return scope is not None and scope["rule"] == team


#: What a device-agent row may show of its prompt (docs/specs/device-remote-model.md
#: section 3). The guard path records these; the prompt itself is not stored
#: unless the tenant turned excerpts on.
_DEVICE_PROMPT_FIELDS = ("input_sha256", "input_len", "capture", "source")


def _row_device_prompt(metadata: dict) -> Optional[dict]:
    """The recorded device_prompt block, limited to its known fields, or None
    for rows not made with a device key."""
    dp = metadata.get("device_prompt")
    if not isinstance(dp, dict):
        return None
    return {k: dp.get(k) for k in _DEVICE_PROMPT_FIELDS}


def _row_device_user(metadata: dict) -> Optional[dict]:
    """The console user a laptop named on this row
    (docs/specs/device-user-identity.md), or None."""
    du = metadata.get("device_user")
    if not isinstance(du, dict) or not isinstance(du.get("key"), str) or not du["key"]:
        return None
    return {"key": du["key"], "name": str(du.get("name") or "")}


def _add_device_hostnames(tenant_id: str, rows: list[dict]) -> None:
    """Name the laptop on device-agent rows of one page: one HMGET of the
    tenant's device records, on this read route only (never the guard path).
    A missing or revoked device keeps its id; a store error shows ids only.

    And its user: one HMGET of the users the laptops reported. A user the
    laptop's heartbeat reported is `verified`, named as the laptop last
    reported it (a renamed account shows its new name); any other keeps the
    name on the row, `verified: false`. A store error leaves names unbadged."""
    ids = [r.get("device_id") for r in rows if r.get("device_prompt") and r.get("device_id")]
    if not ids:
        return
    try:
        from core.dlp import devices as dv
        records = dv.records_for(tenant_id, ids)
    except Exception:       # noqa: BLE001 - a name is nice to have, never required
        return
    for r in rows:
        rec = records.get(r.get("device_id") or "")
        if rec and rec.get("hostname"):
            r["device_hostname"] = str(rec["hostname"])
    pairs = [(r["device_id"], r["device_user"]["key"]) for r in rows
             if r.get("device_user") and r.get("device_id")]
    if not pairs:
        return
    try:
        known = dv.users_for(tenant_id, pairs)
    except Exception:       # noqa: BLE001
        return
    for r in rows:
        du = r.get("device_user")
        if not du or not r.get("device_id"):
            continue
        hit = known.get((r["device_id"], du["key"]))
        if hit:
            du.update(name=str(hit.get("name") or du["name"]), verified=True,
                      **({"upn": hit["upn"]} if hit.get("upn") else {}))
        else:
            du["verified"] = False
    # The directory's email, name and department (docs/specs/directory-ad-sync.md).
    try:
        from core.directory import enrich
        enrich.telemetry_rows(tenant_id, rows)
    except Exception:       # noqa: BLE001 - an image without the module, or a store error
        pass


def _directory_prefetch(tenant_id: str, entries: list[dict]) -> dict:
    """{laptop user key: directory hit} for the device rows of a read window,
    so the department filter and q can use the directory. {} for a tenant
    without a directory (one cached GET)."""
    try:
        from core.directory import enrich
        if not enrich.active(tenant_id):
            return {}
        pairs = []
        for e in entries:
            md = e.get("metadata") or {}
            du = md.get("device_user")
            if isinstance(du, dict) and du.get("key") and md.get("device_id"):
                pairs.append((md["device_id"], du["key"]))
        if not pairs:
            return {}
        from core.dlp import devices as dv
        upns = {k: v.get("upn") for (_d, k), v in dv.users_for(tenant_id, pairs).items() if v.get("upn")}
        return enrich.lookup(tenant_id, [{"key": k, "upn": upns.get(k)} for k in {k for _d, k in pairs}])
    except Exception:       # noqa: BLE001
        return {}


def _counted_view_ok(since, agent_key, status, tool_name, q, team) -> bool:
    """The view hour counts can answer exactly: Redis telemetry with counting
    switched on, a time range, and no filter that needs each row's content."""
    from storage import audit_log, clickhouse_sink
    return bool(audit_log.counters_enabled() and not clickhouse_sink.read_enabled()
                and since and not (agent_key or status or tool_name or q) and team is None)


def _counted_window(tenant_id: str, filters: dict, need_rows: int):
    """audit_logger.telemetry_window, or None (read everything as before) on
    any failure. `need_rows` chat rows, plus a margin so ties in the
    timestamp sort cannot change which rows make the page."""
    def is_row(entry: dict) -> bool:
        metadata = entry.get("metadata") or {}
        return metadata.get("kind") == "agent_chat_telemetry" \
            and metadata.get("tenant_id") == tenant_id
    try:
        return audit_logger.telemetry_window(tenant_id, filters, need_rows + 50, is_row)
    except Exception as e:      # noqa: BLE001 - the full read is always the fallback
        import logging
        logging.getLogger("votal.telemetry").info("hour counts unavailable, full read: %s", e)
        return None


#: Per process: when each tenant's hour counts were last rewritten from a
#: full read. One rewrite per tenant per interval, so a window whose counts
#: cannot agree (say one plane is not counting yet) is not rewritten on
#: every load.
_COUNT_REPAIR_EVERY_S = 600
_count_repaired_at: dict = {}


def _schedule_count_repair(tenant_id: str, filters: dict, entries: list) -> None:
    import time as _time
    now = _time.monotonic()
    if now - _count_repaired_at.get(tenant_id, -1e18) < _COUNT_REPAIR_EVERY_S:
        return
    _count_repaired_at[tenant_id] = now

    def repair():
        try:
            audit_logger.repair_hours(tenant_id, filters, entries)
        except Exception as e:      # noqa: BLE001 - best effort, never affects a response
            import logging
            logging.getLogger("votal.telemetry").info("hour count repair failed: %s", e)
    try:
        import asyncio
        from storage.audit_log import _get_read_pool
        asyncio.get_running_loop().run_in_executor(_get_read_pool(), repair)
    except Exception:       # noqa: BLE001
        pass


def _chat_row(entry: dict, metadata: dict, scope: Optional[dict], tool_calls: list) -> dict:
    """One audit entry as a Telemetry table row (both read paths)."""
    statuses = []
    for tc in tool_calls:
        rbac = tc.get("rbac") or {}
        statuses.append("allowed" if rbac.get("allowed") else "blocked")

    return {
        "id": entry.get("id"),
        "timestamp": entry.get("timestamp"),
        "agent_key": entry.get("agent_key"),
        "message": entry.get("input_text"),
        "status": entry.get("action_taken"),
        "latency_ms": entry.get("latency_ms"),
        "stage": metadata.get("stage"),
        "blocked": metadata.get("blocked", False),
        "block_reason": metadata.get("block_reason"),
        "user_role": metadata.get("user_role"),
        "session_id": metadata.get("session_id"),
        "tool_calls": tool_calls,
        "tool_call_count": metadata.get("tool_call_count", len(tool_calls)),
        "tool_statuses": statuses,
        "input_guardrails": metadata.get("input_guardrails") or [],
        "output_guardrails": metadata.get("output_guardrails") or [],
        "usage": metadata.get("usage") or {},
        "policy_scope": scope,
        "device_id": metadata.get("device_id") or None,
        # SHA-256, length and capture mode of a device-agent prompt, so the
        # portal can say why the message is empty. None for other callers.
        "device_prompt": _row_device_prompt(metadata),
        # The console user the laptop named (docs/specs/device-user-identity.md).
        "device_user": _row_device_user(metadata) if _row_device_prompt(metadata) else None,
    }


def _telemetry_ts(row: dict) -> str:
    return row.get("timestamp") or ""


def _merge_page(chat_rows: list, c0: int, coding_rows: list, offset: int, limit: int) -> list:
    """The page [offset, offset + limit) of chat and coding-agent rows merged
    newest first, chat before coding on equal timestamps (the order of the
    stable sort the Redis path uses). `chat_rows` are the chat rows from index
    `c0` on, newest first, with c0 = max(0, offset - len(coding_rows)): chat
    row c0 sits at merged position <= offset and every coding row newer than
    it falls before the page (docs/specs/clickhouse-telemetry-query.md)."""
    if c0 > 0 and not chat_rows:
        return []                   # past the end
    if c0 == 0:
        rest, start = coding_rows, 0
    else:
        anchor = _telemetry_ts(chat_rows[0])
        rest = [r for r in coding_rows if _telemetry_ts(r) <= anchor]
        start = c0 + len(coding_rows) - len(rest)
    merged, i, j = [], 0, 0
    need = offset - start + limit
    while len(merged) < need and (i < len(chat_rows) or j < len(rest)):
        if j >= len(rest) or (i < len(chat_rows)
                              and _telemetry_ts(chat_rows[i]) >= _telemetry_ts(rest[j])):
            merged.append(chat_rows[i])
            i += 1
        else:
            merged.append(rest[j])
            j += 1
    return merged[max(0, offset - start):need]


def _clickhouse_directory_keys(tenant_id: str, filters: dict, q: Optional[str],
                               department: Optional[str]) -> dict:
    """Laptop-user keys whose directory entry matches the department filter or
    the search text, for the ClickHouse read. The same facts the Redis path
    reads with _directory_prefetch; empty lists for a tenant without a
    directory or on a directory error."""
    out = {"department": [], "q": []}
    try:
        from core.directory import enrich
        if not enrich.active(tenant_id):
            return out
    except Exception:       # noqa: BLE001 - an image without the module
        return out
    from storage import telemetry_queries
    pairs = telemetry_queries.chat_device_users(tenant_id, filters)   # may raise 400
    if not pairs:
        return out
    try:
        from core.dlp import devices as dv
        upns = {k: v.get("upn") for (_d, k), v in dv.users_for(tenant_id, pairs).items()
                if v.get("upn")}
        hits = enrich.lookup(tenant_id, [{"key": k, "upn": upns.get(k)}
                                         for k in {k for _d, k in pairs}])
    except Exception:       # noqa: BLE001 - as _directory_prefetch: no directory facts
        return out
    ql = (q or "").lower()
    for key, hit in hits.items():
        if department and (hit.get("department") or "").lower() == department:
            out["department"].append(key)
        if ql and ql in " ".join([hit.get("email") or "", hit.get("display") or "",
                                  hit.get("department") or ""]).lower():
            out["q"].append(key)
    return out


async def _clickhouse_telemetry(tenant_id: str, *, limit: int, offset: int, agent_key, status,
                                tool_name, source, q, since, until, team, department) -> dict:
    """GET /me/telemetry with ClickHouse as the telemetry store: the same
    response, with filters, counts and the page computed in SQL instead of
    reading the whole range (docs/specs/clickhouse-telemetry-query.md)."""
    import asyncio
    from storage import telemetry_queries
    chat = source != "coding-agent"
    filters = {"since": since, "until": until, "agent_key": agent_key, "status": status,
               "tool_name": tool_name, "team": team, "q": q}
    if chat and (department or q):
        keys = await asyncio.to_thread(_clickhouse_directory_keys, tenant_id, filters, q, department)
        if department:
            filters["department_keys"] = keys["department"]
        if q:
            filters["q_keys"] = keys["q"]

    coding_rows: list = []
    if source != "chat" and _coding_agent_telemetry_enabled() \
            and team in (None, TEAM_NONE) and not department:
        coding_rows = await run_read(_coding_agent_rows, tenant_id, agent_key=agent_key,
                                     status=status, tool_name=tool_name, q=q,
                                     since=since, until=until)
        coding_rows.sort(key=_telemetry_ts, reverse=True)

    c0 = max(0, offset - len(coding_rows))
    empty = {"total": 0, "by_status": {}, "tool_calls": 0, "blocked_tool_calls": 0}
    if chat:
        summary, records = await asyncio.gather(
            asyncio.to_thread(telemetry_queries.chat_summary, tenant_id, filters),
            asyncio.to_thread(telemetry_queries.chat_page, tenant_id, filters,
                              offset + limit - c0, c0))
    else:
        summary, records = empty, []
    chat_rows = []
    for rec in records:
        metadata = rec.get("metadata") or {}
        row = _chat_row(rec, metadata, _row_scope(metadata), metadata.get("tool_calls") or [])
        row["source"] = "chat"
        chat_rows.append(row)

    page = _merge_page(chat_rows, c0, coding_rows, offset, limit)
    await run_read(_add_device_hostnames, tenant_id, page)

    by_status = {"pass": 0, "warn": 0, "block": 0, "monitor": 0}
    for st, n in summary["by_status"].items():
        by_status[st] = by_status.get(st, 0) + int(n)
    total_tool_calls = summary["tool_calls"]
    blocked_tool_calls = summary["blocked_tool_calls"]
    for entry in coding_rows:
        by_status[entry["status"]] = by_status.get(entry["status"], 0) + 1
        if entry.get("stage") == "tool":
            total_tool_calls += 1
            if entry["status"] in ("block", "redact"):
                blocked_tool_calls += 1
    total = summary["total"] + len(coding_rows)
    return {
        "tenant_id": tenant_id,
        "entries": page,
        "count": len(page),
        "total": total,
        "limit": limit,
        "offset": offset,
        "team": team,
        "summary": {
            "messages": total,
            "by_status": by_status,
            "tool_calls": total_tool_calls,
            "blocked_tool_calls": blocked_tool_calls,
            "method": "clickhouse",
        },
    }


@router.get("/me/telemetry")
async def get_my_telemetry(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    agent_key: Optional[str] = Query(None),
    status: Optional[str] = Query(None, description="pass, warn, redact, mask, or block"),
    tool_name: Optional[str] = Query(None),
    source: Optional[str] = Query(None, description="chat, coding-agent, or omitted for both"),
    q: Optional[str] = Query(None, description="Free-text search across message, tool, and reason"),
    since: Optional[str] = Query(None, description="ISO timestamp — only return entries after this time (e.g. 2026-05-25T00:00:00Z)"),
    until: Optional[str] = Query(None, description="ISO timestamp — only return entries before this time"),
    team: Optional[str] = Query(None, description="A team rule id, 'global', 'unmatched', "
                                                  "or '(none)' for rows with no team recorded"),
    department: Optional[str] = Query(None, max_length=128,
                                      description="Device rows whose signed-in user is in this "
                                                  "directory department (case ignored)"),
):
    """Return tenant-scoped agent activity: chat telemetry and, merged in,
    coding-agent hook decisions. docs/specs/unified-agent-telemetry.md;
    the team filter is docs/specs/telemetry-team-filter.md."""
    tenant_id = _require_tenant(request)
    team = (team or "").strip() or None
    if team is not None and team != TEAM_NONE and not _TEAM_RULE_RE.match(team):
        # A typo must not look like "this team had no traffic".
        raise HTTPException(status_code=422, detail=(
            "team must be a team rule id (lowercase letters, digits, '-' or '_', "
            "at most 64 characters), 'global', 'unmatched', or '(none)'"))

    filters = {}
    if since:
        filters["since"] = since
    if until:
        filters["until"] = until
    # docs/specs/telemetry-read-cost.md, phase 2. The default view (no filter
    # but the time range) can take its tiles from verified hour counts and read
    # only the newest rows. Anything else, or counts that fail their check,
    # reads the whole window exactly as before.
    window = None
    department = (department or "").strip().lower() or None
    from storage import clickhouse_sink
    if clickhouse_sink.read_enabled():
        return await _clickhouse_telemetry(
            tenant_id, limit=limit, offset=offset, agent_key=agent_key, status=status,
            tool_name=tool_name, source=source, q=q, since=since, until=until, team=team,
            department=department)
    countable = source != "coding-agent" and not department and \
        _counted_view_ok(since, agent_key, status, tool_name, q, team)
    if countable:
        window = await run_read(_counted_window, tenant_id, filters, offset + limit)
    if source == "coding-agent":
        raw_entries = []            # chat rows are dropped below anyway
    elif window is not None:
        raw_entries = window["entries"]
    else:
        from storage.audit_log import TelemetryReadError
        try:
            raw_entries = await audit_logger.query(limit=1000, offset=0, tenant_id=tenant_id,
                                                   filters=filters if filters else None,
                                                   strict=True)
        except TelemetryReadError:
            # Never answer "no traffic" for a read that failed: the portal
            # shows "--" and "Could not load" on an error, 0 on an empty list.
            raise HTTPException(status_code=503, detail=(
                "Telemetry for this range could not be read. Try a shorter range."))
        if countable:
            # Counts were missing or wrong; this read has the whole window, so
            # rewrite them from it in the background for the next load.
            _schedule_count_repair(tenant_id, filters, raw_entries)
    telemetry_entries = []
    # The directory facts of every device row's user, when a filter needs them
    # (docs/specs/directory-ad-sync.md, task 4): two HMGETs for the window.
    dir_hits = await run_read(_directory_prefetch, tenant_id, raw_entries) \
        if (department or q) else {}

    for entry in raw_entries:
        metadata = entry.get("metadata") or {}
        if metadata.get("kind") != "agent_chat_telemetry":
            continue
        if metadata.get("tenant_id") != tenant_id:
            continue
        if agent_key and entry.get("agent_key") != agent_key:
            continue
        if status and entry.get("action_taken") != status:
            continue
        scope = _row_scope(metadata)
        if team is not None and not _team_matches(scope, team):
            continue

        tool_calls = metadata.get("tool_calls") or []
        if tool_name and not any(tc.get("tool_name") == tool_name for tc in tool_calls):
            continue
        du_key = ((metadata.get("device_user") or {}).get("key")
                  if isinstance(metadata.get("device_user"), dict) else None)
        hit = dir_hits.get(du_key) if du_key else None
        if department and (not hit or (hit.get("department") or "").lower() != department):
            continue

        if q:
            haystacks = [
                entry.get("input_text") or "",
                metadata.get("block_reason") or "",
                entry.get("agent_key") or "",
                metadata.get("user_role") or "",
                metadata.get("device_id") or "",
                ((metadata.get("device_user") or {}).get("name") or "")
                if isinstance(metadata.get("device_user"), dict) else "",
                (hit or {}).get("email") or "",
                (hit or {}).get("display") or "",
                (hit or {}).get("department") or "",
            ]
            for tc in tool_calls:
                haystacks.append(tc.get("tool_name") or "")
                haystacks.append(((tc.get("rbac") or {}).get("message")) or "")
            blob = " ".join(haystacks).lower()
            if q.lower() not in blob:
                continue

        telemetry_entries.append(_chat_row(entry, metadata, scope, tool_calls))

    for entry in telemetry_entries:
        entry["source"] = "chat"

    rows = []
    if source != "coding-agent":
        rows.extend(telemetry_entries)
    # Coding-agent rows never carry a team, so any team filter but "(none)"
    # leaves them out.
    coding_rows = []
    if source != "chat" and _coding_agent_telemetry_enabled() \
            and team in (None, TEAM_NONE) and not department:
        coding_rows = await run_read(_coding_agent_rows, tenant_id, agent_key=agent_key,
                                     status=status, tool_name=tool_name, q=q,
                                     since=since, until=until)
        rows.extend(coding_rows)
    # Newest first across both sources, then page the merged list. With counts,
    # `rows` holds the newest chat rows only, which is all a page can show.
    rows.sort(key=lambda e: e.get("timestamp") or "", reverse=True)

    if window is not None:
        counts = window["counts"]
        total = int(counts.get("messages", 0)) + len(coding_rows)
    else:
        total = len(rows)
    page = rows[offset:offset + limit]
    # One HMGET; off the event loop like every telemetry read
    # (docs/specs/telemetry-read-cost.md, task 1).
    await run_read(_add_device_hostnames, tenant_id, page)

    # "monitor" is always present so the portal's Would block tile never has to
    # guess (docs/specs/shadow-mode-report.md).
    by_status = {"pass": 0, "warn": 0, "block": 0, "monitor": 0}
    total_tool_calls = 0
    blocked_tool_calls = 0
    if window is not None:
        # The chat rows' share, counted by telemetry_counts() over the window.
        for field, n in counts.items():
            if field.startswith("st:"):
                st = json.loads(field[3:])
                by_status[st] = by_status.get(st, 0) + int(n)
        total_tool_calls += int(counts.get("tool_calls", 0))
        blocked_tool_calls += int(counts.get("blocked_tool_calls", 0))
    for entry in rows:
        if window is not None and entry.get("source") != "coding-agent":
            continue                # already counted above
        by_status[entry["status"]] = by_status.get(entry["status"], 0) + 1
        if entry.get("source") == "coding-agent":
            # A tool/result decision is itself a tool call; a prompt check is not.
            if entry.get("stage") == "tool":
                total_tool_calls += 1
                if entry["status"] in ("block", "redact"):
                    blocked_tool_calls += 1
            continue
        total_tool_calls += len(entry["tool_calls"])
        blocked_tool_calls += sum(
            1 for tc in entry["tool_calls"] if not ((tc.get("rbac") or {}).get("allowed"))
        )

    return {
        "tenant_id": tenant_id,
        "entries": page,
        "count": len(page),
        "total": total,
        "limit": limit,
        "offset": offset,
        # Echoed so the portal can tell a server that ignores the param
        # (and returned every row) from a filtered result.
        "team": team,
        "summary": {
            "messages": total,
            "by_status": by_status,
            "tool_calls": total_tool_calls,
            "blocked_tool_calls": blocked_tool_calls,
            # "counts" when the tiles came from verified hour counts, else
            # "scan" (every entry in the window read). Same numbers either way.
            "method": "counts" if window is not None else "scan",
        },
    }


# ───────────────────────────────────────────────────────────────────
# Tenant-managed API keys
#
# Tenants can create and revoke their own keys. The plaintext key is
# shown ONLY once at creation time — we only store the SHA-256 hash,
# so neither we nor the tenant can recover a lost key; they must
# create a new one.
# ───────────────────────────────────────────────────────────────────


KEY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
KEY_LENGTH = 64


def _new_key(tenant_id: str) -> str:
    """A new random API key: 64 letters and digits (about 381 bits), the same
    format the admin console generates. ``secrets.choice`` is uniform and from
    the OS's secure source. Keys made before kept their tenant-prefixed form
    and keep working; nothing reads the prefix."""
    import secrets
    return "".join(secrets.choice(KEY_ALPHABET) for _ in range(KEY_LENGTH))


def _key_preview(api_key: str) -> str:
    """Show first 8 and last 4 chars of a key for display."""
    if len(api_key) < 16:
        return "****"
    return f"{api_key[:8]}...{api_key[-4:]}"


@router.get("/me/api-keys")
async def list_my_api_keys(request: Request):
    """List this tenant's API keys, with what is known about each.

    Two sources, merged, because they cover different keys:

      * apikeymeta:* — label, created, expires, last used. Everything minted
        since key lifecycle existed.
      * a scan of apikey:* — every key, including those minted before there
        was anywhere to record any of this.

    Dropping the scan would make older keys vanish from the list, which is
    worse than showing them with nulls: a rotation runbook that cannot see the
    key you are trying to rotate is useless. Dropping the metadata would leave
    "created: null" on every row, which is where this started.

    Never returns a plaintext key. Prefixes and fingerprints only.
    """
    tenant_id = _require_tenant(request)
    from storage.tenant_store import (
        _get_redis, _fallback_store, list_tenant_api_keys)

    described = {k["fingerprint"]: k for k in list_tenant_api_keys(tenant_id)}

    # Every hash this tenant owns, so a key with no metadata still appears.
    hashes = []
    r = _get_redis()
    if r:
        cursor = 0
        while True:
            try:
                cursor, keys = r.scan(cursor, match="apikey:*", count=100)
            except Exception:
                break
            for key in keys:
                try:
                    if r.get(key) == tenant_id:
                        hashes.append(key.split(":", 1)[1] if ":" in key else key)
                except Exception:
                    continue
            if cursor == 0:
                break
    else:
        hashes = [k.split(":", 1)[1] for k, v in _fallback_store.items()
                  if k.startswith("apikey:") and not k.startswith("apikeymeta:")
                  and not k.startswith("apikeyscope:") and v == tenant_id]

    results = []
    for h in hashes:
        row = described.pop(h[:8], None)
        results.append(row or {
            # Predates key lifecycle. Honest nulls rather than invented values.
            "label": "", "prefix": "", "fingerprint": h[:8], "scope": None,
            "created_at": None, "expires_at": None, "last_used": None,
            "legacy": True,
        })
    # Anything described but not found in the scan has been revoked out from
    # under its metadata; do not list a credential that no longer resolves.
    results.sort(key=lambda e: e.get("created_at") or 0, reverse=True)

    return {"tenant_id": tenant_id, "api_keys": results, "count": len(results)}


@router.post("/me/api-keys")
async def create_my_api_key(request: Request, body: dict = None):
    """Create a new API key for the current tenant.

    The plaintext key is returned ONLY in this response. Store it
    immediately — it cannot be recovered later.

    Optional body: {"custom_key": "my-custom-value"} to provide your
    own key value instead of generating one (discouraged — less secure).
    """
    await _reject_tenant_id_spoof(request, body if isinstance(body, dict) else None)
    tenant_id = _require_tenant(request)
    existing = get_tenant(tenant_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Tenant not found")

    # Limit keys per tenant to prevent abuse
    from storage.tenant_store import add_api_key, _get_redis, _fallback_store
    r = _get_redis()
    existing_count = 0
    if r:
        try:
            cursor = 0
            while True:
                cursor, keys = r.scan(cursor, match="apikey:*", count=100)
                for k in keys:
                    if r.get(k) == tenant_id:
                        existing_count += 1
                if cursor == 0:
                    break
        except Exception:
            pass
    else:
        existing_count = sum(
            1 for k, v in _fallback_store.items()
            if k.startswith("apikey:") and v == tenant_id
        )

    if existing_count >= 10:
        raise HTTPException(
            status_code=429,
            detail="API key limit reached (max 10 per tenant). Revoke unused keys first.",
        )

    # Minting a credential is an administrative act. Without this a runtime
    # key mints itself a fresh key and walks around the write scope entirely.
    from core.auth import require_registry_write
    require_registry_write(request, tenant_id, "mint an API key")

    # Generate or accept a custom key
    custom_key = (body or {}).get("custom_key") if body else None
    api_key = custom_key.strip() if custom_key else _new_key(tenant_id)

    if len(api_key) < 16:
        raise HTTPException(status_code=400, detail="API key must be at least 16 characters")
    if custom_key:
        from storage.tenant_store import reserved_key_problem
        problem = reserved_key_problem(tenant_id, api_key)
        if problem:
            raise HTTPException(status_code=400, detail=problem)

    # Deliberately NOT passing a scope, and deliberately not reading one from
    # the body. A caller that could choose the scope of a key it mints could
    # mint itself an admin key, and the whole mechanism would be decorative.
    # Scoped keys come from the admin plane.
    # Label and expiry come from the portal's create dialog. Dropping them
    # here is why every key created through the UI listed as "unlabelled":
    # the admin endpoint accepted them and this one, which the portal actually
    # calls, silently did not.
    label = (body or {}).get("label") or "" if body else ""
    expires_in_days = (body or {}).get("expires_in_days") if body else None
    # The one scope this route sets: a laptop key bound to an agent is a
    # runtime key, strictly less than the unscoped key minted otherwise
    # (docs/specs/hooks-plugin-production.md section 5).
    agent = (body or {}).get("agent") if body else None
    # {"scope": "runtime"}: a key for an app, which can screen traffic and
    # change nothing (the portal's default, docs/specs/self-serve-signup.md
    # task 4). Runtime is the one scope accepted here: it only removes power.
    # Any other value is ignored, as before: a caller never picks a stronger
    # scope here (tests/test_registry_write_scope.py).
    asked_scope = (body or {}).get("scope") if body else None
    from storage.tenant_store import SCOPE_RUNTIME, KeyInUseError
    runtime = agent is not None or asked_scope == SCOPE_RUNTIME
    try:
        add_api_key(tenant_id, api_key, label=label,
                    expires_in_days=expires_in_days,
                    **({"scope": SCOPE_RUNTIME, "agent": agent} if runtime else {}))
    except KeyInUseError as e:
        # Never "moves" the key: it stays with the tenant that holds it.
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    log_admin_action(
        action="tenant_create_api_key",
        actor=_actor(request, tenant_id),
        tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        metadata={"key_preview": _key_preview(api_key)},
    )

    return {
        "status": "created",
        "tenant_id": tenant_id,
        "api_key": api_key,  # shown ONCE
        "preview": _key_preview(api_key),
        "warning": "Store this key immediately — it cannot be retrieved later.",
        **({"scope": SCOPE_RUNTIME, "agent": agent} if runtime else {}),
    }


@router.delete("/me/api-keys")
async def revoke_my_api_key(request: Request, body: dict):
    """Revoke an API key owned by the current tenant.

    Body: {"api_key": "plaintext-key-to-revoke"}

    The caller must supply the plaintext key (not the hash) so we
    can compute the hash and verify it maps to this tenant.
    """
    tenant_id = _require_tenant(request)
    api_key = (body or {}).get("api_key", "").strip()
    if not api_key:
        raise HTTPException(status_code=400, detail="'api_key' is required")
    # Revoking the tenant's keys is a credential change like minting one;
    # under enforce a runtime key must not lock the tenant out
    # (docs/specs/principals-and-template-authz.md, gap 3).
    from core.auth import require_registry_write
    require_registry_write(request, tenant_id, "revoke an API key")

    # Verify the key belongs to this tenant before revoking
    from storage.tenant_store import resolve_tenant_by_api_key, remove_api_key
    owner = resolve_tenant_by_api_key(api_key)
    if owner != tenant_id:
        raise HTTPException(
            status_code=403,
            detail="API key does not belong to this tenant or is invalid",
        )

    # Prevent self-lockout: don't let a tenant revoke the key they're using
    caller_key = request.headers.get("X-API-Key", "") or ""
    if caller_key and caller_key.strip() == api_key:
        raise HTTPException(
            status_code=400,
            detail="Cannot revoke the API key you are currently using. Create a new key first, switch to it, then revoke this one.",
        )

    remove_api_key(api_key)

    log_admin_action(
        action="tenant_revoke_api_key",
        actor=_actor(request, tenant_id),
        tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        metadata={"key_preview": _key_preview(api_key)},
    )

    return {"status": "revoked", "tenant_id": tenant_id, "preview": _key_preview(api_key)}


# ---------------------------------------------------------------------------
# Tool Definitions — tenant-specific OpenAI-format tool schemas
# ---------------------------------------------------------------------------

@router.get("/me/tools")
async def get_my_tools(request: Request):
    """Return the tenant's registered tool definitions (full OpenAI-format schemas).

    These are the tools available for agentic chat and Deep Agent integration.
    Each tool has a name, description, and parameter schema.
    """
    tenant_id = _require_tenant(request)

    import json as _json
    r = _get_redis()
    raw = r.get(f"tool_definitions:{tenant_id}") if r else None
    tools = _json.loads(raw) if raw else []

    config = get_tenant(tenant_id)
    allowlist = (config or {}).get("input_guardrails", {}).get("tool_allowlist", {}).get("settings", {})

    return {
        "tenant_id": tenant_id,
        "tools": tools,
        "tool_names": [t["function"]["name"] for t in tools if "function" in t],
        "per_role": allowlist.get("per_role", {}),
        "per_agent": allowlist.get("per_agent", {}),
    }


@router.put("/me/tools")
async def set_my_tools(request: Request):
    """Register or replace the tenant's tool definitions.

    Body: { "tools": [ { "type": "function", "function": { "name": "...", ... } }, ... ] }

    These are OpenAI-format tool schemas used by /v1/shield/chat/agent
    and the Deep Agent integration.
    """
    import json as _json
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "change the tenant's tools")
    body = await request.json()

    # This is a full replace, and it used to read `body.get("tools", [])` — an
    # absent key defaulted to empty and the empty list was then written. So
    # `PUT {}` returned 200 and silently cleared the catalogue. That is not a
    # theoretical footgun: an engineer probing the published spec with an empty
    # body deleted sixty tool definitions from a live tenant, because the spec
    # had no example and the handler treated "you said nothing" as "delete
    # everything".
    #
    # Absent and empty are now different answers. Absent is a bug in the
    # caller; empty is a destructive intent that has to be stated.
    if "tools" not in body:
        raise HTTPException(
            status_code=422,
            detail="'tools' is required. This endpoint REPLACES the tenant's "
                   "entire tool catalogue, so omitting the field would clear "
                   "it. Send the full list, or pass confirm_delete_all=true "
                   "with an empty list to clear it deliberately.",
        )

    tools = body["tools"]
    if not isinstance(tools, list):
        raise HTTPException(status_code=422, detail="'tools' must be a list.")

    # Clearing stays possible — it is a legitimate operation — but it cannot
    # happen by accident or by copying an example.
    if not tools and not body.get("confirm_delete_all"):
        raise HTTPException(
            status_code=422,
            detail="Refusing to clear the tool catalogue on an empty list. "
                   "GET this endpoint first if you want a copy, then pass "
                   "confirm_delete_all=true to proceed.",
        )

    for t in tools:
        if "function" not in t or "name" not in t.get("function", {}):
            raise HTTPException(status_code=422, detail="Each tool must have function.name")

    r = _get_redis()
    if r:
        r.set(f"tool_definitions:{tenant_id}", _json.dumps(tools))
    else:
        from storage.tenant_store import _fallback_store
        _fallback_store[f"tool_definitions:{tenant_id}"] = _json.dumps(tools)

    log_admin_action(
        action="tenant_set_tool_definitions",
        actor=_actor(request, tenant_id),
        tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        metadata={"tool_count": len(tools), "names": [t["function"]["name"] for t in tools]},
    )

    return {
        "status": "ok",
        "tenant_id": tenant_id,
        "tool_count": len(tools),
        "tool_names": [t["function"]["name"] for t in tools],
    }


@router.get("/me/agents")
async def get_my_agents(request: Request):
    """Return the tenant's full agent registry with roles and tool mappings."""
    import json as _json
    tenant_id = _require_tenant(request)

    config = get_tenant(tenant_id)
    if not config:
        raise HTTPException(status_code=404, detail="Tenant not found")

    allowlist = config.get("input_guardrails", {}).get("tool_allowlist", {}).get("settings", {})

    r = _get_redis()
    agents_raw = r.get(f"agents:{tenant_id}") if r else None
    agent_registry = _json.loads(agents_raw) if agents_raw else {}

    return {
        "tenant_id": tenant_id,
        "per_agent": allowlist.get("per_agent", {}),
        "per_role": allowlist.get("per_role", {}),
        "agent_registry": agent_registry,
    }


# ==================== CUSTOM POLICIES - UNIFIED UNDER /policies ====================

def _audit_log(request: Request, action: str, tenant_id: str, metadata: dict = None):
    """Log admin action for audit trail."""
    log_admin_action(
        action=action,
        actor=_actor(request, tenant_id),
        tenant_id=tenant_id,
        source_ip=request.client.host if request.client else "",
        metadata=metadata or {},
    )


@router.post("/me/policies/custom")
async def create_custom_policy(request: Request, body: CustomPolicyRequest):
    """Create a new custom policy within the tenant's guardrail configuration."""
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "create a custom policy")

    try:
        # Validate the definition: prompt heuristics for natural language; a
        # Sigma rule is validated structurally by storage (SigmaRuleError -> 400).
        if body.format == "sigma":
            validation = {"valid": True, "format": "sigma", "issues": [], "suggestions": []}
        else:
            validation = validate_policy_prompt(body.prompt)
            if not validation["valid"]:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "message": "Policy prompt validation failed",
                        "issues": validation["issues"],
                        "suggestions": validation["suggestions"]
                    }
                )

        # Create the policy within the tenant's guardrail config
        policy = save_custom_policy(
            tenant_id=tenant_id,
            policy_data=body.dict(),
            created_by=_actor(request, tenant_id),
            stage=body.stage
        )

        _audit_log(
            request,
            "create_custom_policy",
            tenant_id,
            {"policy_id": policy["policy_id"], "policy_name": policy["name"]}
        )

        return {
            "status": "created",
            "policy": policy,
            "validation": validation
        }

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create policy: {str(e)}")


@router.get("/me/policies/custom/{policy_id}")
async def get_custom_policy_by_id(request: Request, policy_id: str):
    """Get a specific custom policy by ID."""
    tenant_id = _require_tenant(request)

    policy = get_custom_policy(tenant_id, policy_id)
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    return {
        "tenant_id": tenant_id,
        "policy": policy
    }


@router.put("/me/policies/custom/{policy_id}")
async def update_custom_policy_by_id(request: Request, policy_id: str, body: CustomPolicyUpdateRequest):
    """Update an existing custom policy."""
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "change a custom policy")

    # Check if policy exists
    existing_policy = get_custom_policy(tenant_id, policy_id)
    if not existing_policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    try:
        # Validate prompt if it's being updated
        if body.prompt:
            validation = validate_policy_prompt(body.prompt)
            if not validation["valid"]:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "message": "Policy prompt validation failed",
                        "issues": validation["issues"],
                        "suggestions": validation["suggestions"]
                    }
                )

        # Update the policy
        updates = body.dict(exclude_none=True)
        updated_policy = update_custom_policy(
            tenant_id=tenant_id,
            policy_id=policy_id,
            updates=updates,
            updated_by=_actor(request, tenant_id)
        )

        if not updated_policy:
            raise HTTPException(status_code=404, detail="Policy not found")

        _audit_log(
            request,
            "update_custom_policy",
            tenant_id,
            {
                "policy_id": policy_id,
                "policy_name": updated_policy["name"],
                "updated_fields": list(updates.keys())
            }
        )

        return {
            "status": "updated",
            "policy": updated_policy
        }

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to update policy: {str(e)}")


@router.delete("/me/policies/custom/{policy_id}")
async def delete_custom_policy_by_id(request: Request, policy_id: str):
    """Delete a custom policy."""
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "delete a custom policy")

    # Get policy name for audit log
    existing_policy = get_custom_policy(tenant_id, policy_id)
    if not existing_policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    success = delete_custom_policy(tenant_id, policy_id, _actor(request, tenant_id))
    if not success:
        raise HTTPException(status_code=404, detail="Policy not found")

    _audit_log(
        request,
        "delete_custom_policy",
        tenant_id,
        {"policy_id": policy_id, "policy_name": existing_policy["name"]}
    )

    return {
        "status": "deleted",
        "policy_id": policy_id
    }


@router.post("/me/policies/custom/{policy_id}/enable")
async def enable_custom_policy_by_id(request: Request, policy_id: str):
    """Enable a custom policy."""
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "enable a custom policy")

    success = enable_custom_policy(tenant_id, policy_id, _actor(request, tenant_id))
    if not success:
        raise HTTPException(status_code=404, detail="Policy not found")

    policy = get_custom_policy(tenant_id, policy_id)
    _audit_log(
        request,
        "enable_custom_policy",
        tenant_id,
        {"policy_id": policy_id, "policy_name": policy["name"] if policy else "unknown"}
    )

    return {
        "status": "enabled",
        "policy_id": policy_id
    }


@router.post("/me/policies/custom/{policy_id}/disable")
async def disable_custom_policy_by_id(request: Request, policy_id: str):
    """Disable a custom policy."""
    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "disable a custom policy")

    success = disable_custom_policy(tenant_id, policy_id, _actor(request, tenant_id))
    if not success:
        raise HTTPException(status_code=404, detail="Policy not found")

    policy = get_custom_policy(tenant_id, policy_id)
    _audit_log(
        request,
        "disable_custom_policy",
        tenant_id,
        {"policy_id": policy_id, "policy_name": policy["name"] if policy else "unknown"}
    )

    return {
        "status": "disabled",
        "policy_id": policy_id
    }


@router.post("/me/policies/custom/validate")
async def validate_custom_policy_prompt(request: Request, body: ValidatePromptRequest):
    """Validate a policy prompt before creating/updating a policy."""
    tenant_id = _require_tenant(request)

    validation = validate_policy_prompt(body.prompt)

    return {
        "tenant_id": tenant_id,
        "prompt": body.prompt,
        "validation": validation
    }


# ── Sigma rules (shared logic in core/sigma_io.py, same as the data-plane API) ──

class SigmaSourceRequest(BaseModel):
    sigma: Union[str, dict, list] = Field(..., description="Sigma YAML or rule object(s)")


class SigmaValidateRequest(SigmaSourceRequest):
    samples: Optional[list[Union[str, dict]]] = Field(
        None, max_length=20, description="Texts (or {message, user_role, tool_name, tool_input, stage}) to run the rule against")
    field_map: Optional[dict[str, str]] = Field(None, description="Translate rule field names: {external_name: shield_field}")


class SigmaImportRequest(SigmaSourceRequest):
    stage: Optional[str] = Field(None, description="Force input or output")
    action: Optional[str] = Field(None, description="Force pass/warn/redact/block")
    dry_run: bool = False
    field_map: Optional[dict[str, str]] = Field(None, description="Translate rule field names: {external_name: shield_field}")

    @validator("stage")
    def validate_stage(cls, v):
        if v is not None and v not in ("input", "output"):
            raise ValueError("Stage must be one of: ['input', 'output']")
        return v

    @validator("action")
    def validate_action(cls, v):
        if v is not None and v not in ("pass", "warn", "redact", "block"):
            raise ValueError("Action must be one of: ['pass', 'warn', 'redact', 'block']")
        return v


@router.post("/me/policies/custom/validate-sigma")
async def validate_custom_policy_sigma(request: Request, body: SigmaValidateRequest):
    """Validate Sigma rule text without creating a policy."""
    from core.sigma_io import validate_sigma
    tenant_id = _require_tenant(request)
    return {"tenant_id": tenant_id, "validation": validate_sigma(body.sigma, samples=body.samples,
                                                             field_map=body.field_map)}


@router.post("/me/policies/custom/import/sigma")
async def import_custom_policies_sigma(request: Request, body: SigmaImportRequest):
    """Import Sigma rules as custom policies (one policy per rule)."""
    from core.sigma import SigmaRuleError
    from core.sigma_io import import_sigma

    tenant_id = _require_tenant(request)
    require_config_write(request, tenant_id, "import Sigma policies")
    try:
        result = import_sigma(tenant_id, body.sigma, stage=body.stage, action=body.action,
                              dry_run=body.dry_run, field_map=body.field_map,
                              created_by=f"{_actor(request, tenant_id)}:sigma-import")
    except SigmaRuleError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if result["created"]:
        _audit_log(request, "import_custom_policies_sigma", tenant_id, {
            "policy_ids": [p["policy_id"] for p in result["created"]],
            "errors": len(result["errors"]),
        })
    return {"tenant_id": tenant_id, **result}


@router.get("/me/policies/custom/export/sigma")
async def export_custom_policies_sigma(
    request: Request,
    stage: Optional[str] = Query(None, description="Only input or output policies"),
    translate: bool = Query(True, description="Translate natural-language policies via the guardrail LLM"),
):
    """Export custom policies as Sigma rules (multi-document YAML)."""
    from core.sigma_io import export_sigma

    tenant_id = _require_tenant(request)
    if stage is not None and stage not in ("input", "output"):
        raise HTTPException(status_code=400, detail="stage must be input or output")
    policies = get_tenant_custom_policies(tenant_id, enabled_only=False, stage=stage)
    return {"tenant_id": tenant_id, **await export_sigma(policies, translate)}


@router.get("/me/policies/custom/{policy_id}/export/sigma")
async def export_custom_policy_sigma(
    request: Request,
    policy_id: str,
    translate: bool = Query(True, description="Translate a natural-language policy via the guardrail LLM"),
):
    """Export one custom policy as a Sigma rule."""
    from core.sigma_io import export_one

    tenant_id = _require_tenant(request)
    policy = get_custom_policy(tenant_id, policy_id)
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    try:
        exported = await export_one(policy, translate)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Cannot export as Sigma: {e}")
    return {"tenant_id": tenant_id, "policy_id": policy_id, **exported}


@router.get("/me/policies/custom")
async def list_custom_policies(request: Request, enabled_only: bool = Query(False, description="Only return enabled policies")):
    """List all custom policies for the tenant."""
    tenant_id = _require_tenant(request)

    policies = get_tenant_custom_policies(tenant_id, enabled_only=enabled_only)
    stats = get_policy_stats(tenant_id)

    return {
        "tenant_id": tenant_id,
        "policies": policies,
        "stats": stats
    }


@router.get("/me/policies/limits")
async def get_policy_limits(request: Request):
    """Get information about custom policy limits and constraints."""
    tenant_id = _require_tenant(request)

    return {
        "tenant_id": tenant_id,
        "limits": {
            "max_policies_per_stage": max_policies_per_stage(),
            "max_sigma_policies_per_stage": sigma_max_policies_per_stage(),
            "valid_stages": ["input", "output"],
            "min_prompt_length": 20,
            "max_prompt_length": 2000,
            "min_name_length": 1,
            "max_name_length": 100,
            "min_description_length": 1,
            "max_description_length": 500,
            "valid_actions": ["pass", "warn", "redact", "block"],
            "confidence_threshold_range": {"min": 0.5, "max": 1.0},
            "priority_range": {"min": 1, "max": 1000}
        }
    }


# ── Audit ingest: client-side tool-call audit records ────────────────────


@router.post("/me/audit")
async def ingest_audit(request: Request):
    """Ingest a client-side audit record into the tenant's Redis audit log.

    Used by agent runtimes to write GuardedToolCall records (tool execution
    outcomes) into the same audit stream as guardrail events. Records appear
    in the tenant portal's audit log and are queryable via /me/audit/query.

    Controlled by the SHIELD_AUDIT_REDIS feature flag on the client side.
    """
    tenant_id = _require_tenant(request)
    body = await request.json()

    import time as _time
    record = {
        "agent_key": body.get("agent_id", ""),
        "endpoint": "guarded_tool_call",
        "input_text": f"{body.get('tool_name', '')}({body.get('resource', '')})",
        "action_taken": "pass" if body.get("executed") else "block",
        "guardrails_triggered": [body.get("denied_reason")] if body.get("denied_reason") else [],
        "latency_ms": 0,
        "metadata": {
            "kind": "guarded_tool_call",
            "tenant_id": tenant_id,
            "tool_name": body.get("tool_name", ""),
            "resource": body.get("resource", ""),
            "user_sub": body.get("user_sub", ""),
            "user_role": body.get("user_role", ""),
            "session_id": body.get("session_id", ""),
            "rbac_allowed": body.get("rbac_allowed", False),
            "cap_minted": body.get("cap_minted", False),
            "cap_verified": body.get("cap_verified", False),
            "executed": body.get("executed", False),
            "output_sanitized": body.get("output_sanitized", False),
            "denied_reason": body.get("denied_reason"),
            "status": body.get("status", "unknown"),
        },
    }

    await audit_logger.log(record)
    return {"success": True, "event_type": "guarded_tool_call"}


# ── API key scope ────────────────────────────────────────────────────────


@router.get("/me/key-scope")
async def get_my_key_scope(request: Request):
    """What this API key is allowed to do, and whether that is being enforced.

    Three fields because three different readers need this: the portal hides
    write controls it cannot use, a developer debugging a 403 sees why, and an
    operator mid-rollout sees whether the deployment is enforcing yet.

    Reads the hash the auth middleware stashed, falling back to the header when
    auth is disabled. It must NOT read X-API-Key alone — that would report
    "unscoped" for every Authorization: Bearer caller regardless of their
    actual scope.
    """
    tenant_id = _require_tenant(request)

    from core.auth import config_write_mode, registry_write_mode, scoped_write_allowed
    from storage.tenant_store import key_scope, key_scope_by_hash

    key_hash = getattr(request.state, "api_key_hash", "") or ""
    if key_hash:
        scope = key_scope_by_hash(key_hash)
    else:
        scope = key_scope(request.headers.get("X-API-Key", "").strip())

    # Modes come from the process, never from the request. Each *_write is the
    # write gate's own answer for this caller, so a signed-in administrator,
    # a viewer and an unscoped key under enforce all get what the write route
    # will actually do. Unscoped keys still write under off and warn; saying
    # otherwise would have the portal disable controls that in fact work.
    mode = registry_write_mode()
    config_mode = config_write_mode()
    return {
        "scope": scope,
        "registry_write": scoped_write_allowed(request, tenant_id, mode),
        "enforcement": mode,
        "config_write": scoped_write_allowed(request, tenant_id, config_mode),
        "config_enforcement": config_mode,
    }


# ── Deployment posture ───────────────────────────────────────────────────
#
# Which controls this deployment is enforcing. Sibling to /me/key-scope rather
# than an extension of it: key-scope answers "what may THIS CREDENTIAL do",
# posture answers "what is THIS DEPLOYMENT enforcing". Merging them would make a
# per-credential answer read as deployment-wide.
#
# Every mode comes from the module that actually decides it, never from a second
# copy of the env parsing here. A reporting surface that re-implements the rule
# eventually disagrees with the rule, and a posture page that says "enforcing"
# when nothing is enforcing is worse than no posture page.

# id -> (env var, ladder). Which modes count as enforcing lives in
# _POSTURE_ENFORCING below, because it is not always the last rung.
# The ladder is the documented rollout order; `next` is the FOLLOWING rung, never
# a jump to the end. Offering off -> enforce in one click is how rollouts become
# outages, and every one of these controls has a declare-then-enforce step for a
# reason.
_POSTURE_LADDERS = {
    "registry_write":  ("SHIELD_REGISTRY_WRITE_SCOPE", ("off", "warn", "enforce")),
    "auto_revoke":     ("SHIELD_ENABLE_AUTO_REVOKE", ("off", "on")),
    "agent_token_pop": ("SHIELD_AGENT_TOKEN_POP", ("off", "optional", "required")),
    "role_binding":    ("SHIELD_ROLE_BINDING", ("off", "prefer", "strict")),
    "portal_sso":      ("SHIELD_PORTAL_REQUIRE_SSO", ("off", "on")),
}

_POSTURE_ENFORCING = {
    "registry_write":  {"enforce"},
    "auto_revoke":     {"on"},
    "agent_token_pop": {"required"},
    # strict_proxy enforces too: it refuses a caller with no vouched role. It is
    # not on the ladder because it is a different trust model (the proxy vouches)
    # rather than a further rung, but reporting it as "not enforcing" would be a
    # lie to anyone running the trusted-proxy topology.
    "role_binding":    {"strict", "strict_proxy"},
    "portal_sso":      {"on"},
}


def _posture_modes() -> dict:
    """Current mode per control, from the deciding module in every case."""
    from core.auth import registry_write_mode
    from core.agent_tokens import agent_token_pop_mode
    from core.identity_resolution import role_binding_mode
    from core.auto_revoke import is_enabled as auto_revoke_enabled

    return {
        "registry_write": registry_write_mode(),
        "auto_revoke": "on" if auto_revoke_enabled() else "off",
        "agent_token_pop": agent_token_pop_mode(),
        "role_binding": role_binding_mode(),
        "portal_sso": "on" if _env_require_sso() else "off",
    }


def _next_rung(control_id: str, mode: str) -> Optional[str]:
    """The next rung up, or None at the top / for an off-ladder mode."""
    ladder = _POSTURE_LADDERS[control_id][1]
    if mode not in ladder:
        # e.g. role_binding=strict_proxy — a valid enforcing mode that is not a
        # rung. There is no "next" to recommend, and inventing one would push an
        # operator off a topology they chose deliberately.
        return None
    i = ladder.index(mode)
    return ladder[i + 1] if i + 1 < len(ladder) else None


@router.get("/me/posture")
async def get_my_posture(request: Request):
    """Which enforcement controls are on, and the next rung for those that aren't.

    Read-only, admin plane, no store access — the guard path is not touched.

    Reports the environment of THIS process. In a split deployment the guardrail
    server is a separate process with its own environment, so data-plane controls
    reflect what the admin plane was configured with. `scope` names that limit
    rather than leaving the reader to assume it is deployment-wide.

    Discloses to an authenticated tenant caller which controls are off. That is a
    real disclosure, judged acceptable because the same facts are observable by
    testing whether actions get refused; see the spec's §5 if that changes.
    """
    _require_tenant(request)

    modes = _posture_modes()
    controls = []
    for cid, (env, _ladder) in _POSTURE_LADDERS.items():
        mode = modes[cid]
        controls.append({
            "id": cid,
            "env": env,
            "mode": mode,
            "enforcing": mode in _POSTURE_ENFORCING[cid],
            "next": _next_rung(cid, mode),
        })

    return {
        "controls": controls,
        "off_count": sum(1 for c in controls if not c["enforcing"]),
        "scope": "process",
    }


@router.get("/me/session")
async def get_my_session(request: Request):
    """Who is signed in, or which credential is acting.

    The portal renders the same screens either way and only needs to know which
    to show in the header, so a key-authenticated caller gets a 200 describing
    the key rather than a 401 — "not signed in" is an answer, not an error.
    """
    from core.auth import portal_principal

    tenant_id = _require_tenant(request)
    principal = portal_principal(request)

    if principal:
        return {
            "method": "sso",
            "tenant_id": tenant_id,
            "sub": principal.get("sub", ""),
            "email": principal.get("email", ""),
            "name": principal.get("name", ""),
            "is_admin": principal.get("is_admin", False),
            "issuer": principal.get("issuer", ""),
        }

    return {
        "method": "api_key",
        "tenant_id": tenant_id,
        "sub": "", "email": "", "name": "",
        # A key is not a person, so there is nobody to call an administrator.
        # What it may do is governed by its scope; see /v1/tenant/me/key-scope.
        "is_admin": None,
        "issuer": "",
    }


@router.get("/me/portal-auth")
async def get_portal_auth(request: Request):
    """Whether this workspace requires SSO to sign in (read-only).

    Transparency only: a tenant can SEE whether SSO is required but cannot change
    it. The requirement is a security control set by the platform operator
    (deployment env, or per-tenant via ``PUT /v1/admin/tenants/{id}``); a tenant
    able to turn off its own requirement would not have been required to sign in.
    """
    tenant_id = _require_tenant(request)
    env_on = _env_require_sso()
    t = get_tenant(tenant_id) or {}
    tenant_on = bool(t.get("require_sso"))
    source = "env" if env_on else ("tenant" if tenant_on else "default")
    return {
        "require_sso": env_on or tenant_on,
        "source": source,
        "editable_by_tenant": False,
    }
