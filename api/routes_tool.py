"""Tool checking routes — pre-execution validation, output sanitization, confirmation."""

import time
import uuid
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from typing import Optional, Any

from guardrails.agentic.tool.tool_allowlist import ToolAllowlistGuardrail
from guardrails.agentic.tool.tool_use_control import ToolUseControlGuardrail
from guardrails.agentic.tool.tool_call_rate_limiting import ToolCallRateLimitingGuardrail
from guardrails.agentic.tool.tool_call_validation import ToolCallValidationGuardrail
from guardrails.agentic.tool.tool_output_sanitization import (
    ToolOutputSanitizationGuardrail,
    taint_tags_for,
)
from guardrails.agentic.tool.sensitive_action_confirmation import SensitiveActionConfirmationGuardrail
from guardrails.agentic.identity.cert_identity import CertIdentityGuardrail
from guardrails.agentic.rbac_guard import RBACGuard
from guardrails.agentic.data_access_guard import DataAccessGuard
from guardrails.base import _request_configs
import asyncio
from core.feature_flags import (
    KILLSWITCH_ENABLED, DECISION_AUDIT_ENABLED, WEBHOOKS_ENABLED,
    CERT_IDENTITY_ENABLED,
)
from storage.tool_killswitch import is_tool_disabled
from core.identity_resolution import (BIND_REQUIRED, resolve_identity,
                                       token_binding_mode)
from core.xflow import runtime as xflow
from core.runtime_policy import check as runtime_check
from storage.decision_audit import log_decision
from core.webhook_dispatcher import dispatch_event
from core.run_context import resolve_run_id
from core.telemetry import record_event, build_guardrail_event, build_response_event
from core.policy_mode import resolve_mode, apply as apply_policy_mode
from storage.audit_log import audit_logger
from storage.agentic_control_plane import (
    get_control_plane_config,
    find_matching_approval_rule,
    create_approval_request,
    consume_approval_request,
    validate_execution_grant,
    evaluate_parameter_policy,
    evaluate_workflow_constraints,
    record_workflow_step,
    is_circuit_breaker_open,
)

router = APIRouter(prefix="/v1/shield/tool", tags=["tool"])

_CHECK_GUARDS = [
    ("rbac_guard", RBACGuard),
    ("data_access_guard", DataAccessGuard),
    ("tool_allowlist", ToolAllowlistGuardrail),
    ("tool_use_control", ToolUseControlGuardrail),
    ("tool_call_rate_limiting", ToolCallRateLimitingGuardrail),
    ("tool_call_validation", ToolCallValidationGuardrail),
    ("sensitive_action_confirmation", SensitiveActionConfirmationGuardrail),
]
if CERT_IDENTITY_ENABLED:
    _CHECK_GUARDS.append(("cert_identity", CertIdentityGuardrail))


class ToolCheckRequest(BaseModel):
    agent_key: str
    tool_name: str
    user_role: Optional[str] = None
    session_id: Optional[str] = None
    tool_params: Optional[dict] = None
    tool_schema: Optional[dict] = None
    workflow: Optional[str] = None
    confirmation_token: Optional[str] = None
    guardrails: Optional[list[str]] = None
    tool_call_id: Optional[str] = None
    input_sources: Optional[list[str]] = None
    workflow_step: Optional[str] = None
    estimated_cost_usd: Optional[float] = None
    estimated_tokens: Optional[int] = None
    approval_request_id: Optional[str] = None
    execution_grant_id: Optional[str] = None
    # Non-fakeable HITL: a signed approval (or break-glass) grant from the approve
    # endpoint. When present it is the authoritative, cryptographic proof of human
    # approval — verified here, not trusted as a status flag. See core/approvals.py.
    approval_grant: Optional[str] = None
    # MCP server the call is bound for. The HTTP enforcer has always sent it;
    # cross-app flow control uses it to place the call in an app (it can add
    # an app to the call, never remove one the tool name matched).
    route: Optional[str] = None


class ToolOutputRequest(BaseModel):
    tool_name: str
    tool_output: Any
    agent_key: Optional[str] = None
    session_id: Optional[str] = None
    tool_call_id: Optional[str] = None


class ToolConfirmRequest(BaseModel):
    session_id: str
    confirmation_token: str
    tool_name: str = ""


def _format(result):
    return {"guardrail": result.guardrail_name, "passed": result.passed,
            "action": result.action, "message": result.message,
            "details": result.details, "latency_ms": round(result.latency_ms, 2)}


def _cp_result(name: str, passed: bool, action: str, message: str, details: Optional[dict] = None):
    return {
        "guardrail": name,
        "passed": passed,
        "action": action,
        "message": message,
        "details": details or {},
        "latency_ms": 0.0,
    }


def _reconcile_agent_identity(header_agent: str, body_agent: str) -> "Optional[str]":
    """Anti-spoof for the direct tool path (deep-rbac-009).

    The MCP path derives the agent identity from the authenticated X-Agent-Key
    header; the direct path historically trusted body.agent_key verbatim, so a
    caller authenticated as agent A could put agent B in the body and borrow B's
    tool permissions. If both are present and disagree, that's impersonation.
    Returns an error message to block on, or None when there's no conflict
    (header absent, body absent, or they match) to preserve single-source flows.
    """
    header_agent = (header_agent or "").strip()
    body_agent = (body_agent or "").strip()
    if header_agent and body_agent and header_agent != body_agent:
        return (f"Agent identity mismatch: authenticated agent '{header_agent}' "
                f"does not match body agent_key '{body_agent}'. The body "
                f"agent_key cannot differ from the authenticated agent.")
    return None


def _first_denial(results) -> str:
    """The message of the guardrail that actually denied.

    Falls back to a plain statement rather than a passing guardrail's message:
    "blocked (no failing guardrail reported)" is a legible anomaly, whereas
    "RBAC check passed" next to BLOCKED reads as a contradiction and sends
    whoever is reading it to the wrong subsystem entirely.
    """
    for r in results or []:
        is_dict = isinstance(r, dict)
        passed = r.get("passed", True) if is_dict else getattr(r, "passed", True)
        msg = r.get("message", "") if is_dict else getattr(r, "message", "")
        if not passed and msg:
            return msg
    return "blocked (no failing guardrail reported)"


def _shield_hosts(request) -> set:
    """Hosts that ARE Shield: a tool fetching Shield itself is never an egress."""
    import os
    from urllib.parse import urlparse
    hosts = set()
    try:
        hosts.add((request.url.hostname or "").lower())
    except Exception:
        pass
    pub = os.environ.get("SHIELD_PUBLIC_URL", "").strip()
    if pub:
        hosts.add((urlparse(pub).hostname or "").lower())
    hosts.discard("")
    return hosts


_ACCESS_GUARDS = ("rbac_guard", "tool_allowlist")


async def _access_denial(context: dict, body: "ToolCheckRequest") -> Optional[dict]:
    """The first rbac_guard or tool_allowlist block for this call, or None.

    Both are fast, local registry lookups, so running them ahead of opening an
    approval request costs no model call. The guard loop runs them again on the
    approved retry, so this only moves the refusal earlier.
    """
    for name, cls in _CHECK_GUARDS:
        if name not in _ACCESS_GUARDS or (body.guardrails and name not in body.guardrails):
            continue
        guard = cls()
        if not guard.enabled:
            continue
        r = await guard.check("", context)
        if not r.passed and r.action == "block":
            return _format(r)
    return None


def _denied(results) -> bool:
    return any(not r["passed"] and r["action"] in ("block", "pending_confirmation")
               for r in results)


def _resolve_flow_approval(flow: dict, body: "ToolCheckRequest", tenant_id: Optional[str],
                           results: list) -> dict:
    """Map a cross-app flow ``require_approval`` onto the existing approval
    channel: a signed grant or an approved request passes; otherwise open a
    request and return pending_confirmation with its id.

    The approval-rule step earlier in this request may already have accepted
    the same grant (its nonce is now burned) or consumed the same request, so
    either of those counts as approval here too.
    """
    from core.approvals import ApprovalError, params_hash, verify_grant

    def _pass(msg: str, extra: dict) -> dict:
        return {**flow, "passed": True, "action": "pass", "message": msg,
                "details": {**flow["details"], "approval": extra}}

    def _block(msg: str) -> dict:
        return {**flow, "passed": False, "action": "block", "message": msg}

    for r in results:
        if r.get("guardrail") in ("approval_grant", "approval_lifecycle") and r.get("passed"):
            return _pass("Cross-app flow approved (approval accepted earlier in this check)",
                         {"via": r["guardrail"]})
    if body.approval_grant:
        try:
            claims = verify_grant(
                body.approval_grant,
                expected_tool=body.tool_name,
                expected_params_hash=params_hash(body.tool_params),
                expected_session=body.session_id or "",
            )
        except ApprovalError as e:
            return _block(f"Cross-app flow approval grant rejected: {e}")
        if tenant_id and claims.tenant_id and claims.tenant_id != tenant_id:
            return _block("Cross-app flow approval grant rejected: issued for another tenant")
        return _pass("Cross-app flow approved by signed grant",
                     {"via": "approval_grant", "grant_id": claims.grant_id,
                      "approvers": claims.approvers, "breakglass": claims.breakglass})
    if not tenant_id:
        return _block(flow["message"] + " (no tenant to open an approval request in)")
    if body.approval_request_id:
        # Bound to agent, tool, session and arguments, so approval for one
        # email cannot be spent on a different one.
        ok, msg, approval = consume_approval_request(
            tenant_id, body.approval_request_id, agent_key=body.agent_key,
            tool_name=body.tool_name, session_id=body.session_id or "",
            tool_params=body.tool_params,
        )
        if not ok:
            return _block(f"Cross-app flow approval rejected: {msg}")
        return _pass("Cross-app flow approved (approval request consumed)",
                     {"via": "approval_request", "request_id": body.approval_request_id})
    req = xflow.open_approval_request(
        tenant_id, flow, agent_key=body.agent_key, tool_name=body.tool_name,
        session_id=body.session_id or "", tool_params=body.tool_params,
        workflow=body.workflow or "default",
    )
    return {**flow, "passed": False, "action": "pending_confirmation",
            "message": flow["message"] + f". Approval request {req['request_id']} is pending.",
            "details": {**flow["details"], "request_id": req["request_id"],
                        "required_approvals": req["required_approvals"],
                        "expires_at": req["expires_at"]}}


def _emit_tool_check_telemetry(
    *,
    trace_id: str,
    tool_name: str,
    agent_key: str,
    tenant_id: str,
    user_role: str,
    session_id: str,
    source_ip: str,
    action: str,
    allowed: bool,
    results: list[dict],
    latency_ms: float,
    run_id: str = "",
):
    """Emit per-guardrail and summary SIEM events for a /tool/check call."""
    blocked_guardrails = []
    for gr in results:
        if not gr.get("passed") and gr.get("action") == "block":
            blocked_guardrails.append(gr.get("guardrail", ""))
        record_event(build_guardrail_event(
            trace_id=trace_id,
            guardrail_name=gr.get("guardrail", "unknown"),
            passed=gr.get("passed", True),
            action=gr.get("action", "pass"),
            message=gr.get("message", ""),
            latency_ms=gr.get("latency_ms", 0),
            details={**(gr.get("details") or {}), "tool_name": tool_name},
            agent_key=agent_key,
            tenant_id=tenant_id,
            source_ip=source_ip,
            input_text=f"tool_check:{tool_name}",
        ))

    record_event(build_response_event(
        trace_id=trace_id,
        endpoint="/v1/shield/tool/check",
        status_code=403 if action == "block" else 200,
        latency_ms=latency_ms,
        action=action,
        safe=allowed,
        agent_key=agent_key,
        tenant_id=tenant_id or "",
        session_id=session_id or "",
        role_name=user_role or "",
        source_ip=source_ip,
        input_text=f"tool_check:{tool_name}",
        blocked_guardrails=blocked_guardrails,
        guardrail_results=results,
    ))

    # Log to audit_logger so tool checks appear in tenant telemetry tab
    tool_results = [{
        "tool_name": tool_name,
        "arguments": {},
        "rbac": {
            "allowed": allowed,
            "action": action,
            # Same bug as block_reason, in the field the console prints UNDER
            # each tool call: results[0] is the first guardrail to run, not the
            # one that objected. rbac_guard runs first and passes, so a blocked
            # tool was labelled "RBAC check passed" — under a red BLOCKED chip.
            "message": (_first_denial(results) if not allowed
                        else (results[0].get("message", "") if results else "")),
        },
    }]
    asyncio.get_event_loop().create_task(audit_logger.log({
        "agent_key": agent_key,
        "endpoint": "/v1/shield/tool/check",
        "input_text": f"tool_check:{tool_name}",
        "action_taken": action,
        "guardrails_triggered": blocked_guardrails,
        "latency_ms": round(latency_ms, 2),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": run_id,
            "tenant_id": tenant_id or "",
            "user_role": user_role or "",
            "stage": "complete",
            "blocked": not allowed,
            # results[0] is whichever guardrail ran FIRST, not the one that
            # objected. rbac_guard runs first and passes with "RBAC check
            # passed", so a call blocked by a later guard recorded that as its
            # block reason — an audit trail asserting the check that allowed it
            # was the reason it was denied.
            "block_reason": _first_denial(results) if not allowed else None,
            "session_id": session_id or "",
            "tool_calls": tool_results,
            "tool_call_count": 1,
            "input_guardrails": [],
            "output_guardrails": [],
            "usage": {},
        },
    }))


def _identity_requirement_result(request: Request, tenant_id, agent_key, where: str):
    """A block response when the agent's identity.require is not met, else None."""
    if not tenant_id or not agent_key:
        return None
    try:
        from core.cert_identity import enforce_requirement
    except ImportError:
        return None
    reason = enforce_requirement(request, tenant_id, agent_key, where)
    if not reason:
        return None
    return {"allowed": False, "action": "block", "guardrail_results": [{
        "guardrail": "identity_required", "passed": False, "action": "block",
        "message": reason, "details": {"agent_key": agent_key}, "latency_ms": 0.0,
    }]}


def _observe(request, tenant_id, agent_key, tool, role, result, via, *, params=None, resource=None):
    """Note a guarded decision for policy learning. Never raises; no I/O."""
    try:
        from core.policy_learning.observe import record
    except ImportError:
        return
    action = (result or {}).get("action")
    outcome = ("allowed" if (result or {}).get("allowed")
               else "held" if action in ("pending_confirmation", "approval_required") else "blocked")
    state = getattr(request, "state", None)
    method = getattr(state, "identity_method", "") or ""
    if method == "agent_token" and getattr(state, "identity_verified_by", "") == "dpop":
        method = "agent_token_dpop"
    record(tenant_id or "", agent_key or "", tool or "", role or "", outcome, via=via,
           resource=resource, params=params, identity=method)


@router.post("/check")
async def check_tool(body: ToolCheckRequest, request: Request):
    start = time.perf_counter()
    trace_id = request.headers.get("x-trace-id", uuid.uuid4().hex[:16])
    run_id = resolve_run_id(request, {"run_id": getattr(body, "run_id", None), "session_id": body.session_id})
    source_ip = request.client.host if request.client else ""

    tenant_id = (
        getattr(request.state, "tenant_id", None)
        if hasattr(request, "state")
        else None
    ) or request.headers.get("X-Tenant-ID") or request.headers.get("x-tenant-id")

    # Fallback: resolve the tenant directly from the API key when the auth
    # middleware didn't (e.g. auth disabled in local dev). No-op in production
    # where middleware already set request.state.tenant_id. Mirrors the
    # registry routes so /tool/check works with the same credential.
    if not tenant_id:
        api_key = request.headers.get("X-API-Key", "").strip()
        if api_key:
            try:
                from storage.tenant_store import resolve_tenant_by_api_key
                tenant_id = resolve_tenant_by_api_key(api_key)
                if not tenant_id and api_key.startswith("sk-test-"):
                    tenant_id = "test-tenant-001"  # shared sandbox tenant
            except Exception:
                pass

    # Resolve identity through one seam so its provenance is recorded. This
    # returns exactly what the header/body reads returned — the value is
    # unchanged — but it also reports WHERE each field came from, which is what
    # the audit needs before verified role claims can be rolled out.
    # See core/identity_resolution.py and docs/spec-agent-role-binding.md.
    _resolved = resolve_identity(
        request, body_agent_key=body.agent_key, body_user_role=body.user_role,
    )
    user_role = _resolved.user_role or None

    # Proof-of-possession. A bound credential presented without a valid DPoP
    # proof is the stolen-token case: refuse it. Only reachable when
    # SHIELD_TOKEN_BINDING=required, so this is inert by default.
    if _resolved.binding_failed and token_binding_mode() == BIND_REQUIRED:
        results = [{
            "guardrail": "token_binding", "passed": False, "action": "block",
            "message": f"Proof-of-possession failed: {_resolved.binding_error}",
            "details": {"token_binding": _resolved.binding}, "latency_ms": 0.0,
        }]
        if tenant_id:
            log_decision(
                tenant_id=tenant_id, action="block", guardrail="token_binding",
                agent_key=body.agent_key, tool_name=body.tool_name,
                user_role=user_role, session_id=body.session_id,
                reason=_resolved.binding_error, source_ip=source_ip,
                metadata=_resolved.audit_fields(),
            )
        return {"allowed": False, "action": "block", "guardrail_results": results}

    # Anti-spoof: the body agent_key may not impersonate a different authenticated
    # agent (X-Agent-Key header). Mirrors the MCP path, which derives identity
    # from the header. Closes deep-rbac-009 (direct/MCP parity).
    _id_err = _reconcile_agent_identity(
        request.headers.get("X-Agent-Key") or request.headers.get("x-agent-key") or "",
        body.agent_key or "",
    )
    if _id_err:
        results = [{
            "guardrail": "agent_identity",
            "passed": False,
            "action": "block",
            "message": _id_err,
            "details": {
                "header_agent": (request.headers.get("X-Agent-Key")
                                 or request.headers.get("x-agent-key") or "").strip(),
                "body_agent": body.agent_key,
            },
            "latency_ms": 0.0,
        }]
        if tenant_id:
            log_decision(
                tenant_id=tenant_id, action="block", guardrail="agent_identity",
                agent_key=body.agent_key, tool_name=body.tool_name, user_role=user_role,
                session_id=body.session_id, reason=_id_err, source_ip=source_ip,
            )
        return {"allowed": False, "action": "block", "guardrail_results": results}

    # identity.require: an agent named in the body must be proven, as one named
    # in X-Agent-Key is by ShieldMiddleware. Spec: docs/specs/agent-cert-identity.md.
    _req_err = _identity_requirement_result(request, tenant_id, body.agent_key, "tool_check")
    if _req_err:
        return _req_err

    # Kill switch check — immediate block if tool is globally disabled (enterprise feature)
    if KILLSWITCH_ENABLED and tenant_id and is_tool_disabled(tenant_id, body.tool_name):
        if tenant_id:
            log_decision(
                tenant_id=tenant_id,
                action="block",
                guardrail="tool_killswitch",
                agent_key=body.agent_key,
                tool_name=body.tool_name,
                user_role=user_role,
                session_id=body.session_id,
                reason=f"Tool '{body.tool_name}' is globally disabled via kill switch",
                source_ip=source_ip,
            )
        ks_results = [{
            "guardrail": "tool_killswitch",
            "passed": False,
            "action": "block",
            "message": f"Tool '{body.tool_name}' is globally disabled via kill switch",
            "details": {"tool_name": body.tool_name, "tenant_id": tenant_id},
            "latency_ms": 0.0,
        }]
        _emit_tool_check_telemetry(
            trace_id=trace_id,
            tool_name=body.tool_name,
            agent_key=body.agent_key,
            tenant_id=tenant_id or "",
            user_role=user_role or "",
            session_id=body.session_id or "",
            run_id=run_id,
            source_ip=source_ip,
            action="block",
            allowed=False,
            results=ks_results,
            latency_ms=(time.perf_counter() - start) * 1000,
        )
        return {"allowed": False, "action": "block", "guardrail_results": ks_results}

    context = {
        "agent_key": body.agent_key,
        "tool_name": body.tool_name,
        "session_id": body.session_id,
        "tool_params": body.tool_params or {},
        "tool_schema": body.tool_schema,
        "workflow": body.workflow,
        "confirmation_token": body.confirmation_token,
        "tenant_id": tenant_id,
        "user_role": user_role,
        "X-Tenant-ID": tenant_id,
        "X-User-Role": user_role,
        "tool_call_id": body.tool_call_id,
        "input_sources": body.input_sources,
        "workflow_step": body.workflow_step,
        "estimated_cost_usd": body.estimated_cost_usd,
        "estimated_tokens": body.estimated_tokens,
        "approval_request_id": body.approval_request_id,
        "execution_grant_id": body.execution_grant_id,
        "trust_level": getattr(request.state, "trust_level", None) if hasattr(request, "state") else None,
        "identity_method": getattr(request.state, "identity_method", None) if hasattr(request, "state") else None,
        "verified_by": getattr(request.state, "identity_verified_by", None) if hasattr(request, "state") else None,
    }

    # Check for tenant-specific guardrail config (server-side, platform-enforced)
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None

    # Set up per-request configs with tenant policy if available
    configs = {}
    if tenant_config and "input_guardrails" in tenant_config and "tool_allowlist" in tenant_config["input_guardrails"]:
        # Use tenant-specific tool allowlist configuration
        tool_allowlist_config = tenant_config["input_guardrails"]["tool_allowlist"]
        configs["tool_allowlist"] = {
            "enabled": tool_allowlist_config.get("enabled", True),
            "action": tool_allowlist_config.get("action", "block"),
            "settings": tool_allowlist_config.get("settings", {}),
        }

    # Set contextvar for tenant-specific policy
    token = _request_configs.set(configs) if configs else None
    _final_result = None  # captured for SIEM emission in finally block
    try:
        results = []

        cp_config = get_control_plane_config(tenant_id) if tenant_id else None

        if tenant_id:
            breaker_open, breaker_state = is_circuit_breaker_open(tenant_id, body.tool_name)
            if breaker_open:
                results.append(_cp_result(
                    "circuit_breaker",
                    False,
                    "block",
                    f"Tool '{body.tool_name}' is temporarily blocked by an open circuit breaker",
                    breaker_state or {},
                ))
                _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                return _final_result

        if tenant_id and cp_config:
            tool_param_policy = (cp_config.get("parameter_policies", {}) or {}).get(body.tool_name)
            if tool_param_policy:
                ok, msg, details = await evaluate_parameter_policy(body.tool_name, body.tool_params or {}, tool_param_policy)
                results.append(_cp_result(
                    "parameter_policy",
                    ok,
                    "pass" if ok else "block",
                    msg,
                    details,
                ))
                if not ok:
                    _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                    return _final_result

            if body.session_id:
                ok, msg, details = evaluate_workflow_constraints(
                    tenant_id,
                    session_id=body.session_id,
                    workflow=body.workflow or "default",
                    tool_name=body.tool_name,
                    workflow_step=body.workflow_step,
                    estimated_cost_usd=body.estimated_cost_usd or 0.0,
                    estimated_tokens=body.estimated_tokens or 0,
                )
                results.append(_cp_result(
                    "workflow_constraints",
                    ok,
                    "pass" if ok else "block",
                    msg,
                    details,
                ))
                if not ok:
                    _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                    return _final_result

            if body.execution_grant_id:
                ok, msg, grant = validate_execution_grant(
                    tenant_id,
                    body.execution_grant_id,
                    tool_name=body.tool_name,
                    agent_key=body.agent_key,
                    session_id=body.session_id or "",
                )
                results.append(_cp_result(
                    "scoped_execution_grant",
                    ok,
                    "pass" if ok else "block",
                    msg,
                    grant or {},
                ))
                if not ok:
                    _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                    return _final_result

            approval_rule = find_matching_approval_rule(
                cp_config,
                tool_name=body.tool_name,
                workflow=body.workflow or "default",
                agent_key=body.agent_key,
            )
            if approval_rule:
                if body.approval_grant:
                    # Non-fakeable path: verify the signed grant, bound to the exact
                    # tool + arguments + session. Beats the status-flag path below,
                    # which a Redis-level attacker could forge.
                    from core.approvals import ApprovalError, params_hash, verify_grant
                    try:
                        claims = verify_grant(
                            body.approval_grant,
                            expected_tool=body.tool_name,
                            expected_params_hash=params_hash(body.tool_params),
                            expected_session=body.session_id or "",
                        )
                        results.append(_cp_result(
                            "approval_grant", True, "pass",
                            "Break-glass override accepted" if claims.breakglass
                            else "Signed approval grant accepted",
                            {"grant_id": claims.grant_id, "approvers": claims.approvers,
                             "breakglass": claims.breakglass},
                        ))
                    except ApprovalError as e:
                        results.append(_cp_result("approval_grant", False, "block", str(e), {}))
                        _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                        return _final_result
                elif body.approval_request_id:
                    ok, msg, approval = consume_approval_request(
                        tenant_id,
                        body.approval_request_id,
                        agent_key=body.agent_key,
                        tool_name=body.tool_name,
                        session_id=body.session_id or "",
                        tool_params=body.tool_params,
                    )
                    results.append(_cp_result(
                        "approval_lifecycle",
                        ok,
                        "pass" if ok else "block",
                        msg,
                        approval or {},
                    ))
                    if not ok:
                        _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                        return _final_result
                else:
                    # Who may call the tool is settled before anyone is asked to
                    # approve it: a role that can never run it gets a refusal,
                    # not an approval request a manager might grant.
                    denied = await _access_denial(context, body)
                    if denied is not None:
                        results.append(denied)
                        _final_result = {"allowed": False, "action": "block", "guardrail_results": results}
                        return _final_result
                    approval = create_approval_request(
                        tenant_id,
                        agent_key=body.agent_key,
                        tool_name=body.tool_name,
                        session_id=body.session_id or "",
                        workflow=body.workflow or "default",
                        tool_params=body.tool_params,
                        rule=approval_rule,
                    )
                    results.append(_cp_result(
                        "approval_lifecycle",
                        False,
                        "pending_confirmation",
                        f"Tool '{body.tool_name}' requires approval before execution",
                        {
                            "request_id": approval["request_id"],
                            "required_approvals": approval["required_approvals"],
                            "expires_at": approval["expires_at"],
                        },
                    ))
                    _final_result = {"allowed": False, "action": "pending_confirmation", "guardrail_results": results}
                    return _final_result

        for name, cls in _CHECK_GUARDS:
            if body.guardrails and name not in body.guardrails:
                continue
            guard = cls()
            if not guard.enabled:
                continue
            r = await guard.check("", context)
            results.append(_format(r))
            if not r.passed and r.action == "block":
                break  # early exit

        # Cross-app flow control (docs/specs/cross-app-flow-control.md). Runs
        # only when nothing has denied yet, and body.guardrails cannot skip it:
        # it is tenant policy, not a caller-selected check. None means no
        # policy or no rule destination matched, and appends nothing, so a
        # tenant without a policy gets byte-identical results.
        # Infrastructure guardrails (docs/specs/infra-guardrails.md): the agent's
        # runtime profile applied to paths, commands and URLs in the arguments,
        # so this check and the sandbox never disagree. None for agents with no
        # profile, i.e. unchanged behaviour.
        if not _denied(results):
            from core.runtime_policy.attest import identity_requirement
            ident = identity_requirement(tenant_id, body.agent_key, _resolved.agent_verified)
            if ident is not None:
                results.append(ident)
        if not _denied(results):
            rb = runtime_check.check_tool_call(
                tenant_id, agent_key=body.agent_key, tool_name=body.tool_name,
                params=body.tool_params, shield_hosts=_shield_hosts(request),
            )
            if rb is not None:
                results.append(rb)

        flow_user = _resolved.acting_for if _resolved.delegation_verified else None
        if not _denied(results):
            flow = await xflow.check_call(
                tenant_id, tool_name=body.tool_name, params=body.tool_params,
                route=body.route, session_id=body.session_id,
                agent=body.agent_key, user=flow_user,
            )
            if flow is not None:
                if flow["action"] == "require_approval":
                    if resolve_mode(tenant_config) == "monitor":
                        # Dry run: report it as a would-be denial, open nothing.
                        flow = {**flow, "action": "pending_confirmation"}
                    else:
                        flow = _resolve_flow_approval(flow, body, tenant_id, results)
                results.append(flow)

        allowed = all(r["passed"] or r["action"] not in ("block", "pending_confirmation") for r in results)
        action = "pass"
        for r in results:
            if not r["passed"]:
                action = r["action"]
                break

        # Apply the tenant's enforcement mode. In monitor (dry-run) mode a
        # would-be block is recorded but not enforced; in enforce mode the
        # decision above is returned unchanged.
        decision = apply_policy_mode(results, allowed, action, resolve_mode(tenant_config))
        allowed = decision["allowed"]
        action = decision["action"]

        # Record guardrail effectiveness metrics
        if tenant_id:
            from storage.guardrail_metrics import record_results_batch_bg
            record_results_batch_bg(tenant_id, results)

        # Log enforcement decisions for non-pass actions (enterprise feature)
        if DECISION_AUDIT_ENABLED and tenant_id and action != "pass":
            for r in results:
                if not r["passed"]:
                    log_decision(
                        tenant_id=tenant_id,
                        action=r["action"],
                        guardrail=r["guardrail"],
                        agent_key=body.agent_key,
                        tool_name=body.tool_name,
                        user_role=user_role,
                        session_id=body.session_id,
                        reason=r.get("message", ""),
                        source_ip=source_ip,
                        # Provenance alongside the guard's own details: without
                        # it a denial cannot be told apart from an escalation
                        # after the fact, because the role is caller-asserted.
                        metadata={**(r.get("details") or {}),
                                  **_resolved.audit_fields()},
                    )

            # Fire webhook/SIEM for block and warn events (enterprise feature).
            # Blocks use "guardrail_blocked" (unchanged); warns use a distinct
            # "guardrail_warning" type so existing webhook subscribers are not
            # affected and SIEM endpoints can filter by status.
            if WEBHOOKS_ENABLED and action in ("block", "warn"):
                asyncio.create_task(dispatch_event(
                    tenant_id=tenant_id,
                    event_type="guardrail_blocked" if action == "block" else "guardrail_warning",
                    payload={
                        "action": action,
                        "agent_key": body.agent_key,
                        "tool_name": body.tool_name,
                        "user_role": user_role,
                        "guardrail_results": [r for r in results if not r["passed"]],
                    },
                ))

        if allowed and tenant_id and body.session_id:
            record_workflow_step(
                tenant_id,
                session_id=body.session_id,
                workflow=body.workflow or "default",
                tool_name=body.tool_name,
                estimated_cost_usd=body.estimated_cost_usd or 0.0,
                estimated_tokens=body.estimated_tokens or 0,
                workflow_step=body.workflow_step,
            )

        # The call is going ahead: if it reads a classified app, remember that
        # this session has that data. Awaited so the session's next call sees it.
        if allowed:
            _rtp = runtime_check.profile_for(tenant_id, body.agent_key)
            await xflow.record_call(
                tenant_id, tool_name=body.tool_name, evidence="authorized",
                path="tool_check", route=body.route, session_id=body.session_id,
                agent=body.agent_key, user=flow_user, tool_call_id=body.tool_call_id,
                input_sources=body.input_sources,
                classification=(runtime_check.classified_read(_rtp, body.tool_name,
                                                              body.tool_params)
                                if _rtp is not None else None),
            )

        _final_result = {
            "allowed": allowed,
            "action": action,
            "guardrail_results": results,
            "mode": decision["mode"],
            "would_block": decision["would_block"],
        }
        return _final_result
    finally:
        # What the agent was seen doing, for least-privilege drafts
        # (docs/specs/policy-from-purpose.md). In-process only, no I/O.
        if _final_result is not None:
            _observe(request, tenant_id, body.agent_key, body.tool_name, user_role,
                     _final_result, "tool_check", params=body.tool_params)
        # Emit SIEM telemetry for every tool check decision (all paths)
        if _final_result is not None:
            _emit_tool_check_telemetry(
                trace_id=trace_id,
                tool_name=body.tool_name,
                agent_key=body.agent_key,
                tenant_id=tenant_id or "",
                user_role=user_role or "",
                session_id=body.session_id or "",
                run_id=run_id,
                source_ip=source_ip,
                action=_final_result["action"],
                allowed=_final_result["allowed"],
                results=_final_result["guardrail_results"],
                latency_ms=(time.perf_counter() - start) * 1000,
            )
        # Reset the contextvar
        if token is not None:
            _request_configs.reset(token)


@router.post("/output")
async def check_tool_output(body: ToolOutputRequest, request: Request):
    start = time.perf_counter()
    guard = ToolOutputSanitizationGuardrail()

    # Extract tenant and user context from headers for policy enforcement
    tenant_id = (
        getattr(request.state, "tenant_id", None)
        if hasattr(request, "state")
        else None
    ) or request.headers.get("X-Tenant-ID") or request.headers.get("x-tenant-id")
    # Same seam as /tool/check. Defaults to "user" when absent, as before.
    _rid = resolve_identity(request, body_agent_key=body.agent_key)
    user_role = _rid.user_role or "user"
    _req_err = _identity_requirement_result(request, tenant_id, body.agent_key, "tool_output")
    if _req_err:
        return _req_err

    # The id a later call names in input_sources to inherit this output's
    # taint. Generated when the caller did not supply one and returned below.
    tool_call_id = body.tool_call_id or f"tc_{uuid.uuid4().hex[:12]}"
    context = {
        "tool_name": body.tool_name,
        "tool_output": body.tool_output,
        "agent_key": body.agent_key,
        "session_id": body.session_id,
        "tool_call_id": tool_call_id,
        "tenant_id": tenant_id,
        "user_role": user_role,
        "X-Tenant-ID": tenant_id,  # Alternative format for backward compatibility
        "X-User-Role": user_role,
    }
    r = await guard.check(body.tool_output, context)
    sanitized = (r.details or {}).get("sanitized_output", body.tool_output)

    # Cross-app flow: this result came back, so the session now holds its
    # app's data, plus whatever DLP detected in it (SSN, card, secret...).
    flow_tags = []
    if not (r.passed and r.action == "pass"):
        flow_tags = taint_tags_for(r.details or {}, str((r.details or {}).get("findings") or ""))
    await xflow.record_call(
        tenant_id, tool_name=body.tool_name, evidence="observed", path="tool_output",
        session_id=body.session_id, agent=body.agent_key,
        user=_rid.acting_for if _rid.delegation_verified else None,
        tags=flow_tags, tool_call_id=tool_call_id,
    )

    latency_ms = (time.perf_counter() - start) * 1000
    result = _format(r)

    # Log to audit_logger so tool output sanitization shows in tenant telemetry
    blocked_guardrails = [r.guardrail_name] if not r.passed and r.action == "block" else []
    await audit_logger.log({
        "agent_key": body.agent_key or "",
        "endpoint": "/v1/shield/tool/output",
        "input_text": f"tool_output:{body.tool_name}",
        "action_taken": r.action,
        "guardrails_triggered": blocked_guardrails,
        "latency_ms": round(latency_ms, 2),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": resolve_run_id(request, context),
            "tenant_id": tenant_id or "",
            "user_role": user_role or "",
            "stage": "output_sanitization",
            "blocked": not r.passed and r.action == "block",
            "block_reason": r.message if not r.passed else None,
            "session_id": body.session_id or "",
            "tool_calls": [{
                "tool_name": body.tool_name,
                "arguments": {},
                "rbac": {
                    "allowed": r.passed,
                    "action": r.action,
                    "message": r.message,
                },
            }],
            "tool_call_count": 1,
            "input_guardrails": [],
            "output_guardrails": [{"guardrail": r.guardrail_name, "passed": r.passed, "action": r.action, "message": r.message}],
            "usage": {},
        },
    })

    return {
        "allowed": r.passed,
        "action": r.action,
        "sanitized_output": sanitized,
        "guardrail_results": [result],
        "tool_call_id": tool_call_id,
    }


@router.post("/confirm")
async def confirm_tool(body: ToolConfirmRequest):
    guard = SensitiveActionConfirmationGuardrail()
    context = {
        "session_id": body.session_id,
        "confirmation_token": body.confirmation_token,
        "tool_name": body.tool_name,
        "agent_key": "",
    }
    r = await guard.check("", context)
    return {"allowed": r.passed, "action": r.action, "message": r.message, "details": r.details}


@router.get("/taint")
async def get_taint_info(session_id: str, request: Request):
    """Query the taint graph and active taints for one of the caller's sessions.

    The lineage of apps and tools across the session is
    GET /v1/tenant/me/flow-control/sessions/{session_id}.
    """
    from core.auth import stored_state_tenant
    from guardrails.agentic.taint.taint_store import get_session_taints, get_taint_graph

    tenant_id = stored_state_tenant(request)
    labels = await asyncio.to_thread(get_session_taints, session_id, tenant_id=tenant_id)
    graph = get_taint_graph(session_id, tenant_id=tenant_id)

    return {
        "session_id": session_id,
        "active_taints": labels,
        "taint_graph": graph,
        "tainted_tool_calls": len(labels),
    }
