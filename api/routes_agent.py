"""Agent checking routes — classification, scope, loops, budgets, delegation, monitoring."""

import asyncio

from fastapi import APIRouter, Request
from pydantic import BaseModel
from typing import Optional

from guardrails.agentic.scope.action_classification import ActionClassificationGuardrail
from guardrails.agentic.scope.scope_boundaries import ScopeBoundariesGuardrail
from guardrails.agentic.scope.loop_detection import LoopDetectionGuardrail
from guardrails.agentic.scope.budget_controls import (
    BudgetControlsGuardrail, agent_budget_prefix, session_budget_prefix,
)
from guardrails.agentic.scope.delegation_control import DelegationControlGuardrail
from guardrails.agentic.monitoring.chain_of_thought_monitoring import ChainOfThoughtMonitoringGuardrail
from guardrails.agentic.monitoring.context_window_guardrails import ContextWindowGuardrailsGuardrail
from guardrails.agentic.intent.intent_store import register_goal as _register_goal, get_goal as _get_goal
from guardrails.base import _request_configs
from storage.audit_log import audit_logger
from storage.decision_audit import log_decision
from core.auth import stored_state_tenant
from core.feature_flags import DECISION_AUDIT_ENABLED
from storage.agentic_control_plane import get_control_plane_config

router = APIRouter(prefix="/v1/shield/agent", tags=["agent"])

_GUARDS = [
    ("action_classification", ActionClassificationGuardrail),
    ("scope_boundaries", ScopeBoundariesGuardrail),
    ("loop_detection", LoopDetectionGuardrail),
    ("budget_controls", BudgetControlsGuardrail),
    ("delegation_control", DelegationControlGuardrail),
    ("chain_of_thought_monitoring", ChainOfThoughtMonitoringGuardrail),
    ("context_window_guardrails", ContextWindowGuardrailsGuardrail),
]


class AgentCheckRequest(BaseModel):
    agent_key: str
    session_id: Optional[str] = None
    action_type: Optional[str] = None
    tool_name: Optional[str] = None
    tool_params_hash: Optional[str] = None
    error: Optional[bool] = None
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    namespace: Optional[str] = None
    delegate_to: Optional[str] = None
    delegation_chain: Optional[list[str]] = None
    chain_of_thought: Optional[str] = None
    messages: Optional[list[dict]] = None
    total_tokens: Optional[int] = None
    max_context_tokens: Optional[int] = None
    system_prompt_hash: Optional[str] = None
    tokens_used: Optional[int] = None
    cost_usd: Optional[float] = None
    api_calls: Optional[int] = None
    guardrails: Optional[list[str]] = None
    goal: Optional[str] = None
    current_action_summary: Optional[str] = None


class BudgetRequest(BaseModel):
    agent_key: str
    session_id: Optional[str] = None


def _format(result):
    return {"guardrail": result.guardrail_name, "passed": result.passed,
            "action": result.action, "message": result.message,
            "details": result.details, "latency_ms": round(result.latency_ms, 2)}


def _should_run(name: str, body: AgentCheckRequest) -> bool:
    """Only run guardrails that have relevant context fields."""
    if name == "action_classification":
        return bool(body.action_type or body.tool_name)
    if name == "scope_boundaries":
        return bool(body.resource_type)
    if name == "loop_detection":
        return bool(body.session_id and body.tool_name)
    if name == "budget_controls":
        return bool(body.tokens_used or body.cost_usd or body.api_calls)
    if name == "delegation_control":
        return bool(body.delegate_to)
    if name == "chain_of_thought_monitoring":
        return bool(body.chain_of_thought)
    if name == "context_window_guardrails":
        return bool(body.messages or body.total_tokens)
    return True


@router.post("/check")
async def check_agent(body: AgentCheckRequest, request: Request):
    context = body.model_dump(exclude_none=True)
    tenant_id = (
        getattr(request.state, "tenant_id", None)
        if hasattr(request, "state")
        else None
    ) or request.headers.get("X-Tenant-ID") or request.headers.get("x-tenant-id")
    context["tenant_id"] = tenant_id
    if hasattr(request, "state"):
        context.setdefault("trust_level", getattr(request.state, "trust_level", None))
        context.setdefault("identity_method", getattr(request.state, "identity_method", None))

    cp_config = get_control_plane_config(tenant_id) if tenant_id else None
    request_configs = {}
    if cp_config:
        request_configs["delegation_control"] = {
            "enabled": True,
            "action": "block",
            "settings": cp_config.get("delegation_controls", {}),
        }
        workflow_budget_settings = {}
        workflow_default = (cp_config.get("workflow_policies", {}) or {}).get("default") or {}
        if workflow_default.get("max_estimated_tokens") is not None:
            workflow_budget_settings.setdefault("per_session", {})["max_tokens"] = workflow_default.get("max_estimated_tokens")
        if workflow_default.get("max_tool_calls") is not None:
            workflow_budget_settings.setdefault("per_session", {})["max_api_calls"] = workflow_default.get("max_tool_calls")
        if workflow_budget_settings:
            request_configs["budget_controls"] = {
                "enabled": True,
                "action": "block",
                "settings": workflow_budget_settings,
            }

    token = _request_configs.set(request_configs) if request_configs else None
    results = []
    try:
        for name, cls in _GUARDS:
            if body.guardrails and name not in body.guardrails:
                continue
            if not _should_run(name, body):
                continue
            guard = cls()
            if not guard.enabled:
                continue
            r = await guard.check("", context)
            results.append(_format(r))
            if not r.passed and r.action == "block":
                break
    finally:
        if token is not None:
            _request_configs.reset(token)

    allowed = all(r["passed"] or r["action"] not in ("block",) for r in results)
    action = "pass"
    for r in results:
        if not r["passed"]:
            action = r["action"]
            break

    # Log enforcement decisions for non-pass actions (enterprise feature)
    if DECISION_AUDIT_ENABLED and tenant_id and action != "pass":
        for r in results:
            if not r["passed"]:
                log_decision(
                    tenant_id=tenant_id,
                    action=r["action"],
                    guardrail=r["guardrail"],
                    agent_key=body.agent_key,
                    tool_name=body.tool_name or "",
                    session_id=body.session_id,
                    reason=r.get("message", ""),
                    source_ip=request.client.host if request.client else "",
                    metadata=r.get("details"),
                )

    # Log to telemetry audit
    triggered = [r["guardrail"] for r in results if not r["passed"]]
    latency_ms = sum(r.get("latency_ms", 0) for r in results)
    await audit_logger.log({
        "agent_key": body.agent_key or "",
        "endpoint": "/v1/shield/agent/check",
        "input_text": f"agent_check:{body.action_type or 'general'}",
        "action_taken": action,
        "guardrails_triggered": triggered,
        "latency_ms": round(latency_ms, 2),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "tenant_id": tenant_id or "",
            "user_role": "",
            "stage": "agent_check",
            "blocked": not allowed,
            "block_reason": "; ".join(r["message"] for r in results if not r["passed"]) or None,
            "session_id": body.session_id or "",
            "tool_calls": [{"tool_name": body.tool_name or "", "rbac": {"allowed": allowed, "message": action}}] if body.tool_name else [],
            "tool_call_count": 1 if body.tool_name else 0,
            "input_guardrails": [{"guardrail": r["guardrail"], "passed": r["passed"], "action": r["action"], "message": r.get("message", "")} for r in results],
            "output_guardrails": [],
            "usage": {},
        },
    })

    return {"allowed": allowed, "action": action, "guardrail_results": results}


class GoalRequest(BaseModel):
    session_id: str
    agent_key: str
    goal: str


@router.post("/goal")
async def register_agent_goal(body: GoalRequest, request: Request):
    """Explicitly register an agent's goal for a session.

    The goal is used by the goal_drift_detection guardrail to detect
    when the agent deviates from its assigned mission.
    """
    tenant_id = stored_state_tenant(request)
    record = await asyncio.to_thread(
        _register_goal,
        session_id=body.session_id,
        agent_key=body.agent_key,
        goal=body.goal,
        tenant_id=tenant_id,
    )
    return {"registered": True, "session_id": body.session_id, "goal": record}


@router.get("/goal")
async def get_agent_goal(session_id: str, request: Request):
    """Get the registered goal for a session."""
    tenant_id = stored_state_tenant(request)
    goal = await asyncio.to_thread(_get_goal, session_id, tenant_id=tenant_id)
    if not goal:
        return {"session_id": session_id, "goal": None}
    return {"session_id": session_id, "goal": goal}


@router.post("/budget")
async def get_budget(body: BudgetRequest, request: Request):
    """Return current budget usage for one of the caller's agents."""
    from storage.state_store import agentic_state
    tenant_id = stored_state_tenant(request)
    prefix = agent_budget_prefix(tenant_id, body.agent_key)
    keys = agentic_state.keys(prefix)
    usage = {}
    for key in keys:
        short_key = key.replace(prefix, "")
        usage[short_key] = agentic_state.get(key)

    if body.session_id:
        sess_prefix = session_budget_prefix(tenant_id, body.session_id)
        for key in agentic_state.keys(sess_prefix):
            short_key = f"session_{key.replace(sess_prefix, '')}"
            usage[short_key] = agentic_state.get(key)

    return {"agent_key": body.agent_key, "usage": usage}
