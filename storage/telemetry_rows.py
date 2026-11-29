"""Build ClickHouse telemetry rows from what each writer already has.
docs/specs/clickhouse-telemetry.md (section 3, envelope and security columns).

Pure functions, no I/O. They run on the sink's writer thread (passed to
clickhouse_sink.enqueue as a deferred builder), never on the request thread.
A value Shield does not know is left empty, never guessed.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any, Optional

from storage import telemetry_context as tctx

# guardrail -> (category, severity, deterministic). Shield has no severity of
# its own; this is the fixed default table the spec calls for. A row's own
# metadata severity (runtime events carry one) wins.
_GUARDRAILS: dict[str, tuple[str, str, bool]] = {
    "pii_detection": ("pii", "high", False),
    "pii_leakage": ("pii", "high", False),
    "sensitive_identifiers": ("pii", "high", True),
    "regex_pattern": ("pii", "high", True),
    "keyword_blocklist": ("confidential_data", "high", True),
    "adversarial": ("prompt_injection", "high", False),
    "prompt_injection": ("prompt_injection", "high", False),
    "jailbreak": ("prompt_injection", "high", False),
    "system_prompt_leak": ("prompt_injection", "high", False),
    "payload_risk": ("prompt_injection", "high", False),
    "custom_policy": ("custom_policy", "medium", False),
    "custom_policy_input": ("custom_policy", "medium", False),
    "custom_policy_output": ("custom_policy", "medium", False),
    "toxicity": ("toxicity", "medium", False),
    "bias_detection": ("toxicity", "low", False),
    "sentiment": ("toxicity", "low", False),
    "tone_enforcement": ("brand", "low", False),
    "competitor_mention": ("brand", "low", False),
    "topic_enforcement": ("off_topic", "low", False),
    "topic_restriction": ("off_topic", "low", False),
    "language_detection": ("off_topic", "low", True),
    "length_limit": ("abuse", "low", True),
    "rate_limiter": ("abuse", "medium", True),
    "factual_grounding": ("hallucination", "low", False),
    "hallucinated_links": ("hallucination", "medium", False),
    "role_based_policy": ("unauthorized_access", "high", True),
    "role_redaction": ("unauthorized_access", "medium", True),
    "rbac_guard": ("unauthorized_access", "high", True),
    "data_access_guard": ("unauthorized_access", "high", True),
    "scope": ("unauthorized_access", "high", True),
    "token_binding": ("identity", "critical", True),
    "agent_identity": ("identity", "critical", True),
    "identity_required": ("identity", "critical", True),
    "runtime_attestation": ("identity", "critical", True),
    "tool_killswitch": ("containment", "critical", True),
    "runtime_boundary": ("runtime_boundary", "high", True),
    "cross_app_flow": ("data_exfiltration", "critical", True),
    "embodied_guard": ("physical_safety", "critical", True),
    "mcp_guard": ("tool_misuse", "high", True),
    "tool": ("tool_misuse", "high", True),
    "action_guard": ("tool_misuse", "high", True),
    "taint": ("data_exfiltration", "high", True),
    "memory": ("memory_poisoning", "high", False),
    "intent": ("goal_hijack", "high", False),
}

_DECISION = {"block": "deny", "deny": "deny", "denied": "deny", "pass": "allow", "allow": "allow",
             "allowed": "allow", "warn": "warn", "redact": "redact", "mask": "redact",
             "withhold": "deny", "log": "audit", "audit": "audit", "monitor": "audit"}

_SOURCES = {"mcp_gateway": "mcp_gateway", "cap_mint": "agent_auth", "runtime_event": "runtime",
            "embodied": "embodied"}
_HOOK_SOURCES = {"claude_code": "coding_agent_hook", "codex": "coding_agent_hook",
                 "osquery": "os_events", "sysmon": "os_events", "openshell": "runtime"}
_MONITOR_MODES = {"monitor", "shadow", "audit", "observe", "log"}


def _d(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _first(*vals: Any) -> str:
    for v in vals:
        if isinstance(v, str) and v:
            return v
    return ""


def session_trace_id(tenant_id: str, session_id: str) -> str:
    """Trace id for a coding-agent session: every hook call of one Claude Code
    session is one trace. The tenant is part of it so sessions never merge."""
    if not session_id:
        return ""
    return hashlib.sha256(f"{tenant_id}\x00{session_id}".encode()).hexdigest()[:32]


def run_trace_id(run_id: str) -> str:
    """Same derivation as core/telemetry.py _trace_id_from_run (tested equal)."""
    return hashlib.sha256(run_id.encode()).hexdigest()[:32] if run_id else ""


def run_root_span_id(run_id: str) -> str:
    """Same derivation as core/telemetry.py _root_span_id (tested equal)."""
    return hashlib.sha256(("root:" + run_id).encode()).hexdigest()[:16] if run_id else ""


def _trace(ctx: dict, run_id: str = "") -> dict:
    """trace_id / span_id / parent_span_id from the request context."""
    tp_trace, tp_parent = ctx.get("traceparent") or ("", "")
    rid = run_id or tctx.run_id(ctx)
    parent = tp_parent if tp_trace else run_root_span_id(rid)
    return {"trace_id": tp_trace or run_trace_id(rid), "span_id": ctx.get("span_id") or "",
            "parent_span_id": parent, "_run_id": rid}


def _envelope_from_ctx(ctx: dict) -> dict:
    return {"environment": ctx.get("environment") or "", "user_id": ctx.get("user_id") or "",
            "device_id": ctx.get("device_id") or "",
            "agent_instance_id": ctx.get("agent_instance_id") or ""}


def _enforcement(action: str, meta: dict, detail: dict) -> str:
    if meta.get("monitor") is True or detail.get("monitor") is True or meta.get("would_block"):
        return "monitor"
    for k in ("mode", "control_plane_mode", "enforcement_mode"):
        v = meta.get(k)
        if isinstance(v, str) and v.lower() in _MONITOR_MODES:
            return "monitor"
    return "enforced"


def _outcome(decision: str, enforcement: str) -> str:
    if enforcement == "monitor" and decision in ("deny", "redact", "warn"):
        return "flagged"
    return {"deny": "prevented", "redact": "modified", "warn": "flagged", "audit": "flagged",
            "allow": "allowed"}.get(decision, "")


def _action_attempted(tool_name: str, guardrail: str, meta: dict, detail: dict) -> tuple[str, str]:
    """(action_attempted, resource_type)."""
    hook = _first(detail.get("hook"), meta.get("hook"))
    if hook == "UserPromptSubmit":
        return "prompt", "prompt"
    if hook == "PostToolUse":
        return "tool_result", "tool"
    if tool_name.startswith("runtime:"):
        kind = tool_name.split(":", 1)[1]
        return ({"file": ("file_access", "file"), "network": ("network_egress", "url"),
                 "process": ("process_exec", "process"), "dlp": ("data_transfer", "data")}
                .get(kind, (kind[:40], kind[:40])))
    if guardrail == "cross_app_flow":
        return "external_data_transfer", "data"
    if tool_name == "cap/mint":
        return "capability_mint", "tool"
    if tool_name:
        return "tool_call", "tool"
    return "", ""


def decision_row(entry: dict, ctx: Optional[dict] = None) -> dict:
    """shield.decisions row from a log_decision entry (storage/decision_audit.py)."""
    ctx = ctx or {}
    meta = _d(entry.get("metadata"))
    detail = _d(meta.get("detail"))
    guardrail = _first(entry.get("guardrail"))
    tool_name = _first(entry.get("tool_name"))
    action = _first(entry.get("action"))
    tenant_id = _first(entry.get("tenant_id"))
    session_id = _first(entry.get("session_id"))
    cat, sev, deterministic = _GUARDRAILS.get(guardrail, ("", "", False))
    decision = _DECISION.get(action.lower(), "")
    enforcement = _enforcement(action, meta, detail)
    attempted, resource = _action_attempted(tool_name, guardrail, meta, detail)
    path = _first(meta.get("path"))
    hook_source = _HOOK_SOURCES.get(_first(meta.get("source")), "")
    source = hook_source or _SOURCES.get(path, "") or ("a2a" if "a2a" in _first(meta.get("endpoint")) else "")
    source = source or _first(ctx.get("source")) or "guardrail_api"

    if path == "runtime_event":
        tr = {"trace_id": session_trace_id(tenant_id, session_id), "span_id": "",
              "parent_span_id": "", "_run_id": ""}
    else:
        tr = _trace(ctx)
    env = _envelope_from_ctx(ctx)
    confidence = meta.get("confidence", meta.get("score"))
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        confidence = 1.0 if deterministic else 0.0
    try:
        policy_version = int(meta.get("policy_version") or 0)
    except (TypeError, ValueError):
        policy_version = 0

    return {
        "event_type": "security.policy_decision", "ts": entry.get("timestamp"),
        "source": source, "tenant_id": tenant_id,
        "team": _first(meta.get("team"), meta.get("policy_scope")),
        "environment": env["environment"],
        "agent_id": _first(entry.get("agent_key")),
        "agent_instance_id": _first(meta.get("agent_instance_id"), meta.get("instance"),
                                    env["agent_instance_id"]),
        "agent_version": _first(meta.get("agent_version"), meta.get("build_hash"))[:64],
        "session_id": session_id,
        "trace_id": tr["trace_id"], "span_id": tr["span_id"], "parent_span_id": tr["parent_span_id"],
        "user_id": _first(detail.get("user"), meta.get("user_id"), meta.get("user"), env["user_id"]),
        "device_id": _first(detail.get("device_id"), meta.get("device_id"), env["device_id"]),
        "policy_id": _first(meta.get("policy_id"), meta.get("policy_name"), meta.get("profile"), guardrail),
        "policy_version": policy_version,
        "rule_id": _first(meta.get("rule_id"), detail.get("rule"), detail.get("rule_id")),
        "category": _first(meta.get("category"), cat),
        "severity": _first(meta.get("severity"), sev),
        "confidence": float(confidence),
        "decision": decision, "enforcement_status": enforcement,
        "action_attempted": attempted, "action_outcome": _outcome(decision, enforcement),
        "resource_type": resource,
        "data_classification": _first(meta.get("classification"), meta.get("data_classification")),
        "evidence_ref": "",
        "action": action, "guardrail": guardrail, "tool_name": tool_name,
        "user_role": _first(entry.get("user_role")), "reason": _first(entry.get("reason")),
        "source_ip": _first(entry.get("source_ip")), "metadata": meta,
    }


def _input_fields(text: str) -> dict:
    text = text if isinstance(text, str) else ""
    key = os.environ.get("SHIELD_CLICKHOUSE_INPUT_HMAC_KEY") or ""
    store = (os.environ.get("SHIELD_CLICKHOUSE_STORE_INPUT_TEXT") or "").strip().lower() in (
        "1", "true", "yes", "on")
    return {"input_chars": len(text),
            "input_hmac": hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()
            if key and text else "",
            "input_text": text[:500] if store else ""}


def audit_row(entry: dict, tenant_id: str, ctx: Optional[dict] = None,
              ts: Optional[float] = None) -> dict:
    """shield.request_audit row from an AuditLogger entry (storage/audit_log.py),
    before Redis truncates the input, so input_chars and input_hmac see all of it."""
    ctx = ctx or {}
    meta = _d(entry.get("metadata"))
    run_id = _first(meta.get("run_id"), tctx.run_id(ctx))
    tr = _trace(ctx, run_id)
    env = _envelope_from_ctx(ctx)
    action = _first(entry.get("action_taken")) or "pass"
    kind = _first(meta.get("kind"))
    row = {
        "event_type": "guardrail.request", "ts": ts if ts is not None else entry.get("ts"),
        "source": "chat_proxy" if kind == "agent_chat_telemetry" else
        (_first(ctx.get("source")) or "guardrail_api"),
        "tenant_id": tenant_id or "",
        "team": _first(meta.get("policy_scope"), meta.get("team")),
        "environment": env["environment"], "agent_id": _first(entry.get("agent_key")),
        "agent_instance_id": _first(meta.get("agent_instance_id"), env["agent_instance_id"]),
        "session_id": _first(meta.get("session_id")),
        "trace_id": tr["trace_id"], "span_id": tr["span_id"], "parent_span_id": tr["parent_span_id"],
        "user_id": _first(meta.get("user_id"), meta.get("user"), env["user_id"]),
        "device_id": _first(meta.get("device_id"), env["device_id"]),
        "endpoint": _first(entry.get("endpoint")), "kind": kind, "action_taken": action,
        "enforcement_status": _enforcement(action, meta, {}),
        "guardrails_triggered": entry.get("guardrails_triggered") or [],
        "latency_ms": entry.get("latency_ms") or 0.0, "run_id": run_id,
        "user_role": _first(meta.get("user_role")), "metadata": meta,
    }
    row.update(_input_fields(entry.get("input_text", "")))
    return row


def runtime_event_row(tenant_id: str, ev: dict) -> dict:
    """shield.runtime_events row from a normalized event (core/runtime_policy/events.py)."""
    detail = _d(ev.get("detail"))
    decision = _first(ev.get("decision"))
    monitor = detail.get("monitor") is True
    return {
        "event_type": f"runtime.{_first(ev.get('kind')) or 'event'}"[:64], "ts": ev.get("at"),
        "source": _HOOK_SOURCES.get(_first(ev.get("source")), "runtime"),
        "tenant_id": tenant_id or "", "team": _first(detail.get("team")),
        "agent_id": _first(ev.get("agent_id")), "agent_instance_id": _first(ev.get("agent_instance_id")),
        "session_id": _first(ev.get("session_id")),
        "trace_id": session_trace_id(tenant_id or "", _first(ev.get("session_id"))),
        "user_id": _first(detail.get("user")), "device_id": _first(detail.get("device_id")),
        "kind": _first(ev.get("kind")), "decision": decision,
        "enforcement_status": "monitor" if monitor else "enforced",
        "fleet": _first(detail.get("fleet")), "detail": detail,
    }
