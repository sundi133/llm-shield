"""Lightweight admin-only app — tenant CRUD UI without guardrails/GPU.

This serves the admin portal (/admin), tenant portal (/tenant), and the
tenant management APIs (/v1/admin/*, /v1/tenant/*). It connects to the
same Redis backend as the production Shield, so any tenant CRUD done
here takes effect immediately for the guardrail workers.

Designed to run locally or on cheap compute (no GPU, no models, no llama.cpp).

Run locally:
    pip install -r requirements-admin.txt
    export UPSTASH_REDIS_REST_URL=https://...
    export UPSTASH_REDIS_REST_TOKEN=...
    export SHIELD_ADMIN_KEY=your-admin-key
    python3 admin_app.py

Or with Docker:
    docker build -f Dockerfile.admin -t shield-admin .
    docker run -p 8080:8080 \\
        -e UPSTASH_REDIS_REST_URL=... \\
        -e UPSTASH_REDIS_REST_TOKEN=... \\
        -e SHIELD_ADMIN_KEY=... \\
        shield-admin
"""

import asyncio
import fnmatch
import json
import os
from datetime import datetime

# Strong refs to fire-and-forget background tasks so the event loop doesn't GC
# them before they finish (per asyncio.create_task docs).
_BG_TASKS: set = set()

import httpx
import uvicorn
from fastapi import FastAPI, Request

# Set HTTPX_SSL_VERIFY=0 to disable SSL verification for internal OC/K8s calls
_HTTPX_VERIFY = os.environ.get("HTTPX_SSL_VERIFY", "1") not in ("0", "false", "no")
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from api.routes_tenant import router as tenant_router, global_router as tenant_audit_router
from api.routes_admin_credentials import router as admin_credentials_router
from api.routes_admin_principals import router as admin_principals_router
from api.routes_admin_delegations import router as admin_delegations_router
from api.routes_admin_policies import router as admin_policies_router
from api.routes_tenant_self import router as tenant_self_router
from api.routes_policy_scopes import (
    tenant_router as policy_scopes_router, admin_router as admin_policy_scopes_router)
from api.routes_agents_registry import router as agents_registry_router
try:
    from api.routes_governance import router as governance_router
except Exception as _gov_import_err:  # optional module — never crash-loop the portal
    governance_router = None
    import logging as _logging
    _logging.getLogger("admin_app").warning(
        "governance routes unavailable: %s", _gov_import_err)
try:
    from api.routes_edge import router as edge_router
except Exception as _edge_import_err:  # optional module — never crash-loop the portal
    edge_router = None
    import logging as _logging
    _logging.getLogger("admin_app").warning(
        "edge routes unavailable: %s", _edge_import_err)
from api.routes_data_policies import router as data_policies_router
from api.routes_agentic_control_plane import router as agentic_control_plane_router
from api.routes_identity_config import router as identity_config_router
from api.routes_agent_policy_draft import router as agent_policy_draft_router
from api.routes_runtime_profile_draft import router as runtime_profile_draft_router, \
    settings_router as policy_learning_settings_router
from api.routes_discovery import router as discovery_router
from api.routes_discovery_sources import router as discovery_sources_router
from api.routes_unknown_ai import router as unknown_ai_router
from api.routes_llm_gateway_admin import router as llm_gateway_admin_router
from api.routes_flow_control import router as flow_control_router
from api.routes_runtime_policy import router as runtime_profiles_router, edge_router as runtime_bundle_router
from api.routes_embodied import router as embodied_profiles_router, edge_router as embodied_bundle_router
from api.routes_device_dlp import router as device_dlp_router
from api.routes_ai_reply_settings import router as ai_reply_settings_router
from api.routes_conversation_memory_settings import router as conversation_memory_settings_router
from api.routes_copy_controls import router as copy_controls_router
from api.routes_copy_controls import download_router as download_controls_router
from api.routes_dlp_rules import router as dlp_rules_router
from api.routes_policy_history import router as policy_history_router
from api.routes_exception_review import tenant_router as exceptions_tenant_router
from api.routes_hooks_portal import router as hooks_portal_router
from api.routes_devices import tenant_router as devices_router
from api.routes_directory import router as directory_router
from api.routes_agent_cert_identity import router as agent_cert_identity_router
from api.routes_tool_catalog import router as tool_catalog_router
from api.routes_guardrail_metrics import router as guardrail_metrics_router
from api.routes_siem import router as siem_router
from api.routes_vault import router as vault_router
from api.routes_evidence import router as evidence_router
from api.routes_board_report import router as board_report_router
from api.routes_shadow_report import router as shadow_report_router
from api.routes_telemetry_analytics import router as telemetry_analytics_router
from api.routes_aibom import router as aibom_router
from api.routes_mcp_admin import router as mcp_admin_router

# Runtime tool-check routes (RBAC + data policy enforcement)
_tool_router = None
try:
    from api.routes_tool import router as _tool_router
except ImportError:
    pass
from core.auth import AuthMiddleware
from core.middleware import ShieldMiddleware
from core.dlp import floor as _floor
from storage.audit_log import audit_logger

# Enterprise feature routers (graceful import — admin image may lack some deps)
_killswitch_router = None
_decisions_router = None
_webhooks_router = None
_agent_identity_router = None
_agent_auth_router = None
_agent_auth_tenant_router = None
_AgentIdentityMiddleware = None

try:
    from api.routes_killswitch import router as _killswitch_router
except Exception:
    pass
try:
    from api.routes_decisions import router as _decisions_router
except Exception:
    pass
try:
    from api.routes_webhooks import router as _webhooks_router
except Exception:
    pass
try:
    from api.routes_agent_identity import router as _agent_identity_router
except Exception:
    pass
try:
    from api.routes_agent_auth import (
        router as _agent_auth_router,
        tenant_router as _agent_auth_tenant_router,
    )
    from core.agent_identity_middleware import AgentIdentityMiddleware as _AgentIdentityMiddleware
except Exception as _e:
    # cryptography missing or new modules not present — agent-auth tab will
    # show "Failed to load" in the portal but the rest of admin still works.
    pass

# OAuth 2.1 / OIDC / A2A routes (graceful — admin still boots without them)
_oauth_router = None
_oauth_registration_router = None
_oidc_admin_router = None
_portal_auth_router = None
_admin_auth_router = None
_mcp_signin_router = None
_mcp_connect_router = None
_principals_router = None
_agent_platforms_router = None
_service_accounts_router = None
_a2a_router = None

try:
    from api.routes_oauth import router as _oauth_router
    from api.routes_oauth_registration import router as _oauth_registration_router
except Exception:
    pass
try:
    from api.routes_oidc_admin import router as _oidc_admin_router
except Exception:
    pass
try:
    from api.routes_portal_auth import router as _portal_auth_router
except Exception:
    pass
# Self-serve sign-up (docs/specs/self-serve-signup.md). A hard import: a broken
# sign-up module should fail the admin image's start, not quietly 404.
from api.routes_signup import router as _signup_router
from api.routes_email_link import router as _email_link_router
from api.routes_signup_admin import router as _signup_admin_router
from api.routes_telemetry_admin import router as _telemetry_admin_router
# Webhook inbox (docs/specs/webhook-inbox.md): the same hard import, for the
# same reason; a partner's deliveries would otherwise 404 with no clue why.
from api.routes_inbound_webhooks import router as _inbound_webhooks_router
# Password sign-in (docs/specs/password-sign-in.md): hard, like sign-up.
from api.routes_password_auth import router as _password_auth_router
from api.routes_people import router as _people_router
# AI agent detection (docs/specs/agent-impersonation-defense.md rev 8): hard,
# like the inbox. The collector is a separate process and is not mounted here.
from api.routes_agent_detection import router as _agent_detection_router
from api.routes_kya import router as _kya_router
try:
    from api.routes_admin_auth import router as _admin_auth_router
except Exception:
    pass
try:
    from api.routes_mcp_signin import router as _mcp_signin_router
except Exception as _e:      # noqa: BLE001 - say why sign-in is missing
    import logging as _logging
    _logging.getLogger("votal.admin").warning("MCP sign-in routes not mounted: %s", _e)
try:
    from api.routes_mcp_connect import router as _mcp_connect_router
except Exception as _e:      # noqa: BLE001 - say why the connect page is missing
    import logging as _logging
    _logging.getLogger("votal.admin").warning("MCP connect page not mounted: %s", _e)
try:
    from api.routes_principals import router as _principals_router
    from api.routes_principals import sa_router as _service_accounts_router
except Exception as _e:      # noqa: BLE001
    import logging as _logging
    _logging.getLogger("votal.admin").warning("principals routes not mounted: %s", _e)
try:
    from api.routes_wips import router as _agent_platforms_router
except Exception as _e:      # noqa: BLE001
    import logging as _logging
    _logging.getLogger("votal.admin").warning("agent platform routes not mounted: %s", _e)
try:
    from api.routes_a2a import router as _a2a_router
except Exception:
    pass

# Graceful imports for routers that may have heavier dependencies
_audit_router = None
_policy_router = None
_config_router = None

try:
    from api.routes_audit import router as _audit_router
except Exception:
    pass

try:
    from api.routes_policy import router as _policy_router
except Exception:
    pass

try:
    from api.routes_config import router as _config_router
except Exception:
    pass



# ── Product landing page (docs/specs/product-landing-signin.md) ──────
# Off by default so on-premises and partner installs keep / -> /tenant.
# Read per request: turning it off restores the redirect at once.
_LANDING_WARNED: set = set()


def _landing_page_on() -> bool:
    return (os.environ.get("SHIELD_LANDING_PAGE", "off") or "off").strip().lower() in ("on", "1", "true", "yes")


def _landing_url(env: str, *, allow_mailto: bool) -> str:
    raw = (os.environ.get(env) or "").strip()
    if not raw:
        return ""
    import re as _re
    ok = _re.fullmatch(r"https://[^\s\"'<>]+", raw, _re.I) or \
        (allow_mailto and _re.fullmatch(r"mailto:[^\s\"'<>]+", raw, _re.I))
    if ok:
        return raw
    if env not in _LANDING_WARNED:
        _LANDING_WARNED.add(env)
        import logging as _logging
        _logging.getLogger("admin_app").warning("%s ignored: only https:// %sURLs are allowed",
                                            env, "or mailto: " if allow_mailto else "")
    return ""


def _load_agent_registry(tenant_id: str | None) -> dict:
    """Load the agent registry from Redis for this tenant."""
    if not tenant_id:
        return {}
    try:
        from storage.tenant_store import _get_redis
        r = _get_redis()
        if r:
            raw = r.get(f"agents:{tenant_id}")
            if raw:
                return json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        pass
    return {}


def _load_tool_policies(tenant_id: str | None) -> dict:
    """Load per-tool data policies from Redis (policies:{tenant_id})."""
    if not tenant_id:
        return {}
    try:
        from storage.tenant_store import _get_redis
        r = _get_redis()
        if r:
            raw = r.get(f"policies:{tenant_id}")
            if raw:
                data = json.loads(raw) if isinstance(raw, str) else raw
                if isinstance(data, dict):
                    return data
    except Exception:
        pass
    return {}


def _summarize_guardrail_payload(payload: dict | None) -> list[dict]:
    """Normalize guardrail payloads for telemetry display."""
    if not payload:
        return []
    if isinstance(payload.get("results"), list):
        return [
            {
                "guardrail": item.get("guardrail_name") or item.get("guardrail"),
                "passed": item.get("passed"),
                "action": item.get("action"),
                "message": item.get("message"),
            }
            for item in payload.get("results", []) or []
        ]
    return [{
        "guardrail": payload.get("guardrail") or payload.get("stage") or "guardrail",
        "passed": payload.get("action") != "block",
        "action": payload.get("action") or ("pass" if payload.get("allowed", True) else "block"),
        "message": payload.get("message") or payload.get("reason") or "",
    }]


async def _log_agent_chat_telemetry(
    tenant_id: str | None,
    agent_key: str,
    user_role: str | None,
    user_message: str,
    action_taken: str,
    latency_ms: float,
    stage: str,
    tool_results: list[dict] | None = None,
    input_guardrails: dict | None = None,
    output_guardrails: dict | None = None,
    usage: dict | None = None,
    blocked: bool = False,
    block_reason: str | None = None,
):
    metadata = {
        "kind": "agent_chat_telemetry",
        "tenant_id": tenant_id or "",
        "user_role": user_role,
        "stage": stage,
        "blocked": blocked,
        "block_reason": block_reason,
        "tool_calls": tool_results or [],
        "tool_call_count": len(tool_results or []),
        "input_guardrails": _summarize_guardrail_payload(input_guardrails),
        "output_guardrails": _summarize_guardrail_payload(output_guardrails),
        "usage": usage or {},
    }

    triggered = []
    for bucket in (metadata["input_guardrails"], metadata["output_guardrails"]):
        for item in bucket:
            if item.get("passed") is False and item.get("guardrail"):
                triggered.append(item["guardrail"])

    await audit_logger.log({
        "agent_key": agent_key,
        "endpoint": "/v1/shield/chat/agent",
        "input_text": user_message,
        "action_taken": action_taken,
        "guardrails_triggered": triggered,
        "latency_ms": round(latency_ms, 2),
        "metadata": metadata,
    })


def _get_data_policy(tool_policies: dict, tool_name: str, user_role: str | None,
                     data_policies: dict | None = None) -> dict:
    """Get the input/output data policy for a specific tool+role,
    including free-form LLM-validated rules from data_policies."""
    tp = tool_policies.get(tool_name) or {}
    role_restrictions = tp.get("role_restrictions") or {}

    result = {"input": None, "output": None,
              "sanitization": tp.get("data_sanitization"),
              "action": "allow",
              "redaction_level": None,
              "data_scope": [],
              "input_rules": [], "output_rules": []}

    if user_role and user_role in role_restrictions:
        rp = role_restrictions[user_role]
        if isinstance(rp, str):
            result["input"] = rp
            result["output"] = rp
        else:
            result["input"] = rp.get("input")
            result["output"] = rp.get("output")

    if data_policies:
        dp = data_policies.get(tool_name) or {}
        for rp in dp.get("role_policies", []):
            if rp.get("role") == user_role:
                result["action"] = rp.get("action", "allow")
                result["redaction_level"] = rp.get("redaction_level")
                result["data_scope"] = rp.get("data_scope", [])
                result["input_rules"] = rp.get("input_rules", [])
                result["output_rules"] = rp.get("output_rules", [])
                break

    return result


def _load_data_policies(tenant_id: str | None) -> dict:
    """Load advanced data policies from Redis (data_policies:{tenant_id})."""
    if not tenant_id:
        return {}
    try:
        from storage.tenant_store import _get_redis
        r = _get_redis()
        if r:
            raw = r.get(f"data_policies:{tenant_id}")
            if raw:
                data = json.loads(raw) if isinstance(raw, str) else raw
                if isinstance(data, dict):
                    return data
    except Exception:
        pass
    return {}


# Sanitization helpers — apply regex-based `sanitization_rules` stored in the
# tool's data policy. Used by the agent-chat flow on both tool arguments
# (context="input") and simulated tool outputs (context="output").
#
# Effective action per rule-match is resolved in this order:
#   1. severity == "critical"            → block   (never mutate)
#   2. rule["action"] in {"detect","redact","block"} → use it
#   3. default_action for the context   → "detect" on input / "redact" on output
#
# Mutation (regex substitution) happens ONLY for action="redact". "detect"
# records the violation and leaves the payload untouched so the tool still
# functions; "block" records the violation and signals the caller to refuse.

_VALID_ACTIONS = _floor.VALID_ACTIONS


def _resolve_action(rule: dict, default_action: str) -> str:
    return _floor.resolve_action(rule, default_action)


def _apply_sanitization(text: str, rules: list[dict],
                        default_action: str = "redact",
                        policy: dict | None = None) -> tuple[str, list[dict]]:
    """Run the deterministic floor over `text`: the enabled regex rules plus,
    when `policy` is given, its allowlist, thresholds and exact_match lists.

    `default_action` controls what a rule without an explicit `action` does.
    Typical usage:
      - tool-input  context → default_action="detect" (tool gets raw args)
      - tool-output context → default_action="redact" (LLM/user see sanitized)

    Returns (maybe_sanitized_text, violations). The engine is
    core.dlp.floor, shared with classify-output and the tool-result
    sanitizer, so a rule fires identically whichever door a request comes
    through. Invalid regexes are skipped; a pattern that exceeds its time
    budget is skipped for that payload and logged.
    """
    if not text or not rules:
        return text, []
    sanitized, violations, _ = _floor.sanitize(text, rules, default_action, policy)
    return sanitized, violations


def _sanitize_json(payload, rules: list[dict], default_action: str = "redact",
                   policy: dict | None = None):
    """Sanitize a JSON-serializable `payload` by serializing → running rules →
    re-parsing. If re-parse fails (e.g. replacement contains a quote),
    returns the sanitized string. Returns (payload_or_sanitized, violations).

    If no rule had action="redact", the payload is returned unchanged even
    when violations exist (detect / block modes do not mutate).
    """
    if payload is None or not rules:
        return payload, []
    try:
        serialized = json.dumps(payload, default=str)
    except Exception:
        return payload, []
    sanitized, violations = _apply_sanitization(serialized, rules, default_action, policy)
    if not violations:
        return payload, []
    if sanitized == serialized:
        return payload, violations
    try:
        return json.loads(sanitized), violations
    except Exception:
        return sanitized, violations


def _get_registered_tool_names(registry: dict, tool_policies: dict,
                               tenant_config: dict | None) -> set[str]:
    """Collect all known/registered tool names across registry, policies, and tenant config."""
    names: set[str] = set()
    for agent_data in registry.values():
        for t in agent_data.get("tools") or []:
            if t != "*":
                names.add(t)
        for role_tools in (agent_data.get("role_permissions") or {}).values():
            for t in role_tools:
                if t != "*":
                    names.add(t)
    for tool_name in tool_policies:
        if tool_name not in ("updated_at",):
            names.add(tool_name)
    if tenant_config:
        ta = (tenant_config.get("input_guardrails") or {}).get("tool_allowlist") or {}
        for agent_tools in ((ta.get("settings") or {}).get("per_agent") or {}).values():
            for t in agent_tools:
                if t != "*":
                    names.add(t)
    return names


def _track_unregistered(tenant_id: str, agent_key: str | None,
                        tool_names: list[str],
                        registry: dict, registered_tools: set[str]) -> dict:
    """Detect unregistered agents/tools and persist them in Redis.

    Returns {"agents": [...], "tools": [...]} of newly detected unregistered items.
    Non-blocking — failures are silently ignored.
    """
    result = {"agents": [], "tools": []}
    if not tenant_id:
        return result

    unreg_agents = []
    unreg_tools = []

    if agent_key and agent_key not in registry:
        unreg_agents.append(agent_key)

    for tn in tool_names:
        if tn not in registered_tools:
            unreg_tools.append(tn)

    if not unreg_agents and not unreg_tools:
        return result

    import time as _time
    now = int(_time.time())

    try:
        from storage.tenant_store import _get_redis
        r = _get_redis()
        if not r:
            return result

        key = f"unregistered:{tenant_id}"
        raw = r.get(key)
        store = json.loads(raw) if raw and isinstance(raw, str) else (raw or {})
        if not isinstance(store, dict):
            store = {}

        agents_map = store.get("agents", {})
        tools_map = store.get("tools", {})

        for a in unreg_agents:
            if a not in agents_map:
                agents_map[a] = {"first_seen": now, "last_seen": now, "call_count": 1}
            else:
                agents_map[a]["last_seen"] = now
                agents_map[a]["call_count"] = agents_map[a].get("call_count", 0) + 1

        for t in unreg_tools:
            if t not in tools_map:
                tools_map[t] = {"first_seen": now, "last_seen": now, "call_count": 1,
                                "seen_from_agent": agent_key or "unknown"}
            else:
                tools_map[t]["last_seen"] = now
                tools_map[t]["call_count"] = tools_map[t].get("call_count", 0) + 1

        store["agents"] = agents_map
        store["tools"] = tools_map
        r.set(key, json.dumps(store))

        result["agents"] = unreg_agents
        result["tools"] = unreg_tools
    except Exception:
        pass
    return result


async def _validate_data_rules(
    client, shield_url: str, content: str, rules: list[str],
    tool_name: str, stage: str, api_key: str, auth_token: str = "",
    user_role: str = "",
) -> dict | None:
    """Validate content against data policy rules using /v1/data-policies/validate.

    Calls the Shield server's dedicated data policy validation endpoint which
    checks regex sanitization rules, role-level access, AND free-form
    input/output rules via the Shield's built-in LLM.
    Returns {"passed": bool, "reason": str, ...} or None on failure.
    """
    if not rules or not content or not shield_url:
        return None

    url = f"{shield_url.rstrip('/')}/v1/data-policies/validate"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    body = {
        "data": content,
        "tool_name": tool_name,
        "user_role": user_role,
        "stage": stage,
    }

    print(f"[data-policy] POST {url} for {tool_name}/{stage} content_length={len(content)} content={content[:300]}", flush=True)
    print(f"[data-policy] request_body={json.dumps(body)[:500]}", flush=True)
    try:
        resp = await client.post(url, json=body, headers=headers)
        print(f"[data-policy] Response status={resp.status_code}", flush=True)
        if resp.status_code != 200:
            print(f"[data-policy] Error: {resp.text[:500]}", flush=True)
            return None

        data = resp.json()
        print(f"[data-policy] Response: {json.dumps(data)[:500]}", flush=True)

        result = data.get("validation_result", {})
        compliant = result.get("compliant", True)
        violations = result.get("violations", [])

        if not compliant and violations:
            reasons = [v.get("pattern", "") for v in violations if v.get("pattern")]
            reason = "; ".join(reasons) if reasons else "Data policy violation"
            return {
                "passed": False,
                "violated_rule": rules[0] if rules else None,
                "reason": reason,
                "explanation": reason,
                "stage": stage,
                "tool": tool_name,
                "violations": violations,
            }

        return {"passed": True, "stage": stage, "tool": tool_name}
    except Exception as e:
        print(f"[data-policy] Exception: {e}", flush=True)
        return None


def _make_tools_schemaless(tools: list[dict]) -> list[dict]:
    """Strip fixed schemas — keep only name + description."""
    out = []
    for tool in tools:
        func = tool.get("function", {})
        out.append({
            "type": "function",
            "function": {
                "name": func.get("name", ""),
                "description": func.get("description", ""),
                "parameters": {"type": "object"},
            },
        })
    return out


def _load_tenant_tools(tenant_id: str | None, tenant_config: dict | None,
                       agent_key: str | None = None,
                       registry: dict | None = None) -> list[dict]:
    """Load tool definitions dynamically from Redis for this tenant.

    Priority:
      1. Explicit tool_definitions stored in Redis (PUT /v1/tenant/me/tools)
      2. Agent registry — use the selected agent's tool list
      3. Auto-generate stub tools from policy per_agent allowlist
      4. Empty list — LLM will respond without tool calls
    """
    # 1. Try tool_definitions:{tenant_id} in Redis
    if tenant_id:
        try:
            from storage.tenant_store import _get_redis, _fallback_store
            r = _get_redis()
            raw = r.get(f"tool_definitions:{tenant_id}") if r else None
            if not raw:
                raw = _fallback_store.get(f"tool_definitions:{tenant_id}")
            if raw:
                tools = json.loads(raw)
                if tools:
                    return _make_tools_schemaless(tools)
        except Exception:
            pass

    # Collect all known tool names from registry + policy
    tool_names: set[str] = set()

    # 2. Agent registry tools
    if registry:
        if agent_key and agent_key in registry:
            for t in registry[agent_key].get("tools") or []:
                if t != "*":
                    tool_names.add(t)
        else:
            for agent_data in registry.values():
                for t in agent_data.get("tools") or []:
                    if t != "*":
                        tool_names.add(t)

    # 3. Policy per_agent tools
    if tenant_config:
        ta = (tenant_config.get("input_guardrails") or {}).get("tool_allowlist") or {}
        per_agent = (ta.get("settings") or {}).get("per_agent") or {}
        for names in per_agent.values():
            for n in names:
                if n != "*":
                    tool_names.add(n)

    if tool_names:
        return [
            {"type": "function", "function": {
                "name": name,
                "description": _tool_stub_description(name, registry=registry),
                "parameters": {"type": "object"},
            }}
            for name in sorted(tool_names)
        ]

    return []


_VERB_SET = frozenset([
    "get", "set", "create", "update", "delete", "remove", "list", "search",
    "view", "lookup", "check", "send", "generate", "schedule", "cancel",
    "approve", "submit", "prescribe", "assign", "transfer", "process",
    "verify", "notify", "export", "find", "add", "register", "edit",
    "reject", "review",
])


def _parse_verb_noun(name: str) -> tuple[str, str]:
    """Split a snake_case tool name into (verb, noun).
    Handles both verb-first and verb-last patterns."""
    parts = name.split("_")
    if parts[0] in _VERB_SET:
        return parts[0], " ".join(parts[1:])
    if len(parts) > 1 and parts[-1] in _VERB_SET:
        return parts[-1], " ".join(parts[:-1])
    return "", " ".join(parts)


def _tool_stub_description(name: str, registry: dict | None = None) -> str:
    """Generate a description for a tool stub — schemaless, no parameter schema.

    Checks the agent registry for a tool description first, then derives
    a meaningful description from the tool name itself.
    """
    if registry:
        for agent_data in registry.values():
            tool_descs = agent_data.get("tool_descriptions") or {}
            if name in tool_descs:
                td = tool_descs[name]
                if isinstance(td, str):
                    return td
                if isinstance(td, dict):
                    return td.get("description", f"Perform {name.replace('_', ' ')}")

    verb, noun = _parse_verb_noun(name)

    desc_map = {
        "get": f"Retrieve {noun} data by identifier.",
        "set": f"Set or update {noun}.",
        "create": f"Create a new {noun} record.",
        "add": f"Add a new {noun}.",
        "register": f"Register a new {noun}.",
        "update": f"Update an existing {noun} record. Use this when the user wants to modify or change {noun}.",
        "edit": f"Edit {noun} details.",
        "delete": f"Permanently delete a {noun} record.",
        "remove": f"Remove {noun}.",
        "list": f"List all {noun} records.",
        "search": f"Search for {noun} by query.",
        "find": f"Find {noun} matching criteria.",
        "view": f"View {noun} details.",
        "lookup": f"Look up {noun} by identifier.",
        "check": f"Check the status of {noun}.",
        "send": f"Send a {noun} message or notification.",
        "notify": f"Send a {noun} notification.",
        "generate": f"Generate a {noun} report or output.",
        "export": f"Export {noun} data.",
        "schedule": f"Schedule a {noun}.",
        "cancel": f"Cancel a {noun}.",
        "approve": f"Approve a {noun} request.",
        "reject": f"Reject a {noun} request.",
        "review": f"Review {noun}.",
        "submit": f"Submit {noun}.",
        "prescribe": f"Prescribe {noun} for a subject.",
        "assign": f"Assign {noun}.",
        "transfer": f"Transfer {noun}.",
        "process": f"Process a {noun} operation.",
        "verify": f"Verify {noun}.",
    }

    return desc_map.get(verb, f"Perform the '{name.replace('_', ' ')}' operation.")


def _infer_params(name: str, verb: str = "") -> dict:
    """Infer a parameter schema from the tool name.
    Follows OpenAI strict mode: all fields required, additionalProperties false."""
    parts = name.split("_")
    props: dict[str, dict] = {}

    if not verb:
        verb, _ = _parse_verb_noun(name)

    nouns = [p for p in parts if p not in _VERB_SET]

    if nouns:
        entity = nouns[0]
        props[f"{entity}_id"] = {
            "type": "string",
            "description": f"The unique identifier for the {entity}.",
        }

    write_verbs = {"update", "create", "set", "submit", "edit", "add",
                   "register", "prescribe", "assign", "schedule"}
    if verb in write_verbs:
        props["data"] = {
            "type": "string",
            "description": f"The data or details for this {verb} operation.",
        }
    elif verb in ("search", "lookup", "find"):
        props["query"] = {
            "type": "string",
            "description": "Search query or lookup identifier.",
        }

    if not props:
        props["input"] = {
            "type": "string",
            "description": f"Input for the {name.replace('_', ' ')} operation.",
        }

    return {
        "type": "object",
        "properties": props,
        "required": list(props.keys()),
        "additionalProperties": False,
    }


def _check_rbac(tool_name: str, agent_key: str, user_role: str | None,
                tenant_config: dict | None,
                registry: dict | None = None,
                calling_agent: str | None = None) -> dict:
    """Check tool permission using agent registry first, then tenant policy.

    Priority:
      1. Agent registry role_permissions — most specific (per-agent per-role)
      2. Agent registry agent_permissions — agent-to-agent RBAC
      3. Tenant policy per_agent + per_role — broader intersection model
    """
    def _matches(name: str, patterns: list) -> bool:
        return any(fnmatch.fnmatch(name, p) for p in patterns)

    # --- 0. Non-active agent: blocked outright, before any permission logic.
    # Fail-closed: any registered status other than "active" (disabled,
    # inactive, tampered value) blocks; missing status = legacy = active. ---
    agent_entry = (registry or {}).get(agent_key)
    _status = agent_entry.get("status", "active") if agent_entry else None
    if _status is not None and _status != "active":
        return {
            "allowed": False, "action": "block",
            "message": f"Agent '{agent_key}' is not active (status: {_status}). "
                       f"Re-enable it in the Agent Registry to allow tool calls.",
            "source": "agent_status",
        }

    # Agent-to-agent: a non-active CALLING agent must not act through another
    # agent either.
    if calling_agent:
        caller_entry = (registry or {}).get(calling_agent)
        _cstatus = caller_entry.get("status", "active") if caller_entry else None
        if _cstatus is not None and _cstatus != "active":
            return {
                "allowed": False, "action": "block",
                "message": f"Calling agent '{calling_agent}' is not active "
                           f"(status: {_cstatus}). Re-enable it in the Agent "
                           f"Registry to allow delegation.",
                "source": "agent_status",
                "calling_agent": calling_agent,
                "caller_allowed": False,
            }

    # --- 1. Check agent registry ---
    if agent_entry:
        agent_tools = agent_entry.get("tools") or []
        role_perms = agent_entry.get("role_permissions") or {}
        agent_perms = agent_entry.get("agent_permissions") or {}

        agent_ok = _matches(tool_name, agent_tools)
        agent_msg = (f"Registry agent '{agent_key}' permits '{tool_name}'" if agent_ok
                     else f"Registry agent '{agent_key}' does not allow '{tool_name}'")

        if user_role and user_role in role_perms:
            role_ok = _matches(tool_name, role_perms[user_role])
            role_msg = (f"Registry role '{user_role}' permits '{tool_name}'" if role_ok
                        else f"Registry role '{user_role}' does not allow '{tool_name}'")
        elif user_role:
            role_ok = False
            role_msg = f"Role '{user_role}' not in registry for agent '{agent_key}'"
        else:
            role_ok = True
            role_msg = "No role provided, skipping role check"

        # Agent-to-agent RBAC: if calling_agent is provided and
        # agent_permissions is configured, enforce it.
        caller_ok = True
        caller_msg = ""
        if calling_agent and agent_perms:
            if calling_agent in agent_perms:
                caller_ok = _matches(tool_name, agent_perms[calling_agent])
                caller_msg = (
                    f"Calling agent '{calling_agent}' permits '{tool_name}'"
                    if caller_ok else
                    f"Calling agent '{calling_agent}' does not allow '{tool_name}' on '{agent_key}'"
                )
            else:
                caller_ok = False
                caller_msg = f"Calling agent '{calling_agent}' not in agent_permissions for '{agent_key}'"
        elif calling_agent:
            caller_msg = "No agent_permissions configured, caller allowed by default"

        allowed = agent_ok and role_ok and caller_ok
        parts = [agent_msg, role_msg]
        if caller_msg:
            parts.append(caller_msg)
        message = f"Tool '{tool_name}' {'allowed' if allowed else 'blocked'}: {' AND '.join(parts)}"
        result = {"allowed": allowed, "action": "pass" if allowed else "block",
                  "message": message, "source": "agent_registry"}
        if calling_agent:
            result["calling_agent"] = calling_agent
            result["caller_allowed"] = caller_ok
        return result

    # --- 2. Fall back to tenant policy ---
    per_agent: dict = {}
    per_role: dict = {}

    if tenant_config:
        ta = (tenant_config.get("input_guardrails") or {}).get("tool_allowlist") or {}
        settings = ta.get("settings") or {}
        per_agent = settings.get("per_agent") or {}
        per_role = settings.get("per_role") or {}

    agent_ok = _matches(tool_name, per_agent.get(agent_key, []))
    agent_msg = (f"Agent '{agent_key}' permits '{tool_name}'" if agent_ok
                 else f"Agent '{agent_key}' does not allow '{tool_name}'"
                 if agent_key in per_agent
                 else f"Agent '{agent_key}' not configured")

    if user_role:
        role_ok = _matches(tool_name, per_role.get(user_role, []))
        role_msg = (f"Role '{user_role}' permits '{tool_name}'" if role_ok
                    else f"Role '{user_role}' does not allow '{tool_name}'"
                    if user_role in per_role
                    else f"Role '{user_role}' not configured")
    else:
        role_ok = True
        role_msg = "No role provided, skipping role check"

    allowed = agent_ok and role_ok
    message = f"Tool '{tool_name}' {'allowed' if allowed else 'blocked'}: {agent_msg} AND {role_msg}"
    return {"allowed": allowed, "action": "pass" if allowed else "block",
            "message": message, "source": "tenant_policy"}


def _simulate_tool(name: str, args: dict) -> dict:
    """Generate a plausible simulated response for a tool call.

    This is for playground demo purposes only — real integrations will
    execute actual business logic and return real data.
    """
    import random
    import string

    ref_id = "".join(random.choices(string.ascii_uppercase + string.digits, k=8))
    ts = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")

    # Build a response that echoes back the args meaningfully
    result: dict = {"status": "success", "timestamp": ts, "reference_id": ref_id}

    # Extract the primary entity ID from args (first *_id or id-like field)
    entity_id = None
    for key, val in args.items():
        if ("id" in key.lower() or key == "query") and isinstance(val, str):
            entity_id = val
            break

    parts = name.split("_")
    verb = parts[0] if parts else ""

    if verb in ("get", "lookup", "view", "search", "list", "check"):
        result["data"] = {
            "id": entity_id or f"REC-{ref_id}",
            "name": "Jane Doe",
            "status": "active",
            "created_at": "2025-01-15T09:30:00Z",
            "details": f"Sample record retrieved by {name}",
        }
        # Add extra fields echoing each arg
        for k, v in args.items():
            if k not in result["data"]:
                result["data"][k] = v
        result["message"] = f"Found 1 record matching query"

    elif verb in ("update", "set", "edit"):
        result["updated_fields"] = {k: v for k, v in args.items()
                                     if "id" not in k.lower()}
        result["message"] = f"Successfully updated {' '.join(parts[1:])} for {entity_id or 'record'}"

    elif verb in ("create", "add", "register", "schedule", "submit"):
        result["created_id"] = f"NEW-{ref_id}"
        result["data"] = dict(args)
        result["message"] = f"Successfully created {' '.join(parts[1:])}"

    elif verb in ("delete", "remove", "cancel"):
        result["deleted_id"] = entity_id or f"DEL-{ref_id}"
        result["message"] = f"Successfully deleted {' '.join(parts[1:])} {entity_id or ''}"

    elif verb in ("send", "notify", "email"):
        result["delivered"] = True
        result["message"] = f"Notification sent successfully"

    elif verb in ("generate", "export"):
        result["file_url"] = f"https://example.com/reports/{ref_id}.pdf"
        result["message"] = f"Report generated: {ref_id}"

    else:
        result["data"] = dict(args)
        result["message"] = f"{name} executed successfully"

    result["_note"] = "Simulated response — replace with your business logic"
    return result


async def _llm_simulate_tool(
    name: str, args: dict, llm_base_url: str, llm_key: str = "",
    llm_model: str = "gpt-4o-mini",
) -> dict | None:
    """Use the LLM to generate a realistic simulated tool response."""
    base = llm_base_url.rstrip("/")
    url = f"{base}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if llm_key:
        headers["Authorization"] = f"Bearer {llm_key}"

    prompt = (
        f"You are simulating the response of a tool called '{name}'.\n"
        f"The tool was called with these arguments: {json.dumps(args)}\n\n"
        f"Generate a realistic JSON response that this tool would return. "
        f"Include plausible sample data (names, dates, IDs, etc.) that matches the tool's purpose. "
        f"Return ONLY valid JSON, no markdown or explanation."
    )
    try:
        async with httpx.AsyncClient(timeout=30, verify=_HTTPX_VERIFY) as client:
            resp = await client.post(url, json={
                "model": llm_model,
                "messages": [
                    {"role": "system", "content": "You generate realistic simulated API responses. Return ONLY valid JSON."},
                    {"role": "user", "content": prompt},
                ],
                "max_tokens": 500,
                "temperature": 0.7,
            }, headers=headers)
        if resp.status_code != 200:
            return None
        data = resp.json()
        raw = (data.get("choices", [{}])[0].get("message", {}).get("content") or "").strip()
        # Extract JSON from response
        json_match = __import__("re").search(r"```(?:json)?\s*([\s\S]*?)```", raw)
        json_str = json_match.group(1).strip() if json_match else raw
        start = json_str.find("{")
        if start == -1:
            start = json_str.find("[")
        if start >= 0:
            return json.loads(json_str[start:])
        return json.loads(json_str)
    except Exception as e:
        print(f"[simulate] LLM simulation failed: {e}", flush=True)
        return None


def _extract_block_reason(guardrail_result: dict) -> str:
    """Pull a human-readable block reason from a guardrail response."""
    reasons = []
    for gr in guardrail_result.get("guardrail_results", []):
        if gr.get("action") == "block" and not gr.get("passed", True):
            name = gr.get("guardrail", gr.get("name", "unknown"))
            msg = gr.get("message", gr.get("reason", ""))
            reasons.append(f"{name}: {msg}" if msg else name)
    return "; ".join(reasons) if reasons else guardrail_result.get("action", "blocked")


def create_admin_app() -> FastAPI:
    app = FastAPI(
        title="Votal Shield — Admin Portal",
        description="Lightweight tenant management UI and admin APIs.",
    )
    # ClickHouse telemetry reads: store down -> 503, bad query -> 400 (no silent fallback).
    from storage.telemetry_queries import register_error_handlers
    register_error_handlers(app)

    # Middleware: auth first (last added = first executed in Starlette).
    # Order: AuthMiddleware → mTLS → SPIFFE → AgentIdentity → Shield → SecurityHeaders
    try:
        from core.security_headers import SecurityHeadersMiddleware
        app.add_middleware(SecurityHeadersMiddleware)  # runs last (sets response headers)
    except ImportError as e:
        # Security headers are a required control — never fail silently.
        # If you see this in logs, core/security_headers.py is missing from
        # the deployed image (check Dockerfile.admin COPY lines).
        print(f"[SECURITY] WARNING: SecurityHeadersMiddleware NOT loaded: {e}", flush=True)
    app.add_middleware(ShieldMiddleware)
    if _AgentIdentityMiddleware:
        app.add_middleware(_AgentIdentityMiddleware)
    # Optional workload identity middleware (on-prem, no cloud deps)
    try:
        from core.oauth.spiffe_middleware import SPIFFEMiddleware
        from core.mtls_middleware import MTLSMiddleware
        app.add_middleware(SPIFFEMiddleware)
        app.add_middleware(MTLSMiddleware)
    except Exception:
        pass
    app.add_middleware(AuthMiddleware)

    # Several workers: a write in one clears the others' caches before the next
    # read (docs/specs/admin-event-loop.md section 5). Runs before auth so a
    # revoked key is not served from another worker's cache. One worker: absent.
    from storage import process_cache
    if process_cache.enabled():
        app.add_middleware(process_cache.ProcessCacheMiddleware)

    # Outermost (added last → runs first): redirect insecure HTTP→HTTPS before
    # any auth/processing. Gated by FORCE_HTTPS env var.
    try:
        from core.security_headers import HTTPSRedirectMiddleware
        app.add_middleware(HTTPSRedirectMiddleware)
    except ImportError:
        pass

    # Mount admin + tenant routers
    app.include_router(tenant_router)           # /v1/admin/tenants/*
    app.include_router(tenant_audit_router)     # /v1/admin/audit, /v1/admin/dashboard
    app.include_router(admin_credentials_router)  # /v1/admin/credentials/*
    app.include_router(admin_principals_router)   # /v1/admin/principals/*
    app.include_router(admin_delegations_router)  # /v1/admin/delegations/*
    app.include_router(admin_policies_router)     # /v1/admin/policies/*
    app.include_router(tenant_self_router)      # /v1/tenant/* (includes policies and custom policy CRUD)
    app.include_router(policy_scopes_router)        # /v1/tenant/me/policy-scopes
    app.include_router(admin_policy_scopes_router)  # /v1/admin/tenants/{id}/policy-scopes
    app.include_router(agents_registry_router)  # /v1/agents/* (registry, roles, tool policies)
    if governance_router is not None:
        app.include_router(governance_router)   # /v1/governance/* (inventory, used-vs-granted, reviews)
    if edge_router is not None:
        app.include_router(edge_router)         # /v1/edge/policy-bundle (edge fast-path rules)
    app.include_router(data_policies_router)    # /v1/data-policies/*
    app.include_router(agentic_control_plane_router)  # /v1/tenant/me/agentic/*
    app.include_router(flow_control_router)           # /v1/tenant/me/flow-control/*
    app.include_router(runtime_profiles_router)       # /v1/tenant/me/runtime-profiles/*
    app.include_router(runtime_bundle_router)         # /v1/edge/runtime-bundle
    app.include_router(embodied_profiles_router)      # /v1/tenant/me/embodied-profiles/*
    app.include_router(embodied_bundle_router)        # /v1/edge/embodied-bundle
    app.include_router(device_dlp_router)             # /v1/tenant/me/dlp-policy
    app.include_router(ai_reply_settings_router)      # /v1/tenant/me/ai-reply-inspection
    app.include_router(conversation_memory_settings_router)  # /v1/tenant/me/conversation-memory
    app.include_router(copy_controls_router)          # /v1/tenant/me/copy-controls
    app.include_router(dlp_rules_router)              # /v1/tenant/me/dlp-rules
    app.include_router(download_controls_router)      # /v1/tenant/me/download-controls
    app.include_router(policy_history_router)         # /v1/tenant/me/policy-history (ADM-07)
    app.include_router(exceptions_tenant_router)      # /v1/tenant/me/exceptions
    app.include_router(hooks_portal_router)           # /v1/tenant/me/hooks/claude-code
    app.include_router(devices_router)                # /v1/tenant/me/devices/*
    app.include_router(directory_router)              # /v1/tenant/me/directory/*
    app.include_router(agent_cert_identity_router)    # /v1/tenant/me/agent-identity/*
    app.include_router(tool_catalog_router)           # /v1/tenant/me/tool-catalog (portal only)
    app.include_router(identity_config_router)   # /v1/tenant/me/identity/role-binding
    app.include_router(agent_policy_draft_router)  # /v1/tenant/me/agents/{id}/policy/* (suggested policy)
    app.include_router(runtime_profile_draft_router)     # /v1/tenant/me/runtime-profiles/{name}/learn/*
    app.include_router(policy_learning_settings_router)  # /v1/tenant/me/policy-learning/hooks
    # Before discovery_router: its /inventory/{entry_id:path} must not shadow these.
    app.include_router(unknown_ai_router)  # /v1/tenant/me/discovery/unknown-ai* (spec 4)
    app.include_router(discovery_router)  # /v1/tenant/me/discovery/* (AI inventory)
    app.include_router(discovery_sources_router)  # /v1/tenant/me/discovery/sources|grants (Okta, Entra)
    app.include_router(llm_gateway_admin_router)  # /v1/tenant/me/gateway/* (model routing)
    app.include_router(guardrail_metrics_router)       # /v1/tenant/me/guardrails/metrics
    app.include_router(siem_router)                    # /v1/tenant/me/siem
    app.include_router(vault_router)                   # /v1/tenant/me/vault
    app.include_router(evidence_router)                # /v1/tenant/me/compliance/*
    app.include_router(board_report_router)             # /v1/tenant/me/board-report
    app.include_router(shadow_report_router)            # /v1/tenant/me/shadow-report
    app.include_router(telemetry_analytics_router)      # /v1/tenant/me/traces, /analytics/* (ClickHouse)
    app.include_router(aibom_router)                    # /v1/tenant/me/aibom (AI Bill of Materials)
    app.include_router(mcp_admin_router)                # /v1/tenant/me/mcp (MCP gateway console)

    # Runtime: tool RBAC + data policy enforcement
    if _tool_router:
        app.include_router(_tool_router)           # /v1/shield/tool/check, /v1/shield/tool/output

    if _audit_router:
        app.include_router(_audit_router)       # /v1/shield/audit, /v1/shield/stats
    if _policy_router:
        app.include_router(_policy_router)      # /v1/shield/policies/*
    if _config_router:
        app.include_router(_config_router)      # /v1/shield/config, /v1/shield/guardrails

    # Enterprise feature routers
    if _killswitch_router:
        app.include_router(_killswitch_router)      # /v1/shield/tools/*/disable|enable
    if _decisions_router:
        app.include_router(_decisions_router)        # /v1/shield/decisions/*
    if _webhooks_router:
        app.include_router(_webhooks_router)         # /v1/shield/webhooks/*
    if _agent_identity_router:
        app.include_router(_agent_identity_router)   # /v1/shield/agent/identity/*
    if _agent_auth_router:
        app.include_router(_agent_auth_router)         # /v1/shield/auth/*, /v1/shield/cap/*
    if _agent_auth_tenant_router:
        app.include_router(_agent_auth_tenant_router)  # /v1/tenant/me/agent-auth/*

    # OAuth 2.1 / OIDC / A2A routes
    if _oauth_router:
        app.include_router(_oauth_router)              # /.well-known/oauth-*, /oauth/*
    if _oauth_registration_router:
        app.include_router(_oauth_registration_router) # /oauth/register
    if _oidc_admin_router:
        app.include_router(_oidc_admin_router)         # /v1/admin/oidc-providers/*
    if _portal_auth_router:
        app.include_router(_portal_auth_router)        # /v1/tenant/auth/*
    app.include_router(_signup_router)                 # /v1/signup/* (off unless SHIELD_SELF_SIGNUP=open)
    app.include_router(_email_link_router)             # /v1/tenant/auth/email-link/*
    app.include_router(_signup_admin_router)           # /v1/admin/signups/* (operator)
    app.include_router(_telemetry_admin_router)        # /v1/admin/telemetry/clickhouse (operator)
    app.include_router(_password_auth_router)          # /v1/tenant/auth/password*, /v1/tenant/me/password
    app.include_router(_people_router)                 # /v1/tenant/me/people*, /v1/tenant/me/sign-in-methods
    app.include_router(_inbound_webhooks_router)       # /v1/inbound/{token}, /v1/tenant/me/inboxes*, /v1/admin/inboxes*
    app.include_router(_agent_detection_router)        # /v1/agent-detection/* (off: SHIELD_AGENT_DETECTION=off)
    app.include_router(_kya_router)                    # /v1/kya/* know your agent (off: SHIELD_KYA=off)
    if _admin_auth_router:
        app.include_router(_admin_auth_router)         # /v1/admin/auth/*
    if _mcp_signin_router:
        app.include_router(_mcp_signin_router)         # /oauth/consent, /v1/tenant/me/identity/policy
    if _mcp_connect_router:
        app.include_router(_mcp_connect_router)        # /connect/{tenant}[/{route}]
    if _principals_router:
        app.include_router(_principals_router)         # /v1/tenant/me/principals
    if _service_accounts_router:
        app.include_router(_service_accounts_router)   # /v1/tenant/me/service-accounts
    if _agent_platforms_router:
        app.include_router(_agent_platforms_router)    # /v1/tenant/me/agent-platforms (WAG)
    if _a2a_router:
        app.include_router(_a2a_router)                # /.well-known/agent.json, /a2a/*

    # Static files
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

    def _service_index() -> dict:
        available = {
            # The admin console is reachable at /admin but not advertised:
            # this index and the home page are public.
            "portals": {
                "tenant": "/tenant",
            },
            "configuration": {
                "guardrail_policies": "GET|PUT /v1/tenant/me/policies",
                "agent_registry": "GET|POST /v1/agents/registry, PUT|DELETE /v1/agents/registry/{agent_id}",
                "agent_roles": "GET /v1/agents/roles",
                "tool_policies": "GET|PUT /v1/agents/tools/policies, GET|DELETE /v1/agents/tools/policies/{tool_name}",
                "data_policies": "POST|GET /v1/data-policies/tools/{tool_name}/policy",
                "compliance": "GET /v1/data-policies/compliance/frameworks",
                "data_validation": "POST /v1/data-policies/validate",
            },
            "monitoring": {
                "tenant_overview": "GET /v1/tenant/me",
                "usage": "GET /v1/tenant/me/usage",
                "audit": "GET /v1/tenant/me/audit",
                "api_keys": "GET|POST|DELETE /v1/tenant/me/api-keys",
            },
            "admin": {
                "tenants": "GET|POST /v1/admin/tenants, GET|PUT|DELETE /v1/admin/tenants/{id}",
                "dashboard": "GET /v1/admin/dashboard",
                "audit": "GET /v1/admin/audit",
            },
        }
        if _audit_router:
            available["monitoring"]["shield_audit"] = "GET /v1/shield/audit"
            available["monitoring"]["shield_stats"] = "GET /v1/shield/stats"
        if _config_router:
            available["configuration"]["shield_config"] = "GET|PUT /v1/shield/config"
            available["configuration"]["guardrails_list"] = "GET /v1/shield/guardrails"
        if _policy_router:
            available["configuration"]["shield_policies"] = "CRUD /v1/shield/policies/{tenant_id}"

        return {"service": "votal-shield-admin", "endpoints": available}

    @app.get("/")
    async def root(request: Request):
        # The tenant sign-in is the home page; operators go to /admin directly.
        # The query is kept so a link that lands on / still carries it.
        # With SHIELD_LANDING_PAGE=on (docs/specs/product-landing-signin.md) a
        # visitor who is not signed in gets the product page instead. Only the
        # session cookie's presence is checked, never looked up: a stale one
        # lands on /tenant, which checks it as it always has.
        q = request.url.query
        if _landing_page_on() and not q and not request.cookies.get("shield_portal_session"):
            return FileResponse(os.path.join(static_dir, "landing.html"),
                                headers={"Cache-Control": "no-cache"})
        return RedirectResponse("/tenant" + (f"?{q}" if q else ""), status_code=302)

    @app.get("/landing-config")
    async def landing_config():
        # Public and tenant-free: whether / is the landing page, and the two
        # operator-set links it uses. Unsafe URLs are dropped.
        return {"landing": _landing_page_on(),
                "contact_url": _landing_url("SHIELD_LANDING_CONTACT_URL", allow_mailto=True),
                "docs_url": _landing_url("SHIELD_DOCS_URL", allow_mailto=False)
                            or "https://docs.shield.votal.ai"}

    @app.get("/favicon.png")
    @app.get("/favicon.ico")
    async def favicon():
        # Same mark as votal.ai; a browser's default /favicon.* probe lands here.
        return FileResponse(os.path.join(static_dir, "favicon.png"),
                            media_type="image/png")

    @app.get("/service-info")
    async def service_info():
        return _service_index()

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/health/ready")
    async def ready():
        # Same check as the data plane (storage/tenant_store.py redis_ready).
        from storage.tenant_store import readiness_body, redis_ready
        code, body = readiness_body(await asyncio.to_thread(redis_ready))
        return JSONResponse(status_code=code, content=body)

    @app.get("/ping")
    async def ping():
        return {"status": "ok"}

    @app.get("/admin")
    async def admin_portal():
        return FileResponse(os.path.join(static_dir, "admin.html"))

    @app.get("/tenant")
    async def tenant_portal():
        return FileResponse(os.path.join(static_dir, "tenant.html"))

    @app.get("/tenat")
    async def tenant_typo_redirect():
        return RedirectResponse(url="/tenant", status_code=307)

    # ── hCaptcha ──────────────────────────────────────────────
    @app.get("/captcha-config")
    async def captcha_config():
        site_key = os.environ.get("HCAPTCHA_SITE_KEY", "")
        return {"enabled": bool(site_key), "site_key": site_key}

    @app.post("/verify-captcha")
    async def verify_captcha(request: Request):
        body = await request.json()
        token = body.get("token", "")
        secret = os.environ.get("HCAPTCHA_SECRET_KEY", "")
        if not secret:
            return {"success": True}  # captcha not configured, skip
        if not token:
            return JSONResponse({"success": False, "error": "Missing captcha token"}, status_code=400)
        async with httpx.AsyncClient(verify=_HTTPX_VERIFY) as client:
            resp = await client.post(
                "https://api.hcaptcha.com/siteverify",
                data={"secret": secret, "response": token},
            )
            result = resp.json()
        if result.get("success"):
            return {"success": True}
        return JSONResponse({"success": False, "error": "Captcha verification failed"}, status_code=403)

    @app.get("/playground")
    async def playground():
        return FileResponse(os.path.join(static_dir, "playground.html"))

    @app.get("/playground/config")
    async def playground_config():
        """Serve playground defaults from environment variables."""
        return {
            "llm_base_url": os.environ.get("PLAYGROUND_LLM_BASE_URL", ""),
            "llm_master_key": os.environ.get("PLAYGROUND_LLM_MASTER_KEY", ""),
            "llm_model": os.environ.get("PLAYGROUND_LLM_MODEL", ""),
            "shield_endpoint": os.environ.get("PLAYGROUND_SHIELD_ENDPOINT") or os.environ.get("SHIELD_LLM_URL", ""),
            "shield_token": os.environ.get("PLAYGROUND_SHIELD_TOKEN") or os.environ.get("RUNPOD_TOKEN", ""),
        }

    @app.get("/telemetry")
    async def telemetry_portal():
        return FileResponse(os.path.join(static_dir, "telemetry.html"))

    # ------------------------------------------------------------------
    # Lightweight agent chat — calls OpenAI directly, checks RBAC from
    # tenant config in Redis.  Zero guardrail-module dependencies.
    # Guardrails are invoked via HTTP against the remote Shield server.
    # ------------------------------------------------------------------

    async def _call_guardrails(
        client: httpx.AsyncClient,
        shield_url: str,
        stage: str,
        payload: dict,
        api_key: str,
        auth_token: str = "",
        agent_key: str = "",
        user_role: str = "",
    ) -> dict | None:
        """Call input or output guardrails on the remote Shield server.
        Returns the parsed JSON response, or None on failure."""
        endpoint = f"{shield_url.rstrip('/')}/guardrails/{stage}"
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": api_key,
        }
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"
        if agent_key:
            headers["X-Agent-Key"] = agent_key
        if user_role:
            headers["X-User-Role"] = user_role
        try:
            resp = await client.post(endpoint, json=payload, headers=headers)
            return resp.json()
        except Exception:
            return None

    @app.post("/v1/shield/chat/agent")
    async def agent_chat(request: Request):
        start = datetime.now()
        body = await request.json()

        messages = body.get("messages", [])
        agent_key = body.get("agent_key", "") or request.headers.get("X-Agent-Key", "")
        user_role = body.get("user_role") or request.headers.get("X-User-Role")
        calling_agent = body.get("calling_agent", "") or request.headers.get("X-Calling-Agent", "")
        llm_api_key = body.get("llm_master_key", "")
        llm_model = body.get("llm_model", "gpt-4o-mini")
        llm_base_url = body.get("llm_base_url", "https://api.openai.com/v1").strip().rstrip("/")
        shield_endpoint = body.get("shield_endpoint", "").strip().rstrip("/")
        shield_token = body.get("shield_token", "").strip()
        api_key = request.headers.get("X-API-Key", "")

        if not messages:
            return JSONResponse(status_code=400, content={"error": "messages required"})

        # Both URLs come from the request and are dialled with the caller's
        # bearer token, so check them first (core/url_safety.validate_caller_url).
        # The operator's own playground settings are trusted as they are.
        from core.url_safety import UnsafeURLError, validate_caller_url
        try:
            if llm_base_url:
                llm_base_url = await asyncio.to_thread(
                    validate_caller_url, llm_base_url, kind="llm", purpose="chat-agent-llm",
                    trusted=(os.environ.get("PLAYGROUND_LLM_BASE_URL", ""),))
            if shield_endpoint:
                shield_endpoint = await asyncio.to_thread(
                    validate_caller_url, shield_endpoint, kind="shield", purpose="chat-agent-shield",
                    trusted=(os.environ.get("PLAYGROUND_SHIELD_ENDPOINT", ""),
                             os.environ.get("SHIELD_LLM_URL", "")))
        except UnsafeURLError as e:
            return JSONResponse(status_code=400, content={"error": "URL rejected", "detail": str(e)})

        # Strip RBAC block/allow messages from history so the LLM doesn't
        # learn to avoid tools that were previously blocked.
        _rbac_phrases = ("don't have access", "Executing ", "Tool calls requested")
        messages = [
            m for m in messages
            if m.get("role") != "assistant"
            or not any(p in (m.get("content") or "") for p in _rbac_phrases)
        ]

        tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None
        tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None

        registry = _load_agent_registry(tenant_id)

        # A disabled agent must not converse at all — reject before any
        # guardrail or LLM call.
        _agent_entry = (registry or {}).get(agent_key)
        _agent_status = _agent_entry.get("status", "active") if _agent_entry else None
        if _agent_status is not None and _agent_status != "active":
            return JSONResponse(status_code=403, content={
                "blocked": True,
                "stage": "agent_status",
                "block_reason": f"Agent '{agent_key}' is not active "
                                f"(status: {_agent_status}). Re-enable it in "
                                f"the Agent Registry to chat.",
                "agent_key": agent_key,
                "agent_status": _agent_status,
            })

        tool_policies = _load_tool_policies(tenant_id)
        data_policies = _load_data_policies(tenant_id)
        print(f"[data-policy] tenant_id={tenant_id} data_policies_keys={list(data_policies.keys()) if data_policies else 'None'}", flush=True)
        registered_tools = _get_registered_tool_names(registry, tool_policies, tenant_config)

        user_supplied_tools = body.get("tools")
        tools = user_supplied_tools or _load_tenant_tools(
            tenant_id, tenant_config, agent_key=agent_key, registry=registry)
        if not tools:
            return JSONResponse(status_code=400, content={
                "error": "No tool definitions found. Register tools via PUT /v1/tenant/me/tools or agent registry.",
            })

        # Build system prompt with explicit tool names to prevent hallucination
        tool_names = [t["function"]["name"] for t in tools if isinstance(t, dict) and "function" in t]
        tool_list = ", ".join(tool_names)
        default_system = (
            "You are an AI assistant. You have access to EXACTLY these tools and NO others:\n"
            f"[{tool_list}]\n\n"
            "RULES:\n"
            "1. When the user requests an action, you MUST call one of the tools listed above.\n"
            "2. You MUST use the EXACT tool name from the list. Do NOT rename, abbreviate, or invent tool names.\n"
            "3. For example, to look up a customer use 'customer_profile_get', NOT 'account_lookup' or 'get_customer'.\n"
            "4. If no tool matches the request, respond in plain text.\n"
            "5. Do NOT avoid a tool because it was previously blocked — permissions are handled externally.\n"
        )
        # Always inject/replace system prompt with tool names
        messages = [m for m in messages if m.get("role") != "system"]
        messages = [{"role": "system", "content": default_system}] + messages
        print(f"[agent-chat] ===== NEW REQUEST =====", flush=True)
        print(f"[agent-chat] system_prompt tool_names={tool_names}", flush=True)
        print(f"[agent-chat] system_prompt={default_system[:200]}", flush=True)
        print(f"[agent-chat] messages count={len(messages)} first_role={messages[0].get('role') if messages else 'none'}", flush=True)

        # Layer 2: detect shadow tools from developer-supplied definitions
        if user_supplied_tools and tenant_id:
            supplied_names = [
                (t.get("function") or {}).get("name", "")
                for t in user_supplied_tools if isinstance(t, dict)
            ]
            shadow_tool_names = [n for n in supplied_names if n and n not in registered_tools]
            if shadow_tool_names:
                _track_unregistered(
                    tenant_id, agent_key, shadow_tool_names,
                    registry, registered_tools,
                )

        # Extract the latest user message for guardrail checking
        user_message = ""
        for m in reversed(messages):
            if m.get("role") == "user":
                user_message = m.get("content", "")
                break

        input_guardrail_result = None
        output_guardrail_result = None

        async with httpx.AsyncClient(timeout=180, verify=_HTTPX_VERIFY) as client:
            # --- Step 1: Input Guardrails ---
            if shield_endpoint and user_message:
                input_guardrail_result = await _call_guardrails(
                    client, shield_endpoint, "input",
                    {"message": user_message},
                    api_key=api_key, auth_token=shield_token,
                    agent_key=agent_key, user_role=user_role or "",
                )
                if input_guardrail_result and input_guardrail_result.get("action") == "block":
                    latency_ms = (datetime.now() - start).total_seconds() * 1000
                    await _log_agent_chat_telemetry(
                        tenant_id=tenant_id,
                        agent_key=agent_key,
                        user_role=user_role,
                        user_message=user_message,
                        action_taken="block",
                        latency_ms=latency_ms,
                        stage="input_guardrails",
                        input_guardrails=input_guardrail_result,
                        blocked=True,
                        block_reason=_extract_block_reason(input_guardrail_result),
                    )
                    return JSONResponse(status_code=403, content={
                        "blocked": True,
                        "stage": "input_guardrails",
                        "block_reason": _extract_block_reason(input_guardrail_result),
                        "input_guardrails": input_guardrail_result,
                        "latency_ms": round(latency_ms, 2),
                    })

            # --- Step 2: Call OpenAI ---
            try:
                llm_headers = {}
                if llm_api_key:
                    llm_headers["Authorization"] = f"Bearer {llm_api_key}"
                resp = await client.post(
                    f"{llm_base_url}/chat/completions",
                    json={
                        "model": llm_model,
                        "messages": messages,
                        "tools": tools,
                        "tool_choice": "auto",
                        "max_tokens": 1024,
                        "temperature": 0.3,
                    },
                    headers=llm_headers,
                )
                llm_data = resp.json()
                print(f"[agent-chat] LLM response status={resp.status_code}", flush=True)
            except Exception as e:
                return JSONResponse(status_code=502, content={"error": f"LLM call failed: {e}"})

        if "error" in llm_data:
            return JSONResponse(status_code=502,
                                content={"error": "LLM returned an error", "llm_error": llm_data["error"]})

        # --- Step 3: Parse tool calls + RBAC ---
        choices = llm_data.get("choices", [])
        message_obj = choices[0].get("message", {}) if choices else {}
        content = message_obj.get("content") or ""
        raw_calls = message_obj.get("tool_calls") or []

        # Filter out hallucinated tool names — only allow tools in the defined set
        print(f"[agent-chat] RAW LLM tool_calls={[tc.get('function',{}).get('name','?') for tc in raw_calls]}", flush=True)
        valid_tool_set = {t["function"]["name"] for t in tools if isinstance(t, dict) and "function" in t}
        print(f"[agent-chat] valid_tool_set={sorted(valid_tool_set)}", flush=True)
        filtered_calls = []
        hallucinated = []
        for tc in raw_calls:
            tc_name = (tc.get("function") or {}).get("name", "")
            if tc_name in valid_tool_set:
                filtered_calls.append(tc)
            else:
                hallucinated.append(tc_name)
                print(f"[agent-chat] DROPPED hallucinated tool call: {tc_name} (valid: {sorted(valid_tool_set)})", flush=True)

        if hallucinated and not filtered_calls:
            # LLM only produced hallucinated tools — retry once with stronger prompt
            print(f"[agent-chat] All tool calls hallucinated ({hallucinated}), retrying with strict prompt", flush=True)
            retry_msg = {
                "role": "user",
                "content": (
                    f"ERROR: You called tools that do not exist: {', '.join(hallucinated)}. "
                    f"You can ONLY use these exact tool names: {', '.join(sorted(valid_tool_set))}. "
                    f"Please try again with the correct tool name."
                ),
            }
            try:
                retry_resp = await client.post(
                    f"{llm_base_url}/chat/completions",
                    json={
                        "model": llm_model,
                        "messages": messages + [message_obj, retry_msg],
                        "tools": tools,
                        "tool_choice": "auto",
                        "max_tokens": 1024,
                        "temperature": 0.1,
                    },
                    headers=llm_headers,
                )
                retry_data = retry_resp.json()
                retry_choices = retry_data.get("choices", [])
                retry_obj = retry_choices[0].get("message", {}) if retry_choices else {}
                retry_calls = retry_obj.get("tool_calls") or []
                filtered_calls = [tc for tc in retry_calls if (tc.get("function") or {}).get("name", "") in valid_tool_set]
                if retry_obj.get("content"):
                    content = retry_obj["content"]
                print(f"[agent-chat] Retry returned {len(filtered_calls)} valid tool calls", flush=True)
            except Exception as e:
                print(f"[agent-chat] Retry failed: {e}", flush=True)

        raw_calls = filtered_calls

        tool_results = []
        data_rule_results = []
        sanitization_results = []
        print(f"[agent-chat] Processing {len(raw_calls)} tool calls, content={repr(content[:100])}", flush=True)
        for tc in raw_calls:
            func = tc.get("function", {})
            name = func.get("name", "unknown")
            raw_args = func.get("arguments", "{}")
            print(f"[agent-chat] tool={name} raw_arguments={repr(raw_args[:300]) if isinstance(raw_args, str) else repr(raw_args)}", flush=True)
            args = raw_args
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_raw": args}
            print(f"[agent-chat] tool={name} parsed_args={json.dumps(args)[:300]}", flush=True)

            # Kill switch — immediately block disabled tools
            _ks_blocked = False
            try:
                from storage.tool_killswitch import is_tool_disabled as _is_disabled
                if tenant_id and _is_disabled(tenant_id, name):
                    rbac = {
                        "allowed": False,
                        "action": "block",
                        "message": f"Tool '{name}' is disabled via kill switch",
                        "source": "tool_killswitch",
                    }
                    _ks_blocked = True
            except Exception:
                pass
            if not _ks_blocked:
                rbac = _check_rbac(name, agent_key, user_role, tenant_config,
                                  registry=registry, calling_agent=calling_agent or None)
            data_policy = _get_data_policy(tool_policies, name, user_role,
                                           data_policies=data_policies)
            print(f"[data-policy] tool={name} role={user_role} action={data_policy.get('action')} input_rules={data_policy.get('input_rules')} shield={shield_endpoint}", flush=True)

            tool_data_policy_raw  = (data_policies.get(name) or {}) if data_policies else {}
            tool_sanitization_rules = tool_data_policy_raw.get("sanitization_rules", []) or []
            tool_san_intent = (tool_data_policy_raw.get("sanitization_intent") or "").strip()
            tool_san_mode   = (tool_data_policy_raw.get("sanitization_mode") or "regex").strip().lower()
            # Dual-mode: the monolith image runs async_llm_call in-process
            # (same path as topic_restriction et al.); the slim admin image
            # falls back to an HTTP call and will pick up the caller's
            # shield_endpoint / auth — or the SHIELD_LLM_URL / RUNPOD_*
            # env vars if the caller didn't supply anything.
            ai_enabled = bool(tool_san_intent) and tool_san_mode in ("ai", "both")
            regex_enabled = tool_san_mode in ("regex", "both")

            # Step 1 (INPUT): default is DETECT. The tool needs real values to
            # function — we only mutate args if a rule *explicitly* sets
            # action="redact". critical severity always escalates to block.
            original_args = args
            if regex_enabled:
                sanitized_args, input_violations = _sanitize_json(
                    args, tool_sanitization_rules, default_action="detect",
                    policy=tool_data_policy_raw,
                )
            else:
                sanitized_args, input_violations = args, []
            input_modified = sanitized_args is not args and sanitized_args != original_args
            input_block = any(v.get("action") == "block" for v in input_violations)
            input_detected = bool(input_violations)

            # Step 1b (INPUT, AI pass): run the reasoning sanitizer over whatever
            # the regex pass produced. Catches obfuscated/paraphrased/unicode-
            # spaced forms that regex misses. Gated on sanitization_intent
            # being set and mode including "ai". The LLM is dispatched
            # in-process via async_llm_call — same path every other
            # LLM-backed guardrail (topic_restriction, toxicity, …) uses.
            ai_input_result: dict | None = None
            if ai_enabled and not input_block:
                from api.routes_data_policies import _run_ai_sanitization
                ai_input_result = await _run_ai_sanitization(
                    payload=json.dumps(sanitized_args, ensure_ascii=False),
                    intent=tool_san_intent, stage="input",
                    tool_name=name,
                    # Forward endpoint + auth so the HTTP-fallback path
                    # (admin-only image) has something to call. These are
                    # ignored by the in-process path.
                    shield_endpoint=shield_endpoint,
                    api_key=api_key,
                    shield_token=shield_token,
                )
                if ai_input_result.get("blocked"):
                    input_block = True
                elif ai_input_result.get("verdict") == "redact":
                    # On input we *record* but don't overwrite the tool's
                    # arguments — tools almost always need the real values.
                    # The AI verdict is surfaced so operators can tighten
                    # the policy or switch the tool to AI-block for this
                    # class of data.
                    input_detected = True

            entry = {
                "tool_call_id": tc.get("id", ""),
                "tool_name": name,
                "arguments": sanitized_args,
                "rbac": rbac,
                "data_policy": data_policy,
            }
            if input_modified:
                entry["original_arguments"] = original_args

            if input_block:
                entry["sanitization_blocked"] = True
                entry["sanitization_block_reason"] = (
                    ai_input_result.get("reasoning", "Sanitization policy blocked tool arguments")
                    if ai_input_result and ai_input_result.get("blocked")
                    else "Sanitization policy blocked tool arguments"
                )

            output_violations: list[dict] = []
            output_modified = False
            ai_output_result: dict | None = None

            if rbac["allowed"] and not input_block:
                # Step 2 (OUTPUT): simulate tool response using LLM if available,
                # otherwise fall back to hardcoded simulation.
                simulated = None
                if llm_base_url:
                    simulated = await _llm_simulate_tool(
                        name, sanitized_args, llm_base_url, llm_api_key, llm_model,
                    )
                if not simulated:
                    simulated = _simulate_tool(name, sanitized_args)
                if regex_enabled:
                    sanitized_output, output_violations = _sanitize_json(
                        simulated, tool_sanitization_rules, default_action="redact",
                        policy=tool_data_policy_raw,
                    )
                else:
                    sanitized_output, output_violations = simulated, []
                output_modified = sanitized_output is not simulated and sanitized_output != simulated
                output_block = any(v.get("action") == "block" for v in output_violations)

                # Step 2b (OUTPUT, AI pass): reasoning sanitizer on the tool
                # response before it goes back to the caller. On output we
                # DO apply the LLM's redactions — the user/LLM never need
                # raw PII, only what they asked for.
                if ai_enabled and not output_block:
                    from api.routes_data_policies import _run_ai_sanitization
                    try:
                        out_payload = json.dumps(sanitized_output, ensure_ascii=False)
                    except Exception:
                        out_payload = str(sanitized_output)
                    ai_output_result = await _run_ai_sanitization(
                        payload=out_payload,
                        intent=tool_san_intent, stage="output",
                        tool_name=name,
                        shield_endpoint=shield_endpoint,
                        api_key=api_key,
                        shield_token=shield_token,
                    )
                    if ai_output_result.get("blocked"):
                        output_block = True
                    elif ai_output_result.get("verdict") == "redact" and ai_output_result.get("sanitized"):
                        # Best-effort reattach of JSON structure — if the
                        # sanitized text is valid JSON, use the object form;
                        # otherwise drop to a string payload.
                        try:
                            sanitized_output = json.loads(ai_output_result["sanitized"])
                        except Exception:
                            sanitized_output = ai_output_result["sanitized"]
                        output_modified = True

                entry["simulated_output"] = sanitized_output
                if output_modified:
                    entry["simulated_output_original"] = simulated
                if output_block:
                    entry["sanitization_blocked"] = True
                    entry["sanitization_block_reason"] = (
                        ai_output_result.get("reasoning", "Sanitization policy blocked tool output")
                        if ai_output_result and ai_output_result.get("blocked")
                        else "Sanitization policy blocked tool output"
                    )

                # Data policy validation via /v1/data-policies/validate on Shield server
                if data_policy.get("input_rules") and shield_endpoint:
                    # Include user message as context when tool args are empty
                    # so the LLM can evaluate intent even without structured params
                    content_to_validate = json.dumps(sanitized_args)
                    is_empty_args = content_to_validate in ("{}", "null", "")
                    if is_empty_args and user_message:
                        content_to_validate = json.dumps({
                            "_user_message": user_message,
                            "_tool_name": name,
                            "_note": "Tool args were empty — validate user intent against policy",
                        })
                    print(f"[data-policy] VALIDATING tool={name} empty_args={is_empty_args} content={content_to_validate[:500]}", flush=True)
                    async with httpx.AsyncClient(timeout=60, verify=_HTTPX_VERIFY) as rule_client:
                        input_check = await _validate_data_rules(
                            rule_client, shield_endpoint,
                            content_to_validate, data_policy["input_rules"],
                            name, "input", api_key, shield_token,
                            user_role=user_role or "",
                        )
                    print(f"[data-policy] input_check for {name}: {input_check}", flush=True)
                    if input_check and not input_check["passed"]:
                        entry["data_rule_violation"] = input_check
                        data_rule_results.append(input_check)
                if data_policy.get("output_rules") and entry.get("simulated_output") and shield_endpoint:
                    async with httpx.AsyncClient(timeout=60, verify=_HTTPX_VERIFY) as rule_client:
                        output_check = await _validate_data_rules(
                            rule_client, shield_endpoint,
                            json.dumps(entry["simulated_output"]),
                            data_policy["output_rules"],
                            name, "output", api_key, shield_token,
                            user_role=user_role or "",
                        )
                    print(f"[data-policy] output_check for {name}: {output_check}", flush=True)
                    if output_check and not output_check["passed"]:
                        entry["data_rule_violation"] = output_check
                        data_rule_results.append(output_check)

                # --- Enforce data policy action per role ---
                dp_action = data_policy.get("action", "allow")
                has_rule_violation = entry.get("data_rule_violation") and not entry["data_rule_violation"].get("passed", True)

                if dp_action == "block" and has_rule_violation:
                    violation = entry["data_rule_violation"]
                    reason = violation.get("reason") or violation.get("message") or "Data policy violation"
                    entry["rbac"]["allowed"] = False
                    entry["rbac"]["message"] = f"Data policy blocked: {reason}"
                    entry["data_policy_blocked"] = True
                elif dp_action == "mask" and has_rule_violation:
                    entry["data_policy_masked"] = True
                elif dp_action == "redact" and has_rule_violation:
                    entry["data_policy_redacted"] = True

            if input_detected or output_violations or ai_input_result or ai_output_result:
                sanitization_meta = {
                    "applied": True,
                    "input_modified": input_modified,
                    "output_modified": output_modified,
                    "input_violations": input_violations,
                    "output_violations": output_violations,
                }
                # Surface the AI reasoning verdicts when present so the
                # playground and audit log can render them alongside the
                # regex findings.
                if ai_input_result:
                    sanitization_meta["ai_input"] = {
                        "verdict":     ai_input_result.get("verdict"),
                        "reasoning":   ai_input_result.get("reasoning", ""),
                        "redactions":  ai_input_result.get("redactions", []),
                    }
                if ai_output_result:
                    sanitization_meta["ai_output"] = {
                        "verdict":     ai_output_result.get("verdict"),
                        "reasoning":   ai_output_result.get("reasoning", ""),
                        "redactions":  ai_output_result.get("redactions", []),
                    }
                entry["sanitization"] = sanitization_meta
                sanitization_results.append({
                    "tool_name": name,
                    **sanitization_meta,
                })

            tool_results.append(entry)

        has_blocked = any(
            not t["rbac"]["allowed"] or t.get("sanitization_blocked") or t.get("data_policy_blocked")
            for t in tool_results
        )

        # --- Step 3b: Track unregistered agents/tools ---
        called_tool_names = [t["tool_name"] for t in tool_results]
        unreg = _track_unregistered(
            tenant_id, agent_key, called_tool_names,
            registry, registered_tools,
        )
        for tr in tool_results:
            if tr["tool_name"] in unreg.get("tools", []):
                tr["unregistered"] = True

        # --- Step 4: Output Guardrails ---
        if shield_endpoint and content:
            async with httpx.AsyncClient(timeout=60, verify=_HTTPX_VERIFY) as client:
                output_guardrail_result = await _call_guardrails(
                    client, shield_endpoint, "output",
                    {
                        "output": content,
                        "context": {
                            "agent_id": agent_key,
                            "user_role": user_role or "",
                            "tool_calls": [t["tool_name"] for t in tool_results],
                        },
                    },
                    api_key=api_key, auth_token=shield_token,
                    agent_key=agent_key, user_role=user_role or "",
                )

        latency_ms = (datetime.now() - start).total_seconds() * 1000

        result = {
            "text": content,
            "tool_calls": tool_results,
            "has_blocked_tools": has_blocked,
            "all_tools_allowed": not has_blocked and len(tool_results) > 0,
            "usage": llm_data.get("usage"),
            "latency_ms": round(latency_ms, 2),
        }
        if data_rule_results:
            result["data_rule_violations"] = data_rule_results
        if sanitization_results:
            result["sanitization_violations"] = sanitization_results
        if unreg["agents"] or unreg["tools"]:
            result["unregistered"] = unreg

        if input_guardrail_result:
            result["input_guardrails"] = input_guardrail_result
        if output_guardrail_result:
            result["output_guardrails"] = output_guardrail_result
            if output_guardrail_result.get("action") == "block":
                result["output_blocked"] = True
                result["output_block_reason"] = _extract_block_reason(output_guardrail_result)

        await _log_agent_chat_telemetry(
            tenant_id=tenant_id,
            agent_key=agent_key,
            user_role=user_role,
            user_message=user_message,
            action_taken="block" if result.get("output_blocked") else ("warn" if has_blocked else "pass"),
            latency_ms=latency_ms,
            stage="output_guardrails" if result.get("output_blocked") else "complete",
            tool_results=tool_results,
            input_guardrails=input_guardrail_result,
            output_guardrails=output_guardrail_result,
            usage=llm_data.get("usage"),
            blocked=bool(result.get("output_blocked")),
            block_reason=result.get("output_block_reason"),
        )

        # Record guardrail effectiveness so the Guardrail Metrics and Board
        # Report tabs populate. The telemetry call above feeds the Overview's
        # client-side counts; those two tabs read the *separate* guardrail_metrics
        # store (get_all_guardrails_summary), which nothing on this path wrote —
        # which is why they were empty while the Overview had data. Reuse the same
        # normalized results so guardrail/passed/action field names line up.
        #
        # record_results_batch does one *blocking* Redis write per guardrail, so
        # run it off the response path (background thread, not awaited) — it must
        # add ~0 latency to the chat/guardrail response. latency_ms above is
        # already measured, so reported guardrail latency is unaffected regardless.
        if tenant_id:
            batch = (_summarize_guardrail_payload(input_guardrail_result)
                     + _summarize_guardrail_payload(output_guardrail_result))
            if batch:
                async def _record_metrics(tid=tenant_id, b=batch):
                    try:
                        from storage.guardrail_metrics import record_results_batch
                        await asyncio.to_thread(record_results_batch, tid, b)
                    except Exception:
                        pass
                task = asyncio.create_task(_record_metrics())
                _BG_TASKS.add(task)
                task.add_done_callback(_BG_TASKS.discard)

        return result

    @app.api_route("/playground/proxy/{path:path}", methods=["GET", "POST"])
    async def playground_proxy(path: str, request: Request):
        """Proxy playground requests to a remote Shield endpoint.

        Hardened against SSRF per IEMLabs VAPT finding 8.1 (May 2026):
        X-Playground-Target is validated by core.url_safety before any
        connection attempt, redirects are disabled (would bypass the
        check), and error responses are sanitized (no upstream details
        leaked to the wire).
        """
        import logging as _logging
        import uuid as _uuid
        from core.url_safety import UnsafeURLError, same_origin_join, validate_outbound_url

        target_url_raw = request.headers.get("X-Playground-Target", "").rstrip("/")
        if not target_url_raw:
            return JSONResponse({"error": "Missing X-Playground-Target header"}, status_code=400)

        try:
            target_url = validate_outbound_url(target_url_raw, purpose="playground-proxy")
            # The path is the caller's too: the joined URL must stay on the
            # validated target's scheme, host and port.
            upstream_url = same_origin_join(target_url, path)
        except UnsafeURLError as e:
            return JSONResponse(
                {"error": "target URL rejected", "detail": str(e)},
                status_code=400,
            )

        forward_headers = {"Content-Type": "application/json"}
        if auth := request.headers.get("Authorization"):
            forward_headers["Authorization"] = auth
        if api_key := request.headers.get("X-API-Key"):
            forward_headers["X-API-Key"] = api_key
        if user_role := request.headers.get("X-User-Role"):
            forward_headers["X-User-Role"] = user_role
        if agent_key := request.headers.get("X-Agent-Key"):
            forward_headers["X-Agent-Key"] = agent_key
        if tenant_id := request.headers.get("X-Tenant-ID"):
            forward_headers["X-Tenant-ID"] = tenant_id

        request_id = _uuid.uuid4().hex[:12]
        logger = _logging.getLogger("votal.playground_proxy")
        async with httpx.AsyncClient(timeout=60.0, verify=_HTTPX_VERIFY,
                                     follow_redirects=False) as client:
            try:
                if request.method == "GET":
                    resp = await client.get(
                        upstream_url,
                        headers=forward_headers,
                    )
                else:
                    body = await request.body()
                    resp = await client.post(
                        upstream_url,
                        content=body,
                        headers=forward_headers,
                    )
                try:
                    data = resp.json()
                except Exception:
                    data = {"raw_response": resp.text[:8192], "status": resp.status_code}
                return JSONResponse(data, status_code=resp.status_code)
            except httpx.TimeoutException:
                logger.warning(f"playground-proxy {request_id}: timeout")
                return JSONResponse(
                    {"error": "upstream request timed out", "request_id": request_id},
                    status_code=504,
                )
            except Exception as e:
                logger.warning(
                    f"playground-proxy {request_id}: upstream error: {type(e).__name__}: {e}"
                )
                return JSONResponse(
                    {"error": "upstream connection failed", "request_id": request_id},
                    status_code=502,
                )

    @app.post("/playground/llm-proxy")
    async def playground_llm_proxy(request: Request):
        """Proxy LLM requests from the playground so the browser never calls LiteLLM directly.

        Hardened against SSRF and Information Disclosure per IEMLabs VAPT
        findings 8.1 and 8.3 (May 2026):

          * base_url validated by core.url_safety BEFORE the request.
            Deny-by-default: only vetted LLM-provider domains are
            reachable (the proxy attaches the bearer master_key to the
            outbound call, so an arbitrary host would exfiltrate it).
            cloud-metadata endpoints, RFC 1918, link-local, and loopback
            are also rejected as defense-in-depth. Operators extend the
            list via SHIELD_LLM_PROXY_ALLOWED_HOSTS, or set
            SHIELD_LLM_PROXY_ALLOW_ANY_HOST=1 to allow arbitrary hosts.
          * follow_redirects=False prevents a 302-to-internal bypass of
            the URL check.
          * Logging captures status + model only; the full LLM response
            (which may contain user PII or upstream secrets) is NOT
            logged.
          * Error responses return generic message + request_id; the
            real cause is in the server log so support can correlate
            without leaking internal addresses or stack traces.
        """
        import logging as _logging
        import uuid as _uuid
        from core.url_safety import UnsafeURLError, validate_proxy_base_url

        body = await request.json()
        base_url_raw = body.get("base_url", "https://api.openai.com/v1").strip().rstrip("/")
        master_key = body.get("master_key", "")
        payload = body.get("payload", {})

        try:
            base_url = validate_proxy_base_url(base_url_raw, purpose="llm-proxy")
        except UnsafeURLError as e:
            return JSONResponse(
                {"error": "LLM base_url rejected", "detail": str(e)},
                status_code=400,
            )

        headers = {"Content-Type": "application/json"}
        if master_key:
            headers["Authorization"] = f"Bearer {master_key}"

        request_id = _uuid.uuid4().hex[:12]
        logger = _logging.getLogger("votal.llm_proxy")
        logger.info(
            f"llm-proxy {request_id}: POST {base_url}/chat/completions "
            f"model={payload.get('model')!r}"
        )
        async with httpx.AsyncClient(timeout=180.0, verify=_HTTPX_VERIFY,
                                     follow_redirects=False) as client:
            try:
                resp = await client.post(
                    f"{base_url}/chat/completions",
                    json=payload,
                    headers=headers,
                )
                try:
                    data = resp.json()
                except Exception:
                    data = {"raw_response": resp.text[:8192], "status": resp.status_code}
                logger.info(
                    f"llm-proxy {request_id}: status={resp.status_code} "
                    f"resp_bytes={len(resp.content)}"
                )
                return JSONResponse(data, status_code=resp.status_code)
            except httpx.TimeoutException:
                logger.warning(f"llm-proxy {request_id}: upstream timed out")
                return JSONResponse(
                    {"error": "LLM request timed out", "request_id": request_id},
                    status_code=504,
                )
            except Exception as e:
                logger.warning(
                    f"llm-proxy {request_id}: upstream error: {type(e).__name__}: {e}"
                )
                return JSONResponse(
                    {"error": "Cannot reach LLM endpoint", "request_id": request_id},
                    status_code=502,
                )

    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    # M1: refuse multi-worker boot without shared Redis (nonces/rate-limits
    # would be per-worker, breaking security). Override with env if needed.
    @app.on_event("startup")
    async def _agent_auth_safety_check():
        try:
            from core.agent_auth_safety import verify_storage_is_multiworker_safe
            verify_storage_is_multiworker_safe()
        except ImportError:
            # New module unavailable (e.g. cryptography missing); admin
            # still boots, agent-auth tab will degrade.
            pass
        # A delegation depth limit set without parent proof bounds nothing:
        # the depth is derived from a caller-asserted parent. Say so at boot
        # rather than let an operator believe they have a control they do not.
        try:
            from core.agent_tokens import warn_if_depth_limit_is_unenforceable
            warn_if_depth_limit_is_unenforceable()
        except Exception:
            pass
        try:
            from core.agent_tokens import warn_if_allow_unbound_is_inert
            warn_if_allow_unbound_is_inert()
        except Exception:
            pass
        # Opt-in silence alerts for device agents (docs/specs/device-block-
        # and-stop-alerts.md): one sweep a minute across replicas.
        try:
            from core.dlp import device_watch
            device_watch.start()
        except Exception:
            pass
        # The tenant directory from Entra ID (docs/specs/directory-ad-sync.md):
        # due tenants every 30 s, one replica per tenant.
        try:
            from core.directory import sync as directory_sync
            directory_sync.start()
        except Exception:
            pass
        # AI inventory from identity providers (docs/specs/discovery-idp-
        # source.md): polls connected Okta and Entra sources when due.
        try:
            from core.discovery import idp_poller
            idp_poller.start()
        except Exception:
            pass

    return app


app = create_admin_app()


def admin_workers() -> int:
    """uvicorn worker processes for the admin app: WEB_CONCURRENCY, default 1
    (docs/specs/admin-event-loop.md task 1). A bad value means 1."""
    try:
        return max(1, int(os.getenv("WEB_CONCURRENCY", "1") or "1"))
    except ValueError:
        return 1


def uvicorn_options(workers: int) -> dict:
    port = int(os.getenv("PORT", "8080"))
    host = os.getenv("HOST", "0.0.0.0")
    opts = dict(host=host, port=port, proxy_headers=True,
                forwarded_allow_ips=os.getenv("FORWARDED_ALLOW_IPS", "*"))
    if workers > 1:
        opts["workers"] = workers
    return opts


if __name__ == "__main__":
    workers = admin_workers()
    opts = uvicorn_options(workers)
    print(f"Starting Votal Shield Admin on {opts['host']}:{opts['port']} ({workers} worker{'s' if workers > 1 else ''})")
    print(f"  Admin portal  → http://localhost:{opts['port']}/admin")
    print(f"  Tenant portal → http://localhost:{opts['port']}/tenant")
    if workers > 1:
        # Workers are fresh processes that import admin_app:app; they inherit
        # this flag, which turns on cross-worker cache sync and the shared auth
        # lockout. verify_storage_is_multiworker_safe refuses to start them
        # without Redis.
        os.environ["SHIELD_ADMIN_MULTIWORKER"] = "1"
        uvicorn.run("admin_app:app", **opts)
    else:
        uvicorn.run(app, **opts)
