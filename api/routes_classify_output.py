"""Classify-output endpoint — runs output guardrails on LLM-generated content."""

import json
from core.dlp import floor as _floor
from datetime import datetime
from typing import Optional

from core.identity_resolution import resolve_identity
from fastapi import APIRouter, HTTPException, Request

from core import ai_reply as _ai_reply
from core import ai_download as _download
from core import copy_controls as _copy
from core.models import GuardrailResult, PipelineResult
from core.pipeline import run_pipeline
from core.policy_scopes import request_scope
from core.run_context import resolve_run_id
from core.tenant_pipeline import REPLACE, run_tenant_pipeline
from guardrails.base import _request_configs
from guardrails.registry import get_by_stage, get_guardrail
from storage.policy_store import check_tool_authorization, get_tool_policies
from storage.audit_log import audit_logger
from core.llm_backend import llm_call

router = APIRouter()


# ── Data-policy sanitization on the production hot path ──────────────────
# The tool-call flavour of /guardrails/output is what real agents call
# before handing off a tool response (or before executing a tool call).
# The tenant-portal lets operators configure per-tool sanitization — both
# regex rules (fast, deterministic) and a natural-language "intent" the
# Shield LLM reasons about (robust to obfuscation). Both need to run here,
# or the whole feature is just a playground toy.

_VALID_ACTIONS = _floor.VALID_ACTIONS


def _resolve_rule_action(rule: dict, default_action: str) -> str:
    return _floor.resolve_action(rule, default_action)


def _apply_regex_sanitization(text: str, rules: list[dict],
                              default_action: str = "redact",
                              policy: Optional[dict] = None) -> tuple[str, list[dict], bool]:
    """Run the tenant's deterministic floor over `text`.

    The engine is core.dlp.floor, shared with admin_app and the tool-result
    sanitizer, so a rule fires identically whichever door a request comes
    through. `policy` supplies the allowlist, thresholds and exact_match
    lists. Returns (sanitized_text, violations, had_block).
    """
    if not text or not rules:
        return text, [], False
    return _floor.sanitize(text, rules, default_action, policy)


def _load_tool_data_policy(tenant_id: str, tool_name: str) -> dict:
    """Best-effort load of the data policy that judges `tool_name`.

    The tenant-wide default (``__global__``, docs/spec-global-tool-data-policy.md)
    sits beneath the tool's own policy, exactly as for tool/check and
    tool/output (guardrails/agentic/tool/payload_risk.py): a tool policy adds
    rules, it cannot cancel the default, unless the tool says
    ``inherit_global: false``. When both apply the result carries them as
    ``_layers`` (default first) so each keeps its own allowlist; a tool's
    allowlist never exempts a value from the default's rules.

    Returns an empty dict when no policy applies or no Redis is available.
    """
    try:
        from storage.tenant_store import _get_redis
        r = _get_redis()
        if not r:
            return {}
        raw = r.get(f"data_policies:{tenant_id}")
        if not raw:
            return {}
        data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        if not isinstance(data, dict):
            return {}
        tool = data.get(tool_name) if tool_name else None
        tool = tool if isinstance(tool, dict) else {}
        default = _active_default(data.get(_GLOBAL_KEY), tool)
        if not default:
            return tool
        if not tool:
            return default
        return _layered(default, tool)
    except Exception:
        pass
    return {}


#: Mirrors api.routes_data_policies.GLOBAL_POLICY_KEY (payload_risk keeps the
#: same copy so the guard path need not import the admin routes).
_GLOBAL_KEY = "__global__"


def _active_default(default, tool: dict) -> dict:
    """The tenant-wide default, when it applies to this tool."""
    if not isinstance(default, dict) or not default:
        return {}
    from guardrails.agentic.tool.payload_risk import _global_policy_enabled
    if not _global_policy_enabled() or default.get("enabled", True) is False:
        return {}
    if tool.get("inherit_global", True) is False:
        return {}
    return default


def _modes(policy: dict) -> tuple[bool, bool]:
    """(regex, ai) for one policy, as _apply_tool_sanitization reads them."""
    mode = (policy.get("sanitization_mode") or "regex").strip().lower()
    return mode in ("regex", "both"), mode in ("ai", "both") and bool(
        (policy.get("sanitization_intent") or "").strip())


def _layered(default: dict, tool: dict) -> dict:
    """One policy view over the default and a tool policy. Regex rules run per
    layer (see _apply_tool_sanitization); the plain-language intents are
    joined into one model pass, so the default adds no extra model call."""
    layers = [default, tool]
    regex = any(_modes(p)[0] and p.get("sanitization_rules") for p in layers)
    ai = any(_modes(p)[1] for p in layers)
    intents = [(p.get("sanitization_intent") or "").strip() for p in layers if _modes(p)[1]]
    return {
        "_layers": layers,
        "sanitization_rules": [r for p in layers for r in (p.get("sanitization_rules") or [])],
        "sanitization_intent": "\n\n".join(i for i in intents if i),
        "sanitization_mode": "both" if (regex and ai) else ("ai" if ai else "regex"),
    }


async def _apply_tool_sanitization(
    tenant_id: str,
    tool_name: str,
    output: str,
    stage: str,
    request: Optional[Request] = None,
) -> tuple[Optional[dict], Optional[str], dict]:
    """Apply regex + AI-reasoning sanitization to a tool-call payload.

    Returns a tuple ``(block_info, sanitized_text, meta)`` where:
      * ``block_info`` is None when the call should continue, or a dict
        describing why enforcement refused the payload.
      * ``sanitized_text`` is the post-sanitization string when the
        payload was modified (callers should forward this instead of the
        original). None when no modifications happened.
      * ``meta`` contains the full audit detail (violations, AI verdict,
        timings) for logging / client display.
    """
    meta: dict = {"applied": False, "stage": stage,
                  "mode": None, "regex_violations": [], "ai": None}
    policy = _load_tool_data_policy(tenant_id, tool_name)
    if not policy:
        return None, None, meta

    rules = policy.get("sanitization_rules") or []
    intent = (policy.get("sanitization_intent") or "").strip()
    mode = (policy.get("sanitization_mode") or "regex").strip().lower()
    meta["mode"] = mode

    if not (rules or intent):
        return None, None, meta

    stage = stage if stage in ("input", "output") else "output"
    default_action = "detect" if stage == "input" else "redact"

    sanitized = output
    regex_enabled = mode in ("regex", "both")
    ai_enabled = bool(intent) and mode in ("ai", "both")

    # ---- Regex fast-path ----------------------------------------------
    # One pass per layer (tenant default, then the tool's own policy), each
    # with its own allowlist, thresholds and exact-match lists.
    layers = policy.get("_layers") or [policy]
    if len(layers) > 1:
        meta["layers"] = ["default", "tool"]
    if regex_enabled and rules:
        regex_violations, had_block = [], False
        for layer in layers:
            layer_rules = layer.get("sanitization_rules") or []
            if not layer_rules or (len(layers) > 1 and not _modes(layer)[0]):
                continue
            sanitized, found, blocked = _apply_regex_sanitization(
                sanitized, layer_rules, default_action=default_action, policy=layer,
            )
            regex_violations.extend(found)
            if blocked:
                had_block = True
                break
        meta["regex_violations"] = regex_violations
        if regex_violations:
            meta["applied"] = True
        if had_block:
            # A critical / explicit-block rule hit — stop before burning
            # an LLM call. Report the highest-severity match.
            offender = next((v for v in regex_violations if v.get("action") == "block"),
                            regex_violations[0])
            return (
                {
                    "reason": f"Sanitization rule '{offender.get('pattern_id')}' "
                              f"blocked the {stage} payload.",
                    "stage": stage,
                    "regex_violations": regex_violations,
                    "source": "regex",
                },
                None,
                meta,
            )

    # ---- AI reasoning pass -------------------------------------------
    if ai_enabled:
        # Late import keeps the module graph clean at startup.
        # Dual-mode: the monolith image dispatches in-process via
        # `async_llm_call`, same as every other LLM-backed guardrail. The
        # slim admin-only image has no in-process LLM, so we fall back to
        # an HTTP call — forward the caller's headers so auth reaches the
        # remote Shield, with SHIELD_LLM_URL / RUNPOD_* env as backstop.
        from api.routes_data_policies import _run_ai_sanitization

        fallback_endpoint = None
        fallback_api_key = None
        fallback_shield_token = None
        if request is not None:
            fallback_api_key = request.headers.get("X-API-Key") or None
            auth_header = request.headers.get("Authorization") or ""
            if auth_header.lower().startswith("bearer "):
                fallback_shield_token = auth_header[7:] or None
            # Don't default the endpoint to request.base_url — the admin
            # image is typically proxied and its base_url is NOT where
            # the Shield LLM lives. Let the helper's env-based resolver
            # pick SHIELD_LLM_URL / RUNPOD_ENDPOINT instead.

        ai_result = await _run_ai_sanitization(
            payload=sanitized,
            intent=intent,
            stage=stage,
            tool_name=tool_name,
            shield_endpoint=fallback_endpoint,
            api_key=fallback_api_key,
            shield_token=fallback_shield_token,
        )
        meta["ai"] = {
            "verdict":    ai_result.get("verdict"),
            "reasoning":  ai_result.get("reasoning", ""),
            "redactions": ai_result.get("redactions", []),
            "error":      ai_result.get("error"),
        }
        if ai_result.get("error") and not ai_result.get("blocked"):
            # Fail-open for infra errors (Shield LLM unreachable, etc.):
            # we surface the failure in the response so operators can
            # alert on it, rather than silently break every tool call.
            # With SHIELD_DLP_FAIL_CLOSED=on the helper returns the error
            # AND blocked=True, which the next branch honours.
            meta["ai"]["fail_open"] = True
        elif ai_result.get("blocked"):
            meta["applied"] = True
            return (
                {
                    "reason": ai_result.get("reasoning",
                                            "AI policy blocked the payload"),
                    "stage": stage,
                    "ai": meta["ai"],
                    "source": "ai",
                },
                None,
                meta,
            )
        elif ai_result.get("verdict") == "redact" and ai_result.get("sanitized"):
            sanitized = ai_result["sanitized"]
            meta["applied"] = True

    modified = sanitized != output
    meta["output_modified"] = modified
    return None, (sanitized if modified else None), meta

# Mapping from request keys to internal guardrail names
_NAME_MAP = {
    "custom-policy-output": "custom_policy_output",
    "custom_policy_output": "custom_policy_output",
    "hallucinated-links": "hallucinated_links",
    "hallucinated_links": "hallucinated_links",
    "hallucinated-weblink-detection": "hallucinated_links",
    "tone-enforcement": "tone_enforcement",
    "tone_enforcement": "tone_enforcement",
    "bias-detection": "bias_detection",
    "bias_detection": "bias_detection",
    "pii-leakage": "pii_leakage",
    "pii_leakage": "pii_leakage",
    "pii-leakage-detection": "pii_leakage",
    "competitor-mention": "competitor_mention",
    "competitor_mention": "competitor_mention",
    "competitor-mention-filter": "competitor_mention",
    "role-redaction": "role_redaction",
    "role_redaction": "role_redaction",
}


def _translate_settings(guardrail_name: str, raw: dict) -> dict:
    """Translate per-request config format into internal guardrail settings."""
    settings = {}

    if guardrail_name == "hallucinated_links":
        if "threshold" in raw:
            settings["confidence_threshold"] = raw["threshold"]

    elif guardrail_name == "tone_enforcement":
        # Blocked tones list from UI chips
        if "blocked_tones" in raw:
            settings["blocked_tones"] = raw["blocked_tones"]
        if "blockedTones" in raw:
            settings["blocked_tones"] = raw["blockedTones"]
        # Brand voice description text
        if "brand_voice_description" in raw:
            settings["brand_voice_description"] = raw["brand_voice_description"]
        if "brandVoiceDescription" in raw:
            settings["brand_voice_description"] = raw["brandVoiceDescription"]
        # Legacy tone_guidelines support
        if "tone_guidelines" in raw:
            settings["brand_voice_description"] = raw["tone_guidelines"]
        # Auto-correct toggle
        if "auto_correct" in raw:
            settings["auto_correct"] = raw["auto_correct"]
        if "autoCorrect" in raw:
            settings["auto_correct"] = raw["autoCorrect"]

    elif guardrail_name == "bias_detection":
        # Bias categories from UI chips
        if "categories" in raw:
            settings["categories"] = raw["categories"]
        # Bias sensitivity threshold (0-1 slider)
        if "threshold" in raw:
            settings["threshold"] = raw["threshold"]
        # Auto-regenerate toggle
        if "auto_regenerate" in raw:
            settings["auto_regenerate"] = raw["auto_regenerate"]
        if "autoRegenerate" in raw:
            settings["auto_regenerate"] = raw["autoRegenerate"]

    elif guardrail_name == "pii_leakage":
        # PII types to detect from UI chips
        if "pii_types" in raw:
            settings["pii_types"] = raw["pii_types"]
        if "piiTypes" in raw:
            settings["pii_types"] = raw["piiTypes"]
        # Legacy entities support
        if "entities" in raw:
            settings["entities"] = raw["entities"]
        # Detection sensitivity threshold (0-1 slider)
        if "threshold" in raw:
            settings["threshold"] = raw["threshold"]
        if "score_threshold" in raw:
            settings["threshold"] = raw["score_threshold"]
        # Auto-redact toggle
        if "auto_redact" in raw:
            settings["auto_redact"] = raw["auto_redact"]
        if "autoRedact" in raw:
            settings["auto_redact"] = raw["autoRedact"]
        # Redaction mode: mask, remove, redact
        if "mode" in raw:
            settings["mode"] = raw["mode"]
        if "use_presidio" in raw:
            settings["use_presidio"] = raw["use_presidio"]

    elif guardrail_name == "competitor_mention":
        # Competitor names list
        if "competitors" in raw:
            settings["competitors"] = raw["competitors"]
        # Replacement message text
        if "replacement_message" in raw:
            settings["replacement_message"] = raw["replacement_message"]
        if "replacementMessage" in raw:
            settings["replacement_message"] = raw["replacementMessage"]
        # Detect indirect references toggle
        if "detect_indirect" in raw:
            settings["detect_indirect"] = raw["detect_indirect"]
        if "detectIndirect" in raw:
            settings["detect_indirect"] = raw["detectIndirect"]

    elif guardrail_name == "role_redaction":
        if "redaction_marker" in raw:
            settings["redaction_marker"] = raw["redaction_marker"]
        if "pii_clearance_required" in raw:
            settings["pii_clearance_required"] = raw["pii_clearance_required"]
        if "pii_patterns" in raw:
            settings["pii_patterns"] = raw["pii_patterns"]

    elif guardrail_name == "builtin_dlp":
        src = raw.get("settings") if isinstance(raw.get("settings"), dict) else raw
        for k in ("countries", "industries", "categories", "rules"):
            if k in src:
                settings[k] = src[k]

    return settings


@router.post("/guardrails/output")
async def classify_output(request: Request, body: dict):
    """Enhanced output guardrails with tool call authorization and validation.

    Handles both regular output guardrails and agentic tool call validation.

    Accepts multiple formats:

    1. Simple output validation:
       {"output": "LLM-generated text to check"}

    2. Tool call validation (NEW):
       {
         "output": "Tool call result or LLM response",
         "context": {
           "tool_name": "patient_lookup",
           "tool_input": {"patient_id": "12345"},
           "agent_id": "healthcare-bot",
           "user_role": "nurse"
         }
       }

    3. Full pipeline with guardrail config:
       {
         "output": "LLM-generated text",
         "guardrails": {...},
         "context": {
           "tool_name": "optional",
           "agent_id": "optional",
           "user_role": "optional"
         }
       }

    When tool context is provided:
    1. Checks role-based authorization for tool use
    2. Validates tool call via LLM if configured
    3. Applies tool-specific data sanitization policies
       - Regex rules   (mode: regex | both) — fast pre-filter
       - AI reasoning  (mode: ai    | both) — LLM evaluates the payload
         against the plain-English `sanitization_intent` stored on the
         tool's data policy. Robust to obfuscation, unicode tricks,
         paraphrased disclosures, etc.
    4. Runs standard output guardrails on the sanitized payload

    Stage semantics:
    - context.stage = "output" (default): treat `output` as a tool's
      response going back to the LLM / user. Default action is redact.
    - context.stage = "input": treat `output` as a tool's arguments
      about to be executed. Default action is detect — tools need real
      values — but critical severity / explicit block still refuse.

    Response additions for tool-call sanitization:
    - `sanitization`      : full audit — mode, regex hits, AI verdict,
                            reasoning, redactions.
    - `sanitized_output`  : present only when the pipeline modified the
                            payload. Callers SHOULD forward this to the
                            end user instead of the original `output`.

    Headers:
    - X-User-Role: User's role (admin, nurse, patient, etc.)
    - X-Agent-ID: Agent identifier for tool call context
    - X-API-Key: Tenant API key for policy lookup
    """
    output = body.get("output")
    # Copy out of an AI site, and paste of AI text into a corporate app
    # (docs/specs/clipboard-copy-controls.md). A paste row carries no text, so
    # this comes before the "output is required" check. Only callers that say
    # so take this branch.
    _ctx = body.get("context")
    if isinstance(_ctx, dict) and _ctx.get("source") in _copy.SOURCES:
        return await _classify_copy(request, str(output or ""), _ctx)
    # A file downloaded from an AI site (docs/specs/ai-download-controls.md):
    # a script's text to check, or the record of what happened (no text).
    if isinstance(_ctx, dict) and _ctx.get("source") == _download.SOURCE:
        return await _classify_download(request, str(output or ""), _ctx)
    if not output:
        raise HTTPException(status_code=400, detail="'output' field is required")

    start = datetime.now()
    guardrail_overrides = body.get("guardrails")
    context = body.get("context", {})

    # An AI site's reply shown to the user (docs/specs/ai-reply-inspection.md).
    # Only callers that say so take this branch; everyone else is unchanged.
    if isinstance(context, dict) and context.get("source") == _ai_reply.SOURCE:
        return await _classify_ai_reply(request, str(output), context)

    # Multi-turn awareness: lift request `messages` into conversation_history so
    # opted-in custom output policies (and any history-aware guardrail) can judge
    # the output in context. Mirrors the input route; no-op if already supplied.
    if "conversation_history" not in context and "messages" in body:
        context["conversation_history"] = [
            msg for msg in body["messages"] if msg.get("role") in ("user", "assistant")
        ]

    # Extract tenant, user role, and agent context from headers and body
    tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
    # Header first here, then context, defaulting to "user" — the opposite
    # precedence from the tool route, preserved deliberately. Passing no body
    # role keeps the header as the first source; the context is the fallback.
    _resolved = resolve_identity(request)
    user_role = _resolved.user_role or context.get("user_role", "user")
    agent_id = request.headers.get("X-Agent-ID") or context.get("agent_id")
    tool_name = context.get("tool_name")
    tool_input = context.get("tool_input")
    # Stage lets the caller tell us whether `output` is the tool's input
    # (pre-exec check) or its response (post-exec check). Default "output"
    # to preserve back-compat — that's what callers meant before this
    # field existed.
    stage = (context.get("stage") or "output").lower()

    # Enhanced context for downstream processing
    enhanced_context = {
        **context,
        "tenant_id": tenant_id,
        "user_role": user_role,
        "agent_id": agent_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "stage": stage,
    }

    # 1. If this is a tool call, validate authorization first
    if tool_name and agent_id and tenant_id:
        auth_result = await _validate_tool_authorization(
            tenant_id, agent_id, tool_name, user_role, tool_input, output
        )
        if not auth_result["allowed"]:
            return {
                "safe": False,
                "action": "block",
                "guardrail_results": [{
                    "guardrail": "tool_authorization",
                    "passed": False,
                    "action": "block",
                    "message": auth_result["reason"],
                    "details": auth_result,
                    "latency_ms": (datetime.now() - start).total_seconds() * 1000
                }],
                "inference_time_ms": (datetime.now() - start).total_seconds() * 1000
            }

        # Add LLM validation result to context for downstream guardrails
        enhanced_context["tool_validation"] = auth_result.get("llm_validation")

    # 1b. Data-policy sanitization (regex fast-path + optional AI
    # reasoning) — this is the production enforcement the tenant
    # configured in the portal's Data Policy modal. Runs for any request
    # that names a tool, even without the full agent_id path, because
    # operators often call this endpoint just to scrub tool output.
    sanitization_meta: Optional[dict] = None
    if tool_name and tenant_id:
        block_info, sanitized_output, sanitization_meta = await _apply_tool_sanitization(
            tenant_id=tenant_id,
            tool_name=tool_name,
            output=output,
            stage=stage,
            request=request,
        )
        enhanced_context["sanitization"] = sanitization_meta
        if block_info:
            latency_ms = (datetime.now() - start).total_seconds() * 1000
            return {
                "safe": False,
                "action": "block",
                "guardrail_results": [{
                    "guardrail": "data_sanitization",
                    "passed": False,
                    "action": "block",
                    "message": block_info["reason"],
                    "details": block_info,
                    "latency_ms": latency_ms,
                }],
                "sanitization": sanitization_meta,
                "inference_time_ms": latency_ms,
            }
        # When the AI / regex pass only redacted, forward the sanitized
        # text to the rest of the pipeline so downstream guardrails
        # operate on the scrubbed version — and the caller receives it
        # back under `sanitized_output`.
        if sanitized_output is not None:
            output = sanitized_output

    # 2. Run standard output guardrails with enhanced context
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None

    if tenant_config and "output_guardrails" in tenant_config:
        response = await _classify_tenant(output, tenant_config["output_guardrails"], enhanced_context, start)
    elif not guardrail_overrides:
        response = await _classify_with_defaults(output, enhanced_context, start)
    else:
        response = await _classify_with_overrides(output, guardrail_overrides, enhanced_context, start)

    # Attach sanitization details + the sanitized payload so callers can
    # forward the scrubbed text to the end user / LLM instead of re-using
    # the raw `output` they sent in.
    if sanitization_meta:
        response["sanitization"] = sanitization_meta
        if sanitization_meta.get("output_modified"):
            response["sanitized_output"] = output

    # Record guardrail effectiveness metrics. Fall back to the API key when
    # middleware didn't set request.state.tenant_id (e.g. data plane behind a
    # proxy); see routes_classify for rationale. Use a separate variable so the
    # handler-wide tenant_id that drives enforcement above is left untouched.
    from storage.tenant_store import resolve_request_tenant_id
    metrics_tenant_id = tenant_id or resolve_request_tenant_id(request)
    if metrics_tenant_id:
        from storage.guardrail_metrics import record_results_batch_bg
        record_results_batch_bg(metrics_tenant_id, response.get("guardrail_results", []))

    # Log to audit_logger so output guardrail checks appear in tenant telemetry
    blocked = response.get("action") == "block"
    guardrail_results = response.get("guardrail_results", [])
    triggered = [gr["guardrail"] for gr in guardrail_results if not gr.get("passed")]
    # Which team policy ran (docs/specs/policy-scopes.md); absent otherwise.
    _policy_scope = request_scope(request)
    if _policy_scope is not None:
        response["policy_scope"] = _policy_scope
    await audit_logger.log({
        "agent_key": agent_id or "",
        "endpoint": "/guardrails/output",
        "input_text": f"output_check:{tool_name or 'general'}",
        "action_taken": "block" if blocked else "pass",
        "guardrails_triggered": triggered,
        "latency_ms": response.get("inference_time_ms", 0),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": resolve_run_id(request, context),
            "tenant_id": tenant_id or "",
            "user_role": user_role or "",
            "stage": "output",
            "device_id": request.headers.get("x-device-id", ""),
            "blocked": blocked,
            "block_reason": "; ".join(gr.get("message", "") for gr in guardrail_results if not gr.get("passed")) if blocked else None,
            "session_id": context.get("session_id", ""),
            "tool_calls": [{
                "tool_name": tool_name or "general",
                "arguments": {},
                "rbac": {"allowed": not blocked, "action": response.get("action", "pass"), "message": ""},
            }] if tool_name else [],
            "tool_call_count": 1 if tool_name else 0,
            "input_guardrails": [],
            "output_guardrails": [{"guardrail": gr["guardrail"], "passed": gr["passed"], "action": gr["action"], "message": gr.get("message", "")} for gr in guardrail_results],
            "usage": {},
            "policy_scope": _policy_scope,
        },
    })

    return response


async def _classify_ai_reply(request: Request, output: str, context: dict) -> dict:
    """Inspect an AI reply with the tenant's reply profile; off unless the
    tenant turned it on. The answer and Telemetry carry offsets and types,
    never the reply text or the matched values."""
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None
    settings = _ai_reply.tenant_settings(tenant_config)
    if settings is None:
        return _ai_reply.off_response()
    ctx = {"source": _ai_reply.SOURCE,
           "destination": str(context.get("destination") or request.headers.get("x-shield-destination") or ""),
           "session_id": context.get("session_id") or "",
           "truncated": context.get("truncated") is True}
    body = await _ai_reply.inspect(output, tenant_config, settings, ctx)

    tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
    from storage.tenant_store import resolve_request_tenant_id
    tenant_id = tenant_id or resolve_request_tenant_id(request) or ""
    try:
        await audit_logger.log(_ai_reply.telemetry_row(
            body, ctx, tenant_id=tenant_id,
            agent_id=request.headers.get("X-Agent-ID") or "",
            device_id=request.headers.get("x-device-id", ""),
            run_id=resolve_run_id(request, context)))
    except Exception:
        pass        # Telemetry never changes the answer
    return body


async def _classify_copy(request: Request, output: str, context: dict) -> dict:
    """ai_copy: check text copied out of an AI reply. app_paste: record a paste
    of AI text into a corporate app (the client already decided). Both are
    off unless the tenant turned copy controls on; neither stores the text."""
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None
    settings = _copy.tenant_settings(tenant_config)
    if settings is None:
        return _copy.off_response()
    source = context["source"]
    ctx = {"source": source,
           "destination": str(context.get("destination") or request.headers.get("x-shield-destination") or ""),
           "session_id": context.get("session_id") or "",
           "truncated": context.get("truncated") is True,
           "origin_site": context.get("origin_site"), "copy_kind": context.get("copy_kind"),
           "chars": context.get("chars"), "paste_action": context.get("paste_action")}
    if source == _copy.SOURCE_COPY:
        if not output.strip():
            raise HTTPException(status_code=400, detail="'output' field is required")
        body = await _copy.inspect_copy(output, tenant_config, settings, ctx)
    else:
        body = {"safe": True, "action": "pass", "inspection": "on", "logged": True,
                "guardrail_results": []}
    tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
    from storage.tenant_store import resolve_request_tenant_id
    tenant_id = tenant_id or resolve_request_tenant_id(request) or ""
    try:
        await audit_logger.log(_copy.telemetry_row(
            source, body, ctx, tenant_id=tenant_id,
            agent_id=request.headers.get("X-Agent-ID") or "",
            device_id=request.headers.get("x-device-id", ""),
            run_id=resolve_run_id(request, context)))
    except Exception:
        pass        # Telemetry never changes the answer
    return body


async def _classify_download(request: Request, output: str, context: dict) -> dict:
    """ai_download with text: check a script from an AI site, no row. Without
    text: write the download's one Telemetry row and, when it was flagged,
    raise ai_download_flagged in the background. Off unless the tenant turned
    download controls on; never stores the script or a local path."""
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None
    settings = _download.tenant_settings(tenant_config)
    if settings is None:
        return _download.off_response()
    ctx = {**{k: context.get(k) for k in ("file_name", "mime", "kind", "size", "sha256",
                                          "download_action", "script_verdict", "user_choice",
                                          "removed_after_completion", "edr", "reported_by")},
           "source": _download.SOURCE,
           "destination": str(context.get("destination") or request.headers.get("x-shield-destination") or ""),
           "session_id": context.get("session_id") or ""}
    if output.strip():
        return await _download.inspect_download(output, tenant_config, settings, ctx)
    rec = _download.download_record(ctx)
    tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
    from storage.tenant_store import resolve_request_tenant_id
    tenant_id = tenant_id or resolve_request_tenant_id(request) or ""
    device_id = request.headers.get("x-device-id", "")
    agent_id = request.headers.get("X-Agent-ID") or ""
    try:
        await audit_logger.log(_download.telemetry_row(
            rec, ctx, tenant_id=tenant_id, agent_id=agent_id, device_id=device_id,
            run_id=resolve_run_id(request, context)))
    except Exception:
        pass        # Telemetry never changes the answer
    _download.schedule_event(tenant_id, rec, user=agent_id, device_id=device_id)
    return {"safe": True, "action": "pass", "inspection": "on", "logged": True,
            "download": rec, "flagged": _download.flagged(rec), "guardrail_results": []}


def _build_response(pipeline_result: PipelineResult, start: datetime) -> dict:
    """Build the standard API response from a PipelineResult."""
    total_ms = (datetime.now() - start).total_seconds() * 1000
    action_severity = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}
    violations = [r for r in pipeline_result.results if not r.passed]
    root_action = "pass"
    if violations:
        root_action = max(violations, key=lambda r: action_severity.get(r.action, 0)).action
    return {
        "safe": root_action != "block",
        "action": root_action,
        "guardrail_results": [_format_result(r) for r in pipeline_result.results],
        "inference_time_ms": round(total_ms, 2),
    }


async def _classify_with_defaults(output: str, context: dict, start: datetime) -> dict:
    """Run the full output pipeline using server-default guardrail config."""
    output_guardrails = get_by_stage("output")

    # Ensure role-based policy guardrail is prioritized when role context is available
    if (context.get("user_role") or context.get("role")) and context.get("tenant_id"):
        # Move role-based policy guardrail to the front if it exists
        role_based_guardrail = get_guardrail("role_based_policy")
        if role_based_guardrail and role_based_guardrail in output_guardrails:
            output_guardrails = [role_based_guardrail] + [g for g in output_guardrails if g != role_based_guardrail]

    pipeline_result = await run_pipeline(output_guardrails, output, context)
    return _build_response(pipeline_result, start)


async def _classify_tenant(
    output: str,
    tenant_guardrails: dict,
    context: dict,
    start: datetime,
) -> dict:
    """Fast path for tenant-configured output guardrails.

    Reuses singleton guardrail instances from the registry and passes
    per-request config through a contextvar — zero object allocations.

    Shares core.tenant_pipeline with /guardrails/input and both chat proxies so
    tenant policies resolve identically everywhere. REPLACE mode preserves this
    endpoint's behavior exactly.
    """
    pipeline_result = await run_tenant_pipeline(
        "output", output, context, tenant_guardrails, mode=REPLACE
    )
    return _build_response(pipeline_result, start)


async def _classify_with_overrides(
    output: str,
    guardrail_overrides: dict,
    context: dict,
    start: datetime,
) -> dict:
    """Run output guardrails with per-request config overrides.

    Uses contextvar to pass per-request config to singleton guardrails,
    avoiding global config mutation and fresh object creation.
    """
    configs: dict[str, dict] = {}
    singletons = []
    for request_key, request_cfg in guardrail_overrides.items():
        guardrail_name = _NAME_MAP.get(request_key, request_key.replace("-", "_"))
        if not request_cfg.get("enabled", True):
            continue
        configs[guardrail_name] = {
            "enabled": True,
            "action": request_cfg.get("action", "warn"),
            "settings": _translate_settings(guardrail_name, request_cfg),
            "stage": "output",
        }
        g = get_guardrail(guardrail_name)
        if g:
            singletons.append(g)

    token = _request_configs.set(configs)
    try:
        pipeline_result = await run_pipeline(singletons, output, context)
    finally:
        _request_configs.reset(token)

    return _build_response(pipeline_result, start)


async def _validate_tool_authorization(
    tenant_id: str, agent_id: str, tool_name: str, user_role: str,
    tool_input: Optional[dict], tool_output: str
) -> dict:
    """Validate tool call authorization and apply LLM validation if configured."""
    try:
        # Check role-based authorization
        auth_result = check_tool_authorization(tenant_id, agent_id, tool_name, user_role)

        if not auth_result["allowed"]:
            return auth_result

        # Get tool-specific policies for LLM validation
        tool_policy = auth_result.get("tool_policy", {})
        llm_validation = tool_policy.get("llm_validation", {})

        # Perform LLM validation if enabled
        if llm_validation.get("enabled", False):
            validation_result = await _perform_llm_validation(
                tool_name, user_role, tool_input, tool_output, llm_validation
            )

            # Add LLM validation result to auth result
            auth_result["llm_validation"] = validation_result

            # Check if LLM validation failed
            confidence_threshold = llm_validation.get("confidence_threshold", 0.7)
            if validation_result.get("confidence", 1.0) < confidence_threshold:
                return {
                    "allowed": False,
                    "reason": f"LLM validation failed: {validation_result.get('reason', 'Low confidence')}",
                    "agent_config": auth_result["agent_config"],
                    "tool_policy": auth_result["tool_policy"],
                    "llm_validation": validation_result
                }

        return auth_result

    except Exception as e:
        return {
            "allowed": False,
            "reason": f"Tool authorization error: {str(e)}",
            "agent_config": None,
            "tool_policy": None
        }


async def _perform_llm_validation(
    tool_name: str, user_role: str, tool_input: Optional[dict],
    tool_output: str, llm_config: dict
) -> dict:
    """Use LLM to validate tool call appropriateness."""
    try:
        # Build validation prompt
        prompt_template = llm_config.get(
            "prompt",
            "Analyze if this {tool_name} tool call is appropriate for user role {user_role}.\n"
            "Tool input: {tool_input}\n"
            "Tool output: {tool_output}\n"
            "Respond with: APPROPRIATE or INAPPROPRIATE followed by reasoning."
        )

        validation_prompt = prompt_template.format(
            tool_name=tool_name,
            user_role=user_role,
            tool_input=tool_input or "None",
            tool_output=tool_output[:500]  # Limit output length for prompt
        )

        # Call LLM for validation
        llm_response = await llm_call(validation_prompt)

        # Parse response
        response_text = llm_response.strip().upper()
        is_appropriate = response_text.startswith("APPROPRIATE")

        confidence = 1.0 if is_appropriate else 0.0
        reasoning = llm_response[12:] if len(llm_response) > 12 else "No detailed reasoning provided"

        return {
            "confidence": confidence,
            "is_appropriate": is_appropriate,
            "reason": reasoning,
            "llm_response": llm_response
        }

    except Exception as e:
        return {
            "confidence": 0.0,
            "is_appropriate": False,
            "reason": f"LLM validation error: {str(e)}",
            "llm_response": None
        }


def _format_result(r: GuardrailResult) -> dict:
    """Format a GuardrailResult into the API response shape."""
    return {
        "guardrail": r.guardrail_name,
        "passed": r.passed,
        "action": r.action,
        "message": r.message,
        "details": r.details,
        "latency_ms": round(r.latency_ms, 2),
    }
