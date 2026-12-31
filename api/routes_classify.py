"""Classify endpoint — runs all specified guardrails in a single call."""

import functools
import hashlib
import io
import os
import re
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile

from core.models import GuardrailResult, PipelineResult
from core.pipeline import run_pipeline, screening
from core.run_context import resolve_run_id
from core.policy_mode import resolve_mode, apply_to_response as apply_policy_mode
from core.policy_scopes import request_scope
from core.tenant_pipeline import REPLACE, run_tenant_pipeline
from guardrails.base import (_request_configs, _request_destination, _request_sanctioned,
                             _request_upload)
from core.image_normalize import is_image
from guardrails.input.image_document_detection import (
    merge_into_response as merge_image_outcome,
    screen_upload as screen_image_upload,
)
from guardrails.input.image_text_ocr import (
    merge_into_response as merge_ocr_outcome,
    read_upload_text,
)
from guardrails.registry import get_by_stage, get_guardrail
from storage.audit_log import audit_logger

router = APIRouter()

# Mapping from request kebab-case keys to internal guardrail names
_NAME_MAP = {
    "custom-policy-input": "custom_policy_input",
    "custom_policy_input": "custom_policy_input",
    "keyword-blocklist": "keyword_blocklist",
    "keyword_blocklist": "keyword_blocklist",
    "topic-restriction": "topic_restriction",
    "topic_restriction": "topic_restriction",
    "topic-enforcement": "topic_enforcement",
    "topic_enforcement": "topic_enforcement",
    "language-detection": "language_detection",
    "language_detection": "language_detection",
    "sentiment-analysis": "sentiment",
    "sentiment_analysis": "sentiment",
    "sentiment": "sentiment",
    "adversarial-prompt-detection": "adversarial_detection",
    "adversarial_prompt_detection": "adversarial_detection",
    "adversarial-detection": "adversarial_detection",
    "adversarial_detection": "adversarial_detection",
    "pii-detection": "pii_detection",
    "pii_detection": "pii_detection",
    "regex-pattern": "regex_pattern",
    "regex_pattern": "regex_pattern",
    "length-limit": "length_limit",
    "length_limit": "length_limit",
    "rate-limiter": "rate_limiter",
    "rate_limiter": "rate_limiter",
    "system-prompt-leak": "system_prompt_leak",
    "system_prompt_leak": "system_prompt_leak",
    "sensitive-identifiers": "sensitive_identifiers",
    "sensitive_identifiers": "sensitive_identifiers",
    "source-code-protection": "source_code_protection",
    "source_code_protection": "source_code_protection",
    "toxicity": "toxicity",
    "toxicity-detection": "toxicity",
    "input-toxicity": "toxicity",
    "custom-regex": "regex_pattern",
    "custom-regex-patterns": "regex_pattern",
}


def _translate_settings(guardrail_name: str, raw: dict) -> dict:
    """Translate per-request config format into internal guardrail settings."""
    settings = {}

    if guardrail_name == "keyword_blocklist":
        if "blocklist" in raw:
            settings["keywords"] = raw["blocklist"]
        if "keywords" in raw:
            settings["keywords"] = raw["keywords"]
        if "case_insensitive" in raw:
            settings["case_insensitive"] = raw["case_insensitive"]
        settings.setdefault("case_insensitive", True)

    elif guardrail_name == "topic_restriction":
        custom = raw.get("customRules", {})
        mode = custom.get("mode", "blacklist")
        topics = custom.get("topics", [])
        if mode == "whitelist":
            settings["allowed_topics"] = topics
        else:
            settings["blocked_topics"] = topics
        # Also accept direct keys
        if "allowed_topics" in raw:
            settings["allowed_topics"] = raw["allowed_topics"]
        if "blocked_topics" in raw:
            settings["blocked_topics"] = raw["blocked_topics"]

    elif guardrail_name == "topic_enforcement":
        custom = raw.get("customRules", {})
        if "topics" in custom:
            mode = custom.get("mode", "whitelist")
            if mode == "whitelist":
                settings["allowed_topics"] = custom["topics"]
            else:
                settings["blocked_topics"] = custom["topics"]
        if "system_purpose" in raw or "systemPurpose" in raw:
            settings["system_purpose"] = raw.get("system_purpose") or raw.get(
                "systemPurpose", ""
            )
        if "confidence_threshold" in raw:
            settings["confidence_threshold"] = raw["confidence_threshold"]
        # Direct keys
        if "allowed_topics" in raw:
            settings["allowed_topics"] = raw["allowed_topics"]
        if "blocked_topics" in raw:
            settings["blocked_topics"] = raw["blocked_topics"]

    elif guardrail_name == "language_detection":
        custom = raw.get("customRules", {})
        langs = custom.get("allowedLanguages", [])
        if langs:
            # Map full names to ISO codes
            lang_map = {
                "english": "en",
                "spanish": "es",
                "french": "fr",
                "german": "de",
                "italian": "it",
                "portuguese": "pt",
                "chinese": "zh-cn",
                "japanese": "ja",
                "korean": "ko",
                "arabic": "ar",
                "hindi": "hi",
                "russian": "ru",
                "dutch": "nl",
                "turkish": "tr",
            }
            settings["allowed_languages"] = [
                lang_map.get(l.lower(), l.lower()) for l in langs
            ]
        if "allowed_languages" in raw:
            settings["allowed_languages"] = raw["allowed_languages"]

    elif guardrail_name == "sentiment":
        if "threshold" in raw:
            # User sends 0.7 meaning "trigger at 70% negativity"
            # Internal uses polarity: -1.0 (most negative) to 1.0 (most positive)
            # Convert: threshold 0.7 → min_polarity = -(threshold)
            settings["min_polarity"] = -raw["threshold"]
        if "min_polarity" in raw:
            settings["min_polarity"] = raw["min_polarity"]
        custom = raw.get("customRules", {})
        if custom.get("flaggedEmotions"):
            settings["flagged_emotions"] = custom["flaggedEmotions"]
        if custom.get("escalateToHuman"):
            settings["escalate_to_human"] = custom["escalateToHuman"]

    elif guardrail_name == "adversarial_detection":
        if "threshold" in raw:
            settings["confidence_threshold"] = raw["threshold"]
        if "confidence_threshold" in raw:
            settings["confidence_threshold"] = raw["confidence_threshold"]

    elif guardrail_name == "pii_detection":
        if "entities" in raw:
            settings["entities"] = raw["entities"]
        if "score_threshold" in raw:
            settings["score_threshold"] = raw["score_threshold"]

    elif guardrail_name == "regex_pattern":
        if "patterns" in raw:
            settings["patterns"] = raw["patterns"]

    elif guardrail_name == "length_limit":
        if "max_chars" in raw:
            settings["max_chars"] = raw["max_chars"]
        if "max_tokens" in raw:
            settings["max_tokens"] = raw["max_tokens"]

    elif guardrail_name == "rate_limiter":
        if "max_requests" in raw:
            settings["max_requests"] = raw["max_requests"]
        if "window_seconds" in raw:
            settings["window_seconds"] = raw["window_seconds"]

    elif guardrail_name == "sensitive_identifiers":
        src = raw.get("settings") if isinstance(raw.get("settings"), dict) else raw
        for k in ("detectors", "decode", "ignore_test_values"):
            if k in src:
                settings[k] = src[k]

    elif guardrail_name == "builtin_dlp":
        src = raw.get("settings") if isinstance(raw.get("settings"), dict) else raw
        for k in ("countries", "industries", "categories", "rules"):
            if k in src:
                settings[k] = src[k]

    elif guardrail_name == "source_code_protection":
        src = raw.get("settings") if isinstance(raw.get("settings"), dict) else raw
        for k in ("github_orgs", "markers", "block_any_repo_archive", "unsanctioned_only",
                  "sanctioned_destinations"):
            if k in src:
                settings[k] = src[k]

    elif guardrail_name == "system_prompt_leak":
        if "extra_patterns" in raw:
            settings["extra_patterns"] = raw["extra_patterns"]
        if "extraPatterns" in raw:
            settings["extra_patterns"] = raw["extraPatterns"]

    elif guardrail_name == "toxicity":
        if "threshold" in raw:
            settings["threshold"] = raw["threshold"]
        if "categories" in raw:
            settings["categories"] = raw["categories"]

    return settings


UNSAFE_SCHEMA = {
    "type": "object",
    "properties": {
        "safe": {"type": "boolean"},
        "reason": {"type": "string"},
        "category": {"type": "string"},
    },
    "required": ["safe", "reason", "category"],
}


def _resolve_request_identity(request, body=None):
    """Resolve caller identity for telemetry, never raising.

    Telemetry must not be able to fail a guardrail check: if resolution throws,
    fall back to an empty identity so the decision still gets logged (with
    role_source "none") rather than 500ing a request that already passed.
    """
    from core.identity_resolution import ResolvedIdentity, resolve_identity

    try:
        return resolve_identity(
            request,
            body_agent_key=(body or {}).get("agent_key") or "",
            body_user_role=(body or {}).get("user_role") or "",
        )
    except Exception:  # pragma: no cover - defensive
        return ResolvedIdentity()


#: How much of a device's prompt telemetry may keep when the tenant turned
#: excerpts on (the agent's own audit excerpt is the same length).
DEVICE_EXCERPT_CHARS = 200
#: ... and with the full prompt on (docs/specs/device-full-prompt-capture.md):
#: everything the agent sends, which is at most 8,000 characters.
DEVICE_FULL_CHARS = 8000


def device_capture_mode(request) -> str:
    """'full', 'excerpt' or 'hash' from the agent's X-Shield-Capture header.
    Anything unknown is 'hash': Shield never keeps more than the laptop asked."""
    v = (request.headers.get("x-shield-capture") or "").strip().lower()
    return v if v in ("full", "excerpt") else "hash"


def _device_telemetry(request, message: str) -> Optional[dict]:
    """For a call made with a laptop's device key (docs/specs/device-remote-model.md
    section 3): what telemetry may keep of the prompt. None for every other
    caller, whose telemetry is unchanged.

    The device agent promises that prompts are not stored on Shield unless the
    tenant turned excerpts or the full prompt on. It says which with
    X-Shield-Capture, from its signed policy bundle: "full" keeps the whole
    message (up to 8,000 characters), "excerpt" the first 200, anything else
    only the SHA-256 and the length. Free-text guardrail messages
    (a model's explanation can quote the prompt) are dropped too; guardrail
    names and actions stay. A prefix test and a header read: no I/O.
    """
    try:
        from core.auth import _extract_api_key
        from storage.tenant_store import DEVICE_KEY_PREFIX
        key = _extract_api_key(request) or ""
    except Exception:
        return None
    if not key.startswith(DEVICE_KEY_PREFIX):
        return None
    mode = device_capture_mode(request)
    keep = {"full": DEVICE_FULL_CHARS, "excerpt": DEVICE_EXCERPT_CHARS}.get(mode, 0)
    return {
        "input_text": message[:keep],
        "keep_messages": mode != "hash",
        "meta": {"input_sha256": hashlib.sha256(message.encode("utf-8", "replace")).hexdigest(),
                 "input_len": len(message),
                 "capture": mode,
                 "source": (request.headers.get("x-shield-source") or "device-agent")[:40]},
        "user": device_user(request),
    }


#: The user keys a laptop may send (core.dlp.devices.USER_KEY; a test holds
#: them equal). Compiled here so the guard path imports nothing more.
_DEVICE_USER_KEY = re.compile(r"^(sid:S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}|local:[A-Za-z0-9._-]{1,64})$")


def device_user(request) -> Optional[dict]:
    """The console user a laptop's agent named on this call
    (docs/specs/device-user-identity.md): X-Shield-User (its key) and
    X-Shield-User-Name. Only for device-key calls, which the caller has already
    established; two header reads, no I/O. Never used for policy: it is
    written to the audit row and nothing else."""
    key = (request.headers.get("x-shield-user") or "").strip()
    if not _DEVICE_USER_KEY.match(key):
        return None
    name = (request.headers.get("x-shield-user-name") or "").strip()
    if name.startswith("utf-8''"):
        from urllib.parse import unquote
        name = unquote(name[7:], errors="replace")
    name = "".join(c for c in name if c.isprintable())[:128]
    return {"key": key, "name": name}


#: How much of a file's extracted text the audit row keeps, by the laptop's
#: X-Shield-Capture (docs/specs/device-agent-file-screening.md, task 1). Every
#: other caller keeps FILE_AUDIT_CHARS, as before.
FILE_AUDIT_CHARS = 400
DEVICE_FILE_AUDIT_CHARS = {"full": FILE_AUDIT_CHARS, "excerpt": DEVICE_EXCERPT_CHARS, "hash": 0}


def _device_file_key(request) -> Optional[str]:
    """The presented device key on a /guardrails/file call, else None.
    A prefix test, no I/O: every other caller pays one string comparison."""
    try:
        from core.auth import _extract_api_key
        from storage.tenant_store import DEVICE_KEY_PREFIX
        key = _extract_api_key(request) or ""
    except Exception:
        return None
    return key if key.startswith(DEVICE_KEY_PREFIX) else None


def _device_file_per_min() -> int:
    try:
        return max(1, int(os.getenv("SHIELD_DEVICE_FILE_PER_MIN", "30")))
    except ValueError:
        return 30


async def _device_file_allowed(device_key: str, tenant_id: str) -> tuple[bool, Optional[str]]:
    """The per-device-key minute cap on /guardrails/file. A laptop already
    holds itself to fewer calls; this bounds what a copied key can spend.
    Redis (or the limiter's in-memory fallback) off the event loop, since the
    cloud client is a blocking HTTP call. A limiter that errors never refuses."""
    import asyncio
    from storage.rate_limiter import check_and_increment
    tag = hashlib.sha256(device_key.encode()).hexdigest()[:16]
    try:
        return await asyncio.to_thread(check_and_increment, f"device-file:{tenant_id}:{tag}",
                                       _device_file_per_min(), 100_000)
    except Exception:
        return True, None


def _remember_block_bg(request, message: str, result: dict, sha: Optional[str] = None) -> None:
    try:
        import asyncio
        from core import prompt_exceptions as pe
        tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
        blocked_by = pe.blocking_results(result)
        if not tenant_id or not blocked_by:
            return
        user_id, _device = pe.requester(request)
        destination = (request.headers.get("x-shield-destination") or "").strip()
        asyncio.get_running_loop().run_in_executor(
            None, pe.remember_block, tenant_id, user_id, destination, message, blocked_by, sha)
    except Exception:
        pass


def _apply_allow_rule(request, message: str, result: dict, sha: Optional[str] = None,
                      record: bool = True) -> dict:
    """Release a blocked prompt that a standing exception covers for this
    person and AI app. No rule: the result unchanged. The store failing: the
    block stands and says why (fail closed). Never raises."""
    try:
        from core import prompt_exception_rules as pxr
        from core import prompt_exceptions as pe
        tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
        if not tenant_id:
            return result
        user_id, _device = pe.requester(request)
        destination = (request.headers.get("x-shield-destination") or "").strip()
        rule = pxr.match(tenant_id, user_id, destination, message, result, sha=sha)
        if rule is None:
            return result
        try:
            import asyncio
            if record:
                asyncio.get_running_loop().run_in_executor(
                    None, pxr.record_use, tenant_id, rule["rule_id"])
        except Exception:
            pass
        return pxr.release(result, rule)
    except Exception:
        return {**result, "exception_error": "rule_check_failed"}


def _is_block(result: dict) -> bool:
    return result.get("safe") is False or result.get("action") == "block"


async def _apply_exceptions(request, message: str, result: dict, run, rescreen,
                            sha: Optional[str] = None) -> dict:
    """The result after a one-time grant, then the standing exceptions. Both
    cover only the guardrails they name, so they are honoured only on a result
    with every check in it: when the block stopped the pipeline early (`run`,
    a core.pipeline.Screening), `rescreen` first runs the checks that are left."""
    if not _is_block(result):
        return result
    grant = request.headers.get("x-shield-exception-grant") if hasattr(request, "headers") else None
    if run.stopped_early and (grant or not _is_block(
            _apply_allow_rule(request, message, result, sha, record=False))):
        run.all_tiers = True
        result = await rescreen()
    if grant and _is_block(result):
        result = _apply_exception_grant(request, message, result, grant, sha=sha)
    if _is_block(result):
        result = _apply_allow_rule(request, message, result, sha=sha)
    return result


def _apply_exception_grant(request, message: str, result: dict, token: str,
                           sha: Optional[str] = None) -> dict:
    """Release a blocked prompt that carries a valid, unused grant for exactly
    this prompt, user and destination. Anything else leaves the block in place
    and says why. Never raises: a broken grant must not turn a block into a 500."""
    try:
        from core import prompt_exceptions as pe
        tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
        user_id, _device = pe.requester(request)
        rec, why = pe.redeem(token, tenant_id=tenant_id or "", user_id=user_id,
                             destination=(request.headers.get("x-shield-destination") or "").strip(),
                             message=message, result=result, sha=sha)
        if rec is not None:
            return pe.release(result, rec)
    except Exception:
        why = "grant_check_failed"
    return {**result, "exception_error": why}


@router.post("/guardrails/input")
async def classify(request: Request, body: dict):
    """Classify a message through all specified guardrails in a single call.

    Accepts two formats:

    1. Simple (backward compatible):
       {"message": "text to check"}

    2. Full pipeline with per-request guardrail config:
       {
         "message": "text to check",
         "input": {
           "keyword-blocklist": {"enabled": true, "action": "block", "blocklist": ["bomb"]},
           "sentiment-analysis": {"enabled": true, "action": "warn", "threshold": 0.7},
           ...
         }
       }

    When a tenant is identified via API key, the tenant's server-side guardrail
    config is used (platform-enforced, tenant cannot override).
    When "input" is provided and no tenant config exists, the specified guardrails
    run with the given settings.
    When neither is present, falls back to the server's default config.
    """
    message = body.get("message")
    if not message:
        raise HTTPException(status_code=400, detail="'message' field is required")
    _set_destination(request, getattr(request.state, "tenant_config", None)
                     if hasattr(request, "state") else None)

    start = datetime.now()
    input_overrides = body.get("input")
    context = body.get("context", {})

    # Support conversation_history for multi-turn guardrail awareness
    if "conversation_history" not in context and "messages" in body:
        context["conversation_history"] = [
            msg for msg in body["messages"] if msg.get("role") in ("user", "assistant")
        ]

    # Check for tenant-specific guardrail config (server-side, platform-enforced)
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None

    # Conversation memory (docs/specs/conversation-memory.md). No Redis work
    # unless the tenant turned it on AND the request names a chat and a device.
    _mem = await _conversation_memory_read(request, body, context, tenant_config)

    async def _screen() -> dict:
        if tenant_config and "input_guardrails" in tenant_config:
            return await _classify_tenant(message, tenant_config["input_guardrails"], context, start)
        if not input_overrides:
            return await _classify_with_defaults(message, context, start)
        return await _classify_with_overrides(message, input_overrides, context, start)

    async def _rescreen() -> dict:
        return apply_policy_mode(await _screen(), resolve_mode(tenant_config))

    with screening() as _run:
        result = await _screen()

        # Findings that need this prompt AND the chat's earlier turns. Before the
        # enforcement mode, so monitor mode applies to them too. Skipped when the
        # prompt is already blocked or carries an exception grant.
        if _mem is not None and _mem["earlier"] and result.get("action") != "block" \
                and not request.headers.get("x-shield-exception-grant"):
            from core import conversation_memory as _cm
            result = _cm.merge(result, await _cm.joined_results(
                message, _mem["earlier"], tenant_config, _mem["settings"]))

        # Apply the tenant's enforcement mode (monitor = dry-run, enforce = block).
        # No-op for requests without a tenant policy.
        result = apply_policy_mode(result, resolve_mode(tenant_config))

        # An approved exception request (docs/specs/prompt-exception-requests.md)
        # or a standing one ("Approve always", docs/specs/prompt-exception-always.md).
        # Blocks only: a pass does no new work. Settings and rules are cached per
        # process for 15 s, so this is at most one store read per tenant per worker.
        result = await _apply_exceptions(request, message, result, _run, _rescreen)
    # Remember what blocked it, so an exception request can name the block even
    # if a model-judged policy would answer differently a moment later. Written
    # in the background: the response does not wait for the store.
    if _is_block(result):
        _remember_block_bg(request, message, result)

    # Record guardrail effectiveness metrics. Resolve the tenant from the API
    # key when middleware didn't set request.state.tenant_id (e.g. data plane
    # behind a proxy) — otherwise the metrics are silently dropped and the
    # Guardrail Metrics / Board Report tabs stay empty despite 200 responses.
    from storage.tenant_store import resolve_request_tenant_id
    tenant_id = resolve_request_tenant_id(request)
    if tenant_id:
        from storage.guardrail_metrics import record_results_batch_bg
        record_results_batch_bg(tenant_id, result.get("guardrail_results", []))

    # Log to audit_logger so input guardrail checks appear in tenant telemetry
    agent_key = (getattr(request.state, "agent_key", None) if hasattr(request, "state") else None) or body.get("agent_key", "")
    # Resolve through the shared identity seam rather than request.state.role_name.
    # That field is set by middleware from enforcer.resolve_role(agent_key) — the
    # STATIC rbac config's agent->role map. An agent registered in the tenant
    # registry (rather than that config) resolves to None, so every input decision
    # was logged with no role and the console rendered "role unavailable" even
    # when a verified OIDC claim was present on the request.
    #
    # resolve_identity() is what the tool path already uses: header, body, agent
    # token, mTLS and OIDC in one place, plus the provenance to say WHICH.
    _identity = _resolve_request_identity(request, body)
    role_name = _identity.user_role or ""
    # Device attribution for the guardrails dashboard (browser extension sends
    # X-Device-Id / body device_id). Header/dict reads only — no added I/O.
    device_id = request.headers.get("x-device-id", "") or str(body.get("device_id") or "")
    # Destination = the AI site the prompt was headed to (claude.ai, etc.).
    destination = request.headers.get("x-shield-destination", "")
    if tenant_id and destination:
        # Evidence that Shield guards this destination, for the AI inventory
        # (docs/specs/ai-discovery.md, section 3.3). In-process, no I/O.
        try:
            from core.discovery.guarded import mark
            mark(tenant_id, "destination", destination)
        except ImportError:
            pass
    root_action = result.get("action", "pass")  # pass, log, warn, redact, or block
    blocked = root_action == "block"
    guardrail_results = result.get("guardrail_results", [])
    triggered = [gr["guardrail"] for gr in guardrail_results if not gr.get("passed")]
    # Which team policy ran (docs/specs/policy-scopes.md). Absent for tenants
    # without policy scopes, so their responses are unchanged.
    _policy_scope = request_scope(request)
    if _policy_scope is not None:
        result["policy_scope"] = _policy_scope

    _device = _device_telemetry(request, message)
    _keep_messages = _device is None or _device["keep_messages"]
    await audit_logger.log({
        "agent_key": agent_key,
        "endpoint": "/guardrails/input",
        "input_text": message[:500] if _device is None else _device["input_text"],
        "action_taken": root_action,
        "guardrails_triggered": triggered,
        "latency_ms": result.get("inference_time_ms", 0),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": resolve_run_id(request, body),
            "tenant_id": tenant_id,
            "user_role": role_name,
            # HOW the role was established, not just what it was. Without this an
            # audit cannot tell a verified claim from a header the caller typed —
            # which is the only distinction that matters when reviewing an
            # escalation after the fact.
            # The full provenance set the resolver already built, rather than
            # two fields picked by hand. acting_for and delegation_verified are
            # the ones that were missing: without them "what has alice
            # delegated" is unanswerable, because this path never recorded it.
            **_identity.audit_fields(),
            "stage": "input",
            "device_id": device_id,
            "destination": destination,
            "blocked": blocked,
            "block_reason": ("; ".join((gr.get("message", "") if _keep_messages else gr.get("guardrail", ""))
                                       for gr in guardrail_results if not gr.get("passed"))
                             if blocked else None),
            "session_id": body.get("session_id", ""),
            "exception": result.get("exception") or result.get("exception_error"),
            "tool_calls": [],
            "tool_call_count": 0,
            "input_guardrails": [{"guardrail": gr["guardrail"], "passed": gr["passed"], "action": gr["action"], "message": gr.get("message", "") if _keep_messages else ""} for gr in guardrail_results],
            "output_guardrails": [],
            "usage": {},
            "policy_scope": _policy_scope,
            **({"device_prompt": _device["meta"]} if _device is not None else {}),
            **({"device_user": _device["user"]} if _device is not None and _device["user"] else {}),
        },
    })
    # A block the extension asked about: a browser_blocked alert, in the
    # background (core/browser_alerts.py, NDML RFP AG-47).
    from core import browser_alerts as _ba
    _ba.schedule(request, tenant_id, blocked=blocked, kind="prompt", user=agent_key,
                 device_id=device_id, guardrails=triggered)

    # A sent turn (not blocked) joins the chat's memory, after the response.
    if _mem is not None and result.get("action") != "block":
        from core import conversation_memory as _cm
        _cm.append_bg(_mem["key"], message, _mem["settings"], _mem["previous_key"])

    # Closed-loop auto-revoke (opt-in): if a high-signal guardrail tripped on a
    # request that carries a verified agent identity, revoke that agent instance
    # (kills its token + outstanding caps). No-op unless SHIELD_ENABLE_AUTO_REVOKE
    # is set and an agent identity is present; never breaks this response.
    try:
        from core.auto_revoke import autorevoke_from_request
        await autorevoke_from_request(request, tenant_id, guardrail_results)
    except Exception:
        pass

    return result


# ── file attachment screening ─────────────────────────────────────────────
#
# POST /guardrails/file screens an uploaded attachment through the SAME input
# pipeline as /guardrails/input. Server-side extraction so the browser
# extension (and any client) has one policy point. Data plane only — admin
# never mounts this router, so the extraction deps stay out of the admin image.
#
# Fail-open by design (visibility layer): extraction problems produce a
# filename-only screen plus a `note`, never a 500.

from core.file_archives import (  # noqa: E402  (stdlib only, safe at import)
    enabled as _archives_on, is_archive, note_for as note_for_archive, read_archive)


async def _conversation_memory_read(request, body: dict, context, tenant_config) -> Optional[dict]:
    """{key, previous_key, settings, earlier} when this prompt belongs to a
    remembered chat, else None. Adds the earlier turns as conversation_history
    for custom policies when the tenant allows it and the caller sent none."""
    if not isinstance(context, dict) or not context.get("conversation_key"):
        return None
    from core import conversation_memory as cm
    settings = cm.tenant_settings(tenant_config)
    if settings is None:
        return None
    from storage.tenant_store import resolve_request_tenant_id
    tenant_id = resolve_request_tenant_id(request)
    device = request.headers.get("x-device-id", "") or str(body.get("device_id") or "")
    destination = destination_host(request)
    key = cm.chat_key(tenant_id, device, destination, str(context["conversation_key"]))
    if key is None:
        return None
    previous = context.get("previous_key")
    previous_key = cm.chat_key(tenant_id, device, destination, str(previous)) if previous else None
    earlier = await cm.earlier_turns(key, settings)
    if earlier == [] and previous_key:       # a new chat id: its turns are still under the tab key
        earlier = await cm.earlier_turns(previous_key, settings)
    earlier = earlier or []
    if earlier and settings["custom_policies"] and "conversation_history" not in context:
        context["conversation_history"] = cm.history_for_custom_policies(earlier)
    return {"key": key, "previous_key": previous_key, "settings": settings, "earlier": earlier}


def destination_host(request) -> str:
    """The AI host named by X-Shield-Destination, normalised: lower case, no
    scheme, path or port. The extension sends its site key (chatgpt.com), the
    device agent and the ICAP adapter the inspected host."""
    raw = (request.headers.get("x-shield-destination") or "").strip().lower()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split("?", 1)[0]
    if raw.startswith("["):
        return raw.split("]", 1)[0] + "]"
    return raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw


def _set_destination(request, tenant_config) -> None:
    """Where this request's content is going, and the tenant's approved AI
    hosts, for source_code_protection."""
    _request_destination.set(destination_host(request))
    _request_upload.set(None)
    hosts = (tenant_config or {}).get("sanctioned_ai_hosts") if isinstance(tenant_config, dict) else None
    _request_sanctioned.set(tuple(h for h in hosts if isinstance(h, str))[:200]
                            if isinstance(hosts, list) else ())


def _declared_size(request) -> int:
    """X-Shield-Upload-Size: a client that does not send a file over the cap
    (the browser extension) names its size here, with an empty body."""
    try:
        return max(0, int(request.headers.get("x-shield-upload-size") or 0))
    except ValueError:
        return 0


def _archive_screening(filename: str, content_type: str, tenant_config) -> bool:
    """An oversize upload is judged instead of refused when it is an archive
    and the tenant has source code protection on."""
    if not _archives_on() or not is_archive(filename, content_type):
        return False
    scp = ((tenant_config or {}).get("input_guardrails") or {}).get("source_code_protection")
    return isinstance(scp, dict) and scp.get("enabled") is True


def _file_max_bytes() -> int:
    return int(os.getenv("SHIELD_FILE_MAX_BYTES", str(10 * 1024 * 1024)))


def _file_extract_max_chars() -> int:
    return int(os.getenv("SHIELD_FILE_EXTRACT_MAX_CHARS", "20000"))


def _file_warn_only_guardrails() -> set:
    """Guardrails whose block verdicts are demoted to warn for FILE screens.

    A document merely discussing attacks is not an attack — nothing in an
    uploaded file executes — so the LLM adversarial classifier (prone to
    false positives on security-adjacent prose) must not hard-block files.
    Deterministic content policies (PII, keywords, custom policies, regex)
    keep their configured actions. Set SHIELD_FILE_WARN_ONLY_GUARDRAILS=""
    to restore blocking, or extend the comma-separated list.
    """
    raw = os.getenv("SHIELD_FILE_WARN_ONLY_GUARDRAILS", "adversarial_detection")
    return {s.strip() for s in raw.split(",") if s.strip()}


def _demote_file_verdicts(result: dict) -> dict:
    """Rewrite block -> warn for warn-only guardrails and recompute the root
    action/safe with the same severity ranking _build_response uses."""
    warn_only = _file_warn_only_guardrails()
    if not warn_only:
        return result
    changed = False
    for gr in result.get("guardrail_results", []):
        if not gr.get("passed") and gr.get("guardrail") in warn_only and gr.get("action") == "block":
            gr["action"] = "warn"
            gr["message"] = (gr.get("message") or "") + " (demoted to warn for file screening)"
            changed = True
    if changed:
        severity = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}
        failed = [g for g in result.get("guardrail_results", []) if not g.get("passed")]
        root = "pass"
        if failed:
            root = max(failed, key=lambda g: severity.get(g.get("action"), 0)).get("action", "pass")
        result["action"] = root
        result["safe"] = root != "block"
    return result


_TEXTLIKE_EXTS = {
    "txt", "csv", "tsv", "json", "jsonl", "md", "markdown", "xml", "html",
    "htm", "yaml", "yml", "log", "sql", "sh", "py", "js", "ts", "java",
    "c", "cpp", "go", "rb", "rs", "php", "ini", "cfg", "toml", "env",
    "mkd", "mdown", "mdx", "rst", "text",
}
_TEXTLIKE_CONTENT_TYPES = ("application/json", "application/xml", "text/")

#: Code and build files read since the source code protection work
#: (docs/specs/github-account-restriction-and-code-uploads.md, part B). Before,
#: they got a filename-only screen. SHIELD_FILE_MORE_CODE_TYPES=off restores
#: the old list.
_MORE_CODE_EXTS = {
    "kt", "kts", "swift", "cs", "scala", "h", "hpp", "hh", "cc", "cxx", "m", "mm",
    "tsx", "jsx", "mjs", "cjs", "vue", "svelte", "gradle", "groovy", "tf", "tfvars",
    "hcl", "ps1", "psm1", "bat", "cmd", "pl", "pm", "lua", "r", "dart", "ex", "exs",
    "erl", "clj", "fs", "vb", "sol", "proto", "graphql", "gql", "zsh", "bash",
    "properties", "conf", "pem", "patch", "diff", "ipynb", "lock", "mod", "sum",
    "dockerfile", "makefile", "cmake", "csproj", "sln", "pom", "xsd", "wsdl",
}
#: Files with no extension that are code all the same.
_CODE_NAMES = {"dockerfile", "makefile", "jenkinsfile", "gemfile", "rakefile", "procfile",
               "vagrantfile", "brewfile", "podfile", "cmakelists.txt"}


def _more_code_types() -> bool:
    return os.getenv("SHIELD_FILE_MORE_CODE_TYPES", "on").strip().lower() not in ("0", "off", "false", "no")


def _is_textlike_name(name: str) -> bool:
    """Whether a file name (an upload's, or an archive entry's) is read as text."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if ext in _TEXTLIKE_EXTS:
        return True
    if _more_code_types():
        return ext in _MORE_CODE_EXTS or base in _CODE_NAMES or base.startswith(".git")
    return False


def _extract_pdf(data: bytes, max_chars: int) -> str:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data))
    parts: list[str] = []
    total = 0
    for page in reader.pages:
        t = page.extract_text() or ""
        if t:
            parts.append(t)
            total += len(t)
        if total > max_chars:  # don't parse a 500-page PDF to keep 20k chars
            break
    return "\n".join(parts)


def _extract_docx(data: bytes, max_chars: int) -> str:
    import docx
    document = docx.Document(io.BytesIO(data))
    parts: list[str] = []
    total = 0
    for p in document.paragraphs:
        if p.text:
            parts.append(p.text)
            total += len(p.text)
        if total > max_chars:
            return "\n".join(parts)
    for table in document.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text:
                    parts.append(cell.text)
                    total += len(cell.text)
            if total > max_chars:
                return "\n".join(parts)
    return "\n".join(parts)


def _extract_xlsx(data: bytes, max_chars: int) -> str:
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    parts: list[str] = []
    total = 0
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            line = " ".join(str(v) for v in row if v is not None)
            if line:
                parts.append(line)
                total += len(line)
            if total > max_chars:  # stop reading a huge workbook early
                return "\n".join(parts)
    return "\n".join(parts)


_PPTX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
_PPTX_TEXT = re.compile(r"<a:t(?:\s[^>]*)?>(.*?)</a:t>", re.S)
_PPTX_PART = re.compile(r"^ppt/(slides|notesSlides)/(?:slide|notesSlide)(\d+)\.xml$")
#: Read at most this much of one slide's XML. A slide is small; a part that
#: inflates past this is a decompression bomb, not a slide.
_PPTX_PART_MAX_BYTES = 4 * 1024 * 1024


def _extract_pptx(data: bytes, max_chars: int) -> str:
    """Slide text, then speaker notes, in slide order. A .pptx is a zip of XML
    parts, so this needs no library: text runs are the <a:t> elements."""
    import html
    import zipfile
    parts: list[str] = []
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        found = []
        for name in z.namelist():
            m = _PPTX_PART.match(name)
            if m:
                found.append((m.group(1) != "slides", int(m.group(2)), name))
        for _notes, _n, name in sorted(found):
            with z.open(name) as f:
                xml = f.read(_PPTX_PART_MAX_BYTES).decode("utf-8", errors="replace")
            for run in _PPTX_TEXT.findall(xml):
                text = html.unescape(run)
                if text.strip():
                    parts.append(text)
                    total += len(text)
            if total > max_chars:  # stop before reading a 500-slide deck in full
                break
    return "\n".join(parts)


def _extract_file_text(filename: str, content_type: str, data: bytes,
                       max_chars: int) -> tuple[str, Optional[str]]:
    """Best-effort text extraction. Returns (text, note). Never raises."""
    ext = (filename.rsplit(".", 1)[-1] if "." in filename else "").lower()
    ctype = (content_type or "").lower()
    try:
        if _is_textlike_name(filename) or ctype.startswith(_TEXTLIKE_CONTENT_TYPES):
            return data[: max_chars * 4].decode("utf-8", errors="replace"), None
        if ext == "pdf" or ctype == "application/pdf":
            return _extract_pdf(data, max_chars), None
        if ext == "docx" or ctype == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
            return _extract_docx(data, max_chars), None
        if ext == "xlsx" or ctype == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
            return _extract_xlsx(data, max_chars), None
        if ext == "pptx" or ctype == _PPTX_CONTENT_TYPE:
            return _extract_pptx(data, max_chars), None
        # Office 97-2003: .doc, .xls, .ppt (core/legacy_office.py, NDML RFP AG-10/11).
        from core import legacy_office
        legacy = legacy_office.kind_for(filename, ctype)
        if legacy:
            return legacy_office.extract(data, legacy, max_chars)
        return "", "content not screenable (unsupported type)"
    except ImportError:
        return "", "extraction unavailable (missing library)"
    except Exception as e:
        return "", f"extraction failed ({type(e).__name__})"


async def screen_file_text(request, screened: str) -> dict:
    """The verdict /guardrails/file gives on this extracted text, without the
    image checks. For an exception request on an upload whose block Shield no
    longer remembers (docs/specs/prompt-exception-always.md §1a)."""
    start = datetime.now()
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None
    if tenant_config and "input_guardrails" in tenant_config:
        result = await _classify_tenant(screened, tenant_config["input_guardrails"], {}, start)
    else:
        result = await _classify_with_defaults(screened, {}, start)
    result = _demote_file_verdicts(result)
    return apply_policy_mode(result, resolve_mode(tenant_config))


@router.post("/guardrails/file")
async def screen_file(
    request: Request,
    file: UploadFile = File(...),
    session_id: str = Form(""),
    device_id: str = Form(""),
):
    """Screen a file attachment through the input guardrail pipeline.

    Same verdict shape as /guardrails/input plus a `file` block. The screened
    text is "filename: {name}\\n\\n{extracted}" so a sensitive filename alone
    can trip policies even when the content is not extractable.
    """
    # Same seam as /guardrails/input. There is no JSON body here, so header /
    # token / mTLS / OIDC resolution is the only source — which is exactly why
    # this path recorded no role at all before.
    _file_identity = _resolve_request_identity(request)
    _device_key = _device_file_key(request)
    if _device_key is not None:
        from storage.tenant_store import resolve_request_tenant_id
        ok, why = await _device_file_allowed(_device_key, resolve_request_tenant_id(request) or "")
        if not ok:
            raise HTTPException(status_code=429, detail=why or "too many files from this device")
    max_bytes = _file_max_bytes()
    max_chars = _file_extract_max_chars()

    data = await file.read(max_bytes + 1)
    filename = file.filename or "attachment"
    tenant_config = getattr(request.state, "tenant_config", None) if hasattr(request, "state") else None
    _set_destination(request, tenant_config)
    oversize_archive = None
    upload_size = len(data)
    if (len(data) > max_bytes or _declared_size(request) > max_bytes) \
            and _archive_screening(filename, file.content_type or "", tenant_config):
        # A repository archive is the likeliest bulk upload. With source code
        # protection on, it is judged (blocked under action block) instead of
        # refused unscreened. A client that does not send files over the cap
        # (the browser extension) sends the name with an empty body and
        # X-Shield-Upload-Size instead.
        from core.file_archives import ArchiveRead
        oversize_archive = ArchiveRead(kind="zip" if filename.lower().endswith((".zip", ".jar")) else "tar")
        oversize_archive.stop(f"larger than {max_bytes // (1024 * 1024)} MB, not opened")
        upload_size = max(len(data), _declared_size(request))
        data = b""
    elif len(data) > max_bytes or _declared_size(request) > max_bytes:
        # Audit BEFORE rejecting: an oversize attachment is the most likely
        # bulk-exfiltration shape, so it must leave a trace even though it
        # can't be screened.
        from storage.tenant_store import resolve_request_tenant_id
        await audit_logger.log({
            "agent_key": (getattr(request.state, "agent_key", None) if hasattr(request, "state") else None)
                         or request.headers.get("x-agent-key", ""),
            "endpoint": "/guardrails/file",
            "input_text": f"file:{filename}: (oversize, not screened)",
            "action_taken": "pass",
            "guardrails_triggered": [],
            "latency_ms": 0,
            "metadata": {
                "kind": "agent_chat_telemetry",
                "run_id": resolve_run_id(request, {"session_id": session_id}),
                "tenant_id": resolve_request_tenant_id(request),
                "stage": "input",
                "device_id": request.headers.get("x-device-id", "") or device_id,
                "blocked": False,
                "session_id": session_id,
                "file": {"name": filename, "size": len(data),
                         "content_type": file.content_type or "",
                         "oversize": True},
            },
        })
        raise HTTPException(status_code=413,
                            detail=f"file exceeds {max_bytes} byte limit")

    start = datetime.now()

    # The file's Purview sensitivity label, before any text is read
    # (docs/specs/purview-dlp-integration.md §1, task 5). A label that blocks
    # skips extraction and every model call.
    purview_label = None
    if data and oversize_archive is None:
        purview_label = _purview_label_check(request, data, filename, file.content_type or "")
    label_blocks = purview_label is not None and purview_label.action == "block"
    _file_sha = functools.cache(lambda: hashlib.sha256(data).hexdigest())  # blocks only
    if label_blocks and (request.headers.get("x-shield-exception-grant") or not _is_block(
            _apply_allow_rule(request, "", _build_response(
                PipelineResult(allowed=False, results=[purview_label]), start),
                sha=_file_sha(), record=False))):
        # An exception may release the label but nothing else, so the file is
        # read and checked like any other; the label's block is merged below.
        label_blocks = False

    # Extraction is CPU-bound (pypdf/docx/openpyxl); run it off the event loop
    # so a pathological document can't stall concurrent guard-path requests.
    import asyncio
    archive = None
    if label_blocks:
        text, note = "", "not read: blocked by its Purview label"
    elif oversize_archive is not None:
        archive = oversize_archive
        text, note = "", note_for_archive(archive)
    elif _archives_on() and is_archive(filename, file.content_type or ""):
        text, archive = await asyncio.to_thread(
            read_archive, filename, file.content_type or "", data, max_chars, _is_textlike_name)
        note = note_for_archive(archive)
    else:
        text, note = await asyncio.to_thread(
            _extract_file_text, filename, file.content_type or "", data, max_chars)
    if archive is not None:
        _request_upload.set(archive.info())
    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars]

    tenant_input = (tenant_config or {}).get("input_guardrails") if tenant_config else None

    # Images (docs/specs/image-upload-ocr.md): the identity-document check and
    # the OCR run together, one model round trip. OCR text joins the screened
    # text, so the tenant's text policies judge it exactly as they judge a PDF.
    image_outcome = ocr_outcome = None
    if not label_blocks and is_image(data):
        image_outcome, ocr_outcome = await asyncio.gather(
            screen_image_upload(data, tenant_input), read_upload_text(data, tenant_input))
        if ocr_outcome.status == "read":
            text = f"{text}\n\n{ocr_outcome.text}" if text else ocr_outcome.text
        if ocr_outcome.status in ("read", "empty") or image_outcome.status in ("passed", "flagged"):
            note = None  # the image was looked at; "unsupported type" no longer applies

    if not text and note is None and image_outcome is None:
        note = "no extractable text"
    screened = f"filename: {filename}\n\n{text}" if text else f"filename: {filename}"

    async def _screen() -> dict:
        if label_blocks:
            result = _build_response(PipelineResult(allowed=False, results=[purview_label]), start)
        elif tenant_config and "input_guardrails" in tenant_config:
            result = await _classify_tenant(screened, tenant_config["input_guardrails"], {}, start)
        else:
            result = await _classify_with_defaults(screened, {}, start)
        if purview_label is not None and not label_blocks:
            _merge_result(result, purview_label)
        # Files block only on real policy violations; LLM-judgment guardrails are
        # demoted to warn BEFORE policy mode is applied (see _file_warn_only_guardrails).
        result = _demote_file_verdicts(result)
        if image_outcome is not None:
            # Before policy mode, so monitor mode covers image holds too.
            merge_image_outcome(result, image_outcome)
            merge_ocr_outcome(result, ocr_outcome)
        return apply_policy_mode(result, resolve_mode(tenant_config))

    # Exceptions for uploads (docs/specs/prompt-exception-always.md §1a), the
    # same three steps as /guardrails/input, on blocks only and keyed by the
    # hash of the file's bytes: a one-time grant, a standing exception, and
    # remembering what blocked it so the person can ask.
    with screening() as _run:
        result = await _screen()
        if _is_block(result):
            result = await _apply_exceptions(request, screened, result, _run, _screen,
                                             sha=_file_sha())
    if _is_block(result):
        _remember_block_bg(request, screened, result, sha=_file_sha())

    from storage.tenant_store import resolve_request_tenant_id
    tenant_id = resolve_request_tenant_id(request)
    if tenant_id:
        from storage.guardrail_metrics import record_results_batch_bg
        record_results_batch_bg(tenant_id, result.get("guardrail_results", []))

    agent_key = ((getattr(request.state, "agent_key", None) if hasattr(request, "state") else None)
                 or request.headers.get("x-agent-key", ""))
    dev = request.headers.get("x-device-id", "") or device_id
    root_action = result.get("action", "pass")
    blocked = root_action == "block"
    guardrail_results = result.get("guardrail_results", [])
    triggered = [gr["guardrail"] for gr in guardrail_results if not gr.get("passed")]
    _policy_scope = request_scope(request)
    if _policy_scope is not None:
        result["policy_scope"] = _policy_scope

    # A laptop's upload keeps only what its tenant's capture setting allows
    # (docs/specs/device-agent-file-screening.md, task 1): the name, size,
    # verdict and the SHA-256 of the bytes always; extracted text only with
    # excerpts (200) or the full prompt (400) on; guardrail messages, which
    # can quote the file, only when text is kept. Other callers: unchanged.
    _device_mode = device_capture_mode(request) if _device_key is not None else None
    _keep_chars = FILE_AUDIT_CHARS if _device_mode is None else DEVICE_FILE_AUDIT_CHARS[_device_mode]
    _keep_messages = _device_mode is None or _device_mode != "hash"
    _audit_text = f"file:{filename}: {text[:_keep_chars]}" if _keep_chars else f"file:{filename}"
    _device_file_meta = None
    _device_file_user = device_user(request) if _device_mode is not None else None
    if _device_mode is not None:
        _device_file_meta = {"input_sha256": _file_sha(), "input_len": len(data),
                             "capture": _device_mode,
                             "source": (request.headers.get("x-shield-source") or "device-agent")[:40]}

    await audit_logger.log({
        "agent_key": agent_key,
        "endpoint": "/guardrails/file",
        "input_text": _audit_text,
        "action_taken": root_action,
        "guardrails_triggered": triggered,
        "latency_ms": result.get("inference_time_ms", 0),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": resolve_run_id(request, {"session_id": session_id}),
            "tenant_id": tenant_id,
            # Was hardcoded to "" — file screening recorded no role at all,
            # regardless of configuration.
            "user_role": _file_identity.user_role or "",
            **_file_identity.audit_fields(),
            "stage": "input",
            "device_id": dev,
            "destination": request.headers.get("x-shield-destination", ""),
            "blocked": blocked,
            "block_reason": ("; ".join((gr.get("message", "") if _keep_messages else gr.get("guardrail", ""))
                                       for gr in guardrail_results if not gr.get("passed"))
                             if blocked else None),
            "session_id": session_id,
            **({"device_prompt": _device_file_meta} if _device_file_meta is not None else {}),
            **({"device_user": _device_file_user} if _device_file_user else {}),
            "file": {
                "name": filename,
                "size": upload_size,
                "content_type": file.content_type or "",
                "extracted_chars": len(text),
                "extraction_truncated": truncated,
                **({"ocr": ocr_outcome.summary()} if ocr_outcome and ocr_outcome.summary() else {}),
            },
            "tool_calls": [],
            "tool_call_count": 0,
            "input_guardrails": [{"guardrail": gr["guardrail"], "passed": gr["passed"], "action": gr["action"], "message": gr.get("message", "") if _keep_messages else ""} for gr in guardrail_results],
            "output_guardrails": [],
            "usage": {},
            "policy_scope": _policy_scope,
        },
    })
    from core import browser_alerts as _ba          # AG-47, in the background
    _ba.schedule(request, tenant_id, blocked=blocked, kind="file", user=agent_key,
                 device_id=dev, guardrails=triggered, file_name=filename)

    image_file_info = result.pop("file", None) or {}  # kind / image / ocr / note from the image checks
    result["file"] = {
        "name": filename,
        "size": upload_size,
        "content_type": file.content_type or "",
        "extracted_chars": len(text),
        "extraction_truncated": truncated,
        "note": note,
        **({"archive": archive.info()} if archive is not None else {}),
        **image_file_info,
    }
    return result


def _purview_label_check(request, data: bytes, filename: str, content_type: str):
    """The purview_dlp verdict on an upload's Purview label, or None (no
    import for this tenant, no label, or a label set to allow). Reads only
    the label parts of the file; never raises."""
    try:
        from guardrails.input.purview_dlp import active_config, label_result
        from storage.tenant_store import resolve_request_tenant_id
        cfg = active_config(resolve_request_tenant_id(request))
        if cfg is None:
            return None
        from core.dlp.purview_labels import read_labels
        lab = read_labels(data, filename, content_type)
        if lab.format is None and not lab.encrypted:
            return None
        gr = label_result(cfg, [lab.primary] if lab.primary else [], lab.encrypted, lab.format)
        if gr is not None and lab.unreadable:
            gr.details["label_unreadable"] = True
        return gr
    except Exception:
        return None


def _merge_result(result: dict, gr: GuardrailResult) -> None:
    """Add one guardrail's result to a built response and recompute the root."""
    result.setdefault("guardrail_results", []).append(_format_result(gr))
    severity = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}
    failed = [g for g in result["guardrail_results"] if not g.get("passed")]
    root = max(failed, key=lambda g: severity.get(g.get("action"), 0)).get("action", "pass") \
        if failed else "pass"
    result["action"], result["safe"] = root, root != "block"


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


async def _classify_with_defaults(message: str, context: dict, start: datetime) -> dict:
    """Run the full input pipeline using server-default guardrail config."""
    input_guardrails = get_by_stage("input")

    # Ensure role-based input policy guardrail is prioritized when role context is available
    if (context.get("user_role") or context.get("role")) and context.get("tenant_id"):
        role_based_guardrail = get_guardrail("role_based_input_policy")
        if role_based_guardrail and role_based_guardrail in input_guardrails:
            input_guardrails = [role_based_guardrail] + [g for g in input_guardrails if g != role_based_guardrail]

    pipeline_result = await run_pipeline(input_guardrails, message, context)
    return _build_response(pipeline_result, start)


async def _classify_tenant(
    message: str,
    tenant_guardrails: dict,
    context: dict,
    start: datetime,
) -> dict:
    """Fast path for tenant-configured guardrails.

    Reuses singleton guardrail instances from the registry and passes
    per-request config through a contextvar — zero object allocations.
    Tenant config is already in canonical format so _NAME_MAP and
    _translate_settings are skipped entirely.

    The wiring lives in core.tenant_pipeline so this endpoint, the legacy
    gateway, and the OpenAI-compat proxy all resolve tenant policies the same
    way. REPLACE mode preserves this endpoint's behavior exactly: the tenant's
    configured list *is* the pipeline.
    """
    pipeline_result = await run_tenant_pipeline(
        "input", message, context, tenant_guardrails, mode=REPLACE
    )
    return _build_response(pipeline_result, start)


async def _classify_with_overrides(
    message: str,
    input_overrides: dict,
    context: dict,
    start: datetime,
) -> dict:
    """Run guardrails with per-request config overrides.

    External callers may use kebab-case names (keyword-blocklist) and
    non-canonical settings keys (blocklist instead of keywords), so
    _NAME_MAP and _translate_settings are applied here.
    """
    configs: dict[str, dict] = {}
    singletons = []
    for request_key, request_cfg in input_overrides.items():
        guardrail_name = _NAME_MAP.get(request_key, request_key.replace("-", "_"))
        if not request_cfg.get("enabled", True):
            continue
        configs[guardrail_name] = {
            "enabled": True,
            "action": request_cfg.get("action", "block"),
            "settings": _translate_settings(guardrail_name, request_cfg),
        }
        g = get_guardrail(guardrail_name)
        if g:
            singletons.append(g)

    token = _request_configs.set(configs)
    try:
        pipeline_result = await run_pipeline(singletons, message, context)
    finally:
        _request_configs.reset(token)

    return _build_response(pipeline_result, start)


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
