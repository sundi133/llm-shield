"""AI reply inspection (docs/specs/ai-reply-inspection.md, task 1).

The browser extension (and, monitor-only, the device agent) sends the reply an
AI site showed the user to POST /guardrails/output with
``context.source = "ai_reply"``. This module decides what to do with it:

    tenant config block "ai_reply_inspection"   (absent = off)
      enabled               false
      action                flag | mask | hide        (default mask)
      checks                guardrail names, run with the tenant's own settings
      custom_policies       also run the tenant's output custom policies (LLM)
      hold_while_streaming  extension blurs the reply until Shield answers
      max_chars             32000

Each named check runs with the settings the tenant already configured for it
(output guardrails first, then input guardrails), so a pattern written once
applies to prompts and replies. Only the action is decided here. Every check
runs to completion (no early exit) so every match is reported.

The answer carries character offsets and match types, never the matched
values: the extension masks those ranges in the page. A hit that cannot be
located (a custom policy, a code marker found only by the check) turns "mask"
into "hide" for that reply, because a reply cannot be half-masked safely.

Kill switch: SHIELD_AI_REPLY_INSPECTION=off answers "inspection: off" for
every tenant. Callers that do not send source "ai_reply" never reach here.

This module imports nothing heavy at import time, so the admin plane can use
``normalize_settings`` to validate the portal card.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from typing import Any, Optional

from core.telemetry_policies import policy_fields

logger = logging.getLogger("votal.ai_reply")

SOURCE = "ai_reply"
CONFIG_KEY = "ai_reply_inspection"
KILL_ENV = "SHIELD_AI_REPLY_INSPECTION"

ACTIONS = ("flag", "mask", "hide")
DEFAULT_ACTION = "mask"
#: reply action -> the guardrail action word other callers understand
GUARDRAIL_ACTION = {"pass": "pass", "flag": "warn", "mask": "redact", "hide": "block"}

CHECKS = ("pii_leakage", "sensitive_identifiers", "source_code_protection",
          "regex_pattern", "keyword_blocklist", "risky_script")
DEFAULT_CHECKS = list(CHECKS)
CUSTOM_POLICY = "custom_policy_output"

DEFAULT_MAX_CHARS = 32000
MIN_MAX_CHARS, MAX_MAX_CHARS = 1000, 200000
MAX_MATCHES = 500


def kill_switch_on() -> bool:
    return os.environ.get(KILL_ENV, "").strip().lower() in ("off", "0", "false", "no")


def normalize_settings(block: Any) -> dict:
    """The tenant's block with defaults filled in and unknown values dropped.
    Never raises: anything unreadable reads as the default."""
    b = block if isinstance(block, dict) else {}
    action = str(b.get("action") or DEFAULT_ACTION).lower()
    checks = b.get("checks")
    if isinstance(checks, list):
        checks = [c for c in dict.fromkeys(str(x) for x in checks) if c in CHECKS]
    else:
        checks = list(DEFAULT_CHECKS)
    try:
        max_chars = int(b.get("max_chars") or DEFAULT_MAX_CHARS)
    except (TypeError, ValueError):
        max_chars = DEFAULT_MAX_CHARS
    return {
        "enabled": b.get("enabled") is True,
        "action": action if action in ACTIONS else DEFAULT_ACTION,
        "checks": checks,
        "custom_policies": b.get("custom_policies") is True,
        "hold_while_streaming": b.get("hold_while_streaming") is True,
        "max_chars": max(MIN_MAX_CHARS, min(MAX_MAX_CHARS, max_chars)),
    }


CHECK_LABELS = {
    "pii_leakage": "Personal data (your PII leakage settings)",
    "sensitive_identifiers": "Card, bank and national identifiers",
    "source_code_protection": "Your code markers and repositories",
    "regex_pattern": "Your regex patterns",
    "keyword_blocklist": "Your blocked keywords",
    "risky_script": "Risky scripts (download and run, turning off defences, credential dumping)",
}


def validate_settings(body: Any) -> tuple[dict, list[str]]:
    """Strict check of a block an admin is saving: (normalized, errors).
    Unlike normalize_settings, a wrong value is an error, not a default."""
    errors: list[str] = []
    if not isinstance(body, dict):
        return normalize_settings({}), ["settings must be a JSON object"]
    known = {"enabled", "action", "checks", "custom_policies", "hold_while_streaming", "max_chars"}
    errors += [f"unknown field {k!r}" for k in body if k not in known]
    for k in ("enabled", "custom_policies", "hold_while_streaming"):
        if k in body and not isinstance(body[k], bool):
            errors.append(f"{k} must be true or false")
    if "action" in body and body["action"] not in ACTIONS:
        errors.append("action must be one of " + ", ".join(ACTIONS))
    if "checks" in body:
        if not isinstance(body["checks"], list):
            errors.append("checks must be a list")
        else:
            errors += [f"unknown check {c!r}" for c in body["checks"] if c not in CHECKS]
    if "max_chars" in body:
        mc = body["max_chars"]
        if isinstance(mc, bool) or not isinstance(mc, int) or not MIN_MAX_CHARS <= mc <= MAX_MAX_CHARS:
            errors.append(f"max_chars must be a whole number from {MIN_MAX_CHARS} to {MAX_MAX_CHARS}")
    return normalize_settings(body), errors


def tenant_settings(tenant_config: Optional[dict]) -> Optional[dict]:
    """The normalized block when inspection is on for this tenant, else None."""
    if kill_switch_on() or not isinstance(tenant_config, dict):
        return None
    s = normalize_settings(tenant_config.get(CONFIG_KEY))
    return s if s["enabled"] else None


def off_response() -> dict:
    return {"safe": True, "action": "pass", "inspection": "off", "guardrail_results": []}


# ── running the checks ──────────────────────────────────────────────────────

def _check_config(tenant_config: dict, name: str) -> dict:
    """The tenant's settings for `name`: output guardrails first, then input."""
    for section in ("output_guardrails", "input_guardrails"):
        cfg = (tenant_config.get(section) or {}).get(name)
        if isinstance(cfg, dict):
            return {"enabled": True, "action": "warn",
                    "settings": dict(cfg.get("settings") or {})}
    return {"enabled": True, "action": "warn", "settings": {}}


def _host(destination: str) -> str:
    raw = (destination or "").strip().lower()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    return raw.split("/", 1)[0].split("?", 1)[0].rsplit(":", 1)[0][:253]


async def _run_one(guardrail, text: str, ctx: dict):
    try:
        return await guardrail.check(text, ctx)
    except Exception as e:  # one broken check must not hide the others
        logger.warning("ai_reply: %s failed: %s", getattr(guardrail, "name", "?"), e)
        return None


async def run_checks(text: str, tenant_config: dict, settings: dict, ctx: dict) -> list:
    """[(name, GuardrailResult)] for every configured check, all run to the end."""
    from guardrails.base import (_request_configs, _request_destination,
                                 _request_sanctioned, _request_upload)
    from guardrails.registry import get_guardrail

    configs: dict[str, dict] = {}
    guards = []
    for name in settings["checks"]:
        g = get_guardrail(name)
        if g is not None:
            configs[name] = _check_config(tenant_config, name)
            guards.append(g)
    if settings["custom_policies"]:
        cp = (tenant_config.get("output_guardrails") or {}).get(CUSTOM_POLICY)
        g = get_guardrail(CUSTOM_POLICY)
        if g is not None and isinstance(cp, dict) and cp.get("enabled", True):
            configs[CUSTOM_POLICY] = {"enabled": True, "action": "warn",
                                      "settings": dict(cp.get("settings") or {})}
            guards.append(g)
    if not guards:
        return []

    tokens = [(_request_configs, _request_configs.set(configs)),
              (_request_destination, _request_destination.set(_host(ctx.get("destination", "")))),
              (_request_upload, _request_upload.set(None))]
    hosts = tenant_config.get("sanctioned_ai_hosts")
    tokens.append((_request_sanctioned, _request_sanctioned.set(
        tuple(h for h in hosts if isinstance(h, str))[:200] if isinstance(hosts, list) else ())))
    try:
        results = await asyncio.gather(*(_run_one(g, text, ctx) for g in guards))
    finally:
        for var, tok in reversed(tokens):
            var.reset(tok)
    return [(g.name, r) for g, r in zip(guards, results) if r is not None]


# ── turning results into spans ──────────────────────────────────────────────

def _find_all(text: str, needle: str, case_insensitive: bool = True) -> list[tuple[int, int]]:
    if not needle:
        return []
    flags = re.IGNORECASE if case_insensitive else 0
    return [(m.start(), m.end()) for m in re.finditer(re.escape(needle), text, flags)][:MAX_MATCHES]


def _spans(name: str, result, text: str, check_settings: dict) -> tuple[bool, list[dict]]:
    """(hit, [{type, start, end}]) for one check's result."""
    d = getattr(result, "details", None) or {}
    out: list[dict] = []
    if name == "pii_leakage":
        for det in d.get("detections") or []:
            if isinstance(det.get("start"), int) and isinstance(det.get("end"), int):
                out.append({"type": str(det.get("type") or "pii"),
                            "start": det["start"], "end": det["end"]})
    elif name == "sensitive_identifiers":
        if d.get("findings"):
            from core.dlp import detectors
            wanted = check_settings.get("detectors")
            wanted = wanted if isinstance(wanted, list) else list(detectors.DETECTORS)
            res = detectors.scan(text, [w for w in wanted if w in detectors.DETECTORS],
                                 decode=bool(check_settings.get("decode", True)),
                                 ignore_test_values=bool(check_settings.get("ignore_test_values", False)))
            out = [{"type": m.detector, "start": m.start, "end": m.end} for m in res.matches]
    elif name == "regex_pattern":
        for p in d.get("matched_patterns") or []:
            try:
                rx = re.compile(p.get("pattern") or "", re.IGNORECASE)
            except (re.error, TypeError):
                continue
            label = str(p.get("description") or "pattern")[:80]
            out += [{"type": label, "start": m.start(), "end": m.end()}
                    for m in rx.finditer(text)][:MAX_MATCHES]
        return bool(d.get("matched_patterns")), out
    elif name == "keyword_blocklist":
        ci = check_settings.get("case_insensitive", True) is not False
        for kw in d.get("matched_keywords") or []:
            out += [{"type": "keyword", "start": s, "end": e} for s, e in _find_all(text, str(kw), ci)]
    elif name == "risky_script":
        out = [{"type": "risky_script:" + f["category"], "start": f["start"], "end": f["end"]}
               for f in d.get("findings") or []
               if isinstance(f.get("start"), int) and isinstance(f.get("end"), int)]
    elif name == "source_code_protection":
        for marker in d.get("markers") or []:
            out += [{"type": "code_marker", "start": s, "end": e}
                    for s, e in _find_all(text, str(marker), False)]
        for repo in d.get("repositories") or []:
            out += [{"type": "repository", "start": s, "end": e}
                    for s, e in _find_all(text, str(repo), True)]
    hit = (not getattr(result, "passed", True)) or bool(out)
    return hit, out


def _merge(matches: list[dict]) -> list[dict]:
    """Sorted by position, exact duplicates dropped, capped."""
    seen, out = set(), []
    for m in sorted(matches, key=lambda m: (m["start"], m["end"])):
        k = (m["start"], m["end"], m["guardrail"])
        if k not in seen and m["end"] > m["start"]:
            seen.add(k)
            out.append(m)
    return out[:MAX_MATCHES]


async def inspect(text: str, tenant_config: dict, settings: dict, ctx: dict) -> dict:
    """Run the reply checks and build the response body."""
    start = time.perf_counter()
    truncated = bool(ctx.get("truncated"))
    if len(text) > settings["max_chars"]:
        text, truncated = text[:settings["max_chars"]], True

    results = await run_checks(text, tenant_config, settings, ctx)
    matches: list[dict] = []
    hit_names: list[str] = []
    unlocated: list[str] = []
    summary = []
    # For the Telemetry row only: the browser's answer never names the policies.
    ctx["policies"] = {}
    for name, r in results:
        cfg = _check_config(tenant_config, name)["settings"] if name != CUSTOM_POLICY else {}
        hit, spans = _spans(name, r, text, cfg)
        if hit:
            hit_names.append(name)
            ctx["policies"][name] = policy_fields(
                r.details, GUARDRAIL_ACTION[settings["action"]], at_most=True)
            if not spans:
                unlocated.append(name)
        matches += [{**s, "guardrail": name} for s in spans]
        summary.append({"guardrail": name, "passed": not hit,
                        "action": GUARDRAIL_ACTION[settings["action"]] if hit else "pass",
                        "matches": len(spans)})

    matches = _merge(matches)
    if not hit_names:
        reply_action = "pass"
    elif settings["action"] == "mask" and unlocated:
        reply_action = "hide"
    else:
        reply_action = settings["action"]
    types = list(dict.fromkeys(m["type"] for m in matches))
    reason = ""
    if hit_names:
        what = ", ".join(types[:5]) if types else ", ".join(hit_names)
        reason = f"The AI reply contains {what}"
        if reply_action == "hide" and settings["action"] == "mask":
            reason += " (shown hidden: not every match could be located to mask)"
    return {
        "safe": reply_action != "hide",
        "action": GUARDRAIL_ACTION[reply_action],
        "inspection": "on",
        "reply_action": reply_action,
        "matches": matches,
        "reason": reason,
        "truncated": truncated,
        "guardrail_results": summary,
        "inference_time_ms": round((time.perf_counter() - start) * 1000, 2),
    }


def telemetry_row(body: dict, ctx: dict, *, tenant_id: str, agent_id: str,
                  device_id: str, run_id: str) -> dict:
    """The Telemetry row: types and counts, never the reply text or values."""
    action = body.get("reply_action", "pass")
    host = _host(ctx.get("destination", "")) or "unknown"
    return {
        "agent_key": agent_id or "",
        "endpoint": "/guardrails/output",
        "input_text": f"{SOURCE}:{host}",
        "action_taken": GUARDRAIL_ACTION.get(action, "pass"),
        "guardrails_triggered": [g["guardrail"] for g in body.get("guardrail_results", [])
                                 if not g.get("passed")],
        "latency_ms": body.get("inference_time_ms", 0),
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": run_id,
            "tenant_id": tenant_id or "",
            "stage": SOURCE,
            "destination": host,
            "device_id": device_id,
            "session_id": str(ctx.get("session_id") or "")[:200],
            "blocked": action == "hide",
            "reply_action": action,
            "truncated": bool(body.get("truncated")),
            "match_types": list(dict.fromkeys(m["type"] for m in body.get("matches", [])))[:20],
            "match_count": len(body.get("matches", [])),
            "block_reason": body.get("reason") or None,
            "tool_calls": [],
            "tool_call_count": 0,
            "input_guardrails": [],
            "output_guardrails": [{"guardrail": g["guardrail"], "passed": g["passed"],
                                   "action": g["action"], "message": "",
                                   **(ctx.get("policies") or {}).get(g["guardrail"], {})}
                                  for g in body.get("guardrail_results", [])],
            "usage": {},
        },
    }
