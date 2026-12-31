"""Copy and paste controls around AI apps (docs/specs/clipboard-copy-controls.md).

Tenant config block "copy_controls" (absent = off):

    enabled          false
    copy_from_ai     {"risky_scripts": log|warn|block, "sensitive": log|warn|block}
    paste_into_apps  {"action": log|warn|block, "window_min": 60, "apps": [...]}
    paste_into_ai    {"check_at_paste": true}

POST /guardrails/output with context.source:
- "ai_copy": text a user copied out of an AI reply. Checked with risky_script
  and the sensitive-data checks of the reply profile (spec 1, its `checks`,
  whether or not reply inspection itself is on). The answer adds
  copy_action (pass|log|warn|block) and copy_kind (script|code|text).
- "app_paste": a paste into a corporate app of text copied from an AI site.
  Nothing is checked; the client already decided locally. Only a Telemetry
  row is written.

Kill switch: SHIELD_COPY_CONTROLS=off answers as if the tenant had it off.
Imports nothing heavy, so the admin plane can validate settings with it.
"""
from __future__ import annotations

import os
from typing import Any, Optional

CONFIG_KEY = "copy_controls"
KILL_ENV = "SHIELD_COPY_CONTROLS"
SOURCE_COPY = "ai_copy"
SOURCE_PASTE = "app_paste"
SOURCES = (SOURCE_COPY, SOURCE_PASTE)

ACTIONS = ("log", "warn", "block")
_RANK = {"pass": 0, "log": 1, "warn": 2, "block": 3}
KINDS = ("script", "code", "text")

#: app name -> hosts (the extension keeps the same table; a test ties them)
APPS = {
    "outlook": ["outlook.office.com", "outlook.cloud.microsoft", "outlook.live.com"],
    "teams": ["teams.microsoft.com", "teams.cloud.microsoft"],
    "gmail": ["mail.google.com"],
    "sharepoint": ["*.sharepoint.com", "onedrive.live.com"],
    "slack": ["app.slack.com"],
    "atlassian": ["*.atlassian.net"],
}
DEFAULT_APPS = list(APPS)
WINDOW_MIN, WINDOW_MAX, WINDOW_DEFAULT = 5, 1440, 60

RISKY = "risky_script"


def kill_switch_on() -> bool:
    return os.environ.get(KILL_ENV, "").strip().lower() in ("off", "0", "false", "no")


def _action(v, default: str) -> str:
    v = str(v or "").lower()
    return v if v in ACTIONS else default


def normalize_settings(block: Any) -> dict:
    b = block if isinstance(block, dict) else {}
    cfa = b.get("copy_from_ai") if isinstance(b.get("copy_from_ai"), dict) else {}
    pia = b.get("paste_into_apps") if isinstance(b.get("paste_into_apps"), dict) else {}
    pai = b.get("paste_into_ai") if isinstance(b.get("paste_into_ai"), dict) else {}
    apps = pia.get("apps")
    apps = [a for a in dict.fromkeys(str(x) for x in apps) if a in APPS] if isinstance(apps, list) \
        else list(DEFAULT_APPS)
    try:
        window = int(pia.get("window_min") or WINDOW_DEFAULT)
    except (TypeError, ValueError):
        window = WINDOW_DEFAULT
    return {
        "enabled": b.get("enabled") is True,
        "copy_from_ai": {"risky_scripts": _action(cfa.get("risky_scripts"), "warn"),
                         "sensitive": _action(cfa.get("sensitive"), "warn")},
        "paste_into_apps": {"action": _action(pia.get("action"), "log"),
                            "window_min": max(WINDOW_MIN, min(WINDOW_MAX, window)),
                            "apps": apps},
        "paste_into_ai": {"check_at_paste": pai.get("check_at_paste") is not False},
    }


def validate_settings(body: Any) -> tuple[dict, list[str]]:
    """Strict check for the portal: (normalized, errors)."""
    if not isinstance(body, dict):
        return normalize_settings({}), ["settings must be a JSON object"]
    errors: list[str] = []
    known = {"enabled", "copy_from_ai", "paste_into_apps", "paste_into_ai"}
    errors += [f"unknown field {k!r}" for k in body if k not in known]
    if "enabled" in body and not isinstance(body["enabled"], bool):
        errors.append("enabled must be true or false")

    def section(name, fields):
        v = body.get(name)
        if name not in body:
            return {}
        if not isinstance(v, dict):
            errors.append(f"{name} must be an object")
            return {}
        errors.extend(f"unknown field {name}.{k}" for k in v if k not in fields)
        return v

    cfa = section("copy_from_ai", {"risky_scripts", "sensitive"})
    for k in ("risky_scripts", "sensitive"):
        if k in cfa and cfa[k] not in ACTIONS:
            errors.append(f"copy_from_ai.{k} must be one of {', '.join(ACTIONS)}")
    pia = section("paste_into_apps", {"action", "window_min", "apps"})
    if "action" in pia and pia["action"] not in ACTIONS:
        errors.append(f"paste_into_apps.action must be one of {', '.join(ACTIONS)}")
    if "window_min" in pia:
        w = pia["window_min"]
        if isinstance(w, bool) or not isinstance(w, int) or not WINDOW_MIN <= w <= WINDOW_MAX:
            errors.append(f"paste_into_apps.window_min must be a whole number from {WINDOW_MIN} to {WINDOW_MAX}")
    if "apps" in pia:
        if not isinstance(pia["apps"], list):
            errors.append("paste_into_apps.apps must be a list")
        else:
            errors += [f"unknown app {a!r}" for a in pia["apps"] if a not in APPS]
    pai = section("paste_into_ai", {"check_at_paste"})
    if "check_at_paste" in pai and not isinstance(pai["check_at_paste"], bool):
        errors.append("paste_into_ai.check_at_paste must be true or false")
    return normalize_settings(body), errors


def tenant_settings(tenant_config: Optional[dict]) -> Optional[dict]:
    if kill_switch_on() or not isinstance(tenant_config, dict):
        return None
    s = normalize_settings(tenant_config.get(CONFIG_KEY))
    return s if s["enabled"] else None


def off_response() -> dict:
    return {"safe": True, "action": "pass", "inspection": "off", "copy_action": "pass",
            "guardrail_results": []}


def _worst(a: str, b: str) -> str:
    return a if _RANK.get(a, 0) >= _RANK.get(b, 0) else b


async def inspect_copy(text: str, tenant_config: dict, settings: dict, ctx: dict) -> dict:
    """Check copied text: risky_script plus the reply profile's checks."""
    from core import ai_reply
    reply = ai_reply.normalize_settings(tenant_config.get(ai_reply.CONFIG_KEY))
    checks = [RISKY] + [c for c in reply["checks"] if c != RISKY]
    profile = {**reply, "checks": checks, "custom_policies": False, "action": "flag"}
    body = await ai_reply.inspect(text, tenant_config, profile, ctx)
    hit = {g["guardrail"] for g in body.get("guardrail_results", []) if not g.get("passed")}
    rules = settings["copy_from_ai"]
    copy_action = "pass"
    if RISKY in hit:
        copy_action = _worst(copy_action, rules["risky_scripts"])
    if hit - {RISKY}:
        copy_action = _worst(copy_action, rules["sensitive"])
    if RISKY in hit:
        kind = "script"
    elif "```" in text or "source_code_protection" in hit:
        kind = "code"
    else:
        kind = "text"
    types = list(dict.fromkeys(m["type"] for m in body.get("matches", [])))
    reason = ""
    if copy_action != "pass":
        reason = "Copied AI content contains " + (", ".join(types[:5]) or ", ".join(sorted(hit)))
    return {**body, "safe": copy_action != "block",
            "action": {"pass": "pass", "log": "pass", "warn": "warn", "block": "block"}[copy_action],
            "copy_action": copy_action, "copy_kind": kind, "reason": reason,
            "reply_action": None}


def telemetry_row(source: str, body: dict, ctx: dict, *, tenant_id: str, agent_id: str,
                  device_id: str, run_id: str) -> dict:
    """The Telemetry row for a copy or a paste: kinds and types, never the text."""
    from core.ai_reply import _host
    host = _host(ctx.get("destination", "")) or "unknown"
    action = body.get("copy_action", "pass") if source == SOURCE_COPY \
        else str(ctx.get("paste_action") or "log")
    if action not in _RANK:
        action = "log"
    kind = body.get("copy_kind") if source == SOURCE_COPY else ctx.get("copy_kind")
    kind = kind if kind in KINDS else "text"
    meta = {
        "kind": "agent_chat_telemetry",
        "run_id": run_id,
        "tenant_id": tenant_id or "",
        "stage": source,
        "destination": host,
        "device_id": device_id,
        "copy_kind": kind,
        "blocked": action == "block",
        "copy_action": action,
        "block_reason": body.get("reason") or None,
        "tool_calls": [],
        "tool_call_count": 0,
        "input_guardrails": [],
        "output_guardrails": [{"guardrail": g["guardrail"], "passed": g["passed"],
                               "action": g["action"], "message": "",
                               **(ctx.get("policies") or {}).get(g["guardrail"], {})}
                              for g in body.get("guardrail_results", [])],
        "usage": {},
    }
    if source == SOURCE_COPY:
        meta["match_types"] = list(dict.fromkeys(m["type"] for m in body.get("matches", [])))[:20]
        meta["match_count"] = len(body.get("matches", []))
    else:
        meta["origin_site"] = _host(str(ctx.get("origin_site") or "")) or "unknown"
        try:
            meta["chars"] = max(0, min(10_000_000, int(ctx.get("chars") or 0)))
        except (TypeError, ValueError):
            meta["chars"] = 0
    return {
        "agent_key": agent_id or "",
        "endpoint": "/guardrails/output",
        "input_text": f"{source}:{host}",
        "action_taken": {"pass": "pass", "log": "log", "warn": "warn", "block": "block"}[action],
        "guardrails_triggered": [g["guardrail"] for g in body.get("guardrail_results", [])
                                 if not g.get("passed")],
        "latency_ms": body.get("inference_time_ms", 0),
        "metadata": meta,
    }
