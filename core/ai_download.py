"""Files downloaded from AI sites (docs/specs/ai-download-controls.md, task 1).

Tenant config block "download_controls" (absent = off):

    enabled               false
    executables           off | log | warn | block      (default warn)
    scripts               off | log | warn | block      (default warn)
    archives              off | log | warn | block      (default log)
    documents             off | log | warn | block      (default off)
    check_script_content  true    scripts up to 1 MB are read and checked
    edr_handoff           true    the device agent hashes the file and, on
                                  Windows, asks Microsoft Defender to scan it

The browser extension decides by type locally (the table below, mirrored in
examples/browser-extension/download_kind.js; a test ties them). Shield is
asked only for two things, both POST /guardrails/output with
context.source = "ai_download":

- a script's text (`output` set): checked with risky_script plus the
  sensitive-data checks of the AI reply profile (spec 1), as copied text is
  (core/copy_controls.py). A script is a file of code from top to bottom, so
  it is checked as one code block. A risky script raises the type's action to
  at least warn. The answer adds download_action, script_verdict and a
  reason the extension shows. No Telemetry row: the record below is the one
  row per download.
- the record (`output` empty): the client reports what happened (site, file
  name, kind, size, hash, action, script verdict, the user's choice, the
  Defender result). Written as one Telemetry row with metadata.stage
  "ai_download" and metadata.download. A warned, blocked, risky or
  Defender-flagged download also raises the ai_download_flagged webhook and
  SIEM event, in the background.

Never stored: the script text, the local path (it holds the user name; only
the file's own name is kept).

Kill switch: SHIELD_DOWNLOAD_CONTROLS=off answers as if every tenant had it
off. Imports nothing heavy, so the admin plane validates settings with it.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from typing import Any, Optional

log = logging.getLogger("votal.ai_download")

SOURCE = "ai_download"
CONFIG_KEY = "download_controls"
KILL_ENV = "SHIELD_DOWNLOAD_CONTROLS"
EVENT = "ai_download_flagged"

ACTIONS = ("off", "log", "warn", "block")
_RANK = {"pass": 0, "off": 0, "log": 1, "warn": 2, "block": 3}
KINDS = ("executable", "script", "archive", "document", "other")
KIND_RANK = {"other": 0, "document": 1, "archive": 2, "script": 3, "executable": 4}
#: kind -> its settings field
SETTING = {"executable": "executables", "script": "scripts", "archive": "archives",
           "document": "documents"}
DEFAULTS = {"executables": "warn", "scripts": "warn", "archives": "log", "documents": "off"}

#: kind -> extensions (spec section 3). The extension's download_kind.js
#: holds the same table.
KIND_EXTS = {
    "executable": ("exe", "msi", "msix", "appx", "dll", "scr", "com", "pif", "cpl", "sys", "app",
                   "pkg", "dmg", "deb", "rpm", "apk", "jar"),
    "script": ("ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
               "sh", "bash", "zsh", "command", "py", "rb", "pl", "applescript", "scpt", "reg", "lnk",
               "url", "iso"),
    "archive": ("zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "cab"),
    "document": ("pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "csv", "txt",
                 "md", "json", "html"),
}
EXT_KIND = {e: k for k, exts in KIND_EXTS.items() for e in exts}

#: MIME type -> kind. A type that disagrees with the extension makes the
#: download the more dangerous of the two.
MIME_KIND = {
    "application/x-msdownload": "executable", "application/x-msdos-program": "executable",
    "application/vnd.microsoft.portable-executable": "executable", "application/x-msi": "executable",
    "application/x-ms-installer": "executable", "application/x-apple-diskimage": "executable",
    "application/java-archive": "executable", "application/vnd.android.package-archive": "executable",
    "application/x-executable": "executable", "application/x-mach-binary": "executable",
    "application/x-sh": "script", "text/x-shellscript": "script", "application/x-shellscript": "script",
    "text/x-python": "script", "text/x-script.python": "script", "application/x-python": "script",
    "application/x-bat": "script", "application/bat": "script", "application/hta": "script",
    "text/vbscript": "script", "application/x-powershell": "script", "text/x-powershell": "script",
    "application/x-perl": "script", "text/x-perl": "script", "application/x-ruby": "script",
    "application/x-iso9660-image": "script",
    "application/zip": "archive", "application/x-zip-compressed": "archive",
    "application/x-7z-compressed": "archive", "application/x-rar-compressed": "archive",
    "application/vnd.rar": "archive", "application/x-tar": "archive", "application/gzip": "archive",
    "application/x-gzip": "archive", "application/x-bzip2": "archive", "application/x-xz": "archive",
    "application/vnd.ms-cab-compressed": "archive",
    "application/pdf": "document", "application/msword": "document",
    "application/vnd.ms-excel": "document", "application/vnd.ms-powerpoint": "document",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "document",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "document",
    "text/csv": "document", "text/plain": "document", "text/markdown": "document",
    "application/json": "document", "text/html": "document",
}

SCRIPT_MAX_CHARS = 1_000_000
SCRIPT_NAMES = {
    "ps1": "PowerShell script", "psm1": "PowerShell script", "psd1": "PowerShell script",
    "bat": "batch file", "cmd": "batch file", "vbs": "VBScript file", "vbe": "VBScript file",
    "js": "JavaScript file", "jse": "JavaScript file", "wsf": "Windows script", "wsh": "Windows script",
    "hta": "HTML application", "sh": "shell script", "bash": "shell script", "zsh": "shell script",
    "command": "shell script", "py": "Python script", "rb": "Ruby script", "pl": "Perl script",
    "applescript": "AppleScript", "scpt": "AppleScript", "reg": "registry file", "lnk": "shortcut",
    "url": "internet shortcut", "iso": "disk image",
}
#: risky_script category -> what the script does, for the warning
DOES = {
    "download_and_run": "downloads and runs code",
    "hidden_powershell": "runs hidden or encoded PowerShell",
    "defence_tampering": "turns off security protections",
    "persistence": "makes itself start automatically",
    "credential_access": "reads saved passwords or credentials",
    "log_clearing": "clears system logs",
}
SITE_NAMES = {
    "chatgpt.com": "ChatGPT", "chat.openai.com": "ChatGPT", "claude.ai": "Claude",
    "gemini.google.com": "Gemini", "copilot.microsoft.com": "Copilot", "copilot.com": "Copilot",
    "copilot.cloud.microsoft": "Copilot", "m365.cloud.microsoft": "Copilot", "perplexity.ai": "Perplexity", "www.perplexity.ai": "Perplexity",
    "grok.com": "Grok", "chat.deepseek.com": "DeepSeek",
}

SCRIPT_VERDICTS = ("risky", "clean", "not_checked", "timeout", "error")
EDR_ENGINES = ("defender", "none")
EDR_RESULTS = ("clean", "threat", "not_run", "timeout", "error")
USER_CHOICES = ("keep", "discard", "")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def kill_switch_on() -> bool:
    return os.environ.get(KILL_ENV, "").strip().lower() in ("off", "0", "false", "no")


# ── types ───────────────────────────────────────────────────────────────────

def base_name(name: Any) -> str:
    """The file's own name: never a path (a path holds the user name)."""
    n = re.split(r"[\\/]", str(name or ""))[-1].strip()
    return n[:255]


def classify(name: Any, mime: Any = "") -> str:
    """The kind of a download. Every extension of a double extension
    (report.pdf.exe) and the MIME type are looked at; the most dangerous wins."""
    n = base_name(name).lower().rstrip(". ")
    parts = n.split(".")[1:][-3:] if "." in n else []
    kinds = [EXT_KIND.get(p, "other") for p in parts] or ["other"]
    m = str(mime or "").split(";")[0].strip().lower()
    if m in MIME_KIND:
        kinds.append(MIME_KIND[m])
    return max(kinds, key=lambda k: KIND_RANK[k])


def extension(name: Any) -> str:
    n = base_name(name).lower()
    return n.rsplit(".", 1)[-1] if "." in n else ""


def site_name(destination: str) -> str:
    from core.ai_reply import _host
    host = _host(destination or "")
    return SITE_NAMES.get(host) or SITE_NAMES.get(host.removeprefix("www.")) or host or "an AI site"


# ── settings ────────────────────────────────────────────────────────────────

def _action(v, default: str) -> str:
    v = str(v or "").lower()
    return v if v in ACTIONS else default


def normalize_settings(block: Any) -> dict:
    b = block if isinstance(block, dict) else {}
    out = {"enabled": b.get("enabled") is True}
    for field, default in DEFAULTS.items():
        out[field] = _action(b.get(field), default)
    out["check_script_content"] = b.get("check_script_content") is not False
    out["edr_handoff"] = b.get("edr_handoff") is not False
    return out


def validate_settings(body: Any) -> tuple[dict, list[str]]:
    """Strict check for the portal: (normalized, errors)."""
    if not isinstance(body, dict):
        return normalize_settings({}), ["settings must be a JSON object"]
    errors: list[str] = []
    known = {"enabled", "check_script_content", "edr_handoff", *DEFAULTS}
    errors += [f"unknown field {k!r}" for k in body if k not in known]
    for k in ("enabled", "check_script_content", "edr_handoff"):
        if k in body and not isinstance(body[k], bool):
            errors.append(f"{k} must be true or false")
    for k in DEFAULTS:
        if k in body and body[k] not in ACTIONS:
            errors.append(f"{k} must be one of {', '.join(ACTIONS)}")
    return normalize_settings(body), errors


def tenant_settings(tenant_config: Optional[dict]) -> Optional[dict]:
    if kill_switch_on() or not isinstance(tenant_config, dict):
        return None
    s = normalize_settings(tenant_config.get(CONFIG_KEY))
    return s if s["enabled"] else None


def off_response() -> dict:
    return {"safe": True, "action": "pass", "inspection": "off", "download_action": "off",
            "guardrail_results": []}


def type_action(settings: dict, kind: str) -> str:
    field = SETTING.get(kind)
    return settings[field] if field else "off"


def _worst(a: str, b: str) -> str:
    return a if _RANK.get(a, 0) >= _RANK.get(b, 0) else b


# ── the script check ────────────────────────────────────────────────────────

def warning(kind: str, name: str, destination: str, categories: list[str]) -> str:
    """What the extension shows, e.g. "This PowerShell script came from
    ChatGPT and downloads and runs code."."""
    what = SCRIPT_NAMES.get(extension(name), "script") if kind == "script" else {
        "executable": "program", "archive": "archive", "document": "document"}.get(kind, "file")
    does = [DOES[c] for c in dict.fromkeys(categories) if c in DOES][:2]
    text = f"This {what} came from {site_name(destination)}"
    return text + (" and " + " and ".join(does) + "." if does else ".")


async def inspect_download(text: str, tenant_config: dict, settings: dict, ctx: dict) -> dict:
    """Check a script's text. Answers the download's action (the type's
    action, raised to warn by a risky script) and what to tell the user."""
    from core import ai_reply
    name = base_name(ctx.get("file_name"))
    kind = classify(name, ctx.get("mime"))
    if kind != "script" and ctx.get("kind") == "script":
        kind = "script"                       # the client saw something the name does not say
    action = type_action(settings, kind)
    if kind != "script" or not settings["check_script_content"] or action == "off":
        return {"safe": True, "action": "pass", "inspection": "on", "download_kind": kind,
                "download_action": action, "script_verdict": "not_checked", "reason": "",
                "guardrail_results": []}
    truncated = len(text) > SCRIPT_MAX_CHARS
    text = text[:SCRIPT_MAX_CHARS]
    reply = ai_reply.normalize_settings(tenant_config.get(ai_reply.CONFIG_KEY))
    checks = ["risky_script"] + [c for c in reply["checks"] if c != "risky_script"]
    profile = {**reply, "checks": checks, "custom_policies": False, "action": "flag",
               "max_chars": SCRIPT_MAX_CHARS + 16}
    # A script file is code from the first line to the last: one fenced block,
    # so every line is checked as code (risky_script only matches code).
    body = await ai_reply.inspect(f"```\n{text}\n```", tenant_config, profile, ctx)
    hit = {g["guardrail"] for g in body.get("guardrail_results", []) if not g.get("passed")}
    categories = list(dict.fromkeys(m["type"].split(":", 1)[1] for m in body.get("matches", [])
                                    if m["type"].startswith("risky_script:")))
    verdict = "risky" if "risky_script" in hit else "clean"
    if verdict == "risky":
        action = _worst(action, "warn")
    types = list(dict.fromkeys(m["type"] for m in body.get("matches", [])
                               if not m["type"].startswith("risky_script:")))
    reason = ""
    if verdict == "risky" or action in ("warn", "block"):
        reason = warning(kind, name, ctx.get("destination", ""), categories)
    if hit - {"risky_script"}:
        reason = (reason + " " if reason else "") + "It also contains " + (
            ", ".join(types[:5]) or ", ".join(sorted(hit - {"risky_script"}))) + "."
    return {"safe": action != "block",
            "action": {"off": "pass", "log": "pass", "warn": "warn", "block": "block"}[action],
            "inspection": "on", "download_kind": kind, "download_action": action,
            "script_verdict": verdict, "risky_categories": categories,
            "match_types": types[:20], "reason": reason, "truncated": truncated,
            "guardrail_results": body.get("guardrail_results", []),
            "inference_time_ms": body.get("inference_time_ms", 0)}


# ── the record ──────────────────────────────────────────────────────────────

def _int(v, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return 0


def _one_of(v, allowed, default: str) -> str:
    v = str(v or "").strip().lower()
    return v if v in allowed else default


def download_record(ctx: dict) -> dict:
    """metadata.download from what the client reported, each field checked:
    a file name and never a path, a real SHA-256 or nothing."""
    name = base_name(ctx.get("file_name"))
    kind = ctx.get("kind") if ctx.get("kind") in KINDS else classify(name, ctx.get("mime"))
    # The client's kind can only make a download more dangerous, never less.
    kind = max((kind, classify(name, ctx.get("mime"))), key=lambda k: KIND_RANK[k])
    sha = str(ctx.get("sha256") or "").strip().lower()
    edr = ctx.get("edr") if isinstance(ctx.get("edr"), dict) else {}
    from core.ai_reply import _host
    return {
        "site": _host(str(ctx.get("destination") or "")) or "unknown",
        "name": name,
        "kind": kind,
        "size": _int(ctx.get("size"), 0, 1 << 62),
        "sha256": sha if _SHA256.match(sha) else "",
        "action": _one_of(ctx.get("download_action"), ACTIONS, "log"),
        "script_verdict": _one_of(ctx.get("script_verdict"), SCRIPT_VERDICTS, "not_checked"),
        "user_choice": _one_of(ctx.get("user_choice"), USER_CHOICES, ""),
        "removed_after_completion": ctx.get("removed_after_completion") is True,
        "edr": {"engine": _one_of(edr.get("engine"), EDR_ENGINES, "none"),
                "result": _one_of(edr.get("result"), EDR_RESULTS, "not_run"),
                "threat": str(edr.get("threat") or "")[:200]},
    }


def flagged(rec: dict) -> bool:
    return (rec["action"] in ("warn", "block") or rec["script_verdict"] == "risky"
            or rec["edr"]["result"] == "threat")


def telemetry_row(rec: dict, ctx: dict, *, tenant_id: str, agent_id: str, device_id: str,
                  run_id: str) -> dict:
    action = rec["action"]
    if rec["edr"]["result"] == "threat" or rec["script_verdict"] == "risky":
        action = _worst(action, "warn")
    taken = {"off": "pass", "log": "log", "warn": "warn", "block": "block"}[action]
    reason = None
    if flagged(rec):
        bits = [f"{rec['kind']} from {rec['site']}"]
        if rec["script_verdict"] == "risky":
            bits.append("risky script")
        if rec["edr"]["result"] == "threat":
            bits.append("Defender: " + (rec["edr"]["threat"] or "threat"))
        if rec["user_choice"]:
            bits.append(f"user chose {rec['user_choice']}")
        reason = "; ".join(bits)
    return {
        "agent_key": agent_id or "",
        "endpoint": "/guardrails/output",
        "input_text": f"{SOURCE}:{rec['site']}:{rec['name']}",
        "action_taken": taken,
        "guardrails_triggered": (["risky_script"] if rec["script_verdict"] == "risky" else [])
                                + (["edr_threat"] if rec["edr"]["result"] == "threat" else []),
        "latency_ms": 0,
        "metadata": {
            "kind": "agent_chat_telemetry",
            "run_id": run_id,
            "tenant_id": tenant_id or "",
            "stage": SOURCE,
            "destination": rec["site"],
            "device_id": device_id,
            "blocked": rec["action"] == "block",
            "block_reason": reason,
            "download": rec,
            "reported_by": _one_of(ctx.get("reported_by"), ("extension", "device-agent"), "extension"),
            "tool_calls": [],
            "tool_call_count": 0,
            "input_guardrails": [],
            "output_guardrails": [],
            "usage": {},
        },
    }


# ── the webhook and SIEM event ──────────────────────────────────────────────

def _per_minute() -> int:
    try:
        return max(1, min(10000, int(os.environ.get("SHIELD_DOWNLOAD_ALERTS_PER_MINUTE", 60))))
    except ValueError:
        return 60


def event_payload(tenant_id: str, rec: dict, *, user: str, device_id: str,
                  now: Optional[float] = None) -> Optional[dict]:
    """The event, or None past the tenant's per-minute cap (one "more"
    summary then). Uses Redis: call it off the event loop."""
    from core.dlp import devices as dv
    now = float(now if now is not None else time.time())
    minute = int(now // 60)
    if dv._incr(f"ai_download_alert_rate:{tenant_id}:{minute}", 120) > _per_minute():
        if dv._incr(f"ai_download_alert_more:{tenant_id}:{minute}", 120) == 1:
            return {"reason": "more", "at": now}
        return None
    return {**rec, "user": str(user or "")[:200], "device_id": str(device_id or "")[:200], "at": now}


async def _deliver(tenant_id: str, rec: dict, user: str, device_id: str) -> None:
    try:
        p = await asyncio.to_thread(event_payload, tenant_id, rec, user=user, device_id=device_id)
        if p is None:
            return
        from core.webhook_dispatcher import dispatch_event
        await dispatch_event(tenant_id, EVENT, p)
    except Exception:
        log.warning("ai_download event skipped for %s", tenant_id, exc_info=True)


def schedule_event(tenant_id: str, rec: dict, *, user: str, device_id: str) -> bool:
    """Starts the event in the background for a flagged download. Never raises."""
    try:
        if not tenant_id or not flagged(rec):
            return False
        try:
            from core.feature_flags import WEBHOOKS_ENABLED
            if not WEBHOOKS_ENABLED:
                return False
        except Exception:
            pass
        asyncio.get_running_loop().create_task(_deliver(tenant_id, rec, user, device_id))
        return True
    except Exception:
        return False
