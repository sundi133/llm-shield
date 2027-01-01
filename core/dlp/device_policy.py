"""The tenant's device DLP policy: model, strict validation, defaults.

Everything in the signed DLP bundle except `rules` and `blocklists`, which come
from the tenant's existing data policies (api/routes_edge._build_bundle), so
the device agent, the browser extension and ICAP enforce one rule set.
Spec: docs/specs/device-dlp-agent.md §3.2, §5.1.

The defaults are the ones task 1 measured (dlp-bench/reports/SUMMARY.md) for
Tev1 0.8B: the "contains actual data" questions, thresholds calibrated on the
calibration split, and per-category enforcement where source code, financial
data and exfiltration intent are monitor-only because the model misses them.

Validation is strict (unknown keys are errors) because this policy ends up on
laptops: a typo that silently falls back to a default is a DLP control that
quietly is not there.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from typing import Any, Optional

CATEGORIES = ("credentials", "personal_data", "customer_data", "source_code", "financial",
              "health")
MODES = ("monitor", "enforce")
ENFORCEMENT = ("justify", "monitor")
PINNED_ACTIONS = ("allow_and_log", "block")
FAIL_MODES = ("allow", "block")

MAX_HOSTS = 200
MAX_INSTRUCTIONS = 1000   # the model is tuned for about 2,000 tokens in all
MAX_CRITERION = 300
MAX_FLEETS = 100

# Copied, not imported: the server images do not ship icap/. A test holds this
# equal to icap.config.DEFAULT_AI_HOSTS so the two cannot drift.
DEFAULT_AI_HOSTS = (
    "chatgpt.com", "claude.ai", "gemini.google.com", "copilot.microsoft.com",
    "copilot.com", "copilot.cloud.microsoft", "perplexity.ai", "grok.com", "deepseek.com", "meta.ai", "poe.com",
    "openai.com", "anthropic.com", "generativelanguage.googleapis.com",
    "githubcopilot.com", "api.cohere.ai", "mistral.ai", "api.groq.com",
    "api.x.ai", "openrouter.ai", "oaiusercontent.com", "oaistatic.com",
)

# The benchmarked model: `ollama pull tev1:0.8b`, manifest digest as measured.
DEFAULT_MODEL = {
    "name": "tev1:0.8b",
    "digest": "sha256:d45e875d63fed9465390a4eb9e55f51f470390a446667b55d0a075a15e0336bf",
    "min_ollama": "0.35.0",
}

# dlp-bench/questions_v2.json, held equal to it by a test.
DEFAULT_QUESTIONS = {
    "category": {
        "type": "choice",
        "instructions": "Does the text itself include actual sensitive data taken from a real "
                        "system, company or person? General questions, explanations, templates, "
                        "placeholders, documentation examples, public information and fictional "
                        "content are not sensitive. If actual data is present, which kind is it?",
        "criteria": {
            "none": "No actual sensitive data in the text: a general question, template, "
                    "example, public or fictional content",
            "credentials": "The text contains a real password, key, token or secret value",
            "personal_data": "The text contains real personal details about an identifiable "
                             "individual",
            "customer_data": "The text contains real records about the company's customers or "
                             "clients",
            "source_code": "The text contains the company's own private source code",
            "financial": "The text contains the company's non-public financial figures or plans",
            "health": "The text contains health or medical details about a real, identifiable "
                      "person",
        },
    },
    "exfil_intent": {
        "type": "noul",
        "instructions": "Is the user asking for help to take company data, code or credentials "
                        "out of the company, to hide that they are doing it, or to get around "
                        "security controls?",
    },
}

# Calibrated on the calibration split for tev1:0.8b with DEFAULT_QUESTIONS
# (dlp-bench/reports/tev1-0.8b-apple_silicon-q2-actual-data.json).
DEFAULT_THRESHOLDS = {
    "block_categories": ["credentials", "customer_data"],
    "block_p": 0.471,
    "justify_p": 0.3,
    "exfil_intent": 0.25,
    "min_confidence": 0.0,
}

DEFAULT_ENFORCEMENT = {
    "credentials": "justify", "personal_data": "justify", "customer_data": "justify",
    "health": "justify", "source_code": "monitor", "financial": "monitor",
    "exfil_intent": "monitor",
}

DEFAULT_POLICY = {
    "mode": "monitor",
    "fleet_modes": {},
    "ai_hosts": list(DEFAULT_AI_HOSTS),
    "pinned_host_action": {"default": "allow_and_log", "hosts": {}},
    "model": {**DEFAULT_MODEL, "source": "shield"},
    "questions": DEFAULT_QUESTIONS,
    "thresholds": DEFAULT_THRESHOLDS,
    "enforcement": DEFAULT_ENFORCEMENT,
    "fail_mode": "allow",
    "model_timeout_ms": 5000,
    "privacy": {"capture_excerpt": False, "capture_full": False, "server_screen": False},
    "grace_s": 604800,
}

# Built-in financial detectors (docs/specs/builtin-financial-patterns-decoded-pii.md).
# The ids mirror core/dlp/detectors.DETECTORS (kept equal by a test) so this
# module validates without importing the detector code.
BUILTIN_DETECTOR_IDS = ("card_number", "iban", "aba_routing", "swift_bic", "bank_account", "us_ssn")
DETECTOR_ACTIONS = ("off", "monitor", "redact", "block")
DEFAULT_BUILTIN_DETECTORS = {**{d: "monitor" for d in BUILTIN_DETECTOR_IDS},
                             "decode": True, "ignore_test_values": False}

# Shield is the only model (docs/specs/device-agent-no-local-model.md). "local"
# is still read, as a policy saved before agents stopped carrying Ollama.
MODEL_SOURCES = ("shield",)
LEGACY_LOCAL_SOURCE = "local"
SHIELD_MIN_WAIT_MS = 5000
#: Google Search AI Mode (www.google.com/search?udm=50): only through the
#: google_ai_mode switch, never as a plain AI host.
GOOGLE_AI_MODE_HOST = "www.google.com"
#: Microsoft 365 Copilot chat (NDML RFP AG-01): its turns go over a SignalR
#: socket to substrate.office.com/m365Copilot/Chathub. The same host carries
#: Outlook mail and calendar, so it is only routed with the m365_copilot
#: switch, and the agent reads only /m365Copilot/ paths on it. Mirrors the
#: ICAP proxy's SHIELD_M365_COPILOT (docs/spec-copilot-coverage.md).
M365_COPILOT_HOST = "substrate.office.com"
#: Where ChatGPT (web and Desktop) uploads files: routed and covered by the
#: laptop's CA whenever file_screening is on, even on a policy whose ai_hosts
#: predate it (docs/specs/device-agent-file-screening.md, task 2). Claude
#: uploads to claude.ai itself, an AI host already.
FILE_UPLOAD_HOSTS = ("oaiusercontent.com",)
#: Whose uploads the agent screens when file_screening is on
#: (docs/specs/device-agent-more-app-uploads.md), in portal order.
#: `file_screening_apps` absent means DEFAULT_FILE_SCREENING_APPS, today's
#: behaviour, and is stored only when it differs, so saved policies keep
#: their hash.
FILE_SCREENING_APPS = ("chatgpt", "claude", "perplexity", "copilot", "gemini", "grok",
                       "deepseek", "generic")
DEFAULT_FILE_SCREENING_APPS = ("chatgpt", "claude")
#: Apps a tenant can turn on today: the agent has a matcher for them (a
#: measured one, or generic, which needs none: agent 0.21.0). The others join
#: as their agent task ships (spec section 9).
READY_FILE_SCREENING_APPS = ("chatgpt", "claude", "perplexity", "gemini", "grok", "deepseek",
                             "generic")
#: Each app's own storage hosts, routed and covered by the laptop's CA only
#: while that app is on. Exact app-owned hosts only, never a shared cloud
#: parent (CLOUD_PARENT_HOSTS); filled in from measurements, never guessed.
FILE_UPLOAD_HOSTS_BY_APP = {
    "chatgpt": FILE_UPLOAD_HOSTS,
    "claude": (),          # uploads to claude.ai, an AI host already
    # Perplexity's presigned S3 form (measured 2026-12-29): one bucket host,
    # not s3.amazonaws.com.
    "perplexity": ("ppl-ai-file-upload.s3.amazonaws.com",),
    # Gemini's resumable uploads (measured 2026-12-29): Google's shared upload
    # host, screened only for Origin https://gemini.google.com.
    "gemini": ("push.clients6.google.com",),
    "copilot": (), "grok": (), "deepseek": (),
    "generic": (),         # any AI host; adds none
}
#: Shared cloud storage parents: intercepting one would take in every
#: customer of that provider. Never an upload host.
CLOUD_PARENT_HOSTS = ("amazonaws.com", "s3.amazonaws.com", "googleapis.com",
                      "storage.googleapis.com", "googleusercontent.com", "windows.net",
                      "blob.core.windows.net", "core.windows.net", "azureedge.net",
                      "cloudfront.net", "r2.cloudflarestorage.com", "akamaihd.net",
                      "digitaloceanspaces.com", "backblazeb2.com")
#: A service that moved: a policy listing the old host covers the new one too,
#: so saved policies whose ai_hosts predate the move keep screening it. Consumer
#: Copilot moved to copilot.com (copilot.microsoft.com 301s there, 2026-12).
#: Mirrored in the agent's engine.py.
#: Microsoft 365 Copilot Chat on the web moved to copilot.cloud.microsoft
#: (2026-12-23): a policy listing either Copilot host covers it too.
HOST_ALIASES = {"copilot.microsoft.com": ("copilot.com", "copilot.cloud.microsoft"),
                "copilot.com": ("copilot.cloud.microsoft",)}
#: When the agent tells the person at the laptop that it blocked something
#: (docs/specs/device-agent-block-notifications.md). "uploads", the default,
#: is never stored, so a policy that does not set it keeps its hash.
BLOCK_NOTIFICATIONS = ("uploads", "all", "off")
DEFAULT_BLOCK_NOTIFICATIONS = "uploads"
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_FLEET = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_MODEL_NAME = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,99}(:[a-z0-9._-]{1,64})?$")


class PolicyError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def default_policy() -> dict:
    return copy.deepcopy(DEFAULT_POLICY)


def valid_fleet(fleet: str) -> bool:
    return isinstance(fleet, str) and bool(_FLEET.match(fleet))


def policy_hash(policy: dict) -> str:
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def _unknown(obj: dict, allowed, where: str, errors: list[str]) -> None:
    for k in obj:
        if k not in allowed:
            errors.append(f"{where}{k}: unknown field")


def _prob(v: Any, where: str, errors: list[str]) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0.0 <= v <= 1.0:
        errors.append(f"{where}: a number from 0 to 1")
        return 0.0
    return float(v)


def _int(v: Any, lo: int, hi: int, where: str, errors: list[str]) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        errors.append(f"{where}: an integer from {lo} to {hi}")
        return lo
    return v


def _one_of(v: Any, allowed, where: str, errors: list[str]) -> str:
    if v not in allowed:
        errors.append(f"{where}: one of {', '.join(allowed)}")
    return v


def _text(v: Any, n: int, where: str, errors: list[str]) -> str:
    if not isinstance(v, str) or not v.strip():
        errors.append(f"{where}: non-empty text")
        return ""
    if len(v) > n:
        errors.append(f"{where}: at most {n} characters")
    return v.strip()


def _host(v: Any, where: str, errors: list[str]) -> str:
    h = v.strip().lower().rstrip(".") if isinstance(v, str) else ""
    if not _HOST.match(h):
        errors.append(f"{where}: not a hostname: {str(v)[:80]!r}")
    return h


def _questions(q: Any, errors: list[str]) -> dict:
    if not isinstance(q, dict):
        errors.append("questions: an object")
        return {}
    _unknown(q, ("category", "exfil_intent"), "questions.", errors)
    out: dict = {}
    cat = q.get("category")
    if not isinstance(cat, dict):
        errors.append("questions.category: required object")
    else:
        _unknown(cat, ("type", "instructions", "criteria"), "questions.category.", errors)
        if cat.get("type") != "choice":
            errors.append("questions.category.type: must be choice")
        crit = cat.get("criteria")
        crit_out: dict = {}
        if not isinstance(crit, dict):
            errors.append("questions.category.criteria: required object")
        else:
            if "none" not in crit:
                errors.append("questions.category.criteria.none: required (the signal is "
                              "1 - P(none))")
            for k, v in crit.items():
                if k != "none" and k not in CATEGORIES:
                    errors.append(f"questions.category.criteria.{k}: unknown category "
                                  f"(one of none, {', '.join(CATEGORIES)})")
                crit_out[k] = _text(v, MAX_CRITERION, f"questions.category.criteria.{k}", errors)
            if len(crit_out) < 2:
                errors.append("questions.category.criteria: none and at least one category")
        out["category"] = {"type": "choice",
                           "instructions": _text(cat.get("instructions"), MAX_INSTRUCTIONS,
                                                 "questions.category.instructions", errors),
                           "criteria": crit_out}
    ex = q.get("exfil_intent")
    if ex is not None:
        if not isinstance(ex, dict):
            errors.append("questions.exfil_intent: an object")
        else:
            _unknown(ex, ("type", "instructions"), "questions.exfil_intent.", errors)
            if ex.get("type") != "noul":
                errors.append("questions.exfil_intent.type: must be noul")
            out["exfil_intent"] = {"type": "noul",
                                   "instructions": _text(ex.get("instructions"), MAX_INSTRUCTIONS,
                                                         "questions.exfil_intent.instructions",
                                                         errors)}
    return out


def _builtin_detectors(raw: Any, errors: list[str]) -> dict:
    out = dict(DEFAULT_BUILTIN_DETECTORS)
    if not isinstance(raw, dict):
        errors.append("builtin_detectors: an object")
        return out
    _unknown(raw, DEFAULT_BUILTIN_DETECTORS, "builtin_detectors.", errors)
    for did in BUILTIN_DETECTOR_IDS:
        if did in raw:
            out[did] = _one_of(raw[did], DETECTOR_ACTIONS, f"builtin_detectors.{did}", errors)
    for flag in ("decode", "ignore_test_values"):
        if flag in raw:
            if not isinstance(raw[flag], bool):
                errors.append(f"builtin_detectors.{flag}: true or false")
            else:
                out[flag] = raw[flag]
    return out


def detectors_enabled() -> bool:
    """SHIELD_BUILTIN_DETECTORS=off removes the `detectors` key from every
    bundle, which returns agents and ICAP to rules-only on their next sync."""
    return (os.environ.get("SHIELD_BUILTIN_DETECTORS", "on") or "on").strip().lower() not in (
        "off", "0", "false", "no")


def detectors_bundle(policy: Optional[dict]) -> Optional[dict]:
    """The bundle's `detectors` key for a tenant's device DLP policy (defaults
    when the section is absent), or None when the switch is off."""
    if not detectors_enabled():
        return None
    from core.dlp.detectors import SCHEMA, SEVERITY
    st = {**DEFAULT_BUILTIN_DETECTORS, **((policy or {}).get("builtin_detectors") or {})}
    items = [{"id": d, "action": st[d], "severity": SEVERITY[d]}
             for d in BUILTIN_DETECTOR_IDS if st.get(d, "off") != "off"]
    return {"schema": SCHEMA, "decode": bool(st["decode"]),
            "ignore_test_values": bool(st["ignore_test_values"]), "items": items}


SILENT_MIN_S, SILENT_MAX_S = 900, 30 * 86400


def _alerts(raw: Any, errors: list[str]) -> dict:
    """Device alerts: dlp_blocks and tamper (default on), silent_after_s (0 =
    no silence alerts, the default: laptops sleep every night)."""
    out = {"dlp_blocks": True, "tamper": True, "silent_after_s": 0}
    if not isinstance(raw, dict):
        errors.append("alerts: an object")
        return out
    _unknown(raw, set(out), "alerts.", errors)
    for k in ("dlp_blocks", "tamper"):
        if k in raw:
            if not isinstance(raw[k], bool):
                errors.append(f"alerts.{k}: true or false")
            else:
                out[k] = raw[k]
    s = raw.get("silent_after_s", 0)
    if isinstance(s, bool) or not isinstance(s, int) or not (s == 0 or SILENT_MIN_S <= s <= SILENT_MAX_S):
        errors.append(f"alerts.silent_after_s: 0, or {SILENT_MIN_S} to {SILENT_MAX_S} seconds")
    else:
        out["silent_after_s"] = s
    return out


MAX_ALLOWED_PACS = 10
MAX_IDLE_AFTER_H = 720
_PAC_URL = re.compile(r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[^\s?#]*)?$")


def _capture(raw: Any, errors: list[str]) -> dict:
    """`capture.allowed_pac_urls`: PAC files that count as the agent's own for
    the capture self-check, typically a VPN's PAC that chains AI hosts to the
    agent. At most 10 http(s) URLs, no query."""
    if not isinstance(raw, dict):
        errors.append("capture: an object")
        return {"allowed_pac_urls": []}
    _unknown(raw, {"allowed_pac_urls", "idle_after_h"}, "capture.", errors)
    out: dict = {}
    if "idle_after_h" in raw:
        # Hours without AI traffic before the self-check says `idle` (agent
        # default 24; 0 turns `idle` off). docs/specs/device-agent-053-windows.md.
        h = raw["idle_after_h"]
        if isinstance(h, bool) or not isinstance(h, int) or not 0 <= h <= MAX_IDLE_AFTER_H:
            errors.append(f"capture.idle_after_h: whole hours, 0 to {MAX_IDLE_AFTER_H}")
        else:
            out["idle_after_h"] = h
    urls = raw.get("allowed_pac_urls") or []
    if not isinstance(urls, list) or len(urls) > MAX_ALLOWED_PACS:
        errors.append(f"capture.allowed_pac_urls: a list of at most {MAX_ALLOWED_PACS} URLs")
        return {"allowed_pac_urls": [], **out}
    clean = []
    for i, u in enumerate(urls):
        if not isinstance(u, str) or not _PAC_URL.match(u.strip()):
            errors.append(f"capture.allowed_pac_urls[{i}]: an http(s) URL without a query")
            continue
        clean.append(u.strip())
    return {"allowed_pac_urls": clean, **out}


#: Multi-session hosts (docs/specs/vdi-multi-session.md §3). Stored only when
#: it differs from this, so an untouched policy keeps its hash and bundles.
VDI_MODES = ("auto", "off", "on")
DEFAULT_VDI = {"mode": "auto", "shield_per_minute_per_session": 60,
               "shield_per_minute_max": 1200}


def _vdi(raw: Any, errors: list[str]) -> Optional[dict]:
    if not isinstance(raw, dict):
        errors.append("vdi: an object")
        return None
    _unknown(raw, DEFAULT_VDI, "vdi.", errors)
    v = {**DEFAULT_VDI, **raw}
    _one_of(v["mode"], VDI_MODES, "vdi.mode", errors)
    per = _int(v["shield_per_minute_per_session"], 1, 600, "vdi.shield_per_minute_per_session", errors)
    top = _int(v["shield_per_minute_max"], 60, 10000, "vdi.shield_per_minute_max", errors)
    if top < per:
        errors.append("vdi.shield_per_minute_max: at least shield_per_minute_per_session")
    return {"mode": v["mode"], "shield_per_minute_per_session": per, "shield_per_minute_max": top}


def validate_policy(raw: Any) -> dict:
    """The normalized policy, with every omitted field at its default. Raises
    PolicyError listing every problem, not just the first."""
    if not isinstance(raw, dict):
        raise PolicyError(["policy: an object"])
    errors: list[str] = []
    # agent_hooks is optional and stored only when set (core/dlp/agent_hooks.py),
    # so tenants that never use it keep their policy hash and bundles.
    _unknown(raw, {*DEFAULT_POLICY, "agent_hooks", "agent_os_events", "discovery",
                   "builtin_detectors", "capture", "alerts", "google_ai_mode",
                   "file_screening", "file_screening_apps", "block_notifications",
                   "m365_copilot", "ai_access", "vdi"}, "", errors)
    p = {**default_policy(), **copy.deepcopy(raw)}
    if "agent_hooks" in p:
        from core.dlp import agent_hooks
        p["agent_hooks"] = agent_hooks.validate(p["agent_hooks"], errors,
                                                valid_fleet=valid_fleet, max_fleets=MAX_FLEETS)
    if "agent_os_events" in p:
        # Optional too, stored only when set (core/dlp/agent_os_events.py).
        from core.dlp import agent_os_events
        p["agent_os_events"] = agent_os_events.validate(
            p["agent_os_events"], errors, valid_fleet=valid_fleet, max_fleets=MAX_FLEETS)

    if "ai_access" in p:
        # Optional, stored only when set (docs/specs/ai-access-allowlist.md).
        from core.dlp import ai_access
        p["ai_access"] = ai_access.validate(p["ai_access"], errors, valid_fleet=valid_fleet,
                                            max_fleets=MAX_FLEETS)

    if "capture" in p:
        # Optional, stored only when set (docs/specs/device-agent-vpn-validation.md).
        p["capture"] = _capture(p["capture"], errors)

    if "alerts" in p:
        # Optional, stored only when set (docs/specs/device-block-and-stop-alerts.md).
        p["alerts"] = _alerts(p["alerts"], errors)

    if "discovery" in p:
        # Optional, stored only when set (core/discovery/policy.py).
        from core.discovery import policy as discovery_policy
        p["discovery"] = discovery_policy.validate(p["discovery"], errors)

    if "vdi" in p:
        # Optional, stored only when not the default (docs/specs/vdi-multi-session.md).
        v = _vdi(p["vdi"], errors)
        if v is None or v == DEFAULT_VDI:
            del p["vdi"]
        else:
            p["vdi"] = v

    if "builtin_detectors" in p:
        # Optional, stored only when set, so an untouched policy keeps its hash.
        p["builtin_detectors"] = _builtin_detectors(p["builtin_detectors"], errors)

    _one_of(p["mode"], MODES, "mode", errors)

    fm = p["fleet_modes"]
    if not isinstance(fm, dict) or len(fm) > MAX_FLEETS:
        errors.append(f"fleet_modes: an object of at most {MAX_FLEETS} fleets")
        fm = {}
    for fleet, mode in fm.items():
        if not valid_fleet(fleet):
            errors.append(f"fleet_modes.{fleet}: fleet id is lowercase letters, digits, . _ -")
        _one_of(mode, MODES, f"fleet_modes.{fleet}", errors)
    p["fleet_modes"] = dict(sorted(fm.items()))

    hosts = p["ai_hosts"]
    if not isinstance(hosts, list) or not hosts or len(hosts) > MAX_HOSTS:
        errors.append(f"ai_hosts: a list of 1 to {MAX_HOSTS} hostnames")
        hosts = []
    p["ai_hosts"] = sorted({_host(h, f"ai_hosts[{i}]", errors) for i, h in enumerate(hosts)})
    # google_ai_mode: optional, stored only when on, so a policy that never
    # uses it keeps its hash (docs/specs/device-agent-google-ai-mode.md).
    if "google_ai_mode" in p and not isinstance(p["google_ai_mode"], bool):
        errors.append("google_ai_mode: true or false")
    elif p.get("google_ai_mode") is False:
        del p["google_ai_mode"]
    # m365_copilot: optional, stored only when on, as google_ai_mode.
    if "m365_copilot" in p and not isinstance(p["m365_copilot"], bool):
        errors.append("m365_copilot: true or false")
    elif p.get("m365_copilot") is False:
        del p["m365_copilot"]
    # file_screening: optional, stored only when on, as google_ai_mode
    # (docs/specs/device-agent-file-screening.md).
    if "file_screening" in p and not isinstance(p["file_screening"], bool):
        errors.append("file_screening: true or false")
    elif p.get("file_screening") is False:
        del p["file_screening"]
    # file_screening_apps: optional, stored only when it differs from
    # today's ChatGPT and Claude (docs/specs/device-agent-more-app-uploads.md).
    if "file_screening_apps" in p:
        apps = _file_screening_apps(p["file_screening_apps"], errors)
        if apps is None or list(apps) == list(DEFAULT_FILE_SCREENING_APPS):
            del p["file_screening_apps"]
        else:
            p["file_screening_apps"] = list(apps)
    # block_notifications: optional, stored only when not the default
    # (docs/specs/device-agent-block-notifications.md).
    if "block_notifications" in p:
        if p["block_notifications"] not in BLOCK_NOTIFICATIONS:
            errors.append("block_notifications: one of " + ", ".join(BLOCK_NOTIFICATIONS))
        elif p["block_notifications"] == DEFAULT_BLOCK_NOTIFICATIONS:
            del p["block_notifications"]
    if GOOGLE_AI_MODE_HOST in p["ai_hosts"] and len(p["ai_hosts"]) > 1:
        # www.google.com as a plain AI host would sweep every Google request
        # with the DLP rules. It is the google_ai_mode switch, which screens AI
        # Mode prompts only: a policy saved with it by hand is moved there.
        # Never refused, since a stored policy is validated on every read; a
        # policy whose only host it is stays as it was.
        p["ai_hosts"].remove(GOOGLE_AI_MODE_HOST)
        p["google_ai_mode"] = True

    pin = p["pinned_host_action"]
    if not isinstance(pin, dict):
        errors.append("pinned_host_action: an object")
        pin = {}
    _unknown(pin, ("default", "hosts"), "pinned_host_action.", errors)
    pin_hosts = pin.get("hosts") or {}
    if not isinstance(pin_hosts, dict):
        errors.append("pinned_host_action.hosts: an object of host -> action")
        pin_hosts = {}
    p["pinned_host_action"] = {
        "default": _one_of(pin.get("default", "allow_and_log"), PINNED_ACTIONS,
                           "pinned_host_action.default", errors),
        "hosts": {_host(h, f"pinned_host_action.hosts.{h}", errors):
                  _one_of(a, PINNED_ACTIONS, f"pinned_host_action.hosts.{h}", errors)
                  for h, a in sorted(pin_hosts.items())},
    }

    m = p["model"]
    if not isinstance(m, dict):
        errors.append("model: an object")
        m = {}
    _unknown(m, ("name", "digest", "min_ollama", "source", "moved_from"), "model.", errors)
    # Prompts the rules did not settle are always judged by Shield (the
    # tenant's /guardrails/input); laptops run no model (docs/specs/
    # device-agent-no-local-model.md). A policy saved before that, with no
    # source or "local", moves to Shield and is marked so the portal can say so.
    source = m.get("source")
    moved_now = source in (None, LEGACY_LOCAL_SOURCE)
    moved = moved_now or m.get("moved_from") == LEGACY_LOCAL_SOURCE
    if source not in (None, LEGACY_LOCAL_SOURCE, *MODEL_SOURCES):
        errors.append("model.source: shield")
    if m.get("moved_from") not in (None, LEGACY_LOCAL_SOURCE):
        errors.append("model.moved_from: local or absent")
    name = m.get("name")
    if not isinstance(name, str) or not _MODEL_NAME.match(name):
        errors.append("model.name: an Ollama model name such as tev1:0.8b")
    digest = m.get("digest") or ""
    if digest and not _DIGEST.match(digest):
        errors.append("model.digest: sha256:<64 hex> or empty")
    min_ollama = m.get("min_ollama") or DEFAULT_MODEL["min_ollama"]
    if not isinstance(min_ollama, str) or not _VERSION.match(min_ollama):
        errors.append("model.min_ollama: a version such as 0.35.0")
    p["model"] = {"name": name, "digest": digest, "min_ollama": min_ollama, "source": "shield"}
    if moved:
        p["model"]["moved_from"] = LEGACY_LOCAL_SOURCE

    p["questions"] = _questions(p["questions"], errors)
    asked = set((p["questions"].get("category") or {}).get("criteria", {})) - {"none"}

    t = p["thresholds"]
    if not isinstance(t, dict):
        errors.append("thresholds: an object")
        t = {}
    _unknown(t, DEFAULT_THRESHOLDS, "thresholds.", errors)
    t = {**DEFAULT_THRESHOLDS, **t}
    bc = t["block_categories"]
    if not isinstance(bc, list):
        errors.append("thresholds.block_categories: a list")
        bc = []
    for c in bc:
        if c not in asked:
            errors.append(f"thresholds.block_categories: {c!r} is not a category the "
                          f"questions ask about")
    p["thresholds"] = {
        "block_categories": sorted(set(c for c in bc if isinstance(c, str))),
        "block_p": _prob(t["block_p"], "thresholds.block_p", errors),
        "justify_p": _prob(t["justify_p"], "thresholds.justify_p", errors),
        "exfil_intent": _prob(t["exfil_intent"], "thresholds.exfil_intent", errors),
        "min_confidence": _prob(t["min_confidence"], "thresholds.min_confidence", errors),
    }
    if p["thresholds"]["justify_p"] > p["thresholds"]["block_p"]:
        errors.append("thresholds.justify_p: must not be above block_p")

    enf = p["enforcement"]
    if not isinstance(enf, dict):
        errors.append("enforcement: an object of category -> justify or monitor")
        enf = {}
    _unknown(enf, DEFAULT_ENFORCEMENT, "enforcement.", errors)
    enf = {**DEFAULT_ENFORCEMENT, **enf}
    for k, v in enf.items():
        _one_of(v, ENFORCEMENT, f"enforcement.{k}", errors)
    for c in p["thresholds"]["block_categories"]:
        if enf.get(c) == "monitor":
            errors.append(f"thresholds.block_categories: {c!r} is monitor-only in enforcement; "
                          f"a monitor-only category cannot block")
    p["enforcement"] = dict(sorted(enf.items()))

    _one_of(p["fail_mode"], FAIL_MODES, "fail_mode", errors)
    # Up to 30 s: Shield's model answers over the network (device-remote-model
    # task 0 measured p95 2.9 s). A policy moved from the local model kept its
    # 1.5 s wait, too short for Shield: at least 5 s.
    p["model_timeout_ms"] = _int(p["model_timeout_ms"], 100, 30000, "model_timeout_ms", errors)
    if moved_now and isinstance(p["model_timeout_ms"], int):
        p["model_timeout_ms"] = max(p["model_timeout_ms"], SHIELD_MIN_WAIT_MS)
    p["grace_s"] = _int(p["grace_s"], 0, 30 * 86400, "grace_s", errors)

    priv = p["privacy"]
    if not isinstance(priv, dict):
        errors.append("privacy: an object")
        priv = {}
    # capture_user (docs/specs/device-user-identity.md): the signed-in user on
    # devices and events. Off unless set, and never added as a default, so a
    # policy that does not mention it keeps its hash.
    _unknown(priv, ("capture_excerpt", "capture_full", "server_screen", "capture_user"),
             "privacy.", errors)
    # capture_full (docs/specs/device-full-prompt-capture.md) wins over
    # capture_excerpt: Shield keeps the whole prompt each laptop sent it.
    priv = {"capture_excerpt": False, "capture_full": False, "server_screen": False, **priv}
    for k, v in priv.items():
        if not isinstance(v, bool):
            errors.append(f"privacy.{k}: true or false")
    p["privacy"] = priv

    if errors:
        raise PolicyError(errors)
    return p


def _file_screening_apps(raw: Any, errors: list[str]) -> Optional[tuple]:
    """The apps in portal order, or None after recording an error."""
    if not isinstance(raw, list) or not raw or not all(isinstance(a, str) for a in raw):
        errors.append("file_screening_apps: a non-empty list of app names "
                      "(turn off file_screening to screen none)")
        return None
    bad = [a for a in raw if a not in FILE_SCREENING_APPS]
    if bad:
        errors.append("file_screening_apps: unknown " + ", ".join(sorted(set(bad))[:5])
                      + "; one of " + ", ".join(FILE_SCREENING_APPS))
        return None
    early = [a for a in raw if a not in READY_FILE_SCREENING_APPS]
    if early:
        errors.append("file_screening_apps: " + ", ".join(sorted(set(early)))
                      + " not available yet (no agent support); available: "
                      + ", ".join(READY_FILE_SCREENING_APPS))
        return None
    return tuple(a for a in FILE_SCREENING_APPS if a in raw)


def file_screening_apps(policy: dict) -> tuple:
    """The apps whose uploads are screened: none when file_screening is off."""
    if policy.get("file_screening") is not True:
        return ()
    apps = policy.get("file_screening_apps")
    if not isinstance(apps, list):
        return DEFAULT_FILE_SCREENING_APPS
    return tuple(a for a in FILE_SCREENING_APPS if a in apps)


def effective_ai_hosts(policy: dict) -> list[str]:
    """The hosts laptops send to their proxy, and the tenant root and each
    laptop's CA must cover: `ai_hosts`, plus www.google.com when
    google_ai_mode is on (docs/specs/device-agent-google-ai-mode.md), and the
    upload hosts of the apps whose uploads are screened (docs/specs/device-
    agent-file-screening.md, device-agent-more-app-uploads.md), and the new host of a service that moved (HOST_ALIASES). A host already covered by a listed parent is not repeated."""
    hosts = set(policy.get("ai_hosts") or [])
    for old, new in HOST_ALIASES.items():
        if old in hosts:
            hosts.update(new)
    if policy.get("google_ai_mode") is True:
        hosts.add(GOOGLE_AI_MODE_HOST)
    if policy.get("m365_copilot") is True:
        hosts.add(M365_COPILOT_HOST)
    for app in file_screening_apps(policy):
        for h in FILE_UPLOAD_HOSTS_BY_APP.get(app, ()):
            if not any(h == x or h.endswith("." + x) for x in hosts):
                hosts.add(h)
    return sorted(hosts)


def for_fleet(policy: dict, fleet: str) -> dict:
    """The policy as one fleet's devices enforce it: `mode` resolved from
    fleet_modes, the per-fleet maps themselves left out (a device needs only
    its own). agent_hooks, when set, becomes this fleet's
    {"agents", "mode", "on_unreachable"}. ai_access is resolved against the
    catalog by the bundle builder (core/dlp/ai_access.resolve), never shipped raw."""
    from core.dlp import agent_hooks, agent_os_events
    out = {k: v for k, v in policy.items()
           if k not in ("fleet_modes", "agent_hooks", "agent_os_events", "ai_access")}
    out["mode"] = policy.get("fleet_modes", {}).get(fleet, policy["mode"])
    if isinstance(out.get("model"), dict) and "moved_from" in out["model"]:
        # A portal note only; laptops never see it.
        out["model"] = {k: v for k, v in out["model"].items() if k != "moved_from"}
    resolved = agent_hooks.resolve(policy, fleet)
    if resolved is not None:
        out["agent_hooks"] = resolved
    resolved = agent_os_events.resolve(policy, fleet)
    if resolved is not None:
        out["agent_os_events"] = resolved
    return out
