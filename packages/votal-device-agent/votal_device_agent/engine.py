"""The decision engine: the laptop's rules first, then the tenant's Shield guardrails.

    engine = Engine(trust, shield=shield_model, audit=audit_log)
    d = engine.check(text, destination="chatgpt.com", app="Google Chrome", last_user=turn)
    d.action   # allow | redact (send d.text instead) | block | justify

Two answers per prompt, kept apart on purpose:
  verdict   what the policy says about it (allow, redact, block, justify,
            uncertain, monitor)
  action    what the agent does. In `monitor` mode, or for a category that is
            monitor-only, the action is allow and the verdict is recorded.

Rules see everything and run inline. Shield's /guardrails/input then judges the
user's turn, redacted by the rules first (docs/specs/device-remote-model.md).
From 0.5.3 Shield is the only model: the agent has no local model
(docs/specs/device-agent-no-local-model.md).

No prompt text is kept or recorded: only its SHA-256 and length, and a masked
excerpt when the tenant turns on privacy.capture_excerpt.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from typing import Optional

from votal_device_agent._deps import compile_bundle, evaluate, observe, redact
from votal_device_agent.model import (FILE_MAX_BYTES, SHIELD_MAX_CHARS, ModelUnavailable,
                                      ShieldModel)
from votal_device_agent.exceptions import prompt_sha
from votal_device_agent.trust import Trust

# Shield's custom-policy answer starts "1 custom input policy violation(s).
# Worst: "; the person only needs the policy and its explanation.
_SHIELD_WRAPPER = re.compile(r"^\s*\d+ custom (?:input|output) policy violation\(s\)\.\s*Worst:\s*", re.I)
NOTICE_REASON_BYTES = 200


def shorten(text: str, limit: int) -> str:
    """Text at most `limit` UTF-8 bytes, cut at the end of a sentence or word,
    never inside an opened quote or bracket, with "..." when cut. A notice is
    shown as is by the AI app, so a half word or a dangling '("6' reads as a bug."""
    text = " ".join(str(text or "").split())
    if len(text.encode()) <= limit:
        return text
    cut = text.encode()[:max(0, limit - 3)].decode(errors="ignore")
    end = max(cut.rfind(". "), cut.rfind("; "))
    if end >= len(cut) // 2:
        return cut[:end + 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    for opener, closer in (("(", ")"), ("[", "]"), ("\u201c", "\u201d")):
        if cut.count(opener) > cut.count(closer):
            cut = cut[:cut.rfind(opener)]
    if cut.count('"') % 2:                       # a double quote opened, not closed
        cut = cut[:cut.rfind('"')]
    # Single quotes: an apostrophe inside a word ("company's") is not a quote.
    opened = [i for i, ch in enumerate(cut) if ch == "'" and (i == 0 or not cut[i - 1].isalnum())]
    closed = [i for i, ch in enumerate(cut) if ch == "'" and i > 0 and not cut[i - 1].isspace()
              and (i + 1 == len(cut) or not cut[i + 1].isalnum())]
    if len(opened) > len(closed):
        cut = cut[:opened[-1]]
    return cut.rstrip(" ,;:-(\"'\u201c") + "..."


def shield_notice_reason(reason: str) -> str:
    """Shield's reason for a block, as the person reads it."""
    return shorten(_SHIELD_WRAPPER.sub("", str(reason or "")), NOTICE_REASON_BYTES)


RANK = {"allow": 0, "uncertain": 0, "monitor": 0, "redact": 1, "justify": 2, "block": 3}
LABELS = {"credentials": "a password, key or token", "personal_data": "personal data",
          "customer_data": "customer data", "source_code": "private source code",
          "financial": "non-public financial information", "health": "health information",
          "exfil_intent": "moving company data outside the company"}
EXCERPT_CHARS = 200
RULES_BUDGET_S = 0.25


@dataclass
class Decision:
    action: str
    verdict: str
    enforced: bool
    destination: str
    app: str
    source: str
    prompt_sha256: str
    prompt_len: int
    mode: str
    trust: str
    bundle_version: Optional[int] = None
    text: Optional[str] = None            # what to send, only when action == "redact"
    rule_ids: list = field(default_factory=list)
    category: Optional[str] = None
    model_verdict: Optional[str] = None
    p_category: Optional[float] = None
    confidence: Optional[float] = None
    exfil: Optional[float] = None
    probabilities: dict = field(default_factory=dict)
    model_state: str = "not_run"          # not_run | no_model | shield_*
    chunks_judged: int = 0
    justified: bool = False
    justify_reason: str = ""
    reason: str = ""
    notice: str = ""
    evaluated_ms: float = 0.0
    excerpt: Optional[str] = None         # masked; recorded only with capture_excerpt
    justify_token: Optional[str] = None   # one-time, for the reason page (action justify)
    exception_token: Optional[str] = None  # a Shield block the person may ask about
    warned: bool = False                  # a guardrail set to warn flagged it; it was sent (AG-40)
    # Values the person may ask to keep (docs/specs/redaction-exception-
    # requests.md): the /redacted page's token, and the rules whose matches
    # were left in place by an approved exception (recorded, never the values).
    redaction_token: Optional[str] = None
    kept: list = field(default_factory=list)
    # The identity rule behind a per-user AI app block
    # (docs/specs/identity-ai-access-exceptions.md §4.2): {rule, value}.
    policy_scope: Optional[dict] = None

    def public(self) -> dict:
        """For the loopback API: never the prompt, only the redacted text to send.
        A block the person may ask about carries its exception_token, so the
        extension asks through the agent, under the laptop's identity
        (docs/specs/agent-extension-one-upload-check.md, section 9)."""
        out = asdict(self)
        out.pop("excerpt")
        if not (self.action == "block" and self.exception_token):
            out.pop("exception_token")
        if self.action != "justify":
            out.pop("justify_token")
        if not (self.action == "redact" and self.redaction_token):
            out.pop("redaction_token")
        if self.action != "redact":
            out.pop("text")
        return out


#: Microsoft 365 Copilot (NDML RFP AG-01): routed only with the policy's
#: m365_copilot switch, and on it only the Copilot chat paths are read; mail
#: and calendar calls to the same host pass untouched. Mirrors
#: core/dlp/device_policy.py.
M365_COPILOT_HOST = "substrate.office.com"
M365_COPILOT_PATH = "/m365copilot/"
#: Screened only with the policy's google_ai_mode switch, and only its AI Mode
#: requests (docs/specs/device-agent-google-ai-mode.md).
GOOGLE_AI_MODE_HOST = "www.google.com"
#: File and image uploads (docs/specs/device-agent-file-screening.md): with the
#: policy's file_screening switch, ChatGPT's upload host is routed and
#: intercepted too, even on a policy whose ai_hosts predate it. Claude uploads
#: to claude.ai, an AI host already. Mirrors core/dlp/device_policy.py.
FILE_UPLOAD_HOSTS = ("oaiusercontent.com",)
#: Where an upload's bytes go is not the AI app the person chose: ChatGPT
#: stores files on a regional host (<region>.oaiusercontent.com). A file is
#: recorded, asked about and approved under the app's own name, so an approval
#: holds whichever region ChatGPT picks (docs/specs/agent-extension-one-upload-check.md).
UPLOAD_DESTINATIONS = (("oaiusercontent.com", "chatgpt.com"),
                       ("ppl-ai-file-upload.s3.amazonaws.com", "perplexity.ai"),
                       ("push.clients6.google.com", "gemini.google.com"))
#: Each app's own storage hosts, routed only while that app is ticked.
#: Mirrors core/dlp/device_policy.py FILE_UPLOAD_HOSTS_BY_APP.
FILE_UPLOAD_HOSTS_BY_APP = {"chatgpt": FILE_UPLOAD_HOSTS,
                            "perplexity": ("ppl-ai-file-upload.s3.amazonaws.com",),
                            "gemini": ("push.clients6.google.com",)}
#: How long a turn released by an exception grant on one path is honoured on
#: the other (the extension checks before the send, the proxy as it goes out).
RELEASED_TTL_S = 60.0
#: The sites whose uploads the agent can read (uploads.match_upload), and the
#: hosts the proxy must intercept for that: the site the person uses -> where
#: its upload goes.
UPLOAD_SITES = (("chatgpt.com", "oaiusercontent.com"), ("chat.openai.com", "oaiusercontent.com"),
                ("claude.ai", "claude.ai"))
#: A service that moved: a policy listing the old host screens the new one too,
#: so saved policies whose ai_hosts predate the move keep working. Consumer
#: Copilot moved to copilot.com (copilot.microsoft.com 301s there, 2026-12).
#: Mirrors core/dlp/device_policy.py.
#: Microsoft 365 Copilot Chat on the web moved to copilot.cloud.microsoft
#: (2026-12-23): a policy listing either Copilot host covers it too.
HOST_ALIASES = {"copilot.microsoft.com": ("copilot.com", "copilot.cloud.microsoft"),
                "copilot.com": ("copilot.cloud.microsoft",)}
#: One laptop's own switch, whatever the bundle says: "off" turns screening of
#: uploads off on this laptop (a broken upload flow before a release).
FILE_SCREENING_ENV = "VOTAL_FILE_SCREENING"
#: Whose uploads are screened (docs/specs/device-agent-more-app-uploads.md):
#: the policy's file_screening_apps, absent meaning ChatGPT and Claude.
#: VOTAL_FILE_SCREENING_APPS=chatgpt,claude limits one laptop to the apps it
#: lists; it can only narrow the policy, never widen it. Mirrors
#: core/dlp/device_policy.py.
FILE_SCREENING_APPS_ENV = "VOTAL_FILE_SCREENING_APPS"
FILE_SCREENING_APPS = ("chatgpt", "claude", "perplexity", "copilot", "gemini", "grok",
                       "deepseek", "generic")
DEFAULT_FILE_SCREENING_APPS = ("chatgpt", "claude")
#: The site an upload is made on -> its app key (the named matchers).
UPLOAD_SITE_APPS = (("chatgpt.com", "chatgpt"), ("chat.openai.com", "chatgpt"),
                    ("claude.ai", "claude"))
#: Images wait at least this long for Shield: the image checks are a vision
#: model call (the extension's IMAGE_MIN_TIMEOUT_MS).
IMAGE_MIN_TIMEOUT_S = 15.0
_IMAGE_EXT = re.compile(r"\.(png|jpe?g|jfif|gif|webp|bmp|tiff?|heic|heif|avif)$", re.I)
#: Archives, as Shield's core/file_archives.is_archive and the extension's
#: isArchiveFile name them: by extension, by content type only when the name
#: has none (a .docx is a zip too).
_ARCHIVE_EXT = re.compile(r"\.(zip|jar|tar|tgz|gz)$", re.I)
_ARCHIVE_TYPES = frozenset((
    "application/zip", "application/x-zip-compressed", "application/java-archive",
    "application/x-tar", "application/gzip", "application/x-gzip",
    "application/x-compressed-tar", "application/x-gtar"))


def is_archive(name: str, mime: str) -> bool:
    name = (name or "").strip()
    if _ARCHIVE_EXT.search(name):
        return True
    if "." in name.replace("\\", "/").rsplit("/", 1)[-1]:
        return False
    return (mime or "").lower().split(";")[0].strip() in _ARCHIVE_TYPES


def _host(h: str) -> str:
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[1:].split("]", 1)[0]
    return h.split(":", 1)[0] if h.count(":") == 1 else h


def _path_of(source: str) -> str:
    """Which of the two checks a prompt passes: "proxy" (the request going out)
    or "extension" (the composer, before the send)."""
    return "proxy" if source == "proxy" else "extension"


def _screening_apps(raw) -> tuple:
    """The policy's file_screening_apps (absent: ChatGPT and Claude), in
    order, unknown names dropped, narrowed by VOTAL_FILE_SCREENING_APPS."""
    apps = DEFAULT_FILE_SCREENING_APPS
    if isinstance(raw, list):
        apps = tuple(a for a in FILE_SCREENING_APPS if a in raw)
    local = os.environ.get(FILE_SCREENING_APPS_ENV, "").strip().lower()
    if local:
        allowed = {a.strip() for a in local.split(",") if a.strip()}
        apps = tuple(a for a in apps if a in allowed)
    return apps


def upload_destination(host: str) -> str:
    """The AI app an upload to `host` is for: chatgpt.com for ChatGPT's
    storage hosts, else the host itself."""
    h = _host(host)
    for suffix, app in UPLOAD_DESTINATIONS:
        if h == suffix or h.endswith("." + suffix):
            return app
    return h


def _norm_sha(text: str) -> str:
    """The same turn typed in a browser and seen in the request body can differ
    in whitespace; justify grants match on this."""
    return hashlib.sha256(" ".join((text or "").split()).encode()).hexdigest()



def _newest_turn(ex) -> Optional[str]:
    """The turn Shield is asked about for an intercepted body: only what the
    person typed in the newest message (docs/specs/device-full-prompt-capture.md),
    so a coding agent's tool results and <system-reminder> blocks are neither
    checked by Shield nor stored in its telemetry. "" (nothing sent) when the
    newest message is a tool-result step. Rules still sweep the whole body.
    Shapes without that reading keep the last user turn, as before."""
    typed = getattr(ex, "typed", None)
    if typed is None:
        return ex.last_user or None
    return typed

@dataclass(frozen=True)
class AccessView:
    """AI app settings for one decision: the fleet's, or one user's."""
    mode: str
    approved: tuple
    denied: tuple
    blocked: tuple
    names: tuple
    request_access: bool
    scope: str


class Engine:
    def __init__(self, trust: Trust, *, shield: Optional[ShieldModel] = None, audit=None,
                 justify_ttl_s: float = 60.0, pending_ttl_s: float = 300.0,
                 clock=time.time, after_send_executor: Optional[ThreadPoolExecutor] = None):
        self.audit, self.clock = audit, clock
        # Shield's model: the only one (docs/specs/device-agent-no-local-model.md).
        # Asked whatever the bundle's model.source says. None only in tests.
        self.shield = shield
        # Exception requests (docs/specs/prompt-exception-always.md, task 4):
        # set by the agent; None in tests that do not care. exception_base is
        # the loopback address the block message links to.
        self.exceptions = None
        # Kept values (docs/specs/redaction-exception-requests.md, task 2):
        # a votal_device_agent.redactions.Redactions, set by the agent.
        self.redactions = None
        self.access_base = ""
        self.exception_base = ""
        # Per-user AI apps (docs/specs/identity-ai-access-exceptions.md §4.2):
        # a votal_device_agent.people.People, and who a decision is for. Set
        # by the agent; None keeps the fleet's settings for everyone.
        self.people = None
        self.user_key_fn = None
        # One line per Shield decision for the agent's log (host, app, state,
        # length; never text). Set by the agent; None in tests that do not care.
        # Two hourly budgets so an app's background requests ("no typed
        # message", NO_TURN_LOG_PER_HOUR) cannot use up the one for decisions
        # (SHIELD_LOG_PER_HOUR); a block Shield answered is always written.
        self.log = None
        self._log_window: list = [0.0, 0]
        self._no_turn_window: list = [0.0, 0]
        self.justify_ttl_s, self.pending_ttl_s = justify_ttl_s, pending_ttl_s
        self._lock = threading.Lock()
        # A prompt waiting for a reason: (sha, host) -> (expires, token, also),
        # where `also` is the key of its last user turn. The token is what the
        # reason page carries.
        self._pending: dict[tuple, tuple] = {}
        self._tokens: dict[str, tuple] = {}
        # A granted reason, reachable from the full prompt's key or its last
        # turn's: the extension justifies the composer text, the proxy then sees
        # the same turn inside the request body. Single use through either key.
        self._grants: dict[tuple, int] = {}
        self._grant_data: dict[int, tuple] = {}    # id -> (expires, reason, keys)
        # A turn an exception grant released on one path (the extension's check
        # or the proxy's), honoured once more on the other path: (turn, host) ->
        # expires. Without it a "once" approval is spent by the first check and
        # the second blocks the same message. Value: (expires, the path that
        # spent the grant); only the other path may use it.
        self._released: dict[tuple, tuple] = {}
        self._warned_ext: dict[tuple, float] = {}   # warned on the extension path, until
        self._grant_seq = 0
        self._executor = after_send_executor
        self.counters: dict[str, int] = {}
        self.set_trust(trust)

    # ── policy ─────────────────────────────────────────────────────────

    def set_trust(self, trust: Trust) -> None:
        p = trust.policy
        compiled = compile_bundle({"rules": p.get("rules") or [],
                                   "blocklists": p.get("blocklists") or [],
                                   "detectors": p.get("detectors")}, keep_redact=True)
        with self._lock:
            self.trust, self.policy, self.rules = trust, p, compiled
            hosts = [h.lower() for h in p.get("ai_hosts") or ()]
            for old, new in HOST_ALIASES.items():
                if old in hosts:
                    hosts.extend(h for h in new if h not in hosts)
            # Google Search AI Mode (docs/specs/device-agent-google-ai-mode.md):
            # www.google.com is routed and intercepted like an AI host, but only
            # its AI Mode GETs are read (capture.screen_url), never its bodies.
            self.google_ai_mode = p.get("google_ai_mode") is True
            if self.google_ai_mode and GOOGLE_AI_MODE_HOST not in hosts:
                hosts.append(GOOGLE_AI_MODE_HOST)
            self.m365_copilot = p.get("m365_copilot") is True
            if self.m365_copilot and M365_COPILOT_HOST not in hosts:
                hosts.append(M365_COPILOT_HOST)
            self.file_screening = (p.get("file_screening") is True and trust.status != "fallback"
                                   and os.environ.get(FILE_SCREENING_ENV, "").strip().lower()
                                   not in ("off", "0", "false", "no"))
            self.file_screening_apps = (_screening_apps(p.get("file_screening_apps"))
                                        if self.file_screening else ())
            upload_only = []
            for app in self.file_screening_apps:
                for h in FILE_UPLOAD_HOSTS_BY_APP.get(app, ()):
                    if not any(h == x or h.endswith("." + x) for x in hosts):
                        hosts.append(h)
                        upload_only.append(h)
            #: Routed only for an app's uploads (not in ai_hosts): a request
            #: there that is not a screened upload is passed untouched, never
            #: read as a prompt (push.clients6.google.com serves all of Google).
            self.upload_only_hosts = tuple(upload_only)
            self.ai_hosts = tuple(hosts)
            # AI services blocked from the AI inventory (docs/specs/ai-discovery.md,
            # task 5): routed to the proxy by the PAC file and refused there.
            self.blocked_hosts = tuple(h.lower() for h in
                                       (p.get("discovery") or {}).get("blocked_hosts") or ())
            # Approved AI services only (docs/specs/ai-access-allowlist.md): the
            # server resolved this fleet's approved and denied hosts. Absent or
            # "open": nothing is denied beyond blocked_hosts.
            acc = p.get("ai_access") if isinstance(p.get("ai_access"), dict) else {}
            allow = acc.get("mode") == "allowlist"
            self.ai_access_mode = "allowlist" if allow else "open"
            self.approved_hosts = tuple(h.lower() for h in acc.get("approved") or ()) if allow else ()
            self.denied_hosts = tuple(h.lower() for h in acc.get("denied") or ()) if allow else ()
            self.approved_names = tuple(str(n) for n in acc.get("approved_names") or ()) if allow else ()
            self.request_access = allow and acc.get("request_access", True) is not False
            # Blocked and denied hosts fail closed in the PAC unless Shield's
            # escape hatch (SHIELD_BLOCKED_HOSTS_FAIL_OPEN) marked the bundle.
            self.blocked_fail_open = p.get("blocked_fail_open") is True
            # Turn off the AI built into Chrome and Edge (task 5). Carried in
            # open mode too: it is its own switch.
            self.block_embedded_ai = acc.get("block_embedded_ai") is True

    def is_ai_host(self, host: str) -> bool:
        h = _host(host)
        return bool(h) and any(h == e or h.endswith("." + e) for e in self.ai_hosts)

    def is_upload_only_host(self, host: str) -> bool:
        h = _host(host)
        return any(h == x or h.endswith("." + x) for x in getattr(self, "upload_only_hosts", ()))

    def screens_app(self, app: str) -> bool:
        """Whether uploads matched as `app` (uploads.match_upload, or
        "generic") are screened on this laptop."""
        return app in getattr(self, "file_screening_apps", ())

    def screens_uploads(self, destination: str) -> bool:
        """Whether this agent checks uploads made on `destination` (the site the
        person uses). The extension then leaves them to the agent, so a file is
        checked once, under one identity (docs/specs/agent-extension-one-upload-check.md).
        False whenever the proxy would not read the upload: screening off (bundle
        or this laptop's switch), no trusted policy, or a site whose uploads the
        agent cannot read."""
        if not (getattr(self, "file_screening", False) and self.uses_shield()):
            return False
        site = _host(destination)
        app = next((a for n, a in UPLOAD_SITE_APPS if site == n or site.endswith("." + n)), None)
        if app is None or not self.screens_app(app):
            return False       # generic is not counted: it may miss an app's upload
        for name, upload_host in UPLOAD_SITES:
            if site == name or site.endswith("." + name):
                return self.is_ai_host(site) and self.is_ai_host(upload_host)
        return False

    def ignores_path(self, host: str, path: str) -> bool:
        """A request on an intercepted host that is not read at all: on
        substrate.office.com (m365_copilot) everything but the Copilot chat.
        Without the switch the host is not intercepted, so nothing to say."""
        h = _host(host)
        if h != M365_COPILOT_HOST and not h.endswith("." + M365_COPILOT_HOST):
            return False
        return M365_COPILOT_PATH not in (path or "").lower()

    def reads_urls(self, host: str) -> bool:
        """Whether this host's prompts are in the URL (Google AI Mode) rather
        than in request bodies: then only capture.screen_url reads it."""
        return self.google_ai_mode and _host(host) == GOOGLE_AI_MODE_HOST

    def is_blocked_host(self, host: str) -> bool:
        return self.block_reason(host) is not None

    def current_user_key(self) -> Optional[str]:
        """Whom the decision in progress is for (the agent's current_user), or None."""
        fn = getattr(self, "user_key_fn", None)
        if fn is None:
            return None
        try:
            k = fn()
        except Exception:       # noqa: BLE001
            return None
        return k if isinstance(k, str) and k else None

    def access_view(self, user_key: Optional[str] = None) -> "AccessView":
        """The AI app settings a decision uses: the user's entry in the people
        set (docs/specs/identity-ai-access-exceptions.md §4.2) when there is
        one, else the fleet bundle's, as before. `user_key` None: the decision
        in progress (current_user_key)."""
        fleet = AccessView(getattr(self, "ai_access_mode", "open"),
                           tuple(getattr(self, "approved_hosts", ())),
                           tuple(getattr(self, "denied_hosts", ())),
                           tuple(getattr(self, "blocked_hosts", ())),
                           tuple(getattr(self, "approved_names", ())),
                           bool(getattr(self, "request_access", False)), "")
        people = getattr(self, "people", None)
        if people is None:
            return fleet
        key = user_key if user_key is not None else self.current_user_key()
        e = people.entry(key) if key else None
        ai = e.get("ai_access") if isinstance(e, dict) and isinstance(e.get("ai_access"), dict) else None
        if ai is None:
            return fleet
        cache = self.__dict__.setdefault("_views", {})
        hit = cache.get(key)
        if hit is not None and hit[0] is e and hit[1] is fleet.blocked:
            return hit[2]
        allow = ai.get("mode") == "allowlist"
        low = lambda xs: tuple(str(h).lower() for h in xs or ())     # noqa: E731
        blocked = fleet.blocked + tuple(h for h in low(ai.get("blocked")) if h not in fleet.blocked)
        view = AccessView("allowlist" if allow else "open",
                          low(ai.get("approved")) if allow else (),
                          low(ai.get("denied")) if allow else (), blocked,
                          tuple(str(n) for n in ai.get("approved_names") or ()) if allow else (),
                          allow and ai.get("request_access", True) is not False,
                          str(e.get("scope") or "")[:128])
        if len(cache) > 64:
            cache.clear()
        cache[key] = (e, fleet.blocked, view)
        return view

    def block_reason(self, host: str, user_key: Optional[str] = None) -> Optional[str]:
        """Why this host is refused, or None. An explicit block from the AI
        inventory always wins ("blocked"); then, in allow-list mode, an
        approved host passes even under a denied parent (auth.openai.com for
        ChatGPT while openai.com is denied), and a denied host is refused
        ("not_approved"). Per user when the people set has an entry for them."""
        h = _host(host)
        if not h:
            return None
        v = self.access_view(user_key)
        if any(h == e or h.endswith("." + e) for e in v.blocked):
            return "blocked"
        if any(h == e or h.endswith("." + e) for e in v.approved):
            return None
        if any(h == e or h.endswith("." + e) for e in v.denied):
            return "not_approved"
        return None

    def is_approved_host(self, host: str) -> bool:
        h = _host(host)
        return bool(h) and any(h == e or h.endswith("." + e) for e in self.access_view().approved)

    def ai_mode_not_approved(self) -> bool:
        """Google AI Mode is a Gemini product: in allow-list mode it is refused
        unless Gemini is approved."""
        return self.access_view().mode == "allowlist" and not self.is_approved_host("gemini.google.com")

    def not_approved_notice(self, host: str) -> str:
        v = self.access_view()
        names = list(v.names)
        use = (" Use " + (", ".join(names[:-1]) + " or " + names[-1] if len(names) > 1
                          else names[0]) + " instead.") if names else ""
        where = "for your account" if v.scope else "at your company"
        return (f"{_host(host) or host} is not an approved AI service {where}.{use}")

    def blocked_notice(self, host: str) -> str:
        if self.access_view().scope:
            return (f"{host} is not allowed for your account by your company's AI policy. Ask "
                    f"your security team which AI services are approved.")
        return (f"{host} is blocked by your company's AI policy. Ask your security team "
                f"which AI services are approved.")

    def scope_of(self) -> Optional[dict]:
        """The telemetry policy_scope of a per-user block, or None."""
        scope = self.access_view().scope
        return {"rule": "identity", "value": scope} if scope else None

    def access_link(self, host: str) -> str:
        """The local page to ask for a refused AI service, or "" when this
        company takes no requests (docs/specs/ai-access-allowlist.md, task 6)."""
        if not (self.access_base and self.access_view().request_access
                and self.block_reason(host) == "not_approved"):
            return ""
        from urllib.parse import quote
        return f"{self.access_base}/access?h={quote(_host(host) or host, safe='')}"

    def pinned_action(self, host: str) -> str:
        """allow_and_log or block, for an app that refuses the device CA (spec §3.1)."""
        pin = self.policy.get("pinned_host_action") or {}
        return (pin.get("hosts") or {}).get(_host(host), pin.get("default", "allow_and_log"))

    def _count(self, name: str) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + 1

    # ── justify ────────────────────────────────────────────────────────

    def justify(self, prompt_sha256: str, destination: str, reason: str) -> bool:
        """Allow this exact prompt to this destination once, within justify_ttl_s.
        Only for a prompt the engine asked to justify: a reason cannot be given
        in advance for a prompt nobody has seen."""
        return self._grant((prompt_sha256, _host(destination)), reason)

    def justify_token(self, token: str, reason: str) -> bool:
        """The same, from the reason page, which carries the one-time token."""
        with self._lock:
            key = self._tokens.get(token or "")
        return key is not None and self._grant(key, reason)

    def pending_for_token(self, token: str) -> Optional[str]:
        """The destination a live token is waiting on (for the reason page)."""
        self._expire()
        with self._lock:
            key = self._tokens.get(token or "")
        return key[1] if key else None

    def _grant(self, key: tuple, reason: str) -> bool:
        reason = (reason or "").strip()
        if len(reason) < 3:
            return False
        self._expire()
        now = self.clock()
        with self._lock:
            pending = self._pending.pop(key, None)
            if pending is None:
                return False
            _exp, token, also = pending
            self._tokens.pop(token, None)
            keys = tuple(k for k in (key, also) if k)
            self._grant_seq += 1
            self._grant_data[self._grant_seq] = (now + self.justify_ttl_s, reason[:500], keys)
            for k in keys:
                self._grants[k] = self._grant_seq
        return True

    def _expire(self) -> None:
        now = self.clock()
        with self._lock:
            for gid in [g for g, (exp, _r, _k) in self._grant_data.items() if exp <= now]:
                for k in self._grant_data.pop(gid)[2]:
                    self._grants.pop(k, None)
            for k in [k for k, (exp, _t, _a) in self._pending.items() if exp <= now]:
                self._tokens.pop(self._pending.pop(k)[1], None)

    def _take_released(self, key: tuple, path: str) -> bool:
        now = self.clock()
        with self._lock:
            for k in [k for k, (exp, _p) in self._released.items() if exp <= now]:
                self._released.pop(k, None)
            got = self._released.get(key)
            if got is None or got[1] == path:
                return False
            del self._released[key]
            return True

    # ── AI replies in desktop apps (docs/specs/ai-reply-inspection.md, task 5) ──

    def check_reply(self, text: str, destination: str, app: str = "", session_id: str = "",
                    truncated: bool = False, parse_failed: int = 0) -> Optional[Decision]:
        """A reply the person already saw: Shield's answer, recorded and
        counted. Returns a warned Decision (source proxy-reply) when Shield
        flagged it, for the desktop notification; else None. Monitor only:
        nothing is held or changed. Runs off the proxy's event loop."""
        from votal_device_agent import reply_tee
        if parse_failed:
            self._count("reply_parse_failed")
        text = text or ""
        if reply_tee.settings(self.policy) is None or not self.uses_shield():
            return None
        if len(text.strip()) < reply_tee.MIN_CHARS:
            self._count("reply_too_short")
            return None
        host = _host(destination)
        try:
            ans = self.shield.judge_reply(text, destination=host, session_id=session_id,
                                          truncated=truncated,
                                          timeout_s=max(5.0, self.policy.get("model_timeout_ms", 5000) / 1000.0))
        except ModelUnavailable as e:
            self._count("reply_" + e.state)
            return None
        if ans.get("inspection") == "off":
            self._count("reply_inspection_off")
            return None
        self._count("reply_" + ans["reply_action"])
        if ans["reply_action"] == "pass":
            return None
        mode = self.policy.get("mode", "monitor")
        d = Decision(action="allow", verdict="monitor", enforced=mode == "enforce", destination=host,
                     app=app[:100], source="proxy-reply",
                     prompt_sha256=hashlib.sha256(text.encode()).hexdigest(), prompt_len=len(text),
                     mode=mode, trust=self.trust.status, bundle_version=self.trust.bundle_version,
                     model_state="shield_ok", model_verdict=ans["reply_action"], warned=True,
                     reason=f"reply flagged ({ans['reply_action']})")
        why = shield_notice_reason(ans.get("reason") or "sensitive content").rstrip()
        if why and why[-1] not in ".!?":
            why += "."
        d.notice = f"The reply was flagged by your company's AI data policy: {why} Take care before copying or sharing it."
        self._shield_log(d, f"reply {ans['reply_action']} in {ans.get('ms')} ms")
        return d

    def _warn_seen(self, d: Decision, key: tuple, path: str) -> None:
        """A warned prompt the extension already showed a banner for: when the
        same prompt then passes the proxy, no desktop notification as well."""
        now = self.clock()
        with self._lock:
            for k in [k for k, exp in self._warned_ext.items() if exp <= now]:
                self._warned_ext.pop(k, None)
            if path == "extension":
                self._warned_ext[key] = now + RELEASED_TTL_S
            elif self._warned_ext.pop(key, None) is not None:
                d._warn_shown = True

    def _take_grant(self, *keys: tuple) -> Optional[str]:
        self._expire()
        with self._lock:
            for key in keys:
                gid = self._grants.get(key)
                if gid is not None:
                    _exp, reason, all_keys = self._grant_data.pop(gid)
                    for k in all_keys:
                        self._grants.pop(k, None)
                    return reason
        return None

    def note(self, destination: str, verdict: str, reason: str, source: str = "proxy",
             policy_scope: Optional[dict] = None) -> None:
        """Record something that is not a prompt decision, e.g. an app that
        refused the device certificate (spec §3.1, pinned apps)."""
        p = self.policy
        d = Decision(action="block" if verdict == "block" else "allow", verdict=verdict,
                     enforced=p.get("mode") == "enforce", destination=_host(destination), app="",
                     source=source, prompt_sha256="", prompt_len=0, mode=p.get("mode", "monitor"),
                     trust=self.trust.status, bundle_version=self.trust.bundle_version,
                     reason=reason, model_state="not_run", policy_scope=policy_scope)
        self._count("pinned_" + verdict)
        self._record(d)

    # ── deciding ───────────────────────────────────────────────────────

    def check(self, text: str, destination: str, app: str = "", source: str = "proxy",
              last_user: Optional[str] = None, conversation_key: str = "") -> Decision:
        """`conversation_key`: which chat the turn belongs to, when the request
        says (docs/specs/conversation-memory.md). Sent to Shield so a tenant with
        conversation memory on can check it with the chat's earlier turns."""
        t0 = time.perf_counter()
        text = text or ""
        host = _host(destination)
        p = self.policy
        mode = p.get("mode", "monitor")
        enforce = mode == "enforce"
        d = Decision(action="allow", verdict="allow", enforced=enforce, destination=host, app=app,
                     source=source, prompt_sha256=hashlib.sha256(text.encode()).hexdigest(),
                     prompt_len=len(text), mode=mode, trust=self.trust.status,
                     bundle_version=self.trust.bundle_version)
        if not self.is_ai_host(host):
            d.reason = "not an AI host: passed through untouched"
            return self._done(d, t0, record=False)
        self._count("checked")

        # 1. rules
        keep = self._keeper(host, d)
        found: Optional[list] = [] if self._offers_redactions() else None
        d._keep, d._found = keep, found
        try:
            hit = evaluate(self.rules, text, timeout_s=RULES_BUDGET_S)
            redacted, red_hits = redact(self.rules, text, timeout_s=RULES_BUDGET_S,
                                        keep=keep, found=found)
        except TimeoutError:
            self._count("rule_timeout")
            hit, redacted, red_hits = None, text, []
            d.reason = "rule scan ran out of time"
            if p.get("fail_mode") == "block":
                d.verdict, d.reason = "block", "rule scan ran out of time and fail_mode is block"
                return self._finish(d, t0)
        d.excerpt = self._excerpt(text) if (p.get("privacy") or {}).get("capture_excerpt") else None

        # The key of the turn the user typed: the last user turn when the caller
        # knows it, else the whole text from the extension (which sends only
        # the composer). A grant made under either key covers the other path.
        turn_key = ((_norm_sha(last_user), host) if last_user else
                    (_norm_sha(text), host) if source != "proxy" else None)
        d._turn_key = turn_key
        grant = self._take_grant(*[k for k in ((d.prompt_sha256, host), turn_key) if k])
        if grant is not None and hit is None:
            d.justified, d.justify_reason = True, grant
            d.rule_ids = [h.rule_id for h in red_hits]
            d.verdict = "redact" if red_hits else "allow"
            d.text = redacted if red_hits else None
            d.reason = "sent after the user gave a reason"
            self._count("justified")
            return self._finish(d, t0)

        if hit is not None:
            d.verdict, d.rule_ids = "block", [hit.rule_id]
            kind = {"blocklist": "blocked term", "detector": "built-in detector"}.get(hit.kind, "rule")
            d.reason = f"matched {kind} {hit.rule_id}"
            return self._finish(d, t0)
        if red_hits:
            d.verdict, d.text = "redact", redacted
            d.rule_ids = [h.rule_id for h in red_hits]
            d.reason = "redacted " + ", ".join(d.rule_ids)
        # Built-in detectors set to monitor (docs/specs/builtin-financial-patterns-
        # decoded-pii.md): recorded with verdict monitor, the action stays allow.
        seen = observe(self.rules, text, timeout_s=RULES_BUDGET_S)
        if seen:
            d.rule_ids += [h.rule_id for h in seen if h.rule_id not in d.rule_ids]
            if d.verdict == "allow":
                d.verdict = "monitor"
                d.reason = "built-in detector (monitor only): " + ", ".join(h.rule_id for h in seen)

        # 2. Shield's guardrails, on the rule-redacted user turn
        if self.uses_shield():
            d._conversation_key = (conversation_key or "")[:200]
            return self._shield_check(d, t0, text, last_user, source, red_hits)
        d.model_state = "no_model"
        return self._finish(d, t0)

    # ── Shield's model (docs/specs/device-remote-model.md, task 3) ──────

    def uses_shield(self) -> bool:
        """Always, once a trusted bundle is loaded: from 0.5.3 the bundle's
        model.source is not read. On fallback (no trusted bundle) only the
        fallback rules run, as before."""
        return self.shield is not None and self.trust.status != "fallback"

    def _shield_capture(self) -> str:
        """What Shield may keep of the prompt, from the signed bundle: "full"
        (docs/specs/device-full-prompt-capture.md) wins over "excerpt"."""
        priv = self.policy.get("privacy") or {}
        return "full" if priv.get("capture_full") else "excerpt" if priv.get("capture_excerpt") else "hash"

    def _shield_check(self, d: Decision, t0: float, text: str, last_user: Optional[str],
                      source: str, red_hits) -> Decision:
        """Ask the tenant's /guardrails/input about the user's turn only: the last
        user turn the proxy found, or the extension's composer text. A body with
        no identifiable turn (an app's background request) is not sent; the
        rules already ran on it. What is sent is redacted by the rules first."""
        p = self.policy
        turn = last_user if last_user else (text if source != "proxy" else "")
        if not (turn or "").strip():
            d.model_state = "shield_no_turn"
            self._count("shield_no_turn")
            self._shield_log(d, "no typed message found in this request: not sent")
            return self._finish(d, t0)
        if red_hits:
            try:
                turn = redact(self.rules, turn, timeout_s=RULES_BUDGET_S,
                              keep=getattr(d, "_keep", None))[0]
            except TimeoutError:
                d.model_state = "shield_not_sent"        # never send unredacted text
                return self._finish(d, t0)
        truncated = len(turn) > SHIELD_MAX_CHARS
        turn = turn[:SHIELD_MAX_CHARS]
        released_key = (_norm_sha(turn), d.destination)
        if self._take_released(released_key, _path_of(source)):
            d.model_state, d.model_verdict = "shield_ok", "pass"
            d.reason = "sent with an approved exception (already checked on the other path)"
            self._count("exception_released")
            self._shield_log(d, "approved exception, checked once already")
            return self._finish(d, t0)
        grant = self._exception_grant(prompt_sha(turn), d.destination)
        if not grant:
            split = self._approved_inside(turn, d.destination)
            if split:
                return self._shield_split(d, t0, *split, truncated)
        try:
            ans = self.shield.judge(turn, destination=d.destination, capture=self._shield_capture(),
                                    timeout_s=p.get("model_timeout_ms", 5000) / 1000.0,
                                    **({"grant": grant} if grant else {}),
                                    **({"conversation_key": d._conversation_key}
                                       if getattr(d, "_conversation_key", "") else {}))
        except ModelUnavailable as e:
            return self._shield_unavailable(d, t0, e, turn)
        self._apply_shield(d, ans, truncated)
        if d.warned:
            self._warn_seen(d, released_key, _path_of(source))
        if grant and ans["action"] != "block":
            with self._lock:
                self._released[released_key] = (self.clock() + RELEASED_TTL_S, _path_of(source))
        if ans["action"] == "block":
            d._exc = {"kind": "prompt", "text": turn}
        self._count("shield_" + ans["action"])
        self._shield_log(d, f"{ans.get('ms')} ms" + (" (cached)" if ans.get("cached") else ""))
        return self._finish(d, t0)

    def _shield_unavailable(self, d: Decision, t0: float, e: ModelUnavailable, turn: str) -> Decision:
        p = self.policy
        d.model_state = e.state
        self._count(e.state)
        self._shield_log(d, str(e)[:80])
        if e.state == "shield_timeout":
            self._shield_after_send(d, turn)              # records what Shield would have done
        if p.get("fail_mode") == "block" and RANK[d.verdict] < RANK["block"]:
            d.verdict = "block"
            d.reason = f"Shield could not answer ({e.state}) and fail_mode is block"
        return self._finish(d, t0)

    def _approved_inside(self, turn: str, destination: str) -> Optional[tuple[str, str]]:
        if self.exceptions is None:
            return None
        try:
            return self.exceptions.approved_inside(turn, destination)
        except Exception:
            return None

    def _shield_split(self, d: Decision, t0: float, approved: str, rest: str,
                      truncated: bool) -> Decision:
        """A turn holding an approved prompt plus the person's retry text
        (Exceptions.approved_inside). The rest is checked first, as any typed
        text is: if Shield blocks it, the approval is not spent and the block is
        about the rest alone. Otherwise the approved prompt is checked on its
        own with its grant, where the approval applies."""
        wait = self.policy.get("model_timeout_ms", 5000) / 1000.0
        try:
            ans = self.shield.judge(rest, destination=d.destination, capture=self._shield_capture(),
                                    timeout_s=wait)
            part = rest
            if ans["action"] != "block":
                grant = self._exception_grant(prompt_sha(approved), d.destination)
                first = ans
                ans = self.shield.judge(approved, destination=d.destination,
                                        capture=self._shield_capture(), timeout_s=wait,
                                        **({"grant": grant} if grant else {}))
                if ans["action"] == "block":
                    part = approved
                elif first["action"] == "warn":
                    ans = first
        except ModelUnavailable as e:
            return self._shield_unavailable(d, t0, e, rest)
        self._apply_shield(d, ans, truncated)
        if ans["action"] == "block":
            d._exc = {"kind": "prompt", "text": part}
        self._count("exception_inside_turn")
        self._count("shield_" + ans["action"])
        self._shield_log(d, "approved prompt inside a longer turn, checked apart: "
                            f"{ans.get('ms')} ms")
        return self._finish(d, t0)

    # ── files and images (docs/specs/device-agent-file-screening.md) ───

    def check_file(self, name: str, mime: str, data: bytes, destination: str,
                   app: str = "", *, source: str = "proxy-file", enforce: bool = True,
                   declared_size: int = 0) -> Decision:
        """Shield's /guardrails/file on one upload. A file is passed or
        blocked, never rewritten. What Shield cannot answer follows fail_mode,
        except a file over the size cap, which is always sent (it cannot be
        screened at all) and recorded.

        A coding agent's attached file (docs/specs/hook-attached-files.md) has
        its own `source`; `enforce` False when the fleet's hooks only monitor;
        `declared_size` for a file over the cap, whose bytes were not read."""
        t0 = time.perf_counter()
        host = upload_destination(destination)
        size = max(len(data), declared_size)
        p = self.policy
        mode = p.get("mode", "monitor") if enforce else "monitor"
        d = Decision(action="allow", verdict="allow", enforced=mode == "enforce", destination=host,
                     app=app, source=source, prompt_sha256=hashlib.sha256(data).hexdigest(),
                     prompt_len=size, mode=mode, trust=self.trust.status,
                     bundle_version=self.trust.bundle_version)
        self._count("file_checked")
        if not self.uses_shield():
            d.model_state, d.reason = "no_model", "file not screened: no trusted policy"
            self._count("file_unscreened")
            return self._finish(d, t0)
        image = (mime or "").lower().startswith("image/") or bool(_IMAGE_EXT.search(name or ""))
        wait = p.get("model_timeout_ms", 5000) / 1000.0
        if image:
            wait = max(wait, IMAGE_MIN_TIMEOUT_S)
        kind = "image" if image else "file"
        # An archive over the cap is not skipped: its name and size go to
        # Shield, which can refuse it as not screenable (source_code_protection).
        # Other files over the cap are sent unscreened, as before.
        probe = size > FILE_MAX_BYTES and is_archive(name, mime)
        try:
            if size > FILE_MAX_BYTES and not probe:
                raise ModelUnavailable("shield_file_too_large", f"{size} bytes")
            if probe:
                ans = self.shield.judge_file(name, mime, b"", destination=host,
                                             capture=self._shield_capture(), timeout_s=wait,
                                             declared_size=size)
            else:
                grant = self._exception_grant(d.prompt_sha256, host)
                ans = self.shield.judge_file(name, mime, data, destination=host,
                                             capture=self._shield_capture(), timeout_s=wait,
                                             **({"grant": grant} if grant else {}))
        except ModelUnavailable as e:
            d.model_state = e.state
            self._count("file_unscreened")
            if e.state == "shield_file_too_large":
                d.verdict = "monitor"
                d.reason = f"{kind} over {FILE_MAX_BYTES // (1024 * 1024)} MB was not screened"
            elif p.get("fail_mode") == "block":
                d.verdict = "block"
                d.reason = f"Shield could not check this {kind} ({e.state}) and fail_mode is block"
            else:
                d.verdict = "monitor"
                d.reason = f"{kind} not screened: Shield could not answer ({e.state})"
            self._shield_log(d, f"{kind} {mime or '-'} {str(e)[:60]}")
            return self._finish(d, t0)
        self._apply_shield(d, ans)
        # No exception request for an archive too large to send: approving it
        # would mean uploading the bytes Shield could not read.
        if ans["action"] == "block" and not probe:
            d._exc = {"kind": "file", "data": data, "name": name, "mime": mime}
        if ans.get("note"):
            d.reason = (d.reason + "; " if d.reason else "") + "Shield: " + ans["note"]
        self._count("file_" + ans["action"])
        self._shield_log(d, f"{kind} {mime or '-'} {ans.get('ms')} ms"
                            + (" (cached)" if ans.get("cached") else ""))
        return self._finish(d, t0)

    #: Hourly budgets for agent.log lines, per laptop (this process's own log).
    SHIELD_LOG_PER_HOUR = 1200
    NO_TURN_LOG_PER_HOUR = 120

    def _shield_log(self, d: Decision, detail: str) -> None:
        if self.log is None:
            return
        # A block Shield answered is a user-visible event at human pace:
        # always written, never counted against a budget.
        if d.model_verdict != "block":
            now = self.clock()
            no_turn = d.model_state == "shield_no_turn"
            window = "_no_turn_window" if no_turn else "_log_window"
            cap = self.NO_TURN_LOG_PER_HOUR if no_turn else self.SHIELD_LOG_PER_HOUR
            with self._lock:
                w = getattr(self, window)
                if now - w[0] >= 3600:
                    w = [now, 0]
                    setattr(self, window, w)
                if w[1] >= cap:
                    return
                w[1] += 1
        try:
            self.log(f"shield: {d.destination} app={(d.app or '-')[:24]!r} {d.model_state} "
                     f"{d.model_verdict or '-'} len={d.prompt_len} {detail}")
        except Exception:
            pass

    def _apply_shield(self, d: Decision, ans: dict, truncated: bool = False) -> None:
        d.model_state = "shield_ok" if not truncated else "shield_ok_truncated"
        d.model_verdict = ans["action"]
        names = ", ".join(n for n in ans.get("guardrails", []) if n) or "a guardrail"
        if ans["action"] == "block":
            d.verdict, d.text = "block", None
            d.rule_ids = d.rule_ids + [n for n in ans.get("guardrails", []) if n and n not in d.rule_ids]
            d.reason = f"Shield blocked it ({names})" + (f": {ans['reason']}" if ans.get("reason") else "")
            d._shield_reason = ans.get("reason") or names
        elif ans["action"] == "warn" and RANK.get(d.verdict, 0) == 0:
            # A guardrail set to warn: the prompt is sent, and the person is
            # told (the extension's banner, else a desktop notification).
            if d.verdict == "allow":
                d.verdict = "monitor"
            d.reason = f"Shield warned ({names})"
            d.warned = True
            d._warn_reason = ans.get("reason") or names

    def _shield_after_send(self, d: Decision, turn: str) -> None:
        """Shield was slower than the wait: the prompt went (or fail_mode blocked
        it). Ask again without the wait and record what Shield would have done."""
        late = replace(d)

        def run():
            try:
                ans = self.shield.judge(turn, destination=late.destination,
                                        capture=self._shield_capture(), timeout_s=30.0)
            except ModelUnavailable as e:
                late.model_state = e.state
                return
            late.model_verdict = ans["action"]
            late.model_state = "shield_after_send"
            if ans["action"] in ("block", "warn"):
                late.verdict = "monitor"            # the prompt has gone: recorded, not enforced
                late.reason = (f"Shield would have {'blocked' if ans['action'] == 'block' else 'warned'}"
                               f" ({', '.join(ans.get('guardrails', [])) or 'a guardrail'}); it answered"
                               f" after the wait")
                late.action = d.action
                self._record(late)
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="dlp-after-send")
        self._executor.submit(run)

    def drain(self, timeout: float = 10.0) -> None:
        """Wait for late Shield answers (tests, shutdown)."""
        if self._executor is not None:
            self._executor.submit(lambda: None).result(timeout=timeout)

    # ── finishing ──────────────────────────────────────────────────────

    def _finish(self, d: Decision, t0: float, record: bool = True) -> Decision:
        if d.enforced:
            d.action = {"block": "block", "justify": "justify", "redact": "redact"}.get(d.verdict,
                                                                                     "allow")
        else:
            d.action = "allow"
        if d.action != "redact":
            d.text = None
        if d.action == "justify":
            token = secrets.token_urlsafe(24)
            key = (d.prompt_sha256, d.destination)
            also = getattr(d, "_turn_key", None)
            with self._lock:
                old = self._pending.pop(key, None)
                if old:
                    self._tokens.pop(old[1], None)
                self._pending[key] = (self.clock() + self.pending_ttl_s, token, also)
                self._tokens[token] = key
            d.justify_token = token
        exc = getattr(d, "_exc", None)
        if d.action == "block" and exc and self.exceptions is not None:
            why = getattr(d, "_shield_reason", None)
            d.exception_token = self.exceptions.note_block(
                exc["kind"], d.destination, shield_notice_reason(why) if why else d.reason,
                text=exc.get("text"), data=exc.get("data"), name=exc.get("name", ""),
                mime=exc.get("mime", ""))
        found = getattr(d, "_found", None)
        if d.action == "redact" and found and self.redactions is not None:
            d.redaction_token, d._notify_redaction = self.redactions.note(
                d.destination, d.text or "", found)
        if d.kept:
            self._count("kept_by_exception")
        d.notice = self._notice(d)
        self._count({"allow": "allowed", "redact": "redacted", "block": "blocked",
                     "justify": "justify_asked"}[d.action])
        if d.verdict in ("monitor", "uncertain"):
            self._count(d.verdict)
        return self._done(d, t0, record=record)

    def _done(self, d: Decision, t0: float, record: bool) -> Decision:
        d.evaluated_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if record and self._should_record(d):
            self._record(d)
        return d

    def _should_record(self, d: Decision) -> bool:
        # Every non-allow decision and every allow in monitor mode (spec §3.3).
        return (d.verdict != "allow" or not d.enforced or d.justified
                # Every message Shield judged (one per typed message), and every
                # failure; not the background requests with no typed message
                # (counted and logged instead: there can be many).
                or (d.model_state.startswith("shield_") and d.model_state != "shield_no_turn"))

    def _record(self, d: Decision) -> None:
        if self.audit is not None:
            try:
                self.audit.record(d)
            except Exception:
                self._count("audit_error")
        hook = getattr(self, "on_record", None)
        if hook is not None:
            try:
                hook(d)
            except Exception:
                pass

    def exception_url(self, d: Decision) -> str:
        if not (d.exception_token and self.exception_base):
            return ""
        return f"{self.exception_base.rstrip('/')}/exception/{d.exception_token}"

    def redaction_url(self, d: Decision) -> str:
        if not (d.redaction_token and self.exception_base):
            return ""
        return f"{self.exception_base.rstrip('/')}/redacted/{d.redaction_token}"

    # ── kept values (docs/specs/redaction-exception-requests.md) ───────

    def _offers_redactions(self) -> bool:
        try:
            return self.redactions is not None and self.redactions.enabled()
        except Exception:
            return False

    def _keeper(self, host: str, d: Optional[Decision] = None):
        """The keep function for this send, or None. Records on `d` which
        rules had a match kept."""
        if self.redactions is None:
            return None
        try:
            base = self.redactions.keeper(host)
        except Exception:
            return None
        if base is None:
            return None

        def keep(rule_id: str, value: str) -> bool:
            if base(rule_id, value):
                if d is not None and rule_id not in d.kept:
                    d.kept.append(rule_id)
                return True
            return False

        return keep

    def redact_text(self, text: str, destination: str, timeout_s: float = RULES_BUDGET_S) -> str:
        """The text with every redact rule applied and approved values kept:
        what the proxy writes into a request body. Raises TimeoutError."""
        return redact(self.rules, text, timeout_s=timeout_s, keep=self._keeper(_host(destination)))[0]

    def _exception_grant(self, sha: str, destination: str) -> Optional[str]:
        if self.exceptions is None:
            return None
        try:
            return self.exceptions.grant_for(sha, destination)
        except Exception:
            return None

    def _notice(self, d: Decision) -> str:
        shield_reason = getattr(d, "_shield_reason", None)
        if d.action == "block" and shield_reason:
            ask = self.exception_url(d)
            return ("Blocked by your company's AI data policy: " + shield_notice_reason(shield_reason)
                    + (f" Ask for an exception at {ask}" if ask else ""))
        if d.action == "block":
            return ("Blocked by your company's AI data policy: "
                    + (f"this matches rule {d.rule_ids[0]}." if d.rule_ids and not d.category
                       else f"this looks like {LABELS.get(d.category, 'sensitive data')}."))
        if d.action == "justify":
            return (f"This looks like {LABELS.get(d.category, 'sensitive data')}. To send it "
                    f"anyway, give a reason in the Votal menu, then send it again within a minute.")
        if d.action == "redact":
            ask = self.redaction_url(d)
            return ("Sensitive values were replaced before sending: " + ", ".join(d.rule_ids) + "."
                    + (f" To keep some of them, ask at {ask}" if ask else ""))
        if d.warned:
            why = shield_notice_reason(getattr(d, "_warn_reason", None) or "a guardrail").rstrip()
            if why and why[-1] not in ".!?":
                why += "."
            return f"Flagged by your company's AI data policy: {why} It was sent; take care with what you share."
        return ""

    def _excerpt(self, text: str) -> Optional[str]:
        """The first 200 characters with EVERY rule and blocked term masked, not
        only the redact rules: a blocked secret must not reach Shield in an
        excerpt of the prompt that was blocked for containing it."""
        out = text
        try:
            deadline = time.monotonic() + RULES_BUDGET_S
            for rule in self.rules.rules:
                out = rule.pattern.sub("[REDACTED]", out,
                                       timeout=max(0.001, deadline - time.monotonic()))
        except TimeoutError:
            return None
        low = out.lower()
        for word in self.rules.blocklists:
            i = low.find(word)
            while i >= 0:
                out = out[:i] + "[REDACTED]" + out[i + len(word):]
                low = out.lower()
                i = low.find(word, i + len("[REDACTED]"))
        return out[:EXCERPT_CHARS]
