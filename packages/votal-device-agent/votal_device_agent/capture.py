"""Screening one intercepted request, without mitmproxy (spec §3.1).

The proxy addon (proxy.py) is a thin adapter over `screen_http`, so everything
that decides is testable without a proxy. Extraction is the ICAP adapter's
(icap/decompress.py, icap/extract.py): the agent reads a claude.ai or ChatGPT
body exactly as the gateway does.

  pass     send the request unchanged
  rewrite  send `new_body` (the redacted body, decoded; the adapter re-encodes
           it as the request declares)
  block    answer with `status`, `headers`, `body` (a provider-shaped error),
           and never contact the AI service
"""

from __future__ import annotations

import html
import json
import os
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import parse_qs, urlsplit

from votal_device_agent._deps import conversation_key, decode, extract, redact
from votal_device_agent.blocks import block_response
from votal_device_agent.engine import RULES_BUDGET_S, Decision, Engine, _newest_turn
from votal_device_agent.uploads import (CLAUDE, GEMINI, GENERIC, MAX_GENERIC_FILES, NameBook,
                                        claude_attachments, extract_upload,
                                        is_claude_turn, is_gemini_partial_upload,
                                        is_multipart_upload, looks_like_unmatched_upload,
                                        match_upload, multipart_files)

BODY_METHODS = ("POST", "PUT", "PATCH")
MAX_BODY = 1 << 20          # as the ICAP adapter: larger is an upload, not a prompt
#: Google Search AI Mode (docs/specs/device-agent-google-ai-mode.md): the first
#: prompt is a page load of /search, a follow-up an in-page /async/folif; both
#: GETs with udm=50 and the prompt in q.
AI_MODE_PAGE, AI_MODE_FOLLOW_UP = "/search", "/async/folif"
MAX_URL_PROMPT = 8000       # the full-capture cap
URL_REDACT_NOTICE = ("Blocked by your company's AI data policy: sensitive values cannot be "
                     "removed from a prompt already in the address.")
#: Signing in to the AI service itself (docs/specs/device-agent-sign-in.md).
#: Its body is the account's own email, password, Google ID token, phone number
#: or OAuth code: not a prompt, and a redact rule that rewrites it (an email or
#: JWT rule) breaks the sign-in. Such a request is passed untouched, unrecorded
#: and never sent to Shield. A request is a sign-in when its host's first label
#: is one of SIGN_IN_HOST_LABELS (auth.openai.com) or a segment of its path is
#: one of SIGN_IN_PATH_SEGMENTS (claude.ai/api/auth/..., .../oauth/token).
SIGN_IN_HOST_LABELS = frozenset({"auth", "auth0", "login", "accounts", "sso"})
SIGN_IN_PATH_SEGMENTS = frozenset({"auth", "oauth", "oauth2", "login", "log-in", "signin",
                                   "sign-in", "signup", "sign-up", "logout", "sso"})
#: One laptop's own switch: "on" screens sign-in requests again, as before 0.7.5.
SCREEN_SIGN_IN_ENV = "VOTAL_SCREEN_SIGN_IN"
#: claude.ai's web and desktop app talk Connect-RPC with the binary protobuf
#: codec, under this path segment. Only a turn (PerformAction carrying the
#: typed text, icap/extract.py) is a prompt. The other calls (StreamTimeline,
#: which streams the reply, ReportViewing, PerformAction with no text) carry
#: ids and app state. Read as raw text, a tenant redact rule (an email mask,
#: an id pattern) matched them, protobuf cannot be redacted, so they were
#: blocked: Claude answered, then showed "Can't connect" and retried forever
#: (seen on a Windows laptop, agent 0.8.5, 2026-12-08). From 0.8.6 they are
#: passed and counted, never sent to Shield.
CLAUDE_RPC_SEGMENT = "claudeai-rpc"
#: One laptop's own switch: "on" screens those calls again, as before 0.8.6.
SCREEN_CLAUDE_RPC_ENV = "VOTAL_SCREEN_CLAUDE_RPC"


def is_sign_in(host: str, path: str) -> bool:
    """Whether a request to an AI host is the service's own sign-in."""
    if os.environ.get(SCREEN_SIGN_IN_ENV, "").strip().lower() in ("on", "1", "true", "yes"):
        return False
    h = (host or "").strip().lower().split(":", 1)[0]
    if h.count(".") >= 2 and h.split(".", 1)[0] in SIGN_IN_HOST_LABELS:
        return True
    try:
        p = urlsplit(path or "").path
    except ValueError:
        return False
    return any(seg.lower() in SIGN_IN_PATH_SEGMENTS for seg in p.split("/"))


def is_claude_rpc(host: str, path: str) -> bool:
    """Whether a request is one of claude.ai's Connect-RPC calls."""
    h = (host or "").strip().lower().split(":", 1)[0]
    if not (h == "claude.ai" or h.endswith(".claude.ai")):
        return False
    try:
        p = urlsplit(path or "").path
    except ValueError:
        return False
    return CLAUDE_RPC_SEGMENT in [seg.lower() for seg in p.split("/")]


def _screens_claude_rpc() -> bool:
    return os.environ.get(SCREEN_CLAUDE_RPC_ENV, "").strip().lower() in ("on", "1", "true", "yes")


@dataclass
class Outcome:
    kind: str                                # pass | rewrite | block
    decision: Optional[Decision] = None
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    new_body: Optional[bytes] = None
    reason: str = ""


def _redact_json(engine: Engine, node, deadline: float, host: str = ""):
    if isinstance(node, str):
        return engine.redact_text(node, host, timeout_s=max(0.001, deadline - time.monotonic()))
    if isinstance(node, list):
        return [_redact_json(engine, v, deadline, host) for v in node]
    if isinstance(node, dict):
        return {k: _redact_json(engine, v, deadline, host) for k, v in node.items()}
    return node


def rewrite_body(engine: Engine, body: bytes, applied: str, content_encoding: str,
                 content_type: str, host: str = "") -> Optional[bytes]:
    """The body with every redact rule applied to its text, or None when it
    cannot be rewritten safely (then the request is blocked, not sent as is).

    JSON is rewritten structurally, string by string, so escapes and structure
    survive. Plain text is rewritten whole. Anything else (protobuf, forms,
    multipart) is not guessed at.
    """
    declared = [e.strip().lower() for e in (content_encoding or "").split(",")
                if e.strip() and e.strip().lower() != "identity"]
    undone = [e for e in applied.split("+") if e]
    if undone != list(reversed(declared)):
        # Compressed without saying so: re-encoding would have to guess.
        return None
    deadline = time.monotonic() + RULES_BUDGET_S * 4
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        if "json" in content_type or text.lstrip()[:1] in ("{", "["):
            obj = json.loads(text)
            return json.dumps(_redact_json(engine, obj, deadline, host), ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")
        if content_type.startswith("text/plain"):
            return engine.redact_text(text, host, timeout_s=RULES_BUDGET_S).encode("utf-8")
    except (ValueError, TimeoutError):
        return None
    return None


def screen_http(engine: Engine, *, method: str, host: str, path: str, headers: dict,
                raw_body: bytes, app: str = "", justify_base: str = "") -> Outcome:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    if engine.reads_urls(host):
        return Outcome("pass")              # screen_url's: Google bodies are never read
    if method.upper() not in BODY_METHODS or not engine.is_ai_host(host) or not raw_body:
        return Outcome("pass")
    if is_sign_in(host, path):
        engine._count("sign_in_passed")
        return Outcome("pass", reason="sign-in request: not screened")
    if len(raw_body) > MAX_BODY:
        engine.note(host, "monitor", f"request body over {MAX_BODY} bytes was not screened")
        return Outcome("pass", reason="too large to screen")
    body, applied = decode(raw_body, h.get("content-encoding", ""))
    ex = extract(body, host, path)
    if not ex.text:
        return Outcome("pass", reason="no readable text")
    if not ex.parsed and is_claude_rpc(host, path) and not _screens_claude_rpc():
        # parsed is set only when a typed turn was found: this call has none.
        engine._count("claude_rpc_passed")
        return Outcome("pass", reason="claude.ai call with no typed prompt: not screened")
    d = engine.check(ex.text, host, app=app, source="proxy", last_user=_newest_turn(ex),
                     conversation_key=conversation_key(body, host, path))
    if d.action == "allow":
        return Outcome("pass", d)
    if d.action == "redact":
        new = rewrite_body(engine, body, applied, h.get("content-encoding", ""),
                           h.get("content-type", "").lower(), host=host)
        if new is not None:
            return Outcome("rewrite", d, new_body=new)
        engine.note(host, "block", "a redaction could not be applied to this request's "
                                   "format, so it was blocked")
        status, hdrs, out = block_response(host, "Blocked by your company's AI data policy: "
                                                 "sensitive values could not be removed from "
                                                 "this request.")
        return Outcome("block", d, status, hdrs, out, reason="redaction not applicable")
    justify_url = (f"{justify_base.rstrip('/')}/justify/{d.justify_token}"
                   if d.action == "justify" and d.justify_token and justify_base else None)
    status, hdrs, out = block_response(host, d.notice, justify_url=justify_url)
    return Outcome("block", d, status, hdrs, out)


# ── file and image uploads (docs/specs/device-agent-file-screening.md) ──


def screen_upload(engine: Engine, *, method: str, host: str, path: str, headers: dict,
                  raw_body: bytes, names: Optional[NameBook] = None,
                  app: str = "") -> Optional[Outcome]:
    """Screen one file upload to an app whose uploads are ticked
    (docs/specs/device-agent-more-app-uploads.md). None when the request is
    not such an upload (or the switch is off): the caller screens it as before.

    An upload is passed or blocked, never rewritten. One that holds no file
    the agent can read is sent and noted, never blocked: a malformed request
    is the app's business, not a policy decision."""
    if not getattr(engine, "file_screening", False) or not engine.is_ai_host(host):
        return None
    h = {k.lower(): v for k, v in (headers or {}).items()}
    if is_claude_turn(method, host, path):
        return _screen_claude_attachments(engine, host, h, raw_body or b"", app)
    kind = match_upload(method, host, path, h)
    if kind is not None and not engine.screens_app(kind):
        kind = None                   # that app is not ticked: only generic may take it
    generic = kind is None and engine.screens_app(GENERIC) and is_multipart_upload(method, h)
    if kind is None and not generic:
        if engine.screens_app(GEMINI) and is_gemini_partial_upload(method, host, path, h):
            engine._count("file_unscreened")
            engine.note(host, "monitor", "a Gemini upload came in parts: not screened")
            return None
        if looks_like_unmatched_upload(h, len(raw_body or b"")):
            engine._count("file_unmatched_ai_upload")
        return None
    # Undone only when the request declares an encoding: an uploaded .gz file
    # is screened as the bytes the user chose, not as what is inside it.
    body = raw_body or b""
    if h.get("content-encoding", "").strip().lower() not in ("", "identity"):
        body, _applied = decode(body, h.get("content-encoding", ""))
    if generic:
        return _screen_generic(engine, host, h, body, app)
    f = extract_upload(kind, path, h, body, names)
    if f is None:
        engine._count("file_unscreened")
        engine.note(host, "monitor", "an upload held no file the agent could read: not screened")
        return Outcome("pass", reason="no file part")
    d = engine.check_file(f.name, f.mime, f.data, host, app=app)
    if d.action != "block":
        return Outcome("pass", d)
    status, hdrs, out = block_response(host, d.notice)
    return Outcome("block", d, status, hdrs, out)


def _screen_claude_attachments(engine: Engine, host: str, h: dict, raw: bytes,
                               app: str) -> Optional[Outcome]:
    """Text files attached to a claude.ai turn, each checked as an uploaded
    file. One Shield blocks blocks the turn. Otherwise None, so the prompt
    screen still checks the typed text."""
    if not engine.screens_app(CLAUDE) or not raw:
        return None
    body = raw
    if h.get("content-encoding", "").strip().lower() not in ("", "identity"):
        body, _applied = decode(raw, h.get("content-encoding", ""))
    files = claude_attachments(body)
    if not files:
        return None
    engine._count("file_claude_attached")
    for f in files:
        d = engine.check_file(f.name, f.mime, f.data, host, app=app)
        if d.action == "block":
            status, hdrs, out = block_response(host, d.notice)
            return Outcome("block", d, status, hdrs, out)
    return None


def _screen_generic(engine: Engine, host: str, h: dict, body: bytes, app: str) -> Optional[Outcome]:
    """The generic matcher: every file part of a multipart request on an AI
    host, each checked as its own file. A request with no file part is not an
    upload (a form post): None, so the caller screens it as before. One file
    Shield blocks blocks the request."""
    files = multipart_files(h.get("content-type", ""), body)
    if not files:
        return None
    engine._count("file_generic")
    if len(files) >= MAX_GENERIC_FILES:
        engine.note(host, "monitor", f"an upload held {MAX_GENERIC_FILES} or more files: "
                    f"the first {MAX_GENERIC_FILES} were screened")
    last = None
    for f in files:
        d = engine.check_file(f.name, f.mime, f.data, host, app=app)
        if d.action == "block":
            status, hdrs, out = block_response(host, d.notice)
            return Outcome("block", d, status, hdrs, out)
        last = d
    return Outcome("pass", last)


# ── Google Search AI Mode: the prompt is in the URL ─────────────────────


def ai_mode_prompt(path: str) -> Optional[str]:
    """The prompt of an AI Mode request, "" when it has none, or None when the
    request is not AI Mode (a normal search, any other page). Exactly one udm,
    equal to 50, as the extension's isAiModeUrl."""
    try:
        parts = urlsplit(path or "")
    except ValueError:
        return None
    if parts.path not in (AI_MODE_PAGE, AI_MODE_FOLLOW_UP):
        return None
    qs = parse_qs(parts.query, keep_blank_values=True, errors="replace")
    if qs.get("udm") != ["50"]:
        return None
    return (qs.get("q") or [""])[0].strip()


def _block_page(notice: str, justify_url: Optional[str]) -> tuple[int, dict, bytes]:
    """A page for a blocked /search load: the browser shows it in the tab."""
    link = (f'<p><a href="{html.escape(justify_url, quote=True)}">Give a reason</a> '
            f"if this prompt is needed for your work.</p>" if justify_url else "")
    body = ("<!doctype html><html><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width\">"
            "<title>Blocked by your company's AI policy</title></head>"
            "<body style=\"font-family:Arial,sans-serif;max-width:40rem;margin:4rem auto;"
            "padding:0 1rem;line-height:1.5\"><h1 style=\"font-size:1.4rem\">"
            "Not sent to Google AI Mode</h1>"
            f"<p>{html.escape(notice)}</p>{link}</body></html>")
    return 403, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                 "X-Votal-DLP": "justify" if justify_url else "block"}, body.encode("utf-8")


def screen_url(engine: Engine, *, method: str, host: str, path: str, app: str = "",
               justify_base: str = "") -> Outcome:
    """Screen a Google AI Mode prompt (docs/specs/device-agent-google-ai-mode.md).

    Everything that is not an AI Mode GET passes at once: normal searches and
    Google's own POSTs are never read, logged, counted or sent to Shield. A
    prompt in a URL cannot be redacted, so redact blocks."""
    if method.upper() != "GET" or not engine.reads_urls(host):
        return Outcome("pass")
    prompt = ai_mode_prompt(path)
    if not prompt:
        return Outcome("pass", reason="not an AI Mode prompt")
    if getattr(engine, "ai_mode_not_approved", lambda: False)():
        # Approved AI services only (docs/specs/ai-access-allowlist.md): AI
        # Mode is a Gemini product, refused unless Gemini is approved. The
        # prompt is not sent to Shield: there is nothing to decide.
        engine.note(host, "block", "Google AI Mode is not an approved AI service")
        notice = engine.not_approved_notice("gemini.google.com").replace(
            "gemini.google.com", "Google AI Mode", 1)
        if urlsplit(path).path == AI_MODE_PAGE:
            status, hdrs, out = _block_page(notice, None)
        else:
            status, hdrs, out = block_response(host, notice, justify_url=None)
        return Outcome("block", None, status, hdrs, out, reason="not an approved AI service")
    if len(prompt) > MAX_URL_PROMPT:
        engine._count("url_prompt_truncated")
        prompt = prompt[:MAX_URL_PROMPT]
    d = engine.check(prompt, host, app=app, source="proxy", last_user=prompt)
    if d.action == "allow":
        return Outcome("pass", d)
    notice = URL_REDACT_NOTICE if d.action == "redact" else d.notice
    justify_url = (f"{justify_base.rstrip('/')}/justify/{d.justify_token}"
                   if d.action == "justify" and d.justify_token and justify_base else None)
    if urlsplit(path).path == AI_MODE_PAGE:
        status, hdrs, out = _block_page(notice, justify_url)
    else:
        status, hdrs, out = block_response(host, notice, justify_url=justify_url)
    return Outcome("block", d, status, hdrs, out,
                   reason="redaction cannot apply to a URL" if d.action == "redact" else "")
