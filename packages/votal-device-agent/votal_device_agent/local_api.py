"""The loopback API the browser extension and the menu-bar app call (spec §6).

  POST /v1/local/check    {text, destination, app?, last_user?}  -> decision
  POST /v1/local/justify  {prompt_sha256, destination, reason}   -> {granted}
  POST /v1/local/exception {token, reason?}                      -> {status, always, answer}: ask
                          for (with a reason) or look up an exception for a block this agent
                          decided, under the laptop's identity (same spec, section 9)
  POST /v1/local/uploads  {destination}                          -> {screens}: whether the agent
                          checks uploads made there, so the extension leaves them to it
                          (docs/specs/agent-extension-one-upload-check.md)
  POST /v1/local/copy     {text, app, destination}            -> Shield's ai_copy answer, for the
                          user-session clipboard helper (docs/specs/clipboard-copy-controls.md)
  POST /v1/local/clipboard-helper {platform}                    -> the helper's heartbeat
  POST /v1/local/downloads/inspect {path, destination, file_name, ...} -> 202 {accepted}: a
                          finished download from an AI site; the agent hashes it, has
                          Defender scan it and writes its Telemetry row (downloads.py,
                          docs/specs/ai-download-controls.md). Refused (403/404/413)
                          unless it is a recent file in the signed-in user's home.
  POST /v1/local/claude-code/hook  Claude Code's hook input (tool call or prompt) -> its answer
  POST /v1/local/codex/hook        Codex's hook input (tool call or prompt) -> its answer
  POST /v1/local/{claude-code,codex}/hook-file
                                   one file attached to a prompt (its bytes; name, size and
                                   state in X-Votal-File-* headers) -> {action, reason?}
                                   (hook_files.py, docs/specs/hook-attached-files.md)
  POST /v1/local/copilot/hook?event=<preToolUse|postToolUse|userPromptSubmitted>
                                   GitHub Copilot's hook input -> its answer
  POST /v1/local/opencode/hook?event=<the same>
                                   Shield's OpenCode plugin (Copilot's fields)
                          (asked of Shield with the device key; agent_hooks.py)
  GET  /v1/local/status                                         -> agent state
  GET, POST /v1/local/policy                                    -> {ai_access}: the approved
                          and denied AI hosts from the trusted bundle, for the extension
                          (docs/specs/ai-access-allowlist.md)
  GET  /proxy.pac                                               -> the PAC file (no secret)
  GET, POST /justify/{token}                                    -> the reason page (no secret)
  GET  /blocked                                                 -> what Shield blocked here, last hour
  GET, POST /exception/{token}                                  -> ask for an exception (no secret)
                          (docs/specs/prompt-exception-always.md, task 4)
  POST /v1/local/access-request {host, reason}                  -> ask for an AI service that is
                          not approved, under the laptop's identity and fleet
  GET  /redacted                                                -> values masked here, last hour
  GET, POST /redacted/{token}                                   -> ask to keep some of them (no
                          secret; docs/specs/redaction-exception-requests.md, task 2)
  GET, POST /access?h={host}                                    -> the same as a page (no secret),
                          for browsers without the extension
                          (docs/specs/ai-access-allowlist.md, task 6)

Bound to 127.0.0.1 only. Every request needs the per-install secret in
X-Votal-Local-Secret (the extension reads it through native messaging, task 5).
Two more checks stop a web page from using the agent as an oracle even though
it can reach 127.0.0.1: the Host header must name the loopback address (a
DNS-rebinding page sends its own host name), and a request with a web Origin
(http or https) is refused whatever it carries.

The reason page is for apps without the extension (desktop apps, CLIs): their
block message carries its link. The one-time token in the path is the
capability, the page refuses to be framed (no clickjacking of the form), and
its POST is accepted only from its own origin, so a web page that learned a
token still cannot submit a reason for the user.

The secret file is readable by local users (0644): the native-messaging host
that hands it to the extension runs as the signed-in user. It keeps web pages
out, which cannot read files; it is not a barrier to local software, which
could equally not use the proxy at all (spec §7, tamper: detection, not
prevention).
"""

from __future__ import annotations

import hmac
import html
import json
import os
import secrets
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

MAX_BODY = 1 << 20
#: A Write's hook input carries the whole file; Shield accepts 4 MB.
MAX_HOOK_BODY = 4 << 20
#: Loopback hook routes -> the coding agent (docs/specs/rmm-kit-codex-hooks.md).
HOOK_PATHS = {"/v1/local/claude-code/hook": "claude_code", "/v1/local/codex/hook": "codex",
              "/v1/local/copilot/hook": "copilot", "/v1/local/opencode/hook": "opencode"}
#: Files attached to a prompt (docs/specs/hook-attached-files.md).
HOOK_FILE_PATHS = {"/v1/local/claude-code/hook-file": "claude_code",
                   "/v1/local/codex/hook-file": "codex"}
SECRET_FILE = "local_secret"
_RED_STATUS = {"redacted": "Not asked", "pending": "Waiting for review", "approved": "Approved",
               "denied": "Not approved", "expired": "Expired", "error": "Could not send"}
_STATUS = {"blocked": "Not asked", "pending": "Waiting for review", "approved": "Approved",
           "used": "Approved", "denied": "Not approved", "expired": "Expired unanswered",
           "error": "Not sent"}


def load_or_create_secret(state_dir: str | Path) -> str:
    path = Path(state_dir) / SECRET_FILE
    try:
        secret = path.read_text().strip()
        if len(secret) >= 32:
            return secret
    except OSError:
        pass
    secret = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                 stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    with os.fdopen(fd, "w") as f:
        f.write(secret)
    if os.name == "nt":
        # The state folder admits only SYSTEM and Administrators (install-hooks);
        # the native host runs as the signed-in user.
        import subprocess
        subprocess.run(["icacls", str(path), "/grant", "*S-1-5-32-545:R"], capture_output=True)
    return secret


_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Votal</title>
<style>body{{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;max-width:560px;margin:3rem auto;padding:0 1rem;color:#1f2937}}
textarea{{width:100%;min-height:90px;font:inherit}}button{{font:inherit;padding:.45rem 1rem;margin-top:.6rem}}
.muted{{color:#6b7280;font-size:13px}}table{{border-collapse:collapse;width:100%}}
td{{padding:.35rem .4rem;border-top:1px solid #e5e7eb;vertical-align:top;font-size:14px}}
pre{{white-space:pre-wrap;word-break:break-word;background:#f3f4f6;padding:.6rem;border-radius:6px;font-size:13px}}</style></head><body>{body}</body></html>"""



def ai_access_policy(engine) -> dict:
    """What the browser extension enforces for approved AI services only: the
    trusted bundle's resolved lists, or mode "open" when there are none. For
    the user calling, when the people set has an entry for them
    (docs/specs/identity-ai-access-exceptions.md §4.2)."""
    view = getattr(engine, "access_view", None)
    if view is None:
        mode = getattr(engine, "ai_access_mode", "open")
        if mode != "allowlist":
            return {"ai_access": {"mode": "open"}}
        return {"ai_access": {"mode": "allowlist",
                              "approved": list(getattr(engine, "approved_hosts", ())),
                              "approved_names": list(getattr(engine, "approved_names", ())),
                              "denied": list(getattr(engine, "denied_hosts", ())),
                              "blocked": list(getattr(engine, "blocked_hosts", ())),
                              "request_access": bool(getattr(engine, "request_access", False))}}
    v = view()
    if v.mode != "allowlist":
        # Unchanged for the extension: in open mode the proxy refuses blocked
        # hosts, per user too.
        return {"ai_access": {"mode": "open"}}
    return {"ai_access": {"mode": "allowlist", "approved": list(v.approved),
                          "approved_names": list(v.names), "denied": list(v.denied),
                          "blocked": list(v.blocked), "request_access": bool(v.request_access)}}

def _access_host(path: str) -> str:
    """The h= of /access?h=..., lowercased; "" when absent."""
    q = parse_qs(path.split("?", 1)[1] if "?" in path else "")
    return (q.get("h") or [""])[0].strip().lower()[:253]


class _QuietServer(ThreadingHTTPServer):
    """A browser that closes the page (or the tab) before the reply is written
    is normal, not an error: no traceback in the log for it."""

    def handle_error(self, request, client_address):
        import sys
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError,
                                          ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


class LocalApi:
    def __init__(self, agent, secret: str, port: int = 47823):
        self.agent, self.secret, self.port = agent, secret, port
        self.server: ThreadingHTTPServer | None = None

    def handler(self) -> type:
        api = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "votal-device-agent"

            def log_message(self, *a):
                pass

            def _send(self, status: int, obj: dict) -> None:
                out = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(out)

            def _port(self) -> int:
                return api.server.server_address[1] if api.server else api.port

            def _host_ok(self) -> bool:
                host = (self.headers.get("Host") or "").lower()
                if host not in (f"127.0.0.1:{self._port()}", f"localhost:{self._port()}"):
                    self._send(403, {"error": "loopback only"})
                    return False
                return True

            def _send_raw(self, status: int, ctype: str, data: bytes, extra: dict = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _page(self, status: int, body: str) -> None:
                # same-origin, not no-referrer: under no-referrer a browser sends
                # "Origin: null" when the page's own form posts back here, and the
                # submit handlers refuse that, so every request from these pages
                # was "Refused" (0.8.3 and earlier). Under same-origin the form
                # sends this page's origin; a form posted from any other site
                # still arrives as null or that site, and is still refused.
                self._send_raw(status, "text/html; charset=utf-8",
                               _PAGE.format(body=body).encode(), {
                                   "Content-Security-Policy": "default-src 'none'; "
                                   "style-src 'unsafe-inline'; form-action 'self'; "
                                   "frame-ancestors 'none'",
                                   "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin"})

            def _allowed(self) -> bool:
                if not self._host_ok():
                    return False
                origin = (self.headers.get("Origin") or "").lower()
                if origin.startswith(("http://", "https://")) or origin == "null":
                    self._send(403, {"error": "web pages may not call the agent"})
                    return False
                given = self.headers.get("X-Votal-Local-Secret") or ""
                if not hmac.compare_digest(given.encode(), api.secret.encode()):
                    self._send(401, {"error": "missing or wrong X-Votal-Local-Secret"})
                    return False
                if origin.startswith(("chrome-extension://", "moz-extension://")):
                    note = getattr(api.agent, "note_extension", None)
                    if note:
                        note()
                return True

            def _body(self, limit: int = MAX_BODY) -> dict | None:
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = -1
                if n < 0 or n > limit:
                    self._send(413, {"error": f"body over {limit} bytes"})
                    return None
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                except ValueError:
                    self._send(400, {"error": "body is not JSON"})
                    return None
                if not isinstance(body, dict):
                    self._send(400, {"error": "body must be an object"})
                    return None
                return body

            def _as_caller(self, fn):
                """Run fn for the user who opened this loopback connection: on
                a multi-session host, the session owning the client socket
                (docs/specs/identity-ai-access-exceptions.md §4.2); else the
                console user, as before."""
                from votal_device_agent.platform.sessions import run_as
                owner = None
                look = getattr(api.agent, "loopback_owner", None)
                if look is not None:
                    try:
                        owner = look(int(self.client_address[1]))
                    except Exception:       # noqa: BLE001 - the console user
                        owner = None
                return run_as(owner, fn)

            def do_GET(self):
                return self._as_caller(self._do_GET)

            def do_POST(self):
                return self._as_caller(self._do_POST)

            def _do_GET(self):
                if self.path == "/proxy.pac":
                    if not self._host_ok():
                        return
                    pac = api.agent.pac() if hasattr(api.agent, "pac") else None
                    if pac is None:
                        return self._send(404, {"error": "the local proxy is not running"})
                    return self._send_raw(200, "application/x-ns-proxy-autoconfig", pac.encode())
                if self.path.startswith("/justify/"):
                    if not self._host_ok():
                        return
                    return self._justify_page(self.path[len("/justify/"):])
                if self.path in ("/blocked", "/blocked/"):
                    if not self._host_ok():
                        return
                    return self._blocked_page()
                if self.path.startswith("/exception/"):
                    if not self._host_ok():
                        return
                    return self._exception_page(self.path[len("/exception/"):])
                if self.path in ("/redacted", "/redacted/"):
                    if not self._host_ok():
                        return
                    return self._redacted_list()
                if self.path.startswith("/redacted/"):
                    if not self._host_ok():
                        return
                    return self._redacted_page(self.path[len("/redacted/"):])
                if self.path.startswith("/access?"):
                    if not self._host_ok():
                        return
                    return self._access_page(_access_host(self.path))
                if not self._allowed():
                    return
                if self.path == "/v1/local/status":
                    return self._send(200, api.agent.status())
                if self.path == "/v1/local/policy":
                    return self._send(200, ai_access_policy(api.agent.engine))
                self._send(404, {"error": "not found"})

            def _justify_page(self, token: str) -> None:
                dest = api.agent.engine.pending_for_token(token)
                if dest is None:
                    return self._page(404, "<h2>This request has expired</h2><p>Send the prompt "
                                           "again to get a new link.</p>")
                self._page(200, f"""<h2>Send this prompt anyway?</h2>
<p>Your company's AI data policy flagged a prompt to <b>{html.escape(dest)}</b>. If you need to
send it, say why. Your reason is recorded with the decision.</p>
<form method="post"><textarea name="reason" required minlength="3" maxlength="500"
placeholder="e.g. customer asked for this summary, ticket 4821"></textarea>
<br><button type="submit">Allow once</button></form>
<p class="muted">After you allow it, send the same prompt again within a minute.</p>""")

            # ── exception requests (docs/specs/prompt-exception-always.md) ──

            def _exceptions(self):
                exc = getattr(api.agent.engine, "exceptions", None)
                return exc if exc is not None and exc.enabled() else None

            def _blocked_page(self) -> None:
                exc = self._exceptions()
                if exc is None:
                    return self._page(200, "<h2>Exception requests are not enabled</h2><p>Your "
                                           "company has not turned on exception requests.</p>")
                rows = "".join(
                    f'<tr><td class="muted">{html.escape(time.strftime("%H:%M", time.localtime(b.at)))}</td>'
                    f'<td>{html.escape("Upload " + b.name if b.kind == "file" else "Message")} to '
                    f'<b>{html.escape(b.destination)}</b><div class="muted">{html.escape(b.reason)}</div></td>'
                    f'<td>{html.escape(_STATUS.get(b.status, b.status))}</td>'
                    f'<td><a href="/exception/{html.escape(b.token, quote=True)}">'
                    f'{"Ask" if b.status in ("blocked", "error") else "Open"}</a></td></tr>'
                    for b in exc.recent())
                self._page(200, "<h2>Blocked in the last hour</h2>"
                           + (f"<table>{rows}</table>" if rows else
                              "<p>Nothing Shield blocked on this computer in the last hour.</p>")
                           + "<p class=\"muted\">Only blocks your company's Shield decided are "
                             "listed. Open one to ask your administrator for an exception.</p>")

            def _exception_page(self, token: str, note: str = "", status: int = 200) -> None:
                exc = self._exceptions()
                b = exc.get(token) if exc is not None else None
                if b is None:
                    return self._page(404, "<h2>This block is no longer kept</h2><p>Send it again "
                                           "to get a new link, or see <a href=\"/blocked\">recent "
                                           "blocks</a>.</p>")
                what = (f"The file <b>{html.escape(b.name)}</b>" if b.kind == "file"
                        else "Your message")
                head = (f"<h2>Ask for an exception</h2><p>{what} to <b>{html.escape(b.destination)}"
                        f"</b> was blocked by your company's AI data policy: "
                        f"{html.escape(b.reason)}</p>")
                if b.kind == "prompt":
                    head += f"<pre>{html.escape(b.preview())}</pre>"
                msg = f"<p><b>{html.escape(note)}</b></p>" if note else ""
                if b.status in ("blocked", "error"):
                    sent = "file" if b.kind == "file" else "message"
                    body = ("<form method=\"post\"><p>Why do you need to send it? Your " + sent
                            + " and your reason go to your administrator for review.</p>"
                            "<textarea name=\"reason\" required minlength=\"3\" maxlength=\"500\" "
                            "placeholder=\"e.g. the customer asked for this summary, ticket 4821\">"
                            "</textarea><br><button type=\"submit\">Send for review</button></form>")
                elif b.status == "pending":
                    body = ("<p>Sent for review. This page shows the answer when it comes; "
                            "reload it to check.</p>")
                elif b.status in ("approved", "used"):
                    body = ("<p><b>Approved" + (", every time" if b.always else "") + ".</b> "
                            + ("Send it again; it will go through from now on."
                               if b.always else "Send it again now; it goes through once.") + "</p>")
                elif b.status == "denied":
                    body = "<p><b>Not approved.</b></p>"
                else:
                    body = f"<p>{html.escape(_STATUS.get(b.status, b.status))}.</p>"
                if b.answer and b.status in ("approved", "used", "denied"):
                    body += f"<p class=\"muted\">Your administrator said: {html.escape(b.answer)}</p>"
                self._page(status, head + msg + body + "<p class=\"muted\"><a href=\"/blocked\">"
                                                       "Recent blocks</a></p>")

            def _local_exception(self, body: dict) -> None:
                """The extension's Request exception for a block the agent decided."""
                token, reason = body.get("token"), body.get("reason")
                exc = self._exceptions()
                b = exc.get(token) if (exc is not None and isinstance(token, str)) else None
                if b is None:
                    return self._send(404, {"error": "no such block on this laptop"})
                if isinstance(reason, str):
                    ok, why = exc.submit(token, reason)
                    b = exc.get(token) or b
                    if not ok:
                        return self._send(409, {"status": b.status, "message": why})
                return self._send(200, {"status": b.status, "always": bool(b.always),
                                        "answer": b.answer})

            def _exception_submit(self, token: str) -> None:
                origin = (self.headers.get("Origin") or "").lower()
                if origin and origin not in (f"http://127.0.0.1:{self._port()}",
                                             f"http://localhost:{self._port()}"):
                    return self._page(403, "<h2>Refused</h2><p>Requests are only accepted from "
                                           "this page.</p>")
                exc = self._exceptions()
                if exc is None or exc.get(token) is None:
                    return self._exception_page(token)
                try:
                    n = min(int(self.headers.get("Content-Length") or 0), 8192)
                except ValueError:
                    n = 0
                reason = (parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
                          .get("reason") or [""])[0]
                ok, why = exc.submit(token, reason)
                return self._exception_page(token, "" if ok else why, 200 if ok else 409)

            # ── kept values (docs/specs/redaction-exception-requests.md) ──

            def _redactions(self):
                red = getattr(api.agent.engine, "redactions", None)
                return red if red is not None and red.enabled() else None

            def _redacted_list(self) -> None:
                red = self._redactions()
                if red is None:
                    return self._page(200, "<h2>Requests to keep masked values are not enabled"
                                           "</h2><p>Your company has not turned them on.</p>")
                rows = "".join(
                    f'<tr><td class="muted">{html.escape(time.strftime("%H:%M", time.localtime(r.at)))}</td>'
                    f'<td>Message to <b>{html.escape(r.destination)}</b><div class="muted">'
                    f'{len(r.values)} value(s) masked by {html.escape(", ".join(r.rules()))}</div></td>'
                    f'<td>{html.escape(_RED_STATUS.get(r.status, r.status))}</td>'
                    f'<td><a href="/redacted/{html.escape(r.token, quote=True)}">'
                    f'{"Ask" if r.status in ("redacted", "error") else "Open"}</a></td></tr>'
                    for r in red.recent())
                self._page(200, "<h2>Masked in the last hour</h2>"
                           + (f"<table>{rows}</table>" if rows else
                              "<p>Nothing was masked on this computer in the last hour.</p>")
                           + "<p class=\"muted\">Open one to ask your administrator to let "
                             "some values through.</p>")

            def _redacted_page(self, token: str, note: str = "", status: int = 200) -> None:
                red = self._redactions()
                r = red.get(token) if red is not None else None
                if r is None:
                    return self._page(404, "<h2>This is no longer kept</h2><p>Send the message "
                                           "again to get a new link, or see <a href=\"/redacted\">"
                                           "recent ones</a>.</p>")
                head = (f"<h2>Keep masked values</h2><p>Before your message went to "
                        f"<b>{html.escape(r.destination)}</b>, your company's AI data policy "
                        f"replaced these values:</p>")
                msg = f"<p><b>{html.escape(note)}</b></p>" if note else ""
                if r.status in ("redacted", "error"):
                    boxes = "".join(
                        f'<label style="display:block"><input type="checkbox" name="v" value="{i}"> '
                        f'<code>{html.escape(v)}</code> <span class="muted">({html.escape(rid)})'
                        f'</span></label>' for i, (rid, v) in enumerate(r.values))
                    body = ("<form method=\"post\">" + boxes +
                            "<p>Tick the ones you need sent as they are, and say why. The ticked "
                            "values and your reason go to your administrator for review.</p>"
                            "<textarea name=\"reason\" required minlength=\"3\" maxlength=\"500\" "
                            "placeholder=\"e.g. my team's addresses, for our weekly briefing\">"
                            "</textarea><br><button type=\"submit\">Send for review</button></form>")
                else:
                    shown = "".join(f"<li><code>{html.escape(v)}</code></li>" for _rid, v in r.values)
                    body = f"<ul>{shown}</ul>"
                    if r.status == "pending":
                        body += ("<p>Sent for review. This page shows the answer when it comes; "
                                 "reload it to check.</p>")
                    elif r.status in ("approved", "used"):
                        body += ("<p><b>Approved.</b> " + {
                            "once": "Send your message again now; the approved values go through once.",
                            "rule": "From now on this rule no longer masks anything you send to "
                                    "this app.",
                        }.get(r.scope, "Send your message again; the approved values go through "
                                       "from now on.") + "</p>")
                    elif r.status == "denied":
                        body += "<p><b>Not approved.</b></p>"
                    else:
                        body += f"<p>{html.escape(_RED_STATUS.get(r.status, r.status))}.</p>"
                    if r.answer and r.status in ("approved", "used", "denied"):
                        body += f"<p class=\"muted\">Your administrator said: {html.escape(r.answer)}</p>"
                self._page(status, head + msg + body + "<p class=\"muted\"><a href=\"/redacted\">"
                                                       "Recently masked</a></p>")

            def _redacted_submit(self, token: str) -> None:
                origin = (self.headers.get("Origin") or "").lower()
                if origin and origin not in (f"http://127.0.0.1:{self._port()}",
                                             f"http://localhost:{self._port()}"):
                    return self._page(403, "<h2>Refused</h2><p>Requests are only accepted from "
                                           "this page.</p>")
                red = self._redactions()
                if red is None or red.get(token) is None:
                    return self._redacted_page(token)
                try:
                    n = min(int(self.headers.get("Content-Length") or 0), 16384)
                except ValueError:
                    n = 0
                form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
                picked = []
                for v in form.get("v") or []:
                    try:
                        picked.append(int(v))
                    except ValueError:
                        continue
                ok, why = red.submit(token, picked, (form.get("reason") or [""])[0])
                return self._redacted_page(token, "" if ok else why, 200 if ok else 409)

            # ── request access (docs/specs/ai-access-allowlist.md, task 6) ──

            def _access_asks(self, host: str) -> bool:
                e = api.agent.engine
                view = getattr(e, "access_view", None)
                asks = view().request_access if view else getattr(e, "request_access", False)
                return bool(host) and asks and \
                    getattr(e, "block_reason", lambda h: None)(host) == "not_approved"

            def _access_page(self, host: str, note: str = "", status: int = 200) -> None:
                if not self._access_asks(host):
                    return self._page(404, "<h2>Nothing to ask for</h2><p>This site is not "
                                           "refused as an unapproved AI service, or your company "
                                           "does not take requests.</p>")
                h = html.escape(host)
                msg = f'<p class="muted">{html.escape(note)}</p>' if note else ""
                self._page(status, f"""<h2>Ask for {h}</h2>
<p>{html.escape(api.agent.engine.not_approved_notice(host))}</p>{msg}
<p>If you need it for your work, say why. Your security team reviews the request.</p>
<form method="post"><textarea name="reason" required minlength="3" maxlength="500"
placeholder="e.g. our vendor shares designs in this tool"></textarea>
<br><button type="submit">Request access</button></form>""")

            def _access_submit(self, host: str) -> None:
                origin = (self.headers.get("Origin") or "").lower()
                if origin and origin not in (f"http://127.0.0.1:{self._port()}",
                                             f"http://localhost:{self._port()}"):
                    return self._page(403, "<h2>Refused</h2><p>Requests are only accepted from "
                                           "this page.</p>")
                if not self._access_asks(host):
                    return self._access_page(host)
                try:
                    n = min(int(self.headers.get("Content-Length") or 0), 8192)
                except ValueError:
                    n = 0
                reason = (parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
                          .get("reason") or [""])[0]
                status, out = self._request_site(host, reason)
                if status == 200:
                    return self._page(200, f"<h2>Request sent</h2><p>Your security team will review "
                                           f"access to <b>{html.escape(host)}</b>. If it is approved, "
                                           f"the site opens within a few minutes.</p>")
                return self._access_page(host, out.get("message", ""), status)

            def _request_site(self, host: str, reason: str) -> tuple[int, dict]:
                exc = getattr(api.agent.engine, "exceptions", None)
                if exc is None:
                    return 409, {"message": "This laptop is not enrolled with your company's Shield."}
                return exc.request_site(host, reason)

            def _justify_submit(self, token: str) -> None:
                origin = (self.headers.get("Origin") or "").lower()
                if origin and origin not in (f"http://127.0.0.1:{self._port()}",
                                             f"http://localhost:{self._port()}"):
                    return self._page(403, "<h2>Refused</h2><p>Reasons are only accepted from "
                                           "this page.</p>")
                try:
                    n = min(int(self.headers.get("Content-Length") or 0), 8192)
                except ValueError:
                    n = 0
                reason = (parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
                          .get("reason") or [""])[0]
                if api.agent.engine.justify_token(token, reason):
                    return self._page(200, "<h2>Allowed once</h2><p>Send the same prompt again "
                                           "within a minute. Your reason was recorded.</p>")
                self._page(409, "<h2>Not allowed</h2><p>The link has expired, or the reason is "
                                "shorter than 3 characters.</p>")

            def _hook_file(self, coding_agent: str) -> None:
                from votal_device_agent.model import FILE_MAX_BYTES
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    size = int(self.headers.get("X-Votal-File-Size") or 0)
                except ValueError:
                    return self._send(400, {"error": "a length is not a number"})
                if n < 0 or n > FILE_MAX_BYTES:
                    return self._send(413, {"error": f"body over {FILE_MAX_BYTES} bytes"})
                self._send(200, api.agent.hook_file(
                    coding_agent, unquote(self.headers.get("X-Votal-File-Name") or ""),
                    self.headers.get("Content-Type") or "", self.rfile.read(n),
                    state=self.headers.get("X-Votal-File-State") or "ok", size=size))

            def _do_POST(self):
                if self.path.startswith("/justify/"):
                    if not self._host_ok():
                        return
                    return self._justify_submit(self.path[len("/justify/"):])
                if self.path.startswith("/exception/"):
                    if not self._host_ok():
                        return
                    return self._exception_submit(self.path[len("/exception/"):])
                if self.path.startswith("/redacted/"):
                    if not self._host_ok():
                        return
                    return self._redacted_submit(self.path[len("/redacted/"):])
                if self.path.startswith("/access?"):
                    if not self._host_ok():
                        return
                    return self._access_submit(_access_host(self.path))
                if not self._allowed():
                    return
                path, _, query = self.path.partition("?")
                if path in HOOK_FILE_PATHS:
                    return self._hook_file(HOOK_FILE_PATHS[path])
                hook = HOOK_PATHS.get(path)
                body = self._body(MAX_HOOK_BODY if hook else MAX_BODY)
                if body is None:
                    return
                if hook:
                    # Copilot's input (and Shield's OpenCode plugin's) names no
                    # event, so its hook URL does.
                    event = (parse_qs(query).get("event") or [""])[0][:40]
                    return self._send(200, api.agent.coding_agent_hook(
                        hook, body, user=str(self.headers.get("X-Shield-User") or ""),
                        event=event))
                if self.path == "/v1/local/check":
                    text, dest = body.get("text"), body.get("destination")
                    if not isinstance(text, str) or not isinstance(dest, str) or not dest:
                        return self._send(400, {"error": "text and destination are required"})
                    d = api.agent.engine.check(text, dest, app=str(body.get("app") or "")[:100],
                                               source="extension",
                                               last_user=body.get("last_user")
                                               if isinstance(body.get("last_user"), str) else None)
                    return self._send(200, d.public())
                if self.path == "/v1/local/exception":
                    return self._local_exception(body)
                if self.path == "/v1/local/access-request":
                    host = str(body.get("host") or "").strip().lower()
                    if not self._access_asks(host):
                        return self._send(409, {"message": "This site is not refused as an "
                                                           "unapproved AI service here."})
                    status, out = self._request_site(host, str(body.get("reason") or ""))
                    return self._send(status, out)
                if self.path == "/v1/local/policy":           # the extension POSTs (agent_client.js)
                    return self._send(200, ai_access_policy(api.agent.engine))
                if self.path == "/v1/local/copy":
                    text, dest = body.get("text"), body.get("destination")
                    if not isinstance(text, str) or not isinstance(dest, str) or not dest:
                        return self._send(400, {"error": "text and destination are required"})
                    return self._send(200, api.agent.check_copy(
                        text, str(body.get("app") or "")[:40], dest[:255]))
                if self.path == "/v1/local/downloads/inspect":
                    status, answer = api.agent.inspect_download(body)
                    return self._send(status, answer)
                if self.path == "/v1/local/clipboard-helper":
                    api.agent.clipboard_seen(str(body.get("platform") or ""))
                    return self._send(200, {"ok": True})
                if self.path == "/v1/local/uploads":
                    dest = body.get("destination")
                    if not isinstance(dest, str) or not dest:
                        return self._send(400, {"error": "destination is required"})
                    return self._send(200, {"screens": bool(
                        api.agent.engine.screens_uploads(dest[:255]))})
                if self.path == "/v1/local/justify":
                    ok = api.agent.engine.justify(str(body.get("prompt_sha256") or ""),
                                                  str(body.get("destination") or ""),
                                                  str(body.get("reason") or ""))
                    return self._send(200 if ok else 409, {"granted": ok} if ok else {
                        "granted": False,
                        "error": "no prompt to this destination is waiting for a reason, or "
                                 "the reason is shorter than 3 characters"})
                self._send(404, {"error": "not found"})

        return Handler

    def start(self) -> int:
        """Serve in a background thread; returns the bound port."""
        self.server = _QuietServer(("127.0.0.1", self.port), self.handler())
        threading.Thread(target=self.server.serve_forever, daemon=True,
                         name="votal-local-api").start()
        return self.server.server_address[1]

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
