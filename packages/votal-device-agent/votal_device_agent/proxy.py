"""The local AI proxy: a mitmproxy addon over capture.screen_http (spec §3.1).

Listens on 127.0.0.1 only. The PAC file sends only AI hosts here; an app with
HTTPS_PROXY set may send everything, so TLS is intercepted for AI hosts only
and every other connection is tunnelled untouched (never decrypted, never
read). Upstream certificates are verified as normal.

Pinned apps: an app that refuses the device CA fails its TLS handshake with the
proxy. The policy's `pinned_host_action` says what happens next: `block` keeps
intercepting (the app cannot reach that host through this laptop), and
`allow_and_log` tunnels that host untouched for an hour. Both are recorded.

Only a refusal counts: the client's TLS alert that it does not trust the
certificate (mitmproxy: "The client does not trust the proxy's certificate").
A client that merely drops a connection during the handshake (browsers open
spare connections and close them) is not a pinned app; before 0.5.1 one such
drop passed chatgpt.com through uninspected for an hour while the same app was
being inspected. Drops count only when they keep coming (DROPS_FOR_PIN within
DROP_WINDOW_S) with no successful interception of that host in between.

mitmproxy is imported only here, so the rest of the agent (and its tests) run
without it.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path
from typing import Optional

from mitmproxy import http, options, tls
from mitmproxy.tools.dump import DumpMaster

from votal_device_agent.capture import rewrite_body, screen_http, screen_upload, screen_url
from votal_device_agent.engine import shorten
from votal_device_agent.platform.sessions import CACHE_MAX, run_as
from votal_device_agent.uploads import (MAX_FILES_ANSWER, NameBook, is_chatgpt_files_create,
                                        is_gemini_upload_start)
from votal_device_agent.ws import screen_ws_message

PINNED_PASSTHROUGH_S = 3600
#: How mitmproxy's message starts when the client sent a certificate alert
#: (unknown CA, bad certificate, certificate unknown): a real refusal. Matched
#: at the start: its "disconnected during the handshake" message ends with
#: "...may indicate that the client does not trust the proxy's certificate".
TRUST_REFUSED = "The client does not trust the proxy's certificate"
DROPS_FOR_PIN = 5
DROP_WINDOW_S = 120.0
POLICY_CLOSE_CODE = 4403
#: How mitmproxy's message starts when the upstream certificate did not verify.
UPSTREAM_UNTRUSTED = "Certificate verify failed"


#: A failed connection to an AI site is logged once a minute per host, and
#: for at most this many hosts at a time.
CONNECT_FAIL_LOG_EVERY_S = 60.0
CONNECT_FAIL_HOSTS = 256


#: Happy Eyeballs (RFC 8305), as browsers do: start the next address after
#: 250 ms instead of waiting for the first to time out.
HAPPY_EYEBALLS_DELAY = 0.25


class _AsyncioWithHappyEyeballs:
    """asyncio for mitmproxy's server module, except that open_connection
    races the resolved addresses (docs/specs/device-agent-074-diagnostics.md).
    mitmproxy calls asyncio.open_connection(host, port), which tries the
    addresses one at a time: a dead one (often an IPv6 route) cost about 21 s
    on Windows per connection, and a 502 when all timed out, while Chrome,
    racing them, never noticed."""

    def __getattr__(self, name):
        return getattr(asyncio, name)

    @staticmethod
    async def open_connection(host=None, port=None, **kw):
        kw.setdefault("happy_eyeballs_delay", HAPPY_EYEBALLS_DELAY)
        kw.setdefault("interleave", 1)
        return await asyncio.open_connection(host, port, **kw)


_happy_eyeballs_noted = False


def install_happy_eyeballs() -> bool:
    """Make mitmproxy's upstream connections race their addresses. False (and
    one log line) when mitmproxy no longer connects through its module's
    asyncio: the agent then connects as before."""
    global _happy_eyeballs_noted
    try:
        from mitmproxy.proxy import server as mitm_server
    except ImportError:
        return False
    current = getattr(mitm_server, "asyncio", None)
    if isinstance(current, _AsyncioWithHappyEyeballs):
        return True
    if current is not asyncio or not hasattr(asyncio, "open_connection"):
        if not _happy_eyeballs_noted:
            _happy_eyeballs_noted = True
            print("votal-device-agent: Happy Eyeballs off: this mitmproxy connects another way",
                  flush=True)
        return False
    mitm_server.asyncio = _AsyncioWithHappyEyeballs()
    return True


async def _addresses(host: str, port: int, peer=None, timeout: float = 2.0) -> str:
    """The address a failed connection went to, or the ones the host resolves
    to (a failed connection has no peer), for the connect-failure line."""
    if peer:
        return str(peer[0])
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout)
    except Exception:
        return "unresolved"
    seen: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.append(ip)
    return ", ".join(seen[:4]) or "unresolved"


def _issuer(data) -> str:
    """CN and O of the issuer at the top of the chain the server presented,
    or "unknown" (the chain is not always readable after a failed handshake)."""
    try:
        chain = data.ssl_conn.get_peer_cert_chain() or []
        name = chain[-1].get_issuer()
        parts = [v for v in (name.CN, name.O) if v]
        return ", ".join(parts) or "unknown"
    except Exception:
        return "unknown"


def _ignores(engine, host: str, path: str) -> bool:
    fn = getattr(engine, "ignores_path", None)
    return bool(fn and fn(host, path))


def _conversation_id(req) -> str:
    """ChatGPT's conversation id from the request body, when it names one
    (a new chat does not): only to put the reply next to its prompt in
    Telemetry."""
    try:
        raw = req.raw_content or b""
        if len(raw) > 2 * 1024 * 1024:
            return ""
        cid = json.loads(raw).get("conversation_id")
        return cid[:200] if isinstance(cid, str) else ""
    except Exception:
        return ""


class DeviceProxyAddon:
    def __init__(self, engine, *, justify_base: str = "", clock=time.time, intercept_ok=None,
                 covers=None, notifier=None, owners=None):
        self.engine, self.justify_base, self.clock = engine, justify_base, clock
        # Multi-session hosts (docs/specs/vdi-multi-session.md): owners(local
        # port, proxy port) -> the Windows session that opened the client
        # connection, or None when the lookup is off (a laptop). Looked up once
        # per client connection.
        self.owners = owners
        self._conn_owner: dict = {}
        # Desktop notification for a block (docs/specs/device-agent-block-
        # notifications.md): called only after the block response is set, and
        # it only queues, so it never delays or changes the response.
        self.notifier = notifier
        # False when the laptop's CA has expired (tenant mode, offline too long):
        # intercepting would break every AI app, so under fail_mode allow the
        # traffic is tunnelled uninspected, and that is recorded.
        self.intercept_ok = intercept_ok or (lambda: True)
        # Whether the laptop's CA may sign for a host. A host the policy added
        # after the tenant root was issued is not covered until the new MDM
        # profile is on the Mac: a certificate for it would be rejected and the
        # site would break, so it is tunnelled uninspected instead
        # (docs/specs/device-agent-google-ai-mode.md, task 1).
        self.covers = covers or (lambda host: True)
        self._noted_expired = 0.0
        self._noted_uncovered: dict[str, float] = {}
        self._noted_upstream: dict[str, float] = {}
        self._connect_failures: dict[str, tuple] = {}  # host -> (last logged, not logged since)
        self._passthrough: dict[str, float] = {}      # host -> until (pinned, allow_and_log)
        self._drops: dict[str, list] = {}              # host -> times of dropped handshakes
        self._last_ok: dict[str, float] = {}           # host -> last intercepted handshake
        self._lock = threading.Lock()
        # ChatGPT's file names, from POST /backend-api/files to the upload PUT
        # (docs/specs/device-agent-file-screening.md).
        self.names = NameBook()

    def _notify(self, decision, owner=None) -> None:
        if self.notifier is None or decision is None:
            return
        try:
            if owner is not None:
                # The session that was blocked; None (unknown) means the console.
                self.notifier.blocked(decision, session_id=owner.session_id)
            else:
                self.notifier.blocked(decision)
        except Exception:
            pass

    # ── who opened the connection (multi-session hosts) ────────────────

    def _owner(self, flow):
        """The connection's owner, or None when the lookup is off. Never raises."""
        if self.owners is None:
            return None
        try:
            conn = flow.client_conn
            key = getattr(conn, "id", None)
            hit = self._conn_owner.get(key)
            if hit is not None:
                return hit
            peer, sock = conn.peername, conn.sockname
            owner = self.owners(int(peer[1]), int(sock[1]) if sock else None)
            if owner is not None and key is not None:
                if len(self._conn_owner) >= CACHE_MAX:
                    self._conn_owner.clear()
                self._conn_owner[key] = owner
            return owner
        except Exception:
            return None

    def client_disconnected(self, client) -> None:
        self._conn_owner.pop(getattr(client, "id", None), None)

    def _tunnel(self, host: str) -> bool:
        with self._lock:
            until = self._passthrough.get(host)
        return bool(until and until > self.clock())

    # ── blocked AI services ────────────────────────────────────────────

    def _blocked_response(self, host: str) -> http.Response:
        why = getattr(self.engine, "block_reason", lambda h: "blocked")(host)
        scope = getattr(self.engine, "scope_of", lambda: None)()
        extra = {"policy_scope": scope} if scope else {}
        if why == "not_approved":
            # Approved AI services only (docs/specs/ai-access-allowlist.md).
            self.engine.note(host, "block", "not an approved AI service", **extra)
            body = self.engine.not_approved_notice(host)
            link = getattr(self.engine, "access_link", lambda h: "")(host)
            if link:
                body += f" To ask for it, open {link}"
        else:
            self.engine.note(host, "block", "this AI service is blocked by your company's AI inventory",
                             **extra)
            notice = getattr(self.engine, "blocked_notice", None)
            body = notice(host) if notice else (
                f"{host} is blocked by your company's AI policy. Ask your security team "
                f"which AI services are approved.")
        return http.Response.make(403, body.encode(), {"Content-Type": "text/plain; charset=utf-8"})

    def _host_owner(self, flow):
        """The connection's owner for a host decision: looked up only when
        per-user AI app settings are cached (docs/specs/identity-ai-access-
        exceptions.md §4.2) and the owner lookup is on."""
        if self.owners is None or getattr(self.engine, "people", None) is None \
                or not self.engine.people.users():
            return None
        return self._owner(flow)

    def _refuses(self, flow, host: str):
        """(refused?, response) for a host, decided for the connection's owner."""
        owner = self._host_owner(flow)
        if not run_as(owner, self.engine.is_blocked_host, host):
            return False, None
        return True, run_as(owner, self._blocked_response, host)

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """Refuse the tunnel to a blocked host, so it is never opened: the
        device CA cannot sign for it, and nothing needs decrypting."""
        host = flow.request.pretty_host
        refused, response = self._refuses(flow, host)
        if refused:
            flow.response = response
            return
        # Observe mode (docs/specs/unknown-ai-sites.md, task 4): count the
        # name of a host that is not an AI host. Its tunnel is never decrypted
        # (tls_clienthello ignores it) and nothing else is read.
        tally = getattr(self.engine, "observe_tally", None)
        if tally is not None and not self.engine.is_ai_host(host):
            tally.see(host)

    # ── TLS ────────────────────────────────────────────────────────────

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        host = (data.client_hello.sni or "").lower()
        if not self.engine.is_ai_host(host) or self._tunnel(host):
            data.ignore_connection = True
            return
        if not self.covers(host):
            data.ignore_connection = True
            last = self._noted_uncovered.get(host)
            if last is None or self.clock() - last > 3600:
                self._noted_uncovered[host] = self.clock()
                self.engine.note(host, "monitor", "not inspected: this laptop's CA does not cover "
                                                  "this host yet (reissue the tenant root and "
                                                  "update the MDM profile)")
            return
        if not self.intercept_ok() and self.engine.policy.get("fail_mode") != "block":
            data.ignore_connection = True
            if self.clock() - self._noted_expired > 3600:
                self._noted_expired = self.clock()
                self.engine.note(host, "monitor", "the device CA has expired and could not be "
                                                  "renewed; AI traffic passes uninspected")

    def tls_established_client(self, data: tls.TlsData) -> None:
        host = (data.conn.sni or "").lower()
        if host:
            with self._lock:
                self._last_ok[host] = self.clock()
                self._drops.pop(host, None)

    def tls_failed_server(self, data: tls.TlsData) -> None:
        """The AI site's certificate did not verify: almost always a firewall,
        VPN or DLP product re-signing traffic with a root the agent does not
        trust (docs/specs/device-agent-upstream-trust-default.md). The user
        sees mitmproxy's 502; this says why, once an hour per host."""
        host = (data.conn.sni or "").lower()
        error = str(getattr(data.conn, "error", "") or "")
        if not host or not self.engine.is_ai_host(host) or not error.startswith(UPSTREAM_UNTRUSTED):
            return
        now = self.clock()
        with self._lock:
            last = self._noted_upstream.get(host)
            if last is not None and now - last < 3600:
                return
            self._noted_upstream[host] = now
        reason = (f"upstream certificate for {host} not trusted (issuer: {_issuer(data)}): the "
                  "network re-signs AI traffic; put its root in the machine trust store or set "
                  "UpstreamCA")
        print(f"votal-device-agent: {reason}", flush=True)
        self.engine.note(host, "monitor", reason)

    # ── the AI site could not be reached ───────────────────────────────

    def _connect_failure_line(self, host: str, now: float) -> Optional[str]:
        """None when this host was logged in the last minute (counted then).
        Otherwise the suffix naming how many were not written since."""
        with self._lock:
            last, suppressed = self._connect_failures.get(host, (None, 0))
            if last is not None and now - last < CONNECT_FAIL_LOG_EVERY_S:
                self._connect_failures[host] = (last, suppressed + 1)
                return None
            self._connect_failures.pop(host, None)
            self._connect_failures[host] = (now, 0)
            while len(self._connect_failures) > CONNECT_FAIL_HOSTS:
                self._connect_failures.pop(next(iter(self._connect_failures)))
        if not suppressed:
            return ""
        return f"; {suppressed} more since {time.strftime('%H:%M:%S', time.localtime(last))}"

    async def server_connect_error(self, data) -> None:
        """The agent could not open its connection to an AI site; the browser
        gets mitmproxy's 502 (at a customer: "[WinError 121] The semaphore
        timeout period has expired" for 30 minutes, and nothing in the log).
        One line per host per minute (docs/specs/device-agent-074-diagnostics.md)."""
        server = data.server
        try:
            host, port = server.address[0], int(server.address[1])
        except (TypeError, IndexError, ValueError):
            return
        name = (server.sni or host or "").lower()
        if not name or not self.engine.is_ai_host(name):
            return
        suffix = self._connect_failure_line(name, self.clock())
        if suffix is None:
            return
        started = getattr(server, "timestamp_start", None)
        took = f"{max(0.0, time.time() - started):.1f} s" if started else "? s"
        ips = await _addresses(host, port, server.peername)
        error = str(server.error or "connection failed")[:300]
        print(f"votal-device-agent: upstream connect failed: {name}:{port} ({ips}) after {took}: "
              f"{error}{suffix}", flush=True)

    def _is_refusal(self, host: str, error: str) -> bool:
        """A certificate alert is a refusal. A dropped handshake is one only when
        drops keep coming and nothing for this host was intercepted meanwhile."""
        if error.startswith(TRUST_REFUSED):
            return True
        now = self.clock()
        with self._lock:
            drops = [t for t in self._drops.get(host, []) if now - t < DROP_WINDOW_S] + [now]
            self._drops[host] = drops
            recent_ok = now - self._last_ok.get(host, 0.0) < DROP_WINDOW_S
        self.engine._count("tls_dropped")
        return len(drops) >= DROPS_FOR_PIN and not recent_ok

    def tls_failed_client(self, data: tls.TlsData) -> None:
        host = (data.conn.sni or "").lower()
        if not host or not self.engine.is_ai_host(host):
            return
        if not self._is_refusal(host, str(getattr(data.conn, "error", "") or "")):
            return
        action = self.engine.pinned_action(host)
        if action == "allow_and_log":
            with self._lock:
                self._passthrough[host] = self.clock() + PINNED_PASSTHROUGH_S
            self.engine.note(host, "monitor", "an app refused the device certificate (pinned); "
                                              "this host is passed through uninspected for an hour")
        else:
            self.engine.note(host, "block", "an app refused the device certificate (pinned); "
                                            "policy blocks this host for pinned apps")

    # ── HTTP ───────────────────────────────────────────────────────────

    async def request(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        refused, response = self._refuses(flow, req.pretty_host)    # plain HTTP
        if refused:
            flow.response = response
            return
        host = req.pretty_host
        owner = None
        if self.owners is not None and (self.engine.reads_urls(host) or (
                req.method.upper() in ("POST", "PUT", "PATCH") and self.engine.is_ai_host(host))):
            owner = await asyncio.to_thread(self._owner, flow)
        if self.engine.reads_urls(host):
            # Google AI Mode: only its GETs are read, never a body of any
            # Google request (docs/specs/device-agent-google-ai-mode.md).
            out = await asyncio.to_thread(
                run_as, owner, screen_url, self.engine, method=req.method, host=host, path=req.path,
                app=(req.headers.get("user-agent") or "")[:100], justify_base=self.justify_base)
            if out.kind == "block":
                flow.response = http.Response.make(out.status, out.body, out.headers)
            if out.kind == "block" or getattr(out.decision, "warned", False):
                self._notify(out.decision, owner)        # a block, or a warn (AG-40)
            return
        if req.method.upper() not in ("POST", "PUT", "PATCH"):
            return
        if not self.engine.is_ai_host(host):
            return
        if _ignores(self.engine, host, req.path):        # Outlook on substrate.office.com
            return
        if getattr(self.engine, "file_screening", False):
            # A file upload (docs/specs/device-agent-file-screening.md): held
            # until Shield answers, then sent or answered with a block.
            up = await asyncio.to_thread(
                run_as, owner, screen_upload, self.engine, method=req.method, host=host, path=req.path,
                headers=dict(req.headers), raw_body=req.raw_content or b"", names=self.names,
                app=(req.headers.get("user-agent") or "")[:100])
            if up is not None:
                if up.kind == "block":
                    flow.response = http.Response.make(up.status, up.body, up.headers)
                if up.kind == "block" or getattr(up.decision, "warned", False):
                    self._notify(up.decision, owner)     # a block, or a warn (AG-40)
                return
        upload_only = getattr(self.engine, "is_upload_only_host", None)
        if upload_only is not None and upload_only(host):
            return                                       # routed for uploads only
        out = await asyncio.to_thread(
            run_as, owner, screen_http, self.engine, method=req.method, host=host, path=req.path,
            headers=dict(req.headers), raw_body=req.raw_content or b"",
            app=(req.headers.get("user-agent") or "")[:100], justify_base=self.justify_base)
        if out.kind == "block":
            flow.response = http.Response.make(out.status, out.body, out.headers)
        if out.kind == "block" or getattr(out.decision, "warned", False) \
                or (out.kind == "rewrite" and getattr(out.decision, "redaction_token", None)):
            self._notify(out.decision, owner)  # a block, a warn (AG-40), or masked values
        if out.kind == "rewrite":
            try:
                req.content = out.new_body          # re-encoded as the request declares
            except Exception:
                self.engine.note(host, "block", "the redacted body could not be re-encoded")
                flow.response = http.Response.make(
                    403, b'{"error":{"message":"Blocked by your company\'s AI data policy."}}',
                    {"Content-Type": "application/json"})

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Streamed AI replies are passed on as they arrive (mitmproxy buffers
        a whole response unless told to stream: before 0.9.2 a ChatGPT or
        Claude reply appeared all at once at the end). With AI reply
        inspection on, a desktop app's reply is also copied aside as it
        passes, byte for byte unchanged, and checked when it ends
        (docs/specs/ai-reply-inspection.md, task 5). Never blocks anything."""
        try:
            self._responseheaders(flow)
        except Exception:
            pass

    def _responseheaders(self, flow: http.HTTPFlow) -> None:
        from votal_device_agent import reply_tee
        req, resp = flow.request, flow.response
        if resp is None or not reply_tee.streaming_on():
            return
        host = req.pretty_host
        if not self.engine.is_ai_host(host):
            return
        kind = reply_tee.endpoint(req.method, host, req.path)
        if not (reply_tee.is_event_stream(resp.headers.get("content-type", "")) or kind):
            return
        s = reply_tee.settings(getattr(self.engine, "policy", None))
        app = (req.headers.get("user-agent") or "")[:100]
        if s is None or kind is None or resp.status_code != 200 or not reply_tee.is_desktop_app(app):
            flow.response.stream = True
            return
        session = reply_tee.claude_conversation(req.path) if kind == "claude" else _conversation_id(req)
        loop = asyncio.get_running_loop()

        def on_end(reply):
            loop.run_in_executor(None, self._check_reply, reply, host, app, session)

        flow.response.stream = reply_tee.Tee(kind, on_end, int(s.get("max_chars") or reply_tee.DEFAULT_MAX_CHARS))

    def _check_reply(self, reply, host: str, app: str, session: str) -> None:
        try:
            d = self.engine.check_reply(reply.text, host, app=app, session_id=session,
                                        truncated=reply.truncated, parse_failed=reply.failed)
        except Exception:
            return
        if d is not None:
            self._notify(d)

    async def response(self, flow: http.HTTPFlow) -> None:
        """Only to learn file names: the answer to ChatGPT's POST
        /backend-api/files names the upload URL the file is PUT to next, and
        the answer to a Gemini upload's start request names its upload_id (a
        header). No other response is read."""
        if not getattr(self.engine, "file_screening", False):
            return
        req, resp = flow.request, flow.response
        if resp is None or resp.status_code != 200:
            return
        if getattr(self.engine, "screens_app", lambda _a: False)("gemini") and is_gemini_upload_start(
                req.method, req.pretty_host, req.path, dict(req.headers)):
            try:
                self.names.remember_gemini(req.content or b"", resp.headers.get("x-goog-upload-url", ""))
            except Exception:
                pass
            return
        if not is_chatgpt_files_create(req.method, req.pretty_host, req.path):
            return
        try:
            if len(resp.raw_content or b"") > MAX_FILES_ANSWER:
                return
            self.names.remember(req.content or b"", resp.content or b"")
        except Exception:
            pass

    # ── WebSocket ──────────────────────────────────────────────────────

    async def websocket_message(self, flow: http.HTTPFlow) -> None:
        ws = flow.websocket
        if ws is None or not ws.messages:
            return
        message = ws.messages[-1]
        if not message.from_client:
            return
        host = flow.request.pretty_host
        if not self.engine.is_ai_host(host) or self.engine.reads_urls(host) \
                or _ignores(self.engine, host, flow.request.path):
            return
        owner = await asyncio.to_thread(self._owner, flow) if self.owners is not None else None
        d = await asyncio.to_thread(run_as, owner, screen_ws_message, self.engine, host=host,
                                    path=flow.request.path, content=message.content)
        if d is not None and d.action == "redact":
            new = rewrite_body(self.engine, message.content, "", "", "application/json",
                               host=host)
            if new is not None:
                message.content = new
                self._notify(d, owner)           # masked values the person may ask to keep
                return
        if d is not None and d.action in ("block", "justify", "redact"):
            # A frame cannot be answered with an error body; the message is
            # dropped and the socket closed with a policy code the app shows.
            message.drop()
            ws.close_code = POLICY_CLOSE_CODE
            # A close reason is at most 123 bytes (RFC 6455).
            ws.close_reason = shorten(d.notice or "Blocked by your company's AI data policy", 123)
            flow.kill()
            self._notify(d, owner)


class LocalProxy:
    """mitmproxy in a background thread, bound to 127.0.0.1."""

    def __init__(self, engine, *, port: int, confdir: str | Path, justify_base: str = "",
                 upstream_ca: Optional[str] = None, intercept_ok=None, covers=None,
                 notifier=None, owners=None):
        self.addon = DeviceProxyAddon(engine, justify_base=justify_base, intercept_ok=intercept_ok,
                                      covers=covers, notifier=notifier, owners=owners)
        self.port, self.confdir, self.upstream_ca = port, str(confdir), upstream_ca
        self.master: Optional[DumpMaster] = None
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.bound_port: Optional[int] = None
        self._ready = threading.Event()
        self._error: Optional[BaseException] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, timeout: float = 15.0) -> int:
        install_happy_eyeballs()
        self._thread = threading.Thread(target=self._run, daemon=True, name="votal-proxy")
        self._thread.start()
        if not self._ready.wait(timeout):
            raise RuntimeError("the local proxy did not start")
        if self._error:
            raise RuntimeError(f"the local proxy failed to start: {self._error!r}")
        if not self.bound_port:
            raise RuntimeError("the local proxy did not bind its port")
        return self.bound_port

    @property
    def alive(self) -> bool:
        """Listening now: started, bound, and its thread has not ended (a
        failed bind or a crash ends it; docs/specs/device-agent-proxy-restart.md)."""
        t = self._thread
        return bool(t is not None and t.is_alive() and self.bound_port and self._error is None)

    def _run(self) -> None:
        async def main():
            opts = options.Options(listen_host="127.0.0.1", listen_port=self.port,
                                   confdir=self.confdir)
            self.master = DumpMaster(opts, with_termlog=False, with_dumper=False)
            self.master.addons.add(self.addon)
            # Lazy: decide on the ClientHello (AI host or not) before any
            # upstream connection is opened.
            self.master.options.update(connection_strategy="lazy")
            if self.upstream_ca:
                self.master.options.update(ssl_verify_upstream_trusted_ca=self.upstream_ca)
            self.loop = asyncio.get_running_loop()
            task = asyncio.create_task(self.master.run())
            for _ in range(200):
                addrs = self.master.addons.get("proxyserver").listen_addrs()
                if addrs:
                    self.bound_port = addrs[0][1]
                    break
                await asyncio.sleep(0.05)
            self._ready.set()
            await task
        try:
            asyncio.run(main())
        except BaseException as e:           # surface a failed start to start()
            self._error = e
            self._ready.set()

    def stop(self, timeout: float = 10.0) -> bool:
        """Shut mitmproxy down and WAIT until its thread has ended, so the port
        is free for the next proxy. Before 0.7.3 this only scheduled the
        shutdown: a restart then raced the old listener for the port, lost,
        and left the laptop with no proxy until the agent restarted. True
        when the old proxy is gone."""
        master, loop = self.master, self.loop
        if master and loop and not loop.is_closed():
            async def close():
                # mitmproxy's shutdown does not close its listening socket;
                # only an update to no servers does ("free ports"). Without
                # this the port stays taken after the thread has ended.
                try:
                    await master.addons.get("proxyserver").servers.update([])
                finally:
                    master.shutdown()
            try:
                asyncio.run_coroutine_threadsafe(close(), loop).result(timeout)
            except Exception:                    # loop closed, or close() failed: shut down anyway
                try:
                    loop.call_soon_threadsafe(master.shutdown)
                except RuntimeError:
                    pass
        t = self._thread
        if t is None or t is threading.current_thread():
            return True
        t.join(timeout)
        return not t.is_alive()
