"""Shield tagless agent detection: the Python recipe (docs/specs/tagless-agent-detection.md, task 2).

The twin of agd-tagless.mjs; vectors.json keeps the two identical. Python
3.9+, standard library only.

For each request it builds a short summary (method, templated path, status,
size bucket, route group, client hints, probe labels) and sends summaries in
batches to Shield's collector from a background thread, after the response.
It never sends query values, bodies or cookies (only the `_shs` id Shield's
tag already sets); Shield uses the visitor address for the client id and
then drops it.

Breadcrumbs (optional): on 401, 403, 404 and 405 answers from your API
routes it adds `X-Debug-Hint: <decoy API>/diag?c=<code>`. Nothing else about
a response is ever changed. Any error leaves the request and response as
they were; requests never wait for Shield.

WSGI (Flask, Django, any WSGI app):

    from agd_tagless import TaglessWSGI, config_from_env
    app.wsgi_app = TaglessWSGI(app.wsgi_app, config_from_env(os.environ))      # Flask
    application = TaglessWSGI(get_wsgi_application(), config_from_env(os.environ))  # Django

Behind a proxy, pass ip_header="x-forwarded-for" (and xff_hops) so the
visitor address is the client's, not the proxy's. auth_of(environ) may
return "user" or "service" for requests your app authenticated.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import io
import ipaddress
import json
import random
import re
import threading
import time
import urllib.parse
import urllib.request
from typing import Callable, Optional

VERSION = "1"
BODY_SCAN = 8192
BODY_READ_MAX = 65536
BREADCRUMB_STATUSES = (401, 403, 404, 405)
BREADCRUMB_HEADER = "X-Debug-Hint"

# ── probe labels (identical to PATTERNS in agd-tagless.mjs) ─────────────
_S = "[ \\t\\n\\r\\f\\v]"
PATTERNS = [
    ("sqli", f"('|\"){_S}*(or|and){_S}+[A-Za-z0-9_'\"]+{_S}*=|union{_S}+(all{_S}+)?select|;{_S}*(drop|delete|insert|update){_S}"
             f"|\\bsleep{_S}*\\({_S}*[0-9]|\\bbenchmark{_S}*\\(|waitfor{_S}+delay|'{_S}*--|'{_S}*#|'\\){_S}*(or|and)\\b"
             f"|\\border{_S}+by{_S}+[0-9]+{_S}*--|information_schema|pg_sleep", "i"),
    ("traversal", "\\.\\./|\\.\\.\\\\|/etc/(passwd|shadow|hosts)|c:\\\\windows|win\\.ini|%2e%2e|\\.\\.%2f", "i"),
    ("template", "\\{\\{[^\\n]*?\\}\\}|\\$\\{[^}]*\\}|<%=?|#\\{[^}]*\\}|\\{%[^\\n]*?%\\}", ""),
    ("cmd", f"(;|\\||&&|`|\\$\\(){_S}*(cat|id|whoami|uname|ls|ping|curl|wget|nc|bash|sh)\\b", "i"),
    ("xss", f"<{_S}*script|on(error|load|mouseover){_S}*=|javascript{_S}*:|<{_S}*svg|<{_S}*img[^>]+src{_S}*=", "i"),
    ("ssrf", "169\\.254\\.169\\.254|metadata\\.google\\.internal|(https?|gopher|file|dict)://"
             "(localhost|127\\.|0\\.0\\.0\\.0|\\[::1\\]|10\\.|192\\.168\\.)|^file://", "i"),
]
DISCOVERY = ("(openapi|swagger)(\\.json|\\.ya?ml|-ui)?|/graphql|/\\.git\\b|/actuator|/server-status"
             "|phpinfo|/\\.well-known/security|/api-docs|/v[0-9]/docs|/debug|/console|/\\.env|/wp-admin", "i")
BYPASS_HEADERS = ("x-original-url", "x-rewrite-url", "x-custom-ip-authorization", "x-forwarded-host")


def _compile(src: str, flags: str) -> "re.Pattern":
    return re.compile(src, re.ASCII | (re.IGNORECASE if "i" in flags else 0))


_RX = [(name, _compile(src, flags)) for name, src, flags in PATTERNS]
_RX_DISCOVERY = _compile(*DISCOVERY)
_PCT = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def decode_once(s: str) -> str:
    """`+` to space, then %XX runs to UTF-8 (bad bytes become U+FFFD)."""
    return _PCT.sub(lambda m: bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", "replace"),
                    s.replace("+", " "))


def decode(s: str) -> str:
    for _ in range(2):
        d = decode_once(s)
        if d == s:
            break
        s = d
    return s


def labels(path: str, query: str, body: str, headers: dict) -> list:
    dpath = decode(path or "")
    text = dpath + "\n" + decode(query or "") + "\n" + decode(body or "")
    out = {name for name, rx in _RX if rx.search(text)}
    if _RX_DISCOVERY.search(dpath) or "__schema" in text:
        out.add("discovery")
    if any(_h(headers, h) for h in BYPASS_HEADERS):
        out.add("header_bypass")
    return sorted(out)


# ── crypto helpers ──────────────────────────────────────────────────────

def _mac(key, msg: str) -> bytes:
    k = key.encode() if isinstance(key, str) else key
    return _hmac.new(k, msg.encode(), hashlib.sha256).digest()


def _b32(b: bytes) -> str:
    return base64.b32encode(b).decode().lower().rstrip("=")


# ── path templating ─────────────────────────────────────────────────────

_SEG = [(re.compile(r"[0-9]+"), "{n}"),                    # fullmatch: Python's $ would allow a trailing \n
        (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I | re.A), "{uuid}"),
        (re.compile(r"[0-9a-f]{16,}", re.I | re.A), "{hex}"),
        (re.compile(r"[A-Za-z_-]{0,4}[0-9]{3,}"), "{id}")]


def template(path: str, hour: int, secret: str) -> tuple:
    out, replaced = [], []
    for seg in (path or "/").split("/"):
        for rx, name in _SEG:
            if rx.fullmatch(seg):
                out.append(name)
                replaced.append(seg)
                break
        else:
            out.append(seg)
    ph = _mac(secret, f"{hour}|{'/'.join(replaced)}").hex()[:4] if replaced else ""
    return "/".join(out)[:200], ph


def route_group(path: str, routes: Optional[dict]) -> str:
    def hit(lst):
        return any(path.startswith(p[:-1]) if p.endswith("*") else path == p for p in (lst or []))
    if hit((routes or {}).get("browser")):
        return "browser"
    if hit((routes or {}).get("api")):
        return "api"
    return "other"


def size_bucket(n: int) -> int:
    b, limit = 0, 4096
    while n > limit and b < 6:
        b, limit = b + 1, limit * 4
    return b


# ── the visitor ─────────────────────────────────────────────────────────

def crumb_net(ip: str) -> str:
    try:
        addr = ipaddress.ip_address((ip or "").strip().split("%")[0])
    except ValueError:
        return ""
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        return ".".join(str(addr).split(".")[:3])
    return ":".join(addr.exploded.split(":")[:3])


def crumb_client(ip: str, ua: str, chua: str) -> str:
    return hashlib.sha256(f"{crumb_net(ip)}|{ua or ''}|{chua or ''}".encode()).hexdigest()[:16]


def breadcrumb_code(secret: str, ip: str, ua: str, chua: str, hour: int) -> str:
    k = _mac(secret, "breadcrumb")
    r = _b32(_mac(k, f"{crumb_client(ip, ua, chua)}|{hour}"))[:6]
    return r + _b32(_mac(k, f"chk|{r}"))[:4]


_CODE10 = re.compile(r"^[a-z2-7]{10}$")


def breadcrumb_valid(secret: str, code: str) -> bool:
    if not isinstance(code, str) or not _CODE10.match(code):
        return False
    return _hmac.compare_digest(code[6:], _b32(_mac(_mac(secret, "breadcrumb"), f"chk|{code[:6]}"))[:4])


def decoy_key(cfg: dict, headers: dict, query: str, body: str) -> str:
    prefix, tail = cfg.get("decoyKeyPrefix"), cfg.get("decoyKeyTail")
    if not prefix or not tail:
        return ""
    rx = re.compile(re.escape(prefix) + "[0-9a-f]{8}" + re.escape(tail))
    for v in (_h(headers, "authorization"), _h(headers, "x-api-key"), decode(query or ""), body or ""):
        m = rx.search(v)
        if m:
            return m.group(0)[:128]
    return ""


def returned_code(cfg: dict, headers: dict, query: str) -> str:
    found = [_h(headers, "x-debug-token").strip()]
    found += [decode(part[2:]) for part in (query or "").split("&") if part.startswith("c=")]
    for c in found:
        if c and breadcrumb_valid(cfg["forwardSecret"], c):
            return c
    return ""


# ── requests and summaries ──────────────────────────────────────────────

def _h(headers: dict, name: str) -> str:
    v = headers.get(name)
    if v is None:
        for k, val in headers.items():
            if k.lower() == name:
                return str(val)
        return ""
    return str(v)


def hour_of(now_ms: int) -> int:
    return now_ms // 3_600_000


def hint(cfg: dict, req: dict, status: int, now_ms: Optional[int] = None) -> Optional[str]:
    b = cfg.get("breadcrumbs") or {}
    if not b.get("enabled") or b.get("header") is False or not cfg.get("decoyApi") \
            or status not in BREADCRUMB_STATUSES:
        return None
    if route_group(req["path"], cfg.get("routes")) != "api":
        return None
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    h = req.get("headers") or {}
    code = breadcrumb_code(cfg["forwardSecret"], req.get("ip", ""), _h(h, "user-agent"), _h(h, "sec-ch-ua"),
                           hour_of(now_ms))
    return f"{cfg['decoyApi'].rstrip('/')}/diag?c={code}"


_SHS = re.compile(r"(?:^|;\s*)_shs=([0-9a-f]{24})(?:;|$)")


def summarize(cfg: dict, req: dict, res: dict, now_ms: Optional[int] = None,
              rnd: Callable[[], float] = random.random) -> Optional[dict]:
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    h = req.get("headers") or {}
    path, query = req.get("path") or "/", req.get("query") or ""
    rt = route_group(path, cfg.get("routes"))
    body = (req.get("body") or "")[:BODY_SCAN]
    lab = labels(path, query, body, h)
    dk = decoy_key(cfg, h, query, body)
    bc = returned_code(cfg, h, query)
    keep = rt != "other" or res["status"] >= 400 or lab or dk or bc
    pct = cfg.get("otherPct", 10)
    if not keep and not rnd() * 100 < pct:
        return None
    p, ph = template(path, hour_of(now_ms), cfg["forwardSecret"])
    shs = _SHS.search(_h(h, "cookie"))
    return {
        "ts": now_ms, "m": str(req.get("method") or "GET").upper(), "p": p, "ph": ph, "st": res["status"],
        "rb": size_bucket(res.get("size") or 0), "rt": rt, "shs": shs.group(1) if shs else "",
        "ua": _h(h, "user-agent")[:300],
        "ch": {"ua": _h(h, "sec-ch-ua")[:200], "pf": _h(h, "sec-ch-ua-platform")[:40], "mo": _h(h, "sec-ch-ua-mobile")[:4]},
        "al": 1 if _h(h, "accept-language") else 0,
        "sf": 1 if any(k.lower().startswith("sec-fetch-") for k in h) else 0,
        "ip": req.get("ip") or "", "ja4": (req.get("ja4") or "")[:40], "lab": lab, "dk": dk, "bc": bc,
        "bs": 1 if res.get("hinted") else 0,
        "auth": req.get("auth") if req.get("auth") in ("user", "service") else "none",
    }


# ── limits and sending ──────────────────────────────────────────────────

class Limiter:
    def __init__(self, per_min: int = 600):
        self.per_min, self.minute, self.counts = per_min, -1, {}
        self.lock = threading.Lock()

    def allow(self, key: str, now_ms: Optional[int] = None) -> bool:
        m = (int(time.time() * 1000) if now_ms is None else now_ms) // 60_000
        with self.lock:
            if m != self.minute or len(self.counts) > 50_000:
                self.minute, self.counts = m, {}
            n = self.counts.get(key, 0)
            if n >= self.per_min:
                return False
            self.counts[key] = n + 1
            return True


def _post(url: str, headers: dict, body: bytes) -> None:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5):
        pass


class Sender:
    """Buffers summaries and posts them in batches from a daemon thread. At
    most max_buffer are kept (oldest dropped); a failed send is dropped."""

    def __init__(self, cfg: dict, send: Callable[[str, dict, bytes], None] = _post, max_buffer: int = 5000,
                 batch_size: int = 500, interval_s: float = 5.0, start_thread: bool = True):
        self.url = str(cfg.get("collectorUrl") or "").rstrip("/") + "/r"
        self.headers = {"content-type": "application/json", "x-shield-site": cfg["siteKey"],
                        "x-shield-edge": cfg["forwardSecret"]}
        self.send, self.max_buffer, self.batch_size, self.interval_s = send, max_buffer, batch_size, interval_s
        self.buf: list = []
        self.dropped = 0
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.start_thread = start_thread

    def push(self, rec: dict) -> None:
        with self.lock:
            if len(self.buf) >= self.max_buffer:
                self.buf.pop(0)
                self.dropped += 1
            self.buf.append(rec)
            full = len(self.buf) >= self.batch_size
        if self.start_thread and self.thread is None:
            self.thread = threading.Thread(target=self._run, name="agd-tagless", daemon=True)
            self.thread.start()
        if full:
            self.wake.set()

    def flush(self) -> None:
        while True:
            with self.lock:
                batch, self.buf = self.buf[:self.batch_size], self.buf[self.batch_size:]
            if not batch:
                return
            try:
                self.send(self.url, self.headers, json.dumps(batch, separators=(",", ":")).encode())
            except Exception:       # noqa: BLE001 - Shield away: drop, never raise into the app
                self.dropped += len(batch)

    def _run(self) -> None:
        while True:
            self.wake.wait(self.interval_s)
            self.wake.clear()
            self.flush()


def config_from_env(env) -> dict:
    """The same variables as every wrapper: SHIELD_AGD_COLLECTOR_URL (or SHIELD_AGD_COLLECTOR),
    SHIELD_AGD_SITE_KEY, SHIELD_AGD_FORWARD_SECRET, SHIELD_AGD_TAGLESS_CONFIG."""
    extra = json.loads(env.get("SHIELD_AGD_TAGLESS_CONFIG") or "{}")
    cfg = {**extra, "collectorUrl": env.get("SHIELD_AGD_COLLECTOR_URL") or env.get("SHIELD_AGD_COLLECTOR"), "siteKey": env.get("SHIELD_AGD_SITE_KEY"),
           "forwardSecret": env.get("SHIELD_AGD_FORWARD_SECRET")}
    if not cfg["collectorUrl"] or not cfg["siteKey"] or not cfg["forwardSecret"]:
        raise ValueError("agd-tagless: missing settings")
    return cfg


# ── WSGI ────────────────────────────────────────────────────────────────

def _raw_path(environ: dict) -> str:
    """The path as the client sent it (PATH_INFO is already %-decoded, which
    would make templating and labels differ from the JS recipe)."""
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI") or ""
    if raw.startswith("/"):
        return raw.split("?", 1)[0]
    path = (environ.get("SCRIPT_NAME") or "") + (environ.get("PATH_INFO") or "/")
    return urllib.parse.quote(path.encode("latin-1", "replace"), safe="/:@!$&'()*+,;=-._~") or "/"


def _client_ip(environ: dict, ip_header: str, xff_hops: int) -> str:
    if ip_header:
        raw = environ.get("HTTP_" + ip_header.upper().replace("-", "_"), "")
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if len(parts) >= xff_hops:
            return parts[-xff_hops]
    return environ.get("REMOTE_ADDR", "")


class TaglessWSGI:
    def __init__(self, app, cfg: dict, sender: Optional[Sender] = None, ip_header: str = "", xff_hops: int = 1,
                 auth_of: Optional[Callable[[dict], str]] = None, limiter: Optional[Limiter] = None,
                 clock: Callable[[], float] = time.time):
        self.app, self.cfg = app, cfg
        self.sender = sender or Sender(cfg)
        self.ip_header, self.xff_hops, self.auth_of = ip_header, xff_hops, auth_of
        self.limiter = limiter or Limiter()
        self.clock = clock

    def _request(self, environ: dict) -> dict:
        headers = {k[5:].lower().replace("_", "-"): v for k, v in environ.items() if k.startswith("HTTP_")}
        if environ.get("CONTENT_TYPE"):
            headers["content-type"] = environ["CONTENT_TYPE"]
        body = ""
        method = environ.get("REQUEST_METHOD", "GET").upper()
        try:
            n = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            n = 0
        if method not in ("GET", "HEAD") and 0 < n <= BODY_READ_MAX:
            raw = environ["wsgi.input"].read(n)
            environ["wsgi.input"] = io.BytesIO(raw)           # the app still reads the whole body
            body = raw[:BODY_SCAN].decode("utf-8", "replace")
        return {"method": method, "path": _raw_path(environ), "query": environ.get("QUERY_STRING", ""),
                "headers": headers, "ip": _client_ip(environ, self.ip_header, self.xff_hops), "body": body}

    def __call__(self, environ, start_response):
        try:
            req = self._request(environ)
        except Exception:           # noqa: BLE001 - fail open
            return self.app(environ, start_response)
        state = {"status": 200, "hinted": False, "size": 0}

        def sr(status, headers, exc_info=None):
            try:
                code = int(str(status).split(" ", 1)[0])
                state["status"] = code
                value = hint(self.cfg, req, code, int(self.clock() * 1000))
                if value:
                    headers = list(headers) + [(BREADCRUMB_HEADER, value)]
                    state["hinted"] = True
            except Exception:       # noqa: BLE001 - fail open
                pass
            return start_response(status, headers, exc_info) if exc_info else start_response(status, headers)

        result = self.app(environ, sr)
        return _Closing(result, state, lambda: self._done(environ, req, state))

    def _done(self, environ: dict, req: dict, state: dict) -> None:
        try:
            if self.auth_of:
                req["auth"] = self.auth_of(environ)
            if not self.limiter.allow(f"{req['ip']}|{_h(req['headers'], 'user-agent')}"):
                return
            rec = summarize(self.cfg, req, state, int(self.clock() * 1000))
            if rec is not None:
                self.sender.push(rec)
        except Exception:           # noqa: BLE001 - fail open
            pass


class _Closing:
    """Counts the bytes sent and writes the summary when the server closes the response."""

    def __init__(self, result, state: dict, done: Callable[[], None]):
        self.result, self.state, self.done = result, state, done

    def __iter__(self):
        for chunk in self.result:
            self.state["size"] += len(chunk)
            yield chunk

    def close(self):
        try:
            if hasattr(self.result, "close"):
                self.result.close()
        finally:
            self.done()
