"""Know Your Agent in a Python app: the twin of kya-edge.mjs.

For sites behind plain nginx or any proxy that can't verify Ed25519. Needs
only `cryptography`. Copy this file into your app.

    from kya_edge import FeedCache, decide, KYAMiddleware

    # WSGI (Flask, Django):
    app.wsgi_app = KYAMiddleware(app.wsgi_app, feed_url, feed_token)
    # then request.headers["X-KYA-Agent"], request.headers["X-KYA-Action"]

    # anything else: build the request dict and call decide()
    feed = FeedCache(feed_url, feed_token)
    d = decide({"method": "GET", "path": "/", "query": "", "host": "shop.example",
                "scheme": "https", "headers": {lower-case name: value}}, feed.get())
    # d["status"] == 0: forward with d["headers"]; otherwise answer d["status"]

The feed (GET /v1/agent-detection/indicators?format=json, with your feed
token) is polled at most once a minute with its ETag and kept when Shield
can't be reached. Nothing calls Shield per request. The app must drop any
inbound X-KYA-* header (the middleware does) so only this code sets them.
tests/test_kya_edge_recipes.py checks this file decides like kya-edge.mjs.
"""

from __future__ import annotations

import base64
import json
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Optional
from urllib.parse import quote, urlencode, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TAG = "web-bot-auth"
MAX_SKEW_S = 60
MAX_AGE_NO_EXPIRES_S = 3600
MAX_HEADER = 4096
DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
_TOKEN = re.compile(r"^[a-z0-9_*-][a-z0-9_.*-]*$")


# ── structured fields ────────────────────────────────────────────────


def _split_members(value: str) -> list:
    out, buf, depth, quoted, esc = [], [], 0, False, False
    for ch in value:
        if quoted:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                quoted = False
            continue
        if ch == '"':
            quoted = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def _dict(value: str) -> dict:
    out = {}
    for m in _split_members(value):
        label, eq, rest = m.partition("=")
        if eq and _TOKEN.match(label.strip()):
            out[label.strip()] = rest.strip()
    return out


def _params(tail: str) -> dict:
    return {k: v.strip('"') for k, v in re.findall(r';\s*([a-z][a-z0-9_-]*)=("[^"]*"|-?\d+)', tail)}


def _inner_list(raw: str):
    m = re.match(r'^\((.*?)\)(.*)$', raw.strip(), re.S)
    if not m:
        return None
    items = re.findall(r'"[^"]+"(?:;[a-z]+="[^"]*")*', m.group(1))
    if "".join(items).replace(" ", "") != m.group(1).replace(" ", ""):
        return None
    return items, m.group(2)


def _agents(header: str) -> dict:
    h = header.strip()
    if h.startswith('"') and h.endswith('"') and h.count('"') == 2:
        return {"": h[1:-1]}
    return {k: v[1:-1] for k, v in _dict(h).items() if v.startswith('"') and v.endswith('"')}


def normalize_origin(value: str) -> str:
    v = (value or "").strip().strip('"').strip()
    try:
        u = urlsplit(v)
        port = u.port
    except ValueError:
        return ""
    if u.scheme.lower() != "https" or not u.hostname or u.username or u.password:
        return ""
    if u.path not in ("", "/", DIRECTORY_PATH) or u.query or u.fragment:
        return ""
    host = u.hostname.lower()
    return f"https://{host}" if port in (None, 443) else f"https://{host}:{port}"


def _x_bytes(x) -> Optional[bytes]:
    if not isinstance(x, str) or len(x) > 64:
        return None
    try:
        raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    except (ValueError, TypeError):
        return None
    return raw if len(raw) == 32 else None


# ── verification ─────────────────────────────────────────────────────


def check(req: dict, operators: dict, now: Optional[float] = None) -> Optional[dict]:
    """None (no claim) or {"kind": verified|unverified|forged, "operator", "kid", "reason"}."""
    hdrs = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
    get = (lambda n: str(hdrs.get(n) or ""))
    agent_hdr = get("signature-agent")[:MAX_HEADER]
    sig_input, sig_hdr = get("signature-input")[:MAX_HEADER], get("signature")[:MAX_HEADER]
    inputs = _dict(sig_input) if sig_input else {}
    label = next((l for l, v in inputs.items() if _params((_inner_list(v) or ([], ""))[1]).get("tag") == TAG), None)
    if not agent_hdr and label is None:
        return None                     # other HTTP signatures are not an agent claim
    agents = _agents(agent_hdr) if agent_hdr else {}
    first = next(iter(agents.values()), "")

    def claim(reason, operator=None, kid=""):
        op = (normalize_origin(first) or first[:200]) if operator is None else operator
        kind = "verified" if reason == "ok" else "forged" if reason == "bad_signature" else "unverified"
        return {"kind": kind, "operator": op, "kid": kid, "reason": reason}

    if not sig_input or not sig_hdr:
        return claim("no_signature_input")
    if label is None:
        return claim("unsupported")
    parsed = _inner_list(inputs[label])
    raw_sig = _dict(sig_hdr).get(label, "")
    if parsed is None or not (raw_sig.startswith(":") and raw_sig.endswith(":")):
        return claim("malformed")
    covered, tail = parsed
    p = _params(tail)
    if p.get("alg", "ed25519") != "ed25519":
        return claim("unsupported")
    try:
        signature = base64.b64decode(raw_sig[1:-1], validate=True)
        created = int(p["created"])
        expires = int(p["expires"]) if "expires" in p else created + MAX_AGE_NO_EXPIRES_S
    except (KeyError, ValueError):
        return claim("malformed")

    url = None
    for cid in covered:
        if cid.startswith('"signature-agent"'):
            k = re.search(r';key="([^"]+)"', cid)
            url = agents.get(k.group(1) if k else "")
            if url is None:
                return claim("malformed")
    if url is None:
        url = first
    origin = normalize_origin(url)
    if not origin:
        return claim("malformed" if url else "unknown_operator", url[:200])
    op = (operators or {}).get(origin)
    if not op:
        return claim("unknown_operator", origin)
    kid = p.get("keyid", "")
    jwk = (op.get("keys") or {}).get(kid)
    if jwk is None:
        return claim("unknown_key", origin, kid)
    now = time.time() if now is None else now
    if created > now + MAX_SKEW_S or expires < now - MAX_SKEW_S or expires < created:
        return claim("expired", origin, kid)
    raw_key = _x_bytes(jwk.get("x"))
    if raw_key is None:
        return claim("unknown_key", origin, kid)

    authority = str(req.get("host") or "").strip().lower()
    scheme = str(req.get("scheme") or "https").lower()
    path, query = req.get("path") or "/", req.get("query") or ""
    lines = []
    for cid in covered:
        name = cid.split(";", 1)[0].strip('"')
        if name == "@authority":
            v = authority
        elif name == "@method":
            v = str(req.get("method") or "GET").upper()
        elif name == "@path":
            v = path
        elif name == "@query":
            v = "?" + query
        elif name == "@scheme":
            v = scheme
        elif name == "@target-uri":
            v = f"{scheme}://{authority}{path}" + (f"?{query}" if query else "")
        elif name == "signature-agent":
            v = f'"{url}"'
        elif name.startswith("@") or ";" in cid:
            return claim("malformed", origin, kid)
        else:
            v = get(name).strip()
        lines.append(f"{cid}: {v}")
    lines.append(f'"@signature-params": {inputs[label]}')
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, "\n".join(lines).encode())
        return claim("ok", origin, kid)
    except (InvalidSignature, ValueError):
        return claim("bad_signature", origin, kid)


# ── policy ───────────────────────────────────────────────────────────


def action_group(policy: dict, path: str) -> str:
    for group, pats in ((policy or {}).get("action_paths") or {}).items():
        for pat in pats:
            if (path.startswith(pat[:-1]) if pat.endswith("*") else path == pat):
                return group
    return ""


class Budget:
    """Per operator request budget for `limit`, per process (approximate)."""

    def __init__(self):
        self._w: dict = {}
        self._lock = threading.Lock()

    def take(self, operator: str, per_minute: int, now: float) -> tuple:
        win = int(now // 60)
        with self._lock:
            w = self._w.get(operator)
            if not w or w[0] != win:
                if len(self._w) > 1000:
                    self._w.clear()
                self._w[operator] = [win, 1]
                return True, 0
            w[1] += 1
            return w[1] <= per_minute, max(1, (win + 1) * 60 - int(now))


_BUDGET = Budget()


def decide(req: dict, agents: Optional[dict], now: Optional[float] = None, budget: Optional[Budget] = None) -> dict:
    """{"status": 0, "headers": {...}} to forward, or a status to answer
    (302 + location, 401 + www_authenticate, 403, 429 + retry_after), plus
    "claim" for your logs."""
    agents = agents or {}
    policy = agents.get("policy") or {}
    now = time.time() if now is None else now
    c = check(req, agents.get("operators") or {}, now)

    def stop(status, **extra):
        return {"status": status, "headers": {}, "claim": c, **extra}

    def on_claim(action):
        if action == "block":
            return stop(403)
        if action == "challenge" and policy.get("challenge_url"):
            return stop(302, location=policy["challenge_url"])
        return {"status": 0, "headers": {}, "claim": c}

    if c is None:
        return {"status": 0, "headers": {}, "claim": None}
    if c["kind"] == "forged":
        return on_claim(policy.get("forged") or "detect")
    if c["kind"] == "unverified":
        return on_claim(policy.get("unverified_claim") or "detect")
    rule = (policy.get("operators") or {}).get(c["operator"]) or {}
    action = rule.get("action") or policy.get("default_verified") or "allow"
    group = action_group(policy, req.get("path") or "/")
    if group and group in (rule.get("require_grant_for") or []):
        base = policy.get("consent_url") or "/"
        q = urlencode({"operator": c["operator"], "jkt": c["kid"], "scope": group})
        return stop(401, www_authenticate=f'KYA consent="{base}{"&" if "?" in base else "?"}{q}"')
    if action == "block":
        return stop(403)
    if action == "challenge":
        return stop(302, location=policy.get("challenge_url") or "/")
    if action == "limit":
        ok, retry = (budget or _BUDGET).take(c["operator"], int(rule.get("per_minute") or 60), now)
        if not ok:
            return stop(429, retry_after=retry)
    return {"status": 0, "claim": c, "headers": {
        "X-KYA-Agent": f'verified; operator="{c["operator"]}"; kid="{c["kid"]}"',
        "X-KYA-Action": action}}


# ── the feed ─────────────────────────────────────────────────────────


class FeedCache:
    def __init__(self, url: str, token: str, ttl_s: float = 60.0, timeout_s: float = 3.0, opener=None):
        self.url, self.token, self.ttl_s, self.timeout_s = url, token, ttl_s, timeout_s
        self.opener = opener or urllib.request.urlopen
        self.at, self.etag, self.agents = 0.0, "", {}
        self._lock = threading.Lock()

    def get(self, now: Optional[float] = None) -> dict:
        now = time.time() if now is None else now
        with self._lock:
            if now - self.at < self.ttl_s:
                return self.agents
            self.at = now
        headers = {"X-Shield-Feed-Token": self.token}
        if self.etag:
            headers["If-None-Match"] = self.etag
        try:
            with self.opener(urllib.request.Request(self.url, headers=headers), timeout=self.timeout_s) as resp:
                doc = json.loads(resp.read())
                self.agents = doc.get("agents") or {}
                self.etag = resp.headers.get("ETag") or ""
        except urllib.error.HTTPError as e:
            if e.code != 304:
                pass                    # keep the last feed
        except Exception:               # noqa: BLE001 - keep the last feed
            pass
        return self.agents


# ── WSGI ─────────────────────────────────────────────────────────────


class KYAMiddleware:
    """Drops inbound X-KYA-*, decides, and adds X-KYA-Agent / X-KYA-Action
    to the WSGI environ for verified agents. Fails open."""

    def __init__(self, app, feed_url: str = "", feed_token: str = "", feed: Optional[FeedCache] = None,
                 host_header: str = "HTTP_HOST"):
        self.app, self.host_header = app, host_header
        self.feed = feed or FeedCache(feed_url, feed_token)

    def __call__(self, environ, start_response):
        for k in [k for k in environ if k.startswith("HTTP_X_KYA_")]:
            del environ[k]
        try:
            raw = environ.get("RAW_URI") or environ.get("REQUEST_URI") or (
                quote(environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")) +
                ("?" + environ["QUERY_STRING"] if environ.get("QUERY_STRING") else ""))
            path, _, query = raw.partition("?")
            headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
            d = decide({"method": environ.get("REQUEST_METHOD", "GET"), "path": path or "/", "query": query,
                        "host": environ.get(self.host_header, ""), "scheme": "https", "headers": headers},
                       self.feed.get())
        except Exception:               # noqa: BLE001 - fail open
            return self.app(environ, start_response)
        if d["status"]:
            extra = [(n, str(d[k])) for n, k in (("Location", "location"), ("WWW-Authenticate", "www_authenticate"),
                                                 ("Retry-After", "retry_after")) if d.get(k)]
            reason = {302: "Found", 401: "Unauthorized", 403: "Forbidden", 429: "Too Many Requests"}[d["status"]]
            start_response(f"{d['status']} {reason}", [("Content-Type", "text/plain")] + extra)
            return [reason.encode()]
        for k, v in d["headers"].items():
            environ["HTTP_" + k.upper().replace("-", "_")] = v
        return self.app(environ, start_response)
