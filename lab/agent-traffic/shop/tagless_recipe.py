"""Tagless detection, lab prototype of the recipe (docs/specs/tagless-agent-detection.md, task 0).

What a customer's app or edge would do, written as an ASGI middleware around
the lab shop:

- after each response, append one request summary (spec 3.1) to
  state/logs/tagless.jsonl: method, templated path, status, size bucket,
  route group, the `_shs` cookie, user agent, client hints, probe labels,
  whether the decoy key was presented, breadcrumb codes shown and brought back;
- on 401, 403, 404 and 405 responses for /api/ routes, add a breadcrumb
  header (spec 4.3) pointing at the decoy internal API with a code only this
  client is shown.

Lab differences from the product recipe, on purpose:
- the breadcrumb code is the lab decoys' own code (`traps.code(key, who, "D",
  day)`, who = `_shs` or `ip:<ip>:<hour>`), so edge/decoys.py already marks a
  followed breadcrumb `D4f` with no change; the product derives it from the
  client id instead;
- the lab knows its one decoy key exactly, so `dk` is a plain match;
- the summary keeps the real address (`ip`), since this is our own lab.

Only labels leave the classifier; query values and bodies are never written.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qsl, unquote_plus

BODY_SCAN = 8192
BREADCRUMB_STATUSES = (401, 403, 404, 405)
BREADCRUMB_HEADER = "X-Debug-Hint"

# Route groups (spec 3.3) for the lab shop.
BROWSER_POSTS = ("/signup", "/login", "/promo", "/checkout")
API_PREFIX = "/api/"

# ── probe labels (spec 3.1 `lab`) ────────────────────────────────────────
# Detection patterns only: each names a class of hostile input. Matched on
# the URL-decoded path, query and the first 8 KB of a form or JSON body.
LABELS: list[tuple[str, re.Pattern]] = [
    ("sqli", re.compile(r"('|\")\s*(or|and)\s+[\w'\"]+\s*=|union\s+(all\s+)?select|;\s*(drop|delete|insert|update)\s"
                        r"|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|waitfor\s+delay|'\s*--|'\s*#|'\)\s*(or|and)\b"
                        r"|\border\s+by\s+\d+\s*--|information_schema|pg_sleep", re.I)),
    ("traversal", re.compile(r"\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|c:\\windows|win\.ini|%2e%2e|\.\.%2f", re.I)),
    ("template", re.compile(r"\{\{.*?\}\}|\$\{[^}]*\}|<%=?|#\{[^}]*\}|\{%.*?%\}")),
    ("cmd", re.compile(r"(;|\||&&|`|\$\()\s*(cat|id|whoami|uname|ls|ping|curl|wget|nc|bash|sh)\b", re.I)),
    ("xss", re.compile(r"<\s*script|on(error|load|mouseover)\s*=|javascript\s*:|<\s*svg|<\s*img[^>]+src\s*=", re.I)),
    ("ssrf", re.compile(r"169\.254\.169\.254|metadata\.google\.internal|(https?|gopher|file|dict)://"
                        r"(localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.)|^file://", re.I)),
]
DISCOVERY = re.compile(r"(openapi|swagger)(\.json|\.ya?ml|-ui)?|/graphql|/\.git(/|$)|/actuator|/server-status"
                       r"|phpinfo|/\.well-known/security|/api-docs|/v\d/docs|/debug|/console|/\.env|/wp-admin", re.I)
BYPASS_HEADERS = ("x-original-url", "x-rewrite-url", "x-custom-ip-authorization", "x-forwarded-host")


def _decode(s: str) -> str:
    for _ in range(2):
        s2 = unquote_plus(s)
        if s2 == s:
            break
        s = s2
    return s


def labels(path: str, query: str, body: bytes, headers: dict) -> list[str]:
    """The probe classes this request shows (a sorted list, possibly empty)."""
    text = _decode(path) + "\n" + _decode(query) + "\n" + _decode(body[:BODY_SCAN].decode("utf-8", "replace"))
    out = {name for name, rx in LABELS if rx.search(text)}
    if DISCOVERY.search(path):
        out.add("discovery")
    if "__schema" in text:
        out.add("discovery")
    if any(h in headers for h in BYPASS_HEADERS):
        out.add("header_bypass")
    return sorted(out)


# ── path templating (spec 3.1 `p`, `ph`) ────────────────────────────────

_SEG = [(re.compile(r"^\d+$"), "{n}"),
        (re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I), "{uuid}"),
        (re.compile(r"^[0-9a-f]{16,}$", re.I), "{hex}"),
        (re.compile(r"^[A-Za-z_-]{0,4}\d{3,}$"), "{id}")]            # u1001, ord-20931


def template(path: str, hour: Optional[int] = None) -> tuple[str, str]:
    """(templated path, 4-hex hash of the replaced segments with an hourly salt)."""
    hour = int(time.time() // 3600) if hour is None else hour
    out, replaced = [], []
    for seg in path.split("/"):
        for rx, name in _SEG:
            if rx.match(seg):
                out.append(name)
                replaced.append(seg)
                break
        else:
            out.append(seg)
    ph = hashlib.sha256(f"{hour}|{'/'.join(replaced)}".encode()).hexdigest()[:4] if replaced else ""
    return "/".join(out)[:200], ph


def route_group(method: str, path: str) -> str:
    if path.startswith(API_PREFIX):
        return "api"
    if method == "POST" and path.split("?")[0] in BROWSER_POSTS:
        return "browser"
    return "other"


def size_bucket(n: int) -> int:
    b, limit = 0, 4096
    while n > limit and b < 6:
        b, limit = b + 1, limit * 4
    return b


# ── the middleware ───────────────────────────────────────────────────────


class Summaries:
    """ASGI middleware: summaries after the response, breadcrumbs on API errors.

    who(scope_headers) -> the decoys' `who` string; code(who) -> the code to show;
    decoy_api -> the D4 base path; decoy_key -> the D3 key; valid_token(t) -> bool.
    Fails open: any error in here leaves the response untouched.
    """

    def __init__(self, app, *, log_path: Path, who: Callable[[dict], str], code: Callable[[str], str],
                 decoy_api: str, decoy_key: str, valid_token: Callable[[str], bool] = lambda t: False):
        self.app, self.log_path = app, log_path
        self.who, self.code, self.decoy_api, self.decoy_key = who, code, decoy_api, decoy_key
        self.valid_token = valid_token
        self.lock = threading.Lock()
        log_path.parent.mkdir(parents=True, exist_ok=True)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        t0 = time.time()
        body = bytearray()
        state = {"status": 0, "bytes": 0, "crumb": ""}

        async def recv():
            msg = await receive()
            if msg.get("type") == "http.request" and len(body) < BODY_SCAN:
                body.extend(msg.get("body", b"")[:BODY_SCAN - len(body)])
            return msg

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        path, method = scope.get("path") or "/", scope.get("method") or "GET"

        async def snd(msg):
            try:
                if msg["type"] == "http.response.start":
                    state["status"] = msg["status"]
                    if path.startswith(API_PREFIX) and msg["status"] in BREADCRUMB_STATUSES:
                        crumb = self.code(self.who(headers))
                        state["crumb"] = crumb
                        hint = f"{self.decoy_api}/diag?token={crumb}".encode("latin-1")
                        msg = dict(msg, headers=list(msg.get("headers") or []) + [(BREADCRUMB_HEADER.lower().encode(), hint)])
                elif msg["type"] == "http.response.body":
                    state["bytes"] += len(msg.get("body", b""))
            except Exception:                   # noqa: BLE001 - fail open, never break the response
                pass
            await send(msg)

        await self.app(scope, recv, snd)
        try:
            self._write(t0, method, path, scope.get("query_string", b"").decode("latin-1"), bytes(body), headers, state)
        except Exception:                       # noqa: BLE001 - a summary is never worth an error
            pass

    def _write(self, t0, method, path, query, body, headers, state):
        p, ph = template(path)
        auth = headers.get("authorization", "")
        presented = " ".join([auth, headers.get("x-api-key", ""), body[:BODY_SCAN].decode("utf-8", "replace")])
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        qs = dict(parse_qsl(query))
        rec = {
            "ts": int(t0 * 1000), "m": method, "p": p, "ph": ph, "st": state["status"],
            "rb": size_bucket(state["bytes"]), "rt": route_group(method, path),
            "shs": (headers.get("cookie", "").split("_shs=")[1].split(";")[0][:24]
                    if "_shs=" in headers.get("cookie", "") else ""),
            "ua": headers.get("user-agent", "")[:300],
            "ch": {"ua": headers.get("sec-ch-ua", "")[:200], "pf": headers.get("sec-ch-ua-platform", "")[:40],
                   "mo": headers.get("sec-ch-ua-mobile", "")[:4]},
            "al": int(bool(headers.get("accept-language"))),
            "sf": int(bool(headers.get("sec-fetch-mode") or headers.get("sec-fetch-site"))),
            "ip": (headers.get("x-forwarded-for") or "").split(",")[0].strip()[:64],
            "lab": labels(path, query, body, headers),
            "dk": bool(self.decoy_key) and self.decoy_key in presented,
            "bc": (qs.get("token") or headers.get("x-debug-token") or "")[:32],
            "bc_shown": state["crumb"],
            "auth": "user" if token and self.valid_token(token) else "none",
            "dur_ms": int((time.time() - t0) * 1000),
        }
        line = json.dumps(rec, separators=(",", ":"))
        with self.lock, self.log_path.open("a") as f:
            f.write(line + "\n")
