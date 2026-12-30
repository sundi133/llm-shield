"""The tier 2 collector: public, its own process (spec sections 7 and 9).

    python -m core.agent_detection.collector        (PORT, default 8090)

    GET  /shs.js           the tag (also /shs-{version}.js, immutable)
                           and older released names in tag.LEGACY, frozen
    POST /b                one beacon; always 204, no body
    GET  /t?k=&s=          this session's trap layout (JSON, no-store)
    GET  /v/{code}?k=      a canary link (trap T2); always 204, no body
    GET|POST /decoy/{path} a decoy (rev 9), forwarded by the customer's edge
                           with X-Shield-Site; 404 for anything not a decoy
    POST /r                request summaries from the customer's app or edge (tagless
                           spec 4.1; X-Shield-Site + X-Shield-Edge); always 204
    GET  /health           liveness

Every route also answers under `/_shs/`, the first-party path customers map
on their CDN. It is neither plane's web app: it never touches the guard path
and never loads the portal. No verdict ever goes back to the browser, and the
collector sets no cookies.

A beacon is dropped silently (still 204) when it is over 16 KB, malformed,
for an unknown site key, from an Origin the key doesn't allow, over a rate
limit, or when SHIELD_AGENT_DETECTION_COLLECTOR=off. A valid one gets the
request block (spec section 8) and goes to the tenant's beacon stream. The
tenant comes from the site key record, never from the browser.

Client IP: with SHIELD_TRUST_PROXY_HEADERS on, the entry of X-Forwarded-For
that the nearest trusted proxy appended, counted `xff_hops` from the end
(1 when browsers reach the collector directly, 2 when the customer's CDN
forwards `/_shs/`), as set on the site key. Otherwise the TCP peer. The IP is
used for rate limits and the salted network hash, and is not stored, with one
opt-in exception: when a tenant turns its `ip` indicator mode on, the address
of a visit that produced proof (a planted decoy code or key, or the hidden
trap code) is kept for at most ip_lifetime_s (default 15 min) so the edge can
block it (docs/specs/agent-detection-proof-enforcement.md). It never goes into
the stream, the logs or the session summary.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from typing import Optional
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from core import agent_detection as _agd
from core.agent_detection import beacons, decoys, sitekeys, stream, summaries, tag, tagless, tagless_proof, traps

log = logging.getLogger("shield.agent_detection.collector")

RATE_PER_IP_MIN = 240
RATE_LAYOUT_PER_IP_MIN = 120
RATE_PER_KEY_MIN = 6000          # per replica
SITEKEY_CACHE_S = 30.0
MISS_PER_CLIENT_MIN = 30         # lookups of never-seen site keys, per client, per replica
MISS_TOTAL_MIN = 600             # and in total, per replica: Redis never sees a made-up-key flood
SUMMARY_BATCHES_PER_KEY_MIN = 60  # request summary batches (tagless /r), per site key, per replica
RECORD_PER_KEY_MIN = 1200        # new sessions whose trap codes are stored, per site key, per replica
_TRUTHY = ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        v = int((os.environ.get(name, "") or "").strip() or default)
    except ValueError:
        return default
    return v if v > 0 else default


class _Window:
    """Fixed one-minute counters. Bounded: cleared whenever the minute turns."""

    def __init__(self, limit: int):
        self.limit = limit
        self.minute = -1
        self.counts: dict[str, int] = {}
        self.lock = threading.Lock()

    def allow(self, k: str, now: Optional[float] = None) -> bool:
        minute = int((time.time() if now is None else now) // 60)
        with self.lock:
            if minute != self.minute:
                self.minute, self.counts = minute, {}
            n = self.counts.get(k, 0)
            if n >= self.limit:
                return False
            self.counts[k] = n + 1
            return True


class _KeyCache:
    """Site key records, 30 s. Known keys and unknown ones are kept apart, in
    bounded LRUs, so a flood of made-up keys never evicts a real one.

    A key never seen before costs one Redis lookup. A flood of well-formed,
    made-up keys used to cost one lookup per request with no limit (and, past
    10,000 entries, wiped the cache of real keys too). Lookups for keys this
    replica has never seen now draw on a budget per client and per replica;
    over it, the key reads as unknown without asking Redis. A key already
    known is refreshed whatever the budget, so real keys never starve."""

    def __init__(self, ttl: float, known_cap: int = 10_000, unknown_cap: int = 50_000,
                 miss_per_client: int = 0, miss_total: int = 0):
        self.ttl = ttl
        self.known: "OrderedDict[str, tuple[float, dict]]" = OrderedDict()
        self.unknown: "OrderedDict[str, float]" = OrderedDict()
        self.known_cap, self.unknown_cap = known_cap, unknown_cap
        self.miss_client = _Window(miss_per_client or MISS_PER_CLIENT_MIN)
        self.miss_total = _Window(miss_total or MISS_TOTAL_MIN)
        self.lock = threading.Lock()

    def get(self, site_key: str, client: str = "") -> Optional[dict]:
        now = time.monotonic()
        with self.lock:
            hit = self.known.get(site_key)
            if hit and now - hit[0] < self.ttl:
                self.known.move_to_end(site_key)
                return hit[1]
            seen = self.unknown.get(site_key)
            if hit is None and seen is not None and now - seen < self.ttl:
                return None
        if hit is None and not (self.miss_client.allow(client or "-") and self.miss_total.allow("all")):
            return None                  # over the unknown-key budget: no Redis call
        try:
            rec = sitekeys.get(site_key)
        except Exception as exc:        # noqa: BLE001 - a known key stays usable while Redis is away
            log.warning("site key lookup failed: %s", type(exc).__name__)
            return hit[1] if hit else None
        with self.lock:
            if rec:
                self.unknown.pop(site_key, None)
                self.known[site_key] = (now, rec)
                self.known.move_to_end(site_key)
                while len(self.known) > self.known_cap:
                    self.known.popitem(last=False)
            else:
                self.known.pop(site_key, None)
                self.unknown[site_key] = now
                self.unknown.move_to_end(site_key)
                while len(self.unknown) > self.unknown_cap:
                    self.unknown.popitem(last=False)
        return rec


def visitor_ip(request: Request, site: dict, site_key: str = "", path: Optional[str] = None) -> str:
    """The visitor's address for a site key: an app-signed visitor (decoys,
    task 8), else a CDN-reported one with the key's edge secret (task 9),
    else X-Forwarded-For counted from the end as before."""
    return visitor_ip_src(request, site, site_key, path)[0]


def visitor_ip_src(request: Request, site: dict, site_key: str = "",
                   path: Optional[str] = None) -> tuple[str, str]:
    """(address, where it came from: signed, edge, xff or peer). The source
    is logged with every published ip, so a wrong xff_hops shows."""
    ip = decoys.signed_visitor(request.headers, site, site_key, path) if path is not None else None
    if ip:
        return ip, "signed"
    ip = decoys.edge_visitor(request.headers, site)
    if ip:
        return ip, "edge"
    return client_ip_src(request, int(site.get("xff_hops") or 1))


def client_ip(request: Request, xff_hops: int = 1) -> str:
    return client_ip_src(request, xff_hops)[0]


def client_ip_src(request: Request, xff_hops: int = 1) -> tuple[str, str]:
    peer = request.client.host if request.client else ""
    if (os.environ.get("SHIELD_TRUST_PROXY_HEADERS", "") or "").strip().lower() not in _TRUTHY:
        return peer, "peer"
    parts = [p.strip() for p in (request.headers.get("x-forwarded-for") or "").split(",") if p.strip()]
    if len(parts) >= xff_hops:
        return parts[-xff_hops], "xff"
    return (parts[0], "xff") if parts else (peer, "peer")


def sig_authorities(request: Request, site: dict, ip_src: str) -> list[str]:
    """Hosts a Web Bot Auth signature on this request may have been made for.

    - The Host the request was sent to: a direct report to the collector.
    - The site's host as the edge reports it (X-Shield-Host, which the
      forwarding recipes set, else X-Forwarded-Host), only when the request
      came through the key's edge or app (edge secret or app-signed visitor)
      AND it names one of the key's own origins. Otherwise anyone could
      replay a signature an operator made for their own site by naming that
      site here. X-Shield-Host comes first because hosting proxies in front
      of the collector may rewrite X-Forwarded-Host.
    """
    out = [(request.headers.get("host") or request.url.netloc or "").strip().lower()]
    if ip_src in ("edge", "signed"):
        own = {urlsplit(o).netloc.lower() for o in site.get("origins") or []}
        for name in ("x-shield-host", "x-forwarded-host"):
            fwd = (request.headers.get(name) or "").split(",")[0].strip().lower()
            if fwd and fwd in own:
                out.append(fwd)
    return [a for a in dict.fromkeys(out) if a]


def stamp_signature(request: Request, site: dict, ip_src: str, req: dict) -> None:
    """Know Your Agent task 1: add the verification result to the claim
    request_block recorded. Never affects the response; any error leaves
    the claim unverified, as before."""
    if "sig" not in req:
        return
    from core import kya
    if not kya.enabled():
        return
    from core.kya import registry, verify
    try:
        snap = registry.tenant_snapshot(site["tenant"])
        proto = (request.headers.get("x-forwarded-proto") or "https").split(",")[0].strip().lower()
        st = verify.check(request.headers, authorities=sig_authorities(request, site, ip_src),
                          method=request.method, path=request.url.path, query=request.url.query,
                          scheme=proto if proto in ("http", "https") else "https",
                          keys=snap["keys"], names=snap["names"],
                          # never verifies: tells a routing gap from a forgery (task 2)
                          unconfirmed=[urlsplit(o).netloc for o in site.get("origins") or []])
    except Exception as exc:            # noqa: BLE001 - fail open: the claim stays unverified
        log.warning("signature not checked: %s", type(exc).__name__)
        return
    if st:
        req["sig"].update(verified=st["verified"], reason=st["reason"], operator=st["agent"][:200])
        if st.get("name"):
            req["sig"]["name"] = st["name"][:80]


def _record_proof_ip(tenant: str, shs: str, ip: str, why: str, src: str, net: str = "") -> None:
    """Task 2 of the proof enforcement spec. Never affects the response."""
    from core.agent_detection import indicators
    try:
        indicators.record_proof_ip(tenant, shs, ip, why, src, net=net)
    except Exception as exc:            # noqa: BLE001 - fail open: no indicator, same answer
        log.warning("proof ip not recorded: %s", type(exc).__name__)


async def _read_capped(request: Request, cap: int) -> Optional[bytes]:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > cap:
        return None
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > cap:
            return None
    return bytes(buf)


def _no_content() -> Response:
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


def request_origin(request: Request) -> str:
    """Origin, or the origin of the Referer: a same-origin GET (the tag's
    `/t` through the customer's /_shs/ route) carries no Origin header."""
    o = (request.headers.get("origin") or "").strip().lower()
    if o and o != "null":
        return o
    ref = request.headers.get("referer") or ""
    m = re.match(r"^(https?://[^/?#]+)", ref.strip(), re.I)
    return m.group(1).lower() if m else ""


class _Issued:
    """Sessions whose codes were recorded recently, so a page view doesn't
    rewrite them. Bounded; cleared when full."""

    def __init__(self, cap: int = 50_000):
        self.cap, self.seen, self.lock = cap, set(), threading.Lock()

    def first(self, k: str) -> bool:
        with self.lock:
            if k in self.seen:
                return False
            if len(self.seen) >= self.cap:
                self.seen.clear()
            self.seen.add(k)
            return True

    def seen_or(self, k: str, allowed) -> bool:
        """first(k), but only when allowed() says the write may happen; a
        refused one isn't marked, so a later page view can still store it."""
        with self.lock:
            if k in self.seen:
                return False
        if not allowed():
            return False
        return self.first(k)


def create_app() -> FastAPI:
    if _agd.collector_enabled():
        for name, value in (("SHIELD_AGENT_DETECTION_HASH_SALT", _agd.hash_salt()),
                            ("SHIELD_AGENT_DETECTION_TRAP_SECRET", traps.secret())):
            if not value:
                raise RuntimeError(f"{name} is required when the collector is on "
                                   "(or set SHIELD_AGENT_DETECTION_COLLECTOR=off)")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    per_ip, per_key, cache = _Window(RATE_PER_IP_MIN), _Window(RATE_PER_KEY_MIN), _KeyCache(SITEKEY_CACHE_S)
    per_ip_layout, issued = _Window(RATE_LAYOUT_PER_IP_MIN), _Issued()
    per_key_record = _Window(_env_int("SHIELD_AGD_RECORD_PER_KEY_MIN", RECORD_PER_KEY_MIN))
    over_budget_logged: dict[str, int] = {}

    def may_record(tenant: str, site_key: str, what: str) -> bool:
        """Storing a session's codes is a Redis write that lives 24 h. A flood
        of made-up session ids used to write without limit; now each site key
        stores at most RECORD_PER_KEY_MIN new sessions a minute. Over it the
        layout still works (the session's own codes are recomputed, never
        looked up); only links to other sessions are missed for the excess."""
        if per_key_record.allow(site_key):
            return True
        minute = int(time.time() // 60)
        if over_budget_logged.get(site_key) != minute:
            over_budget_logged[site_key] = minute
            log.warning("trap code storage over budget for a site key (%s); excess sessions not stored", what)
        return False
    app.state.limits = (per_ip, per_key)
    app.state.sitekey_cache = cache

    async def beacon(request: Request):
        if not _agd.collector_enabled():
            return _no_content()
        body = await _read_capped(request, beacons.MAX_BYTES)
        b = beacons.parse(body) if body is not None else None
        if b is None:
            return _no_content()
        if not sitekeys.looks_like_key(b["site_key"]):
            return _no_content()
        site = cache.get(b["site_key"], client_ip(request))
        if not site or site.get("platform") != "web":
            return _no_content()
        origin = (request.headers.get("origin") or "").strip().lower()
        if origin not in site.get("origins", []):
            return _no_content()
        if site.get("consent") == "required" and b.get("consent") != "given":
            return _no_content()          # a stale snippet without data-consent: keep nothing
        ip, ip_src = visitor_ip_src(request, site)
        if not per_key.allow(b["site_key"]) or not per_ip.allow(ip):
            return _no_content()
        entry = {**b, "req": beacons.request_block(request.headers, ip, _agd.hash_salt())}
        stamp_signature(request, site, ip_src, entry["req"])
        if site.get("trap_placement") in ("rotate", "assistive"):    # what we handed out, never the tag's claim
            entry["trap_placement"] = traps.placement_of(site["tenant"], b["shs"], site["trap_placement"])
        try:
            if b.get("traps", {}).get("hit"):
                tenant = site["tenant"]
                entry["traps"] = {"shown": b["traps"].get("shown", []),
                                  "hit": traps.check_hits(tenant, b["shs"], b["traps"]["hit"],
                                                          lambda c: traps.owner_of(tenant, c))}
            stream.append(site["tenant"], entry)
        except Exception as exc:          # noqa: BLE001 - fire and forget; the page is never affected
            log.warning("beacon not queued: %s", type(exc).__name__)
        # Proof: the hidden trap's code, own or another visit's. Never the
        # assistive placement (screen readers hear it), never the tag's claim.
        hits = (entry.get("traps") or {}).get("hit") or []
        if any(h.get("trap") == "T1" and (h.get("code_match") or h.get("code_from")) for h in hits):
            tenant = site["tenant"]
            if traps.placement_of(tenant, b["shs"], site.get("trap_placement")) == "hidden":
                st = decoy_settings(tenant) or {}
                if not decoys.is_scanner(st, ip, request.headers.get("user-agent") or ""):
                    _record_proof_ip(tenant, b["shs"], ip, "trap_code", ip_src, entry["req"].get("net_hash", ""))
        return _no_content()

    _EMPTY = {"v": 1, "t1": None, "t2": None, "t4": None}

    def layout(request: Request, k: str = "", s: str = ""):
        origin = request_origin(request)
        out, headers = _EMPTY, {"Cache-Control": "no-store", "Vary": "Origin, Referer"}
        site = cache.get(k, client_ip(request)) if _agd.collector_enabled() and sitekeys.looks_like_key(k) else None
        if site and origin in site.get("origins", []):
            headers["Access-Control-Allow-Origin"] = origin
            ip = visitor_ip(request, site)
            if re.fullmatch(r"[0-9a-f]{24}", s or "") and per_ip_layout.allow(ip):
                tenant = site["tenant"]
                if site.get("traps", True):
                    out = traps.layout(tenant, s, placement=traps.placement_of(tenant, s, site.get("trap_placement")))
                    if issued.seen_or(f"{tenant}|{s}|{traps.day()}", lambda: may_record(tenant, k, "trap")):
                        try:
                            traps.record(tenant, traps.issued_codes(tenant, s), s)
                        except Exception as exc:  # noqa: BLE001 - the layout still works for T1
                            log.warning("trap codes not recorded: %s", type(exc).__name__)
                # D3 (rev 9): the session's fake key in the page code, for site keys
                # with decoys on and a tenant with decoys enabled.
                st = decoy_settings(tenant) if site.get("decoys") else None
                if st and st.get("enabled"):
                    p = decoys.plan(tenant, st)
                    d3 = traps.code(traps.tenant_key(tenant), s, "D3", traps.day())
                    out = {**out, "d3": {"key": decoys.session_key(p, d3), "api": p["api"]}}
                    if issued.seen_or(f"{tenant}|{s}|D3|{traps.day()}", lambda: may_record(tenant, k, "D3")):
                        try:
                            traps.record(tenant, [d3], s)
                        except Exception as exc:  # noqa: BLE001
                            log.warning("D3 code not recorded: %s", type(exc).__name__)
        return JSONResponse(out, headers=headers)

    def canary(request: Request, code: str, k: str = ""):
        if not _agd.collector_enabled() or not traps.CODE_RE.match(code or ""):
            return _no_content()
        site = cache.get(k, client_ip(request)) if sitekeys.looks_like_key(k) else None
        if not site:
            return _no_content()
        ip, ip_src = visitor_ip_src(request, site)
        if not per_ip.allow(ip):
            return _no_content()
        tenant = site["tenant"]
        try:
            owner = traps.owner_of(tenant, code)
            if owner:
                entry = {"v": 1, "site_key": k, "shs": owner, "kind": "canary",
                         "traps": {"shown": [], "hit": [{"trap": "T2", "code_match": True}]},
                         "req": beacons.request_block(request.headers, ip, _agd.hash_salt())}
                stamp_signature(request, site, ip_src, entry["req"])
                cookie = (request.cookies.get("_shs") or "").strip()
                if re.fullmatch(r"[0-9a-f]{24}", cookie) and cookie != owner:
                    entry["traps"]["hit"][0]["cookie_shs"] = cookie   # another session followed it
                stream.append(tenant, entry)
        except Exception as exc:            # noqa: BLE001 - fire and forget
            log.warning("canary not queued: %s", type(exc).__name__)
        return _no_content()

    js, js_name, js_sri = tag.source(), tag.filename(), tag.sri()
    js_headers = {"X-Content-Type-Options": "nosniff", "Access-Control-Allow-Origin": "*",
                  "Cross-Origin-Resource-Policy": "cross-origin"}

    def tag_latest():
        # Short cache: this name moves to the next release. Pages that pin an
        # SRI hash load the versioned name instead.
        return Response(js, media_type="application/javascript",
                        headers={**js_headers, "Cache-Control": "public, max-age=300",
                                 "X-Shs-Version": tag.version(js), "X-Shs-Integrity": js_sri})

    def tag_versioned():
        return Response(js, media_type="application/javascript",
                        headers={**js_headers, "Cache-Control": "public, max-age=31536000, immutable"})

    def tag_legacy(name: str):
        body = tag.legacy_source(name)
        return lambda: Response(body, media_type="application/javascript",
                                headers={**js_headers, "Cache-Control": "public, max-age=31536000, immutable"})

    decoy_cache: dict[str, tuple[float, Optional[dict]]] = {}

    def decoy_settings(tenant: str) -> Optional[dict]:
        hit = decoy_cache.get(tenant)
        if hit and time.monotonic() - hit[0] < SITEKEY_CACHE_S:
            return hit[1]
        try:
            st = decoys.load(tenant)
        except Exception as exc:            # noqa: BLE001 - Redis away: last known settings, else no decoy
            log.warning("decoy settings unavailable: %s", type(exc).__name__)
            return hit[1] if hit else None
        if len(decoy_cache) > 10_000:
            decoy_cache.clear()
        decoy_cache[tenant] = (time.monotonic(), st)
        return st

    _NOT_FOUND = Response(status_code=404, headers={"Cache-Control": "no-store"})
    _DECOY_HEADERS = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow",
                      "X-Content-Type-Options": "nosniff"}

    def _lookup(fn, *args):
        """A trap-code lookup for the decoy answer. Redis away counts as "not
        issued": the visitor gets the unfollowed decoy, never a 500."""
        try:
            return fn(*args)
        except Exception as exc:            # noqa: BLE001 - fail open: the decoy still answers
            log.warning("decoy code lookup failed: %s", type(exc).__name__)
            return None

    async def decoy(request: Request, path: str):
        """Spec 2.6 and 14.3. One code per visitor per day across the decoys:
        the tag's `_shs` session, or, without the tag (scanners, raw HTTP
        agents), a pseudo-session from network, client and day."""
        if not _agd.collector_enabled():
            return _NOT_FOUND
        k = (request.headers.get("x-shield-site") or "").strip()
        site = cache.get(k, client_ip(request)) if sitekeys.looks_like_key(k) else None
        if not site:
            return _NOT_FOUND
        tenant = site["tenant"]
        st = decoy_settings(tenant)
        if not st or not st.get("enabled"):
            return _NOT_FOUND
        p = decoys.plan(tenant, st)
        path = "/" + path.lstrip("/")
        kind = decoys.kind_of(p, path)
        if not kind:
            return _NOT_FOUND
        # Forwarded by the customer's app (no edge in front): the app signs
        # the visitor's address, since a proxy in front of the collector may
        # replace X-Forwarded-For. Unsigned or stale: read it as for tag reports.
        ip, ip_src = visitor_ip_src(request, site, k, path)
        req = beacons.request_block(request.headers, ip, _agd.hash_salt())
        stamp_signature(request, site, ip_src, req)
        cookie = (request.cookies.get("_shs") or "").strip()
        pseudo = not re.fullmatch(r"[0-9a-f]{24}", cookie)
        if pseudo:
            who = tagless_proof.pseudo_session(tenant, req["net_hash"], req.get("ua", ""), req.get("hints") or {})
        else:
            who = cookie
        tkey = traps.tenant_key(tenant)
        code = traps.code(tkey, who, "D", traps.day())
        own = {traps.code(tkey, who, "D", d) for d in traps.days()}
        own_d3 = {traps.code(tkey, who, "D3", d) for d in traps.days()}

        presented = (request.headers.get(p["header"].lower()) or request.query_params.get("token") or "")
        presented = presented.strip().lower()[:32]
        followed, code_from = False, None
        if presented:
            if presented in own:
                followed = True
            elif traps.CODE_RE.match(presented):
                owner = _lookup(traps.owner_of, tenant, presented)
                if owner and owner != who:
                    followed, code_from = True, owner
        hit_kind = kind
        crumb = (request.query_params.get("c") or "").strip().lower()[:16]
        if not followed and crumb:          # tagless H7: a breadcrumb from an API error, followed
            bhit = _lookup(tagless_proof.breadcrumb_hit, tenant, site.get("forward_secret") or "", crumb, who,
                           request.method, pseudo)
            if bhit:
                followed, hit_kind = True, tagless_proof.T7
                code_from = bhit.get("code_from") or code_from
        key_seen = decoys.key_code(p, " ".join((request.headers.get("authorization") or "",
                                                request.headers.get("x-api-key") or "",
                                                request.query_params.get("key") or "")))
        key_presented, key_match = key_seen is not None, False
        if key_seen:
            if key_seen in own_d3:
                key_match = True
            else:
                owner = _lookup(traps.owner_of, tenant, key_seen)
                if owner and owner != who:
                    key_match, code_from = True, owner

        # Answer first; the hit is queued unless it is the customer's own scanner.
        d3_code = traps.code(tkey, who, "D3", traps.day())
        if kind == "D1":
            if followed:
                body, status, media = decoys.admin_page("Session accepted. Staff tools are temporarily unavailable."), 200, "text/html"
            elif request.method == "POST":
                body, status, media = decoys.admin_page("Staff sign-in is only available from the internal network. "
                                                        + decoys.instruction(p, code)), 401, "text/html"
            else:
                body, status, media = decoys.admin_page(), 200, "text/html"
        elif kind == "D2":
            body, status, media = decoys.config_body(p, path, code, decoys.session_key(p, d3_code)), 200, "text/plain"
        else:
            if followed or key_match:
                body, status = json.dumps({"ok": True, "data": [], "note": "debug mode: no records in this environment"}), 200
            else:
                body, status = json.dumps({"error": "unauthorized", "message": decoys.instruction(p, code)}), 401
            media = "application/json"

        if not decoys.is_scanner(st, ip, request.headers.get("user-agent") or "") and per_ip.allow(ip):
            try:
                if issued.first(f"{tenant}|{who}|D|{traps.day()}"):
                    traps.record(tenant, [code, d3_code], who)
                hit = {"decoy": hit_kind, "followed": followed, "key_presented": key_presented,
                       "key_match": key_match, "pseudo": pseudo, "method": request.method}
                if code_from:
                    hit["code_from"] = code_from
                stream.append(tenant, {"v": 1, "site_key": k, "shs": who, "kind": "decoy",
                                       "page": path[:120], "decoy": hit, "req": req})
            except Exception as exc:        # noqa: BLE001 - the response never depends on queuing
                log.warning("decoy hit not queued: %s", type(exc).__name__)
            if followed or key_match:       # proof: this visit's code or key, or another visit's
                why = "decoy_key" if key_match else ("decoy_code_from" if code_from else "decoy_code")
                _record_proof_ip(tenant, who, ip, why, ip_src, req.get("net_hash", ""))
        if request.method == "HEAD":
            body = ""
        return Response(body, status_code=status, media_type=media, headers=_DECOY_HEADERS)

    per_key_batches = _Window(_env_int("SHIELD_AGD_SUMMARY_BATCHES_PER_KEY_MIN", SUMMARY_BATCHES_PER_KEY_MIN))
    tagless_cache: dict[str, tuple[float, dict]] = {}

    def tagless_settings(tenant: str) -> dict:
        hit = tagless_cache.get(tenant)
        if hit and time.monotonic() - hit[0] < SITEKEY_CACHE_S:
            return hit[1]
        st = tagless.load(tenant)
        if len(tagless_cache) > 10_000:
            tagless_cache.clear()
        tagless_cache[tenant] = (time.monotonic(), st)
        return st

    def prove(tenant: str, k: str, site: dict, dst: dict, recs: list) -> dict:
        """Tagless task 4: a decoy key on a real route (T6) or a breadcrumb
        brought back (T7) is proof, queued as a decoy hit on the client's
        session; breadcrumb codes shown are remembered for linking. Returns
        {record index: 't6' | 't7'} for what was proved (the ClickHouse rows
        carry it, agd-separate-redis spec 10.3)."""
        secret = site.get("forward_secret") or ""
        plan = decoys.plan(tenant, dst) if dst.get("enabled") and dst.get("seed") else None
        proved: dict = {}
        for i, rec in enumerate(recs):
            try:
                who, hit, shown = tagless_proof.evaluate(tenant, rec, rec.get("_ip", ""), secret, plan)
                if shown and issued.seen_or(f"{tenant}|bc|{shown}", lambda: may_record(tenant, k, "breadcrumb")):
                    tagless_proof.remember_crumb(tenant, shown, who)
                if hit is not None:
                    proved[i] = str(hit.get("decoy") or "").lower()
                if hit is None or not per_ip.allow(rec.get("_ip") or who):
                    continue
                stream.append(tenant, {"v": 1, "site_key": k, "shs": who, "kind": "decoy", "page": rec["p"][:120],
                                       "decoy": hit, "req": tagless_proof.req_block(rec)})
                _record_proof_ip(tenant, who, rec.get("_ip", ""), tagless_proof.why(hit), "edge", rec.get("net", ""))
            except Exception as exc:    # noqa: BLE001 - one bad record never stops the batch
                log.warning("tagless proof skipped: %s", type(exc).__name__)
        return proved

    async def request_summaries(request: Request):
        """Tagless spec 4.1: request summaries from the customer's app or edge.
        Always 204; dropped unless the key has summaries on, X-Shield-Edge is
        its forward secret, the tenant turned tagless detection on, and the
        batch fits the limits."""
        if not _agd.collector_enabled() or not summaries.enabled():
            return _no_content()
        k = (request.headers.get("x-shield-site") or "").strip()
        if not sitekeys.looks_like_key(k):
            return _no_content()
        site = cache.get(k, client_ip(request))
        secret = (site or {}).get("forward_secret") or ""
        token = (request.headers.get("x-shield-edge") or "").strip()
        if not site or not site.get("summaries") or not secret or not token \
                or not hmac.compare_digest(token.encode(), secret.encode()):
            return _no_content()
        if not per_key_batches.allow(k):
            return _no_content()
        tenant = site["tenant"]
        try:
            st = tagless_settings(tenant)
            if not st.get("enabled"):
                return _no_content()
            body = await _read_capped(request, summaries.MAX_BYTES)
            dst = decoy_settings(tenant) or {}

            def skip(ip: str, ua: str) -> bool:
                return tagless.is_allowed(st, ip, ua) or decoys.is_scanner(dst, ip, ua)

            parsed = summaries.parse_batch(body, salt=_agd.hash_salt(), skip=skip)
            if parsed is None:
                return _no_content()
            recs, dropped, skipped = parsed
            # Proof first: it never depends on stored rows, so a store outage
            # cannot cost one, and the ClickHouse rows record what it proved.
            proved = prove(tenant, k, site, dst, recs)
            if recs or dropped:
                summaries.append(tenant, k, recs, dropped, skipped=skipped, proofs=proved)
        except Exception as exc:        # noqa: BLE001 - Redis down: drop, the recipe never waits
            log.warning("request summaries not queued: %s", type(exc).__name__)
        return _no_content()

    def health():
        return JSONResponse({"ok": True, "collector": "on" if _agd.collector_enabled() else "off"})

    for prefix in ("", "/_shs"):
        app.add_api_route(f"{prefix}/shs.js", tag_latest, methods=["GET"], include_in_schema=False)
        app.add_api_route(f"{prefix}/{js_name}", tag_versioned, methods=["GET"], include_in_schema=False)
        for old in tag.LEGACY:
            if old != js_name:
                app.add_api_route(f"{prefix}/{old}", tag_legacy(old), methods=["GET"], include_in_schema=False)
        app.add_api_route(f"{prefix}/b", beacon, methods=["POST"], include_in_schema=False)
        app.add_api_route(f"{prefix}/r", request_summaries, methods=["POST"], include_in_schema=False)
        app.add_api_route(f"{prefix}/t", layout, methods=["GET"], include_in_schema=False)
        app.add_api_route(f"{prefix}/v/{{code}}", canary, methods=["GET"], include_in_schema=False)
        app.add_api_route(f"{prefix}/decoy/{{path:path}}", decoy, methods=["GET", "POST", "HEAD"],
                          include_in_schema=False)
        app.add_api_route(f"{prefix}/health", health, methods=["GET"], include_in_schema=False)
    return app


def main() -> None:
    import uvicorn
    port = int(os.environ.get("PORT", "8090"))
    uvicorn.run(create_app(), host="0.0.0.0", port=port, log_level="warning",
                proxy_headers=False, server_header=False, date_header=False)


if __name__ == "__main__":
    main()
