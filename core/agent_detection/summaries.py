"""Request summaries from a customer's app or edge (docs/specs/tagless-agent-detection.md, task 1).

The tag only sees visitors that run it. An AI agent sending raw HTTP to the
customer's real login or API never does, so the customer's app or edge sends
Shield a short summary of each request after the response (spec 3.1), in
batches, to the collector's `POST /r`. This module parses and stores them;
the scoring worker reads them (task 3).

  agd:{tenant}:requests   stream, field `b` = JSON {site_key, recv, recs, dropped, skipped}
                          XADD MAXLEN ~ 500,000; batches older than 24 h are
                          trimmed at intake (XTRIM MINID ~, once a minute per tenant)

A record as stored (the visitor address is used here and dropped):

  {ts, m, p, ph, st, rb, rt, shs, ua, ch {ua, pf, mo}, al, sf, ja4, lab, dk, bc,
   bs, auth, net, cid}

`net` is the salted network hash beacons already use; `cid` is the client id
(spec 3.2): HMAC(salt, net | ua | client hints | ja4), so no cookie is needed.

Breadcrumb codes (spec 4.3, as built in task 2) are computed by the recipe
and by Shield alike from the site key's forward secret and what the recipe
can see of the visitor (network, user agent, client hints), never from
Shield's salt. Shared test vectors: examples/agd-tagless/vectors.json.

SHIELD_AGD_TAGLESS=off: the collector drops every batch (still 204).

SHIELD_AGD_SUMMARIES_STORE=clickhouse (docs/specs/agd-separate-redis.md 10.4,
phase 2): when ClickHouse is configured, each record becomes one row in the
`agd_requests` table instead of an XADD, and the batch's counts go to
agd:{tenant}:stats:{yyyymmdd} (req_in, req_dropped, req_skipped). Default redis.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import threading
import time
from collections import deque
from typing import Optional

log = logging.getLogger(__name__)

MAXLEN = 500_000
RETAIN_S = 24 * 3600            # batches older than this are trimmed at intake (SHIELD_AGD_SUMMARY_RETAIN_S)
TRIM_EVERY_S = 60               # at most one XTRIM per tenant per process per minute
MAX_BATCH = 500
MAX_BYTES = 256 * 1024
PAST_S = 24 * 3600                  # a record older than this is dropped
FUTURE_S = 600                      # clock skew allowed ahead of the collector

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT")
GROUPS = ("browser", "api", "other")
LABELS = ("sqli", "traversal", "template", "cmd", "xss", "ssrf", "header_bypass", "discovery")
AUTH = ("user", "service", "none")
_PH = re.compile(r"^[0-9a-f]{0,8}$")
_SHS = re.compile(r"^[0-9a-f]{24}$")
_CODE = re.compile(r"^[a-z2-7]{6,16}$")
_CODE10 = re.compile(r"^[a-z2-7]{10}$")

_lock = threading.Lock()
_mem: dict = {}
_OFF = ("off", "0", "false", "no")


def enabled() -> bool:
    return (os.environ.get("SHIELD_AGD_TAGLESS", "on") or "on").strip().lower() not in _OFF


def key(tenant: str) -> str:
    return f"agd:{tenant}:requests"


# ── the visitor (shared with the recipes: examples/agd-tagless/vectors.json) ──


def crumb_net(ip: str) -> str:
    """The visitor's network as a recipe writes it: IPv4 (and IPv4-mapped) the
    first three octets ("203.0.113"), IPv6 the first three groups of the
    exploded address ("2001:0db8:0001"); "" when not an address. Kept plain so
    the JS recipe computes exactly the same string."""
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
    """What a recipe can compute about a visitor without Shield's salt."""
    return hashlib.sha256(f"{crumb_net(ip)}|{ua}|{chua}".encode()).hexdigest()[:16]


def crumb_key(forward_secret: str) -> bytes:
    return hmac.new(forward_secret.encode(), b"breadcrumb", hashlib.sha256).digest()


def _b32(key: bytes, msg: str, n: int) -> str:
    return base64.b32encode(hmac.new(key, msg.encode(), hashlib.sha256).digest()).decode().lower()[:n]


def breadcrumb_code(forward_secret: str, ip: str, ua: str, chua: str, hour: Optional[int] = None) -> str:
    """The code a breadcrumb shows this visitor this hour: 10 lowercase base32
    chars, 6 from the client and the hour, then 4 check chars over those 6, so
    a recipe can tell a code Shield issued (to any client) from a real query
    value without knowing who it was shown to."""
    hour = int(time.time() // 3600) if hour is None else int(hour)
    k = crumb_key(forward_secret)
    r = _b32(k, f"{crumb_client(ip, ua, chua)}|{hour}", 6)
    return r + _b32(k, f"chk|{r}", 4)


def breadcrumb_valid(forward_secret: str, code: str) -> bool:
    """True when `code` is a breadcrumb code made with this forward secret."""
    if not isinstance(code, str) or not _CODE10.match(code):
        return False
    return hmac.compare_digest(code[6:], _b32(crumb_key(forward_secret), f"chk|{code[:6]}", 4))


def client_id(salt: str, net: str, ua: str, ch: dict, ja4: str = "") -> str:
    msg = "|".join((net, ua, ch.get("ua", ""), ch.get("pf", ""), ch.get("mo", ""), ja4))
    return hmac.new(salt.encode(), msg.encode(), hashlib.sha256).hexdigest()[:16]


# ── parsing ──────────────────────────────────────────────────────────────


def _s(v, cap: int) -> str:
    return v[:cap] if isinstance(v, str) else ""


def _i(v, lo: int, hi: int) -> Optional[int]:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        return None
    return v


def clean(rec, now: float, salt: str) -> Optional[dict]:
    """One summary, validated and with the address turned into `net` and `cid`;
    None when it doesn't fit spec 3.1."""
    if not isinstance(rec, dict):
        return None
    ts = _i(rec.get("ts"), int((now - PAST_S) * 1000), int((now + FUTURE_S) * 1000))
    st = _i(rec.get("st"), 100, 599)
    m = rec.get("m") if rec.get("m") in METHODS else None
    p = _s(rec.get("p"), 200)
    rt = rec.get("rt") if rec.get("rt") in GROUPS else None
    if ts is None or st is None or m is None or rt is None or not p.startswith("/"):
        return None
    ph = _s(rec.get("ph"), 8).lower()
    shs = _s(rec.get("shs"), 24)
    ch_in = rec.get("ch") if isinstance(rec.get("ch"), dict) else {}
    ch = {"ua": _s(ch_in.get("ua"), 200), "pf": _s(ch_in.get("pf"), 40), "mo": _s(ch_in.get("mo"), 4)}
    lab = rec.get("lab") if isinstance(rec.get("lab"), list) else []
    ua = _s(rec.get("ua"), 300)
    ja4 = _s(rec.get("ja4"), 40)
    ip = _s(rec.get("ip"), 64).strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        ip = ""
    from core.agent_detection.beacons import net_hash
    net = net_hash(ip, salt) if ip else ""
    bc = _s(rec.get("bc"), 16).lower()
    return {
        "ts": ts, "m": m, "p": p, "ph": ph if _PH.match(ph) else "", "st": st,
        "rb": _i(rec.get("rb"), 0, 6) or 0, "rt": rt, "shs": shs if _SHS.match(shs) else "",
        "ua": ua, "ch": ch, "al": 1 if rec.get("al") in (1, True) else 0, "sf": 1 if rec.get("sf") in (1, True) else 0,
        "ja4": ja4, "lab": sorted({x for x in lab if x in LABELS}), "dk": _s(rec.get("dk"), 128),
        "bc": bc if _CODE.match(bc) else "", "bs": 1 if rec.get("bs") in (1, True) else 0,
        "auth": rec.get("auth") if rec.get("auth") in AUTH else "none",
        "net": net, "cid": client_id(salt, net, ua, ch, ja4) if salt else "",
        "_ip": ip,                      # in memory only, for proof at intake; append() never stores it
    }


def parse_batch(body: Optional[bytes], now: Optional[float] = None, salt: str = "",
                skip=None) -> Optional[tuple[list, int, int]]:
    """(clean records, how many were dropped, how many were skipped), or None
    when the batch itself is unusable (not JSON, not a list, over the limits).
    `skip(ip, ua)` true: the record is the tenant's allowed client or scanner
    and is not kept (the address is only known here)."""
    if body is None or len(body) > MAX_BYTES:
        return None
    try:
        raw = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(raw, list) or not raw or len(raw) > MAX_BATCH:
        return None
    now = time.time() if now is None else now
    out, dropped, skipped = [], 0, 0
    for r in raw:
        c = clean(r, now, salt)
        if c is None:
            dropped += 1
        elif skip is not None and skip(c["_ip"], c["ua"]):
            skipped += 1
        else:
            out.append(c)
    return out, dropped, skipped


# ── storage ──────────────────────────────────────────────────────────────


def _r():
    from core.agent_detection import hot_store
    return hot_store.hot()          # hot family (agd-separate-redis spec 3.1)


STORE_ENV = "SHIELD_AGD_SUMMARIES_STORE"
STATS_TTL_S = 35 * 86_400           # same as the worker's daily stats hash
TABLE = "agd_requests"
_store_warned = False


def store() -> str:
    """'clickhouse' when SHIELD_AGD_SUMMARIES_STORE=clickhouse and ClickHouse
    is configured; otherwise 'redis'. Set without ClickHouse: one error log,
    and the Redis stream is used (on-prem without ClickHouse stays on Redis)."""
    global _store_warned
    if (os.environ.get(STORE_ENV) or "").strip().lower() != "clickhouse":
        return "redis"
    from storage import clickhouse_sink
    if clickhouse_sink.write_enabled():
        return "clickhouse"
    if not _store_warned:
        _store_warned = True
        log.error("%s=clickhouse but ClickHouse is not configured (SHIELD_CLICKHOUSE_URL); "
                  "request summaries stay in Redis", STORE_ENV)
    return "redis"


def row(tenant: str, site_key: str, rec: dict, recv: float, proof: str = "") -> dict:
    """One agd_requests row (spec 10.3). No IP, ever; a decoy key and a
    breadcrumb code only as flags, never their values. `inserted` is left to
    ClickHouse."""
    ch = rec.get("ch") or {}
    return {
        "tenant_id": tenant, "site_key": site_key, "recv": recv, "ts": rec["ts"] / 1000.0,
        "shs": rec.get("shs", ""), "cid": rec.get("cid", ""), "net": rec.get("net", ""),
        "m": rec["m"], "p": rec["p"], "ph": rec.get("ph", ""), "st": rec["st"], "rb": rec.get("rb", 0),
        "rt": rec["rt"], "ua": rec.get("ua", ""), "ch_ua": ch.get("ua", ""), "ch_pf": ch.get("pf", ""),
        "ch_mo": ch.get("mo", ""), "al": rec.get("al", 0), "sf": rec.get("sf", 0), "bs": rec.get("bs", 0),
        "ja4": rec.get("ja4", ""), "lab": list(rec.get("lab") or ()),
        "dk_present": 1 if rec.get("dk") else 0, "bc_present": 1 if rec.get("bc") else 0,
        "proof": proof if proof in ("t6", "t7") else "", "auth": rec.get("auth", "none"),
    }


def _append_clickhouse(tenant: str, site_key: str, recs: list, dropped: int, skipped: int,
                       recv: float, proofs: Optional[dict], r) -> None:
    """One enqueue per record (no I/O on this thread, never raises), then the
    batch's counts as one pipelined HINCRBY, best effort."""
    from storage import clickhouse_sink
    proofs = proofs or {}
    for i, rec in enumerate(recs):
        clickhouse_sink.enqueue(TABLE, row(tenant, site_key, rec, recv, proofs.get(i, "")))
    try:
        r = _r() if r is None else r
        if r is None:
            return
        from storage.tenant_store import run_pipeline
        day = f"agd:{tenant}:stats:{time.strftime('%Y%m%d', time.gmtime(recv))}"
        pipe = r.pipeline()
        for name, n in (("req_in", len(recs)), ("req_dropped", dropped), ("req_skipped", skipped)):
            if n:
                pipe.hincrby(day, name, n)
        pipe.expire(day, STATS_TTL_S)
        run_pipeline(pipe)
    except Exception as exc:    # noqa: BLE001 - counters never fail intake
        log.warning("tagless summary counters not written: %s", type(exc).__name__)
        return
    # Entries left in the Redis stream from before the switch still age out:
    # trimming only ever ran on XADD, which clickhouse mode no longer does.
    trim(tenant, r, recv)


def append(tenant: str, site_key: str, recs: list, dropped: int, now: Optional[float] = None, r=None,
           skipped: int = 0, proofs: Optional[dict] = None) -> Optional[str]:
    """Store one batch. redis (default): XADD; returns the stream id, or None in
    memory mode. clickhouse: one agd_requests row per record plus the daily
    counters; returns None. `proofs` maps a record's index to what intake proved
    for it ('t6' or 't7'); only clickhouse rows carry it."""
    from core.agent_detection.stream import _is_upstash
    if store() == "clickhouse":
        recv = round(time.time() if now is None else now, 3)
        _append_clickhouse(tenant, site_key, recs, dropped, skipped, recv, proofs, r)
        return None
    recs = [{k: v for k, v in r.items() if k != "_ip"} for r in recs]
    entry = {"site_key": site_key, "recv": round(time.time() if now is None else now, 3), "recs": recs,
             "dropped": dropped, "skipped": skipped}
    data = {"b": json.dumps(entry, separators=(",", ":"))}
    r = _r() if r is None else r
    if r is None:
        with _lock:
            _mem.setdefault(key(tenant), deque(maxlen=10_000)).append(data)
        return None
    if _is_upstash(r):
        out = r.xadd(key(tenant), "*", data, maxlen=maxlen(), approximate_trim=True)
    else:
        out = r.xadd(key(tenant), data, maxlen=maxlen(), approximate=True)
    trim(tenant, r, entry["recv"])
    return out.decode() if isinstance(out, (bytes, bytearray)) else out


def maxlen() -> int:
    """Stream cap in BATCHES (each up to 500 records), D4. Default 500000 as
    before; an operator lowers it to fit the AGD Redis. 1000 to 5000000."""
    try:
        v = int(os.environ.get("SHIELD_AGD_SUMMARY_MAXLEN", "") or MAXLEN)
    except ValueError:
        v = MAXLEN
    return max(1_000, min(v, 5_000_000))


def retain_s() -> int:
    try:
        v = int(os.environ.get("SHIELD_AGD_SUMMARY_RETAIN_S", "") or RETAIN_S)
    except ValueError:
        v = RETAIN_S
    return max(300, min(v, 7 * 24 * 3600))


_last_trim: dict = {}


def trim(tenant: str, r, now: float, force: bool = False) -> bool:
    """Drop batches older than retain_s() (XTRIM MINID ~, ids are ms times).
    Throttled per tenant; never raises: intake must not fail on a trim."""
    with _lock:
        if not force and now - _last_trim.get(tenant, 0.0) < TRIM_EVERY_S:
            return False
        _last_trim[tenant] = now
    try:
        r.xtrim(key(tenant), minid=f"{int((now - retain_s()) * 1000)}-0", approximate=True)
        return True
    except Exception as exc:    # noqa: BLE001
        log.warning("tagless summaries trim failed: %s", type(exc).__name__)
        return False


def memory_entries(tenant: str) -> list[dict]:
    with _lock:
        return [json.loads(d["b"]) for d in _mem.get(key(tenant), ())]


def _reset_memory_for_tests() -> None:
    global _store_warned
    with _lock:
        _mem.clear()
        _last_trim.clear()
    _store_warned = False
