"""Enforcement handoff: indicators, the pull feed, monitor first, revoke, the
kill switch and feed tokens (spec section 5; rev 8 step R6).

Shield decides what to stop; the customer's edge does the stopping. Shield
never sits inline and never blocks anything itself.

Indicator types in tag-only mode (spec 2.7):

  shs     the tag's session cookie `_shs`: fleet members, clear agents, and
          any new session that turns up on an active fleet's rare device or
          client (a fresh sandbox from the same image is matched once its
          first beacon arrives, so it is stopped at its second request)
  client  the exact client signature the edge can match,
          "$http_user_agent|$http_sec_ch_ua|$http_sec_ch_ua_platform|$http_sec_ch_ua_mobile",
          published only for a fleet and only when that exact string is rare
          among the tenant's human-like sessions

  ip      the address (IPv4 /32, IPv6 /64) of a session that produced proof:
          a planted decoy code or key, or the hidden trap code (spec
          agent-detection-proof-enforcement). Off by default; while off the
          collector keeps no address at all. Short-lived (ip_lifetime_s).

Networks are not published: Shield keeps only a salted hash of the /24,
which no edge can match. Accounts need tier 1 logs.

Each indicator carries its verdict and the action for it: `actions.clear_agent`
(falling back to `action`) for agents, `actions.grey` for Needs review, which
is published only with `publish_grey`.

Keys (spec section 8; rev 8 adds revoked, settings, fleet signatures and
feed tokens):

  agd:{tenant}:ind                  hash id -> indicator JSON
  agd:{tenant}:indicators           sorted set id -> expiry
  agd:{tenant}:revoked              sorted set id -> not republished before (24 h)
  agd:{tenant}:enforcement          JSON settings: modes per type, action(s), paused, lifetimes
  agd:{tenant}:proofip:{shs}        JSON {ips, why, src, at}, EX ip_lifetime_s: a proven visit's address
  agd:{tenant}:proofips             sorted set shs -> expiry: the index of proofip keys (no SCAN)
  agd:{tenant}:humannets            sorted set net hash -> last seen by a person who typed (ip guard)
  agd:{tenant}:enforcement_log      capped list (10,000) of publish, revoke, clear events
  agd:{tenant}:fleet_sigs           JSON {devices: {hash: fleet}, clients: {hash: fleet}}
  agd:{tenant}:fleets_published     set of fleet ids whose indicators were published
  agd:feedtoken:{sha256}            JSON {tenant, id}: a feed token resolves here
  agd:{tenant}:feedtokens           hash token id -> {sha, label, created, hint}
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import secrets
import threading
import time
from typing import Optional

TYPES = ("shs", "client", "ip")
MODES = ("monitor", "enforce")
IP_MODES = ("off", "monitor", "enforce")       # off: no address is stored at all
ACTIONS = ("challenge", "block", "log")
VERDICTS = ("clear_agent", "grey")
DEFAULT_LIFETIME_S = 3600
DEFAULT_IP_LIFETIME_S = 900
IP_LIFETIME_RANGE = (300, 3600)
PROOF_WHY = ("decoy_code", "decoy_code_from", "decoy_key", "trap_code")
PROOF_SRC = ("signed", "edge", "xff", "peer")
MAX_PROOF_IPS = 4                              # addresses kept per proven session, newest last
MAX_IP_INDICATORS = 500                        # per tenant; above it the newest win
REVOKE_HOLD_S = 86_400
LOG_CAP = 10_000
FEED_TOKEN_PREFIX = "shs_fd_"
MAX_FEED_TOKENS = 5
EDGE_CLIENT_KEY = "$http_user_agent|$http_sec_ch_ua|$http_sec_ch_ua_platform|$http_sec_ch_ua_mobile"

_lock = threading.Lock()
_mem: dict = {}          # memory stand-in: key -> python value


def _rh():
    """Hot families: indicators, revoked, proof ips, human nets (spec 3.1)."""
    from core.agent_detection import hot_store
    return hot_store.hot()


def _rc():
    """Config families: enforcement settings, its log, feed tokens (spec 3.2)."""
    from core.agent_detection import hot_store
    return hot_store.config()


def _d(v):
    return v.decode() if isinstance(v, (bytes, bytearray)) else v


def indicator_id(kind: str, value: str) -> str:
    return "ind_" + hashlib.sha256(f"{kind}|{value}".encode()).hexdigest()[:16]


# ── settings ─────────────────────────────────────────────────────────


def default_settings() -> dict:
    return {"modes": {"shs": "monitor", "client": "monitor", "ip": "off"}, "action": "challenge",
            "actions": {"clear_agent": None, "grey": "challenge"}, "publish_grey": False,
            "lifetime_s": DEFAULT_LIFETIME_S, "ip_lifetime_s": DEFAULT_IP_LIFETIME_S,
            "events_include_ip": False, "paused": False}


def _modes_for(t: str) -> tuple:
    return IP_MODES if t == "ip" else MODES


def action_for(st: dict, verdict: Optional[str]) -> str:
    """The edge action for an indicator of this verdict."""
    if verdict == "grey":
        return st["actions"]["grey"]
    return st["actions"].get("clear_agent") or st["action"]


def ip_value(addr: str) -> Optional[str]:
    """What an `ip` indicator holds: a.b.c.d/32, or the /64 of an IPv6
    address. None for anything an edge must never block on (private,
    loopback, link-local, reserved, multicast, unspecified) or not an address."""
    try:
        a = ipaddress.ip_address((addr or "").strip())
    except ValueError:
        return None
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if not a.is_global or a.is_multicast:
        return None
    net = ipaddress.ip_network(f"{a}/{32 if a.version == 4 else 64}", strict=False)
    return str(net)


def settings(tenant: str) -> dict:
    r, k = _rc(), f"agd:{tenant}:enforcement"
    raw = _mem.get(k) if r is None else _d(r.get(k))
    out = default_settings()
    try:
        stored = json.loads(raw) if isinstance(raw, str) and raw else (raw or {})
    except ValueError:
        stored = {}
    out["modes"].update({t: m for t, m in (stored.get("modes") or {}).items()
                         if t in TYPES and m in _modes_for(t)})
    if stored.get("action") in ACTIONS:
        out["action"] = stored["action"]
    for v, a in (stored.get("actions") or {}).items():
        if v in VERDICTS and (a in ACTIONS or (a is None and v == "clear_agent")):
            out["actions"][v] = a
    out["publish_grey"] = stored.get("publish_grey") is True
    out["events_include_ip"] = stored.get("events_include_ip") is True
    if isinstance(stored.get("lifetime_s"), int) and 300 <= stored["lifetime_s"] <= 86_400:
        out["lifetime_s"] = stored["lifetime_s"]
    lo, hi = IP_LIFETIME_RANGE
    if isinstance(stored.get("ip_lifetime_s"), int) and lo <= stored["ip_lifetime_s"] <= hi:
        out["ip_lifetime_s"] = stored["ip_lifetime_s"]
    out["paused"] = bool(stored.get("paused", False))
    return out


def save_settings(tenant: str, new: dict, who: str = "") -> dict:
    """Validate everything first, then write. Switching `ip` to off revokes
    every ip indicator and deletes the stored proven addresses."""
    cur = settings(tenant)
    ip_was = cur["modes"]["ip"]
    if "modes" in new:
        for t, m in (new["modes"] or {}).items():
            if t not in TYPES or m not in _modes_for(t):
                raise ValueError(f"modes: {t!r} must be one of {TYPES}; ip takes {IP_MODES}, "
                                 f"the others {MODES}")
            cur["modes"][t] = m
    if "action" in new:
        if new["action"] not in ACTIONS:
            raise ValueError(f"action must be one of {ACTIONS}")
        cur["action"] = new["action"]
    if "actions" in new:
        if not isinstance(new["actions"], dict):
            raise ValueError("actions must be an object")
        for v, a in new["actions"].items():
            if v not in VERDICTS or not (a in ACTIONS or (a is None and v == "clear_agent")):
                raise ValueError(f"actions: {v!r} must be one of {VERDICTS} set to one of {ACTIONS}"
                                 " (clear_agent may be null: use action)")
            cur["actions"][v] = a
    for flag in ("publish_grey", "events_include_ip"):
        if flag in new:
            if not isinstance(new[flag], bool):
                raise ValueError(f"{flag} must be true or false")
            cur[flag] = new[flag]
    if "lifetime_s" in new:
        v = new["lifetime_s"]
        if not isinstance(v, int) or isinstance(v, bool) or not 300 <= v <= 86_400:
            raise ValueError("lifetime_s must be 300 to 86400 seconds")
        cur["lifetime_s"] = v
    if "ip_lifetime_s" in new:
        v, (lo, hi) = new["ip_lifetime_s"], IP_LIFETIME_RANGE
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise ValueError(f"ip_lifetime_s must be {lo} to {hi} seconds")
        cur["ip_lifetime_s"] = v
    if "paused" in new:
        cur["paused"] = bool(new["paused"])
    r, k = _rc(), f"agd:{tenant}:enforcement"
    if r is None:
        _mem[k] = json.dumps(cur)
    else:
        r.set(k, json.dumps(cur))
    if ip_was != "off" and cur["modes"]["ip"] == "off":
        ip_off(tenant, who)
    return cur


def _proofip_key(tenant: str, shs: str) -> str:
    return f"agd:{tenant}:proofip:{shs}"


def _proofips_index(tenant: str) -> str:
    return f"agd:{tenant}:proofips"


def ip_off(tenant: str, who: str = "") -> int:
    """Revoke every ip indicator and delete every stored proven address.
    Returns how many indicators were revoked. Reads the tenant's index of
    proven sessions, never a SCAN of the keyspace."""
    n = sum(revoke(tenant, i["id"], who=who) for i in active(tenant) if i["type"] == "ip")
    r, idx = _rh(), _proofips_index(tenant)
    if r is None:
        with _lock:
            for shs in list(_mem.pop(idx, {}) or {}):
                _mem.pop(_proofip_key(tenant, shs), None)
    else:
        sessions = [_d(x) for x in (r.zrange(idx, 0, -1) or [])]
        for i in range(0, len(sessions), 500):
            r.delete(*[_proofip_key(tenant, x) for x in sessions[i:i + 500]])
        r.delete(idx)
    log_event(tenant, "ip_off", revoked=n, by=who)
    return n


def record_proof_ip(tenant: str, shs: str, addr: str, why: str, src: str,
                    now: Optional[float] = None, net: str = "") -> bool:
    """Collector, task 2: keep a proven visit's address for ip_lifetime_s.
    Only while the tenant's ip mode is not off, and only a public address
    (`ip_value`). Called on proof hits only, so the settings read is rare.
    `net` is the salted network hash the collector already computed: the
    worker's shared-address guard reads it, so the worker never hashes an
    address. Returns True when something was written."""
    if why not in PROOF_WHY or not isinstance(shs, str) or not shs or len(shs) > 64:
        return False
    st = settings(tenant)
    if st["modes"]["ip"] == "off" or st["paused"]:
        return False
    value = ip_value(addr)
    if not value:
        return False
    now = time.time() if now is None else now
    ttl = st["ip_lifetime_s"]
    k, idx = _proofip_key(tenant, shs), _proofips_index(tenant)
    r = _rh()
    if r is None:
        with _lock:
            prev = _mem.get(k)
            exp = _mem.get(idx, {})
            if prev and exp.get(shs, 0) < now:        # lapsed: the in-memory store has no TTL
                prev = None
            old = json.loads(prev) if prev else {}
            ips = [i for i in old.get("ips", []) if i != value][-(MAX_PROOF_IPS - 1):] + [value]
            nets = {i: n for i, n in (old.get("nets") or {}).items() if i in ips}
            if net:
                nets[value] = str(net)[:32]
            _mem[k] = json.dumps({"ips": ips, "nets": nets, "why": why,
                                  "src": src if src in PROOF_SRC else "peer", "at": round(now, 3)})
            _mem.setdefault(idx, {})[shs] = now + ttl
        return True
    raw = _d(r.get(k))
    try:
        old = json.loads(raw) if raw else {}
        prev = list(old["ips"]) if old else []
    except (ValueError, KeyError, TypeError):
        old, prev = {}, []
    ips = [i for i in prev if i != value][-(MAX_PROOF_IPS - 1):] + [value]
    nets = {i: n for i, n in (old.get("nets") or {}).items() if i in ips} if isinstance(old, dict) else {}
    if net:
        nets[value] = str(net)[:32]
    from storage.tenant_store import run_pipeline
    pipe = r.pipeline()                 # one round trip for the writes (Upstash is HTTP)
    pipe.set(k, json.dumps({"ips": ips, "nets": nets, "why": why,
                            "src": src if src in PROOF_SRC else "peer", "at": round(now, 3)}), ex=ttl)
    pipe.zadd(idx, {shs: now + ttl})
    pipe.zremrangebyscore(idx, 0, now)
    pipe.expire(idx, ttl)
    run_pipeline(pipe)
    return True


def proof_ips(tenant: str, shs: str, now: Optional[float] = None) -> Optional[dict]:
    """The stored proof for a session ({ips, why, src, at}), or None."""
    now = time.time() if now is None else now
    r, k = _rh(), _proofip_key(tenant, shs)
    if r is None:
        if _mem.get(_proofips_index(tenant), {}).get(shs, 0) < now:
            return None
        raw = _mem.get(k)
    else:
        raw = _d(r.get(k))
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def proven_sessions(tenant: str, now: Optional[float] = None) -> set[str]:
    """Sessions with a stored proven address right now (one read per cycle)."""
    now = time.time() if now is None else now
    r, idx = _rh(), _proofips_index(tenant)
    if r is None:
        return {shs for shs, exp in (_mem.get(idx) or {}).items() if exp >= now}
    return {_d(x) for x in (r.zrangebyscore(idx, now, "+inf") or [])}


def mark_human_nets(tenant: str, nets, now: Optional[float] = None) -> None:
    """Networks a person who really typed was seen on (the ip guard). Kept as
    long as the longest ip lifetime allows, then pruned."""
    nets = {str(n)[:32] for n in nets or () if n}
    if not nets:
        return
    now = time.time() if now is None else now
    keep = IP_LIFETIME_RANGE[1]
    r, k = _rh(), f"agd:{tenant}:humannets"
    if r is None:
        with _lock:
            z = _mem.setdefault(k, {})
            z.update(dict.fromkeys(nets, now))
            for n in [n for n, t in z.items() if t < now - keep]:
                z.pop(n)
        return
    from storage.tenant_store import run_pipeline
    pipe = r.pipeline()
    pipe.zadd(k, dict.fromkeys(nets, now))
    pipe.zremrangebyscore(k, 0, now - keep)
    pipe.expire(k, keep)
    run_pipeline(pipe)


def human_on_net(tenant: str, net: str, since: float) -> bool:
    if not net:
        return False
    r, k = _rh(), f"agd:{tenant}:humannets"
    if r is None:
        return (_mem.get(k) or {}).get(net, 0) >= since
    score = r.zscore(k, net)
    return score is not None and float(score) >= since


def trim_ip(tenant: str, cap: int = MAX_IP_INDICATORS, now: Optional[float] = None) -> int:
    """Keep at most `cap` live ip indicators: the newest win. The ones dropped
    are not revoked (they may come back), only removed. Returns how many."""
    ips = [i for i in active(tenant, now) if i["type"] == "ip"]       # newest first
    drop = [i["id"] for i in ips[cap:]]
    if not drop:
        return 0
    r = _rh()
    if r is None:
        with _lock:
            for iid in drop:
                _mem.get(f"agd:{tenant}:ind", {}).pop(iid, None)
                _mem.get(f"agd:{tenant}:indicators", {}).pop(iid, None)
    else:
        r.hdel(f"agd:{tenant}:ind", *drop)
        r.zrem(f"agd:{tenant}:indicators", *drop)
    log_event(tenant, "ip_cap", dropped=len(drop), cap=cap)
    return len(drop)


def log_event(tenant: str, event: str, **fields) -> None:
    rec = json.dumps({"ts": round(time.time(), 3), "event": event, **fields}, separators=(",", ":"))
    r, k = _rc(), f"agd:{tenant}:enforcement_log"
    if r is None:
        with _lock:
            lst = _mem.setdefault(k, [])
            lst.insert(0, rec)
            del lst[LOG_CAP:]
        return
    r.lpush(k, rec)
    r.ltrim(k, 0, LOG_CAP - 1)


def read_log(tenant: str, limit: int = 100) -> list[dict]:
    r, k = _rc(), f"agd:{tenant}:enforcement_log"
    raw = _mem.get(k, [])[:limit] if r is None else (r.lrange(k, 0, limit - 1) or [])
    return [json.loads(_d(x)) for x in raw]


# ── indicators ───────────────────────────────────────────────────────


def publish(tenant: str, items: list[dict], now: Optional[float] = None) -> int:
    """Upsert indicators; each expires after the tenant's lifetime unless
    published again (renewed while its fleet stays active). Revoked ids are
    held back for 24 h, and nothing is published while paused. Returns the
    number of indicators that are new."""
    if not items:
        return 0
    now = time.time() if now is None else now
    st = settings(tenant)
    if st["paused"]:
        return 0
    expires = round(now + st["lifetime_s"], 3)
    r = _rh()
    by_id = {}
    for it in items:
        if it.get("type") not in TYPES or not it.get("value"):
            continue
        value = it["value"]
        if it["type"] == "ip":
            if st["modes"]["ip"] == "off":
                continue
            value = ip_value(str(value).split("/")[0])
            if not value:
                continue
        verdict = it.get("verdict") if it.get("verdict") in VERDICTS else "clear_agent"
        iid = indicator_id(it["type"], value)
        by_id[iid] = {"id": iid, "type": it["type"], "value": value, "action": action_for(st, verdict),
                      "verdict": verdict, "fleet_id": it.get("fleet_id"), "reason": (it.get("reason") or "")[:200],
                      "prevalence": it.get("prevalence"),
                      "expires": round(now + st["ip_lifetime_s"], 3) if it["type"] == "ip" else expires}
    if not by_id:
        return 0
    ids = list(by_id)
    if r is None:
        with _lock:
            revoked = _mem.setdefault(f"agd:{tenant}:revoked", {})
            ind = _mem.setdefault(f"agd:{tenant}:ind", {})
            z = _mem.setdefault(f"agd:{tenant}:indicators", {})
            new = 0
            for iid in ids:
                if revoked.get(iid, 0) > now:
                    continue
                prev = ind.get(iid)
                rec = {**by_id[iid], "created": (prev or {}).get("created", round(now, 3))}
                new += prev is None or z.get(iid, 0) < now
                ind[iid], z[iid] = rec, rec["expires"]
        return new
    from storage.tenant_store import run_pipeline
    pipe = r.pipeline()
    for iid in ids:
        pipe.zscore(f"agd:{tenant}:revoked", iid)
        pipe.hget(f"agd:{tenant}:ind", iid)
        pipe.zscore(f"agd:{tenant}:indicators", iid)
    got = run_pipeline(pipe)
    pipe, new, wrote = r.pipeline(), 0, {}
    for n, iid in enumerate(ids):
        held, prev_raw, prev_exp = got[3 * n], got[3 * n + 1], got[3 * n + 2]
        if held is not None and float(held) > now:
            continue
        try:
            prev = json.loads(_d(prev_raw)) if prev_raw else None
        except ValueError:
            prev = None
        rec = {**by_id[iid], "created": (prev or {}).get("created", round(now, 3))}
        new += prev is None or prev_exp is None or float(prev_exp) < now
        pipe.hset(f"agd:{tenant}:ind", iid, json.dumps(rec, separators=(",", ":")))
        wrote[iid] = rec["expires"]
    if wrote:
        pipe.zadd(f"agd:{tenant}:indicators", wrote)
        run_pipeline(pipe)
    return new


def active(tenant: str, now: Optional[float] = None) -> list[dict]:
    """Unexpired indicators, newest first; expired ones are pruned."""
    now = time.time() if now is None else now
    r = _rh()
    if r is None:
        with _lock:
            ind = _mem.setdefault(f"agd:{tenant}:ind", {})
            z = _mem.setdefault(f"agd:{tenant}:indicators", {})
            for iid in [i for i, e in z.items() if e < now]:
                z.pop(iid, None)
                ind.pop(iid, None)
            out = [dict(ind[i]) for i in z if i in ind]
    else:
        zk, hk = f"agd:{tenant}:indicators", f"agd:{tenant}:ind"
        gone = [_d(i) for i in (r.zrangebyscore(zk, 0, now) or [])]
        if gone:
            r.zrem(zk, *gone)
            r.hdel(hk, *gone)
        ids = [_d(i) for i in (r.zrangebyscore(zk, now, "+inf") or [])]
        out = []
        if ids:
            from storage.tenant_store import run_pipeline
            pipe = r.pipeline()
            for i in ids:
                pipe.hget(hk, i)
            for raw in run_pipeline(pipe):
                try:
                    if raw:
                        out.append(json.loads(_d(raw)))
                except ValueError:
                    pass
    return sorted(out, key=lambda i: (-i.get("created", 0), i["id"]))


def revoke(tenant: str, iid: str, who: str = "", now: Optional[float] = None) -> bool:
    now = time.time() if now is None else now
    r = _rh()
    if r is None:
        with _lock:
            ind = _mem.setdefault(f"agd:{tenant}:ind", {})
            if iid not in ind:
                return False
            rec = ind.pop(iid)
            _mem.setdefault(f"agd:{tenant}:indicators", {}).pop(iid, None)
            _mem.setdefault(f"agd:{tenant}:revoked", {})[iid] = now + REVOKE_HOLD_S
    else:
        raw = r.hget(f"agd:{tenant}:ind", iid)
        if not raw:
            return False
        rec = json.loads(_d(raw))
        r.hdel(f"agd:{tenant}:ind", iid)
        r.zrem(f"agd:{tenant}:indicators", iid)
        r.zadd(f"agd:{tenant}:revoked", {iid: now + REVOKE_HOLD_S})
        r.zremrangebyscore(f"agd:{tenant}:revoked", 0, now)
    log_event(tenant, "revoke", id=iid, type=rec.get("type"), fleet_id=rec.get("fleet_id"), by=who)
    return True


def clear(tenant: str, who: str = "") -> int:
    """The kill switch: pause publishing, then remove every indicator. The
    pause is a config write, so it lands first: with the AGD store down the
    feed is still emptied (feed() answers nothing while paused) before the
    removal raises."""
    save_settings(tenant, {"paused": True})
    n = len(active(tenant))
    r = _rh()
    if r is None:
        with _lock:
            _mem.pop(f"agd:{tenant}:ind", None)
            _mem.pop(f"agd:{tenant}:indicators", None)
    else:
        r.delete(f"agd:{tenant}:ind", f"agd:{tenant}:indicators")
    log_event(tenant, "clear", removed=n, by=who)
    return n


def resume(tenant: str, who: str = "") -> dict:
    st = save_settings(tenant, {"paused": False})
    log_event(tenant, "resume", by=who)
    return st


def feed(tenant: str, now: Optional[float] = None) -> list[dict]:
    """What the edge gets: only types in enforce mode; empty while paused."""
    st = settings(tenant)
    if st["paused"]:
        return []
    return [i for i in active(tenant, now) if st["modes"].get(i["type"]) == "enforce"]


# ── formats ──────────────────────────────────────────────────────────


def as_json(items: list[dict], now: Optional[float] = None, agents: Optional[dict] = None) -> str:
    keep = ("id", "type", "value", "action", "verdict", "fleet_id", "reason", "expires")
    doc = {"generated": round(time.time() if now is None else now, 3),
           "edge_client_key": EDGE_CLIENT_KEY,
           "indicators": [{k: i.get(k) for k in keep} for i in items]}
    if agents is not None:
        doc["agents"] = agents          # know-your-agent 3.6
    return json.dumps(doc, separators=(",", ":"))


def as_csv(items: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["id", "type", "value", "action", "fleet_id", "expires"])
    for i in items:
        w.writerow([i["id"], i["type"], i["value"], i["action"], i.get("fleet_id") or "", i["expires"]])
    return buf.getvalue()


def _nginx_str(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ") + '"'


def as_nginx(items: list[dict], now: Optional[float] = None) -> str:
    """`map` and `geo` blocks for the http context. The first two maps are
    unchanged since R6 (1 on a match: challenge when either is 1). After them,
    per-indicator actions: `$shield_agd_ip` (a geo on $remote_addr, so set
    real_ip behind a CDN), `$shield_agd_shs_action`, `$shield_agd_client_action`,
    each "" or one of challenge, block, log."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if now is None else now))
    out = [f"# Shield AI agent detection indicators, generated {stamp}, {len(items)} entries",
           "map $cookie__shs $shield_agd_shs {", "    default 0;"]
    out += [f"    {_nginx_str(i['value'])} 1;" for i in items if i["type"] == "shs"]
    out += ["}", f'map "{EDGE_CLIENT_KEY}" $shield_agd_client {{', "    default 0;"]
    out += [f"    {_nginx_str(i['value'])} 1;" for i in items if i["type"] == "client"]
    out += ["}"]
    act = lambda i: _nginx_str(i.get("action") or "challenge")
    out += ["geo $shield_agd_ip {", '    default "";']
    # only a value that is exactly its own normalised form: nothing else reaches nginx unquoted
    out += [f"    {i['value']} {act(i)};" for i in items
            if i["type"] == "ip" and ip_value(str(i["value"]).split("/")[0]) == i["value"]]
    out += ["}", "map $cookie__shs $shield_agd_shs_action {", '    default "";']
    out += [f"    {_nginx_str(i['value'])} {act(i)};" for i in items if i["type"] == "shs"]
    out += ["}", f'map "{EDGE_CLIENT_KEY}" $shield_agd_client_action {{', '    default "";']
    out += [f"    {_nginx_str(i['value'])} {act(i)};" for i in items if i["type"] == "client"]
    out += ["}", ""]
    return "\n".join(out)


# ── fleet bookkeeping for the worker ─────────────────────────────────


def _json_r(name: str):
    from core.agent_detection import hot_store
    return _rh() if hot_store.json_class(name) == "hot" else _rc()


def get_json(tenant: str, name: str, default):
    r, k = _json_r(name), f"agd:{tenant}:{name}"
    raw = _mem.get(k) if r is None else _d(r.get(k))
    try:
        return json.loads(raw) if raw else default
    except ValueError:
        return default


def set_json(tenant: str, name: str, value) -> None:
    r, k = _json_r(name), f"agd:{tenant}:{name}"
    if r is None:
        _mem[k] = json.dumps(value)
    else:
        r.set(k, json.dumps(value))


# ── feed tokens ──────────────────────────────────────────────────────


def _sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def mint_token(tenant: str, label: str = "") -> tuple[dict, str]:
    """(record, token). The token is shown once; only its sha256 is kept."""
    have = list_tokens(tenant)
    if len(have) >= MAX_FEED_TOKENS:
        raise OverflowError(f"at most {MAX_FEED_TOKENS} feed tokens; delete one first")
    token = FEED_TOKEN_PREFIX + secrets.token_urlsafe(32)
    tid = "ft_" + secrets.token_hex(6)
    rec = {"id": tid, "label": (label or "")[:80], "created": int(time.time()), "hint": token[-4:]}
    data = json.dumps({**rec, "sha": _sha(token)})
    r = _rc()
    if r is None:
        _mem[f"agd:feedtoken:{_sha(token)}"] = json.dumps({"tenant": tenant, "id": tid})
        _mem.setdefault(f"agd:{tenant}:feedtokens", {})[tid] = data
    else:
        r.set(f"agd:feedtoken:{_sha(token)}", json.dumps({"tenant": tenant, "id": tid}))
        r.hset(f"agd:{tenant}:feedtokens", tid, data)
    return rec, token


def list_tokens(tenant: str) -> list[dict]:
    r, k = _rc(), f"agd:{tenant}:feedtokens"
    raw = _mem.get(k, {}) if r is None else (r.hgetall(k) or {})
    out = []
    for v in raw.values():
        rec = json.loads(_d(v))
        rec.pop("sha", None)
        out.append(rec)
    return sorted(out, key=lambda x: x["created"])


def delete_token(tenant: str, tid: str) -> bool:
    r, k = _rc(), f"agd:{tenant}:feedtokens"
    raw = _mem.get(k, {}).get(tid) if r is None else r.hget(k, tid)
    if not raw:
        return False
    sha = json.loads(_d(raw))["sha"]
    if r is None:
        _mem[k].pop(tid, None)
        _mem.pop(f"agd:feedtoken:{sha}", None)
    else:
        r.hdel(k, tid)
        r.delete(f"agd:feedtoken:{sha}")
    return True


def resolve_token(token: str) -> Optional[str]:
    """The tenant a feed token belongs to, or None."""
    if not isinstance(token, str) or not token.startswith(FEED_TOKEN_PREFIX) or len(token) > 100:
        return None
    r, k = _rc(), f"agd:feedtoken:{_sha(token)}"
    raw = _mem.get(k) if r is None else _d(r.get(k))
    try:
        return json.loads(raw)["tenant"] if raw else None
    except (ValueError, KeyError):
        return None


def _reset_memory_for_tests() -> None:
    with _lock:
        _mem.clear()
