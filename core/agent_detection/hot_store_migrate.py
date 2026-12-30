"""Move agent detection's hot keys between the shared Redis and the AGD store.

docs/specs/agd-separate-redis.md 4.4 and 5.2 to 5.4 (operator tool, task 4).

    python -m core.agent_detection.hot_store_migrate plan          [--tenant T] [--reverse]
    python -m core.agent_detection.hot_store_migrate copy          [--tenant T] [--reverse] --apply
    python -m core.agent_detection.hot_store_migrate purge-shared  [--tenant T] --apply

Run it from the admin image with both stores configured (the shared Redis as
today, plus SHIELD_AGD_REDIS_URL or the SHIELD_AGD_UPSTASH_REDIS_REST_* pair).
`plan` is the default and only reads. Nothing writes without --apply.

- copy: the small, long-lived hot state a user would miss (sessions, fleets,
  daily counters, indicators, revoked ids, proof addresses, human networks,
  notification dedupe) from the shared Redis to the AGD store, keeping each
  key's TTL and replacing what the AGD store had. --reverse copies back, for a
  rollback. Not copied: the beacon and summary streams, trap codes (no index),
  the worker cursor and lock (section 5.3 says what that costs).
- purge-shared: deletes the hot families from the shared Redis once the AGD
  store has them, so the shared Redis gets the memory back. Refuses unless this
  process is split and the AGD store answers PING. Config keys are never
  touched; every key is checked against hot_store's routing table first.

Keys are found from the per-tenant indexes, never a keyspace SCAN. The copy
reads and writes by type (string, hash, sorted set, list, set), so it works on
both clients; the Upstash REST API has no DUMP/RESTORE.
"""
from __future__ import annotations

import argparse
import sys
import time
from typing import Iterable, Optional

from core.agent_detection import hot_store, sitekeys, stream, summaries

FIXED = ("sessions", "fleets", "indicators", "ind", "proofips", "revoked", "humannets",
         "fleet_sigs", "fleets_published", "notify_state", "notify_queue", "notify_count")
PURGE_ONLY = ("beacons", "requests", "cursor:beacons", "worker_lock")
STATS_DAYS = 35
CHUNK = 500


def _d(v):
    return v.decode() if isinstance(v, (bytes, bytearray)) else v


def _upstash(r) -> bool:
    return stream._is_upstash(r)


def _members(r, key: str) -> list[str]:
    return [_d(x) for x in (r.zrange(key, 0, -1) or [])]


def keys_for(r, tenant: str, purge: bool = False, now: Optional[float] = None) -> list[str]:
    """The tenant's hot keys on `r`, from its indexes. With purge, the streams,
    cursor and lock too (they are deleted, never copied)."""
    p = f"agd:{tenant}:"
    out = [p + n for n in FIXED]
    for shs in _members(r, p + "sessions"):
        out += [p + f"sess:{shs}", p + f"ntf:{shs}"]
    for fid in _members(r, p + "fleets"):
        out += [p + f"fleet:{fid}", p + f"ntf:fleet:{fid}"]
    for shs in _members(r, p + "proofips"):
        out.append(p + f"proofip:{shs}")
    now = time.time() if now is None else now
    out += [p + "stats:" + time.strftime("%Y%m%d", time.gmtime(now - i * 86_400)) for i in range(STATS_DAYS)]
    if purge:
        out += [stream.key(tenant), summaries.key(tenant)] + [p + n for n in PURGE_ONLY[2:]]
    seen, keep = set(), []
    for k in out:
        if k not in seen:
            seen.add(k)
            keep.append(k)
    bad = [k for k in keep if hot_store.key_class(k) != "hot"]
    if bad:                                     # the routing table is the safety net for purge
        raise RuntimeError(f"not hot keys, refusing: {bad[:5]}")
    return keep


def _type(r, key: str) -> str:
    return _d(r.type(key)) or "none"


def _pairs(raw) -> list[tuple[str, float]]:
    out = []
    for x in raw or []:
        m, s = (x[0], x[1]) if isinstance(x, (list, tuple)) else (x, None)
        out.append((_d(m), float(s)))
    return out


def copy_key(src, dst, key: str) -> Optional[str]:
    """Copy one key with its TTL, replacing it on dst. Returns its type, or
    None when src has no such key. Streams are refused (never copied)."""
    t = _type(src, key)
    if t == "none":
        return None
    if t == "stream":
        raise ValueError(f"{key}: streams are not copied")
    ttl = src.pttl(key)
    ttl = int(ttl) if ttl is not None else -1
    if t == "string":
        val = src.get(key)
        dst.delete(key)
        dst.set(key, _d(val))
    elif t == "hash":
        h = {_d(k): _d(v) for k, v in (src.hgetall(key) or {}).items()}
        dst.delete(key)
        items = list(h.items())
        for i in range(0, len(items), CHUNK):
            part = dict(items[i:i + CHUNK])
            if _upstash(dst):
                dst.hset(key, values=part)
            else:
                dst.hset(key, mapping=part)
    elif t == "zset":
        pairs = _pairs(src.zrange(key, 0, -1, withscores=True))
        dst.delete(key)
        for i in range(0, len(pairs), CHUNK):
            dst.zadd(key, dict(pairs[i:i + CHUNK]))
    elif t == "list":
        vals = [_d(x) for x in (src.lrange(key, 0, -1) or [])]
        dst.delete(key)
        for i in range(0, len(vals), CHUNK):
            dst.rpush(key, *vals[i:i + CHUNK])
    elif t == "set":
        vals = [_d(x) for x in (src.smembers(key) or [])]
        dst.delete(key)
        for i in range(0, len(vals), CHUNK):
            dst.sadd(key, *vals[i:i + CHUNK])
    else:
        raise ValueError(f"{key}: type {t} is not handled")
    if ttl > 0:
        dst.pexpire(key, ttl)
    return t


def _delete(r, keys: list[str]) -> int:
    n = 0
    for i in range(0, len(keys), 100):
        part = keys[i:i + 100]
        n += int((r.delete(*part) if _upstash(r) else r.unlink(*part)) or 0)
    return n


def _stores(reverse: bool = False):
    """(source, destination). Refuses unless split and the AGD store answers."""
    if not hot_store.split():
        raise SystemExit("not split: set SHIELD_AGD_REDIS_URL (or the Upstash pair) in this process first")
    shared, agd = hot_store.config(), hot_store.hot()
    if shared is None:
        raise SystemExit("no shared Redis configured")
    if not agd.ping():
        raise SystemExit("the AGD store did not answer PING")
    return (agd, shared) if reverse else (shared, agd)


def _tenants(shared, only: Optional[str]) -> list[str]:
    return [only] if only else sitekeys.tag_tenants()


def run(command: str, tenant: Optional[str] = None, reverse: bool = False, apply: bool = False,
        out=print, now: Optional[float] = None) -> dict:
    src, dst = _stores(reverse)
    shared = dst if reverse else src
    report = {"command": command, "apply": apply, "reverse": reverse, "tenants": {}}
    for t in _tenants(hot_store.config(), tenant):
        if command == "purge-shared":
            keys = [k for k in keys_for(shared, t, purge=True, now=now) if _type(shared, k) != "none"]
            removed = _delete(shared, keys) if apply else 0
            report["tenants"][t] = {"keys": len(keys), "removed": removed}
            out(f"{t}: {len(keys)} hot keys on the shared Redis" + (f", removed {removed}" if apply else
                                                                    " (dry run: add --apply)"))
            continue
        keys = keys_for(src, t, now=now)
        found = {}
        for k in keys:
            ty = copy_key(src, dst, k) if (command == "copy" and apply) else (_type(src, k))
            if ty and ty != "none":
                found[ty] = found.get(ty, 0) + 1
        n = sum(found.values())
        report["tenants"][t] = {"keys": n, "by_type": found, "copied": n if (command == "copy" and apply) else 0}
        verb = "copied" if (command == "copy" and apply) else "would copy"
        out(f"{t}: {verb} {n} keys {found}" + ("" if apply or command == "plan" else " (dry run: add --apply)"))
    return report


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m core.agent_detection.hot_store_migrate",
                                 description="Copy or purge agent detection hot keys (agd-separate-redis spec 4.4).")
    ap.add_argument("command", nargs="?", default="plan", choices=("plan", "copy", "purge-shared"))
    ap.add_argument("--tenant", default=None)
    ap.add_argument("--reverse", action="store_true", help="copy from the AGD store back to the shared Redis")
    ap.add_argument("--apply", action="store_true", help="write; without it nothing changes")
    a = ap.parse_args(list(argv) if argv is not None else None)
    if a.command == "purge-shared" and a.reverse:
        ap.error("purge-shared has no --reverse")
    run(a.command, a.tenant, a.reverse, a.apply)
    return 0


if __name__ == "__main__":
    sys.exit(main())
