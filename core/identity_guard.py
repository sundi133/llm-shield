"""Identity policy layers on the guard path (docs/specs/identity-policy-layers.md, task 3).

For a laptop's device-key call on ``/guardrails/input`` or ``/guardrails/file``,
work out who is signed in and run their layered policy:

1. the device id, from the key's metadata (never a header);
2. the device's latest heartbeat (``device_seen``): its console user, active
   sessions and fleet;
3. the user: ``X-Shield-User`` when that laptop reported it, else the console
   user, else the only active session, else nobody;
4. the user's chain (``id_chain``, written off path by the directory sync thread),
   plus the fleet's assignments;
5. the merge (core.identity_scopes, memoized per chain).

Cost: in-process dict lookups on a warm cache. Each read is cached 60 s; a cold
read is one Redis HGET run off the event loop. A failed read keeps the last good
value for up to 10 minutes, then falls back to the fleet layer. Any error
returns None, and the caller keeps the request's normal policy (never below
global).

Imports nothing from the directory package: the guard path does not load
it. Key names are repeated here; a test keeps them equal.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from typing import Callable, Optional

from core import identity_scopes as ids

log = logging.getLogger("votal.identity_guard")

PATHS = frozenset({"/guardrails/input", "/guardrails/file"})
TTL_S = 60
STALE_S = 600
DEVICE_TTL_S = 600
CACHE_MAX = 50_000

_USER_KEY = re.compile(r"^(sid:S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}|local:[A-Za-z0-9._-]{1,64})$")
_MISS = object()


def k_seen(t: str) -> str:
    return f"device_seen:{t}"


def k_chain(t: str) -> str:
    return f"id_chain:{t}"


# Dev and tests run without Redis: the stores that own these hashes register
# their in-memory readers here, so this module never imports them.
_memory_readers: dict[str, Callable[[str, str], Optional[str]]] = {}


def register_memory_reader(prefix: str, fn: Callable[[str, str], Optional[str]]) -> None:
    _memory_readers[prefix] = fn


class _Cache:
    """key -> (fetched_at, value). Fresh for TTL; served stale up to STALE when
    a refresh fails."""

    def __init__(self, ttl: int):
        self.ttl = ttl
        self.d: dict = {}

    def fresh(self, key):
        hit = self.d.get(key)
        if hit and time.time() - hit[0] < self.ttl:
            return hit[1]
        return _MISS

    def stale(self, key):
        hit = self.d.get(key)
        if hit and time.time() - hit[0] < STALE_S:
            return hit[1]
        return _MISS

    def put(self, key, value) -> None:
        if len(self.d) >= CACHE_MAX:
            self.d.clear()
        self.d[key] = (time.time(), value)


_devices = _Cache(DEVICE_TTL_S)
_seen = _Cache(TTL_S)
_chains = _Cache(TTL_S)


def reset() -> None:
    for c in (_devices, _seen, _chains):
        c.d.clear()


def _hget(key: str, field: str) -> Optional[str]:
    from storage import tenant_store
    r = tenant_store._get_redis()
    if r is None:
        reader = _memory_readers.get(key.split(":", 1)[0])
        return reader(key, field) if reader else None
    v = r.hget(key, field)
    if v is None:
        return None
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)


def _hmget(key: str, fields: list[str]) -> list[Optional[str]]:
    """Several fields in one round trip, in order; None where absent. The
    same call on redis-py and upstash_redis (both take ``hmget(key, *fields)``).
    For the people-set endpoint (docs/specs/identity-ai-access-exceptions.md
    §4.1), never the guard path."""
    if not fields:
        return []
    from storage import tenant_store
    r = tenant_store._get_redis()
    if r is None:
        reader = _memory_readers.get(key.split(":", 1)[0])
        return [reader(key, f) if reader else None for f in fields]
    raw = r.hmget(key, *fields) or []
    raw = list(raw) + [None] * (len(fields) - len(raw))
    return [None if v is None else (v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray))
                                    else str(v)) for v in raw[:len(fields)]]


def _json(v: Optional[str]) -> Optional[dict]:
    if not v:
        return None
    try:
        out = json.loads(v)
    except (TypeError, ValueError):
        return None
    return out if isinstance(out, dict) else None


def _device_id(api_key: str) -> Optional[str]:
    from storage.tenant_store import key_metadata_by_hash
    meta = key_metadata_by_hash(hashlib.sha256(api_key.encode()).hexdigest()) or {}
    did = meta.get("device_id")
    return did if isinstance(did, str) and did else None


async def _cached(cache: _Cache, key, load: Callable[[], object]):
    """The cached value, else load it off the event loop. On a failed load,
    the last value within STALE_S, else _MISS."""
    hit = cache.fresh(key)
    if hit is not _MISS:
        return hit
    try:
        value = await asyncio.to_thread(load)
    except Exception:       # noqa: BLE001 - keep the last good value
        log.warning("identity policy read failed; using the last good value", exc_info=True)
        return cache.stale(key)
    cache.put(key, value)
    return value


def pick_user(header_key: str, seen: dict) -> Optional[str]:
    """The user a policy may name: the header's user if this laptop reported
    them (console or an active session), else the console user, else the only
    active session. None when nobody (or several) are signed in."""
    console = (seen.get("console_user") or {}).get("key")
    active = [s.get("key") for s in seen.get("sessions") or ()
              if isinstance(s, dict) and s.get("state") == "active" and s.get("key")]
    if header_key and _USER_KEY.match(header_key) and header_key in ({console} | set(active)):
        return header_key
    if console:
        return console
    if len(active) == 1:
        return active[0]
    return None


async def resolve(request, tenant_id: str, tenant_config: dict, api_key: str):
    """(config, decision) for a device call, or None to leave the request to
    the normal header and global selection."""
    ident = ids.identity_config(tenant_config)
    if ident is None:
        return None
    try:
        device_id = await _cached(_devices, api_key[-24:] + api_key[:8], lambda: _device_id(api_key))
        if not device_id or device_id is _MISS:
            return None
        seen = await _cached(_seen, (tenant_id, device_id),
                             lambda: _json(_hget(k_seen(tenant_id), device_id)) or {})
        seen = seen if isinstance(seen, dict) else {}
        header = (request.headers.get("x-shield-user") or "").strip()
        user = pick_user(header, seen)
        stored: list = []
        if user and user.startswith("sid:"):
            rec = await _cached(_chains, (tenant_id, user),
                                lambda: _json(_hget(k_chain(tenant_id), user)) or {})
            stored = (rec or {}).get("chain") or [] if rec is not _MISS else []
        fleet = str(seen.get("fleet") or "")
        links = list(ids.chain_for(ident.get("assignments") or [], fleet=fleet)) if fleet else []
        links += [tuple(l) for l in stored if isinstance(l, (list, tuple))]
        config, decision = ids.effective(tenant_config, links)
        if config is None or decision is None:
            return None
        return config, decision
    except Exception:       # noqa: BLE001 - the normal policy, never an error
        log.warning("identity policy selection failed; using the normal policy", exc_info=True)
        return None
