"""Per-user identity policy chains (docs/specs/identity-policy-layers.md, 3.2).

For every directory user, the team policies assigned to their department,
their groups (transitively) and to them, in precedence order. Fleet is left
out: it comes from the device at request time, so moving a laptop needs no
recompute.

Admin plane only. A recompute rebuilds ``id_chain:{t}`` into a scratch hash
and renames it over the old one, so the guard path (task 3) reads the old or
the new chains, never half of them. It is queued by a sync run, a CSV import
and an assignment write, and drained by the directory sync thread.

Only SID join keys are written: a UPN is what the laptop claims, so it never
selects a policy (section 5, Trust).
"""

from __future__ import annotations

import logging
import time
from typing import Optional

from core.directory import store as st

log = logging.getLogger("votal.directory.chains")

QUEUE_KEY = "id_recompute"
LOCK_TTL_S = 900
PAGE = 1000


def lock_key(t: str) -> str:
    return f"id_chain_lock:{t}"


def build_key(t: str) -> str:
    return f"id_chain_build:{t}"


def request(t: str) -> None:
    """Queue a recompute for the next sync-thread tick. Never raises."""
    try:
        st.sadd(QUEUE_KEY, t)
    except Exception:       # noqa: BLE001
        log.warning("identity chains: could not queue %s", t, exc_info=True)


def _identity(t: str) -> Optional[dict]:
    from storage.tenant_store import get_tenant
    scopes = (get_tenant(t) or {}).get("policy_scopes")
    ident = scopes.get("identity") if isinstance(scopes, dict) else None
    return ident if isinstance(ident, dict) and ident.get("enabled") else None


def _personal(assignments: list) -> list:
    """Assignments a chain can carry (everything but fleet)."""
    return [a for a in assignments or () if isinstance(a, dict)
            and (a.get("target") or {}).get("type") in ("dept", "group", "user")]


def chain_of(t: str, user: dict, assignments: list) -> list[list]:
    """The user's links, without fleet: [[layer, rule, priority], ...]."""
    from core import identity_scopes as ids
    wants_groups = any((a.get("target") or {}).get("type") == "group" for a in assignments)
    groups = st.transitive(t, list(user.get("groups") or [])) if wants_groups else []
    chain = ids.chain_for(assignments, dept=str(user.get("department") or ""),
                          groups=groups, user=str(user.get("id") or ""))
    return [list(link) for link in chain]


def sid_keys(user: dict) -> list[str]:
    return [k for k in st.join_keys(user) if k.startswith("sid:")]


def recompute(t: str, now: Optional[int] = None) -> dict:
    """Rebuild the tenant's chains. Returns the meta written."""
    started = time.time()
    now = int(now or started)
    ident = _identity(t)
    assignments = _personal((ident or {}).get("assignments"))
    if not ident or not assignments or not st.has_directory(t):
        st.delete(st.k_chain(t), build_key(t))
        meta = {"at": now, "users": 0, "stored": 0, "ms": 0, "v": int(time.time() * 1000)}
        st.set_json(st.k_chain_meta(t), meta)
        return meta
    st.delete(build_key(t))
    users = stored = 0
    cursor = 0
    while True:
        cursor, page = st.hscan(st.k_users(t), cursor, PAGE)
        batch: dict[str, dict[str, list]] = {}
        for oid, u in page.items():
            users += 1
            u = {**u, "id": u.get("id") or oid}
            chain = chain_of(t, u, assignments)
            if chain:
                for k in sid_keys(u):
                    batch.setdefault(k, {})[oid] = chain
        if batch:
            # A SID two users claim keeps its first owner (2b section 3.1):
            # dir_keys says who that is.
            owners = dict(zip(batch, st.hmget_str(st.k_keys(t), list(batch))))
            keep = {k: {"chain": by[owners[k]]} for k, by in batch.items() if owners.get(k) in by}
            st.hset_many(build_key(t), keep)
            stored += len(keep)
        if int(cursor) == 0:
            break
    st.rename(build_key(t), st.k_chain(t))
    meta = {"at": now, "users": users, "stored": stored,
            "ms": int((time.time() - started) * 1000), "v": int(time.time() * 1000)}
    st.set_json(st.k_chain_meta(t), meta)
    return meta


def drain(now: Optional[int] = None) -> int:
    """Recompute every queued tenant, one replica each. Returns how many ran."""
    n = 0
    try:
        queued = sorted(st.smembers(QUEUE_KEY))
    except Exception:       # noqa: BLE001
        log.warning("identity chains: could not read the queue", exc_info=True)
        return 0
    for t in queued:
        if not st.take_lock(lock_key(t), LOCK_TTL_S):
            continue
        try:
            st.srem(QUEUE_KEY, t)        # a write during the run queues it again
            recompute(t, now)
            n += 1
        except Exception:   # noqa: BLE001 - one tenant must not stop the rest
            log.warning("identity chains: tenant %s failed", t, exc_info=True)
            request(t)
        finally:
            st.release_lock(lock_key(t))
    return n


def get(t: str, key: str) -> Optional[list]:
    """A laptop key's stored chain (for the portal and tests)."""
    got = st.hmget(st.k_chain(t), [key])
    rec = got[0] if got else None
    return rec.get("chain") if rec else None


def meta(t: str) -> dict:
    return st.get_json(st.k_chain_meta(t)) or {}
