"""The tenant's copy of its directory (docs/specs/directory-ad-sync.md, section 3).

    dir_source:{t}     STRING JSON  the connection, never its secret
    dir_secret:{t}     STRING       the Entra client secret when the vault is off
    dir_users:{t}      HASH  object id -> user record (JSON)
    dir_keys:{t}       HASH  join key (sid:..., upn:..., mail:...) -> object id
    dir_groups:{t}     HASH  group id -> {id, name, parents, members_n, src}
    dir_meta:{t}       STRING JSON  status, last syncs, counts, last error
    dir_cursor:{t}     STRING JSON  where an unfinished sync resumes
    dir_dept:{t}       HASH  department -> user count
    dir_idx:{t}        ZSET  "{term} {object id}" (name, UPN, mail, account; lowercased)
    dir_dept_idx:{t}   ZSET  "{department lowercased} {object id}"

Every key carries the tenant id the caller's credential resolved to; nothing is
shared between tenants. Admin plane and read routes only: nothing on the guard
path imports this module.
"""

from __future__ import annotations

import json
import os
import re
import struct
import threading
import time
import uuid
from typing import Iterable, Optional

USERS_MAX = 100_000
GROUPS_MAX = 20_000
DIRECT_GROUPS_MAX = 1_000
TRANSITIVE_MAX = 2_000
REMOVED_KEEP_S = 30 * 86400
BATCH = 500
FIELD_MAX = 128
GRAPH_CACHE_S = 60.0
#: Above every UTF-8 string, so a prefix range covers names in any script.
LEX_MAX = chr(0x10FFFF)

#: The same shapes the device store accepts (core/dlp/devices.py USER_KEY, _UPN).
_SID = re.compile(r"^S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}$")
_UPN = re.compile(r"^[^@\s\\/]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}$")
_GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")

#: Fields a user record may carry; anything else from a source is dropped.
USER_FIELDS = ("id", "upn", "mail", "display", "department", "title", "enabled", "sid",
               "sam", "domain", "groups", "src", "updated", "removed_at", "sync")


class DirectoryError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def enabled() -> bool:
    """SHIELD_DIRECTORY=off stops the sync and the enrichment on this plane."""
    return os.environ.get("SHIELD_DIRECTORY", "on").strip().lower() not in ("off", "0", "false", "no")


# ── keys ─────────────────────────────────────────────────────────────

def k_source(t: str) -> str: return f"dir_source:{t}"
def k_secret(t: str) -> str: return f"dir_secret:{t}"
def k_users(t: str) -> str: return f"dir_users:{t}"
def k_keys(t: str) -> str: return f"dir_keys:{t}"
def k_groups(t: str) -> str: return f"dir_groups:{t}"
def k_meta(t: str) -> str: return f"dir_meta:{t}"
def k_cursor(t: str) -> str: return f"dir_cursor:{t}"
def k_dept(t: str) -> str: return f"dir_dept:{t}"
def k_idx(t: str) -> str: return f"dir_idx:{t}"
def k_dept_idx(t: str) -> str: return f"dir_dept_idx:{t}"
# Identity policy chains (docs/specs/identity-policy-layers.md section 3.2).
def k_chain(t: str) -> str: return f"id_chain:{t}"
def k_chain_meta(t: str) -> str: return f"id_chain_ver:{t}"


def all_keys(t: str) -> list[str]:
    return [k(t) for k in (k_source, k_secret, k_users, k_keys, k_groups, k_meta, k_cursor,
                           k_dept, k_idx, k_dept_idx, k_chain, k_chain_meta)]


# ── storage primitives (Redis, or memory in dev and tests) ───────────

_mem_str: dict[str, str] = {}
_mem_hash: dict[str, dict[str, str]] = {}
_mem_z: dict[str, set] = {}
_mem_lock = threading.Lock()


def _r():
    from storage import tenant_store
    return tenant_store._get_redis()


def reset_memory() -> None:
    with _mem_lock:
        _mem_str.clear()
        _mem_hash.clear()
        _mem_z.clear()
        _mem_sets.clear()
        _mem_locks.clear()
    _graph_cache.clear()
    _has_cache.clear()


def _dec(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)


def _load(v) -> Optional[dict]:
    if v is None:
        return None
    try:
        out = json.loads(_dec(v))
    except (ValueError, TypeError):
        return None
    return out if isinstance(out, dict) else None


def _dump(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def _chunks(items: list, n: int = BATCH):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def get_str(key: str) -> Optional[str]:
    r = _r()
    v = _mem_str.get(key) if r is None else r.get(key)
    return None if v is None else _dec(v)


def set_str(key: str, value: str) -> None:
    r = _r()
    if r is None:
        _mem_str[key] = value
    else:
        r.set(key, value)


def get_json(key: str) -> Optional[dict]:
    return _load(get_str(key))


def set_json(key: str, value: dict) -> None:
    set_str(key, _dump(value))


def delete(*keys: str) -> None:
    r = _r()
    if r is None:
        with _mem_lock:
            for k in keys:
                _mem_str.pop(k, None)
                _mem_hash.pop(k, None)
                _mem_z.pop(k, None)
        return
    if keys:
        r.delete(*keys)


def hmget(key: str, fields: list[str]) -> list[Optional[dict]]:
    """JSON values of several fields, in order; None where absent."""
    if not fields:
        return []
    out: list[Optional[dict]] = []
    r = _r()
    for part in _chunks(list(fields)):
        raw = ([_mem_hash.get(key, {}).get(f) for f in part] if r is None
               else (r.hmget(key, *part) or []))
        out.extend(_load(v) for v in raw)
    return out


def hmget_str(key: str, fields: list[str]) -> list[Optional[str]]:
    if not fields:
        return []
    out: list[Optional[str]] = []
    r = _r()
    for part in _chunks(list(fields)):
        raw = ([_mem_hash.get(key, {}).get(f) for f in part] if r is None
               else (r.hmget(key, *part) or []))
        out.extend(None if v is None else _dec(v) for v in raw)
    return out


def hset_many(key: str, mapping: dict) -> None:
    """Several fields in batches of BATCH. upstash_redis takes `values=`,
    redis-py `mapping=`."""
    if not mapping:
        return
    items = [(f, _dump(v)) for f, v in mapping.items()]
    r = _r()
    if r is None:
        with _mem_lock:
            _mem_hash.setdefault(key, {}).update(items)
        return
    upstash = "upstash" in type(r).__module__
    for part in _chunks(items):
        if upstash:
            r.hset(key, values=dict(part))
        else:
            r.hset(key, mapping=dict(part))


def rename(src: str, dst: str) -> None:
    """Move a hash over another at once (readers see the old or the new one).
    An empty or missing `src` deletes `dst`."""
    r = _r()
    if r is None:
        with _mem_lock:
            h = _mem_hash.pop(src, None)
            if h:
                _mem_hash[dst] = h
            else:
                _mem_hash.pop(dst, None)
        return
    if not r.exists(src):
        r.delete(dst)
        return
    r.rename(src, dst)


def hdel_many(key: str, fields: Iterable[str]) -> None:
    fields = list(fields)
    if not fields:
        return
    r = _r()
    if r is None:
        with _mem_lock:
            h = _mem_hash.get(key, {})
            for f in fields:
                h.pop(f, None)
        return
    for part in _chunks(fields):
        r.hdel(key, *part)


def hgetall_str(key: str) -> dict[str, str]:
    r = _r()
    raw = dict(_mem_hash.get(key, {})) if r is None else (r.hgetall(key) or {})
    return {_dec(k): _dec(v) for k, v in raw.items()}


def hgetall(key: str) -> dict[str, dict]:
    out = {}
    for k, v in hgetall_str(key).items():
        d = _load(v)
        if d is not None:
            out[k] = d
    return out


def hscan(key: str, cursor: int, count: int) -> tuple[int, dict[str, dict]]:
    r = _r()
    if r is None:
        fields = sorted(_mem_hash.get(key, {}))
        page = fields[cursor:cursor + count]
        nxt = cursor + count if cursor + count < len(fields) else 0
        return nxt, {f: d for f in page if (d := _load(_mem_hash[key].get(f))) is not None}
    nxt, raw = r.hscan(key, cursor, count=count)
    return int(nxt), {_dec(k): d for k, v in (raw or {}).items() if (d := _load(v)) is not None}


def hincr(key: str, field: str, n: int) -> int:
    r = _r()
    if r is None:
        with _mem_lock:
            h = _mem_hash.setdefault(key, {})
            v = int(h.get(field, "0")) + n
            h[field] = str(v)
            return v
    return int(r.hincrby(key, field, n))


def zadd(key: str, members: Iterable[str]) -> None:
    members = list(members)
    if not members:
        return
    r = _r()
    if r is None:
        with _mem_lock:
            _mem_z.setdefault(key, set()).update(members)
        return
    for part in _chunks(members):
        r.zadd(key, {m: 0 for m in part})


def zrem(key: str, members: Iterable[str]) -> None:
    members = list(members)
    if not members:
        return
    r = _r()
    if r is None:
        with _mem_lock:
            z = _mem_z.get(key, set())
            for m in members:
                z.discard(m)
        return
    for part in _chunks(members):
        r.zrem(key, *part)


def zlex(key: str, lo: str, hi: str, count: int) -> list[str]:
    """Up to count members in [lo, hi] (ZRANGEBYLEX bounds), lexical order."""
    r = _r()
    if r is None:
        def inside(m: str) -> bool:
            above = lo == "-" or (m > lo[1:] if lo[0] == "(" else m >= lo[1:])
            below = hi == "+" or (m < hi[1:] if hi[0] == "(" else m <= hi[1:])
            return above and below
        return [m for m in sorted(_mem_z.get(key, set())) if inside(m)][:count]
    try:
        v = r.zrangebylex(key, lo, hi, offset=0, count=count)       # upstash_redis
    except TypeError:
        v = r.zrangebylex(key, lo, hi, start=0, num=count)          # redis-py
    return [_dec(m) for m in (v or [])]


_mem_sets: dict[str, set] = {}
_mem_locks: dict[str, float] = {}


def sadd(key: str, member: str) -> None:
    r = _r()
    if r is None:
        _mem_sets.setdefault(key, set()).add(member)
    else:
        r.sadd(key, member)


def srem(key: str, member: str) -> None:
    r = _r()
    if r is None:
        _mem_sets.get(key, set()).discard(member)
    else:
        r.srem(key, member)


def smembers(key: str) -> set:
    r = _r()
    if r is None:
        return set(_mem_sets.get(key, set()))
    return {_dec(m) for m in (r.smembers(key) or [])}


def take_lock(key: str, ttl: int) -> bool:
    """SET NX EX: True for the one caller that gets it until it expires."""
    r = _r()
    if r is None:
        with _mem_lock:
            now = time.time()
            if _mem_locks.get(key, 0) > now:
                return False
            _mem_locks[key] = now + ttl
            return True
    return bool(r.set(key, "1", nx=True, ex=int(ttl)))


def release_lock(key: str) -> None:
    r = _r()
    if r is None:
        _mem_locks.pop(key, None)
    else:
        r.delete(key)


# ── values ───────────────────────────────────────────────────────────


def clean(v, n: int = FIELD_MAX) -> str:
    """Printable, single-line, at most n characters."""
    s = "".join(ch for ch in str(v or "") if ch.isprintable())
    return s.strip()[:n]


def valid_sid(s) -> bool:
    return isinstance(s, str) and bool(_SID.match(s))


def valid_upn(s) -> bool:
    return isinstance(s, str) and bool(_UPN.match(s))


def entra_sid(object_id: str) -> str:
    """The SID Windows gives a cloud user on an Entra-joined device:
    S-1-12-1 and the object id's 16 bytes (as .NET's Guid.ToByteArray lays them
    out) read as four little-endian 32-bit words."""
    a, b, c, d = struct.unpack("<IIII", uuid.UUID(object_id).bytes_le)
    return f"S-1-12-1-{a}-{b}-{c}-{d}"


def join_keys(u: dict) -> list[str]:
    """The keys a laptop-reported user can be matched on, strongest first."""
    keys = []
    if valid_sid(u.get("sid")):
        keys.append(f"sid:{u['sid']}")
    if u.get("src") == "entra" and _GUID.match(str(u.get("id") or "")):
        keys.append(f"sid:{entra_sid(u['id'])}")
    if valid_upn(u.get("upn")):
        keys.append(f"upn:{u['upn'].lower()}")
    if valid_upn(u.get("mail")):
        keys.append(f"mail:{u['mail'].lower()}")
    return keys


def index_terms(u: dict) -> set:
    terms = set()
    for v in (u.get("display"), u.get("upn"), u.get("mail"), u.get("sam")):
        v = clean(v).lower()
        if v:
            terms.add(v)
    if u.get("sam") and u.get("domain"):
        terms.add(clean(f"{u['domain']}\\{u['sam']}").lower())
    return terms


def public_user(u: dict) -> dict:
    out = {k: u[k] for k in ("id", "upn", "mail", "display", "department", "title", "enabled",
                             "sid", "sam", "domain", "src", "updated", "removed_at")
           if u.get(k) not in (None, "")}
    out["enabled"] = u.get("enabled", True) is not False
    out["groups_n"] = len(u.get("groups") or [])
    return out


# ── source, secret, meta ─────────────────────────────────────────────


def get_source(t: str) -> Optional[dict]:
    return get_json(k_source(t))


def put_source(t: str, rec: dict) -> None:
    set_json(k_source(t), rec)


VAULT_REF = "shield_directory_entra"
SECRET_HOST = "login.microsoftonline.com"


def set_secret(t: str, secret: str) -> str:
    """Store the Entra client secret: the vault when it is on (bound to the
    Entra token host), else Redis. Returns where it went."""
    from core.secret_vault.keyprovider import vault_enabled
    if vault_enabled():
        from storage import vault_store
        vault_store.create_vault_entry(t, VAULT_REF, secret, [SECRET_HOST])
        delete(k_secret(t))
        return "vault"
    set_str(k_secret(t), secret)
    return "redis"


def get_secret(t: str) -> str:
    from core.secret_vault.keyprovider import vault_enabled
    if vault_enabled():
        from storage import vault_store
        v = vault_store.resolve_secret_value(t, VAULT_REF)
        if v:
            return v
    return get_str(k_secret(t)) or ""


def has_secret(t: str) -> bool:
    try:
        return bool(get_secret(t))
    except Exception:       # noqa: BLE001 - a vault that cannot unwrap: no usable secret
        return False


def forget_secret(t: str) -> None:
    delete(k_secret(t))
    try:
        from core.secret_vault.keyprovider import vault_enabled
        if vault_enabled():
            from storage import vault_store
            vault_store.delete_vault_entry(t, VAULT_REF)
    except Exception:       # noqa: BLE001
        pass


def get_meta(t: str) -> dict:
    return get_json(k_meta(t)) or {}


def update_meta(t: str, **fields) -> dict:
    m = get_meta(t)
    m.update(fields)
    set_json(k_meta(t), m)
    return m


def has_directory(t: str) -> bool:
    """Whether this tenant has a directory at all (one GET, cached 60 s)."""
    now = time.time()
    hit = _has_cache.get(t)
    if hit and now - hit[0] < GRAPH_CACHE_S:
        return hit[1]
    v = bool(get_meta(t).get("users"))
    _has_cache[t] = (now, v)
    return v


_has_cache: dict[str, tuple[float, bool]] = {}


def delete_all(t: str) -> None:
    """The source, its secret and the whole copy."""
    forget_secret(t)
    delete(*all_keys(t))
    _graph_cache.pop(t, None)
    _has_cache.pop(t, None)


# ── users ────────────────────────────────────────────────────────────


def _normalize(u: dict, src: str, now: int) -> dict:
    out = {k: u[k] for k in USER_FIELDS if k in u}
    for f in ("display", "department", "title", "sam", "domain"):
        if f in out:
            out[f] = clean(out[f])
    for f in ("upn", "mail"):
        v = clean(out.get(f), 254).lower()
        out[f] = v if valid_upn(v) else ""
    if not valid_sid(out.get("sid")):
        out.pop("sid", None)
    out["enabled"] = out.get("enabled", True) is not False
    groups = [str(g)[:80] for g in (out.get("groups") or []) if g]
    out["groups"] = list(dict.fromkeys(groups))[:DIRECT_GROUPS_MAX]
    out["src"] = src
    out["updated"] = now
    return {k: v for k, v in out.items() if v not in (None, "")}


def put_users(t: str, users: list[dict], src: str) -> dict:
    """Add or replace users (each needs an `id`). Keeps dir_keys, the search
    index and the department counts in step. Returns counts."""
    now = int(time.time())
    users = [_normalize(u, src, now) for u in users if u.get("id")]
    if not users:
        return {"written": 0, "dup_keys": 0, "groups_dropped": 0}
    ids = [u["id"] for u in users]
    old = dict(zip(ids, hmget(k_users(t), ids)))
    new_keys: dict[str, str] = {}
    for u in users:
        for k in join_keys(u):
            new_keys.setdefault(k, u["id"])
    current = dict(zip(list(new_keys), hmget_str(k_keys(t), list(new_keys))))
    dup, keep_keys = 0, {}
    for k, oid in new_keys.items():
        owner = current.get(k)
        if owner and owner != oid and not k.startswith("sid:"):
            dup += 1                         # a duplicate UPN or mail keeps its first owner
            continue
        keep_keys[k] = oid
    stale_keys, idx_add, idx_rem = [], set(), set()
    dept_delta: dict[str, int] = {}
    didx_add, didx_rem = set(), set()
    by_owner: dict[str, set] = {}
    for k, o in keep_keys.items():
        by_owner.setdefault(o, set()).add(k)
    for u in users:
        prev = old.get(u["id"])
        mine = by_owner.get(u["id"], set())
        if prev:
            stale_keys += [k for k in join_keys(prev) if k not in mine]
            idx_rem |= {f"{term} {u['id']}" for term in index_terms(prev)}
            if prev.get("department") and not prev.get("removed_at"):
                dept_delta[prev["department"]] = dept_delta.get(prev["department"], 0) - 1
                didx_rem.add(f"{prev['department'].lower()} {u['id']}")
        idx_add |= {f"{term} {u['id']}" for term in index_terms(u)}
        if u.get("department") and not u.get("removed_at"):
            dept_delta[u["department"]] = dept_delta.get(u["department"], 0) + 1
            didx_add.add(f"{u['department'].lower()} {u['id']}")
    for d, n in dept_delta.items():
        if n:
            hincr(k_dept(t), d, n)
    zrem(k_dept_idx(t), didx_rem - didx_add)
    zadd(k_dept_idx(t), didx_add)
    dept_rem = {d for d, n in dept_delta.items() if n < 0}
    # Only drop a stale key this user still owns.
    if stale_keys:
        owners = hmget_str(k_keys(t), stale_keys)
        ids_set = set(ids)
        hdel_many(k_keys(t), [k for k, o in zip(stale_keys, owners) if o in ids_set
                               and keep_keys.get(k) != o])
    hset_many(k_users(t), {u["id"]: u for u in users})
    hset_many(k_keys(t), keep_keys)
    zrem(k_idx(t), idx_rem - idx_add)
    zadd(k_idx(t), idx_add)
    _prune_depts(t, dept_rem)
    _has_cache.pop(t, None)
    return {"written": len(users), "dup_keys": dup,
            "groups_dropped": sum(1 for u in users if len(u.get("groups") or []) >= DIRECT_GROUPS_MAX)}


def _prune_depts(t: str, depts: set) -> None:
    if not depts:
        return
    counts = hmget_str(k_dept(t), list(depts))
    hdel_many(k_dept(t), [d for d, n in zip(depts, counts) if n is not None and int(n) <= 0])


def mark_removed(t: str, ids: list[str], now: Optional[int] = None) -> int:
    """Flag users the directory no longer has. Their join keys stay for
    REMOVED_KEEP_S so old rows still resolve; purge_removed drops them."""
    now = int(now or time.time())
    recs = [u for u in hmget(k_users(t), ids) if u and not u.get("removed_at")]
    dept_delta: dict[str, int] = {}
    for u in recs:
        if u.get("department"):
            dept_delta[u["department"]] = dept_delta.get(u["department"], 0) - 1
        u["removed_at"] = now
    for d, n in dept_delta.items():
        hincr(k_dept(t), d, n)
    zrem(k_dept_idx(t), [f"{u['department'].lower()} {u['id']}" for u in recs if u.get("department")])
    hset_many(k_users(t), {u["id"]: u for u in recs})
    _prune_depts(t, {u["department"] for u in recs if u.get("department")})
    return len(recs)


def purge_removed(t: str, now: Optional[int] = None) -> int:
    now = int(now or time.time())
    gone = [u for u in hgetall(k_users(t)).values()
            if u.get("removed_at") and now - int(u["removed_at"]) >= REMOVED_KEEP_S]
    if not gone:
        return 0
    ids = {u["id"] for u in gone}
    keys = [k for u in gone for k in join_keys(u)]
    owners = hmget_str(k_keys(t), keys)
    hdel_many(k_keys(t), [k for k, o in zip(keys, owners) if o in ids])
    zrem(k_idx(t), [f"{term} {u['id']}" for u in gone for term in index_terms(u)])
    hdel_many(k_users(t), list(ids))
    return len(ids)


def get_users(t: str, ids: list[str]) -> dict[str, dict]:
    return {i: u for i, u in zip(ids, hmget(k_users(t), ids)) if u}


def get_user(t: str, oid: str) -> Optional[dict]:
    got = hmget(k_users(t), [oid])
    return got[0] if got else None


def counts(t: str) -> dict:
    users = disabled = removed = 0
    cursor = 0
    while True:
        cursor, page = hscan(k_users(t), cursor, 1000)
        for u in page.values():
            if u.get("removed_at"):
                removed += 1
            else:
                users += 1
                disabled += 0 if u.get("enabled", True) else 1
        if not cursor:
            break
    r = _r()
    groups = len(_mem_hash.get(k_groups(t), {})) if r is None else int(r.hlen(k_groups(t)) or 0)
    return {"users": users, "disabled": disabled, "removed": removed, "groups": groups}


def search(t: str, q: str = "", department: str = "", include_disabled: bool = True,
           limit: int = 50, cursor: str = "") -> tuple[list[dict], str]:
    """Users whose name, UPN, mail or account starts with q, or in a
    department, or (neither) every user a page at a time. Removed users are
    left out. Returns (users, next cursor or "")."""
    limit = max(1, min(int(limit), 100))
    q = clean(q).lower()
    dept = clean(department).lower()
    out: list[dict] = []
    if q or dept:
        key, prefix = (k_idx(t), q) if q else (k_dept_idx(t), dept + " ")
        lo, hi = (f"({cursor}" if cursor else f"[{prefix}"), f"[{prefix}{LEX_MAX}"
        seen: set = set()
        while True:
            members = zlex(key, lo, hi, 200)
            users = get_users(t, list({m.rsplit(" ", 1)[-1] for m in members}))
            for m in members:
                oid = m.rsplit(" ", 1)[-1]
                u = users.get(oid)
                if oid in seen or not u or u.get("removed_at") \
                        or (not include_disabled and not u.get("enabled", True)) \
                        or (q and dept and (u.get("department") or "").lower() != dept):
                    continue
                seen.add(oid)
                out.append(public_user(u))
                if len(out) >= limit:
                    return out, m
            if len(members) < 200:
                return out, ""
            lo = f"({members[-1]}"
    c = int(cursor or 0)
    while len(out) < limit:
        c, page = hscan(k_users(t), c, limit)
        for u in sorted(page.values(), key=lambda x: x.get("display", "")):
            if u.get("removed_at") or (not include_disabled and not u.get("enabled", True)):
                continue
            out.append(public_user(u))
        if not c:
            break
    return out, str(c) if c else ""


def departments(t: str) -> list[dict]:
    rows = [{"name": d, "users": int(n)} for d, n in hgetall_str(k_dept(t)).items() if int(n) > 0]
    return sorted(rows, key=lambda r: (-r["users"], r["name"].lower()))


# ── groups ───────────────────────────────────────────────────────────


def put_groups(t: str, groups: list[dict], src: str) -> int:
    now = int(time.time())
    recs = {}
    for g in groups:
        if not g.get("id"):
            continue
        recs[str(g["id"])[:80]] = {
            "id": str(g["id"])[:80], "name": clean(g.get("name")) or str(g["id"])[:80],
            "parents": list(dict.fromkeys(str(p)[:80] for p in (g.get("parents") or [])))[:DIRECT_GROUPS_MAX],
            "members_n": int(g.get("members_n") or 0), "src": src, "updated": now,
            **({"sid": g["sid"]} if valid_sid(g.get("sid")) else {}),
            **({"sync": str(g["sync"])[:40]} if g.get("sync") else {})}
    hset_many(k_groups(t), recs)
    _graph_cache.pop(t, None)
    return len(recs)


def delete_groups(t: str, ids: list[str]) -> None:
    hdel_many(k_groups(t), ids)
    _graph_cache.pop(t, None)


def get_groups(t: str, ids: list[str]) -> dict[str, dict]:
    return {i: g for i, g in zip(ids, hmget(k_groups(t), ids)) if g}


_graph_cache: dict[str, tuple[float, dict]] = {}


def group_graph(t: str) -> dict[str, dict]:
    """Every group of the tenant (one HGETALL, cached GRAPH_CACHE_S)."""
    now = time.time()
    hit = _graph_cache.get(t)
    if hit and now - hit[0] < GRAPH_CACHE_S:
        return hit[1]
    g = hgetall(k_groups(t))
    _graph_cache[t] = (now, g)
    return g


def transitive(t: str, direct: list[str]) -> list[str]:
    """The user's groups: direct ones and every group they sit in, through
    nested groups. Cycle-safe, at most TRANSITIVE_MAX."""
    graph = group_graph(t)
    out, stack = [], list(direct)
    seen: set = set()
    while stack and len(out) < TRANSITIVE_MAX:
        gid = stack.pop()
        if gid in seen:
            continue
        seen.add(gid)
        if gid not in graph:
            continue                     # deleted since; the next full sync drops it
        out.append(gid)
        stack.extend((graph.get(gid) or {}).get("parents") or [])
    return out


# ── joining laptop users ─────────────────────────────────────────────


def resolve(t: str, users: list[dict]) -> dict[str, dict]:
    """Directory facts for laptop-reported users ({key, upn?} each), keyed by
    the laptop key. A SID match first, then the laptop's UPN hint (marked
    match: "upn"). Two HMGETs for any number of users."""
    wanted: list[str] = []
    for u in users:
        k = str(u.get("key") or "")
        if k.startswith("sid:"):
            wanted.append(k)
        if valid_upn(u.get("upn")):
            wanted += [f"upn:{u['upn'].lower()}", f"mail:{u['upn'].lower()}"]
    wanted = list(dict.fromkeys(wanted))
    if not wanted:
        return {}
    owner = dict(zip(wanted, hmget_str(k_keys(t), wanted)))
    picks: dict[str, tuple[str, str]] = {}
    for u in users:
        k = str(u.get("key") or "")
        if owner.get(k):
            picks[k] = (owner[k], "sid")
            continue
        upn = str(u.get("upn") or "").lower()
        for alias in (f"upn:{upn}", f"mail:{upn}"):
            if upn and owner.get(alias):
                picks[k] = (owner[alias], "upn")
                break
    recs = get_users(t, list({oid for oid, _m in picks.values()}))
    out = {}
    for k, (oid, how) in picks.items():
        rec = recs.get(oid)
        if not rec:
            continue
        hit = {"id": oid, "match": how, "email": rec.get("mail") or rec.get("upn") or "",
               "display": rec.get("display") or "", "department": rec.get("department") or "",
               "enabled": rec.get("enabled", True) is not False}
        if rec.get("removed_at"):
            hit["removed"] = True
        out[k] = {f: v for f, v in hit.items() if v not in ("",)}
    return out


def _mem_field(key: str, field: str) -> Optional[str]:
    return _mem_hash.get(key, {}).get(field)


from core import identity_guard as _identity_guard  # noqa: E402
_identity_guard.register_memory_reader("id_chain", _mem_field)
