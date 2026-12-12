"""Principals: the people and service accounts that call the MCP gateway.

A principal is who is calling, verified. A person comes from the tenant's
identity provider (created at first sign-in, or ahead of time by SCIM); a
service account is created by an admin for a headless agent. Either one is what
a verified caller resolves to, and what the audit trail names.

    principal:{tenant}:{pid}                          the record, no TTL
    principal_idx:{tenant}:{sha256(iss|sub)[:24]}     -> pid, no TTL
    principal_idx:{tenant}:{sha256(wag:wip|sub)[:24]} -> pid of a workload agent
    wip_agents:{tenant}:{wip_id}                      SET of that platform's agent pids
    principals:{tenant}                               SET of pid
    principalkey:{sha256(key)}                        a principal's API key
    principalkeys:{tenant}:{pid}                      SET of that principal's key hashes

**Principal keys are deliberately NOT tenant keys.** They live in their own
namespace, so `resolve_tenant_by_api_key` never sees them and a key handed to
one agent cannot call the guard endpoints, the admin API or another tenant's
route. Only the gateway's caller resolution reads them. The key itself is never
stored; only its hash.

Spec: docs/specs/mcp-verified-callers-and-user-credentials.md (§3.1, §3.2)
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from typing import Any, Optional

from storage.tenant_store import _fallback_store, _get_redis

TYPE_USER = "user"
TYPE_SERVICE_ACCOUNT = "service_account"
# An agent of a registered agent platform, created on its first Workload
# Authorization Grant (core/oauth/wag.py, docs/specs/workload-authz-grant.md §3.2).
TYPE_WORKLOAD_AGENT = "workload_agent"
TYPES = (TYPE_USER, TYPE_SERVICE_ACCOUNT, TYPE_WORKLOAD_AGENT)

STATUS_ACTIVE = "active"
STATUS_SUSPENDED = "suspended"
STATUS_DEPROVISIONED = "deprovisioned"
STATUSES = (STATUS_ACTIVE, STATUS_SUSPENDED, STATUS_DEPROVISIONED)

SOURCES = ("jit", "scim", "admin", "wag")

#: A principal key is recognisable on sight, so a leaked one can be reported
#: and so the gateway only looks one up when the prefix says it might be one.
KEY_PREFIX = "shk_"
_KEY_PREFIX_LEN = 12

_ID_PREFIX = {TYPE_USER: "usr_", TYPE_SERVICE_ACCOUNT: "sa_", TYPE_WORKLOAD_AGENT: "wag_"}


def _key(tenant_id: str, pid: str) -> str:
    return f"principal:{tenant_id}:{pid}"


def _index_key(tenant_id: str, issuer: str, sub: str) -> str:
    digest = hashlib.sha256(f"{issuer}|{sub}".encode()).hexdigest()[:24]
    return f"principal_idx:{tenant_id}:{digest}"


def _set_key(tenant_id: str) -> str:
    return f"principals:{tenant_id}"


def _pkey_key(key_hash: str) -> str:
    return f"principalkey:{key_hash}"


def _pkeys_set(tenant_id: str, pid: str) -> str:
    return f"principalkeys:{tenant_id}:{pid}"


def _agent_index_key(tenant_id: str, wip_id: str, sub: str) -> str:
    """Keyed on (platform registration, sub) as the WAG draft requires. The
    "wag:" prefix keeps it apart from every person's (issuer, sub) entry."""
    digest = hashlib.sha256(f"wag:{wip_id}|{sub}".encode()).hexdigest()[:24]
    return f"principal_idx:{tenant_id}:{digest}"


def _wip_agents_key(tenant_id: str, wip_id: str) -> str:
    return f"wip_agents:{tenant_id}:{wip_id}"


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _decode(raw: Any) -> Optional[dict]:
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode()
    try:
        return json.loads(raw)
    except Exception:
        return None


def _get(key: str) -> Any:
    r = _get_redis()
    return r.get(key) if r else _fallback_store.get(key)


def _put(key: str, value: str) -> None:
    r = _get_redis()
    if r:
        r.set(key, value)
    else:
        _fallback_store[key] = value


_nx_lock = threading.Lock()


def _put_nx(key: str, value: str) -> bool:
    """SET NX: True if this call created the key."""
    r = _get_redis()
    if r:
        return bool(r.set(key, value, nx=True))
    with _nx_lock:
        if key in _fallback_store:
            return False
        _fallback_store[key] = value
        return True


def _add_member(set_key: str, member: str) -> None:
    r = _get_redis()
    if r:
        r.sadd(set_key, member)
        return
    members = set(json.loads(_fallback_store.get(set_key) or "[]"))
    members.add(member)
    _fallback_store[set_key] = json.dumps(sorted(members))


def _members(set_key: str) -> list[str]:
    r = _get_redis()
    if r:
        return sorted(m.decode() if isinstance(m, bytes) else m
                      for m in (r.smembers(set_key) or []))
    return json.loads(_fallback_store.get(set_key) or "[]")


def new_principal_id(ptype: str) -> str:
    if ptype not in TYPES:
        raise ValueError(f"unknown principal type: {ptype}")
    return _ID_PREFIX[ptype] + secrets.token_hex(6)


def _clean_groups(groups: Any) -> list[str]:
    if not isinstance(groups, (list, tuple)):
        return []
    return sorted({str(g) for g in groups if str(g).strip()})


def _ordered_roles(roles: Any) -> list[str]:
    """Roles in the order given, deduplicated. Order matters: with no
    selection, a person acts as their first role."""
    out: list[str] = []
    for r in roles if isinstance(roles, (list, tuple)) else []:
        r = str(r).strip()
        if r and r not in out:
            out.append(r)
    return out


# ── records ──────────────────────────────────────────────────────────


def get_principal(tenant_id: str, pid: str) -> Optional[dict]:
    if not tenant_id or not pid:
        return None
    return _decode(_get(_key(tenant_id, pid)))


def _save(tenant_id: str, doc: dict) -> dict:
    _put(_key(tenant_id, doc["id"]), json.dumps(doc))
    _add_member(_set_key(tenant_id), doc["id"])
    return doc


def find_user(tenant_id: str, issuer: str, sub: str) -> Optional[dict]:
    """The person this IdP subject already maps to, if any."""
    pid = _get(_index_key(tenant_id, issuer, sub))
    if isinstance(pid, bytes):
        pid = pid.decode()
    return get_principal(tenant_id, pid) if pid else None


def upsert_user(tenant_id: str, *, issuer: str, sub: str, email: str = "",
                name: str = "", groups: Any = None, roles: Any = None,
                source: str = "jit") -> dict:
    """Create the person for (issuer, sub), or refresh what the IdP says about them.

    Identity is (issuer, sub), never email: an email can be reassigned to a
    different person, a subject cannot. Status is never changed here, so a
    suspended person who signs in again stays suspended.
    """
    if not tenant_id or not issuer or not sub:
        raise ValueError("tenant_id, issuer and sub are required")
    if source not in SOURCES:
        raise ValueError(f"unknown source: {source}")
    now = int(time.time())
    doc = find_user(tenant_id, issuer, sub)
    if doc is None:
        doc = {
            "id": new_principal_id(TYPE_USER), "type": TYPE_USER,
            "issuer": issuer, "sub": sub, "roles": [],
            "status": STATUS_ACTIVE, "source": source,
            "created_at": now, "status_changed_at": now, "last_seen_at": 0,
        }
        _put(_index_key(tenant_id, issuer, sub), doc["id"])
    doc.update(email=email or doc.get("email", ""), name=name or doc.get("name", ""),
               groups=_clean_groups(groups) if groups is not None else doc.get("groups", []),
               roles=_ordered_roles(roles) if roles is not None else doc.get("roles", []),
               updated_at=now)
    return _save(tenant_id, doc)


def create_service_account(tenant_id: str, *, name: str, roles: Any = None,
                           created_by: str = "") -> dict:
    if not tenant_id or not (name or "").strip():
        raise ValueError("tenant_id and name are required")
    now = int(time.time())
    doc = {
        "id": new_principal_id(TYPE_SERVICE_ACCOUNT), "type": TYPE_SERVICE_ACCOUNT,
        "name": name.strip(), "email": "", "groups": [],
        "roles": _clean_groups(roles), "status": STATUS_ACTIVE, "source": "admin",
        "created_by": created_by, "created_at": now, "status_changed_at": now,
        "last_seen_at": 0, "updated_at": now,
    }
    return _save(tenant_id, doc)


class AgentLimitReached(Exception):
    """The platform already has as many agents as its registration allows."""


def find_workload_agent(tenant_id: str, wip_id: str, sub: str) -> Optional[dict]:
    pid = _get(_agent_index_key(tenant_id, wip_id, sub))
    if isinstance(pid, bytes):
        pid = pid.decode()
    return get_principal(tenant_id, pid) if pid else None


def list_workload_agents(tenant_id: str, wip_id: str) -> list[dict]:
    return [d for d in (get_principal(tenant_id, p)
                        for p in _members(_wip_agents_key(tenant_id, wip_id))) if d]


def upsert_workload_agent(tenant_id: str, *, wip_id: str, issuer: str, sub: str,
                          nickname: str = "", roles: Any = None, pending: bool = False,
                          max_agents: int = 0) -> tuple[dict, bool]:
    """The agent for (platform, sub), created on first sight. Returns (doc, created).

    Roles are replaced on every grant (they come from the registration). Status
    is never changed here, so a suspended agent stays suspended. A new agent is
    created suspended when the platform requires approval (`pending`), and is
    refused with AgentLimitReached once the platform has `max_agents`. Two
    concurrent first grants create one agent (SET NX on the index); the cap may
    be overshot by the number of such concurrent first grants.
    """
    if not tenant_id or not wip_id or not sub:
        raise ValueError("tenant_id, wip_id and sub are required")
    now = int(time.time())
    nickname = (nickname or "")[:64]
    doc = find_workload_agent(tenant_id, wip_id, sub)
    created = False
    if doc is None:
        if max_agents and len(_members(_wip_agents_key(tenant_id, wip_id))) >= max_agents:
            raise AgentLimitReached(wip_id)
        status = STATUS_SUSPENDED if pending else STATUS_ACTIVE
        fresh = {
            "id": new_principal_id(TYPE_WORKLOAD_AGENT), "type": TYPE_WORKLOAD_AGENT,
            "name": nickname or sub, "email": "", "groups": [], "issuer": issuer,
            "wip_id": wip_id, "wag_sub": sub, "nickname": nickname, "roles": [],
            "status": status, "pending_approval": pending, "source": "wag",
            "created_at": now, "status_changed_at": now, "last_seen_at": 0,
        }
        if _put_nx(_agent_index_key(tenant_id, wip_id, sub), fresh["id"]):
            doc, created = fresh, True
            _add_member(_wip_agents_key(tenant_id, wip_id), doc["id"])
        else:
            doc = find_workload_agent(tenant_id, wip_id, sub)
            if doc is None:     # index won by a writer whose record is not saved yet
                raise RuntimeError("agent record is being created; retry")
    if nickname:
        doc["nickname"] = nickname
        doc["name"] = nickname
    if roles is not None:
        doc["roles"] = _ordered_roles(roles)
    if doc.get("pending_approval") and doc.get("status") == STATUS_ACTIVE:
        doc["pending_approval"] = False        # an admin approved it
    doc.update(last_seen_at=now, updated_at=now)
    return _save(tenant_id, doc), created


def set_status(tenant_id: str, pid: str, status: str) -> Optional[dict]:
    if status not in STATUSES:
        raise ValueError(f"unknown status: {status}")
    doc = get_principal(tenant_id, pid)
    if doc is None:
        return None
    if doc.get("status") != status:
        doc["status"] = status
        doc["status_changed_at"] = int(time.time())
        _save(tenant_id, doc)
    return doc


def list_principals(tenant_id: str) -> list[dict]:
    out = []
    for pid in _members(_set_key(tenant_id)):
        doc = get_principal(tenant_id, pid)
        if doc:
            out.append(doc)
    return out


def is_active(doc: Optional[dict]) -> bool:
    return bool(doc) and doc.get("status") == STATUS_ACTIVE


# ── principal keys ───────────────────────────────────────────────────


def looks_like_principal_key(value: str) -> bool:
    return bool(value) and value.startswith(KEY_PREFIX)


def create_principal_key(tenant_id: str, pid: str, *, label: str = "",
                         expires_in_days: Optional[int] = None,
                         scope_ceiling: Optional[list] = None,
                         audience: str = "") -> tuple[str, dict]:
    """Mint a key for one principal. Returns (key, public record); the key is
    shown once and never stored.

    expires_in_days: positive int -> the key stops working after this window
        (enforced in resolve_principal_key). None -> no expiry.
    scope_ceiling: a list of tool names this key may call. It can only NARROW
        the principal's permissions, never widen them. [] denies every tool (a
        deliberate read-nothing key); None means "no ceiling" (full principal
        permissions). Enforced at the gateway dispatch.
    audience: optional value the key is bound to (recorded for the caller/audit).
    """
    if get_principal(tenant_id, pid) is None:
        raise ValueError("unknown principal")
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    now = int(time.time())
    record = {
        "key_id": "pk_" + secrets.token_hex(6),
        "tenant_id": tenant_id, "principal_id": pid,
        "label": label, "prefix": key[:_KEY_PREFIX_LEN],
        "created_at": now,
    }
    if expires_in_days is not None:
        days = int(expires_in_days)
        if days <= 0:
            raise ValueError("expires_in_days must be a positive integer")
        record["expires_at"] = now + days * 86400
    if scope_ceiling is not None:
        record["scope_ceiling"] = [str(t) for t in scope_ceiling]
    if audience:
        record["audience"] = str(audience)
    key_hash = _hash(key)
    _put(_pkey_key(key_hash), json.dumps(record))
    _add_member(_pkeys_set(tenant_id, pid), key_hash)
    return key, dict(record)


def rotate_principal_key(tenant_id: str, pid: str, old_key_id: str, *,
                         expires_in_days: Optional[int] = None) -> tuple[str, dict]:
    """Replace a key: mint a new one carrying the old key's label, scope_ceiling
    and audience, then revoke the old key. Returns (new_key, public record).

    Rotation is mint-then-revoke so a caller can roll a key without a window of
    no access (swap the new key in, then this revokes the old). Raises ValueError
    if the key_id is unknown.
    """
    old = None
    for key_hash in _members(_pkeys_set(tenant_id, pid)):
        rec = _decode(_get(_pkey_key(key_hash)))
        if rec and rec.get("key_id") == old_key_id:
            old = rec
            break
    if old is None:
        raise ValueError("unknown key_id")
    new_key, record = create_principal_key(
        tenant_id, pid, label=old.get("label", ""),
        expires_in_days=expires_in_days,
        scope_ceiling=old.get("scope_ceiling"),
        audience=old.get("audience", ""),
    )
    delete_principal_key_by_id(tenant_id, pid, old_key_id)
    return new_key, record


def list_principal_keys(tenant_id: str, pid: str) -> list[dict]:
    """Public records of a principal's keys (never the keys themselves)."""
    out = []
    for key_hash in _members(_pkeys_set(tenant_id, pid)):
        rec = _decode(_get(_pkey_key(key_hash)))
        if rec:
            out.append(rec)
    return out


def delete_principal_key_by_id(tenant_id: str, pid: str, key_id: str) -> bool:
    """Delete one of a principal's keys by its public id."""
    r = _get_redis()
    for key_hash in _members(_pkeys_set(tenant_id, pid)):
        rec = _decode(_get(_pkey_key(key_hash)))
        if not rec or rec.get("key_id") != key_id:
            continue
        if r:
            r.delete(_pkey_key(key_hash))
            r.srem(_pkeys_set(tenant_id, pid), key_hash)
        else:
            _fallback_store.pop(_pkey_key(key_hash), None)
            members = set(json.loads(_fallback_store.get(_pkeys_set(tenant_id, pid)) or "[]"))
            members.discard(key_hash)
            _fallback_store[_pkeys_set(tenant_id, pid)] = json.dumps(sorted(members))
        return True
    return False


def update_service_account(tenant_id: str, pid: str, *, name: Any = None,
                           roles: Any = None) -> Optional[dict]:
    doc = get_principal(tenant_id, pid)
    if doc is None or doc.get("type") != TYPE_SERVICE_ACCOUNT:
        return None
    if name is not None:
        if not str(name).strip():
            raise ValueError("name cannot be empty")
        doc["name"] = str(name).strip()
    if roles is not None:
        doc["roles"] = _clean_groups(roles)
    doc["updated_at"] = int(time.time())
    return _save(tenant_id, doc)


def delete_principal_keys(tenant_id: str, pid: str) -> int:
    """Delete every key a principal holds (deprovisioning). Returns how many."""
    n = 0
    r = _get_redis()
    for key_hash in _members(_pkeys_set(tenant_id, pid)):
        if r:
            n += bool(r.delete(_pkey_key(key_hash)))
        else:
            n += _fallback_store.pop(_pkey_key(key_hash), None) is not None
    if r:
        r.delete(_pkeys_set(tenant_id, pid))
    else:
        _fallback_store.pop(_pkeys_set(tenant_id, pid), None)
    return n


def resolve_principal_key(key: str) -> Optional[dict]:
    """The key's record ({tenant_id, principal_id, ...}) or None. One read.

    An EXPIRED key resolves to None — the single choke point every request path
    goes through, so expiry is enforced everywhere at once (same as a revoked key
    being absent).
    """
    if not looks_like_principal_key(key):
        return None
    rec = _decode(_get(_pkey_key(_hash(key))))
    if rec is None:
        return None
    expires_at = rec.get("expires_at")
    if isinstance(expires_at, int) and int(time.time()) >= expires_at:
        return None
    return rec


def revoke_principal_key(key: str) -> bool:
    key_hash = _hash(key)
    k = _pkey_key(key_hash)
    rec = _decode(_get(k))
    r = _get_redis()
    if rec:
        set_key = _pkeys_set(rec.get("tenant_id", ""), rec.get("principal_id", ""))
        if r:
            r.srem(set_key, key_hash)
        else:
            members = set(json.loads(_fallback_store.get(set_key) or "[]"))
            members.discard(key_hash)
            _fallback_store[set_key] = json.dumps(sorted(members))
    if r:
        return bool(r.delete(k))
    return _fallback_store.pop(k, None) is not None
