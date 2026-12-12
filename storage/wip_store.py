"""Trusted agent platforms (WIPs) for the Workload Authorization Grant.

A tenant admin registers an agent platform once: its issuer and where its
signing keys come from. From then on an agent of that platform can exchange a
WAG it was issued for a Shield access token (core/oauth/wag.py). Nothing else
makes Shield trust a platform.

    wip:{tenant}:{wip_id}                         the registration, no TTL
    wips:{tenant}                                 SET of wip_id
    wip_by_iss:{sha256(iss)[:24]}                 SET of "{tenant}:{wip_id}"
    wag_jti:{tenant}:{wip_id}:{sha256(jti)[:32]}  one-time assertion marker, TTL

The issuer index is global because the token endpoint learns the tenant from
the registration a WAG matches, never from the request. It holds pointers only.

Spec: docs/specs/workload-authz-grant.md (§3.1, §3.3)
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse

from storage.tenant_store import _fallback_store, _get_redis

KEY_MODES = ("jwks_uri", "jwks", "discovery")
STATUS_ACTIVE = "active"
STATUS_DISABLED = "disabled"
NEW_AGENT_MODES = ("active", "pending")

MAX_KEYS = 20
MAX_ISSUER_LEN = 512
DEFAULTS = {
    "default_roles": [],
    "role_claim": "",
    "allowed_roles": [],
    "allowed_scopes": ["mcp"],
    "allowed_resources": [],
    "new_agents": "active",
    "max_agents": 1000,
    "max_assertion_ttl": 3600,
}
# JWK members that only a private or symmetric key carries.
_PRIVATE_JWK_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")

_lock = threading.Lock()
_mem_expiry: dict[str, float] = {}   # fallback-store key -> expiry epoch


class WIPConflict(ValueError):
    """The registration would make the issuer ambiguous."""


def allow_private() -> bool:
    """SHIELD_WAG_ALLOW_PRIVATE_JWKS=on: on-prem platforms on private addresses,
    and an http://localhost issuer for local development."""
    return os.environ.get("SHIELD_WAG_ALLOW_PRIVATE_JWKS", "").strip().lower() in (
        "1", "on", "true", "yes")


# ── keys ─────────────────────────────────────────────────────────────────


def _key(tenant_id: str, wip_id: str) -> str:
    return f"wip:{tenant_id}:{wip_id}"


def _set_key(tenant_id: str) -> str:
    return f"wips:{tenant_id}"


def _iss_key(issuer: str) -> str:
    return "wip_by_iss:" + hashlib.sha256(issuer.encode()).hexdigest()[:24]


def _jti_key(tenant_id: str, wip_id: str, jti: str) -> str:
    return f"wag_jti:{tenant_id}:{wip_id}:" + hashlib.sha256(jti.encode()).hexdigest()[:32]


# ── storage primitives (Redis, else the shared in-memory fallback) ───────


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


def _delete(key: str) -> None:
    r = _get_redis()
    if r:
        r.delete(key)
    else:
        _fallback_store.pop(key, None)


def _add_member(set_key: str, member: str) -> None:
    r = _get_redis()
    if r:
        r.sadd(set_key, member)
        return
    with _lock:
        members = set(json.loads(_fallback_store.get(set_key) or "[]"))
        members.add(member)
        _fallback_store[set_key] = json.dumps(sorted(members))


def _remove_member(set_key: str, member: str) -> None:
    r = _get_redis()
    if r:
        r.srem(set_key, member)
        return
    with _lock:
        members = set(json.loads(_fallback_store.get(set_key) or "[]"))
        members.discard(member)
        _fallback_store[set_key] = json.dumps(sorted(members))


def _members(set_key: str) -> list[str]:
    r = _get_redis()
    if r:
        return sorted(m.decode() if isinstance(m, bytes) else m
                      for m in (r.smembers(set_key) or []))
    return json.loads(_fallback_store.get(set_key) or "[]")


def _set_nx(key: str, value: str, ttl: int) -> bool:
    """SET key value NX EX ttl. Raises if Redis is configured but failing, so
    the caller fails closed."""
    r = _get_redis()
    if r:
        return bool(r.set(key, value, ex=max(1, int(ttl)), nx=True))
    now = time.time()
    with _lock:
        if key in _fallback_store and _mem_expiry.get(key, now + 1) > now:
            return False
        _fallback_store[key] = value
        _mem_expiry[key] = now + max(1, int(ttl))
    return True


# ── validation ───────────────────────────────────────────────────────────


def _is_private_host(host: str) -> bool:
    """A literal private/loopback/link-local address or a localhost name.

    Hostnames are resolved and checked again at fetch time (core/oauth/wag.py);
    this check only refuses what is visibly private at registration.
    """
    h = (host or "").strip("[]").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified)


def _check_url(value: Any, what: str, max_len: int = MAX_ISSUER_LEN) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} is required")
    url = value.strip()
    if len(url) > max_len:
        raise ValueError(f"{what} is longer than {max_len} characters")
    p = urlparse(url)
    if p.query or p.fragment or p.params or not p.netloc or p.username or p.password:
        raise ValueError(f"{what} must be a plain URL with no query, fragment or credentials")
    private = _is_private_host(p.hostname or "")
    if p.scheme == "https":
        if private and not allow_private():
            raise ValueError(f"{what} points at a private address; set "
                             "SHIELD_WAG_ALLOW_PRIVATE_JWKS=on for an on-prem platform")
        return url
    if p.scheme == "http" and private and allow_private():
        return url
    raise ValueError(f"{what} must be an https URL")


def _check_keys(keys: Any) -> dict:
    if not isinstance(keys, dict):
        raise ValueError("keys must be an object with a mode")
    mode = keys.get("mode")
    if mode not in KEY_MODES:
        raise ValueError(f"keys.mode must be one of {', '.join(KEY_MODES)}")
    if mode == "jwks_uri":
        return {"mode": mode, "jwks_uri": _check_url(keys.get("jwks_uri"), "keys.jwks_uri", 1024)}
    if mode == "discovery":
        return {"mode": mode}
    jwks = keys.get("jwks")
    items = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(items, list) or not items:
        raise ValueError("keys.jwks must be a JWK Set with at least one key")
    if len(items) > MAX_KEYS:
        raise ValueError(f"keys.jwks holds more than {MAX_KEYS} keys")
    for k in items:
        if not isinstance(k, dict) or not k.get("kty"):
            raise ValueError("every key in keys.jwks needs a kty")
        if any(m in k for m in _PRIVATE_JWK_MEMBERS):
            raise ValueError("keys.jwks must hold public keys only")
    return {"mode": mode, "jwks": {"keys": items}}


def _check_tenant_claim(tc: Any) -> Optional[dict]:
    if tc in (None, "", {}):
        return None
    if not isinstance(tc, dict) or not isinstance(tc.get("name"), str) \
            or not tc["name"].strip() or not isinstance(tc.get("value"), str) \
            or not tc["value"]:
        raise ValueError("tenant_claim needs a name and a string value")
    return {"name": tc["name"].strip(), "value": tc["value"]}


def _str_list(value: Any, what: str, limit: int = 50) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ValueError(f"{what} must be a list of strings")
    out = list(dict.fromkeys(v.strip() for v in value))
    if len(out) > limit:
        raise ValueError(f"{what} holds more than {limit} entries")
    return out


def _check_options(opts: dict) -> dict:
    out: dict = {}
    for name in ("default_roles", "allowed_roles", "allowed_scopes", "allowed_resources"):
        if name in opts:
            out[name] = _str_list(opts[name], name)
    if "role_claim" in opts:
        rc = opts["role_claim"] or ""
        if not isinstance(rc, str) or len(rc) > 64:
            raise ValueError("role_claim must be a claim name")
        out["role_claim"] = rc.strip()
    if "new_agents" in opts:
        if opts["new_agents"] not in NEW_AGENT_MODES:
            raise ValueError("new_agents must be active or pending")
        out["new_agents"] = opts["new_agents"]
    for name, lo, hi in (("max_agents", 1, 1_000_000), ("max_assertion_ttl", 30, 86_400)):
        if name in opts:
            v = opts[name]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValueError(f"{name} must be an integer from {lo} to {hi}")
            out[name] = v
    return out


def _conflicts(a: Optional[dict], b: Optional[dict]) -> bool:
    """Two registrations of one issuer are told apart only by distinct tenant claims."""
    return not (a and b and (a["name"], a["value"]) != (b["name"], b["value"]))


# ── public API ───────────────────────────────────────────────────────────


def get_wip(tenant_id: str, wip_id: str) -> Optional[dict]:
    return _decode(_get(_key(tenant_id, wip_id)))


def list_wips(tenant_id: str) -> list[dict]:
    return [d for d in (get_wip(tenant_id, w) for w in _members(_set_key(tenant_id))) if d]


def candidates_for_issuer(issuer: str) -> list[dict]:
    """Every registration, in any tenant, whose issuer is exactly `issuer`."""
    out = []
    for member in _members(_iss_key(issuer)):
        tenant_id, _, wip_id = member.partition(":")
        doc = get_wip(tenant_id, wip_id)
        if doc and doc.get("issuer") == issuer:
            out.append(doc)
    return out


def create_wip(tenant_id: str, *, name: str, issuer: str, keys: dict,
               tenant_claim: Optional[dict] = None, created_by: str = "",
               **options: Any) -> dict:
    """Register a trusted agent platform. Raises ValueError on bad input and
    WIPConflict when the issuer is already registered without a distinguishing
    tenant claim on both sides."""
    if not tenant_id:
        raise ValueError("tenant_id is required")
    if not isinstance(name, str) or not name.strip() or len(name) > 120:
        raise ValueError("name is required (at most 120 characters)")
    unknown = set(options) - set(DEFAULTS)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    issuer = _check_url(issuer, "issuer")
    keys = _check_keys(keys)
    tc = _check_tenant_claim(tenant_claim)
    for other in candidates_for_issuer(issuer):
        if _conflicts(tc, other.get("tenant_claim")):
            raise WIPConflict(
                "this issuer is already registered; both registrations need a "
                "tenant_claim with different values to tell their agents apart")
    now = int(time.time())
    doc = {
        "id": "wip_" + secrets.token_hex(6), "tenant_id": tenant_id,
        "name": name.strip(), "issuer": issuer, "keys": keys, "tenant_claim": tc,
        **json.loads(json.dumps(DEFAULTS)), **_check_options(options),
        "status": STATUS_ACTIVE, "created_at": now, "created_by": created_by,
        "updated_at": now,
    }
    _put(_key(tenant_id, doc["id"]), json.dumps(doc))
    _add_member(_set_key(tenant_id), doc["id"])
    _add_member(_iss_key(issuer), f"{tenant_id}:{doc['id']}")
    return doc


UPDATABLE = ("name", "keys", "tenant_claim", *DEFAULTS)


def update_wip(tenant_id: str, wip_id: str, **changes: Any) -> Optional[dict]:
    """Change a registration. The issuer cannot change (register a new
    platform instead): agents are keyed on the registration, and a new issuer
    is a different platform. Same input checks and conflict rule as create."""
    doc = get_wip(tenant_id, wip_id)
    if doc is None:
        return None
    if "issuer" in changes:
        raise ValueError("issuer cannot change; register the new issuer as another platform")
    unknown = set(changes) - set(UPDATABLE)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    if "name" in changes:
        name = changes["name"]
        if not isinstance(name, str) or not name.strip() or len(name) > 120:
            raise ValueError("name is required (at most 120 characters)")
        doc["name"] = name.strip()
    if "keys" in changes:
        doc["keys"] = _check_keys(changes["keys"])
    if "tenant_claim" in changes:
        tc = _check_tenant_claim(changes["tenant_claim"])
        for other in candidates_for_issuer(doc["issuer"]):
            if other["id"] != wip_id and _conflicts(tc, other.get("tenant_claim")):
                raise WIPConflict(
                    "another registration of this issuer would become ambiguous; both "
                    "need a tenant_claim with different values")
        doc["tenant_claim"] = tc
    doc.update(_check_options({k: v for k, v in changes.items() if k in DEFAULTS}))
    doc["updated_at"] = int(time.time())
    _put(_key(tenant_id, wip_id), json.dumps(doc))
    return doc


def jti_seen(tenant_id: str, wip_id: str, jti: str) -> bool:
    """Whether this assertion id has been used (read only; for the test button)."""
    key = _jti_key(tenant_id, wip_id, jti)
    if _get_redis():
        return bool(_get(key))
    return key in _fallback_store and _mem_expiry.get(key, 0) > time.time()


def set_wip_status(tenant_id: str, wip_id: str, status: str) -> Optional[dict]:
    if status not in (STATUS_ACTIVE, STATUS_DISABLED):
        raise ValueError("status must be active or disabled")
    doc = get_wip(tenant_id, wip_id)
    if doc is None:
        return None
    doc.update(status=status, updated_at=int(time.time()))
    _put(_key(tenant_id, wip_id), json.dumps(doc))
    return doc


def delete_wip(tenant_id: str, wip_id: str) -> bool:
    doc = get_wip(tenant_id, wip_id)
    if doc is None:
        return False
    _remove_member(_iss_key(doc.get("issuer", "")), f"{tenant_id}:{wip_id}")
    _remove_member(_set_key(tenant_id), wip_id)
    _delete(_key(tenant_id, wip_id))
    return True


def claim_jti(tenant_id: str, wip_id: str, jti: str, ttl: int) -> bool:
    """True the first time this assertion id is seen for this platform."""
    return _set_nx(_jti_key(tenant_id, wip_id, jti), "1", ttl)


def clear_for_tests() -> None:
    with _lock:
        for k in [k for k in _fallback_store if k.startswith(("wip:", "wips:", "wip_by_iss:", "wag_jti:"))]:
            _fallback_store.pop(k, None)
        _mem_expiry.clear()
