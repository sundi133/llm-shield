"""Standing exceptions: "Approve always" on a prompt exception request.

Spec: docs/specs/prompt-exception-always.md. An approver turns a request into
a rule that releases, for the same person and AI app, either the same prompt
(scope "prompt") or anything the same policy blocks (scope "policy"), every
time, until it expires or is revoked.

  prompt_exc_allow:{tenant}                 HASH rule_id -> rule JSON (all: list, revoke, cap)
  prompt_exc_allow_u:{tenant}:{user_hash}   HASH rule_id -> rule JSON (one person's: the guard path)
  prompt_exc_allow_use:{tenant}             HASH "{rule_id}|n" -> uses, "{rule_id}|at" -> last use

Guard path: `match` runs on /guardrails/input and /guardrails/file only when
the verdict is a block, and reads only the blocked person's rules: its cost
does not grow with the tenant's total (at most MAX_PER_USER). The tenant's settings
and each person's rules are cached per process for CACHE_S, so a block costs
at most one store read per person per worker per CACHE_S. A write on this
worker (create, revoke, settings) drops the tenant's cache at once.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from typing import Optional

from core import prompt_exceptions as pe

MAX_PER_USER = 500           # per person: also bounds what a blocked prompt reads
CACHE_S = 15.0
SCOPES = ("prompt", "policy")
DAYS = (30, 90, 365)          # or None: until revoked
_ID = re.compile(r"^pxa_[0-9a-f]{20}$")
_CACHE_MAX = 10_000

#: Used when no Redis is configured (dev and tests).
_mem_h: dict[str, dict[str, str]] = {}

_lock = threading.Lock()
_rules_cache: dict[str, tuple[float, dict]] = {}
_settings_cache: dict[str, tuple[float, dict]] = {}


def _key(tenant_id: str) -> str:
    return f"prompt_exc_allow:{tenant_id}"


def _use_key(tenant_id: str) -> str:
    return f"prompt_exc_allow_use:{tenant_id}"


# ── store ────────────────────────────────────────────────────────────

def _hgetall_raw(key: str) -> dict[str, str]:
    r = pe._redis()
    raw = dict(_mem_h.get(key, {})) if r is None else (r.hgetall(key) or {})
    return {pe._decode(k): pe._decode(v) for k, v in raw.items()}


def _user_key(tenant_id: str, user_id: str) -> str:
    return f"prompt_exc_allow_u:{tenant_id}:{pe._user_hash(user_id[:256])}"


def _read_rules(tenant_id: str) -> dict[str, dict]:
    return _parse(_hgetall_raw(_key(tenant_id)))


def _read_user_rules(tenant_id: str, user_id: str) -> dict[str, dict]:
    """One person's rules: what a blocked prompt reads."""
    return _parse(_hgetall_raw(_user_key(tenant_id, user_id)))


def _parse(raw: dict) -> dict[str, dict]:
    out = {}
    for rid, v in raw.items():
        try:
            rule = json.loads(v)
        except ValueError:
            continue
        if isinstance(rule, dict) and rule.get("rule_id") == rid:
            out[rid] = rule
    return out


def _hset(key: str, field: str, value: str) -> None:
    r = pe._redis()
    if r is None:
        _mem_h.setdefault(key, {})[field] = value
    else:
        r.hset(key, field, value)


def _hdel(key: str, *fields: str) -> int:
    if not fields:
        return 0
    r = pe._redis()
    if r is None:
        h = _mem_h.get(key, {})
        return sum(1 for f in fields if h.pop(f, None) is not None)
    return int(r.hdel(key, *fields) or 0)


def invalidate(tenant_id: str) -> None:
    """Drop this worker's cached rules and settings for the tenant."""
    prefix = tenant_id + "\x00"
    with _lock:
        for k in [k for k in _rules_cache if k.startswith(prefix)]:
            del _rules_cache[k]
        _settings_cache.pop(tenant_id, None)


def reset_caches() -> None:
    with _lock:
        _rules_cache.clear()
        _settings_cache.clear()


def _cached(cache: dict, key: str, load, now: float):
    with _lock:
        hit = cache.get(key)
        if hit and now - hit[0] < CACHE_S:
            return hit[1]
    value = load()
    with _lock:
        if len(cache) >= _CACHE_MAX:
            cache.clear()
        cache[key] = (now, value)
    return value


# ── creating ─────────────────────────────────────────────────────────

def validate_always(raw) -> tuple[str, Optional[int]]:
    """(scope, days) from an approve body's `always`. days None: until revoked."""
    if not isinstance(raw, dict):
        raise pe.ExceptionError(400, "invalid_always",
                                'always: {"scope": "prompt" or "policy", "days": 30, 90, 365 or null}')
    errors = [f"always.{k}: unknown field" for k in raw if k not in ("scope", "days")]
    scope = raw.get("scope", "prompt")
    days = raw.get("days")
    if scope not in SCOPES:
        errors.append('always.scope: "prompt" (this prompt) or "policy" (anything this policy blocks)')
    if days is not None and (isinstance(days, bool) or days not in DAYS):
        errors.append("always.days: 30, 90, 365, or null for until revoked")
    if errors:
        raise pe.ExceptionError(400, "invalid_always", "invalid always", errors=errors)
    return scope, days


def live_rules(tenant_id: str, now: Optional[float] = None) -> dict[str, dict]:
    """The tenant's rules that have not expired; expired ones are removed."""
    now = time.time() if now is None else now
    rules = _read_rules(tenant_id)
    expired = [rid for rid, r in rules.items()
               if r.get("expires_at") is not None and now >= r["expires_at"]]
    if expired:
        _hdel(_key(tenant_id), *expired)
        for rid in expired:
            _hdel(_user_key(tenant_id, rules[rid].get("user_id", "")), rid)
        _hdel(_use_key(tenant_id), *[f"{rid}|{f}" for rid in expired for f in ("n", "at")])
        invalidate(tenant_id)
    return {rid: r for rid, r in rules.items() if rid not in expired}


def build(rec: dict, *, scope: str, days: Optional[int], approver: str, reason: str,
          now: Optional[float] = None) -> dict:
    """A rule for an approved request, not yet saved. Refuses when the person
    already has MAX_PER_USER, before anything is decided. No limit per tenant."""
    now = time.time() if now is None else now
    mine = [r for r in _read_user_rules(rec["tenant_id"], rec["user_id"]).values()
            if r.get("expires_at") is None or now < r["expires_at"]]
    if len(mine) >= MAX_PER_USER:
        raise pe.ExceptionError(409, "too_many_rules",
                                f"{rec['user_id']} already has {MAX_PER_USER} standing exceptions. "
                                f"Revoke some of theirs first, or allow anything the policy blocks.")
    blocked = rec.get("blocked_by") or []
    rule = {
        "rule_id": "pxa_" + secrets.token_hex(10),
        "scope": scope,
        "user_id": rec["user_id"],
        "device_id": rec.get("device_id", ""),
        "device_name": rec.get("device_name", ""),
        "destination": rec["destination"],
        "guardrails": sorted({b.get("guardrail", "") for b in blocked} - {""}),
        "policy_ids": sorted({b.get("policy_id", "") for b in blocked} - {""}),
        "policy_names": sorted({b.get("policy", "") for b in blocked} - {""}),
        "created_at": int(now),
        "expires_at": int(now) + days * 86400 if days else None,
        "approver": approver[:200],
        "reason": reason[:pe.REASON_MAX],
        "request_id": rec["request_id"],
    }
    if scope == "prompt":
        rule["prompt_sha256"] = rec["prompt_sha256"]
    if rec.get("kind") == "file":
        rule.update(kind="file", file_name=rec.get("file_name", ""))
    return rule


def save(rule: dict, tenant_id: str) -> None:
    value = json.dumps(rule)
    _hset(_user_key(tenant_id, rule["user_id"]), rule["rule_id"], value)
    _hset(_key(tenant_id), rule["rule_id"], value)
    invalidate(tenant_id)


def summary(rule: dict) -> dict:
    """What the request record keeps about its rule."""
    return {"rule_id": rule["rule_id"], "scope": rule["scope"], "expires_at": rule["expires_at"]}


# ── listing and revoking ─────────────────────────────────────────────

def list_rules(tenant_id: str, *, user: Optional[str] = None,
               destination: Optional[str] = None) -> list[dict]:
    """Newest first, each with uses and last_used_at. Off the guard path; the
    route pages the result."""
    rules = live_rules(tenant_id)
    use = _hgetall_raw(_use_key(tenant_id))
    out = []
    for rid, r in rules.items():
        if user and r.get("user_id") != user:
            continue
        if destination and r.get("destination") != destination:
            continue
        try:
            uses = int(use.get(f"{rid}|n") or 0)
            last = int(float(use.get(f"{rid}|at") or 0)) or None
        except ValueError:
            uses, last = 0, None
        out.append({**r, "uses": uses, "last_used_at": last})
    return sorted(out, key=lambda r: (-r.get("created_at", 0), r["rule_id"]))


def get_rule(tenant_id: str, rule_id: str) -> Optional[dict]:
    if not _ID.match(rule_id or ""):
        return None
    return live_rules(tenant_id).get(rule_id)


def revoke(tenant_id: str, rule_id: str) -> Optional[dict]:
    """The revoked rule, or None when there is no such rule."""
    rule = get_rule(tenant_id, rule_id)
    if rule is None:
        return None
    _hdel(_user_key(tenant_id, rule.get("user_id", "")), rule_id)
    _hdel(_key(tenant_id), rule_id)
    _hdel(_use_key(tenant_id), f"{rule_id}|n", f"{rule_id}|at")
    invalidate(tenant_id)
    return rule


def record_use(tenant_id: str, rule_id: str) -> None:
    """Never raises: the counter is not the record. Runs in the background."""
    try:
        r = pe._redis()
        key = _use_key(tenant_id)
        if r is None:
            h = _mem_h.setdefault(key, {})
            h[f"{rule_id}|n"] = str(int(h.get(f"{rule_id}|n", "0")) + 1)
            h[f"{rule_id}|at"] = str(int(time.time()))
        else:
            r.hincrby(key, f"{rule_id}|n", 1)
            r.hset(key, f"{rule_id}|at", str(int(time.time())))
    except Exception:
        pass


# ── the guard path ───────────────────────────────────────────────────

def _covered(b: dict, rule: dict) -> bool:
    if b.get("guardrail") not in rule.get("guardrails", ()):
        return False
    pid = b.get("policy_id") or ""
    return not pid or pid in rule.get("policy_ids", ())


def match(tenant_id: str, user_id: str, destination: str, message: str, result: dict,
          now: Optional[float] = None, sha: Optional[str] = None) -> Optional[dict]:
    """The rule that releases this blocked prompt (or file: `sha` is the hash
    of its bytes), or None. Raises if the store cannot be read: the caller
    keeps the block (fail closed)."""
    if not tenant_id or not user_id:
        return None
    now = time.time() if now is None else now
    settings = _cached(_settings_cache, tenant_id, lambda: pe.get_settings(tenant_id), now)
    if not settings.get("enabled"):
        return None
    blocking = pe.blocking_results(result, cap=None)
    if not blocking:
        return None
    if {b["guardrail"] for b in blocking} & set(settings.get("non_appealable") or ()):
        return None
    user_id = user_id[:256]
    rules = _cached(_rules_cache, f"{tenant_id}\x00{pe._user_hash(user_id)}",
                    lambda: _read_user_rules(tenant_id, user_id), now)
    if not rules:
        return None
    for rule in rules.values():
        if rule.get("user_id") != user_id or rule.get("destination") != destination:
            continue
        if rule.get("expires_at") is not None and now >= rule["expires_at"]:
            continue
        if rule.get("scope") == "prompt":
            sha = sha or pe.prompt_sha256(message)
            if rule.get("prompt_sha256") != sha:
                continue
        elif rule.get("scope") != "policy":
            continue
        if all(_covered(b, rule) for b in blocking):
            return rule
    return None


def release(result: dict, rule: dict) -> dict:
    """The blocked result, turned into a pass by a standing exception. The
    failed results stay, marked, as for a one-time grant."""
    out = pe.release(result, {"request_id": rule.get("request_id", ""),
                              "decision": {"approver": rule.get("approver", "")}})
    out["exception"] = {"rule_id": rule["rule_id"], "scope": rule["scope"],
                        "request_id": rule.get("request_id", ""),
                        "waived": out["exception"]["waived"],
                        "approver": rule.get("approver", "")}
    return out
