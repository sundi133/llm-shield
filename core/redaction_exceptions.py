"""Exception requests for values the device agent masked.

Spec: docs/specs/redaction-exception-requests.md. The agent redacts on the
laptop with its bundle's rules, so Shield never sees the values: a person asks
to keep some, an admin approves, and the agent keeps exactly those (salted
hashes) for that person and AI app. Nothing here runs on the guard path.

  prompt_exc:{tenant}:{request_id}          the request (core.prompt_exceptions), kind "redaction"
  redact_allow_salt:{tenant}                32 random bytes, hex; never expires
  redact_allow:{tenant}                     HASH allow_id -> allow JSON (all: list, revoke)
  redact_allow_u:{tenant}:{user_hash}       HASH allow_id -> allow JSON (one person's: what the agent fetches)
  redact_allow_v:{tenant}:{user_hash}       integer, bumped on every approve or revoke (the ETag)

Plaintext values live only in a pending request; a decision or expiry removes
them (`scrub`). Allows hold hashes only.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
import unicodedata
from typing import Any, Optional

from core import prompt_exceptions as pe

GUARDRAIL = "device_redact"          # what blocked_by names, so queue and counters work as-is
SCOPES = ("once", "value", "rule")
DAYS = (30, 90, 365)                 # or None: until revoked
VALUES_MAX = 20
VALUE_MAX = 512
MASKED_MAX = 2000
MAX_PER_USER = 500
REFRESH_S = 900                      # how often an agent fetches its allows: revoke latency
_ALLOW_ID = re.compile(r"^rxa_[0-9a-f]{16}$")
_RULE_ID = re.compile(r"^[\w:.\-]{1,100}$")

DEFAULT_SETTINGS: dict[str, Any] = {"enabled": False, "notify": True, "non_appealable_rules": []}

#: Used when no Redis is configured (dev and tests).
_mem_h: dict[str, dict[str, str]] = {}
_mem_kv: dict[str, str] = {}


# ── settings (a block inside prompt_exc_settings) ────────────────────

def validate_settings(raw: Any) -> tuple[dict, list[str]]:
    """(settings, errors) for the `redactions` block."""
    if raw is None:
        return dict(DEFAULT_SETTINGS, non_appealable_rules=[]), []
    if not isinstance(raw, dict):
        return dict(DEFAULT_SETTINGS, non_appealable_rules=[]), ["redactions: an object"]
    errors = [f"redactions.{k}: unknown setting" for k in raw if k not in DEFAULT_SETTINGS]
    out = {**DEFAULT_SETTINGS, **{k: v for k, v in raw.items() if k in DEFAULT_SETTINGS}}
    for k in ("enabled", "notify"):
        if not isinstance(out[k], bool):
            errors.append(f"redactions.{k}: true or false")
    rules = out["non_appealable_rules"]
    if not isinstance(rules, list) or len(rules) > 100 or not all(
            isinstance(r, str) and _RULE_ID.match(r) for r in rules):
        errors.append("redactions.non_appealable_rules: up to 100 rule ids")
        out["non_appealable_rules"] = []
    else:
        out["non_appealable_rules"] = sorted(set(rules))
    return out, errors


def settings_for(tenant_id: str) -> dict:
    return pe.get_settings(tenant_id).get("redactions") or dict(DEFAULT_SETTINGS)


# ── store helpers ────────────────────────────────────────────────────

def _r():
    return pe._redis()


def _user_key(tenant_id: str, user_id: str) -> str:
    return f"redact_allow_u:{tenant_id}:{pe._user_hash(user_id[:256])}"


def _all_key(tenant_id: str) -> str:
    return f"redact_allow:{tenant_id}"


def _ver_key(tenant_id: str, user_id: str) -> str:
    return f"redact_allow_v:{tenant_id}:{pe._user_hash(user_id[:256])}"


def _hgetall(key: str) -> dict[str, dict]:
    r = _r()
    raw = dict(_mem_h.get(key, {})) if r is None else (r.hgetall(key) or {})
    out = {}
    for k, v in raw.items():
        try:
            val = json.loads(pe._decode(v))
        except ValueError:
            continue
        if isinstance(val, dict) and val.get("id") == pe._decode(k):
            out[pe._decode(k)] = val
    return out


def _hset(key: str, field: str, value: dict) -> None:
    r = _r()
    if r is None:
        _mem_h.setdefault(key, {})[field] = json.dumps(value)
    else:
        r.hset(key, field, json.dumps(value))


def _hdel(key: str, *fields: str) -> None:
    if not fields:
        return
    r = _r()
    if r is None:
        for f in fields:
            _mem_h.get(key, {}).pop(f, None)
    else:
        r.hdel(key, *fields)


def version(tenant_id: str, user_id: str) -> int:
    r, key = _r(), _ver_key(tenant_id, user_id)
    v = _mem_kv.get(key) if r is None else r.get(key)
    try:
        return int(pe._decode(v)) if v is not None else 0
    except ValueError:
        return 0


def _bump(tenant_id: str, user_id: str) -> int:
    r, key = _r(), _ver_key(tenant_id, user_id)
    if r is None:
        _mem_kv[key] = str(version(tenant_id, user_id) + 1)
        return int(_mem_kv[key])
    return int(r.incr(key))


# ── hashing ──────────────────────────────────────────────────────────

def salt(tenant_id: str) -> str:
    """The tenant's salt, created once. Set-if-absent, so two first callers
    agree: whichever wrote first wins and both read it back."""
    key = f"redact_allow_salt:{tenant_id}"
    r = _r()
    if r is None:
        return _mem_kv.setdefault(key, secrets.token_hex(32))
    v = r.get(key)
    if v is None:
        r.set(key, secrets.token_hex(32), nx=True)
        v = r.get(key)
    return pe._decode(v)


def normalize(value: str) -> str:
    return unicodedata.normalize("NFC", value).strip()


def value_hash(salt_hex: str, rule_id: str, value: str) -> str:
    """sha256(salt || rule_id || NUL || value): the agent computes the same."""
    h = hashlib.sha256(bytes.fromhex(salt_hex))
    h.update(rule_id.encode())
    h.update(b"\x00")
    h.update(normalize(value).encode())
    return h.hexdigest()


def preview(value: str) -> str:
    """Enough for a reviewer list, not the value: `a***@votal.ai`, `sk-***9f`."""
    v = normalize(value)
    if "@" in v:
        local, _, domain = v.partition("@")
        return f"{local[:1]}***@{domain}"[:80]
    if len(v) <= 4:
        return "***"
    return f"{v[:3]}***{v[-2:]}"


# ── requests ─────────────────────────────────────────────────────────

def validate_request(body: dict, known_rules: dict[str, dict], settings: dict) -> dict:
    """{values, masked_prompt, reason} from a request body, or ExceptionError
    naming every problem. `known_rules`: the tenant's redact rules and redact
    detectors, id -> {kind, name}, from the current bundle."""
    errors = []
    values = body.get("values")
    if not isinstance(values, list) or not 1 <= len(values) <= VALUES_MAX:
        errors.append(f"values: 1 to {VALUES_MAX} masked values to keep")
        values = []
    clean: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for i, v in enumerate(values):
        if not isinstance(v, dict) or not isinstance(v.get("value"), str) \
                or not isinstance(v.get("rule_id"), str):
            errors.append(f"values[{i}]: {{rule_id, value}}")
            continue
        text, rid = normalize(v["value"]), v["rule_id"]
        if not text or len(text) > VALUE_MAX:
            errors.append(f"values[{i}].value: 1 to {VALUE_MAX} characters")
            continue
        if rid not in known_rules:
            errors.append(f"values[{i}].rule_id: not a redact rule in your company's policy")
            continue
        if (rid, text) not in seen:
            seen.add((rid, text))
            clean.append({"rule_id": rid, "value": text})
    masked = body.get("masked_prompt", "")
    if not isinstance(masked, str):
        errors.append("masked_prompt: the prompt as it was sent, values masked")
        masked = ""
    reason = body.get("reason")
    if not isinstance(reason, str) or len(reason.strip()) < 3:
        errors.append("reason: why these values should be kept")
    elif len(reason) > pe.REASON_MAX:
        errors.append(f"reason: at most {pe.REASON_MAX} characters")
    if errors:
        raise pe.ExceptionError(422, "invalid_request", "invalid redaction request", errors=errors)
    hard = sorted({v["rule_id"] for v in clean} & set(settings.get("non_appealable_rules") or ()))
    if hard:
        raise pe.ExceptionError(403, "not_appealable",
                                "These rules do not accept exception requests.", rules=hard)
    return {"values": clean, "masked_prompt": masked[:MASKED_MAX], "reason": reason.strip()}


def request_sha(destination: str, hashes: list[str]) -> str:
    """The request's identity, for "the same request is already pending"."""
    return hashlib.sha256(("\n".join([destination] + sorted(hashes))).encode()).hexdigest()


def build_record_parts(tenant_id: str, clean: dict, known_rules: dict[str, dict]) -> dict:
    """What pe.create stores for a redaction request: prompt, blocked_by, sha,
    and the `redaction` block with plaintext values (scrubbed at decision)."""
    s = salt(tenant_id)
    values = [{"rule_id": v["rule_id"], "value": v["value"], "preview": preview(v["value"]),
               "h": value_hash(s, v["rule_id"], v["value"])} for v in clean["values"]]
    rule_ids = list(dict.fromkeys(v["rule_id"] for v in values))
    rules = [{"rule_id": rid, "kind": known_rules[rid].get("kind", "rule"),
              "name": known_rules[rid].get("name") or rid} for rid in rule_ids]
    blocked_by = [{"guardrail": GUARDRAIL, "policy": r["name"], "policy_id": r["rule_id"],
                   "message": f"{sum(1 for v in values if v['rule_id'] == r['rule_id'])} "
                              f"value(s) masked by {r['name']}"} for r in rules]
    return {"blocked_by": blocked_by, "values": values, "rules": rules,
            "masked_prompt": clean["masked_prompt"]}


def scrub(rec: dict) -> dict:
    """The record without plaintext values: kept after a decision or expiry."""
    red = rec.get("redaction")
    if isinstance(red, dict) and any("value" in v for v in red.get("values") or ()):
        red["values"] = [{k: v[k] for k in ("rule_id", "preview", "h") if k in v}
                         for v in red["values"]]
    return rec


def for_requester(rec: dict) -> dict:
    """What the agent sees of its own request: outcome, and for an approved
    request the scope and the hashes it may keep."""
    red = rec.get("redaction") or {}
    out = {"kind": "redaction",
           "rules": [r.get("rule_id") for r in red.get("rules") or ()]}
    decision = rec.get("decision") or {}
    if rec.get("status") in ("approved", "used") and decision.get("redaction"):
        d = decision["redaction"]
        out.update(scope=d.get("scope"), allow_id=d.get("allow_id"),
                   hashes=[v.get("h") for v in red.get("values") or () if v.get("h")
                           and (d.get("scope") != "rule")],
                   rule_ids=d.get("rule_ids") or [])
    return out


# ── approving ────────────────────────────────────────────────────────

def validate_scope(raw) -> tuple[str, Optional[int]]:
    """(scope, days) from an approve body's `always` for a redaction request."""
    if raw is None:
        return "value", None
    if not isinstance(raw, dict):
        raise pe.ExceptionError(400, "invalid_always",
                                'always: {"scope": "once", "value" or "rule", "days": 30, 90, 365 or null}')
    errors = [f"always.{k}: unknown field" for k in raw if k not in ("scope", "days")]
    scope = raw.get("scope", "value")
    days = raw.get("days")
    if scope not in SCOPES:
        errors.append('always.scope: "once", "value" (these values, every time) or "rule" '
                      '(anything these rules mask, every time)')
    if days is not None and (isinstance(days, bool) or days not in DAYS):
        errors.append("always.days: 30, 90, 365, or null for until revoked")
    if errors:
        raise pe.ExceptionError(400, "invalid_always", "invalid always", errors=errors)
    return scope, (None if scope == "once" else days)


def build_allow(rec: dict, *, scope: str, days: Optional[int], approver: str, reason: str,
                now: Optional[float] = None) -> Optional[dict]:
    """The standing allow for an approved request, not yet saved (None for
    "once"). Refuses at MAX_PER_USER before anything is decided."""
    if scope == "once":
        return None
    now = time.time() if now is None else now
    mine = [a for a in _hgetall(_user_key(rec["tenant_id"], rec["user_id"])).values()
            if a.get("expires_at") is None or now < a["expires_at"]]
    if len(mine) >= MAX_PER_USER:
        raise pe.ExceptionError(409, "too_many_rules",
                                f"{rec['user_id']} already has {MAX_PER_USER} kept-value exceptions. "
                                f"Revoke some of theirs first, or allow the whole rule.")
    red = rec.get("redaction") or {}
    rule_ids = [r.get("rule_id") for r in red.get("rules") or () if r.get("rule_id")]
    return {
        "id": "rxa_" + secrets.token_hex(8),
        "kind": "redaction",
        "scope": scope,
        "user_id": rec["user_id"],
        "device_id": rec.get("device_id", ""),
        "device_name": rec.get("device_name", ""),
        "destination": rec["destination"],
        "rule_ids": rule_ids,
        "rule_names": [r.get("name") or r.get("rule_id") for r in red.get("rules") or ()],
        "hashes": [v["h"] for v in red.get("values") or () if v.get("h")] if scope == "value" else [],
        "previews": [v.get("preview", "") for v in red.get("values") or ()] if scope == "value" else [],
        "request_id": rec["request_id"],
        "approver": approver[:200],
        "reason": reason[:pe.REASON_MAX],
        "created_at": int(now),
        "expires_at": int(now) + days * 86400 if days else None,
    }


def save_allow(tenant_id: str, allow: dict) -> None:
    _hset(_user_key(tenant_id, allow["user_id"]), allow["id"], allow)
    _hset(_all_key(tenant_id), allow["id"], allow)
    _bump(tenant_id, allow["user_id"])


def bump_for(tenant_id: str, user_id: str) -> None:
    """A once-approval: the agent's next fetch must not answer 304."""
    _bump(tenant_id, user_id)


# ── listing, revoking, the agent's fetch ─────────────────────────────

def _live(allows: dict[str, dict], now: float) -> dict[str, dict]:
    return {k: a for k, a in allows.items()
            if a.get("expires_at") is None or now < a["expires_at"]}


def list_allows(tenant_id: str, *, user: Optional[str] = None,
                destination: Optional[str] = None) -> list[dict]:
    """Newest first; expired ones are removed."""
    now = time.time()
    allows = _hgetall(_all_key(tenant_id))
    expired = [k for k, a in allows.items() if k not in _live({k: a}, now)]
    for k in expired:
        _hdel(_all_key(tenant_id), k)
        _hdel(_user_key(tenant_id, allows[k].get("user_id", "")), k)
    out = [a for k, a in allows.items() if k not in expired
           and (not user or a.get("user_id") == user)
           and (not destination or a.get("destination") == destination)]
    return sorted(out, key=lambda a: (-a.get("created_at", 0), a["id"]))


def is_allow_id(allow_id: str) -> bool:
    return bool(_ALLOW_ID.match(allow_id or ""))


def revoke(tenant_id: str, allow_id: str) -> Optional[dict]:
    if not is_allow_id(allow_id):
        return None
    allow = _hgetall(_all_key(tenant_id)).get(allow_id)
    if allow is None:
        return None
    _hdel(_all_key(tenant_id), allow_id)
    _hdel(_user_key(tenant_id, allow.get("user_id", "")), allow_id)
    _bump(tenant_id, allow.get("user_id", ""))
    return allow


def for_agent(tenant_id: str, user_id: str) -> dict:
    """{version, salt, refresh_s, allows}: one person's live allows, hashes only."""
    now = time.time()
    allows = _live(_hgetall(_user_key(tenant_id, user_id)), now)
    return {
        "version": version(tenant_id, user_id),
        "salt": salt(tenant_id),
        "refresh_s": REFRESH_S,
        "allows": [{k: a.get(k) for k in ("id", "scope", "rule_ids", "destination", "hashes",
                                          "expires_at")}
                   for a in sorted(allows.values(), key=lambda a: a["id"])
                   if a.get("user_id") == user_id[:256]],
    }
