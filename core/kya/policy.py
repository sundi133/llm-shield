"""What a tenant's edge does with AI agents (spec know-your-agent, 3.2).

Stored per tenant in `kya:{t}:policy` (main Redis, configuration):

    {"policy": {...normalized...}, "updated_by": "...", "updated_at": 1735200000.0}

The edge gets the normalized policy in the feed's `agents` block and acts on
it locally; nothing here is on the guard path, and nothing is decided on
Shield for a visitor's request.

    {
      "default_verified": "allow",          # a verified operator with no entry
      "operators": {"https://chatgpt.com": {"action": "limit", "per_minute": 120}},
      "unverified_claim": "detect",         # claimed, not verified (unknown key, expired, ...)
      "forged": "challenge",                # a signature that doesn't check out
      "action_paths": {"checkout": ["/checkout*", "/api/orders*"]},
      "challenge_url": "/verify",           # the site's own step-up page
      "consent_url": ""                     # grants (task 5)
    }

Actions for a verified operator: allow, agent_lane, limit (agent_lane plus
`per_minute` at the edge), challenge, block. For unverified and forged
claims: detect (pass, the tag scores it), challenge, block.

No stored policy means today's behaviour: the feed carries `{}` and the edge
only labels verified agents.
"""

from __future__ import annotations

import json
import re
import time
from typing import Optional

VERIFIED_ACTIONS = ("allow", "agent_lane", "limit", "challenge", "block")
CLAIM_ACTIONS = ("detect", "challenge", "block")
MAX_BYTES = 64 * 1024
MAX_OPERATORS = 200
MAX_GROUPS = 50
MAX_PATTERNS = 50
MAX_PER_MINUTE = 100_000

_GROUP = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
# a path, with at most one trailing * for "starts with"
_PATTERN = re.compile(r"^/[A-Za-z0-9._~!$&'()+,;=:@%/-]{0,199}\*?$")
_KNOWN = {"default_verified", "operators", "unverified_claim", "forged", "action_paths",
          "challenge_url", "consent_url"}

_mem: dict[str, str] = {}


def _r():
    from storage import tenant_store
    return tenant_store._get_redis()


def _key(tenant: str) -> str:
    return f"kya:{tenant}:policy"


def _url(value, field: str) -> str:
    v = (value or "").strip() if isinstance(value, str) else None
    if v is None:
        raise ValueError(f"{field} must be text")
    if not v:
        return ""
    if len(v) > 500 or any(c in v for c in "\r\n\t \"<>\\"):
        raise ValueError(f"{field} must be a path on your site (/verify) or an https URL")
    if v.startswith("/") and not v.startswith("//"):
        return v
    if v.lower().startswith("https://") and len(v) > len("https://"):
        return v
    raise ValueError(f"{field} must be a path on your site (/verify) or an https URL")


def validate(raw) -> dict:
    """The normalized policy, or ValueError with a reason a person can act on."""
    from core.kya.registry import normalize_origin

    if not isinstance(raw, dict):
        raise ValueError("the policy must be a JSON object")
    if len(json.dumps(raw)) > MAX_BYTES:
        raise ValueError("the policy is larger than 64 KB")
    unknown = sorted(set(raw) - _KNOWN)
    if unknown:
        raise ValueError(f"unknown field: {unknown[0]}")

    out: dict = {"challenge_url": _url(raw.get("challenge_url", ""), "challenge_url"),
                 "consent_url": _url(raw.get("consent_url", ""), "consent_url")}

    paths = raw.get("action_paths") or {}
    if not isinstance(paths, dict):
        raise ValueError("action_paths must map a group name to a list of paths")
    if len(paths) > MAX_GROUPS:
        raise ValueError(f"at most {MAX_GROUPS} action groups")
    out["action_paths"] = {}
    for group, pats in paths.items():
        if not isinstance(group, str) or not _GROUP.match(group):
            raise ValueError(f"action group {str(group)[:40]!r}: lower-case letters, digits, - and _, "
                             "starting with a letter")
        if not isinstance(pats, list) or not pats:
            raise ValueError(f"action group {group}: give a list of paths")
        if len(pats) > MAX_PATTERNS:
            raise ValueError(f"action group {group}: at most {MAX_PATTERNS} paths")
        for p in pats:
            if not isinstance(p, str) or not _PATTERN.match(p):
                raise ValueError(f"action group {group}: {str(p)[:60]!r} must start with / and may end "
                                 "with * (no other wildcards)")
        out["action_paths"][group] = list(dict.fromkeys(pats))

    def verified_action(v, where: str) -> str:
        if v not in VERIFIED_ACTIONS:
            raise ValueError(f"{where} must be one of: {', '.join(VERIFIED_ACTIONS)}")
        return v

    def claim_action(v, where: str) -> str:
        if v not in CLAIM_ACTIONS:
            raise ValueError(f"{where} must be one of: {', '.join(CLAIM_ACTIONS)}")
        return v

    out["default_verified"] = verified_action(raw.get("default_verified", "allow"), "default_verified")
    out["unverified_claim"] = claim_action(raw.get("unverified_claim", "detect"), "unverified_claim")
    # decision D3: forged claims get a challenge, when the site has a step-up page
    out["forged"] = claim_action(raw.get("forged", "challenge" if out["challenge_url"] else "detect"), "forged")

    ops = raw.get("operators") or {}
    if not isinstance(ops, dict):
        raise ValueError("operators must map an operator origin to its settings")
    if len(ops) > MAX_OPERATORS:
        raise ValueError(f"at most {MAX_OPERATORS} operators")
    out["operators"] = {}
    for origin_raw, rule in ops.items():
        origin = normalize_origin(origin_raw if isinstance(origin_raw, str) else "")
        if not origin:
            raise ValueError(f"operator {str(origin_raw)[:80]!r} must be an https origin, like https://chatgpt.com")
        if not isinstance(rule, dict):
            raise ValueError(f"operator {origin}: settings must be an object")
        extra = sorted(set(rule) - {"action", "per_minute", "require_grant_for"})
        if extra:
            raise ValueError(f"operator {origin}: unknown field {extra[0]}")
        r = {"action": verified_action(rule.get("action", out["default_verified"]), f"operator {origin}: action")}
        pm = rule.get("per_minute")
        if r["action"] == "limit":
            if not isinstance(pm, int) or isinstance(pm, bool) or not 1 <= pm <= MAX_PER_MINUTE:
                raise ValueError(f"operator {origin}: limit needs per_minute between 1 and {MAX_PER_MINUTE}")
            r["per_minute"] = pm
        elif pm is not None:
            raise ValueError(f"operator {origin}: per_minute only goes with action limit")
        grant = rule.get("require_grant_for") or []
        if grant:
            # grants (a person linking an assistant) arrive in task 5; until an
            # agent can get one, this would lock every agent out of the group
            raise ValueError(f"operator {origin}: require_grant_for needs grants, which aren't available yet")
        out["operators"][origin] = r

    actions = [out["default_verified"], out["unverified_claim"], out["forged"]]
    actions += [r["action"] for r in out["operators"].values()]
    if "challenge" in actions and not out["challenge_url"]:
        raise ValueError("challenge needs challenge_url: your site's own step-up page")
    if out["default_verified"] == "limit":
        raise ValueError("default_verified can't be limit: set per_minute per operator")
    return out


def load(tenant: str) -> Optional[dict]:
    """The stored record {"policy", "updated_by", "updated_at"}, or None."""
    r = _r()
    raw = _mem.get(_key(tenant)) if r is None else r.get(_key(tenant))
    if isinstance(raw, bytes):
        raw = raw.decode()
    try:
        rec = json.loads(raw) if raw else None
    except ValueError:
        return None
    return rec if isinstance(rec, dict) and isinstance(rec.get("policy"), dict) else None


def get(tenant: str) -> dict:
    """What the edge enforces: the normalized policy, or {} for none."""
    rec = load(tenant)
    return rec["policy"] if rec else {}


def save(tenant: str, raw, who: str = "", now: Optional[float] = None) -> dict:
    pol = validate(raw)
    rec = {"policy": pol, "updated_by": (who or "")[:120], "updated_at": round(time.time() if now is None else now, 3)}
    r = _r()
    if r is None:
        _mem[_key(tenant)] = json.dumps(rec)
    else:
        r.set(_key(tenant), json.dumps(rec))
    return rec


def clear(tenant: str) -> bool:
    r = _r()
    if r is None:
        return _mem.pop(_key(tenant), None) is not None
    return bool(r.delete(_key(tenant)))


def _reset_memory_for_tests() -> None:
    _mem.clear()
