"""Tagless detection settings (docs/specs/tagless-agent-detection.md, section 3.3).

  agd:{tenant}:tagless   JSON {enabled, routes {browser, api}, allow {cidrs, uas, auth_service},
                               breadcrumbs {enabled, header, json_404, html_404},
                               sample {other_pct}, updated, updated_by}

Off by default. The recipe reads the same settings (route groups, breadcrumb
placements, sampling) from the site key's snippet in the portal (task 5);
the worker uses them to score (task 3).
"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from typing import Optional

MAX_ROUTES = 100
MAX_ALLOW = 50
_PATTERN = re.compile(r"^/[^\s?#*]{0,199}\*?$")

_lock = threading.Lock()
_mem: dict = {}


class TaglessError(ValueError):
    """Bad input; the message is safe to show."""


def _r():
    from core.agent_detection import hot_store
    return hot_store.config()       # config family: always the shared Redis (spec 3.2)


def _key(tenant: str) -> str:
    return f"agd:{tenant}:tagless"


def default_settings() -> dict:
    return {"enabled": False, "routes": {"browser": [], "api": []},
            "allow": {"cidrs": [], "uas": [], "auth_service": True},
            "breadcrumbs": {"enabled": False, "header": True, "json_404": False, "html_404": False},
            "sample": {"other_pct": 10}, "updated": 0, "updated_by": ""}


def load(tenant: str) -> dict:
    """The tenant's settings (defaults when none are stored or Redis has junk)."""
    r = _r()
    raw = _mem.get(_key(tenant)) if r is None else r.get(_key(tenant))
    raw = raw.decode() if isinstance(raw, (bytes, bytearray)) else raw
    out = default_settings()
    try:
        stored = json.loads(raw) if raw else {}
    except ValueError:
        stored = {}
    if isinstance(stored, dict):
        for k, v in stored.items():
            if isinstance(out.get(k), dict) and isinstance(v, dict):
                out[k] = {**out[k], **v}
            elif k in out:
                out[k] = v
    return out


def _write(tenant: str, value: dict) -> None:
    data = json.dumps(value, separators=(",", ":"))
    r = _r()
    if r is None:
        with _lock:
            _mem[_key(tenant)] = data
    else:
        r.set(_key(tenant), data)


def _patterns(v, group: str) -> list[str]:
    if not isinstance(v, list) or len(v) > MAX_ROUTES:
        raise TaglessError(f"routes.{group} is a list of at most {MAX_ROUTES} paths")
    out = []
    for p in v:
        if not isinstance(p, str) or not _PATTERN.match(p.strip()):
            raise TaglessError(f"not a route pattern: {p!r} (a path like /api/*; * only at the end)")
        out.append(p.strip())
    return sorted(set(out))


def _allow(v) -> dict:
    if not isinstance(v, dict):
        raise TaglessError("allow must be {cidrs: [...], uas: [...], auth_service: true|false}")
    cidrs, uas = v.get("cidrs") or [], v.get("uas") or []
    if not isinstance(cidrs, list) or not isinstance(uas, list) or len(cidrs) + len(uas) > MAX_ALLOW:
        raise TaglessError(f"at most {MAX_ALLOW} allow entries")
    out_c = []
    for c in cidrs:
        try:
            out_c.append(str(ipaddress.ip_network(str(c).strip(), strict=False)))
        except ValueError:
            raise TaglessError(f"not an IP range: {c!r}") from None
    out_u = []
    for u in uas:
        u = str(u).strip()
        if not 3 <= len(u) <= 100:
            raise TaglessError("a user agent match is 3 to 100 characters")
        out_u.append(u)
    return {"cidrs": sorted(set(out_c)), "uas": sorted(set(out_u)), "auth_service": bool(v.get("auth_service", True))}


def save(tenant: str, change: dict, who: str = "", now: Optional[float] = None) -> dict:
    if not isinstance(change, dict):
        raise TaglessError("settings must be a JSON object")
    unknown = set(change) - {"enabled", "routes", "allow", "breadcrumbs", "sample"}
    if unknown:
        raise TaglessError(f"unknown setting: {', '.join(sorted(unknown))}")
    cur = load(tenant)
    if "enabled" in change:
        cur["enabled"] = bool(change["enabled"])
    if "routes" in change:
        r = change["routes"]
        if not isinstance(r, dict) or set(r) - {"browser", "api"}:
            raise TaglessError("routes must be {browser: [...], api: [...]}")
        for g in ("browser", "api"):
            if g in r:
                cur["routes"][g] = _patterns(r[g], g)
        overlap = set(cur["routes"]["browser"]) & set(cur["routes"]["api"])
        if overlap:
            raise TaglessError(f"a route can't be both browser and api: {', '.join(sorted(overlap))}")
    if "allow" in change:
        cur["allow"] = _allow(change["allow"])
    if "breadcrumbs" in change:
        b = change["breadcrumbs"]
        if not isinstance(b, dict) or set(b) - {"enabled", "header", "json_404", "html_404"}:
            raise TaglessError("breadcrumbs must be {enabled, header, json_404, html_404}")
        cur["breadcrumbs"].update({k: bool(v) for k, v in b.items()})
    if "sample" in change:
        s = change["sample"]
        pct = s.get("other_pct") if isinstance(s, dict) else None
        if isinstance(pct, bool) or not isinstance(pct, int) or not 0 <= pct <= 100:
            raise TaglessError("sample.other_pct is a whole number from 0 to 100")
        cur["sample"] = {"other_pct": pct}
    cur["updated"] = int(time.time() if now is None else now)
    cur["updated_by"] = (who or "")[:120]
    _write(tenant, cur)
    return cur


def is_allowed(st: dict, ip: str, ua: str) -> bool:
    """The tenant's monitors, partners and pentest tools: never recorded."""
    allow = (st or {}).get("allow") or {}
    ua_l = (ua or "").lower()
    if any(u.lower() in ua_l for u in allow.get("uas") or [] if u):
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in allow.get("cidrs") or []:
        try:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def _reset_memory_for_tests() -> None:
    with _lock:
        _mem.clear()
