"""Directory facts on read routes (docs/specs/directory-ad-sync.md, task 4).

Telemetry device rows and Devices rows name the user a laptop reported; these
helpers add the directory's email, display name and department. Read routes
only: two HMGETs per call (dir_keys, then dir_users), none at all for a tenant
without a directory (one cached GET says so). Any error leaves rows as they
were. Nothing on the guard path imports this module.
"""

from __future__ import annotations

import logging
import time
from typing import Iterable, Optional

from core.directory import store as st

log = logging.getLogger("votal.directory")

UNMATCHED_DAYS = 30


def active(tenant_id: str) -> bool:
    try:
        return st.enabled() and st.has_directory(tenant_id)
    except Exception:       # noqa: BLE001
        return False


def lookup(tenant_id: str, users: Iterable[dict]) -> dict[str, dict]:
    """{laptop key: directory hit} for {key, upn?} dicts; {} on any error."""
    users = [u for u in users if isinstance(u, dict) and u.get("key")]
    if not users or not active(tenant_id):
        return {}
    try:
        return st.resolve(tenant_id, users)
    except Exception:       # noqa: BLE001 - names are nice to have, never required
        log.warning("directory lookup failed", exc_info=True)
        return {}


def _apply(u: dict, hit: Optional[dict]) -> None:
    if not hit:
        return
    for f in ("email", "display", "department"):
        if hit.get(f):
            u[f] = hit[f]
    u["match"] = hit["match"]
    if hit.get("enabled") is False:
        u["enabled"] = False
    if hit.get("removed"):
        u["removed"] = True


def telemetry_rows(tenant_id: str, rows: list[dict]) -> None:
    """device_user on each row gains email, display, department, match."""
    users = [r["device_user"] for r in rows if isinstance(r.get("device_user"), dict)]
    hits = lookup(tenant_id, users)
    for u in users:
        _apply(u, hits.get(u.get("key")))


def device_rows(tenant_id: str, rows: list[dict]) -> None:
    """user, recent_users, sessions and matched_user on Devices rows gain
    email and department (and display)."""
    users: list[dict] = []
    for r in rows:
        for f in ("user", "matched_user"):
            if isinstance(r.get(f), dict):
                users.append(r[f])
        for f in ("recent_users", "sessions"):
            users += [u for u in (r.get(f) or []) if isinstance(u, dict)]
    hits = lookup(tenant_id, users)
    for u in users:
        _apply(u, hits.get(u.get("key")))


def unmatched(tenant_id: str, limit: int = 200, now: Optional[int] = None) -> list[dict]:
    """Users laptops reported in the last 30 days that the directory does not
    know, most recent first: {key, name, upn?, devices, last}."""
    from core.dlp import devices as dv
    now = int(now or time.time())
    cutoff = now - UNMATCHED_DAYS * 86400
    by_key: dict[str, dict] = {}
    r = dv._redis()
    key = dv._users_key(tenant_id)
    if r is None:
        pairs = dv._hgetall(key).items()
    else:
        pairs, cursor = [], 0
        while True:
            cursor, page = r.hscan(key, cursor, count=1000)
            for f, v in (page or {}).items():
                d = st._load(v)
                if d is not None:
                    pairs.append((dv._decode(f), d))
            if int(cursor) == 0:
                break
    for field, rec in pairs:
        did, _sep, ukey = field.partition("|")
        if not ukey or int(rec.get("last") or 0) < cutoff:
            continue
        cur = by_key.setdefault(ukey, {"key": ukey, "name": rec.get("name", ""), "devices": 0, "last": 0})
        cur["devices"] += 1
        if int(rec.get("last") or 0) >= cur["last"]:
            cur["last"] = int(rec.get("last") or 0)
            cur["name"] = rec.get("name", cur["name"])
            if rec.get("upn"):
                cur["upn"] = rec["upn"]
    if not by_key:
        return []
    known = st.resolve(tenant_id, list(by_key.values())) if st.has_directory(tenant_id) else {}
    out = [u for k, u in by_key.items() if k not in known]
    out.sort(key=lambda u: -u["last"])
    return out[:max(1, min(int(limit), 500))]
