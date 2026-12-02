"""Is the system proxy still the agent's own PAC? (the capture self-check)

Spec: docs/specs/device-agent-vpn-validation.md (R5). Pure: settings in, a
verdict out. The heartbeat carries the result as `capture`:

  {"state": "ok | idle | overridden | missing | unknown",
   "kind":  "pac | manual_proxy | none",
   "effective": "<host and path of what is in effect>",
   "since": <epoch when this state started>,
   "last_intercept_at": <epoch the proxy last inspected an AI site; absent: never>}

  ok          the effective PAC is the agent's, or one the tenant allows
              (`capture.allowed_pac_urls`: a VPN PAC chained to the agent),
              and AI traffic reached the agent within the idle window
  idle        the setting is right, but no AI traffic reached the agent for
              `capture.idle_after_h` hours (default 24; 0 turns this off):
              apps not restarted since the install, or nobody used AI
              (docs/specs/device-agent-053-windows.md, fix 2)
  overridden  another PAC, a manual proxy, or per-user settings are in effect
  missing     no proxy configuration at all (profile removed, or capture off)
  unknown     the OS settings could not be read
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlsplit

STATES = ("ok", "idle", "overridden", "missing", "unknown")
KINDS = ("pac", "manual_proxy", "none")
EFFECTIVE_MAX = 200
IDLE_AFTER_H = 24


def normalize_url(url: str) -> str:
    """Scheme, host and path only: lower case, localhost as 127.0.0.1, default
    ports and a trailing slash dropped, no query or fragment."""
    raw = (url or "").strip()
    try:
        u = urlsplit(raw if "://" in raw else "http://" + raw)
        host = (u.hostname or "").lower()
        port = u.port
    except ValueError:
        return raw.lower()[:EFFECTIVE_MAX]
    if host == "localhost":
        host = "127.0.0.1"
    scheme = (u.scheme or "http").lower()
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    path = (u.path or "").rstrip("/")
    return f"{scheme}://{host}{path}"[:EFFECTIVE_MAX]


def classify(settings: Optional[dict], own_pac_url: str, allowed: Iterable[str] = (),
             capture_mode: str = "proxy") -> dict:
    if capture_mode == "off":
        return {"state": "missing", "kind": "none", "effective": ""}
    if not isinstance(settings, dict):
        return {"state": "unknown", "kind": "none", "effective": ""}
    ok_urls = {normalize_url(own_pac_url)} | {normalize_url(u) for u in allowed or () if u}
    if settings.get("per_user"):
        # Windows back on per-user settings: the machine PAC the kit set is not
        # what users get any more.
        return {"state": "overridden", "kind": "none", "effective": "per-user proxy settings"}
    if settings.get("pac_enabled") and settings.get("pac_url"):
        eff = normalize_url(settings["pac_url"])
        return {"state": "ok" if eff in ok_urls else "overridden", "kind": "pac", "effective": eff}
    if settings.get("manual_proxy"):
        return {"state": "overridden", "kind": "manual_proxy",
                "effective": str(settings["manual_proxy"])[:EFFECTIVE_MAX]}
    return {"state": "missing", "kind": "none", "effective": ""}


def idle_after_s(capture_policy: Optional[dict]) -> int:
    """The idle window from the policy's `capture.idle_after_h` (0: never idle)."""
    h = (capture_policy or {}).get("idle_after_h", IDLE_AFTER_H)
    if isinstance(h, bool) or not isinstance(h, int) or h < 0:
        h = IDLE_AFTER_H
    return h * 3600


def with_traffic(verdict: dict, last_intercept_at: Optional[float], started_at: float,
                 now: float, idle_after: int) -> dict:
    """`ok` becomes `idle` when nothing was inspected within the window. Before
    the first intercept the window counts from the agent's start, so a restart
    does not report `idle` at once."""
    if verdict.get("state") != "ok" or idle_after <= 0:
        return verdict
    ref = last_intercept_at if last_intercept_at else started_at
    if now - ref >= idle_after:
        return {**verdict, "state": "idle"}
    return verdict


def legacy(capture: dict) -> dict:
    """The shape a Shield older than 0.5.3's admin plane accepts: no `idle`
    state, no `last_intercept_at` and no `uncovered_hosts` (it refuses the whole
    heartbeat otherwise)."""
    out = {k: v for k, v in capture.items() if k not in ("last_intercept_at", "uncovered_hosts")}
    if out.get("state") == "idle":
        out["state"] = "ok"
    return out


class CaptureState:
    """The last verdict, with `since` changing only on a real change (a VPN
    that flaps while connecting does not reset it)."""

    def __init__(self):
        self.current: Optional[dict] = None

    def update(self, verdict: dict, now: float) -> dict:
        cur = self.current
        if cur is None or (cur["state"], cur["kind"], cur["effective"]) != (
                verdict["state"], verdict["kind"], verdict["effective"]):
            self.current = {**verdict, "since": int(now)}
        return self.current
