"""Alerts for blocks the browser extension asked about (NDML RFP AG-47).

The device agent's blocks already raise device_dlp_blocked
(core/dlp/device_alerts.py). A prompt or file the extension sent to
/guardrails/input or /guardrails/file and Shield blocked raised nothing, so
a security team learned of it only by reading Telemetry.

browser_blocked
  Raised when /guardrails/input or /guardrails/file blocks a request that
  names the AI site it was headed to (X-Shield-Destination, which the
  extension sends) and does not come from the device agent (that has its own
  alert). One per user, site and guardrail per window
  (SHIELD_BROWSER_BLOCK_ALERT_WINDOW_S, default 300 s); later blocks in the
  window are only counted in Telemetry. At most
  SHIELD_BROWSER_BLOCK_ALERTS_PER_MINUTE (default 60) per tenant per minute;
  the overflow becomes one summary with reason "more". Never the prompt or
  file: the user, device, site, guardrail names and the file's name.

Off the guard path: schedule() only checks the verdict and headers it
already has and starts a background task; the counting (Redis) and the
delivery happen after the response. A tenant gets it by subscribing a
webhook to browser_blocked; SHIELD_BROWSER_BLOCK_ALERTS=off stops it.

Keys (fixed time buckets):
  browser_block_alert:{tenant}:{user}:{site}:{guardrail}:{bucket}  2 windows
  browser_block_rate:{tenant}:{epoch_minute}                       120 s
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from typing import Optional

log = logging.getLogger("votal.browser_alerts")

EVENT = "browser_blocked"
KILL_ENV = "SHIELD_BROWSER_BLOCK_ALERTS"
AGENT_SOURCE = "device-agent"


def enabled() -> bool:
    if (os.environ.get(KILL_ENV, "on") or "on").strip().lower() in ("off", "0", "false", "no"):
        return False
    try:
        from core.feature_flags import WEBHOOKS_ENABLED
        return bool(WEBHOOKS_ENABLED)
    except Exception:
        return True


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, default))))
    except ValueError:
        return default


def window_s() -> int:
    return _int_env("SHIELD_BROWSER_BLOCK_ALERT_WINDOW_S", 300, 10, 86400)


def per_minute() -> int:
    return _int_env("SHIELD_BROWSER_BLOCK_ALERTS_PER_MINUTE", 60, 1, 10000)


def wanted(headers, blocked: bool) -> bool:
    """Whether this verdict raises an alert: a block, headed for an AI site,
    not from the device agent. Header reads only."""
    if not blocked or not enabled():
        return False
    if not (headers.get("x-shield-destination") or "").strip():
        return False
    return (headers.get("x-shield-source") or "").strip().lower() != AGENT_SOURCE


def _short(value: str, n: int = 200) -> str:
    return str(value or "").strip()[:n]


def payload(tenant_id: str, *, kind: str, user: str, device_id: str, destination: str,
            guardrails: list, file_name: str = "", now: Optional[float] = None) -> Optional[dict]:
    """The alert after the window and the tenant cap, or None when this
    block is only counted. Uses Redis (core.dlp.devices helpers): call it
    off the event loop."""
    from core.dlp import devices as dv
    now = float(now if now is not None else time.time())
    names = [str(g)[:64] for g in guardrails or [] if g][:10] or ["policy"]
    who = _short(user) or _short(device_id) or "unknown"
    site = _short(destination, 253).lower()
    who_key = hashlib.sha256(who.encode()).hexdigest()[:16]
    win = window_s()
    bucket = int(now // win)
    if dv._incr(f"browser_block_alert:{tenant_id}:{who_key}:{site}:{names[0]}:{bucket}", 2 * win) > 1:
        return None
    if dv._incr(f"browser_block_rate:{tenant_id}:{int(now // 60)}", 120) > per_minute():
        if dv._incr(f"browser_block_more:{tenant_id}:{int(now // 60)}", 120) == 1:
            return {"reason": "more", "at": now, "window_s": win}
        return None
    out = {"kind": kind, "user": _short(user), "device_id": _short(device_id),
           "destination": site, "guardrails": names, "at": now, "window_s": win,
           "source": "browser-extension"}
    if file_name:
        out["file_name"] = _short(file_name, 255)
    return out


async def _deliver(tenant_id: str, kwargs: dict) -> None:
    try:
        p = await asyncio.to_thread(payload, tenant_id, **kwargs)
        if p is None:
            return
        from core.webhook_dispatcher import dispatch_event
        await dispatch_event(tenant_id, EVENT, p)
    except Exception:
        log.warning("browser block alert skipped for %s", tenant_id, exc_info=True)


def schedule(request, tenant_id: str, *, blocked: bool, kind: str, user: str, device_id: str,
             guardrails: list, file_name: str = "") -> bool:
    """Called by the route after its verdict: starts the alert in the
    background and returns at once. Never raises."""
    try:
        if not tenant_id or not wanted(request.headers, blocked):
            return False
        kwargs = {"kind": kind, "user": user, "device_id": device_id,
                  "destination": request.headers.get("x-shield-destination", ""),
                  "guardrails": list(guardrails or []), "file_name": file_name}
        asyncio.get_running_loop().create_task(_deliver(tenant_id, kwargs))
        return True
    except Exception:
        return False
