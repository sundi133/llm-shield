"""Copilot tools Shield does not check, for the portal's GitHub Copilot card.
Spec: docs/specs/copilot-agent-hooks.md section 4.2 and task 4.

Copilot's tool names come from a Preview API. A tool the normaliser cannot
place (not a built-in, not an MCP name, no command, url or path to fall back
on) is allowed without a check. Listing those names is how a renamed or new
tool shows up instead of slipping through quietly. Copilot's own session
tools (agent_formats.SESSION_TOOLS) are left out: they are known and not
checked on purpose.

Written by the hook route after it has answered (a background task), at most
once every WRITE_EVERY_S per tool name, so a busy session costs no store
write per call. Capped at MAX_TOOLS names per tenant: a flood of made-up
names cannot grow the hash.

Key: hook_unchecked:{tenant} hash, field "<agent_format>|<tool name>".
"""

from __future__ import annotations

import threading
import time
from typing import Optional

MAX_TOOLS = 200
WRITE_EVERY_S = 600

_lock = threading.Lock()
_last: dict = {}            # (tenant, field) -> written_at
_LAST_MAX = 20_000


def _key(tenant_id: str) -> str:
    return f"hook_unchecked:{tenant_id}"


def record(tenant_id: str, *, tool: str, agent: str, device: str, user: str,
           agent_format: str = "copilot", now: Optional[float] = None) -> bool:
    """Note one unchecked call. Returns True when it was written. Never raises:
    the hook has already answered."""
    from core.dlp.devices import _hgetall, _hset
    from core.runtime_policy.agent_formats import SESSION_TOOLS

    tool = (tool or "").strip()[:200]
    if not tool or tool in SESSION_TOOLS:
        return False
    now = time.time() if now is None else now
    field = f"{agent_format[:32]}|{tool}"
    with _lock:
        prev = _last.get((tenant_id, field))
        if prev and now - prev < WRITE_EVERY_S:
            return False
        if len(_last) >= _LAST_MAX:
            _last.clear()
        _last[(tenant_id, field)] = now
    try:
        current = _hgetall(_key(tenant_id)) or {}
        old = current.get(field) if isinstance(current.get(field), dict) else None
        if old is None and len(current) >= MAX_TOOLS:
            return False
        _hset(_key(tenant_id), field, {
            "tool": tool, "agent_format": agent_format[:32], "agent": agent[:200],
            "first_seen": int((old or {}).get("first_seen") or now), "last_seen": int(now),
            "calls": int((old or {}).get("calls") or 0) + 1,
            "device": (device or "")[:200], "user": (user or "")[:200]})
        return True
    except Exception:       # noqa: BLE001
        return False


def list_tools(tenant_id: str, agent_format: str = "copilot") -> list[dict]:
    """Newest first. `calls` counts the writes (at most one per tool every
    WRITE_EVERY_S), not every call."""
    from core.dlp.devices import _hgetall
    rows = [v for v in (_hgetall(_key(tenant_id)) or {}).values()
            if isinstance(v, dict) and v.get("agent_format") == agent_format]
    rows.sort(key=lambda r: r.get("last_seen") or 0, reverse=True)
    return rows


def reset_for_tests() -> None:
    with _lock:
        _last.clear()
