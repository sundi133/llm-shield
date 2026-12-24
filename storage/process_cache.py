"""Keep per-process caches coherent across admin workers.

Spec: docs/specs/admin-event-loop.md, section 5 (task 1).

The admin app has always run as one process, so the portal relies on
read-after-write: a save invalidates the in-process cache, and the reload that
follows reads the new value. With several uvicorn workers, the reload can land
on a worker whose cache still holds the old value for up to its TTL (60 s for
tenant config).

The fix is one Redis counter, ``shield:process_cache_gen``:

* a portal write (any mutating request outside the machine-traffic prefixes,
  that did not fail with a 4xx) increments it before its response is sent;
* every request first reads it, and a worker that sees a new value clears the
  caches listed in ``CLEARERS``.

So a read that follows a write in time sees the write, whichever worker
serves it. Active only when the admin runs more than one worker
(``SHIELD_ADMIN_MULTIWORKER``, set by ``admin_app.__main__``); with one worker,
and on the data plane, nothing here runs.
"""
from __future__ import annotations

import asyncio
import importlib
import logging
import os
import sys
import threading
from typing import Optional

log = logging.getLogger("votal.process_cache")

ENV = "SHIELD_ADMIN_MULTIWORKER"
GEN_KEY = "shield:process_cache_gen"
_TRUTHY = ("1", "true", "yes", "on")

# Every per-process cache the admin fills on a request and invalidates only
# in-process on a write. (module, clearer, TTL, what it holds). The clearer is
# a module function taking no arguments, or "@name" for a dict cleared
# directly (where the module's own reset would also wipe fallback data).
# tests/test_admin_workers.py fails if one of these names goes missing.
CLEARERS: tuple[tuple[str, str, str, str], ...] = (
    ("storage.tenant_store", "@_cache", "60 s (TENANT_CACHE_TTL)",
     "tenant config, API key to tenant, key scope, bound agent"),
    ("core.middleware", "@_tenant_cache", "60 s", "tenant config by API key"),
    ("core.middleware", "@_registry_cache", "60 s", "agent registry"),
    ("core.mcp.principal", "clear_cache", "15 s", "MCP principals and their policies"),
    ("core.mcp.policy_runtime", "invalidate_cache", "60 s (POLICY_SNAPSHOT_CACHE_TTL)",
     "policy snapshots"),
    ("storage.tool_catalog", "reset_cache", "10 s (SHIELD_TOOL_CATALOG_TTL_S)", "tool catalog"),
    ("storage.role_binding_config", "clear_cache_for_tests", "30 s", "role bindings"),
    ("core.llm_gateway.config", "reset_for_tests", "10 s (SHIELD_LLM_ROUTING_CACHE_S)",
     "model routes"),
    ("core.prompt_exception_rules", "reset_caches", "15 s", "standing exceptions and settings"),
    ("core.runtime_policy.check", "invalidate", "5 s (SHIELD_RUNTIME_POLICY_CACHE_S)",
     "runtime profiles"),
    ("core.xflow.runtime", "invalidate", "5 s (SHIELD_XFLOW_POLICY_CACHE_S)", "flow rules"),
    ("core.dlp.agent_hooks", "invalidate", "30 s", "agent hook policy"),
    ("core.dlp.purview_store", "invalidate", "30 s (SHIELD_PURVIEW_CACHE_TTL_S)",
     "Purview DLP config"),
    ("core.dlp.agent_os_events", "invalidate", "30 s", "agent OS event policy"),
    ("core.cert_identity", "reset_cache", "300 s", "agent certificates and agents"),
    ("core.dlp.devices", "reset_caller_cache", "30 s", "device by key"),
    ("core.embodied.cache", "invalidate", "5 s (SHIELD_EMBODIED_CACHE_S)", "embodied policy"),
    ("core.directory.store", "@_graph_cache", "per sync", "directory graph"),
    ("core.directory.store", "@_has_cache", "per sync", "directory presence"),
    ("core.policy_learning.hook_observe", "@_setting_cache", "60 s (SETTING_TTL_S)",
     "policy learning for coding agents on or off"),
)

# Mutating routes that are machine traffic, not portal writes: they must not
# clear every worker's caches on every heartbeat or proxied call.
MACHINE_PREFIXES: tuple[str, ...] = (
    "/v1/devices/",                 # device agent enroll, heartbeat, CA
    "/v1/inbound/",                 # inbound webhook receiver
    "/connect/",                    # hosted MCP proxy
    "/a2a/",
    "/oauth/token",
    "/v1/tenant/auth/",             # sign-in
    "/v1/tenant/me/siem/ingest",
    "/v1/tenant/me/aibom/ingest",
    "/v1/shield/chat/",
    "/playground/",
    "/verify-captcha",
)
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_seen: Optional[str] = None
_seen_lock = threading.Lock()
_warned = False


def enabled() -> bool:
    return os.environ.get(ENV, "").strip().lower() in _TRUTHY


def _redis():
    from storage.tenant_store import _get_redis
    return _get_redis()


def _warn_once(what: str) -> None:
    global _warned
    if not _warned:
        _warned = True
        log.warning("process cache sync: %s; caches fall back to their TTLs", what, exc_info=True)


def clear_all() -> None:
    """Clear every listed cache that is loaded in this process."""
    for mod, how, _ttl, _what in CLEARERS:
        m = sys.modules.get(mod)
        if m is None:
            continue              # never imported here, so nothing cached
        try:
            if how.startswith("@"):
                getattr(m, how[1:]).clear()
            else:
                getattr(m, how)()
        except Exception:
            log.warning("process cache sync: could not clear %s.%s", mod, how, exc_info=True)


def sync() -> bool:
    """Clear this worker's caches if another worker wrote since last seen.
    Returns True when it cleared. Never raises."""
    global _seen
    try:
        r = _redis()
        if r is None:
            return False
        raw = r.get(GEN_KEY)
    except Exception:
        # Unknown state: clearing is the safe answer (one extra read each).
        _warn_once("generation read failed")
        clear_all()
        return True
    gen = raw.decode() if isinstance(raw, bytes) else (str(raw) if raw is not None else "0")
    with _seen_lock:
        if gen == _seen:
            return False
        _seen = gen
    clear_all()
    return True


def bump() -> None:
    """Tell the other workers this one wrote. Never raises."""
    try:
        r = _redis()
        if r is not None:
            r.incr(GEN_KEY)
    except Exception:
        _warn_once("generation bump failed")


def is_portal_write(method: str, path: str) -> bool:
    return method.upper() in _MUTATING and not path.startswith(MACHINE_PREFIXES)


class ProcessCacheMiddleware:
    """Pure ASGI: sync before the request, bump before a write's response."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        await asyncio.to_thread(sync)
        if not is_portal_write(scope.get("method", "GET"), scope.get("path", "")):
            return await self.app(scope, receive, send)

        async def send_after_bump(message):
            if message.get("type") == "http.response.start":
                status = int(message.get("status", 500))
                if not 400 <= status < 500:          # a 4xx wrote nothing
                    await asyncio.to_thread(bump)
            await send(message)

        return await self.app(scope, receive, send_after_bump)


def assert_clearers_resolve() -> list[str]:
    """Names in CLEARERS that do not exist (imports each module). For tests."""
    missing = []
    for mod, how, _ttl, _what in CLEARERS:
        try:
            m = importlib.import_module(mod)
        except Exception as exc:          # optional module absent in this env
            missing.append(f"{mod} (import: {exc.__class__.__name__})")
            continue
        if not hasattr(m, how.lstrip("@")):
            missing.append(f"{mod}.{how}")
    return missing
