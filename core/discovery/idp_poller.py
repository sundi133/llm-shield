"""The admin-plane thread that polls identity-provider sources when they are
due. Spec: docs/specs/discovery-idp-source.md, sections 2 and 7.

One thread per process. Every TICK_S it walks the tenants that have a source,
and polls each enabled source whose interval has passed, at most PARALLEL at a
time. A lock per source per interval window means two admin replicas never
poll the same source in the same window. Nothing here is on the guard path.
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from core.discovery import idp
from core.discovery import idp_sources as src

log = logging.getLogger("votal.discovery.idp")

TICK_S = 60
PARALLEL = 4
_started = False
_start_lock = threading.Lock()


def due(tenant_id: str, now: Optional[int] = None) -> list[str]:
    """The tenant's enabled sources whose interval has passed."""
    now = int(now or time.time())
    out = []
    for s in src.list_sources(tenant_id):
        if not s.get("enabled", True):
            continue
        every = int(s.get("poll_interval_s") or src.INTERVAL_DEFAULT_S)
        if now - int(s.get("last_poll_at") or 0) >= every:
            out.append(s["source_id"])
    return out


def claim(tenant_id: str, source_id: str, every: int, now: int) -> bool:
    return src.take_lock(f"{tenant_id}:{source_id}:{now // max(every, 1)}", 2 * every)


def tick(now: Optional[int] = None, *, transport=None) -> int:
    """One pass. Returns how many polls ran. Never raises."""
    if not src.enabled():
        return 0
    now = int(now or time.time())
    jobs = []
    try:
        for t in src.tenants():
            for sid in due(t, now):
                s = src.get_source(t, sid) or {}
                if claim(t, sid, int(s.get("poll_interval_s") or src.INTERVAL_DEFAULT_S), now):
                    jobs.append((t, sid))
    except Exception:
        log.warning("idp discovery: tick skipped", exc_info=True)
        return 0
    if not jobs:
        return 0
    with ThreadPoolExecutor(max_workers=PARALLEL, thread_name_prefix="idp-poll") as pool:
        list(pool.map(lambda j: idp.poll_source(j[0], j[1], now=now, transport=transport), jobs))
    return len(jobs)


def start() -> bool:
    """Start the poll thread once per process (admin plane)."""
    global _started
    if not src.enabled():
        return False
    with _start_lock:
        if _started:
            return False
        _started = True

    def loop():
        while True:
            time.sleep(TICK_S)
            try:
                tick()
            except Exception:
                log.warning("idp discovery: tick failed", exc_info=True)
    threading.Thread(target=loop, name="idp-discovery", daemon=True).start()
    return True
