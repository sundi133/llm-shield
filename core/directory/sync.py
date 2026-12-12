"""Keeping each tenant's directory current (docs/specs/directory-ad-sync.md, section 4).

The admin plane runs one thread (start(), next to device_watch). Every TICK_S
it looks at the tenants with an Entra connection (dir_sync_tenants) and runs
the ones that are due: a delta every interval_min, a full sync every 24 h or
when asked. One replica runs a tenant at a time (dir_sync_lock:{t}, SET NX
with a TTL past the run's budget). A run has RUN_BUDGET_S; one that runs out
resumes from its cursor on the next tick. Never raises.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Callable, Optional

from core.directory import chains, graph as gr, store as st

log = logging.getLogger("votal.directory")

TENANTS_KEY = "dir_sync_tenants"
TICK_S = 30
RUN_BUDGET_S = 600
FULL_EVERY_S = 24 * 3600
INTERVAL_MIN, INTERVAL_MAX, INTERVAL_DEFAULT = 5, 60, 15
_started = False
_start_lock = threading.Lock()


def lock_key(t: str) -> str:
    return f"dir_sync_lock:{t}"


def note_source(tenant_id: str, on: bool) -> None:
    (st.sadd if on else st.srem)(TENANTS_KEY, tenant_id)


def request(tenant_id: str, full: bool = False) -> dict:
    """Run on the next tick (the admin plane's, within TICK_S)."""
    return st.update_meta(tenant_id, requested=True, **({"requested_full": True} if full else {}))


def due(tenant_id: str, src: dict, meta: dict, now: int) -> Optional[bool]:
    """None: not due. False: a delta. True: a full sync."""
    if not src or src.get("kind") != "entra" or not src.get("enabled", True):
        return None
    if meta.get("resume"):
        return False          # carry on from the cursor, whatever phase it is in
    if meta.get("requested_full") or not meta.get("last_full"):
        return True
    if meta.get("requested") or now >= int(meta.get("next_sync_at") or 0):
        return now - int(meta["last_full"]) >= FULL_EVERY_S
    return None


def run_tenant(tenant_id: str, *, now: Optional[int] = None, force: Optional[bool] = None,
               http_factory: Optional[Callable[[float], gr.Http]] = None) -> dict:
    """One run for one tenant, if due (or `force` False/True for delta/full).
    Returns the meta it wrote, or {} when nothing ran."""
    now = int(now or time.time())
    src = st.get_source(tenant_id)
    meta = st.get_meta(tenant_id)
    full = force if force is not None else due(tenant_id, src or {}, meta, now)
    if full is None or not src:
        return {}
    if not st.take_lock(lock_key(tenant_id), RUN_BUDGET_S + 120):
        return {}
    deadline = time.time() + RUN_BUDGET_S
    http = (http_factory or (lambda d: gr.Http(deadline=d)))(deadline)
    interval = int(src.get("interval_min") or INTERVAL_DEFAULT) * 60
    fields: dict = {"requested": False, "last_run": now, "source": "entra"}
    if full:
        fields["requested_full"] = False
    try:
        secret = st.get_secret(tenant_id)
        if not secret:
            raise gr.GraphError("config", "no client secret saved")
        res = gr.EntraSync(tenant_id, src, secret, http).run(full=bool(full), now=now)
        stats = res["stats"]
        if res["done"]:
            fields.update(status="ok", error_code="", error_detail="", resume=False,
                          next_sync_at=now + interval,
                          **({"last_full": now} if res["phase"] == "full" else {"last_delta": now}))
            st.purge_removed(tenant_id, now)
            chains.request(tenant_id)            # identity policy layers follow the directory
        else:
            fields.update(status="syncing", resume=True, next_sync_at=now)
        fields.update(st.counts(tenant_id), dup_keys=stats["dup_keys"],
                      users_capped=stats["users_capped"])
    except gr.GraphError as e:
        fields.update(status="error", error_code=e.code, error_detail=e.detail,
                      next_sync_at=now + min(interval, 15 * 60))
    except Exception:       # noqa: BLE001 - a bug must not stop the other tenants
        log.warning("directory sync: tenant %s failed", tenant_id, exc_info=True)
        fields.update(status="error", error_code="internal", error_detail="",
                      next_sync_at=now + interval)
    finally:
        http.close()
        st.release_lock(lock_key(tenant_id))
    # A source deleted while this ran: write nothing back.
    if not st.get_source(tenant_id):
        st.delete_all(tenant_id)
        return {}
    return st.update_meta(tenant_id, **fields)


def tick(now: Optional[int] = None) -> int:
    """One pass over the tenants with a connection. Returns runs started."""
    if not st.enabled():
        return 0
    n = 0
    try:
        tenants = sorted(st.smembers(TENANTS_KEY))
    except Exception:
        log.warning("directory sync: could not list tenants", exc_info=True)
        return 0
    for t in tenants:
        try:
            if run_tenant(t, now=now):
                n += 1
        except Exception:
            log.warning("directory sync: tenant %s skipped", t, exc_info=True)
    chains.drain(now)
    return n


def start() -> bool:
    """Start the sync thread once per process (admin plane)."""
    global _started
    if not st.enabled() or os.environ.get("SHIELD_DIRECTORY_SYNC", "on").strip().lower() in ("off", "0"):
        return False
    with _start_lock:
        if _started:
            return False
        _started = True

    def loop():
        while True:
            time.sleep(TICK_S)
            tick()
    threading.Thread(target=loop, name="directory-sync", daemon=True).start()
    return True
