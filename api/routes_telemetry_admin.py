"""Operator view of the optional ClickHouse telemetry store.
docs/specs/clickhouse-telemetry.md (section 4, task 5).

GET /v1/admin/telemetry/clickhouse, mounted on both planes, behind the
/v1/admin/* gate (admin SSO session or X-Admin-Key). Off the guard path.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request

from core.auth import require_admin_scope
from storage import clickhouse_sink

router = APIRouter(prefix="/v1/admin/telemetry", tags=["telemetry-admin"])


@router.get("/clickhouse")
async def clickhouse_status(request: Request) -> dict:
    """Mode, reachability, and the latest heartbeat of every writer process
    (each worker process of each node writes one a minute)."""
    require_admin_scope(request, "tenants:read", cross_tenant=True)
    local = clickhouse_sink.status()
    out = {
        "mode": local["mode"],
        "write_enabled": local["write_enabled"],
        "read_backend": local["read_backend"],
        "reachable": None,
        "nodes": [],
        "this_process": {k: v for k, v in local.items()
                         if k not in ("mode", "write_enabled", "read_backend")},
    }
    if local.get("error"):
        out["error"] = local["error"]
    if local["mode"] == "off":
        return out
    try:
        out["nodes"] = await asyncio.to_thread(clickhouse_sink.fleet_status)
        out["reachable"] = True
    except clickhouse_sink.TelemetryStoreUnavailable as e:
        out["reachable"] = False
        out["error"] = f"ClickHouse unreachable: {e}"
    except Exception as e:      # noqa: BLE001 - e.g. schema not applied
        out["reachable"] = True
        out["error"] = f"heartbeat query failed ({type(e).__name__}); is deploy/clickhouse/schema.sql applied?"
    return out
