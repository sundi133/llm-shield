"""Tenant traces and analytics, served from ClickHouse. docs/specs/clickhouse-telemetry.md task 7.

Admin plane only (portal reads, off the guard path). Tenant API key or portal
session; the tenant comes from auth, never from the request.

    GET /v1/tenant/me/telemetry/capabilities
    GET /v1/tenant/me/traces
    GET /v1/tenant/me/traces/{trace_id}
    GET /v1/tenant/me/analytics/timeseries

Without ClickHouse: 501 {"error": "clickhouse_not_configured"} (capabilities
still answers, so the portal knows to hide these views). ClickHouse down: 503;
bad input: 400 (storage/telemetry_queries.register_error_handlers).
"""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from storage import clickhouse_sink, telemetry_analytics

router = APIRouter(prefix="/v1/tenant/me", tags=["telemetry-analytics"])

_NOT_CONFIGURED = {"error": "clickhouse_not_configured"}
RETENTION_DAYS = 90


def _require_tenant(request: Request) -> str:
    tenant_id = getattr(request.state, "tenant_id", None) if hasattr(request, "state") else None
    if not tenant_id:
        raise HTTPException(status_code=401, detail="Tenant API key required")
    return tenant_id


def _available() -> bool:
    # Spans and per-call usage exist only in ClickHouse, so they are served in
    # dual mode too.
    return clickhouse_sink.write_enabled()


@router.get("/telemetry/capabilities")
async def capabilities(request: Request) -> dict:
    _require_tenant(request)
    on = _available()
    return {"backend": "clickhouse" if clickhouse_sink.read_enabled() else "redis",
            "traces": on, "analytics": on, "retention_days": RETENTION_DAYS if on else None}


@router.get("/traces")
async def list_traces(
    request: Request,
    agent_key: Optional[str] = Query(None),
    source: Optional[str] = Query(None, description="coding_agent_hook, mcp_gateway, llm_gateway, guardrail_api, ..."),
    verdict: Optional[str] = Query(None, description="traces with at least one span of this verdict, e.g. block"),
    team: Optional[str] = Query(None),
    since: Optional[str] = Query(None, description="ISO timestamp; default 7 days ago"),
    until: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    tenant_id = _require_tenant(request)
    if not _available():
        return JSONResponse(status_code=501, content=_NOT_CONFIGURED)
    return await asyncio.to_thread(
        telemetry_analytics.traces, tenant_id, agent_key=agent_key, source=source, verdict=verdict,
        team=team, since=since, until=until, limit=limit, offset=offset)


@router.get("/traces/{trace_id}")
async def get_trace(request: Request, trace_id: str):
    tenant_id = _require_tenant(request)
    if not _available():
        return JSONResponse(status_code=501, content=_NOT_CONFIGURED)
    out = await asyncio.to_thread(telemetry_analytics.trace_detail, tenant_id, trace_id)
    if out is None:
        raise HTTPException(status_code=404, detail="trace not found")
    return out


@router.get("/analytics/timeseries")
async def analytics_timeseries(
    request: Request,
    metric: str = Query(..., description=", ".join(telemetry_analytics.METRICS)),
    interval: str = Query("day", description="hour (up to 14 days) or day (up to 90)"),
    group_by: Optional[str] = Query(None, description=", ".join(telemetry_analytics.GROUPS)),
    since: Optional[str] = Query(None),
    until: Optional[str] = Query(None),
):
    tenant_id = _require_tenant(request)
    if not _available():
        return JSONResponse(status_code=501, content=_NOT_CONFIGURED)
    return await asyncio.to_thread(
        telemetry_analytics.timeseries, tenant_id, metric=metric, interval=interval,
        group_by=group_by, since=since, until=until)
