"""ClickHouse reads for the existing telemetry endpoints. docs/specs/clickhouse-telemetry.md task 4.

Used only when clickhouse_sink.read_enabled() (ClickHouse configured, mode
"clickhouse"). Each function returns exactly the shape the Redis reader it
replaces returns, so routes and the portal are unchanged. Filters run in SQL
over the whole retention window instead of over the newest N Redis entries.

Every query is tenant-scoped ({tenant_id:String} bound by clickhouse_sink.query)
and every value is a bound parameter. Off the guard path: portal and
compliance reads only.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from storage import clickhouse_sink

MAX_OFFSET = 100_000


class TelemetryQueryError(ValueError):
    """A bad read request (unparseable time, offset too deep, no tenant). HTTP 400."""


def _when(value, name: str) -> Optional[str]:
    """ISO 8601 (or datetime) -> ClickHouse DateTime64(3) text in UTC. Raises on junk,
    where the Redis readers silently treated it as open-ended."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        d = value
    else:
        try:
            d = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            raise TelemetryQueryError(f"{name} must be an ISO 8601 timestamp") from None
    d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    d = d.astimezone(timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%S.") + f"{d.microsecond // 1000:03d}"


def _tenant(tenant_id) -> str:
    if not isinstance(tenant_id, str) or not tenant_id:
        raise TelemetryQueryError(
            "this read needs a tenant: global (tenant-less) telemetry is not served from ClickHouse")
    return tenant_id


def _page(limit, offset) -> tuple[int, int]:
    try:
        limit, offset = max(0, int(limit)), max(0, int(offset))
    except (TypeError, ValueError):
        raise TelemetryQueryError("limit and offset must be integers") from None
    if offset > MAX_OFFSET:
        raise TelemetryQueryError(f"offset above {MAX_OFFSET}: narrow the time range instead")
    return limit, offset


def _iso(ts: str, tz: bool) -> str:
    """'2026-11-29 10:20:30.123' -> ISO; with tz for decisions (as written there),
    naive for audit records (which use datetime.utcnow().isoformat())."""
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in ts else "%Y-%m-%d %H:%M:%S"
    d = datetime.strptime(ts, fmt)
    return (d.replace(tzinfo=timezone.utc) if tz else d).isoformat()


def _meta(v) -> dict:
    try:
        m = json.loads(v) if isinstance(v, str) and v else {}
    except ValueError:
        return {}
    return m if isinstance(m, dict) else {}


# ------------------------------------------------------------------ decisions

def decisions(tenant_id, *, action=None, guardrail=None, agent_key=None, tool_name=None,
              since=None, until=None, limit: int = 100, offset: int = 0) -> list[dict]:
    """storage/decision_audit.py query_decisions, from ClickHouse."""
    tenant_id = _tenant(tenant_id)
    limit, offset = _page(limit, offset)
    where, params = ["tenant_id = {tenant_id:String}"], {}
    for col, key, val in (("action", "action", action), ("guardrail", "guardrail", guardrail),
                          ("agent_id", "agent_key", agent_key), ("tool_name", "tool_name", tool_name)):
        if val:
            where.append(f"{col} = {{{key}:String}}")
            params[key] = str(val)
    for op, key, val in ((">=", "since", since), ("<=", "until", until)):
        t = _when(val, key)
        if t:
            where.append(f"ts {op} {{{key}:DateTime64(3)}}")
            params[key] = t
    params.update(limit=limit, offset=offset)
    sql = ("SELECT toString(ts) AS ts_text, tenant_id, action, guardrail, agent_id, tool_name, user_role, "
           "session_id, reason, source_ip, metadata FROM decisions WHERE " + " AND ".join(where) +
           " ORDER BY ts DESC LIMIT {limit:UInt32} OFFSET {offset:UInt32}")
    out = []
    for r in clickhouse_sink.query(sql, params, tenant_id=tenant_id):
        out.append({"timestamp": _iso(r["ts_text"], tz=True), "tenant_id": r["tenant_id"],
                    "action": r["action"], "guardrail": r["guardrail"], "agent_key": r["agent_id"],
                    "tool_name": r["tool_name"] or None, "user_role": r["user_role"] or None,
                    "session_id": r["session_id"] or None, "reason": r["reason"],
                    "source_ip": r["source_ip"], "metadata": _meta(r["metadata"])})
    return out


# ------------------------------------------------------------------ request audit

_AUDIT_COLS = ("SELECT toString(ts) AS ts_text, toUnixTimestamp64Milli(ts) AS ts_ms, agent_id, endpoint, "
               "input_text, action_taken, guardrails_triggered, latency_ms, metadata "
               "FROM request_audit WHERE ")


def _audit_record(r: dict) -> dict:
    return {"timestamp": _iso(r["ts_text"], tz=False), "ts": int(r["ts_ms"]) / 1000.0,
            "agent_key": r["agent_id"], "endpoint": r["endpoint"], "input_text": r["input_text"],
            "action_taken": r["action_taken"], "guardrails_triggered": list(r["guardrails_triggered"]),
            "latency_ms": float(r["latency_ms"]), "metadata": _meta(r["metadata"])}


def audit(tenant_id, filters: Optional[dict] = None, limit: int = 100, offset: int = 0,
          time_range_cap: int = 1_000_000) -> list[dict]:
    """storage/audit_log.py AuditLogger.query, from ClickHouse. Same semantics as
    the Redis reader: with since/until it returns every entry in the range (up to
    the same cap Redis uses); without them, one page newest first."""
    tenant_id = _tenant(tenant_id)
    limit, offset = _page(limit, offset)
    filters = filters or {}
    where, params = ["tenant_id = {tenant_id:String}"], {}
    timed = False
    for op, key in ((">=", "since"), ("<=", "until")):
        t = _when(filters.get(key), key)
        if t:
            where.append(f"ts {op} {{{key}:DateTime64(3)}}")
            params[key] = t
            timed = True
    if filters.get("agent_key"):
        where.append("agent_id = {agent_key:String}")
        params["agent_key"] = str(filters["agent_key"])
    if filters.get("action_taken"):
        where.append("action_taken = {action_taken:String}")
        params["action_taken"] = str(filters["action_taken"])
    if timed:
        params.update(limit=time_range_cap, offset=0)
    else:
        params.update(limit=limit, offset=offset)
    sql = (_AUDIT_COLS + " AND ".join(where) +
           " ORDER BY ts DESC LIMIT {limit:UInt32} OFFSET {offset:UInt32}")
    return [_audit_record(r) for r in clickhouse_sink.query(sql, params, tenant_id=tenant_id)]


def audit_stats(tenant_id, since=None) -> dict:
    """AuditLogger.get_stats, from ClickHouse: two aggregate queries, no scan."""
    tenant_id = _tenant(tenant_id)
    where, params = ["tenant_id = {tenant_id:String}"], {}
    t = _when(since, "since")
    if t:
        where.append("ts >= {since:DateTime64(3)}")
        params["since"] = t
    w = " AND ".join(where)
    agg = clickhouse_sink.query(
        "SELECT count() AS total, countIf(action_taken = 'block') AS blocked, "
        f"sum(latency_ms) AS latency_sum FROM request_audit WHERE {w}", params, tenant_id=tenant_id)
    top = clickhouse_sink.query(
        "SELECT g AS name, count() AS c FROM request_audit ARRAY JOIN guardrails_triggered AS g "
        f"WHERE {w} GROUP BY g ORDER BY c DESC, g LIMIT 10", params, tenant_id=tenant_id)
    row = agg[0] if agg else {}
    total, blocked = int(row.get("total") or 0), int(row.get("blocked") or 0)
    latency_sum = float(row.get("latency_sum") or 0.0)
    return {
        "total_requests": total,
        "block_rate": round(blocked / total, 4) if total > 0 else 0.0,
        "blocked_count": blocked,
        "top_guardrails": [{"name": r["name"], "count": int(r["c"])} for r in top],
        "avg_latency_ms": round(latency_sum / total, 2) if total > 0 else 0.0,
    }


# ------------------------------------------------------------------ dashboard

DASHBOARD_GROUP_CAP = 200_000


def dashboard_items(tenant_id, days: int) -> tuple[list[tuple[dict, int]], list[dict], bool]:
    """For storage/guardrail_metrics.py get_blocked_dashboard. Returns
    (issue groups as (entry, count), the 10 most recent blocks, truncated). The
    grouping happens in ClickHouse, so the whole window is counted."""
    tenant_id = _tenant(tenant_id)
    params = {"days": int(days)}
    w = ("tenant_id = {tenant_id:String} AND ts >= now64(3) - toIntervalDay({days:UInt16}) "
         "AND (action_taken IN ('block', 'warn') OR notEmpty(guardrails_triggered))")
    groups = clickhouse_sink.query(
        "SELECT action_taken, guardrails_triggered, agent_id, "
        "if(device_id != '', device_id, JSONExtractString(metadata, 'device_id')) AS device, "
        "JSONExtractString(metadata, 'destination') AS destination, count() AS n "
        f"FROM request_audit WHERE {w} "
        "GROUP BY action_taken, guardrails_triggered, agent_id, device, destination "
        f"LIMIT {DASHBOARD_GROUP_CAP + 1}", params, tenant_id=tenant_id)
    truncated = len(groups) > DASHBOARD_GROUP_CAP
    items = []
    for g in groups[:DASHBOARD_GROUP_CAP]:
        items.append(({"action_taken": g["action_taken"],
                       "guardrails_triggered": list(g["guardrails_triggered"]),
                       "agent_key": g["agent_id"],
                       "metadata": {"device_id": g["device"], "destination": g["destination"]}},
                      int(g["n"])))
    recent = clickhouse_sink.query(
        "SELECT toString(ts) AS ts_text, toUnixTimestamp64Milli(ts) AS ts_ms, agent_id, "
        "if(device_id != '', device_id, JSONExtractString(metadata, 'device_id')) AS device, "
        "JSONExtractString(metadata, 'destination') AS destination, guardrails_triggered, input_text "
        f"FROM request_audit WHERE {w} AND action_taken = 'block' ORDER BY ts DESC LIMIT 10",
        params, tenant_id=tenant_id)
    blocks = [{"ts": int(r["ts_ms"]) / 1000.0, "timestamp": _iso(r["ts_text"], tz=False),
               "agent_key": r["agent_id"] or "(unknown)", "device_id": r["device"] or "(unknown)",
               "destination": r["destination"], "guardrails": [str(t) for t in r["guardrails_triggered"]],
               "message": str(r["input_text"] or "")[:120]} for r in recent]
    return items, blocks, truncated


# ------------------------------------------------------------------ HTTP mapping

def register_error_handlers(app) -> None:
    """Map store-unavailable to 503 and bad read requests to 400 on an app.
    Visible failure, never a silent Redis fallback (the spec, section 5)."""
    from fastapi.responses import JSONResponse

    async def _unavailable(request, exc):
        return JSONResponse(status_code=503, content={"error": "telemetry_store_unavailable"})

    async def _bad(request, exc):
        return JSONResponse(status_code=400, content={"error": "bad_telemetry_query",
                                                      "detail": str(exc)[:200]})

    app.add_exception_handler(clickhouse_sink.TelemetryStoreUnavailable, _unavailable)
    app.add_exception_handler(TelemetryQueryError, _bad)
