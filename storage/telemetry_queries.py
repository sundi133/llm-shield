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


# ------------------------------------------------------------------ Telemetry tab

# docs/specs/clickhouse-telemetry-query.md. GET /v1/tenant/me/telemetry in
# ClickHouse mode: filter, count and page in SQL instead of reading the whole
# range into the admin process. Each predicate mirrors the route's Python loop.

#: Laptop users a directory filter may resolve in one range.
MAX_DEVICE_USERS = 50_000

_TOOL_CALLS = "JSONExtractArrayRaw(metadata, 'tool_calls')"
_USER_KEY = "JSONExtractString(metadata, 'device_user', 'key')"
#: The fields the Redis path joins with spaces for `q`, in the same order.
_HAYSTACK = (
    "concat(input_text, ' ', JSONExtractString(metadata, 'block_reason'), ' ', agent_id, ' ', "
    "JSONExtractString(metadata, 'user_role'), ' ', JSONExtractString(metadata, 'device_id'), ' ', "
    "JSONExtractString(metadata, 'device_user', 'name'), ' ', "
    "arrayStringConcat(arrayMap(t -> concat(JSONExtractString(t, 'tool_name'), ' ', "
    f"JSONExtractString(t, 'rbac', 'message')), {_TOOL_CALLS}), ' '), ' ', "
    # Policy names (core/telemetry_policies.py). Most rows have none, so the
    # guardrail lists are parsed only when the row mentions one.
    "if(position(metadata, '\"policies\"') = 0, '', "
    "arrayStringConcat(arrayMap(p -> JSONExtractString(p, 'name'), arrayFlatten(arrayMap("
    "g -> JSONExtractArrayRaw(g, 'policies'), arrayConcat("
    "JSONExtractArrayRaw(metadata, 'input_guardrails'), "
    "JSONExtractArrayRaw(metadata, 'output_guardrails'))))), ' ')))")


def _keys_param(keys) -> str:
    return json.dumps(sorted({str(k) for k in keys if k}))


def _chat_where(tenant_id: str, filters: dict, directory: bool = True) -> tuple[str, dict]:
    """WHERE clause and bound parameters for the tenant's chat rows. With
    directory=False the directory filters (q_keys, department_keys) are left
    out, for listing the laptop users they are resolved from."""
    where = ["tenant_id = {tenant_id:String}", "kind = 'agent_chat_telemetry'"]
    params: dict = {}
    for op, key in ((">=", "since"), ("<=", "until")):
        t = _when(filters.get(key), key)
        if t:
            where.append(f"ts {op} {{{key}:DateTime64(3)}}")
            params[key] = t
    if filters.get("agent_key"):
        where.append("agent_id = {agent_key:String}")
        params["agent_key"] = str(filters["agent_key"])
    if filters.get("status"):
        where.append("action_taken = {status:String}")
        params["status"] = str(filters["status"])
    if filters.get("tool_name"):
        where.append(f"arrayExists(t -> JSONExtractString(t, 'tool_name') = {{tool_name:String}}, "
                     f"{_TOOL_CALLS})")
        params["tool_name"] = str(filters["tool_name"])
    team = filters.get("team")
    if team is not None:
        # "(none)": no usable rule recorded (route's _row_scope returns None).
        where.append("JSONExtractString(metadata, 'policy_scope', 'rule') = {team:String}")
        params["team"] = "" if team == "(none)" else str(team)
    if directory and filters.get("department_keys") is not None:
        where.append(f"has(JSONExtract({{department_keys:String}}, 'Array(String)'), {_USER_KEY})")
        params["department_keys"] = _keys_param(filters["department_keys"])
    if filters.get("q"):
        match = f"positionCaseInsensitiveUTF8({_HAYSTACK}, {{q:String}}) > 0"
        params["q"] = str(filters["q"])
        if directory and filters.get("q_keys"):
            match = f"({match} OR has(JSONExtract({{q_keys:String}}, 'Array(String)'), {_USER_KEY}))"
            params["q_keys"] = _keys_param(filters["q_keys"])
        where.append(match)
    return " AND ".join(where), params


def chat_summary(tenant_id, filters: Optional[dict] = None) -> dict:
    """Totals over every matching chat row: the Telemetry tiles and "of N"."""
    tenant_id = _tenant(tenant_id)
    w, params = _chat_where(tenant_id, filters or {})
    rows = clickhouse_sink.query(
        "SELECT action_taken AS st, count() AS n, "
        f"sum(length({_TOOL_CALLS})) AS tc, "
        f"sum(arrayCount(t -> NOT JSONExtractBool(t, 'rbac', 'allowed'), {_TOOL_CALLS})) AS btc "
        f"FROM request_audit WHERE {w} GROUP BY action_taken", params, tenant_id=tenant_id)
    by_status: dict = {}
    total = tool_calls = blocked = 0
    for r in rows:
        n = int(r.get("n") or 0)
        by_status[r.get("st") or ""] = by_status.get(r.get("st") or "", 0) + n
        total += n
        tool_calls += int(r.get("tc") or 0)
        blocked += int(r.get("btc") or 0)
    return {"total": total, "by_status": by_status, "tool_calls": tool_calls,
            "blocked_tool_calls": blocked}


def chat_page(tenant_id, filters: Optional[dict] = None, limit: int = 50,
              offset: int = 0) -> list[dict]:
    """One page of matching chat rows, newest first; audit() records plus `id`."""
    tenant_id = _tenant(tenant_id)
    limit, offset = _page(limit, offset)
    if limit == 0:
        return []
    w, params = _chat_where(tenant_id, filters or {})
    params.update(limit=limit, offset=offset)
    # Two steps: pick the page's rows by (ts, event_id) alone, then read the
    # wide columns (prompt text, metadata) for those rows only. Sorting the
    # wide rows directly read ~1 GB and held ~3 GB of memory per page at 9M
    # rows; this reads ~130 MB and holds ~100 MB (spec, section 8).
    sql = (_AUDIT_COLS.replace("SELECT ", "SELECT toString(event_id) AS event_id, ", 1) + w +
           " AND (ts, event_id) IN (SELECT ts, event_id FROM request_audit WHERE " + w +
           " ORDER BY ts DESC, event_id DESC LIMIT {limit:UInt32} OFFSET {offset:UInt32})"
           " ORDER BY ts DESC, event_id DESC")
    out = []
    for r in clickhouse_sink.query(sql, params, tenant_id=tenant_id):
        rec = _audit_record(r)
        rec["id"] = r.get("event_id") or None
        out.append(rec)
    return out


def chat_device_users(tenant_id, filters: Optional[dict] = None) -> list[tuple[str, str]]:
    """Distinct (device id, laptop user key) pairs among the matching chat rows,
    ignoring the directory filters, so those can be resolved from the directory."""
    tenant_id = _tenant(tenant_id)
    f = {k: v for k, v in (filters or {}).items() if k != "q"}
    w, params = _chat_where(tenant_id, f, directory=False)
    params["cap"] = MAX_DEVICE_USERS + 1
    rows = clickhouse_sink.query(
        f"SELECT DISTINCT JSONExtractString(metadata, 'device_id') AS d, {_USER_KEY} AS k "
        f"FROM request_audit WHERE {w} AND d != '' AND k != '' LIMIT {{cap:UInt32}}",
        params, tenant_id=tenant_id)
    if len(rows) > MAX_DEVICE_USERS:
        raise TelemetryQueryError(
            f"more than {MAX_DEVICE_USERS} laptop users in this range: narrow the time range")
    return [(str(r["d"]), str(r["k"])) for r in rows]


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
