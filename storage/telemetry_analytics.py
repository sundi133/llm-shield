"""Traces and analytics reads, ClickHouse only. docs/specs/clickhouse-telemetry.md task 7.

There is no Redis equivalent: spans and per-call usage are only kept in
ClickHouse. Served whenever ClickHouse is configured (dual or clickhouse mode).
Every query is tenant-scoped and every value a bound parameter; metric, group
and interval names map through fixed tables to SQL, never from input.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from storage import clickhouse_sink
from storage.telemetry_queries import TelemetryQueryError, _iso, _meta, _page, _tenant, _when

_TRACE_ID = re.compile(r"^[0-9a-f]{32}$")
TRACE_SPAN_CAP = 5000
DEFAULT_TRACE_WINDOW_DAYS = 7
_FMT = "%Y-%m-%d %H:%M:%S.%f"


def _window(since, until, default_days: int) -> tuple[str, Optional[str]]:
    s = _when(since, "since") or _when(datetime.now(timezone.utc) - timedelta(days=default_days), "since")
    return s, _when(until, "until")


# ------------------------------------------------------------------ trace list

def traces(tenant_id, *, agent_key=None, source=None, verdict=None, team=None,
           since=None, until=None, limit: int = 50, offset: int = 0) -> dict:
    """One summary per trace, newest first. Without `since`, the last 7 days."""
    tenant_id = _tenant(tenant_id)
    limit, offset = _page(limit, offset)
    since_s, until_s = _window(since, until, DEFAULT_TRACE_WINDOW_DAYS)
    where = ["tenant_id = {tenant_id:String}", "trace_id != ''", "ts >= {since:DateTime64(3)}"]
    params: dict = {"since": since_s, "limit": min(limit, 200), "offset": offset}
    if until_s:
        where.append("ts <= {until:DateTime64(3)}")
        params["until"] = until_s
    for col, key, val in (("agent_id", "agent_key", agent_key), ("source", "source", source),
                          ("team", "team", team)):
        if val:
            where.append(f"{col} = {{{key}:String}}")
            params[key] = str(val)
    having = ""
    if verdict:
        having = " HAVING countIf(verdict = {verdict:String}) > 0"
        params["verdict"] = str(verdict)
    grouped = (
        # Aliases never reuse a column name: ClickHouse resolves a later use of
        # the name (WHERE, other expressions) to the alias, not the column.
        "SELECT trace_id, anyHeavy(agent_id) AS t_agent, anyHeavy(source) AS t_source, "
        "anyHeavy(session_id) AS t_session, toString(min(ts)) AS t_started, "
        "max(toUnixTimestamp64Milli(ts) + toInt64(duration_ms)) - min(toUnixTimestamp64Milli(ts)) AS t_duration, "
        "count() AS t_spans, countIf(verdict = 'block') AS t_blocks, countIf(verdict = 'redact') AS t_redactions, "
        "countIf(JSONExtractString(attributes, 'hook') = 'PreToolUse' OR kind = 'mcp') AS t_tools, "
        "countIf(input_hash != '') - uniqExactIf((tool_name, input_hash), input_hash != '') AS t_repeat, "
        "sum(input_tokens) AS t_in, sum(output_tokens) AS t_out, sum(cost_usd) AS t_cost "
        f"FROM spans WHERE {' AND '.join(where)} GROUP BY trace_id{having}")
    rows = clickhouse_sink.query(
        grouped + " ORDER BY t_started DESC LIMIT {limit:UInt32} OFFSET {offset:UInt32}", params, tenant_id=tenant_id)
    total = clickhouse_sink.query(f"SELECT count() AS n FROM ({grouped})", params, tenant_id=tenant_id)
    names = {"t_duration": "duration_ms", "t_spans": "spans", "t_blocks": "blocks", "t_redactions": "redactions",
             "t_tools": "tools", "t_repeat": "repeat_calls", "t_in": "input_tokens", "t_out": "output_tokens"}
    out = [{"trace_id": r["trace_id"], "agent_key": r["t_agent"], "source": r["t_source"],
            "session_id": r["t_session"], "started": _iso(r["t_started"], tz=True),
            **{v: int(r.get(k) or 0) for k, v in names.items()}, "cost_usd": float(r.get("t_cost") or 0.0)}
           for r in rows]
    return {"traces": out, "total": int((total[0] if total else {}).get("n") or 0), "since": _iso(since_s, tz=True)}


# ------------------------------------------------------------------ trace detail

def trace_detail(tenant_id, trace_id: str) -> Optional[dict]:
    """Every span in order with offsets from the trace start, the tool runs paired
    from PreToolUse/PostToolUse, and the decisions made in the trace. None when
    this tenant has no such trace (another tenant's id looks exactly the same)."""
    tenant_id = _tenant(tenant_id)
    if not isinstance(trace_id, str) or not _TRACE_ID.match(trace_id):
        raise TelemetryQueryError("trace_id must be 32 lowercase hex characters")
    spans = clickhouse_sink.query(
        "SELECT toString(ts) AS ts_text, toUnixTimestamp64Milli(ts) AS ts_ms, span_id, parent_span_id, name, kind, "
        "source, duration_ms, status, verdict, tool_name, input_hash, input_tokens, output_tokens, cost_usd, "
        "attributes, agent_id, session_id, user_id, device_id FROM spans "
        "WHERE tenant_id = {tenant_id:String} AND trace_id = {trace_id:String} "
        "ORDER BY ts, span_id LIMIT {cap:UInt32}",
        {"trace_id": trace_id, "cap": TRACE_SPAN_CAP + 1}, tenant_id=tenant_id)
    decisions = clickhouse_sink.query(
        "SELECT toString(ts) AS ts_text, toUnixTimestamp64Milli(ts) AS ts_ms, span_id, policy_id, rule_id, category, "
        "severity, decision, enforcement_status, action_outcome, guardrail, tool_name, reason FROM decisions "
        "WHERE tenant_id = {tenant_id:String} AND trace_id = {trace_id:String} ORDER BY ts LIMIT 1000",
        {"trace_id": trace_id}, tenant_id=tenant_id)
    if not spans and not decisions:
        return None
    truncated = len(spans) > TRACE_SPAN_CAP
    spans = spans[:TRACE_SPAN_CAP]
    t0 = min([int(s["ts_ms"]) for s in spans] + [int(d["ts_ms"]) for d in decisions])
    out = [{"span_id": s["span_id"], "parent_span_id": s["parent_span_id"], "name": s["name"],
            "kind": s["kind"], "source": s["source"], "start": _iso(s["ts_text"], tz=True),
            "offset_ms": int(s["ts_ms"]) - t0, "duration_ms": float(s["duration_ms"]), "status": s["status"],
            "verdict": s["verdict"], "tool_name": s["tool_name"], "input_hash": s["input_hash"],
            "input_tokens": int(s["input_tokens"] or 0), "output_tokens": int(s["output_tokens"] or 0),
            "cost_usd": float(s["cost_usd"] or 0.0), "attributes": _meta(s["attributes"]),
            "agent_key": s["agent_id"], "user_id": s["user_id"], "device_id": s["device_id"]} for s in spans]
    out.extend(_tool_runs(out))
    out.sort(key=lambda x: (x["offset_ms"], x["kind"] == "tool_run"))
    keys = ("span_id", "policy_id", "rule_id", "category", "severity", "decision", "enforcement_status",
            "action_outcome", "guardrail", "tool_name", "reason")
    decs = [{"start": _iso(d["ts_text"], tz=True), "offset_ms": int(d["ts_ms"]) - t0, **{k: d[k] for k in keys}}
            for d in decisions]
    first = spans[0] if spans else {}
    return {"trace_id": trace_id, "agent_key": first.get("agent_id", ""), "session_id": first.get("session_id", ""),
            "spans": out, "decisions": decs, "truncated": truncated}


def _tool_runs(spans: list[dict]) -> list[dict]:
    """PreToolUse and PostToolUse with the same tool_use_id bound the tool's own
    run: from the end of the call check to the start of the result check."""
    pre, runs = {}, []
    for s in spans:
        a = s["attributes"] if isinstance(s["attributes"], dict) else {}
        tu = a.get("tool_use_id") or ""
        if not tu:
            continue
        if a.get("hook") == "PreToolUse":
            pre[tu] = s
        elif a.get("hook") == "PostToolUse" and tu in pre:
            p = pre.pop(tu)
            start = p["offset_ms"] + int(p["duration_ms"])
            runs.append({**{k: p[k] for k in ("source", "start", "tool_name", "agent_key", "user_id", "device_id")},
                         "span_id": hashlib.sha256(f"run\x00{p['span_id']}".encode()).hexdigest()[:16],
                         "parent_span_id": p["span_id"],
                         "name": f"tool run: {p['tool_name']}" if p["tool_name"] else "tool run",
                         "kind": "tool_run", "offset_ms": start,
                         "duration_ms": float(max(0, s["offset_ms"] - start)), "status": "OK", "verdict": "",
                         "input_hash": "", "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0,
                         "attributes": {"tool_use_id": tu}})
    return runs


# ------------------------------------------------------------------ time series

# metric -> (table, value expression, additive). One table per metric, so one
# number never mixes two kinds of event.
METRICS: dict[str, tuple[str, str, bool]] = {
    "requests": ("request_audit", "count()", True),
    "block_rate": ("request_audit", "round(countIf(action_taken = 'block') / count(), 4)", False),
    "latency_p50": ("request_audit", "round(quantile(0.5)(latency_ms), 2)", False),
    "latency_p95": ("request_audit", "round(quantile(0.95)(latency_ms), 2)", False),
    "blocks": ("decisions", "countIf(decision = 'deny' AND enforcement_status = 'enforced')", True),
    "would_block": ("decisions", "countIf(decision = 'deny' AND enforcement_status = 'monitor')", True),
    "input_tokens": ("llm_usage", "sum(input_tokens)", True),
    "output_tokens": ("llm_usage", "sum(output_tokens)", True),
    "cost_usd": ("llm_usage", "round(sum(cost_usd), 6)", True),
    "repeat_calls": ("spans", "countIf(input_hash != '') - "
                              "uniqExactIf((trace_id, tool_name, input_hash), input_hash != '')", True),
}
_ALL = ("request_audit", "decisions", "llm_usage", "spans")
GROUPS: dict[str, dict[str, str]] = {
    "agent": {t: "agent_id" for t in _ALL},
    "team": {t: "team" for t in _ALL},
    "source": {t: "source" for t in _ALL},
    "guardrail": {"decisions": "guardrail"},
    "tool": {"decisions": "tool_name", "spans": "tool_name"},
    "model": {"llm_usage": "model"},
}
# interval -> (bucket expression, default days, max days)
INTERVALS = {"hour": ("toStartOfHour(ts)", 2, 14), "day": ("toStartOfDay(ts)", 30, 90)}
TOP_GROUPS = 7      # + 'other' = 8 series, the categorical palette's limit


def timeseries(tenant_id, *, metric: str, interval: str = "day", group_by: Optional[str] = None,
               since=None, until=None) -> dict:
    """Points per bucket, optionally per group. Without `since`: 30 days (day) or
    2 days (hour). Top 7 groups; additive metrics fold the rest into 'other'
    and fill empty buckets with 0."""
    tenant_id = _tenant(tenant_id)
    if metric not in METRICS:
        raise TelemetryQueryError(f"metric must be one of {', '.join(METRICS)}")
    if interval not in INTERVALS:
        raise TelemetryQueryError("interval must be hour or day")
    table, expr, additive = METRICS[metric]
    bucket, default_days, max_days = INTERVALS[interval]
    gcol = None
    if group_by:
        if group_by not in GROUPS:
            raise TelemetryQueryError(f"group_by must be one of {', '.join(GROUPS)}")
        gcol = GROUPS[group_by].get(table)
        if not gcol:
            raise TelemetryQueryError(f"{metric} cannot be grouped by {group_by}")
    since_s, until_s = _window(since, until, default_days)
    start = datetime.strptime(since_s, _FMT).replace(tzinfo=timezone.utc)
    end = datetime.strptime(until_s, _FMT).replace(tzinfo=timezone.utc) if until_s else datetime.now(timezone.utc)
    if end < start:
        raise TelemetryQueryError("until is before since")
    if (end - start).total_seconds() > max_days * 86400 + 1:
        hint = " or interval=day" if interval == "hour" else ""
        raise TelemetryQueryError(f"interval={interval} covers at most {max_days} days; use a shorter range{hint}")
    where = ["tenant_id = {tenant_id:String}", "ts >= {since:DateTime64(3)}"]
    params: dict = {"since": since_s}
    if until_s:
        where.append("ts <= {until:DateTime64(3)}")
        params["until"] = until_s
    g = f"{gcol} AS grp" if gcol else "'' AS grp"
    rows = clickhouse_sink.query(
        f"SELECT toString({bucket}) AS bucket, {g}, {expr} AS value, count() AS n "
        f"FROM {table} WHERE {' AND '.join(where)} GROUP BY bucket, grp ORDER BY bucket",
        params, tenant_id=tenant_id)

    weight: dict = {}
    for r in rows:
        weight[r["grp"]] = weight.get(r["grp"], 0.0) + (float(r["value"] or 0) if additive else int(r["n"] or 0))
    top = sorted(weight, key=lambda k: (-weight[k], k))[:TOP_GROUPS]
    series: dict = {}
    for r in rows:
        if gcol and r["grp"] not in top:
            if not additive:
                continue
            name = "other"
        else:
            name = r["grp"] if gcol else ""
        pts = series.setdefault(name, {})
        b = _label(datetime.strptime(r["bucket"][:19], "%Y-%m-%d %H:%M:%S"), interval)
        v = float(r["value"] or 0)
        pts[b] = pts.get(b, 0.0) + v if additive else v
    labels = _labels(start, end, interval)
    names = (top + (["other"] if "other" in series else [])) if gcol else [""]
    out = []
    for n in names:
        if n not in series:
            continue
        pts = series[n]
        points = [[b, pts.get(b, 0.0)] for b in labels] if additive else [[b, pts[b]] for b in labels if b in pts]
        out.append({"group": n, "points": points})
    return {"metric": metric, "interval": interval, "group_by": group_by or "",
            "since": _iso(since_s, tz=True), "series": out}


def _label(d: datetime, interval: str) -> str:
    return d.strftime("%Y-%m-%d") if interval == "day" else d.strftime("%Y-%m-%dT%H:00:00Z")


def _labels(start: datetime, end: datetime, interval: str) -> list[str]:
    step = timedelta(days=1) if interval == "day" else timedelta(hours=1)
    cur = start.replace(minute=0, second=0, microsecond=0)
    if interval == "day":
        cur = cur.replace(hour=0)
    out = []
    while cur <= end:
        out.append(_label(cur, interval))
        cur += step
    return out
