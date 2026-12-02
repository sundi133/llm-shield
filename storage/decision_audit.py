"""Runtime Decision Audit — logs every guardrail enforcement decision.

Unlike admin_audit (which tracks policy CRUD), this tracks runtime enforcement:
"tool X was blocked for user Y at time Z because of policy P"

Critical for SOC2 compliance and incident investigation.

Redis keys:
    decisions:{tenant_id}  → LIST of decision entries (capped at 50k)
    decisions:global       → LIST of all decisions (capped at 200k)

With SHIELD_CLICKHOUSE_URL set, every decision is also queued for ClickHouse,
and in "clickhouse" mode (the default once configured) the Redis lists above
are no longer written. docs/specs/clickhouse-telemetry.md
"""

import functools
import json
import logging
from datetime import datetime, timezone
from typing import Optional

from storage import clickhouse_sink, telemetry_context, telemetry_rows
from storage.tenant_store import _get_redis, _fallback_store

logger = logging.getLogger("votal.decision_audit")

_MAX_ENTRIES_PER_TENANT = 50000
_MAX_GLOBAL_ENTRIES = 200000


def log_decision(
    tenant_id: str,
    action: str,
    guardrail: str,
    agent_key: str = "",
    tool_name: Optional[str] = None,
    user_role: Optional[str] = None,
    session_id: Optional[str] = None,
    reason: str = "",
    source_ip: str = "",
    metadata: Optional[dict] = None,
) -> dict:
    """Log a guardrail enforcement decision.

    Args:
        tenant_id: Tenant identifier
        action: Decision action (block, warn, pass, log)
        guardrail: Guardrail name that made the decision
        agent_key: Agent that triggered the check
        tool_name: Tool being checked (if applicable)
        user_role: Role of the user
        session_id: Session identifier
        reason: Human-readable reason for the decision
        source_ip: Source IP of the request
        metadata: Additional context (guardrail details, params, etc.)

    Returns:
        The stored decision entry.
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tenant_id": tenant_id,
        "action": action,
        "guardrail": guardrail,
        "agent_key": agent_key,
        "tool_name": tool_name,
        "user_role": user_role,
        "session_id": session_id,
        "reason": reason,
        "source_ip": source_ip,
        "metadata": metadata or {},
    }
    # Optional ClickHouse telemetry (docs/specs/clickhouse-telemetry.md). The
    # row is built later on the sink's writer thread; here it is one put_nowait.
    # In "clickhouse" mode the Redis telemetry writes below are skipped, which
    # also removes their four synchronous round trips from the guard path.
    ch_mode = clickhouse_sink.mode()
    if ch_mode != "off":
        clickhouse_sink.enqueue("decisions", functools.partial(
            telemetry_rows.decision_row, dict(entry, metadata=dict(entry["metadata"]) if isinstance(entry["metadata"], dict) else {}),
            telemetry_context.current()))
    if ch_mode == "clickhouse":
        _chain(tenant_id, entry)
        return entry

    entry_json = json.dumps(entry)

    r = _get_redis()
    if r:
        try:
            # Push to tenant-specific list
            tenant_key = f"decisions:{tenant_id}"
            r.lpush(tenant_key, entry_json)
            r.ltrim(tenant_key, 0, _MAX_ENTRIES_PER_TENANT - 1)

            # Push to global list
            r.lpush("decisions:global", entry_json)
            r.ltrim("decisions:global", 0, _MAX_GLOBAL_ENTRIES - 1)
        except Exception as e:
            logger.warning(f"Failed to write decision audit entry: {e}")
    else:
        # Fallback store (for dev/testing)
        tenant_key = f"decisions:{tenant_id}"
        existing = _fallback_store.get(tenant_key, "[]")
        entries = json.loads(existing)
        entries.insert(0, entry)
        entries = entries[:_MAX_ENTRIES_PER_TENANT]
        _fallback_store[tenant_key] = json.dumps(entries)

        global_entries = json.loads(_fallback_store.get("decisions:global", "[]"))
        global_entries.insert(0, entry)
        global_entries = global_entries[:_MAX_GLOBAL_ENTRIES]
        _fallback_store["decisions:global"] = json.dumps(global_entries)

    _chain(tenant_id, entry)
    return entry


def _chain(tenant_id: str, entry: dict) -> None:
    """Tamper-evident chain (opt-in, off-thread so the guard path is unaffected).
    Runs in every telemetry mode."""
    try:
        from storage import audit_chain
        audit_chain.enqueue(f"decisions:{tenant_id}", entry)
    except Exception:
        pass


def query_decisions(
    tenant_id: Optional[str] = None,
    action: Optional[str] = None,
    guardrail: Optional[str] = None,
    agent_key: Optional[str] = None,
    tool_name: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict]:
    """Query decision audit log with filters.

    Args:
        tenant_id: Filter by tenant (uses tenant list; None uses global)
        action: Filter by action (block, warn, pass)
        guardrail: Filter by guardrail name
        agent_key: Filter by agent key
        tool_name: Filter by tool name
        since: ISO timestamp - only entries after this time
        until: ISO timestamp - only entries before this time
        limit: Max results to return
        offset: Skip first N matching results

    Returns:
        List of matching decision entries (newest first).
    """
    if clickhouse_sink.read_enabled():
        # Filters in SQL over the whole retention window (docs/specs/clickhouse-telemetry.md).
        from storage import telemetry_queries
        return telemetry_queries.decisions(
            tenant_id, action=action, guardrail=guardrail, agent_key=agent_key,
            tool_name=tool_name, since=since, until=until, limit=limit, offset=offset)

    key = f"decisions:{tenant_id}" if tenant_id else "decisions:global"
    # Read at most this many entries, as before: extra to allow for filtering.
    fetch_count = (offset + limit) * 4

    r = _get_redis()
    if r:
        pages = _redis_pages(r, key, fetch_count)
    else:
        raw_json = _fallback_store.get(key, "[]")
        all_entries = json.loads(raw_json)
        pages = iter([[json.dumps(e) for e in all_entries[:fetch_count]]])

    try:
        return _filter_pages(pages, action=action, guardrail=guardrail, agent_key=agent_key,
                             tool_name=tool_name, since=since, until=until,
                             limit=limit, offset=offset)
    except _ReadError as e:
        # As before: a failed read returns nothing rather than a partial list.
        logger.error(f"Decision audit query failed: {e.__cause__}")
        return []


def _filter_pages(pages, *, action, guardrail, agent_key, tool_name, since, until,
                  limit, offset) -> list[dict]:
    results = []
    skipped = 0

    # Pages arrive newest first (log_decision LPUSHes). The filters, offset and
    # limit below are exactly as before; the paging only lets the read stop
    # sooner (docs/specs/telemetry-read-cost.md, task 5):
    #   - once `limit` matches are found (the old loop stopped there too, but
    #     only after downloading all `fetch_count` entries), and
    #   - once a whole page is older than `since`. Entries are timestamped just
    #     before they are pushed, so the list is newest-first to within a few
    #     concurrent writers; a whole page (1,000) of older entries means none
    #     further down can be newer.
    for page in pages:
        page_all_older = bool(since)
        for item in page:
            if isinstance(item, bytes):
                item = item.decode()
            entry = json.loads(item) if isinstance(item, str) else item

            if page_all_older:
                ts = entry.get("timestamp", "")
                # Anything not a plain older timestamp keeps the read going.
                if not (isinstance(ts, str) and ts < since):
                    page_all_older = False

            # Apply filters
            if action and entry.get("action") != action:
                continue
            if guardrail and entry.get("guardrail") != guardrail:
                continue
            if agent_key and entry.get("agent_key") != agent_key:
                continue
            if tool_name and entry.get("tool_name") != tool_name:
                continue
            if since and entry.get("timestamp", "") < since:
                continue
            if until and entry.get("timestamp", "") > until:
                continue

            # Handle offset
            if skipped < offset:
                skipped += 1
                continue

            results.append(entry)
            if len(results) >= limit:
                return results
        if page_all_older:
            break

    return results


class _ReadError(Exception):
    """An LRANGE failed while paging the decisions list."""


#: Entries per LRANGE when reading the decisions list.
_READ_PAGE = 1000


def _redis_pages(r, key: str, fetch_count: int):
    """LRANGE pages of `key`, newest first, covering at most the first
    `fetch_count` entries (the same span the single LRANGE used to read).
    Stops at the end of the list. A Redis error raises _ReadError, and the
    caller returns [] as it did when the single LRANGE failed."""
    if fetch_count <= 0:
        # limit=0: the single LRANGE asked for 0..-1, the whole list. Keep that.
        try:
            yield r.lrange(key, 0, fetch_count - 1)
        except Exception as e:
            raise _ReadError() from e
        return
    start = 0
    while start < fetch_count:
        stop = min(start + _READ_PAGE, fetch_count) - 1
        try:
            page = r.lrange(key, start, stop)
        except Exception as e:
            raise _ReadError() from e
        if not page:
            return
        yield page
        if len(page) < stop - start + 1:
            return
        start = stop + 1
