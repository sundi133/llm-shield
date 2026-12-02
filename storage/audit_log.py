"""Audit logging backed by Redis for LLM Shield.

Stores audit entries in a Redis sorted set (scored by timestamp) so that
both the admin app and the Shield server share the same telemetry data.

Redis keys:
    audit:{tenant_id}  → ZSET of JSON entries, scored by unix timestamp
    audit:global        → ZSET for entries without a tenant_id

With SHIELD_CLICKHOUSE_URL set, every entry is also queued for ClickHouse, and
in "clickhouse" mode (the default once configured) the sets above are no longer
written. docs/specs/clickhouse-telemetry.md
"""

import asyncio
import contextvars
import functools
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Optional

from storage import clickhouse_sink, telemetry_context, telemetry_rows


# Max entries to keep per tenant (rolling window)
_MAX_ENTRIES = int(os.getenv("AUDIT_MAX_ENTRIES", "1000000"))
# TTL for audit entries in seconds (default 30 days)
_AUDIT_TTL = int(os.getenv("AUDIT_TTL_SECONDS", str(30 * 86400)))


#: Portal READS (Telemetry, and the Overview tab's six parallel calls) run on
#: their own small pool (docs/specs/telemetry-read-cost.md, task 1). They are synchronous Redis calls, each an HTTPS round trip on
#: Upstash, so on the event loop they froze every other admin request. They do
#: not use the default executor: audit WRITES (log() below) and guard-path work
#: (file screening, cross-app flow checks, the chat gateway) wait on that one,
#: and a slow window read must never hold them up.
_READ_POOL_WORKERS = 8
_read_pool: Optional[ThreadPoolExecutor] = None
_read_pool_lock = threading.Lock()


def _get_read_pool() -> ThreadPoolExecutor:
    global _read_pool
    if _read_pool is None:
        with _read_pool_lock:
            if _read_pool is None:
                _read_pool = ThreadPoolExecutor(max_workers=_READ_POOL_WORKERS,
                                                thread_name_prefix="telemetry-read")
    return _read_pool


async def run_read(fn, *args, **kwargs):
    """Run a synchronous telemetry read on the read pool and await its result.
    Like asyncio.to_thread (the caller's contextvars go with it), but never on
    the default executor. The function runs unchanged, so it returns exactly
    what calling it directly would; only the thread differs."""
    loop = asyncio.get_running_loop()
    ctx = contextvars.copy_context()
    return await loop.run_in_executor(
        _get_read_pool(), functools.partial(ctx.run, fn, *args, **kwargs))


def _get_redis():
    """Get the shared Redis connection from tenant_store."""
    try:
        from storage.tenant_store import _get_redis as get_redis
        return get_redis()
    except Exception:
        return None


def _chain_append(scope: str, record: dict) -> None:
    """Append to the tamper-evident chain when enabled (best-effort)."""
    try:
        from storage import audit_chain
        audit_chain.enqueue(scope, record)
    except Exception:
        pass


#: Stored input length. A device-agent row whose tenant turned the full prompt
#: on keeps what the laptop sent, up to 8,000 characters
#: (docs/specs/device-full-prompt-capture.md); every other row keeps 500.
_INPUT_CAP = 500
_DEVICE_FULL_CAP = 8000


def _input_cap(metadata) -> int:
    dp = metadata.get("device_prompt") if isinstance(metadata, dict) else None
    return _DEVICE_FULL_CAP if isinstance(dp, dict) and dp.get("capture") == "full" else _INPUT_CAP


class AuditLogger:
    """Async-compatible audit logger backed by Redis."""

    def _redis_key(self, tenant_id: str | None) -> str:
        if tenant_id:
            return f"audit:{tenant_id}"
        return "audit:global"

    @property
    def enabled(self) -> bool:
        """Check if audit logging is enabled via config or env var."""
        env = os.getenv("AUDIT_LOGGING_ENABLED", "true")
        if env.lower() in ("false", "0", "no"):
            return False
        return True

    async def log(self, entry: dict):
        """Fire-and-forget audit log write to Redis.

        Spawns the write as a background task so the API response
        is never blocked by Redis latency.
        """
        if not self.enabled:
            return

        try:
            loop = asyncio.get_running_loop()
            # The executor does not carry contextvars, so take the request's
            # telemetry context here, on the request's own task.
            loop.run_in_executor(None, self._write_sync, entry, telemetry_context.current())
        except Exception:
            pass

    def _write_sync(self, entry: dict, ctx: Optional[dict] = None):
        """Synchronous Redis write — runs in a thread pool."""
        try:
            tenant_id = None
            metadata = entry.get("metadata", {})
            if isinstance(metadata, dict):
                tenant_id = metadata.get("tenant_id")

            ts = time.time()
            ch_mode = clickhouse_sink.mode()
            if ch_mode != "off":
                # Full input, before the 500-character cut below: the row stores
                # its length (and an HMAC if keyed), never the text by default.
                clickhouse_sink.enqueue("request_audit", functools.partial(
                    telemetry_rows.audit_row, dict(entry, metadata=dict(metadata) if isinstance(metadata, dict) else {}),
                    tenant_id or "", ctx or {}, ts))

            input_text = entry.get("input_text", "")
            cap = _input_cap(metadata)
            if input_text and len(input_text) > cap:
                input_text = input_text[:cap]

            record = {
                "timestamp": datetime.utcnow().isoformat(),
                "ts": ts,
                "agent_key": entry.get("agent_key", ""),
                "endpoint": entry.get("endpoint", ""),
                "input_text": input_text,
                "action_taken": entry.get("action_taken", "pass"),
                "guardrails_triggered": entry.get("guardrails_triggered", []),
                "latency_ms": entry.get("latency_ms", 0.0),
                "metadata": metadata,
            }
            if ch_mode == "clickhouse":
                _chain_append(f"audit:{tenant_id}" if tenant_id else "audit:global", record)
                return

            r = _get_redis()
            if not r:
                return
            key = self._redis_key(tenant_id)
            r.zadd(key, {json.dumps(record): ts})
            # Retention by AGE, per entry. Drop only entries older than the TTL
            # window (score = ts), so an active tenant always keeps its last
            # _AUDIT_TTL of history.
            #
            # A key-level `expire` was the bug this replaces: it set a 30-day TTL
            # ONCE (when ttl==-1) and never refreshed it, so the WHOLE key — every
            # message — expired ~30 days after its FIRST write regardless of
            # activity, wiping all audit/telemetry at once.
            r.zremrangebyscore(key, 0, ts - _AUDIT_TTL)
            count = r.zcard(key)
            if count and count > _MAX_ENTRIES:
                r.zremrangebyrank(key, 0, count - _MAX_ENTRIES - 1)
            # A SLIDING key TTL as a space backstop only: refreshed on every write
            # so it never fires while the tenant is active, and reclaims the key
            # after _AUDIT_TTL of total silence (by which point score-trimming has
            # already emptied it anyway).
            r.expire(key, _AUDIT_TTL)

            # Tamper-evident chain (opt-in). This already runs in a thread-pool
            # executor, so appending here is off the guard hot path.
            _chain_append(f"audit:{tenant_id}" if tenant_id else "audit:global", record)
        except Exception:
            pass

    async def query(
        self,
        filters: Optional[dict] = None,
        limit: int = 100,
        offset: int = 0,
        tenant_id: str | None = None,
    ) -> list:
        """Query audit log entries with optional filters.

        When `since`/`until` are in filters, uses ZREVRANGEBYSCORE for
        efficient time-range queries instead of fetching everything.
        With ClickHouse as the telemetry store, the same query runs there,
        off the event loop.
        """
        if clickhouse_sink.read_enabled():
            from storage import telemetry_queries
            return await asyncio.to_thread(telemetry_queries.audit, tenant_id, filters, limit, offset,
                                           _MAX_ENTRIES)
        return await run_read(self._query_redis, filters, limit, offset, tenant_id)

    def _query_redis(self, filters: Optional[dict], limit: int, offset: int,
                     tenant_id: str | None) -> list:
        """The Redis read behind query(), unchanged; runs on the read pool."""
        r = _get_redis()
        if not r:
            return []

        key = self._redis_key(tenant_id)
        try:
            # Use score-based range when time filters are provided
            if filters and ("since" in filters or "until" in filters):
                min_score = "-inf"
                max_score = "+inf"
                if "since" in filters:
                    try:
                        min_score = datetime.fromisoformat(
                            filters["since"].replace("Z", "+00:00")
                        ).timestamp()
                    except (ValueError, TypeError):
                        min_score = "-inf"
                if "until" in filters:
                    try:
                        max_score = datetime.fromisoformat(
                            filters["until"].replace("Z", "+00:00")
                        ).timestamp()
                    except (ValueError, TypeError):
                        max_score = "+inf"
                try:
                    # Upstash Redis uses offset/count params
                    raw_entries = r.zrevrangebyscore(
                        key, max_score, min_score, offset=0, count=_MAX_ENTRIES
                    )
                except TypeError:
                    # Standard redis-py uses start/num params
                    raw_entries = r.zrevrangebyscore(
                        key, max_score, min_score, start=0, num=_MAX_ENTRIES
                    )
            else:
                raw_entries = r.zrevrange(key, offset, offset + limit - 1)

            if not raw_entries:
                return []

            results = []
            for raw in raw_entries:
                try:
                    entry = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    continue

                # Apply non-time filters
                if filters:
                    if "agent_key" in filters and entry.get("agent_key") != filters["agent_key"]:
                        continue
                    if "action_taken" in filters and entry.get("action_taken") != filters["action_taken"]:
                        continue

                results.append(entry)

            return results
        except Exception:
            return []

    async def get_stats(self, since: Optional[datetime] = None, tenant_id: str | None = None) -> dict:
        """Get aggregated statistics from the audit log."""
        if clickhouse_sink.read_enabled():
            from storage import telemetry_queries
            return await asyncio.to_thread(telemetry_queries.audit_stats, tenant_id, since)
        return await run_read(self._stats_redis, since, tenant_id)

    def _stats_redis(self, since: Optional[datetime], tenant_id: str | None) -> dict:
        """The Redis read behind get_stats(), unchanged; runs on the read pool."""
        r = _get_redis()
        if not r:
            return {
                "total_requests": 0, "block_rate": 0.0, "blocked_count": 0,
                "top_guardrails": [], "avg_latency_ms": 0.0,
            }

        key = self._redis_key(tenant_id)
        try:
            if since:
                min_score = since.timestamp()
                raw_entries = r.zrangebyscore(key, min_score, "+inf")
            else:
                raw_entries = r.zrange(key, 0, -1)

            if not raw_entries:
                return {
                    "total_requests": 0, "block_rate": 0.0, "blocked_count": 0,
                    "top_guardrails": [], "avg_latency_ms": 0.0,
                }

            total = 0
            blocked = 0
            latency_sum = 0.0
            guardrail_counts: dict[str, int] = {}

            for raw in raw_entries:
                try:
                    entry = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    continue

                total += 1
                if entry.get("action_taken") == "block":
                    blocked += 1
                latency_sum += entry.get("latency_ms", 0.0)

                triggered = entry.get("guardrails_triggered", [])
                if isinstance(triggered, list):
                    for g in triggered:
                        guardrail_counts[g] = guardrail_counts.get(g, 0) + 1

            top_guardrails = sorted(
                guardrail_counts.items(), key=lambda x: x[1], reverse=True
            )[:10]

            return {
                "total_requests": total,
                "block_rate": round(blocked / total, 4) if total > 0 else 0.0,
                "blocked_count": blocked,
                "top_guardrails": [
                    {"name": name, "count": count} for name, count in top_guardrails
                ],
                "avg_latency_ms": round(latency_sum / total, 2) if total > 0 else 0.0,
            }
        except Exception:
            return {
                "total_requests": 0, "block_rate": 0.0, "blocked_count": 0,
                "top_guardrails": [], "avg_latency_ms": 0.0,
            }


# Module-level singleton
audit_logger = AuditLogger()
