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
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Optional

from storage import clickhouse_sink, telemetry_context, telemetry_rows

logger = logging.getLogger("votal.audit_log")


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


# ── Hour counts (docs/specs/telemetry-read-cost.md, phase 2) ────────────────
#
# Off unless SHIELD_TELEMETRY_COUNTERS=on. When on, each audit write adds its
# counts to an in-memory tally (no Redis call); a background thread sends the
# tally every SHIELD_TELEMETRY_COUNTERS_FLUSH_S seconds as one MULTI/EXEC of
# HINCRBYs into audit_stats:{tenant_id}:{hour}, hour = int(ts // 3600) UTC.
#
# The Telemetry/Overview read trusts these hashes only after checking them:
# each hour's "entries" field must equal ZCOUNT of audit:{tenant_id} over that
# hour. Anything that makes them disagree (a crash before a send, a plane that
# is not counting yet, a lost send, trimming) sends the read back to the full
# window scan it does today. Counts can make a read faster, never different.

STATS_PREFIX = "audit_stats"
_STATS_TTL = _AUDIT_TTL + 2 * 86400
_PENDING_MAX = 50_000          # (tenant, hour) slots held while Redis is unreachable
#: Commands per MULTI/EXEC, so neither a send nor a 30-day read is one huge request.
_BATCH = 250


def counters_enabled() -> bool:
    return os.getenv("SHIELD_TELEMETRY_COUNTERS", "off").strip().lower() in ("1", "on", "true", "yes")


def _flush_interval() -> float:
    try:
        return max(1.0, float(os.getenv("SHIELD_TELEMETRY_COUNTERS_FLUSH_S", "30")))
    except ValueError:
        return 30.0


def _settle_s() -> float:
    """Hours that ended less than this long ago are read exactly from the ZSET,
    never from counts that may still sit in a process's unsent tally."""
    return max(300.0, 3 * _flush_interval())


def _batches(items, size: int = _BATCH):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def stats_key(tenant_id: str, hour: int) -> str:
    return f"{STATS_PREFIX}:{tenant_id}:{hour}"


def telemetry_counts(entry: dict, tenant_id: str) -> dict:
    """What one audit entry adds to its hour, by the Telemetry route's own rules
    (api/routes_tenant_self.get_my_telemetry): every entry adds `entries`; a chat
    telemetry row of this tenant also adds `messages`, its status, and its tool
    calls and blocked tool calls. Used by the writer, the read's edge scans and
    the backfill, so they cannot disagree. Raises on an entry the route itself
    could not summarise; the caller then counts nothing for it."""
    out = {"entries": 1}
    metadata = entry.get("metadata") or {}
    if metadata.get("kind") != "agent_chat_telemetry" or metadata.get("tenant_id") != tenant_id:
        return out
    tool_calls = metadata.get("tool_calls") or []
    blocked = sum(1 for tc in tool_calls if not ((tc.get("rbac") or {}).get("allowed")))
    status = entry.get("action_taken")
    if not (status is None or isinstance(status, (str, int, float, bool))):
        raise ValueError("unhashable status")
    out["messages"] = 1
    out["st:" + json.dumps(status)] = 1
    if len(tool_calls):
        out["tool_calls"] = len(tool_calls)
    if blocked:
        out["blocked_tool_calls"] = blocked
    return out


def _merge(into: dict, add: dict) -> None:
    for k, v in add.items():
        into[k] = into.get(k, 0) + int(v)


class _HourCounts:
    """Per-process tally of hour counts, sent by its own daemon thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._pending: dict = {}
        self._thread: Optional[threading.Thread] = None
        self._atexit = False

    def add(self, tenant_id, ts: float, entry: dict) -> None:
        try:
            if not isinstance(tenant_id, str):
                return       # the route only ever reads string tenant ids
            incr = telemetry_counts(entry, tenant_id)
            with self._lock:
                slot = self._pending.get((tenant_id, int(ts // 3600)))
                if slot is None:
                    if len(self._pending) >= _PENDING_MAX:
                        return
                    slot = self._pending[(tenant_id, int(ts // 3600))] = {}
                _merge(slot, incr)
                self._ensure_thread()
        except Exception:      # noqa: BLE001 - counting must never affect a write
            pass

    def _ensure_thread(self) -> None:
        # is_alive() is False in a forked child, so each worker starts its own.
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._run, name="telemetry-counts", daemon=True)
            self._thread.start()
            if not self._atexit:
                import atexit
                atexit.register(self.flush)
                self._atexit = True

    def _run(self) -> None:
        while True:
            time.sleep(_flush_interval())
            self.flush()

    def flush(self) -> bool:
        """Send the tally in one MULTI/EXEC. On failure the tally is kept for
        the next try (a send that applied but reported an error counts twice,
        which the read's ZCOUNT check then catches)."""
        with self._lock:
            pending, self._pending = self._pending, {}
        if not pending:
            return True
        try:
            r = _get_redis()
            if not r:
                return False
            from storage.tenant_store import open_transaction, run_pipeline
            slots = list(pending.items())
            while slots:
                pipe, n_cmds, sent = open_transaction(r), 0, 0
                for (tid, hour), fields in slots:
                    if n_cmds and n_cmds + len(fields) + 1 > _BATCH:
                        break
                    key = stats_key(tid, hour)
                    for field, n in fields.items():
                        pipe.hincrby(key, field, n)
                    pipe.expire(key, _STATS_TTL)
                    n_cmds += len(fields) + 1
                    sent += 1
                run_pipeline(pipe)
                slots = slots[sent:]
                pending = dict(slots)    # what is left if the next batch fails
            return True
        except Exception:      # noqa: BLE001
            with self._lock:
                for k, fields in pending.items():
                    slot = self._pending.get(k)
                    if slot is None:
                        if len(self._pending) >= _PENDING_MAX:
                            continue
                        slot = self._pending[k] = {}
                    _merge(slot, fields)
            return False


hour_counts = _HourCounts()


def _score_bounds(filters: Optional[dict]):
    """(min, max) scores for a since/until window, parsed exactly as query()
    parses them."""
    min_score, max_score = "-inf", "+inf"
    if filters and "since" in filters:
        try:
            min_score = datetime.fromisoformat(filters["since"].replace("Z", "+00:00")).timestamp()
        except (ValueError, TypeError):
            min_score = "-inf"
    if filters and "until" in filters:
        try:
            max_score = datetime.fromisoformat(filters["until"].replace("Z", "+00:00")).timestamp()
        except (ValueError, TypeError):
            max_score = "+inf"
    return min_score, max_score


def _zrevrangebyscore(r, key, max_score, min_score, offset: int, count: int):
    try:
        return r.zrevrangebyscore(key, max_score, min_score, offset=offset, count=count)   # upstash
    except TypeError:
        return r.zrevrangebyscore(key, max_score, min_score, start=offset, num=count)      # redis-py


def _parse(raw_entries) -> list:
    out = []
    for raw in raw_entries or []:
        try:
            out.append(json.loads(raw))
        except (json.JSONDecodeError, TypeError):
            continue
    return out


def _settled_hours(min_score: float, max_score) -> tuple:
    """[h0, he): the whole hours inside [min_score, max_score] that ended at
    least _settle_s() ago, as unix seconds on hour boundaries."""
    hi = max_score if isinstance(max_score, float) else float("inf")
    h0 = -(-int(min_score) // 3600) * 3600
    if h0 < min_score:
        h0 += 3600                           # first whole hour starts at or after since
    he = (int(min(hi, time.time() - _settle_s())) // 3600) * 3600
    return h0, he


#: Members per ZREVRANGEBYSCORE page when reading the newest rows.
_ROW_PAGE = 500


class TelemetryReadError(RuntimeError):
    """A time-range read of the audit log failed. Raised only to callers that
    asked for it (strict=True), so a failure is never shown as "no traffic"."""


def _read_window(r, key, max_score, min_score, cap: int) -> list:
    """Every member of `key` with min_score <= score <= max_score, newest
    first, at most `cap`, read _ROW_PAGE at a time.

    One ZREVRANGEBYSCORE for the whole window failed on Upstash once a range
    held enough rows (Bank Co, 12 days and more), and the failure was then
    read as an empty window. Pages keep every response small. An open upper
    bound is pinned to now first, so rows written during the read cannot
    shift the offsets and repeat a row across pages."""
    if max_score == "+inf":
        max_score = time.time()
    out: list = []
    offset = 0
    while len(out) < cap:
        page = _zrevrangebyscore(r, key, max_score, min_score, offset, min(_ROW_PAGE, cap - len(out)))
        if not page:
            break
        out.extend(page)
        if len(page) < _ROW_PAGE:
            break
        offset += len(page)
    return out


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
            if tenant_id and counters_enabled():
                # In memory only; sent in batches by another thread. Never
                # raises, never touches Redis here (telemetry-read-cost, phase 2).
                hour_counts.add(tenant_id, ts, record)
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
        strict: bool = False,
    ) -> list:
        """Query audit log entries with optional filters.

        strict=True raises TelemetryReadError when the Redis read fails,
        instead of returning [] (which a caller cannot tell from a quiet
        window).

        When `since`/`until` are in filters, uses ZREVRANGEBYSCORE for
        efficient time-range queries instead of fetching everything.
        With ClickHouse as the telemetry store, the same query runs there,
        off the event loop.
        """
        if clickhouse_sink.read_enabled():
            from storage import telemetry_queries
            return await asyncio.to_thread(telemetry_queries.audit, tenant_id, filters, limit, offset,
                                           _MAX_ENTRIES)
        return await run_read(self._query_redis, filters, limit, offset, tenant_id, strict)

    def _query_redis(self, filters: Optional[dict], limit: int, offset: int,
                     tenant_id: str | None, strict: bool = False) -> list:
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
                raw_entries = _read_window(r, key, max_score, min_score, _MAX_ENTRIES)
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
        except Exception as e:
            logger.warning("audit log read failed for %s (%s)", key, e.__class__.__name__,
                           exc_info=True)
            if strict:
                raise TelemetryReadError(str(e)) from e
            return []

    async def get_stats(self, since: Optional[datetime] = None, tenant_id: str | None = None) -> dict:
        """Get aggregated statistics from the audit log."""
        if clickhouse_sink.read_enabled():
            from storage import telemetry_queries
            return await asyncio.to_thread(telemetry_queries.audit_stats, tenant_id, since)
        return await run_read(self._stats_redis, since, tenant_id)

    def get_stats_sync(self, since: Optional[datetime] = None, tenant_id: str | None = None) -> dict:
        """get_stats() for sync callers already off the event loop (evidence pack)."""
        if clickhouse_sink.read_enabled():
            from storage import telemetry_queries
            return telemetry_queries.audit_stats(tenant_id, since)
        return self._stats_redis(since, tenant_id)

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
                # Paged, newest first; the totals below do not depend on order.
                raw_entries = _read_window(r, key, "+inf", since.timestamp(), _MAX_ENTRIES)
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
        except Exception as e:
            logger.warning("audit stats read failed for %s (%s)", key, e.__class__.__name__,
                           exc_info=True)
            return {
                "total_requests": 0, "block_rate": 0.0, "blocked_count": 0,
                "top_guardrails": [], "avg_latency_ms": 0.0,
            }


    def telemetry_window(self, tenant_id: str, filters: dict, need_rows: int,
                         is_row) -> Optional[dict]:
        """The Telemetry/Overview default view from verified hour counts
        (docs/specs/telemetry-read-cost.md, phase 2). Synchronous; run it on
        the read pool. Returns None whenever the counts cannot be trusted, and
        the caller then reads the whole window as before.

        Returns {"counts": {...}, "entries": [...]}: `counts` sums
        telemetry_counts() over every entry in the window, and `entries` are
        the newest entries of the window, newest first, read until `need_rows`
        of them satisfy `is_row` or the window ends."""
        r = _get_redis()
        if not r or not tenant_id:
            return None
        min_score, max_score = _score_bounds(filters)
        if not isinstance(min_score, float):
            return None                      # no lower bound: nothing to count by hour
        key = self._redis_key(tenant_id)
        h0, he = _settled_hours(min_score, max_score)
        if he - h0 < 3600:
            return None                      # no settled whole hour: a short window

        from storage.tenant_store import open_transaction, run_pipeline
        # Each hour's hash, checked against that hour's ZCOUNT: an hour whose
        # "entries" is not exactly its number of members means counts were
        # lost or sent twice, and the whole window is then read instead.
        counts: dict = {}
        hours = list(range(h0 // 3600, he // 3600))
        for chunk in _batches(hours, _BATCH // 2):
            pipe = open_transaction(r)
            for hour in chunk:
                pipe.hgetall(stats_key(tenant_id, hour))
                pipe.zcount(key, hour * 3600, f"({(hour + 1) * 3600}")
            res = run_pipeline(pipe)
            for h, n in zip(res[0::2], res[1::2]):
                h = h or {}
                if int(h.get("entries", 0)) != int(n or 0):
                    return None              # counts incomplete: read it all
                _merge(counts, h)

        # The edges, exactly: [since, h0) and [he, until].
        for lo_arg, hi_arg in ((min_score, f"({h0}"), (he, max_score)):
            for entry in _parse(r.zrangebyscore(key, lo_arg, hi_arg)):
                _merge(counts, telemetry_counts(entry, tenant_id))

        entries: list = []
        matched, offset = 0, 0
        while matched < need_rows:
            page = _zrevrangebyscore(r, key, max_score, min_score, offset, _ROW_PAGE)
            if not page:
                break
            for entry in _parse(page):
                entries.append(entry)
                if is_row(entry):
                    matched += 1
            if len(page) < _ROW_PAGE:
                break
            offset += _ROW_PAGE
        return {"counts": counts, "entries": entries}


    def repair_hours(self, tenant_id: str, filters: dict, entries: list) -> int:
        """Rewrite the hour counts of a window from a full read of it, so
        counts lost to a crash (or never made, before counting was switched
        on) heal on the next load instead of sending every load to the full
        read. Only settled whole hours inside the window are written, each
        replaced outright (DEL, then HINCRBYs) in one MULTI/EXEC per batch.
        Synchronous; best-effort. Returns the number of hours rewritten."""
        r = _get_redis()
        if not r or not tenant_id:
            return 0
        min_score, max_score = _score_bounds(filters)
        if not isinstance(min_score, float):
            return 0
        h0, he = _settled_hours(min_score, max_score)
        if he - h0 < 3600:
            return 0
        by_hour: dict = {h: {} for h in range(h0 // 3600, he // 3600)}
        for entry in entries:
            ts = entry.get("ts")
            if not isinstance(ts, (int, float)) or not (h0 <= ts < he):
                continue
            _merge(by_hour[int(ts // 3600)], telemetry_counts(entry, tenant_id))
        from storage.tenant_store import open_transaction, run_pipeline
        items = list(by_hour.items())
        while items:
            pipe, n_cmds, used = open_transaction(r), 0, 0
            for hour, fields in items:
                if n_cmds and n_cmds + len(fields) + 2 > _BATCH:
                    break
                key = stats_key(tenant_id, hour)
                pipe.delete(key)
                for field, n in fields.items():
                    pipe.hincrby(key, field, n)
                if fields:
                    pipe.expire(key, _STATS_TTL)
                n_cmds += len(fields) + 2
                used += 1
            run_pipeline(pipe)
            items = items[used:]
        return len(by_hour)


# Module-level singleton
audit_logger = AuditLogger()
