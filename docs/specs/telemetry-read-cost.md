# Spec: Telemetry and Overview read cost on the Redis backend

Status: approved 2026-12-02; phases 1 and 2 built in one PR.

**Rules from the user (2026-12-02, deployment the next day):** nothing in
production may break; with this PR deployed and no setting changed, writes
send exactly the Redis commands they send today and every read returns exactly
what it returns today. Phase 2 was then added to the same PR, which is why it
ships **off by default** behind `SHIELD_TELEMETRY_COUNTERS`.

- **Phase 1 (always on, no behaviour change):** tasks 1 and 5. Portal reads
  stop blocking the admin event loop; the coding-agent read stops early.
- **Phase 2 (off until `SHIELD_TELEMETRY_COUNTERS=on`):** tasks 3, 4, 7. Hour
  counts let the Telemetry/Overview default view read one page of rows and a
  small hash per hour instead of the whole window.

## 1. Problem & outcome

The tenant portal's **Telemetry** tab and **Overview** cards are slow on the
Redis telemetry backend (Upstash REST in cloud, redis-py on-prem), and while one
of them loads, every other portal request waits. Verified in code:

| # | Where | What happens |
|---|---|---|
| F1 | `storage/audit_log.py` `AuditLogger.query`, time-range branch (L187-213) | With `since`/`until` it calls `zrevrangebyscore(..., count=_MAX_ENTRIES)`; `_MAX_ENTRIES` defaults to 1,000,000. `limit` **and** `offset` are ignored: every entry in the window comes back and is `json.loads`-ed. |
| F2 | `api/routes_tenant_self.py` `get_my_telemetry` (L784) | The portal always sends `since` (Telemetry: `telemetry-range`, default 7 days; Overview: `overview-range`), so each load downloads the whole week of full JSON entries. Device-agent rows with `capture_full` hold up to 8,000 characters of prompt. The route **depends** on this: `summary.messages`, `by_status`, `tool_calls`, `blocked_tool_calls` (the tiles) are counted over every row in the window. Asking for `limit=1000` only looks bounded. |
| F3 | Same route, `_coding_agent_rows` (L663) → `storage/decision_audit.query_decisions(limit=1000)` | Bounded, but reads `(offset+limit)*4` = 4,000 entries of `decisions:{tenant}` in one `LRANGE` on every load, even when the window ends after the first page (it filters `since` after reading and never stops early). |
| F4 | `AuditLogger.query`, `AuditLogger.get_stats`, `query_decisions`, `_add_device_hostnames` | Synchronous Redis calls (each an HTTPS round trip on Upstash) inside `async def` routes. They block the admin event loop, so every other request on the admin plane queues behind a telemetry load. |
| F5 | `AuditLogger.get_stats` | Full scan of the window (`zrangebyscore(key, since, +inf)`, or `zrange(key, 0, -1)` with no `since`). **Not** on the portal path: only `GET /v1/audit/stats` and `storage/evidence_pack.py` call it. In scope only for F4 (off the loop). |

**Outcome.** With counting on, a default Telemetry or Overview load on a
tenant with ~10k entries in the window reads a page of rows plus one small hash
per hour, the tile counts are identical to the full read, and no portal read
blocks the admin event loop. Measured (task 7, real Redis 7, redis-py, 9,886
entries over 7 days, 5% of them 8,000-character device prompts): median load
175 ms and 10.8 MB read from Redis with counting off, 21 ms and 0.56 MB with it
on, identical response. Upstash was not measured (no test database); it pays
per byte and per round trip over HTTPS, so the saving there is larger.

**Non-goals**
- ClickHouse. `clickhouse_sink.read_enabled()` branches in `AuditLogger.query`,
  `get_stats` and `query_decisions` are unchanged, and the counted view is
  never taken when ClickHouse reads are on. API shape and filters unchanged.
- `AuditLogger.query` honouring `limit` with a time window (first draft's task
  2). Dropped: `GET /v1/audit?since=` and `/me/delegations` would return fewer
  rows than today. The Telemetry route reads its page through
  `AuditLogger.telemetry_window` instead.
- Filtered views (search, status, agent, tool, team): they read the whole
  window, as today. A capped scan would change their counts.
- Message snippets in list rows (Redis returns whole members either way).
- `get_stats` from counts (not on the portal path).
- `storage/evidence_pack.py` calls the async `get_stats` without `await`, so
  its audit stats are always `{}`. Pre-existing, follow-up.
- Backfill script (first draft's task 6). Replaced by read repair (section 3).

## 2. Plane & latency contract

- **Admin plane** (`admin_app.py`): every read change, and the read repair.
- **Both planes, write side:** `AuditLogger._write_sync` is shared; the data
  plane (`/guardrails/*` in `api/routes_classify.py` and others) and the admin
  plane (chat proxies) log through it.
- **Guard path: off hot path, no guarded-traffic impact.** `audit_logger.log()`
  already hands the write to the default executor and returns. With counting
  off, `_write_sync` is unchanged. With it on, it adds one in-memory tally
  update after the `ZADD` (a lock and a few dict operations, no I/O). Counts
  are sent by a separate daemon thread (`telemetry-counts`), never the default
  executor, which guard-path work (file screening, cross-app flow, the chat
  gateway) also uses. Portal reads run on their own 8-thread pool for the same
  reason. `cap/mint`, `tools/call` and `log_decision` are not touched. No Lua.

## 3. Data model

Unchanged: `audit:{tenant_id}` ZSET (JSON entry, score = unix ts, age-trimmed
to `AUDIT_TTL_SECONDS`, default 30 days) and `decisions:{tenant_id}` LIST.

New, only with `SHIELD_TELEMETRY_COUNTERS=on`, tenant entries only:

| Key | Type | Fields | TTL |
|---|---|---|---|
| `audit_stats:{tenant_id}:{hour}`, `hour = int(ts // 3600)` | HASH | `entries` (every entry of the tenant's ZSET), and for chat-telemetry rows of that tenant `messages`, `st:<json status>`, `tool_calls`, `blocked_tool_calls` | `AUDIT_TTL_SECONDS + 2 days`, refreshed on each send |

**One counting rule.** `audit_log.telemetry_counts(entry, tenant_id)` gives one
entry's increments using the route's own rules (`kind ==
"agent_chat_telemetry"`, `metadata.tenant_id == tenant_id`, status =
`action_taken`, tool calls blocked when `rbac.allowed` is falsy). The writer,
the read's edge scans and the repair all use it.

**Write.** `_write_sync` adds the entry's counts to a per-process tally keyed
by (tenant, hour). The `telemetry-counts` thread sends the tally every
`SHIELD_TELEMETRY_COUNTERS_FLUSH_S` (default 30) seconds as MULTI/EXEC batches
of at most 250 `HINCRBY`/`EXPIRE` commands, through
`tenant_store.open_transaction`/`run_pipeline` (both client shapes). A failed
send is kept and retried; the tally is capped at 50,000 (tenant, hour) slots.
`atexit` sends what is left on a clean shutdown.

**Trust, per hour.** A count is used only if that hour's `entries` equals
`ZCOUNT audit:{tenant} [hour, hour+1)`. Crash before a send, a plane without
the setting, a double send after an ambiguous error, rank trimming: each makes
some hour disagree, and the read falls back to the full window. Counts make a
load faster; they never change its answer. The one case the check cannot see is
a loss and a double count of the same size in the same hour.

**Settled hours.** Only whole hours inside the window that ended at least
`max(300 s, 3 x flush interval)` ago come from counts. The partial first hour,
the unsettled recent hours and anything up to `until` are read exactly from the
ZSET (`ZRANGEBYSCORE`).

**Read repair.** When the counted view is allowed but falls back, the full read
already holds every entry of the window, so the route rewrites that window's
settled hours from it in the background (read pool; `DEL` then `HINCRBY`s per
hour in MULTI/EXEC batches), at most once per tenant per 10 minutes per
process. This is how counts appear for history written before counting was
switched on: the first load of a range is a full read, the next one is fast.

**Tenant scoping.** Keys embed the tenant id the route resolves from the
caller's key (`_require_tenant`); the writer uses the `metadata.tenant_id` that
already picks `audit:{tenant_id}`. No route takes a tenant id from the request.
Counts hold numbers only, never prompt text.

## 4. API / interface

No new endpoint; admin plane; auth unchanged. `GET /v1/tenant/me/telemetry`:
same parameters, same response, plus `summary.method` = `"counts"` or `"scan"`
(additive, for operators). The counted view is taken only when counting is on,
ClickHouse reads are off, `since` is given, `source` is not `coding-agent`, and
none of `agent_key`, `status`, `tool_name`, `q`, `team` is set. Then:

- tiles = verified hour counts + exact edge scans, plus the coding-agent rows
  (read and counted exactly as before);
- rows = newest entries of the window, read newest-first in pages of 500 until
  `offset + limit + 50` chat rows are found (the margin covers microsecond
  ties between score order and the timestamp sort), merged and paged as before;
- `total` = counted messages + coding-agent rows (equal to the old `len(rows)`).

The Overview tab calls the same endpoint (`limit=200&since=`), so its four
tiles get the same speed-up; its "Top triggered guardrails" and "Tool
activity" lists come from the 200 rows, unchanged. No portal change.

## 5. Security & backward compatibility

- Default `SHIELD_TELEMETRY_COUNTERS=off`: no new key, no new command, every
  response identical (pinned by tests). Phase 1 is always on and changes only
  which thread runs a read.
- Turning it on: set on both planes. Turning it off restores the full read at
  once; `audit_stats:` keys expire by themselves.
- Response change is additive (`summary.method`).
- Authz unchanged; a tenant can only read its own counts.

## 6. Packaging & deploy

- No new module, no new dependency. Changes are in `storage/audit_log.py`,
  `storage/decision_audit.py`, `api/routes_tenant_self.py`,
  `api/routes_governance.py`, `api/routes_aibom.py`, all already in
  `Dockerfile.admin` (guarded by `tests/test_admin_dockerfile_imports.py`).
- Env: `SHIELD_TELEMETRY_COUNTERS` (default `off`),
  `SHIELD_TELEMETRY_COUNTERS_FLUSH_S` (default 30). Documented in
  `docs/clickhouse-telemetry-guide.md`, "Faster Telemetry and Overview tabs on
  Redis".
- Rollout: deploy as usual (nothing changes). To turn on, set the flag on the
  guardrail server and the admin portal and restart both. Order does not
  matter: until both count, hours disagree and loads fall back.

## 7. Failure modes & edge cases

- **Redis down:** reads return empty as today; sends fail and are retried;
  repair is skipped. Guarded requests unaffected.
- **Process crash or redeploy before a send:** up to one flush interval of
  counts lost in that process; those hours fail the check, the next load reads
  the window and repairs them.
- **One plane counting, the other not:** every new hour disagrees; loads keep
  falling back (today's speed), repair runs at most every 10 minutes.
- **Short window** (no settled whole hour, e.g. last 30 minutes): full read.
- **30-day window:** 720 hours = 1,440 commands in 6 MULTI/EXEC batches.
- **Clock skew between processes:** an entry is counted in the hour of its own
  score, so the check is unaffected.
- **Huge entries:** only the page and the edges are read.
- **Malformed member JSON:** the writer never writes one; a hand-written one
  makes its hour disagree (full read, as today).
- **Fail-open vs fail-closed:** a display read. Any error in the counted path
  falls back to today's full read; any error in counting or repair is logged
  and ignored. Nothing here gates traffic.
- **ClickHouse modes:** `clickhouse` → counted view never taken; `dual` → Redis
  path as above.

## 8. Test plan (Definition of Done)

`tests/test_telemetry_read_cost.py` (phase 1) and
`tests/test_telemetry_counts.py` (phase 2), with in-repo fakes of both client
shapes: redis-py (`start`/`num`, `pipeline().execute()`) and upstash
(`offset`/`count`, `multi().exec()`, `execute(cmd)` only queues).

- Phase 1: `query_decisions` equals the old code (copied verbatim) over seeded
  lists and random filters, errors included; reads send no write command;
  reads run on the read pool; `/health` answers while a slow telemetry read is
  in flight (fails with the old inline reads); every Overview read goes
  through the pool.
- Phase 2: off by default the write sends `ZADD, ZREMRANGEBYSCORE, ZCARD,
  EXPIRE` exactly; on, the same four (the count is in memory); sends are
  MULTI/EXEC batches of at most 250; failed sends retried; tally bounded; the
  counted response equals the full-read response for 1, 7, 14, 30 days,
  explicit and recent `until`, offsets, limits and `source=chat`, with
  coding-agent rows merged; reads one page, not the window; lost, late,
  doubled, compensating (one hour short, another over) and unreadable counts
  all fall back with an identical answer; filtered views, no `since`,
  ClickHouse reads and short windows use the full read; repair makes the next
  load counted and identical, runs once per interval, never with counting off,
  and writes only settled whole hours of the window.
- Real Redis 7 check (task 7): same answers on/off, timings in section 1.
- Existing telemetry, audit, decision, shadow, governance and AIBOM tests pass
  unchanged; full suite green in a clean venv; CI `pytest` passes.

## 9. Tasks (one PR, one commit per task)

1. Portal reads off the event loop on a dedicated pool (phase 1).
5. `query_decisions` paged with early stop, identical results (phase 1).
3. Hour counts: in-memory tally, batched sender thread, off by default.
4. Telemetry route counted view, per-hour check, read repair,
   `summary.method`.
7. Real-Redis bench (`scripts/bench_telemetry_read.py`) and operator docs.
