# Spec: Telemetry and Overview read cost on the Redis backend

Status: drafted 2026-12-02, revised the same day, awaiting approval. No code yet.

**Scope rule from the user (2026-12-02, deployment the next day): writes must
not change, and every read must return exactly what it returns today.** So the
work is split:

- **Phase 1 (this PR):** tasks 1 and 5 only. No write path is touched, no
  response changes, no new env flag needed. It stops telemetry reads from
  freezing the rest of the admin plane and trims the coding-agent read.
- **Phase 2 (separate approval, after the deployment):** tasks 2, 3, 4, 6, 7.
  These are what make the Telemetry and Overview loads themselves fast, and
  they need a write change (hour counters), because the tiles are counted over
  the whole window and exact counts cannot come from a bounded read alone.

Sections 3 to 8 describe the full design; anything they say about counters,
`summary.complete`, `SHIELD_TELEMETRY_*` flags or the backfill is Phase 2.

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

**Outcome.** On a tenant with ~10k telemetry entries in the window, a default
Telemetry or Overview load reads a bounded amount from Redis that does not grow
with the window (one page of rows plus one small hash per hour), the tile counts
stay exact, and no telemetry read blocks the admin event loop. Observable: the
bench in task 7 shows bytes read from Redis and wall time before (legacy flag)
and after, on a seeded tenant, for both client shapes.

**Non-goals**
- ClickHouse. `clickhouse_sink.read_enabled()` branches in `AuditLogger.query`,
  `get_stats` and `query_decisions` stay exactly as they are; in `clickhouse`
  mode the telemetry route keeps today's code path. The API shape and filters
  do not change, so the ClickHouse path serves the same response later.
- Message snippets in list rows. Redis returns whole members, so cutting the
  message in the response saves no Redis bytes, and rows have no stable id to
  fetch the full message for Details. Follow-up if browser payload matters.
- `get_stats` served from counters (it counts every entry kind plus latency and
  top guardrails; not on the portal path).
- The Overview's "Top triggered guardrails" and "Tool activity" lists. They are
  already computed client-side from the 200-row page, unchanged.
- `storage/evidence_pack.py` calls the async `get_stats` without `await`, so
  its audit stats are always `{}`. Pre-existing bug, listed as a follow-up.

## 2. Plane & latency contract

- **Admin plane** (`admin_app.py`, CPU portal): all read changes (tasks 1, 2,
  4, 5, 6).
- **Both planes, write side** (task 3): `AuditLogger._write_sync` is shared code;
  the data plane (`/guardrails/*` routes in `api/routes_classify.py` etc.) and
  the admin plane (chat proxies in `admin_app.py`) both log through it.
- **Guard path: off hot path, no guarded-traffic impact.** `audit_logger.log()`
  already hands the write to `loop.run_in_executor` and returns; nothing in this
  spec runs on the request's await path. Task 3 adds hour counters to that
  background write and pipelines it with the four writes it already sends
  (`ZADD`, `ZREMRANGEBYSCORE`, `ZCARD`, `EXPIRE`), so the background write goes
  from 4 sequential round trips to 1. `cap/mint`, `tools/call` and
  `log_decision` (hook path) are not touched. Nothing new runs server-side in
  Redis (no Lua): a long script would stall the single Redis thread that the
  guard path also reads policy from.

## 3. Data model

Existing, unchanged: `audit:{tenant_id}` ZSET (JSON entry, score = unix ts,
age-trimmed to `AUDIT_TTL_SECONDS`, default 30 days) and
`decisions:{tenant_id}` LIST (newest first, capped at 50k).

New (task 3), tenant entries only (never `audit:global`):

| Key | Type | Value | TTL |
|---|---|---|---|
| `audit_stats:{tenant_id}:{YYYYMMDDHH}` (UTC hour of the entry's `ts`) | HASH | `messages`, `status:<action_taken>` (e.g. `status:pass`, `status:block`, `status:warn`, `status:monitor`, `status:redact`), `tool_calls`, `blocked_tool_calls`; all integer counts | `AUDIT_TTL_SECONDS + 86400`, refreshed on each write to that hour |
| `audit_stats:{tenant_id}:since` | STRING | unix ts of the first counted write for this tenant (`SET NX`) | same, refreshed on each write |

**Counting rule, one function for both sides.** A new
`storage/audit_log.telemetry_counts(entry, tenant_id) -> dict | None` returns the
increments for one entry and is used by the writer (task 3) and by every scan
summary (task 4), so the counters and the scan cannot drift. It mirrors today's
route exactly: an entry counts only if `metadata.kind == "agent_chat_telemetry"`
and `metadata.tenant_id == tenant_id`; `status:` is `action_taken`;
`tool_calls` is `len(metadata.tool_calls or [])`; `blocked_tool_calls` counts
calls whose `rbac.allowed` is falsy.

**When counters are trusted.** Counters only start at deploy, and the two planes
may deploy minutes apart. Reads trust hour buckets from
`trusted_from = ceil_hour(since_key) + 3600` onward (one hour of grace covers
plane skew). Anything older is counted by a bounded scan (section 4). The
optional backfill (task 6) recomputes past hours from the ZSET and moves
`since` back, making old windows exact immediately.

**Tenant scoping.** Keys embed the `tenant_id` the route resolves from the
caller's key (`_require_tenant`); the writer uses the same `metadata.tenant_id`
that already chooses `audit:{tenant_id}`. No cross-tenant read is possible: no
route takes a tenant id from the request.

## 4. API / interface

No new endpoint. Admin plane only. Auth unchanged (`X-API-Key` / portal session
via `_require_tenant`).

**`GET /v1/tenant/me/telemetry`**: same params, same response, plus two
additive fields in `summary`:

```json
"summary": {"messages": 9812, "by_status": {...}, "tool_calls": 311,
            "blocked_tool_calls": 7,
            "complete": true,          // false when a scan hit its cap
            "scanned": 200}            // entries read from audit:{tenant} for this response
```

How the route answers, Redis backend:

1. **Default view** (no `agent_key`, `status`, `tool_name`, `q`, `team`):
   - Tiles: sum of the hour hashes for full hours inside the window (one
     pipelined `HGETALL` per hour plus `GET since`: one round trip; 168 hashes
     for 7 days, 720 for 30), plus an exact scan of the partial edges (the part
     of the first hour after `since`, and the part of the last hour before an
     explicit `until`; with no `until` the current hour's hash is used whole),
     plus a scan of anything older than `trusted_from`.
   - Rows: the newest `offset+limit` chat entries in the window, read by the
     bounded `AuditLogger.query` (task 2).
2. **Filtered view** (any of the five filters): a newest-first scan of the
   window in pages of 500, filters applied per page, rows and tiles built from
   the same scan, stopping at the window end or at `SHIELD_TELEMETRY_SCAN_MAX`
   entries read (default 5,000; `0` = no cap). Stopping at the cap sets
   `complete: false`.
3. **Coding-agent rows** merge in as today (task 5 bounds the read).
4. `total` equals `summary.messages` (it is not used for paging by the portal;
   kept consistent).

**Portal** (`static/tenant.html`): when `summary.complete === false`, the
Telemetry tiles and the Overview cards show a muted line "Counts cover the
newest N messages in this range." No other UI change.

**`AuditLogger.query`** (task 2): the time-range branch reads newest-first in
pages of 500 (`offset/count` on Upstash, `start/num` on redis-py, the existing
`TypeError` switch), applies the `agent_key`/`action_taken` filters per page,
and stops once `offset+limit` matches are collected or the window ends; returns
`matches[offset:offset+limit]`. This also makes `GET /v1/audit?since=` honour
its documented `limit` (≤1000) and `offset`, and makes `/me/delegations`
honour its documented scan limit. The non-time branch is unchanged.

## 5. Security & backward compatibility

- Behaviour changes, all with one escape hatch:
  `SHIELD_TELEMETRY_READ=legacy` restores today's reads everywhere
  (`query` returns the whole window, the telemetry route scans the whole window
  for tiles). Default `bounded`. Migration note in the spec and in
  `docs/` env reference: nothing to do; set `legacy` only if counts look wrong,
  and report it.
- `SHIELD_TELEMETRY_COUNTERS=off` stops writing hour counters (task 3); the
  route then falls back to the bounded scan with `complete` reporting honestly.
  Default `on`.
- `SHIELD_TELEMETRY_SCAN_MAX` (default 5000) caps a filtered scan.
- Response changes are additive (`summary.complete`, `summary.scanned`).
  Older portals ignore them.
- Authz unchanged. A caller can only read its own tenant's counters; counters
  hold counts only, never prompt text, so they add no new data at rest.
- Running reads in `asyncio.to_thread` changes no result, only where it runs.

## 6. Packaging & deploy

- No new module imported by `admin_app.py`: changes are in
  `storage/audit_log.py`, `storage/decision_audit.py`,
  `api/routes_tenant_self.py`, `static/tenant.html`, all already in
  `Dockerfile.admin`. `tests/test_admin_dockerfile_imports.py` guards it.
- No new pip dependency. Tests use in-repo fakes for both client shapes (no
  `fakeredis`). The bench (task 7) uses a local `redis:7` container and the
  existing `redis` package.
- New script `scripts/backfill_audit_stats.py` (task 6) is not imported by
  either app; run with the deployment's Redis env (`railway run python ...` or
  in an on-prem pod). Not added to images.
- Env flags: `SHIELD_TELEMETRY_READ`, `SHIELD_TELEMETRY_COUNTERS`,
  `SHIELD_TELEMETRY_SCAN_MAX`, documented next to `AUDIT_TTL_SECONDS`.
- Rollout: Railway auto-deploys `main` (admin); redeploy the guardrail server
  too so data-plane writes start counting. Order does not matter (grace hour).
  Optionally run the backfill once, at least an hour after both are up.

## 7. Failure modes & edge cases

- **Redis down / not configured**: reads return empty as today (`query` → `[]`,
  tiles 0). Counter writes are inside the existing `try/except: pass` of the
  background write: a failed pipeline loses that write, as today.
- **Pipeline shapes**: upstash `exec()` vs redis-py `execute()` via
  `tenant_store.run_pipeline`; the conditional `ZREMRANGEBYRANK` (over 1M
  entries) uses the `ZCARD` result from the pipeline, as a second call only
  when needed.
- **Empty window / new tenant**: no hashes, no `since` key → scan path, which is
  empty and fast; `complete: true`.
- **Window older than counters**: the pre-`trusted_from` part is scanned,
  capped; `complete: false` if the cap is hit. Shrinks to nothing after 7 or 30
  days, or after the backfill.
- **Huge entries** (8,000-char prompts): only page-sized reads, never the window.
- **Malformed member JSON**: skipped (as today) in both scan and backfill.
- **Out-of-order timestamps** (concurrent writers): the ZSET is ordered by
  score, so paging is exact. In the decisions LIST, early stop happens only
  when a whole page is older than `since`, so one slightly late entry is not
  dropped.
- **Counter vs ZSET drift**: rank trimming above 1M entries removes members but
  not counts (documented; the 1M cap is never reached at 30 days' TTL in
  practice). Entries trimmed by age are always outside any ≤30-day window.
- **Backfill concurrency**: it only rewrites hours that ended before it
  started, with `HSET` (overwrite, not increment), so it is idempotent and does
  not race live writes.
- **Fail-open vs fail-closed**: telemetry is a read for display; on any error
  the route returns what it has with `complete: false` rather than 500, as the
  coding-agent merge already does. Nothing here gates traffic.
- **ClickHouse modes**: `clickhouse` → today's path untouched. `dual` → Redis is
  written and read as above (counters written too).

## 8. Test plan (Definition of Done)

New `tests/test_telemetry_read_cost.py`, with two in-repo fake clients: a
redis-py-shaped one (`start`/`num`, `pipeline().execute()`) and an
upstash-shaped one (`offset`/`count`, `pipeline().exec()`, `execute(cmd)` only
queues), both recording every command and its `count`/`num`.

- **Read size pinned**: `query(since=..., limit=50)` over 10k seeded entries asks
  for no page bigger than 500 and stops after the first page; both shapes.
- `query` honours `offset` in the time-range branch; post-filters still give
  `limit` matches when the first page has few matches.
- Default telemetry view over 10k entries: `ZREVRANGEBYSCORE` requests total
  ≤ `offset+limit` plus the edge scans; tile counts equal the legacy full scan
  (same seed, `SHIELD_TELEMETRY_READ=legacy`) for windows of 1, 7 and 30 days,
  including partial first/last hours and an explicit `until`.
- Filtered view: hits `SHIELD_TELEMETRY_SCAN_MAX` → `complete: false`,
  `scanned` == cap; under the cap → `complete: true` and counts equal legacy.
- Counters: writer and scan use `telemetry_counts`; non-chat kinds, other
  tenants and `audit:global` are not counted; the background write sends one
  pipeline (both shapes); `SHIELD_TELEMETRY_COUNTERS=off` writes none.
- `trusted_from`: a window starting before it scans that part; after it,
  counters only.
- `query_decisions`: paged `LRANGE`, stops after a page wholly older than
  `since`; results identical to today for the existing tests in
  `tests/test_decision_audit.py`.
- Off the loop: a route test where the fake Redis call sleeps, while a second
  request on the same app completes first (proves `to_thread`).
- Backfill: rebuilds hashes equal to what the writer would have produced;
  running it twice changes nothing.
- ClickHouse regression: `tests/test_clickhouse_readers.py` passes unchanged.
- Existing telemetry tests pass unchanged (`test_telemetry_merge.py`,
  `test_telemetry_team_filter.py`, `test_telemetry_device_rows.py`,
  `test_shadow_mode_metrics.py`, `test_audit_retention.py`, `test_audit_authz.py`).
- **Bench** (task 7): `scripts/bench_telemetry_read.py` seeds a local
  `redis:7` with ~10k entries over 7 days (mix of sizes, some 8,000-char device
  prompts) and reports bytes read from Redis, round trips and wall time for the
  default Telemetry load, legacy vs bounded. Upstash timing is not measured (no
  test database); the report says so and gives round trips and bytes, which
  are what Upstash charges in time.
- Full suite green in a clean venv; CI `pytest` gate passes.

## 9. Tasks

### Phase 1 (this PR): no write change, identical read results

1. **Off the event loop.** `AuditLogger.query` and `get_stats` run their
   existing Redis body unchanged in a thread; the telemetry route runs
   `_coding_agent_rows` and `_add_device_hostnames` the same way. The threads
   come from a **dedicated** small pool (`ThreadPoolExecutor`, 8 workers,
   `storage/audit_log.run_read`), not the default executor: `audit_logger.log()`
   and 17 other call sites use the default one, and a slow Upstash read must
   not hold up audit writes. Same code, same results; only where it runs
   changes.

   **Overview tab.** On open it fires six requests at once: telemetry
   (`limit=200&since=`, the same window read as the Telemetry tab), `/me/usage`,
   `/v1/governance/agents`, `/v1/governance/agents/unowned`,
   `/v1/tenant/me/aibom/drift` and `/me/posture`. All but posture did
   synchronous Redis reads on the event loop, so they ran one after another
   behind the telemetry read. Their reads go through the same pool:
   `get_usage`, the governance inventory (`_agents_inventory`), the unowned
   agents' `get_redis_data`, and `compute_drift` (it builds the whole AIBOM,
   about a dozen reads). Posture reads no store. Each route's answer is
   unchanged; its own tests pass as before.
5. **`query_decisions` paged with early stop.** Same `LRANGE` reads in pages of
   1,000 up to today's `(offset+limit)*4` cap, stopping when `limit` matches
   are found (as today) or when a whole page is older than `since`. Returns
   exactly the same list as today (proved by a test that runs both on the same
   seeded list, including out-of-order timestamps at the boundary).

Phase 1 tests: the existing telemetry, audit and decision tests pass
unchanged; an equality test (old vs new `query_decisions` on seeded data, both
client shapes); a route test showing a second admin request completes while a
slow fake Redis read is in progress; a test that no Redis write command is
issued by any read; full suite green in a clean venv.

Phase 1 does **not** make the Telemetry/Overview request itself much faster:
it still downloads the whole window, because that is what keeps the tiles
exact without a write change. What users feel is the rest of the portal no
longer freezing while it loads, and the Overview's other five cards filling
in alongside the telemetry read instead of after it.

Phase 2 speeds the Overview tab exactly as much as the Telemetry tab: its
four tiles (requests, blocked, tool calls, block rate) are the same
`summary` from the same endpoint. Its "Top triggered guardrails" and "Tool
activity" lists come from the 200 rows on the page, which Phase 2 reads
directly, so they are unchanged in content and cheaper.

### Phase 2 (separate approval, after the deployment)

2. **`AuditLogger.query` honours `limit`/`offset` with a time window**: paged
   reads, both client shapes, `SHIELD_TELEMETRY_READ=legacy` escape hatch.
3. **Hour counters at write time** (a write change): `telemetry_counts`,
   pipelined background write, `SHIELD_TELEMETRY_COUNTERS`.
4. **Telemetry route**: default view from counters + edge scans + bounded page;
   filtered view as a capped scan; `summary.complete`/`scanned`; portal note.
6. **Backfill script** `scripts/backfill_audit_stats.py` (optional to run).
7. **Bench + docs**: before/after numbers in the PR body; env flags documented.
