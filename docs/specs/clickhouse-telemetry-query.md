---
title: "Spec: Telemetry tab paged in ClickHouse"
layout: default
nav_exclude: true
permalink: /specs/clickhouse-telemetry-query/
description: "With ClickHouse as the telemetry store, the Telemetry tab reads the whole time range (up to 1M rows) into the admin process for every page. Filter, count and page in SQL instead."
---

# Spec: Telemetry tab paged in ClickHouse

Status: approved 2026-12-15 ("write the spec and build it").

## 1. Problem & outcome

With `SHIELD_TELEMETRY_BACKEND=clickhouse`, `GET /v1/tenant/me/telemetry`
calls `audit_logger.query()` with the time range. `telemetry_queries.audit()`
then replaces the page with `LIMIT 1000000 OFFSET 0`, and the route filters,
counts and pages the rows in Python. That copies the Redis behaviour, which
was built for a few thousand rows.

At a 600-user customer sending 300,000 messages a day:

- 7 days is 2.1M rows, past the 1M cap, so older rows and the "of N" total
  are silently wrong;
- every page click copies up to 1M rows (about 2.3 GB) into the admin process;
- free-text search runs in Python over those rows.

Outcome: in ClickHouse mode the route asks ClickHouse for exactly what it
shows.

- One aggregate query for the tiles and the total (`count()`, rows by status,
  tool calls, blocked tool calls), over every row that matches.
- One query for the page (`LIMIT` and `OFFSET`), newest first.
- Every filter in SQL: time range, agent, status, tool, team, search,
  department.
- Responses keep the same shape and the same numbers as the Redis path, so the
  portal does not change.

Non-goals:

- The Redis path. It is unchanged.
- The Overview, decisions, traces and analytics readers, which already
  aggregate in SQL.
- Storing prompt text in ClickHouse. That stays behind
  `SHIELD_CLICKHOUSE_STORE_INPUT_TEXT`, as today.
- A CSV export.

## 2. Plane & latency contract

Admin plane only: `api/routes_tenant_self.py` and
`storage/telemetry_queries.py`.

Off the hot path. Nothing on `/guardrails/*`, `cap/mint` or `tools/call`
changes. Writes stay as they are: a non-blocking enqueue, then a background
batch insert.

Reads run off the event loop with `asyncio.to_thread`, as the ClickHouse
readers do today. Per page there are 2 queries, plus 1 when a directory filter
applies, instead of one read of the whole range.

## 3. Data model

No schema change. The queries read `shield.request_audit` columns
(`tenant_id`, `ts`, `kind`, `agent_id`, `action_taken`, `input_text`,
`event_id`) and fields inside its `metadata` JSON column. All of these are
written today by `storage/telemetry_rows.audit_row`.

| Filter | SQL |
|---|---|
| chat rows of this tenant | `tenant_id = {tenant_id}` and `kind = 'agent_chat_telemetry'` |
| since / until | `ts >= {since}` / `ts <= {until}` |
| agent_key | `agent_id = {agent_key}` |
| status | `action_taken = {status}` |
| tool_name | any `metadata.tool_calls[].tool_name` equals it |
| team | `metadata.policy_scope.rule` equals it; `(none)` means empty |
| q (row fields) | case-insensitive substring of the same fields the Redis path joins: input text, block reason, agent, role, device id, device user name, each tool call's name and RBAC message |
| q and department (directory) | see below |

**Directory filters.** The department filter, and the directory part of search
(email, display name, department), use the tenant's directory, which lives in
Redis, not ClickHouse. When the tenant has a directory and one of these
filters is set, three steps run:

1. One query lists the distinct (device, laptop user) pairs in the range,
   using the non-directory filters. At most 50,000 pairs; more answers 400
   "narrow the time range".
2. The existing `devices.users_for` and `enrich.lookup` resolve those pairs.
3. The matching laptop-user keys go back into SQL as one JSON-array
   parameter: `has(JSONExtract({keys:String}, 'Array(String)'), <row key>)`.

A tenant without a directory gets what the Redis path gives it today: a
department filter matches nothing, and search uses the row fields only.

**Order and paging.** Rows come back as `ORDER BY ts DESC, event_id DESC`.
`event_id` breaks ties so pages never swap rows with the same millisecond.
Each row's `id` is its `event_id`.

**Two-step page.** The page query first picks the page's `(ts, event_id)`
pairs, reading only the narrow columns its filters need, and then reads the
wide columns (prompt text, metadata) for those 200 rows only. Sorting the
wide rows directly held about 3 GB of memory per page at 9M rows.

**Coding-agent rows** come from the decisions store, at most 1,000 per read,
and are merged in Python as today. With `K` coding rows, the page needs chat
rows from `c0 = max(0, offset - K)` to `offset + limit`:

- chat row `c0` sits at merged position at most `offset`;
- every coding row newer than it falls before the page.

So one `LIMIT (offset + limit - c0) OFFSET c0` query plus the merge gives the
exact page, with ties ordered as the Redis path orders them (chat before
coding).

## 4. API / interface

No change to `GET /v1/tenant/me/telemetry`: same parameters, same response.
`summary.method` reads `"clickhouse"` in this mode, so an operator can tell
which path answered.

`storage/telemetry_queries.py` gains three functions:

- `chat_summary(tenant_id, filters) -> {"total", "by_status", "tool_calls", "blocked_tool_calls"}`
- `chat_page(tenant_id, filters, limit, offset) -> list[audit record]`, the
  same record shape as `audit()` plus `id`
- `chat_device_users(tenant_id, filters) -> list[(device_id, user_key)]`

`filters` may hold `since`, `until`, `agent_key`, `status`, `tool_name`,
`team`, `q`, `q_keys` and `department_keys`. Every value is a bound parameter.

## 5. Security & backward compatibility

- **Tenant isolation:** each query binds `{tenant_id:String}`, which
  `clickhouse_sink.query` enforces. User input never becomes SQL text.
  Directory keys travel as one JSON string parameter.
- **Default unchanged:** this runs only when ClickHouse is the read store
  (`SHIELD_TELEMETRY_BACKEND=clickhouse`). Redis and dual mode are untouched.
- **Same answers:** the filters are the same predicates the Python loop
  applies, now in SQL. Two places differ:
  - case folding uses ClickHouse's `positionCaseInsensitiveUTF8` instead of
    Python's `str.lower`. They agree on every language the portal is used in,
    but not on rare special cases such as the German "ß";
  - totals above 1M are now exact instead of capped.
- **Offset limit:** past `MAX_OFFSET` (100,000 rows, 500 pages) the API answers
  400 with "narrow the time range", as the other ClickHouse readers do.

## 6. Packaging & deploy

- No new dependency and no new module, so no `Dockerfile.admin` change.
- Ships with the next admin image.
- Takes effect only where `SHIELD_TELEMETRY_BACKEND=clickhouse`.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| ClickHouse down or 5xx | 503 `telemetry_store_unavailable` (existing handler); the portal shows its error |
| Bad `since`/`until`, offset past 100,000 | 400 `bad_telemetry_query` |
| Empty range | total 0, no rows, all tile counts 0 |
| More than 50,000 laptop users in the range with a directory filter | 400, narrow the range |
| Directory store errors | Behaves as no directory (as `_directory_prefetch` does) |
| `metadata` truncated by the writer (row over the size cap) | Its JSON fields read as empty, as in Python |
| Coding-agent rows unavailable | Chat rows only (existing behaviour) |
| Offset past the end | Empty page; total and tiles still correct |
| Rows written between pages | The pinned `until` from the portal keeps pages stable |

## 8. Test plan (Definition of Done)

`tests/test_clickhouse_telemetry_query.py`:

- **SQL shape** (fake ClickHouse):
  - each filter becomes a bound parameter, never SQL text;
  - the tenant is always bound;
  - no query uses the 1,000,000 cap;
  - a page reads `LIMIT limit OFFSET offset` when there are no coding rows.
- **Route:**
  - same response keys as before;
  - `summary.method == "clickhouse"`;
  - total and tiles come from the aggregate, not the page;
  - department and q use directory keys.
- **Merge:** compared against the old "sort everything, then slice" result for
  random chat and coding rows, including equal timestamps, at many offsets.
- **Errors:** 503 when the store is down; 400 on a deep offset.

`tests/integration/test_clickhouse_live.py` gains a live check, against a real
ClickHouse (24.8, `docker-compose.clickhouse.yml`), of each filter, the
summary and paging. It skips without `SHIELD_CLICKHOUSE_TEST_URL`.

Plus the full suite in a clean venv.

### Measured (2026-12-15)

ClickHouse 24.8 in Docker, 8 vCPU and 8 GB, holding 9M synthetic chat rows:
30 days at 300,000 messages a day, 1.5 KB of prompt text each. That is 17.4 GB
uncompressed and 538 MB compressed. Each query is timed alone.

| Query | Time | Read | Peak memory |
|---|---|---|---|
| Tiles and total, 30 days | 0.6 to 0.9 s | 2.0 GB | 39 MB |
| Tiles and total, 7 days | 0.2 s | 0.5 GB | 39 MB |
| Tiles with status, team or tool filter | 0.2 to 0.7 s | | |
| Page 1, or the page at offset 100,000 | 0.07 to 0.1 s | 114 MB | 113 MB |
| Text search: tiles, 30 days | 5 s | 17 GB | 300 MB |
| Text search: page | 2.5 to 3.2 s | 9 GB | 400 MB |
| Laptop users (directory filters only) | 1 s | 2 GB | 41 MB |

Before the two-step page, each page took 0.67 s, read 1.2 GB and held about
3 GB of memory. The old Redis-style read would have pulled 1M rows (about
2.3 GB) into the admin process and reported a total of at most 1M.

Text search over 30 days at this volume reads every prompt. It takes seconds,
as expected. A token index on `input_text` is the next step if that is too
slow; it is not part of this spec.
