# Spec: ClickHouse for telemetry, analytics and agent traces (optional)

Status: **rev 2, DRAFT, awaiting approval.** No code written.

Rev 1 (approved 2026-09-14, parked) wrote audit events to ClickHouse *in
addition to* Redis and kept reads on Redis behind a separate flag. Rev 2
follows the 2026-11-29 direction: **Redis keeps policy and state. When
ClickHouse is configured, it becomes the telemetry store: telemetry,
analytics and agent traces are written to and read from ClickHouse instead of
Redis. Without ClickHouse nothing changes.** Rev 2 also adds agent traces,
LLM usage and analytics, which rev 1 left out, and (2026-11-29) a common
event envelope and security columns on every row.

What changed from rev 1, and why:

| Rev 1 decision | Rev 2 | Why |
|---|---|---|
| Dual-write, reads on Redis until `SHIELD_TELEMETRY_READ_BACKEND=clickhouse` | Configuring ClickHouse switches writes and reads to it. `SHIELD_TELEMETRY_BACKEND=dual` is the warm-up and rollback setting | "ClickHouse instead of Redis, as an option if ClickHouse is configured" |
| At-most-once delivery, acceptable because Redis kept a copy | A bounded local **disk spool** holds batches while ClickHouse is down | Redis no longer holds a copy, so counted loss is no longer acceptable |
| Decisions and request audit only | Plus spans (agent traces), LLM usage events, runtime events | Traces and analytics were the point of the ask |
| Prompt text off, 503 on read failure, 90-day retention | Unchanged | |

## 1. Problem & outcome

### What is wrong today

Shield stores policy and telemetry in the same Redis. Policy data is small and
read on every guarded request; telemetry is large, append-only and read by
people. Redis does the first well and the second badly. Checked on `main`
(45b8aa5):

| Telemetry today | Redis shape | Problem |
|---|---|---|
| Decision audit, `storage/decision_audit.py` (hook, MCP, A2A, tool checks) | `decisions:{tenant_id}` LIST, ltrim 50,000; `decisions:global` 200,000 | Older decisions silently discarded; a busy tenant keeps hours, not months |
| Request audit, `storage/audit_log.py` (guardrails, chat proxies, Telemetry tab rows) | `audit:{tenant_id}` ZSET, up to 1M JSON records, 30-day TTL | Memory-heavy; stores 500 characters of prompt |
| Telemetry tab, `GET /v1/tenant/me/telemetry` (`api/routes_tenant_self.py:721`) | reads the latest 1,000 audit rows, then filters in Python | A filter by agent, team or status misses every match older than those 1,000 rows |
| `query_decisions` | `lrange` of `(offset + limit) * 4`, filtered in Python | Same silent miss |
| Spans, `core/telemetry.py` `emit_span` | not stored; only exported to OTLP when `SHIELD_OTLP_TRACES_ENDPOINT` is set | No trace view in Shield at all |
| LLM gateway usage, `core/llm_gateway/usage.py` | daily hash `gw_usage:{tenant}:{day}`, monthly `gw_spend:{tenant}:{month}` | Totals only; no per-call record, no per-agent or per-trace cost |

There is no answer to "show me everything this agent did in this session, in
order, with timings", "which agents cost the most this month", or "which runs
repeat the same tool call ten times".

### Outcome

When an operator sets `SHIELD_CLICKHOUSE_URL`:

1. Decision audit, request audit, spans, LLM usage events and runtime events
   are written to ClickHouse by a background writer, and **stop being written
   to the Redis telemetry keys** listed above.
2. Every existing telemetry read endpoint answers from ClickHouse, filtered in
   SQL over the whole retention window, with unchanged response shapes.
3. New, ClickHouse-only views: **Traces** (a list of agent runs and sessions
   and a waterfall for each) and **Analytics** (time series of requests,
   blocks, latency, tokens and cost, grouped by agent, guardrail, tool, model
   or team).
4. Policy, keys, rate limits, budgets and every other piece of state stay in
   Redis, untouched.

Observable success conditions:

1. 60,000 decisions for one tenant: `GET /v1/shield/decisions/{tenant}?action=block`
   returns blocks from the oldest 10,000.
2. The Telemetry tab, filtered to one agent, returns that agent's rows from 20
   days ago while other agents have written 100,000 rows since.
3. One Claude Code session (prompt, 6 tool calls, 6 results) appears as one
   trace whose waterfall shows the 13 steps in order with their verdicts and
   the time each tool took to run.
4. Analytics shows cost per agent for the month, and matches the gateway's
   own `gw_spend` total within rounding.
5. ClickHouse down for 10 minutes: guard latency unchanged, no event lost
   (spooled to disk, delivered on recovery), the status endpoint shows the
   spool depth.
6. `SHIELD_CLICKHOUSE_URL` unset: behavior byte-for-byte as today. No thread,
   no connection, no new log line, no new portal tab.
7. No prompt text in ClickHouse unless the operator opts in.

### The rule

**Redis is for fast lookups; ClickHouse is only for telemetry.** Anything
Shield reads to make or enforce a decision (keys, policies, tenants, budgets,
rate limits, nonces) stays in Redis in every mode. Only records written
*about* what happened (audit, decisions, spans, usage, runtime events) go to
ClickHouse, and only when it is configured. No guard-path code ever reads
ClickHouse.

### Non-goals

- **Moving any policy or state out of Redis.** Stays in Redis: tenants,
  policies, custom policies, API keys, rate limits, nonces, capabilities,
  approvals, kill switch, delegation, MCP stores, the gateway budget counters
  (`gw_spend`, read on the guard path by `core/llm_gateway/select.py:72`),
  `hook_seen` coverage, last-used hygiene (`agent_auth_stats` last-seen), and
  guardrail metric counters (`storage/guardrail_metrics.py`).
- **Making ClickHouse required.** Cloud tenants on Upstash keep Redis-only
  telemetry unless the operator configures ClickHouse.
- **Backfilling** existing Redis telemetry into ClickHouse. The `dual` setting
  covers the warm-up instead (section 5).
- **Task-completion scoring** for agents. Shield has no signal for whether a
  task succeeded; inventing one is out of scope.
- **The tamper-evident audit chain** (`storage/audit_chain.py`). Unchanged; it
  keeps receiving every decision and audit record.
- **SIEM exporters** in `core/telemetry.py`. Unchanged and still run.
- **Clustered DDL.** Shipped schema is single-node `MergeTree`.
- **Moving `log_decision`'s four synchronous Redis writes off the request
  thread.** In ClickHouse mode they disappear (they are telemetry writes), which
  fixes the pre-existing guard-path issue for those deployments. For Redis-only
  deployments it stays a flagged follow-up.

## 2. Plane & latency contract

**Both planes.** Writers on both, readers on both, new views on the admin
plane.

| | Data plane (`core/app.py`) | Admin plane (`admin_app.py`) |
|---|---|---|
| Writes | decisions (tool check, hooks via `core/runtime_policy/events.py`, MCP enforcement, A2A), request audit, spans (`core/telemetry_middleware.py`), LLM usage (`core/llm_gateway/dispatch.py:195`) | request audit from `/v1/shield/chat/agent`, chat-proxy spans and usage |
| Existing readers | `routes_audit`, `routes_decisions`, `routes_guardrail_metrics` | the same, plus Telemetry tab, dashboard, board report |
| New readers | none | traces, analytics, telemetry status |

### Guard path (`/guardrails/*`, `cap/mint`, `tools/call`, `/v1/shield/tool/check`, hooks)

- **On the request thread: build one dict, one `queue.put_nowait`.** No
  network I/O, no disk I/O. Budget **under 50 microseconds per event**,
  asserted by a test against a transport that blocks for 5 seconds.
- **Never raises into the caller.**
- The disk spool is written **only by the writer thread**, never by the request
  thread.
- In `clickhouse` mode the Redis telemetry writes go away, so the guard path
  does **less** work than today: `log_decision` drops four synchronous Redis
  round trips.
- No guard-path code **reads** ClickHouse. Budgets, rate limits and every
  decision input stay in Redis.

### Readers: off the hot path

- Hard per-query timeout `SHIELD_CLICKHOUSE_QUERY_TIMEOUT_S`, default 10.
- Calls from async routes run in `asyncio.to_thread`.
- New views are admin-plane only.

## 3. Data model

### Redis

**No new keys.** In `clickhouse` mode Shield stops writing
`decisions:{tenant_id}`, `decisions:global` and `audit:{tenant_id}` /
`audit:global`. Existing entries expire on their own TTLs or are left for the
operator to delete; Shield never deletes them. In `dual` mode and Redis-only
mode they are written exactly as today.

### ClickHouse

Database `SHIELD_CLICKHOUSE_DATABASE` (default `shield`), validated against
`^[A-Za-z_][A-Za-z0-9_]{0,63}$`. DDL ships as `deploy/clickhouse/schema.sql`
and is **run by the operator**; Shield's user needs `INSERT, SELECT` only.

All event tables: `ENGINE = MergeTree`, `PARTITION BY toYYYYMM(ts)`,
`ORDER BY (tenant_id, ts)` unless stated, `TTL toDateTime(ts) + INTERVAL 90 DAY`,
`SETTINGS non_replicated_deduplication_window = 1000`.

**The schema is generated, not hand-written.** Columns are declared once in
`storage/clickhouse_sink.py` (`ENVELOPE`, `SECURITY`, `TABLES`), and
`deploy/clickhouse/schema.sql` is the output of
`python -m storage.clickhouse_sink --schema`. A test fails if the two differ.

#### Common envelope (every event table, first 19 columns)

Every row carries the same context, so any event joins to its trace, agent,
user and device, and an exporter can emit one event format.

| Column | Type | Filled by | Notes |
|---|---|---|---|
| `schema_version` | LowCardinality(String) | sink default `1.0` | bumps on a breaking change |
| `event_id` | UUID | caller, else sink | |
| `event_type` | LowCardinality(String) | caller, else per-table default | `security.policy_decision`, `guardrail.request`, `trace.span`, `llm.call`, `runtime.event`; writers may be more specific, e.g. `tool.execution.completed` |
| `ts` | DateTime64(3, 'UTC') | caller | |
| `source` | LowCardinality(String) | writer | `guardrail_api`, `coding_agent_hook`, `mcp_gateway`, `llm_gateway`, `a2a`, `chat_proxy`, `browser_extension`, `icap`, `runtime` |
| `shield_version` | LowCardinality(String) | sink, from `SHIELD_VERSION` | the sensor version |
| `shield_node` | LowCardinality(String) | sink, hostname | the sensor id |
| `tenant_id` | LowCardinality(String) | writer, from auth | |
| `team` | LowCardinality(String) | writer | the policy-scope rule; Shield's equivalent of a project |
| `environment` | LowCardinality(String) | writer | from the caller's `X-Shield-Environment` header (a short token, lower-cased); empty when unknown |
| `agent_id` | String | writer | today's `agent_key` |
| `agent_instance_id` | String | writer | from the event or decision metadata (agent token instance, runtime event), else the `X-Agent-Instance-Id` header |
| `agent_version` | LowCardinality(String) | writer | from the agent token `build_hash` when present |
| `session_id` | String | writer | Claude Code session, chat session, MCP session |
| `trace_id`, `span_id`, `parent_span_id` | String | writer | from `run_id` or W3C `traceparent` (existing logic in `core/telemetry.py`). **Decisions and audit rows carry these too**, so a block links to its place in the waterfall |
| `user_id` | String | writer | hook `user`, extension `userId`, SSO subject, agent token `user_sub`; empty for a bare API key |
| `device_id` | String | writer | hook and extension `deviceId`, enrolled device serial |

Writers fill what they know; an unknown value is the empty string, never a
guess. Request-level fields reach the writers through
`storage/telemetry_context.py`: the data-plane telemetry middleware binds the
trace context, a pre-generated request span id (also used by `emit_span`, so a
decision's `span_id` is its request's span), `X-Shield-User`, `X-Device-Id`,
`X-Shield-Environment` and `X-Agent-Instance-Id`, once per request and only when
ClickHouse is configured. Rows are built by `storage/telemetry_rows.py` on the
sink's writer thread, not the request thread. Which writer fills which column is part of task 3 and task 6, with a
test per source.

#### `shield.decisions`: envelope + security + existing fields

Security columns (from the security block of the target event format):

| Column | Type | Values |
|---|---|---|
| `policy_id` | String | guardrail name, or the custom policy / runtime profile / Tool Registry rule id |
| `policy_version` | UInt32 | from `storage/policy_store.py` versions, or MCP enforcement's `policy_version`; 0 when the path has none |
| `rule_id` | String | the rule inside the policy (regex pattern id, profile rule, keyword list) |
| `category` | LowCardinality(String) | e.g. `data_exfiltration`, `prompt_injection`, `pii`, `secrets`, `malicious_content`, `unauthorized_access` |
| `severity` | LowCardinality(String) | `info`, `low`, `medium`, `high`, `critical` (others stored as empty). From a fixed per-guardrail table plus a per-policy override, since Shield has no severity today |
| `confidence` | Float32 | the model verdict score, 1.0 for deterministic checks |
| `decision` | LowCardinality(String) | `allow`, `deny`, `redact`, `warn`, `audit` |
| `enforcement_status` | LowCardinality(String) | `enforced`, `monitor` (would have blocked), `disabled` |
| `action_attempted` | LowCardinality(String) | e.g. `tool_call`, `file_read`, `network_egress`, `prompt`, `file_upload`, `external_data_transfer` |
| `action_outcome` | LowCardinality(String) | `allowed`, `prevented`, `modified` (redacted), `flagged` (warned or monitored) |
| `resource_type` | LowCardinality(String) | e.g. `file`, `url`, `tool`, `customer_records` |
| `data_classification` | LowCardinality(String) | from the data classification pipeline when present; empty otherwise |
| `evidence_ref` | String | the tamper-evident audit chain hash when the chain is on |

Then today's fields, one-to-one with the Redis entry so readers return the same
shape: `action, guardrail, tool_name, user_role, reason, source_ip, metadata`.
`action` is Shield's raw action (for unchanged API responses); `decision` is the
normalized value above.

#### `shield.request_audit`: envelope + existing fields

`endpoint, kind, action_taken, enforcement_status, guardrails_triggered,
latency_ms, run_id, user_role, input_chars, input_hmac, input_text, metadata`.
`kind` is lifted from `metadata.kind`, so the Telemetry tab's
`agent_chat_telemetry` filter is a column.

#### `shield.spans`: envelope + span fields (agent traces)

`run_id, name, kind, duration_ms, status, verdict, tool_name, input_hash,
input_tokens, output_tokens, cost_usd, attributes`. Sorted by
`(tenant_id, trace_id, ts)` because the waterfall reads one trace. `trace_id`
and `span_id` are `String`, not `FixedString`, so one malformed id cannot fail a
whole batch. `input_hash` is the existing hash, never the text.

Where spans come from (all existing code paths; each gains one `enqueue`):

| Source | Today | Trace key | Span |
|---|---|---|---|
| Guarded HTTP requests, `core/telemetry_middleware.py` | `emit_span` (OTLP only) | `run_id`, or the caller's W3C `traceparent` (existing logic) | one per request, with route, status, latency |
| Coding-agent hooks, `core/runtime_policy/events.py` `ingest` | runtime event + `log_decision` | `sha256(tenant_id + session_id)[:32]` | prompt check, tool-call check, result check, each with verdict. A PreToolUse and PostToolUse with the same `tool_use_id` (already recorded, `api/routes_hooks.py:384`) give a **tool run** span from Pre to Post, which is how long the tool itself took |
| MCP gateway tool calls, `core/mcp/enforcement.py` | `log_decision` | `run_id` / `traceparent` | one per `tools/call` |
| LLM gateway calls, `core/llm_gateway/dispatch.py` | `gw_usage.record` totals | `run_id` / `traceparent` | one per call, with model, tokens, cost, failover attempts in `attributes` |

In ClickHouse mode, `emit_span` writes to ClickHouse whether or not an OTLP
endpoint is set; OTLP export keeps working as today when it is set.

*Built (task 6):* the tool-run span is not written. Each hook check span keeps
its `tool_use_id` in `attributes`, and the trace detail endpoint (task 7) pairs
PreToolUse with PostToolUse when the trace is read, so the write path keeps no
state between two hook calls. A PreToolUse span's `input_hash` is a hash of the
tool and its command, path or URL (never the text), which is what
`repeat_calls` counts. The LLM gateway row's `cost_usd` is the value
`core/llm_gateway/usage.py` just added to `gw_spend`.

#### `shield.llm_usage`: envelope + call fields

One row per LLM gateway call: `route, target, model, input_tokens,
output_tokens, cost_usd, latency_ms, status, attempts`. The `gw_usage` and
`gw_spend` Redis counters are **still written in every mode**, because budgets
read them on the guard path. ClickHouse holds the per-call detail for analytics.

#### `shield.runtime_events`: envelope + event fields

The normalized events from `core/runtime_policy/events.py` (infra, robot, hook
events): `kind, decision, enforcement_status, fleet, detail` (JSON).

#### `shield.sink_heartbeat` (not an event, no envelope)

`ts, shield_node, pid, sent_rows_total, dropped_total, failed_rows_total,
queue_depth, spool_bytes, spool_batches`, kept 7 days.

### Prompt text

Unchanged from rev 1: `input_chars` always; `input_hmac` only with
`SHIELD_CLICKHOUSE_INPUT_HMAC_KEY`; `input_text` (500 characters) only with
`SHIELD_CLICKHOUSE_STORE_INPUT_TEXT=1`. Spans never carry text, only the
existing hash.

### Tenant isolation

`tenant_id` comes only from existing auth. Every reader query binds it as a
parameter, and the query builder refuses to build a statement without it.
Values never reach SQL text (ClickHouse HTTP `param_*`). `group_by`,
`metric` and `interval` in the analytics API are mapped through fixed
allow-lists to column names, never interpolated from input.

### Write path

```
request thread             queue.put_nowait(row)    bounded, SHIELD_CLICKHOUSE_QUEUE_MAX (50,000)
writer thread (per proc)   batch up to 5,000 rows or 1,000 ms
                           POST INSERT ... FORMAT JSONEachRow, insert_deduplication_token=<batch uuid>
   on failure after retries -> append batch (rows + token) to the spool
   on success               -> replay oldest spooled batch, same token
```

- **Spool:** `SHIELD_CLICKHOUSE_SPOOL_DIR` (default `/var/lib/shield/spool`,
  falls back to a temp dir with a startup warning if not writable), capped at
  `SHIELD_CLICKHOUSE_SPOOL_MAX_MB` (default 1024) for the whole directory,
  which the worker processes of one node share. A batch being replayed is
  renamed to `<name>.<pid>.sending` first, so two processes never send the same
  file; a dead process's `.sending` files are put back at startup. A batch
  ClickHouse rejects as malformed (HTTP 400) is moved to `rejected/` for the
  operator and never replayed. One file per batch, written
  to a temp name, fsync'd, renamed. Replay resends the original token, so a
  batch that landed before the failure is deduplicated by ClickHouse.
- **Spool full:** new batches are dropped and counted (`dropped_total`). Loss
  is bounded and visible, never silent.
- **Queue full** (writer cannot keep up even to disk): the event is dropped
  and counted; the request is unaffected.
- **Durability needs a volume.** Without a persistent volume the spool
  survives ClickHouse outages but not pod restarts. The operator guide and the
  Kustomize overlay mount one.
- **Shutdown:** flush for `SHIELD_CLICKHOUSE_SHUTDOWN_FLUSH_S` (5), then spool
  whatever is left.

## 4. API / interface

### Existing endpoints: same paths, auth and shapes

In `clickhouse` mode these read ClickHouse:

| Endpoint | Change in ClickHouse mode |
|---|---|
| `GET /v1/tenant/me/telemetry` | filters (agent, status, tool, source, team, q, since, until) in SQL over the window, not over the latest 1,000 rows. Coding-agent rows come from `shield.decisions` as today's merge does |
| `GET /v1/shield/decisions/{tenant_id}` | SQL filters |
| `GET /v1/shield/audit`, `GET /v1/shield/stats` | SQL filters; stats is one aggregate |
| `GET /v1/tenant/me/guardrails/dashboard` | `truncated: false` |
| `GET /v1/tenant/me/board-report` | full window |

### New endpoints (admin plane, tenant key or portal session, read-only)

All return `501 {"error": "clickhouse_not_configured"}` when ClickHouse is not
configured, and `503 {"error": "telemetry_store_unavailable"}` when it is
configured but unreachable.

`GET /v1/tenant/me/telemetry/capabilities`

```json
{"backend": "clickhouse", "traces": true, "analytics": true, "retention_days": 90}
```

The portal calls this once and shows the Traces and Analytics views only when
`traces` / `analytics` are true. Redis-only tenants see today's portal.

`GET /v1/tenant/me/traces?agent_key=&source=&verdict=&team=&since=&until=&limit=50&offset=0`

```json
{"traces": [{"trace_id": "9f2c...", "agent_key": "claude-code", "source": "coding-agent",
  "session_id": "...", "started": "2026-11-29T10:02:11Z", "duration_ms": 48210,
  "spans": 13, "blocks": 1, "redactions": 0, "tools": 6, "repeat_calls": 0,
  "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}], "total": 412}
```

`repeat_calls` is the number of spans in the trace whose `(tool_name,
input_hash)` already occurred earlier in that trace: the "same tool call
again and again" loop signal, computed in SQL.

`GET /v1/tenant/me/traces/{trace_id}`: every span of the trace ordered by
`ts`, with offsets from the trace start, for the waterfall. `404` if the trace
belongs to another tenant (indistinguishable from not found).

`GET /v1/tenant/me/analytics/timeseries?metric=&interval=&group_by=&since=&until=`

- `metric`: `requests | blocks | block_rate | latency_p50 | latency_p95 | input_tokens | output_tokens | cost_usd | repeat_calls`
- `interval`: `hour | day` (hour limited to windows of 14 days or less)
- `group_by`: `agent | guardrail | tool | model | team | source` or omitted
- Top 7 groups returned, the rest folded into `other` (for counts and costs), so a chart never needs more than the palette's 8 colors.

```json
{"metric": "cost_usd", "interval": "day", "group_by": "agent",
 "series": [{"group": "finance-copilot", "points": [["2026-11-28", 12.41], ["2026-11-29", 3.02]]}]}
```

`GET /v1/admin/telemetry/clickhouse` (`X-Admin-Key`): rev 1's fleet status
plus `mode`, and per node `spool_bytes`, `spool_batches`.

### Portal (`static/tenant.html`)

- **Traces** view on the Telemetry page: list with the filters above, click a
  trace for a waterfall (one bar per span, colored by verdict, tool-run bars
  nested under their check spans, blocked steps marked). No prompt text is
  shown, as today.
- **Analytics** view: the time series above as charts with a metric picker,
  group-by picker and date range.
- Both hidden when `capabilities` says ClickHouse is not configured.

### Python interface

`storage/clickhouse_sink.py`: `mode()` (`off | clickhouse | dual`),
`enqueue(table, row)`, `query(sql, params, *, tenant_id, timeout_s=None)`,
`status()`, `shutdown()`, `TelemetryStoreUnavailable`. `table` is one of a
fixed set. Transport is ClickHouse's HTTP interface through `httpx` (already a
runtime and admin dependency). No ClickHouse client library.

`storage/telemetry_queries.py` (new): the SQL for each reader, one function
per endpoint, so routes hold no SQL.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SHIELD_CLICKHOUSE_URL` | unset | Unset: Redis-only, today's behavior. Set: ClickHouse mode |
| `SHIELD_TELEMETRY_BACKEND` | `clickhouse` when the URL is set | `dual`: write both, read Redis (warm-up, rollback). `clickhouse`: write and read ClickHouse only. Ignored when the URL is unset |
| `SHIELD_CLICKHOUSE_SPOOL_DIR` | `/var/lib/shield/spool` | spool location (mount a volume) |
| `SHIELD_CLICKHOUSE_SPOOL_MAX_MB` | `1024` | spool cap for the directory |
| `SHIELD_CLICKHOUSE_DATABASE`, `_USER`, `_PASSWORD`, `_PASSWORD_FILE`, `_CA_CERT` | as rev 1 | connection |
| `SHIELD_CLICKHOUSE_STORE_INPUT_TEXT`, `_INPUT_HMAC_KEY` | off | prompt handling, as rev 1 |
| `SHIELD_CLICKHOUSE_QUEUE_MAX`, `_BATCH_MAX`, `_FLUSH_MS`, `_RETRY_MAX`, `_QUERY_TIMEOUT_S`, `_SHUTDOWN_FLUSH_S` | as rev 1 | tuning |

## 5. Security & backward compatibility

**Opt-in and non-breaking.** Nothing changes for any deployment that does not
set `SHIELD_CLICKHOUSE_URL`, which today is all of them.

**Behavior change when an operator opts in:** Redis telemetry writes stop and
portal history starts from the day ClickHouse was configured. Migration note,
shipped in `docs/clickhouse-telemetry-guide.md`:

1. Run `deploy/clickhouse/schema.sql`; create a user with `INSERT, SELECT` on `shield.*`.
2. Set `SHIELD_CLICKHOUSE_URL`, credentials and **`SHIELD_TELEMETRY_BACKEND=dual`**
   on both planes. Mount a volume at the spool directory. Restart.
3. Check `GET /v1/admin/telemetry/clickhouse`: every node heartbeating, zero
   drops, empty spool.
4. Once ClickHouse covers the history you care about, remove
   `SHIELD_TELEMETRY_BACKEND` (or set `clickhouse`). Redis telemetry writes stop.

**Escape hatches:** `SHIELD_TELEMETRY_BACKEND=dual` resumes Redis writes and
Redis reads immediately; unsetting the URL returns fully to today.

**Read failure is visible.** In `clickhouse` mode with ClickHouse down,
readers return `503 telemetry_store_unavailable`, never a silent Redis
fallback (Redis no longer has the data, and a partial answer looks complete).

**Threats**

| Threat | Mitigation |
|---|---|
| SQL injection | Bound `param_*` values; database name regex; analytics `metric`/`group_by`/`interval` from fixed maps |
| Cross-tenant read | Tenant from existing auth only, bound in every query, builder refuses without it; trace lookup is `WHERE tenant_id AND trace_id` |
| Prompt exposure | Off by default; spans carry hashes only |
| Spool file exposure | Mode 0600 files in a 0700 directory; same content as the ClickHouse rows (no prompt text by default) |
| Credential leakage | Never logged; `_FILE` variant; TLS verification never disabled |
| Disk fill from the spool | Hard cap; drop and count above it |

**New egress:** both planes connect to ClickHouse (8443 or 8123). Air-gapped
firewall rules must allow it.

## 6. Packaging & deploy

- New modules `storage/clickhouse_sink.py`, `storage/telemetry_queries.py`,
  and the new route module `api/routes_telemetry_analytics.py` are imported by
  the admin plane: **all three added to `Dockerfile.admin`**, kept green by
  `tests/test_admin_dockerfile_imports.py`.
- **No new pip dependency** (`httpx` already present). A test asserts the sink
  imports only stdlib and `httpx`.
- New files: `deploy/clickhouse/schema.sql`, `docs/clickhouse-telemetry-guide.md`
  (linked from the on-prem guide), `docker-compose.clickhouse.yml`, and a
  Kustomize component (`openshift/components/clickhouse-telemetry`) that
  adds the env vars from a `shield-clickhouse` secret and a per-pod spool
  volume (a generic ephemeral volume: the Deployments scale, so one shared
  ReadWriteOnce PVC would not work) (no `USER` in Dockerfiles; the directory is created writable for the
  OpenShift random UID).
- Images to rebuild: data plane (`Dockerfile`, `Dockerfile.cloud`) and admin
  (`Dockerfile.admin`).
- ClickHouse runs on CPU nodes, never the GPU nodes.

## 7. Failure modes & edge cases

| Case | Behavior | Fail mode |
|---|---|---|
| URL unset | sink never starts, new endpoints 501, portal views hidden | n/a |
| ClickHouse down at startup or mid-run | writes spool to disk, guard path unaffected, replay on recovery | open, durable up to spool cap |
| Spool full | batch dropped, `dropped_total` up | open, counted |
| Spool directory not writable | temp dir fallback with a warning; status shows it | open, loud |
| Pod restart without a volume | spool lost; status after restart shows `dropped_total` cannot account for it, so the guide requires a volume | documented |
| Reads in `clickhouse` mode, ClickHouse down or slow | `503` after the timeout | closed, visible |
| Queue full | event dropped, counted | open, counted |
| Huge row (> 64 KB) | `metadata`/`attributes` replaced with `{"truncated": true}`, counted | open |
| Hook PostToolUse without a matching PreToolUse (or the reverse) | check span kept, no tool-run span | n/a |
| Same `session_id` across tenants | trace id includes `tenant_id`, so they never merge | n/a |
| Trace with thousands of spans | detail endpoint caps at 5,000 spans with `truncated: true` | open, visible |
| `hour` interval over a 90-day window | `400`, ask for `day` | closed |
| Invalid `since`/`until`, unknown `metric`/`group_by` | `400` | closed |
| Mode changed `dual` to `clickhouse` at runtime | read at startup only; a restart applies it | n/a |
| Redis down, ClickHouse up | telemetry still recorded; policy reads fail exactly as today | unchanged |
| Retry after an insert that landed | same dedup token, duplicate discarded | exact within window |
| Fork after start | sink initializes lazily per process | n/a |
| Cost in `llm_usage` vs `gw_spend` | both computed by `cost_of` from the same attempt; a test asserts equal totals | n/a |

## 8. Test plan (Definition of Done)

Unit tests use a fake `httpx` transport.

**Sink and spool** (`tests/test_clickhouse_sink.py`)
- Disabled when URL unset: no thread, no file, `mode() == "off"`.
- Guard-path budget: 10,000 enqueues against a 5-second transport finish in
  under 0.5 s, with no socket or file operation on the calling thread.
- Batching by size and time; retry with identical body and token.
- ClickHouse down: batch lands in the spool (0600 files, 0700 dir); recovery
  replays oldest first with the original token; spool emptied.
- Spool cap reached: drop counted, nothing written past the cap.
- Unwritable spool dir: fallback and warning.
- Unknown table rejected; bad database name rejected; `query` without
  `tenant_id` raises; values only in `param_*`.
- Credentials never in logs. Imports only stdlib and `httpx`.

**Mode switch**
- URL unset: every existing telemetry test passes unchanged, transport never called.
- `dual`: Redis written exactly as today and ClickHouse row enqueued, reads from Redis.
- `clickhouse`: no `lpush`/`ltrim`/`zadd` on telemetry keys (asserted on a
  fake Redis), and `log_decision` makes zero Redis calls apart from the audit chain enqueue.

**Writers**
- Decision and request-audit rows match the Redis dicts field for field (schema drift test parses `schema.sql`).
- Hook events produce check spans and, for a Pre/Post pair, a tool-run span with the right duration.
- `emit_span` writes to ClickHouse in ClickHouse mode with and without an OTLP endpoint.
- LLM gateway call writes one `llm_usage` row and one span; cost equals `cost_of`; `gw_spend` still incremented.
- Prompt text off by default, on and truncated with the flag; HMAC only with a key.

**Readers**
- Telemetry tab: an agent filter returns a row older than the latest 1,000
  (the regression this spec exists for), team and source filters in SQL.
- Decisions, audit, stats, dashboard, board report: same shapes, SQL filters.
- `503` on unavailable store, `400` on bad input, `501` without ClickHouse.

**Traces and analytics**
- Trace list summary counts (spans, blocks, tools, `repeat_calls`) from a fixture.
- Trace detail ordered, offsets correct, 5,000-span cap.
- Cross-tenant: tenant B's trace id under tenant A's key gives 404.
- Timeseries: each metric and group_by maps to the expected SQL; unknown values 400; top-10 plus `other`.

**Portal**
- Traces and Analytics hidden when capabilities report no ClickHouse;
  rendered from fixtures otherwise (existing portal test pattern), no prompt text in the DOM.

**Drift guards**
- `tests/test_admin_dockerfile_imports.py` green with the new modules.
- Schema column lists match the writer row dicts.

**Integration** (`tests/integration/test_clickhouse_live.py`, skipped unless
`SHIELD_CLICKHOUSE_TEST_URL` is set): apply the schema to a real ClickHouse
container, run a scripted Claude Code session and an LLM gateway call through
the writers, read the Telemetry tab, a trace waterfall and a cost series, stop
ClickHouse mid-run and confirm the spool replays with no loss.

**Done means:** full suite green in a clean venv, the live integration test
run once with the result recorded in the PR, CI `pytest` passing, and a
browser check of the Traces and Analytics views against the local ClickHouse.

## 9. Task breakdown

Branch `feat/clickhouse-telemetry`, one commit per task. Proposed as **two
PRs** because of size: PR A (tasks 1 to 5) makes ClickHouse the telemetry
store; PR B (tasks 6 to 9) adds traces, analytics and the portal views on top.

**PR A: ClickHouse as the telemetry store**
1. Spec (this document).
2. Sink and spool: `storage/clickhouse_sink.py`, `deploy/clickhouse/schema.sql`
   (all tables), `Dockerfile.admin` COPY, sink tests, schema drift test. No call sites.
3. Writers and mode switch: decisions, request audit, runtime events;
   `SHIELD_TELEMETRY_BACKEND`; Redis telemetry writes skipped in `clickhouse` mode.
4. Readers: `storage/telemetry_queries.py`; Telemetry tab, decisions, audit,
   stats, dashboard, board report; `to_thread`; 400/503.
   *Status (task 4 commit):* done at the storage layer, so every caller of
   `query_decisions`, `AuditLogger.query`, `AuditLogger.get_stats` and
   `get_blocked_dashboard` reads ClickHouse: decisions, audit, stats,
   dashboard, board report, evidence pack. Errors map to 503/400 through
   `register_error_handlers` on both apps. **Still open, route-level:**
   (a) the Telemetry tab (`api/routes_tenant_self.py` `get_my_telemetry`)
   still applies its status, tool, source, team and text filters in Python
   to the rows the audit query returns, so its own filters are not yet SQL;
   (b) `api/routes_decisions.py` calls the synchronous `query_decisions`
   from an async route, so a slow ClickHouse can hold that worker's event
   loop for up to `SHIELD_CLICKHOUSE_QUERY_TIMEOUT_S`. Both need edits in
   those route files.
5. Visibility and operator path: heartbeat, status endpoint, operator guide,
   compose file, Kustomize component with a per-pod spool volume.

**PR B: traces, analytics, portal**
6. Spans: `emit_span`, hook spans with tool-run pairing, MCP and gateway spans;
   `llm_usage` rows.
7. API: capabilities, traces list and detail, analytics timeseries
   (`api/routes_telemetry_analytics.py`, admin plane).
8. Portal: Traces waterfall and Analytics charts in `static/tenant.html`, hidden without ClickHouse.
9. Live integration test with one recorded run, browser check.
   *Recorded run (2026-11-29):* `tests/integration/test_clickhouse_live.py`
   against `clickhouse/clickhouse-server:24.8` from
   `docker-compose.clickhouse.yml`: 4 passed (every writer and reader, trace
   with a paired tool run, cost by model equal to `gw_spend`, every analytics
   metric's SQL, dedup by token, outage spooled then replayed with no loss,
   heartbeat visible to the status query). The run found two bugs the fake
   server could not: `toString(ts) AS ts` and the trace summary's aggregate
   aliases reused column names, which ClickHouse resolves to the alias (in
   WHERE and other expressions). Fixed by never aliasing to a column name.
   CI now runs this file against a ClickHouse service (`clickhouse (live)`
   job). Not done: a browser check of the portal views (the session's network
   policy blocked opening the local preview).

## 10. Decisions needed before implementation

1. **Default when the URL is set:** `clickhouse` (stop Redis telemetry writes
   right away), with `dual` documented as the warm-up step? Recommended: yes,
   that is the stated direction, and the guide tells operators to start with `dual`.
2. **Two PRs** (store first, then traces and analytics) rather than one?
   Recommended: two; PR A is useful alone and is easier to review.
3. **Spool default 1 GB per node.** Enough for roughly an hour of a busy
   tenant at about 1 KB a row; adjustable.
