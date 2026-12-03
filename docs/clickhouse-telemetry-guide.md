---
title: ClickHouse telemetry
layout: default
nav_order: 80
permalink: /clickhouse-telemetry/
description: "Optional: keep Shield's audit, decisions and agent traces in ClickHouse, retained by time and searchable over the whole window. Redis keeps keys and policies."
---

# ClickHouse telemetry (optional)

Shield keeps two kinds of data:

| Data | Where | Why |
|---|---|---|
| Keys, tenants, policies, rate limits, budgets, approvals | **Redis, always** | Read on every guarded request, so it must be a fast lookup |
| Telemetry: audit, decisions, runtime events (and, in a later release, agent traces and LLM usage) | **Redis by default, or ClickHouse if you configure it** | Large, append-only, read by people |

Without ClickHouse nothing changes. With it, telemetry is kept by time (90
days by default) instead of by count, and the portal's audit, decision and
dashboard views search the whole window instead of the newest entries.

Writing to ClickHouse never slows a guarded request: the request only puts a
row on an in-memory queue, and a background writer sends rows in batches. If
ClickHouse is down, batches wait in a spool directory on the Shield server and
are sent when it is back, without duplicates.

## Faster Telemetry and Overview tabs on Redis (no ClickHouse)

On Redis, the Telemetry and Overview tabs count their tiles (messages,
blocked, tool calls) over every entry in the chosen range, so each load reads
the whole range. Set this on **both** the guardrail server and the admin
portal to count by the hour instead:

```bash
SHIELD_TELEMETRY_COUNTERS=on
```

| Setting | Default | What it does |
|---|---|---|
| `SHIELD_TELEMETRY_COUNTERS` | `off` | `on`: keep per-hour counts and serve the tabs' default view from them |
| `SHIELD_TELEMETRY_COUNTERS_FLUSH_S` | `30` | How often each Shield process sends its counts to Redis |

What changes with it on:

- A guarded request is unaffected. The audit write sends the same Redis
  commands as before; the count is added in memory and a background thread
  sends all counts in one batch every 30 seconds.
- The tabs read the newest rows and one small hash per hour
  (`audit_stats:{tenant}:{hour}`, kept 32 days) instead of the whole range.
- Every hour's count is checked against the number of entries stored for that
  hour. If any differ (a process restarted before sending, or a plane without
  the setting), the tab reads the whole range as before, so the numbers are
  never wrong, and rewrites that range's counts in the background. The next
  load is fast again.
- A search, status, agent, tool or team filter reads the whole range, as
  before.
- The first load of each range after you turn it on is a full read; it builds
  the counts for that range.

Turn it off with `SHIELD_TELEMETRY_COUNTERS=off`: the tabs read the whole
range again and nothing else changes. The `audit_stats:` keys expire on their
own.

## 1. Choose a ClickHouse

Any ClickHouse 23.8 or later works. Put it on a private network, never a
public address.

**Local, to try it:**

```bash
docker compose -f docker-compose.clickhouse.yml up -d
```

This applies the schema on first start, with user `shield` and password
`shield-local-only` on `http://localhost:8123`. For local testing only.

**Railway:**

1. Add a service from the Docker image `clickhouse/clickhouse-server:24.8`.
2. Attach a volume at `/var/lib/clickhouse`.
3. Set `CLICKHOUSE_DB=shield`, `CLICKHOUSE_USER=shield`,
   `CLICKHOUSE_PASSWORD=<a strong password>`. Do not give it a public domain.
4. Its private address is `http://<service-name>.railway.internal:8123`.

**Google Cloud:** ClickHouse Cloud on Google Cloud (Marketplace) gives you an
`https://...:8443` address and a managed user. Or run the same Docker image on
a VM with a persistent disk, reachable only on your VPC.

**OpenShift or Kubernetes:** run ClickHouse the way your database team runs
it, then use the Shield component in step 4.

## 2. Create the tables and the user

The schema is in `deploy/clickhouse/schema.sql`. Review it, then apply it:

```bash
clickhouse-client --multiquery < deploy/clickhouse/schema.sql
```

Create a user for Shield that can only write and read its tables:

```sql
CREATE USER shield IDENTIFIED BY '<password>';
GRANT INSERT, SELECT ON shield.* TO shield;
```

Shield never creates or changes tables itself.

To use a database name other than `shield`, generate the schema for it:

```bash
python -m storage.clickhouse_sink --schema --database audit_db > schema.sql
```

and set `SHIELD_CLICKHOUSE_DATABASE=audit_db`.

## 3. Point Shield at it

Set these on **both** the guardrail server (it writes almost all telemetry)
and the admin portal (it serves the portal views):

| Setting | Value |
|---|---|
| `SHIELD_CLICKHOUSE_URL` | `https://host:8443` or `http://host:8123` |
| `SHIELD_CLICKHOUSE_USER` | `shield` |
| `SHIELD_CLICKHOUSE_PASSWORD` | the password (or `SHIELD_CLICKHOUSE_PASSWORD_FILE` with a mounted file) |
| `SHIELD_TELEMETRY_BACKEND` | `dual` to start (see step 5) |
| `SHIELD_CLICKHOUSE_SPOOL_DIR` | a writable directory on a volume; default `/var/lib/shield/spool` |
| `SHIELD_CLICKHOUSE_CA_CERT` | path to your CA bundle, if ClickHouse uses a private CA |

Restart both.

## 4. OpenShift: the Shield component

```bash
oc create secret generic shield-clickhouse \
  --from-literal=SHIELD_CLICKHOUSE_URL=https://clickhouse.example.internal:8443 \
  --from-literal=SHIELD_CLICKHOUSE_USER=shield \
  --from-literal=SHIELD_CLICKHOUSE_PASSWORD='<password>'
```

Add `../../components/clickhouse-telemetry` to your overlay's `components`
and apply. It sets the variables above from that secret, starts in `dual`, and
gives each pod its own spool volume (2 GiB for the guardrail server, 1 GiB for
the portal).

## 5. Check it, then switch

```bash
curl -s -H "X-Admin-Key: $SHIELD_ADMIN_KEY" https://<shield>/v1/admin/telemetry/clickhouse
```

```json
{"mode": "dual", "write_enabled": true, "read_backend": "redis", "reachable": true,
 "nodes": [{"shield_node": "shield-guardrail-7f9c", "pid": 41, "last_heartbeat": "2026-11-29 10:00:00.000",
            "sent_rows_total": 184220, "dropped_total": 0, "failed_rows_total": 0,
            "queue_depth": 12, "spool_bytes": 0, "spool_batches": 0}]}
```

Every worker process reports once a minute. Look for:

- every node and process listed,
- `dropped_total` and `failed_rows_total` at 0,
- `spool_batches` at 0 (or falling back to 0 after an outage).

While in `dual`, Shield still writes Redis and the portal still reads Redis.
Once ClickHouse holds the history you care about, set
`SHIELD_TELEMETRY_BACKEND=clickhouse` (or remove the setting) and restart.
From then on telemetry goes to ClickHouse only, and the portal reads it there.

| `SHIELD_TELEMETRY_BACKEND` | Writes | Portal reads |
|---|---|---|
| ClickHouse not configured | Redis | Redis |
| `dual` | Redis and ClickHouse | Redis |
| `clickhouse` (default once configured) | ClickHouse | ClickHouse |

**To roll back,** set `dual` again (Redis writes and reads resume at once) or
remove `SHIELD_CLICKHOUSE_URL` to return fully to Redis.

## What is stored

Every row carries the same context: event type, time, source (guardrail API,
coding-agent hook, MCP gateway, chat proxy and so on), tenant, team, agent,
agent instance, session, trace and span ids, user and device. Decisions also
carry the policy, its version, the rule, category, severity, confidence, the
decision, whether it was enforced or only monitored, and the outcome. A value
Shield does not know is left empty.

**Prompt text is not stored by default.** Only its length is kept. Two
settings change that:

| Setting | Effect |
|---|---|
| `SHIELD_CLICKHOUSE_INPUT_HMAC_KEY` | also store a keyed hash, so an investigator can confirm whether an exact prompt was sent without the table holding it |
| `SHIELD_CLICKHOUSE_STORE_INPUT_TEXT=1` | store the first 500 characters |

**Retention** is 90 days. Change it per table:

```sql
ALTER TABLE shield.decisions MODIFY TTL toDateTime(ts) + INTERVAL 365 DAY;
```

## When ClickHouse is unavailable

| Situation | What happens |
|---|---|
| ClickHouse down | Guarded requests are unaffected. Batches go to the spool and are sent when it is back |
| Spool full (`SHIELD_CLICKHOUSE_SPOOL_MAX_MB`, default 1024) | New batches are dropped and counted in `dropped_total` |
| A batch ClickHouse rejects as malformed | Kept in `<spool>/rejected/` for you to inspect, counted in `failed_rows_total` |
| Portal reads in `clickhouse` mode | `503 telemetry_store_unavailable`, never a partial answer from Redis |
| Pod deleted with batches in its spool | Those batches are lost unless the spool is on a persistent volume |

## Troubleshooting

- **Status shows `reachable: false`:** check the URL, the network path from
  the Shield pods, and the credentials. Shield never logs the password.
- **`error` mentions the schema:** apply `deploy/clickhouse/schema.sql`.
- **A node is missing:** it has not written for 15 minutes; check that its
  `SHIELD_CLICKHOUSE_URL` is set and it was restarted.
- **Warning about plain http:** use `https` unless ClickHouse is on a private
  network you control.
