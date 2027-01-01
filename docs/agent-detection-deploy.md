---
title: "AI Agent Detection: deployment runbook"
layout: default
nav_exclude: true
search_exclude: true
permalink: /agent-detection-deploy/
description: "How operators run Shield's AI agent detection: the collector and worker services, the tag on a CDN bucket, secrets, verification and day-two operations."
---

# AI Agent Detection: deployment runbook
{: .no_toc }

For operators. The customer-facing steps are in the
[integration guide]({{ "/agent-detection-integration/" | relative_url }}) (customers adding the tag to a web app: the [quick start]({{ "/agent-detection-quickstart/" | relative_url }})).
Design: `docs/specs/agent-impersonation-defense.md` (rev 8).

1. TOC
{:toc}

## What runs where

| Piece | Runs as | Faces | Needs |
|---|---|---|---|
| Portal and APIs (`/v1/agent-detection/*`, including the feed) | the existing admin service (`admin_app.py`) | the portal, and edges polling the feed | Redis |
| Collector | its own service: `python3 -m core.agent_detection.collector` | the internet (browsers send reports to it) | Redis, hash salt, trap secret |
| Worker | its own service: `python3 -m core.agent_detection.worker` | nothing (internal only) | Redis |
| The tag | static files on a CDN bucket (or the collector's `/shs.js`) | the internet | nothing |

All three services run from the **admin image** (`Dockerfile.admin`), CPU
only. None of it touches the guard path (`/guardrails/*`, `cap/mint`,
`tools/call`) or the data plane.

## Settings

| Variable | Where | Required | Meaning |
|---|---|---|---|
| `SHIELD_AGENT_DETECTION_HASH_SALT` | collector | yes | Salt for network hashes. `openssl rand -hex 32` |
| `SHIELD_AGENT_DETECTION_TRAP_SECRET` | collector | yes | Derives every tenant's trap codes. `openssl rand -hex 32` |
| `SHIELD_TRUST_PROXY_HEADERS` | collector | behind a proxy | `1` to read the visitor's address from `X-Forwarded-For` |
| `SHIELD_AGENT_DETECTION_TAG_URL` | admin | for real snippets | Where released tags live, e.g. `https://tag.votal.ai` |
| `SHIELD_AGENT_DETECTION_COLLECTOR_URL` | admin | for real snippets | The collector's public address, e.g. `https://collect.votal.ai` |
| `SHIELD_AGENT_DETECTION` | all | no | `off` hides the routes and stops the worker |
| `SHIELD_AGENT_DETECTION_COLLECTOR` | collector | no | `off` drops every report (still answers 204) |
| `SHIELD_AGENT_DETECTION_TRAP_INERT` | collector | no | Trap fields are always fillable (default `off`). `rotate` brings back the earlier setting where half of sessions get trap fields nothing can type into; `on` does that for every session |
| `SHIELD_AGENT_DETECTION_CYCLE_S` | worker | no | Seconds between cycles (default 30) |
| `SHIELD_AGENT_DETECTION_PACK` | worker | no | `legacy` scores with the detection pack from before 2026-12-15 (tag 1.2.0 era), if the new one misbehaves |
| `SHIELD_AGENT_DETECTION_FLEET_S` | worker | no | Seconds between fleet recomputes (default 120) |
| `SHIELD_AGENT_DETECTION_FLEET_WINDOW_S` | worker | no | Sessions considered for fleets (default 21600, 6 hours) |
| `SHIELD_AGD_REDIS_URL` | collector, worker, admin | no | Agent detection's own Redis (`redis://` or `rediss://`). Unset: everything stays on the shared Redis, as before. Set the same value on all three. See [Agent detection's own Redis](#agent-detections-own-redis) |
| `SHIELD_AGD_UPSTASH_REDIS_REST_URL`, `SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN` | collector, worker, admin | no | The same, on Upstash REST. Set both or neither. `SHIELD_AGD_REDIS_URL` wins if both kinds are set |
| `SHIELD_AGD_REDIS` | collector, worker, admin | no | `shared` puts everything back on the shared Redis even with the variables above set (rollback switch) |
| `SHIELD_AGD_REDIS_TIMEOUT_S` | collector, worker, admin | no | Timeout for each call to agent detection's own Redis (default 2) |
| `SHIELD_AGD_REDIS_BREAKER_S` | collector, worker, admin | no | After a connection failure, seconds before agent detection tries its own Redis again (default 5) |
| `SHIELD_AGD_SUMMARY_MAXLEN` | collector | no | Cap on each tenant's request summary stream, in batches of up to 500 records (default 500000, allowed 1000 to 5000000) |
| `SHIELD_AGD_TAGLESS_SCORING` | worker | no | `off` stops scoring raw clients from request summaries (tagless detection). Default on; it only reads tenants that turned Raw clients on |
| `SHIELD_AGD_SUMMARIES_STORE` | collector, worker | no | `clickhouse` writes request summaries to ClickHouse instead of the Redis stream (needs the `SHIELD_CLICKHOUSE_*` variables on the same service). Default `redis`. See [Request summaries in ClickHouse](#request-summaries-in-clickhouse) |
| `SHIELD_AGD_SUMMARY_RETAIN_S` | collector, worker | no | How long request summaries are kept, in seconds (default 86400, allowed 300 to 604800) |
| `SHIELD_AGD_SUMMARY_READ_LAG_S` | worker | no | The worker reads summaries inserted at least this long ago (default 10, allowed 0 to 300) |
| `SHIELD_AGD_SUMMARY_READ_MAX` | worker | no | Summaries read per tenant per cycle; the rest waits for the next cycle (default 50000, allowed 100 to 500000) |
| `SHIELD_AGD_HISTORY` | worker, admin | no | `clickhouse` keeps detections for 90 days in the `agd_detections` table, so the portal and exports reach past 24 hours (needs the `SHIELD_CLICKHOUSE_*` variables on both). Default off. See [Detection history in ClickHouse](#detection-history-in-clickhouse) |
| `SHIELD_AGD_HISTORY_DAYS` | worker, admin | no | How many days detection history keeps, and the longest range the portal and exports accept (default 90, allowed 1 to 3650). The table's own TTL is set when it is created; see [Keep it longer](#keep-it-longer-or-shorter) |
| `SHIELD_AGD_ATTRIBUTION` | worker, admin | no | `off` stops naming the tool behind each detection (the Tool column and the `attribution` key). Default on. It never changes a verdict |
| `SHIELD_AGD_ATTRIBUTION_CATALOG` | worker, admin | no | Path to your own tool catalog (same shape as `core/agent_detection/attribution.json`). Missing or invalid: one error in the log and the built-in catalog is used |

The collector refuses to start without the salt and the trap secret, so a
missing secret shows up at deploy time, not as silent data loss. Keep both
secrets out of the repo and out of chat.

## Railway

Add two services from this repository, both built with `Dockerfile.admin`:

| Service | Start command | Public domain | Variables |
|---|---|---|---|
| `agd-collector` | `python3 -m core.agent_detection.collector` | yes, e.g. `collect.votal.ai` | the admin service's Redis variables, the salt, the trap secret, `SHIELD_TRUST_PROXY_HEADERS=1` |
| `agd-worker` | `python3 -m core.agent_detection.worker` | no | the admin service's Redis variables |

On the admin service, set `SHIELD_AGENT_DETECTION_TAG_URL` and
`SHIELD_AGENT_DETECTION_COLLECTOR_URL`. The collector reads `PORT` from
Railway. Run one worker; it takes a per-tenant lock, so a second replica is
safe but not needed. The collector is stateless: add replicas for traffic.

## OpenShift

Add the `agent-detection` component to the overlay (see `openshift/README.md`):

```bash
oc create secret generic shield-agent-detection --from-literal=SHIELD_AGENT_DETECTION_HASH_SALT=$(openssl rand -hex 32) --from-literal=SHIELD_AGENT_DETECTION_TRAP_SECRET=$(openssl rand -hex 32)
```

It adds the collector (Deployment, Service, Route) and the worker (internal,
no Route), both reading only `REDIS_URL` from `shield-admin-secrets` (plus
`SHIELD_AGD_REDIS_URL` if you add it, see
[Agent detection's own Redis](#agent-detections-own-redis)), and lets both
reach Redis. Expose the collector's Route, or have the customer's
CDN forward `/_shs/` to it.

## The tag on a CDN bucket

One-time setup of a public GCS bucket behind Cloud CDN on your own domain
(commands in the header of `scripts/release_shs_tag.sh`): uniform access,
object versioning, public read, and the CORS rule in
`scripts/shs_tag_cors.json`. The CORS rule is required: a browser checks an
integrity hash on a cross-origin script only when the response allows it.

Each release:

```bash
scripts/release_shs_tag.sh <bucket> tag.votal.ai
```

It uploads `shs-<version>.js` from `static/agent-detection/shs.js`, refuses to
overwrite a published version, sets a one-year immutable cache, checks the CDN
copy and its CORS header, and prints the snippet with the integrity hash. It
runs with your own `gcloud` login. A tag change needs a new `@version` in the
file's first line; customers move to it by pasting the new snippet.

## Verify a deployment

1. `GET https://<collector>/health` answers `{"ok": true, "collector": "on"}`.
2. In the portal, create a site key for a test page, add the snippet, load
   the page: the **Tag** page shows **reporting** within seconds.
3. The worker's log shows a cycle for that tenant, and **Detections** with
   **All sessions** lists the visit.
4. Create a feed token and fetch the feed: `200` with an empty list in watch
   mode, then the indicators once a type is enforced.

## Operating it

- **Kill switch:** **Enforcement**, then **Kill switch: clear all**, or
  `POST /v1/agent-detection/indicators/clear`. Edges stop challenging at their
  next poll. Resume from the same page.
- **Rotating the trap secret** changes every code at once: hidden-trap hits
  from sessions already in progress stop matching for that day. Rotate
  between busy periods.
- **Rotating the hash salt** changes network hashes: fleets in progress lose
  their network trait until new sessions arrive.
- **Redis:** each tenant's report stream is capped at about 200,000 entries;
  sessions, fleets and indicators expire on their own within a day. Redis must
  not evict keys (`noeviction`). When request summaries grow, give agent
  detection its own Redis (next section).
- **Detector pack:** weights and thresholds are in
  `core/agent_detection/pack.json` and every verdict records the pack version.
  The values are the lab's starting values; replace them from the first lab
  run with real agents and real people before quoting any rates.

## Agent detection's own Redis

Optional. By default agent detection keeps everything in the same Redis as
tenants, keys and policies. Request summaries (tagless detection) can grow to
gigabytes per busy tenant per day, and a full Redis there would also stop
policy and key writes. Setting `SHIELD_AGD_REDIS_URL` moves agent detection's
**data** (beacons, summaries, sessions, fleets, counters, trap codes,
indicators, notification state) to a Redis of its own. Its **settings** (site
keys, decoys, tagless settings, enforcement settings and log, feed tokens,
notification settings) stay on the shared Redis, so a down AGD Redis never
loses configuration.

Design: `docs/specs/agd-separate-redis.md`.

### What changes when it is down

- The collector keeps answering visitors (`204`) and drops what it cannot store.
- Portal pages that show data say "Agent detection data is temporarily
  unavailable. Configuration is unaffected." Settings pages keep working.
- The edge feed answers `503`, never an empty list, so an edge keeps its last
  block list instead of clearing it.
- The guard path and every other Shield feature are unaffected.

### Size and settings

- Set `maxmemory` and `maxmemory-policy noeviction`. With eviction, Redis would
  quietly drop sessions and indicators.
- Rough sizing, computed and not measured: request summaries take about
  R x 86,400 x 0.4 KB x 1.2 to 1.5 per tenant for 24 hours, where R is
  summarized requests per second. That is about 0.4 to 0.5 GB at R = 10 and 4 to
  5 GB at R = 100. Beacons add up to about 0.4 GB per tenant at their cap; trap
  codes up to about 0.5 to 0.7 GB per site key per collector replica per day at
  their cap.
- On a smaller Redis, lower `SHIELD_AGD_SUMMARY_MAXLEN` on the collector.
- Prefer a TCP Redis on a private network. Upstash bills per request and by
  bandwidth, and each summary batch can be about 270 KB.

### Check it

`GET /v1/admin/storage/agd-redis` (root key or super admin only) answers:

| Field | Meaning |
|---|---|
| `mode` | `shared` or `split` |
| `status` | `shared`, `ok`, `warn` (80% of `maxmemory`), `critical` (95%), `unavailable` or `misconfigured` |
| `used_memory`, `maxmemory`, `maxmemory_policy`, `used_ratio` | from Redis `INFO memory` (empty on Upstash) |
| `breaker_open` | the service gave up on the AGD Redis for a few seconds after a failure |
| `mismatch` | `true` when services disagree: one runs with the AGD Redis set and another without it |
| `summary_maxlen` | the summary stream cap in effect |

It names no host and no password. If services disagree, the one without the
variable also logs `another service runs with SHIELD_AGD_REDIS_URL set` every
10 minutes. Set the same variables on the collector, the worker and the admin
service.

### Cut over

Run the commands from a one-off run of the admin image with both Redis
variables set (the shared one as today, plus `SHIELD_AGD_REDIS_URL`).

1. Create the AGD Redis, with `noeviction` and a `maxmemory`.
2. Scale the worker to 0.
3. Set `SHIELD_AGD_REDIS_URL` on the collector and redeploy. New reports now
   land on the AGD Redis; the portal still shows the old copy.
4. See what will be copied, then copy it:

   ```bash
   python3 -m core.agent_detection.hot_store_migrate plan
   ```

   ```bash
   python3 -m core.agent_detection.hot_store_migrate copy --apply
   ```

   This copies sessions, fleets, 35 days of counters, active indicators (so
   enforcement does not lapse) and notification state (so nobody is told
   twice), keeping each key's expiry. Add `--tenant <id>` for one tenant.
5. Set the same variable on the admin service and the worker, redeploy both,
   and scale the worker back to 1. It reads the new report stream from the
   start, so nothing sent since step 3 is missed.
6. After a day, free the shared Redis:

   ```bash
   python3 -m core.agent_detection.hot_store_migrate purge-shared --apply
   ```

   It refuses unless the AGD Redis is set and answers, and deletes only agent
   detection's data keys. Settings and every other product's keys stay.

Not copied: the raw report streams (already scored before step 2), request
summaries, and trap codes from the last 24 hours. For up to a day, a code shown
to one session and typed by another is not linked; each session's own code
still matches. Skipping step 4 is allowed: the portal starts empty, counters
reset, and enforcement pauses until the worker publishes again.

Without `--apply`, `copy` and `purge-shared` only report what they would do.

### Roll back

1. Copy the data back (optional, as in step 4):

   ```bash
   python3 -m core.agent_detection.hot_store_migrate copy --reverse --apply
   ```

2. Set `SHIELD_AGD_REDIS=shared` (or remove the AGD variables) on the collector,
   the worker and the admin service, and redeploy all three.

### On Railway

Add the variable to `agd-collector`, `agd-worker` and the admin service. A
shared variable referenced from all three keeps them from drifting. Railway
applies variable changes only on the next deploy, so redeploy each service
after setting it.

### On OpenShift

Add the key to the existing secret; the collector and worker reference it as
optional, and the admin deployment loads the whole secret:

```bash
oc patch secret shield-admin-secrets --type merge -p '{"stringData":{"SHIELD_AGD_REDIS_URL":"redis://<host>:6379/0"}}'
```

Then restart the three deployments so they pick it up. Leaving the key out
keeps today's behavior. You bring the Redis; the bundle does not deploy one
for agent detection.

## Request summaries in ClickHouse

Request summaries (tagless detection) are the one part of agent detection that
grows with traffic: a busy site can fill gigabytes of Redis memory a day. With
ClickHouse configured, you can send them to the `agd_requests` table instead.
ClickHouse keeps them compressed on disk and drops them after 24 hours.
Sessions, trap codes, indicators and settings stay in Redis.

It is optional. Without it, summaries stay in the Redis stream as before, and
agent detection never needs ClickHouse.

### What changes

- The collector queues one row per summary and answers at once. It never waits
  on ClickHouse, so `/r` gets faster, not slower.
- No IP address is stored, and a decoy key or breadcrumb code is stored only as
  a yes or no flag, never its value.
- Proof (a decoy key on a real route, a breadcrumb brought back) is checked when
  the summary arrives, from Redis, so a ClickHouse outage never costs a proof.
- When ClickHouse is down, rows wait in the collector's spool directory and are
  sent when it is back (the same spool as Shield's other telemetry). A full
  queue drops rows and counts them.

### Before you turn it on

1. Apply the current `deploy/clickhouse/schema.sql` (it adds `agd_requests`;
   every statement is `IF NOT EXISTS`, so running it again is safe).
2. Shield's ClickHouse user already needs only INSERT and SELECT on `shield.*`.

Until the tagless scorer is released, nothing reads the rows yet, so there is
no reason to turn this on in production before then.

### Turn it on

Set the same values on both `agd-collector` and `agd-worker`:

| Variable | Value |
|---|---|
| `SHIELD_CLICKHOUSE_URL`, `SHIELD_CLICKHOUSE_USER`, `SHIELD_CLICKHOUSE_PASSWORD` | the same as the admin service |
| `SHIELD_AGD_SUMMARIES_STORE` | `clickhouse` |
| `SHIELD_CLICKHOUSE_SPOOL_DIR` | collector only, a path on a volume (optional) |

No copy is needed. Summaries already in the Redis stream are read once by the
worker and then age out within a day, because nothing new is added.

On **Railway**, set the variables as references to the admin service's values
(for example `${{llm-shield.SHIELD_CLICKHOUSE_URL}}`), then redeploy both
services, because Railway applies variable changes only on the next deploy.
Without a volume for the spool directory, the collector spools to its temp
directory, which a restart loses (it logs this).

On **OpenShift**, the collector and worker already reference these keys in
the `shield-clickhouse` secret, all optional. Add the switch to that secret and
restart them:

```bash
oc patch secret shield-clickhouse --type merge -p '{"stringData":{"SHIELD_AGD_SUMMARIES_STORE":"clickhouse"}}'
```

```bash
oc rollout restart deployment/shield-agd-collector deployment/shield-agd-worker
```

The collector spools to a 1 GiB `emptyDir`, which survives a container
restart but not the pod being deleted.

### Check it

`GET /v1/admin/storage/agd-redis` (super admin) now has a `summaries` block:

- `collector` and `worker`: the store each one reported in the last 30
  minutes (`redis`, `clickhouse`, or `null` if it has not reported);
- `mismatch`: `true` when they disagree. A collector on `clickhouse` with a
  worker on `redis` means rows are written but not read: set the variable on
  the worker too.

In ClickHouse, new rows appear within a few seconds:

```sql
SELECT count(), max(inserted) FROM shield.agd_requests WHERE tenant_id = '<tenant>'
```

If `SHIELD_AGD_SUMMARIES_STORE=clickhouse` is set without the ClickHouse
variables, the service logs one error and keeps using Redis.

### Keep summaries longer than a day

`SHIELD_AGD_SUMMARY_RETAIN_S` sets what the worker reads. The table drops rows
after 24 hours by itself; to keep them longer on disk too, run once:

```sql
ALTER TABLE shield.agd_requests MODIFY TTL toDateTime(inserted) + INTERVAL <seconds> SECOND
```

### Turn it off

Unset `SHIELD_AGD_SUMMARIES_STORE` (or set it to `redis`) on both services and
redeploy. The collector goes back to the Redis stream. Rows already in
ClickHouse expire by themselves; a worker on `redis` does not read them, so at
most a day of summaries goes unscored.

### Size (estimates)

These are estimates, not measurements: rows are assumed to take 20 to 80 bytes
each on disk. Measure your own with
`SELECT sum(bytes_on_disk) / sum(rows) FROM system.parts WHERE table = 'agd_requests' AND active`.

| Summaries per second, one tenant | Redis stream, 24 h, memory | ClickHouse, 24 h, disk |
|---|---|---|
| 10 | about 0.4 to 0.5 GB | about 17 to 70 MB |
| 100 | about 4 to 5 GB | about 0.17 to 0.7 GB |
| 500 | about 21 to 26 GB | about 0.9 to 3.5 GB |

The worker runs one indexed query per active tenant per cycle. Tenants with no
new summaries cost no query.

## Detection history in ClickHouse

Without it, the portal and exports cover the last 24 hours, because sessions
and raw clients expire from Redis after a day. With ClickHouse configured, the
worker also keeps each detection in the `agd_detections` table for 90 days, so
customers can look back and export a month of evidence for an investigation.

It is optional, and off by default. Nothing else in agent detection needs it.
Design: `docs/specs/agd-attribution-export.md`.

### What is kept

One row when a tag visit or raw client:

- changes verdict;
- is flagged and gains new evidence (a tool identified, a decoy hit, a link to
  another visit); or
- first names a declared AI agent.

A visitor that stays **Likely human** writes nothing, so the table grows with
detections, not with traffic. Each row has the evidence the exports carry:
times, the visit or client id, user agent and client hints, TLS fingerprints,
salted network hashes, device hash, pages, reasons, score, and the tool with
its confidence and evidence. **No IP address**: agent detection never stores
one.

The worker queues rows and never waits on ClickHouse. When ClickHouse is down,
rows wait in the spool directory and are sent when it is back; scoring and
enforcement carry on either way.

### Turn it on

1. Apply the current `deploy/clickhouse/schema.sql`. It adds `agd_detections`;
   every statement is `IF NOT EXISTS`, so running it again is safe. Shield does
   not create tables itself: rows written before the table exists wait in the
   spool and are sent once it does.
2. Set these on both `agd-worker` (writes) and the admin service (reads):

   | Variable | Value |
   |---|---|
   | `SHIELD_CLICKHOUSE_URL`, `SHIELD_CLICKHOUSE_USER`, `SHIELD_CLICKHOUSE_PASSWORD` | the same as the admin service already has |
   | `SHIELD_AGD_HISTORY` | `clickhouse` |

3. Redeploy both.

On **Railway**, set the worker's variables as references to the admin
service's values (for example `${{llm-shield.SHIELD_CLICKHOUSE_URL}}`), then
redeploy both, because Railway applies variable changes only on the next
deploy.

On **OpenShift**, the worker and the admin service (with the
`clickhouse-telemetry` component) already read these keys from the
`shield-clickhouse` secret, all optional. Add the switch and restart them:

```bash
oc patch secret shield-clickhouse --type merge -p '{"stringData":{"SHIELD_AGD_HISTORY":"clickhouse"}}'
```

```bash
oc rollout restart deployment/shield-agd-worker deployment/shield-admin
```

Without ClickHouse on-prem, leave it off: customers still get attribution and
24-hour exports.

### Check it

New rows appear within a cycle of a detection:

```sql
SELECT kind, band, count(), max(inserted) FROM shield.agd_detections WHERE tenant_id = '<tenant>' GROUP BY kind, band
```

In the portal, **Detections** with **Last 7 days** lists from the history. If
it says "History is off", the admin service does not have the variables. If
`SHIELD_AGD_HISTORY=clickhouse` is set without the ClickHouse variables, the
service logs one error and history stays off.

### Keep it longer or shorter

`SHIELD_AGD_HISTORY_DAYS` sets the longest range the portal and exports accept.
The table's TTL is written into `schema.sql` when it is generated (90 days by
default). To change it on an existing table, set the variable on both services
and run once:

```sql
ALTER TABLE shield.agd_detections MODIFY TTL toDateTime(inserted) + INTERVAL <days> DAY
```

### Turn it off

Unset `SHIELD_AGD_HISTORY` on both services and redeploy. The portal goes back
to 24 hours. Rows already in ClickHouse expire by themselves.

### Exports

`GET /v1/agent-detection/export?format=csv|json|pdf` reads the history when it
is on, and the 24-hour stores when it is off; the `X-Shield-Export-Source`
header says which (`clickhouse` or `recent`). When ClickHouse is down, it
answers 503 rather than a file that quietly covers only a day; `source=recent`
asks for the last 24 hours instead. Each export is audited as `agd_export`
(filters and row count, never rows), is capped at 50,000 rows, and a tenant
gets 6 a minute per admin worker.

## Rehearse it locally

The lab runs the whole product end to end (tag, collector, worker, feed and
an Nginx edge) against its own test shop:

```bash
cd lab/agent-traffic && AGENT_LLM_PROVIDER=scripted ./demo_product.sh <lab python>
```

See `lab/agent-traffic/DEMO.md`.
