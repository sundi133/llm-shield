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

## Rehearse it locally

The lab runs the whole product end to end (tag, collector, worker, feed and
an Nginx edge) against its own test shop:

```bash
cd lab/agent-traffic && AGENT_LLM_PROVIDER=scripted ./demo_product.sh <lab python>
```

See `lab/agent-traffic/DEMO.md`.
