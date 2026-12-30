---
title: "Spec: Admin server answers requests in parallel"
layout: default
nav_exclude: true
permalink: /specs/admin-event-loop/
description: "The admin plane runs one uvicorn process whose handlers make blocking Redis calls on the event loop, so portal requests are answered one at a time. Run several workers and move the blocking calls off the loop."
---

# Spec: Admin server answers requests in parallel

Status: **approved 2026-12-15** ("approved built task 1"). Task 1 built; the
per-process audit it required is in section 5 and changed task 1's design (a
cross-worker cache generation and a shared auth lockout, both in section 3). Companion to the portal-only fix in
`docs/specs/overview-load-order.md`, which reorders the Overview's reads but
cannot make the server answer them faster.

## 1. Problem & outcome

The tenant portal is slow whenever it sends several requests at once, which is
every sign-in and every page with more than one card.

Measured on shield.votal.ai (tenant bankco, Railway, 2026-12-15):

| Test | Time |
|---|---|
| `GET /v1/tenant/me` alone | 0.29 to 0.37 s |
| 14 × `GET /v1/tenant/me` at once | 4.0 to 4.5 s (14 × 0.3 s) |
| The Overview's sign-in burst (17 requests), quiet | 4 to 5 s |
| The same burst with other requests queued | 17 to 29 s, all answers arriving together |
| `devices?limit=1` / `exceptions/counts` / `api-keys` alone | 1.4 s / 1.1 s / 10 s |

Every request in a burst finishes at about the same moment, and the burst
costs the sum of its parts: requests are answered **one at a time**.

Why, in code:

- `admin_app.py` runs `uvicorn.run(app, ...)`: **one process**, no workers.
  `Dockerfile.admin` runs `python3 admin_app.py`.
- The Redis client on the hosted deployment is `upstash_redis.Redis`, the
  **synchronous** REST client: every `get` or `scan` is a blocking HTTPS call.
- Handlers are `async def` and call it directly (`api/routes_tenant_self.py`
  has 34 async handlers and none uses `asyncio.to_thread`; the same holds in
  `routes_devices.py` and `routes_exception_review.py`). `AuthMiddleware`
  (`core/auth.py`, a `BaseHTTPMiddleware`) calls `resolve_tenant_by_api_key`
  synchronously on a cache miss (the cache is 60 s per process).
- A blocking call inside `async def` stops the event loop, so no other request
  makes progress until it returns.

The worst single offender is `GET /v1/tenant/me/api-keys`. It SCANs every
`apikey:*` key of **every tenant** and GETs each to compare its owner: about
10 s of blocking HTTPS calls during which the whole portal stops for every
user. Only self-serve trials call it at sign-in, but any tenant opening the API
Keys page triggers it.

**Outcome** (measured the same way, after deploy):

- 14 concurrent `GET /v1/tenant/me` finish in under 1.2 s.
- The Overview's sign-in burst finishes in under 2 s on a quiet server.
- Opening the API Keys page no longer stalls other users' requests.

**Non-goals:** making a single Redis read faster (Upstash region placement is a
deploy question, noted in section 6); an async Redis client rewrite; anything
on the data plane (`core/app.py`).

## 2. Plane & latency contract

**Admin plane only** (`admin_app.py`, the CPU portal). Off hot path, no
guarded-traffic impact: `/guardrails/*`, `cap/mint` and `tools/call` are served
by the data plane, which this spec does not change.

`core/auth.py`'s `AuthMiddleware` is shared with the data plane (`core/app.py`
adds it too). Task 2 changes it only through an option the admin app passes,
so the data plane keeps its current code path (pinned by a test).

## 3. Data model

Task 1 adds two keys, used only when the admin runs more than one worker:

| Key | Type | Content | Written by |
|---|---|---|---|
| `shield:process_cache_gen` | string counter | bumped on every portal write | `storage/process_cache.py` middleware, before the write's response |
| `auth_fail:{sha256(ip)[:24]}:{window}` | string counter, expires after 2 windows | failed authentications from one IP in one lockout window | `core/auth.py` on a failure; deleted on a success that follows local failures |

No new keys for tasks 2 and 3. Task 4 adds one per-tenant index:

| Key | Type | Content | Written by |
|---|---|---|---|
| `tenant_apikeys:{tenant_id}` | set | key hashes owned by the tenant | key mint (add) and a daily rebuild (add, and remove what is gone) |
| `tenant_apikeys_backfilled:{tenant_id}` | string, expires after 24 h | the set is complete | the rebuild |

The backfill runs on a tenant's first list after deploy and once a day after
that (one SCAN, then `SADD`), guarded by `tenant_apikeys_backfilled:{tenant_id}`. This is
the per-tenant-index pattern of `docs/specs/redis-scale.md` (draft); if that
spec is approved first, task 4 folds into it.

## 4. API / interface

No endpoint changes. Same responses, sooner.

New or newly used environment variables (admin image only):

| Variable | Default | Meaning |
|---|---|---|
| `WEB_CONCURRENCY` | `1` | uvicorn worker processes for the admin app. Already read by `verify_storage_is_multiworker_safe` |
| `SHIELD_ADMIN_MULTIWORKER` | unset | Set by `admin_app.__main__` when it starts more than one worker; turns on cache sync and the shared lockout. Set it by hand only on an admin scaled to more than one replica, where the same staleness applies across pods |
| `SHIELD_ADMIN_OFFLOOP` | `on` | Run blocking Redis work in `AuthMiddleware` and the listed handlers on a thread; `off` restores today's code path |

## 5. Security & backward compatibility

- **Workers are opt-in** (`WEB_CONCURRENCY` defaults to 1); hosted sets 4.
  More than one worker without Redis already refuses to start
  (`verify_storage_is_multiworker_safe`: nonces, rate limits and revocation
  lists must be shared).
- **Per-process state with more than one worker: audit (task 1).** The admin
  has only ever run as one process (no replicas on Railway or in the OpenShift
  bundle), so the portal relies on read-after-write: a save invalidates the
  in-process cache and the reload reads the new value. With 4 real workers and
  nothing else changed, **60 of 120** reads right after a save showed the old
  value (`PUT` then `GET /v1/tenant/me/policy-mode`). A TTL bound is not
  enough for the portal, so every cache below is cleared across workers:

  | Cache | TTL | Holds |
  |---|---|---|
  | `storage.tenant_store._cache` | 60 s | tenant config, API key to tenant, key scope, bound agent |
  | `core.middleware._tenant_cache`, `_registry_cache` | 60 s | tenant config by key, agent registry |
  | `core.mcp.principal` | 15 s | MCP principals and policies |
  | `core.mcp.policy_runtime` | 60 s | policy snapshots |
  | `storage.tool_catalog` | 10 s | tool catalog |
  | `storage.role_binding_config` | 30 s | role bindings |
  | `core.llm_gateway.config` | 10 s | model routes |
  | `core.prompt_exception_rules` | 15 s | standing exceptions, settings |
  | `core.runtime_policy.check`, `core.xflow.runtime`, `core.embodied.cache` | 5 s | runtime profiles, flow rules, embodied policy |
  | `core.dlp.agent_hooks`, `core.dlp.agent_os_events` | 30 s | agent hook and OS event policy |
  | `core.cert_identity` | 300 s | agent certificates |
  | `core.dlp.devices._caller_cache` | 30 s | device by key |
  | `core.directory.store` graph and presence | per sync | directory |

  Mechanism (`storage/process_cache.py`): a portal write (a mutating request
  outside the machine-traffic prefixes, not failed with a 4xx) increments
  `shield:process_cache_gen` before its response is sent; every request first
  reads it, and a worker that sees a new value clears the caches above. A
  read that follows a write sees it, whichever worker serves it (measured:
  **0 of 120** stale). Cost: one Redis read per request (32 ms of 138 ms at a
  30 ms Redis). Machine traffic (device heartbeats, the MCP proxy, inbound
  webhooks, sign-in, SIEM and AIBOM ingest) does not bump, so caches still
  work under agent load. If the counter cannot be read the worker clears
  (correct, slower); if it cannot be bumped, other workers fall back to the
  TTLs above.

  Not cleared, because a write cannot make an entry wrong: signer and key
  caches keyed by key id, the regex cache keyed by pattern, remote JWKS and
  OIDC metadata, SSL contexts. `tests/test_admin_workers.py` scans `core/`
  and `storage/` and fails on a new module-level cache that is in neither list.

  Other per-process state: the **per-IP auth lockout** (`core/auth.py`) would
  allow the full count in each worker. With several workers each failure is
  also counted in `auth_fail:*`; when that reaches the limit the worker locks
  the IP, so at most one more failure per other worker gets through. Only
  failures pay a Redis call; Redis down means the local count still applies.
  Per-process rate windows in `api/routes_runtime.py` and the discovery ingest
  are not mounted on the admin app. Buffers (telemetry, policy learning) flush
  per process, as they do across data-plane replicas.
- **Background loops** started at boot (`device_watch`, `directory_sync`,
  `idp_poller`) already coordinate "across replicas" / "one replica per tenant"
  through Redis locks, so N workers behave like N replicas. Task 1 adds a test
  that two workers run one sweep per interval.
- **Off-loop is behaviour-neutral:** the same function, run with
  `asyncio.to_thread`. The Upstash and redis-py clients are safe for
  independent calls from several threads. Escape hatch:
  `SHIELD_ADMIN_OFFLOOP=off`.
- **No auth change:** the same resolve, cache and fail-closed rules; only where
  the call runs changes.

## 6. Packaging & deploy

- `admin_app.py` `__main__`: `uvicorn.run("admin_app:app", workers=N, ...)`
  (workers need an import string). No new module, so no `Dockerfile.admin`
  COPY change; no new dependency.
- Railway: set `WEB_CONCURRENCY=4` on the admin service after measuring one
  worker's memory; the plan's memory limit bounds N.
- OpenShift bundle: `WEB_CONCURRENCY` in the admin Deployment env, default 2
  (`openshift/base/admin.yaml`). Measured about 90 MiB per worker plus about
  85 MiB for the supervisor, against the pod's 1 GiB limit. Migration note: set
  `WEB_CONCURRENCY=1` to keep the single process of earlier releases.
- Measure the Upstash round trip from Railway's region (`lax1`) and record the
  Upstash database region. A cross-region database adds its round trip to every
  read, workers or not.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| `WEB_CONCURRENCY>1`, Redis unreachable at boot | Refuses to start (existing check) |
| A worker crashes | uvicorn's supervisor restarts it; the other workers keep serving |
| Thread pool busy (default 40 threads per worker) | Calls wait for a thread, as requests wait for the loop today; no failure |
| Upstash slow or down | Same errors as today; they no longer freeze unrelated requests |
| A cache invalidated in one worker only | Bounded by its TTL (from the audit), or moved to Redis |
| Index missing for a tenant (task 4) | Backfill once with the existing SCAN, then serve from the set |
| Key minted by an older admin image during rollout (task 4) | Missing from the list until the next daily rebuild; it works meanwhile |

## 8. Tasks (one PR each, in order)

1. **Workers.** `__main__` honours `WEB_CONCURRENCY`; the per-process cache
   audit written into section 5, with the cache generation and shared lockout
   it called for; a test that background loops run once across two workers;
   deploy note. Measure 14 concurrent `/v1/tenant/me`. **Built.** Measured
   locally (real app, Redis with 30 ms per command): one request 106 ms on 1
   worker, 138 ms on 4; 14 concurrent 1.42 s on 1 worker, 0.58 s on 4.
2. **Off-loop auth.** `AuthMiddleware` gains an option, passed only by the admin
   app, to resolve the key with `await asyncio.to_thread(...)` on a cache miss.
   A test pins that `core/app.py` does not pass it.
   `SHIELD_ADMIN_OFFLOOP=off` restores today's path.
3. **Off-loop handlers on the sign-in path.** The handlers the portal calls at
   sign-in and on the Overview run their Redis work with `asyncio.to_thread`:
   `/me`, `/me/session`, `/me/key-scope`, `/me/usage`, `/me/policies`,
   `/me/posture`, `/me/telemetry/capabilities`, `/me/devices`,
   `/me/exceptions/counts`, `/me/discovery/inventory`, `/governance/agents`,
   `/governance/agents/unowned`, `/me/aibom/drift`. A test lists them and fails
   if one goes back to a direct call.
4. **API-keys list without a global SCAN:** the `tenant_apikeys:{tenant_id}`
   set, maintained on mint, with the backfill above. **Built 2026-12-30**, ahead
   of tasks 2 and 3. Railway's request log showed why: `GET /v1/tenant/me/api-keys`
   took 16 to 34 s, and every request over 6 s on the portal in that hour ran
   while one was in progress, on the worker it had blocked. As built:
   - The set only says where to look. Each listing checks `apikey:{hash}` itself,
     so a revoked, expired or moved key is never shown because the set names it.
   - The rebuild (one SCAN, reads in batches of 200) repeats once a day
     (`tenant_apikeys_backfilled:{tenant_id}` expires after 24 h), because a
     server from before the index mints keys without adding them.
   - `list_working_api_keys` and `list_tenant_api_keys` run on a thread in their
     routes, so the daily rebuild holds up nobody else.
   - A key store that cannot be read answers 503, not an empty list.

## 9. Test plan (Definition of Done)

- Unit: workers read from `WEB_CONCURRENCY`; refusal without Redis; the
  off-loop option is off for `core/app.py`; each listed handler awaits
  `to_thread`; the API-keys index add, remove and backfill, and a revoked key is
  not listed.
- Concurrency test (local, redis-py against a Redis with an injected 300 ms
  delay per call): 14 concurrent `/v1/tenant/me` finish in under twice one
  request with 4 workers or off-loop on, and take about 14 times one request
  with both off (proves the test can fail).
- Full suite green in a clean venv; CI `pytest` gate.
- After deploy, re-run the section 1 measurements on shield.votal.ai and record
  them here.
