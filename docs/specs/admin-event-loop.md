---
title: "Spec: Admin server answers requests in parallel"
layout: default
nav_exclude: true
permalink: /specs/admin-event-loop/
description: "The admin plane runs one uvicorn process whose handlers make blocking Redis calls on the event loop, so portal requests are answered one at a time. Run several workers and move the blocking calls off the loop."
---

# Spec: Admin server answers requests in parallel

Status: **DRAFT, awaiting approval.** Companion to the portal-only fix in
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

No new keys for tasks 1 to 3. Task 4 adds one per-tenant index:

| Key | Type | Content | Written by |
|---|---|---|---|
| `tenant_apikeys:{tenant_id}` | set | key hashes owned by the tenant | key mint (add), revoke (remove), and a one-time backfill |

The backfill runs once per tenant on the first list after deploy (the existing
SCAN, then `SADD`), guarded by `tenant_apikeys_backfilled:{tenant_id}`. This is
the per-tenant-index pattern of `docs/specs/redis-scale.md` (draft); if that
spec is approved first, task 4 folds into it.

## 4. API / interface

No endpoint changes. Same responses, sooner.

New or newly used environment variables (admin image only):

| Variable | Default | Meaning |
|---|---|---|
| `WEB_CONCURRENCY` | `1` | uvicorn worker processes for the admin app. Already read by `verify_storage_is_multiworker_safe` |
| `SHIELD_ADMIN_OFFLOOP` | `on` | Run blocking Redis work in `AuthMiddleware` and the listed handlers on a thread; `off` restores today's code path |

## 5. Security & backward compatibility

- **Workers are opt-in** (`WEB_CONCURRENCY` defaults to 1); hosted sets 4.
  More than one worker without Redis already refuses to start
  (`verify_storage_is_multiworker_safe`: nonces, rate limits and revocation
  lists must be shared).
- **Per-process state with more than one worker.** Before task 1 merges, audit
  every module-level cache the admin app fills on a request and clears on a
  config change (for example the 60 s API-key cache in `tenant_store`, policy
  and scope caches). A cache invalidated in-process on write is stale in the
  other workers until its TTL. Each one found is either TTL-bounded (the bound
  is documented here) or moved to Redis. The audit list is added to this
  section before task 1 merges.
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
- OpenShift bundle: `WEB_CONCURRENCY` in the admin Deployment env, default 2.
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
| Key minted by an older admin image during rollout (task 4) | The backfill flag is cleared on deploy, so the first list after rollout rescans |

## 8. Tasks (one PR each, in order)

1. **Workers.** `__main__` honours `WEB_CONCURRENCY`; the per-process cache
   audit written into section 5; a test that background loops run once across
   two workers; deploy note. Measure 14 concurrent `/v1/tenant/me`.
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
   set, maintained on mint and revoke, with the one-time backfill above.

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
