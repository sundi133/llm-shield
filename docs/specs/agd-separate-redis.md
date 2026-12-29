# Spec: Agent detection on its own Redis (opt-in AGD hot store)

Status: **DRAFT 2026-12-29, awaiting approval** (decisions D1 to D5 in section 10).
Branch `claude/spec-agd-redis-0ad35b`. Spec only: no feature code in this branch.
Builds on: `docs/specs/agent-impersonation-defense.md` (section 8 keys),
`docs/specs/agent-detection-proof-enforcement.md` (proof ips, feed),
`docs/specs/agent-detection-notifications.md`, `docs/specs/tagless-agent-detection.md`
(request summaries, retention at intake), `docs/specs/clickhouse-telemetry.md`, and the
unmerged draft `docs/specs/redis-scale.md` on `spec/redis-scale` ("Redis for small,
hot, keyed state only"; no keyspace-wide SCAN; memory alert).

## 0. In plain words

Agent detection (AGD) writes a lot to the same Redis that holds tenant config,
API keys and guardrail policy: a beacon stream, a request-summary stream, a
session per visitor, trap codes, indicators. A busy customer site can make AGD the
biggest user of that Redis. This spec lets an operator point AGD's **high-volume,
rebuildable** keys at a second Redis with one env var. AGD **configuration** (site
keys, settings, feed tokens) stays where it is. With the var unset nothing changes.

It isolates AGD's memory and ops from the guard path's Redis. It does **not** make
AGD scale without limit: one Redis still has a ceiling, and section 9 says where it
is and what comes after.

## 1. Problem & outcome

### What we found in the code (2026-12-29, main at 3e905a9d)

- Every AGD module reaches Redis through `storage.tenant_store._get_redis()`, via a
  local `_r()`: `decoys.py:65`, `indicators.py:83` (also used by `notify.py`),
  `sitekeys.py:52`, `stream.py:28`, `summaries.py:215`, `tagless.py:35`, `traps.py:174`
  (also used by `tagless_proof.py`), `worker.py:545` (`store_for_env()`, used by the
  portal routes and `api/routes_kya.py`).
- No `agd:` key is read or written outside `core/agent_detection/` (grep of `*.py`
  outside `tests/`). KYA keys (`kya:*`, `core/kya/`) are configuration on the main
  Redis and are out of scope.
- No AGD pipeline, transaction or Lua script mixes `agd:` keys with any other key.
  There is no `EVAL` in AGD at all.
- `agd:{t}:requests` (tagless summaries) is **written and never read** today: the
  tagless task 3 scorer that reads it is not built. Its memory buys nothing yet.
- `MAXLEN ~ 500000` on `agd:{t}:requests` counts **batches**, not records. A batch is
  up to 500 records; a 500-record batch of browser records serializes to about
  270 KB (computed from a sample record, see 9.1). MAXLEN alone would allow about
  135 GB per tenant. The real bound is the 24 h `XTRIM MINID` times the admitted
  rate.
- The shared redis-py client has no socket timeouts (`tenant_store.py:79`, noted in
  its readiness comment). The installed `upstash_redis.Redis` takes no timeout and
  defaults to `rest_retries=1, rest_retry_interval=3`: a failing call sleeps 3 s and
  tries again. The collector calls Redis synchronously inside `async def` handlers,
  so a slow or unreachable Redis blocks its event loop. Most handlers catch the
  exception and still answer 204, but only after the call returns.
- **Pre-existing bug, fixed in task 1:** the collector's `/decoy/{path}` handler
  calls `traps.owner_of` (twice: a presented code, a presented key) and
  `tagless_proof.breadcrumb_hit` (which calls `traps.owner_of_key`) outside any
  `try`. A Redis error there is an unhandled exception: the customer's edge gets a
  500 instead of the decoy body. True today on the shared Redis; it matters more
  once the store these lookups use can fail on its own.

### Outcome

- New opt-in env: when `SHIELD_AGD_REDIS_URL` (TCP) or the pair
  `SHIELD_AGD_UPSTASH_REDIS_REST_URL` + `SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN` is set,
  every **hot** AGD key family (section 3) is read and written on that Redis; every
  **config** family stays on the main Redis. Unset: byte-for-byte today's behavior.
- The AGD client has hard timeouts and a short circuit breaker, so AGD Redis down
  means the collector still answers 204 at once, the guard path is unaffected, and
  the portal shows "Agent detection data is temporarily unavailable" (503), not a
  500.
- An operator tool copies the small, long-lived hot state (stats, sessions,
  indicators) at cutover, and later deletes the shared copies so the main Redis
  actually gets the memory back.
- An honest sizing section: what one AGD Redis holds per tenant, and the next step.

Observable success: with the var set on `agd-collector`, `agd-worker` and
`llm-shield`, a recording test fake on the main Redis sees only config-family keys
during a full collector + worker + portal run; the AGD fake sees only hot-family
keys; killing the AGD fake leaves `/b`, `/r`, `/t`, `/v`, `/decoy` answering their
usual status codes within the breaker budget, and `/guardrails/*` untouched.

### Non-goals

- Moving request summaries to ClickHouse, or folding them at intake (section 9.3
  recommends this as the next step; separate spec).
- Redis Cluster support (section 9.3).
- Deploying a Redis for on-prem customers. The OpenShift bundle only gains an
  optional secret key; the operator brings the Redis.
- Changing the shared client (`tenant_store._get_redis()`): no timeouts or breaker
  added there; that is a separate, behavior-changing fix.
- Moving KYA (`kya:*`) or any non-AGD key.
- Changing caps, TTLs or retention (except D4, a new env knob whose default keeps
  today's value).

## 2. Plane & latency contract

- **Planes.** Admin plane only: the portal and feed (`admin_app.py`, routes in
  `api/routes_agent_detection.py` and `api/routes_kya.py`), and the two AGD services
  that run from the admin image (`python -m core.agent_detection.collector`,
  `python -m core.agent_detection.worker`). The data plane (`core/app.py`, started by
  `scripts/start_vllm.sh`) imports nothing from `core.agent_detection` or
  `routes_kya` and reads no `agd:` key; it is not touched.
- **Guard path.** `/guardrails/*`, `cap/mint`, `tools/call` read no AGD key today and
  will read none after. **Off hot path, no guarded-traffic impact.** The only effect
  on the guard path is positive: AGD's streams, sessions and trap codes leave the
  Redis the guard path reads.
- **AGD's own request paths.** The collector answers browsers and customer edges; its
  latency is not the guard path's, but it must stay fail-fast. Breaker budget: with
  the AGD store down, one request waits at most one connect timeout (default 1 s)
  before the breaker opens; while open (default 5 s), store calls fail immediately
  with no network wait.
- **What still hits the main Redis from AGD after the split** (config, all cached
  or rare): collector site-key lookups (cached 30 s per replica; unknown keys capped
  at 600 lookups/min/replica, `collector.py` `MISS_TOTAL_MIN`), tagless and decoy
  settings (cached 30 s), the worker's per-cycle reads of `agd:tag_tenants`,
  enforcement and notify settings, KYA and webhook config, and portal config routes.

## 3. Data model

No key is renamed; no value shape changes. The tenant comes from the site key
record or the portal session exactly as today. Each family lives on exactly one
store; the table is the routing table the code will enforce (task 1) and the drift
test will check (task 2).

### 3.1 Hot families: move to the AGD store when configured

| Key | Writer / reader | Shape, bound | Volume |
|---|---|---|---|
| `agd:{t}:requests` | collector `/r` / (future) tagless scorer | stream, `b` = batch JSON; `MAXLEN ~ 500000` batches; `XTRIM MINID ~` 24 h at intake | **highest** |
| `agd:{t}:beacons` | collector `/b`, `/v`, decoys, tagless proof / worker, portal tag check | stream; `MAXLEN ~ 200000`; no time trim | high |
| `agd:{t}:cursor:beacons` | worker | last stream id | tiny (must sit with the stream) |
| `agd:{t}:worker_lock` | worker | SET NX, 120 s | tiny |
| `agd:{t}:sess:{shs}` | worker / portal, KYA tab | JSON, 24 h | grows with visitors |
| `agd:{t}:sessions` | worker / portal, KYA tab | zset shs -> last seen, trimmed 24 h | grows with visitors |
| `agd:{t}:stats:{yyyymmdd}` | worker / portal | hash of counters, 35 days | small |
| `agd:{t}:fleet:{id}`, `agd:{t}:fleets` | worker / portal | JSON + zset, 24 h | small |
| `agd:{t}:trapcode:{code}` (incl. `bc` breadcrumb codes) | collector / collector | SET NX, 24 h | grows with sessions (capped by `RECORD_PER_KEY_MIN` 1200/min/key/replica) |
| `agd:{t}:ind`, `agd:{t}:indicators`, `agd:{t}:revoked` | worker, portal revoke / feed, portal | hash + zsets, indicator lifetime; revoked 24 h | small |
| `agd:{t}:proofip:{shs}`, `agd:{t}:proofips` | collector / worker | JSON EX `ip_lifetime_s` (15 min) + index zset | small |
| `agd:{t}:humannets` | worker / worker | zset with EXPIRE | small |
| `agd:{t}:fleet_sigs`, `agd:{t}:fleets_published` | worker (via `ind.get_json/set_json`) | JSON, no TTL, overwritten each fleet pass | small |
| `agd:{t}:notify_state`, `agd:{t}:notify_queue`, `agd:{t}:notify_count`, `agd:{t}:ntf:{shs}`, `agd:{t}:ntf:fleet:{id}`, `agd:{t}:notify_tests:{m}` | worker, portal test / worker | as `notify.py` header: 1 day / 24 h / 120 s | small |
| Planned by tagless task 3: `agd:{t}:cursor:requests`, `agd:{t}:cli:{cid}`, `agd:{t}:clients`, `agd:{t}:proofip:c:{cid}` | worker | as tagless spec section 3 | grows with clients |

Why these move: each is derived from traffic, rebuilds from new traffic within its
TTL (24 h for almost all of them), and is written on AGD's own request or cycle
path. Losing them loses at most a day of detections (35 days of daily counters),
never configuration.

### 3.2 Config families: stay on the main Redis

| Key | Why it stays |
|---|---|
| `agd:sitekey:{key}`, `agd:{t}:sitekeys`, `agd:tag_tenants` | Configuration the customer created (origins, forward secret, summaries on/off). Needs the main Redis's durability and backups. Global keys, not per tenant. Read by the collector through its 30 s cache. |
| `agd:{t}:tagless`, `agd:{t}:decoys` | Settings; the decoy seed must survive (changing it changes every decoy path). |
| `agd:{t}:enforcement` | Settings, including the kill-switch `paused` flag. |
| `agd:{t}:notify` | Settings (Slack URL). |
| `agd:feedtoken:{sha256}`, `agd:{t}:feedtokens` | Credentials the customer's edge holds. Losing them breaks every edge. |
| `agd:{t}:enforcement_log` | Capped list (10,000) of publish, revoke and clear events: an audit trail, low volume. (Belongs in ClickHouse under `redis-scale`; not moved here.) |

Why config stays: it is small (KB per tenant), rarely written, and must not be
lost. Keeping it on the main Redis lets the AGD store be a **rebuildable** store:
no backup needed, migration is optional, and an AGD Redis outage never takes down
site-key creation, settings or feed-token checks.

### 3.3 No cross-store atomicity

Checked against main: every pipeline in AGD groups keys of one class only.

| Pipeline | Keys | Class |
|---|---|---|
| `indicators.record_proof_ip` | `proofip:{shs}`, `proofips` | hot |
| `indicators` humannets update | `humannets` | hot |
| `indicators.publish` (read + write) | `revoked`, `ind`, `indicators` | hot |
| `indicators.active` | `ind` | hot |
| `worker.RedisStore` sessions / fleets / stats | `sess:*`, `sessions`, `stats:*`, `fleet:*`, `fleets` | hot |
| `notify` queue | `notify_queue`, `notify_count` | hot |

`ind.get_json/set_json(tenant, name)` is the one helper that serves both classes
(`enforcement`, `notify` are config; `notify_state`, `fleet_sigs`,
`fleets_published` are hot). It routes by `name` through the table in task 1; an
unlisted name raises in tests (task 2) so a new key must be classified. Sequences
that read config then write hot (for example `ind.feed`: `settings()` then
`active()`) never needed atomicity across the two and do not get it now.

## 4. API / interface

### 4.1 Environment (all optional)

| Variable | Meaning | Default |
|---|---|---|
| `SHIELD_AGD_REDIS_URL` | redis-py URL for the AGD hot store (`redis://` or `rediss://`) | unset: shared Redis |
| `SHIELD_AGD_UPSTASH_REDIS_REST_URL`, `SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN` | Upstash REST endpoint for the AGD hot store. Both set wins over the URL, the same precedence as `_get_redis()`. | unset |
| `SHIELD_AGD_REDIS` | `shared` forces the main Redis even when the vars above are set (rollback without deleting secrets). Any other value or unset: split when a store var is set. | unset |
| `SHIELD_AGD_REDIS_TIMEOUT_S` | redis-py `socket_timeout` (connect timeout is `min(1, this)`) | `2` |
| `SHIELD_AGD_REDIS_BREAKER_S` | how long the breaker stays open after a connection or timeout error | `5` |

Invalid configuration (Upstash URL not `http(s)://`, only one of the Upstash pair
set, an unparseable URL) is **not** silently ignored: the process logs one error at
startup and AGD store calls raise `AgdStoreUnavailable`. It never falls back to the
shared Redis or to memory, because a process writing hot keys somewhere the others
don't read is a silent split brain (section 7).

### 4.2 Python interface (new module `core/agent_detection/hot_store.py`)

```python
class AgdStoreUnavailable(ConnectionError): ...   # existing `except Exception` sites catch it

def split() -> bool          # True when an AGD store var is set and SHIELD_AGD_REDIS != shared
def hot()                    # client for hot families: tenant_store._get_redis() when not split
                             # (None in memory mode, as today); else the guarded AGD client
def config()                 # always tenant_store._get_redis()
def mode() -> dict           # {"mode": "shared"|"split", "backend": "redis"|"upstash"|"memory",
                             #  "breaker_open": bool}  (names no host, no token)
```

- The AGD client is built once per process: redis-py
  `Redis.from_url(url, decode_responses=True, socket_connect_timeout, socket_timeout,
  health_check_interval=30)`; Upstash `Redis(url, token, rest_retries=0)` (no 3 s
  retry sleep). Whether the Upstash client's internal httpx timeout can be set is
  checked in task 1; if not, the breaker bounds the damage after the first failure.
- The guarded client is a thin proxy that forwards every command; a
  `redis.exceptions.ConnectionError`, `redis.exceptions.TimeoutError` or
  `httpx.TransportError` opens the breaker and re-raises as `AgdStoreUnavailable`;
  while open, every call raises at once. Application errors (`WRONGTYPE`, bad args)
  pass through unchanged and do not open the breaker.
- The proxy exposes the real client as `__wrapped__`. `stream._is_upstash()` and
  `tenant_store.run_pipeline()` must see through it (they inspect the client's
  **type**: a proxy would make an Upstash client look like redis-py and break
  `XADD` and `exec()`). Task 1 updates `_is_upstash` to unwrap and returns the real
  pipeline object from `proxy.pipeline()`; `run_pipeline` then needs no change. A
  pipeline's `exec()/execute()` failure is caught by a small wrapper so it also
  opens the breaker.

Call-site changes (task 1): `stream._r`, `summaries._r`, `traps._r`,
`worker.store_for_env` use `hot()`; `sitekeys._r`, `decoys._r`, `tagless._r` use
`config()`; `indicators` gets `_rh()` / `_rc()` per function per 3.1 / 3.2, and
`get_json/set_json` route by name; `notify._key` users call `ind._rh()` for hot
names. In shared mode `hot()` and `config()` return the same object as today's
`_get_redis()`, so behavior is identical.

### 4.3 HTTP

No new tenant endpoint. Changes to existing admin-plane routes (`admin_app.py`,
`/v1/agent-detection/*`, `/v1/kya/agents`):

- An `AgdStoreUnavailable` raised in a route answers **503**
  `{"detail": "agent_detection_store_unavailable"}` (router-level handler, same
  auth as today). Before this spec such errors were an unhandled 500.
- `GET /v1/agent-detection/indicators` (the edge feed) answers **503**, never a 200
  with an empty list. The lab poller (`lab/agent-traffic/product/feed_poll.sh`) and
  `examples/kya-edge/kya_edge.py` keep their last good copy on any non-200; an empty
  200 would wipe the edge's block list. Test-guarded.
- Config routes (site keys, tagless, decoys, enforcement settings, notifications
  settings, feed tokens) keep working with the AGD store down.
- Optional (D5): `GET /v1/admin/storage/agd-redis`, `X-Admin-Key` (super admin, like
  `/v1/admin/telemetry/clickhouse`): `{"mode", "backend", "breaker_open",
  "used_memory", "maxmemory", "maxmemory_policy", "used_ratio", "status"}`; Upstash
  and unknown fields `null`. If `redis-scale` lands first, this becomes an `agd`
  block in its `GET /v1/admin/storage/redis` instead.

Portal (`static/agent-detection-ui.js`): on 503 with that detail, the AGD panes show
"Agent detection data is temporarily unavailable. Configuration is unaffected." in
place of the table, as other panes do on errors; no thrown exception, no blank page.

### 4.4 Operator tool (task 4)

`python -m core.agent_detection.hot_store_migrate {plan|copy|purge-shared} [--tenant T] [--apply]`

- Runs from the admin image with both stores configured. `plan` is the default and
  only reads. Nothing writes without `--apply`.
- Tenants come from `agd:tag_tenants` (main Redis). Keys are enumerated from indexes,
  never a keyspace `SCAN` (consistent with `redis-scale`): `sessions` -> `sess:{shs}`
  and `ntf:{shs}`; `fleets` -> `fleet:{id}` and `ntf:fleet:{id}`; `indicators` -> `ind`;
  `proofips` -> `proofip:{shs}`; `stats:{yyyymmdd}` for the last 35 dates; plus the
  fixed names (`revoked`, `humannets`, `fleet_sigs`, `fleets_published`,
  `notify_state`, `notify_queue`, `notify_count`).
- `copy`: per key `DUMP`/`PTTL` on the main Redis, `RESTORE ... REPLACE` with the same
  TTL on the AGD store (both clients support `DUMP`/`RESTORE`; if Upstash REST
  rejects `RESTORE` the tool falls back to type-aware read and write with `PEXPIRE`,
  chosen in task 4 by test). Not copied: the two streams, `trapcode:*` (no index),
  `cursor:beacons`, `worker_lock` (section 5.3 says what that costs).
- `purge-shared`: deletes the **hot** families from the main Redis, per tenant, from
  the same indexes plus `beacons` and `requests` streams (`DEL`; `UNLINK` on
  redis-py). Refuses unless `split()` is true in this process and the AGD store
  answers `PING`, so it cannot delete the only copy. Prints what it removed.
  Leftover `trapcode:*` on the main Redis expire on their own within 24 h.

## 5. Security & backward compatibility

### 5.1 Default

Opt-in. With no `SHIELD_AGD_*REDIS*` var set, `hot()` and `config()` both return
`tenant_store._get_redis()`; every key, client, timeout and fallback is as today,
including the in-memory fallback when no Redis is configured. No migration is
needed for anyone who does nothing. Escape hatch for anyone who opts in:
`SHIELD_AGD_REDIS=shared`.

### 5.2 Cutover (operator runbook, in `docs/agent-detection-deploy.md`, task 5)

1. Create the AGD Redis. Cloud recommendation: a Railway Redis in the
   `llm-shield-admin` project, TCP over the private network, `SHIELD_AGD_REDIS_URL`
   (no per-request billing for large `XADD`s; see 9.2). Set `maxmemory` and
   `maxmemory-policy noeviction` (D3).
2. Scale `agd-worker` to 0.
3. Set the var on `agd-collector`, redeploy. New beacons and summaries now land on
   the AGD store. The portal still reads the shared copy.
4. Run `hot_store_migrate copy --apply` (from a one-off run of the admin image with
   the var set).
5. Set the var on `llm-shield` (portal) and `agd-worker`, redeploy both, scale the
   worker back to 1. The worker finds no cursor on the AGD store and reads the new
   beacon stream from the start, so nothing written since step 3 is missed.
6. After a day, `hot_store_migrate purge-shared --apply` to free the main Redis.

Railway variable changes need a redeploy to take effect (known behavior on this
project). Shared variables can be referenced from all three services so they
cannot drift.

### 5.3 What the cutover costs (and why copy, not dual-read)

- Copied: everything a user sees for the last day and 35 days of counters, active
  indicators (so enforcement does not lapse), notification dedupe (so nobody is
  notified twice).
- Not copied, accepted: the raw beacon stream (already folded into sessions by the
  worker before step 2), the summary stream (no reader exists yet), and trap codes
  issued in the 24 h before cutover. Effect of the last: for up to 24 h, a code
  shown to session A and typed by session B is not linked (`code_from`); A's own
  code still matches because it is recomputed by HMAC, not looked up.
- Dual-read was rejected: every hot read site (stream cursor, sessions, trap codes,
  indicators) would need a fallback path for a one-day window, and the stream
  cursor cannot be split across two streams cleanly. The copy is one tool, run once.
- Accept-loss (skip step 4) is allowed and documented: the portal starts empty,
  counters reset, enforcement lapses until the worker republishes.

### 5.4 Rollback

`SHIELD_AGD_REDIS=shared` (or unset the vars) on all three services and redeploy.
AGD reads the shared copies again, which are stale from step 3 (or gone after
`purge-shared`). Rolling back loses what was written on the AGD store since cutover;
the tool can copy back (`copy --reverse`, task 4) if needed.

### 5.5 Authz and secrets

- No new caller-facing surface. The feed still takes only a feed token; portal
  reads and writes keep their gates. The optional storage route is super admin only
  and names no host or token.
- `SHIELD_AGD_REDIS_URL` and the Upstash token are secrets: Railway variables and,
  on OpenShift, a key in `shield-admin-secrets` referenced with `optional: true`.
  Never logged (log the host only, as `_get_redis()` does, without credentials).
- A compromise of the AGD Redis exposes salted network hashes, user agents, paths,
  session verdicts and short-lived proof addresses for a day; it exposes no site-key
  secret, feed token or tenant config (those stay on the main Redis). That is a
  smaller blast radius than today, where all of it shares one store.

## 6. Packaging & deploy

- **New module** `core/agent_detection/hot_store.py` (and `hot_store_migrate.py`).
  `Dockerfile.admin` already copies the whole directory
  (`COPY core/agent_detection/ core/agent_detection/`), so no Dockerfile edit is
  needed; `tests/test_admin_dockerfile_imports.py` keeps guarding it. No other
  Dockerfile runs AGD (`Dockerfile` / `Dockerfile.cloud` are the data plane).
- **Dependencies**: none new. `redis` and `upstash-redis` are already in
  `requirements.txt` and `requirements-admin.txt`; `requirements-test.txt` includes
  `-r requirements.txt`. `httpx` (for catching `TransportError`) is already a
  dependency of both. Validate in a clean venv anyway.
- **Railway** (project `llm-shield-admin`): add `SHIELD_AGD_REDIS_URL` (or the
  Upstash pair) to `agd-collector`, `agd-worker` and `llm-shield` (the admin
  portal); all three must match. Redeploy each. Nothing changes on the data-plane
  services.
- **OpenShift bundle**: `openshift/components/agent-detection/collector.yaml`,
  `worker.yaml` and the admin deployment get `SHIELD_AGD_REDIS_URL` from
  `shield-admin-secrets` with `optional: true` (unset key = shared, today's
  behavior). `tests/test_openshift_manifests.py` asserts all three reference it and
  that it is optional. No `USER` lines added to any Dockerfile.
- **Images to rebuild**: the admin image only (it runs the portal, collector and
  worker).

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| Vars unset | Shared Redis, as today (memory fallback included). |
| AGD store down, collector | First failing call waits at most the connect timeout, opens the breaker; that request and every request in the next `BREAKER_S` drop the AGD write inside the existing `try/except` and answer as today: `/b`, `/r`, `/v` 204; `/t` still returns the layout (code recording is already best effort); `/decoy` still serves the decoy body: queuing and proof-ip recording are best effort today, and task 1 wraps its three trap-code lookups so a store failure counts as "no owner" (the visitor gets the unfollowed decoy answer, no 500). **Fail open for the customer site.** Site-key lookups are on the main Redis and unaffected. |
| AGD store down, worker | `process_tenant` raises per tenant, logged, the loop continues (existing `run_cycle` behavior). Nothing is published; existing indicators are unreadable until it returns. Notifications pause. |
| AGD store down, portal | Hot reads answer 503 `agent_detection_store_unavailable`; the pane shows the message. Config routes work. The feed answers 503 so edges keep their last list. `/health/ready` on the admin plane does **not** include the AGD store: an AGD outage must not pull the portal out of rotation. |
| AGD store down, guard path | No effect: the guard path never touches it. |
| AGD store slow, not down | Calls over `SHIELD_AGD_REDIS_TIMEOUT_S` (2 s) raise and open the breaker. Collector worst case: one request waits 2 s per breaker period. |
| AGD store full (`noeviction`) | `XADD`/`SET` fail with an OOM error, which is an application error, not a connection error: the breaker stays closed, each write fails fast inside the existing `try/except`, the collector drops (204), the worker logs the failure. Visible in logs and in the D5 status route. Reads keep working. |
| AGD store set to an evicting policy | Not supported; documented. `allkeys-*` could evict a stream cursor or the worker lock mid-cycle; `volatile-*` evicts sessions and trap codes first and degrades detection silently. |
| Misconfigured var (bad URL, half an Upstash pair) | One startup error log; AGD store calls raise `AgdStoreUnavailable`; same as "down". Never a silent fall back to shared or memory. |
| Services disagree (collector split, portal shared) | Split brain: portal shows stale or empty data. Mitigation: in split mode each process writes `agd:hot_store` = `{"id": <random id stored on the AGD store at first use>}` on the **main** Redis once at startup; a process in shared mode that finds that key logs a warning every 10 minutes and the D5 route reports `"mismatch": true`. One GET at startup plus one per 10 minutes. |
| Empty AGD store after cutover without copy | Portal shows no detections, counters reset, enforcement lapses until the worker republishes. Documented as the accept-loss option. |
| Upstash client used for the AGD store | Supported; `rest_retries=0`. Each `XADD` of a full summary batch is one request of up to about 270 KB: per-request and bandwidth limits of the Upstash plan apply (9.2). |
| Memory mode (no Redis at all) | Unchanged: `hot()` returns `None` and modules use their in-memory stand-ins. |
| Concurrency | Unchanged: one worker per tenant via `worker_lock`, now on the AGD store next to the stream it guards. Multiple collector replicas write the same streams as today. |
| Tenant deleted | Unchanged: AGD keys were never purged on tenant delete; hot keys expire within their TTLs (streams excepted, as today). Noted as a pre-existing gap, not fixed here. |

## 8. Test plan (Definition of Done)

Per task, unit tests with the both-client harness already in
`tests/test_redis_client_compat.py` (redis-py and Upstash REST semantics) and the
existing `_FakeRedis` style fakes:

1. **Shared mode is identical**: with no var set, `hot() is config() is
   tenant_store._get_redis()`; the full existing AGD suite passes unchanged.
2. **Routing**: two recording fakes (main, AGD). Drive collector `/b`, `/r` (with a
   proof hit), `/t`, `/v`, `/decoy`, a worker cycle with a fleet pass and a
   publish, notify flush, and every portal read; assert the main fake saw only 3.2
   families and the AGD fake only 3.1 families.
3. **Drift guard**: scan `core/agent_detection/*.py` for `agd:` key templates and
   `get_json/set_json` names; each must be in exactly one of
   `hot_store.HOT_FAMILIES` / `CONFIG_FAMILIES`. A new key without a class fails CI.
4. **Both clients through the proxy**: `XADD` with MAXLEN (Upstash `approximate_trim`
   vs redis-py `approximate`), `XRANGE`, `XTRIM MINID`, pipelines via
   `run_pipeline`, `SET NX EX`, on a guarded redis-py client and a guarded Upstash
   client: `_is_upstash` still true for the guarded Upstash client.
5. **Breaker**: a client whose calls raise `ConnectionError` opens the breaker; the
   next call within `BREAKER_S` raises `AgdStoreUnavailable` without calling the
   client; after `BREAKER_S` one call goes through; `WRONGTYPE`/OOM errors do not
   open it.
6. **Fail open**: with the AGD fake broken, `/b`, `/r`, `/v` answer 204, `/t` 200
   with a layout, `/decoy/{path}` its usual body (including a request that presents
   another session's code, a decoy key and a breadcrumb: today's 500 case); each within the timeout budget
   (no sleeps in the code path: assert the Upstash client is built with
   `rest_retries=0`).
7. **Portal 503**: detections, sessions, fleets, stats, indicators preview,
   `/v1/kya/agents` answer 503 `agent_detection_store_unavailable`; config routes
   still 200; the feed answers 503 and never `200` with an empty body.
8. **Misconfig**: half an Upstash pair, bad scheme, `SHIELD_AGD_REDIS=shared` override;
   no fallback to shared in split mode.
9. **Migration tool**: `plan` writes nothing; `copy --apply` preserves values and TTLs
   for every listed family on both clients; `purge-shared` refuses when not split or
   the AGD store does not answer; it removes only hot families (config keys and
   `kya:*` untouched).
10. **Manifests**: `test_openshift_manifests.py` checks the optional secret ref on
    collector, worker and admin.
11. Full suite `python -m pytest tests -q` green in a clean venv
    (`python -m venv /tmp/x && /tmp/x/bin/pip install -r requirements-test.txt`);
    CI `pytest` gate passes.

Not covered by unit tests, done by the operator: the Railway cutover itself and a
look at main-Redis memory before and after `purge-shared`.

## 9. Is a separate Redis enough for scale? (honest answer)

**Short answer: it fixes the blast radius, not the ceiling.** After the split, AGD
can no longer fill the Redis that tenant config and guardrail policy live on, and
an AGD flood or outage cannot slow the guard path. But all AGD hot state for all
tenants still sits on one Redis, and the summary stream as designed today grows
with request rate times 24 h. For high-traffic customers that is more than one
Redis should hold, and the right fix is to stop keeping raw summaries in Redis
(9.3).

### 9.1 Back-of-envelope sizing (computed, not measured)

Record size: serialized as stored (`summaries.clean()` output, `_ip` dropped), a
sample API-client record is 322 B and a Chrome browser record (full UA and client
hints) 538 B; a 500-record browser batch entry is 269,605 B. Computed in this branch
from sample records with the real `clean()`; real traffic mixes are **not
measured**. Use B ~ 0.4 KB. Redis allocator and stream overhead is not measured
either; the table shows a factor f of 1.2 to 1.5 as an assumption.

24 h summary memory per tenant ~ R (records/s) x 86,400 x B x f.

| R (summarized requests/s, one tenant) | Records per 24 h | Raw (B = 0.4 KB) | With f = 1.2 to 1.5 |
|---|---|---|---|
| 10 | 0.86 M | ~0.35 GB | ~0.4 to 0.5 GB |
| 100 | 8.6 M | ~3.5 GB | ~4 to 5 GB |
| 500 (admission ceiling, one site key, one collector replica) | 43 M | ~17 GB | ~21 to 26 GB |

Where the ceiling row comes from: `/r` admits 60 batches/min per site key **per
collector replica** (`SUMMARY_BATCHES_PER_KEY_MIN`), 500 records each: 500 records/s.
With k replicas the admitted ceiling is k times that, and a tenant can have several
site keys. Separately, the inbound byte cap (256 KB per batch) bounds inbound bytes
to ~15 MB/min per key per replica (~22 GB per 24 h). `MAXLEN ~ 500000` batches does
not bind before the 24 h trim unless a tenant sends more than ~5.8 batches/s.

Other hot families, bounded but not small:
- Beacons: `MAXLEN ~ 200000` entries per tenant x beacon size (up to 16 KB inbound;
  typical size not measured). At an assumed 2 KB, ~0.4 GB per tenant at the cap.
- Trap codes: at most 1,200 new sessions/min per key per replica get codes, ~2 to
  3 codes each, 24 h. At an assumed ~130 B per key including overhead, up to ~0.5 to
  0.7 GB per key per replica per day at the cap.
- Sessions: one JSON per visitor for 24 h; size per session not measured (task 2
  adds a sample measurement to the test output, not a quoted number).

Ops: all commands for all tenants run on one Redis core. Each summary batch is one
`XADD` (plus one `XTRIM` per tenant per minute); per-record proof checks add a `GET`
only for records carrying a breadcrumb or decoy key. The op count is modest; the
cost is **bytes**: at the ceiling row, ~270 KB written per second per tenant.

### 9.2 Ceilings that remain after the split

- **Memory**: one node. Several tenants at R = 100 already need a Redis in the tens
  of GB, kept only so a future scorer can read it.
- **One stream per tenant**: in any sharded Redis a key lives on one shard, so one
  large tenant's stream cannot be spread; the worker reads it serially (2,000
  entries x 10 batches per cycle).
- **Upstash** (if used for the AGD store): billed per request and limited per plan
  in request size, bandwidth and data size. A 270 KB `XADD` per batch makes
  bandwidth, not command count, the cost driver. Check the plan before choosing it;
  this spec recommends TCP Redis on Railway's private network for the AGD store.
- **Single core**: large `XADD` and `XRANGE` replies are proportional to bytes and
  share one thread with every other AGD command.

### 9.3 What comes next, in order of value

1. **Do not keep raw summaries in Redis** (biggest win; separate spec, fits tagless
   task 3). Fold each batch at intake into per-client aggregates (`agd:{t}:cli:{cid}`,
   which the tagless spec already defines, 24 h): memory then grows with distinct
   clients, not requests. Keep at most a short raw window (for example 1 h,
   `SHIELD_AGD_SUMMARY_RETAIN_S` already allows down to 300 s) if the scorer needs
   sequences.
2. **Raw summaries for forensics go to ClickHouse**, not Redis: an `agd_requests`
   table through `storage/clickhouse_sink.py` with a TTL, as the ClickHouse
   telemetry spec does for other telemetry and as `redis-scale` proposes for audit.
   Redis keeps only hot state (sessions, trap codes, indicators).
3. **Until 1 ships**, the levers are configuration: leave summaries off per site key
   (they are opt-in per key today), lower `SHIELD_AGD_SUMMARY_RETAIN_S`, or lower the
   stream cap (D4).
4. **Redis Cluster only if hot state itself outgrows one node.** That needs hash tags
   so a tenant's keys share a slot (`agd:{acme}:sess:...`, a key rename and a
   migration), a cluster-aware client (Upstash REST has no cluster mode; redis-py
   has `RedisCluster`), and, for one very large tenant, sharding its streams by
   client id (`agd:{acme#3}:requests`) with the worker reading each shard. Not
   recommended before 1 and 2.

## 10. Decisions for approval

- **D1. Which keys move.** Recommended: hot families only (3.1); config stays (3.2).
  Alternative: move every `agd:` key. Simpler routing (one accessor), but the AGD
  store would then hold site keys, the decoy seed and feed tokens, so it needs
  backups, migration becomes mandatory, and an AGD Redis outage stops site-key
  lookups and feed-token checks too.
- **D2. Cutover data.** Recommended: copy tool for the small hot state, accept loss
  of streams and trap codes (5.3). Alternatives: accept loss of everything (no tool,
  task 4 shrinks to `purge-shared`), or dual-read (rejected in 5.3).
- **D3. AGD Redis policy.** Recommended: `maxmemory` + `noeviction` (writes fail
  visibly, collector fails open). Alternative: `volatile-ttl` (silently evicts
  sessions and trap codes first).
- **D4. Stream cap knob.** Recommended: add `SHIELD_AGD_SUMMARY_MAXLEN` (default
  500000, today's value) so an operator can bound the stream to fit the AGD Redis.
  Non-breaking. Alternative: leave the cap hard-coded.
- **D5. Storage status route.** Recommended: include `GET /v1/admin/storage/agd-redis`
  (super admin) with the mismatch flag. Alternative: logs only.

## 11. Task breakdown (one small PR each, in order)

| # | Task | Plane | Files | Done when |
|---|---|---|---|---|
| 1 | `hot_store.py`: env parsing, client build with timeouts and `rest_retries=0`, guarded proxy + breaker, `hot()/config()/split()/mode()`, family tables; switch every AGD `_r()` to `hot()` or `config()` per 3.1 / 3.2; `ind.get_json/set_json` routing; `stream._is_upstash` unwraps; wrap the `/decoy` handler's trap-code lookups (pre-existing 500, section 1). | admin (portal, collector, worker) | `core/agent_detection/{hot_store,collector,stream,summaries,traps,sitekeys,decoys,tagless,indicators,notify,worker}.py` | Tests 1, 4, 5, 8 green; full suite green in a clean venv; no behavior change with vars unset. |
| 2 | Routing and drift tests across collector, worker, portal; fail-open test. | tests | `tests/test_agd_hot_store_routing.py` | Tests 2, 3, 6 green. |
| 3 | Portal: 503 `agent_detection_store_unavailable` handler on the AGD and KYA routers, feed never empty-200, UI message; split-brain marker; (D5) status route; (D4) `SHIELD_AGD_SUMMARY_MAXLEN`. | admin | `api/routes_agent_detection.py`, `api/routes_kya.py`, `static/agent-detection-ui.js`, `core/agent_detection/{hot_store,summaries}.py`, admin storage route | Test 7 green; browser check of the pane with the AGD store stopped. |
| 4 | Migration tool `hot_store_migrate` (`plan`, `copy`, `copy --reverse`, `purge-shared`). | admin image, operator | `core/agent_detection/hot_store_migrate.py`, tests | Test 9 green on both clients. |
| 5 | Packaging and docs: OpenShift optional secret refs, manifest test, runbook (5.2) and sizing (9.1) in `docs/agent-detection-deploy.md`, env vars in the env reference. | deploy | `openshift/components/agent-detection/*.yaml`, admin deployment, `tests/test_openshift_manifests.py`, docs | Test 10 green; no em dashes in customer-facing docs. |
| 6 | (Operator, not a PR) Railway: create the AGD Redis, run the cutover (5.2), `purge-shared` after a day, record main-Redis memory before and after. | ops | Railway `llm-shield-admin` | Memory drop recorded from the real Redis, not estimated. |

Tasks 1 to 5 are sequential (each builds on the previous accessor). Task 1 is the
only one that touches call sites; it ships inert (vars unset) and can merge alone.
