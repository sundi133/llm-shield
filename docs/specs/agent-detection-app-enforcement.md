# Spec: sast enforces the agent detection feed in its own middleware

Status: DRAFT, awaiting approval. Follows `agent-detection-proof-enforcement.md`
(merged in #705, live run in #706).

## 1. Problem & outcome

Shield now publishes indicators for agents proven by decoys and traps: the
`_shs` cookie, the browser signature, and (opt-in) the IP address. Each one
carries its own action. On 2026-12-16 the live run on sast proved the
publishing side works: a raw HTTP agent's address was published with action
block about 8 s after it replayed a decoy code. Two real agents from outside
the lab were also proven. But nothing at sast reads the feed, so nothing is
blocked.

sast.votal.ai (the pepper app, Railway project `votal-ai-sast`, service
`pepper`) has no Nginx or CDN in front. It already forwards decoys from its
own Next.js middleware (`src/middleware.ts`,
`src/lib/agent-detection-decoys.ts`). It enforces the feed the same way:

- **Pull:** a small feed client pulls `GET /v1/agent-detection/indicators?format=json`
  with a feed token every 60 s. The ETag and 304 make an unchanged list free.
- **Match in memory:** the middleware matches each request against that list
  without any network call:
  - the `_shs` cookie;
  - the browser signature `User-Agent|Sec-CH-UA|Sec-CH-UA-Platform|Sec-CH-UA-Mobile`;
  - the visitor address: IPv4 exact, IPv6 by its /64.
- **Act:** one of three modes:
  - `watch`: log the match and let the request through;
  - `on`: answer `block` with a 403;
  - `challenge`: see section 5.

Observable success:
1. In `watch` mode, a decoy-proven agent's next request to sast logs an
   `agd_enforce` line with the type, action and indicator id, and still gets
   through.
2. In `on` mode, that request gets a 403 that carries the indicator id.
3. A person on another network is never affected.
4. With the variables unset (on-prem), every request is handled exactly as
   before.

Non-goals:
- A generic SDK for other customers' apps. This is pepper only. The
  integration guide gets a short "if your app enforces itself" note
  (task 3), not a package.
- Any change to Shield's publishing, feed format or settings. The feed is
  used as it is.
- Blocking machine API traffic (`/api/*` other than `/api/auth/*`). CI
  clients use API keys from shared runners; see section 5.
- Challenge pages. sast's sign-in and register already require hCaptcha.
- Turning `on` mode on. That is the user's decision after the watch run.

## 2. Plane & latency contract

- **Shield:** no code change. The feed route `GET /v1/agent-detection/indicators`
  is on the admin plane (`api/routes_agent_detection.py`), off the guard path.
  Each pepper instance adds one poll a minute, usually a 304.
- **pepper:** the request path does only in-memory lookups:
  - one `Map` get for the cookie;
  - one `Map` get for the signature string;
  - one `Map` get for the address (the IPv6 /64 is computed from the address).

  No `await` on the request path. When the list is older than 60 s, the
  refresh is started without being awaited (stale-while-revalidate). The
  added cost is microseconds per request.
- **Guard path** (`/guardrails/*`, `cap/mint`, `tools/call`): not touched.

## 3. Data model

- **Shield:** none new. Feed token: `agd:{tenant}:feedtokens`, existing, at most 5 per tenant.
- **pepper:** per-process memory only, nothing in Redis or the database:
  - `byShs: Map<string, Hit>`, `byClient: Map<string, Hit>`, `byIp: Map<string, Hit>`,
    where `Hit = {id, type, action, expires}`;
  - `etag`, `fetchedAt`, `inFlight`.
  - Each item expires on its own `expires`, checked at match time, so a stale
    list never outlives its items.
  - Multiple pepper replicas each hold their own copy and poll on their own.
- **Tenant scoping:** the feed token resolves to exactly one tenant (bankco)
  on Shield's side, and pepper holds one token.

## 4. API / interface

pepper environment variables, all on the Railway `pepper` service, none on-prem:

| Variable | Value | Notes |
|---|---|---|
| `SHIELD_AGD_ENFORCE` | `off` (default, also when unset or invalid), `watch`, `on` | the only switch |
| `SHIELD_AGD_FEED_URL` | `https://<shield portal host>` (origin only) | https, no credentials, same validation as `SHIELD_AGD_COLLECTOR_URL` |
| `SHIELD_AGD_FEED_TOKEN` | `shs_fd_...` | secret: set by piping into `railway variables`, never printed |

All three must be valid, or enforcement is off.

Feed request: `GET {FEED_URL}/v1/agent-detection/indicators?format=json`.
- Headers: `X-Shield-Feed-Token`, plus `If-None-Match` once an ETag is held.
- Timeout 3 s, `redirect: "manual"`.

Responses:
- `200`: replace the list.
- `304`: keep the list.
- Anything else, a timeout, or a body over 2 MB or 20,000 items: keep the
  last good list. Its items still expire on their own times.

Middleware order:
1. Decoys and `/robots.txt` come first and are never enforced, so detection
   keeps working while an agent is blocked.
2. Then enforcement.
3. Then the existing CORS, CSRF, rate-limit and CSP logic, unchanged.

In scope: every page route and `/api/auth/*`.

Out of scope:
- `/api/*` other than `/api/auth/*`;
- `/_next/*` and static files (already excluded by the matcher);
- `/robots.txt`;
- decoy paths;
- `/api/health`, if present.

Answers in `on` mode:
- **`block`:** `403`, `Content-Type: text/plain`, `Cache-Control: no-store`.
  The body reads "Access denied. Reference: `<indicator id>`" and nothing
  more. The id lets support find it in Shield's enforcement log.
- **`challenge`:** let through and log. See the decision in section 5.
- **`log`:** let through and log.

When an IP and the cookie both match, `block` wins over `challenge`, which
wins over `log`, as in the edge guide.

Log line: one JSON line on stdout.

```json
{"event":"agd_enforce","mode":"watch|on","type":"ip|shs|client","action":"block","indicator":"<id>","path":"/login","outcome":"passed|blocked"}
```

- Never the address, the cookie value or the signature.
- At most one line per indicator per 60 s per process, so an agent's burst
  doesn't flood the logs.
- One `agd_feed` line when a fetch fails, at most every 5 minutes, and one
  `agd_feed` line when the count changes.

## 5. Security & backward compatibility

- **Opt-in:** off unless all three variables are set. On-prem pepper sets
  none of them, so on-prem stays unchanged; a test asserts this for every
  path.
- **Rollout:** `watch` first. Shield's per-type mode must be `enforce` for the
  feed to carry anything, while pepper in `watch` only logs. Order:
  1. Shield bankco: shs, client and ip set to enforce.
  2. pepper: `watch`.
  3. Read the logs for a day.
  4. The user decides on `on`.
- **Escape hatches**, each a variable change and restart with no deploy:
  - `SHIELD_AGD_ENFORCE=off` in pepper;
  - Shield's kill switch (`paused`), which empties the feed;
  - Shield's per-type mode.
- **Visitor address:** the last `X-Forwarded-For` entry, which is the one
  Railway's proxy appended; earlier entries are client-supplied. This is the
  same rule as `visitorIp()` for decoys, and the same address Shield kept as
  proof, so they match. A client cannot spoof its way into being blocked
  under someone else's address, or out of being blocked under its own.
- **Feed token:** it can read the feed and nothing else (Shield's
  `resolve_token`). It lives only as a Railway secret. Never logged; never
  sent anywhere but `SHIELD_AGD_FEED_URL`, which must be https.
- **Hostile feed content:** Shield normalises indicator values, but pepper
  still treats them as untrusted:
  - the cookie must match `^[0-9a-f]{24}$`;
  - addresses are parsed, and only canonical /32 or /64 CIDRs are kept;
  - the signature is a plain string key, never a regex;
  - an unknown `type` or `action` is skipped.
- **False positives:**
  - Shield already publishes addresses only for proof, skips a network where a
    person typed, and keeps addresses 15 minutes.
  - Machine API routes are out of scope, so a CI runner sharing an address
    with a proven agent keeps working.
  - A blocked person sees a reference id to send to support.

**Decision needed: `challenge` on sast.**
- **(a) Recommended:** treat `challenge` as pass-and-log. sast's only forms
  (sign-in and register) already require hCaptcha whenever
  `HCAPTCHA_SECRET_KEY` is set, and it is set on sast. A challenge page would
  only repeat it.
- **(b)** Treat `challenge` as `block`. Simpler, but Needs review sessions
  (published only with Publish Needs review sessions on) would then be
  blocked.
- **(c)** Build a challenge page with the existing hCaptcha widget and a
  signed pass cookie. More work for little gain on sast today.

## 6. Packaging & deploy

- **pepper:**
  - new file `src/lib/agent-detection-enforce.ts`, with tests;
  - wiring in `src/middleware.ts`;
  - no new npm dependencies: IP parsing uses `node:net`, and the IPv6 /64
    uses a small expand-and-slice helper;
  - the middleware already runs on `runtime: "nodejs"`, so module state
    persists per process.
- **Shield:** no code. Task 3 adds a docs section to
  `docs/agent-detection-integration.md` ("If your app enforces the feed
  itself").
- **Rollout (task 4):**
  1. Create a bankco feed token on the Shield side and pipe it straight into
     `railway variables --set` for `pepper`, never printed.
  2. Set `SHIELD_AGD_FEED_URL` and `SHIELD_AGD_ENFORCE=watch`.
  3. Set Shield bankco modes to enforce.

  pepper auto-deploys from main, and a variable change redeploys.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Variables unset, partial or invalid | Off: no fetch, no match, nothing logged |
| Shield down, 5xx, timeout, 401 (token revoked) | Fail open: keep the last good list until its items expire, then nothing matches. `agd_feed` error line at most every 5 min |
| First requests after a restart, before the first fetch | Nothing matches (fail open); the first request starts the fetch |
| Feed empty (watch mode in Shield, or paused) | Nothing matches |
| Huge or garbled body | Rejected; last good list kept |
| Concurrent requests when stale | One fetch in flight (`inFlight` promise); others use the current list |
| IPv4-mapped IPv6 (`::ffff:1.2.3.4`) | Unwrapped to IPv4, as Shield does |
| No `X-Forwarded-For` (local dev) | `x-real-ip`, else no address match |
| Missing client hint headers | Empty string in the signature, exactly as Nginx's `$http_*` gives "" |
| Agent with a blocked address hits a decoy | Still forwarded: decoys run before enforcement |
| Clock skew between Shield and pepper | `expires` is Shield's time. pepper trusts it, and the 60 s refresh bounds drift; the feed only lists unexpired items anyway |
| Several replicas | Each polls; at most 60 s apart in what they hold |

## 8. Test plan (Definition of Done)

pepper (vitest):
- **Config:** valid, partial, invalid and on-prem (all unset) variables. With
  the variables unset, middleware behaviour is unchanged for
  `/login`, `/register`, `/api/auth/register`, `/dashboard`,
  `/api/projects` and `/robots.txt`, and nothing is fetched.
- **Feed client:**
  - 200 replaces the list; 304 keeps it; If-None-Match is sent;
  - 401, 500, timeout and oversized bodies keep the last list;
  - only one fetch is in flight;
  - a stale list starts a refresh without being awaited;
  - the token header goes only to the feed URL.
- **Matching:**
  - cookie, signature, IPv4 exact, IPv6 /64, IPv4-mapped;
  - expired items never match;
  - block beats challenge beats log;
  - hostile values are skipped (a bad cookie, a CIDR that isn't /32 or /64,
    an unknown type or action, a regex-like signature).
- **Middleware:**
  - `watch` lets through and logs;
  - `on` + block gives 403 with the reference id and no-store;
  - `on` + challenge passes and logs (per the decision);
  - out-of-scope `/api/projects` is never blocked;
  - decoy paths and `/robots.txt` are still forwarded for a blocked address;
  - XFF uses the last entry, and a spoofed first entry doesn't match;
  - the log line never contains the address, cookie or signature;
  - logs are deduplicated per indicator per minute.
- Full `npm test` green, plus `npx tsc --noEmit` and lint; pepper CI green.

Shield: the docs-only task needs the existing suite green.

Live check (task 4), on sast in `watch`:
1. Run the raw HTTP agent from the lab.
2. Within about 70 s, the next request from that address logs
   `agd_enforce ... outcome passed` with type ip and action block.
3. A request from a different network logs nothing.
4. Restore Shield bankco modes afterwards unless the user says to keep them.

## Tasks (one PR each, in order)

1. **pepper: feed client and matcher.** `src/lib/agent-detection-enforce.ts`
   with config, fetch/ETag/fail-open, the in-memory index and match. Inert:
   nothing imports it yet. Tests.
2. **pepper: middleware wiring.** Modes, scope, 403, deduplicated logs.
   On-prem unchanged. Tests.
3. **Shield docs.** "If your app enforces the feed itself" in
   `docs/agent-detection-integration.md`: the JSON fields, the matching rules
   (last XFF hop, /64, the signature string), fail-open and polling.
4. **Rollout on sast in watch mode.** Feed token into Railway unseen, the
   variables, Shield bankco modes set to enforce, and the live check. Results
   go to the lab sheet. `on` waits for the user.
