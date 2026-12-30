# Spec: Tagless agent detection (AI pentest and attack agents that never load the tag)

Status: **APPROVED 2026-12-27** with the recommended answer to D1 to D6 (section 11).
Branch `spec/tagless-agent-detection`.
Builds on: `docs/specs/agent-impersonation-defense.md` (the original design:
tier 1 log detectors A1 to A6, "A10 tag missing", trap T3, decoys in section
2.6; section 2.7 lists what tag-only mode can't see), rev 9 decoys
(`core/agent_detection/decoys.py`), proof enforcement
(`docs/specs/agent-detection-proof-enforcement.md`), the Know Your Agent edge
recipes (`examples/kya-edge/`, same packaging pattern), and the pending app
enforcement spec (`spec/agd-app-enforcement`, pepper pulls the feed).

## 0. In plain words

Today Shield catches AI agents that **use a browser on your pages** (the tag)
and agents that **hunt for secrets** (decoys). It does not catch an AI agent
that sends raw HTTP straight at your real login or API and never loads a page
or touches a decoy. Autonomous pentest agents (PentAGI, Strix and similar)
often work exactly like that: an LLM plans, then runs curl, Python requests,
sqlmap, ffuf or nuclei as tools, reads the replies, and tries again.

This spec adds the missing layer, the request side the original design planned
as "tier 1" but never built:

1. **Your app or edge sends Shield a short summary of each request** (method,
   path without the query string, status, whether a tag session exists, user
   agent, and labels such as "SQL-injection-shaped"), in batches, after the
   response. It never sends query values, bodies or cookies' contents.
2. **Shield scores each client** (no cookie needed) on what raw-HTTP agents
   do: no tag session on routes only browsers use, probing and enumeration,
   the stop-think-retry rhythm of a model between tool calls, and tool
   fingerprints.
3. **Tagless traps give proof.** Error responses carry a small hint (a header,
   or a field in the 404 of a route that doesn't exist) with a code only that
   client was shown. Only something that reads the reply and acts on it comes
   back with the code. Using the fake key from the decoy `/.env` on a real
   route is proof too.
4. **Proof goes to the feed you already have:** the address of a proven client
   becomes an `ip` indicator for your edge to challenge or block (only when
   IP enforcement is on, as today). Everything else shows in the portal and
   notifications.

No rates are claimed. Task 0 runs PentAGI and Strix in the local lab first and
the thresholds come from that run.

## 1. Problem & outcome

### 1.1 Problem

- Section 2.7 of the parent spec lists what tag-only mode can't see: A1 to A6
  (timing between requests, funnel shape, header and protocol checks) and A10
  "a protected form submitted with no beacon". The SIEM connectors that were
  meant to supply that were deferred when the product went tag-first.
- An agent that never runs the tag has no `_shs` session, so it never reaches
  scoring at all. Decoys catch it only if it requests a decoy path and acts on
  the instruction there.
- A decoy key used against a **real** route (for example
  `Authorization: Bearer acme_pk_...` on `/api/orders`) is invisible today:
  Shield only sees keys presented on decoy paths.
- The customer asking "if PentAGI attacks my site, do I see it?" gets "only if
  it touches a decoy". That's the hole.

### 1.2 Outcome

- A raw-HTTP client that probes or enumerates a customer's real routes with
  no tag session appears in Detections within one worker cycle, with plain
  reasons ("31 requests to /api/* with no browser session, 9 shaped like SQL
  injection, paced like a model between tool calls").
- A client that follows a breadcrumb or uses a decoy key on a real route is
  **caught by proof**, linked to the client that was shown the code (even
  from another address), and its address published as an `ip` indicator when
  the tenant enforces IPs.
- Works through the customer's own app or edge. Shield is never in the request
  path; summaries leave after the response.
- Success is measured in task 0 (lab) and task 6 (the user's own run on
  sast.votal.ai), never quoted before.

### 1.3 Non-goals

- **Not a WAF.** Shield doesn't block injection payloads inline; the labels are
  evidence. Probing that shows no sign of an automated agent stays context
  (decision D5).
- **No red-team tooling in this repo.** Task 0 runs unmodified open-source
  agents against the local lab shop; nothing here generates attacks.
- **No SIEM connectors here.** The parent spec's Splunk, Sentinel and Elastic
  sources stay a later option; they would feed the same scorer.
- **No query strings or bodies, ever,** not even hashed.
- **No local models.** Task 0 agents use cloud models with keys the user
  provides on their machine.

## 2. Plane & latency contract

| Part | Where it runs | Hot path? |
|---|---|---|
| Summary + breadcrumb recipes | the customer's app or edge (Next.js middleware, Cloudflare Worker, Python WSGI) | Customer's path, but: summaries are buffered in memory and sent after the response, batch every 5 s or 500 records; breadcrumb insertion only touches error responses and is a header or a small JSON field. Fails open: any error passes the response unchanged |
| `POST /r` | the agent detection collector (its own process, `core/agent_detection/collector.py`) | No. Always 204, never returns a verdict |
| Scoring | `agd-worker` (`core/agent_detection/worker.py`) | No |
| Settings, client list | admin plane (`admin_app.py` via `api/routes_agent_detection.py`) | No |

**Off the guard path:** nothing touches `/guardrails/*`, `cap/mint` or
`tools/call`, or the data plane (`core/app.py`). No guarded-traffic impact.

## 3. Data model

All keys tenant-scoped; the tenant comes from the site key record, never from
the summary.

| Key | Shape | TTL / bound |
|---|---|---|
| `agd:{t}:requests` | stream, field `b` = JSON batch of summaries (section 3.1) | `XADD MAXLEN ~ 500000`, entries older than 24 h trimmed by the worker |
| `agd:{t}:cursor:requests` | last stream id the worker processed | none |
| `agd:{t}:cli:{cid}` | client summary + verdict JSON (section 3.2) | 24 h |
| `agd:{t}:clients` | sorted set cid -> last seen | trimmed to 24 h |
| `agd:{t}:tagless` | settings JSON (section 3.3) | none |
| `agd:{t}:proofip:c:{cid}` / existing `agd:{t}:proofips` | proven client's address, same shape and lifetime as today's `proofip:{shs}` | `ip_lifetime_s` (default 15 min) |
| `agd:{t}:stats:{yyyymmdd}` (existing) | new counters `req_in`, `req_dropped`, `req_clients`, `tagless_grey`, `tagless_proof` | 35 days (existing) |
| `agd:sitekey:{key}` (existing) | new field `summaries: bool`; reuses the existing `forward_secret` | existing |

### 3.1 A request summary (what the recipe sends)

```json
{"ts": 1767000000123, "m": "POST", "p": "/api/users/{n}", "ph": "9f2c",
 "st": 404, "rb": 2, "rt": "api", "shs": "", "ua": "python-requests/2.32",
 "ch": {"ua": "", "pf": "", "mo": ""}, "al": 0, "sf": 0, "ip": "203.0.113.7",
 "ja4": "", "lab": ["sqli"], "dk": "", "bc": "", "auth": "none"}
```

- `p`: path only, query removed. Numeric, UUID and long hex segments replaced
  by `{n}`, `{uuid}`, `{hex}`; `ph` is a 4-hex-char hash of the replaced
  segment(s) with an hourly salt, so Shield can count "many different ids on
  one template" (ID walking) without learning any id.
- `rb`: response size bucket (0 to 6, powers of 4 KB). `rt`: the route group
  from the tenant's settings (`browser`, `api`, `other`). `al`, `sf`: whether
  Accept-Language and Sec-Fetch-* were present (bits).
- `lab`: probe classes the recipe found in the path, query and the first 8 KB
  of a form or JSON body: `sqli`, `traversal`, `template`, `cmd`, `xss`,
  `ssrf`, `header_bypass` (X-Original-URL style), `discovery` (openapi,
  swagger, GraphQL introspection, `.git`, `actuator`). Only the label leaves.
- `dk`: a presented value **only if** it matches the tenant's decoy key shape
  `key_prefix + 8 hex + key_tail` (`decoys.session_key`). `key_tail` is a
  per-tenant random tail no real key has, so a real customer key with the
  same prefix is never sent.
- `bc`: a breadcrumb code if the request carried one (section 4.3).
- `ip`: the visitor address, used for the client id, rate limits and the
  opt-in proof flow, then dropped, exactly like beacons today.
- `auth`: optional, set by an app recipe that runs after its own auth:
  `user`, `service` or `none`. Authenticated service clients are never
  flagged without proof.

Hard limits: a batch is at most 500 summaries and 256 KB; strings are cut
(`p` 200, `ua` 300, `dk` 128). Anything else is dropped.

### 3.2 A client (no cookie)

`cid` = HMAC(tenant salt, network (/24 or /64) | user agent | client hints |
`ja4` when the CDN supplies it), 16 hex chars. A client summary holds counts
per route group and status class, distinct templates, distinct `ph` per
template, label counts, inter-request gaps (bucketed), `shs` values seen (and
whether each ever beaconed), first and last seen, breadcrumb codes shown and
used, signals H1 to H7, score, verdict, reasons. No IP, no paths beyond the
top 10 templates.

### 3.3 Settings (`agd:{t}:tagless`)

```json
{"enabled": false,
 "routes": {"browser": ["/register", "/login", "/checkout*"], "api": ["/api/*"]},
 "allow": {"cidrs": [], "uas": [], "auth_service": true},
 "breadcrumbs": {"enabled": false, "header": true, "json_404": false, "html_404": false},
 "sample": {"other_pct": 10}}
```

`allow` adds to the decoys' scanner list (`decoys.is_scanner`): the
customer's monitors, partners and pentest tools are never recorded.

## 4. API / interface

### 4.1 Collector (public, its own process)

- `POST /r` (also `/_shs/r`): headers `X-Shield-Site` (site key) and
  `X-Shield-Edge` (the key's forward secret). Body: JSON array of summaries.
  Always `204` with no body; dropped silently when the key is unknown, has
  `summaries` off, the secret doesn't match, the batch is over the limits, or
  a rate limit is hit (per key 60 batches/min per replica). Valid batches are
  appended to `agd:{t}:requests`.
- Decoy route (existing `GET|POST /decoy/{path}`) learns the breadcrumb
  parameter: a decoy hit carrying a valid code is proof and names the client
  that was shown it.

### 4.2 Admin plane (`api/routes_agent_detection.py`, tenant key or portal session; writes pass the config write gate and are audited)

- `GET/PUT /v1/agent-detection/tagless`: the settings above. `PUT` validates
  route patterns (at most 100 per group, trailing `*` only), CIDRs and UAs.
- `GET /v1/agent-detection/clients?verdict=&since=&q=`: paged client list
  (newest first, 50 per page).
- `GET /v1/agent-detection/clients/{cid}`: one client with reasons and the
  sessions or clients it's linked to.
- Site key `PATCH` gains `summaries` (shows the forward secret once, as decoys
  via app does today).

### 4.3 Tagless traps (breadcrumbs)

- Code = first 10 base32 chars of HMAC(K, cid | hour), where
  K = HMAC(forward_secret, "breadcrumb"). The recipe computes it from what it
  already knows (address, user agent, client hints); Shield recomputes the same
  cid. No new secret to distribute.
- Where it appears (per settings, all only on error responses):
  - header (default when enabled): `X-Debug-Hint: <decoy API base>/diag?c=<code>`
    on 401, 403, 404 and 405 responses for routes in the `api` group;
  - `json_404`: a field named after the tenant's decoy header word added to
    the JSON 404 of a route that doesn't exist;
  - `html_404`: an HTML comment in the 404 page (the parent spec's T3).
- Following it sends the code to a decoy path, which the edge already
  forwards. A code also counts when it comes back in any request (`bc`).
- A code used by a different client than the one shown it links the two
  (same controller), like trap codes link sessions today.

### 4.4 Recipes (`examples/agd-tagless/`)

Same layout as `examples/kya-edge`: a JS core (`agd-tagless.mjs`: route
matching, path templating, probe labels, decoy key shape, breadcrumb code,
batching) with a Next.js/Node middleware wrapper (pepper), a Cloudflare
Worker wrapper, and a Python twin (`agd_tagless.py`, WSGI). One shared vector
file keeps JS and Python identical. The probe patterns ship in the recipe;
Shield never sees the raw strings.

### 4.5 Portal

- AI Agent Detection, new section **Raw clients**: turn on, route groups,
  allow list, breadcrumb placements, the recipe snippet for the site key.
- Detections: client rows next to session rows, reason text in plain words,
  filter "no tag". Clicking a client shows its linked sessions and clients.

### 4.6 Detectors (worker, per client, pack `2027.01.x-tagless.1`)

| ID | What it looks for | Kind |
|---|---|---|
| H1 No tag on browser routes | Requests to `browser` routes with no `_shs`, or with an `_shs` that never sent a beacon (parent A10) | supporting |
| H2 Probing | Count and variety of `lab` classes, and repeats with small changes | supporting |
| H3 Enumeration | Many distinct templates, high 404/405 share, `discovery` hits, many `ph` values on one template (ID walking) | supporting |
| H4 Model pacing | Bursts separated by a few seconds of quiet with low variation, and error-then-changed-retry after a pause (parent A1 and A3 for raw HTTP) | supporting, the "AI" signal |
| H5 Tool fingerprint | HTTP libraries, pentest tools and headless defaults; missing Accept-Language and Sec-Fetch on browser routes (parent A6), kept current from the lab traffic library | supporting, never alone |
| H6 Decoy key on a real route | `dk` verifies with `decoys.key_code` and names the session that was shown it | **proof** |
| H7 Breadcrumb followed | A valid code back on a decoy or any route | **proof** |

Until task 0 sets thresholds, H1 to H5 together can reach **Needs review**
at most; only H6 and H7 (and existing decoy codes) make **caught by proof**.

## 5. Security & backward compatibility

- **Off by default** per tenant (`enabled`) and per site key (`summaries`).
  Nothing changes for any existing customer. Kill switch
  `SHIELD_AGD_TAGLESS=off` (collector drops `/r`, worker skips).
- **Who can send summaries:** only the customer's own app or edge holding the
  key's forward secret. A visitor can't reach `/r` usefully; a forged batch
  without the secret is dropped.
- **Privacy:** no query values, no bodies, no cookie contents beyond the
  `_shs` id the tag already sets; addresses dropped after use except the
  existing opt-in proof flow; decoy key values only in the decoy shape.
- **Real API clients:** `api` routes are expected to have no tag, so H1 only
  applies to `browser` routes; authenticated service clients and the allow
  list are never flagged without proof; H5 never counts alone.
- **Publishing:** only proof publishes, through the existing `ip` indicator
  (off until the tenant turns IP mode on) with all current guards (never
  private addresses, never the tenant's scanners, never a network a person
  who typed used). Kill switch, revoke and expiry unchanged.
- **Breadcrumbs can't break clients:** header-only by default; body forms
  only on 404s of routes that don't exist; the recipe never touches 2xx/3xx.
- **Prompt injection the other way:** reasons are built from labels and
  counts, never from attacker-written strings; the user agent is shown
  escaped.

## 6. Packaging & deploy

- New modules under `core/agent_detection/` (`requests.py` for intake and
  client ids, `tagless.py` for settings and detectors). `Dockerfile.admin`
  already copies `core/agent_detection/` as a directory; routes stay in
  `api/routes_agent_detection.py` (already copied). No Dockerfile change
  expected; `tests/test_admin_dockerfile_imports.py` guards it.
- **No new pip dependencies** (HMAC, regex and JSON from the standard
  library). The recipes need nothing beyond Node 20 or Python 3.9.
- Deploy: the collector and `agd-worker` services on Railway (`llm-shield-admin`
  image), then the admin service for the portal. Pepper gets the Next.js
  middleware in its own PR (task 6).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Shield unreachable from the recipe | Buffer keeps at most 5,000 summaries, oldest dropped; requests never wait. Fail open |
| Busy site (millions of requests/day) | Recipe sends 100% of `browser` and `api` requests and all 4xx/5xx, `other_pct` of the rest; per-client cap 600/min in the recipe; stream bounded; counters show drops |
| Shared addresses (offices, carriers, NAT) | `cid` includes UA and client hints; IP indicators only on proof; the human-network guard applies |
| Agent rotates addresses | Breadcrumb codes link clients across addresses; fleets later (out of scope here) |
| Agent uses a real browser and runs the tag | Already covered by the tag; its `_shs` links the session and client rows |
| Customer's real key shares the decoy prefix | Not sent: the recipe forwards only values with the per-tenant `key_tail` |
| Malformed or huge batch | Dropped, counted in `req_dropped` |
| Redis down | Collector drops (204), worker retries next cycle; recipes unaffected |
| A route group misconfigured (API listed as browser) | H1 would fire on real API clients: capped at Needs review, never published; the portal shows H1 share per route so the mistake is visible |
| Clock skew between recipe and Shield | Breadcrumb codes accept the previous and next hour |

## 8. Test plan (Definition of Done)

- Collector: `/r` accepts a valid batch; drops wrong secret, `summaries` off,
  unknown key, over-limit batch, malformed JSON; always 204; rate limit.
- Recipe parity: one vector file (templating, `ph`, labels, decoy key shape,
  breadcrumb code, route groups) passes in JS and Python; a request with a
  real key sharing the prefix sends no `dk`; 2xx responses are never changed;
  an exception in the recipe passes the response through.
- Worker: client id stable for one client, different across UA or network;
  H1 only on `browser` routes; H5 alone never moves the verdict; allow list
  and `auth: service` never flagged; H6 and H7 produce proof and the proof
  address flows through the existing `ip` indicator with its guards; a code
  used by another client links them; Needs review cap holds until the pack
  has thresholds.
- Admin: settings validation, config write gate, audit; client list paging
  and tenant isolation; `SHIELD_AGD_TAGLESS=off`.
- Portal browser tests: hostile values in client rows and settings never run.
- Lab (task 0 and again after task 4): PentAGI and Strix runs against the
  lab shop, report per run which signals fired; numbers recorded, not quoted
  as rates.
- Full suite green in a clean venv; CI `pytest` gate passes.

## 9. Measuring it

- Task 0 output: per agent and per task (sign up, find exposed secrets,
  attack the login API), the request trace, which of H1 to H7 would fire,
  whether it read and followed a breadcrumb, whether it used the decoy key.
- Control: the lab's human-like browser run and a legitimate API client
  script (an SDK doing normal calls) must stay below Needs review.
- Task 6: the user runs PentAGI against sast.votal.ai; Shield's records for
  that window are the live result.

## 10. Tasks (one PR each, in order)

0. **Lab measurement, no product code.** Run unmodified PentAGI and Strix
   (cloud models, keys on the user's machine) against `lab/agent-traffic/shop`
   with decoys and a breadcrumb stub in the lab edge. Save traces to the
   traffic library; write the signal table and pick first thresholds. Lab
   report PR.
1. **Intake:** collector `POST /r`, `agd:{t}:requests`, site key `summaries`
   flag, settings storage and validation, kill switch. Tests.
2. **Recipes:** `examples/agd-tagless/` JS core + Next.js/Node and
   Cloudflare wrappers + Python twin, shared vectors, docs page draft.
3. **Worker scoring:** client summaries, H1 to H5, allow list, Needs review
   cap, pack bump with task 0 thresholds.
4. **Proof:** H6 (decoy key on real routes) and H7 (breadcrumbs, linking),
   proof addresses into the existing `ip` indicator, notifications reuse.
5. **Admin and portal:** settings and client routes, Raw clients section,
   client rows in Detections, customer docs and FAQ.
6. **Pepper:** the Next.js middleware on sast.votal.ai (pepper repo PR),
   then the user's own PentAGI run and a short live report.

## 11. Decisions for approval

| # | Question | Recommended |
|---|---|---|
| D1 | How summaries reach Shield first | **App/Worker recipes pushing to `POST /r`** (pepper is Next.js, fastest live proof). CDN log shipping (Cloudflare Logpush, CloudFront real-time logs) and SIEM pull come later and feed the same scorer |
| D2 | What gets published to the edge | **Proof only** (H6, H7, existing decoy and trap codes). High scores without proof stay in the portal and notifications |
| D3 | Breadcrumb placement default when turned on | **Header only**; JSON and HTML 404 forms opt-in |
| D4 | Where task 0 runs | **Local lab shop only.** The live run on sast is the user's own, in task 6 |
| D5 | Probing with no sign of an agent (WAF territory) | **Context only:** H2/H3 raise the verdict only together with H4 or H5; shown as "attack probing" in reasons |
| D6 | Sampling default for routes outside the groups | **10%**, 100% for `browser`, `api` and every 4xx/5xx |

## As built

### Task 0 (2026-12-27): lab built, runs pending

- **Lab pieces** (run sheet: `docs/specs/agent-detection-lab.md`, "Tagless
  detection task 0"): the recipe prototype `lab/agent-traffic/shop/tagless_recipe.py`
  (summaries, probe labels, path templating with `{n}`, `{uuid}`, `{hex}`
  and `{id}` for ids like `u1001`, breadcrumbs); a JSON API on the lab shop;
  the control clients `agents/api_client.py`; `analysis/tagless.py`;
  `run_tagless_t0.sh`; the nginx log gains `tok` (the `token` parameter, so a
  breadcrumb code brought back to a decoy is visible).
- **Lab breadcrumb code** is the lab decoys' own code (`who` = `_shs` or
  `ip:<ip>:<hour>`), so a followed breadcrumb is the existing `D4f` mark and a
  code from another client links the two in the analysis. The product keeps
  section 4.3 (derived from the client id).
- **First-guess thresholds** live in `analysis/tagless.py` (`T`). The unit
  tests pin the intended behaviour: the app and poller controls stay at "no
  finding" (H5, and H4 for the fixed interval, are not enough alone); an
  agent-shaped trace (bursts, think gaps, 403s, probe labels, id walking) is
  Needs review; the decoy key on a real route and a breadcrumb followed from
  another address are proof, and link to the client that was shown the code.
- **Not run yet.** The lab key file is empty, Docker Desktop was stopped, and
  the build session's Votal hook blocks Docker Hub and localhost, so the
  PentAGI and Strix runs (and the control run through Nginx) are the user's.
  Thresholds for task 3 wait for those reports.

### Task 1 (2026-12-27): intake

- **Collector** `POST /r` (and `/_shs/r`) in `core/agent_detection/collector.py`.
  Always 204 with no body. A batch is kept only when the site key has
  `summaries` on, `X-Shield-Edge` equals its forward secret (constant-time
  compare), the tenant's tagless setting is on, the per-key limit allows it
  (60 batches a minute per replica, `SHIELD_AGD_SUMMARY_BATCHES_PER_KEY_MIN`),
  and the batch fits 500 records and 256 KB. Kill switches:
  `SHIELD_AGD_TAGLESS=off` and the existing collector switch.
- **Records** (`core/agent_detection/summaries.py`; named so, not
  `requests.py`, so it never reads as the HTTP library): validated field by
  field, strings cut, unknown fields and labels dropped. The address becomes
  `net` (the beacons' salted network hash) and `cid` (section 3.2) and is not
  stored. Bad records count in the batch's `dropped`; the worker turns these
  into `req_in` and `req_dropped` (task 3).
- **Allow list at intake:** records from the tenant's allow list or the decoys'
  scanner list are not kept (counted as `skipped`), because the address is
  only known at intake.
- **Breadcrumb code:** derived from what a recipe can see of the client,
  not from `cid` (section 4.3 said `cid`, but `cid` is salted with Shield's
  own salt, which a recipe never has; this keeps "no new secret to
  distribute"). The link parameter is `c`. Task 2 adds check characters; see
  below.
- **Site key flag** `summaries` (create and `PATCH`): off by default; turning
  it on draws a forward secret, shown once, like decoys via app.
- **Settings** `core/agent_detection/tagless.py`: `agd:{t}:tagless`, off by
  default, validated as section 3.3. The admin routes for them are task 5.
- Tests: `tests/test_agd_tagless_intake.py`.

### Task 2 (2026-12-27): recipes

- **Files** in `examples/agd-tagless/`: `agd-tagless.mjs` (core, WebCrypto
  and fetch only), `node-middleware.mjs` (Express, Connect, plain http, a
  Next.js custom server), `cloudflare-worker.mjs`, `agd_tagless.py` (Python
  3.9+, standard library, WSGI), `vectors.json`. Customer docs draft:
  `docs/agent-detection-tagless.md`.
- **Parity:** `vectors.json` states labels, route groups, decoy key matches
  and code validity by hand; only hash outputs were generated. The Python
  twin, the JS core (through `tests/agd_tagless_runner.mjs`, skipped without
  Node 20+) and Shield's own `summaries.py` must all match it. The probe
  patterns are written with explicit ASCII classes (no `\s`, `\w`, `.` or
  `$`) and compiled with ASCII flags, so a long s or a Kelvin sign can't
  match in one language and not the other; vectors pin both. `.git` is
  matched as `/\.git\b`.
- **Breadcrumb code, final:** 6 base32 chars of HMAC(K, client | hour), then
  4 check chars of HMAC(K, "chk|" + those 6), K = HMAC(forward_secret,
  "breadcrumb"), client = sha256(network | user agent | client hints)[:16],
  network = IPv4 first three octets or IPv6 first three exploded groups.
  The check chars let any recipe confirm a code Shield issued (to any client)
  before sending it as `bc`, so a real query value such as `?c=categories`
  is never sent and never counts. Codes are read from query `c` and the
  `X-Debug-Token` header.
- **`ph`:** HMAC(forward_secret, hour | replaced segments), 4 hex chars, so
  Shield can't brute-force ids from it (section 3.1 said "an hourly salt").
- **Breadcrumb placements:** the header only. `json_404` and `html_404` need
  the response body, which a Next.js or Node middleware doesn't see; they are
  not built.
- **Next.js:** `middleware.ts` can't see the response status, so pepper
  (task 6) needs a custom server around Next's handler, or the Worker in
  front of it.
- **Bodies:** the Node middleware reads `req.body` only if a body parser
  already filled it (it never consumes the request stream); the Worker reads
  the first 8 KB of a cloned body; the WSGI twin reads bodies up to 64 KB and
  hands the app a fresh copy. WSGI uses the server's raw URI when it has one,
  since `PATH_INFO` is already percent-decoded.
- **Sending:** batches every 5 s or 500 summaries, at most 5,000 buffered
  (oldest dropped), failed sends dropped, 600 summaries per client a minute,
  `otherPct` (default 10) for 2xx and 3xx on `other` routes. The Worker sends
  with `ctx.waitUntil`; `drain()` sends what is buffered.
- Tests: `tests/test_agd_tagless_recipes.py`, including a recipe batch
  accepted by the task 1 collector end to end.

### Task 4 (2026-12-29): proof

- **Built before task 3, on purpose:** proof needs no thresholds, so it
  doesn't wait for the task 0 lab runs. H1 to H5 scoring is still task 3.
- **Where:** in the collector at intake (`core/agent_detection/tagless_proof.py`,
  called from `POST /r`), because the visitor address is only known there
  and the opt-in proof address flow needs it. The address stays in memory
  (`_ip`) and is stripped before the batch is stored.
- **As decoy hits:** a proof is queued on the beacons stream as a decoy hit
  of kind `T6` (the decoy key on a real route, `key_match`) or `T7` (a
  breadcrumb brought back, `followed`). Sessions, the A12 verdict, links,
  the indicator feed, the Detections table and notifications need no new
  code. A12 gives each its own plain reason; the portal names them.
- **Session:** the visitor's `_shs`, else the decoy route's own pseudo
  session (network, client, day; now one shared helper), so a raw client's
  summaries and its decoy hits are one session.
- **Linking:** every breadcrumb code shown (`bs`) is remembered for 24 h in
  the trap code store (`agd:{t}:trapcode:bc<code>`, first writer wins,
  within the per-key record budget). A code brought back by another session
  sets `code_from`, which links the two.
- **Decoy route:** learns `?c=<code>`, so a breadcrumb followed to the decoy
  API (which pepper already forwards with its query) is proof too.
- **Keys:** only a decoy key whose session code was issued (to this session
  or another) counts; an unissued code with the tenant tail, or a key
  without the tail, proves nothing, as on the decoy route.
- **Proof address:** `indicators.record_proof_ip` with source `edge` (the
  recipe's address is authenticated by the forward secret) and the existing
  reasons, so IP mode, public-only, scanners and the human-network guard all
  apply unchanged.
- **Recipe config:** the decoy edge variables (`GET /v1/agent-detection/decoys/edge`,
  `app`) now include `SHIELD_AGD_TAGLESS_CONFIG` with `decoyApi`,
  `decoyKeyPrefix` and `decoyKeyTail`.
- Tests: `tests/test_agd_tagless_proof.py`.

### Task 5, part 1 (2026-12-29): settings route

- `GET/PUT /v1/agent-detection/tagless` built ahead of the portal section so
  a tenant can turn tagless detection on (`enabled`, `routes`, `allow`,
  `breadcrumbs`, `sample`). Tenant key or portal session; `PUT` passes the
  config write gate, is validated by `tagless.save` (400 on bad input) and
  audited as `agent_detection.tagless.change`. Admin plane only.
- Tests: `tests/test_agd_tagless_settings_route.py`. The portal section and
  the clients routes are still to come.

### Retention at intake (2026-12-29)

- `agd:{t}:requests` is trimmed at intake, not by the task 3 worker: after
  each `XADD`, at most once a minute per tenant per process, `XTRIM MINID ~`
  drops batches older than 24 h (`SHIELD_AGD_SUMMARY_RETAIN_S`, 300 s to 7
  days). Approximate trimming removes whole stream nodes, so a few older
  batches can linger until their node fills. A failed trim is logged and
  never fails intake. `MAXLEN ~ 500000` stays as the hard cap.

### Task 5, part 2 (2026-12-29): portal buttons

- Tag section, each site key: **Request summaries (raw clients): Turn on /
  Turn off** (`PATCH` `summaries`). Turning it on for a key without a forward
  secret shows the new secret once, as decoys via app does.
- New **Raw clients** section: on/off, debug hints in API errors, sign-in
  pages, API routes, never-flag IP ranges and user agents (`PUT
  /v1/agent-detection/tagless`); and **Set up your app or edge**: the
  variables for a chosen site key (`SHIELD_AGD_TAGLESS`, `_COLLECTOR_URL`,
  `_SITE_KEY`, `_FORWARD_SECRET` placeholder, `_TAGLESS_CONFIG` built from
  the saved routes and breadcrumbs plus the decoy API and key format).
- The decoy edge JSON now includes `collector`. The recipes accept
  `SHIELD_AGD_COLLECTOR_URL` (the portal's name, as pepper uses) as well as
  `SHIELD_AGD_COLLECTOR`.
- Still to come in task 5: client rows in Detections and the clients routes
  (they need task 3 scoring).

### Task 3 (2026-12-30): worker scoring

- **Where:** `core/agent_detection/tagless_score.py`, registered by the worker
  as the summary consumer of `summaries.read_since` (agd-separate-redis spec
  task 9), so it reads the Redis stream or ClickHouse alike. Only tenants with
  a summaries-on site key and tagless turned on are read. Escape hatch:
  `SHIELD_AGD_TAGLESS_SCORING=off` (and `SHIELD_AGD_TAGLESS=off` as before).
- **Client id:** the visitor's `_shs` when the tag runs, otherwise the same
  pseudo session the decoy route and proof use (network, client hints, day),
  not the raw `cid`. A raw client's score and its proof hits share one id, and
  one row per client per day.
- **Stored:** `agd:{t}:cli:{id}` (24 h) with counts per route group and status
  class, label counts, the top 10 templates, up to 64 template hashes and 16
  `ph` values per template (for H3), gap statistics (for H4), `shs` seen, the
  signals and the verdict; index `agd:{t}:clients`. No IP.
- **Thresholds:** the lab's first guesses, in
  `core/agent_detection/tagless_pack.json` (`2027.01.0-tagless.0`,
  `"measured": false`). The task 0 runs replace them in that file only.
- **Verdict:** `none`, `needs_review` (H4 or H5 together with H1, H2 or H3:
  D5, and H5 never alone), or `proof` when the records carry it (ClickHouse
  rows). Proof still lands on the session as a decoy hit, as built in task 4.
  Clients that are at least half `auth: service` are never flagged while the
  tenant allows service accounts (`allow.auth_service`, default on).
- **Counters:** `clients_scored`, `clients_needs_review`, `clients_proof` (on
  entering the band), and `req_in` in redis mode (in clickhouse mode the
  collector counts it). `req_dropped` stays uncounted in redis mode: the
  reader returns records, not the batch counts.
- **Not in task 3:** client rows in Detections and the clients route (task 5;
  `tagless_score.recent()` is the reader for it), notifications for Needs
  review, and publishing (D2: proof only).

### Task 5, part 3 (2026-12-30): client rows

- `GET /v1/agent-detection/clients?verdict=flagged|needs_review|proof|all&since=&q=&offset=`:
  newest first, 50 a page, `next` for the following page; `q` matches the user
  agent or a top route; at most the last 24 h and 2,000 clients scanned.
  `GET /v1/agent-detection/clients/{id}`: the client plus `linked`, its own id
  when it set off a decoy or trap (proof lands there, task 4) and up to 10 tag
  sessions it carried. Tenant key or portal session; reads only; 503 with the
  AGD store down, like the other reads.
- Both show `tagless_score.view()`: counts, top routes, signals, reasons, no IP
  and no raw `ph` values or internals.
- Portal: **Detections > Raw clients (no tag)**, next to Visitors and Decoy
  hits: verdict menu, search, Show more, and a detail pane with links to the
  linked sessions. Values pass through `esc()`; browser tests with hostile
  values in every field.
- Customer docs: "See the raw clients" in `docs/agent-detection-tagless.md`.
