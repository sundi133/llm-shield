# Spec: Know Your Agent (verified agents, delegated by a person, governed at the edge)

Status: **APPROVED 2026-12-25** with the recommended answer to every section 11
decision. Task 1 built 2026-12-25 on `spec/know-your-agent`: `core/kya/`
(`registry.py`, `verify.py`), `collector.stamp_signature`, the worker's
operator refresh, `tests/test_kya_verify.py`. See "As built" at the end.
Builds on: `docs/specs/agent-impersonation-defense.md` (section 2.5, signed
agents; task 1, declared agents), `docs/specs/agent-detection-collector-hardening.md`
(signed forwarding, verified people), `docs/specs/workload-authz-grant.md`
(Shield's token endpoint, JWKS), `docs/specs/agent-cert-identity.md`
(enterprise agent identity), `lab/agent-traffic/edge/webbotauth.py` (a working
Web Bot Auth signer and verifier).

![Know Your Agent: signed agents, a person's grant, your policy at your edge](assets/know-your-agent/flow.png)

## 0. In plain words

Soon most AI agents on a website won't be attackers. They'll be **people's
own assistants** shopping, booking and filling in forms for them. Today a
site can only choose between blocking them all (and losing customers) or
letting them all in (and letting fraud in too).

Know Your Agent lets a site answer three questions about every agent, and
act on the answers:

1. **Who runs this agent?** The agent signs its requests with its operator's
   key: the open Web Bot Auth standard, used by ChatGPT's agent and others.
   We check the signature. Someone who only *claims* to be ChatGPT gets
   caught instead of waved through.
2. **Who sent it?** A person links their assistant to their account once,
   through the site's own login, and says what it may do ("buy up to $200 a
   day, for 30 days"). The agent then carries a short-lived pass that proves
   it.
3. **What may it do here?** The site sets a policy per operator: let it in,
   send it to an agent lane with limits, ask the person to confirm, or
   block. The site's own CDN applies it, so Shield is never in the way.

Everything else, unsigned or forged agents, still goes through today's
detection.

The same keys work the other way round too. A Shield customer's **own**
agents can carry a Votal-issued identity when they visit other sites.

## 1. Problem & outcome

### 1.1 Problem

**A hole in detection today: claims are trusted.**

`scoring.declared()` labels a session "declared" when it sends a
`Signature-Agent` header, or a user agent token from the pack (Google
Antigravity). It does this with `verified: False` and never checks the claim.
The worker then leaves declared sessions out of:
- the IP indicators (`worker.py` around line 314);
- the session and client indicators (around line 370: "declared agents are
  the edge's call");
- fleets (around line 396).

So an attacker who adds `Signature-Agent: "https://chatgpt.com"`, or puts
`Antigravity/` in its user agent, escapes fleets and every indicator.
Almost no customer edge verifies Web Bot Auth, so "the edge's call" is in
practice "nobody's call".

**No way to tell a person's assistant from a fraud bot.** Both drive real
browsers. Detection can say "this is an AI agent", but not whether a real
customer sent it. So today's only choices are challenge everyone or let
everyone through.

**No way for a site to set rules for agents.** No policy per operator,
nothing tying an agent to the person who sent it, no limits ("$200 a day"),
no view of which agents act for whom.

**Our own enterprise customers' agents are anonymous on other sites.**
Shield issues identities to enterprise agents for MCP and tools
(`agent-cert-identity`, `workload-authz-grant`), but those identities mean
nothing to a website the agent visits.

### 1.2 What exists elsewhere (be honest about novelty)

Pieces exist on their own:
- **Web Bot Auth:** an IETF draft for agent signatures, and some CDNs verify
  it for their verified-bot programmes.
- **Payment-network programmes** for agent payments, and **agentic commerce
  protocols** (OpenAI with Stripe, Google) for delegated payments.
- **Identity vendors** offering agent auth inside their own apps.

Our angle: **one product where a site verifies agents, ties them to a person,
sets its policy, enforces at its own edge, and keeps today's detection for
everyone else**, plus the enterprise side issuing identities for its own
agents. We should check the competitive picture before claiming "first" in
any customer material. We interoperate with the standards above rather than
invent our own.

### 1.3 Outcome

| Phase | A site can | Observable |
|---|---|---|
| 1. Verify | Tell signed agents from forged ones. Forged claims become evidence, not a pass | Detections show "Verified agent: ChatGPT agent" or "Claims to be ChatGPT agent, signature invalid". Unverified claims no longer escape indicators |
| 2. Govern | Set an action per operator, applied by its own edge | The feed carries operator keys and the policy. The edge verifies locally and sends `X-KYA-*` headers to the app. An **Agents** page shows traffic per operator |
| 3. Delegate | Let a person link their assistant with limits | A grant made through the site's own login. The agent carries a 15-minute token bound to its key. The app reads who sent it, what it may do and what is left |
| 4. Bridge | Give its own agents a verifiable identity on other sites | Votal hosts a key directory per tenant; the kill switch revokes it |

**Non-goals (this spec):**
- **A Shield-hosted agent lane** (an MCP or API endpoint per site). v1 routes
  with headers and the app decides. A later spec can add it.
- **Moving money.** We never hold or move funds. Payment mandates from the
  agentic commerce protocols can be *accepted as evidence* in a later spec.
- **Shield-hosted passkeys for the site.** A passkey is bound to the site's
  own domain and its own user database. Step-up and consent use the site's
  login; Shield receives the outcome.
- **Sharing data across customers.** A separate, opt-in spec.
- **Any red-team or traffic-generation tooling.**

## 2. Plane & latency contract

- **Shield is never in the request path.**
  - The customer's edge verifies signatures and tokens **locally**, with keys
    and policy pulled from the feed every 60 s, as the indicator feed works
    today.
  - Edges that can't verify (plain nginx) verify in the app with the
    reference snippet, still with no Shield call.
- **Collector** (`agd-collector`, admin image, public): verifies Web Bot Auth
  on the requests it already receives (reports, layout, decoys), and stamps
  the result. About 50 microseconds per Ed25519 check, only on requests that
  carry a signature.
- **Scoring worker** (`agd-worker`):
  - refreshes operator key directories every hour;
  - applies the new rule for declared agents;
  - adds the forged-identity signal.
- **Admin plane** (`admin_app.py`): operators, policy, grants and the Agents
  page. The token exchange uses the existing OAuth token endpoint
  (`api/routes_oauth.py`, on both planes) and JWKS.
- **Data plane guard path: untouched.** Off hot path, no guarded-traffic
  impact: nothing touches `/guardrails/*`, `cap/mint` or `tools/call`.
- **Token exchange latency** (an agent getting a 15-minute token): one call
  per agent per 15 minutes, to the token endpoint, never per page request.

## 3. Data model

New package `core/kya/` (registry, verify, policy, grants). Configuration
lives in the main Redis. High-volume data uses agent detection's data Redis
when `SHIELD_AGD_REDIS_URL` is set (collector hardening P1), otherwise the
shared Redis.

### 3.1 Operator registry

| Key | Shape | TTL |
|---|---|---|
| `kya:operators` | hash, directory origin -> `{name, origin, added_by: "votal" or tenant, status}` | none (config) |
| `kya:opkeys:{origin}` | JSON `{keys: {kid: jwk}, fetched, etag, error}` | 48 h, refreshed hourly |
| `kya:{t}:operators` | hash, the tenant's own additions (same shape) | none |

- **Seed list:** operators observed signing in our lab. ChatGPT agent signs
  as `https://chatgpt.com` (`scoring._sig_name`'s example). Each origin is
  confirmed by fetching its directory before it is seeded. More are added as
  operators publish.
- **Fetching:** `GET {origin}/.well-known/http-message-signatures-directory`:
  - https only, public addresses only (`core/url_safety.py`, as #679);
  - 64 KB cap, 5 s timeout;
  - Ed25519 JWKs only, `kid` is the RFC 7638 thumbprint.
- **When a fetch fails,** the last good keys stay usable until their 48 h
  TTL, and the error is shown in the portal.

### 3.2 Agent policy (per tenant)

`kya:{t}:policy`, JSON:

```json
{
  "default_verified": "allow",
  "operators": {"https://chatgpt.com": {"action": "agent_lane", "require_grant_for": ["checkout", "account"]}},
  "unverified_claim": "detect",
  "forged": "challenge",
  "action_paths": {"checkout": ["/checkout*", "/api/orders*"], "account": ["/account*"]}
}
```

- **Actions:**
  - `allow`: pass, with headers;
  - `agent_lane`: pass with headers that mark it for the app's agent
    handling;
  - `limit`: `agent_lane` plus a per-operator request budget at the edge;
  - `challenge`: the site's own step-up URL;
  - `block`.
- **`require_grant_for`** lists action groups that need a person's grant
  (3.4). Without one, the edge answers `401` with a consent pointer (4.3).

### 3.3 What the collector stamps (no new keys)

The request block gains `sig`:

```
{agent: "<origin>", verified: true | false, reason: "ok" | "bad_signature" | "unknown_key" | "expired" | "unknown_operator" | "no_signature_input"}
```

- **Authority:** the Host the request was sent to (a direct report to the
  collector). The site's host as the edge reports it (`X-Shield-Host`, set by
  the forwarding recipes, else `X-Forwarded-Host`) is also tried, but only
  when the request
  came through the key's edge or app (edge secret, or app-signed visitor)
  **and** it names one of the key's own origins. Otherwise anyone could
  replay a signature an operator made for their own site by naming that
  site.
- **Both `Signature-Agent` forms** are accepted, as in the lab verifier.
- **Not stored:** the signature itself.

### 3.4 Grants (a person links an assistant)

| Key | Shape | TTL |
|---|---|---|
| `kya:{t}:grant:{grant_id}` | JSON `{user_ref, operator, jkt, scopes, limits, created, expires, revoked}` | until `expires` (at most 90 days) |
| `kya:{t}:grants_by_user:{user_ref}` | set of grant ids | same |
| `kya:{t}:usage:{grant_id}:{day}` | counter, the amount used | 48 h |
| `kya:{t}:codes:{code}` | one-time code -> grant id | 5 min |

- **`user_ref`** is the site's own opaque id for the person (its user id or a
  hash of it). Shield never needs an email or a name.
- **`jkt`** is the thumbprint of the operator key the grant is bound to.
- **`scopes`** are the site's action groups, for example `["browse",
  "cart", "checkout"]`.
- **`limits`** looks like `{"checkout": {"max_amount": 200, "currency":
  "USD", "per": "day"}}`.

**Access token** (JWT from the existing token endpoint, signed with Shield's
JWKS):
- `iss` = `<shield>/kya/{t}`;
- `sub` = `user_ref`;
- `act` = `{"sub": operator}` (RFC 8693);
- `cnf` = `{"jkt": "<operator key thumbprint>"}` (RFC 7800);
- `scope`, `limits`, `grant_id`;
- `exp` = 15 minutes.

The edge or app checks that `cnf.jkt` equals the key that signed the
request, so a stolen token is useless without the operator's private key.

### 3.5 Votal-issued identity for a tenant's own agents (phase 4)

| Key | Shape |
|---|---|
| `kya:{t}:own_keys` | hash, `kid` -> `{jwk, agent_id, created, revoked}`; private keys never stored by Shield (the agent generates its key, Shield records the public half) |

Votal serves `https://<collector host>/kya/{t}/.well-known/http-message-signatures-directory`
from it, cached for 60 s. Revoking an agent, or the existing agent kill
switch, removes its key at the next refresh.

### 3.6 The feed carries keys and policy

`GET /v1/agent-detection/indicators?format=json` gains an `agents` block:
- `operators` (origin -> keys);
- the tenant's `policy`;
- `grant_jwks` (the public keys that sign access tokens).

The ETag covers it. The nginx format is unchanged (nginx can't verify
Ed25519 without njs); those customers use the njs or app recipe.

### Tenant scoping

Policy, grants, usage and own keys are under `kya:{t}:`. Operator keys are
global (public data). A grant is only ever issued by, verified for and
revoked by its own tenant: the token's `iss` names the tenant, and every
check compares it.

## 4. API / interface

### 4.1 Admin plane (tenant key or portal session; writes pass the config write gate and are audited)

| Method | Path | Purpose |
|---|---|---|
| GET / PUT | `/v1/kya/policy` | read or set the policy (3.2); validated, `400` with a reason |
| GET | `/v1/kya/operators` | Votal's and the tenant's operators, key status, last fetch, error |
| POST / DELETE | `/v1/kya/operators[/{origin}]` | add or remove a tenant operator (https, fetched once to check) |
| GET | `/v1/kya/agents?since=` | the Agents page: verified, unverified and forged traffic per operator, from session stamps |
| GET / DELETE | `/v1/kya/grants[?user_ref=]`, `/v1/kya/grants/{id}` | list or revoke grants |

### 4.2 Server-to-server (the site's backend, with a write-only KYA token, `X-Shield-KYA-Token`, like the feed and confirm tokens)

| Method | Path | Request | Answer |
|---|---|---|---|
| POST | `/v1/kya/grants` | `{user_ref, operator, jkt, scopes, limits, days, redirect_uri}` after the person approves on the site | `201 {grant_id, code, redirect}` (`code` lasts 5 minutes, one use) |
| POST | `/v1/kya/usage` | `{grant_id, scope, amount}` before a limited action | `200 {remaining}` or `409 {remaining}` when over the limit |
| POST | `/v1/kya/grants/{id}/revoke` | | `200` |

### 4.3 The agent's side (public, standards based)

- **Asking for consent:** for a path in `require_grant_for` without a valid
  token, the edge or app answers `401` with
  `WWW-Authenticate: KYA consent="https://<site>/<consent page>?operator=...&jkt=...&scope=..."`.
  The agent shows that link to its person.
- **Consent:** the site's own page (its login, preferably a passkey). Shield
  ships an embeddable widget that shows the operator, the scopes and limit
  inputs, and calls the site's backend, which calls `POST /v1/kya/grants`.
  The browser then goes to the agent's `redirect_uri` with the code.
- **Token:** `POST /oauth/token` with
  `grant_type=urn:votal:kya:code` (or `refresh`), `code`, and the request
  signed with the operator key (Web Bot Auth). The answer is an access token
  (3.4), valid 15 minutes, renewable until the grant expires or is revoked.
- **Use:** `Authorization: KYA <access token>` alongside the Web Bot Auth
  signature on each request.
- **JWKS:** the existing `/oauth/jwks`.

### 4.4 What the edge sends to the app (after local verification)

```
X-KYA-Agent: verified; operator="https://chatgpt.com"; kid="..."
X-KYA-Grant: user="<user_ref>"; scope="browse cart checkout"; grant="<id>"   (only with a valid token)
X-KYA-Action: agent_lane
```

The edge **strips** any `X-KYA-*` headers that arrive from the internet, so
the app can trust them. Recipes are given for Cloudflare Workers, nginx with
njs, Lambda@Edge and Fastly Compute, plus a Python and a Node snippet for
apps behind plain nginx.

### 4.5 Portal

- **Agents & Tools, then Know Your Agent:**
  - an **Agents** tab: traffic per operator (verified, unverified, forged),
    actions taken, top paths;
  - a **Policy** tab: per-operator actions and action groups, written in
    plain words;
  - **Grants:** who linked which assistant, scopes, limits, usage, revoke;
  - **Your agents** (phase 4): keys and the directory URL.
- **Detections** show the stamp in plain words: "Verified agent: ChatGPT
  agent (OpenAI)" or "Claims to be ChatGPT agent; the signature didn't check
  out".

## 5. Security & backward compatibility

- **The phase 1 fix changes behaviour.**
  - Only `sig.verified = true` exempts a session from fleets and indicators.
  - A user agent token, or an unverified `Signature-Agent`, is shown as a
    label ("says it is X, unverified") and scored like any other session.
  - A **forged** claim (a signature present but invalid, unknown key or
    expired) adds a new signal, **A14, forged identity**, at a weight set in
    the pack (proposed 0.7: strong, but not proof).
  - **Escape hatch:** `SHIELD_KYA_TRUST_DECLARED=on` restores today's
    exemption. A migration note goes in the integration guide and the
    release notes.
- **Defaults for phases 2 to 4:** no policy means today's behaviour (the
  feed's `agents` block carries keys and an empty policy). Grants exist only
  when a site turns them on and calls the API.
- **Token binding:** an access token is useless without the operator's
  private key (`cnf.jkt`). It lives 15 minutes, and a revoked grant mints no
  new ones.
- **Header trust:** recipes strip inbound `X-KYA-*` headers. A test checks
  every recipe.
- **Operator keys:** fetched only over https from public addresses, with
  size and time caps (SSRF-safe). A changed key set is logged. A tenant can
  pin or remove an operator.
- **Privacy:** `user_ref` is the site's opaque id. No email, name or payment
  data reaches Shield. Usage counts are amounts only.
- **What a malicious caller can't do:**
  - escape detection by *claiming* an identity;
  - use a stolen token without the operator key;
  - mint a grant without the site's backend token;
  - see another tenant's policy, grants or agents.
- **What it can still do:**
  - an operator's compromised key passes until the operator rotates it
    (tenants can remove that operator);
  - a person can grant too much (the site's consent page sets the
    defaults).

## 6. Packaging & deploy

- **Dependencies:** none new. `cryptography` and `PyJWT[crypto]` are already
  in `requirements.txt` and `requirements-admin.txt`; `requirements-test.txt`
  includes `requirements.txt`.
- **`Dockerfile.admin`:** add `COPY core/kya/ core/kya/` in the first PR that
  creates the package. The admin app, collector and worker all import it.
  `tests/test_admin_dockerfile_imports.py` enforces this.
- **Env flags:**
  - `SHIELD_KYA` (on; off hides the routes and leaves the feed block empty);
  - `SHIELD_KYA_TRUST_DECLARED` (off, the escape hatch);
  - `SHIELD_KYA_OPERATOR_REFRESH_S` (3600).
- **Deploy order:** collector and worker (phase 1), then admin (phases 2 and
  3), then recipes in the docs. Railway auto-deploys from main.
- **Docs:**
  - `docs/agent-detection-integration.md`: a "Signed agents" section
    replaces "What comes next"; the migration note;
  - a new `docs/know-your-agent.md`: the site guide, recipes and the
    consent widget.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Operator directory unreachable | Last good keys for 48 h; error on the portal; after that its signatures read `unknown_key` (treated as unverified, not forged, so a directory outage doesn't accuse an operator) |
| Operator rotates keys | Picked up at the next hourly refresh. Signatures with the new `kid` before then read `unknown_key`, which is unverified, not forged |
| Clock skew on signatures | 60 s window, as the lab verifier |
| Both `Signature-Agent` forms | Both accepted |
| Signature covers a different authority (sent to the collector host) | The collector verifies against the site's origin. If that fails, the reason is `bad_signature`, but **A14 is only added when the authority matched**, so routing quirks never accuse |
| A legitimate agent misconfigured (bad signature) | A14 is strong but not proof. Policy `forged: challenge` (default), not block |
| Grant expired or revoked mid-task | The next token request fails; the edge answers `401` with the consent pointer; at most 15 minutes of tail |
| Usage call fails (Shield unreachable) | The snippet fails **closed** for limited actions (the agent is asked to retry), and open for everything else. Stated in the recipe |
| Same person, several assistants | Several grants, listed per `user_ref` |
| A token presented with no signature | Rejected: `cnf` can't be checked |
| Huge policy or many operators | Policy at most 64 KB, 200 operators per tenant |
| Redis down | Edges keep the last feed (the ETag holds); token issue fails `503`; detection as today |

## 8. Test plan (Definition of Done)

Reuse the lab signer and verifier (`lab/agent-traffic/edge/webbotauth.py`) as
the test fixture for signatures.

- **Phase 1:**
  - valid signature means `verified`;
  - bad signature, unknown key, expired, unknown operator and no
    `Signature-Input` each give the right reason;
  - both header forms;
  - only verified sessions are left out of fleets and every indicator type;
  - an unverified claim and a UA token are scored like anyone else;
  - A14 is added only for forged claims with a matching authority;
  - `SHIELD_KYA_TRUST_DECLARED=on` restores today's behaviour exactly;
  - Detections wording is right.
- **Registry:**
  - fetch with the SSRF guard (private address refused, http refused, over
    64 KB refused);
  - last good keys kept for 48 h;
  - thumbprints checked.
- **Policy and feed:**
  - validation (`400` reasons);
  - the `agents` block in the JSON feed, with an ETag change on a policy
    edit;
  - each recipe verifies the lab's signed request, strips inbound `X-KYA-*`
    and emits the right headers. Tested by running the recipe's logic (njs
    and Worker code under Node in CI, where Node is available; otherwise its
    Python twin, with a parity test).
- **Grants:**
  - code flow end to end with the existing token endpoint;
  - one-use code, 5 minute expiry;
  - token `cnf.jkt` bound: a token with another key fails;
  - 15 minute expiry; revoke stops refresh;
  - usage `409` over the limit, day rollover;
  - cross-tenant refusal everywhere;
  - the write-only KYA token is refused on other routes.
- **Phase 4:** the directory serves the tenant's public keys; revoke and the
  kill switch remove them within 60 s; private keys are never accepted.
- **Portal:** every new pane escapes hostile values (added to the existing
  hostile-values parametrize).
- **Packaging:** the Dockerfile import test passes with `core/kya/`.
- Full suite green in a clean venv; CI `pytest` gate passes.

## 9. Measuring it

Before any customer claim, the lab's agent-traffic harness runs signed
agents (lab operators), forged claims and unsigned agents, against human
controls, and reports:
- verified agents let through;
- forged claims caught;
- unverified claims no longer exempt;
- people wrongly affected (must be 0).

No rates are quoted before that run.

## 10. Tasks (one PR each, in order)

| # | Task | Plane | Changes defaults? |
|---|---|---|---|
| 1 | `core/kya/registry.py` + `verify.py`: operator registry, SSRF-safe hourly fetch, collector stamps `sig` on reports, layout and decoys | collector, worker | no |
| 2 | **Close the hole:** only verified identities are exempt; unverified claims are labels; A14 forged identity; Detections wording; `SHIELD_KYA_TRUST_DECLARED` escape hatch; migration note | worker, admin, docs | **yes** (security fix, escape hatch) |
| 3 | Policy: `kya:{t}:policy`, routes, validation, the feed's `agents` block, recipes (Cloudflare Worker, njs, Lambda@Edge, Fastly, app snippets), header stripping | admin, docs | no (empty policy) |
| 4 | Portal: Know Your Agent with the Agents and Policy tabs | admin | no |
| 5 | Grants: KYA backend token, `POST /v1/kya/grants`, code flow on the existing token endpoint, bound access tokens, JWKS in the feed, usage API, revoke | admin (token endpoint on both planes) | no |
| 6 | Consent widget and Grants tab, `docs/know-your-agent.md` | admin, docs | no |
| 7 | Your agents: register public keys, the hosted directory, revoke and the kill switch | admin, collector | no |
| 8 | Lab measurement (section 9) and a customer FAQ | lab, docs | no |

Tasks 1 and 2 close a real hole and are worth doing even if the rest waits.

## 11. Decisions for approval

| # | Decision | Recommended |
|---|---|---|
| D1 | Phase 1 default | **Only verified identities are exempt, on by default** (a security fix), with `SHIELD_KYA_TRUST_DECLARED=on` as the escape hatch. Alternative: shadow first |
| D2 | A14 forged identity weight | **0.7** (strong, not proof), tuned by the lab run |
| D3 | Default action for forged claims | **Challenge** (the site's step-up), not block |
| D4 | Where verification happens | **The customer's edge, or their app, from the feed.** Shield never in the path. Alternative: a Shield verify endpoint for edges that can't (puts us in the path; not recommended) |
| D5 | Grant token lifetime | **15 minute access tokens**, grants up to 90 days |
| D6 | Limit check when Shield is unreachable | **Fail closed for limited actions only** |
| D7 | Phase 4 key custody | **The agent generates its key; Shield stores only the public half** |

## As built

### Task 1 (2026-12-25)

- **`core/kya/registry.py`:**
  - seed list `SEED_OPERATORS` (`https://chatgpt.com`), plus
    `SHIELD_KYA_OPERATORS` (comma-separated origins), plus the `kya:operators`
    hash;
  - `refresh_one` / `refresh_all`: https only, `core/url_safety.py` before
    dialing, no redirects, 64 KB, 5 s, Ed25519 keys indexed by thumbprint,
    last good keys kept 48 h, the error recorded (type only for network
    errors);
  - `maybe_refresh`: one replica per interval via `kya:refresh_lock` (SET NX),
    in a background thread;
  - `snapshot`: process-local, re-read at most once a minute; `status` for
    the portal (task 4).
- **`core/kya/verify.py`:** RFC 9421 with Ed25519 and `tag="web-bot-auth"`;
  both Signature-Agent forms; picks the Web Bot Auth signature among
  several; components `@authority`, `@method`, `@path`, `@query`, `@scheme`,
  `@target-uri`, `signature-agent` and plain headers; reasons as in 3.3 plus
  `unsupported`.
- **Collector:** `stamp_signature` on reports (`/b`), canaries (`/v`) and
  decoys. Layout requests (`/t`) store no entry, so they get no stamp. The
  stamp adds `verified`, `reason`, `operator` and `name` to the existing
  `sig` claim. Any error leaves the claim unverified and the answer
  unchanged.
- **Sessions:** `sig_status` (a verified stamp wins). `declared()` reports
  `verified` and `reason`. **Behaviour is unchanged in task 1:** declared
  sessions are still exempt whether verified or not; task 2 changes that.
- **Worker:** `_refresh_operators()` at the start of each cycle.
- **Not confirmed from the build machine:** whether `https://chatgpt.com`
  serves a directory today (the local network policy blocked the fetch). A
  seeded operator verifies nothing until its directory is fetched and holds
  Ed25519 keys. `GET` of the operator status after deploy shows it (task 4
  adds the portal view; until then, the worker log line
  `kya directory <origin>: <error>`).
- **Tenant operators** (`kya:{t}:operators`) and their routes move to task 3
  with the other `/v1/kya` routes.
- **Open for task 7:** `registry.normalize_origin` accepts only root origins
  (the directory at `/.well-known/...`), as the Web Bot Auth draft places
  it. The Votal-hosted directory in 3.5 (`/kya/{t}/.well-known/...`) then
  needs either a per-tenant host (`{t}.agents.votal.ai`) or path support in
  the registry. Decide in task 7.

### Task 2 (2026-12-26)

- **Only verified agents are exempt.** `scoring.exempt(verdict)` replaces
  every `verdict.declared` check:
  - the worker's IP indicators, session and client indicators, fleets and
    proven-visit publishing;
  - notifications (`include_declared` now means "include verified agents";
    the portal label says so).
- **A14 forged identity**, pack `2026.12.26-kya.1`, weight 0.7: alone it
  gives Needs review (0.7, grey), never Likely AI agent and never proof. The
  legacy pack has no A14.
- **Narrower than section 5 first said**, following section 7: A14 fires only
  for `bad_signature`. `unknown_key` (rotation not yet fetched), `expired` and
  the new `host_unconfirmed` leave the claim unverified, never accused.
- **`host_unconfirmed`** (new reason): `verify.check(..., unconfirmed=...)`
  also tries the site key's own origin hosts, for diagnosis only. A
  signature valid only there, on a request that didn't prove it came
  through the edge, is a routing gap (a forwarding rule without
  `X-Shield-Host`, or the older recipe that strips `/_shs/`). It is not a
  forgery and never verifies. `bad_signature` now means valid for neither the
  collector nor any of the site's hosts: made for another site, or not with
  the operator's key.
- **Sessions** keep every stamped reason in `sig_reasons` (up to 8); a
  verified stamp anywhere in the session wins.
- **Escape hatch:** `SHIELD_KYA_TRUST_DECLARED=on` restores the task 1
  behaviour exactly (any declared agent exempt, no A14). The migration note
  is in `docs/agent-detection-integration.md` ("Change on upgrade").

### Task 3 (2026-12-26)

- **Policy** (`core/kya/policy.py`, `kya:{t}:policy` as
  `{policy, updated_by, updated_at}`):
  - fields as 3.2, plus `challenge_url` (the step-up page `challenge` needs)
    and `consent_url` (for task 5);
  - `per_minute` goes with `limit` (per operator; per edge instance, so
    approximate);
  - claim actions are `detect | challenge | block`;
  - `forged` defaults to `challenge` only when `challenge_url` is set,
    otherwise `detect`. That keeps a policy with no step-up page valid, and
    D3 applies once there is one.
- **`require_grant_for` is refused until task 5**, because without grants it
  would lock every agent out of the group. The recipes already implement the
  `401` with `WWW-Authenticate: KYA consent=...`, tested against hand-built
  policies, so task 5 only lifts the validation and adds the token check.
- **Routes** (`api/routes_kya.py`, admin plane):
  - `GET | PUT | DELETE /v1/kya/policy`; `DELETE` (back to no policy) is new;
  - `GET | POST /v1/kya/operators` and `DELETE /v1/kya/operators/{origin}`;
    the origin may omit `https://`, since proxies fold `//`.
  - Writes pass `require_config_write` and are audited (`kya.policy.update`
    with field names only, `kya.policy.clear`, `kya.operator.add | remove`).
  - `/v1/kya/agents` moves to task 4 with the Agents tab.
- **Tenant operators:**
  - stored in `kya:{t}:operators`; Votal's are opted out with
    `status: "removed"`;
  - a new hash `kya:extra_origins` (origin -> tenants) lets the worker
    refresh tenant origins;
  - an add fetches the directory once and refuses an origin with no keys;
  - at most 200 per tenant.
- **Per-tenant snapshot:** the collector verifies with
  `registry.tenant_snapshot(tenant)`, cached 60 s per tenant and dropped on a
  change.
- **Feed:** JSON carries `agents: {operators: {origin: {name, keys}},
  policy, grant_jwks: {keys: []}}`, and the ETag covers it. The kill switch
  (paused) and `SHIELD_KYA=off` empty the policy, so the edge only labels.
  CSV and nginx formats are unchanged.
- **Recipes** in `examples/kya-edge/`:
  - a shared JS core `kya-edge.mjs` (WebCrypto Ed25519, with a NODE-ED25519
    fallback for older Workers);
  - `cloudflare-worker.mjs`, `lambda-edge.mjs` and `node-middleware.mjs`;
  - the Python twin `kya_edge.py` (WSGI middleware plus `decide()`).
  - All strip inbound `X-KYA-*`, poll the feed at most once a minute with its
    ETag, keep the last feed, and fail open.
  - Another HTTP signature without `Signature-Agent` or a web-bot-auth tag is
    not a claim, so `unverified_claim: block` never hits unrelated signed
    traffic.
- **Not built: nginx njs and Fastly Compute recipes.** Neither runtime
  could be run here to confirm Ed25519 support in its WebCrypto. They are a
  follow-up; plain nginx sites use the Node or Python app recipe.
- **Tests:**
  - `tests/test_kya_policy.py`: validation, routes, write gate, tenant
    isolation, operators, snapshot and the feed block;
  - `tests/test_kya_edge_recipes.py`: 17 signed vectors through the Python
    twin and, with Node 20+, the JS core, which must match; each wrapper
    strips and forwards;
  - two collector tests in `tests/test_kya_verify.py`.
- **Docs:** `docs/know-your-agent.md` (policy, operators, recipes, FAQ),
  linked from the integration guide.

### Task 4 (2026-12-26)

- **Where:** a "Signed agents" section of the AI Agent Detection page,
  with Agents, Policy and Companies views, instead of a new "Agents &
  Tools" pane. It shares the feed token, enforcement and detections with
  that page, so it stays in one place. Grants and Your agents (tasks 6 and
  7) add views there.
- **`GET /v1/kya/agents?since=`** (admin plane):
  - per operator, counts of verified, claimed (unverified) and forged
    sessions, reasons, the top 5 pages, 5 sample sessions, and what the
    policy tells the edge (`policy_action`, `per_minute`);
  - user-agent-only claims are listed as `by: "ua"`;
  - read from the latest 2000 stored sessions.
- **Last 24 hours only:** detection keeps sessions for
  `SESSION_TTL_S` = 24 h, so `?days=` was dropped. Longer history needs
  per-operator daily counters written by the worker (follow-up).
- **"Actions taken" from 4.5 is not shown.** The edge decides locally and
  reports nothing back, so the view shows the policy's action for each
  company instead, and says so.
- **Policy form:**
  - writes `default_verified` (limit not offered), `unverified_claim`,
    `forged`, `challenge_url` and per-company action / `per_minute`;
  - keeps any `action_paths` and `consent_url` already stored;
  - Remove policy calls `DELETE`;
  - validation errors from the API show as toasts.
- **Companies:** add (POST), Remove or Stop trusting (DELETE, origin
  without `https://`), Trust again (POST).
- **Tests:**
  - 3 API tests in `tests/test_kya_policy.py`;
  - in `tests/test_agent_detection_portal_browser.py`: the hostile-values
    parametrize gains `agents`, hostile values in all three views, the plain
    words, what Save sends, and the company buttons.
