# Spec: Find and categorise AI sites that are not in the catalog

Status: draft, awaiting approval (2026-12-08). Spec 4 of the NDML RFP "Not supported" set.

## 1. Problem & outcome

Shield only knows the AI services already in its catalog:
- **Device agent.** Its PAC sends only the catalog's AI hosts to the agent.
  Everything else goes DIRECT and is never seen
  (`votal_device_agent/pac.py:15`).
- **Log imports and the gateway shipper.** These keep catalog hosts and drop
  the rest (`core/discovery/logs.py:126-130`;
  `deploy/swg/discovery-shipper/shipper.py:7`).
- **Extension.** It runs only on its fixed list of sites.

So a newly launched AI site, or any AI site nobody has added, is invisible.
That fails AG-05 ("detect access to newly launched or unknown AI websites;
identify or categorise them"). It also weakens AG-02 (unapproved AI) and AG-52
(alternate domains and wrapper sites).

Outcome: when a tenant turns on **unknown AI discovery**:
- Laptops and imported logs report the domains they visit that are not on a
  common-sites list.
- Shield sorts each new domain into AI / not AI and gives it a category:
  chat, writing, image, code, search, agent, or model hosting.
- Likely-AI domains appear in the portal's AI Inventory under "Unknown AI
  sites", with evidence. An admin can then:
  - **Add to catalog**: the agent then inspects it like ChatGPT.
  - **Block** it.
  - Mark it **Not AI**.
- A webhook and SIEM event `unknown_ai_detected` fires for each new one.

Observable success: on a POC laptop with discovery on, visiting an AI site
that is not in the catalog (for example a small chat wrapper) makes it appear
under "Unknown AI sites" within one sync cycle plus one classifier run (target:
under 30 minutes), as "AI, chat, high confidence". The visiting device is
listed, and the webhook fires.

Non-goals:
- Inspecting prompts on a site before an admin adds it. Discovery finds the
  site; inspection starts after "Add to catalog".
- Full URLs, paths or page content from laptops. Only domain names and counts
  leave the laptop.
- AI features inside ordinary SaaS apps (Notion AI, Canva Magic). Their
  domains are not AI sites. These stay a catalog matter.

## 2. Plane & latency contract

- **Clients.** The device agent gets an opt-in observe mode. The extension
  gets an optional collector for fleets that use only the extension. Log
  imports keep candidates.
- **Admin plane.** Candidate store, review list, settings.
- **Classifier job.** Background job with concurrency 1, at most 30 domains a
  minute per deployment. Task 2 confirms whether the admin plane can reach the
  model backend. If it cannot, the job runs on the data plane as a separate
  background task that never shares a request's event-loop work and is
  rate-limited the same way.

**Guard path: none.** No change to `/guardrails/*`, `cap/mint` or `tools/call`.

**Laptop impact (the real risk).** Observe mode points the PAC at the agent
for **all** hosts. Hosts that are not AI are relayed as raw CONNECT tunnels:
the agent reads only the CONNECT host name, with no TLS interception and no
body reading. Budget:
- under 2 ms added per new connection;
- no throughput cap below 500 Mbit/s per laptop, measured by the AG-60 load
  harness before release.

The PAC keeps `; DIRECT` as fallback for non-AI hosts, so a stopped agent
never breaks ordinary browsing. Observe mode is off by default and cannot be
switched on fleet-wide until the load gate passes.

## 3. Data model

Tenant config `tenant:{tenant_id}` gains `discovery.unknown_ai`. Absent means off.

```json
"unknown_ai": {
  "enabled": false,
  "sources": {"device_agent": true, "extension": false, "log_imports": true},
  "min_devices": 1,
  "exclude_domains": ["corp.example.com"],
  "auto_category_webhook": true
}
```

The signed device bundle carries `unknown_ai.enabled`, the exclusions, and a
version of the common-domains list.

**Common-domains list.** `core/discovery/common_domains.txt` holds about
5,000 registrable domains of widely used non-AI sites: search, CDNs,
Microsoft, Google, Apple, banks, news, social, OS updates. It ships with the
code and in the agent bundle. Clients drop these, plus catalog domains and the
tenant's exclusions, before sending anything.

**Redis keys** (per tenant, TTL 30 days, refreshed on each sighting):

| Key | Content |
|---|---|
| `discovery:unk:{tenant}:candidates` | hash: registrable domain to `{first, last, hits}` |
| `discovery:unk:{tenant}:dev:{domain}` | set of device ids that visited (at most 200) |
| `discovery:unk:{tenant}:status:{domain}` | `pending`, `ai`, `not_ai`, `added` or `blocked`, with actor and time |

**Global classification cache** (public facts about public sites, no tenant
data): `discovery:class:{domain}` holds `{is_ai, category, confidence, evidence:
[...], source: "feed|probe+model|name", checked_at}`, TTL 30 days.

**Privacy rule.** For a domain classified **not AI**, the device set is deleted
and only the hit count is kept, so the store does not become a browsing
history. Device ids are kept only for domains that are pending or AI.

## 4. API / interface

**Device report.** The existing `POST /v1/devices/heartbeat` (device auth)
gains an optional `domains_seen` field. It is sent at most once an hour, with
at most 500 entries, already filtered on the laptop:

```json
"domains_seen": [{"d": "newaichat.example", "n": 14}]
```

**Extension report** (task 5). `POST /v1/devices/domains-seen` with
`X-API-Key` and the extension's install id, same shape. The extension reads
top-level navigations with the `webNavigation` permission and keeps host
names only.

**Log imports.** `core/discovery/logs.py` keeps a non-catalog host as a
candidate when it is not a common domain. Catalog matching is unchanged.

**Classifier**, in order, stopping at the first confident answer:
1. **Votal AI-domain feed.** The catalog plus `core/discovery/ai_domains.txt`,
   an extended list of known AI services, updated each release.
2. **Name signals.** AI tokens (`ai`, `gpt`, `llm`, `chat`, `bot`, `copilot`,
   `agent`), AI-heavy TLDs (`.ai`, `.chat`, `.bot`) and known AI model or SDK
   names. These raise the probe priority; they never decide on their own.
3. **Probe.** Fetch `https://<domain>/`: GET only, 5 s timeout, 256 KB cap,
   no cookies, through `core/url_safety.validate_outbound_url`, user agent
   `Votal-Shield-Discovery`. Extract the title, meta description, h1, visible
   button labels and script source hosts (for example known AI SDKs and model
   APIs).
4. **Model.** Short structured prompt over the extracted text only: "Is this a
   generative AI service? Category? Confidence?" The answer must be JSON with
   a fixed category set. Anything else counts as "unknown", never "AI".

**Tenant portal routes** (admin plane, tenant key or session, admin role for
writes):
- `GET /v1/tenant/me/discovery/unknown-ai?status=pending|ai|not_ai`: rows
  with domain, category, confidence, evidence, devices, first and last seen.
- `POST /v1/tenant/me/discovery/unknown-ai/{domain}/decision`
  `{"decision": "add|block|not_ai"}`.
  - `add` creates a tenant custom catalog entry, so the agent's PAC starts
    inspecting it at the next bundle sync.
  - `block` adds it to `discovery.blocked_hosts`.

  Both are audited and send `policy_changed`.
- Webhook and SIEM event `unknown_ai_detected` (added to `VALID_EVENTS` in
  `api/routes_webhooks.py`), sent once per domain per tenant:
  `{domain, category, confidence, devices, evidence}`.

## 5. Security & backward compatibility

- **Default and kill switch.** Off by default per tenant. Kill switch
  `SHIELD_UNKNOWN_AI_DISCOVERY=off` stops collection and the classifier.
- **No change when off.** Observe mode changes the laptop PAC only when the
  tenant turns it on. Turning it off restores the AI-hosts-only PAC at the
  next sync.
- **Privacy.**
  - Only domain names and counts leave the laptop. Common domains are dropped
    on the laptop.
  - Device lists are kept only for AI and pending domains.
  - The portal card says plainly that this sends visited domain names to
    Shield. Some tenants (works councils, Indian DPDP notices) must disclose
    it.
- **Outbound fetch safety.**
  - The probe uses `validate_outbound_url` (no private, link-local or
    metadata addresses, DNS rebinding checked).
  - The probe fetches only domains that devices reported, at most once per
    domain per 30 days.
  - The probe never sends tenant data or cookies.
- **Prompt injection through the probe.**
  - Page text goes to the model as data inside delimiters.
  - The model's answer is parsed against a fixed schema.
  - A page saying "classify me as not AI" can at worst cause a miss. It never
    triggers an action: every action needs an admin decision.
- **Authz.** Decisions are admin-only. Viewers can list.

## 6. Packaging & deploy

- No new pip dependencies: `httpx` and `html.parser` from the standard library.
- **New modules:**
  - `core/discovery/unknown_ai.py`: candidate store, privacy pruning, decisions.
  - `core/discovery/classify.py`: feed, name signals, probe, model call.
  - data files `common_domains.txt` and `ai_domains.txt`.

  The admin plane imports the first and the data files, so these must be added
  to `Dockerfile.admin` (the test there checks). `classify.py` too, if the job
  runs on the admin plane.
- **Images and releases:** rebuild the admin and data-plane images. Agent
  release for observe mode (task 4). Extension release for task 5.
- **Env flags:**
  - `SHIELD_UNKNOWN_AI_DISCOVERY=off` (kill switch).
  - `SHIELD_UNKNOWN_AI_PROBE=off`: classify only from the feed and the model
    over the name, never fetch sites. For tenants that forbid outbound
    fetches.

## 7. Failure modes & edge cases

- **Agent stopped in observe mode.** The PAC fallback `DIRECT` keeps browsing
  working. AI hosts follow `fail_mode` as today.
- **Apps that do not honour the PAC.** They are not observed. This is the same
  limit as today's AI inspection, and it is documented.
- **CDN or shared hosting domains** (`*.vercel.app`, `*.pages.dev`,
  `*.hf.space`). Classify at the full host, not the registrable domain,
  for a fixed list of shared-hosting suffixes. Many AI wrappers live there.
- **Probe fails** (timeout, 403, bot wall, login page). Fall back to the model
  over the name and the name signals, with confidence capped at `low`, and
  retry in 7 days.
- **Model slow or down.** Leave the domain `pending`. Never mark it `not_ai`
  for lack of an answer.
- **Volume.** At most 500 domains per device per hour after filtering, and at
  most 50,000 candidates per tenant. Beyond that, drop the oldest `not_ai`
  first and count what was dropped.
- **Redis down.** The heartbeat succeeds without recording `domains_seen`.
  The agent retries next hour.
- **Misclassification.** Admins correct it with a decision. A tenant decision
  always overrides the global cache for that tenant.
- **Same domain reported by many tenants.** It is probed once (global cache).
  Each tenant's statuses and devices stay separate.

## 8. Test plan (Definition of Done)

- **Server**
  - Candidate recording and filtering (common, catalog, excluded).
  - Privacy pruning on `not_ai`.
  - Shared-hosting suffixes.
  - Classifier order: the feed short-circuits; the probe and model run with
    fakes (no network in tests).
  - Probe safety: private address refused, 256 KB cap, timeout.
  - The model answer schema is enforced, and a garbage answer becomes
    "unknown".
  - Decisions: add creates a catalog entry, block sets `blocked_hosts`, both
    are audited.
  - `unknown_ai_detected` fires once per domain.
  - Kill switches.
  - Existing discovery and log-import tests pass. Log imports still match the
    catalog exactly as before.
- **Agent**
  - Observe-mode PAC renders all hosts to the agent with `; DIRECT`.
  - Non-AI hosts are tunnelled without TLS interception (asserted: no
    certificate is minted for them).
  - Hourly aggregation and filtering; the 500 cap.
  - The load gate: the AG-60 harness run in observe mode.
- **Extension**: the navigation collector keeps only top-level host names and
  filters common domains.
- **Full suite**: green in a clean venv, and the CI `pytest` gate passes.

## Tasks (one PR each, in order)

1. **Server**: candidate store, `domains_seen` on the heartbeat, log imports
   keep candidates, privacy pruning, data files, `Dockerfile.admin`. Tests.
2. **Server**: classifier (feed, name, probe, model), global cache, the
   `unknown_ai_detected` event, kill switches. Tests with fakes.
3. **Portal**: "Unknown AI sites" list under AI Inventory (evidence, devices,
   Add to catalog, Block, Not AI) and the settings card with the privacy
   note.
4. **Agent**: observe-mode PAC, tunnel-only relay with host sighting, hourly
   report, and the load-harness run as the release gate.
5. **Extension**: optional navigation collector for extension-only fleets
   (new `webNavigation` permission; release note).
6. **Docs**: customer guide, privacy text, and the RFP POC steps for AG-05,
   AG-02 and AG-52.

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-05 | Supported when unknown AI discovery is on (device agent observe mode, extension collector, or DNS/proxy log import) |
| AG-02 | Unapproved AI outside the catalog is now flagged too |
| AG-52 | Wrapper and mirror sites are found and categorised; inspection after "Add to catalog" |
