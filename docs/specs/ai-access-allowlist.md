# Spec: approved AI services only (allow-list mode)

Status: drafted 2026-12-07 for NDML. Branch `spec/ai-access-allowlist`.

## 1. Problem & outcome

NDML wants ChatGPT to be the only AI service on managed laptops. Every other AI
website (Gemini, Claude, Perplexity, Grok, DeepSeek and so on) must not open, and if one
opens anyway no prompt or file may reach it. Guardrails keep working on ChatGPT.

Today:
- The only control is a tenant-wide deny list, `discovery.blocked_hosts`. It holds at
  most 200 hosts, accepts no wildcards, is written host by host from the AI Inventory,
  and is not per fleet.
- "Sanctioned" in the inventory is only a label.
- The browser extension knows nothing about blocked sites.

**Outcome.** A device-policy section `ai_access` turns on allow-list mode, per tenant
or per fleet:

1. The server resolves the approved services to hosts (the *approved set*). Every
   catalog AI domain (kinds `app`, `ai_service`, `agent`), every `ai_hosts` entry and
   `extra_denied` make up the *denied set*, minus approved hosts and minus a
   never-deny floor of shared domains.
2. The device agent refuses CONNECT to a denied host that is not approved: the 403
   that `blocked_hosts` already uses, now naming the approved services. An approved
   host is never refused, even when a denied entry is its parent (`openai.com` denied,
   `auth.openai.com` approved for ChatGPT).
3. Denied hosts are routed to the agent **without a DIRECT fallback**, whatever
   `fail_mode` says, so a crashed proxy does not unblock them. Approved AI hosts keep
   `fail_mode`.
4. The browser extension blocks navigation to denied hosts with declarativeNetRequest
   (on the sites it already has host access to; see section 5),
   which works with the agent down. It also blocks every send on a non-approved AI site
   it runs on, without screening, and explains which service is approved.
5. A person on a blocked site can **request access** (NDML answer, 2026-12-07). SecOps
   approves it in the existing exception queue, and approval adds the service to the
   approved set for the tenant or that fleet.
6. Built-in browser AI (Gemini in Chrome, Copilot in Edge) is turned off by browser
   policy when `block_embedded_ai` is on: Chrome `GeminiSettings` = 1 and Edge
   `Microsoft365CopilotChatIconEnabled` = 0 (Edge 141+). On Windows the agent service
   (SYSTEM) applies them from the trusted bundle at each sync, in its own state file
   (`embedded_ai_policies.json`), so turning the switch off restores what was there and
   uninstall removes them. On macOS, browsers read policy only from MDM profiles, so a
   rollout kit made after the switch is saved carries the keys. Not set: Edge
   `HubsSidebarEnabled` (it removes every sidebar app, not only Copilot), and Chrome
   `AIModeSettings` (values not confirmed; AI Mode is already refused by the agent under
   allowlist mode). `GenAiDefaultSettings` is Admin-console only.

**Non-goals**
- Blocking AI domains that are in neither the catalog nor `ai_hosts`. The agent never
  sees them because the PAC sends them DIRECT, and the extension does not run there.
  NDML's F5 SWG URL category "Generative AI" is the control for unknown domains, and the
  customer guide says so.
- Per-user allow-lists. This needs user identity (`spec/device-user-identity`) and layered
  policies (`spec/identity-policy-layers`). v1 is per tenant and per fleet.
- Embedded AI inside SaaS apps (Gemini in Gmail, Copilot in Office, Notion AI).

## 2. Plane & latency contract

- **Admin plane:** the policy write, the inventory actions, the preview route and the
  portal.
- **Data plane:** the signed bundle (`GET /v1/edge/dlp-bundle`) and the extension policy
  read.
- **Guard path untouched.** The approved and denied sets are computed when a bundle is
  built (one pass over the catalog, at most about 700 domains), and the agent and
  extension decide locally. `/guardrails/*`, `cap/mint` and `tools/call` are not changed.
- **Bundle build:** one extra catalog read (`discovery_catalog:{t}`, already read when
  discovery is on). The bundle is ETag-cached, so laptops polling every 300 s pay
  nothing new on 304.

## 3. Data model

Stored inside the existing device policy (`dlp_policy:{tenant}`), **only when set**, so
tenants that never use it keep their policy hash and bundles:

```json
"ai_access": {
  "default": {"mode": "open", "approved": []},
  "fleets": {"finance": {"mode": "allowlist", "approved": ["chatgpt"]}},
  "extra_denied": ["new-ai-site.example"],
  "block_embedded_ai": false,
  "request_access": true
}
```

- `mode` is `open` (today's behaviour) or `allowlist`.
- `approved` holds catalog entry ids (`chatgpt`) or hostnames, at most 50.
- `fleets` holds at most `MAX_FLEETS` (100) per-fleet overrides of `{mode, approved}`.
- `extra_denied` holds at most 200 hostnames.

**Resolved per fleet into the bundle** (never stored). It is absent when the tenant never
set `ai_access`:

```json
"ai_access": {"mode": "allowlist", "approved": ["auth.openai.com", "chat.openai.com", "chatgpt.com", ...],
              "approved_names": ["ChatGPT"], "denied": ["claude.ai", "gemini.google.com", ...],
              "request_access": true}
```

Resolution rules (`core/dlp/ai_access.py`):
- **Approved set.** Each approved catalog entry contributes its domains (wildcards become
  their base, as in `actions.hosts_for`) plus `COMPANION_DOMAINS[id]`. These are hosts
  the product needs that sit under another entry's or `ai_hosts`' domain. ChatGPT needs
  `auth.openai.com`, `oaiusercontent.com`, `oaistatic.com` and `help.openai.com`.
  `HOST_ALIASES` apply too (copilot.microsoft.com brings copilot.com). Plain hostnames
  are taken as given.
- **Denied set.** It is the catalog domains of kinds `app`, `ai_service` and `agent`, plus
  `ai_hosts`, plus `extra_denied`. Patterns with an inner wildcard
  (`bedrock.*.amazonaws.com`) are dropped. Then three removals:
  - any host equal to an approved host or under one;
  - any host that equals a `NEVER_DENY` domain or is a parent of one;
  - Shield's own domains.
  Capped at `MAX_DENIED = 2000`, and the bundle build logs it when the cap truncates.
- **Precedence on the device.** First, an explicitly blocked host
  (`discovery.blocked_hosts`) is refused: an admin's explicit block always wins.
  Otherwise, an approved host is allowed and screened as today. Otherwise, a denied host
  is refused.

`NEVER_DENY` lists shared registrable domains that also carry non-AI services:
`google.com`, `googleapis.com`, `gstatic.com`, `microsoft.com`, `microsoftonline.com`,
`cloud.microsoft`, `office.com`, `live.com`, `bing.com`, `azure.com`, `windows.net`,
`amazonaws.com`, `amazon.com`, `cloudflare.com`, `github.com`, `githubusercontent.com`,
`apple.com`, `icloud.com`, `x.com`, `meta.com`, `facebook.com`, `whatsapp.com`,
`instagram.com`, `baidu.com`, `aliyuncs.com`, `volces.com`, `ibm.com`, `nvidia.com`,
`votal.ai`. A test holds every built-in catalog domain to this rule.

Request access (task 6) reuses the prompt-exception store with a new resource kind
`site:<entry_id|host>`. There is no new Redis key family.

## 4. API / interface

| Method | Path | Plane | Auth | Notes |
|---|---|---|---|---|
| PUT | `/v1/tenant/me/devices/policy` (existing) | both | registry write | accepts `ai_access` |
| GET | `/v1/tenant/me/devices/policy/ai-access/preview?fleet=` | both | tenant key | `{mode, approved, approved_names, denied, dropped: [{host, why}], truncated}` |
| POST | `/v1/tenant/me/discovery/inventory/{id}/actions/approve` | both | config + registry write | adds the entry's catalog id to `ai_access.default.approved` and marks it `sanctioned` |
| POST | `.../actions/unapprove` | both | same | removes it |
| GET | `/v1/edge/dlp-bundle?fleet=` (existing) | data | device key | carries resolved `ai_access` |
| GET | `/v1/local/policy` (agent loopback) | device | local secret | the extension's copy: `{ai_access}` from the trusted bundle |
| GET | `/v1/edge/ai-access?fleet=` | data | tenant key | the same block for extensions without an agent; ETag, `Cache-Control: max-age=300` |
| POST | `/v1/shield/exceptions/site` | data | tenant or device key | `{host, reason, fleet?}`: ask for a refused AI service; a device key's own fleet wins; 404 when request access is off, 403 for an explicit block, 409 when the host is not refused |
| POST | `/v1/tenant/me/exceptions/{id}/approve` (existing) | both | registry write | for a site request: `{reason?, site_scope: fleet or company}`; adds the service to the approved list and audits the policy change |
| POST | `/v1/local/access-request` (agent loopback) | device | local secret | the extension's Request access, under the laptop's identity |
| GET, POST | `/access?h=` (agent loopback page) | device | none (origin-checked POST) | for browsers without the extension; the proxy's 403 names it |

## 5. Security & backward compatibility

- **Opt-in.** `ai_access` is absent by default, `mode` defaults to `open`, and bundles stay
  byte-identical until a tenant sets it (tested).
- **Behaviour change, explicit blocks fail closed.** Today a host in
  `discovery.blocked_hosts` gets `; DIRECT` under `fail_mode allow`, so it opens whenever
  the agent's proxy is down. That is a bug for a block, so blocked and denied hosts are
  now always routed without fallback. **Escape hatch:** server env
  `SHIELD_BLOCKED_HOSTS_FAIL_OPEN=on` adds `"blocked_fail_open": true` to every bundle,
  and agents then keep the old fallback. Migration note in the customer guide.
- **Limit of the PAC.** If the whole agent process is down, the PAC URL itself fails and
  the browser goes DIRECT for everything. That is why the extension's DNR rules (task 4)
  are part of the design, not an extra.
- **Authz.**
  - Policy writes keep `require_registry_write`.
  - Inventory approve needs config write and registry write, like block.
  - The preview is read-only.
  - The extension policy route returns only host lists, no secrets.
- **Extension permission, decided while building task 4.** The extension keeps
  `declarativeNetRequestWithHostAccess`. Its network rules therefore apply only on the
  hosts in its `host_permissions`: Claude, ChatGPT, Gemini, Copilot, Perplexity, Grok
  and DeepSeek. Adding the broader `declarativeNetRequest` permission would show a new
  warning, and Chrome would disable the extension for every store-installed user until
  they accept it. That breaks every other customer for one tenant's feature. The device
  agent refuses the rest of the catalog. `tests/test_ai_mode` holds the permission line.
- **What a malicious caller can't do.** A device can't widen its own approved set: the
  bundle is signed and bound to the device's fleet. A local user can't remove DNR rules
  from a force-installed extension.

## 6. Packaging & deploy

- New module `core/dlp/ai_access.py`. It is imported lazily from `bundle_policy` and the
  policy routes, which `admin_app.py` imports, so it goes in `Dockerfile.admin`. This is
  enforced by `tests/test_admin_dockerfile_imports.py`.
- No new pip dependencies.
- Agent 0.13.0 and extension 1.10.0 (no MSI change: the service applies the browser policies). Older agents ignore `ai_access` (unknown
  bundle keys are ignored), so they keep enforcing only `blocked_hosts`. The portal says
  "needs agent 0.13.0".

## 7. Failure modes & edge cases

- **Approved id not in the catalog** (custom entry deleted): skipped, and the preview's
  `dropped` names it. Allow-list mode with nothing approved is allowed, which means no
  AI at all, but the portal warns.
- **Approved host under a denied parent:** approved wins on the device and in the PAC.
  The PAC checks approved first, so `chat.openai.com` is never caught by an `openai.com`
  deny line.
- **Denied set over 2000:** truncated deterministically (sorted, catalog first), and
  `truncated: true` is reported.
- **Wildcard catalog patterns:** `*.x` becomes `x`. Inner wildcards are dropped and
  reported.
- **Agent bundle expired or untrusted (`fallback`):** the agent keeps the last trusted
  lists (existing grace behaviour). An agent with no trusted bundle denies nothing.
- **Extension offline:** keeps the last policy in `storage.local`, and applies it until
  replaced.
- **Explicit block and approval on the same host:** the block wins (strictest).

## 8. Test plan (Definition of Done)

- **Resolver unit tests** (`tests/test_ai_access.py`):
  - open mode resolves to nothing;
  - allowlist with ChatGPT approved: `auth.openai.com` is approved, `claude.ai` and
    `gemini.google.com` are denied;
  - property: no denied host equals or is under an approved host, and none equals or is a
    parent of a `NEVER_DENY` domain, over the full built-in catalog;
  - a fleet override wins;
  - an unknown approved id is reported;
  - the cap and truncation;
  - inner wildcards are dropped.
- **Validation:** unknown keys, a bad mode, more than 50 approved, a bad host, a bad fleet
  id, and an untouched policy keeps its hash.
- **Bundle:** without `ai_access` the bundle is byte-identical to main. With it, the
  bundle carries the resolved block and not the raw section. The hatch env adds
  `blocked_fail_open`.
- **Agent:**
  - PAC has approved before denied;
  - denied and blocked lines have no `DIRECT` under both fail modes, and get it back
    with `blocked_fail_open`;
  - the engine blocks denied-not-approved, allows approved-under-denied, and an explicit
    block beats approval;
  - CONNECT to `gemini.google.com` returns 403 naming ChatGPT;
  - `chatgpt.com` is still screened.
- **Extension (node):**
  - DNR rules are built from the policy;
  - a send on a non-approved host is blocked and the screen function is not called;
  - the policy source falls back from the agent to the server and then to the cache.
- **E2E (manual, recorded):**
  - Playwright Chromium with the extension and agent on local planes;
  - the five sites are refused and ChatGPT works with guardrails;
  - with the agent killed, DNR still refuses them;
  - the bypass checklist: Firefox, desktop apps, DoH, QUIC, an IP literal, and an
    uncatalogued domain.
- The full suite is green in a clean venv, and the CI `pytest` and `extension (node)`
  jobs pass.

## 9. Tasks (one branch, one commit each)

0. Live checks:
   - ChatGPT host list from a HAR (login, chat, upload, voice);
   - Chrome and Edge policy names for built-in AI on current stable;
   - a force-installed extension gaining `declarativeNetRequest` without a prompt.
1. `ai_access` schema, resolver, preview route, bundle field and escape hatch (server).
2. Agent 0.13.0: approved-first matching, fail-closed PAC lines, block page names the
   approved services, `/v1/local/policy`.
3. AI Inventory approve and unapprove, plus the portal "Approved AI only" card with the
   preview.
4. Extension 1.10.0: DNR navigation block, send block on non-approved sites, policy
   fetch and cache.
5. `block_embedded_ai` browser policies: Windows agent from the bundle, macOS kit profile.
6. Request access: block page and extension banner button, `site:` exception requests,
   and SecOps approval adds to the approved set (tenant or fleet).
7. Customer guide: what is blocked, how, and what it cannot block.
