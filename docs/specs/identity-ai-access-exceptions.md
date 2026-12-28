# Spec: AI app access and exception requests by user, group and department

Status: draft 2026-12-28, awaiting approval. Branch `spec/identity-ai-access-exceptions`,
from `main` 8d718982.

Follow-up to `docs/specs/identity-policy-layers.md` (approved 2026-12-07), which left two
things out of v1 (its §1 non-goals and §10):

- which AI sites and apps a laptop can open (`ai_access`), per user or group;
- exception request settings and approvers per user, group or department.

## 1. Problem & outcome

Customers (NDML first, then others with AD/Entra) asked for:

1. **Block AI apps from the inventory for a specific user group.** For example, Finance may
   not use DeepSeek or Perplexity, while Engineering may.
2. **Exception requests department-wise.** For example, Finance users can ask for an
   exception and the Finance lead approves it, while HR users cannot ask at all.

What exists today:

- Guardrail policies already layer by fleet, department, group and user. Assignments are
  made in **People and groups**, with precedence user, then group, then department, then
  fleet (`core/identity_scopes.py`, `core/identity_guard.py`). This was tested live on
  ndml-votal-internal on 2026-12-24.
- `ai_access` (approved AI services, `core/dlp/ai_access.py`) is set per tenant
  (`default`) and per fleet (`fleets`). Inventory blocks (`discovery.blocked_hosts`) apply
  to the whole tenant.
- The device agent enforces both on the laptop: the PAC sends AI hosts to the local proxy,
  and the proxy refuses blocked, denied and not-approved hosts
  (`engine.block_reason`). The extension reads the same lists from `/v1/local/policy`.
- Exception request settings (`prompt_exc_settings:{t}`) are tenant-wide: on or off, the
  `non_appealable` list, TTLs. Every portal admin and the tenant key can decide every
  request (`api/routes_exception_review.py`).

**Outcome.** A team rule (the same object People and groups assigns) gets two optional
sections:

- **AI apps:** keep the lower layer's mode, or switch to open or approved-only; approve
  apps; block apps from the inventory.
- **Exception requests:** inherit, on or off; extra guardrails that cannot be appealed;
  approvers.

Assigning the rule to a department, group or person applies both. Observable success:

- A Finance-Users member's laptop refuses `chat.deepseek.com` with the "not allowed for
  your group" notice. An Engineering user on the same laptop model (or the same shared
  laptop, after a user switch) opens it.
- Telemetry shows the block with `policy_scope {rule: "identity", value: "group:finance-ai"}`.
- A Finance user's exception request is visible to and decidable by the Finance approver.
  It is not visible to an HR approver. An HR user gets "Exception requests are not
  available for your account".
- The portal's effective policy view for a person lists their AI apps and exception
  settings and the layer that set each.

**Non-goals (v1).**
- The browser extension without a device agent. It has no verified user, so it stays per
  tenant and fleet (`/v1/edge/ai-access` is unchanged).
- macOS and Linux multi-user selection beyond the console user. They get the console user's
  set, as identity layers do today.
- Per-layer request TTLs, grant TTLs and `max_pending_per_user`. These stay tenant-wide.
- A new portal role. Approvers are portal members named on the rule (§5).
- Coding-agent hooks (`agent_hooks`) per user. These stay per fleet.

## 2. Plane & latency contract

- **Off the guard path.** `/guardrails/*`, `cap/mint` and `tools/call` are unchanged.
  `identity_guard.resolve` and the guardrail merge are not touched.
- **AI app access** is decided on the laptop, as today. Shield's new work runs when an
  agent fetches its people set (§4.1): one `id_chain` HGET per user (at most 20), a pure
  resolve, and one signature, memoized for 60 s. The fetch happens once per agent sync
  (default 5 min) and on a user switch. Data plane, edge router, next to
  `/v1/edge/dlp-bundle`.
- **Exception requests:** request creation (data plane, `api/routes_exceptions.py`) gains
  one `device_seen` read and one `id_chain` read, both off the guard path. Review and
  decide stay on both planes (`api/routes_exception_review.py`), with no screening
  imports.
- **Portal** (admin plane): rule editor, effective view and queue filter.

## 3. Data model

No new tenant-config document and no new Redis hash for settings. Both sections live on the
existing team rule in `policy_scopes.rules[]` (tenant config, `tenant_store`):

```json
{
  "id": "finance-ai",
  "assigned_only": true,
  "input_guardrails": { "...": "unchanged" },
  "ai_access": {
    "mode": "inherit",
    "approved": ["chatgpt", "claude"],
    "blocked": ["deepseek", "perplexity", "example-ai.com"]
  },
  "exceptions": {
    "requests": "on",
    "non_appealable": ["pii_detection"],
    "approvers": ["finance.lead@customer.com"]
  }
}
```

**`ai_access` (optional)**
- `mode`: `inherit` (default), `open` or `allowlist`.
- `approved`: catalog ids or hostnames, at most 50. Meaningful with `allowlist`. With
  `inherit` it relaxes a lower layer's blocks (rules below).
- `blocked`: catalog ids or hostnames, at most 200.
- Validation reuses `ai_access._ID`, `_HOST` and `NEVER_DENY`.

**`exceptions` (optional)**
- `requests`: `inherit` (default), `on` or `off`.
- `non_appealable`: guardrail names. These are added to the tenant's list and never
  remove from it.
- `approvers`: up to 20 emails. Each must be a member of the tenant
  (`signup_store.member_role` is not None). Stored lowercased.

### 3.1 Resolving a person's AI apps

The input is the chain from `id_chain:{t}[user_key]` (unchanged, written by
`core/directory/chains.py`) plus the fleet layer. Layers run least to most specific:

1. **Fleet:** `ai_access.fleets[fleet]`, else `ai_access.default`, else open (today's
   `setting_for`). Then any rules assigned to the fleet target.
2. **Department, group, user rules,** in chain order. For each layer:
   - A `mode` other than `inherit` replaces the mode and the approved list.
   - The layer's `approved` entries are removed from the accumulated blocks. A more
     specific layer may relax what a less specific one blocked, the same rule as identity
     layers.
   - The layer's `blocked` entries are added.
3. **Two rules at the same layer** (two groups): the higher `priority` wins. At equal
   priority:
   - `allowlist` beats `open`;
   - approved lists intersect;
   - blocked lists union.
4. **Floor, never relaxed by any layer:** tenant inventory blocks
   (`discovery.blocked_hosts`), `ai_access.extra_denied`, and `NEVER_DENY` (which is never
   denied).

The output has today's resolved shape (`{mode, approved, approved_names, denied,
request_access}`) plus `blocked` (this person's blocks on top of the floor) and `from`
(the layer and rule that set the mode). It is built by calling the existing
`ai_access.resolve` on a synthesized section, so companion domains and catalog expansion
behave the same.

### 3.2 Resolving a person's exception settings

Same chain and order:
- `requests`: the most specific non-`inherit` value wins. At equal layer and priority,
  `off` beats `on`. With nothing set, the tenant's `enabled` applies.
- `non_appealable`: tenant list, plus the union along the chain.
- `approvers`: the approvers of the most specific layer that names any. At equal layer,
  the union. Portal admins and the tenant key can always decide.

### 3.3 Exception request record (additions)

`prompt_exc:{t}:{id}` gains:
- `user_key` (for example `sid:S-1-12-1-...`): chosen by `identity_guard.pick_user` from
  `device_seen` and the agent's `X-Shield-User`, as for guardrails.
- `rules`: the rule ids of the person's chain at creation, at most 20.
- `chain_tag`: `identity_scopes.tag`, which names layers and rules, never people.

New index `prompt_exc_rule:{t}:{rule_id}`: a sorted set of pending ids, scored by
`expires_at`. It has the same lifecycle as `prompt_exc_pol:{t}:{policy}` (added on
create, removed on decide or expiry, trimmed to `INDEX_MAX`). It lets an approver's queue
be one ZRANGE per rule they approve for.

**Tenant scoping.** Every key is under the caller's tenant, taken from the API key or the
device key, never from a header. A device key's people set covers only users that
device's heartbeat reported (§5).

## 4. API / interface

### 4.1 `GET /v1/edge/ai-access/people?users=<k1>,<k2>` (data plane, edge router)

- **Auth:** device key only (`dv.caller_device`). Anything else gets 401.
- `users`: up to 20 user keys matching `identity_guard._USER_KEY`. Keys that this device's
  `device_seen` record has not reported (console user, sessions, or recent users) are
  dropped silently.
- **Response 200:** `sign_bundle(...)` with `fleet_id` set to the device's fleet. The
  policy body is:
  ```json
  {"device_id": "dev_...", "policy_hash": "...",
   "users": {"sid:S-1-...": {"ai_access": {"mode": "allowlist", "approved": [...],
                             "approved_names": [...], "denied": [...], "blocked": [...],
                             "request_access": true},
                             "exception_requests": true,
                             "scope": "group:finance-ai"}}}
  ```
  A user with no chain, or with layers that change nothing, is left out. The agent uses
  the fleet bundle for them.
- **Other statuses:** 204 when the tenant has identity layers off or no rule carries
  `ai_access` or `exceptions`. 304 with ETag. 503 when no signing key is configured.
- **Validity:** the same as the DLP bundle (`valid_s`).

### 4.2 Agent (votal-device-agent 0.19.0)

- After each successful sync, and within 10 s of a console or session user change
  (`refresh_sessions`), fetch §4.1 for the current users. Verify it with the pinned key,
  `expect_fleet`, and `device_id == own`. Store it as `trust/people.json` beside the
  bundle.
- **Which user a connection belongs to:**
  - The proxy uses the connection owner where the owner lookup is on (multi-session hosts,
    `proxy.owners`), else the console user.
  - `/v1/local/policy` (the extension) uses the calling session the same way.
- **Enforcement:** that user's `ai_access` replaces the fleet's for the decision. `blocked`
  is added to `blocked_hosts`. The notice says "not allowed for your account" rather than
  "at your company" when `scope` is set.
- **PAC:** sends the union of every cached user's denied and blocked hosts to the proxy.
  The PAC is per machine, and the proxy decides per user, so an approved host routed to
  the proxy is still allowed.
- **Telemetry:** a not-approved or blocked row carries `policy_scope {rule: "identity",
  value: scope}`.
- **Exceptions:** "Ask for an exception" is offered only when that user's
  `exception_requests` is true. The fleet bundle's flag applies when the user has no
  entry.
- Kits default (`core/dlp/kits.py`) bumps to 0.19.0.

### 4.3 Exception routes

- **`POST /v1/exceptions`, `/file`, `/site`, `/redaction`** (data plane):
  - Resolve §3.2 for the device's user.
  - `requests` off: 404 `{"error": "exceptions_disabled", "message": "Exception requests
    are not available for your account."}`.
  - The effective `non_appealable` list applies to the same check as today.
  - The record gets the §3.3 fields.
- **`GET /v1/tenant/me/exceptions`** (both planes):
  - Unchanged for admins and the tenant key, plus a `rule=` filter.
  - A non-admin member who is an approver on any rule sees only requests in the rules they
    approve for, from `prompt_exc_rule`.
  - Anyone else gets 403.
- **Approve and deny** (single, bulk, site, redaction):
  - Admins and the tenant key: as today.
  - A non-admin member may decide a request only if they are in its effective approvers,
    recomputed from the request's stored `rules` against current rule settings. Otherwise
    403.
  - "Approve always" and "approve and change the policy" (site grants) stay admin-only.
- **Webhook payload:** adds `scope` (the chain tag) and `rules`, never people, so a
  customer can route Finance requests to a Finance channel.

### 4.4 Portal and admin routes

- `PUT /v1/tenant/me/policy-scopes` (existing) validates the new rule sections through
  `validate_rule`.
- `GET /v1/tenant/me/policy-scopes/effective` adds `ai_access` (mode, approved, blocked,
  each with `from`) and `exceptions` (requests, non_appealable, approvers, each with
  `from`).
- **Team rule editor:**
  - "AI apps" section: mode, approve from inventory, block from inventory, using the same
    catalog picker as AI inventory.
  - "Exception requests" section.
- **AI inventory row:** a "Block for a group" action that adds the entry to a chosen
  rule's `blocked` list.
- **Exceptions page:** a "Requests I approve" view for approvers, and a scope column.
- **Devices page:** a warning for laptops on an agent older than 0.19.0: "enforces the
  fleet's AI apps only".

## 5. Security & backward compatibility

**Default behavior**
- Nothing changes until a rule has an `ai_access` or `exceptions` section, identity layers
  are on (`policy_scopes.identity.enabled`, `SHIELD_IDENTITY_SCOPES` on both planes), and
  **Record the signed-in user** is on.
- Fleet bundles, their hashes and `/v1/edge/ai-access` are unchanged, so existing
  laptops and extension-only users see no change.
- **Escape hatch:** `SHIELD_IDENTITY_APP_ACCESS=off` on the data plane makes §4.1 answer
  204 and §4.3 ignore the rule sections. The `exceptions` approver scoping stays in force
  (it only narrows who can decide).

**Trust**
- **Users per device:** a device key gets people sets only for users its own heartbeat
  reported. A stolen key learns at most which AI apps its own users may open.
- **No unverified identities:** UPN-only users never select a set (same rule as
  `chains.py`: SID join keys only).
- **Laptop-side tampering:** a local admin can edit `people.json`, but it is signed and
  bound to the device and fleet, so an edited file fails verification. The agent then
  falls back to the last good copy, then to the fleet set (§7).
- **Floor:** inventory blocks and `extra_denied` cannot be relaxed by any rule.

**Approvers**
- Approver rights are evaluated server-side on every list and decide call. Rule
  membership comes from the request's stored `rules`, and rights from current settings, so
  removing someone from a rule removes their access at once.
- An approver can never approve their own request (existing rule, now also checked by
  email against the requester's directory UPN when known).
- The approve-always and policy-changing actions stay admin-only.

**Older agents** (< 0.19.0) keep enforcing the fleet set. The portal says so (§4.4); it is
not a silent gap.

## 6. Packaging & deploy

- **New modules:**
  - `core/identity_app_access.py`: pure resolve for §3.1 and §3.2. It imports
    `core.identity_scopes` and `core.dlp.ai_access` only, never `core.directory`.
  - `core/exception_approvers.py`: rights checks.
- **`Dockerfile.admin`:** the admin plane imports both (effective view, review routes), so
  both get a COPY line, enforced by `tests/test_admin_dockerfile_imports.py`.
- No new pip dependencies.
- **Env flag:** `SHIELD_IDENTITY_APP_ACCESS` (default on, `off` is the kill switch).
  Document it with `SHIELD_IDENTITY_SCOPES` in the runbook.
- **Images and releases:** rebuild the data plane and admin images. Release agent 0.19.0
  (tag `device-agent-v0.19.0` after merge). The extension needs no change: it reads
  `/v1/local/policy` as before.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| No signed-in user, or several active sessions and no owner lookup | Fleet set (today's behavior) |
| User not in the directory, or UPN-only | Fleet set |
| §4.1 fails (offline, 5xx, bad signature) | Last good `people.json` until it expires, then the fleet set. Logged once per state change. Chosen over fail-closed so a Shield outage never takes approved apps away; the floor still applies (D3) |
| User switch before the server has the new heartbeat | That user is not in the response yet, so the fleet set applies. The agent sends a heartbeat, then refetches within 10 s |
| A rule names a catalog id that was removed | Skipped at resolve; the portal shows a stale-entry warning |
| `approved` and `blocked` name the same app in one rule | Validation error |
| Two groups, equal priority, one open and one allowlist | Allowlist, intersected approved lists |
| User approved an app that their group blocked | Allowed (more specific wins), unless the app is in the tenant floor |
| 300 groups, 5 assigned | Only assigned groups count (chains already cap transitive membership at 2,000) |
| More than 20 users on a multi-session host | The first 20 by session activity. The rest get the fleet set; the heartbeat reports the overflow |
| Redis down on the data plane | §4.1 returns 503 and the agent keeps the last good set. Exception creation fails as today |
| Approver removed from the tenant | `member_role` is None, so they get 403 at once. A rule naming them gets a portal warning |
| Approver is also the requester | 403 `self_approval` |
| Request created before this ships (no `rules`) | Admins only, as today |
| Identity layers turned off later | §4.1 answers 204. Agents drop `people.json` on 204 and use the fleet set |

## 8. Test plan (Definition of Done)

- **`tests/test_identity_app_access.py`** (pure resolve):
  - every row of §3.1: mode replace, inherit, relax by a more specific layer, peers by
    priority and at equal priority, the floor;
  - catalog companion domains still approved;
  - `NEVER_DENY` is never denied;
  - stale catalog ids are skipped;
  - the same chain resolves to the same result (memo).
- **Rule validation:**
  - limits, bad ids or hosts, approved and blocked overlap;
  - an approver who is not a member;
  - `validate_rule(check_stages=False)` still ignores the new sections for untouched rules.
- **§4.1:**
  - device key only;
  - users the device did not report are dropped;
  - 204, 304 and 503 paths;
  - the signature verifies with the agent's verifier;
  - fleet bundle bytes and hash are unchanged with no sections set (regression guard);
  - `SHIELD_IDENTITY_APP_ACCESS=off` gives 204.
- **Agent:**
  - verify, store and reload `people.json`;
  - a tampered file is rejected;
  - selection by owner, by console, and the fleet fallback;
  - PAC union;
  - notice text;
  - "Ask for an exception" follows the per-user flag;
  - a user switch triggers a refetch;
  - offline keeps the last good copy until it expires.
- **Exceptions:**
  - `off` gives 404 `exceptions_disabled`;
  - `non_appealable` union;
  - the record carries `user_key`, `rules` and `chain_tag`;
  - the `prompt_exc_rule` index is maintained on create, decide and expiry;
  - the approver sees only their requests;
  - decide rights are recomputed after a rule change;
  - approve-always and site grants stay admin-only;
  - self-approval is refused;
  - webhook carries scope and rules, never people.
- **Couplings:**
  - `identity_guard._USER_KEY` is reused;
  - `prompt_exceptions` key names are listed in its docstring;
  - `Dockerfile.admin` imports;
  - `_version.py` equals kits `DEFAULT_AGENT_VERSION` at 0.19.0.
- **Gates:** full suite green in a clean venv; CI `pytest` and "Device agent installers"
  green.
- **Live check on ndml-votal-internal** (not prod):
  - block DeepSeek for Finance-Users;
  - the laptop's SID on the Finance row is blocked; moved to the Engineer row, it is
    allowed after one sync;
  - a Finance approver who is a viewer member decides a Finance request and cannot see an
    Engineering one.

## 9. Tasks (one PR each, in order)

1. **Resolver and validation.** `core/identity_app_access.py`, rule-section validation,
   and `/effective` additions. Admin and data plane, plus the `Dockerfile.admin` COPY.
2. **People-set endpoint.** §4.1, signed, with the escape hatch. Data plane.
3. **Agent 0.19.0.** Fetch, verify, per-user selection in the proxy and local API, PAC
   union, notices, telemetry scope, and the kits bump.
4. **Exception creation by identity.** Per-user `requests` and `non_appealable`, the
   record fields, the `prompt_exc_rule` index, and the per-user flag in §4.1.
5. **Scoped approvers.** `core/exception_approvers.py`, queue filter, decide rights, and
   webhook fields. Both planes, plus the `Dockerfile.admin` COPY.
6. **Portal.** Rule editor sections, the inventory's "Block for a group", the effective
   view, the "Requests I approve" view, the old-agent warning, and runbook and customer
   docs.

## 10. Decisions for approval

- **D1. Where it is configured.** On team rules, assigned through People and groups (this
  spec), so one assignment carries guardrails, AI apps and exception settings. The
  alternative is `ai_access.groups` / `depts` / `users` maps next to `ai_access.fleets`,
  which keeps AI apps on the Endpoint DLP page but duplicates the assignment model.
  **Recommended: team rules.**
- **D2. May a person or group approve an app their fleet's allowlist does not?** Yes, the
  same "more specific relaxes" rule as identity layers, with inventory blocks and
  `extra_denied` as the floor. The alternative is tighten-only, where layers can only
  block more.
- **D3. When the people set is unavailable:** the last good copy, then the fleet set
  (fail to today's behavior). The alternative is the strictest set of any cached user.
- **D4. Approvers:** portal members named on the rule, any role, limited to that rule's
  requests. The alternative is a new portal role "approver".
