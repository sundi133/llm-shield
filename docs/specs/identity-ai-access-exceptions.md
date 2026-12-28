# Spec: AI app access and exception requests by user, group and department

Status: draft 2026-12-28, revised the same day after review (§11); awaiting approval of
§10. Branch `spec/identity-ai-access-exceptions`, rebased on `main` d9c62822.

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
  (`default`) and per fleet (`fleets`). Inventory blocks (`discovery.blocked_hosts` in the
  device policy) apply to the whole tenant.
- The device agent enforces both on the laptop: the PAC sends AI hosts to the local proxy,
  and the proxy refuses blocked, denied and not-approved hosts
  (`engine.block_reason`). The extension reads the same lists from `/v1/local/policy`.
- Exception request settings (`prompt_exc_settings:{t}`) are tenant-wide: on or off, the
  `non_appealable` list, TTLs, and the separate redaction-request settings. The fleet
  bundle carries `exception_requests: true` only when the tenant has requests on
  (`api/routes_device_dlp.bundle_policy`).
- **On the laptop, one switch offers every request**: `ExceptionStore.enabled()` in
  `votal_device_agent/exceptions.py`, which reads that bundle flag. It decides the link for
  proxy prompts, uploads and redactions, and for prompts blocked in coding agents (Claude
  Code, Codex, Copilot, OpenCode), where `Agent._offer_hook_exception` adds "Ask for an
  exception at ..." to the hook's block reason. Shield's hook route never builds the link.
- **Who can read and decide today** (`api/routes_exception_review.py`):
  - Reading the queue (list, counts, one request, standing exceptions) has no role gate:
    any portal member and any tenant key.
  - Deciding goes through `require_registry_write`. It refuses a non-admin who signed in
    with Shield's own sign-in (password, emailed link) in every mode, `off` included; a
    non-admin SSO member and a non-admin key only under `enforce`.
  - There is no bulk approve. Bulk deny decides each id on its own and reports the rest in
    `skipped`.
  - The self-approval check compares the approver with the request's `user_id`. For a
    laptop's request that is `device:{id}` (`prompt_exceptions.requester`), so it never
    matches a person.
- The agent sends no user header when it submits a request: the server sees the device
  only.

**Outcome.** A team rule (the same object People and groups assigns) gets two optional
sections:

- **AI apps:** keep the lower layer's mode, or switch to open or approved-only; approve
  apps; block apps from the inventory.
- **Exception requests:** inherit, on or off; extra guardrails that cannot be appealed;
  approvers.

Assigning the rule to a department, group or person applies both. Observable success:

- A Finance-Users member's laptop refuses `chat.deepseek.com` with the "not allowed for
  your account" notice. An Engineering user on the same laptop model (or the same shared
  laptop, after a user switch) opens it.
- Telemetry shows the block with `policy_scope {rule: "identity", value: "group:finance-ai"}`.
- A Finance user's exception request is decidable by the Finance approver, who is told it
  is waiting. An HR approver cannot decide it. An HR user is offered no "Ask for an
  exception" link anywhere (browser, upload, Claude Code, Codex, Copilot, OpenCode), and a
  direct request gets "Exception requests are not available for your account".
- The portal's effective policy view for a person lists their AI apps and exception
  settings and the layer that set each.

**Non-goals (v1).**
- The browser extension without a device agent. It has no verified user, so it stays per
  tenant and fleet (`/v1/edge/ai-access` is unchanged).
- macOS and Linux multi-user selection beyond the console user. They get the console user's
  set, as identity layers do today.
- Per-layer request TTLs, grant TTLs and `max_pending_per_user`. These stay tenant-wide.
- A new portal role. Approvers are portal members named on the rule (D4).
- Coding-agent hooks (`agent_hooks`) per user. Their mode stays per fleet; only whether a
  blocked prompt offers a request follows the user (§4.2).
- Laptops using the portal's hook kit instead of the device agent. They have no request
  link today and get none.

## 2. Plane & latency contract

- **Off the guard path.** `/guardrails/*`, `cap/mint` and `tools/call` are unchanged.
  `identity_guard.resolve` and the guardrail merge are not touched. The coding-agent hook
  routes (`/v1/shield/hooks/*`) are unchanged too: the per-user request offer is decided on
  the laptop from the people set it already holds (§4.2), so a hook call adds no read.
- **AI app access** is decided on the laptop, as today. Shield's new work runs when an
  agent fetches its people set (§4.1): one HGET of `device_seen:{t}` and one HMGET of
  `id_chain:{t}` for all requested users (at most 20, so one round trip on Upstash REST as
  on redis-py), a pure resolve, and one signature, memoized for 60 s. The fetch happens once
  per agent sync (default 5 min) and after a user change (§4.2). Data plane, edge router,
  next to `/v1/edge/dlp-bundle`.
- **Exception requests:** request creation (data plane, `api/routes_exceptions.py`) gains
  one `device_seen` read and one `id_chain` read, and a background approver notice (§4.3).
  All off the guard path. Review and decide stay on both planes
  (`api/routes_exception_review.py`), with no screening imports.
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
    "approvers": ["finance.lead@example.com"]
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
- `requests`: `inherit` (default), `on` or `off`. It covers every request kind:
  - `off`: no prompt, file, site-access or redaction requests for that person.
  - `on`: prompt, file and site-access requests, even when the tenant's own setting is
    off. Redaction requests keep following the tenant's redaction setting
    (`prompt_exc_settings.redactions`), which has rules of its own.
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
     layers (D2).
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
behave the same. When the person's resolved `requests` (§3.2) is `off`, `request_access`
is false.

### 3.2 Resolving a person's exception settings

Same chain and order:
- `requests`: the most specific non-`inherit` value wins. At equal layer and priority,
  `off` beats `on`. With nothing set, the tenant's `enabled` applies.
- `non_appealable`: tenant list, plus the union along the chain.
- `approvers`: the approvers of the most specific layer that names any. At equal layer,
  the union. Portal admins and admin-scoped keys can always decide.

### 3.3 Exception request record (additions)

`prompt_exc:{t}:{id}` gains:
- `user_key` (for example `sid:S-1-12-1-...`): the user the agent sent in
  `X-Shield-User` (§4.2), kept only when this device reported that key (console user,
  active session or recent users in `device_seen`); otherwise empty.
- `rules`: the rule ids of the person's chain at creation, at most 20.
- `chain_tag`: `identity_scopes.chain_tag`, which names layers and rules, never people.

No email or UPN is stored on the record. Self-approval is checked when deciding (§4.3).

New index `prompt_exc_rule:{t}:{rule_id}`: a sorted set of pending ids, scored by
`expires_at`. It has the same lifecycle as `prompt_exc_pol:{t}:{policy}` (added on
create, removed on decide or expiry, trimmed to `INDEX_MAX`). It lets an approver's queue
be one ZRANGE per rule they approve for.

New key `prompt_exc_notice:{t}:{rule_id}:{approver}`: a marker with a 15-minute TTL, so an
approver gets at most one email per rule per 15 minutes (§4.3).

**On the laptop**, the agent's kept block (`exceptions.Blocked`) gains `user_key`: the user
the block was decided for (§4.2). It is sent with the request, so a request made after a
user switch still names the person who was blocked.

**Tenant scoping.** Every key is under the caller's tenant, taken from the API key or the
device key, never from a header. A device key's people set covers only users that
device's heartbeat reported (§5).

## 4. API / interface

### 4.1 `GET /v1/edge/ai-access/people?users=<k1>,<k2>` (data plane, edge router)

- **Auth:** device key only (`dv.caller_device`). Anything else gets 401.
- `users`: up to 20 user keys matching `identity_guard._USER_KEY`. Keys that this device's
  `device_seen` record has not reported (console user, sessions, or recent users) are
  dropped silently.
- **Reads:** one HGET of `device_seen:{t}` for the device, then one HMGET of `id_chain:{t}`
  for the remaining keys. The HMGET is a new helper beside `identity_guard._hget`, with the
  same memory-reader fallback for tests. It repeats the key name instead of importing
  `core.directory`, as `identity_guard` does for the guard path.
- **Response 200:** `edge_bundle.sign_bundle(...)` with `fleet_id` set to the device's
  fleet. The policy body is:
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
  `ai_access` or `exceptions`. 304 with ETag, as `/v1/edge/dlp-bundle`. 503 when no signing
  key is configured.
- **Validity:** the same as the DLP bundle (`valid_s`).

### 4.2 Agent (votal-device-agent 0.20.0)

0.19.0 is released (OpenCode, #725); this ships as 0.20.0.

- **When it fetches:** after each successful sync, and after a user change. The identity
  loop (`Agent.refresh_identity`, every `identity.REFRESH_S` = 10 s) already sends a
  heartbeat when the console user changes (`beat_if_user_changed`). When that heartbeat is
  accepted, the agent fetches §4.1, so the server has heard of the new user before it is
  asked about them. Verify the answer with the pinned key, `expect_fleet`, and
  `device_id == own`. Store it as `trust/people.json` beside the bundle.
- **Which user a decision belongs to:**
  - Proxy connections: the connection owner where the owner lookup is on (multi-session
    hosts, `Agent.connection_owner`), else the console user. Unchanged.
  - Loopback calls (new): `/v1/local/policy` (the extension) and
    `/v1/local/<coding-agent>/hook` look up the owner of the calling loopback connection
    the same way (`sessions.owner_of` on the caller's port) where the owner lookup is on,
    else the console user. The hook scripts' `X-Shield-User` is the OS account name the
    user's shell reports: it is still forwarded to Shield as today, but never selects a
    people-set entry.
- **Enforcement:** that user's `ai_access` replaces the fleet's for the decision. `blocked`
  is added to `blocked_hosts`. The notice says "not allowed for your account" rather than
  "at your company" when `scope` is set.
- **PAC:** sends the union of every cached user's denied and blocked hosts to the proxy.
  The PAC is per machine, and the proxy decides per user, so an approved host routed to
  the proxy is still allowed.
- **Telemetry:** a not-approved or blocked row carries `policy_scope {rule: "identity",
  value: scope}`.
- **Exceptions:** `ExceptionStore.enabled()` becomes `enabled(user_key)`: the user's
  `exception_requests` when the people set has an entry for them, else the fleet bundle's
  flag. Every caller passes the decision's user, so the rule applies to:
  - "Ask for an exception" on proxy prompt, upload and redaction notices;
  - the request link `_offer_hook_exception` adds to coding-agent prompt blocks (Claude
    Code, Codex, Copilot, OpenCode).
  A kept block records `user_key`, and `submit()` sends it as `X-Shield-User`.
- Kits default (`core/dlp/kits.py`) bumps to 0.20.0.

### 4.3 Exception routes

- **`POST /v1/shield/exceptions`, `/file`, `/site`, `/redaction`** (data plane):
  - The person: `X-Shield-User` when this device reported that key (console, active
    session or recent users), else nobody. Nobody means the tenant's and fleet's settings,
    as today.
  - Resolve §3.2 for that person.
  - `requests` off (any kind): 404 `{"error": "exceptions_disabled", "message": "Exception
    requests are not available for your account."}`.
  - `requests` on while the tenant's `enabled` is off: prompt, file and site requests are
    accepted for that person. Redaction requests follow the tenant's redaction setting.
  - The effective `non_appealable` list applies to the same check as today.
  - The record gets the §3.3 fields, and the request is added to `prompt_exc_rule` for each
    rule in `rules` that names approvers.
  - **Approver notice** (background, never blocks creation): for each approver of the
    request, at most one email per rule per 15 minutes (`prompt_exc_notice`), through
    `core/email_resend.py` from `SHIELD_ALERTS_FROM`: "Exception requests are waiting for
    you in <rule id>", with a link to the portal's "Requests I approve". It carries no
    prompt, file, reason or requester. Skipped when email is not configured on the data
    plane, or with `SHIELD_EXCEPTION_APPROVER_EMAIL=off`; the portal badge (below) still
    shows the count.
- **Reading the queue** (`GET /v1/tenant/me/exceptions`, `/counts`, `/{id}`), both planes:
  - Unchanged by default: whoever can read it today still can (non-breaking).
  - New filters: `rule=<id>`, and `mine=1` for a signed-in approver, from
    `prompt_exc_rule` for the rules they approve for. `/counts` adds `mine` (the badge).
  - Opt-in (D5): `prompt_exc_settings.reviewers_only: true` limits reading to admins,
    admin-scoped keys and approvers. An approver then sees only requests in their rules;
    anyone else gets 403.
- **Deciding** (approve once, deny, bulk deny): a new gate,
  `exception_approvers.require_decider(request, tenant_id, rec, action)`, replaces the
  `require_registry_write` call in `_decide` and the bulk deny route:
  1. An admin caller or a signed-in portal admin: `require_registry_write`, as today.
  2. A signed-in portal member who is not an admin (any sign-in, Shield's or SSO), whose
     email is among the request's effective approvers: allowed. Effective approvers are
     recomputed from the request's stored `rules` against current rule settings. Never a
     key: an approver is a person.
  3. Anyone else: `require_registry_write`, as today. So non-admin keys keep today's
     behaviour in `off` and `warn`, and nothing that works today stops working.
  - Approvers may approve once and deny prompt, file and redaction requests. "Approve
    always" (`always` in the body) and site-access requests (which change the policy) stay
    with step 1 only; an approver gets 403 `admin_only`.
  - **Bulk deny:** each id is checked on its own. One the caller may not decide is
    reported in `skipped` with status `not_your_scope`, and the rest are denied, the same
    shape as today's `skipped`. There is no bulk approve, and none is added.
  - **Self-approval:** today's check stays. In addition, when the request has a
    `user_key`, the requester's directory user is looked up at decide time (`dir_keys:{t}`
    on the SID, then the user's `upn` and `mail`, through `core.directory.store`, which
    the admin image already has). If the approver's email matches either, 403
    `self_approval`. The laptop-reported UPN hint (`device_users`) is used the same way,
    for refusing only: a forged hint can only stop an approver, never let one through.
  - **Audit:** decide rows (`log_admin_action`) keep `actor` (`user:{email}`, as today)
    and add `as` (`admin` or `approver`) and, for an approver, `rules`: the rule ids that
    gave them the right.
- **Webhook payload:** adds `scope` (the chain tag) and `rules`, never people, so a
  customer can route Finance requests to a Finance channel.

### 4.4 Portal and admin routes

- `PUT /v1/tenant/me/policy-scopes` (existing) validates the new rule sections through
  `policy_scopes.validate_rule`.
- `GET /v1/tenant/me/policy-scopes/effective` adds `ai_access` (mode, approved, blocked,
  each with `from`) and `exceptions` (requests, non_appealable, approvers, each with
  `from`).
- **Team rule editor:**
  - "AI apps" section: mode, approve from inventory, block from inventory, using the same
    catalog picker as AI inventory.
  - "Exception requests" section, with the approver list.
- **AI inventory row:** a "Block for a group" action that adds the entry to a chosen
  rule's `blocked` list.
- **Exceptions page:** a "Requests I approve" view with a count badge for approvers, a
  scope column, and the `reviewers_only` switch in the settings.
- **Devices page:** a warning for laptops on an agent older than 0.20.0: "enforces the
  fleet's AI apps and exception settings only".

## 5. Security & backward compatibility

**Default behavior**
- Nothing changes until a rule has an `ai_access` or `exceptions` section, identity layers
  are on (`policy_scopes.identity.enabled`, `SHIELD_IDENTITY_SCOPES` on both planes), and
  **Record the signed-in user** is on.
- Fleet bundles, their hashes and `/v1/edge/ai-access` are unchanged, so existing
  laptops and extension-only users see no change.
- Who can read the queue does not change unless the tenant turns on `reviewers_only`. Who
  can decide only widens, and only for people an admin names on a rule.
- **Escape hatch:** `SHIELD_IDENTITY_APP_ACCESS=off` on both planes makes §4.1 answer
  204, makes §4.3 ignore the rule sections, and turns approver decide rights off (step 2 of
  the gate), so deciding is exactly as today. `SHIELD_EXCEPTION_APPROVER_EMAIL=off` stops
  the approver emails only.

**Trust**
- **Users per device:** a device key gets people sets only for users its own heartbeat
  reported. A stolen key learns at most which AI apps its own users may open.
- **No unverified identities:** UPN-only users never select a set (same rule as
  `chains.py`: SID join keys only). A hook script's OS account name never selects one
  either.
- **Laptop-side tampering:** a local admin can edit `people.json`, but it is signed and
  bound to the device and fleet, so an edited file fails verification. The agent then
  falls back to the last good copy, then to the fleet set (§7).
- **Floor:** inventory blocks and `extra_denied` cannot be relaxed by any rule.
- **Requests are re-checked by Shield:** the laptop only decides whether to show the link.
  Creation resolves the person's settings itself (§4.3), so an edited agent that shows the
  link anyway still gets `exceptions_disabled`.

**Approvers**
- Approver rights are evaluated server-side on every decide call (and every read, with
  `reviewers_only`). Rule membership comes from the request's stored `rules`, and rights
  from current settings, so removing someone from a rule removes their rights at once.
- Approvers are signed-in people only, never keys.
- Self-approval is refused by the request's user id (today) and by the requester's
  directory UPN or mail (new, §4.3).
- "Approve always" and site-access approvals stay admin-only.
- The approver email carries no prompt, file, reason or requester.

**Older agents** (< 0.20.0) keep enforcing the fleet set and the fleet's request flag.
Shield still refuses a request from a person whose `requests` is off (§4.3), so an old
agent may show a link that then explains requests are not available. The portal says so
(§4.4); it is not a silent gap.

## 6. Packaging & deploy

- **New modules:**
  - `core/identity_app_access.py`: pure resolve for §3.1 and §3.2. It imports
    `core.identity_scopes` and `core.dlp.ai_access` only, never `core.directory`.
  - `core/exception_approvers.py`: the decide gate, rights and self-approval checks. It
    imports `core.directory.store` (admin image already copies `core/directory/`).
- **`Dockerfile.admin`:** the admin plane imports both (effective view, review routes), so
  both get a COPY line, enforced by `tests/test_admin_dockerfile_imports.py`.
  `core/email_resend.py` and `core/directory/` are already copied.
- No new pip dependencies.
- **Env flags:**
  - `SHIELD_IDENTITY_APP_ACCESS` (default on, `off` is the kill switch), both planes.
  - `SHIELD_EXCEPTION_APPROVER_EMAIL` (default on, `off` stops approver emails), data
    plane.
  - Approver emails need `RESEND_API_KEY` and `SHIELD_ALERTS_FROM` on the data plane.
    Without them, no email is sent and nothing fails.
  - Document all three with `SHIELD_IDENTITY_SCOPES` in the runbook.
- **Images and releases:** rebuild the data plane and admin images. Release agent 0.20.0
  (tag `device-agent-v0.20.0` after merge). The extension needs no change: it reads
  `/v1/local/policy` as before.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| No signed-in user, or several active sessions and no owner lookup | Fleet set (today's behavior) |
| User not in the directory, or UPN-only | Fleet set |
| §4.1 fails (offline, 5xx, bad signature) | Last good `people.json` until it expires, then the fleet set. Logged once per state change. Chosen over fail-closed so a Shield outage never takes approved apps away; the floor still applies (D3) |
| User switch before the server has the new heartbeat | The agent fetches only after the user-change heartbeat is accepted; until then the old copy (which has no entry for the new user) gives the fleet set |
| A rule names a catalog id that was removed | Skipped at resolve; the portal shows a stale-entry warning |
| `approved` and `blocked` name the same app in one rule | Validation error |
| Two groups, equal priority, one open and one allowlist | Allowlist, intersected approved lists |
| User approved an app that their group blocked | Allowed (more specific wins), unless the app is in the tenant floor |
| 300 groups, 5 assigned | Only assigned groups count (chains already cap transitive membership at 2,000) |
| More than 20 users on a multi-session host | The first 20 by session activity. The rest get the fleet set; the heartbeat reports the overflow |
| Redis down on the data plane | §4.1 returns 503 and the agent keeps the last good set. Exception creation fails as today |
| Prompt blocked in Claude Code, Codex, Copilot or OpenCode for a user with requests off | No link in the block reason. The hook route is unchanged |
| Old agent shows a link to a user with requests off | The request is refused with `exceptions_disabled` |
| Block for user A, request submitted after a switch to user B | The request names A (the kept block's `user_key`), if the device reported A in the last 30 days; else nobody |
| Tenant requests off, a rule sets `on` | That rule's people may ask (prompt, file, site); everyone else is offered nothing |
| Approver removed from the tenant | `member_role` is None, so they get 403 at once. A rule naming them gets a portal warning |
| Approver is also the requester | 403 `self_approval`, by user id or by directory UPN or mail |
| Approver bulk-denies a mix of their requests and others' | Theirs are denied; the others are in `skipped` as `not_your_scope` |
| Approver tries "Approve always" or a site-access request | 403 `admin_only` |
| Viewer who signed in with Shield's own sign-in is named an approver | May decide their rules' requests (today they can decide nothing) |
| Email not configured on the data plane | No approver email; the portal badge shows the count |
| Many requests in a few minutes | One email per approver per rule per 15 minutes |
| Request created before this ships (no `rules`) | Admins only, as today |
| Identity layers turned off later | §4.1 answers 204. Agents drop `people.json` on 204 and use the fleet set |

## 8. Test plan (Definition of Done)

- **`tests/test_identity_app_access.py`** (pure resolve):
  - every row of §3.1: mode replace, inherit, relax by a more specific layer, peers by
    priority and at equal priority, the floor;
  - catalog companion domains still approved;
  - `NEVER_DENY` is never denied;
  - stale catalog ids are skipped;
  - `requests` off forces `request_access` false;
  - the same chain resolves to the same result (memo).
- **Rule validation:**
  - limits, bad ids or hosts, approved and blocked overlap;
  - an approver who is not a member;
  - `validate_rule(check_stages=False)` still ignores the new sections for untouched rules.
- **§4.1:**
  - device key only;
  - users the device did not report are dropped;
  - chains read with one HMGET (a counting fake client), on the Upstash and redis-py shapes;
  - 204, 304 and 503 paths;
  - the signature verifies with the agent's verifier;
  - fleet bundle bytes and hash are unchanged with no sections set (regression guard);
  - `SHIELD_IDENTITY_APP_ACCESS=off` gives 204.
- **Agent:**
  - verify, store and reload `people.json`;
  - a tampered file is rejected;
  - selection by proxy owner, by loopback caller, by console, and the fleet fallback;
  - a hook's `X-Shield-User` never selects an entry;
  - PAC union;
  - notice text;
  - `enabled(user_key)` follows the per-user flag for proxy prompts, uploads, redactions
    and each coding agent's hook prompt block (no link when off);
  - a kept block keeps its `user_key` across a user switch, and `submit()` sends it;
  - a user change fetches only after the heartbeat is accepted;
  - offline keeps the last good copy until it expires.
- **Exceptions:**
  - `off` gives 404 `exceptions_disabled` for prompt, file, site and redaction requests;
  - `on` with the tenant off accepts prompt, file and site requests;
  - an `X-Shield-User` the device never reported is ignored;
  - `non_appealable` union;
  - the record carries `user_key`, `rules` and `chain_tag`;
  - the `prompt_exc_rule` index is maintained on create, decide and expiry;
  - the approver email: sent once per rule per 15 minutes, carries none of prompt, file,
    reason or requester, skipped when not configured or switched off;
  - reading: unchanged by default; `mine=1` and `/counts` `mine`; `reviewers_only` limits
    approvers to their rules and refuses others;
  - the gate's three steps, including a Shield-sign-in viewer approver and a non-admin key
    in `off`, `warn` and `enforce`;
  - decide rights are recomputed after a rule change;
  - "Approve always" and site requests refuse approvers with `admin_only`;
  - bulk deny reports `not_your_scope` and denies the rest;
  - self-approval refused by user id, by directory UPN, by directory mail and by the
    laptop hint;
  - audit rows carry `as` and `rules`;
  - webhook carries scope and rules, never people;
  - `SHIELD_IDENTITY_APP_ACCESS=off` turns approver rights off.
- **Couplings:**
  - `identity_guard._USER_KEY` is reused;
  - `prompt_exceptions` key names are listed in its docstring;
  - `require_decider` is added to `GATES` in `tests/test_tenant_config_write_scope.py`;
  - `Dockerfile.admin` imports;
  - `_version.py` equals kits `DEFAULT_AGENT_VERSION` at 0.20.0.
- **Gates:** full suite green in a clean venv; CI `pytest` and "Device agent installers"
  green.
- **Live check on ndml-votal-internal** (not prod):
  - block DeepSeek for Finance-Users;
  - the laptop's SID on the Finance row is blocked; moved to the Engineer row, it is
    allowed after one sync;
  - a Finance user with requests off gets no link in the browser or in Claude Code;
  - a Finance approver who is a viewer member gets the email, decides a Finance request
    and cannot decide an Engineering one.

## 9. Tasks (one PR each, in order)

1. **Resolver and validation.** `core/identity_app_access.py`, rule-section validation,
   and `/effective` additions. Admin and data plane, plus the `Dockerfile.admin` COPY.
2. **People-set endpoint.** §4.1, signed, with the HMGET helper and the escape hatch. Data
   plane.
3. **Agent 0.20.0.** Fetch after sync and after a user change, verify, per-user selection
   in the proxy and for loopback callers, PAC union, notices, telemetry scope,
   `enabled(user_key)` for every request offer including coding-agent hooks, `user_key` on
   kept blocks and in `submit()`, and the kits bump.
4. **Exception creation by identity.** The reported-user check, per-user `requests` for
   every kind, `non_appealable`, the record fields, the `prompt_exc_rule` index, and the
   approver email. Data plane.
5. **Scoped approvers.** `core/exception_approvers.py`: the decide gate, bulk-deny
   `not_your_scope`, self-approval by directory, audit fields, `mine` filter and count,
   `reviewers_only`, webhook fields, and the `GATES` update. Both planes, plus the
   `Dockerfile.admin` COPY.
6. **Portal.** Rule editor sections, the inventory's "Block for a group", the effective
   view, the "Requests I approve" view and badge, the `reviewers_only` switch, the
   old-agent warning, and runbook and customer docs.

## 10. Decisions for approval

- **D1. Where it is configured.** On team rules, assigned through People and groups (this
  spec), so one assignment carries guardrails, AI apps and exception settings. The
  alternative is `ai_access.groups` / `depts` / `users` maps next to `ai_access.fleets`,
  which keeps AI apps on the Endpoint DLP page but duplicates the assignment model.
  **Recommended: team rules.**
- **D2. May a person or group approve an app their fleet's allowlist does not?** Yes, the
  same "more specific relaxes" rule as identity layers, with inventory blocks and
  `extra_denied` as the floor. The alternative is tighten-only, where layers can only
  block more. **Recommended: yes.**
- **D3. When the people set is unavailable:** the last good copy, then the fleet set
  (fail to today's behavior). The alternative is the strictest set of any cached user.
  **Recommended: last good, then fleet.**
- **D4. Approvers:** portal members named on the rule, any role and any sign-in, limited to
  that rule's requests, never keys. The alternative is a new portal role "approver".
  **Recommended: named members.**
- **D5. Who can read the queue.** Today any portal member and any tenant key can read every
  request, including its prompt. Keeping that by default is non-breaking; `reviewers_only`
  lets a tenant limit reading to admins, admin keys and approvers (approvers to their
  rules). The alternative is to make that the default, which would stop current viewers
  and non-admin keys reading the queue and so needs a migration note. **Recommended: keep
  today's default, offer the switch.**

## 11. Review changes (2026-12-28)

What the review found, and where it is fixed:

| # | Finding | Fix |
|---|---|---|
| 1 | Agent 0.19.0 was already released (OpenCode, #725) | 0.20.0 throughout (§4.2, §4.4, §5, §6, §8, §9) |
| 2 | Coding-agent prompt blocks offered a request link whatever the person's setting | `ExceptionStore.enabled(user_key)` covers every offer, hooks included (§1, §4.2); hook routes unchanged (§2) |
| 3 | The decide gate refuses non-admin members, so named approvers could not decide | New gate `require_decider` with three steps (§4.3), added to `GATES` (§8) |
| 4 | "Anyone else gets 403" on reading would break today's viewers and keys | Reading unchanged by default; opt-in `reviewers_only` (§4.3, D5) |
| 5 | "Single, bulk" approve: there is no bulk approve | Bulk deny only, with `not_your_scope` in `skipped` (§4.3) |
| 6 | Approvers were never told a request was waiting | Approver email through `core/email_resend.py`, throttled, no content (§4.3) |
| 7 | No audit detail for a non-admin decision | `as` and `rules` on decide rows (§4.3) |
| 8 | Self-approval was called existing, but never matches a laptop request (`device:{id}`) | Directory UPN and mail checked at decide time (§4.3) |
| 9 | The agent sends no user when it submits a request | Kept blocks record `user_key`; `submit()` sends it; Shield accepts only reported keys (§3.3, §4.2, §4.3) |
| 10 | User-change trigger named `refresh_sessions`, which only toggles owner lookup | `refresh_identity` / `beat_if_user_changed`, fetch after the heartbeat (§4.2) |
| 11 | "The extension uses the calling session" read as existing | Stated as new: loopback owner lookup (§4.2) |
| 12 | One HGET per user (up to 20 round trips on Upstash REST) | One HGET plus one HMGET (§2, §4.1) |
| 13 | `identity_scopes.tag` does not exist | `identity_scopes.chain_tag` (§3.3) |
| 14 | `requests` did not say which request kinds it covers, or what `on` does with the tenant off | Defined per kind (§3, §4.3) |
| 15 | The kill switch said approver scoping "only narrows"; it now also widens | `SHIELD_IDENTITY_APP_ACCESS=off` turns approver rights off (§5) |
| 16 | Example approver on a real domain (`customer.com`) | `example.com` (§3) |
