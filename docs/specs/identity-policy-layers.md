# Spec: policies by user, group, department and fleet (NDML 3b)

Status: approved 2026-12-07. Builds on 2a (`docs/specs/device-user-identity.md`,
PR #644) and 2b (`docs/specs/directory-ad-sync.md`, PR #645). Branch
`spec/identity-policy-layers`, stacked on `spec/directory-ad-sync`.

## 1. Problem & outcome

NDML wants different guardrails for different people: Finance stricter than
Operations, one named user allowed what their group is not, everyone at least as
strict as the company policy. Today a team policy is picked only by a request header
(`policy_scopes`, `core/policy_scopes.py`). A laptop's guard call carries no team
header, and the user it names (`X-Shield-User`, 2a) is written to the audit row and
never used for policy.

**Outcome.** An admin assigns an existing team policy (a `policy_scopes` rule) to a
user, an AD/Entra group, a department or a fleet. When a laptop checks a prompt or an
upload, Shield works out who is signed in, which layers apply to them, and runs the
merged policy:

- precedence: **user, then group, then department, then fleet**, all above the
  **global policy, which is a floor nobody goes below**;
- a more specific layer may relax what a less specific one tightened, never below
  global;
- two groups that disagree: the strictest wins, unless the admin gave one a higher
  priority;
- the portal shows, for any person, the effective policy and which layer each
  guardrail came from.

Worked example (the NDML E2E): global screens Perplexity prompts with `warn`; the
`finance` rule blocks them; the `cfo-override` rule sets `warn`. Finance is assigned
`finance`, user `cfo` is assigned `cfo-override`. `jdoe` (Finance) is blocked; `cfo`
(Finance) gets `warn`; nobody gets less than global's `warn`.

**Non-goals (v1).**
- Which AI sites a laptop can open (`ai_access`, workstream 1, PR #642) per user or
  group. See decision D1.
- Policies for callers other than the device agent (apps, gateways, the extension).
  They keep header-selected team policies exactly as today.
- Mac local accounts and anyone matched to the directory only by UPN: they get the
  fleet layer only (section 5, Trust).
- Remote Desktop servers with several active users (2a left this undecided): on a
  device with two or more active sessions and no header match, only the fleet layer
  applies.
- Per-user exceptions settings and approvers: workstream 4 reuses this chain.

## 2. Plane & latency contract

**Both planes.**
- **Admin plane:** assignment writes, the per-user chain recompute (on the 2b sync
  thread), the effective-policy viewer.
- **Data plane, guard path touched:** `/guardrails/input` and `/guardrails/file`
  (the only guard routes a device key may call) pick the identity chain in the
  middleware, where `_apply_policy_scope` already runs (`core/middleware.py:537`).

**Budget.**
- A tenant without identity policies, and every non-device caller: unchanged, one
  dict lookup more (`identity.enabled`), no I/O.
- A device call, warm cache: **at most 0.5 ms added at p99**. Two in-process dict
  lookups (device users, user chain) and the per-chain memoized merge.
- A device call, cold cache: at most **two Redis reads**, run off the event loop
  (`asyncio.to_thread`), each cached 60 s in-process: one `HGET device_seen:{t}`
  for the device's current users, one `HGET id_chain:{t}` for the user's chain.
  The device id comes from the key-resolution cache, which already reads the key's
  metadata on a miss (`storage/tenant_store.py:598-616`); it now keeps `device_id`
  too, at no extra read.
- `cap/mint` and `tools/call` are not touched.
- **Gate:** `packages/votal-device-agent/loadtest/run_load.py` p50/p99 with the
  tenant setting on and off, warm and cold reported separately. If warm p99 adds
  more than 0.5 ms, the task does not merge.

## 3. Data model

### 3.1 Assignments (tenant config, beside the existing rules)

`policy_scopes` gains one object. Existing fields and header selection are unchanged.

```json
"policy_scopes": {
  "enabled": false,
  "selectors": [], "rules": [ {"id": "finance", "assigned_only": true, "match": {}, "input_guardrails": {...}} ],
  "identity": {
    "enabled": true,
    "assignments": [
      {"target": {"type": "dept",  "id": "finance"},              "rule": "finance"},
      {"target": {"type": "group", "id": "<group object id>"},    "rule": "traders", "priority": 10},
      {"target": {"type": "user",  "id": "<directory user id>"},  "rule": "cfo-override"},
      {"target": {"type": "fleet", "id": "branch-mumbai"},        "rule": "branch"}
    ]
  }
}
```

- `identity.enabled` works on its own: a tenant may use identity layers with header
  selection off (`enabled: false`), or both.
- `target.id`: a directory user id or group id (2b store), a department name, or a
  fleet name. A department is stored as the admin wrote it and matched
  case-insensitively (`Finance` and `finance` are the same department, so only one
  assignment each).
- `rule` must name a rule in `rules`. A rule marked `"assigned_only": true` may have
  an empty `match`; it is never selected by a header, only by assignments. Without
  the mark, an empty match stays a validation error as today, so existing configs
  and tests are unchanged.
- `priority`: an integer from 0 to 1000, default 0. It only breaks ties between
  targets of the same type.
- Limits: 2,000 assignments; at most one assignment per (type, id).

### 3.2 Per-user chains (Redis, recomputed off the guard path)

| Key | Type | Value |
|---|---|---|
| `id_chain:{t}` | HASH | field = laptop user key (`sid:S-1-...`), value = `{"chain": [[layer, rule, priority], ...]}` |
| `id_chain_ver:{t}` | STRING | JSON of the last recompute: `{at, users, stored, ms, v}` |
| `id_recompute` | SET | tenant ids waiting for a recompute |

- `chain` lists the user's own layers in precedence order, without fleet. For example,
  `[["dept","finance",0],["group","traders",10],["user","cfo-override",0]]`.
- A SID two directory users claim keeps the chain of the user 2b's `dir_keys` names
  as its owner (2b section 3.1).
- Fleet comes from the device at request time, so a laptop moved to another fleet (3a)
  needs no recompute.
- Only users with at least one non-fleet layer are stored. A missing field means
  "fleet layer only".
- Keys are SIDs only: on-premises AD SIDs and the derived Entra SIDs (2b section 3.1).
  `upn:` and `mail:` join keys are never written here.
- Recompute is a full rebuild of the hash for one tenant. It writes a new hash and
  renames it over the old one, so readers never see a half-built hash. It runs:
  - after a sync run or CSV import changes users or groups;
  - after an assignment write;
  - after a directory delete, which empties the hash.

  Each of these adds the tenant to `id_recompute`, and the 2b sync thread (admin plane,
  30 s tick) drains the set. Cost: one pass over `dir_users` plus the 2b group graph
  (cached). The test target is 100k users in under 60 s.
- Deleting the directory or turning identity off deletes `id_chain:{t}`.

### 3.3 The device's verified users (existing, one field added)

The guard path reads the device's latest heartbeat record, `device_seen:{t}` field
`{device_id}`, which 2a already fills with `console_user` and `sessions`. The
heartbeat now also writes `fleet` into that record, so one read gives both the
verified users and the fleet.

### 3.4 Merge (pure, memoized)

The layers build one **overlay**, which the existing tighten-only merge then puts on
top of global:

1. Start from an empty overlay. Apply the layers from least to most specific: fleet,
   department, groups, user.
2. Per stage and guardrail name, a more specific layer's guardrail **replaces** the
   overlay's entry. A layer may therefore relax what a less specific layer set.
   Custom policies (`custom_policy_input`/`_output`) are handled the same way, one
   `policy_id` at a time.
3. Groups at the same level: the highest `priority` wins outright. Equal priorities
   combine the tighten-only way: the stricter action, denylists unioned, allowlists
   intersected (the existing `_merge_guardrail` rules).
4. `effective = merge_config(global, overlay)`, the existing function. This keeps
   every floor guarantee: a guardrail global enables stays on at an action no weaker,
   denylists unioned, allowlists only narrowed, `tool_allowlist` global only.

The result is memoized per (cached config object, chain tuple), next to the existing
per-rule memo in `_Compiled`. A memo holds at most 5,000 chains per config object and
is then cleared.

## 4. API / interface

Mounted on both planes, under the existing policy-scopes router
(`api/routes_policy_scopes.py`). Writes require registry-write, like the other
policy-scopes writes, and are audited.

| Route | What |
|---|---|
| `GET /v1/tenant/me/policy-scopes/identity` | `{enabled, assignments, warnings[]}`. Warnings flag an assignment whose rule is gone, or whose user or group the directory no longer has |
| `PUT /v1/tenant/me/policy-scopes/identity` | Replace `{enabled, assignments}` with `expected_version`, which gives 409 on a concurrent edit (as the existing scopes writes do). Validated. Queues a recompute |
| `GET /v1/tenant/me/policy-scopes/effective?user=<directory user id or laptop key>&fleet=<name>` | Resolves live from the directory and assignments, not from `id_chain`. Returns `{user, match, chain:[{layer, target, rule}], stages:{input_guardrails:{name:{action, from}}}, floor_raised:[...]}`. `from` is the layer that set each guardrail, or `global`. `floor_raised` lists the guardrails where global overrode a looser layer. A UPN-only match answers with the chain it would have, plus `applies: false` and the reason |
| `POST /v1/tenant/me/policy-scopes/identity/recompute` | Queue a recompute now; answers 202 |

**Guard path (no new route).** For a device-key call on `/guardrails/input` or
`/guardrails/file`, with `identity.enabled` set and `SHIELD_IDENTITY_SCOPES=on`:

1. `device_id` comes from the key cache. The device's users come from `device_seen`
   (cached 60 s).
2. The user is the `X-Shield-User` key if it is the device's console user or one of
   its active sessions. With no header, or an unverified one, it is the device's
   console user, or its only active session when nobody is at the console.
   Otherwise there is no user.
3. The chain is fleet plus `id_chain[user]` (cached 60 s). The effective config is
   the memoized merge.
4. `request.state.policy_scope` becomes `Decision(rule="identity", value=<chain
   tag>, header="X-Shield-User")`.
   - The `X-Shield-Policy-Scope` response header and the telemetry `policy_scope`
     field carry it, as for header scopes.
   - The chain tag is the layer rules joined with `>`, for example
     `fleet:branch>dept:finance>user:cfo-override`, at most 128 characters.
   - Discovery (`record_seen`) is skipped for identity decisions.

A device call never reaches header selection when identity is on. Without identity,
device calls behave as today.

**Agent (optional task 6).** Agent 0.12.0 sends a heartbeat within 10 s of a console
user change, so a fast user switch is verified in seconds rather than at the next
5-minute heartbeat.

## 5. Security & backward compatibility

- **Opt-in twice.**
  - The tenant setting `identity.enabled` defaults to off.
  - The server flag `SHIELD_IDENTITY_SCOPES` defaults to `off` for the first release
    and is read live. With it off, the guard path never reads identity data, and the
    portal shows "identity policies are off on this server".
  - With either off, every request is handled exactly as today.
  - Migration note: set `SHIELD_IDENTITY_SCOPES=on` on the data plane (it applies the
    layers) and on the admin plane (the portal reads it only for its warning), then
    turn on the tenant setting.
- **The floor.**
  - Every effective config passes through `merge_config(global, ...)`, so no
    assignment, spoofed header or bug goes below global.
  - Any error while choosing the identity chain falls back to the global policy,
    the same rule `resolve` follows today.
  - A property test checks this guarantee (section 8).
- **Trust.**
  - The user comes only from what the laptop's own heartbeat reported, matched to the
    request's device key. A header naming any other user is ignored for policy, and
    still shown as Not verified on Telemetry, as in 2a.
  - Policy uses SID keys only. A UPN is claimed by the laptop, so a UPN-only match
    never selects a user, group or department layer (2b section 5 already states this).
- **Spoofing above the floor.** A local administrator can change what the agent
  reports. They could claim another user's layers (looser or stricter, never below
  global). This is the same trust as 2a's "Verified". The docs state it, and
  department or group policies must not be the only control for anything below the
  global floor.
- **Fail behavior.**
  - Redis error on a cold read: keep the last good cached value for up to 10 minutes,
    then use the fleet layer only.
  - Directory disconnected: `id_chain` is deleted and everyone gets the fleet layer.
  - The global floor always holds.
- **Tenant isolation.** Every key carries the tenant id from the caller's
  credential. The device id comes from the key's own metadata, not from a header.
- **Privacy.** The chain tag names rules and layer types, not people. The user key in
  the audit row is 2a's existing field, gated by `capture_user`. Identity policies
  require `capture_user` on: the portal refuses to enable them otherwise.

## 6. Packaging & deploy

- **New modules:**
  - `core/identity_scopes.py`: pure overlay, merge and chain functions, with no Redis
    or request access;
  - `core/directory/chains.py`: the recompute.
- **Imports:**
  - `core/directory/chains.py` is under `core/directory/`, which `Dockerfile.admin`
    already copies;
  - `core/identity_scopes.py` is imported by `api/routes_policy_scopes.py` (both
    planes), so it gets its own `COPY` line in `Dockerfile.admin`.
  - The guard path imports `core.identity_scopes` only. It never imports
    `core.directory`. The 2b guard test is extended to check that.
- **No new dependencies.**
- **Environment flags:**
  - `SHIELD_IDENTITY_SCOPES` (data plane, default `off`);
  - the existing `SHIELD_DISABLE_POLICY_SCOPES` turns off identity layers too.
- **Images to rebuild:** both. Agent 0.12.0 only if task 6 ships.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| User switched, heartbeat not yet sent | The header user is unverified, so the device's last verified console user is used (or the fleet layer). Task 6 shrinks this window to 10 s |
| Two or more active sessions, header user not among them | Fleet layer only |
| User in no assigned group or department | Fleet layer (or global) |
| User in 300 groups, 5 of them assigned | Only the assigned groups count; transitive membership comes from the 2b graph, capped at 2,000 |
| Assignment names a deleted rule | Ignored at merge, and `GET` warns |
| Assignment names a group or user the directory dropped | Ignored, and `GET` warns. Removed users keep resolving for 30 days (2b), so their chain stays until they are purged |
| Global policy changes after assignments | Nothing to recompute: the merge reads the current global, and the memo is per config object |
| Rule edited | Same: chains hold rule ids, not contents |
| Directory sync fails | The last good chains stay (2b keeps the last good copy) |
| `id_chain` cold read fails | The cached value is kept for up to 10 min, then the fleet layer only |
| 100k users, recompute | Batches of 500 `HSET`s into a temporary hash, then `RENAME`. The Upstash REST and redis-py clients are both covered by the compat test |
| Two admin replicas | The recompute takes the 2b per-tenant lock |
| Header scopes and identity both on | Device calls use identity, every other caller uses headers |
| `SHIELD_IDENTITY_SCOPES` off on the data plane, on in the portal | The portal warns. Requests run as today |
| `SHIELD_IDENTITY_SCOPES` on on the data plane, off on the admin plane | The portal warns although the layers apply. Set it on both planes |

## 8. Test plan (Definition of Done)

**Merge (task 1), pure.** A precedence table of at least 40 cases, including:
- user beats group, group beats department, department beats fleet;
- two groups conflict: strictest without priority, the higher priority with it;
- a user relaxes a group's `block` to `warn`, but not below global's `warn`;
- a layer enables a guardrail that global has off, and a more specific layer leaves it;
- denylists across layers, and allowlists narrowed but never widened past global;
- custom policies overridden by `policy_id`;
- `tool_allowlist` in a layer is ignored.

**Property test** (seeded random, no new dependency): for 2,000 random layer stacks,
every guardrail's effective action is at least global's, and every global denylist
entry is present.

**Chains (task 2):**
- recompute from a 2b fixture directory: departments, nested groups, a removed user;
- a UPN-only user never appears;
- the rebuild is atomic (a reader during it sees the old or the new hash);
- delete directory → hash gone;
- 100k users under 60 s in memory;
- the Redis compat test on both clients.

**Guard path (task 3):**
- a verified header user gets their chain;
- an unverified header falls to the device's console user;
- two active sessions → fleet;
- an unknown user → fleet;
- identity off, or the flag off → byte-identical to today;
- a non-device key ignores `X-Shield-User`;
- a Redis outage → last good, then fleet, never below global;
- Redis call count: zero on a warm cache and at most two cold;
- every existing `tests/test_policy_scopes_*` unchanged and green;
- the guard path does not import `core.directory`.

**Load:** `run_load.py` with the setting on and off; warm p99 delta at most 0.5 ms;
numbers in the PR.

**Portal (task 4):**
- wired to routes that exist;
- directory names, group names and rule ids escaped, tested under node with hostile
  values;
- the effective viewer shows `from` for each guardrail;
- no em dashes.

**Manual, before merge** (on the 2a Entra VM, the 2b test tenant):
- Finance blocked, `cfo` warned, as in the section 1 example;
- move `jdoe` out of Finance in Entra: after one delta sync and one recompute the
  result changes, with no agent action;
- fast user switch with task 6.

**Clean venv:** the full suite is green.

## 9. Tasks (one branch, one commit each)

1. **Merge:** `core/identity_scopes.py` (overlay, precedence, ties, the chain tag),
   with the precedence table and the property test. Validation lets an `assigned_only`
   rule have an empty `match`.
2. **Assignments and chains:**
   - validation;
   - the `identity` routes and the effective viewer;
   - `core/directory/chains.py` recompute;
   - queueing it from 2b's sync, import and delete;
   - `Dockerfile.admin`.
3. **Guard path:**
   - the key cache keeps `device_id`;
   - the heartbeat writes `fleet` into `device_seen`;
   - the middleware picks the identity chain behind `SHIELD_IDENTITY_SCOPES`;
   - Redis-count and fallback tests, plus the load run.
4. **Portal:** Policy scopes > "Assign to people" (pick from the directory: a user, a
   group, a department or a fleet; choose a rule and a priority), plus "Effective policy
   for..." with the source of each guardrail.
5. **Docs:** a runbook section, the trust note (spoofing above the floor), and the
   migration note.
6. **(Optional) Agent 0.12.0:** a heartbeat within 10 s of a console user change.

## 10. Decisions (approved 2026-12-07)

- **D1, AI site access per group or user:** not in 3b. v1 covers guardrails on
  prompts and uploads. Per-group and per-user `ai_access` gets its own spec once
  #642 and #643 merge.
- **D2, agent heartbeat on user switch:** included as task 6 (agent 0.12.0).
- Spec approved as written: tasks 1 to 6.
