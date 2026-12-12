# Spec: move a device to another fleet from the portal

Status: drafted 2026-12-07 for NDML (ask 6, "install once, manage from the portal").
Branch `spec/device-fleet-reassign`.

## 1. Problem & outcome

A laptop's fleet is fixed at install. It comes from the enrollment token, the installer
checks it against its own `FLEET` setting, and it is pinned in three places:
- the agent's `agent.json` (`cfg.fleet`);
- the device key's credentials (`credentials.json`);
- the trust store, which verifies every bundle with `expect_fleet`.

Shield's `/v1/edge/dlp-bundle` refuses any other fleet with 403.

To change a laptop's policy today, IT reinstalls it with another kit. That is the
opposite of what NDML asked for: install once, then decide everything in the portal.
The fleet decides the device mode (`fleet_modes`), the approved AI services
(`ai_access.fleets`), coding-agent hooks, the extension's `ai_access` copy, and soon
identity policies (3b).

**Outcome.**
1. In **Devices** an admin picks a new fleet for one device, or for many at once. The
   laptop enforces the new fleet's signed bundle within one sync (default 5 minutes;
   the agent also checks at once when the heartbeat says it was moved). There is no
   reinstall and no new token.
2. The move survives a reinstall. Reinstalling the same laptop (same hardware serial)
   with the original kit keeps the fleet the portal gave it.
3. The fleet change reaches the laptop **signed with the bundle key it pinned at
   install**. A network that can intercept TLS still cannot move a laptop to a looser
   fleet. This keeps today's guarantee that the pinned key, not the network, decides
   what a laptop enforces.
4. One kit can serve the whole company: install everyone with the `default` fleet's kit
   and sort laptops into fleets in the portal.

**Non-goals (v1)**
- Automatic rules ("department Finance goes to fleet `finance`"). These need the
  directory sync in 2b and are a follow-up task, off until then.
- Moving devices whose agent is too old (section 5). There is no `force` that would
  leave a laptop in a state it does not know about.
- Moving a device to another tenant.
- Browser extensions without the agent. Their fleet is the MDM-managed `fleet` setting;
  with the agent they follow it automatically, because they read policy from the agent.
- Laptops without a hardware serial in their record (very old agents, some VMs). These
  move fine, but a reinstall lands them in the token's fleet again (section 7).

## 2. Plane & latency contract

- **Admin plane:** the move routes, the portal, the audit row. Both planes mount
  `tenant_router` today, and so do these routes.
- **Data plane:**
  - the heartbeat response gains one header, with no extra read, because the device
    record is already in hand from `caller_device`;
  - a new device route, `GET /v1/devices/fleet-assignment`, which an agent calls only
    after it is told it was moved;
  - enrollment honours the stored assignment with one `HGET`.
- **Off the hot path.** Nothing changes on `/guardrails/*`, `cap/mint` or `tools/call`.
  The Claude Code hook route reads the fleet from the cached device record (30 s cache),
  so a moved laptop's hook setting follows within 30 s. No added latency.

## 3. Data model

Existing keys keep their shape:
- `devices:{t}` HASH device_id -> record. `record.fleet` stays the authority; a move
  rewrites it.
- Index hints in `core/dlp/device_index.py`: `device_serial:{t}` field
  `"{fleet}|{serial_hash}"`, `device_names:{t}:{fleet}` ZSET, `device_fleets:{t}` SET.

New:

| Key | Type | Value | Notes |
|---|---|---|---|
| `device_assign:{t}` | HASH | serial_hash -> `{"fleet", "at", "by"}` | The portal's choice for a laptop, kept across reinstall and revoke. Written only by a move. A move back to the device's token fleet still records it (simplest rule, one source of truth). |
| `device_lock:{t}:{device_id}` | STRING, SET NX EX 5 | `"1"` | One writer of a device record at a time (section 7). |

New fields on the device record:
- `fleet_assigned_at`, `fleet_assigned_by`.
- `enrolled_fleet`: the token's fleet, written at enrollment. Missing on older records,
  which means it equals `fleet`.

New field in `device_seen:{t}` (the heartbeat): `fleet`, the fleet the agent reports it
is enforcing. The portal shows **Moving to X** while `seen.fleet != record.fleet`.

On the laptop (agent state directory):
- `assignment.json`: the last verified signed assignment (section 4.3).
- `credentials.json`: `fleet` becomes the fleet in force, not the install's.
- `agent.json`'s `fleet` stays the install's **initial** fleet.

Tenant scoping: every key is under the caller's tenant from its key. A device key can
only read its own assignment, signed for its own `device_id`.

## 4. API / interface

### 4.1 Tenant (both planes)

| Method | Path | Auth | Body / result |
|---|---|---|---|
| PATCH | `/v1/tenant/me/devices/{device_id}` | registry write | `{"fleet": "finance"}`. Returns the device row with its `fleet`, `previous_fleet` and `fleet_state` (`moving` or `applied`). |
| POST | `/v1/tenant/me/devices/move` | registry write | `{"device_ids": [...1 to 500], "fleet": "finance"}`. Returns `{moved: [...], skipped: [{device_id, why}]}`. Each device is moved exactly as the PATCH would, with its own audit row. |

Status codes for the PATCH (the bulk route reports the same reasons per device):
- 404: no such device.
- 400: bad fleet id (`valid_fleet`).
- 409 `agent_too_old`: the device's `agent_version` is below `FLEET_ASSIGN_MIN`, or is
  unknown. The version is the last heartbeat's, else the one the agent sent at enroll.
  The message says which version is needed.
- 409 `busy`: another write to this device holds the lock; retry.
- 200: also returned when the device is already in that fleet (no-op, nothing written,
  no audit row).

Audit: `tenant_move_device` with `{device_id, hostname, from, to}`.

The device list gains `previous_fleet` and `fleet_state`, and its `fleet` filter keeps
working on the record's fleet.

### 4.2 Heartbeat (data plane)

`POST /v1/devices/heartbeat` still answers 204, with a new header
`X-Votal-Fleet: <record.fleet>` on every response. Older agents ignore headers, so
nothing changes for them. An agent that supports moves compares the header with its
fleet in force. When they differ it fetches the signed assignment at once instead of
waiting for the next bundle poll. The header is only a hint: nothing is changed on its
word.

The heartbeat body gains `fleet`, the fleet in force, stored in `device_seen`.

### 4.3 The signed assignment (data plane)

`GET /v1/devices/fleet-assignment` (device key only; added to `DEVICE_PATHS`):

```json
{ "header": {"tenant_id": "t", "fleet_id": "finance", "bundle_version": 1796000000,
             "issued_at": 1796000000, "expires_at": 1796000600, "kid": "..."},
  "policy": {"kind": "fleet_assignment", "device_id": "dev_ab12", "fleet": "finance",
             "from_fleet": "sales"},
  "signature": "..." }
```

- It is signed with the same Ed25519 bundle key and format as `/v1/edge/dlp-bundle`
  (`core.embodied.bundle.sign_bundle`), and valid for 10 minutes.
- The agent accepts it only when all of these hold:
  1. it verifies against the **pinned** key, for this tenant and for the `fleet_id` it
     names;
  2. `kind` is `fleet_assignment`;
  3. `device_id` is this laptop's;
  4. it is not expired;
  5. its `bundle_version` is not older than the last assignment it applied (no replay of
     an old move). The version is the time of the move, so the same version is the same
     move, which a reinstall gets back for its new device id.
- A normal policy bundle is never taken as an assignment, and an assignment is never
  taken as a policy bundle: the trust store refuses any bundle whose policy has `kind`.
  The same key signs robot bundles (`shield_mavlink`). A robot handed an assignment
  finds no `parameter_policies` and refuses every command (fail closed). That is a
  denial at worst, as with a laptop DLP bundle today, and needs control of the robot's
  bundle fetch.

### 4.4 Enrollment (data plane)

In `POST /v1/devices/enroll`, when the laptop's `serial_hash` has an entry in
`device_assign:{t}` naming a fleet other than the token's:
- **Agent new enough** (`agent_version` in the body is at least `FLEET_ASSIGN_MIN`):
  the device enrolls into the **assigned** fleet. The live-serial check runs against
  that fleet, and the token use is taken as usual. The response's `fleet` is the
  assigned one and it includes `"assignment": <signed assignment>`. The agent's check
  that the enrolled fleet matches its install accepts a different fleet only with a
  valid assignment for its new `device_id`.
- **Agent too old**: 409 before any use is taken or record created: "this laptop was
  moved to fleet `finance` in the portal; install agent X or later, or use the
  `finance` kit". Today's equivalent refuses after creating the device, leaving a ghost
  that blocks the next try.

### 4.5 Agent

| Step | What the agent does |
|---|---|
| Heartbeat hint or enroll answer differs from the fleet in force | `GET /v1/devices/fleet-assignment`; verify it (section 4.3) |
| Verified | Write `assignment.json`, then pull `/v1/edge/dlp-bundle?fleet=<new>` and verify that bundle with `expect_fleet=<new>` |
| New bundle verified | Store it, set `credentials.json` `fleet`, reload: PAC, CA hosts, hooks and `/v1/local/policy` follow the new policy. One log line "fleet sales -> finance"; the move itself is in Shield's audit log (`tenant_move_device`), not the laptop's DLP audit log |
| Until then | Keep enforcing the verified bundle on disk (the fleet in force before the move, even if the laptop was moved twice while offline) until it expires. A move never opens a fallback gap |
| Restart mid-move | At load the trust store accepts the assigned fleet's bundle, or else the `from_fleet` bundle that is still valid; the next sync finishes the move |
| Assignment fails to verify | Nothing changes; logged once per hour as "fleet assignment refused: <why>"; the heartbeat keeps reporting the old fleet, so the portal shows **Moving** and the admin can see it is stuck |

The heartbeat reports `fleet`, the fleet whose bundle is in force. `/v1/local/status`
reports `fleet`, `initial_fleet` (from `agent.json`) and `assigned_fleet` (the fleet the
last verified assignment names).

## 5. Security & backward compatibility

- **Opt-in by use.** Nothing changes until an admin moves a device. Bundles, tokens,
  kits and enrollment behave as today for every device never moved.
- **The pinned key still decides.**
  - A forged `X-Votal-Fleet` header only makes the agent ask for an assignment.
  - A replayed assignment for another device fails the `device_id` check; an old one
    for this device fails the version check.
  - A captured policy bundle for a looser fleet fails because the agent only switches
    `expect_fleet` on a verified assignment naming this device.
  - Tests cover each case.
- **A device still gets only its own fleet's bundle.** The 403 in `/v1/edge/dlp-bundle`
  stays and now checks the moved fleet.
- **Who can move.** Only `require_registry_write` callers, the same gate as changing
  the device policy and revoking a device, since a move can loosen a laptop's policy.
  A device key cannot reach these routes (not in `DEVICE_PATHS`).
- **Old agents.** `FLEET_ASSIGN_MIN` is the first agent release with this feature
  (planned 0.10.0; set at release). Older agents cannot be moved (409 with the version
  to install). The bulk move skips them and says so.
- **Kits.** The installer `FLEET` stays required for now; `default` is a normal value.
  The kit page gains one line: "Install everyone with one kit and move laptops in
  Devices."
- No escape-hatch flag is needed: nothing that already works changes behaviour.

## 6. Packaging & deploy

- Server: `core/dlp/devices.py`, `core/dlp/device_index.py`, `api/routes_devices.py`,
  `static/tenant.html`. No new module, so the `Dockerfile.admin` allowlist is
  unchanged (`tests/test_admin_dockerfile_imports.py` enforces it).
- Agent: `sync.py`, `trust.py`, `agent.py`, `_version.py`. Kits pin the new agent
  version (`core/dlp/kits.py`, held equal by a test).
- No new pip dependencies, no new env flags.
- Rollout order: deploy Shield (header and routes are harmless to old agents), release
  the agent, then moves become available per device as laptops upgrade.

## 7. Failure modes & edge cases

- **Concurrent writers of one record.** `note_ca` read-modify-writes the device
  record. A move between its read and write would be undone silently. Both now take
  `device_lock:{t}:{id}` (SET NX EX 5):
  - the move gives up with 409 `busy`;
  - `note_ca` waits up to 1 s, then writes only its own fields on a fresh read.
- **Two admins move the same device at once.** The lock serializes them and the last
  write wins. Both are audited.
- **Index hints after a move.** These are rewritten after the record:
  - serial field moved to `"{new}|{serial}"`;
  - names ZSET moved between fleets;
  - new fleet added to `device_fleets`.

  A crash between the record write and the index leaves a stale hint, which is already
  safe: every hint is checked against the record, and the hourly rebuild repairs it.
  The live-serial check after a move must find the device in its new fleet (tested).
- **Moving to a fleet with no policy of its own.** Allowed. It reads the tenant
  defaults, like any fleet. The portal lists known fleets (from devices, `fleet_modes`,
  `ai_access.fleets`, `agent_hooks` fleets) and accepts a new name.
- **Agent offline.** The move waits. The portal shows **Moving** until the heartbeat
  reports the new fleet.
- **Moved while the old bundle is about to expire.** The agent keeps the old bundle
  only while it is valid. Past that it enters today's grace and then fallback, the
  same as any laptop that cannot reach Shield.
- **Reinstall of a laptop without a serial.** It lands in the token's fleet; the portal
  shows it as a new device. Documented limit.
- **Device revoked, then reinstalled.** The assignment (by serial) still applies. To
  forget it, move the device back to the kit's fleet.
- **Signing not configured.** The move is refused with 503 (laptops could verify
  nothing), the same rule as kits and bundles.
- **Fail-closed or fail-open.** A move that cannot be verified changes nothing (the
  laptop keeps its current, signed fleet). It never fails open into a looser fleet,
  and never into no policy.

## 8. Test plan (Definition of Done)

Server (`tests/test_device_fleet_reassign.py`):
- **Bundle route follows the move:** after a move the old fleet's bundle is 403 and the
  new one 200; the audit row has from and to; moving to the same fleet writes nothing.
- **Version gate:**
  - 409 `agent_too_old` below `FLEET_ASSIGN_MIN` and when the version is unknown;
  - bulk move moves the rest and lists the skipped with reasons;
  - 404 and 400 cases.
- **Index:**
  - serial field and names ZSET moved;
  - a re-enroll of the live serial with the new fleet's token is still refused (409);
  - a full `device_index.rebuild` agrees with the incremental update.
- **Reinstall keeps the move:** enrolling with the old token keeps the assigned fleet,
  returns a signed assignment, and an old `agent_version` gets 409 before a use is
  taken (token use count unchanged, no record created).
- **Lock:** a move while `note_ca` holds the lock gives 409 `busy`; `note_ca` after a
  move keeps the new fleet.
- **Heartbeat:** carries `X-Votal-Fleet`, stores the reported `fleet`, and the device
  list shows `moving`, then `applied`.
- **Assignment route:**
  - verifies against the public key;
  - is refused to a non-device key;
  - names only the caller's device.

Agent (`tests/test_device_agent_fleet_reassign.py`, with the real Shield app as in
`test_device_agent_exceptions.py`):
- **End to end:** enroll in `sales` (monitor) and the same prompt is logged only. Move
  to `finance` (enforce) in the portal, run one heartbeat and sync, and the prompt is
  blocked. No reinstall, and `agent.json` untouched.
- **Forgeries:** each one leaves the fleet in force unchanged:
  - a forged header with no assignment;
  - an assignment for another device;
  - a replayed older assignment;
  - an assignment signed by another key;
  - a normal bundle presented as an assignment;
  - an assignment presented as a bundle.
- **No gap:** with Shield unreachable after the assignment is stored, the old bundle
  keeps being enforced (no fallback); a restart in that state converges on the next
  sync.
- **Reporting:** the heartbeat reports `fleet`; `/v1/local/status` reports `fleet`,
  `initial_fleet` and `assigned_fleet`.

Portal:
- the move control and bulk bar are wired;
- every value is escaped (the device-list escaping test extended);
- the script still parses.

Regressions:
- `test_device_rollout.py` (kits pin the version);
- `test_device_remote_model_server.py` (device paths list);
- `test_tenant_config_write_scope.py` (new write routes gated);
- the full suite green in a clean venv.

Manual, before merge: one Windows laptop or VM and one Mac. Move each between a
monitor and an enforce fleet and watch Devices go from **Moving** to the new fleet.

## 9. Tasks (one branch, one commit each)

1. **Server:** PATCH and bulk move, `device_assign`, record lock, index move, heartbeat
   header and `seen.fleet`, signed assignment route, enrollment rule, version gate.
2. **Agent:** follows a verified assignment; keeps the old bundle until the new one
   verifies; status and heartbeat fields; kits pin the version.
3. **Portal:** fleet control per row, bulk "Move to fleet", **Moving** badge, the kit
   page line.
4. **Docs:** `docs/device-dlp-runbook.md`, a "Move a laptop to another fleet" section.

Follow-up, not in this spec: automatic assignment rules from the directory (after 2b).
