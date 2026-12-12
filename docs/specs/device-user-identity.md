# Signed-in user on devices and in Telemetry

Status: draft, awaiting approval. Workstream 2a of the NDML plan (ask 2: "user identity:
Windows user, email, AD").

## 1. Problem & outcome

Today a device-agent event names a laptop, never a person:
- Telemetry rows from a device key show the hostname or "Device agent"
  (`_add_device_hostnames`, `api/routes_tenant_self.py`).
- The Devices list has no user.
- Prompt exceptions from a laptop are filed as `device:{device_id}`
  (`core/prompt_exceptions.requester`).

NDML wants every event tied to a real person, and their DPO approved named-user
telemetry.

**Outcome**
- The Devices list shows who is signed in at each laptop (`NDML\jdoe`, or
  `AzureAD\JohnDoe` on an Entra-joined PC), with the laptop's recent users on hover.
  IT can find a person's laptops by user name.
- Every prompt and upload the agent screens through Shield carries the console user.
  Telemetry shows that user next to the hostname, with **Verified** when the user is
  one the laptop's own heartbeat reported.
- The agent's own decisions (blocklist and rule hits, uploaded as runtime events)
  carry the same user.
- All of it is off until the tenant turns on **Record the signed-in user**.

**Non-goals (later workstreams)**
- **Email, department and groups.** These come from the directory (2b, Microsoft
  Graph first). 2a sends a UPN *hint* when Windows has one locally; it is a display
  hint and is never used for policy.
- **Policy by user or group** (3b). 2a only records identity; nothing decides on it.
  A test asserts the user header never reaches policy evaluation.
- **Exceptions per person or approver routing** (4). Requests stay `device:{id}`.
- **Shared machines, RDS and Citrix.** The user decision is still open, so v1
  attributes events to the **console** session, or, when no one is signed in at the
  console and exactly one session is active, to that session (a Windows client
  reached over Remote Desktop, such as an Azure VM). With two or more active
  sessions no one is attributed. Other sessions are listed on the device (section 7).
- **The browser extension on its own.** It keeps sending the managed `userId` it has
  today. With the agent installed, the extension already routes prompts and uploads
  through the agent (`agentScreen`, `agentScreensUploads` in
  `examples/browser-extension/background.js`), so those events get the console user
  from the agent. The plan's task T4 ("extension asks the agent who am I") is
  therefore dropped.

## 2. Plane & latency contract

| Part | Plane | On the guard path? |
|---|---|---|
| Heartbeat `users` field, device users store, search index | Data plane route (`/v1/devices/heartbeat`), not the guard path | No |
| `X-Shield-User` and `X-Shield-User-Name` on `/guardrails/input` and `/guardrails/file` from a device key | Data plane, **guard path** | Two header reads and two short strings added to the audit row. No I/O, no policy read, no lookup |
| Telemetry user name and Verified badge | Both planes, read route `/v1/tenant/me/telemetry` | No. One extra HMGET per page, in the same `run_read` as the hostnames |
| Devices column and search by user | Both planes, `/v1/tenant/me/devices*` | No |
| Agent identity read | Laptop | On the agent's decision path, from an in-memory cache refreshed at most every 10 s |

Budgets:
- **Server:** a test counts Redis calls on `/guardrails/input` with a device key and
  both headers, and requires the same count as without them.
- **Agent:** `packages/votal-device-agent/loadtest/run_load.py --profile smoke`
  before and after. Quote the p50/p99 **delta**, not absolutes (absolute latency
  swings about 4x day to day).

## 3. Data model

**User key.** A stable id that survives a rename:
- `sid:S-1-5-21-...` when Windows (or an AD-bound Mac) gives a SID. On Windows this
  is the console session token's user SID. This is the same `objectSid` /
  `onPremisesSecurityIdentifier` that 2b joins on.
- `local:<short name>` otherwise (a local Mac account). It is only meaningful together
  with the device id, which every row already carries.
- Shape checked by `^(sid:S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}|local:[A-Za-z0-9._-]{1,64})$`.

**Heartbeat body** (agent 0.11.0, only when the bundle's `privacy.capture_user` is on):

```json
"users": {
  "console": {"key": "sid:S-1-5-21-1-2-3-1104", "name": "NDML\\jdoe",
              "upn": "jdoe@ndml.in", "since": 1796000000},
  "sessions": [{"key": "sid:S-1-5-21-1-2-3-1201", "name": "NDML\\asmith",
                "type": "remote", "state": "disconnected"}]
}
```

- `console` is null when nobody is signed in at the console.
- `upn` is optional.
- `sessions` lists other signed-in sessions, at most 10. These are never attributed
  to events.

**Server (Redis, tenant-scoped)**
- `device_seen:{t}` field `{device_id}`, existing HASH, rewritten on every heartbeat.
  It gains:
  - `console_user` `{key, name, upn?, since}`;
  - `sessions` (at most 10);
  - `recent_users`: at most 10 `{key, name, upn?, first, last}`, server-maintained,
    newest first, dropped after 30 days.
- `device_users:{t}`, new HASH, field `"{device_id}|{user_key}"` →
  `{name, upn?, first, last}`.
  - Written when a pair is new, or its `last` is more than 1 h old, so a heartbeat
    every 5 minutes does not rewrite it.
  - A field is deleted when its pair drops out of `recent_users`, and all of the
    device's fields are deleted on revoke.
  - Bounded by devices × 10.
  - This is what Telemetry reads (one HMGET per page).
- `device_user_index:{t}`, new ZSET, lex members `"{term} {device_id}"` with score 0
  (the same member format as the hostname index).
  - Terms are the lower-cased name without its domain (`jdoe`), the full name
    (`ndml\jdoe`) and the UPN.
  - The device's **recent** users are indexed, not only the current one, so
    "jdoe's laptop" is still found while jdoe is signed out.
  - It is a hint: every hit is checked against `device_seen.recent_users`, and a
    stale member is removed when a lookup finds it.
  - Rewritten only when the set of recent users changes.
  - The hourly `device_index` rebuild rebuilds it from `device_seen`
    (`device_index.VERSION` goes to "3", so each tenant rebuilds once).
- **Audit rows** (guard path, existing `metadata`) gain
  `device_user: {"key": ..., "name": ...}` for device-key calls that sent a valid
  header.
  - Nothing else changes, and other callers' rows are unchanged.
  - With ClickHouse, `telemetry_context` already copies `X-Shield-User` into
    `user_id`. That stays as it is.

**Tenant setting.** `privacy.capture_user` (bool, default `false`) in the device
policy (`core/dlp/device_policy.py`, next to `capture_excerpt`). It travels in the
signed bundle, so the agent knows whether to send anything.

## 4. API / interface

**Agent → Shield (data plane, device key)**
- `POST /v1/devices/heartbeat`: optional `users` as above. A malformed `users` is
  **dropped**, not 400: a heartbeat must never fail over identity. The server also
  drops it when the tenant's policy has `capture_user` off (this is the heartbeat
  route, so a cached policy read is fine here).
- `POST /guardrails/input` and `/guardrails/file`: headers `X-Shield-User: <key>` and
  `X-Shield-User-Name: <name>` (128 printable characters at most). Stored only for a
  `vdk_` key and a key that matches the shape; otherwise ignored.
- `POST /v1/shield/runtime/events`: each event's `detail` gains `user_key` and
  `user_name`, taken from the agent's audit record at decision time.

**Tenant (both planes)**
- `GET /v1/tenant/me/devices` rows gain `user` (the console user `{name, upn?}` or
  null), `recent_users` and `sessions`. Unchanged for devices that never sent `users`.
- `GET /v1/tenant/me/devices/by-user?q=<prefix>&limit=50`: up to 50 device rows
  (at most 100) one of whose recent users matches the prefix, most recently used first,
  each with `matched_user`. It is separate from the paged list, so the list's cursors
  and indexes are untouched. With the indexes off (`SHIELD_DEVICE_INDEX=off`) it reads
  the fleet view instead.
- `GET /v1/tenant/me/telemetry` device rows gain
  `device_user: {name, upn?, verified}`. `verified` means the pair is in
  `device_users`. The name comes from there when present (so a renamed account shows
  its new name), else from the row.
- The Telemetry `q` search also matches the stored `device_user.name`.

**Laptop**
- `/v1/local/status` gains `user` (console user, or null) and `capture_user`.

**Portal**
- Devices: a **User** column (name, UPN and recent users on hover), and a
  "Search by: hostname | user" choice next to the search box.
- Telemetry: device rows read "jdoe on LAPTOP-1" with a **Verified** or **Not
  verified** badge.
- Device policy: a **Record the signed-in user** switch with a privacy note, and
  "needs agent 0.11.0".

## 5. Security & backward compatibility

- **Off by default.** With `capture_user` off:
  - the agent reads nothing and sends nothing;
  - the server drops heartbeat users;
  - every row, response and screen is as today.

  There is no behaviour change to opt out of, so no escape-hatch flag is needed.
- **Trust level.**
  - The user comes from the agent, which runs as LocalSystem / root. The person at
    the keyboard cannot read the device key or change what the agent sends.
  - **Verified** means "this laptop's heartbeat reported this user". It is not an AD
    or Entra proof; that is 2b.
  - A non-agent caller sending `X-Shield-User` with a tenant key gets nothing new:
    the header is stored for device keys only.
- **Never policy.** Nothing in `core/` reads `device_user`. A regression test runs a
  policy that would differ by user and asserts that the header changes no verdict.
- **Privacy.**
  - Hostname-level data becomes person-level, which is why it is opt-in.
  - The docs privacy note lists exactly what is stored (key, account name, optional
    UPN, sign-in times) and the 30-day recent-user window.
  - No user is stored for traffic while nobody is signed in.
  - Turning the switch off stops new collection. Old rows keep what they recorded,
    under the existing telemetry retention.
- **Older agents** send no users; the column shows "-". **Older Shields** ignore the
  new heartbeat field and headers (unknown heartbeat fields are already ignored).
- **Coding-agent hooks** (`/v1/shield/hooks/*`) keep their own `X-Shield-User` from
  the hook script. That is unchanged and out of scope.

## 6. Packaging & deploy

- **Policy hash:** `capture_user` is accepted but never added as a default, so a
  policy that does not mention it keeps its hash and no laptop re-downloads its bundle.
- **Server:** `core/dlp/devices.py`, `core/dlp/device_index.py`,
  `core/dlp/device_policy.py`, `api/routes_devices.py`, `api/routes_classify.py`
  (header read only), `api/routes_tenant_self.py` (read route), `static/tenant.html`.
  - No new module, so the `Dockerfile.admin` allowlist is unchanged
    (`tests/test_admin_dockerfile_imports.py`).
  - No new pip dependency, no env flag.
- **Agent:**
  - new `votal_device_agent/identity.py`, using `pywin32` (`win32ts`,
    `win32security`, `winreg`), already a Windows dependency in
    `packages/votal-device-agent/requirements.txt`;
  - on macOS, only system binaries (`stat`, `id`, `dscl`);
  - `engine.py`, `model.py`, `audit.py`, `agent.py`, `local_api.py`;
  - `_version.py` becomes 0.11.0, and kits pin 0.11.0.
- **Rollout:** deploy Shield, release agent 0.11.0, then turn the switch on per
  tenant.
- **Merge order:** #642 (0.9.0) and #643 (0.10.0) are open. This branch takes 0.11.0
  and will rebase on them. Conflicts are limited to the version pin and
  `DEVICE_PATHS`-style lists.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Nobody signed in (sign-in screen, after sign-out) | `console` null; events carry no user headers; row shows "no user" |
| Screen locked | The session still belongs to its user, so background traffic is attributed to them (correct: it is their session). The plan's "lock → no user" test is changed to **sign out → no user** |
| Fast user switch | The cache refreshes at most every 10 s, so an event within 10 s of a switch can carry the previous user. Documented; the heartbeat after the switch reports the new console user |
| One RDP session, nobody at the console (Windows client over Remote Desktop) | That session's user is reported as `console` and attributed: they are the only person using the machine |
| Two or more active sessions, nobody at the console (RDS, Citrix) | `console` null; the users appear under `sessions` with `type: remote`; events carry no user. Per-session attribution waits for the RDS decision |
| Domain controller unreachable (laptop off-network) | The SID comes from the session token and the name from WTS, both local. Only the UPN lookup can fail; it is then omitted |
| Account renamed in AD | Same SID key; the next heartbeat updates the name in `device_users`; Telemetry shows the new name for old rows too |
| Not running as SYSTEM (dev or test mode on Windows) | `WTSQueryUserToken` is refused; the SID falls back to `LookupAccountName` on the WTS name, else the user is reported with no key and no header is sent |
| Malformed or huge `users` in a heartbeat | Dropped, heartbeat still 204; `sessions` capped at 10, strings capped |
| Header with a bad shape, or from a non-device key | Ignored; the row is stored as today |
| Redis down on the Telemetry read | The page shows names from the rows, with no Verified badge (the same fallback as hostnames) |
| 2 users take turns on one laptop many times a day | `device_users` is written at most hourly per pair; `recent_users` is capped at 10 |
| Revoked device | Its `device_users` fields and index members are deleted with it |
| macOS without AD binding | Key `local:<name>`, no SID or UPN. An Entra-only Mac (Platform SSO) is treated the same in v1; 2b can map it by email |

Fail mode: identity is best effort and never blocks or delays a decision. Any error
reading it means "no user" for that event.

## 8. Test plan (Definition of Done)

**Agent** (`tests/test_device_identity.py`, with faked `win32ts`, `win32security`,
`winreg` and faked macOS subprocess output):
- **Windows:**
  - console user gives key, name and UPN;
  - no console session;
  - sign-in screen (empty WTS user);
  - user switch after the cache expires;
  - one active RDP session with nobody at the console is attributed; a disconnected
    one, or two active ones, are listed under `sessions` and not attributed;
  - not SYSTEM (token refused) falls back to `LookupAccountName`;
  - UPN source missing;
  - SID-to-name cache hits.
- **macOS:**
  - console user via `/dev/console`;
  - root or loginwindow means no user;
  - AD-bound user with SMBSID gives `sid:`;
  - local user gives `local:`.
- **Opt-in:**
  - with `capture_user` off, no identity call is made, no header is sent and no
    `users` field is in the heartbeat;
  - when it is on, each is present.
- **End to end** against the real app (as in `test_device_agent_exceptions.py`):
  - a prompt screened through Shield stores `device_user` on its row;
  - Telemetry returns it with `verified: true`;
  - a header naming a user the heartbeat never reported gives `verified: false`.
- **Agent-side budget:** `run_load.py --profile smoke` before and after, with the
  delta quoted in the PR.

**Server** (`tests/test_device_user_identity.py`):
- Heartbeat:
  - stores the console user, recent users (capped, 30-day pruning) and sessions;
  - drops a malformed `users` and still answers 204;
  - drops `users` when `capture_user` is off.
- `device_users` write throttling (hourly per pair). Revoke clears it and the index.
- `by-user` search:
  - prefix on name without domain, full name and UPN;
  - a stale index member is filtered and removed;
  - the rebuild agrees with the incremental update.
- Guard path:
  - header stored only for `vdk_` keys and valid shapes;
  - **the same Redis call count** with and without the headers;
  - the header changes no verdict (a policy that would differ by user).
- Telemetry read:
  - one HMGET per page for users (call count);
  - renamed SID shows the new name;
  - Redis error falls back to row names without a badge;
  - `q` matches the user name.
- Devices list rows are unchanged for devices that never sent users (golden test, as
  in `test_device_fleet_list.py`).

**Portal:**
- the User column, search choice, Telemetry badge and policy switch are wired to
  routes that exist;
- every value is escaped (node test with hostile names, as in 3a);
- the script parses.

**Regressions:**
- `test_device_remote_model_server.py`;
- `test_tenant_config_write_scope.py`;
- `test_device_rollout.py` (kits pin 0.11.0);
- `test_metrics_off_hot_path.py`;
- the full suite green in a clean venv.

**Manual, before merge** (your Entra setup, as described for workstream 1):
- On an Entra-joined Windows 11 VM, sign in as user A: Devices shows
  `AzureAD\<A>` with A's UPN, and a prompt row says A, Verified.
- Switch to user B: within 10 s new rows say B.
- Sign out: rows say "no user".
- On the Mac: Devices shows your local account.
- Optionally, on an AD domain VM: `LAB\jdoe`.

## 9. Tasks (one branch, one commit each)

1. **Agent identity module** (`identity.py`): Windows and macOS, cache, fakes, unit
   tests. Confirm the Entra UPN source on the VM.
2. **Server store:**
   - heartbeat `users`, `device_users`, `recent_users`, index, revoke cleanup,
     rebuild;
   - `privacy.capture_user` in the device policy;
   - `by-user` route;
   - Devices list fields.
3. **Guard path and Telemetry:**
   - agent sends the headers on screening calls and `user_key`/`user_name` on runtime
     events;
   - server stores `device_user` on rows (header read only);
   - read-route resolution with Verified, and `q` search;
   - Redis-count and no-policy-effect tests;
   - agent 0.11.0 and the kits pin.
4. **Portal:** Devices User column and search by user, Telemetry user and badge, the
   policy switch.
5. **Docs:**
   - runbook section "See who is signed in";
   - privacy note (what is stored, retention, how to turn it off);
   - the Entra and AD test steps.

Follow-ups, not in this spec: email, department and groups from the directory (2b);
per-session attribution for RDS and Citrix once decided; exceptions filed per person
(4).
