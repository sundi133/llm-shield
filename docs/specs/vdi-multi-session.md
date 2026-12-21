# Spec: Device agent on VDI and multi-session Windows hosts

Status: approved 2026-12-08; building 2026-12-21 on `feat/vdi-multi-session`.
Spec 6 of the NDML RFP "Not supported" set.

## 1. Problem & outcome

AG-59 asks for data protection when AI apps are used over remote desktop or
VDI. The agent has never been built or tested for that, and reading the code
shows five concrete failures on the common setups: Azure Virtual Desktop,
Citrix Virtual Apps and Desktops, VMware Horizon, and Windows Server RDS.

1. **Non-persistent desktops never enrol after the first day.** A pooled VM
   resets at logoff, so its stored credentials vanish and the agent enrols
   again at every boot with the same BIOS serial. Enrolment refuses a serial
   heard from in the last 24 hours (`core/dlp/devices.py:107-114`,
   `SHIELD_DEVICE_REENROLL_LIVE=reject` by default). The VM then runs without
   a policy bundle. Clones whose hypervisor gives them the same serial collide
   the same way.
2. **One agent serves many people, but is rate-limited as one person.** The
   agent asks Shield at most 60 times a minute per device
   (`votal_device_agent/model.py:31`). On a host with 30 users, prompts above
   that are skipped and fall to `fail_mode`.
3. **Rows say which machine, not which person.** Every decision on a session
   host carries the host's device id (`audit.py`). The signed-in-user work
   (#644) names one console user per device, which is wrong for multi-session.
4. **Block notices reach only the console.** `WindowsSender` sends to the
   console session only (`votal_device_agent/notify.py:186-197`). Remote
   desktop users never see why a prompt was blocked.
5. **No platform support for Linux**: `platform/__init__.py:29` covers
   macOS and Windows only. Linux VDI desktops are out of scope here (see
   non-goals).

What already works on a session host, and needs no change: the proxy and PAC
settings are per machine (`ProxySettingsPerUser=0`,
`platform/machine_policies.py:89`), the CA is in the machine store, and
extension and Firefox policies are machine-wide. So every session's browser
already goes through the one agent.

Outcome:
- The agent runs correctly on Windows 10/11 multi-session (AVD), Windows
  Server 2019/2022/2025 RDS and Citrix or Horizon session hosts, on both
  persistent and non-persistent (pooled) VMs.
- **Identity.** Each decision records the Windows user and session that made
  the request. Telemetry and the Devices page show "user on host".
- **Notifications.** Block notices go to the session that was blocked.
- **Capacity.** The Shield rate cap scales with the number of active sessions.
- **Enrolment.** Non-persistent VMs enrol cleanly at every boot. They appear
  once per pool in the Devices list, not once per boot.
- **Proof.** A documented and tested setup guide for AVD and Citrix, plus a
  load test with 30 concurrent sessions, which together turn AG-59 from "not
  supported" into a tested claim.

Observable success: on an AVD multi-session host with two users signed in,
user B's blocked ChatGPT prompt shows a notice in B's session only. Telemetry
shows `userB on avd-pool-01`. After the pooled VM is rebooted and reset, it
re-enrols within one minute, with no new row in the Devices list.

Non-goals:
- Linux and macOS VDI desktops. A Linux agent is a separate project.
- AI use on the user's own laptop that only displays a remote desktop. The
  laptop's own agent covers its own browser. Traffic inside the remote
  session leaves from the session host, which is what this spec covers.
- RDP clipboard and drive redirection controls. These belong to the VDI
  platform's own policy (Citrix, AVD, Horizon). Spec 3 covers copy controls
  inside the session.
- Session-host app publishing (RemoteApp) of AI desktop apps beyond what the
  proxy already sees.

## 2. Plane & latency contract

- **Device agent**: per-connection identity, per-session notices, dynamic
  rate cap, VDI enrolment mode.
- **Admin plane**: Devices page shows pools and users; enrolment accepts the
  VDI identity.
- **Data plane**: `/guardrails/input` receives the user in a header it
  already supports for the extension. No change to the route.

Guard path: no added server latency. On the laptop or host:
- Looking up the owner of a connection adds one `GetExtendedTcpTable` call per
  new client connection, cached by local port for the connection's life.
  Budget: under 1 ms.
- No change for single-user laptops. The lookup runs only when the host has
  more than one interactive session, or `vdi_mode` is set.

## 3. Data model

Signed device policy (`core/dlp/device_policy.py`) gains:

```json
"vdi": {
  "mode": "auto",              // auto | off | on
  "shield_per_minute_per_session": 60,
  "shield_per_minute_max": 1200
}
```

`auto` turns on multi-session behaviour when Windows reports more than one
interactive session, or the OS is a multi-session SKU (Windows 10/11
Enterprise multi-session, or Server with the RD Session Host role).

Enrolment identity for VDI (`core/dlp/devices.py`):
- The agent sends `vdi: {"pool": "<name>", "persistent": false}` when the MSI
  property `VDIPOOL=<name>` is set. The property is baked into the golden
  image.
- For a non-persistent pool, the server keys the device on
  `pool + hostname`, not on the serial:
  - re-enrolling the same `pool + hostname` replaces the earlier record (the
    VM is the same seat after a reset);
  - the serial check is skipped for pool members.
- Redis: the existing device record gains `pool` and `persistent`. A new index
  `device_pool:{tenant_id}:{pool}` is a SET of device ids, so the Devices page
  can group by pool. No other new keys.
- The 24-hour live rule stays for everything that is not a pool, so laptops
  keep today's protection against a cloned serial.

Per-decision identity (agent audit and Telemetry):
`{"os_user": "DOMAIN\\name", "session_id": 3}`. These go in the audit record,
and in the existing `X-Agent-Key`-style user header sent to Shield, so
Telemetry rows name the person. The values come from the session that owns
the client socket.

## 4. API / interface

**Agent internals:**
- `platform/sessions.py` (new, Windows): `owner_of(local_port) -> (pid,
  session_id, user)` using `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`,
  `ProcessIdToSessionId` and `WTSQuerySessionInformation`. Built on `ctypes`
  and the `win32ts` the agent already bundles.
- `proxy.py`: in `request`, resolve the client connection's owner once, from
  the peer port of `flow.client_conn`, and attach it to the decision.
- `notify.py`: `WindowsSender.send(title, body, session_id=None)` targets the
  given session, and falls back to the console session.
- `model.py`: the per-minute cap is `min(max, per_session x active
  sessions)`, re-read every 60 s.
- `agent.py` enrolment sends `vdi` when `VDIPOOL` is set.

**MSI properties** (Windows kit, `install-command.txt`):
- `VDIPOOL=<name>`: marks a pool image.
- `VDIPERSISTENT=0|1`: default 0 when `VDIPOOL` is set.

**Server:**
- `POST /v1/devices/enroll` accepts the optional `vdi` object.
- `GET /v1/tenant/me/devices?pool=<name>` filters by pool. The Devices page
  shows a "Pool" column, and a collapsed row per pool with its member count
  and live members.

## 5. Security & backward compatibility

- No change for laptops. `vdi.mode: auto` does nothing on a single-session
  machine, and the serial rule is unchanged unless `VDIPOOL` is set.
- Pool enrolment still needs a valid enrolment token from the kit. The pool
  name is not a credential. A device that claims a pool can only replace
  devices with the same `pool + hostname` in its own tenant, not other
  devices.
- Session user names are personal data. They are recorded only in the
  tenant's own Telemetry, as the extension's user id already is, and the
  runbook says so.
- Escape hatches: `vdi.mode: off` in the device policy, and
  `SHIELD_DEVICE_VDI_ENROLL=off` on the server (pool enrolment is treated
  like a laptop).

## 6. Packaging & deploy

- No new pip dependencies. `ctypes` comes from the standard library, and
  `win32ts` is already bundled.
- New agent module `platform/sessions.py`, plus MSI properties in the WiX
  source and the kit's `install-command.txt` template.
- Server changes in `core/dlp/devices.py` and `api/routes_devices.py`. Both
  are already in the admin image.
- Agent release, data-plane and admin images, and a kit template change.
- A golden-image guide: install the agent in the image with `VDIPOOL`, then
  seal the image. The agent must not enrol before sealing. The MSI
  `ENROLLATBOOT=1` property defers enrolment to first boot of each clone.

## 7. Failure modes & edge cases

- **Connection owner cannot be found** (the socket closed, or the lookup
  failed): record `os_user: unknown` and notify the console session. Never
  block for lack of identity.
- **A user with several sessions** (two RDP sessions): the decision carries
  the exact session id, and notices go to that session.
- **System processes** (session 0, services) using AI APIs: recorded as
  `SYSTEM`. The notice is dropped.
- **Clones from one image, before sealing:** `ENROLLATBOOT=1` stops a
  pre-seal enrolment from being baked in. If one was baked in anyway, the
  first clone keeps it and the others re-enrol under the pool rule.
- **Pool renamed or hostname reused across pools:** the key includes the
  pool, so there are no collisions across pools.
- **Many sessions:** the cap is bounded by `shield_per_minute_max`. Above it,
  calls are skipped, counted and follow `fail_mode`, as today.
- **Proxy throughput with 30+ sessions:** the multi-session load test is a
  release gate. If one mitmproxy process cannot hold the p95 budget, the
  release notes give the supported session count per host.
- **Citrix or Horizon optimisation packs** that route media outside the
  session do not carry AI traffic. Nothing to do.
- **FSLogix and roaming profiles:** the extension and Firefox policies are
  machine-wide, so no per-profile state matters.

## 8. Test plan (Definition of Done)

- **Agent unit tests:**
  - `owner_of` with faked iphlpapi and WTS answers (session, user, unknown);
  - decisions carry the owner;
  - notices target the session and fall back to the console;
  - cap scales with the session count and is bounded;
  - `auto` mode stays off on a single session.
- **Server:**
  - pool enrolment replaces the same `pool + hostname` and skips the serial
    rule;
  - laptops keep the 24-hour rule;
  - the pool index and filter;
  - the kill switch;
  - existing device and enrolment tests pass untouched.
- **Kit:** the MSI properties appear in `install-command.txt` when set, and
  the WiX properties are wired up (template test).
- **Field validation** (documented, not CI):
  - AVD Windows 11 multi-session with two users: blocks, notices and
    Telemetry names.
  - A non-persistent pool reboot loop of 5 cycles: one device row.
  - A Citrix VDA on Server 2022.
  - The AG-60 load harness with 30 concurrent sessions.
- Full suite green in a clean venv; CI `pytest` gate passes.

## Tasks (one PR each, in order)

1. **Server**: pool enrolment (`vdi` object, `pool + hostname` key, pool
   index, Devices filter and column), kill switch. Tests.
2. **Agent**: `platform/sessions.py`, per-connection owner on decisions and
   in the Shield user header, per-session notices. Tests.
3. **Agent**: `vdi` policy block, session-scaled rate cap, `VDIPOOL`,
   `VDIPERSISTENT` and `ENROLLATBOOT` MSI properties, kit template. Tests.
4. **Validation**: the AVD and Citrix field runs and the 30-session load test,
   with a report in `packages/votal-device-agent/loadtest/reports/`.
5. **Docs**: VDI deployment guide (golden image, pools, what is and is not
   covered) and the RFP POC steps for AG-59 (no em dashes).

## Progress

- Task 1 (server): built. Also: a reset seat spends no enrolment-token use and
  still enrols when the token's uses are spent (a 50-seat pool resetting
  daily would otherwise empty a kit token); pool cards come with the first
  Devices page.
- Task 2 (agent identity and notices): built. Owners are named whatever
  `privacy.capture_user` says, per section 5; `vdi.mode: off` turns it off.
  The real-API lookup runs in the Windows CI job
  (`tests/test_vdi_sessions_windows.py`).
- Task 3 (policy, cap, MSI, kit): built, agent 0.17.0. `ENROLLATBOOT=1`
  remembers the first host the agent starts on as the image; a clone with
  another host name enrols. A non-persistent seat whose key was issued to
  another host (baked into the image) drops it and enrols as its own seat.
- Task 4 (field validation): **owed**. Needs an AVD multi-session host, a
  Citrix VDA on Server 2022 and the 30-session load run; the report goes in
  `packages/votal-device-agent/loadtest/reports/`. Until then AG-59 is
  "built and unit-tested", not "field-tested".
- Task 5 (docs): `docs/vdi-deployment.md`, with the AG-59 POC script.

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-59 | Supported and tested on Windows multi-session and pooled VDI (AVD, RDS, Citrix, Horizon); Linux VDI desktops not supported |
| AG-44 | Per-user reporting also on session hosts (with #644 for single-user laptops) |
| AG-60 | The 30-session load test adds evidence |
