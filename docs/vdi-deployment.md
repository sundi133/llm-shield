---
title: Device agent on VDI and session hosts
layout: default
nav_order: 89
permalink: /vdi-deployment/
description: "Run the Votal device agent on Azure Virtual Desktop, Windows Server RDS, Citrix and Horizon: pooled golden images, multi-session hosts, what is covered, and the AG-59 POC steps."
---

# Device agent on VDI and session hosts
{: .no_toc }

The Votal device agent runs on Windows virtual desktops: pooled
(non-persistent) and persistent desktops, and multi-session hosts where many
people share one Windows machine. This page covers the golden image, what
changes on a multi-session host, what is and is not covered, and a POC
script for RFP item AG-59.

1. TOC
{:toc}

## Supported platforms

| Platform | Pooled desktops | Persistent desktops | Multi-session hosts |
|---|---|---|---|
| Azure Virtual Desktop (Windows 10/11 Enterprise multi-session) | Yes | Yes | Yes |
| Windows Server 2019, 2022, 2025 with RD Session Host | Yes | Yes | Yes |
| Citrix Virtual Apps and Desktops (VDA on Windows) | Yes | Yes | Yes |
| VMware Horizon (Windows desktops and RDSH farms) | Yes | Yes | Yes |
| Linux VDI desktops | No | No | No |

You need **device agent 0.17.0 or later** and a Shield admin portal from the
same release.

## How it works on a session host

Every browser on the host goes through the one agent: the proxy setting, the
certificate and the extension policies are machine-wide. On a host with more
than one person signed in, the agent also:

- **Names the person.** For each request, the agent finds the Windows
  session that opened the connection and records that person and session in
  the audit record and in Telemetry. Rows read as `asmith on avd-pool-01`,
  not just the host. A request from a service (session 0) is recorded as
  `SYSTEM`. If the owner cannot be found (the connection already closed), the
  row says `unknown`. A missing identity never blocks a prompt.
- **Tells the right person.** A block notice appears in the session that was
  blocked, not on the console. If that session has signed out, the notice
  goes to the console session. Services get no notice.
- **Scales its Shield budget.** A laptop asks Shield at most 60 times a
  minute. A session host allows 60 a minute per signed-in session, up to
  1200 a minute by default. Above that, checks are skipped, counted and
  follow your `fail_mode`, as on a laptop.

The agent turns this on by itself (`vdi.mode: auto`) when Windows reports
more than one interactive session, or when the edition is a multi-session
one (Windows 10/11 Enterprise multi-session, or Windows Server with the RD
Session Host role). A single-user laptop is unchanged.

Session user names are personal data. They are recorded only in your own
tenant's Telemetry, as the browser extension's user id already is.

## Pooled desktops: the golden image

A pooled VM resets at sign-out, so it loses the key it enrolled with and
enrols again at every boot. Shield treats each pool seat (pool name plus host
name) as one device:

- A reset seat enrols again as the **same device**: one row per seat in
  Devices, however many times it reboots.
- Clones that share the hypervisor's serial number are still separate seats.
- A reset seat does not spend an enrolment token use. Each new seat spends
  one, as a laptop does.
- Laptops keep the 24-hour protection against a cloned serial.

### 1. Make a kit for the pool

In the portal, open **Endpoint DLP > Devices > Enrollment > Rollout kits**.
Choose your RMM or Intune, Windows, and the fleet. In **VDI pool**, enter the
pool's name (lowercase letters, digits, `.`, `_` and `-`, for example
`avd-pool`). Tick **Persistent desktops** only if the desktops keep their disk
between sign-ins. Set **Laptops** (uses) to at least the number of seats in
the pool.

The kit's `windows/install-command.txt` then ends with:

```
VDIPOOL=avd-pool ENROLLATBOOT=1
```

### 2. Install in the golden image

Install the MSI in the golden image with the command from the kit, as
System:

```
msiexec /i votal-device-agent-0.17.0.msi /qn SHIELDURL=... TENANTID=... FLEET=... PINNEDPUBLICKEY=... ENROLLMENTTOKEN=... VDIPOOL=avd-pool ENROLLATBOOT=1
```

| Property | Meaning |
|---|---|
| `VDIPOOL=<name>` | The image's clones are seats of this pool. |
| `VDIPERSISTENT=1` | Persistent desktops. Leave it out for pooled desktops (the default is 0). |
| `ENROLLATBOOT=1` | The image itself never enrols. The agent remembers the image's host name at its first start, and only a VM with a different host name (a clone) enrols. |

The agent's log on the image says `ENROLLATBOOT: ... is the golden image, not
enrolling`. That is expected.

### 3. Seal and publish

Seal the image with your platform's usual steps (sysprep, Citrix MCS or PVS,
Horizon instant clones) and publish it. Each clone enrols within a minute of
its first boot, and again after every reset, as the same device.

If an image was enrolled before sealing anyway (installed without
`ENROLLATBOOT=1`), every pooled clone notices the key belongs to another host,
drops it and enrols as its own seat.

### 4. Check the pool

In **Devices**, a **Pool** card shows the pool's seats and how many are live.
Click it to list only that pool. Each seat shows `pool <name>` under its
fleet.

## Settings

| Setting | Where | Default |
|---|---|---|
| `vdi.mode` | DLP policy (`PUT /v1/tenant/me/dlp-policy`) | `auto`: on with more than one session or on a multi-session edition. `on`: always. `off`: never (the console user is named, as on a laptop). |
| `vdi.shield_per_minute_per_session` | DLP policy | 60 |
| `vdi.shield_per_minute_max` | DLP policy | 1200 |
| `SHIELD_DEVICE_VDI_ENROLL=off` | Shield admin plane environment | Pool enrolment is treated like a laptop (the serial rule applies). |

Example policy fragment:

```json
"vdi": {"mode": "auto", "shield_per_minute_per_session": 60, "shield_per_minute_max": 1200}
```

## What is and is not covered

Covered:

- AI use in browsers and AI desktop apps inside the virtual desktop or
  published session, for every signed-in person.
- Pooled, persistent and multi-session hosts on the platforms above.

Not covered:

- Linux VDI desktops.
- AI use on the person's own laptop that only displays the remote desktop.
  That laptop's own agent or extension covers it.
- RDP clipboard and drive redirection. Use your VDI platform's own policy
  (Citrix, AVD or Horizon) for those. Copy controls inside the session are on
  [Copy and paste controls](/copy-paste-controls/).

## POC script: AG-59 (data protection over remote desktop and VDI)

### What you need

- An Azure Virtual Desktop host pool with a Windows 11 Enterprise
  multi-session host (or a Windows Server 2022 RD Session Host), and two test
  users, A and B.
- A rollout kit made with **VDI pool** set (above), and agent 0.17.0 or
  later.
- A DLP rule or custom policy that blocks a test string, for example the
  test card number `4111 1111 1111 1111`.

### Test 1: the right person is named and told

1. Install the agent on the host with the kit's command and restart it.
2. Sign in as user A and as user B, each in their own remote session.
3. As user B, open ChatGPT in Edge and send a prompt containing
   `4111 1111 1111 1111`.
4. **Expect:** the prompt is blocked. A notice appears in B's session only.
   User A sees nothing.
5. In the portal, open **Telemetry**. **Expect:** the row names user B and
   the host, for example `userB on avd-pool-01`.
6. Repeat as user A. **Expect:** the row names user A.

### Test 2: a pooled desktop re-enrols as the same device

1. Publish a pooled image built as in "Pooled desktops: the golden image".
2. Start one VM from it and wait a minute. **Expect:** one new row in
   **Devices** under the pool.
3. Sign out (the VM resets) and start it again. Do this five times.
4. **Expect:** still one row for that seat, with a recent "Last seen", and
   blocks still enforced after each reset.

### Test 3: load (optional)

Sign in 30 sessions on one host and send prompts from each. **Expect:**
prompts keep being screened. If the per-host budget is reached, the skipped
checks follow `fail_mode` and are counted on the device.

## Troubleshooting

| Symptom | Check |
|---|---|
| A clone never enrols | The agent's log. If it says the host is the golden image, the clone has the image's host name: give clones their own names. |
| One row per boot instead of one per seat | The MSI was installed without `VDIPOOL`, or `SHIELD_DEVICE_VDI_ENROLL=off` is set on the admin plane. |
| Rows name the console user, not the session's | `vdi.mode` is `off` in the DLP policy, or the agent is older than 0.17.0. |
| `enrollment token has no uses left` for a new seat | The kit's uses are spent by new seats. Make a new kit with more uses and update the image. Existing seats keep enrolling. |
| Kit tokens expire | A kit token lasts at most its days setting. Refresh the image with a new kit before it expires. |
