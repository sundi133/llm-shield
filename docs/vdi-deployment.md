---
title: Device agent on VDI and session hosts
layout: default
nav_order: 89
permalink: /vdi-deployment/
description: "Run the Votal device agent on Azure Virtual Desktop, Windows Server RDS, Citrix, Horizon and Linux VDI: pooled golden images, multi-session hosts, what is covered, and the AG-59 POC steps."
---

# Device agent on VDI and session hosts
{: .no_toc }

The Votal device agent runs on Windows and Linux virtual desktops: pooled
(non-persistent) and persistent desktops, and multi-session hosts where many
people share one machine. This page covers the golden image, what changes on
a multi-session host, the Linux install, what is and is not covered, and a
POC script for RFP item AG-59.

1. TOC
{:toc}

## Supported platforms

| Platform | Pooled desktops | Persistent desktops | Multi-session hosts |
|---|---|---|---|
| Azure Virtual Desktop (Windows 10/11 Enterprise multi-session) | Yes | Yes | Yes |
| Windows Server 2019, 2022, 2025 with RD Session Host | Yes | Yes | Yes |
| Citrix Virtual Apps and Desktops (VDA on Windows) | Yes | Yes | Yes |
| VMware Horizon (Windows desktops and RDSH farms) | Yes | Yes | Yes |
| Citrix Linux VDA (RHEL, Rocky, Ubuntu, SUSE) | Yes | Yes | Yes (hosted shared desktops) |
| VMware Horizon Linux desktops | Yes | Yes | No (one user per desktop) |
| Amazon WorkSpaces Linux (Ubuntu, Rocky) | Yes | Yes | No |
| xrdp on Ubuntu or RHEL | Yes | Yes | Yes |

You need **device agent 0.17.0 or later** on Windows, **0.18.0 or later** on
Linux, and a Shield admin portal from the same release. Linux packages are
for x86_64: a `.deb` for Ubuntu 20.04 or later and Debian 10 or later, and an
`.rpm` for RHEL, Rocky and Alma 8 or later and SUSE 15.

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

## Linux desktops and session hosts

The Linux agent works the same way as on Windows: one agent per machine, a
local proxy the browsers are pointed at, and, on a host shared by several
people, the request's own user named and told.

### 1. Make a Linux kit

In the portal, open **Devices**, then **Rollout kits**, and choose **Linux
image or config management (Ubuntu, RHEL)**. Set **VDI pool** for a pooled
image, as on Windows. The kit has:

| File | What it is |
|---|---|
| `linux/managed.json` | The agent's settings, including the enrollment token. Treat it as a password. |
| `linux/install.sh` | Downloads the `.deb` or `.rpm` for this machine, checks it against the release's `SHA256SUMS`, installs `managed.json` (root only, mode 600) and the package, then runs `verify`. |

### 2. Install

On one machine, or in the golden image:

```bash
sudo ./install.sh
```

With Ansible, Puppet, Packer or cloud-init, do the same two steps yourself:
copy `managed.json` to `/etc/votal/device-agent/managed.json` (owner root,
mode 600), then install the package. The agent refuses a `managed.json` other
users can read. The package installs:

| Path | What |
|---|---|
| `/opt/votal/device-agent/bin/` | The agent (also on the path as `votal-device-agent`) |
| `votal-device-agent.service` | The systemd service, enabled and started on install |
| `/var/lib/votal/device-agent/state/` | The device key and state, root only |
| `/etc/opt/chrome`, `/etc/opt/edge`, `/etc/chromium` policies | The proxy, the extension and the device CA for Chrome, Edge and Chromium |
| `/etc/firefox/policies/policies.json` | The proxy and the device CA for Firefox, HTTP/3 off. An existing file is kept and our keys added. |
| System CA store | The device CA, through `update-ca-certificates` (Debian, Ubuntu) or `update-ca-trust` (RHEL family) |

Logs: `journalctl -u votal-device-agent`. Check: `sudo votal-device-agent verify`.

Removing the package (`apt-get remove` or `dnf remove`) tells Shield, then
puts back every file the agent wrote, unless someone changed it since.

For notices and older Chrome builds, install `libnotify-bin` and
`libnss3-tools` (Debian, Ubuntu) or `libnotify` and `nss-tools` (RHEL family).
The packages recommend them.

### 3. Pooled Linux images

As on Windows: install with a pool kit in the golden image. The agent sees
`EnrollAtBoot` and does not enrol the image itself. Before sealing, clear
`/etc/machine-id` (your platform's usual step, for example Citrix MCS and
Horizon instant clones do it for you) so each clone gets its own. Each clone
enrols at first boot under the pool and keeps one row per seat across resets.

### 4. Multi-session Linux hosts

On a Citrix Linux VDA hosted shared desktop or an xrdp host, the agent finds
which signed-in user opened each connection from `/proc` and systemd-logind,
names that user in **Telemetry** and shows the notice in that user's desktop
only. `vdi.mode` `auto` turns this on with more than one user session, or when
the Citrix Linux VDA or xrdp is installed. Directory users (for example
`alice@corp.example` through SSSD) are shown by their full name.

Shield admin plane switch: `SHIELD_DEVICE_LINUX=off` refuses Linux enrolment
and hides Linux kits.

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

- On Linux, browsers other than Chrome, Chromium, Edge and Firefox, and
  desktop apps that ignore both the browser policies and the proxy
  environment variables (the opt-in terminal coverage sets those for shells).
- Linux on ARM (aarch64). Packages are x86_64 only for now.
- AI use on the person's own laptop that only displays the remote desktop.
  That laptop's own agent or extension covers it.
- RDP clipboard and drive redirection. Use your VDI platform's own policy
  (Citrix, AVD or Horizon) for those. Copy and paste controls inside the
  session work as on a laptop.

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

### Test 4: Linux session host

1. On a RHEL 9 Citrix Linux VDA host (or Ubuntu 24.04 with xrdp), run the
   Linux kit's `sudo ./install.sh`. **Expect:** `verify` passes every
   critical check (it says "enrolled", "agent running", "device CA trusted").
2. Sign in as user A and user B, each in their own session.
3. As user B, open Chrome or Firefox and send the test card number to
   ChatGPT. **Expect:** blocked, a notice in B's desktop only.
4. In **Telemetry**, **expect** the row to name user B and the host.
5. Run `sudo dnf remove votal-device-agent` (or `apt-get remove`).
   **Expect:** the browser policy files and the CA are gone, and the device
   shows as uninstalled in **Devices**.

## Troubleshooting

| Symptom | Check |
|---|---|
| A clone never enrols | The agent's log. If it says the host is the golden image, the clone has the image's host name: give clones their own names. |
| One row per boot instead of one per seat | The MSI was installed without `VDIPOOL`, or `SHIELD_DEVICE_VDI_ENROLL=off` is set on the admin plane. |
| Rows name the console user, not the session's | `vdi.mode` is `off` in the DLP policy, or the agent is older than 0.17.0. |
| `enrollment token has no uses left` for a new seat | The kit's uses are spent by new seats. Make a new kit with more uses and update the image. Existing seats keep enrolling. |
| Kit tokens expire | A kit token lasts at most its days setting. Refresh the image with a new kit before it expires. |
| Linux: `verify` says "readable by other users" | `managed.json` must be owner root, mode 600: `sudo chmod 600` it. |
| Linux: Chrome shows certificate errors | Chrome before the CA policy reads only the user's NSS database: install `libnss3-tools` or `nss-tools` and sign in again. |
| Linux: no notice appears | `notify-send` is missing (`libnotify-bin` or `libnotify`), or the session has no desktop (ssh). The block still applies. |
| Linux: enrolment refused with 403 | `SHIELD_DEVICE_LINUX=off` is set on the admin plane. |
