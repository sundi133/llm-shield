# Spec: Device agent on Linux VDI desktops

Status: draft 2026-12-21, awaiting approval. Follows
`docs/specs/vdi-multi-session.md` (Windows VDI), whose non-goal this was.

## 1. Problem & outcome

`docs/specs/vdi-multi-session.md` makes the agent work on Windows virtual
desktops. Linux virtual desktops are still unsupported: the agent has no
Linux platform at all. `platform.system()` returns `"other"` for Linux
(`platform/__init__.py:29`), Shield refuses `os: linux` at enrolment
(`core/dlp/devices.py:93`, `OS_NAMES = ("macos", "windows")`), and every
OS-specific piece (service, key store, CA trust, proxy, browser policies,
notifications, identity) has a macOS and a Windows branch only.

Linux virtual desktops in customer estates, all reaching AI services through
a browser or a terminal:

| Platform | Linux desktops | Multi-session |
|---|---|---|
| Citrix Virtual Apps and Desktops, Linux VDA (RHEL, Rocky, Ubuntu, SUSE) | Yes | Yes (hosted shared desktops) |
| Omnissa (VMware) Horizon Linux desktops | Yes | To confirm in task 0 |
| Amazon WorkSpaces (Ubuntu, Amazon Linux 2, RHEL) | Yes | No |
| xrdp on Ubuntu or RHEL (self-built) | Yes | Yes |
| Azure Virtual Desktop | No Linux session hosts | n/a |

Outcome: the same agent, as a Linux build, on Ubuntu 22.04 and 24.04 and
RHEL 9 (Rocky and Alma included) virtual desktops, pooled or persistent,
single- or multi-session. It gives the Windows VDI outcome: screened prompts,
named users, per-session notices, pool enrolment.

Observable success: on a Citrix Linux VDA host with two users signed in,
user B's blocked ChatGPT prompt in Chrome shows a notice on B's desktop only,
and Telemetry shows `userB on rhel-pool-01`. A pooled clone re-enrols as the
same Devices row after a reset.

What is covered on Linux:
- Chrome, Chromium, Edge and Firefox in the desktop session.
- Terminals, SDKs and CLI agents that honour `HTTPS_PROXY` (opt-in, as
  `TerminalCoverage` on the other platforms).
- Claude Code and Codex hooks (they run on Linux; `agent_hooks.py` already
  has Linux paths to add).

Non-goals:
- Linux laptops and workstations as a supported fleet. The build will run
  there, but the rollout, posture and support statements are for VDI images
  first.
- AI desktop apps on Linux. There is no official ChatGPT or Claude desktop
  app for Linux; anything else goes through the proxy only if it honours the
  proxy settings.
- Device posture on Linux (disk encryption, firewall). Reported as
  `unsupported` in v1.
- Wayland or X11 screen and clipboard controls. Copy controls stay
  Windows and macOS.
- Distros other than the ones named. Debian, Fedora and SUSE probably work
  and are not tested.
- A local model. As everywhere, every check goes to Shield.

## 2. Plane & latency contract

- **Device agent (Linux)**: a new platform layer, the same engine, proxy and
  sync code.
- **Admin plane**: enrolment accepts `os: linux`; Devices, rollout kits and
  downloads gain Linux.
- **Data plane**: no change. `/guardrails/*` receives the same headers.

Guard path: no added server latency. On the desktop, the connection-owner
lookup reads `/proc/net/tcp` and `/proc/net/tcp6` once per new client
connection, cached for the connection's life (budget: under 2 ms on a host
with 5,000 sockets). Single-session desktops skip it, as on Windows.

## 3. Data model

No new Redis keys. Existing records take a new value:
- Device record `os: "linux"`. `os_version` is the `PRETTY_NAME` from
  `/etc/os-release`, for example `Ubuntu 24.04.1 LTS`.
- `serial_hash`: SHA-256 of `/sys/class/dmi/id/product_serial` (root
  readable), else of `/etc/machine-id`. Pool members are keyed on
  pool + hostname as on Windows, so clones sharing a serial do not collide.
- Rollout kit record: `platforms` may include `"linux"`.

On the desktop (all root-only unless stated):

| Path | Holds |
|---|---|
| `/opt/votal/device-agent/` | the binary (read-only) |
| `/etc/votal/device-agent/managed.json` | managed settings, the Linux counterpart of the MSI properties and the macOS profile (root-owned, 0600: it holds the enrolment token) |
| `/var/lib/votal/device-agent/state/` | bundle, audit, CA, `agent.json` (0644, holds no secret) |
| `/var/lib/votal/device-agent/state/device.key` | the device key, 0600 root (no keychain or DPAPI on Linux) |
| `/var/log/votal/` | logs |

## 4. API / interface

**Agent platform layer** (each with a `run` callable, tested by recording
commands, as the macOS and Windows code is):

| Piece | Linux implementation |
|---|---|
| `platform.system()` | `"linux"` |
| Service | systemd unit `votal-device-agent.service`, root, `Restart=always`, started at boot |
| Managed settings (`managed.py`) | `managed.json` with the same keys (`ShieldURL`, `TenantID`, `Fleet`, `PinnedPublicKey`, `EnrollmentToken`, `ExtensionIDs`, `VdiPool`, `VdiPersistent`, `EnrollAtBoot`, `TerminalCoverage`, and so on) |
| Key store (`credentials.py`) | the existing 0600 file store, under the state folder, root-owned |
| CA trust (`trust_store.py`) | system store: `/usr/local/share/ca-certificates/` + `update-ca-certificates` (Debian, Ubuntu) or `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust` (RHEL). Chrome and Edge: the managed policy that adds trust anchors (confirmed in task 0), else each user's NSS database at sign-in. Firefox: `Certificates.Install` in its policy |
| Proxy (`proxy_settings.py`, `machine_policies.py`) | Chrome, Chromium and Edge managed policy (`ProxyMode` `pac_script`, `ProxyPacUrl`) in `/etc/opt/chrome/policies/managed/`, `/etc/chromium/policies/managed/` and `/etc/opt/edge/policies/managed/`; Firefox `/etc/firefox/policies/policies.json` (and the distro's own path, for example `/usr/lib64/firefox/distribution/` on RHEL); GNOME system proxy through a dconf system profile, for apps that read it |
| Extension forcelist | `ExtensionInstallForcelist` in the same Chrome and Edge policy files. Linux browsers honour it without domain join, so no managed-PC check is needed |
| Native messaging host | `/etc/opt/chrome/native-messaging-hosts/`, `/etc/chromium/native-messaging-hosts/`, `/etc/opt/edge/native-messaging-hosts/`, `/usr/lib/mozilla/native-messaging-hosts/` |
| Terminal coverage (`terminal.py`) | opt-in: `/etc/profile.d/votal-proxy.sh` and `/etc/environment.d/` set `HTTPS_PROXY`, `NO_PROXY` and the CA bundle variables |
| Coding-agent hooks (`agent_hooks.py`) | Claude Code managed settings at `/etc/claude-code/managed-settings.json`; Codex at its Linux path |
| Who is signed in (`identity.py`) | systemd-logind: `loginctl list-sessions` and `show-session` (user, seat, state, remote or local). Console user = the active session on `seat0`, else the only active session |
| Connection owner (`platform/sessions.py`) | `/proc/net/tcp{,6}`: the client socket's row gives its uid and inode directly; the owning pid is found by matching the inode under `/proc/<pid>/fd`; the session from `/proc/<pid>/cgroup` (`session-<id>.scope`). uid 0 and system slices are `SYSTEM` |
| Session count | logind's sessions of class `user` that are active or online |
| Multi-session SKU (auto mode) | none on Linux: `auto` turns on with more than one user session, or when the Citrix Linux VDA or xrdp service is present |
| Notifications (`notify.py`) | `runuser -u <user> -- notify-send` with `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus`, to the blocked session's user, else the console user. Title and body are passed as argv, never through a shell |
| Golden images (`vdi.py`) | unchanged; the clone's host name tells image from clone. The guide also tells admins to clear `/etc/machine-id` before sealing (standard for clones) |

**Packaging:** a Linux x86_64 PyInstaller build, shipped as `.deb` and `.rpm`
(built with nfpm), with the systemd unit, a `postinst` that writes
`agent.json` from `managed.json`, installs hooks and policies and starts the
service, and a `prerm` that removes them. A `votal-device-agent verify`
command works as on the other platforms.

**Server:**
- `POST /v1/devices/enroll` accepts `os: linux`.
- Rollout kits: a new MDM choice `linux` ("Linux image or config management:
  Ansible, Citrix image, cloud-init"), platform `linux`. The kit carries
  `linux/managed.json` and `linux/install.sh` (download, check the checksum,
  install the package, write `managed.json`), and `linux/README.md`.
- Downloads: the `.deb` and `.rpm` with SHA-256, next to the MSI and pkg.
- Devices page: Linux shows with its distro. Posture shows "not reported on
  Linux".

## 5. Security & backward compatibility

- Nothing changes for macOS or Windows devices, or for tenants without Linux.
- `managed.json` holds the enrolment token. It is root-owned 0600, and the
  package refuses to start from a world-readable one, as the kits treat
  tokens as passwords. The device key file is 0600 root.
- The agent runs as root. It needs root for `/proc/<pid>/fd`, the system CA
  store, browser policy folders and the systemd unit. The unit sets
  `ProtectHome=read-only`, `PrivateTmp=yes` and `NoNewPrivileges=yes`.
- `notify-send` runs as the target user through `runuser`, with a fixed argv.
  No user-controlled text reaches a shell.
- Escape hatches: `SHIELD_DEVICE_LINUX=off` on the admin plane refuses Linux
  enrolment and hides Linux from the kit form; `vdi.mode: off` as on
  Windows; `Capture: off` in `managed.json` leaves the proxy settings alone.
- Session user names: personal data, recorded only in the tenant's own
  Telemetry, as on Windows.

## 6. Packaging & deploy

- No new pip dependencies for the agent: `/proc`, `loginctl`, `notify-send`
  and `runuser` are on the target systems; the build uses the existing
  requirements. nfpm runs in CI only (a pinned release binary, not a pip
  package).
- New CI job: build the Linux binary and both packages on `ubuntu-latest`,
  then install the `.deb` in an Ubuntu container and the `.rpm` in a Rocky
  container and run `votal-device-agent verify` and `install-hooks`. systemd
  does not run in those containers, so the unit is checked with
  `systemd-analyze verify`.
- Server changes are in existing admin-plane modules (`devices.py`,
  `rollout_kit.py`, `kits.py`, `routes_devices.py`) plus new kit templates
  under `core/dlp/kit_templates/linux/`. If the kit templates folder is
  copied per file, `Dockerfile.admin` gets the new files (checked by
  `tests/test_admin_dockerfile_imports.py`).
- Agent release `0.18.0`: a tag builds the MSI, pkg, deb and rpm.

## 7. Failure modes & edge cases

- **No logind** (minimal images, some containers): identity and the session
  count give "unknown" and 1. The agent still screens.
- **notify-send missing or no session bus**: the notice is counted as
  `notify_failed`. Never blocks.
- **Chrome ignores the CA policy** (older Chrome, or the policy not
  confirmed in task 0): fall back to adding the CA to each user's
  `~/.pki/nssdb` at sign-in through an XDG autostart entry run as the user.
  `verify` reports which method is in use.
- **Snap Firefox and Chromium (Ubuntu)**: snaps read policies from their own
  paths (`/etc/firefox/policies` is honoured by the Firefox snap; Chromium
  snap reads `/etc/chromium-browser/policies/managed/`). Written to both.
- **Flatpak browsers**: they cannot see system policies. Not covered; `verify`
  lists them.
- **`/proc` hidden (`hidepid=2`)**: the agent is root, so it can still see
  every process. Documented.
- **SELinux enforcing (RHEL)**: the package labels its files and the unit
  works under the default targeted policy. Confirmed in task 0.
- **Clones sealed without clearing `/etc/machine-id`**: the serial hash may
  repeat. Pool members are keyed on pool + hostname, so this does not matter
  for pools; laptops-style installs keep the serial rule.
- **Proxy port taken**: as on the other platforms, the agent logs it and
  `verify` says so.

## 8. Test plan (Definition of Done)

- **Agent unit tests** (faked `/proc`, `loginctl` and command runner):
  - `owner_of` from synthetic `/proc/net/tcp{,6}`, fd links and cgroups:
    user session, SYSTEM, unknown;
  - logind parsing: console user, several sessions, no logind;
  - notify: the right user and bus, argv only, missing `notify-send`;
  - trust store: Debian and RHEL commands, the Chrome and Firefox policy
    files, the NSS fallback;
  - browser policy files: proxy, forcelist, native messaging, snap paths;
    removal on uninstall;
  - managed settings: `managed.json` validation, 0600 enforced;
  - paths and the systemd unit text.
- **Server:** `os: linux` enrols; the kill switch refuses it; kits with
  `linux` render `managed.json`, `install.sh` and the README; pool enrolment
  works for Linux seats.
- **CI:** the Linux build, `.deb` and `.rpm` install in containers, `verify`
  runs, the unit passes `systemd-analyze verify`.
- **Field validation** (by the user, at the end, with the Windows VDI runs):
  - Ubuntu 24.04 desktop: Chrome and Firefox blocked prompt, notice, row.
  - RHEL 9 Citrix Linux VDA with two users: named rows, notices per
    session.
  - A pooled Linux image: 5 resets, one Devices row.
- Full suite green in a clean venv; CI passes.

## Tasks (one PR, one commit each, in order)

0. **Confirm on real Linux** (folded into the field run at the end, by
   choice): the Chrome CA policy, snap policy paths, notify-send from root
   into a session, SELinux. Until then those parts follow section 4 with the
   section 7 fallbacks.
1. **Server**: `os: linux`, `SHIELD_DEVICE_LINUX`, kits (`linux` MDM and
   platform, templates), downloads, Devices display. Tests.
2. **Agent platform layer**: paths, managed settings, key store, systemd
   service, trust store, browser policies (proxy, forcelist, native
   messaging, Firefox), terminal coverage, hooks paths. Tests.
3. **Agent sessions on Linux**: identity via logind, `owner_of` via `/proc`,
   session count, auto mode, per-session notices. Tests.
4. **Packaging**: PyInstaller Linux build, `.deb` and `.rpm`, systemd unit,
   CI build and container install job, release workflow. Version 0.18.0.
5. **Docs**: a Linux section in `docs/vdi-deployment.md` (golden image,
   Citrix Linux VDA, WorkSpaces, xrdp) and the Linux POC steps. No em dashes.
6. **Field validation** (owed, by the user at the end).

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-59 | Linux VDI desktops supported (Citrix Linux VDA, Horizon, WorkSpaces, xrdp), after the field run |

## Progress

| Task | State |
|---|---|
| 0. Confirm on real Linux | Folded into the field run (task 6) |
| 1. Server: Linux enrolment, `SHIELD_DEVICE_LINUX`, Linux kits | Done |
| 2. Agent platform layer | Done |
| 3. Sessions, identity, notices | Done |
| 4. Packaging, 0.18.0 | Done. CI builds in Rocky 8 and installs on Ubuntu 22.04/24.04 and Rocky 9 |
| 5. Docs | Done (`docs/vdi-deployment.md`, Linux section and Test 4) |
| 6. Field validation | Owed: Citrix Linux VDA (RHEL 9) with two users, Horizon or WorkSpaces Linux pooled image resets, xrdp |

Notes from the build:

- Shield has no downloads route: the kit's `install.sh` fetches the packages
  from the GitHub release and checks them against `SHA256SUMS`.
- Shield accepts only `sid:` and `local:` user keys, so a directory account
  such as `alice@corp.example` is keyed `local:alice.corp.example`; its
  display name is kept as is.
- The device key stays in the existing 0600 file store (`credentials.json`
  under the root-only state folder), not a separate `device.key`.
- Logs go to the journal: `StandardOutput=append:` needs systemd 240 and RHEL
  8 has 239.
- The service runs install-hooks when settings arrive after the package, so
  config management may lay down `managed.json` in either order.
