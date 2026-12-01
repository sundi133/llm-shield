---
title: "Spec: One-file Windows install for RMM tools (Kaseya), and Codex hooks from the device agent"
layout: default
nav_exclude: true
permalink: /specs/rmm-kit-codex-hooks/
description: A rollout kit for Kaseya and other RMM tools whose single install.ps1 puts the device agent, browser extension, Firefox policy and proxy on a Windows laptop and checks the result; and Codex coding-agent hooks installed by the device agent from the same fleet switch as Claude Code.
---

# Spec: One-file Windows install for RMM tools, and Codex hooks from the device agent

> Status: **DRAFT 2026-12-01**, awaiting approval.
> Builds on: `docs/specs/device-rollout-kit.md` (the kit),
> `docs/specs/device-kit-firefox-terminal.md` (Firefox and terminals),
> `docs/specs/claude-code-fleet-rollout.md` (the `agent_hooks` fleet switch),
> `docs/specs/agent-hooks-tool-policies.md` (the Codex hook route and shapes).

## 1. Problem and outcome

A customer manages its Windows laptops with Kaseya, not Intune. They asked for
**one package** that installs everything Votal puts on a laptop: the device
agent, the browser extension, and the hooks for Claude Code and Codex.

Today:

- The rollout kit offers Jamf, Kandji and Intune only. A Windows kit is an
  `.msi` plus an arguments line plus up to three platform scripts
  (`set-pac.ps1`, `browser-extensions.ps1`, `firefox-policy.ps1`) and a
  detection script, each uploaded to Intune separately.
- The browser extension (Chrome, Edge, Firefox) is already part of the kit.
- Claude Code hooks need no file at all: the device agent writes Claude Code's
  managed settings when the fleet switch is on (`agent_hooks`).
- **Codex is not covered by the device agent.** The hook route refuses device
  callers for Codex (`api/routes_hooks.py`, "the Votal device agent does not
  install Codex hooks yet"), and both hook scripts refuse Codex in local mode.

Outcome:

1. **RMM kit.** In the portal, choose **Kaseya / other RMM (Windows)** under
   Rollout kits. The kit has one `install.ps1` that an RMM runs as SYSTEM. It
   installs the agent `.msi`, sets the proxy, Firefox and extension policies,
   waits for enrollment, runs `verify`, and exits with a code the RMM reports.
   The kit also has `detect.ps1` (a monitor) and `uninstall.ps1`. Success: on a
   clean Windows 11 laptop, one RMM job leaves the laptop under **Devices**
   with `verify` passing.
2. **Codex from the fleet switch.** In the portal's coding-agent hooks card,
   turn on Codex next to Claude Code. Device agents in that fleet write Codex's
   managed hook configuration and answer Codex's hook calls through the
   device's key, as they do for Claude Code. Success: on an enrolled laptop
   with Codex installed, a tool call blocked by the runtime profile is blocked
   in an interactive Codex session, with no per-user trust prompt.

Together, the Kaseya job is the one package. Claude Code and Codex hooks
follow from the fleet switch without another file.

**Non-goals**

- macOS through an RMM. Kaseya can run scripts on Macs, but a Mac needs a
  configuration profile from an MDM for the root certificate, proxy and login
  item. Mac customers keep Jamf, Kandji or Intune.
- A packaged installer that employees double-click. This is IT-run only.
- Codex PostToolUse (result redaction) from the device agent. The device agent
  installs PreToolUse only, as it does for Claude Code today. Post stays
  available through the self-install hook kit.
- Copilot hooks (`docs/specs/` Copilot spec, separate).
- Kaseya-specific integrations (its API, custom fields, ticketing).
- Signing the agent release. That needs Votal's signing secrets (see §6).

## 2. Plane and latency contract

- **Admin plane:** kit building (`core/dlp/rollout_kit.py`, `core/dlp/kits.py`,
  `api/routes_devices.py`) and the portal. No new module is imported by
  `admin_app.py`.
- **Data plane:** the hook route `POST /v1/shield/hooks/codex` gains the device
  caller branch Claude Code already has. It does the same work: one cached
  `agent_hooks.setting_for()` lookup (30 s cache), then the existing runtime
  profile check. **No added latency** on that route, and no change to the guard
  path (`/guardrails/*`, `cap/mint`, `tools/call`).
- **Device agent:** a new local endpoint and a new settings writer, on the
  laptop.

## 3. Data model

No new Redis keys.

- `device_kit:{tenant}:{kit_id}` (existing): `mdm` may now be `"rmm"`, with
  `platforms` `["windows"]`.
- The device DLP policy's `agent_hooks` block (existing) accepts `codex` in
  `agents`:

  ```json
  "agent_hooks": {
    "agents":  {"claude_code": "claude-code", "codex": "codex"},
    "default": {"mode": "off", "on_unreachable": "allow"},
    "fleets":  {"eng": {"mode": "enforce", "on_unreachable": "deny"}}
  }
  ```

  `DEFAULT_AGENTS` stays `{"claude_code": "claude-code"}`, so a tenant's
  policy hash and its bundles change only when it turns Codex on. Mode and
  `on_unreachable` are per fleet and apply to every covered coding agent, as
  today.
- Device heartbeat `agent_hooks` report: `{"claude_code": {...}, "codex": {...}}`
  (same per-agent shape: `state`, `hook_version`, `settings_hash`, `reason`).
- On the laptop: `state/agent_hooks.json` gains a `codex` entry with the
  checksum of what the agent wrote (same conflict rule as Claude Code).

## 4. API and interface

### 4.1 Kit

- `POST /v1/tenant/me/devices/kits` (existing): `mdm: "rmm"` accepted;
  `platforms` must be `["windows"]` or omitted. Same auth and write-scope
  checks as today. The portal adds the option **Kaseya / other RMM (Windows)**.
- Kit contents for `rmm` (zip folder `votal-rollout-kit-{fleet}-rmm/`):

  | File | What it is | Token? |
  |---|---|---|
  | `windows/install.ps1` | The one script (§4.2) | **Yes** |
  | `windows/detect.ps1` | Existing detection script, used as an RMM monitor | No |
  | `windows/uninstall.ps1` | Removes the agent and every policy the install set | No |
  | `windows/get-installer.ps1` | Existing: download and check the `.msi` once, to attach it to the RMM job instead of each laptop downloading it | No |
  | `README.md`, `SECURITY.txt`, `kit.json` | As today; README has an RMM section (§4.3) | No |

  `TOKEN_FILES` gains `windows/install.ps1`. `install-command.txt` and the
  separate platform scripts are left out of RMM kits: their content is inside
  `install.ps1`.

### 4.2 `install.ps1`

Runs as SYSTEM (or an administrator), with no user interaction. In order:

1. **64-bit relaunch.** Many RMM agents run 32-bit PowerShell, which writes
   policies to `WOW6432Node` and sees `Program Files (x86)`. If
   `$env:PROCESSOR_ARCHITEW6432` is `AMD64`, it reruns itself with
   `%WINDIR%\sysnative\WindowsPowerShell\v1.0\powershell.exe` and passes the
   exit code through.
2. **Preflight.** Administrator rights, Windows 10 or 11, x64, and about 1.5 GB
   free on the system drive. If any check fails, it exits 4 and says which.
3. **Installer.**
   - It uses `votal-device-agent-{version}.msi` next to the script if the RMM
     attached it.
   - Otherwise it downloads the installer from the release.
   - Either way, it checks the SHA-256 against the release's `SHA256SUMS` and
     the Authenticode signer. This is the same logic as `get-installer.ps1`.
   - `-AllowUnsigned` skips only the signature check, for pilots on an unsigned
     pre-release. A refusal exits 2.
4. **Install.** If the same version is already installed, it skips this step;
   an older version is upgraded. It runs `msiexec /i ... /qn /norestart` with
   the kit's properties (`SHIELDURL`, `TENANTID`, `FLEET`, `PINNEDPUBLICKEY`,
   `ENROLLMENTTOKEN`, `EXTENSIONIDS`, and `TERMINALCOVERAGE` when chosen). It
   logs to `%ProgramData%\Votal\DeviceAgent\logs\install.log`. An msiexec
   failure exits 3 with msiexec's code. Exit 3010 (reboot needed) counts as
   success and is printed.
5. **Policies.** The bodies of today's `set-pac.ps1`, `firefox-policy.ps1` and
   `browser-extensions.ps1`, as the kit's options choose, rendered from the
   same Python helpers so the two kit types cannot drift.
6. **Check.** It waits up to `-WaitSeconds` (default 120) for the agent to
   enroll, then runs `votal-device-agent.exe verify`.
   - Exit 0: `verify` passed.
   - Exit 1: installed, but some checks are failing. The failing lines are
     printed. This is normal while the local model downloads; the RMM monitor
     (`detect.ps1`) shows when it clears.
7. **Output.** It prints one summary line first for the RMM's log, for example
   `Votal: installed 0.4.0, enrolled, verify ok`. It never prints the token.

Exit codes: 0 ok, 1 installed with failing checks, 2 installer refused,
3 msiexec failed, 4 preflight failed.

It is safe to run again. A second run repairs policies, skips the install if
the version is current, and uses no extra enrollment, because an enrolled
laptop does not spend a token use.

### 4.3 README for RMM

The README has generic steps that fit any RMM that runs PowerShell as SYSTEM:

- **Option 1:** attach the `.msi` from `get-installer.ps1`.
- **Option 2:** let each laptop download it.
- Then add `install.ps1` as a script or procedure that runs as System, with a
  timeout of at least 15 minutes, and add `detect.ps1` as a monitor.

It gives a named example for Kaseya VSA, using only steps checked in task 0.
It does not describe Kaseya screens that nobody checked.

### 4.4 Codex hooks

- **Server, `core/dlp/agent_hooks.py`:** `CODING_AGENTS = ("claude_code", "codex")`.
- **Route, `api/routes_hooks.py`:** for a device caller with target `codex`,
  the 400 is replaced. The route takes `setting_for(tenant, fleet, "codex")`,
  answers `{}` when off, and otherwise behaves as for Claude Code, in Codex's
  response shape (`decision: block` and `reason` for a deny; no `ask`, which
  the route already turns into a deny for Codex).
- **Device agent:**
  - `AgentHooks` becomes per coding agent. For Codex it writes Codex's managed
    requirements file. The path for each OS comes from task 0; the expected
    path on macOS and Linux is `/etc/codex/requirements.toml`, and Windows is
    unverified. The file has `[features] hooks = true`,
    `allow_managed_hooks_only = true`, and a `PreToolUse` command hook that
    runs the hook script with `-Target codex` / `--target codex`.
  - The conflict rule is the same as for Claude Code. A file the agent did not
    write is never overwritten: it is reported as `conflict`, and the portal
    shows the block to merge. When Codex is turned off after being on, the
    file is rewritten to an empty but valid file rather than deleted.
- **Local API:** `POST /v1/local/codex/hook` (loopback, local secret, as
  `/v1/local/claude-code/hook`). The agent forwards to
  `/v1/shield/hooks/codex` with the device key. With no valid answer, it
  applies the fleet's `on_unreachable` in Codex's shape.
- **Scripts** (`core/runtime_policy/hook_scripts/claude_code_hook.{sh,ps1}`,
  embedded in the agent by `packaging/sync_hook_scripts.py`): local mode
  accepts `codex` and posts to `/v1/local/codex/hook`.
- **Portal:** the coding-agent hooks card shows a Codex row next to Claude
  Code, with an on/off switch and the registered agent id (default `codex`).
  It shows the per-agent laptop states from the heartbeat. It uses the
  existing `/v1/tenant/me/hooks/enable` (`coding_agent: "codex"`).

## 5. Security and backward compatibility

- **Additive only.**
  - Existing kits, MDM choices and their files are unchanged.
  - A tenant that does not turn Codex on gets byte-identical bundles, so
    Codex is opt-in per tenant.
  - Claude Code behaviour is unchanged.
- **Token in `install.ps1`.** It is stored in the RMM's script library, so RMM
  administrators can read it. This is the same exposure as Intune's arguments
  line today. The same limits apply: kit uses and expiry, the serial-number
  inventory, and **Revoke** on the kit. SECURITY.txt names the file.
- **Installer integrity.** Every laptop checks the checksum and signer before
  `msiexec`. `-AllowUnsigned` must be passed explicitly and prints a warning.
- **`allow_managed_hooks_only` for Codex** turns off developers' own Codex
  hooks on laptops where the switch is on. This matches Claude Code's
  `allowManagedHooksOnly`. It is stated on the switch and in the guide.
- **Codex on Windows.** Exit code 2 may not block (spec agent-hooks-tool-policies
  §7, #48183). The script answers with JSON decisions only.
- **Escape hatches (existing).**
  - `SHIELD_DEVICE_AGENT_HOOKS=off` switches every fleet's hooks off,
    including Codex.
  - The kit has no flag: not choosing `rmm` is the opt-out.

## 6. Packaging and deploy

- No new pip dependency and no new admin import. `Dockerfile.admin` is
  unchanged: it copies the whole `core/dlp/` folder (`COPY core/dlp/ core/dlp/`),
  so new templates under `core/dlp/kit_templates/windows/` are included.
- **Device agent release 0.4.0** (Codex writer, local endpoint, scripts).
  Kits pin the agent version (`DEFAULT_AGENT_VERSION` in `core/dlp/kits.py`).
- **Existing gap to fix first.** Kits pin `0.3.0`, but the only release is
  `device-agent-v0.2.0` (an unsigned pre-release). Today a downloaded kit's
  `get-installer` cannot find its installer unless prod sets
  `SHIELD_DEVICE_AGENT_VERSION=0.2.0`. The 0.4.0 release fixes this.
  **Signing:** without Votal's Authenticode secrets, the release is unsigned
  and every RMM install needs `-AllowUnsigned`. Signing is an ops step outside
  this spec, and is needed before a production rollout.
- **Images:**
  - The admin image (kits and portal) and the data-plane image (hook route)
    each need a rebuild.
  - The device agent ships as a new release; laptops get it through a new kit
    or the RMM job.

## 7. Failure modes and edge cases

| Condition | Behaviour |
|---|---|
| RMM runs 32-bit PowerShell | Relaunch in 64-bit (§4.2 step 1); a test checks the relaunch block is present and first |
| No internet to the release host from laptops | Attach the `.msi` and `SHA256SUMS` (both from `get-installer.ps1`) to the job; the script checks against the attached sums. Without sums it relies on the Authenticode signer alone, and refuses if `-AllowUnsigned` is also set (nothing would be checked) |
| Release missing or version wrong | Exit 2, naming the release page |
| Unsigned release, no `-AllowUnsigned` | Exit 2, saying why |
| msiexec 1618 (another install running) | Exit 3 with the code; the RMM retries on its schedule |
| Reboot pending, msiexec 3010 | Success, printed |
| Laptop already enrolled, script run again | No token use; policies repaired; exit by `verify` |
| Kit token expired or used up | `verify` shows "enrolled" failing with the reason; exit 1 |
| Serial not in company inventory | Same, with the inventory reason |
| An existing company PAC or proxy | Kit built without the proxy: `install.ps1` skips the PAC, and README gives the lines to merge (as today) |
| Another tool set Chrome/Edge forcelist entries | Kept; only Votal's entry is added or replaced (existing logic) |
| Codex not installed on the laptop | The agent still writes the managed file (harmless); report `active` |
| Codex requirements file owned by the company | `conflict` with reason; nothing overwritten; portal shows the block to merge |
| Codex version without managed hooks | Task 0 finds the minimum version; the guide states it; hooks do nothing on older versions (no false blocking) |
| Device agent down during a Codex call | The script's own `ON_UNREACHABLE` (hook.conf), as for Claude Code |
| Shield unreachable from the agent | Fleet `on_unreachable`, in Codex's shape |
| Codex turned off after being on | Managed file rewritten empty-but-valid, not deleted, so running sessions follow |

Fail modes: the installer is **fail-closed** on integrity (no install without
a matching checksum). Hooks follow the fleet's `on_unreachable` (operator's
choice; default allow), unchanged from Claude Code.

## 8. Test plan (Definition of Done)

- **Kit (unit):**
  - `rmm` validation, including that Mac is refused.
  - The file list matches §4.1, and the token appears only in `install.ps1`.
    This extends the existing `TOKEN_FILES` test, which checks every file in
    every kit type.
  - `install.ps1` holds the same policy bodies as the Intune scripts for the
    same options (no drift).
  - The 64-bit relaunch comes first.
  - Exit codes are documented in the script header.
  - No `{{` is left after rendering.
  - Options on and off (proxy, Firefox, extension, terminal).
- **PowerShell parse check:** every rendered `.ps1` passes
  `[System.Management.Automation.Language.Parser]::ParseInput` on the existing
  Windows CI job (`hook script (windows)`), for each kit option combination.
- **Install e2e on CI Windows:** a kit is rendered against a local stub release
  (a tiny test `.msi` is not needed: the script runs with
  `-InstallerPath` to a stub that records its arguments). Checks:
  - the arguments line;
  - the registry policies written: HKLM PAC, Firefox, Chrome and Edge
    forcelist, all in the 64-bit view;
  - that a second run is idempotent;
  - the exit codes for a checksum mismatch and for a non-admin run.
- **Codex server:**
  - `CODING_AGENTS` validation.
  - A device caller on `/hooks/codex`:
    - off → `{}`;
    - monitor → recorded with `{}`;
    - enforce deny → `{"decision": "block", "reason": ...}`.
  - A tenant without Codex in `agents` → `{}`.
  - The bundle hash is unchanged for a tenant that never turns Codex on.
- **Device agent:**
  - The Codex writer: active, conflict, off after on, and the checksum rule.
  - The local endpoint, including:
    - forwarding with the device key;
    - `on_unreachable` in Codex's shape;
    - wrong secret refused.
  - The heartbeat report has both agents.
  - The frozen binary carries the Codex-capable scripts (the existing workflow
    check).
- **Scripts:** local mode with `codex` posts to `/v1/local/codex/hook`, for
  both sh and ps1 (existing script test harness).
- **Task 0 (live, before task 3 merges):** see §9.
- **Full suite:** green in a clean venv, and the CI `pytest` gate passes.

## 9. Tasks

One branch (`spec/rmm-kit-codex-hooks`), one commit per task, one PR.

| # | Task | Plane | Guard path |
|---|---|---|---|
| 0 | Live checks, recorded in this spec: (a) Codex's managed requirements file path on Windows and macOS, the minimum version, and that a managed PreToolUse command hook fires in an **interactive** session with no trust prompt (earlier: project hooks fired in 0.155.1; `exec` did not fire UserPromptSubmit); (b) `install.ps1` from a kit on a clean Windows 11 VM as SYSTEM (`psexec -s`), then from 32-bit PowerShell; (c) with the customer or a Kaseya trial, if available: one VSA agent procedure running it, its script size limit and timeout | n/a | No |
| 1 | RMM kit: `mdm: "rmm"`, `install.ps1` / `uninstall.ps1` templates sharing the policy bodies, README-rmm, SECURITY token list, portal option, tests and Windows parse/e2e CI | Admin | No |
| 2 | Codex on the server: `CODING_AGENTS`, device branch on `/hooks/codex`, portal Codex row in the hooks card, tests | Data + admin | No (hook route, same work as Claude Code's) |
| 3 | Codex in the device agent: per-agent `AgentHooks`, Codex writer, `/v1/local/codex/hook`, scripts' local Codex mode, heartbeat, version 0.4.0, tests | Device | No |
| 4 | Docs: `device-dlp-agent.md` RMM section with the Kaseya example from task 0; Codex in the coding-agent guide; this spec's status | n/a | No |
| 5 | Release `device-agent-v0.4.0` (signed if the secrets exist, else an unsigned pre-release, said plainly in the README) and set `DEFAULT_AGENT_VERSION` to it | Ops | No |

Task 1 does not depend on Codex and can ship alone. Today it works with
`-AllowUnsigned` against a published release; until task 5, a kit needs
`SHIELD_DEVICE_AGENT_VERSION` set to a version that exists.

Vendor docs for Codex and Kaseya were not read while writing this spec. The
Codex path and Kaseya behaviour are therefore task 0 checks, not assumptions
the code relies on.
