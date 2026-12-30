---
title: "Spec: One MSI for Windows (Kaseya and other RMM tools), with Codex hooks and prompt checks from the device agent"
layout: default
nav_exclude: true
permalink: /specs/rmm-kit-codex-hooks/
description: The device agent MSI also sets the browser extension, Firefox and proxy policies from install properties, so an RMM such as Kaseya deploys one file with one command line; the device agent installs Codex hooks next to Claude Code's, and both check prompts as well as tool calls.
---

# Spec: One MSI for Windows, with Codex hooks and prompt checks from the device agent

> Status: **APPROVED 2026-12-01** (user: "approved, build it"). Tasks 1 to 5
> built on `spec/rmm-kit-codex-hooks`, one commit per task; see Amendments at
> the end. Left: task 0 on real machines (Windows Codex path, managed hooks
> firing, the MSI as SYSTEM on a clean VM, one Kaseya job) and task 6 (the
> signed `device-agent-v0.4.0` release). Test installers: workflow_dispatch
> runs of "Device agent installers" on this branch.
> Rev 2: one MSI instead of an MSI plus `install.ps1`; prompt check
> (UserPromptSubmit) added for Claude Code and Codex.
> Builds on: `docs/specs/device-rollout-kit.md` (the kit),
> `docs/specs/device-kit-firefox-terminal.md` (Firefox and terminals),
> `docs/specs/claude-code-fleet-rollout.md` (the `agent_hooks` fleet switch),
> `docs/specs/agent-hooks-tool-policies.md` (Codex hook route and shapes),
> `docs/specs/agent-hooks-prompt-check.md` (the server's UserPromptSubmit check).

## 1. Problem and outcome

A customer manages Windows laptops with Kaseya, not Intune. They asked for
**one package** with everything Votal puts on a laptop: the device agent, the
browser extension, and the hooks for Claude Code and Codex.

Today on Windows:

- **The device agent** is an `.msi` (`packages/votal-device-agent/packaging/windows/`).
- **The proxy (PAC), Firefox policy and Chrome/Edge extension policy** are
  three PowerShell scripts (`set-pac.ps1`, `firefox-policy.ps1`,
  `browser-extensions.ps1`) that Intune runs separately.
- **Claude Code hooks** need no file: the device agent writes Claude Code's
  managed settings when the fleet switch is on. It installs **PreToolUse
  only**, so prompts are never checked on device-managed laptops.
- **Codex** is not covered by the device agent. The hook route refuses device
  callers for Codex (`api/routes_hooks.py`), and both hook scripts refuse
  Codex in local mode.
- The rollout kit offers Jamf, Kandji and Intune only.

Outcome:

1. **One MSI.** The agent MSI takes new properties:
   - `INCLUDEPROXY`, `INCLUDEFIREFOX` and `EXTENSIONUPDATEURL`;
   - the existing `EXTENSIONIDS`, which now also forces the extension in
     Chrome and Edge.

   Its install step writes those policies. Uninstalling the MSI removes them.
   Kaseya, or any RMM or software deployment tool, deploys one file with one
   command line. **Success:** on a clean Windows 11 laptop, one `msiexec`
   leaves the agent enrolled under **Devices**, with `verify` passing for the
   agent, proxy, Firefox and extension checks.
2. **RMM kit.** Under Rollout kits, a new **Kaseya / other RMM (Windows)**
   choice gives the command line, `get-installer.ps1`, a `detect.ps1` monitor
   and RMM steps.
3. **Codex from the fleet switch.** Turn Codex on next to Claude Code in the
   portal. Device agents write Codex's managed hook configuration and answer
   its hook calls with the device's key. No user approval is needed, and no
   tenant key is on the laptop.
4. **Prompt check on device-managed laptops.** For both Claude Code and Codex,
   the device agent also installs a UserPromptSubmit hook. The server's
   existing prompt check (input custom policies, on when the agent's runtime
   profile sets `tool_policies.before_prompt`) then refuses a blocked prompt
   before the coding agent sees it. **Success:** with an input policy "Block
   requests to encrypt files", "encrypt ~/Downloads/a.txt" is refused in both
   Claude Code and Codex on an enrolled laptop, and no tool runs.

This replaces the Codex plugin for enforcement. The plugin needs per-user
install, per-user hook trust, a tenant key in the user's environment and
`python3`. It stays an optional developer install for its MCP tools and
skill.

**Non-goals**

- **macOS through an RMM.** A Mac needs an MDM configuration profile for the
  root certificate, proxy and login item. Mac customers keep Jamf, Kandji or
  Intune.
- **A double-click installer for employees.** This is IT-run only.
- **Codex PostToolUse (result redaction) from the device agent.** Claude Code
  stays PreToolUse plus UserPromptSubmit too. Post remains available through
  the self-install hook kit.
- **Installing the Codex or Claude Code plugins by MSI.** Plugins are
  registered per user and their hooks need per-user trust. Managed hooks do
  the same job machine-wide.
- **Copilot hooks** (separate spec).
- **Kaseya-specific integrations** (its API, custom fields, ticketing).
- **Signing the agent release.** That needs Votal's signing secrets (§6).
- **Removing the Intune scripts.** Existing kits keep working (§5).

## 2. Plane and latency contract

- **Admin plane:** kit building (`core/dlp/rollout_kit.py`, `core/dlp/kits.py`,
  `api/routes_devices.py`) and the portal. No new module is imported by
  `admin_app.py`.
- **Data plane:** `POST /v1/shield/hooks/codex` gains the device caller branch
  Claude Code already has: one cached `agent_hooks.setting_for()` lookup
  (30 s cache), then the existing checks. UserPromptSubmit uses the existing
  `_user_prompt_submit`. **No added latency** on those routes. **No change to
  the guard path** (`/guardrails/*`, `cap/mint`, `tools/call`).
- **Prompt check cost:** one hook call per prompt on laptops where the
  switch is on.
  - It returns `{}` at once unless the agent's runtime profile sets
    `before_prompt`.
  - When it is set, the check runs the tenant's input policies, a model call
    of a few seconds. That is inside the hook timeout (30 s) and is the
    operator's choice.
- **Device agent:** the MSI's install step and new hook entries, on the
  laptop.

## 3. Data model

No new Redis keys.

- `device_kit:{tenant}:{kit_id}` (existing): `mdm` may be `"rmm"`, with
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

  `DEFAULT_AGENTS` stays `{"claude_code": "claude-code"}`, so a tenant that
  never turns on Codex keeps its policy hash and bundles.
- **Heartbeat** `agent_hooks` report: `{"claude_code": {...}, "codex": {...}}`.
  Each entry has the same shape as today (`state`, `hook_version`,
  `settings_hash`, `reason`). `HOOK_VERSION` goes to `"2"` because the
  settings now hold two events.
- **MSI policy keys:** `HKLM\SOFTWARE\Policies\Votal\DeviceAgent` gains
  `IncludeProxy`, `IncludeFirefox` and `ExtensionUpdateURL`, beside the
  existing values.
- **On the laptop:**
  - `state\machine_policies.json` records exactly which policy values the
    install step wrote, for uninstall.
  - `state\agent_hooks.json` gains a `codex` entry: the checksum of what was
    written, with the same conflict rule as Claude Code.

## 4. API and interface

### 4.1 The MSI

New properties (all optional):

| Property | Effect |
|---|---|
| `INCLUDEPROXY=1` | The machine PAC: `ProxySettingsPerUser=0` under the Internet Settings policy key, and `AutoConfigURL` set to the agent's PAC URL (as `set-pac.ps1`) |
| `INCLUDEFIREFOX=1` | The Firefox policy: `ImportEnterpriseRoots`, HTTP/3 locked off, plus the Firefox proxy when `INCLUDEPROXY=1` (as `firefox-policy.ps1`) |
| `EXTENSIONIDS=a,b` (existing) | Still registers the native messaging host. **New:** also adds each id to Chrome's and Edge's `ExtensionInstallForcelist`, keeping entries from other tools (as `browser-extensions.ps1`) |
| `EXTENSIONUPDATEURL=...` | Where the browsers fetch the extension; default Votal's hosted `update.xml` |

How it works:

- The existing deferred custom action `install-hooks` (runs as SYSTEM)
  writes these policies through a new module,
  `votal_device_agent/machine_policies.py`. It is ported from the three
  scripts, so it can be tested in pytest.
- `uninstall-hooks` removes only the values recorded in
  `machine_policies.json`, and only if they still hold what was written.
- **Repair and upgrade** run the action again. A property removed at upgrade
  removes its policy.
- **Old kits:** without the new properties, nothing new is written, so their
  scripts keep working unchanged.

The `PolicySettings` component writes the new registry values. That way
`verify` and the agent can tell what the install asked for. `verify` gains
"proxy set by install", "Firefox policy" and "extension forced" lines.

### 4.2 RMM kit

`POST /v1/tenant/me/devices/kits` (existing) accepts `mdm: "rmm"`.
`platforms` must be `["windows"]` or omitted. Auth and write-scope checks are
as today. The portal adds **Kaseya / other RMM (Windows)**.

Kit contents (zip folder `votal-rollout-kit-{fleet}-rmm/`):

| File | What it is | Token? |
|---|---|---|
| `windows/install-command.txt` | The one `msiexec /i ... /qn /norestart` line with every property | **Yes** |
| `windows/get-installer.ps1` | Existing: downloads the `.msi` and checks its checksum and signature, to attach to the RMM job | No |
| `windows/detect.ps1` | Existing detection script, used as an RMM monitor (exit 0 when `verify` passes) | No |
| `README.md`, `SECURITY.txt`, `kit.json` | As today. README has an RMM section (§4.3) | No |

Intune kits keep their current files. When Intune is chosen, the kit's
arguments line also gains the new properties and the README drops the
script step. Kits record the version they were built for, so an old
downloaded kit is unchanged.

### 4.3 README for RMM

Generic steps for any tool that can run `msiexec` as System:

1. Run `get-installer.ps1` once. Attach the `.msi` to the job.
2. Run the line from `install-command.txt` as System, with a timeout of 15
   minutes or more. Exit 0 or 3010 (reboot needed) counts as success.
3. Add `detect.ps1` as a monitor. It stays failing until the laptop has
   enrolled and its local model has downloaded, which normally takes minutes.

A named Kaseya VSA example uses only steps checked in task 0.

### 4.4 Codex hooks and prompt checks

**Server:**
- `core/dlp/agent_hooks.py`: `CODING_AGENTS = ("claude_code", "codex")`.
- `api/routes_hooks.py`: the device branch replaces the Codex 400 with
  `setting_for(tenant, fleet, "codex")` and the existing handling, in Codex's
  shapes.
- UserPromptSubmit for device callers already goes to `_user_prompt_submit`.
  No route change is needed for prompts.

**Device agent:**
- `AgentHooks` becomes per coding agent.
- Claude Code's managed settings gain a `UserPromptSubmit` entry (no matcher)
  that runs the same script.
- **Codex:** the agent writes Codex's managed requirements file. The path for
  each OS comes from task 0: `/etc/codex/requirements.toml` is expected on
  macOS and Linux, and Windows is unverified. The file holds:
  - `[features] hooks = true`;
  - `allow_managed_hooks_only = true`;
  - `PreToolUse` and `UserPromptSubmit` command hooks running the script with
    `-Target codex` / `--target codex`.
- **Conflict rule** as today: never overwrite a file the agent did not write.
  Report `conflict`, and the portal shows the block to merge. When the switch
  goes from on to off, the file is rewritten to empty but valid, not deleted.

**Local API:**
- `POST /v1/local/claude-code/hook` (existing) and a new
  `POST /v1/local/codex/hook`. Both are loopback with the local secret, and
  forward to `/v1/shield/hooks/{target}` with the device key.
- **Fix:** the forwarder accepts only `{}` or a `hookSpecificOutput` answer
  today. It would treat a prompt block (`{"decision": "block", "reason"}`) as
  "Shield unreachable" and, under the default `on_unreachable: allow`, let
  the prompt through. It must accept each event's valid shapes:

  | Event | Valid answers |
  |---|---|
  | PreToolUse | Claude Code `hookSpecificOutput`; Codex `decision` |
  | UserPromptSubmit | `decision: block`; Claude Code `hookSpecificOutput.additionalContext` |

  Its `on_unreachable: deny` reply must match the event too:
  - PreToolUse: `permissionDecision: deny` for Claude Code, `decision: block`
    for Codex;
  - UserPromptSubmit: `decision: block`.

**Scripts** (`core/runtime_policy/hook_scripts/claude_code_hook.{sh,ps1}`,
embedded in the agent by `packaging/sync_hook_scripts.py`):
- They already handle UserPromptSubmit.
- Local mode now accepts `codex` and posts to `/v1/local/codex/hook`.

**Portal:**
- The coding-agent hooks card shows a Codex row next to Claude Code, with an
  on/off switch, the registered agent id (default `codex`) and per-agent
  laptop states. It uses the existing `/v1/tenant/me/hooks/enable`
  (`coding_agent: "codex"`).
- The card says prompts are checked when the agent's runtime profile has
  **Check prompts** (`before_prompt`) on, and links to it.

## 5. Security and backward compatibility

- **Additive only:**
  - The new MSI properties default to off, so existing kits, Intune scripts
    and laptops are unchanged.
  - A tenant that does not turn on Codex keeps byte-identical bundles.
  - Claude Code laptops get a UserPromptSubmit hook after the 0.4.0 upgrade.
    Until the runtime profile sets `before_prompt`, it answers `{}`, so
    behaviour is unchanged.
- **Policy ownership:** uninstall removes only values the install wrote and
  that still hold the written value. A company's own PAC or forcelist entries
  are never removed.
- **Token in the command line:**
  - It is stored in the RMM's job, which is the same exposure as Intune's
    arguments line.
  - `ENROLLMENTTOKEN` is already `Hidden="yes"`, so MSI logs do not record it.
  - The usual limits apply: kit uses and expiry, the serial-number inventory,
    and **Revoke** on the kit.
  - SECURITY.txt names the file.
- **Installer integrity:** `get-installer.ps1` checks the checksum and the
  Authenticode signer before the `.msi` is attached. Deploying an unsigned
  pre-release needs its `-AllowUnsigned` switch and prints a warning.
- **`allow_managed_hooks_only` for Codex** turns off developers' own Codex
  hooks on laptops where the switch is on. This matches Claude Code's
  `allowManagedHooksOnly`, and it is stated on the switch and in the guide.
- **Codex on Windows:** exit code 2 may not block (spec agent-hooks-tool-policies
  §7, #48183). The script answers with JSON decisions only.
- **Escape hatches (existing):**
  - `SHIELD_DEVICE_AGENT_HOOKS=off` switches every fleet's hooks off.
  - The prompt check is off unless the runtime profile sets `before_prompt`.
  - Omitting the new MSI properties keeps today's install.

## 6. Packaging and deploy

- **No new pip dependency and no new admin import.** `Dockerfile.admin`
  copies all of `core/dlp/` (`COPY core/dlp/ core/dlp/`), so new kit
  templates are included.
- **Device agent** (`packages/votal-device-agent`):
  - new module `machine_policies.py`;
  - `.wxs` properties and registry values;
  - `verify` lines;
  - per-agent hooks;
  - version **0.4.0**.

  The frozen binary must include the new module. The PR and release
  workflows' check of the bundled hook scripts is extended to it.
- **Existing gap, fixed by the release.** Kits pin `0.3.0`
  (`DEFAULT_AGENT_VERSION` in `core/dlp/kits.py`), but the only release is
  `device-agent-v0.2.0`, an unsigned pre-release. A kit downloaded today
  cannot find its installer unless prod sets
  `SHIELD_DEVICE_AGENT_VERSION=0.2.0`. Task 6 publishes 0.4.0 and pins it.
- **Signing:** without Votal's Authenticode secrets, the release is unsigned.
  Signing is an ops step outside this spec, needed before a production
  rollout.
- **Images:**
  - The admin image (kits and portal) and the data-plane image (Codex device
    branch) each need a rebuild.
  - Laptops get 0.4.0 through the RMM or Intune job, as an MSI upgrade.

## 7. Failure modes and edge cases

| Condition | Behaviour |
|---|---|
| Old kit or Intune scripts, no new properties | Nothing new written; today's behaviour |
| Same policy from the MSI and an old Intune script | Same values; the install records them as its own only when it changed them; uninstall leaves values it did not write |
| Company PAC already set, `INCLUDEPROXY` omitted | PAC untouched; README gives the lines to merge (as today) |
| `INCLUDEPROXY=1` over a company PAC | Overwritten as `set-pac.ps1` does today; the old value is recorded and restored on uninstall |
| Other tools' forcelist entries | Kept; Votal's added or replaced (existing logic, ported) |
| Property removed at upgrade | That policy removed if it still holds the written value |
| Custom action fails (registry denied) | MSI continues (`Return="ignore"`, as today); `verify` names the missing policy; `detect.ps1` reports it |
| msiexec 1618 (another install running) | RMM sees the code and retries |
| msiexec 3010 | Success; documented |
| Laptop already enrolled, MSI run again | Repair: no token use; policies re-applied |
| Kit token expired or used up, or serial not in inventory | `verify` "enrolled" fails with the reason; the monitor shows it |
| Codex not installed | Managed file still written (harmless); report `active` |
| Codex requirements file owned by the company | `conflict`; nothing overwritten; portal shows the block to merge |
| Codex version without managed hooks | Task 0 finds the minimum; guide states it; hooks do nothing there (no false blocking) |
| Prompt check model slow | Server's fail setting decides (existing); hook timeout 30 s |
| Prompt block answer through the local forwarder | Passed through (the §4.4 fix); a test guards it |
| Device agent down during a hook call | The script's `ON_UNREACHABLE` (hook.conf) |
| Shield unreachable from the agent | Fleet `on_unreachable`, in the event's and agent's shape |
| Switch on to off | Managed files rewritten empty but valid, so running sessions follow |

Fail modes:
- **Installer integrity is fail-closed** (`get-installer.ps1`).
- **Policy writing is best effort and visible:** the install goes on, and
  `verify` and the monitor report what is missing.
- **Hooks follow the fleet's `on_unreachable`** (default allow), unchanged.

## 8. Test plan (Definition of Done)

- **`machine_policies` (pytest, fake registry):**
  - each property on and off;
  - forcelist merge, replace and keep;
  - the PAC with no prior value and with a recorded prior value;
  - Firefox with and without the proxy;
  - uninstall removes only written, unchanged values;
  - upgrade with a property removed;
  - idempotent rerun.
- **Parity with the Intune scripts:** for the same options, the values are
  identical to what `set-pac.ps1`, `firefox-policy.ps1` and
  `browser-extensions.ps1` write. One test renders both and compares, so the
  two cannot drift.
- **`.wxs`:**
  - every new property is `Secure`;
  - `ENROLLMENTTOKEN` stays `Hidden`;
  - each new registry value maps to its property;
  - the custom action is unchanged in order and impersonation.
- **Kit:**
  - `rmm` validation, including that Mac is refused;
  - the file list matches §4.2;
  - the token appears only in `install-command.txt` (the existing
    `TOKEN_FILES` test, over every kit type);
  - the command line carries the properties for each option combination;
  - an Intune kit's README drops the script step when properties are used.
- **Windows CI** (existing `hook script (windows)` job):
  - `machine_policies` against the real registry under a test key root;
  - every rendered `.ps1` parses.
- **Codex server:**
  - `CODING_AGENTS` validation;
  - a device caller on `/hooks/codex`:
    - off → `{}`;
    - monitor → recorded, `{}`;
    - enforce deny → `decision: block`;
  - a UserPromptSubmit through a device caller, for both targets;
  - a tenant that never turns on Codex keeps the same bundle hash.
- **Device agent:**
  - managed settings for both agents with both events;
  - Codex writer: active, conflict, off after on;
  - the local forwarder passes `decision: block` and `additionalContext`
    answers (a regression test for the bug in §4.4);
  - `on_unreachable` shapes for each event and agent;
  - the Codex local endpoint and its secret check;
  - the heartbeat carries both agents.
- **Scripts:** local mode with `codex`, PreToolUse and UserPromptSubmit, in sh
  and ps1 (existing harness).
- **Task 0:** live checks (§9) before task 4 merges.
- **Full suite:** green in a clean venv; the CI `pytest` gate passes.

## 9. Tasks

One branch (`spec/rmm-kit-codex-hooks`), one commit per task, one PR.

**Task 0: live checks**, recorded in this spec. Plane n/a; not on the guard
path.
- (a) **Codex:** its managed requirements file path on Windows and macOS, and
  the minimum version. Check that managed PreToolUse and UserPromptSubmit
  command hooks fire in an **interactive** session with no trust prompt.
  Earlier, project hooks fired in 0.155.1, but `exec` did not fire
  UserPromptSubmit.
- (b) **The MSI:** with the new properties, on a clean Windows 11 VM, as
  SYSTEM (`psexec -s msiexec ...`), then uninstall.
- (c) **Kaseya:** with the customer or a Kaseya trial if available, one VSA
  procedure that deploys the MSI with arguments.

**Tasks 1 to 6:**

| # | Task | Plane | Guard path |
|---|---|---|---|
| 1 | MSI policies: `machine_policies.py`, `.wxs` properties and registry values, install and uninstall custom actions, `verify` lines, parity and Windows CI tests | Device | No |
| 2 | RMM kit: `mdm: "rmm"`, the command line with the new properties (Intune too), README-rmm, SECURITY token list, portal option, tests | Admin | No |
| 3 | Codex on the server: `CODING_AGENTS`, device branch on `/hooks/codex`, portal Codex row and prompt-check note, tests | Data + admin | No (hook route; same work as Claude Code's) |
| 4 | Device agent hooks: per-agent `AgentHooks`, UserPromptSubmit for both, Codex writer, `/v1/local/codex/hook`, forwarder shape fix, scripts' local Codex mode, heartbeat, `HOOK_VERSION` 2, tests | Device | No |
| 5 | Docs: `device-dlp-agent.md` (one-MSI install, RMM section with the Kaseya example from task 0), Codex and prompt checks in the coding-agent guide, the Codex plugin README pointing IT to the device agent, this spec's status | n/a | No |
| 6 | Release `device-agent-v0.4.0` (signed if the secrets exist, else an unsigned pre-release, said plainly) and pin `DEFAULT_AGENT_VERSION` to it | Ops | No |

Tasks 1 and 2 do not depend on Codex and can ship first. They give the
customer one MSI for the agent, proxy, Firefox and extension, with Claude
Code tool-call hooks from the fleet switch. Tasks 3 and 4 add Codex and
prompt checks through the same MSI.

Vendor docs for Codex and Kaseya were not read while writing this spec, so
the Codex managed path and Kaseya behaviour are task 0 checks, not
assumptions the code relies on.

## Amendments (made while building)

1. **The extension is forced only with `EXTENSIONUPDATEURL`** (task 1).
   `EXTENSIONIDS` alone keeps its old meaning (the native host only). Older
   kits pass it without an update URL, and a customer that installs the
   extension from the Chrome Web Store would otherwise have its forcelist
   entry replaced by Votal's hosted URL. New kits always pass the URL.
2. **No workflow change for the frozen binary** (task 1).
   `machine_policies.py` is a plain import of `installed.py`, so PyInstaller
   bundles it like every other module; only data files needed the existing
   check.
3. **Where it lives:** `votal_device_agent/platform/machine_policies.py`, next
   to the other OS integrations. The Windows CI job tests it against the real
   registry under a throwaway HKCU key (`tests/test_machine_policies_windows.py`).
4. **Codex deny shape** (task 3). The route answers a denied Codex tool call
   with `hookSpecificOutput.permissionDecision: deny`, the same as Claude
   Code, not `decision: block`. Prompt blocks are `decision: block` for both.
   The device agent's forwarder (task 4) accepts both shapes per event.
5. **Codex managed hooks, read from the Codex 0.155.1 binary** (task 0, part
   (a), partly done on 2026-12-01; vendor docs were not reachable). Managed
   requirements are read from `/etc/codex/requirements.toml` on macOS and
   Linux (plus an MDM layer on macOS and the legacy
   `/etc/codex/managed_config.toml`). Requirements accept
   `allow_managed_hooks_only` and `hooks.managed_dir` /
   `hooks.windows_managed_dir`, a folder holding a `hooks.json` in the same
   shape as `~/.codex/hooks.json`. Task 4 therefore writes
   `requirements.toml` pointing at a folder the agent owns, with `hooks.json`
   inside, instead of putting the hooks in the TOML. Still to check on a real
   machine: the Windows location of `requirements.toml`, and that managed
   hooks fire in an interactive session without a trust prompt.
   **Corrected 2026-12-29:** Codex never loads a `hooks.json` from
   `managed_dir` (measured on 0.155.1 and 0.180), so agents 0.4.0 to 0.21.0
   installed no working Codex hook. The agent now lists the hooks in
   `requirements.toml`; `managed_dir` only names the script's folder. See
   `docs/specs/hook-attached-files.md` section 11.
6. **Version.** Agent and kits move to 0.4.0 with task 1 (the installer
   behaves differently), not task 4.
7. **Codex Windows path is a placeholder** (task 4):
   `%ProgramData%\OpenAI\Codex\requirements.toml`
   (`CODEX_REQUIREMENTS_WINDOWS` in `agent_hooks.py`). If task 0 finds
   another location, it is a one-line change; until then a Windows laptop may
   report Codex `active` while Codex does not read the file.
8. **The Codex plugin kit is unchanged** (task 5). Its files are part of a
   released, checksummed zip; the coding-agent guide says instead that the
   plugin is not an enforcement control and the device agent replaces it.
