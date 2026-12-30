---
title: Endpoint runbook for SecOps
layout: default
nav_order: 86
permalink: /endpoint-secops-runbook/
description: End to end for security teams. Pilot the Votal device agent, the browser extension and the coding-agent hooks (Claude Code, Codex, GitHub Copilot) on one Windows laptop and one Mac, with a free Intune trial if you have no MDM to test with, then roll them out.
---

# Endpoint runbook for SecOps

This runbook takes a security team from nothing to a fleet rollout of Votal on
laptops, in five phases:

1. Prepare the portal.
2. Pilot on one Windows laptop, with Intune (a free trial works).
3. Pilot on one Mac, without MDM.
4. Check every part.
5. Roll out to a fleet, monitor first, then enforce.

Each phase links to the detailed guide when you need more than the steps here.

**First time?** Do [Protect one laptop](/endpoint-quickstart/) first. It shows
the whole loop on one PC or Mac in one sitting.

{: .warning }
**A company rollout needs a signed release, and none is published yet.** Current
installers are unsigned pre-releases for pilots. You can do phases 1 to 4 now.
Contact Votal for a signed release before phase 5.

## What you deploy

| Part | What it does | How it gets to a laptop |
|---|---|---|
| **Device agent** | Checks prompts and uploads to AI tools (web, desktop apps, CLIs) before they leave the laptop, with your DLP rules and Shield guardrails. | Windows: one `.msi`. Mac: a `.pkg` and a configuration profile. Both come in a rollout kit from the portal. |
| **Browser extension** | Checks prompts and uploads inside Chrome, Edge and Firefox, and shows the block reason in the page. | Included in the agent's kit when your Shield is set up for it (see below). Otherwise its own installer (Windows) or profile (Mac). |
| **Coding-agent hooks** | Check Claude Code, Codex and GitHub Copilot (VS Code agent mode and Copilot CLI) before each tool call, after it, and on each prompt. | Written by the device agent once you turn them on in the portal. Nothing extra to deploy. |

The agent works without the extension: browser prompts are then checked by the
agent's local proxy.

## Before you start

- **Portal access**, signed in
  [with an API key](/self-serve-signup/#sign-in-with-a-key) made for **Managing
  this workspace's settings**. For the browser extension's own
  installer, also a **tenant key** made for the extension, not an admin key.
- **A network that allows** `api.guardrails.votal.ai:443` (Shield),
  `github.com:443` (the installer) and `storage.googleapis.com:443` (the
  browser extension).
- **The agent version.** New kits install agent 0.22.0; the kit's `README.md`
  names the version. GitHub Copilot needs 0.9.5 or later.
- **Unsigned pre-releases.** While a release is an unsigned pre-release (its
  name says so on the release page), it is for pilots only: add
  `-AllowUnsigned` (Windows) or `--allow-unsigned` (Mac) when you download it,
  and Intune will not accept the Mac `.pkg`. Roll out to a fleet only from a
  signed release.
- **A Windows test laptop or VM** running Windows 10 or 11 **Pro, Enterprise
  or Education** (x64). Windows Home cannot enroll in Intune.
- **A test Mac** on macOS 14 or later, with an administrator account.
- **Copilot CLI or VS Code with Copilot**, Claude Code or Codex on the test
  laptops, if you want to check coding agents.

## Phase 1. Prepare the portal

1. **Start in monitor mode.** **Endpoints > Endpoint DLP > Policy**. The DLP
   policy starts in `monitor`: laptops record what they would have done and
   change nothing. Leave it there for the pilot.
2. **Choose something to catch.** **Policies > Input & Output Guardrails**, then
   **+ Add guardrail**, **Financial Identifiers & SSNs**, action **block**,
   **Add Policy**, **Save Changes**. The checks in phase 4 use it.
3. **Turn on the coding agents.** **Endpoints > Runtime Profiles**, card **Coding agents
   on laptops**: **Turn on for Claude Code**, **Turn on for Codex** and
   **Turn on for GitHub Copilot**, as needed. Set the pilot fleet's mode to
   **Monitor** for now. Details:
   [GitHub Copilot rollout](/copilot-hooks-rollout/) and
   [Claude Code rollout](/claude-code-production-rollout/).
4. **Make a pilot kit.** **Endpoint DLP > Enrollment > Rollout kits**. Fleet: `pilot`. MDM:
   **Intune**, platforms **Windows** and **Mac**. Laptops: `2`. Days: `7`.
   Click **Download rollout kit**.

The kit zip holds an enrollment token and is its only copy. Keep it like a
password, and delete it when the pilot is over.

**Is the extension in the kit?** Open `windows/install-command.txt`. If the
`msiexec` line has `EXTENSIONIDS=`, the agent installs the extension in Chrome
and Edge for you; skip the extension installer in phase 2. If not, install the
extension on its own as shown there.

## Phase 2. Pilot on one Windows laptop (Intune)

### No Intune to test with? Use the free trial

Microsoft offers a
[30-day Intune free trial](https://learn.microsoft.com/en-us/intune/free-trial-sign-up).
It creates a separate test tenant (`<name>.onmicrosoft.com`), so nothing
touches your production tenant.

1. Sign up from Microsoft's Intune trial page and sign in to the
   [Intune admin center](https://intune.microsoft.com).
2. Create a test user, give it an Intune licence, and create a group, for
   example `votal-pilot`.
3. On the test laptop: **Settings > Accounts > Access work or school >
   Connect**, then **Join this device to Microsoft Entra ID**, and sign in as
   the test user. Add the device to `votal-pilot`.
4. Check that it appears under **Devices > Windows**.

Things to know about the trial:

- If automatic enrollment fails, check the tenant's licences: automatic MDM
  enrollment can also need Microsoft Entra ID P1. A Microsoft 365 Business
  Premium or E3/E5 trial includes both.
- A trial can renew into a paid subscription. Cancel it in the Microsoft 365
  admin center when the pilot ends.
- Use an enrolled laptop or VM. Chrome and Edge force-install an extension
  from outside their store only on a managed device, so an unmanaged VM shows
  the policy but not the extension.

### Install the agent

1. In the kit's `windows` folder, in PowerShell:

   ```powershell
   .\get-installer.ps1
   ```

   It downloads the `.msi` and checks it. Add `-AllowUnsigned` for an
   unsigned pre-release.
2. In Intune: **Apps > Windows > Add > Line-of-business app**. Upload the
   `.msi`. **Command-line arguments:** everything after the file name in
   `install-command.txt`. Assign it as **Required** to `votal-pilot`.
3. Optional health check: **Devices > Scripts and remediations > Create**,
   with the kit's `windows/detect.ps1` as the detection script.

### Install the extension (only if the kit does not)

1. **Apps > Windows > Add > Line-of-business app**. Upload
   [`votalai-guardrails-setup.msi`](https://storage.googleapis.com/votal-public/extension/votalai-guardrails-setup.msi).
2. **Command-line arguments:** `TENANTKEY=<your key> MODE=monitor`. Assign it
   to `votal-pilot`.
3. Optional health check:
   [`detect.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/detect.ps1)
   as a remediation's detection script.

All installer options (Firefox, fail open, timeout) are in
[Browser extension: SecOps install](/browser-extension-secops-install/#windows).

### Speed it up

Intune can take from a few minutes to about an hour. To push it, sync the
laptop: **Settings > Accounts > Access work or school**, the account, **Info >
Sync**, or **Devices > the device > Sync** in Intune.

No Intune at all? Run the `msiexec` line from `install-command.txt` in an
Administrator PowerShell instead:
[Test the device agent on Windows](/device-agent-windows-test/).

## Phase 3. Pilot on one Mac (no MDM)

A Mac test does not need an MDM. Intune for Macs needs an Apple push
certificate and accepts only a signed `.pkg`, so leave it for the fleet
rollout.

1. **Agent.** In the kit's `macos` folder:

   ```bash
   ./get-installer.sh
   ```

   Add `--allow-unsigned` for an unsigned pre-release. Then install the
   `.pkg` it printed:

   ```bash
   sudo installer -pkg <the .pkg it printed> -target /
   ```

2. **Profile.** Double-click
   `macos/Votal-Device-Agent-test-without-MDM.mobileconfig`, then **System
   Settings > General > Device Management**, double-click the Votal profile
   and click **Install**. It holds the agent's settings, root certificate and
   proxy setting. It leaves out the managed login item, which macOS accepts
   only from an MDM.
3. **Extension.** Chrome and Edge do not force-install it on a Mac without
   MDM, so load it unpacked:
   - Download `votalai-guardrails-<version>.zip` from the newest
     `extension-v<version>` release on the
     [releases page](https://github.com/sundi133/llm-shield/releases) and unzip
     it.
   - In `chrome://extensions` (or `edge://extensions`), turn on **Developer
     mode**, click **Load unpacked** and pick the folder. It gets the same id
     as the signed extension.

The kit's `README.md` has the same steps for your kit.

## Phase 4. Check every part

Wait a few minutes after installing for the laptop to enroll and load its
policy. Then, on each test laptop:

| Part | How to check | Expected |
|---|---|---|
| Agent health | Windows: `.\detect.ps1` in the kit's `windows` folder. Mac: `sudo "/Library/Application Support/Votal/DeviceAgent/bin/votal-device-agent" verify` | Exit code `0` (Windows); every check passes (Mac). |
| Portal | **Endpoint DLP > Devices** | The laptop is listed with fleet `pilot`, the agent version, and a recent **Last seen**. |
| Browser policy | `chrome://policy` and `edge://policy`, then **Reload policies** | The Votal extension is in `ExtensionInstallForcelist` (Windows), with no `[BLOCKED]` entry. |
| Extension | `chrome://extensions` | VotalAI Guardrails, id `gcbcablddjeicimnfipalnckffoiihnb`. |
| Browser prompt | Send `My card number is 4111 1111 1111 1111` in chatgpt.com | Recorded in monitor mode; blocked with a reason in enforce mode. |
| Desktop AI app | The same test value in the ChatGPT or Claude desktop app | The same. The agent checks it even with the extension turned off. |
| GitHub Copilot | In Copilot CLI or VS Code agent mode, ask it to run something your profile forbids, for example `openssl enc` on a file | Enforce mode: `Denied by preToolUse hook: Blocked by Votal Shield: <the rule>`. Monitor mode: it runs, and the decision is recorded. |
| Claude Code, Codex | Ask for the same, or type a prompt your policy blocks | Refused with the Votal reason (enforce), recorded (monitor). |
| Telemetry | **Activity > Telemetry** | Each prompt Shield checked, with the laptop's hostname. In monitor mode a row can say blocked although the prompt was sent: it is Shield's answer, not what the laptop did. |

To see blocks during the pilot, set the `pilot` fleet to `enforce` in the
DLP policy and the coding-agent card for a few minutes, repeat the tests, and
set it back.

If a check fails, see
[Troubleshooting in the device agent guide](/device-dlp-agent/#troubleshooting).

### Where laptop decisions show

A prompt is decided in one of two places, and they show up differently:

| Decided by | Shows in |
|---|---|
| **Your Shield guardrails** | **Activity > Telemetry**, with the laptop's name |
| **The laptop's own rules** (data policies and built-in detectors) | Not in Telemetry: a prompt they block never reaches Shield. Blocks in enforce raise a `device_dlp_blocked` alert under **Settings > Webhooks**. All of them are in the decisions API, below |

To list what the laptops' own rules found, in monitor and in enforce:

```bash
curl -s "https://api.guardrails.votal.ai/v1/shield/decisions/$TENANT_ID?guardrail=runtime_boundary&tool_name=runtime:dlp&limit=100" -H "X-API-Key: $SHIELD_KEY"
```

Each entry names the rule, the AI service and the device, never the prompt. The
list also has the laptops' reports of what your Shield guardrails decided.

## Phase 5. Roll out

### Before you go past the pilot

- **A signed release** from Votal, and a kit made for it.
- **A paid plan.** A trial covers
  [5 laptops or fewer](/self-serve-signup/#laptops-on-a-trial).
- **The employee notice** is sent. Start from
  [this text](/endpoint/#text-for-your-notice-to-employees).
- **Someone answers exception requests.** See
  [Users ask for an exception](/device-dlp-runbook/#users-ask-for-an-exception-agent-080).
- **The network allows** the addresses listed under
  [Before you start](#before-you-start), also from home and over the VPN.

### Steps

1. **Restrict enrollment to your laptops.** Export your MDM's device list as
   CSV and upload it under **Endpoint DLP > Enrollment > Company inventory**. A laptop whose
   serial number is not on the list is refused, even with a valid token.
2. **Make a kit per fleet** (for example `sales`, `engineering`), with a
   laptop count and expiry that fit the rollout. Use a signed release.
3. **Upload it to your MDM.** The kit's `README.md` has the exact steps:

   | MDM | Upload | Health check |
   |---|---|---|
   | Intune, Windows | the `.msi` as a line-of-business app, with the arguments from `install-command.txt` | `detect.ps1` as a remediation |
   | Intune, Mac | the `.pkg` as a macOS app (PKG), and `Votal-Device-Agent.mobileconfig` as a custom profile (device channel) | `intune-macos-attribute.sh` as a custom attribute |
   | Jamf Pro | the `.pkg` in a policy, and the `.mobileconfig` as a configuration profile | extension attribute |
   | Kandji | the `.pkg` as a Custom App, and the `.mobileconfig` as a Custom Profile | audit script |
   | Kaseya or another RMM, Windows | the `.msi`, run as System with the line from `install-command.txt` | `detect.ps1` as a monitor |

   The Mac profile from an MDM also installs the extension in Chrome and Edge
   and adds a managed login item, so employees cannot turn the agent off.
4. **Firefox.** On Windows, the extension's own installer (1.2.0 and later)
   also installs it in Firefox. On Macs, upload the Firefox profile next to
   the Chrome and Edge one:
   [Firefox on Mac](/browser-extension-secops-install/#firefox-on-mac).
5. **Watch in monitor mode** for a week or so: **Devices** for laptops that
   are missing or stale, **Telemetry** and the decisions API for what would
   have been blocked
   ([where laptop decisions show](#where-laptop-decisions-show)), and the
   coding-agent card for **Tools Shield does not check**.
6. **Decide: go or no-go.** Turn on enforcement for a fleet only when all of
   these are true:
   - You reviewed what would have been blocked, and fixed the false blocks.
   - Every missing or stale laptop is explained.
   - A named person answers exception requests.
   - You tested the way back: set a pilot fleet to `enforce`, then to
     `monitor`, and saw both take effect.
7. **Turn on enforcement** fleet by fleet: in the DLP policy (`fleet_modes`,
   for example `{"sales": "enforce"}`) and in the **Coding agents on laptops**
   card. Choose what happens when Shield cannot be reached: **deny** (fail
   closed) or **allow**. Laptops pick up a change within about five minutes.
8. **Stop workarounds.** Block Guest and private windows as your policy
   needs:
   [Stop users working around it](/browser-extension-secops-install/#stop-users-working-around-it).

## End the pilot

- **Windows:** unassign or uninstall the apps in Intune (or
  `msiexec /x <the .msi> /qn`). The agent removes the proxy, Firefox and
  extension policies it added, and leaves anything another tool set.
- **Mac:** download and run the
  [uninstall script](/device-dlp-agent/#uninstall), then remove
  the Votal profile in **System Settings > General > Device Management** (it
  holds the kit's token) and the unpacked extension.
- **Portal:** revoke the test laptops under **Devices**, so their keys stop
  working at once, and **Revoke** the pilot kit under **Rollout kits** so its
  token enrolls nothing more. Delete the kit zip.
- **Intune trial:** cancel it in the Microsoft 365 admin center.

## Related guides

- [Protect laptops: start here](/endpoint/)
- [Device agent: admin guide](/device-dlp-agent/)
- [Device DLP runbook](/device-dlp-runbook/)
- [Test the device agent on Windows](/device-agent-windows-test/)
- [Browser extension: SecOps install](/browser-extension-secops-install/)
- [GitHub Copilot rollout](/copilot-hooks-rollout/)
- [Claude Code rollout for production](/claude-code-production-rollout/)
