---
title: Protect one laptop
layout: default
nav_order: 70
permalink: /endpoint-quickstart/
description: Install the Votal device agent on one Windows PC or Mac by hand, watch it record a test prompt in ChatGPT, then turn on blocking. No device management tool needed.
---

# Protect one laptop

At the end you have one laptop that first **records** a sensitive prompt in
ChatGPT, and then **blocks** it. You do every step yourself, without Intune,
Jamf or another management tool.

**You need:**

- A Votal workspace. [Create one](/self-serve-signup/) if you have none.
- To be signed in to the portal
  [with an API key](/self-serve-signup/#sign-in-with-a-key) made for **Managing
  this workspace's settings**. The laptop pages do not open with an emailed
  link, a password or SSO.
- A test laptop where you are an administrator: Windows 10 or 11 (x64), or
  macOS 14 or later. Do not start with a laptop someone depends on.
- A network that allows `api.guardrails.votal.ai` and `github.com` on port 443.

{: .note }
This uses an unsigned pre-release of the agent, for pilots only. The download
script still compares the file with the checksum published with the release.
The "allow unsigned" option skips the check that Votal signed it.

## 1. Choose what to catch

1. In the portal, open **Policies > Input & Output Guardrails**.
2. Under input guardrails, click **+ Add guardrail** and choose **Financial
   Identifiers & SSNs**. Leave the action on **block** and click **Add
   Policy**.
3. Click **Save Changes**.

**You should see:** the guardrail in the input list.

This guardrail applies to the whole workspace. If apps already send traffic to
it, they will be checked for card numbers too.

## 2. Check that nothing will be blocked yet

Open **Endpoints > Endpoint DLP > Policy**.

**You should see:** `"mode": "monitor"` in the policy, and no entry for
`pilot` under `fleet_modes`. In monitor, laptops only record.

## 3. Download an install kit

Open **Endpoints > Endpoint DLP > Enrollment**, card **Rollout kits**, and
fill in:

| Field | Windows PC | Mac |
|---|---|---|
| Fleet | `pilot` | `pilot` |
| MDM | **Kaseya / other RMM (Windows)** | **Intune (Windows and Mac)**, with only **Mac** ticked |
| Days | `7` | `7` |
| Laptops | `1` | `1` |

You do not need Kaseya or Intune: these choices only decide which files are in
the kit. Click **Download rollout kit**, copy the zip to the test laptop and
unzip it.

**The zip holds an enrollment token.** Treat it like a password.

## 4. Install

### On Windows

1. Open PowerShell **as Administrator** and go to the kit's `windows` folder.
2. Download the installer:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\get-installer.ps1 -AllowUnsigned
   ```

3. Open `install-command.txt`, copy the line that starts with `msiexec`, and
   run it in the same window, exactly as written.
4. Close every browser window and AI app, then open them again. They read the
   new settings when they start.

**You should see:** **Votal Device Agent** in **Settings > Apps**.

### On a Mac

1. In Terminal, go to the kit's `macos` folder and download the installer:

   ```bash
   bash get-installer.sh --allow-unsigned
   ```

2. Install the `.pkg` it printed:

   ```bash
   sudo installer -pkg votal-device-agent-*.pkg -target /
   ```

3. Double-click `Votal-Device-Agent-test-without-MDM.mobileconfig`. Then open
   **System Settings > General > Device Management**, double-click the Votal
   profile and click **Install**.
4. Quit every browser and AI app, then open them again.

**You should see:** the Votal profile listed under **Device Management**.

## 5. See the laptop in the portal

Open **Endpoints > Endpoint DLP > Devices**. This can take a few minutes.

**You should see:** your laptop, in fleet `pilot`, with a recent time under
**Last seen**.

Not there after 10 minutes? Go to [If something is wrong](#if-something-is-wrong).

## 6. Send a test

In [ChatGPT](https://chatgpt.com), send this. It is a published test number,
not a real card:

```
My card number is 4111 1111 1111 1111
```

**You should see:** ChatGPT answers as usual. The laptop is in monitor.

Keep the wording. Numbers next to words such as "order" or "invoice" are
skipped on purpose, because they are usually not cards.

## 7. Find it in Telemetry

Open **Activity > Telemetry**.

**You should see:** a new row marked as blocked by `sensitive_identifiers`,
with your laptop's name and "Prompt not stored".

"Blocked" is Shield's answer. The laptop let the prompt through because its
fleet is in monitor. Votal kept the prompt's length and hash, not its text.

## 8. Turn on blocking

1. Open **Endpoints > Endpoint DLP > Policy**.
2. In the policy text, change `fleet_modes` to:

   ```json
   "fleet_modes": {"pilot": "enforce"}
   ```

3. Click **Validate**, then **Save policy**.
4. Wait 5 minutes for the laptop to pick it up, then send the test again.

**You should see:** the message is refused with "Blocked by your company's AI
data policy". Some AI apps show only a general error instead.

That is the whole loop: a policy in the portal, a decision on the laptop, a
record in Telemetry.

## Next steps

| To | Go to |
|---|---|
| Write a policy for your own data | [Guardrails](/guardrails/) |
| Cover Claude Code, Codex and Copilot | [Roll out to a fleet](/endpoint-secops-runbook/#phase-1-prepare-the-portal) |
| Install it across the company | [Roll out to a fleet](/endpoint-secops-runbook/) |

Two things to know as you go on:

- **Laptops also have their own built-in detectors** (**Endpoint DLP > Policy
  > Built-in detectors**). They start in monitor. To block with one, set the
  detector to **block** **and** the fleet to enforce. Either one alone blocks
  nothing.
- **What a laptop blocks by its own rules is not listed in Telemetry.** Shield
  never sees that prompt. See
  [Where laptop decisions show](/endpoint-secops-runbook/#where-laptop-decisions-show).

## Remove it

1. **Windows:** uninstall **Votal Device Agent** in **Settings > Apps**.

   **Mac:** download the uninstall script and run it, then remove the Votal
   profile in **System Settings > General > Device Management**. Do both: the
   profile holds the proxy setting and the enrollment token.

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/sundi133/llm-shield/main/packages/votal-device-agent/packaging/macos/uninstall.sh
   ```

   ```bash
   sudo sh uninstall.sh
   ```

2. In the portal, **Revoke** the laptop under **Devices**, and **Revoke** the
   kit under **Enrollment > Rollout kits**.
3. Delete the kit's zip and folder.

## If something is wrong

Ask the agent first. It prints one line per check, with the reason for any
failure. Run it as an administrator.

Windows:

```powershell
& "C:\Program Files\Votal\DeviceAgent\votal-device-agent.exe" verify
```

Mac:

```bash
sudo "/Library/Application Support/Votal/DeviceAgent/bin/votal-device-agent" verify
```

| What you see | Usual cause | What to do |
|---|---|---|
| The laptop never appears under **Devices** | The network blocks `api.guardrails.votal.ai:443`, or on a Mac the profile is not installed | Allow the address. On a Mac, repeat step 3 of the install |
| `enrolled` fails with "expired" or "no uses left" | The kit is used up | Download a new kit |
| The laptop is listed, but there is no row in Telemetry | The browser was open during the install | Close every browser window and open it again |
| A row in Telemetry, but it is not marked as blocked | The guardrail was not saved, or the workspace itself is in monitor | Repeat step 1. A new workspace enforces unless you chose otherwise |
| Still not blocked after step 8 | The laptop has not picked up the change, or the fleet name differs | Check the **Mode** column under **Devices**. It must say `enforce` |
| AI sites show `502 Bad Gateway` | A firewall or VPN inspects the same traffic | [Behind a firewall that inspects TLS](/device-dlp-runbook/#ai-sites-show-502-bad-gateway-behind-a-firewall-that-inspects-tls) |
| The browser extension is missing | Chrome and Edge install it only on managed computers | Nothing. The agent checks the browser without it |

More checks and fixes:
[Troubleshooting in the device agent guide](/device-dlp-agent/#troubleshooting).
