---
title: Test the device agent on Windows
layout: default
nav_order: 72
permalink: /device-agent-windows-test/
description: Check a Windows rollout of the Votal device agent (one MSI with browser policies and Claude Code and Codex hooks) before employees get it, even from a Mac.
---

# Test the device agent on Windows (without a Windows laptop)

For developers and security teams who want to check a Windows rollout of the
Votal device agent before it reaches employees: one `.msi` that installs the
agent, the browser extension policies (Chrome, Edge, Firefox), the proxy
setting, and the Claude Code and Codex hooks.

## 1. Get a Windows machine

| Option | Cost | Good for |
|---|---|---|
| **Parallels Desktop** on a Mac (recommended) | 14-day free trial | One click downloads and installs Windows 11. Mac folders are shared, so the kit is easy to copy in. |
| UTM on a Mac | Free | Same result, more setup: download the Windows 11 ARM ISO from Microsoft yourself. |
| A Windows 11 cloud PC (Windows 365, or an Azure Windows 11 VM) | Paid | An x64 machine, closest to a customer laptop. |
| A cloud Windows Server VM | Paid | The agent, policies and Codex CLI only. Windows Server has no Microsoft Store, so the Codex desktop app cannot be installed. |

Things to know:

- **Apple Silicon Macs run Windows for ARM.** The agent's `.msi` is x64 and
  runs under Windows' built-in x64 emulation. Customer laptops are almost all
  x64, so confirm on an x64 machine before a wide rollout.
- **The extension may not install on an unmanaged test VM.** Chrome, and
  likely Edge, only force-install an extension from outside their own store on
  a computer that is joined to a domain or enrolled in MDM (Intune, for
  example). A fresh VM is neither. If the extension is missing but the policy
  is listed (step 4), that is the cause, not a broken install. Managed
  customer laptops do not have this limit.
- Windows does not need to be activated for this test.

## 2. Make a rollout kit

In the Votal portal:

1. **Endpoints > Endpoint DLP > Enrollment > Rollout kits**. Enter a fleet (for example `pilot`)
   and choose **Kaseya / other RMM (Windows)**. Intune for Windows produces
   the same `.msi` command.
2. To test Claude Code and Codex: under **Coding agents on laptops**, click
   **Turn on for Claude Code** and **Turn on for Codex**, and set a mode for
   the fleet. Prompts are checked only when the runtime profile has
   **Check prompts** on; tool calls are always checked.
3. Click **Download rollout kit**. The zip holds an enrollment token and is its
   only copy: keep it like a password and delete it after the test.

Copy the zip into the Windows machine and unzip it.

## 3. Install

Open PowerShell **as Administrator** (Start, type `powershell`, right-click,
Run as administrator) in the kit's `windows` folder.

1. Download and check the installer:

   ```powershell
   .\get-installer.ps1
   ```

   For an unsigned pre-release (pilots only), add `-AllowUnsigned`.

   From agent 0.5.3 there is one installer, with no local model (about 25 MB).

2. Run the `msiexec` line from `install-command.txt`, exactly as written. This
   is the same line an RMM tool (Kaseya, Datto, NinjaOne) runs as System.
   Exit code `0`, or `3010` (restart pending), means it installed.

## 4. Check each part

Wait a few minutes for the laptop to enroll and load its policy.

| Part | How to check | Expected |
|---|---|---|
| Agent health | `.\detect.ps1` in the kit's `windows` folder | Exit code `0`. Otherwise it prints the failing checks. |
| Portal | **Devices** and **AI Inventory** in the portal | The machine is listed with agent version and fleet. |
| Chrome and Edge policy | `chrome://policy` and `edge://policy`, then **Reload policies** | `ExtensionInstallForcelist` lists the Votal extension. |
| Extension | `chrome://extensions` and `edge://extensions` | The Votal extension, installed by your organization. See the note in step 1 for unmanaged VMs. |
| Browser guardrail | Paste a test value your policy blocks into chatgpt.com | It is blocked (enforce) or recorded (monitor). |
| Shield's model (if chosen) | Type a message one of your custom input policies blocks, for example prices and margins | It is blocked (enforce), with that policy's reason. |
| Firefox | `about:policies` | Votal's proxy and certificate policies are active. |
| Claude Code | Type a prompt your policy blocks | Claude Code refuses it with the Votal reason. Claude Code on Windows needs Git for Windows. |
| Codex CLI | `codex`, then type a prompt your policy blocks; `/hooks` lists the Votal hooks | Codex refuses it with the Votal reason. |
| Codex desktop app | Install it from the Microsoft Store, sign in, type a prompt your policy blocks | Codex refuses it. |
| Signed-in user (agent 0.11.0, **Record the signed-in user** on) | **Devices**, User column; then a blocked prompt in **Telemetry** | Entra-joined: `AzureAD\<account>` with the UPN. AD domain: `<DOMAIN>\<account>`. Local account: `<MACHINE>\<account>`. The Telemetry row says "<account> on <hostname>", Verified. Sign in as a second user: new rows name them within 10 seconds. |

**Signed-in user on Entra ID or AD.** An Azure VM can be Entra-joined at
creation (Management > Login with Microsoft Entra ID; then give yourself the
*Virtual Machine Administrator Login* role on the VM). Connect with Remote
Desktop using Microsoft Entra authentication (Windows App on a Mac: the PC's
settings, "Use Microsoft Entra authentication"; mstsc: `enablerdsaadauth:i:1`
in the .rdp file) and sign in as your Entra account. Remote Desktop gives you a
session of its own while the VM's console sits at the sign-in screen; as the
only active session, the agent names you as the laptop's user, as
`AzureAD\<account>`. `whoami /user` in that session prints the SID the portal
shows on hover. For an AD check, join a VM to a lab domain and sign in as
`LAB\jdoe`. The UPN comes from Windows' Entra identity cache or Office's
signed-in account; on an AD account with neither, the portal shows the
account without a UPN.

Machine settings the installer wrote, for reference:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Votal\DeviceAgent'
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'
Get-Content "$env:ProgramData\OpenAI\Codex\requirements.toml"
```

## 5. Uninstall

Uninstall **Votal Device Agent** from Settings, Apps (or `msiexec /x` with
the same `.msi`). The proxy, Firefox and extension policies the installer set
are removed with it, and any value another tool set is left alone. Check with
the same `Get-ItemProperty` lines: the Votal entries are gone.

## If something fails

The agent's own checks and their fixes are listed under
[Troubleshooting in the device agent guide](/device-dlp-agent/#troubleshooting).
