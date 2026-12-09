---
title: Browser extension install for SecOps
layout: default
nav_order: 78
permalink: /browser-extension-secops-install/
description: Roll out the VotalAI Guardrails browser extension to Windows and Mac laptops with Intune, Kaseya, Jamf Pro or Kandji. One MSI for Windows, one configuration profile for Macs.
---

# Roll out the browser extension (SecOps guide)
{: .no_toc }

VotalAI Guardrails checks prompts and file uploads to ChatGPT, Claude, Gemini,
Google AI Mode, Microsoft Copilot, Perplexity, Grok and DeepSeek in Chrome and
Edge, against your
company's Shield policy. This guide installs it on every managed laptop so
users cannot remove or turn it off.

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

## Before you start

| You need | Where it comes from |
|---|---|
| A **tenant key** for the extension | Votal, or your Shield portal. Use a key made for the extension, not an admin key: a local administrator can read it on the laptop. |
| Your **mode** | `enforce` blocks prompts your policy blocks. `monitor` only warns. Start with `monitor` for a pilot group if you want to see what would be blocked first. |
| An **MDM or RMM** | Windows: Intune, Kaseya, or any tool that runs an installer as System. Mac: Intune, Jamf Pro or Kandji. |

You deploy once. Chrome and Edge download the extension themselves and keep
it updated. A new extension version needs nothing from you.

All files are at
`https://storage.googleapis.com/votal-public/extension/` (the installer) and
`https://storage.googleapis.com/votal-public/extension/mdm/` (everything else).

## Windows

Use the installer, `votalai-guardrails-setup.msi`. There is nothing to edit:
the settings go on the command line. From installer 1.2.0 it covers Chrome,
Edge and Firefox.

```
msiexec /i votalai-guardrails-setup.msi /qn TENANTKEY=<your key> MODE=enforce
```

| Setting | Required | Default |
|---|---|---|
| `TENANTKEY` | yes | none. The install fails without it. |
| `MODE` | no | `enforce`. Or `monitor`. |
| `DEVICEID` | no | the computer name |
| `USERID` | no | not set. The installer runs as System, so it cannot see who signs in. |
| `SHIELDURL` | no | `https://api.guardrails.votal.ai`. Change it only if you run your own Shield. |
| `FAILOPEN` | no | `0`: in `enforce` mode, a prompt is blocked when Shield cannot be reached. `1` sends it unscreened instead. |
| `TIMEOUTMS` | no | `45000` (45 seconds): how long to wait for Shield. From `1000` to `120000`. |
| `FIREFOX` | no | `1`: set up Firefox too. `0` leaves Firefox alone. `force`: see "Firefox" below. |
| `FIREFOXURL` | no | Votal's signed Firefox add-on. Change it only if you host the `.xpi` yourself (https only). |

The installer always writes `FAILOPEN` and `TIMEOUTMS`, with these defaults
when you leave them out. A setting written by policy cannot be changed in the
extension's Settings page, so a user cannot turn on fail open or shorten the
timeout to get prompts through unchecked.

### Firefox

The installer force-installs the Votal add-on in Firefox 153 or later and
passes it the same settings as Chrome and Edge. Restart Firefox afterwards;
`about:policies` then lists the policy as **Active**.

- **Your own `policies.json`:** if a Firefox folder has
  `distribution\policies.json`, the installer leaves Firefox alone, because
  its registry policy would replace that file. Add the two Votal entries to
  your `policies.json` instead (see the
  [Firefox install guide](/firefox-extension-install/)), or pass
  `FIREFOX=force` to write the registry policy anyway.
- **Other Firefox policy** (another tool's `ExtensionSettings`, the device
  agent's certificate and proxy settings) is kept. The installer changes
  only the Votal entry.
- **Fail open:** Firefox does not apply `FAILOPEN=1`. It stays fail closed.
- **The device agent:** Firefox does not use the agent yet. On a laptop with
  the agent, an exception approved in Firefox does not release a block the
  agent made.
- `detect.ps1` also checks Firefox when the installer set it up, and says when
  it was left alone.

### Intune

1. **Apps > Windows > Add**, app type **Line-of-business app**.
2. Upload
   [`votalai-guardrails-setup.msi`](https://storage.googleapis.com/votal-public/extension/votalai-guardrails-setup.msi).
3. **Command-line arguments:** `TENANTKEY=<your key> MODE=enforce`
4. Assign it as **Required** to a device group (start with a pilot group).
5. Optional, to catch tampering: **Devices > Scripts and remediations >
   Create**. Detection script:
   [`detect.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/detect.ps1),
   run as system in 64-bit PowerShell. It reports a laptop where the policy
   was removed.

### Kaseya (or another RMM tool)

1. Create an **Agent Procedure** that runs as **System**.
2. Step 1: download
   `https://storage.googleapis.com/votal-public/extension/votalai-guardrails-setup.msi`
   to a temp folder.
3. Step 2: run
   `msiexec /i <temp folder>\votalai-guardrails-setup.msi /qn TENANTKEY=<your key> MODE=enforce`
4. Exit code `0` is success. Any other code means nothing was changed (for
   example, a missing tenant key).
5. Optional: add
   [`detect.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/detect.ps1)
   as a monitor that alerts on exit code `1`.

### Group Policy

Use
[`install-votalai-guardrails.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/install-votalai-guardrails.ps1)
as a computer startup script. Set `$TenantKey` at the top of the file first.
(Group Policy software installation cannot pass the tenant key to the MSI
without a transform.)

### Upgrade and remove

- **Upgrade the installer:** deploy the new MSI the same way. You do not need
  to pass the settings again: the earlier values are kept.
- **Upgrading from installer 1.0.0:** 1.1.0 also writes `FAILOPEN=0` and
  `TIMEOUTMS=45000`, so a user who had turned on fail open or changed the
  timeout in the Settings page goes back to the defaults. If your company
  wants fail open, pass `FAILOPEN=1`.
- **Upgrading to installer 1.2.0:** it adds Firefox, unless you pass
  `FIREFOX=0`. Chrome and Edge are unchanged.
- **Remove:** `msiexec /x votalai-guardrails-setup.msi /qn`, or uninstall from
  Intune. It removes only what it added, in Chrome, Edge and Firefox. Other
  extensions your company forces stay installed.

## Mac

Use a configuration profile. On a Mac, Chrome and Edge accept a forced
extension only from a profile that your MDM installs, so there is no `.pkg`.

Each profile below already fills in the user's email and the Mac's serial
number with your MDM's own variables. Replace **one thing**,
`REPLACE_WITH_TENANT_KEY`, then upload it. For example:

```
sed -i '' 's/REPLACE_WITH_TENANT_KEY/<your key>/' votalai-guardrails-intune.mobileconfig
```

To use `monitor` instead of `enforce`, also change the two `enforce` values
in the file to `monitor`.

### Intune

1. Download
   [`votalai-guardrails-intune.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-intune.mobileconfig)
   and replace the tenant key.
2. **Devices > macOS > Configuration > Create > New policy**, profile type
   **Templates > Custom**.
3. Upload the file and assign it to a device group.
4. Optional: **Devices > macOS > Custom attributes**, script
   [`detect-macos.sh`](https://storage.googleapis.com/votal-public/extension/mdm/detect-macos.sh).

### Jamf Pro

1. Download
   [`votalai-guardrails-jamf.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-jamf.mobileconfig)
   and replace the tenant key. It uses `$EMAIL` and `$SERIALNUMBER`: check
   them against the Payload Variables page of your Jamf Pro version.
2. **Computers > Configuration Profiles > Upload**, then scope it.
3. Optional: **Settings > Computer inventory collection > Extension
   attributes**, input type Script,
   [`detect-macos.sh`](https://storage.googleapis.com/votal-public/extension/mdm/detect-macos.sh).
   It reports `installed` or what is missing.

### Kandji

1. Download
   [`votalai-guardrails-kandji.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-kandji.mobileconfig)
   and replace the tenant key.
2. **Library > Add new > Custom Profile**, upload the file, assign it to a
   Blueprint.
3. Optional: a Custom Script library item with
   [`detect-macos.sh`](https://storage.googleapis.com/votal-public/extension/mdm/detect-macos.sh)
   as its audit script.

### Another MDM

Use
[`votalai-guardrails.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails.mobileconfig).
Replace `REPLACE_WITH_TENANT_KEY`, and replace `REPLACE_WITH_USER_ID` and
`REPLACE_WITH_DEVICE_ID` with your MDM's email and serial-number variables
(or delete the `userId` lines to report only the device).

### Firefox on Mac

Firefox (153 or later) gets its own profile, next to the Chrome and Edge one.
Upload it the same way, after the same one edit:

| MDM | File |
|---|---|
| Intune | [`votalai-guardrails-firefox-intune.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-firefox-intune.mobileconfig) |
| Jamf Pro | [`votalai-guardrails-firefox-jamf.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-firefox-jamf.mobileconfig) |
| Kandji | [`votalai-guardrails-firefox-kandji.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-firefox-kandji.mobileconfig) |
| Another MDM | [`votalai-guardrails-firefox.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-firefox.mobileconfig): also replace `REPLACE_WITH_USER_ID` and `REPLACE_WITH_DEVICE_ID` |

- It installs Votal's signed add-on, gives it the same settings as Chrome and
  Edge, and stops users removing it. Restart Firefox afterwards;
  `about:policies` then lists the policy as **Active**.
- **If you already manage Firefox add-ons** (`ExtensionSettings`) in a
  profile of your own, do not upload this file: two profiles setting the same
  Firefox setting give an unpredictable result. Add the Votal entry to your
  own profile instead (see the
  [Firefox install guide](/firefox-extension-install/)).
- On a Mac, `failOpen` set to `<true/>` in the file does make Firefox fail
  open. On Windows, Firefox stays fail closed.
- To check it: `sh detect-macos.sh firefox` also needs Firefox to have the
  add-on. A Mac without Firefox is not counted as missing. Without the
  `firefox` argument the script checks Chrome and Edge only, as before.
- Firefox does not use the device agent yet. On a Mac with the agent, an
  exception approved in Firefox does not release a block the agent made.

### Kaseya on Macs

Kaseya can install packages and run scripts on Macs, but it cannot install a
configuration profile silently. macOS asks the user to approve a profile that
a script installs, and the user can remove it, so the extension is not
enforced. Push the profile through an MDM (Intune, Jamf Pro, Kandji, or
Kaseya's own MDM if you have it).

## Stop users working around it

The installer and the Mac profiles already do the main part:

- A force-installed extension has no **Remove** or **Turn off** button.
- Every setting they write (tenant key, mode, Shield URL, fail open, timeout)
  is shown locked in the extension's Settings page.

Extensions do not run in Guest windows, and a user may be able to keep an
extension out of private windows. To close those gaps, also push these
browser policies with the same MDM:

| Policy | Chrome | Edge |
|---|---|---|
| No Guest windows | `BrowserGuestModeEnabled` = `0` | `BrowserGuestModeEnabled` = `0` |
| No private windows | `IncognitoModeAvailability` = `1` | `InPrivateModeAvailability` = `1` |

In Intune, use the Settings catalog (Google Chrome and Microsoft Edge
categories). With Kaseya or Group Policy, they are `REG_DWORD` values under
`HKLM\SOFTWARE\Policies\Google\Chrome` and
`HKLM\SOFTWARE\Policies\Microsoft\Edge`.

What no browser policy covers:

- **Other browsers.** The extension runs in Chrome, Edge and Firefox. Block
  or manage other browsers. On Windows the installer covers Firefox; on a Mac,
  the Firefox profile does (see "Firefox on Mac").
- **Local administrators.** An administrator can delete the policy from the
  registry or remove the profile. Users should not be local administrators.
  `detect.ps1` and `detect-macos.sh` report a laptop where this happened.

## Check one laptop first

Do this on one pilot laptop before you assign the rollout widely.

1. Restart Chrome or Edge (or wait up to an hour for the policy to arrive).
2. Open `chrome://policy` (`edge://policy` in Edge).
   `ExtensionInstallForcelist` lists
   `gcbcablddjeicimnfipalnckffoiihnb;https://storage.googleapis.com/votal-public/extension/update.xml`,
   and the extension's policy shows `shieldUrl`, `mode`, `deviceId`,
   `failOpen` and `timeoutMs`.
3. Open `chrome://extensions`. VotalAI Guardrails is there, marked as
   installed by your organisation, with no Remove button. Its **Details >
   Extension options** page shows the settings your policy sets greyed out,
   with "Set by your organisation".
4. On chatgpt.com, send a prompt your policy blocks. A red banner names the
   policy and the prompt is not sent. In `monitor` mode a yellow banner warns
   and the prompt is sent.
5. In the Shield portal, **Telemetry** shows the event with the device ID.

## Troubleshooting

| What you see | Why, and what to do |
|---|---|
| The extension is not in `chrome://extensions` | Open `chrome://policy`. No forcelist entry: the MSI or profile did not reach the laptop, so check its status in your MDM. The entry is there: the browser could not download the extension, so check that the laptop can reach `storage.googleapis.com`. |
| The Windows install fails with exit code 1603 | `TENANTKEY` was missing, `MODE` was not `monitor` or `enforce`, `FAILOPEN` was not `0` or `1`, or `TIMEOUTMS` was not a number from `1000` to `120000`. Nothing was changed. Run it again with the right values. |
| Prompts are not checked, no banner | `chrome://policy` shows no `tenantKey` or the wrong `shieldUrl`. Fix the setting and redeploy. On a Mac, check that the tenant key was replaced in the profile. |
| A user installed the extension from a link before you rolled it out | The forced install replaces it. Nothing to do. |
| `detect.ps1` or `detect-macos.sh` reports missing | Someone removed the policy, or a different tool overwrote it. Redeploy the MSI or profile. |

## Device agent customers

If you also roll out the Votal device agent, its kit can install this
extension for you: fill in the extension ID when you download the kit. You
can install both. Removing one never removes the other's extension entry.
