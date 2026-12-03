---
title: "Spec: browser extension Windows installer (MSI)"
layout: default
nav_exclude: true
permalink: /specs/extension-windows-msi/
---

# Spec: browser extension Windows installer (MSI)

> Status: DRAFT, awaiting approval (2026-12-03).
> Ask: "create browser agents msi for both windows and mac as well, what else
> is needed?" Restated: one installer per OS that puts VotalAI Guardrails in
> Chrome and Edge, already configured, without the device agent.

## 1. Problem & outcome

Today the extension alone is installed only through MDM files
(`scripts/build_extension_mdm.py`, published at
`gs://votal-public/extension/mdm/`): a `.mobileconfig` for Macs, and a
PowerShell script or `.reg` file for Windows. Windows admins who deploy
software as apps (Intune "Line-of-business app", SCCM, PDQ, a manual install)
want an `.msi` they can upload, with settings on the command line, the same way
they deploy the device agent MSI.

**Outcome.** `votalai-guardrails-setup-<version>.msi`:

```
msiexec /i votalai-guardrails-setup-1.0.0.msi /qn TENANTKEY=<key> MODE=enforce
        [SHIELDURL=https://api.guardrails.votal.ai] [USERID=...] [DEVICEID=...]
```

- Chrome and Edge force-install the extension from
  `https://storage.googleapis.com/votal-public/extension/update.xml` within
  minutes of the next browser start, with the tenant key and mode pushed as
  managed settings. The user cannot remove or turn it off.
- Uninstalling the MSI takes away exactly what it added. The browsers then
  remove the extension.
- Extension updates keep coming from `update.xml`. A new extension version
  needs no new MSI.

Success: on a clean Windows runner, install, then the registry holds the
force-install entry and the settings for both browsers. Uninstall, and they are
gone, while another forced extension in the same list is untouched.

**Mac: no `.pkg`. This is a non-goal, with the reason.** Chrome and Edge on
macOS take a force-install policy only from managed preferences, which only an
MDM-delivered configuration profile creates. Since macOS 11 a `.pkg` cannot
install a configuration profile without the user approving it in System
Settings, and files it writes to `/Library/Managed Preferences` are replaced by
`mdmclient`. So a Mac `.pkg` would look installed and do nothing. The
existing `votalai-guardrails.mobileconfig` is the Mac installer: upload it to
Jamf, Kandji or Intune. Section 6 republishes it with this release so both
platforms ship together.

Non-goals:
- Bundling the extension itself in the MSI. Chrome only force-installs from an
  update URL (or the Web Store), never from a local `.crx`.
- Firefox. Its add-on is not signed for self-hosting yet
  (`docs/firefox-extension-install.md`).
- An "Extension only" choice in the portal's rollout kits. Kits are
  agent-centric today. This is a later follow-up if wanted.
- Code-signing the MSI in this spec. It reuses the agent's
  `SIGN_CERT_THUMBPRINT` hook, so it is signed when the agent's release
  certificate exists. Today both are unsigned. Intune LOB apps do not require a
  signed MSI. A double-clicked unsigned MSI shows SmartScreen.

## 2. Plane & latency contract

- Plane: neither. This is a client installer plus a CI workflow. No Shield
  server code changes.
- Off the hot path. It does not touch `/guardrails/*`, `cap/mint` or
  `tools/call`, and has no guarded-traffic impact. The extension it installs
  calls `/guardrails/input` exactly as today.

## 3. Data model

No Redis keys. What the MSI writes, all under `HKLM`:

| Key | Values | Written by |
|---|---|---|
| `SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist` | one numbered `REG_SZ`: `gcbcablddjeicimnfipalnckffoiihnb;<update url>` | custom action (free number) |
| `SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist` | same | custom action |
| `SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<id>\policy` | `shieldUrl`, `tenantKey`, `mode`, `deviceId`, `userId` (only if set) | custom action |
| `SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\<id>\policy` | same | custom action |
| `SOFTWARE\Votal\GuardrailsExtension` | `ChromeForcelistName`, `EdgeForcelistName` (the numbers it took), `UpdateUrl` | custom action |

The settings names are the `managed_schema.json` keys. A test holds the two
equal (section 8).

**Why a custom action for the forcelist.** Chrome reads a list policy's
values `1`, `2`, ... in order and stops at the first gap, so the entry needs
the first free number, not a fixed name. An entry for the same extension
already there is reused, the same rule the device agent applies
(`machine_policies.apply`). The number taken is recorded, so uninstall removes
only that value, and only while it still holds our ID.

## 4. API / interface

No HTTP API. The interface is the MSI's public properties:

| Property | Required | Default | Notes |
|---|---|---|---|
| `TENANTKEY` | yes | none | `Hidden="yes"`, so it is kept out of MSI logs |
| `MODE` | no | `enforce` | `monitor` or `enforce` (the only two modes) |
| `SHIELDURL` | no | `https://api.guardrails.votal.ai` | |
| `DEVICEID` | no | `[ComputerName]` | |
| `USERID` | no | empty (not written) | runs as SYSTEM, so the signed-in user is not known |
| `UPDATEURL` | no | Votal's `update.xml` | for a customer that self-hosts the CRX |

Install without `TENANTKEY` fails with a clear message (launch condition),
the same rule the generated `.ps1` enforces today.

## 5. Security & backward compatibility

- Additive. Nothing existing changes. The MDM files stay, and the MSI is a new,
  separate artifact.
- The tenant key is on the MSI command line, as with the agent MSI's
  `ENROLLMENTTOKEN`. It is a hidden property, and it is stored where Chrome
  reads it today with the `.ps1` (`3rdparty` policy, readable by local users).
  That is not new exposure.
- Coexistence with the device agent MSI. An agent kit with extension IDs writes
  the same forcelist value. Whichever installs second finds the identical value
  and keeps it without recording it, so neither uninstall removes the other's
  entry until both are gone. One case is not covered: uninstalling the
  extension MSI first removes an entry the agent had kept and not recorded. The
  agent puts it back at its next `install-hooks` (upgrade or repair). This is
  documented, not engineered around.
- The MSI is per-machine and needs admin, as with any policy write.

## 6. Packaging & deploy

- New, in `examples/browser-extension/policy/windows/installer/`, which the CRX
  packer already leaves out (`EXCLUDE_DIRS` has `policy`):
  `votalai-guardrails.wxs`, `build_msi.ps1`, `VERSION`, and
  `extension-policy.ps1`. That script is the custom action, installed to
  `%ProgramFiles%\Votal\GuardrailsExtension\`. It writes the forcelist entry
  and the settings, so a property left out on an upgrade keeps the earlier
  value. No new Python deps, no admin-plane
  imports, no `Dockerfile.admin` change.
- CI: `.github/workflows/extension-installer.yml` on `windows-latest`, with WiX
  5.0.2 as in `device-agent-installers.yml`. It runs on PRs that touch the
  installer, and on tag `extension-installer-v*`, where it attaches the MSI to
  the GitHub release.
- Publish (by hand with `gsutil`, as the CRX is today):
  `gs://votal-public/extension/votalai-guardrails-setup-<v>.msi` and a stable
  `votalai-guardrails-setup.msi`. Re-upload the `mdm/` set, so the Mac profile
  is listed next to it.
- Docs: `docs/enterprise-install.md` gets a "Windows installer (MSI)" section,
  with the Intune LOB steps, the command line, and the Mac pointer to the
  profile.
- Installer version is independent of the extension version (starts 1.0.0). It
  changes only when the installer changes.

## 7. Failure modes & edge cases

- No `TENANTKEY`: launch condition, install fails with a message, nothing
  written.
- Invalid `MODE`: launch condition, it must be `monitor` or `enforce`.
- Another extension already forced at `1`, `2`: ours takes `3`. Uninstall
  removes `3` only. A gap left by someone else is not "fixed".
- Our extension already forced from another URL (an older kit): replaced in
  place, the agent's rule.
- The recorded number now holds someone else's value: uninstall leaves it.
- Upgrade (a newer MSI): `MajorUpgrade`. The forcelist entry is kept, not
  removed and re-added, so the extension is not uninstalled mid-upgrade.
- Repair: rewrites the settings and re-checks the forcelist entry.
- 32-bit vs 64-bit registry: all writes go to the 64-bit view, where Chrome and
  Edge read policy.
- Browser not installed: the keys are written anyway and apply when it is
  installed.
- `forcelist.ps1` fails: the install fails and rolls back (fail closed), so it
  never looks installed while doing nothing.

## 8. Test plan (Definition of Done)

- `tests/test_extension_msi.py` (pytest, any OS): the `.wxs` properties and
  `3rdparty` value names equal `managed_schema.json`'s string keys used by
  `build_extension_mdm.settings()`. `TENANTKEY` is hidden. The extension ID and
  update URL equal `rollout_kit.VOTAL_EXTENSION_UPDATE_URL` and the packed ID.
  The tenant key is hidden in the MSI and never printed by the script. Every
  property reaches a script parameter. Uninstall is skipped on upgrade.
- CI on `windows-latest`, script against an `HKCU` test root: free number,
  rerun keeps values, URL change replaces in place, an identical entry someone
  else wrote is kept and outlives our uninstall, bad input writes nothing.
- CI e2e on `windows-latest` (admin): seed a foreign forcelist entry `1`.
  Install with `/qn TENANTKEY=test-key`. Assert our entry is `2` for Chrome and
  Edge and all settings are present. Uninstall. Assert ours is gone, `1` is
  untouched, the settings keys are gone, and install without `TENANTKEY` fails.
  An upgrade to a newer build with no properties keeps the values and the
  single entry. The tenant key is not in the verbose MSI log.
- Full pytest suite green in a clean venv. CI `pytest` and the new installer
  job pass.

## Tasks

All land in one PR before merge (the user asked for both OSes together).
Only the release itself waits for the merge, because the tag must point at
`main`.

1. **Installer and CI.** `.wxs`, `extension-policy.ps1`, `build_msi.ps1`, the
   workflow with the e2e install, upgrade and uninstall test, and
   `tests/test_extension_msi.py`.
2. **Easy rollout for SecOps, both OSes.**
   - `detect.ps1` (Intune remediation detection, Kaseya monitor) and
     `detect-macos.sh` (Jamf extension attribute, Kandji audit, Intune custom
     attribute).
   - Ready-made Mac profiles per MDM, with the user and serial filled in by the
     MDM's own variables, so the tenant key is the only edit: Intune
     `{{userprincipalname}}`/`{{serialnumber}}`, Kandji `$EMAIL`/`$SERIAL_NUMBER`,
     Jamf `$EMAIL`/`$SERIALNUMBER` (the Jamf docs page could not be fetched;
     the guide tells admins to check it).
   - `README.txt` and `docs/enterprise-install.md` "Quick start for SecOps",
     with per-tool steps, MSI first on Windows.
3. **Fix found by task 1's test.** `New-Item -Force` on an existing registry
   key recreates it and drops its values. The published
   `install-votalai-guardrails.ps1` and `set-extension-policy.ps1` did this,
   wiping other forced extensions or MDM-written settings. Keys are now created
   only when missing. A test forbids an unguarded `New-Item`, and CI runs the
   published script over a foreign entry.
4. **Release (after merge).** Tag `extension-installer-v1.0.0`, which builds
   and attaches the MSI. Upload it to `gs://votal-public/extension/`, both
   versioned and as `votalai-guardrails-setup.msi`, then regenerate and upload
   the `mdm/` set and its zip.

Follow-up, outside the extension: the same `New-Item -Force` pattern is in
`core/dlp/rollout_kit.py` (the Firefox policy keys), `deploy/swg/mdm/install-windows.ps1`
and the device agent's `intune/set-pac.ps1`.
