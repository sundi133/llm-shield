# VotalAI Guardrails: Enterprise Install (without the Chrome Web Store)

Managed Chrome and Edge fleets can force-install VotalAI Guardrails directly
from a Votal-hosted package. No Chrome Web Store listing is involved, the
extension appears in every managed browser pre-configured, and end users
cannot disable or remove it.

There are two roles below: **Votal** (packs, signs, and hosts the extension)
and **Customer IT** (pushes two browser policies through their existing
management tooling).

## Quick start for SecOps

The full step-by-step guide, with troubleshooting, is
[Browser extension install for SecOps](/browser-extension-secops-install/).

You need one thing from Votal: your **tenant key** (one made for the
extension, not an admin key: a local administrator can read it). Deploy once:
Chrome and Edge fetch the extension and its updates themselves.

### Windows (Intune, Kaseya or any RMM)

Use the installer. Nothing to edit: settings go on the command line.

```
msiexec /i votalai-guardrails-setup.msi /qn TENANTKEY=<your key> MODE=enforce
```

| Tool | Steps |
|---|---|
| Intune | Apps > Windows > Add > **Line-of-business app**, upload [`votalai-guardrails-setup.msi`](https://storage.googleapis.com/votal-public/extension/votalai-guardrails-setup.msi). Command-line arguments: `TENANTKEY=<your key> MODE=enforce`. Assign to a device group. |
| Kaseya (or another RMM) | An Agent Procedure run as **System**: download the MSI from the link above, then run the `msiexec` line. Exit code 0 is success; anything else changed nothing. |
| Group Policy | Use [`install-votalai-guardrails.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/install-votalai-guardrails.ps1) as a computer startup script (set `$TenantKey` at the top). GPO software installation cannot pass the tenant key to an MSI without a transform. |

- Optional: `MODE=monitor` (warn only), `USERID=<who>`, `DEVICEID=<laptop>`
  (default: the computer name), `SHIELDURL=<your Shield, if not Votal's>`,
  `FAILOPEN=1` (send unscreened when Shield cannot be reached; default `0`
  blocks), `TIMEOUTMS=<ms>` (default `45000`), `FIREFOX=0` (leave Firefox
  alone; default `1`), `FIREFOXURL=<your own signed .xpi>`.
- Firefox (installer 1.2.0 and later): the same command also force-installs
  the extension in Firefox, unless a Firefox folder has its own
  `distribution\policies.json` (then add the Votal entries there, or pass
  `FIREFOX=force`). Firefox stays fail closed even with `FAILOPEN=1`.
- `FAILOPEN` and `TIMEOUTMS` are always written, so users cannot change them
  in the extension's Settings page. To also stop Guest and private windows,
  see "Stop users working around it" in
  [the SecOps guide](/browser-extension-secops-install/).
- Upgrades need no properties: an earlier install's values are kept.
- Remove: `msiexec /x votalai-guardrails-setup.msi /qn`. It removes only what
  it added; other forced extensions stay.
- Keep it in place: [`detect.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/detect.ps1) exits 0 when Chrome and
  Edge both have it, and Firefox too when the installer set Firefox up. In Intune, use it as a remediation's detection script; in
  Kaseya, as a monitor.

### Mac (Intune, Jamf Pro, Kandji)

Use a configuration profile. macOS lets Chrome and Edge take a force-install
policy only from an MDM profile, so there is no `.pkg`. Each file below
already fills in the user and the serial number with your MDM's own
variables; replace only `REPLACE_WITH_TENANT_KEY`:

```
sed -i '' 's/REPLACE_WITH_TENANT_KEY/<your key>/' votalai-guardrails-intune.mobileconfig
```

| MDM | File | Upload at |
|---|---|---|
| Intune | [`votalai-guardrails-intune.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-intune.mobileconfig) | Devices > macOS > Configuration > Create > Templates > Custom |
| Jamf Pro | [`votalai-guardrails-jamf.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-jamf.mobileconfig) (`$EMAIL`, `$SERIALNUMBER`: check them on your Jamf Pro's Payload Variables page) | Computers > Configuration Profiles > Upload |
| Kandji | [`votalai-guardrails-kandji.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-kandji.mobileconfig) | Library > Add new > Custom Profile |
| Another MDM | [`votalai-guardrails.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails.mobileconfig): also replace `REPLACE_WITH_USER_ID` and `REPLACE_WITH_DEVICE_ID` | its custom profile upload |

- Keep it in place: [`detect-macos.sh`](https://storage.googleapis.com/votal-public/extension/mdm/detect-macos.sh) exits 0 when
  Chrome and Edge both have it (a Jamf extension attribute, a Kandji audit
  script, an Intune custom attribute).
- **Firefox:** upload the matching
  [`votalai-guardrails-firefox-intune.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-firefox-intune.mobileconfig),
  `-jamf`, `-kandji` (or `votalai-guardrails-firefox.mobileconfig`) as well,
  after the same edit. Skip it if you already set Firefox's
  `ExtensionSettings` in a profile of your own; add the Votal entry there
  instead. Check with `detect-macos.sh firefox`.
- **Kaseya on Macs** cannot push a configuration profile silently. Use your
  MDM for this one file; otherwise the user must approve the profile in System
  Settings and can remove it.

### Check one laptop first

- `chrome://policy` (or `edge://policy`) lists `ExtensionInstallForcelist`
  and the extension's settings.
- `chrome://extensions` shows VotalAI Guardrails, installed by your
  organisation.
- A prompt your policy blocks, sent on chatgpt.com, shows the red banner.

## 1. Votal: pack and sign the extension (once per release)

```bash
python scripts/pack_extension.py \
  --key ~/.votal/extension-signing/votalai-guardrails.pem \
  --base-url https://storage.googleapis.com/votal-public/extension \
  --out dist/extension
```

It writes `votalai-guardrails-<version>.crx` and `update.xml`, and prints the
extension ID and the force-install line. It also writes
`votalai-guardrails-<version>.zip`: the same files, unsigned, for Load
unpacked on a test machine that cannot force-install (see Constraints). It needs no browser, so it also runs
in CI.

- **Guard the key.** It determines the extension ID, and every future update
  must be signed with the same key. Keep it in a secret manager, never in git
  (the script refuses a key inside the repository). Add `--new-key` on the very
  first pack only: a new key is a new ID, and every customer's policy would
  point at one you can no longer publish.
- The extension ID is stable across versions:
  `gcbcablddjeicimnfipalnckffoiihnb`.

## 2. Votal: host two files over HTTPS

Any static HTTPS host works. Votal's are in a public storage bucket:

| File | URL |
|---|---|
| the signed package | `https://storage.googleapis.com/votal-public/extension/votalai-guardrails-<version>.crx` |
| the update manifest Chrome polls (roughly every 5 hours) | `https://storage.googleapis.com/votal-public/extension/update.xml` |
| the same files for Load unpacked (not used by the force-install) | `https://storage.googleapis.com/votal-public/extension/votalai-guardrails-<version>.zip` |

```bash
gsutil -h "Content-Type:application/x-chrome-extension" \
  cp dist/extension/votalai-guardrails-*.crx gs://votal-public/extension/
gsutil -h "Content-Type:application/zip" \
  cp dist/extension/votalai-guardrails-*.zip gs://votal-public/extension/
gsutil -h "Content-Type:application/xml" -h "Cache-Control:no-cache, max-age=0" \
  cp dist/extension/update.xml gs://votal-public/extension/
```

Shipping an update: bump `version` in `manifest.json`, pack with the same key,
upload both files. Upload the package first, then `update.xml`, so the
manifest never names a file that is not there yet. Every enrolled fleet updates
within hours; no customer action is needed.

## Ready-made MDM files

Votal publishes the files for every MDM next to the package, already filled in
with the extension ID and update URL. Each installs the extension in Chrome and
Edge and sets its configuration (section 4). Replace the `REPLACE_WITH_`
values left in a file before uploading it.

| MDM | File |
|---|---|
| Windows, any tool (recommended) | [`votalai-guardrails-setup.msi`](https://storage.googleapis.com/votal-public/extension/votalai-guardrails-setup.msi), settings on the `msiexec` command line |
| Intune, Jamf Pro, Kandji (Mac) | `votalai-guardrails-intune.mobileconfig`, `-jamf`, `-kandji`: only the tenant key to replace |
| Firefox on Mac | `votalai-guardrails-firefox-intune.mobileconfig`, `-jamf`, `-kandji`, or `votalai-guardrails-firefox.mobileconfig` |
| Any other Mac MDM | [`votalai-guardrails.mobileconfig`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails.mobileconfig) |
| Keeping it in place | [`detect.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/detect.ps1) (Windows), [`detect-macos.sh`](https://storage.googleapis.com/votal-public/extension/mdm/detect-macos.sh) (Mac) |
| Intune (Windows), Group Policy | [`install-votalai-guardrails.ps1`](https://storage.googleapis.com/votal-public/extension/mdm/install-votalai-guardrails.ps1) or [`votalai-guardrails.reg`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails.reg) |
| Linux | [`votalai-guardrails-linux.json`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-linux.json) |
| Google Admin console | [`google-admin-policy.json`](https://storage.googleapis.com/votal-public/extension/mdm/google-admin-policy.json) |
| All of the above, with a README | [`votalai-guardrails-mdm.zip`](https://storage.googleapis.com/votal-public/extension/mdm/votalai-guardrails-mdm.zip) |

Votal regenerates them with `scripts/build_extension_mdm.py` when the ID or
update URL changes; a new extension version needs no new MDM files.

## 3. Customer IT: force-install policy

One policy line, delivered through whatever already manages Chrome:

```
ExtensionInstallForcelist = ["gcbcablddjeicimnfipalnckffoiihnb;https://storage.googleapis.com/votal-public/extension/update.xml"]
```

Per platform:

- **Windows (GPO / Intune)**: registry value under
  `HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist`
  (string value `1` = `gcbcablddjeicimnfipalnckffoiihnb;https://storage.googleapis.com/votal-public/extension/update.xml`).
  Google publishes ADMX templates for Group Policy.
- **macOS (Jamf / Intune / other MDM)**: configuration profile targeting
  `com.google.Chrome`, key `ExtensionInstallForcelist`, array of the same
  string.
- **Linux**: JSON file in `/etc/opt/chrome/policies/managed/`, e.g.
  `{"ExtensionInstallForcelist": ["gcbcablddjeicimnfipalnckffoiihnb;https://storage.googleapis.com/votal-public/extension/update.xml"]}`.
- **Chrome Browser Cloud Management** (Google Admin console, free): Devices >
  Chrome > Apps & extensions, add by ID with a custom update URL. Works across
  all desktop platforms from one console.
- **Microsoft Edge**: identical policy name under
  `HKLM\Software\Policies\Microsoft\Edge` (Windows) or `com.microsoft.Edge`
  (macOS). The same `.crx` and `update.xml` serve both browsers. See the
  Edge note below.

### Microsoft Edge (same extension, no rebuild)

The extension is standard Chromium MV3 and runs on Edge with **no code
changes**: the `chrome.*` APIs and every manifest key it uses are supported
identically. Only two things differ, and both are the admin's, not the
extension's:

- **Policy location**: force-install (`ExtensionInstallForcelist`) and the
  `3rdparty` managed-storage config live under the Edge policy namespace
  (`.../Policies/Microsoft/Edge`), not Google Chrome's. Same key names, same
  values.
- **Distribution**: to force-install by ID, either publish to the
  **Microsoft Edge Add-ons** store (a separate Partner Center submission from
  the Chrome Web Store) or self-host the `.crx` + `update.xml` and point the
  Edge forcelist at the update URL, the same self-host path described above.
  Edge can also install from the Chrome Web Store, but only if the user
  enables "Allow extensions from other stores," which is not suitable for a
  managed control.

## 4. Customer IT: configuration policy (managed storage)

Every setting, including the tenant key, is pushed by MDM. Nothing is typed on
the laptop, and a value set by policy overrides anything entered locally. The
extension's Settings page (1.6.12 and later) shows each policy-set value greyed
out, so the user cannot change it there. Push `failOpen` and `timeoutMs` too
(the ready-made files and the MSI do), or a user can change them.

| Setting | Required | What it is |
|---|---|---|
| `tenantKey` | yes | Your Shield tenant API key. It selects your tenant and its policy |
| `mode` | yes | `enforce` blocks on a block verdict; `monitor` screens and flags but never blocks (and always fails open). Those are the only two modes; there is no off switch |
| `userId` | recommended | Who the user is, shown in Shield Telemetry (employee id, AD account or email: your choice) |
| `deviceId` | recommended | The machine, for example `${machine_name}` or an asset tag |
| `shieldUrl` | no | Defaults to `https://api.guardrails.votal.ai` |
| `proxyToken` | no | Bearer token for a proxy in front of Shield (RunPod deployments) |
| `timeoutMs` | no | How long to wait for a verdict, in milliseconds (default 45000) |
| `failOpen` | no | If Shield cannot be reached in enforce mode: `false` (default) blocks the prompt, `true` sends it unscreened |

The schema is `examples/browser-extension/managed_schema.json`. The values go
under the extension's ID in the `3rdparty` policy namespace:

```json
{
  "3rdparty": {
    "extensions": {
      "gcbcablddjeicimnfipalnckffoiihnb": {
        "policy": {
          "tenantKey":  "acme-tenant-key",
          "mode":       "enforce",
          "userId":     "jane.doe@acme.com",
          "deviceId":   "${machine_name}",
          "failOpen":   false,
          "timeoutMs":  45000
        }
      }
    }
  }
}
```

Per platform:

- **Windows (GPO / Intune)**: values under
  `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\gcbcablddjeicimnfipalnckffoiihnb\policy`,
  one per setting: `REG_SZ` for text (`tenantKey`, `mode`, `userId`,
  `deviceId`), `REG_DWORD` for `failOpen` (0 or 1) and `timeoutMs`. In Intune, push
  them with a PowerShell script or a custom OMA-URI registry policy.
- **macOS (Jamf / Kandji / Intune)**: a configuration profile whose preference
  domain is `com.google.Chrome.extensions.gcbcablddjeicimnfipalnckffoiihnb`, with the settings as keys.
  In Jamf this is "Application & Custom Settings"; in Kandji and Intune, a
  custom profile.
- **Linux**: the JSON above as a file in `/etc/opt/chrome/policies/managed/`.
- **Chrome Browser Cloud Management** (Google Admin console): on the
  extension's page under Apps & extensions, paste the inner `policy` object
  into "Policy for extensions". Each setting is wrapped as
  `{"tenantKey": {"Value": "acme-tenant-key"}, "mode": {"Value": "enforce"}}`.
- **Microsoft Edge**: the same settings under
  `HKLM\Software\Policies\Microsoft\Edge\3rdparty\extensions\gcbcablddjeicimnfipalnckffoiihnb\policy`
  (Windows) or the domain `com.microsoft.Edge.extensions.gcbcablddjeicimnfipalnckffoiihnb` (macOS).

### About the tenant key

- **Use a key made for this.** Create a separate tenant key for the extension
  with the `runtime` scope, not an admin key. A managed setting can be read by
  anyone with administrator rights on the laptop, and in `chrome://policy`.
- **One key per fleet, or one for the company.** The key identifies the
  tenant, not the person: `userId` and `deviceId` say who and where. Separate
  keys per fleet let you rotate one group without touching the others.
- **To rotate:** create the new key, push it by MDM, wait until laptops have
  picked it up (`chrome://policy` shows the new value), then revoke the old
  key in the Shield portal. Chrome applies a changed policy without a restart.
- **A missing or wrong key** does not stop the browser. The extension's Test
  connection reports it, and Shield applies its default policy or refuses the
  call, depending on how your Shield is configured.

Other notes:

- A self-hosted Shield endpoint needs more than `shieldUrl`: that host must
  also be in `host_permissions` in `manifest.json`, and the extension repacked.
- The extension collects no identity on its own. What to put in `userId` and
  `deviceId` is your decision. Variables such as `${machine_name}` are
  expanded by the OS or MDM where it supports them; otherwise your MDM's own
  variables (for example Jamf's `$COMPUTERNAME`) do the same job.
- `mode` set to `enforce` by policy cannot be turned off by the user.

## 5. Verify a rollout

1. On a managed machine, open `chrome://extensions`. VotalAI Guardrails
   shows an "Installed by your administrator" badge and no Remove button.
2. Open `chrome://policy` and confirm `ExtensionInstallForcelist` and the
   `3rdparty` block are present with status OK.
3. Click the extension icon, then Test connection. Expect a green check with
   the policy-pushed user and device identifiers echoed back.
4. In enforce mode, paste a known-blocked prompt into claude.ai. The red
   Shield banner should appear and the event should show in Shield Telemetry
   with the expected agent (userId) and device columns.

## Constraints

- Force-installing an off-store `.crx` only works on genuinely managed
  browsers: Windows machines must be AD domain-joined or CBCM-enrolled
  (Chrome ignores the policy on unmanaged home machines), and macOS/Linux
  need the policy delivered via MDM or managed policy files. For enterprise
  fleets this is a given.
- Unmanaged users cannot install a `.crx` by double-clicking (Chrome blocks
  off-store installs). For POCs and small teams, use the Chrome Web Store
  listing or Load unpacked instead. No source code is needed for Load
  unpacked: download `votalai-guardrails-<version>.zip` (above, or from the
  `extension-v<version>` GitHub release), unzip it, then at
  `chrome://extensions` or `edge://extensions` turn on Developer mode, click
  **Load unpacked** and pick the unzipped folder. It gets the signed ID, so it
  reaches the device agent with no other setup. Do not also install a
  force-install policy for that ID on a machine that cannot honour it: the
  blocked entry stops the unpacked copy at the next browser start.
- The Windows device agent's installer handles this itself from agent
  0.16.3. It writes the force-install entry for a browser only on a PC that
  browser treats as managed: AD domain-joined, Entra-joined or MDM-enrolled
  (Chrome also counts its own cloud management). On any other PC it writes
  nothing for that browser, so a copy loaded unpacked keeps working, and
  `votal-device-agent verify` and the portal's Devices row say so. The agent
  checks again every hour, so a PC enrolled later gets the extension.
  `EXTENSIONFORCEINSTALL=always` restores the earlier behavior (force on
  every PC); `EXTENSIONFORCEINSTALL=never` never forces it.
- The middle path is the store's private/organization publishing: Google
  hosts the package, only approved Workspace domains see it, and IT
  force-installs by ID with no self-hosted `update.xml`. Offering both
  channels is common; self-hosting suits customers who do not want a
  dependency on Google infrastructure.
