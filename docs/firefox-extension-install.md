---
title: Firefox extension install
layout: default
nav_order: 79
permalink: /firefox-extension-install/
description: Install the VotalAI Guardrails extension in Firefox on managed laptops. Build, sign, host, force-install and configure it by Firefox policy on Windows and macOS.
---

# Install the extension in Firefox
{: .no_toc }

The VotalAI Guardrails extension checks prompts and file uploads on claude.ai,
ChatGPT, Gemini and Microsoft Copilot in Firefox the same way it does in
Chrome and Edge. This page covers what is different for Firefox: the build,
signing, hosting, force-install and policy.
{: .fs-6 .fw-300 }

**On Windows, use the installer.** `votalai-guardrails-setup.msi` (1.2.0 and
later) force-installs and configures the extension in Firefox as well as
Chrome and Edge, from Votal's signed add-on:

```
msiexec /i votalai-guardrails-setup.msi /qn TENANTKEY=<your key> MODE=enforce
```

See [Browser extension install for SecOps](/browser-extension-secops-install/)
for the settings.

**On a Mac, use the ready-made profile.** Upload
`votalai-guardrails-firefox-intune.mobileconfig`, `-jamf` or `-kandji` (or
`votalai-guardrails-firefox.mobileconfig` for another MDM) from
[the MDM files](https://storage.googleapis.com/votal-public/extension/mdm/), after replacing `REPLACE_WITH_TENANT_KEY`. It installs
and configures the add-on; see "macOS configuration profile" below for what
is in it.

The rest of this page is for Linux, a `policies.json` or Firefox profile you
manage yourself, and the release steps.

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## What you need

- Firefox 153 or later: release, or ESR 153.
- The add-on ID, the same on every install: `{6080efd5-81dd-480f-af95-2d1b30ea020b}`.
- A tenant API key with the runtime scope: it can send content for checking
  and cannot change policy. Use one key per channel (browser, gateway,
  laptops) so each can be revoked alone.

## Votal's hosted add-on

Votal signs each release and hosts it at
`https://storage.googleapis.com/votal-public/extension/firefox/`:

| File | Use |
|---|---|
| `votalai-guardrails.xpi` | The newest signed release. Use this as `install_url`. |
| `votalai-guardrails-<version>.xpi` | One signed file per release. |
| `updates.json` | Firefox checks it for new versions. |

Use these unless you host the add-on yourself; then steps 1 to 3 below are
for you.

## 1. Build the Firefox package

```bash
python3 scripts/pack_extension.py --target firefox \
    --base-url https://downloads.example.com/ext --out dist/extension-firefox
```

Votal's release builds use
`--base-url https://storage.googleapis.com/votal-public/extension/firefox`.

This writes three things:

- **`dist/extension-firefox/votalai-guardrails-<version>/`**: the unpacked
  extension.
- **`votalai-guardrails-<version>.xpi`**: the unsigned package.
- **`updates.json`**: Firefox checks it for new versions, because
  `--base-url` adds an `update_url` pointing at it.

The Chrome and Edge build is unchanged.

## 2. Sign it

Release Firefox installs only packages that Mozilla has signed. Votal signs
each release once, unlisted, so it is not published on addons.mozilla.org:

```bash
npx --yes web-ext@10.8.0 sign --channel=unlisted \
    --source-dir dist/extension-firefox/votalai-guardrails-<version> \
    --artifacts-dir dist/extension-firefox/signed \
    --api-key "$AMO_JWT_ISSUER" --api-secret "$AMO_JWT_SECRET"
```

- **Credentials:** the AMO API key and secret belong to the Votal publisher
  account. Keep them in the release operator's vault, never in the
  repository or in CI.
- **Version:** each signed version must be new. Raise `version` in
  `examples/browser-extension/manifest.json` before you sign.
- **File name:** rename the signed file to `votalai-guardrails-<version>.xpi`,
  which is the name `updates.json` points at.

## 3. Host it

Upload the signed `.xpi` and `updates.json` to the `--base-url` location,
next to the Chrome `.crx` and `update.xml`. Firefox fetches both over HTTPS.

Votal's release does this for each extension version:

```bash
FF=gs://votal-public/extension/firefox
gsutil cp dist/extension-firefox/votalai-guardrails-<version>.xpi $FF/
gsutil cp dist/extension-firefox/votalai-guardrails-<version>.xpi $FF/votalai-guardrails.xpi
gsutil -h "Cache-Control:no-cache, max-age=0" cp dist/extension-firefox/updates.json $FF/updates.json
gsutil setmeta -h "Cache-Control:no-cache, max-age=0" $FF/votalai-guardrails.xpi
```

Then attach the signed `.xpi` to the `extension-v<version>` GitHub release.
The Windows installer points at the stable `votalai-guardrails.xpi`, so it
does not change per extension version.

## 4. Force-install and configure it

Firefox reads all of its enterprise policy from one place per platform. Two
policies are needed:

- **`ExtensionSettings`** installs the extension and stops users from
  removing it.
- **`3rdparty`** passes the extension its settings. The keys are the same as
  for Chrome's managed storage: `shieldUrl`, `tenantKey`, `mode`, `userId`,
  `deviceId`, `timeoutMs` and `failOpen`.

### policies.json (any platform)

| Platform | File |
|---|---|
| Windows | `C:\Program Files\Mozilla Firefox\distribution\policies.json` |
| macOS | `/Applications/Firefox.app/Contents/Resources/distribution/policies.json` |
| Linux | `/etc/firefox/policies/policies.json` |

```json
{
  "policies": {
    "ExtensionSettings": {
      "{6080efd5-81dd-480f-af95-2d1b30ea020b}": {
        "installation_mode": "force_installed",
        "install_url": "https://downloads.example.com/ext/votalai-guardrails-1.4.2.xpi"
      }
    },
    "3rdparty": {
      "Extensions": {
        "{6080efd5-81dd-480f-af95-2d1b30ea020b}": {
          "shieldUrl": "https://api.guardrails.votal.ai",
          "tenantKey": "<runtime-scope tenant key>",
          "mode": "enforce"
        }
      }
    }
  }
}
```

Every local user can read this file, so use a runtime-scope key, which can
only send content for checking.

### Windows registry (Group Policy or Intune)

Firefox also reads policy from `HKLM\SOFTWARE\Policies\Mozilla\Firefox`.
This is what the Windows installer writes:

- `ExtensionSettings`: the JSON object above, as a string value.
- `3rdparty\Extensions\{6080efd5-81dd-480f-af95-2d1b30ea020b}`: one string
  value per setting (`shieldUrl`, `tenantKey`, `mode`, `userId`, `deviceId`),
  plus `failOpen` and `timeoutMs` as DWORDs.

When both exist, registry policy replaces `policies.json`. That is why the
installer leaves Firefox alone where a `policies.json` exists.

Mozilla's ADMX templates cover the same settings for Group Policy.

### macOS configuration profile (Jamf, Kandji, Intune)

The ready-made profiles (`votalai-guardrails-firefox*.mobileconfig`) hold one
payload for the `org.mozilla.firefox` preference domain:

- `EnterprisePoliciesEnabled` set to `true`. Without it, Firefox on macOS
  ignores the domain.
- `ExtensionSettings` as a dictionary, with the entry shown above and the
  hosted `install_url`.
- `3rdparty` > `Extensions` > `{6080efd5-81dd-480f-af95-2d1b30ea020b}` as a
  dictionary of the settings, with `failOpen` as a boolean and `timeoutMs` as
  an integer.

If your own profile already sets `ExtensionSettings`, add the Votal entry to
it rather than uploading a second profile: when two profiles set the same key
in `org.mozilla.firefox`, which one wins is not defined. Other keys (the
device agent's `Certificates` and `Proxy`, for example) can stay in their own
profiles.

Install it through your MDM. A profile installed by hand may not reach
Firefox, and the user can remove it.

## 5. Show the user and device

Without `userId`, Votal shows each browser as an anonymous install ID
(`inst-...`). To set it for one laptop without MDM, use the scripts in
`examples/browser-extension/policy/`. They write only the user and device
names, never the key.

- **Windows**, in PowerShell run as administrator:
  `powershell -ExecutionPolicy Bypass -File windows\set-extension-policy.ps1 -Browser Firefox`.
  Undo with `-Remove`.
- **macOS:** `sh macos/make-extension-profile.sh` writes a profile. Double-click
  it and approve it in System Settings. Add `-c <id>` to cover Chrome and Edge
  too.

Restart Firefox afterwards; it reads policy at start.

## 6. Check it

1. **Policy:** `about:policies` lists the policies as **Active**.
2. **Extension:** `about:addons` shows VotalAI Guardrails as installed by your
   organization. Under its **Permissions**, the four AI sites and the Shield
   host are on.
3. **Connection:** click the extension's toolbar icon, then **Test connection**.
   It shows the mode, the user and the device in effect.
4. **A real prompt:** type a test card number such as `4111 1111 1111 1111`
   into chatgpt.com. In enforce mode it is not sent, and the banner names the
   policy. It also appears in the Votal portal under **Telemetry**.

If the toolbar icon shows **!**, the extension's access to an AI site or to
Shield has been turned off. The popup names it, and **Allow access** turns it
back on. No policy can lock this setting, so the extension reports it instead.

## Pilots without signing

For a short pilot on a few laptops:

- **Temporary:** `about:debugging#/runtime/this-firefox`, then **Load
  Temporary Add-on**, and choose `manifest.json` in the unpacked folder. It
  stays until Firefox restarts.
- **Unsigned install:** Firefox Developer Edition and ESR can install an
  unsigned `.xpi` once `xpinstall.signatures.required` is set to `false` in
  `about:config`. Release Firefox ignores that setting.

## Limits

- **Desktop only:** Firefox for Android is not supported.
- **Device agent:** the Votal device agent does not connect to Firefox yet.
  On laptops with the agent, the Firefox extension checks prompts through
  Shield, as on a laptop without it.
