# Spec: Firefox in the Windows extension MSI

Status: APPROVED (2026-12-07). Tasks 1 to 3 built; task 0 (signing and
hosting, the Windows checks) waits for the release operator's AMO credentials.
Builds on: `docs/specs/extension-windows-msi.md` (the MSI, 1.0.0),
`docs/specs/firefox-extension.md` (the Firefox build, approved and merged
#570-#573), `docs/firefox-extension-install.md`. Follows PR #637 (MSI 1.1.0,
policy lock), which changes the same files and merges first.

## 1. Problem & outcome

**Problem.** `votalai-guardrails-setup.msi` force-installs and configures
VotalAI Guardrails in Chrome and Edge only. A Windows user on Firefox is not
covered, and SecOps has no installer for it:

- Firefox installs only add-ons that Mozilla has signed. The Votal Firefox
  build (`scripts/pack_extension.py --target firefox`) has never been signed,
  and nothing is hosted: `https://storage.googleapis.com/votal-public/extension/firefox/updates.json`
  returns 404.
- The MSI writes no Firefox policy (`extension-policy.ps1` knows Chrome and
  Edge only).

**Outcome.** One MSI, one command, three browsers:

```
msiexec /i votalai-guardrails-setup.msi /qn TENANTKEY=<key> MODE=enforce
```

installs and configures the extension in Chrome, Edge and Firefox on the
laptop, and uninstall takes all three away. The signed Firefox add-on is hosted
next to the Chrome files and updates itself like the Chrome one.

Success: on a Windows laptop with Firefox 153 or later, after the command
above and a Firefox restart, `about:policies` shows the policy Active,
`about:addons` shows VotalAI Guardrails installed by the organisation, Test
connection shows the mode, user and device, and a test card number on
chatgpt.com is blocked. Uninstall removes it from Firefox at the next start.

**Non-goals**
- macOS. The extension's Mac MDM profiles (`gs://votal-public/extension/mdm/`)
  can gain a Firefox payload later; the install doc already describes it.
- Firefox talking to the device agent (a native messaging host registered for
  Firefox). On a laptop with the agent, Firefox prompts are still checked
  twice under two identities, so an exception approved in the Firefox
  extension does not release the agent's block. This is the same gap fixed for
  Chrome in extension 1.6.5 to 1.6.8, and it needs its own spec.
- Publishing on addons.mozilla.org. The add-on is signed **unlisted**.
- Firefox below 153, Firefox for Android, other Gecko browsers (LibreWolf,
  Waterfox, Tor Browser).
- Chrome and Edge behaviour: unchanged.

## 2. Plane & latency contract

- No server plane. Windows installer, its policy script, a hosted add-on file,
  docs and CI only.
- Off the guard path: no change to `/guardrails/*`, `cap/mint` or
  `tools/call`. The Firefox extension calls `/guardrails/input` and
  `/guardrails/file` exactly as the Chrome one does.

## 3. Data model

No Shield data. What the MSI writes on the laptop (HKLM, 64-bit view, as for
Chrome and Edge):

| Where | What |
|---|---|
| `SOFTWARE\Policies\Mozilla\Firefox\ExtensionSettings` (REG_SZ, JSON) | Our entry merged into any existing object: `{"{6080efd5-81dd-480f-af95-2d1b30ea020b}": {"installation_mode": "force_installed", "install_url": "<FIREFOXURL>"}}`. Other add-ons' entries are kept. |
| `SOFTWARE\Policies\Mozilla\Firefox\3rdparty\Extensions\{6080efd5-...}` | `shieldUrl`, `tenantKey`, `mode`, `deviceId`, `userId` (REG_SZ), the same values as Chrome's; plus the #637 locked settings (`failOpen`, `timeoutMs`) in the type task 0 confirms Firefox reads. |
| `SOFTWARE\Votal\GuardrailsExtension` (our state key) | `Firefox` = `written` or `skipped:<reason>`; `FirefoxUrl`; `FirefoxEntry` = the exact JSON we added, so uninstall removes only an entry that is still ours. |

Hosted files (`gs://votal-public/extension/firefox/`, public, like the Chrome
files):

| File | Purpose |
|---|---|
| `votalai-guardrails-<version>.xpi` | The signed add-on, one per release |
| `votalai-guardrails.xpi` | A copy of the newest signed add-on: the MSI's stable `install_url`, so the MSI does not change per extension version |
| `updates.json` | Firefox's update check (the add-on's `gecko.update_url`), pointing at the versioned file; uploaded with `Cache-Control: no-cache` |

The Firefox build's `--base-url` becomes
`https://storage.googleapis.com/votal-public/extension/firefox`.

## 4. API / interface

MSI properties (new ones in bold; all existing ones apply to Firefox too):

| Property | Default | Meaning |
|---|---|---|
| **`FIREFOX`** | `1` | `0`: do not touch Firefox policy. |
| **`FIREFOXURL`** | `https://storage.googleapis.com/votal-public/extension/firefox/votalai-guardrails.xpi` | The add-on's `install_url` (https only), for customers who host it themselves. |
| `TENANTKEY`, `MODE`, `SHIELDURL`, `DEVICEID`, `USERID` | as 1.0.0 | Written for Firefox as well. |

As in 1.0.0, a property left out on an upgrade keeps what the earlier install
wrote. `detect.ps1` also checks Firefox when the state says Firefox was
written: the forced entry and a tenant key. A skipped Firefox is reported, not
counted as missing.

MSI version **1.2.0** (1.1.0 is #637). Release tag
`extension-installer-v1.2.0`; the GCS `votalai-guardrails-setup.msi` is
replaced.

## 5. Security & backward compatibility

- **Default.** Firefox is on by default (`FIREFOX=1`): customers asked for one
  installer for all browsers, and it only adds a browser that was not covered.
  `FIREFOX=0` is the escape hatch. Chrome and Edge output is byte-for-byte the
  same as 1.1.0 (a CI check).
- **policies.json.** If Firefox's registry policy and a
  `distribution\policies.json` both exist, Firefox may use only one of them
  (task 0 confirms which; Mozilla documents that registry policy wins). A
  customer that manages Firefox through `policies.json` would silently lose
  their own settings. So when `policies.json` exists in a Firefox install
  folder, the MSI skips Firefox, records `skipped:policies.json`, and says so
  in the MSI log and in `detect.ps1`. The doc shows the two entries to add to
  their `policies.json`. `FIREFOX=force` writes the registry policy anyway.
- **Other tools' Firefox policy** (the device agent writes `Certificates`,
  `Proxy` and `Preferences` under the same key; GPO or Intune may write
  `ExtensionSettings`): we change only our own entry inside `ExtensionSettings`
  and our own `3rdparty` subkey. We never recreate the Firefox key
  (`tests/test_no_registry_key_wipe.py` already guards `New-Item -Force`).
- **Tenant key.** The tenant key is stored as Chrome's is: HKLM policy that
  local users can read. Use a runtime-scope key, as today.
- **Signing credentials.** The Mozilla (AMO) API key and secret stay with the
  release operator. They are never in the repository, in CI or in an MSI.
- **Removal.** `force_installed` stops users removing or disabling the add-on.
  A user can still withdraw its access to one site; the extension already
  reports that (toolbar `!`).
- **Upgrade from 1.0.0 or 1.1.0.** Adds Firefox; nothing else changes.

## 6. Packaging & deploy

- No Python server change: no `Dockerfile.admin`, no requirements, no image.
- Changed: `examples/browser-extension/policy/windows/installer/`
  (`extension-policy.ps1`, `votalai-guardrails.wxs`, `detect.ps1`,
  `VERSION` 1.2.0); `.github/workflows/extension-installer.yml` (Firefox
  cases); docs.
- Release, once per extension version from now on:
  1. `scripts/pack_extension.py` for Chrome (as today) and
     `--target firefox --base-url https://storage.googleapis.com/votal-public/extension/firefox`.
  2. `web-ext sign --channel=unlisted` with the AMO credentials (operator
     only). AMO requires a new version number each time, which the extension
     already has.
  3. Upload the signed `.xpi` (versioned and stable names) and `updates.json`.
  4. Attach the signed `.xpi` to the `extension-v<version>` GitHub release.
- The MSI is built once (1.2.0) and does not change per extension version.

## 7. Failure modes & edge cases

- **Firefox not installed:** the policy is written anyway (harmless; it
  applies when Firefox is installed later). `detect.ps1` reports "Firefox not
  installed".
- **Firefox below 153 (old ESR):** the add-on's minimum version refuses it;
  `about:addons` shows nothing. Documented, with the ESR minimum.
- **32-bit Firefox on 64-bit Windows:** task 0 checks it reads the 64-bit
  policy view. If it does not, the script writes both views.
- **Hosted add-on unreachable:** Firefox retries at each start; the add-on is
  not installed until it can download it. Never a broken browser.
- **Existing `ExtensionSettings` value that is not valid JSON:** we do not
  overwrite someone else's policy. Firefox is skipped (`skipped:invalid
  ExtensionSettings`) and reported.
- **Existing `ExtensionSettings` given as subkeys rather than one JSON value**
  (some ADMX setups): task 0 checks how Firefox merges these; until then we
  skip, as for invalid JSON.
- **Our entry changed by an admin after install** (for example a different
  `install_url`): uninstall leaves it, as the Chrome forcelist code does.
- **Upgrade with no properties:** keeps the earlier Firefox choice and URL.
- **Signature revoked or the add-on rejected by AMO:** Firefox disables it;
  the release process stops at signing, so nothing new is hosted.

## 8. Test plan (Definition of Done)

- CI (`extension-installer.yml`, Windows runner), script against HKCU:
  - Firefox entry merged into an `ExtensionSettings` that already holds a
    foreign add-on, which is kept;
  - the `3rdparty` values written, and kept on a rerun with no properties;
  - `FIREFOX=0` writes nothing for Firefox; `policies.json` present means
    skipped and recorded; `FIREFOX=force` writes it anyway;
  - invalid `ExtensionSettings` JSON means skipped and left untouched;
  - uninstall removes only our entry and subkey; a foreign entry stays; an
    entry an admin changed stays;
  - Chrome and Edge values identical to 1.1.0's.
- CI, real MSI: install, upgrade from 1.1.0, uninstall; the Firefox registry
  values are checked as the Chrome ones already are.
- `tests/test_extension_msi.py`: the new properties are passed to the script
  hidden from the log (`HideTarget`); `VERSION` is 1.2.0.
- `tests/test_no_registry_key_wipe.py` still passes.
- Manual, once, on a real Windows laptop with Firefox release and ESR: the
  success check in section 1, plus `detect.ps1` output.
- Full suite in a clean venv; CI green.

## Tasks (one PR, one commit each, after #637 merges)

0. **Sign and host** (release operator, needs the AMO API key and secret):
   - sign the current extension version unlisted;
   - upload the versioned and stable `.xpi` and `updates.json`;
   - confirm on Windows with Firefox installed: registry policy versus
     `policies.json`, the 32-bit view, the type for `failOpen` and `timeoutMs`
     in `3rdparty`, and `ExtensionSettings` given as subkeys.

   Results go into this spec before task 1.
1. **Policy script:** Firefox install and uninstall in `extension-policy.ps1`,
   `detect.ps1`, and the HKCU CI cases.
2. **MSI:** `FIREFOX` and `FIREFOXURL` in the `.wxs`, `VERSION` 1.2.0, MSI CI
   cases.
3. **Docs:**
   - `docs/firefox-extension-install.md`: the MSI path first, and the hosted
     URLs;
   - `docs/browser-extension-secops-install.md` and `enterprise-install.md`:
     Firefox in the MSI;
   - the release steps for the Firefox add-on.
4. **After merge:** tag `extension-installer-v1.2.0`, replace the MSI on GCS,
   and update the `extension-v<version>` release notes.
