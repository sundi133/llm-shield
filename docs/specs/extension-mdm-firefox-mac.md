# Spec: Firefox on Mac in the extension's MDM profiles

Status: APPROVED (2026-12-08). Tasks 1 to 3 built; task 0 waits for the hosted add-on and a test Mac.
Builds on: `docs/specs/extension-msi-firefox.md` (Firefox in the Windows MSI,
released as installer 1.2.0), `docs/specs/firefox-extension.md` (the Firefox
build), `docs/firefox-extension-install.md`. Shares its task 0 (signing and
hosting the add-on) with the Windows spec.

## 1. Problem & outcome

**Problem.** On a Mac, the extension is deployed with a configuration profile
from `gs://votal-public/extension/mdm/` (Intune, Jamf, Kandji). The profiles
force-install and configure VotalAI Guardrails in Chrome and Edge only. A Mac
user on Firefox is not covered, and SecOps has no file for it:

- `scripts/build_extension_mdm.py` writes no `org.mozilla.firefox` payload.
- `detect-macos.sh` checks Chrome and Edge only.
- `docs/firefox-extension-install.md` describes the Mac payload in prose
  ("push a profile for `org.mozilla.firefox`..."), so each customer has to
  build it by hand.
- `policy/macos/make-extension-profile.sh` already writes a Firefox payload,
  but only `userId` and `deviceId`. It never installs the add-on.

**Outcome.** A ready-made Firefox profile per MDM, next to the existing ones,
with the same one edit (the tenant key):

```
votalai-guardrails-firefox-intune.mobileconfig
votalai-guardrails-firefox-jamf.mobileconfig
votalai-guardrails-firefox-kandji.mobileconfig
votalai-guardrails-firefox.mobileconfig        (other MDMs)
```

Uploaded once, it installs Votal's signed add-on in Firefox on every Mac in
scope, passes it the same settings as Chrome and Edge, and stops users from
removing it. Removing the profile in the MDM takes it away.

Success: on an MDM-enrolled Mac with Firefox 153 or later, after the profile
installs and Firefox restarts:
- `about:policies` shows the policy Active;
- `about:addons` shows VotalAI Guardrails installed by the organisation;
- Test connection shows the mode, user (from the MDM variable) and serial;
- a test card number on chatgpt.com is blocked.

`detect-macos.sh firefox` exits 0.

**Non-goals**
- A `.pkg`, or `policies.json` inside `Firefox.app`. A Firefox update replaces
  the app bundle and deletes that file. The device agent's kit already avoids
  it for the same reason.
- Changing the existing Chrome and Edge profiles. They stay byte-for-byte the
  same (a test), so customers who deployed them have nothing to redo.
- Firefox talking to the device agent. This is the same gap as on Windows: on
  a Mac with the agent, an exception approved in Firefox does not release a
  block the agent made.
- Linux Firefox (`/etc/firefox/policies/policies.json`). It is a short
  follow-up if a customer asks.
- Firefox below 153, Firefox ESR below 153, other Gecko browsers.

## 2. Plane & latency contract

- No server plane. A build script, published profile files, a detection
  script, docs and tests only.
- Off the guard path: no change to `/guardrails/*`, `cap/mint` or
  `tools/call`. Firefox calls `/guardrails/input` and `/guardrails/file` as
  Chrome does.

## 3. Data model

No Shield data. The new profile has one payload of type `org.mozilla.firefox`:

| Key | Value |
|---|---|
| `EnterprisePoliciesEnabled` | `true`. Without it, Firefox on macOS ignores the domain. |
| `ExtensionSettings` | `{"{6080efd5-81dd-480f-af95-2d1b30ea020b}": {"installation_mode": "force_installed", "install_url": "https://storage.googleapis.com/votal-public/extension/firefox/votalai-guardrails.xpi"}}` (a dictionary) |
| `3rdparty` > `Extensions` > `{6080efd5-...}` | `settings()` from `build_extension_mdm.py`, the same values Chrome and Edge get: `shieldUrl`, `tenantKey`, `mode`, `userId`, `deviceId`, plus `failOpen` (`<false/>`) and `timeoutMs` (`<integer>`). |

Profile: `PayloadScope` System, `PayloadRemovalDisallowed` true, as the
existing profiles. Stable UUIDs from `_uuid()` under new names
(`firefox-profile`, `firefox`), so a rebuild is byte-identical and an MDM
sees an update, not a new profile.

A plist carries real booleans, so on a Mac a customer who changes `failOpen`
to `<true/>` gets fail open in Firefox. On Windows, Firefox stays fail closed
(installer 1.2.0 release notes).

Hosted files: none new. The profile points at the stable
`firefox/votalai-guardrails.xpi` from the Windows spec's task 0.

## 4. API / interface

`build_extension_mdm.py` (same command, same `--out`) also writes:

| File | userId | deviceId |
|---|---|---|
| `votalai-guardrails-firefox-intune.mobileconfig` | `{{userprincipalname}}` | `{{serialnumber}}` |
| `votalai-guardrails-firefox-jamf.mobileconfig` | `$EMAIL` | `$SERIALNUMBER` |
| `votalai-guardrails-firefox-kandji.mobileconfig` | `$EMAIL` | `$SERIAL_NUMBER` |
| `votalai-guardrails-firefox.mobileconfig` | `REPLACE_WITH_USER_ID` | `REPLACE_WITH_DEVICE_ID` |

These are the same `MAC_MDM_VARIABLES` the Chrome and Edge profiles use, and
they are added to `votalai-guardrails-mdm.zip`.

`detect-macos.sh`:
- **No argument:** unchanged, output included. Chrome and Edge are required.
  Existing Jamf extension attributes and smart groups that match
  `<result>installed</result>` keep working. (The draft appended Firefox's
  state here; dropped in the build because it changes that exact string.)
- **`firefox` argument:** Firefox is required too. It reads
  `/Library/Managed Preferences/org.mozilla.firefox.plist` for our
  `force_installed` entry and a `tenantKey`. It never prints the key.

`README.txt` (MAC section) and the docs name the Firefox files.

## 5. Security & backward compatibility

- **Separate file, not a fifth payload in the existing profile.** The Firefox
  profile is opt-in. Customers add it in their MDM when they want Firefox.
  - The existing Chrome and Edge profiles do not change, so nothing deployed
    changes.
  - A customer who already manages Firefox's `ExtensionSettings` in their
    own profile is never pushed a conflicting value without choosing to. (On
    macOS, two profiles setting the same key in the same domain give an
    undefined winner.) The doc tells them to add our entry to their own
    `ExtensionSettings` instead.
- **Other Firefox policy in other profiles.** The device agent's profile also
  has an `org.mozilla.firefox` payload (`Certificates`, `Preferences`,
  `Proxy`), and a customer's may too. The two sets of keys do not overlap
  except `EnterprisePoliciesEnabled`, which both set to `true`. Task 0
  confirms that macOS merges the keys from both profiles into one managed
  domain.
- **Tenant key.** It is stored as Chrome's is: managed preferences that local
  users can read. Use a runtime-scope key.
- **Removal.** With `force_installed`, users cannot remove or disable the
  add-on. The profile cannot be removed by the user. A user can still
  withdraw the add-on's access to one site; the extension reports that
  (toolbar `!`).
- **Signing credentials.** As on Windows: the AMO key and secret stay with the
  release operator.

## 6. Packaging & deploy

- No Python server change: no `Dockerfile.admin`, no requirements, no image.
  `build_extension_mdm.py` uses `plistlib` (stdlib) as today.
- Changed:
  - `scripts/build_extension_mdm.py`: new `firefox_mobileconfig()` and the
    FILES entries;
  - `examples/browser-extension/policy/macos/detect-macos.sh`;
  - `tests/test_build_extension_mdm.py` and `tests/test_mdm_macos_script.py`;
  - docs.
- Release: regenerate `mdm/` and upload it, as for every extension release.
  The zip gains the four files. No extension version bump: the add-on's code
  does not change.

## 7. Failure modes & edge cases

- **Add-on not hosted yet** (Windows task 0 not done): Firefox has the
  policy, cannot download the add-on, and retries at each start. Never a
  broken browser. The README and doc say the Firefox files need the hosted
  add-on. Publish them only after task 0, or with that note.
- **Firefox not installed:** the profile is harmless; it applies when Firefox
  is installed later. `detect-macos.sh firefox` reports `firefox:not-installed`
  and exits 0.
- **Profile installed by hand, not by MDM:** custom-settings payloads in a
  user-approved profile may not reach Firefox, and the user can remove the
  profile. The doc says MDM only, as for Chrome and Edge.
- **Customer's own `ExtensionSettings`:** described in section 5. The doc
  shows the one entry to add.
- **`policies.json` inside `Firefox.app`** (a customer's own): Firefox on macOS
  may read only one of the two sources. Task 0 checks which wins, and the doc
  says it.
- **Firefox below 153:** the add-on's minimum version refuses it;
  `about:addons` shows nothing.
- **MDM variable not filled in** (for example a Mac with no assigned user in
  Jamf): `userId` arrives empty or as the literal variable, as with the
  Chrome profile today. Same behaviour, same doc note.

## 8. Test plan (Definition of Done)

- `tests/test_build_extension_mdm.py`:
  - each Firefox profile parses (`plistlib`) with one `org.mozilla.firefox`
    payload holding `EnterprisePoliciesEnabled` true, our `force_installed`
    entry with the stable `.xpi` URL, and `3rdparty` > `Extensions` > gecko
    id equal to `settings()` with that MDM's variables;
  - `failOpen` is a real `False` and `timeoutMs` an int;
  - the gecko id equals `pack_extension.GECKO_ID`;
  - UUIDs are stable across builds and differ from the Chrome profile's;
  - the existing Chrome and Edge profiles are unchanged (bytes against
    today's build);
  - the four files are in the README and zip lists.
- `tests/test_mdm_macos_script.py` (managed prefs under a temp dir):
  - no argument: the result is unchanged, byte for byte;
  - `firefox`: missing entry gives exit 1, present gives exit 0, Firefox
    not installed gives exit 0;
  - the key is never printed.
- `plutil -lint` on each new profile (macOS only, skipped elsewhere).
- Manual, once, on an MDM-enrolled Mac with Firefox (task 0): the success
  check in section 1, the merge with the device agent's Firefox payload, and
  `policies.json` precedence.
- Full suite in a clean venv; CI green.

## Tasks (one PR, one commit each)

0. **Verify on a real Mac** (needs the signed, hosted add-on from the Windows
   spec's task 0, and an MDM-enrolled test Mac):
   - the profile installs the add-on;
   - `failOpen` and `timeoutMs` reach the extension;
   - the device agent's `org.mozilla.firefox` keys and ours both apply;
   - `policies.json` in `Firefox.app` versus the profile.

   Results go into this spec. Tasks 1 to 3 can be built before it; the files
   are published after it.
1. **Profiles:** `firefox_mobileconfig()` and the four FILES entries in
   `build_extension_mdm.py`, README text, tests.
2. **Detection:** `detect-macos.sh` Firefox state and the `firefox` argument,
   tests.
3. **Docs:**
   - `docs/firefox-extension-install.md`: macOS section, the ready-made
     files first;
   - `docs/browser-extension-secops-install.md` and `enterprise-install.md`:
     the Firefox profile in the Mac section.
4. **After merge and task 0:** regenerate and upload `mdm/`.
