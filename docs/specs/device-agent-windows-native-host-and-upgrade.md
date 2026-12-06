---
title: "Spec: Device agent 0.8.2, the browser extension reaches the agent on Windows, and MSI upgrades work"
layout: default
nav_exclude: true
permalink: /specs/device-agent-windows-native-host-and-upgrade/
description: Two Windows bugs found on 2026-12-06 while upgrading a laptop from 0.7.6 to 0.8.1 for the NDML POC. The extension's native-messaging host can never read agent.json, so the browser never asks the agent; and every in-place MSI upgrade since 0.5.3 fails with error 2613 and rolls back.
---

# Spec: Device agent 0.8.2, the browser extension reaches the agent on Windows, and MSI upgrades work

> Status: **draft, for review**. No code in this PR.
> Planes: **device agent** package (`packages/votal-device-agent`) and its
> **Windows installer** (`packaging/windows/votal-device-agent.wxs`). No admin
> plane change, no Shield change. **Off the guard path**: nothing here touches
> `/guardrails/*`, `cap/mint` or `tools/call`.
> Found on: a Windows 11 laptop (tenant `ndml-poc`, fleet `rkdec5`), agent 0.7.6
> and 0.8.1, extension 1.6.5, 2026-12-06. Priority: the NDML POC (Windows
> laptops). Both bugs affect every Windows install of every tenant.
> Related: [device agent 0.5.3 Windows fixes](/specs/device-agent-053-windows/)
> (introduced the upgrade backup), `docs/specs/agent-extension-one-upload-check.md`
> (extension 1.6.5 asks about agent blocks through the agent).

## Summary

| # | Bug | Effect | Since | Fix size |
|---|---|---|---|---|
| 1 | The native-messaging host cannot read `state\agent.json` as the signed-in user | On Windows the extension **never** reaches the agent; every browser prompt goes to Shield instead | 0.2.0 (every Windows release) | Small (Python) |
| 2 | MSI upgrade fails with **error 2613** (`RemoveExistingProducts action sequenced incorrectly`), exit 1603, rollback | No Windows laptop can upgrade in place; admins must uninstall and re-enroll (spends a token use, needs the old device revoked first) | 0.5.3 | Small (WiX) + CI |
| 3 | (found reading the .wxs, not reproduced) An upgrade run without the original MSI properties deletes the agent's policy key | A plain `msiexec /i new.msi` would leave the agent without tenant settings | 0.2.0 | Small (WiX) |

---

## 1. Problem & outcome

### Bug 1: the browser extension cannot reach the agent on Windows

**How it is meant to work.** The extension cannot read files, so before each
prompt it asks Chrome to start the native-messaging host
(`votal-native-host.cmd` -> `votal-device-agent.exe native-host`) and sends
`{"type":"hello"}`. The host answers with the loopback port and the per-install
secret; the extension then asks `http://127.0.0.1:47823/v1/local/check`, so
the agent's laptop rules (block / redact / mask) decide the prompt before it
is sent (`examples/browser-extension/agent_client.js`).

**What happens.** Chrome starts the host **as the signed-in user, without
admin rights** (always; Chrome never elevates). The host reads `agent.json`
first, only to learn `state_dir` and `local_port`
(`native_host.py:44-49`):

```python
cfg = json.loads(Path(config_path).read_text())          # agent.json -> PermissionError
secret = (Path(cfg["state_dir"]) / "local_secret").read_text().strip()
```

`C:\ProgramData\Votal\DeviceAgent\state\agent.json` is readable only by SYSTEM
and Administrators, so the host replies

```json
{"ok": false, "error": "agent not installed or not started: PermissionError"}
```

and the extension concludes "no agent here" (`agent_client.js:28`), remembers
that for 60 s, and screens through Shield. It logs nothing, so the failure is
silent. `local_secret`, the file the host actually needs, **is** readable by
Users: the agent grants that on purpose (`local_api.py:84`).

**Root cause: the read grant on `agent.json` is lost on every service start.**
The code intends `agent.json` to be user-readable:

1. `install_hooks` (run by the MSI as SYSTEM) locks the state folder and then
   grants Users read on `agent.json` (`installed.py:73-75`):
   ```
   icacls <state> /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:RX
   icacls <state>\agent.json /grant *S-1-5-32-545:R
   ```
2. The service then starts, and `build_agent` rewrites `agent.json` from the
   MDM settings "on every start" (`installed.py:147`) through
   `managed.write_agent_json` (`platform/managed.py:192-200`): write
   `agent.tmp`, `os.chmod(tmp, 0o644)`, `os.replace(tmp, agent.json)`.
3. On Windows `os.chmod` only toggles the read-only bit, and the new file
   inherits the folder's ACL. The folder gives Users `RX` **without** `(OI)`,
   so files created in it inherit nothing for Users. The grant from step 1 is
   gone a few seconds after install, and again after every restart.

The docstring of `write_agent_json` says "readable by local users (the native
host reads the port from it)": the intent is right, the Windows mechanics are
not. macOS is not affected (`chmod 0o644` works there and the state folder is
`0o755`).

**Why tests and CI did not catch it.** `tests/test_device_packaging.py::test_install_hooks`
asserts the `icacls` commands `install_hooks` issues, not the ACL the file ends
up with after the service has started. The Windows CI jobs only run an
administrative extract (`msiexec /a`), never an install, so the service never
starts in CI.

**Reproduce (1 minute, any Windows laptop with the agent):**

| Step | Normal (non-admin) PowerShell | Admin PowerShell |
|---|---|---|
| `type C:\ProgramData\Votal\DeviceAgent\state\agent.json` | **Access is denied** | prints the JSON |
| `type C:\ProgramData\Votal\DeviceAgent\state\local_secret` | prints the secret | prints the secret |
| Send `{"type":"hello"}` to `votal-device-agent.exe native-host` (script below) | `{"ok": false, "error": "... PermissionError"}` | `{"ok": true, "port": 47823, ...}` |
| In Chrome: `chrome://extensions` > Developer mode > VotalAI Guardrails > service worker > Console: `chrome.runtime.sendNativeMessage("ai.votal.device_agent", {type:"hello"}, r => console.log(r))` | `{ok: false, error: '... PermissionError'}` | n/a (Chrome never runs elevated) |
| `findstr /c:"app='browser'" C:\ProgramData\Votal\DeviceAgent\logs\agent.log` | no lines: the extension has never asked the agent | |

Proof that the ACL is the only cause: as admin,
`icacls C:\ProgramData\Votal\DeviceAgent\state\agent.json /grant *S-1-5-32-545:R`
makes the non-admin host answer `ok: true`; `net stop VotalDeviceAgent && net start VotalDeviceAgent`
rewrites the file and the bug is back.

Script used (sends the same message Chrome sends; hides the secret):

```powershell
$exe = 'C:\Program Files\Votal\DeviceAgent\votal-device-agent.exe'
$msg = [Text.Encoding]::UTF8.GetBytes('{"type":"hello"}')
[Console]::InputEncoding = New-Object Text.UTF8Encoding $false
$psi = New-Object Diagnostics.ProcessStartInfo $exe, 'native-host chrome-extension://gcbcablddjeicimnfipalnckffoiihnb/'
$psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true
$p = [Diagnostics.Process]::Start($psi); $in = $p.StandardInput.BaseStream
$in.Write([BitConverter]::GetBytes([uint32]$msg.Length), 0, 4); $in.Write($msg, 0, $msg.Length); $in.Close()
$o = New-Object IO.MemoryStream; $p.StandardOutput.BaseStream.CopyTo($o); $p.WaitForExit(); $b = $o.ToArray()
[Text.Encoding]::UTF8.GetString($b, 4, [BitConverter]::ToUInt32($b, 0)) -replace '"secret": "[^"]*"', '"secret": "<hidden>"'
```

**What users see (NDML POC).** Nothing leaks: the browser is still covered by
Shield through the extension and by the agent's proxy on the network. But:

1. **Browser redaction mostly becomes blocking.** Shield's guardrails can only
   pass or block. Prompts that Shield blocks as typed but that pass once the
   agent has redacted them are blocked in the browser and redacted in desktop
   apps. Measured against the `ndml-poc` policy: DOB, AWS access + secret key,
   `sk-` API keys, Bearer tokens, GitHub tokens and two IFSC codes in one
   prompt are blocked in the browser and redacted on the desktop. Only prompts
   Shield passes as typed (one IFSC code, an AWS key id) are redacted in the
   browser, by the proxy after sending.
2. **The same prompt behaves differently in the browser and the desktop app**,
   which reads as a policy mismatch in an evaluation.
3. **Extension 1.6.5's "ask about agent blocks through the agent"** cannot work
   on Windows: it needs this path.
4. **Two block UIs.** The extension's banner with Request exception (Shield's
   verdict), or, when the extension passes the prompt (no key configured,
   Shield slower than the extension's 3 s timeout), the agent's 403 shown as
   ChatGPT's red error text with a `127.0.0.1:47823/exception/...` link.
5. **Every browser prompt is checked twice** (extension -> Shield, then proxy
   -> agent -> Shield), roughly 2 to 3 s each.

**Outcome:** with 0.8.2 installed, the non-admin host answers `ok: true`, the
agent log shows `app='browser'` checks, and the extension shows the agent's
verdicts (redaction in the chat box, the agent's block reason, exception
requests through the agent). Holds after a service restart and after an
upgrade.

### Bug 2: every in-place MSI upgrade fails with error 2613

**What happens.** Upgrading 0.7.6 -> 0.8.1 with the original properties:

```
Action start 19:58:00: BackupState.
Action ended 19:58:00: BackupState. Return value 1.
Action start 19:58:00: RemoveExistingProducts.
DEBUG: Error 2613:  RemoveExistingProducts action sequenced incorrectly.
Action ended 19:58:00: RemoveExistingProducts. Return value 3.
Action ended 19:58:00: INSTALL. Return value 3.
```

msiexec exits **1603** and rolls back; the old version keeps running (no
harm, but no upgrade).

**Root cause** (`votal-device-agent.wxs`, added in 0.5.3, commit `a3b7ca02`):

```xml
<MajorUpgrade Schedule="afterInstallInitialize" ... />
<Custom Action="BackupState" Before="RemoveExistingProducts"
        Condition='WIX_UPGRADE_DETECTED AND UPGRADEKEEPSTATE&lt;&gt;"0" AND NOT REMOVE' />
<!-- BackupState: Execute="deferred" -->
```

With `afterInstallInitialize`, `RemoveExistingProducts` (REP) runs inside the
install transaction and Windows Installer requires it to come before any
action that writes to the execution script. `BackupState` is **deferred**, so
it writes to the script, and it is sequenced **before** REP: Windows Installer
refuses the sequence with 2613. `BackupState` only runs when an older version
is detected (`WIX_UPGRADE_DETECTED`), which is why fresh installs work and
every upgrade fails.

**Why CI did not catch it.** No CI job installs one MSI over another on
Windows. The 0.5.3 spec added an upgrade test for the macOS PKG only.

**Workaround in use today** (documented for NDML until 0.8.2 ships):
`UPGRADEKEEPSTATE=0` skips `BackupState`. It is safe when the installed
version is 0.5.3 or later, whose removal during an upgrade does not run
`uninstall-hooks` (condition `NOT UPGRADINGPRODUCTCODE`), so the device key
stays. Verified 0.7.6 -> 0.8.1 on 2026-12-06: exit 0, service running,
`credentials.dpapi` kept, same device id. All original properties must be
passed too (bug 3).

**Outcome:** a 0.8.2 MSI upgrades any installed 0.5.3+ version in place with
exit 0, keeping the device key, the policy key and the device id; upgrades
from 0.5.2 or older keep working as the 0.5.3 spec intended.

### Bug 3 (from reading the .wxs; not reproduced): an upgrade without properties drops the policy key

`PolicySettings` (the `HKLM\SOFTWARE\Policies\Votal\DeviceAgent` values) has
`Condition="SHIELDURL"`. In a major upgrade the old product's components are
removed; if the new install is run without `SHIELDURL` (for example a plain
`msiexec /i votal-device-agent-0.8.2.msi`, or an RMM job that only knows the
file), the component is not installed and the key is gone. `build_agent` then
finds no MDM settings and "waits for them". Rollout kits pass the properties,
so kits are not affected; manual upgrades are.

**Outcome:** an upgrade without properties keeps the installed values.

### Non-goals

- Shield guardrails blocking the agent's placeholders (`[EMAIL]`, `[PHONE]`)
  and masked numbers: a Shield-side change, listed under related findings.
- Exceptions for laptop-rule blocks (by design in 0.8.x, see related findings).
- Code signing (0.8.x is an unsigned pre-release).
- The extension's 3 s timeout.

## 2. Plane & latency contract

- Plane: **device agent** (Python package) and its **Windows MSI**. No admin
  plane, no data plane change.
- Guard path: **not touched.** Off hot path, no guarded-traffic impact. Bug 1's
  fix adds one `icacls` call per `agent.json` write (service start, settings
  change), not per request.
- Browser latency improves after the fix: the extension gets the agent's
  answer locally instead of a Shield round trip (the agent still asks Shield
  for prompts its rules do not settle).

## 3. Data model

No Redis keys, no server-side data. Files on the laptop only:

| Path | Owner | ACL after fix |
|---|---|---|
| `%ProgramData%\Votal\DeviceAgent\state\` | SYSTEM | unchanged: SYSTEM F, Administrators F (inherit), Users RX (folder only) |
| `state\agent.json` | SYSTEM | **Users R, kept after every rewrite** (holds no secret: Shield URL, tenant, fleet, pinned public key, state_dir, capture, ca_mode) |
| `state\local_secret` | SYSTEM | unchanged: Users R |
| everything else in `state\` (CA key, credentials.dpapi, audit) | SYSTEM | unchanged: no Users access |

## 4. API / interface

- Native-messaging protocol unchanged: `{"type":"hello"} -> {"ok": true, "port", "secret"}`.
- `votal-device-agent status` as a non-admin user starts working (it reads the
  same two files, `installed.py:342-358`). Today it prints "Run this as
  Administrator". No new exposure: the secret was already user-readable.
- MSI properties unchanged; `UPGRADEKEEPSTATE` keeps its meaning.

## 5. Security & backward compatibility

- **No new exposure.** `agent.json` was always meant to be user-readable and
  holds no secret (the enrollment token is not copied into it, see
  `write_agent_json` docstring). The private files keep SYSTEM/Administrators only.
- **The loopback API is unchanged.** It already authenticates with
  `local_secret`, which Users can already read.
- **Behavior change in the browser (intended):** with the agent reachable, the
  extension uses the agent's verdict (redact/mask/block from laptop rules,
  then Shield) instead of Shield's alone. Tenants see the same policy applied
  in the browser as on the desktop. No flag needed: this is the designed
  behavior on macOS and in the spec for the extension; Windows was broken.
  Escape hatch if a tenant wants the old browser behavior: the extension
  already falls back to Shield when the agent does not answer; stopping the
  native host registration is the existing off switch (no new flag).
- **Upgrade fix (bug 2)** changes only the sequence of installer actions;
  device keys and identities are kept as before.

## 6. Packaging & deploy

- No new Python modules, no new pip dependencies, no admin-plane imports, so
  `Dockerfile.admin` and the requirements files do not change.
- Version: `_version.py` 0.8.1 -> **0.8.2**; release notes state:
  "Windows: the browser extension now reaches the agent; in-place MSI upgrades
  work again (0.5.3 to 0.8.1 failed with 1603 / error 2613)."
- Rollout: the sequence that fails is the **new** package's, not the installed
  one's, so laptops on 0.5.3 to 0.8.1 upgrade to a fixed 0.8.2 MSI **without**
  the workaround (to be proven by the CI upgrade job, task 2). Until 0.8.2
  ships, upgrades to 0.8.1 need `UPGRADEKEEPSTATE=0` plus the original
  properties. Kits' `get-installer` scripts need no change.
- Bug 1 is fixed at the first service start after the upgrade (the rewrite now
  keeps the grant); no manual step on laptops.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| `icacls` fails or is missing after a rewrite | Log one line ("agent.json not readable by users: browser extension falls back to Shield") and continue: the agent keeps running (fail-open for the extension path only, as today) |
| Native host still cannot read `agent.json` (ACL changed by IT, GPO) | Host falls back to the platform default `state_dir` and port 47823 (option B below); if `local_secret` is unreadable too, it answers `ok: false` with that file named in the error |
| Developer config (`--config` pointing elsewhere) | Unchanged: explicit config path is read; fallback only for the installed default |
| Upgrade from 0.5.2 or older | Unchanged intent: the device key must survive. Covered by the new sequence (task 2) and tested |
| Upgrade with `UPGRADEKEEPSTATE=0` | Skips the backup, as today |
| Upgrade without properties | Existing policy values are kept (bug 3) |
| Rollback mid-upgrade | Old version restored (REP inside the transaction, as today) |

## 8. Test plan (Definition of Done)

Unit (repo `tests/`, run on Linux CI with a recording `run`):
- `write_agent_json` on Windows issues the Users read grant **after**
  `os.replace`, for every call (install and service start).
- `build_agent` on Windows: the rewrite keeps the grant (recorded `icacls`
  after the write).
- `native_host.answer`: `agent.json` raising `PermissionError` with a readable
  default `local_secret` returns `ok: true` and port 47823 (option B); both
  unreadable returns `ok: false` naming `local_secret`.
- Regression guard: `test_install_hooks` additionally asserts the order
  "write, then grant" so a future rewrite path cannot drop it silently.
- `.wxs` sequence check (parse the XML): no deferred custom action is
  sequenced between `InstallInitialize` and `RemoveExistingProducts`.

Windows CI (`device-agent-installers.yml`, `windows-latest`), new job:
- Install the **previous release** MSI with test properties (no token: the
  agent waits for enrollment, which is fine), wait for the service.
- **Bug 1 check:** `icacls state\agent.json` lists `BUILTIN\Users:(R)` after
  the service has started and after a service restart; run the hello script
  under a temporary standard user (`runas` with a CI-created local account) and
  expect `ok: true`.
- **Bug 2 check:** install the new MSI over it with the same properties:
  exit 0, service running, version 0.8.2, a planted `credentials.dpapi`
  unchanged (hash), policy key values unchanged.
- **Bug 3 check:** install the new MSI over it **without** properties: policy
  key values unchanged.
- Full suite `python -m pytest tests -q` green in a clean venv; CI `pytest`
  gate passes.

## 9. Tasks (one PR each, in order)

1. **Native host reaches the agent on Windows** (bug 1). `write_agent_json`
   takes `run` and, on Windows, grants `*S-1-5-32-545:R` after `os.replace`;
   `install_hooks` and `build_agent` both go through it (remove the separate
   grant at `installed.py:75`). Option B fallback in `native_host.answer`.
   Unit tests above.
2. **MSI upgrades work** (bugs 2 and 3). Re-sequence the upgrade (see decision
   2) and remember the policy properties across upgrades (`RegistrySearch`
   into each property when it is not passed). Windows CI upgrade job.
3. **Release 0.8.2**: version bump, release notes with the upgrade note,
   rollout kit pin, NDML runbook update (upgrade command without the
   workaround once task 2's CI proves it).

## 10. Decisions for the reviewer

1. **Bug 1, how far to go.** (A) only restore the grant after each write, or
   (A + B) also make the native host fall back to the platform defaults when
   `agent.json` is unreadable. Recommendation: **A + B**. A matches the
   documented intent; B keeps the browser path working if an IT policy or a
   future change tightens the folder again, and costs a few lines.
2. **Bug 2, how to keep the device key on upgrades from 0.5.2 or older.**
   (a) `MajorUpgrade Schedule="afterInstallValidate"` (REP before
   `InstallInitialize`, outside the transaction) and run the key copy as an
   **immediate** action before REP; the install is per-machine and elevated,
   but this needs confirming that an immediate action can read
   `credentials.dpapi` when the MSI runs as SYSTEM (RMM) and as an elevated
   admin. (b) Keep `afterInstallInitialize` and drop `BackupState` /
   `RestoreState`: 0.5.3+ never deletes the key on upgrade, and laptops still
   on 0.5.2 or older (pre-NDML pilots) re-enroll once. Recommendation:
   **(b)**, simplest and smallest risk, if no tenant still runs 0.5.2 or
   older on Windows; otherwise (a), proven by the CI upgrade job.
3. **Non-admin `status`** starts working as a side effect of bug 1's fix.
   Accept (recommended), or keep requiring admin.

## Related findings (not in this spec; for follow-up)

Found in the same session; each needs its own decision:

1. **Shield blocks the agent's placeholders.** After the agent redacts, Shield's
   `pii_detection` flags `[EMAIL]` / `[PHONE]` as an email / phone, and custom
   policies flag `XXXXXXX9012` and `IN**********8901` as account data. Email,
   phone and masked-number redaction therefore end in a block on every
   surface. Options: the agent tells Shield what it already redacted, or Shield
   ignores bracketed placeholders.
2. **Laptop-rule blocks have no exception path.** 0.8.x offers
   "Ask for an exception" only for blocks Shield decided
   (`exceptions.py`, module docstring); blocks by laptop rules (`pan`,
   `pii_passport`, `builtin:bank_account`) only name the rule.
3. **Built-in detectors run before tenant mask rules.** `builtin:bank_account`
   blocks `account no 123456789012` before the tenant's
   `pii_bank_account_last4` mask can run, so account-number masking never
   happens.
4. **The extension loses its settings on reinstall.** The key typed in the
   options page is deleted when Chrome removes the force-installed extension
   (for example an agent uninstall/reinstall). The extension already reads
   `chrome.storage.managed` (`managed_schema.json`); the kit could set it
   through `HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<id>\policy`.
5. **Apps started before the agent bypass it until restarted.** A desktop app
   (ChatGPT/Codex) opened while the agent was not installed kept connecting
   directly to chatgpt.com after install (proxy env and PAC are read at
   process start). The runbook should say: restart AI apps (or sign out and
   in) after installing.
6. **Extension timeout vs Shield latency.** The extension waits 3 s; Shield
   took 3.05 s for one browser prompt, so the extension let it through and
   only the agent's proxy caught it.
