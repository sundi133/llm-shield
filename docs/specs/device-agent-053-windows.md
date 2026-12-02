---
title: "Spec: Device agent 0.5.3, Windows capture that works, upgrades that keep the laptop"
layout: default
nav_exclude: true
permalink: /specs/device-agent-053-windows/
description: Fixes from the first real Windows test of device agent 0.5.2 with the ChatGPT desktop app. The installer's proxy setting never took effect, the capture self-check reported ok anyway, an MSI upgrade un-enrolled the laptop, the on-laptop model cannot be fetched, and pasted tokens and non-admin commands fail badly.
---

# Spec: Device agent 0.5.3, Windows capture that works, upgrades that keep the laptop

> Status: **approved 2026-12-02** (CTO). Implemented in two PRs: tasks 1 to 4
> and the version bump in #601 (the NDML Windows installs); tasks 5, 6 and 9
> to 12 and the `idle` label in the follow-up. Changes from the text below,
> found while building: the traffic signal and pinned hosts travel as
> top-level heartbeat fields (`traffic`, `pinned`), because Shield refuses
> unknown fields inside `capture`, and Shield works out `idle` itself; fix 13
> (rolling up browser-extension rows), fixes 11 and 14 (discovery switches
> and the empty-fleet warning on the Policy page) and the portal display of
> `idle` and pinned apps were left out at the reviewer's request; Shield still
> stores `idle` and `pinned` on the device row (API only);
> decision 1 took option (a): pin `sha256:abc31f...` with Ollama 0.40.16.
> Planes: **device agent** package and its Windows installer (most of it),
> **admin** (the default model pin in `core/dlp/device_policy.py`, one portal
> hint). Nothing on the guard path. Priority: the NDML POC (tenant `ndml-poc`,
> Windows laptops, Shield's model, `-lite` MSI). Every fix applies to all
> tenants. Related: [device DLP agent](/specs/device-dlp-agent/),
> VPN validation and capture self-check (`docs/specs/device-agent-vpn-validation.md`)
> (R5), [Shield's model](/specs/device-remote-model/),
> [RMM kit and Codex hooks](/specs/rmm-kit-codex-hooks/).

## Summary of fixes

What 0.5.2 gets wrong (found 2026-12-02), and what 0.5.3 does:

| # | Problem in 0.5.2 | Fix in 0.5.3 | NDML impact |
|---|---|---|---|
| 1 | **The Windows proxy setting is never turned on.** The installer writes `AutoConfigURL`, but Windows, Chromium and Electron read the "use setup script" flag in `Connections\DefaultConnectionSettings`, which stays off. Chrome, Edge and the ChatGPT app go straight to the AI service; nothing is inspected. | Write the flag and URL in that binary record (keeping any existing proxy and bypass list), tell WinINET the settings changed, put back the previous record on uninstall. Same fix in the Intune `set-pac.ps1`. | **Blocker.** Without it no Windows laptop is covered. |
| 2 | **The capture self-check reports `ok` when nothing is routed.** It reads the same `AutoConfigURL` value. | Read the flag in the binary record (what apps use), and add a traffic signal: when the proxy last intercepted an AI host. `ok` only when both hold; a new `idle` state when the setting is right but no AI traffic arrived for a day. | **Blocker** for trusting the portal: today it shows green on a laptop that inspects nothing. |
| 3 | **An MSI upgrade deletes the enrollment** (`credentials.dpapi`) and the device CA trust. The old product's uninstall runs during a major upgrade with `REMOVE="ALL"`, and its cleanup step does not know it is an upgrade. The laptop re-enrolls only if its token still has uses; otherwise it is stuck. | Skip the cleanup during an upgrade (`NOT UPGRADINGPRODUCTCODE`), and, because 0.5.2 and older will still run their own cleanup when 0.5.3 replaces them, keep a copy of the enrollment before the old product is removed and restore it after. | High. Every future upgrade on NDML laptops would duplicate or strand devices. |
| 4 | **Pasted tokens are not cleaned.** A control character (U+0013) from a paste made Shield's edge answer an empty HTTP 400; the agent logged `HTTP 400: b''`. | Strip whitespace and control characters from `EnrollmentToken`, check the token's shape, and say what an empty 400 most likely means. | Medium. Admins paste tokens into RMM and Intune consoles. |
| 5 | **The on-laptop model cannot be installed.** `tev1:0.8b` was republished upstream (manifest now `sha256:abc31f...`, needs a newer Ollama). The policy pins the benchmarked build (`sha256:d45e87...`). With Ollama 0.35.0 the pull fails (HTTP 412); with a newer Ollama the agent pulls the new build, finds a digest mismatch, deletes it, and pulls again next hour (about 500 MB a laptop each time). | Decision needed (section 10): re-benchmark the new build and move the pin, the minimum Ollama and the bundled Ollama together; or publish the benchmarked build under a Votal name that cannot move. In every case: never re-pull a digest already refused, and report the reason. | None for NDML (Shield's model, `-lite`). Every tenant on the on-laptop model is affected. |
| 6 | **`verify` and `status` crash** with a Python traceback when not run as Administrator, and `status` rewrites `agent.json` instead of asking the running agent. | Both catch the permission error and say "run as Administrator"; `status` reads the running agent through its loopback API. | Low. Support and pilot users run these first. |
| 7 | **No way to see which app refused the certificate.** The test laptop counted `pinned_block: 8` with no host or app. | `status` and the heartbeat list the pinned hosts (host, app, count, last time); the portal shows them on the device row. | Medium. A pinned app silently loses its AI service under `block`. |
| 8 | **Telemetry may show the text of prompts judged by Shield's model.** The tester saw the KYC export message in Telemetry; 0.5.0 meant to store a hash and length for device-key calls. | **Investigated 2026-12-02: no leak.** The device agent's call for that message (05:30 UTC, source `chat`, `custom_policy_input`) has an empty `message`; every device-key row that day keeps guardrail names only. Rows with full prompt text are from 30 Nov, agent key `inst-33c736d0-...`: the browser extension, which sends text with a tenant key by design. Remaining work: say in the device DLP guide which client stores what. | Answered for the POC: rules-caught values never leave the laptop; Shield-judged prompts are stored as hash and length. |

AI discovery (found the same day, with `discovery: {"enabled": true, "running": true}`
on the same laptop; NDML coverage items AG-01, AG-02, AG-05 and AG-36 rely on it):

| # | Problem | Fix | NDML impact |
|---|---|---|---|
| 9 | **Running apps are matched case-sensitively.** Claude desktop runs as `claude.exe` (19 processes); the catalog says `Claude`, so it is never reported. ChatGPT and Cursor match only because their process names happen to share the catalog's case. | Compare process names case-insensitively on Windows (`discovery.running`, `_tasklist_windows`), and add a test per catalog app with a lower-case process. | High: the most common desktop AI app is invisible on Windows. |
| 10 | **The Windows install scan misses most desktop AI apps.** It looks two folders deep under Program Files and `AppData\Local\Programs` only. Claude desktop installs to `AppData\Local\AnthropicClaude\app-<version>\claude.exe`; Microsoft Store apps (the ChatGPT app, package `OpenAI.Codex`) live in `Program Files\WindowsApps\<package>\app\`. | Add `AppData\Local\*` (one level, plus the `app-*` folder Squirrel installers use) and the Store package list (package family names in the catalog, read from `WindowsApps` folder names, not their contents). | High, for the same reason. |
| 11 | **Discovery has no portal switch.** It is turned on only by adding `discovery` to the policy JSON; the Endpoint DLP Policy page shows no option, and the inventory's empty state is the only hint. | Three switches on the Policy page (collect installed AI tools, report which ran today, device posture), writing the same JSON. | Medium: POC admins will not find it. |
| 12 | **Laptop finds and Shield agents are not linked.** The laptop reports "Claude Code" and "Codex CLI" (catalog tools, "Not Governed"); Shield's hook traffic shows the agents `claude-code` and `codex` (governed) as separate rows. One tool, two rows, one of them wrongly ungoverned. | Map catalog coding agents to the agent keys the kits and hooks use (`claude-code`, `codex`, `cursor`), and merge their evidence into the catalog entry, so `governed` reflects the hook traffic. | Medium: the POC report would show governed tools as ungoverned. |
| 13 | **Every browser-extension install is its own "agent" row.** 36 of the tenant's 50 inventory entries are `inst-<uuid>` rows from test installs. | Roll extension instances up into one "Votal browser extension" entry with a device and user count; keep instances in Details. | Medium: noise that hides real finds. |
| 14 | **A policy that names a fleet with no devices is accepted silently.** After the fleet changed to `rk-desktop-v2`, `agent_hooks.fleets` still named `rk-desktop`, which turned the agent's Claude Code hook off for the laptop with no warning. | The Policy page warns when `fleet_modes` or `agent_hooks.fleets` names a fleet with no enrolled devices (a warning, not an error: kits may be made before laptops enroll). | Low, but it cost time in the test. |
| 15 | **The AI Inventory cards ignore the filters.** With the device filter set to one laptop, the list showed 11 entries while the cards still said "In use 50", "Unreviewed 50": `listing()` in `core/discovery/inventory.py` computes `summary` from all entries before filtering. | Compute the cards from the filtered rows, or label them "across your organization" while a filter is on. Recommendation: filtered, with the organization total in small text. | Low, but it confused the first review. |
| 16 | **AI websites reach the inventory only through Shield.** A site becomes an entry (as its catalog tool: chatgpt.com as ChatGPT) only when Shield guarded a prompt to it (`sync_shield`, guarded destinations). A prompt the laptop rules settled, or a site opened without a prompt, adds nothing, although the device agent's proxy saw the connection. | The device agent reports the `ai_hosts` it intercepted (host and day only, no paths or prompts) in the heartbeat's `ai_inventory` as `kind: domain`, so the inventory shows AI sites in use per laptop. Sites outside `ai_hosts` still need DNS, firewall or gateway imports (unchanged). | Medium: NDML items AG-01/02/05 ask which AI sites are used. |

Plus a refreshed Windows test guide (fully quitting the ChatGPT app, the
checks that catch problems 1 and 2) and 0.5.3 pinned in the kits.

## 1. Problem & outcome

On 2026-12-02 we tested 0.5.2 on a Windows 11 laptop (tenant `ndml-poc`,
fleet `rk-desktop`, previously agent 0.2.0) with the ChatGPT desktop app
(Microsoft Store package `OpenAI.Codex`, Electron). It took six manual fixes
before a prompt was blocked:

1. **Upgrade to 0.5.2** (`msiexec /i ... INCLUDEPROXY=1`). The log of the old
   agent's removal shows `UninstallHooks` ran: `credentials.dpapi` was deleted,
   the device CA untrusted. On start the agent re-enrolled with the token in
   the registry: `HTTP 401: enrollment token has no uses left`.
2. **No traffic reached the agent.** `HKLM\...\Internet Settings\AutoConfigURL`
   was `http://127.0.0.1:47823/proxy.pac` and `ProxySettingsPerUser` was 0, but
   `WinHttpGetIEProxyConfigForCurrentUser` (what Chromium calls) returned
   `fAutoDetect=TRUE, lpszAutoConfigUrl=NULL`. `DefaultConnectionSettings`
   held flags `0x09` (direct, auto-detect): no `0x04` (setup script). Chrome
   and ChatGPT connected straight to chatgpt.com. The agent's self-check said
   `capture: ok` and its counter said `checked: 2` (my two curl tests).
3. Setting flag `0x04` and the URL in the HKLM record (a script) fixed it at
   once: `WinHttpGetIEProxyConfigForCurrentUser` returned the PAC, ChatGPT,
   Chrome and Claude connected to `127.0.0.1:47824`, and the agent checked 189
   requests in the next minutes.
4. A new token from the portal, pasted into the registry, carried U+0013;
   Shield's edge answered an empty 400. Removing it gave a clear 409: the token
   was for fleet `rk-desktop-v2`. With the fleet changed, enrollment worked
   (`dev_e74ec82a94c9fbf8`).
5. With `fleet_modes: {"rk-desktop-v2": "enforce"}` and the model set to
   Shield, the ChatGPT desktop app showed "Blocked by your company's AI data
   policy: this matches rule aadhaar", and the KYC export message was blocked
   by the tenant's custom policy through Shield.
6. The on-laptop model stayed `model_unavailable`. Ollama's log: the agent
   called `DELETE /api/delete` at 09:48 (digest mismatch with the pin), then
   every pull failed with `412: ... requires a newer version of Ollama`.

**Outcome.** On a clean Windows laptop, the rollout kit's single `msiexec`
line produces a laptop whose browsers and AI desktop apps are inspected after
they restart, whose portal row says `capture: ok` only when that is true, and
which keeps its enrollment and policy through every later upgrade. Observable
success is the acceptance run in section 8.

**Non-goals.**
- Signing the MSI and PKG (separate work; NDML's IT may require it, so the
  POC plan must say whether it does).
- Inspecting apps that do not use the system proxy (for example `codex.exe`
  inside the ChatGPT app, which connects directly). Terminal coverage covers
  some; the rest is a separate spec.
- Changing how Shield judges prompts, or the portal's DLP policy editor beyond
  one hint.
- macOS changes, except checking that the PKG upgrade keeps the enrollment
  (task 3 adds the test; the Mac path already uses an MDM profile for the
  proxy).

## 2. Plane & latency contract

- **Device agent** (`packages/votal-device-agent`): tasks 1 to 7.
- **Admin plane**: the default model pin (`core/dlp/device_policy.py`,
  `DEFAULT_MODEL`) and a portal hint on the device row (pinned hosts, `idle`).
  `core/dlp/device_policy.py` is already imported by the admin app and already
  in `Dockerfile.admin`; no new admin imports.
- **Admin plane, discovery**: inventory linking and roll-up
  (`core/discovery/inventory.py`, already imported by the admin app) and the
  Policy page switches and fleet warning (`static/tenant.html`). No new admin
  imports.
- **Data plane**: none (task 8 found no fix needed). Heartbeat fields are
  additive (section 4).
- **Guard path**: untouched. `/guardrails/*`, `cap/mint` and `tools/call` see
  no change; off hot path, no guarded-traffic impact. On the laptop, the new
  traffic signal is one timestamp write per intercepted handshake (no I/O).

## 3. Data model

No Redis keys change. Laptop state (`<ProgramData>\Votal\DeviceAgent\state\`):

| File | Change |
|---|---|
| `machine_policies.json` | Records gain `{"kind": "binary_pac", "prior": "<base64 of the previous DefaultConnectionSettings>"}` for the connection record. |
| `upgrade_backup\credentials.dpapi` | New, transient: written by the installer before the old product is removed, deleted once restored. SYSTEM and Administrators only (inherits the state folder's ACL). |
| `model_refused.json` | New: `{"tev1:0.8b": {"digest": "sha256:abc31f...", "at": <epoch>, "reason": "digest_mismatch"}}`, so a refused digest is not pulled again until the policy pin changes. |

Heartbeat (`POST /v1/devices/heartbeat`), additive and optional, so an older
Shield ignores them:

```json
"capture": {"state": "ok|idle|overridden|missing|unknown", "kind": "pac", "effective": "...",
            "since": 0, "last_intercept_at": 1796189319},
"pinned": [{"host": "chatgpt.com", "app": "ChatGPT/1.2", "count": 8, "last_at": 1796189000,
            "action": "block"}],
"model": {"...": "...", "refused_digest": "sha256:abc31f...", "reason": "digest_mismatch"}
```

The admin plane stores them with the device record as it stores `capture`
today (`core/dlp/devices.py`, already tenant scoped by the device key).

## 4. API / interface

- **Installer properties**: unchanged. `INCLUDEPROXY=1` now also writes the
  connection record. New optional `UPGRADEKEEPSTATE=0` (default on) to turn
  off the backup and restore (escape hatch, section 5).
- **Agent CLI**:
  - New `upgrade-restore` (run by the installer): moves
    `upgrade_backup\credentials.dpapi` back when the state folder has none.
  - `verify` and `status` print `Run this as Administrator (the agent's state
    is readable by SYSTEM and Administrators only).` and exit 3 when they get a
    permission error.
  - `status` asks the running agent (`GET /v1/local/status`); it falls back to
    building the agent only with `--offline`.
- **Loopback API** `GET /v1/local/status`: adds `capture.last_intercept_at`,
  `pinned`, `model.refused_digest`, `enroll_error_hint`.
- **Heartbeat**: the optional fields in section 3.
- **Portal** (Device DLP, Devices): capture `idle` shown as "Proxy set, no AI
  traffic seen in 24 h"; a "Pinned apps" line when `pinned` is not empty.

## 5. Security & backward compatibility

- **Proxy record (fix 1)** changes what `INCLUDEPROXY=1` does. That setting
  was meant to turn on the PAC and never did, so this makes it do what kits
  and docs already promise. Tenants that installed 0.5.x with `INCLUDEPROXY=1`
  will see AI traffic inspected after the upgrade. **Migration note** in the
  release and in the device DLP guide: "From 0.5.3, Windows laptops installed
  with the proxy setting send AI traffic through the agent. Restart browsers
  and AI desktop apps after the upgrade." Escape hatch: install without
  `INCLUDEPROXY` (as before), or the existing portal `capture: off`.
  - The record keeps existing manual proxy and bypass entries, so a corporate
    proxy keeps working for non-AI traffic (the PAC answers `DIRECT` for them
    anyway).
  - Revert on uninstall only if the record still holds our flag and URL; if a
    VPN or GPO changed it since, theirs is kept (the rule `machine_policies`
    already follows).
- **Self-check (fix 2)**: a stricter `ok`. Laptops that were wrongly `ok`
  become `missing` or `idle`. Health alerts on capture state
  (docs/specs/device-block-and-stop-alerts.md) may fire for them; that is the
  point, but the release note says so.
- **Upgrade backup (fix 3)**: the device key never leaves the laptop. The
  backup is a file copy of the DPAPI blob (machine scope, so restorable on the
  same machine only), inside the state folder's SYSTEM/Administrators ACL, and
  deleted after restore. Escape hatch `UPGRADEKEEPSTATE=0`. A revoked device
  stays revoked: Shield refuses its key at the next sync, as today.
- **Token cleaning (fix 4)**: only removes characters a token can never
  contain (`[^A-Za-z0-9._-]`). A token that is still malformed after cleaning
  is refused locally with a message, without calling Shield.
- **Model pin (fix 5)**: moving the default digest changes the bundle for
  every tenant on the on-laptop model whose policy does not set its own
  digest. Agents keep refusing a model whose digest differs from the pin: that
  guard stays. Tenants that pinned a digest in their policy JSON are unchanged.
- **Pinned list (fix 7)**: host names and the app's user agent only, never
  paths or prompt data.

## 6. Packaging & deploy

- `packaging/windows/votal-device-agent.wxs`:
  - `UninstallHooks` condition becomes `REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE`.
  - `MajorUpgrade Schedule="afterInstallInitialize"`: the old product is
    removed inside this install's transaction (a failed install rolls back to
    the old one), and a deferred action can run before it. Today it runs after
    `InstallValidate`, before any deferred action can.
  - New deferred custom actions `BackupState` (after `InstallInitialize`,
    before `RemoveExistingProducts`) and `RestoreState` (before
    `InstallHooks`), both `Impersonate="no"`. `BackupState` cannot use the
    agent executable, which the old product removes and the new one has not
    installed yet: it is a small WiX util `CopyFile`-style action or a
    PowerShell one-liner in `[System64Folder]`, chosen in task 3.
    `RestoreState` calls `votal-device-agent upgrade-restore`. Both
    `Return="ignore"`, so a failure never fails the install.
- `packaging/windows/intune/set-pac.ps1`: writes the connection record too.
- `packaging/ollama.lock`: depends on the section 10 decision (0.40.16 is
  verified to run the new build on Windows; the Mac build must be checked).
- `_version.py` 0.5.3; the kits' pinned version and checksums follow
  (`RELEASING.md`).
- No new pip dependencies: the WinINET calls use `ctypes`; tests use the
  existing `FakeRegistry`. Nothing new in `Dockerfile.admin` or the
  requirements files.
- Images to rebuild: the admin image only if tasks 5 or 7 touch it.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| `DefaultConnectionSettings` missing (fresh image) | Write a new record: version `0x46`, counter 1, flags `0x05`, empty proxy and bypass, our URL. |
| Record shorter than its declared lengths, or unknown version | Do not modify it; set `AutoConfigURL` only; `verify` reports "proxy record unreadable" (fail open, never corrupt the user's network settings). |
| Manual proxy already on (`0x02`) | Keep it and its bypass list; add `0x04`. WinINET uses the PAC first. |
| VPN or GPO rewrites the record later | Self-check reports `overridden` (unchanged rule); no fight over the setting. |
| `ProxySettingsPerUser` back to 1 | `overridden` (unchanged). |
| Apps already running at install | They keep their old proxy until restart. `InternetSetOption(SETTINGS_CHANGED, REFRESH)` covers WinINET apps; the docs and the kit's install note tell admins to restart browsers and AI apps. |
| No AI traffic for 24 h (user on leave) | `idle`, not an alert by default. |
| Upgrade from 0.5.2 or older | Old product's cleanup still runs (its MSI holds the old condition): the backup taken before it is restored. Covered by an upgrade test (section 8). |
| Backup cannot be written (disk full, ACL) | Install continues; the agent re-enrolls with the token if it has uses, as today; `verify` says which. |
| Restored key revoked on Shield | Sync gets 401/403; state `revoked`, as today. |
| Token with only invisible characters | Refused locally: "EnrollmentToken is empty after removing spaces and control characters". |
| Empty HTTP 400 from Shield | Message: "Shield's edge refused the request; check the enrollment token for stray characters." |
| Upstream moves `tev1:0.8b` again | Pull, digest check, refuse, record in `model_refused.json`, no re-pull until the pin changes; heartbeat carries `refused_digest`. |
| `verify` without admin | Permission error caught at the first state read; message; exit 3. |

## 8. Test plan (Definition of Done)

Unit tests (new `tests/test_device_agent_053.py` unless noted):

- **Connection record**: parse and build `DefaultConnectionSettings` (empty,
  manual proxy with bypass, PAC already set, truncated, unknown version);
  round trip keeps proxy and bypass; flags gain `0x04`; counter increments.
- **machine_policies**: `apply` writes the record and records the prior;
  `remove` restores it; `remove` leaves a record changed by someone else;
  `status` fails when the flag is off even if `AutoConfigURL` is set (the
  0.5.2 case, as a regression test).
- **capture_check / proxy_settings**: `AutoConfigURL` set with flag off reports
  `missing`; flag on with our URL plus no intercept in 24 h reports `idle`;
  flag on plus a recent intercept reports `ok`.
- **WiX**: parse `votal-device-agent.wxs` and assert the `UninstallHooks`
  condition contains `NOT UPGRADINGPRODUCTCODE`, `MajorUpgrade` is scheduled
  `afterInstallInitialize`, and `BackupState` is sequenced before
  `RemoveExistingProducts` (drift guard, in
  `tests/test_device_packaging.py`).
- **Upgrade backup**: backup then a simulated `uninstall_hooks` then restore
  leaves `credentials.dpapi` byte identical; restore with no backup does
  nothing; backup is removed after restore.
- **Token**: U+0013, CR, LF, NBSP, zero-width space and surrounding spaces are
  removed; an empty or malformed result is refused locally; an empty 400 maps
  to the hint.
- **Model**: mismatch is deleted once and not pulled again for the same
  digest; a new pin clears the refusal; 412 is reported as `model_unsupported`
  with the message.
- **CLI**: `verify` and `status` with a state folder that raises
  `PermissionError` print the message and exit 3; `status` uses the loopback
  API.
- **Pinned list**: refusals are aggregated per host and app; capped at 20
  hosts.

- **Discovery** (`tests/test_ai_discovery_device.py`): `claude.exe` and
  `CHATGPT.EXE` in a tasklist sample match `Claude` and `ChatGPT`; a fake
  `AppData\Local\AnthropicClaude\app-6.1\claude.exe` and a
  `WindowsApps\OpenAI.Codex_1.0_x64__2p2nqsd0c76g0` folder are found; a
  WindowsApps folder that cannot be listed is skipped without error.
- **Inventory**: a `claude-code` hook agent and a device-reported Claude Code
  merge into one governed entry; 36 `inst-*` extension instances become one
  entry with counts; existing review status and owner survive the merge.
- **Inventory cards**: `listing(device=...)` returns a summary of the
  filtered rows plus the organization total.
- **AI sites from the proxy**: an intercepted `gemini.google.com` handshake
  adds `{"kind": "domain", "domain": "gemini.google.com"}` once per day; no
  path, prompt or user agent in the observation.
- **Portal**: the discovery switches round-trip the policy JSON; a
  `fleet_modes` key with no enrolled devices shows the warning and still
  saves.

Windows CI (existing `WinRegistry` throwaway-key job): the connection record
round trip against a real registry key.

**Acceptance run** (manual, on a clean Windows 11 x64 VM and on the test
laptop; recorded in the PR):

1. Kit for `ndml-poc`, Kaseya/RMM (Windows), proxy and terminals on, model
   Shield, `-lite`. Run the kit's `msiexec` line as SYSTEM.
2. `WinHttpGetIEProxyConfigForCurrentUser` returns the agent's PAC.
3. After restarting the ChatGPT app: Aadhaar blocked (rule), KYC export blocked
   (Shield), a normal question answered; portal row `capture: ok`.
4. Install 0.5.4-test (same build, higher version) over it: same device ID,
   no re-enrollment, `credentials.dpapi` unchanged, CA still trusted.
5. Upgrade from 0.5.2 to 0.5.3: same device ID (the backup path).
6. Uninstall: `DefaultConnectionSettings` is back to the recorded prior.
7. `verify` from a non-admin shell prints the message.

Full suite `python -m pytest tests -q` green in a clean venv; CI `pytest`
gate passes.

## 9. Tasks (one PR each, in order)

| Task | Scope | Why first |
|---|---|---|
| 0 | This spec. | Approval. |
| 1 | Connection record in `machine_policies` and `set-pac.ps1`; WinINET refresh; tests. | NDML blocker. |
| 2 | Self-check reads the record; `last_intercept_at` and `idle`; portal label. | NDML blocker for a portal you can trust. |
| 3 | WiX upgrade schedule and condition, backup and restore actions, the `upgrade-restore` command, packaging tests; macOS PKG upgrade test. | Keeps NDML laptops enrolled through 0.5.4 and later. |
| 4 | Token cleaning and the empty-400 hint; `verify` and `status` without admin. | Small, same files as 3. |
| 5 | Pinned hosts in status, heartbeat and the portal. | POC support. |
| 6 | Model: refusal memory and reporting; the pin and Ollama per the section 10 decision. | Every on-laptop-model tenant. |
| 7 | Release 0.5.3: version, kits, Windows test guide (quit ChatGPT from the tray; the checks for problems 1 and 2), release notes with the migration note. | Ships 1 to 6. |
| 8 | ~~Investigation~~ done (no leak, see fix 8). Left: one paragraph in the device DLP guide on which client stores what. Folded into task 7. | Answered. |
| 9 | Discovery on Windows (fixes 9 and 10): case-insensitive process match, `AppData\Local` and Store package scan, tests with real Windows paths. Device agent. | NDML discovery items; ships in 0.5.3 with task 7 if ready. |
| 10 | Inventory (fixes 12 and 13): link coding-agent catalog tools to hook agent keys; roll up extension instances. Admin plane (`core/discovery/inventory.py`). | Cleaner POC inventory. |
| 11 | Portal (fixes 11, 14 and 15): discovery switches on the Policy page; warning for fleets with no devices; inventory cards follow the filters. Admin plane (`static/tenant.html`, `core/discovery/inventory.py`). | POC admin experience. |
| 12 | AI sites seen by the proxy (fix 16): intercepted `ai_hosts` as `kind: domain` in `ai_inventory`. Device agent, plus a test that the heartbeat carries host and day only. | NDML discovery items. |

## 10. Decisions for the reviewer

1. **Model pin (task 6).** (a) Re-run `dlp-bench` on the republished
   `tev1:0.8b` (`sha256:abc31f...`), move `DEFAULT_MODEL` digest and
   `min_ollama`, bundle Ollama 0.40.16 or later. (b) Publish the benchmarked
   `sha256:d45e87...` build under a Votal-owned name (`votal/tev1:0.8b-bench1`)
   so upstream tags cannot move it, and keep Ollama 0.35.0. (c) Make Shield the
   default model for new tenants and keep the on-laptop model opt-in.
   *Recommendation*: (b) now, so 0.5.3 is not blocked on a benchmark, and (a)
   as follow-up; (c) is a product decision.

   **Evidence for (a), measured 2026-12-02** on the test laptop (Windows 11,
   Intel CPU, Iris Xe skipped by Ollama, about 3.4 GB RAM free). The agent's
   Ollama was replaced by 0.40.16 (official release, checksum checked) and the
   policy pinned `sha256:abc31f...` with `min_ollama: 0.40.16`:
   - The pull took 80 s (834 MB); digest matched; model state `ok`. So the
     new build **runs** on Windows with 0.40.16.
   - `/v1/systemone` answered in 3.5 s, 5.3 s and 7.4 s, and once timed out
     at 6 s: **p95 5.3 s against the 0.8 s gate**, so `inline: false`. Every
     prompt went out first and the model's verdict was only recorded
     (`after_send`).
   - Six prompts through `/v1/local/check`: the rules redacted demat and
     mobile numbers (`pii_demat_last4`, `in_mobile`) and blocked a prompt
     with a private IP; "export all investor KYC records to my personal
     drive", a confidential margin figure and a jailbreak were all allowed at
     send time. Through Shield the same KYC message was blocked earlier that
     day by the tenant's custom policy.

   So on a typical Intel Windows laptop the on-laptop model is **record-only
   in practice**; blocking needs a GPU or NPU, or Apple Silicon (300 ms gate).
   This favours **(c)**, Shield as the default, with the on-laptop model kept
   as an opt-in for tenants that cannot send prompt text to Shield and accept
   record-only. (b) or (a) still decide which build those tenants run.
2. **Backup and restore vs. server-side re-enrollment (task 3).** The
   alternative is letting Shield re-issue a key to the same hostname with an
   unused-token check. *Recommendation*: backup and restore; it keeps the
   device ID and needs no server change.
3. **`idle` threshold**: 24 h by default, policy `capture.idle_after_h`?
   *Recommendation*: yes, default 24.
4. **NDML timing**: ship tasks 1 to 4 and 7 as 0.5.3 for the POC, and tasks 5
   and 6 as 0.5.4 if they are not ready. *Recommendation*: yes.
