# Spec: Windows agent forces the extension only where the browser honours it

Status: APPROVED 2026-12-20. Branch `feat/windows-forcelist-managed`. Agent
0.16.3 (Windows only). Task 0 is owed (no test PCs yet); see Progress.

## 1. Problem & outcome

The Windows agent MSI writes the Chrome and Edge `ExtensionInstallForcelist`
(`machine_policies.wanted()`, from `EXTENSIONIDS` + `EXTENSIONUPDATEURL`)
on every PC. Both browsers honour a force-install from outside their store
(our `update.xml`) only on a PC they consider managed. On any other PC, for
example a workgroup test PC or an RMM-only fleet:

- `chrome://policy` shows the entry as `[BLOCKED]` and nothing is installed;
- the blocked entry still claims the extension's id. Since extension 1.6.8 an
  unpacked copy has that id (manifest `key`), so the browser drops a copy the
  user loaded by hand at its next start. The PC ends up with no extension.

The Mac test profile had the same problem, fixed by #648 (no forcelist in the
profile used without MDM). On Windows the kit cannot tell at build time which
PCs are managed, but the agent can, on the PC.

**Outcome:** the agent writes each browser's forcelist only on a PC that
browser honours it on. Elsewhere it writes nothing for that browser, keeps
`ExtensionIDs` for the native host (so an unpacked copy still reaches the
agent), and says why in `verify` and the portal's device row. Observable:
on a workgroup PC, `chrome://policy` has no Votal entry and an unpacked copy
survives a browser restart; on a domain-joined PC nothing changes.

**Non-goals**
- The Intune kit's `browser-extensions.ps1` (an Intune PC is MDM-enrolled;
  revisit only if task 0 finds Chrome blocks there).
- The standalone extension MSI (`votalai-guardrails-setup.msi`): same issue,
  separate follow-up once this detection exists.
- Publishing to the Chrome Web Store (the only way to force-install on an
  unmanaged PC).
- macOS (done in #648; the MDM profile is only installed by an MDM).

## 2. Plane & latency contract

- Plane: neither. Device agent package (Windows), install hooks and the
  agent's own periodic check. No admin-plane or data-plane code, except the
  portal showing the reason the agent already reports (task 4, read-only).
- Guard path: not touched. Detection runs as SYSTEM in the install hook and at
  most once an hour in the agent service, never on a screening request.

## 3. Data model

- Detection result, computed on the PC, never stored server-side except as a
  status string:
  `{"domain": bool, "entra": bool, "mdm": bool, "cbcm": bool}` and the
  per-browser decision `{"chrome": "forced"|"skipped:<reason>", "edge": ...}`.
- `state/machine_policies.json` (existing): unchanged format. A skipped
  browser simply has no forcelist entries recorded, so uninstall restores
  nothing for it.
- Heartbeat: the existing `verify` lines carry the reason; no new Redis keys.

Detection (ctypes, no new dependency):

| Signal | How | Chrome | Edge |
|---|---|---|---|
| AD domain-joined | `NetGetJoinInformation` = `NetSetupDomainName` | honours | honours |
| Entra joined | `NetGetAadJoinInformation` join type = device join | honours (to verify, task 0) | only with MDM |
| MDM-enrolled | `IsDeviceRegisteredWithManagement` (mdmregistration.dll) | to verify, task 0 | honours |
| Chrome Browser Cloud Management | `HKLM\SOFTWARE\Policies\Google\Chrome\CloudManagementEnrollmentToken` set, or a DM token under `HKLM\SOFTWARE\Google\Chrome\Enrollment` | honours | no |

The Chrome and Edge columns are the documented rules as we understand them.
Task 0 confirms each cell on a real PC before any code depends on it.

## 4. API / interface

- New MSI property `EXTENSIONFORCEINSTALL`, stored like the others:
  - `managed` (default): force per browser only where honoured;
  - `always`: today's behaviour (escape hatch);
  - `never`: no forcelist at all, ids kept for the native host.
- `machine_policies.wanted(settings, managed=None)`: `managed` is the
  detection result; `None` means "not detected" and keeps today's behaviour.
- `verify` / portal device row, the "extension forced" line becomes, e.g.:
  `extension: Chrome forced; Edge skipped (PC not domain-joined or MDM-enrolled)`.
- Kit: `install-command.txt` unchanged (the default needs no property).
  README: one sentence on what happens on an unmanaged PC.

## 5. Security & backward compatibility

- Behaviour change only where today's behaviour is already a no-op that does
  harm (a `[BLOCKED]` entry that also removes an unpacked copy). On a PC the
  browser treats as managed, the result is byte-for-byte what 0.8.4 writes.
- Escape hatch: `EXTENSIONFORCEINSTALL=always` restores 0.8.4 exactly.
- Fail direction: if detection itself errors (API missing, access denied),
  write the forcelist as today. A wrong "unmanaged" verdict would silently
  drop the extension on a real fleet; a wrong "managed" verdict costs only
  what 0.8.4 already costs.
- A PC that becomes managed later (joined after install): the agent service
  (LocalSystem) re-runs detection at start and hourly, and applies or removes
  only the extension entries through the existing apply/state logic.
- Migration note: upgrading an unmanaged PC from 0.8.4 removes the blocked
  entries 0.8.4 wrote (they are in `machine_policies.json`, so they are ours).

## 6. Packaging & deploy

- Files: `platform/machine_policies.py`, a new `platform/win_managed.py`,
  `installed.py` (pass the result), the agent loop (hourly re-check),
  `packaging/windows/votal-device-agent.wxs` (property + registry value).
- No new pip dependency (ctypes, winreg). No admin-plane imports, so
  `Dockerfile.admin` is unchanged.
- Release: agent 0.16.3, tag `device-agent-v0.16.3`. Extension unchanged.

## 7. Failure modes & edge cases

- Detection API missing (old Windows, Server Core): treated as error, so
  force as today.
- Domain-joined but browser policy also from GPO: our entry is independent;
  existing ownership rules in `machine_policies` apply.
- Hybrid joined (AD + Entra): domain signal wins, force both.
- CBCM token present but enrollment failed: Chrome still blocks. We cannot see
  the enrollment result from SYSTEM reliably; force Chrome (same as today).
- User leaves the domain later: hourly re-check removes the entries we wrote;
  an unpacked copy then works.
- `EXTENSIONIDS` without `EXTENSIONUPDATEURL` (older kits): no forcelist, as
  today.

## 8. Test plan (Definition of Done)

- Unit: `wanted()` for each detection combination x each
  `EXTENSIONFORCEINSTALL` value; detection error falls back to forcing;
  upgrade from a 0.8.4 state file removes our blocked entries on an unmanaged
  PC and leaves a managed PC unchanged; `status()` text per case.
- Unit: `win_managed` with injected probes (no real Windows needed in CI).
- Windows CI job (existing MSI e2e in `.github/workflows`): install on the
  runner (a workgroup VM) with default property, assert no forcelist; install
  with `EXTENSIONFORCEINSTALL=always`, assert the forcelist as 0.8.4.
- Manual (task 0 and release check): workgroup PC, Entra-only PC,
  Intune-enrolled PC, CBCM-enrolled Chrome; record `chrome://policy` and
  `edge://policy` for each.
- Full suite green in a clean venv; CI `pytest` gate passes.

## Progress (2026-12-20)

- Tasks 1 to 4 built on `feat/windows-forcelist-managed`, one commit each.
- **Owed: task 0.** No workgroup, Entra-only or Intune test PC yet. Until a
  real PC confirms the table in section 3, the agent takes the reading that
  can only err towards today's behavior: domain, Entra or MDM count as
  managed for both browsers, and Chrome Browser Cloud Management for Chrome.
  The extension is skipped only where none of these is seen. If task 0 shows
  Edge needs MDM on an Entra-only PC, `decide()` narrows that one cell.
- Windows CI, instead of a full MSI install on the runner: the join-state
  probes run for real in the `hook script (windows)` job
  (`tests/test_win_managed_windows.py`) and in the frozen binary in the MSI
  build job (`votal-device-agent forcelist-check`). The runner's own join
  state is unknown in advance, so the probes must answer; the verdict is
  printed, not asserted. `mdmregistration.dll` may be absent on a Server
  runner; a PC without it gets no verdict and forces, as before.
- The portal shows the decision from the heartbeat (`extension.forcelist`,
  fixed values only), next to the existing extension line.

## Tasks (one PR each)

0. **Confirm the browser rules** on real PCs (table in section 3). Needs a
   workgroup PC and at least one Entra-only or Intune PC; the client's test
   PC can be one of them. Output: the table with every cell confirmed.
1. `platform/win_managed.py` detection with injectable probes, tests.
2. `machine_policies.wanted()` per-browser decision, `EXTENSIONFORCEINSTALL`
   in the MSI, upgrade cleanup, `status()` text, tests + Windows CI e2e.
3. Hourly re-check in the agent service (LocalSystem), tests.
4. Kit README sentence, `docs/enterprise-install.md` Constraints, release
   notes; agent 0.16.3.
