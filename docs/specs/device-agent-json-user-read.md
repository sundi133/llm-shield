# Spec: agent.json stays readable by the browser host on Windows (agent 0.16.1)

Status: proposed 2026-12-18. Follows `docs/specs/browser-exception-agent-identity.md` (option A, agent 0.16.0).

## 1. Problem & outcome

**Reported.** On a Windows laptop with agent 0.16.0 and the Votal extension, a prompt approved through the extension's **Request exception** is still blocked by the agent's proxy. The person has to ask twice: once as their user (the extension), once as the laptop (the agent's own exception page).

**Root cause (reproduced on a 0.16.0 laptop, 2026-12-18).**

1. Chrome and Edge start the native host (`votal-native-host.cmd` → `native-host`) as the **signed-in user**, not as SYSTEM.
2. The host's `hello` reads `agent.json` for the state folder and port, then `local_secret` (`native_host.answer`).
3. `install-hooks` locks the state folder to SYSTEM and Administrators (`icacls /inheritance:r`, `installed.py:73`) and then grants Users read on `agent.json` (`installed.py:75`). At that moment the host works.
4. On **every service start**, `build_agent` rewrites `agent.json` from the MDM settings (`installed.py:170` → `managed.write_agent_json`). `write_agent_json` replaces the file with a new one (`os.replace`). On Windows the new file gets only the folder's inheritable ACEs, SYSTEM and Administrators. `os.chmod(tmp, 0o644)` does nothing to Windows ACLs.
5. From then on the host answers `{"ok": false, "error": "agent not installed or not started: PermissionError"}`. The extension falls back to Shield directly as the user (`X-Agent-Key: <user>`). The approval is bound to that user, and the proxy, checking as `device:{device_id}`, blocks the same send.

The service starts right after every install, so on Windows this applies to every laptop from its first start. #708 (0.16.0) registered the host for Votal's extension whatever the MDM said, which fixed a different cause; on a laptop already registered it changes nothing.

Evidence from the laptop:
- `verify`: "browser extension host ... no extension has said hello since the agent started".
- Native host run as the user: `PermissionError`. `agent.json` not readable by a standard user; `local_secret` readable (`local_api.py:108` grants it on each write).
- Portal: requests from the extension show the user (`RakeshKariya`), the agent's show `device:dev_…`.
- After `icacls agent.json /grant *S-1-5-32-545:R` and an extension reload, the host returns the port, the request shows `device:dev_…`, and one approval covers both checks (agent log `shield_ok block` then `shield_ok pass`).

**Outcome.** After any number of service restarts, a standard user can read `agent.json`, the extension reaches the agent, and one approval covers the extension's and the agent's check of the same send.

**Non-goals**
- The direct-to-Shield fallback when the agent is stopped (spec option B, not chosen).
- Moving the port out of `agent.json` or changing the native host protocol.
- Other findings from the same test, each its own task: the audit log corrupted by concurrent writers and a bad line crashing the service; fail-open on a Shield timeout in enforce mode; `verify` reporting "no device key yet" when run as Administrator; MSI upgrade error 2613.

## 2. Plane & latency contract

- Device agent only (`packages/votal-device-agent`). No Shield data-plane or admin-plane change.
- Off the hot path, no guarded-traffic impact: nothing on `/guardrails/*`, `cap/mint` or `tools/call` changes. The agent runs one extra `icacls` when it writes `agent.json`, which happens at service start and at install, never per request.

## 3. Data model

- No Redis keys, no Shield state.
- Laptop file: `%ProgramData%\Votal\DeviceAgent\state\agent.json`. Contents unchanged. ACL after every write: the folder's inherited SYSTEM and Administrators full control, plus an explicit `BUILTIN\Users` (`S-1-5-32-545`) read.
- `agent.json` holds no secret (the enrollment token is not copied into it; `write_agent_json` docstring). Users already read it right after install today.

## 4. API / interface

- `managed.write_agent_json(m, p, os_name="", run=None)`: new optional `run` (the `platform.Run` callable, default `platform.run`). When `os_name == "windows"`, after the atomic replace it runs `icacls <agent.json> /grant *S-1-5-32-545:R`.
- `installed.build_agent` passes its `run` through. `installed.install_hooks` keeps its own grant after locking the folder (unchanged order, harmless repeat).
- No CLI, endpoint, MSI property or registry change.

## 5. Security & backward compatibility

- Restores the access the installer already grants: Users read on one file with no secret in it. The state folder lock, the device key (SYSTEM only), the CA key and the audit log are unchanged.
- No default changes for customers, no flag: this is a bug fix. Nothing to migrate: the next service start after the upgrade fixes the ACL.
- macOS and other systems: unchanged (`os_name != "windows"`, no call).

## 6. Packaging & deploy

- No new module, no new dependency, no admin-plane import, no `Dockerfile.admin` change.
- Version 0.16.1: `votal_device_agent/_version.py` and `core/dlp/kits.py` `DEFAULT_AGENT_VERSION` together (`tests/test_device_agent_053.py` checks they match).
- Release: the usual `device-agent-v0.16.1` tag builds the MSI and pkg. Rollout kits pin the installer by `DEFAULT_AGENT_VERSION`, so publish the release before deploying the admin image that carries the new default.
- Laptops already on 0.16.0, until they upgrade: run `icacls "%ProgramData%\Votal\DeviceAgent\state\agent.json" /grant *S-1-5-32-545:R` as Administrator after each service start (runbook entry).

## 7. Failure modes & edge cases

- `icacls` missing or failing: `platform.run` returns an error tuple and never raises. The agent starts as before and the host stays unreadable, as today. `verify` already reports "no extension has said hello".
- Running as a non-Windows dev build with `os_name` empty: no call (unchanged).
- `write_agent_json` raising `ManagedError` before the write: no grant needed, the last good file keeps its ACL.
- Concurrency: the service writes `agent.json` once per start. `install-hooks` and the service start run in sequence in the MSI (`InstallHooks` before `StartServices`).
- Fail-open vs fail-closed: unchanged. This only decides whether the extension can reach the agent; it does not change any verdict.

## 8. Test plan (Definition of Done)

- `write_agent_json` with `os_name="windows"` and a recorder: exactly one `icacls <config> /grant *S-1-5-32-545:R`, after the file is in place.
- `write_agent_json` with `os_name="macos"` and `""`: no `icacls`.
- Regression for the incident: `build_agent("windows", p, run=rec)` with MDM settings present grants Users read on `agent.json` (the service-start rewrite).
- `install_hooks` on Windows: the state-folder lock still removes inheritance and gives Users only `RX` on the folder, and Users read is granted on `agent.json`. The existing test is updated to find the folder lock among the `icacls` calls, not by position.
- Version tests stay green (`_version.py` equals `kits.DEFAULT_AGENT_VERSION`).
- Full suite `python -m pytest tests -q` green in a clean venv; CI `pytest` gate passes.
- Manual, on a Windows laptop: install 0.16.1, restart the service, run the native host as the signed-in user → `{"ok": true, "port": ...}`; `verify` shows an extension hello after Chrome loads; a browser exception is asked once and the request shows `device:dev_…`.

## Tasks

1. This PR: the fix in `write_agent_json`, `build_agent` passing `run`, tests, version 0.16.1, runbook note.
2. After merge: tag `device-agent-v0.16.1`, then deploy the admin image with the new kit default.
