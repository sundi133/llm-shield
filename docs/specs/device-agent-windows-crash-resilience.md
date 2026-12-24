# Spec: a Windows agent that crashes never takes the laptop's tools with it (agent 0.18.2)

Status: approved 2026-12-24, implemented in the same PR. Follows `docs/specs/device-agent-audit-fork.md` (0.16.2) and `docs/specs/device-kit-firefox-terminal.md` (terminal coverage).

## 1. Problem & outcome

**Reported (2026-12-24, laptop Rakesh-Kariya, agent 0.16.0, fleet rk-internal).** After a reboot for a Dell update, `VotalDeviceAgent` crashed at every start, and Claude Code, Cursor, Codex, Gemini CLI and git could not connect until the user removed the agent's proxy variables by hand with admin rights.

**Root cause, from the laptop.**

1. 2026-12-22 09:35:53: two decisions recorded at once both took seq 5632 and tore each other's line in `state\audit\pending.jsonl` (line 5778 starts mid-record; 5 more fragments at lines 6871 to 6875). This is the fork 0.16.2 fixed (#715).
2. For 2 days the periodic sync caught the `JSONDecodeError` from `push_audit` and carried on. Uploads stopped at seq 5630; nothing reported it.
3. At the next service start, `run_installed` calls `agent.sync_once()` with no try (`installed.py:348`). The same error now ended `SvcDoRun`, and the service stopped. The MSI sets no failure actions, so Windows never restarted it. Log: `service crashed: JSONDecodeError('Extra data: line 1 column 6 (char 5)')` at 06:01, 09:21, 09:29, 09:52.
4. Terminal coverage (`TERMINALCOVERAGE=1`) had written `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and `NODE_USE_ENV_PROXY=1` as machine environment variables (`terminal.apply_windows`). They are removed only after `done.wait()` returns on a clean stop (`installed.py:353`). After the crash every new process sent its traffic to `127.0.0.1:47824`, where nothing listened. Browsers kept working because the PAC ends in `; DIRECT`. The macOS and Linux shell blocks probe the port first (`nc -z`); Windows has no such guard.

Main (0.18.1) fixes step 1 and makes this exact line harmless (`AuditLog.records` skips unreadable lines; `heal_fork` sets the log aside). Steps 3 and 4 are unchanged: any other exception in the first sync, or any crash at all, reproduces the outage.

A fifth case found while reading the code: `_terminal_coverage` uses `agent.proxy_port or agent.cfg.proxy_port`. When the proxy fails to start (`proxy_port = None`, `agent.py:983`), the variables are still set, to a port nothing listens on.

**Outcome.**
- An exception in any part of the first sync is logged and the service keeps running.
- If the service ends abnormally, the machine proxy variables the agent set are removed before the process exits.
- The variables are set only while the agent's proxy answers on its port, and removed within about a minute after it stops answering while the service runs.
- If the service process still dies, Windows restarts it after 5 s, 30 s, then 60 s.

**Non-goals (follow-up spec)**
- A watchdog outside the process for hard kills and power loss (scheduled task that removes the variables when the service is not running). This spec cannot cover a process that is killed; it covers exceptions, failed proxy starts and proxy deaths while the service lives.
- Audit backlog and last sync error in the heartbeat and the portal.
- Any change to macOS or Linux (their shell blocks already probe the port), to the PAC, or to the audit chain format.

## 2. Plane & latency contract

- Device agent only (`packages/votal-device-agent`) and its Windows MSI. No Shield data-plane or admin-plane change.
- Off the hot path, no guarded-traffic impact: nothing on `/guardrails/*`, `cap/mint` or `tools/call` changes, and nothing runs per proxied request. The new work is one loopback TCP connect per minute in the service's main thread.

## 3. Data model

- No Redis keys, no Shield state.
- Laptop state unchanged: the machine variables under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` and the ownership record `trust\terminal-owned.json` (`terminal.OWNED`, beside the state folder), exactly as today. A variable is only ever removed while it still holds the value the agent wrote (`clear_windows`), so a value an admin set is never touched.
- Service configuration (SCM, set by the MSI): failure actions restart / restart / restart with delays 5000, 30000, 60000 ms; failure count reset after 86400 s; failure actions also on a non-crash stop with an error exit (`FailureActionsWhen`).

## 4. API / interface

No new endpoints or CLI commands. Code changes:

1. **`installed.run_installed`.** The first `agent.sync_once()` goes in `try / except Exception`, logged as `votal-device-agent: first sync failed: <type>: <message>; continuing` (one line, message trimmed to 300 characters). `agent.start()` and the periodic loop run as before, so the next sync is retried on the normal schedule.
2. **`installed._terminal_coverage`.** On Windows it uses the port the proxy actually listens on, `agent.proxy_port`, never `cfg.proxy_port`. When coverage is on but `proxy_port` is `None`, or `terminal.port_answers(port)` is false, it calls `terminal.remove` instead of `apply` and logs `terminal coverage held back: the proxy is not listening`. macOS and Linux are unchanged: their shell blocks probe the port themselves, and keeping the configured port there lets a proxy that starts later be used without a rewrite.
3. **`terminal.port_answers(port, timeout=1.0) -> bool`.** A loopback `socket.create_connection(("127.0.0.1", port), timeout)`, closed at once. Never raises.
4. **The wait in `run_installed`** becomes `while not done.wait(TERMINAL_RECHECK_S): _recheck_terminal(...)` with `TERMINAL_RECHECK_S = 60`, Windows and coverage on only. `_recheck_terminal` changes state only on a transition: port answers and variables not applied → `apply`; port silent and applied → `remove`. It does not re-export the OS trust store on every pass. `apply_windows` calls `broadcast` only when a value changed.
5. **`winservice.SvcDoRun`.** In the existing `except BaseException` before `raise`: call `terminal.remove(os_paths("windows"), "windows")` inside its own `try / except Exception: pass`, then `logstamp.log_crash(e)` and re-raise as today.
6. **MSI (`votal-device-agent.wxs`).** Inside `ServiceInstall Id="AgentSvc"`, the WiX v4+ core elements (no new extension):
   ```xml
   <ServiceConfig FailureActionsWhen="failedToStopOrReturnedError" />
   <ServiceConfigFailureActions ResetPeriod="86400">
     <Failure Action="restartService" Delay="5000" />
     <Failure Action="restartService" Delay="30000" />
     <Failure Action="restartService" Delay="60000" />
   </ServiceConfigFailureActions>
   ```
   `FailureActionsWhen` matters: an exception in `SvcDoRun` makes pywin32 report a stop with a service-specific error (Event 7024), not a process crash, and Windows runs failure actions for that only with this flag. `build_msi.ps1` is unchanged (core schema); the installers workflow builds the MSI on this PR. If the WiX build rejects the elements, fall back to a deferred custom action running `sc.exe failure VotalDeviceAgent reset= 86400 actions= restart/5000/restart/30000/restart/60000` and `sc.exe failureflag VotalDeviceAgent 1`; the test in §8 checks the intent either way.
7. `_version.py` and `core/dlp/kits.py` `DEFAULT_AGENT_VERSION` 0.18.1 → 0.18.2 (a test holds them equal); a runbook section in `docs/device-dlp-runbook.md` with the recovery steps for laptops on older agents.

## 5. Security & backward compatibility

- Default behavior changes in one way only: a service that hit an error at start keeps running instead of stopping. That is the documented intent ("the agent keeps enforcing whatever sync does", `agent.py`) and the RCA's fix, so there is no escape-hatch flag. Enforcement is unchanged; the decision engine and the bundle on disk are what they were.
- Terminal coverage still fails open, as its spec says ("terminals fail open"): when the proxy is down, terminals go direct and are not inspected, exactly as today on a clean stop. What changes is that this now also holds after a crash or a failed proxy start, instead of breaking the terminals.
- A user cannot use this to turn coverage off: removing the variables needs the proxy to be down, and the agent is a SYSTEM service the user cannot stop. An admin who can stop the service can already remove the variables today.
- Service restarts cap at 3 in 24 h by the reset period; a crash loop does not spin the CPU.
- Existing installs get the failure actions at the upgrade to 0.18.2 (`OnReinstall`/major upgrade reinstalls the service). Laptops already crash-looping on 0.16.0 or 0.16.1 recover by upgrading; the runbook gives the manual steps for the meantime.

## 6. Packaging & deploy

- No admin-plane import: `Dockerfile.admin` unchanged.
- No new pip dependency (`socket` is stdlib).
- MSI: WiX core elements only; no new `-ext`. Rebuild the Windows MSI and the macOS / Linux packages with the new version (shared Python code, no behavior change there because the recheck and crash cleanup are Windows only).
- Rollout: publish 0.18.2; Intune, Kaseya and JumpCloud kits set it as the minimum Windows version and supersede 0.16.0 / 0.16.1.

## 7. Failure modes & edge cases

| Case | Behavior |
| --- | --- |
| First sync raises (audit, bundle, CA, heartbeat, anything) | Logged, service continues, periodic sync retries in `sync_every_s` |
| First sync raises `BaseException` (KeyboardInterrupt, SystemExit) | Not caught: those are a stop request, not an error |
| Proxy fails to start (port taken, no CA yet, mitmproxy missing) | Variables not set; existing ones of ours removed; `heal_proxy` keeps retrying; next recheck after it answers sets them |
| Proxy dies while the service runs | Within 60 s the recheck removes the variables; `heal_proxy` restarts the proxy; the following recheck sets them again |
| Port answers but it is not our proxy (another program took 47824) | Treated as answering. Same as today; out of scope |
| Service crashes (exception) | Variables removed in `SvcDoRun` before exit, then SCM restart after 5 s |
| Variable cleanup itself fails (registry error) | Swallowed; crash is still logged and re-raised; SCM still restarts |
| Process killed, power cut | Not covered (follow-up watchdog). Variables stay until the service starts again, which SCM recovery now does within seconds of the next boot or crash |
| Admin set HTTP(S)_PROXY themselves | Never overwritten or removed (unchanged `terminal-owned.json` rule) |
| Coverage off in MDM | No recheck loop; `remove` at start as today |
| Repeated crash at start (a new, unknown bug) | 3 restarts, then stopped until the 24 h reset, and the variables are not left behind |
| Recheck flapping (port slow to answer) | 1 s connect timeout; state changes only on a transition; `broadcast` only on change |

## 8. Test plan (Definition of Done)

New `tests/test_device_agent_crash_resilience.py`:

1. `run_installed` with an agent whose `sync_once` raises `ValueError` (and, separately, `json.JSONDecodeError`): `agent.start()` is still called, the log line is printed, the function returns normally when `done` is set.
2. `run_installed` with a torn line in a real `pending.jsonl` (the RCA's fragment `b'ow"}\r'`): the service starts (regression guard for the incident end to end with the real `AuditLog`).
3. `_terminal_coverage` with `agent.proxy_port = None` and coverage on: `terminal.remove` called, `apply` not called, `cfg.proxy_port` never used.
4. `_terminal_coverage` with a port that does not answer (closed ephemeral port): remove, not apply. With a listening socket: apply.
5. `terminal.port_answers`: true for a listening socket, false for a closed port, false on timeout, never raises.
6. `_recheck_terminal` transitions with a fake `WinEnv`: up → set once; still up → no write, no broadcast; down → removed; a foreign value is never removed.
7. `apply_windows` broadcasts only when a value changed.
8. `SvcDoRun` crash path (pywin32 modules faked as in the existing Windows tests): `terminal.remove` called before the exception propagates; a `remove` that raises does not mask the original exception.
9. MSI guard: parse `votal-device-agent.wxs` and assert `ServiceInstall Id="AgentSvc"` carries three `restartService` failures with delays 5000 / 30000 / 60000 and `ResetPeriod="86400"` (or the `sc.exe failure` custom action, if that fallback is taken).
10. Existing suites unchanged: `tests/test_device_agent*.py`, terminal coverage tests.
11. Full suite `python -m pytest tests -q` green in a clean venv; CI `pytest` gate passes.
12. Manual on a Windows laptop before release: corrupt one line of `pending.jsonl` on 0.18.2 and reboot → service runs, git works; `Stop-Process` the proxy thread's port holder → variables gone within 60 s, back after `heal_proxy`; `sc qfailure VotalDeviceAgent` shows the three restarts.

## Tasks (one PR, reviewed as one change)

1. Guard the first sync (`installed.py`) + tests 1-2.
2. Terminal coverage follows the live proxy: `port_answers`, `_terminal_coverage` fix, `_recheck_terminal`, broadcast-on-change, crash cleanup in `SvcDoRun` + tests 3-8.
3. MSI failure actions + test 9; version 0.18.2; runbook section.
