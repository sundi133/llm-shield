---
title: "Spec: Device agent 0.7.4: a log that explains outages, and connections that survive a dead address"
layout: default
nav_exclude: true
permalink: /specs/device-agent-074-diagnostics/
description: Timestamps on every agent log line, a log line for every failed connection to an AI site, Windows startup crashes written to agent.log, Happy Eyeballs for the agent's upstream connections, and terminal coverage that no longer needs 50 OS roots.
---

# Spec: Device agent 0.7.4: a log that explains outages, and connections that survive a dead address

> Status: **APPROVED 2026-12-04** (user: "approved, build it and release 0.7.4"). Plane: the **device agent**
> package only; the rollout kits pin the new version.

## 1. Problem & outcome

**Found at a customer site (Windows, FortiGate SSL inspection plus Forcepoint
DLP endpoint, agent 0.7.3, 2026-12-04).** 0.7.3 fixed the certificate 502s:
the customer's agent.log shows `upstream trust (system): 49 OS roots` and about
40 blocks on chatgpt.com, claude.ai, DeepSeek and Codex. Three problems were
left that the log could not explain:

1. **A 502 for 30 minutes**, then it cleared by itself:
   `502 Bad Gateway [WinError 121] The semaphore timeout period has expired`.
   That is a TCP connect timeout from the agent to chatgpt.com. The agent logs
   nothing when an upstream connection fails, and its log lines have **no
   timestamps**, so we cannot tell when it happened, to which IP, or whether
   Shield calls failed at the same moment (the log has two
   `shield_timeout: The read operation timed out` lines just before a restart).
2. **Event 7024 crashes** ("terminated with service-specific error
   %%536870913", that is 0x20000001, pywin32's code for an exception out of
   `SvcDoRun`) six times in 25 minutes. pywin32 writes the traceback to the
   Application event log, not to agent.log, so the log we were sent has none.
3. **Terminal coverage skipped:** `the OS trust store exported 49 roots (fewer
   than 50): CA bundle variables not set`. Windows downloads roots on demand,
   so a managed laptop's `LocalMachine\Root` often holds fewer than 50. The
   same wrong minimum was removed from the proxy's upstream trust in 0.7.2.

One likely cause of (1) is in our agent: mitmproxy connects with
`asyncio.open_connection(host, port)`, which tries the resolved addresses one
at a time and waits about 21 s (Windows) on each dead one. Chrome races IPv4
and IPv6 (Happy Eyeballs) and skips a dead address in 300 ms, so a dead route
that Chrome never notices stalls every request through the agent.

**Outcome**

- Every line the agent writes to its log starts with a local timestamp with
  offset: `2026-12-04T12:15:23+05:30 votal-device-agent: ...`.
- A failed connection to an AI site is logged:
  `upstream connect failed: chatgpt.com:443 (104.18.32.47) after 21.0 s:
  [WinError 121] ...`, at most once per host per minute with a count of the
  ones not written.
- A Windows startup crash writes its traceback to agent.log before the
  service exits (pywin32 still reports it to the event log as today).
- The agent's upstream connections use Happy Eyeballs (250 ms, interleaved
  address families), so one dead address costs 250 ms, not 21 s.
- Terminal coverage builds its CA bundle from certifi's roots, the OS roots
  and the device CA, with no minimum, like upstream trust since 0.7.2.

**Non-goals**

- Finding the root cause of the customer's 30-minute stall. This spec makes
  the next occurrence explain itself; the Forcepoint exclusion for
  `votal-device-agent.exe` is a customer action, documented in the runbook.
- A friendlier 502 page, or falling back to DIRECT on an upstream failure
  (the browser has already chosen the proxy; the agent cannot redirect it).
- Fewer `shield_no_turn` lines: already capped at 120 an hour
  (`NO_TURN_LOG_PER_HOUR`).
- Log rotation on macOS (launchd owns the file).

## 2. Plane & latency contract

Device agent only. Off the Shield guard path (`/guardrails/*`, `cap/mint`,
`tools/call` are not touched). On the laptop:

- timestamps: one `strftime` per log line;
- connect-failure logging: runs only on a failed connection;
- Happy Eyeballs: no cost when the first address answers within 250 ms; a
  faster connection when it does not.

## 3. Data model

None persisted. In memory: per-host `(last_logged, suppressed_count)` for the
connect-failure log, bounded to 256 hosts (oldest dropped).

## 4. Interface

Log format only; `status` and the loopback API are unchanged.

| Line | When |
|---|---|
| `<ts> votal-device-agent: ...` | every line, both OSes |
| `<ts> votal-device-agent: upstream connect failed: <host>:<port> (<addresses>) after <s> s: <error>[; <n> more since <time>]`, where `<addresses>` is the peer, else up to 4 addresses the host resolves to, else `unresolved` | a failed connection to an AI host |
| `<ts> votal-device-agent: service crashed: <exception>` followed by the traceback | Windows, an exception out of the service body |

## 5. Security & backward compatibility

- No setting changes, no new defaults to opt into, no escape hatch needed:
  the log gains a prefix and lines; Happy Eyeballs only changes the order and
  timing of connection attempts to the same resolved addresses.
- The log still holds no prompt text. The new line holds a host, a port, an
  IP and an OS error message.
- Anyone parsing agent.log by line start must allow the timestamp prefix
  (Votal tooling: none; the runbook's `Select-String` and `grep` examples
  match mid-line and keep working).
- Terminal bundle: still only set when it contains a full root set. certifi
  is bundled in every build, so the bundle always does; if certifi is
  missing and the OS export is empty, the replacing variables are not set
  (today's behaviour for a failed export).

## 6. Packaging & deploy

Agent 0.7.4: `_version.py`; `core/dlp/kits.py` `DEFAULT_AGENT_VERSION`. No new
dependencies (certifi and mitmproxy are already bundled). Tag
`device-agent-v0.7.4`; the release workflow builds the msi and pkg. Runbook:
where the Windows log is, how to read the new lines, and the Forcepoint
exclusion.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| A mitmproxy upgrade stops calling `asyncio.open_connection` in `mitmproxy.proxy.server` | the Happy Eyeballs shim is not installed and the agent logs once that it is off; a test fails on the pinned range so we notice before release |
| Only one address resolves | same as today |
| All addresses dead | the error after the last attempt is logged; the browser gets the same 502 |
| A connection failure flood (network down) | one line per host per minute, plus the suppressed count on the next line |
| A non-AI host (blocked host refused by the proxy) | not logged as a connect failure (no upstream connection is made) |
| Log write fails | ignored, as today (`open_service_log` falls back to no log) |
| An exception before the log is opened (Windows) | pywin32's event log entry only, as today |
| Clock change while running | timestamps follow the clock; nothing depends on them |

## 8. Test plan

`tests/test_device_agent_074_diagnostics.py`:

- the timestamping writer prefixes every line (also several lines in one
  `write`, and partial lines across writes), passes through `flush`, and the
  service entry installs it on both OSes;
- `server_connect_error` writes one line for an AI host with host, IP, time
  and error; a second failure within a minute is counted, not written; the
  next line after the minute carries the count;
- Happy Eyeballs, real sockets: `getaddrinfo` patched to return a dead
  address (192.0.2.1, TEST-NET-1) first and a local listener second; through
  the shim the connection succeeds in under 2 s (the plain call waits for the
  dead address); the shim is installed on the pinned mitmproxy, and a guard
  test fails if `mitmproxy.proxy.server` no longer calls
  `asyncio.open_connection`;
- the Windows service body logs a traceback to the log and re-raises
  (pywin32 stubbed);
- terminal coverage: 49 OS roots plus certifi gives a bundle and sets the
  replacing variables; an empty export plus certifi gives a bundle; no
  certifi and an empty export sets none; the device CA is always in the
  bundle.

Full suite green in a clean venv; CI `pytest` gate passes. Manual: Mac
install shows timestamped lines; the customer's Windows laptop shows them in
`C:\ProgramData\Votal\DeviceAgent\logs\agent.log`.

## 9. Tasks (one branch, one commit each)

1. Timestamped log lines (both OSes) and the Windows crash traceback in
   agent.log.
2. Upstream connect-failure log line (rate-limited).
3. Happy Eyeballs shim for the agent's upstream connections.
4. Terminal coverage bundle from certifi plus OS roots, no minimum.
5. 0.7.4 version, kits pin, runbook section.
