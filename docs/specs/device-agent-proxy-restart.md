---
title: "Spec: Device agent proxy restarts never leave the laptop uninspected"
layout: default
nav_exclude: true
permalink: /specs/device-agent-proxy-restart/
description: When the device agent restarts its local proxy (certificate renewal or rotation), it frees the port first, retries a failed start, and restarts a proxy that is not listening, so AI traffic is never left going direct and uninspected.
---

# Spec: Device agent proxy restarts never leave the laptop uninspected

> Status: **APPROVED 2026-12-03** (user: "yes fix the proxy restart bug,
> release 0.7.3"). Plane: the **device agent** package only; the rollout
> kits pin the new version.

## 1. Problem & outcome

**Found on a Mac (agent 0.7.2, 2026-12-03).** Port 47824 was not listening
while `status` said `state: ok` and `proxy_port: 47824`. The log:

```
votal-device-agent: running, loopback API 127.0.0.1:47823, state ok
votal-device-agent: upstream trust (system): 85 OS roots with the bundled roots
Error logged during startup, exiting...
```

The agent restarts its mitmproxy proxy when its CA changes: the tenant
intermediate is renewed (Macs, daily) or the device CA is rotated (Windows,
when the policy adds an AI host). Two bugs made every restart fail:

1. `LocalProxy.stop()` only scheduled the shutdown and returned, so the new
   proxy started while the old one still held the port.
2. mitmproxy's shutdown never closes its listening socket. Even after the old
   thread ended, the port stayed taken (confirmed by a test).

The new proxy failed to bind, mitmproxy exited, and the sync loop swallowed
the exception. The PAC file still pointed at the dead port with `DIRECT` as
fallback (fail_mode allow), so browsers and apps went straight to AI sites,
uninspected, until the agent was restarted. Nothing reported it.

**Outcome**

- `stop()` closes the listening socket, shuts mitmproxy down and waits for its
  thread, so the port is free when it returns.
- A restart retries a failed start (4 tries, 1 s, 2 s, 3 s apart).
- Every minute (with the capture check) the agent restarts a proxy that
  should run but is not listening; a failed start at service start is retried
  the same way instead of being lost.
- `status` reports `capture.proxy_running` and `capture.proxy_error`; the log
  says when the proxy was restarted and why.

**Non-goals:** a heartbeat field for the proxy state (Shield's portal does not
read one yet); changing fail_mode or the PAC fallback.

## 2. Plane & latency contract

Device agent only. Off the guard path. The heal check is a thread liveness
test once a minute; a restart happens only when the CA changes or the proxy is
down.

## 3. Data model

None. In memory: `proxy_error` (why the proxy is not running when it should).

## 4. Interface

`votal-device-agent status`: `capture.proxy_running` (bool) and
`capture.proxy_error` (string, empty when fine). Log lines:
`proxy restarted on <port> (<why>)`, `proxy restart failed (...)`.

## 5. Security & backward compatibility

Closes a silent bypass: after a failed restart, AI traffic went uninspected.
No setting changes; no escape hatch needed (nothing new is enforced, the proxy
just keeps running). Status gains two keys; existing keys are unchanged.

## 6. Packaging & deploy

Agent 0.7.3; `core/dlp/kits.py` pins it. Tag `device-agent-v0.7.3`.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Old proxy does not stop within 10 s | logged, the new start is attempted anyway, then retried |
| Port still taken after 4 tries | `proxy_error` set, retried every minute |
| mitmproxy thread ends on its own | restarted within a minute |
| Proxy never started (no mitmproxy, no tenant CA yet) | left alone |
| Agent shutting down | no heal |
| Sync loop and capture loop restart at once | one lock, one restart at a time |

## 8. Test plan

`tests/test_device_agent_proxy_restart.py`:

- real mitmproxy: stop, then a new proxy binds the same port (failed before
  the fix: `[Errno 48] address already in use`); a taken port fails the start
  loudly;
- restart retries a failed start; a restart that keeps failing is reported in
  `status` and healed by the next capture check;
- heal restarts a proxy whose thread ended, and leaves alone a proxy that
  never started, `capture: off`, and a stopping agent;
- CA rotation goes through the retrying restart.

Full suite green in a clean venv; CI `pytest` gate passes.
