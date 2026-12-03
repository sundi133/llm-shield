---
title: "Spec: Device agent trusts the OS root store upstream by default"
layout: default
nav_exclude: true
permalink: /specs/device-agent-upstream-trust-default/
description: The device agent's local proxy verifies AI sites against the OS root store plus its bundled roots, so a firewall or VPN that inspects TLS (FortiGate, Zscaler, Netskope, Forcepoint) no longer turns every AI site into a 502.
---

# Spec: Device agent trusts the OS root store upstream by default

> Status: **APPROVED 2026-12-03** (user: "yes write the spec and build it").
> Planes: the **device agent** package only. Nothing in the data plane or the
> admin plane changes, apart from the rollout kits pinning the new version.
> Follows [device-agent-vpn-validation](/specs/device-agent-vpn-validation/)
> (R5), which added `UpstreamTrust` and `UpstreamCA` as opt-in settings.

## 1. Problem & outcome

**Incident (customer site, 2026-12-03).** The site turned on SSL inspection
on a FortiGate (issuer `FG200FT923908558`, O=Fortinet; set up alongside
Forcepoint DLP). From then on, every AI site behind the device agent showed:

```
502 Bad Gateway
Certificate verify failed: self-signed certificate in certificate chain
```

The browser is fine: it trusts the Votal device CA, and it trusts the Fortinet
root, which the customer put in the Windows machine store. The failure is the
agent's own upstream connection. The local proxy (mitmproxy) verifies
upstream certificates against its bundled roots (certifi) only, which do not
hold the Fortinet root. Sites the agent does not intercept pass straight
through and keep working, so only AI sites break.

`UpstreamTrust=system` exists to fix exactly this, but:

1. it is off by default, so every customer with TLS inspection hits the
   outage first and needs a support call to find the setting;
2. it replaces the bundled roots with the OS export and is ignored when the
   export holds fewer than 50 roots. Windows keeps only a small set of roots
   locally and fetches the rest on demand, so a real machine store can be
   under 50, and the setting then does nothing;
3. the 502 says "self-signed certificate" and nothing in Telemetry or the
   agent log says that the network is re-signing traffic or which setting
   fixes it.

**Outcome**

- With no setting, the agent verifies upstream against **the OS root store
  plus its bundled roots** on Windows and macOS. A firewall, VPN or DLP
  product that inspects TLS, whose root the OS already trusts for the
  browsers, no longer breaks AI sites.
- `UpstreamTrust=system` means the same union (bundled + OS), with no
  minimum root count. `UpstreamCA` is added on top of whatever is in use.
- `UpstreamTrust=bundled` restores the old behaviour (bundled roots only):
  the escape hatch.
- When an upstream certificate still fails to verify on an AI host, the
  agent records a note for that host (at most once an hour) naming the issuer
  it was shown and the setting that fixes it, so Telemetry and the agent log
  show the cause.

**Non-goals**

- Trusting certificates in a user's own store (`CurrentUser\Root`, a login
  keychain). The agent runs as SYSTEM / root; a root put only in one user's
  store still needs `UpstreamCA`.
- Re-reading the OS store while the agent runs. A root added after start
  applies at the next agent start (as today).
- Linux. The export there returns nothing, so the agent keeps its bundled
  roots.
- Changing the 502 page mitmproxy serves.

## 2. Plane & latency contract

- Device agent only (`packages/votal-device-agent`). `core/dlp/kits.py`
  changes its pinned version string only.
- Off the guard path: no change to `/guardrails/*`, `cap/mint` or
  `tools/call`. On the laptop, the OS export runs once when the local proxy
  starts (a `security` or PowerShell call, under a second), never per
  request. Verifying against a larger root set adds no measurable time per
  connection.

## 3. Data model

No Redis keys. On the laptop, `state/upstream-ca.pem` (already written when
`UpstreamTrust` or `UpstreamCA` is set) is now written by default: the
bundled roots, then the OS roots not already in it, then the `UpstreamCA`
certificates. Rewritten atomically on every proxy start.

## 4. Interface

Managed setting `UpstreamTrust` (MDM / registry
`HKLM\SOFTWARE\Policies\Votal\DeviceAgent`), `agent.json` key
`upstream_trust`:

| Value | Before (0.7.1) | After (0.7.2) |
|---|---|---|
| unset / empty | bundled roots only | **bundled + OS roots** (Windows, macOS) |
| `system` | OS roots only, ignored under 50 roots | bundled + OS roots, no minimum |
| `bundled` | (invalid) | bundled roots only: the old default |

`UpstreamCA` (absolute path to a PEM) is added to the set in every mode.

New log and Telemetry note on an upstream verification failure for an AI
host, for example:

```
upstream certificate for chatgpt.com not trusted (issuer: FG200FT923908558,
Fortinet): the network re-signs AI traffic; put its root in the machine
trust store or set UpstreamCA
```

## 5. Security & backward compatibility

- **Behaviour change**: the default upstream trust widens from the bundled
  public roots to the bundled roots plus the OS machine store. The OS store
  is what the laptop's browsers already trust for the same hosts, so the
  agent trusts nothing the user's own traffic does not. Only an
  administrator can add to the machine store (Windows `LocalMachine\Root`,
  macOS `System.keychain`).
- On macOS the export reads `System.keychain`, which can also hold
  certificates added without trust settings. Adding one needs root, which
  already owns the agent. Accepted.
- The machine store also holds the agent's own CA (Windows device CA, macOS
  tenant root). Trusting it upstream lets only a holder of its private key
  pass verification, and that key lives in the agent's state directory
  (SYSTEM / root only). Accepted.
- **Escape hatch**: `UpstreamTrust=bundled` restores 0.7.1 exactly. The agent
  is configured by MDM, not process environment, so the escape hatch is a
  managed setting rather than an env flag.
- **Migration note**: nothing to do. Fleets that already set
  `UpstreamTrust=system` get the union (strictly more roots, never fewer).
  Fleets that set `UpstreamCA` keep it and also gain the OS roots.
- Old agents reading a new profile: 0.7.1 rejects `UpstreamTrust=bundled`
  (validation error, keeps its last agent.json). Set `bundled` only on
  fleets already on 0.7.2.

## 6. Packaging & deploy

- No new dependency (`certifi` ships with mitmproxy, `cryptography` is
  already required). No admin-plane import, so `Dockerfile.admin` is
  unchanged.
- Agent version 0.7.2; `core/dlp/kits.py` `DEFAULT_AGENT_VERSION` pins it.
- Release: tag `device-agent-v0.7.2` after merge (builds the msi and pkg).
- Customer site today (0.7.1, before the upgrade): set
  `UpstreamCA` to an exported Fortinet root, or `UpstreamTrust=system` when
  the machine store holds 50 or more roots, and restart the service
  (runbook section added).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| OS export fails or returns nothing (PowerShell blocked, Linux) | bundled roots (+ `UpstreamCA`), a log note; same as 0.7.1 |
| OS export returns a few roots | union with the bundled roots; nothing is lost |
| certifi missing (should not happen, mitmproxy needs it) | OS roots alone if any, else mitmproxy's default |
| `UpstreamCA` unreadable or empty | ignored with a log note; the rest of the set still applies |
| Duplicate roots across sources | de-duplicated by normalised PEM |
| Upstream still fails (root not in any store) | 502 as today, plus the hourly note per host with the issuer |
| Issuer not readable from the failed handshake | the note says "issuer unknown" |
| Non-AI host fails upstream | not intercepted by the agent, so it never reaches this path |

Fail-open vs fail-closed: unchanged. A verification failure still refuses
the upstream connection (502); the agent never skips verification.

## 8. Test plan (Definition of Done)

Unit (`tests/test_device_upstream_trust_default.py`, no mitmproxy needed):

- default on windows / macos = bundled + OS roots, de-duplicated, written to
  `upstream-ca.pem`; on linux (no export) = mitmproxy default (None);
- `system` with 5 roots keeps the bundled roots and adds the 5 (no minimum);
- `bundled` returns None (mitmproxy default) and never runs the export;
- `bundled` + `UpstreamCA` = bundled + the CA;
- default + `UpstreamCA` = bundled + OS + CA;
- export failure with the default = None and a note;
- managed `UpstreamTrust=bundled` validates; `agent.json` and `AgentConfig`
  accept it; an unknown value still fails;
- the proxy addon's `tls_failed_server` records one note per host per hour
  with the issuer, only for AI hosts, and only for verification errors.

Existing tests in `tests/test_device_capture_check.py` updated where they
asserted the old minimum or the old default.

Manual (Mac, no sudo): `scripts/device_agent_inspecting_firewall_check.py`
chains the agent's proxy addon to a mitmdump that re-signs every site (the
"firewall") and fetches `https://chatgpt.com/` three ways. Result on
2026-12-03: `bundled` 502 "unable to get local issuer certificate" plus the
note (issuer read correctly); default (firewall root in the OS export) 200;
`UpstreamCA` 200.

Manual (installed agent, before release): the 0.7.2 pkg on a Mac behind a
re-signing proxy whose root is in `System.keychain`; AI sites load.

Full suite green in a clean venv; CI `pytest` gate passes.

## Tasks

1. Upstream trust default: `upstream_trust.py`, managed / sync validation,
   tests. Version 0.7.2, kits pin. **Done.**
2. The upstream-failure note in `proxy.py`, tests. **Done.**
3. Docs: runbook section for TLS-inspecting firewalls; the manual check
   script. **Done.**
