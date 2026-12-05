---
title: "Spec: Device agent never renews its CA for a site the tenant root cannot cover"
layout: default
nav_exclude: true
permalink: /specs/device-agent-ca-renew-loop/
description: A Mac in tenant CA mode renewed its intermediate and restarted its proxy every 5 minutes when the policy listed an AI host the tenant root does not cover. Renew for coverage only when the root permits the missing host.
---

# Spec: Device agent never renews its CA for a site the tenant root cannot cover

> Status: **APPROVED 2026-12-05** (user: "yes write the spec and fix it").
> Plane: the **device agent** package only; the rollout kits pin the new
> version.

## 1. Problem & outcome

**Found on the user's Mac (bankco, fleet mac-test, agent 0.7.5,
2026-12-05).** agent.log had
`proxy restarted on 47824 (the intermediate CA was renewed)` every 5 minutes,
341 times.

The loop, in tenant CA mode (Macs):

1. The bankco policy lists `copilot.com`; the tenant root was issued before
   it was added, so the root's name constraints do not include it (the log
   says `not inspecting copilot.com ... reissue the tenant root`).
2. Every sync (5 minutes) `ca.status()` returns `renew`, because the
   intermediate does not cover every policy host (`ca.py:186`).
3. The agent asks Shield for a new intermediate. Shield constrains it to
   policy hosts **and** root hosts (`core/dlp/device_ca.py:159`), so it still
   cannot cover `copilot.com`.
4. The agent installs it and restarts the proxy. Five minutes later, again.

Each restart drops the browser's connections to AI sites: a request in flight
fails, and Chrome may go DIRECT (uninspected) for up to about 5 minutes
(fail_mode allow). Every affected Mac also asks Shield for a certificate every
5 minutes. Before 0.7.3 the same loop killed the proxy (the restart race);
since 0.7.3 the restart succeeds, so the loop was silent.

Windows (device CA mode) is not affected: its own CA is regenerated once to
cover new hosts.

**Outcome**

- A host the intermediate does not cover triggers a renewal only when the
  tenant root permits it (a renewal would then cover it).
- A host outside the root no longer triggers a renewal or a restart. It stays
  uninspected with the existing note (`not inspecting <host>: ... reissue the
  tenant root and update the MDM profile`).
- A reissued root is picked up by the daily renewal (an intermediate is
  renewed once a day in its 7-day validity), which fetches the current root.
- The proxy restarts at most once a day for renewal, as designed in 0.7.3.

**Non-goals**

- Reloading the CA into mitmproxy without a restart (the daily restart stays).
- Reissuing roots automatically on the server, or changing MDM profiles.
- Device CA mode (Windows): unchanged.

## 2. Plane & latency contract

Device agent only. Off the Shield guard path. `ca.status()` is called on the
TLS handshake path (`intercept_ok`); it keeps reading only the small metadata
file, with the root's hosts stored there at install time (no certificate
parsing per handshake).

## 3. Data model

`state/ca/votal-ca.json` (tenant mode) gains `root_hosts`: the tenant root's
permitted DNS subtrees, written by `install_intermediate`. Metadata written by
0.7.5 and earlier has no `root_hosts`: `status()` then keeps today's rule
(renew when not covered), so such a laptop renews once more, writes
`root_hosts`, and the loop stops.

## 4. Interface

None. Log: the `proxy restarted ... (the intermediate CA was renewed)` line
appears about once a day instead of every 5 minutes.

## 5. Security & backward compatibility

- Inspection coverage is unchanged: a host outside the root could never be
  intercepted (browsers reject a certificate outside the root's constraints),
  and is tunnelled uninspected today with a note; the note stays.
- Expiry handling is unchanged: renew within 6 days of the 7-day validity,
  expired below 0.
- No setting, no escape hatch needed (nothing new is enforced; fewer
  renewals and restarts).

## 6. Packaging & deploy

Agent 0.7.6: `_version.py`; `core/dlp/kits.py` `DEFAULT_AGENT_VERSION`. Tag
`device-agent-v0.7.6`; the release workflow builds the msi and pkg. Runbook:
the symptom and the root reissue.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Policy host outside the root | no renewal; the host stays uninspected with its note |
| Policy host inside the root, not in the intermediate (policy changed) | renewed at the next sync, as today |
| Root reissued with the new host | picked up at the next daily renewal (within a day); the MDM profile must also be updated for browsers to trust the new root |
| Metadata from 0.7.5 or earlier (no `root_hosts`) | one renewal, then fixed |
| Root lists a parent domain (`microsoft.com`) and the policy a subdomain (`copilot.microsoft.com`) | exact names, as Shield issues intermediates (policy ∩ root by name): not permitted, no renewal; otherwise every renewal would again miss it and loop |
| Intermediate close to expiry | renewed, whatever the coverage |
| Unreadable root in the CA folder | `root_hosts` empty: hosts outside the intermediate never trigger renewal; daily renewal still runs |

## 8. Test plan

- `ca.status`: a host outside the root gives `ok`; a host inside the root but
  outside the intermediate gives `renew`; expiry still gives `renew` and
  `expired`; metadata without `root_hosts` keeps the old rule; a subdomain of
  a root host is not permitted (exact names, as Shield issues).
- `install_intermediate` writes `root_hosts` from the root's constraints.
- Agent against Shield (tenant mode): add a host to the policy without
  reissuing the root; two syncs neither renew the intermediate nor restart
  the proxy. Reissue the root; the next daily renewal installs the new root
  and the intermediate covers the host.
- Update `tests/test_device_ca.py::test_install_and_renewal_schedule`, whose
  `grok.com` case asserted the looping behaviour.

Full suite green in a clean venv; CI `pytest` gate passes. Manual: the Mac's
log shows no `intermediate CA was renewed` line for a day after the install.

## 9. Tasks (one branch, one commit each)

1. `ca.py`: `root_hosts` in the metadata; `status()` renews for coverage only
   when the root permits the missing host. Tests.
2. Agent-level test against Shield (no renewal loop, reissued root picked up
   daily).
3. 0.7.6 version, kits pin, runbook note.
