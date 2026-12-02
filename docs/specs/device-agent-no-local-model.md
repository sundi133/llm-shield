---
title: "Spec: Remove the local model (Ollama) from the device agent"
layout: default
nav_exclude: true
permalink: /specs/device-agent-no-local-model/
description: The Votal device agent stops shipping and running Ollama. One small installer per OS; every prompt the laptop rules do not settle is checked by the tenant's Shield guardrails in the cloud.
---

# Spec: Remove the local model (Ollama) from the device agent

> Status: **APPROVED 2026-12-02** (user: "approved, build all tasks"; then
> "it should point to the cloud always for policy checks not local model",
> which removed the rules-only choice and its flag from rev 1). The release is
> numbered 0.5.3, not 0.6.0 as first written (user, 2026-12-02).
> Planes: **data** (the policy default and the bundle it signs), **admin** (the
> portal Model card and rollout kits), and the **device agent** package and
> its release workflow. Follows [device-remote-model](/specs/device-remote-model/),
> which added Shield's model and the `-lite` installers.

## 1. Problem & outcome

The device agent still carries a local model path: the full installer bundles
Ollama (54 MB msi, 123 MB pkg, against 26 MB and 31 MB for `-lite`), and on
first run it downloads Tev1 0.8B (several hundred MB more) into the agent's
model store. Local models are never used, including on laptops: every policy
check goes to the cloud model behind Shield.

**Outcome**

- One installer per OS, with no Ollama: `votal-device-agent-<v>.pkg` and
  `votal-device-agent-<v>.msi` (today's `-lite` contents), from agent 0.5.3.
- The agent has no Ollama code: no supervisor, no local model client, no
  `ollama_url`, no model warm-up or latency gate.
- **Shield is the only model.** The prompts the laptop rules do not settle
  always go to the tenant's `/guardrails/input`, as built in 0.5.0. Agent
  0.5.3 does this whatever the bundle says.
- Tenants on Local today move to Shield on their next bundle, and the portal
  says so.
- Agents left on the laptop from an old full install delete their Ollama folder
  and model store at start, which frees the disk.

**Non-goals**

- Shield's own server-side Ollama backend (`core/llm_backend.py`, ollama mode,
  `Dockerfile.cloud`). That is the server's model, not the laptop's.
- Discovery still detects a user's own Ollama install as an AI tool
  (`core/discovery/catalog.py`). That is inventory, not the agent's model.
- dlp-bench and its Tev1 reports stay as a historical record.
- Making the installer smaller than the lite build: that is Python plus
  mitmproxy, and changing it means replacing the proxy.
- Removing the now-unused `model.name`, `digest`, `questions` and `thresholds`
  fields from stored policies. They stay readable so no saved policy fails
  validation; dropping them is a later cleanup.

## 2. Plane & latency contract

| Piece | Plane | Guard path? |
|---|---|---|
| Policy default and bundle (`core/dlp/device_policy.py`) | data (bundle) and admin (policy save) | No. Validation runs on save and on bundle build, never per request. |
| Portal Model card (`static/tenant.html`) and kits (`core/dlp/kits.py`, `rollout_kit.py`) | admin | No |
| Agent and installers | laptop | No; the agent is never on Shield's decision path |

**Load on the guard path (flagged).** Tenants moved from Local make their
laptops call `/guardrails/input` for prompts the rules do not settle. This
adds traffic but no latency to other callers. The agent already caps it: at
most 60 calls a minute per device, a 10-minute cache for the same turn, and a
10-minute back-off after 401 or 403 (`model.ShieldModel`). The runbook gives
the expected rate (devices x AI prompts a minute) so ops can size the data
plane.

## 3. Data model

No new Redis keys. The stored device policy (`dlp_policy:{tenant}`) keeps its
shape. The changes are in how `model.source` is read:

| Stored `model.source` | Today | After |
|---|---|---|
| missing | local (Ollama) | `shield`, plus `moved_from: "local"` |
| `"local"` | rejected | `shield`, plus `moved_from: "local"` (an old API client is not refused) |
| `"shield"` | Shield | Shield |
| anything else | rejected | rejected: `model.source: shield` |

- **The normalized policy always carries `model.source: "shield"`.** So does
  the signed bundle. The default policy for a tenant that never saved one is
  Shield too.
- **`model.moved_from: "local"`** marks a policy that was on the local model,
  so the portal can say so. It is in the stored policy only. It is never in
  the bundle (`for_fleet` drops it), and the portal removes it when the admin
  saves from the Model card.
- **Wait for Shield.** A moved policy's `model_timeout_ms` becomes at least
  5000, and the default is 5000. The local default was 1500, and task 0 of
  device-remote-model measured Shield's p95 at 2.9 s.
- Kit records (`device_kit:{tenant}:{id}`) keep `installer: full | lite`. A new
  kit for agent 0.5.3 or later records `installer: "single"`.

## 4. API / interface

No new endpoints.

- `PUT /v1/tenant/me/dlp-policy` (`api/routes_device_dlp.py`, existing)
  accepts:
  - `model.source` of `shield`, `local` or none;
  - `model.moved_from` of `local`.
- `GET /v1/edge/dlp-bundle` (data, existing): the bundle's model block always
  has `"source": "shield"`.
- Heartbeat `model` (agent 0.5.3): `{"source": "shield", "state", "p95_ms"}`.
  The portal still shows the `local` shape for older agents.
- Portal, Endpoint DLP > Policy > Model: no choice. The card says: "Shield.
  Prompts your laptop rules did not settle are checked by your Shield
  guardrails, custom policies included." The wait setting stays.
  - "On the laptop (Tev1 0.8B)" and its intro text are removed.
  - If `moved_from` is `local`, a notice says: "This policy used the local
    model, which agents no longer include. Laptops now ask Shield. Save the
    policy to confirm."
- Kits:
  - `installer_suffix` is `-lite` for agents from 0.5.0 up to, but not
    including, 0.5.3, and empty from 0.5.3.
  - A `full` kit is stale: "this kit's installer includes a local model that
    agents no longer use; download a new kit".
  - The "policy now keeps the model on the laptop" note is deleted.

## 5. Security & backward compatibility

**This changes default behaviour for tenants on Local:** their typed prompts
(rules-redacted, at most 8,000 characters) start going to their own Shield.
This is the requested behaviour: policy checks always use the cloud.

- **Migration note** (release notes and runbook):
  - Local is gone from 0.5.3.
  - Tenants on Local move to Shield, with a 5-second wait.
  - Agents older than 0.5.0 ignore `model.source` and keep using their local
    Ollama until they are upgraded; their kits show as stale.
- **No rules-only escape hatch.** The user ruled this out. The existing
  controls still apply:
  - Shield stores the hash of a device prompt, not the text, unless excerpts
    are on (device-remote-model §7);
  - the laptop rules redact before sending.
- **fail_mode: block on a moved tenant** now depends on reaching Shield: while
  it is unreachable, enforce fleets block every AI prompt. The portal's
  existing warning already shows for Shield plus `block`.
- **No local process listens on 11535 any more**, which removes a local
  attack surface.
- Agent 0.5.3 talking to an on-prem Shield older than this change still asks
  Shield, because the agent no longer reads `source`.

## 6. Packaging & deploy

- **No new dependencies.** Removed:
  - `packaging/fetch_ollama.py` and `packaging/ollama.lock`;
  - the Ollama components in `windows/votal-device-agent.wxs`;
  - the `OLLAMA_DIR` branch and the second `pkgbuild` in `macos/build_pkg.sh`;
  - `-OllamaDir` in `windows/build_msi.ps1`.
- **Release workflow** (`.github/workflows/device-agent-release.yml`):
  - delete the two "Fetch the pinned Ollama" steps;
  - build and publish one pkg and one msi;
  - fail if `ollama` or `ollama.exe` is in either one;
  - drop the "Bundles Ollama" line from the release notes.
  - Tag `device-agent-v0.5.3`.
- **Upgrade cleanup.**
  - A macOS pkg upgrade leaves files that are not in the new payload, so the
    agent removes `<install_dir>/ollama` and the model store at start.
  - The macOS postinstall also removes `<install_dir>/ollama`.
  - On Windows, MSI MajorUpgrade removes the old `ollama.exe`, but not the
    model store under ProgramData, so the agent removes that too.
- **Admin plane:** no new imports, so `Dockerfile.admin` is unchanged. No new
  environment flags.
- **Images to rebuild:** guardrail server (data) and admin (portal).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Policy with no `model` block at all | Defaults: Shield, 5-second wait, no `moved_from`. |
| Agent 0.5.3, Shield unreachable or slow | Same as 0.5.0 to 0.5.2: the prompt goes, or is blocked under `fail_mode: block`; state `shield_unreachable` or `shield_timeout`. |
| Agent 0.5.3, not yet enrolled | No device key, so no Shield call (`shield_not_enrolled`); rules still run. |
| Agent 0.5.0 to 0.5.2, full install | The bundle says Shield, so it uses Shield (built in 0.5.0). Its Ollama is not started again after the next restart. |
| Agent older than 0.5.0 | Keeps its local model until upgraded. The kit shows as stale. |
| Cleanup cannot delete the model store (locked file on Windows) | Logged, retried at the next start; never blocks the agent starting. |
| Cleanup path safety | Deletes only `<install_dir>/ollama` and the OS model-store path from the agent's own path table, never a path from a config file or the network. |
| Old agent.json with `ollama_url` or `model_inline` | Ignored (`AgentConfig.load` already skips unknown keys). |

## 8. Test plan (Definition of Done)

- **Policy:**
  - missing source, `local`, `shield` and a bad value;
  - `moved_from` set only for a moved policy, and dropped from `for_fleet`;
  - the wait raised to 5000 only for a moved tenant;
  - the default policy is Shield with a 5000 ms wait.
- **Kits:** the installer suffix for 0.5.0 to 0.5.2 and for 0.5.3; stale notes for `full`
  kits; no "keeps the model on the laptop" note.
- **Portal:**
  - no "On the laptop" choice;
  - the moved notice;
  - saving clears `moved_from`.
- **Agent:**
  - no module imports `platform.ollama` or `DecisionModel`, guarded by a test
    that scans the package;
  - Shield is asked even when the bundle has no `source`;
  - heartbeat shape;
  - cleanup deletes only the two OS paths and survives a locked file.
- **Existing tests:**
  - tests built on the local model fixture move to the Shield fake;
  - tests that only cover Ollama are deleted, with the reason in the commit;
  - the lite installer tests become one-installer tests;
  - the loadtest runner switches to the fake Shield.
- **Packaging:** the workflow asserts no Ollama in either installer, and the
  build scripts have no `OLLAMA` reference (a text test).
- **Suite:** `python -m pytest tests -q` green in a clean venv; the `pytest`
  CI gate passes.
- **Real check after release:**
  - install 0.5.3 over a 0.5.2 full install on a Mac;
  - the Ollama folder and model store are gone;
  - a margin sentence is blocked in ChatGPT through Shield;
  - repeat on Windows when a test VM is available.

## 9. Tasks

One branch, one commit per task, one PR after a clean-venv green run.

1. **Policy and bundle** (data and admin): Shield-only source, `moved_from`,
   the moved-tenant wait, the default, `for_fleet`.
2. **Portal and kits** (admin): the Model card without the local choice, the
   moved notice, the kit suffix and stale notes.
3. **Agent 0.5.3:**
   - delete `platform/ollama.py`, `DecisionModel`, `LatencyGate`,
     `ensure_local_model`, warm-up, `ollama_url` and `model_inline`;
   - always ask Shield;
   - start-up cleanup;
   - test migration and the loadtest;
   - bump the version to 0.5.3.
4. **Packaging and release:** build scripts, wxs, postinstall cleanup, the
   workflow, and deleting `fetch_ollama.py` and `ollama.lock`.
5. **Docs:**
   - `docs/device-dlp-agent.md`, `docs/device-dlp-runbook.md` (with the
     guard-path rate note) and the package README;
   - release notes with the migration note;
   - no em dashes.

After merge: deploy both planes, tag `device-agent-v0.5.3`, and do the real
check in §8.
