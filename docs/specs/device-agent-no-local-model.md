---
title: "Spec: Remove the local model (Ollama) from the device agent"
layout: default
nav_exclude: true
permalink: /specs/device-agent-no-local-model/
description: The Votal device agent stops shipping and running Ollama. One small installer per OS; prompts the laptop rules do not settle go to the tenant's Shield guardrails, or nowhere (rules only) if the tenant chooses.
---

# Spec: Remove the local model (Ollama) from the device agent

> Status: **DRAFT 2026-12-02, awaiting approval.**
> Planes: **data** (the policy default and the bundle it signs), **admin** (the
> portal Model switch and rollout kits), and the **device agent** package and
> its release workflow. Follows [device-remote-model](/specs/device-remote-model/),
> which added Shield's model and the `-lite` installers.

## 1. Problem & outcome

The device agent still carries a local model path: the full installer bundles
Ollama (54 MB msi, 123 MB pkg, against 26 MB and 31 MB for `-lite`), and on
first run it downloads Tev1 0.8B (several hundred MB more) into the agent's
model store. Policy says local models are never used, including on laptops;
every check goes to the cloud model behind Shield.

**Outcome**

- One installer per OS, with no Ollama: `votal-device-agent-<v>.pkg` and
  `votal-device-agent-<v>.msi` (today's `-lite` contents). From agent 0.6.0.
- The agent has no Ollama code: no supervisor, no local model client, no
  `ollama_url`, no model warm-up or latency gate.
- `model.source` has two values:
  - `shield` (the default): the prompts the rules do not settle go to the
    tenant's `/guardrails/input`, as built in 0.5.0;
  - `off`: rules only, and nothing leaves the laptop. This is the escape hatch
    for tenants whose promise was "prompts never leave the device".
- Tenants on Local today move to `shield` on their next bundle. The portal says
  so, and the deployment-wide flag in §5 can move them to `off` instead.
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
  fields from stored policies. They stay readable (§3) so no saved policy
  fails validation; dropping them is a later cleanup.

## 2. Plane & latency contract

| Piece | Plane | Guard path? |
|---|---|---|
| Policy default and bundle (`core/dlp/device_policy.py`) | data (bundle) and admin (policy save) | No. Validation runs on save and on bundle build, never per request. |
| Portal Model switch (`static/tenant.html`) and kits (`core/dlp/kits.py`, `rollout_kit.py`) | admin | No |
| Agent and installers | laptop | No; the agent is never on Shield's decision path |

**Load on the guard path (flagged).** Tenants moved from Local to `shield`
make their laptops call `/guardrails/input` for prompts the rules do not
settle. This adds traffic but no latency to other callers. The agent already
caps it: at most 60 calls a minute per device, a 10-minute cache for the same
turn, and a 10-minute back-off after 401 or 403 (`model.ShieldModel`). Before
release, the runbook gets the expected rate (devices x AI prompts a minute)
so ops can size the data plane.

## 3. Data model

No new Redis keys. The stored device policy (`device_store.get_policy`) keeps
its shape. The changes are in how `model.source` is read:

| Stored `model.source` | Today | After |
|---|---|---|
| missing | local (Ollama) | `SHIELD_DEVICE_MODEL_DEFAULT` (default `shield`) |
| `"local"` | local (Ollama) | same as missing |
| `"shield"` | Shield | Shield |
| `"off"` | rejected | rules only |

- `MODEL_SOURCES = ("shield", "off")`. `"local"` is still accepted on read and
  on save, treated as missing, so an API client that posts an old policy
  is not refused; the saved policy is written back with the resolved value.
- **The signed bundle always carries `model.source`** (`shield` or `off`).
  Today it is written only for `shield`.
- **Wait for Shield.** When the source was resolved from missing or `local`,
  `model_timeout_ms` becomes at least 5000. The local default was 1500, and
  task 0 of device-remote-model measured Shield's p95 at 2.9 s.
- **For `off`, the bundle drops `model.name`.** Agents 0.4.x and 0.5.x only
  run a local model when the bundle names one (`Engine._model_configured`), so an
  old full install on an `off` tenant runs rules only and never starts
  Ollama. Task 1 tests this against the 0.5.2 agent code.
- Kit records (`device_kit:{tenant}:{id}`) keep `installer: full | lite`. A new
  kit for agent 0.6.0 or later records `installer: "single"`.

## 4. API / interface

No new endpoints.

- `PUT /v1/tenant/me/dlp-policy` (`api/routes_device_dlp.py`, existing): accepts `model.source` of
  `shield`, `off` or `local` (read as missing). Any other value gives
  `model.source: shield or off`.
- `GET /v1/edge/dlp-bundle` (data, existing): the bundle's model block is
  `{"source": "shield", ...}` or `{"source": "off"}`.
- Heartbeat `model` (agent 0.6.0): `{"source": "shield", "state", "p95_ms"}`
  or `{"source": "off", "state": "rules_only"}`. The `local` shape is no
  longer sent, but the portal still shows it for older agents.
- Portal, Endpoint DLP > Policy > Model has two choices:
  - **Shield** (your guardrails; the typed message, already redacted by the
    rules, is sent to Shield);
  - **Rules only** (nothing leaves the laptop; no model judges what the
    rules did not settle).

  "On the laptop (Tev1 0.8B)" and its intro text are removed. If the stored
  policy had no source or `local`, a notice says: "This policy used the local
  model, which agents no longer include. Laptops now ask Shield. Choose Rules
  only to keep prompts on the laptop."
- Kits: `installer_suffix` is `-lite` only for agents from 0.5.0 up to, but
  not including, 0.6.0 when the tenant is on Shield, and empty from 0.6.0.
  The stale notes become: a `full` kit is stale ("this kit's installer
  includes a local model that agents no longer use; download a new kit").
  The "policy now keeps the model on the laptop" note is deleted.

## 5. Security & backward compatibility

**This changes default behaviour for tenants on Local:** their typed prompts
(rules-redacted, at most 8,000 characters) start going to their own Shield.

- **Escape hatches:**
  - per tenant, `model.source: off`;
  - deployment-wide, `SHIELD_DEVICE_MODEL_DEFAULT=off` on both planes, which
    makes every policy with no source or `local` resolve to rules only. For
    on-prem installs whose contract says prompts stay on laptops.
- **Migration note** (release notes and runbook):
  - Local is gone from 0.6.0.
  - Tenants on Local move to Shield with a 5-second wait.
  - Choose Rules only to keep prompts on the laptop.
  - Agents older than 0.5.0 ignore `model.source` and keep using their local
    Ollama until they are upgraded.
- **fail_mode: block on a moved tenant** now depends on reaching Shield: while
  it is unreachable, enforce fleets block every AI prompt. The portal's
  existing warning already shows for `shield` plus `block`.
- **Privacy.** Shield stores the hash of a device prompt, not the text, unless
  excerpts are on (device-remote-model §7). This is unchanged.
- **No local process listens on 11535 any more.** This removes a local
  attack surface.
- Agent 0.6.0 talking to an on-prem Shield older than this change gets a
  bundle with no `source` for Local tenants, and runs rules only (state
  `rules_only`). It never fails closed for lack of a model it does not have.

## 6. Packaging & deploy

- **No new dependencies.** Removed from the build: `packaging/fetch_ollama.py`,
  `packaging/ollama.lock`, the Ollama components in `windows/votal-device-agent.wxs`,
  the `OLLAMA_DIR` branch and the second `pkgbuild` in `macos/build_pkg.sh`,
  `-OllamaDir` in `windows/build_msi.ps1`.
- **Release workflow** (`.github/workflows/device-agent-release.yml`):
  - delete the two "Fetch the pinned Ollama" steps;
  - build and publish one pkg and one msi;
  - fail if `ollama` or `ollama.exe` is in either one;
  - drop the "Bundles Ollama" line from the release notes.
  - Tag `device-agent-v0.6.0`.
- **Upgrade cleanup.**
  - A macOS pkg upgrade leaves files that are not in the new payload, so the
    agent removes `<install_dir>/ollama` and the model store at start.
  - On Windows, MSI MajorUpgrade removes the old `ollama.exe`, but not the
    model store under ProgramData, so the agent removes that too.
  - The postinstall script also removes `<install_dir>/ollama` on macOS, so
    the disk is freed even before the agent starts.
- **Admin plane:** no new imports, so `Dockerfile.admin` is unchanged.
  `SHIELD_DEVICE_MODEL_DEFAULT` is optional; if set, set the same value on both
  planes, because the data plane builds the bundle and the admin plane shows
  the policy.
- **Images to rebuild:** guardrail server (data) and admin (portal).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Policy with no `model` block at all | Defaults, then source from `SHIELD_DEVICE_MODEL_DEFAULT`. |
| `SHIELD_DEVICE_MODEL_DEFAULT` set to anything else | Logged once; `shield` is used. |
| Planes disagree on the flag | The bundle (data plane) wins on laptops; the portal shows what the admin plane resolves. The runbook says to set both. |
| Agent 0.6.0, Shield unreachable | Same as 0.5.x: the prompt goes, or is blocked under `fail_mode: block`; state `shield_unreachable`. |
| Agent 0.6.0, bundle with no source (old Shield) | Rules only, `rules_only`. |
| Agent 0.5.x full install, tenant on `shield` | Uses Shield (built in 0.5.0). Its Ollama stops on the next restart. |
| Agent 0.5.x full install, tenant on `off` | No `model.name` in the bundle, so rules only. Ollama may start but loads no model. |
| Agent older than 0.5.0 | Keeps its local model until upgraded. The kit shows as stale. |
| Cleanup cannot delete the model store (locked file on Windows) | Logged, retried at the next start; never blocks the agent starting. |
| Cleanup path safety | Deletes only `<install_dir>/ollama` and `Paths.ollama_models`, both resolved from the OS path table, never a path from a config file or the network. |
| Old agent.json with `ollama_url` or `model_inline` | Ignored (`AgentConfig.load` already skips unknown keys). |

## 8. Test plan (Definition of Done)

- **Policy** (`tests/test_device_dlp_server.py` or a new
  `tests/test_device_no_local_model.py`):
  - missing source, `local`, `shield`, `off` and a bad value;
  - flag `shield`, `off` and junk;
  - the wait raised to 5000 only for a moved tenant;
  - the bundle always carries a source; `off` has no `model.name`.
- **Old agent compatibility:** an `off` bundle given to the 0.5.2 `Engine`
  (loaded from git history in a test fixture) runs rules only.
- **Kits:** the installer suffix for 0.5.x and 0.6.0; stale notes for `full`
  kits; no "keeps the model on the laptop" note.
- **Portal:**
  - no "On the laptop" choice; the Rules only choice writes `off`;
  - the moved-tenant notice; checked by the existing tenant.html tests.
- **Agent:**
  - no module imports `platform.ollama` or `DecisionModel`, guarded by a test
    that greps the package;
  - `off` runs rules only, and nothing is sent;
  - heartbeat shapes;
  - cleanup deletes only the two OS paths and survives a locked file.
- **Existing tests:**
  - `tests/test_device_agent.py` (93 uses of the local model fixture) moves
    to the Shield fake or to rules only;
  - tests that only cover Ollama are deleted, with the reason in the commit;
  - `test_device_lite_installers.py` becomes `test_device_installers.py`
    (one installer, no Ollama);
  - the loadtest runner switches to the fake Shield.
- **Packaging:** the workflow asserts no Ollama in either installer, and the
  build scripts have no `OLLAMA` reference (a text test).
- **Suite:** `python -m pytest tests -q` green in a clean venv; the `pytest`
  CI gate passes.
- **Real check after release:**
  - install 0.6.0 over a 0.5.2 full install on a Mac;
  - the Ollama folder and model store are gone;
  - a margin sentence is blocked in ChatGPT through Shield;
  - repeat on Windows when a test VM is available.

## 9. Tasks

One branch, one commit per task, one PR after a clean-venv green run.

1. **Policy and bundle** (data and admin): `MODEL_SOURCES`, the flag, the
   moved-tenant wait, `source` always in the bundle, no `model.name` for
   `off`, and the old-agent test.
2. **Portal and kits** (admin): the two-choice Model switch with the notice,
   the kit suffix and stale notes.
3. **Agent 0.6.0:**
   - delete `platform/ollama.py`, `DecisionModel`, `LatencyGate`,
     `ensure_local_model`, warm-up, `ollama_url` and `model_inline`;
   - rules only for `off`;
   - start-up cleanup;
   - test migration and the loadtest;
   - bump `_version.py` to 0.6.0.
4. **Packaging and release:** build scripts, wxs, postinstall cleanup, the
   workflow, and deleting `fetch_ollama.py` and `ollama.lock`.
5. **Docs:**
   - `docs/device-dlp-agent.md`, `docs/device-dlp-runbook.md` (with the
     guard-path rate note) and the package README;
   - release notes with the migration note;
   - no em dashes.

After merge: deploy both planes, tag `device-agent-v0.6.0`, and do the real
check in §8.
