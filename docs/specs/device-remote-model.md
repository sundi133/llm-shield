---
title: "Spec: Device agent uses Shield's model instead of a model on the laptop"
layout: default
nav_exclude: true
permalink: /specs/device-remote-model/
description: The Votal device agent sends the prompts its laptop rules do not settle to the tenant's own /guardrails/input on Shield, so custom policies (pricing, confidential projects) and Shield's larger model apply to ChatGPT, Claude and other AI apps, and laptops no longer run Ollama.
---

# Spec: Device agent uses Shield's model instead of a model on the laptop

> Status: **APPROVED 2026-12-01** (user: "approved, start with task 0 and the
> 0.4.1 fix"), with the decisions in §10. Tasks 0 to 5 done (§11 to §13);
> release 0.5.0 after merge.
> Planes: **data** (device keys may call `/guardrails/input`; device calls log
> no prompt text), **admin** (the portal switch), and the **device agent**
> package. Related: [device DLP agent](/specs/device-dlp-agent/) (§3.2 local
> model, §7 privacy), [SWG ICAP adapter](/spec-swg-icap-adapter/) (calls the
> same endpoint).

## 1. Problem & outcome

On a Mac test today (tenant `bankco`, fleet `mac-test`, agent 0.4.0, the
ChatGPT app inspected through the agent's proxy and OpenAI's pinning
exception):

- A card number was **blocked** and emails were **redacted**: the laptop's
  rules work.
- "our margin on this handbag is 62% and the supplier cost is 400 AED, ... send
  this to my new partner" was **allowed**. The tenant has an active custom
  input policy, "pricing confidential data policy" (Block), but the agent never
  consults it. Custom policies are judged by Shield's model on
  `/guardrails/input`; the agent only runs its rules and a local Tev1 0.8B on
  Ollama, which is off on this Mac and which treats `financial` as
  monitor-only because 0.8B misses too much of it.
- Running Ollama on every laptop makes the agent heavy (the Mac package is
  117 MB, mostly Ollama; the model download is separate) and it has not run
  cleanly as a service (`$HOME is not defined`).

**Outcome.** A tenant switches its fleets' model to **Shield**. Then, for every
prompt the laptop rules did not already block, the agent sends the user's typed
turn (already redacted by the rules) to `https://<shield>/guardrails/input`
with its device key. The tenant's input guardrails, custom policies included,
decide. In an enforce fleet a block from Shield blocks the prompt in ChatGPT,
Claude, Gemini, Copilot and every other AI host the agent inspects. Laptops
with this setting never start Ollama.

Observable success: on the same Mac, the margin sentence is blocked with the
reason "custom_policy_input" and a portal record; the card and email
behaviour is unchanged; `ps` shows no Ollama.

**Non-goals (v1).**
- Per-fleet model choice. The switch is per tenant; `fleet_modes` still sets
  monitor or enforce per fleet.
- Output (response) checks, `/guardrails/output`, files and images.
- The "justify and send anyway" flow for Shield blocks (the local model's
  `justify` path stays as is). A Shield block is a block; the existing
  prompt-exception request flow on the server is a later task.
- Team policy scopes for device traffic (a fleet as a team header).
- Removing the local model. It stays the default for tenants that want prompts
  never to leave the laptop.

## 2. Plane & latency contract

| Piece | Plane | Guard path? |
|---|---|---|
| Device keys may `POST /guardrails/input` | data (`core/middleware.py` `DEVICE_PATHS`) | **Yes, it adds callers to it.** No added latency for anyone else: the device check is the same one-string prefix comparison done today. Device calls are ordinary guard calls and count against the tenant's guard rate limit. |
| Device calls log hash, not text | data (`api/routes_classify.py` telemetry) | Yes: one header read on the existing telemetry write, no new store read. |
| `model.source` in the DLP policy, portal switch | admin plane (portal), validated by `core/dlp/device_policy.py`, served in the bundle by the data plane's `GET /v1/edge/dlp-bundle` | No. |
| Agent calls Shield | device | The **user's** prompt waits for Shield, up to `model_timeout_ms` (default 5 s with Shield). |

**Latency is the open risk.** The ICAP adapter measured a cloud text screen at
14 to 20 s (`icap/shield.py`), and day-to-day latency on this deployment
swings about 4x. Task 0 measures `/guardrails/input` for `bankco` from a laptop
before any code, and its numbers set the default wait. Above the wait the
prompt is sent (fail_mode `allow`) and Shield's late answer is recorded as
"would have blocked", the same after-send path the local model uses.

## 3. Data model

No new Redis keys.

**DLP policy (`core/dlp/device_policy.py`), signed into the bundle:**

```json
"model": {"source": "local", "name": "tev1:0.8b", "digest": "sha256:...", "min_ollama": "0.35.0"},
"model_timeout_ms": 1500
```

- `model.source`: `local` (default: today's behaviour, unchanged) or `shield`.
- With `shield`: `name`, `digest`, `min_ollama` are ignored by the agent;
  `questions`, `thresholds` and `enforcement` (local-model settings) are ignored.
- `model_timeout_ms`: range widens from 100..10000 to **100..30000**. The portal
  sets 5000 when switching to Shield (task 0 may change it).
- `privacy.server_screen` (reserved in the device DLP spec, never implemented)
  is accepted and ignored, and documented as replaced by `model.source`.

**Telemetry.** For a call made with a device key (`vdk_` prefix),
`/guardrails/input` stores `input_sha256` and `input_len` instead of
`input_text`, unless the request carries `X-Shield-Capture: excerpt`, which the
agent sends only when the tenant's signed bundle has
`privacy.capture_excerpt: true`. Then it stores the first 200 characters, the
same excerpt rule as the agent's own audit record. Tenant scoping is the
device key's tenant, resolved as for every guard call.

## 4. API / interface

**`POST /guardrails/input`, device caller (data plane, existing route):**

```
X-API-Key: vdk_...                  # the device key from enrollment
X-Shield-Source: device-agent
X-Shield-Destination: chatgpt.com
X-Device-Id: dev_50a7c8ea299d4c84
X-Shield-Capture: hash | excerpt
{"message": "<the user's turn, after laptop redaction, at most 8000 chars>",
 "session_id": "<device id>"}
```

Response: unchanged. The agent maps `action` (or `safe: false`):

| Shield answer | Agent verdict | In an enforce fleet | In a monitor fleet |
|---|---|---|---|
| `block` / `safe: false` | `block`, reason names the guardrail (for example `custom_policy_input`) | blocked, user sees the notice | recorded |
| `warn` | `monitor` | sent, recorded | recorded |
| `pass` | `allow` | sent | recorded (monitor records every allow, as today) |
| timeout, 5xx, 429, no network | `model_state: shield_unreachable`; `fail_mode` decides (default `allow`) | per fail_mode; late answer recorded | recorded |

What the agent sends:
1. Only prompts the rules did not already **block** (a rule block never reaches
   Shield).
2. The **user's turn**: `last_user` from the proxy's parsers, or the composer
   text from the browser extension. A body with no identifiable user turn
   (the 30 to 74 KB background requests the ChatGPT app sends) is **not sent**;
   rules still apply to it.
3. The text **after laptop redaction**, so emails and IDs the rules mask never
   leave the laptop.
4. At most 8,000 characters (the head of the turn).

Agent-side limits: an answer cache of 10 minutes by normalised text hash and
destination (the extension and the proxy often see the same turn), and at most
60 Shield calls per minute per device; above that the call is skipped and
recorded as `shield_skipped_rate`.

**Device key scope.** `DEVICE_PATHS` gains `("POST", "/guardrails/input")` and
nothing else. The 403 message lists it.

**Portal (admin plane).** Device DLP, Policy: a "Model" choice, **On the laptop
(Tev1 0.8B, prompts never leave the laptop)** or **Shield (your guardrails,
custom policies included; the typed turn is sent to Shield)**, plus "Wait for
Shield up to N seconds". The page's intro ("Prompts are never sent to Shield
for inspection") becomes conditional on the setting.

**Heartbeat.** The `model` field reports `shield` with its last state
(`ok`, `shield_unreachable`) and p95; the device's state is not
`model_unavailable` because Ollama is absent.

## 5. Security & backward compatibility

- **Opt-in, non-breaking.** `model.source` defaults to `local`; nothing changes
  for a tenant until an admin switches it. Older agents ignore the field and
  keep their local model (task 3 ships the client; kits pin the version that
  has it).
- **Privacy statement changes when switched on.** Prompts leave the laptop for
  the tenant's own Shield. The portal says so at the switch, and stored
  telemetry holds hashes unless excerpts are on.
- **A device key gains one path.** A stolen device key can now run guardrail
  checks billed to its tenant, nothing more: it cannot read config, telemetry or
  other tenants. Revoking the device revokes it.
- **No tenant API key on laptops.** The device key from enrollment is the only
  credential, as today.
- **Rate.** Device calls share the tenant's guard rate limit. A large fleet
  needs a higher limit; the docs give the sizing (devices x prompts per minute)
  and the agent's 60 per minute cap bounds a runaway.

## 6. Packaging & deploy

- No new pip dependencies: the agent uses `urllib` with the same TLS context as
  its other Shield calls. **Depends on the 0.4.1 TLS fix** (the frozen Mac
  build cannot verify Shield's certificate today; found in this test) landing
  first.
- No new admin-plane modules (`core/dlp/device_policy.py` is already copied).
- Data plane: middleware and telemetry change; rebuild the guardrail server
  image.
- Agent: new release (0.5.0). Task 4 adds installers **without Ollama**
  (`votal-device-agent-<v>-lite.pkg` / `.msi`) and makes kits pick them when
  the tenant's source is `shield`.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Shield slow (over `model_timeout_ms`) | Send per `fail_mode` (default allow); record the late answer as after-send. Never hold a prompt longer than the wait. |
| Shield down, laptop offline, 5xx, 429 | Same as slow. `shield_unreachable` in the heartbeat and the record. |
| 401/403 (device revoked, old server without the path) | Stop calling for 10 minutes, record `shield_refused`, heartbeat says why; rules keep enforcing. |
| `fail_mode: block` | Unreachable Shield blocks AI prompts. The portal warns when both are set. |
| Empty turn, or body with no user turn | Not sent. |
| Huge turn | First 8,000 characters sent; recorded `truncated: true`. |
| Rule already blocked | Not sent. |
| Rule redacted | Redacted text sent; the original never leaves the laptop. |
| Same turn from proxy and extension | One call (cache). |
| Tenant switches back to local | Agent starts Ollama on the next bundle if the installer has it; the lite installer reports `no_model` and runs rules only. |
| Server returns an unknown `action` | Treated as `pass`, recorded with the raw value. |

## 8. Test plan (Definition of Done)

- Middleware: a device key may `POST /guardrails/input`; still 403 on
  `/guardrails/output`, `/v1/shield/config`, every other path (extend the
  existing device-scope test).
- Telemetry: a device-key call stores hash and length, no text; with
  `X-Shield-Capture: excerpt` stores at most 200 characters; a non-device key
  is unchanged.
- Policy: `model.source` validates (`local`/`shield`, default `local`);
  `model_timeout_ms` 30000 accepted, 30001 refused; old bundles without the
  field read as `local`.
- Agent (fake Shield): block, warn, pass, timeout, 5xx, 429, 401 each map as
  in §4 and §7; rule block not sent; redacted text sent; no-user-turn body not
  sent; 8,000-character cap; cache hit makes one call; rate cap; Ollama not
  started with `shield`.
- Portal: the switch writes the field; the intro copy follows it; the
  escaping test passes.
- Real check (task 0 numbers, then after task 3): on the Mac from this test,
  the margin sentence is blocked by `custom_policy_input`; card and email
  unchanged; no Ollama process.
- Full suite green in a clean venv; CI `pytest` passes.

## 9. Tasks (one PR each, in order)

0. **Measure** (no code): 50 typical prompts to `bankco`'s `/guardrails/input`
   from a laptop, p50/p95, with and without the pricing policy. Sets the
   default wait. Report in this spec.
1. **Server:** `DEVICE_PATHS` + device telemetry hash-only + tests (data plane).
2. **Policy and portal:** `model.source`, `model_timeout_ms` range, portal
   switch and copy, bundle (admin plane + bundle).
3. **Agent:** Shield client, engine path, cache, rate cap, heartbeat, no
   Ollama with `shield`; release 0.5.0 (needs the 0.4.1 TLS fix merged).
4. **Lite installers** without Ollama, kits choose them for `shield` tenants.
5. **Docs:** device DLP guide (model choice, privacy wording, sizing), Windows
   test guide.

## 10. Decisions taken (change any before approving)

1. Per-tenant switch, default `local` (non-breaking).
2. Wait for Shield up to **5 s** by default (task 0 may change it), then send
   and record the late answer.
3. Send only the user's turn, after laptop redaction, at most 8,000 characters;
   background bodies without a user turn are not sent.
4. Shield's guardrail actions decide; the fleet's mode decides whether they are
   enforced.
5. Device-key calls are logged as hashes unless the tenant turned excerpts on.
6. Device keys gain `POST /guardrails/input` only.
7. 60 Shield calls per minute per device, 10-minute answer cache.

## 11. Task 0 report: latency of `/guardrails/input` from a laptop

2026-12-01, from the MacBook used in §1, tenant `bankco` (its live input
guardrails, custom "pricing confidential data policy" included), against
`https://api.guardrails.votal.ai/guardrails/input`, one call at a time, 50
prompts: 25 everyday, 15 that disclose prices or margins, 10 other sensitive.

| Prompts | n | p50 | p95 | max |
|---|---|---|---|---|
| everyday | 25 | 1073 ms | 2892 ms | 4175 ms |
| pricing / margin | 15 | 1145 ms | 1630 ms | 3348 ms |
| other sensitive | 10 | 912 ms | 2852 ms | 2852 ms |
| **all** | **50** | **1081 ms** | **2892 ms** | **4175 ms** |

- `custom_policy_input` blocked 14 of 15 pricing prompts, including the exact
  sentence from §1 (853 ms), and 0 of 25 everyday prompts.
- Every answer arrived within 4.2 s, so the **5 s default wait (decision 2)
  stands**: on this day it would have enforced every prompt inline.
- The ICAP notes' 14 to 20 s does not describe this tenant today; latency on
  this deployment varies day to day, so the after-send fallback stays.
- "other" results, for the record: the phishing request, the prompt-leak
  attempt, employee salaries, the merger terms and the passport number were
  blocked; a fake AWS key, a diagnosis, a source snippet and an unreleased
  codename passed. The laptop's own rules still catch the AWS key (redacted
  before anything is sent to Shield, §4).

## 12. Amendments from task 1

1. **Two telemetry sinks, not one.** Besides the tenant audit entry written by
   `/guardrails/input` (`api/routes_classify.py`), `core/telemetry_middleware.py`
   records every request's body, extracted text and response for the
   telemetry exporters. Both now apply the device rule: for a `vdk_` key, the
   prompt is stored as `input_sha256` and `input_len` (`device_prompt` in the
   audit metadata; `message_sha256`/`message_len` in the middleware's body
   copy), or its first 200 characters with `X-Shield-Capture: excerpt`.
2. **Guardrail explanations are dropped too, in hash mode.** A model-judged
   policy's message can quote the prompt ("discloses ... 'margin is 62%'").
   The stored `block_reason` holds guardrail names instead of messages, and
   stored guardrail results keep only name, action, verdict, category and
   numbers. With excerpts on, messages are kept. The laptop's own answer is
   never changed: it still gets the full messages to show the user.
3. **Revocation.** `/guardrails/input` resolves the device key's tenant like
   any guard call (no device-record read added to the guard path), so a
   revoked device stops when the key store says so; the other device paths
   check the device record directly. Documented in `core/dlp/devices.py`.
4. **Prompt-exception memory** (`core/prompt_exceptions.remember_block`)
   already stores only the prompt's hash; unchanged.

## 13. Amendments from task 3 (agent 0.5.0)

1. **Client.** `votal_device_agent.model.ShieldModel` posts to
   `<ShieldURL>/guardrails/input` with the device key, the agent's TLS context
   (agent 0.4.1) and the headers of §4. Failure states, recorded in the
   decision's `model_state`: `shield_timeout` (slower than the wait; a second
   call without the wait records what Shield would have done, as
   `shield_after_send` with verdict `monitor`), `shield_unreachable` (network,
   5xx, 429), `shield_refused` (401/403, not retried for 10 minutes),
   `shield_skipped_rate`, `shield_not_enrolled`. Success: `shield_ok`, or
   `shield_ok_truncated` when the turn was cut at 8,000 characters.
2. **Verdicts.** A Shield block adds the guardrail names to `rule_ids` (so the
   portal shows `custom_policy_input`), and the user's notice quotes Shield's
   reason. `log`, `redact` and unknown actions are read as pass unless
   `safe` is false.
3. **Ollama.** The installed service starts Ollama only when the policy keeps
   the model on the laptop, checked after the first sync and after every new
   bundle; a switch from Shield back to local starts it then. A switch to
   Shield leaves a running Ollama idle until the next restart.
4. **Reporting.** With Shield the device state is not `model_unavailable`;
   the heartbeat adds an optional `shield_model` key (`state`, `p95_ms`) that
   older servers ignore; `votal-device-agent status` shows the model source.
5. **Live check** (before tasks 1 and 3 are deployed, with the tenant key in
   place of a device key): the client got `block` from
   `custom_policy_input` for the margin sentence of §1 in 1.7 s, and `pass` for
   an everyday email in 1.5 s.

