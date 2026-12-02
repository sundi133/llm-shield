---
title: "Spec: Store the full prompt from device agents (opt-in)"
layout: default
nav_exclude: true
permalink: /specs/device-full-prompt-capture/
description: A third privacy setting for Endpoint DLP. Besides hash only and a 200-character excerpt, a tenant can keep the whole prompt each laptop sent to Shield, shown in Telemetry.
---

# Spec: Store the full prompt from device agents (opt-in)

> Status: **DRAFT, awaiting approval** (2026-12-02). User: "store everything
> not just first 200 characters".
> Planes:
> - **data**: the guard server keeps what the header allows, on `/guardrails/input` telemetry;
> - **admin**: the portal privacy setting and the Telemetry hint;
> - **device agent**: the header it sends.
>
> Follows [device-remote-model](/specs/device-remote-model/) section 3, which
> set hash only by default and a 200-character excerpt as the opt-in.

## 1. Problem & outcome

Telemetry rows from laptops say "Prompt not stored". The tenant can turn on
`privacy.capture_excerpt`, but that keeps only the first 200 characters, which
often cuts off the part that was blocked. The tenant wants to see the whole
prompt that was checked.

**Outcome**

- A tenant can choose **Full prompt** in Endpoint DLP > Policy > Privacy.
- From then on, Shield's telemetry keeps the whole message each laptop sent
  for checking:
  - the user's typed turn, after the laptop's redact rules;
  - at most 8,000 characters, which is all the agent ever sends
    (`SHIELD_MAX_CHARS`);
  - guardrail explanations are kept too.
- Telemetry rows show that text in Message and in Details.
- Hash only stays the default. The 200-character excerpt stays available.

**Non-goals**

- Anything the agent never sends to Shield:
  - background requests AI apps make by themselves;
  - prompts a laptop rule blocked before Shield was asked;
  - text past 8,000 characters.

  Storing those would mean a new upload path from the laptop.
- The agent's own audit file on the laptop keeps its masked 200-character
  excerpt; laptop disk is not where an admin reads prompts.
- Retention changes. Full prompts live as long as other telemetry rows.

## 2. Plane & latency contract

| Piece | Plane | Guard path? |
|---|---|---|
| `X-Shield-Capture: full` read (`core/telemetry_middleware.py`, `api/routes_classify.py`) | data | Yes, but a header read and a slice only; no new I/O. |
| Policy field and bundle (`core/dlp/device_policy.py`) | admin (save), data (bundle) | No |
| Portal Privacy choice and Telemetry hint (`static/tenant.html`) | admin | No |
| Agent header (`votal_device_agent/engine.py`, `model.py`) | laptop | No |

**Added guard-path latency: none.** Shield already has the message in memory.
Keeping it means writing up to 8 KB more per telemetry row, on the existing
async telemetry write, not on the response path.

## 3. Data model

No new Redis keys.

- **Device policy (`dlp_policy:{tenant}`)**: `privacy` gains
  `capture_full: bool` (default `false`):

  | `capture_excerpt` | `capture_full` | Kept |
  |---|---|---|
  | false | false | hash and length (default, unchanged) |
  | true | false | first 200 characters (unchanged) |
  | any | true | the whole message, up to 8,000 characters |

  `capture_full: true` wins. The portal saves the matching pair.
- **Telemetry rows**: the existing `device_prompt` block gets
  `capture: "full"`. `input_text` holds the whole message.
- **Size**: at most about 8 KB more per device row than today's 200
  characters. At 60 checks a minute per laptop (the agent's cap), the worst
  case is about 480 KB a minute per laptop. Real use is a few checks an hour
  per person. The runbook gets this sizing note.

## 4. API / interface

No new endpoints.

- **Agent to Shield**: `X-Shield-Capture` gains the value `full`. It is sent
  only when the signed bundle says `privacy.capture_full: true`.
- **`PUT /v1/tenant/me/dlp-policy`** accepts `privacy.capture_full`. Values
  other than true or false are refused.
- **Portal, Endpoint DLP > Policy > Privacy**: one choice with three options.
  - "Hash only (recommended)";
  - "First 200 characters";
  - "Full prompt": with the note "Shield keeps everything employees typed into
    AI apps that it checked, up to 8,000 characters per message. Tell
    employees, and check with your privacy or works-council process."
- **Telemetry**: rows with `capture: "full"` show the stored text like any
  other row. The device hint names the new option.

## 5. Security & backward compatibility

- **Default unchanged**: hash only. Full capture is a tenant opt-in. No
  escape-hatch flag is needed, because nothing changes unless a tenant turns
  it on.
- **What is stored is what Shield already received.** Values the laptop's
  redact rules mask (emails, keys, IDs) stay masked. Prompts a laptop rule
  blocked are never sent, so they are never stored.
- **Agents before this release** (0.5.4 and older) do not know `capture_full`.
  They keep sending `excerpt` or `hash` as the bundle's `capture_excerpt`
  says. So a tenant on Full prompt gets 200 characters from old agents until
  they upgrade. The portal says so under the option.
- **Shield never stores more than the header asks for.** A device-key call
  without the header, or with an unknown value, is treated as `hash`, as
  today.
- **Who can see it**: the same people who can read the tenant's Telemetry
  today. No new role.

## 6. Packaging & deploy

- No new dependencies. No new `admin_app.py` imports, so `Dockerfile.admin` is
  unchanged. No new environment flags.
- Rebuild both images (data and admin).
- Agent release **0.5.5** (tag `device-agent-v0.5.5`).
- Docs:
  - `docs/device-dlp-agent.md` (privacy table);
  - `docs/device-dlp-runbook.md` (the size note);
  - the package README.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Tenant on Full, agent 0.5.4 or older | 200 characters if `capture_excerpt` is also on, else hash only. Documented. |
| Message over 8,000 characters | The agent only sends the first 8,000, so that is what is stored. The row's length field keeps the true length. |
| Header says `full` but the key is not a device key | Ignored: only device-key calls are scrubbed or kept this way; other callers' telemetry is unchanged. |
| Unknown header value | Treated as `hash`. |
| Telemetry store full or down | Same as today: the row is dropped or spooled, and the guard answer is unaffected. |
| Policy turned back to Hash only | New rows store nothing. Rows already stored stay until retention removes them. Documented. |

## 8. Test plan (Definition of Done)

- **Policy:**
  - `capture_full` true and false;
  - a bad value is refused;
  - the bundle carries it;
  - the default stays false.
- **Server, for `hash`, `excerpt`, `full` and an unknown value:**
  - `_device_capture` and `_scrub_for_device` keep 0, 200 or all characters;
  - the guardrail messages are kept for `excerpt` and `full`;
  - `routes_classify` device meta says `capture: "full"` and `input_text` is the whole message;
  - a non-device key with `full` changes nothing.
- **Agent:**
  - sends `full` only when the bundle says `capture_full: true`;
  - `excerpt` when only `capture_excerpt`;
  - `hash` otherwise;
  - the laptop audit excerpt stays 200 characters.
- **Portal:**
  - the three options save the right pair;
  - the warning shows for Full;
  - the Telemetry hint names Full.
- **Suite:** `python -m pytest tests -q` green in a clean venv; the `pytest`
  CI gate passes.
- **Real check:**
  - set bankco to Full;
  - install 0.5.5 on the Mac;
  - send a 500-character prompt in ChatGPT;
  - the Telemetry row shows all of it.

## 9. Tasks

One branch, one commit per task, one PR after a clean-venv green run.

1. **Policy and portal** (admin, bundle): `privacy.capture_full`, the
   three-way choice with its note, the Telemetry hint.
2. **Shield telemetry** (data): accept `X-Shield-Capture: full` in
   `core/telemetry_middleware.py` and `api/routes_classify.py`.
3. **Agent 0.5.5**: send `full` from the bundle; version bump.
4. **Docs**: privacy table, runbook size note, README.

After merge: deploy both planes, tag `device-agent-v0.5.5`, set bankco to
Full, and do the real check above.
