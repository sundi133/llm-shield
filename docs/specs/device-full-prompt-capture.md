---
title: "Spec: Store the full prompt from device agents (opt-in)"
layout: default
nav_exclude: true
permalink: /specs/device-full-prompt-capture/
description: A third privacy setting for Endpoint DLP. Besides hash only and a 200-character excerpt, a tenant can keep the whole prompt each laptop sent to Shield, shown in Telemetry.
---

# Spec: Store the full prompt from device agents (opt-in)

> Status: **APPROVED and built** (2026-12-02). User: "store everything
> not just first 200 characters", then "show the full prompt not just excerpt
> and sent new prompt only" and "you fix the code so telemetry sees the
> prompt". Revision 2 adds section 4.1 (newest typed prompt only) and builds
> the setting as a policy field, not a three-way portal control.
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

- A tenant can set **`privacy.capture_full: true`** in Endpoint DLP > DLP
  policy (the policy is edited as JSON there today).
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
| Newest typed prompt (`icap/extract.py` `typed`, agent `capture.py`, `ws.py`) | laptop | No |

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
- **Portal, Endpoint DLP > DLP policy**: the JSON editor accepts
  `privacy.capture_full`; the validator refuses anything but true or false.
  A three-way control is a later polish, not in this build. Tell employees,
  and check with your privacy or works-council process before turning it on.
- **Telemetry**: rows with `capture: "full"` show the stored text like any
  other row, with a note when the laptop cut a prompt at 8,000 characters.
  The device hint names both settings.
- **Storage caps**: the Redis telemetry row keeps 500 characters for every
  other row and up to 8,000 for a full device row (`storage/audit_log.py`);
  the ClickHouse row follows the same cap when
  `SHIELD_CLICKHOUSE_STORE_INPUT_TEXT` is on (`storage/telemetry_rows.py`).

### 4.1 Only the newest typed prompt (revision 2)

Telemetry rows from a laptop running Claude Code showed `<system-reminder>`
blocks, CLAUDE.md and tool output (`git status`) instead of what the person
typed. Anthropic and OpenAI bodies carry tool results and the coding agent's
reminders inside the `user` message, and the agent sent the whole last user
message to Shield.

- `icap/extract.Extracted` gains `typed`: the text the person typed in the
  **newest** user message of a `messages` body (Anthropic, OpenAI chat,
  chatgpt.com). It drops `tool_result`, `tool_use` and other non-typed blocks
  and every `<system-reminder>...</system-reminder>` section. It is `""` when
  the newest message has nothing typed (an agent's tool-result step), and
  `None` for shapes not worked out (Google, Responses `input`, `prompt`).
- The agent's proxy and WebSocket paths ask Shield about `typed` when it is
  set, else `last_user` as before. A `""` turn is not sent
  (`model_state: shield_no_turn`).
- **Fix in 0.5.6.** The newest *turn* is the run of user messages after the
  last assistant message, and its newest message with typed text wins. The
  ChatGPT desktop app (macOS) sends the typed prompt followed by a user
  message with nothing typed; 0.5.5 read only that last message, logged
  `shield_no_turn` and never sent the prompt to Shield, so the desktop app
  stopped blocking (0.5.3 used `last_user` and did not have this problem). A
  tool-result step still gives `""` without looking further back, and a turn
  is never taken from before the last assistant message, so an earlier
  prompt is not sent again.
- **What does not change:** the laptop's rules still sweep the whole body
  (`Extracted.text`), so a secret in a tool result is still blocked or
  redacted locally. ICAP's Tier 2 keeps using `last_user`; the gateway is
  unchanged. Trade-off, stated: Shield's model no longer sees tool output a
  coding agent sends back; only the rules do.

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
- **Storage:** the Redis row keeps 8,000 for full device rows and 500 for
  the rest; the ClickHouse row follows the same cap.
- **Newest typed prompt:** reminders and tool results are dropped; a
  tool-result step sends nothing; OpenAI chat and chatgpt.com send the newest
  turn; other shapes leave `typed` unset; rules still block a secret in a
  tool result; ICAP `last_user` is unchanged.
- **Portal:** full rows render the message; the hint names both settings.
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
   Telemetry rendering and hint.
2. **Shield telemetry** (data): accept `X-Shield-Capture: full` in
   `core/telemetry_middleware.py` and `api/routes_classify.py`.
3. **Agent 0.5.5**: send `full` from the bundle; version bump.
4. **Docs**: privacy table, runbook size note, README.
5. **Newest typed prompt** (laptop, section 4.1).

After merge: tag `device-agent-v0.5.5` **before** deploying (kits made by
the new Shield pin 0.5.5), deploy both planes, set bankco to
`capture_full: true`, and do the real check above.
