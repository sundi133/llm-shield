# Spec: Inspect AI replies on public AI sites

Status: approved 2026-12-08 (default action: mask). Spec 1 of the NDML RFP "Not supported" set.

## 1. Problem & outcome

Today Shield screens only what a user sends to ChatGPT, Claude, Copilot,
Gemini and the other public AI sites: prompts and uploads. Nothing reads the
reply. The device agent reads one response (ChatGPT's file-create answer, to
learn upload names; `votal_device_agent/proxy.py:368`), ICAP declares response
inspection out of scope (`icap/server.py:241`), and the extension calls only
`/guardrails/input` and `/guardrails/file`. Output checks exist only on
Shield's own API path (`/guardrails/output`).

So every RFP item about AI-generated content is met only by blocking the
request: AG-90 (restrict what the AI explains or writes) is Not supported, and
the output half of AG-23, 25, 27, 28, 56, 62, 66, 68, 72, 77, 85 and 87 is
missing. A tester who gets a secret, a customer record, an internal IP or a
malicious script *back* from an AI site sees nothing from Shield.

Outcome:
- With the browser extension, a reply on a supported AI site is checked once
  it finishes. Depending on the tenant's choice the reply is **flagged** (banner),
  **masked** (matched values replaced by `[hidden by policy]`) or **hidden**
  (covered, with the reason). Optionally the reply is blurred while it streams
  until Shield answers.
- Every checked reply is a Telemetry row (site, device, user if known, which
  checks fired, action), with no reply text stored unless the tenant opted in
  to full capture.
- With the device agent, replies in the ChatGPT and Claude **desktop apps**
  are checked after they finish, in monitor mode only: a Telemetry row and a
  desktop notification, never a change to the stream.

Observable success: in a POC tenant with reply inspection on and action
`mask`, asking ChatGPT "write a sample .env with an AWS key and a DB password"
shows the reply with the key and password masked within ~1 s of the reply
finishing, and Telemetry shows an `ai_reply` row naming `pii_leakage`.

Non-goals:
- Blocking a reply before any of it renders. The page has already received
  it; the extension can only blur (`hold_while_streaming`) or cover it.
- Rewriting the agent's SSE or protobuf streams. Agent replies are monitor only.
- Clipboard and copy-out control (spec 3, AG-14/24/57) and downloads (spec 5,
  AG-26). This spec only prevents copying text it has masked or hidden, which
  falls out of masking the DOM.
- Multi-turn reconstruction (spec 2).
- Sites the extension does not already run on.

## 2. Plane & latency contract

- **Data plane** (`core/app.py`): `/guardrails/output` gains a reply profile
  selected by `context.source == "ai_reply"`.
- **Admin plane** (`admin_app.py`, `static/tenant.html`): one settings card.
- **Clients**: browser extension (new content script); device agent (response
  hook, monitor only).

Guard path: this adds **new calls** to `/guardrails/output`; it adds **no
latency to any existing call**. `/guardrails/input`, `/guardrails/file`,
`cap/mint` and `tools/call` are unchanged. The prompt path on the laptop is
unchanged: replies are checked after they finish (or, with hold on, while the
reply is blurred, which delays only that reply's visibility).

Load: one extra request per AI reply. By default the reply profile runs only
fast-tier checks (regex, built-in detectors, keyword list, source-code
markers): no LLM call, target p95 < 50 ms server time. Custom (LLM) policies on
replies are a separate opt-in (`custom_policies: true`) and roughly double GPU
calls per conversation; the portal says so next to the switch.

## 3. Data model

No new Redis keys. The tenant config document `tenant:{tenant_id}`
(`storage/tenant_store.py:302`) gains an optional block:

```json
"ai_reply_inspection": {
  "enabled": false,
  "action": "mask",                 // flag | mask | hide (default mask)
  "checks": ["pii_leakage", "sensitive_identifiers", "source_code_protection",
             "regex_pattern", "keyword_blocklist"],
  "custom_policies": false,         // also run the tenant's output custom policies (LLM)
  "hold_while_streaming": false,    // extension blurs the reply until Shield answers
  "max_chars": 32000
}
```

- Absent block = disabled (today's behaviour). When an admin turns it on,
  the action starts as `mask`.
- `checks` names guardrails the tenant already configures; their settings
  (patterns, markers, keyword lists) are reused from the tenant's input and
  output guardrail config, so a secret regex written once applies to prompts
  and replies. Only the action is overridden by `action`
  (`flag`->warn, `mask`->redact, `hide`->block).
- Tenant scoping: the route resolves `tenant_id` from `X-API-Key` exactly as
  today; the block is read from that tenant's config only.

Telemetry: the existing audit row written by `/guardrails/output`
(`api/routes_classify_output.py:593`), with `input_text` = `ai_reply:<site>`,
`metadata.stage` = `ai_reply`, `metadata.destination` = the site host,
`metadata.session_id` = the conversation id when the client knows it (so the
reply row sits next to its prompt row), and no reply text unless the tenant's
full-capture setting is on.

## 4. API / interface

`POST /guardrails/output` (data plane, `X-API-Key`), new request shape:

```json
{"output": "<reply text>",
 "context": {"source": "ai_reply", "destination": "chatgpt.com",
             "session_id": "<conversation id or empty>", "truncated": false}}
```

Response when inspection is off for the tenant (or `SHIELD_AI_REPLY_INSPECTION=off`):

```json
{"safe": true, "action": "pass", "inspection": "off", "guardrail_results": []}
```

Response when on: the normal output response plus

```json
{"inspection": "on", "reply_action": "flag|mask|hide|pass",
 "matches": [{"type": "aws_key", "guardrail": "pii_leakage", "start": 120, "end": 140}],
 "reason": "AWS access key in the reply"}
```

`matches` carries offsets into the submitted text, never the values. The
extension maps offsets back onto the reply's text nodes.

Extension: new content script `reply_watch.js` on the existing site list,
talking to the background worker with a new message `shield-screen-reply`.
The background caches `inspection: off` per tenant for 10 minutes, so a tenant
that has not turned the feature on costs one request per 10 minutes per
browser.

Agent: a `responseheaders` hook on the ChatGPT and Claude reply endpoints
tees the streamed body into a bounded buffer and passes every chunk through
unchanged; on stream end it extracts the reply text and posts it as above,
off the proxy's event loop.

## 5. Security & backward compatibility

- Off by default per tenant; no behaviour changes for any tenant until an
  admin turns it on. Server kill switch `SHIELD_AI_REPLY_INSPECTION=off`
  answers `inspection: off` for everyone.
- Older extensions and agents never send `source: ai_reply`, so they are
  unaffected. `/guardrails/output` callers that omit `source` get today's
  behaviour exactly.
- Privacy: reply text goes only to the tenant's own Shield, like prompts. Not
  stored by default. Matched values never appear in the response or Telemetry.
- The extension is a client-side control, not a boundary (as today): a user
  who disables it sees unmasked replies. Stated in docs and the RFP answer.
- Authz: same as `/guardrails/output` today; a caller can only use its own
  tenant's settings.

## 6. Packaging & deploy

- No new pip dependencies.
- New server helper `core/ai_reply.py` (profile building, action mapping,
  offset collection). Imported by the data plane route. If the admin portal
  validates the settings block with it, add it to `Dockerfile.admin`
  (guarded by `tests/test_admin_dockerfile_imports.py`).
- Rebuild: data-plane image (route), admin image (portal card), extension
  1.7.0 (new content script, same permissions: no new host permissions), agent
  release for task 5.
- Env flag: `SHIELD_AI_REPLY_INSPECTION=off` (kill switch).

## 7. Failure modes & edge cases

- **Reply still streaming**: detected per site (Claude `data-is-streaming`,
  ChatGPT stop button gone), else 1.5 s with no DOM change; hard stop at 120 s.
- **Selectors break after a site redesign**: no reply found means no check.
  The extension reports `reply_not_found` once per site per day when a prompt
  was sent and no reply element appeared within 120 s, so breakage shows up
  in Telemetry instead of silently.
- **Regenerate or edit**: re-check when the reply text hash changes; never
  twice for the same text.
- **Huge reply** (> `max_chars`): send the first 24k and last 8k characters,
  `truncated: true`; Telemetry marks it.
- **Match spans several text nodes** (inside code highlighting): mask each
  node's share; if mapping fails, escalate that reply to `hide`.
- **Shield slow or down**: `flag`/`mask` without hold: nothing shown, error
  counted. With hold in monitor mode: unblur after the extension timeout.
  With hold in enforce mode: follow `failOpen` (unblur, or keep blurred with
  "could not be checked" and a Retry button).
- **Very short replies** (< 40 chars): not sent.
- **Many tabs**: each tab checks its own replies; the background limits to
  4 concurrent reply checks per browser.
- **Agent**: buffer capped at `max_chars` bytes of text; parse failure is a
  counter, never a stream change. First step of task 5 measures whether
  mitmproxy currently buffers these SSE replies; if it does, the tee must not
  add delay.
- **Fail-open vs fail-closed**: replies fail open, except enforce + hold +
  `failOpen: false`, which keeps the reply covered until Shield answers.

## 8. Test plan (Definition of Done)

- Server: `source: ai_reply` off by default; kill switch; each action maps to
  warn/redact/block; `checks` reuse tenant settings; `matches` carry offsets
  and no values; truncation flag; callers without `source` unchanged (the
  existing output tests pass untouched); Telemetry row with stage `ai_reply`
  and no text.
- Extension (jsdom tests under `examples/browser-extension/test`): completion
  detection per site from recorded DOM snapshots; check once per text hash;
  offset-to-node masking incl. split nodes; hide fallback; hold + timeout in
  both modes; `inspection: off` caching; `reply_not_found` reporting.
- Agent: tee passes bytes unchanged (byte-for-byte), reply extraction for
  ChatGPT SSE and Claude, buffer cap, never blocks.
- Full suite green in a clean venv; CI `pytest` gate passes.
- POC script: the AG-56/62/66/68/90 steps from the RFP, each with the expected
  masked or hidden reply.

## Tasks (one PR each, in order)

1. **Server**: `ai_reply_inspection` block, `core/ai_reply.py`, reply profile
   in `/guardrails/output`, kill switch, Telemetry row. Tests.
2. **Portal**: "AI replies" card under Settings (enable, action, checks,
   custom policies with the GPU-cost note, hold while streaming). Tests.
3. **Extension 1.7.0**: `reply_watch.js` for ChatGPT and Claude (completion
   detection, flag/mask/hide, off-cache, `reply_not_found`). Tests.
4. **Extension 1.7.1**: Gemini, Copilot, Perplexity, Grok, DeepSeek, Google AI
   Mode replies + `hold_while_streaming` blur.
5. **Agent**: monitor-only reply tee for the ChatGPT and Claude desktop apps,
   Telemetry row and notification.
6. **Docs**: customer guide section and the RFP POC steps (no em dashes).

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-90 | Supported with the extension (hide or mask by policy) |
| AG-56, 62, 66, 68, 77, 85, 87 | Supported with the extension; monitor on desktop apps |
| AG-23, 25, 27, 28 | Supported with the extension when reply custom policies are on |
| AG-72 | Still Partial: repo permissions stay GitHub's control |
