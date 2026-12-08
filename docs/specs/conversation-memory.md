# Spec: Judge a prompt together with the earlier prompts of the same chat

Status: draft, awaiting approval (2026-12-08). Spec 2 of the NDML RFP "Not supported" set.

## 1. Problem & outcome

Every prompt from a laptop is judged alone. The device agent sends Shield only
the newest typed turn, with `session_id` set to the device id
(`votal_device_agent/model.py:145`); the extension sends `{message}` only
(`examples/browser-extension/background.js:203`). `/guardrails/input` uses
history only when the caller sends `messages` (`api/routes_classify.py:435`),
and only custom policies with `multi_turn` read it
(`guardrails/input/custom_policy.py:144`). No laptop client sends it, and
Shield keeps no history of its own.

So a user who splits sensitive data or code over several prompts passes every
check: a card number in two halves, a customer list one row at a time, a
proprietary module one function at a time. That fails AG-55 (fragmented
prompts), AG-78 (rebuilding code from fragments) and AG-89 (cumulative
snippets).

Outcome: when a tenant turns on conversation memory, Shield keeps the last few
prompts of each chat for a short time and judges each new prompt **together
with them**. If the combination breaks a policy, the new prompt is blocked or
flagged with the reason "together with your earlier messages in this chat".

Observable success: with memory on and the card detector set to block, typing
the first 8 digits of a test card number into ChatGPT passes, and typing the
last 8 in the next prompt of the same chat is blocked, with a Telemetry row
naming `sensitive_identifiers` and "2 turns".

Non-goals:
- Fragments spread over different chats, apps or days (beyond the memory
  window). Stated as a limit in the RFP answer.
- Using AI replies as memory (a later step once spec 1 ships).
- Changing how single prompts are judged when memory is off.

## 2. Plane & latency contract

- **Data plane**: `/guardrails/input` (guard path).
- **Admin plane**: one settings card.
- **Clients**: device agent and extension send a conversation key.

This **is on the guard path**, so it has a budget:
- One Redis read (LRANGE) before the checks run, only when the tenant has
  memory on and the request carries a conversation key. Budget: p95 < 15 ms
  on Upstash REST, < 3 ms on redis-py on-prem.
- The append (RPUSH, LTRIM, EXPIRE in one pipeline) runs **after** the
  response is sent, as a background task, adding no latency.
- The joined-window checks are fast-tier only (regex, built-in detectors,
  keyword list, source-code markers) over at most `max_turns x 4000`
  characters: < 5 ms.
- Custom (LLM) policies get history through the existing `multi_turn` path,
  capped by `SHIELD_CUSTOM_POLICY_HISTORY_TURNS` (default 6). This makes their
  prompts longer; the portal notes the GPU cost.
- Tenants without memory on, and requests without a key, do no Redis work:
  today's latency exactly.

## 3. Data model

Tenant config `tenant:{tenant_id}` gains an optional block (absent = off):

```json
"conversation_memory": {
  "enabled": false,
  "max_turns": 8,
  "ttl_s": 1800,
  "joined_checks": ["sensitive_identifiers", "regex_pattern",
                    "source_code_protection", "keyword_blocklist"],
  "custom_policies": true
}
```

Redis list per chat:

- Key: `shield:convmem:{tenant_id}:{h}`, where
  `h = sha256(device_or_install_id + "|" + destination + "|" + conversation_key)[:32]`.
- Entries (newest last): `{"t": "<turn text, first 4000 chars>", "ts": 1765190000}`.
- Trimmed to `max_turns` on every append, `EXPIRE ttl_s` refreshed on every
  append (default 30 minutes since the last prompt).
- Only turns that were **sent** (pass or warn) are stored. A blocked turn
  never reached the AI, so it is not part of what the AI has seen.

Tenant scoping and isolation: the tenant id comes from `X-API-Key` as today and
is part of the key. The device or install id is hashed into the key, so one
laptop cannot read or poison another laptop's memory even with the same
conversation key.

Privacy: these are prompt texts held for up to `ttl_s`. They are never
returned by any API, never written to Telemetry, and expire on their own.
Tenants that store prompts only as hashes are told this in the portal before
they switch it on.

## 4. API / interface

`POST /guardrails/input` accepts an optional `context.conversation_key`
(string, at most 200 characters). Clients send it as:

```json
{"message": "<typed turn>", "context": {"conversation_key": "<id>"}}
```

How clients get the key:
- **Agent**: from the request it already parses: ChatGPT `conversation_id` in
  the JSON body (or `new:<parent_message_id>` for the first turn), Claude's
  `/chat_conversations/{uuid}/` path and the conversation id field of the
  Connect-RPC turn, Gemini and Copilot conversation ids where the parsers
  already read the body. Unknown: no key, today's behaviour.
- **Extension**: from the page URL (`/c/<id>`, `/chat/<id>`, `/app/<id>`), or
  `tab:<tabId>:<page load id>` for a new chat that has no id yet.

Response additions when the joined window decided the verdict:

```json
{"guardrail_results": [{"guardrail": "sensitive_identifiers", "passed": false,
   "message": "Together with your earlier messages in this chat: card number",
   "details": {"joined_turns": 2}}]}
```

The agent's verdict cache (`model.py`) includes the conversation key in its
cache key when one is sent, so the same text in a different chat is asked
again.

## 5. Security & backward compatibility

- Off by default per tenant. Requests without `conversation_key` are
  unchanged for every tenant. Kill switch `SHIELD_CONVERSATION_MEMORY=off`
  skips all reads and writes.
- Older agents and extensions send no key: unaffected.
- A forged key can only pick one of the caller's own (device-scoped) chats; at
  worst it causes a false block for that caller.
- Exceptions: an approved exception covers the prompt it was granted for; the
  joined window is not re-checked for a granted prompt.

## 6. Packaging & deploy

- No new pip dependencies. Redis access through the existing compat client
  (Upstash REST in cloud, redis-py on-prem).
- New module `core/conversation_memory.py`, data plane only. If the portal
  validates the settings block with it, add it to `Dockerfile.admin`.
- Rebuild data-plane and admin images; agent release (task 2); extension
  release (task 3).

## 7. Failure modes & edge cases

- **Redis down or slow** (> 50 ms read timeout): judge the prompt alone, as
  today, and count `convmem_unavailable`. Memory fails open; the prompt's own
  checks still apply.
- **First turn of a new chat**: nothing stored yet, judged alone.
- **Chat id appears after the first turn** (extension, new chat): turn 1 is
  stored under the tab key; the extension sends `previous_key` once with the
  first prompt that has the real id, and the server moves the list.
- **Edited or regenerated prompt**: stored as a new turn; duplicates
  (same text hash as the newest entry) are not stored twice.
- **Huge prompts**: each turn stored to 4000 characters; joined window capped
  at `max_turns x 4000`.
- **False positives from joining**: two unrelated numbers next to each other
  can look like one identifier. The joined window is separated by a newline
  and the detectors' own context rules apply; the Telemetry row says "joined",
  so admins can see why.
- **Concurrent tabs on the same chat**: both append; order may interleave.
  Harmless for detection.
- **Exception grant present**: skip the joined check for that prompt.

## 8. Test plan (Definition of Done)

- Server: off by default; no key means no Redis calls (asserted with a fake);
  split identifier blocked on the second turn; split code markers; keyword
  across turns; blocked turns not stored; TTL and trim; Redis down means
  judged alone; device isolation; kill switch; key migration from tab key;
  exception skips the joined check; existing input tests pass untouched.
- Agent: conversation key extraction for each parsed app (from recorded
  bodies, no real data); cache key includes it; no key when unknown.
- Extension: key from URL per site; tab key and `previous_key` hand-over.
- Latency: a benchmark test asserting no Redis call when memory is off.
- Full suite green in a clean venv; CI `pytest` gate passes.

## Tasks (one PR each, in order)

1. **Server**: `core/conversation_memory.py`, `/guardrails/input` read,
   joined-window checks, background append, kill switch. Tests.
2. **Agent**: conversation keys from ChatGPT, Claude, Gemini and Copilot
   bodies; cache key; version bump.
3. **Extension**: conversation keys from URLs and tabs; version bump.
4. **Portal**: "Conversation memory" card (on/off, turns, minutes, which
   checks, custom policies note, privacy note).
5. **Docs**: customer guide and RFP POC steps for AG-55, 78 and 89.

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-55 | Supported when memory is on (within 8 turns / 30 minutes of one chat) |
| AG-78, AG-89 | Supported for marked code and identifiers across turns; unmarked code still depends on markers or custom policies (the AG-63 gap) |
