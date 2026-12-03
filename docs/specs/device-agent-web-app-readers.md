---
title: "Spec: Gemini, Copilot and claude.ai prompts on the device agent"
layout: default
nav_exclude: true
permalink: /specs/device-agent-web-app-readers/
description: The laptop agent screens prompts typed into the Gemini, Copilot and claude.ai web apps again, after each moved its prompt to a new host or request format. Readers for the new formats, the new hosts covered, and a log line that names the request so the next change is found from the laptop.
---

# Spec: Gemini, Copilot and claude.ai prompts on the device agent

> Status: **DRAFT**, awaiting approval (2026-12-03).
> User: "what about gemini, can agent block gemini as well", "parsing will
> be bit different", "look at how browser extension does it", "also do it
> copilot, claude.ai and see browser extension how it parses".
> Planes:
> - **device agent** (laptop): new readers and hosts;
> - **admin**: the tenant root and each laptop's CA cover the new hosts;
> - **data**: unchanged. A prompt goes to `/guardrails/input` with the
>   device key, as for every other AI host.

## 1. Problem & outcome

On the user's Mac (agent 0.6.0, `agent.log`), not one prompt typed into
Gemini, Copilot or claude.ai in a browser reached Shield:

| App | Lines in agent.log | What they are |
|---|---|---|
| gemini.google.com | 18, all `shield_no_turn` | Gemini's background calls |
| claude.ai | ~200, all `shield_no_turn` (58 of them 2,104 bytes, 7 of 11,783) | unknown: the line does not say which request |
| copilot | 0 | nothing reaches the agent |

### How the browser extension does it, and why the agent cannot

The extension never reads requests. Its content script
(`examples/browser-extension/content.js`, `SITES`) finds the site's prompt
box (`rich-textarea .ql-editor` on Gemini, `div.ProseMirror` on claude.ai,
`textarea#userInput` on Copilot), reads the typed text when Send is pressed,
and checks it (through the agent's `/v1/local/check` when the laptop has
one, `agent_client.js`). The wire format never matters to it, only the page.

The agent is a proxy. It sees requests, never pages, so it must find the
typed text inside each app's request, and an app that moves its prompt to
another host or format silently goes unscreened. That is what happened.

### Measured 2026-12-03 (in-app browser, signed out)

**Gemini** no longer sends prompts to `gemini.google.com`:

```
POST https://geminiweb-pa.clients6.google.com/v1/processSession?VER=8&gsessionid=...&SID=...&RID=...
content-type: application/x-www-form-urlencoded
count=2&ofs=0&req0___data__=<base64 protobuf, ~1.8 KB>&req1___data__=<base64 protobuf>
```

- A Google WebChannel batch: `reqN___data__` fields, each URL-safe base64
  of a protobuf message.
- `req0` is session data (locale, ids, an attestation token).
- The typed text is at protobuf path **2 → 9 → 1** of one of the messages:
  "and of Spain" was `12 12 08 01 4a 0e 0a 0c "and of Spain"`. The first
  prompt and a follow-up had the same shape.
- `geminiweb-pa.clients6.google.com` is not an AI host, so the PAC sends it
  DIRECT and the agent never sees it. The existing reader (`_gemini_web`,
  `StreamGenerate` with `f.req`) matches nothing now.
- Not yet measured signed in (task 0).

**Copilot**: `copilot.microsoft.com` now redirects to **`copilot.com`**,
which is not an AI host either. It asks to sign in before chatting, so the
request shape is not measured (task 0). The existing reader
(`_copilot_signalr`) knows the SignalR shape measured from M365 Copilot.

**claude.ai** needs a sign-in, so the request is not measured (task 0). The
existing reader (`_claude_rpc`, protobuf `ConversationService/PerformAction`,
text at path 2 → 3) matches nothing on this Mac.

### Outcome

- With agent 0.6.3 and a reissued root, a prompt typed into Gemini,
  Copilot or claude.ai in any browser is checked like a ChatGPT prompt:
  rules first, then Shield, then block or allow; one log line and one
  Telemetry row.
- A `shield_no_turn` line names the request (`POST /v1/processSession`), so
  the next format change is found from a laptop's log, not by guessing.

### Non-goals

- The desktop apps (Claude Desktop, Copilot app); they are their own change.
- Redacting inside protobuf: as today for every non-JSON body, a redact
  verdict on Gemini blocks (`capture.rewrite_body` returns None, the request
  gets the "could not be removed" notice). JSON bodies keep rewriting.
- The ICAP gateway and the public SWG: they share `icap/extract.py`, so they
  get the readers, but adding the new hosts to their Squid `ai_hosts` lists
  is a follow-up.
- Changing the extension. It already works for all three.

## 2. Plane & latency contract

- **Device agent**: two new readers in `icap/extract.py`, tried before the
  generic path like the others (`_WEB_APP_TURNS`). Each is gated on host and
  path first, so every other request pays one string compare.
- **Admin**: `effective_ai_hosts` grows companion hosts (section 3); the
  root, the laptop intermediate and the kits already use it.
- **Off the guard path.** Nothing changes in `/guardrails/*`, `cap/mint` or
  `tools/call`; Shield sees one more kind of typed prompt.

## 3. Data model

No new keys and no stored-policy change. A **companion host** is a host an
app needs that follows from one already listed:

```python
COMPANION_HOSTS = {
    "gemini.google.com":     ("geminiweb-pa.clients6.google.com",),
    "copilot.microsoft.com": ("copilot.com",),
}
```

- `core/dlp/device_policy.effective_ai_hosts` adds a listed host's
  companions, exactly as it adds `www.google.com` for `google_ai_mode`. The
  stored `ai_hosts` is unchanged, so policy hashes and bundles stay the same
  and pre-0.6.3 agents see nothing new.
- The agent's `Engine` derives the same set from the bundle's `ai_hosts`
  (`engine.py`, where `google_ai_mode` adds its host). A test holds the two
  tables equal, as `DEFAULT_AI_HOSTS` is held today.
- Only the exact host is added: `geminiweb-pa.clients6.google.com`, never
  `clients6.google.com`, which carries other Google APIs.
- A tenant that removed `gemini.google.com` gets no companion. Listing a
  companion by hand is allowed and changes nothing.

## 4. API / interface

- **Readers** (`icap/extract.py`):
  - `_gemini_channel`: host `geminiweb-pa.clients6.google.com`, path ending
    `/v1/processSession`, form body. Base64-decode each `reqN___data__`, read
    `protowire.strings_at(msg, (2, 9, 1))`, newest non-empty wins. Tier 1
    sees the turn and the body (base64 hides nothing typed: the turn is
    decoded).
  - Copilot and claude.ai: whatever task 0 measures. If the shape is JSON
    or SignalR, the existing readers get the new host/path; if new, a reader
    like the others. No reader is written from a guessed shape.
- **Block response** (`blocks.py`): `geminiweb-pa.clients6.google.com`
  answers Google-shaped (`_GOOGLE`), `copilot.com` generic.
- **Log line**: `shield_no_turn` lines add the method and path without its
  query string (`POST /v1/processSession`). No body, no query values.
- **Portal**: nothing new. The root's `missing_hosts` already lists the
  companions until reissue, and the Device DLP page already shows it.

## 5. Security & backward compatibility

- **Default**: the companions follow from hosts tenants already list
  (`gemini.google.com` and `copilot.microsoft.com` are defaults), so after
  the root is reissued and the MDM profile re-pushed, these apps are
  screened with no policy edit. This widens what a default policy inspects,
  which is the point: those prompts were meant to be screened.
- **Nothing breaks before reissue.** Since 0.5.7 the agent routes only hosts
  the laptop's CA covers (google-ai-mode spec, task 1), so an uncovered
  companion stays DIRECT, as today, and the portal shows the root as stale.
- **Escape hatch**: remove `gemini.google.com` / `copilot.microsoft.com`
  from `ai_hosts` (drops the companion too); on a laptop,
  `VOTAL_COMPANION_HOSTS=off` keeps the 0.6.2 host set.
- **Pinning**: Chrome and Safari accept a locally installed root for Google
  and Microsoft hosts, as they already do for `gemini.google.com` today.
- **Privacy**: the new log field is the request path only.

## 6. Packaging & deploy

- No new dependency (`icap/protowire.py` already decodes protobuf). No new
  admin import (`device_policy.py` is already in `Dockerfile.admin`).
- Agent **0.6.3** (`_version.py`, `DEFAULT_AGENT_VERSION`, installer test),
  on top of 0.6.2 (#618, Perplexity) and 0.6.1 (#617, log cap).
- Rollout per tenant: reissue the root (portal), re-push the MDM profile,
  install 0.6.3. Runbook section in `docs/device-dlp-runbook.md`.

## 7. Failure modes & edge cases

- **Empty, malformed, non-base64, truncated protobuf, `count=0`, acks**
  (`req0___data__=IgIIAQ==`): the reader returns None; the generic path runs
  as today (no turn, logged with its path). Never raises.
- **Several `reqN` fields**: every one is decoded; the turn is the newest
  non-empty string at 2 → 9 → 1. Session data never has that path (measured).
- **Huge body**: `MAX_BODY` (1 MiB) as today; base64 is decoded per field,
  capped at `max_chars`.
- **Gemini changes again**: the reader returns None, the line names the
  path, nothing fails closed that did not before.
- **Signed-in Gemini still on StreamGenerate**: the old reader stays.
- **Shield down / slow**: unchanged (tenant `on_unreachable`).
- **Old agents** (before 0.6.3) with a reissued root: they read `ai_hosts`
  only, so companions are never routed to them; no change.

## 8. Test plan (Definition of Done)

- Extract: the measured Gemini body (ids replaced) gives exactly the typed
  text; first prompt and follow-up; host and path gating (another
  `clients6.google.com` host, another path); every malformed case in §7.
- Agent: Shield is asked about the typed text only; a CREDS prompt blocks;
  an SSN rule blocks before Shield; a redact verdict blocks with the notice.
- Companions: `effective_ai_hosts` adds them only when the parent is listed;
  stored policy and hash unchanged; root `missing_hosts` lists them until
  reissue; the laptop intermediate covers them after; the agent's table
  equals the server's.
- PAC: a companion is routed only when the CA covers it.
- Log: a `shield_no_turn` line carries method and path, never the query.
- Copilot and claude.ai: the measured bodies from task 0, the same cases.
- Full suite green in a clean venv; CI `pytest` passes.

## 9. Tasks (one branch, a commit each, one PR)

0. **Measure, signed in** (with the user, in Chrome DevTools Console; the
   snippet prints only URL and body, no cookies): Gemini (confirm
   `processSession`), Copilot on `copilot.com`, claude.ai. Record the shapes
   here. **Gate**: no reader is built for an app until its shape is in this
   section.
1. **Log the request**: `shield_no_turn` lines carry method and path. Useful
   on its own; the next format change shows up in a log.
2. **Companion hosts**: server `effective_ai_hosts`, agent `Engine`, the
   equality test, `blocks.py`, runbook.
3. **Gemini** `_gemini_channel` reader and tests; agent 0.6.3.
4. **Copilot** reader or host/path update, from task 0's shape.
5. **claude.ai** reader update, from task 0's shape.

After merge: tag `device-agent-v0.6.3`; manual Mac test of all three apps
with the extension off.
