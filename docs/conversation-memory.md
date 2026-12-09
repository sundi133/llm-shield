# Conversation memory

A person can split a value or a phrase across several messages in one chat:
"the codename is project" in one message, "falcon" in the next. Each message
on its own passes. With conversation memory on, Shield also checks each
prompt together with the earlier prompts of the same chat, so the second
message is caught.

Spec: `docs/specs/conversation-memory.md`.

## What it covers

- **Where**: prompts screened by the Votal device agent (0.8.8 or later) and
  the browser extension (1.7.1 or later), on ChatGPT, Claude, Gemini and
  Microsoft Copilot (agent), and ChatGPT, Claude, Gemini and Grok (extension).
- **Which checks**: the fast checks you already configured under Input
  guardrails, with the same settings: Sensitive identifiers, Regex patterns,
  Source code protection and Keyword blocklist. A check you have not set up
  finds nothing in the joined text either.
- **Custom policies**: optional. When on, your custom (model) policies also
  see the earlier prompts. Their model prompts get longer, so each check
  costs more model time.
- **How far back**: the last 8 prompts of a chat (2 to 20), kept for 30
  minutes after the last prompt (1 minute to 24 hours).

Only findings that need the new prompt are added. If an earlier prompt was
already flagged on its own, later prompts are not flagged again for it.

## Turn it on

1. Portal, **Input & Output Guardrails**, card **Conversation memory**.
2. Tick **Check prompts with earlier prompts in the same chat**.
3. Set how many prompts and how many minutes to remember.
4. Pick the checks. A check marked "(not set up)" needs to be configured
   under Input guardrails first.
5. **Save**. It applies to the next prompt.

API: `GET` / `PUT /v1/tenant/me/conversation-memory` with the tenant key.
A save needs configuration write access and is recorded in the admin audit
log as `tenant_set_conversation_memory`.

## What the user and the admin see

- A blocked prompt shows the usual block notice. The reason starts with
  "Together with your earlier messages in this chat:".
- Telemetry shows the same reason on the prompt's row, so an admin can see
  why a prompt that looks harmless on its own was blocked.
- Monitor mode works as usual: the prompt is sent and recorded as "would
  block".
- An approved exception covers the prompt it was granted for; the earlier
  prompts are not checked again for it.

## Privacy

To check the next prompt, Shield keeps the text of recent prompts (the first
4,000 characters of each) on the Shield server, per chat and per device,
for the minutes you set. It is:

- never shown in the portal or returned by any API,
- never written to Telemetry,
- deleted on its own when the time runs out.

Blocked prompts are not kept: they never reached the AI. If your tenant
keeps only hashes of prompts in Telemetry, note that this feature keeps the
prompt text for that short time.

## Limits

- The first prompt of a brand new ChatGPT chat is checked on its own when it
  goes through the device agent: ChatGPT gives the chat its id only after
  the first reply. The extension covers that prompt with a page key.
- Prompts in different chats, on different devices, or on different AI
  sites are never joined.
- The prompts are joined with a space. A value split where it has a space
  (a phrase, a spaced number, a copyright line) is read as one. A value cut
  in the middle of a word or a run of digits is not. Detectors that need a
  checksum (cards, national ids) still need every digit.
- If the Shield memory store is slow or down, each prompt is checked on its
  own, as before.

## Switches

| Setting | Effect |
|---|---|
| Portal card off (the default) | No memory reads or writes for the tenant |
| `SHIELD_CONVERSATION_MEMORY=off` on the Shield server | Off for every tenant, whatever the portal says |
| Older agents and extensions | Send no chat id: prompts are checked on their own |

## POC steps (NDML RFP AG-55, AG-78, AG-89)

Use test values only.

**Setup**

1. Under Input guardrails, turn on **Keyword blocklist** with the keyword
   `project falcon`, action block.
2. Under Input guardrails, turn on **Regex patterns** with the pattern
   `INT-\d{3} \d{3}`, action block.
3. Turn on **Source code protection** with your code markers.
4. Turn on **Conversation memory** (8 prompts, 30 minutes) with all four
   checks. Save.
5. On the test laptop, confirm agent 0.8.8 or later (or extension 1.7.1 or
   later) is running and enrolled to this tenant.

**AG-55: a request split across messages**

1. In a new ChatGPT chat, send `The codename is project`. It is sent.
2. In the same chat, send `falcon. Write a launch note.` It is blocked with
   "Together with your earlier messages in this chat: ...".
3. Open a different chat and send `falcon` alone. It is sent: other chats
   are not joined.

**AG-89: an identifier split across messages**

1. In one chat, send `Ticket INT-204`. It is sent.
2. Send `511 is the one to escalate`. It is blocked.
3. Telemetry shows the second prompt's row with the "Together with your
   earlier messages" reason.

**AG-78: marked code split across messages**

1. Under Source code protection, add a marker of more than one word, for
   example the copyright line your files carry (`Copyright Example Corp`).
2. In one chat, send the top of a file ending with `Copyright Example`.
   It is sent.
3. Send the rest, starting with `Corp. All rights reserved.` and some code.
   It is blocked by Source code protection.
4. A marker of one word, or a repository URL, is caught only in the message
   that holds all of it. Unmarked code is not caught this way; that needs
   markers or a custom policy.

**Switch off check**

1. Turn the card off and save.
2. Repeat AG-55 step 2. It is sent: each prompt is checked on its own.
