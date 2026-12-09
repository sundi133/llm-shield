# Copy and paste controls

AI replies leave the AI site by copy and paste: a PowerShell one-liner pasted
into a terminal, a drafted email pasted into Outlook, a code block pasted
into a ticket. Copy and paste controls check text as it is copied out of an
AI reply, and notice when that text is pasted into your work apps.

Spec: `docs/specs/clipboard-copy-controls.md`.

## What it covers

| Where the copy happens | What checks it | Version |
|---|---|---|
| ChatGPT, Claude, Gemini, Copilot, Perplexity, Grok and DeepSeek in Chrome, Edge or Firefox | the browser extension | 1.8.0 or later |
| The ChatGPT and Claude desktop apps on macOS and Windows | the Votal device agent's clipboard helper | 0.8.9 or later |

| Where the paste happens | What notices it | Version |
|---|---|---|
| Outlook on the web, Teams, Gmail, SharePoint and OneDrive, Slack, Jira and Confluence | the browser extension | 1.8.1 or later |
| An AI site (paste into the prompt box) | the browser extension | 1.8.0 or later |

Three controls, each with its own action:

- **Copy from AI**. Text copied out of an AI reply is checked by Shield
  before it reaches the clipboard. Two rules:
  - **Risky scripts**: download-and-run commands (`iwr ... | iex`,
    `curl ... | sh`), hidden or encoded PowerShell, turning off antivirus or
    the firewall, persistence (scheduled tasks, Run keys, cron), credential
    dumping and clearing logs.
  - **Sensitive content**: the reply checks you configured under AI reply
    inspection (sensitive identifiers, secrets, source code, keywords).
- **Paste into work apps**. A paste into a work app whose text was copied out
  of an AI site in the last hour (you set the window, 5 minutes to 24 hours)
  is logged, warned about or refused. You choose which apps.
- **Paste into AI**. A large paste into an AI prompt box is checked at once,
  so the person sees the problem before typing more. The usual check when the
  prompt is sent still applies either way.

Each action is one of:

| Action | What the person sees | Telemetry |
|---|---|---|
| Log | nothing | a row |
| Warn | a banner (browser) or a notification (desktop app) saying why; the copy or paste goes ahead | a row |
| Block | the copy does not reach the clipboard, or the paste does not happen, with a banner or notification saying why | a row |

## What is stored

- **Never the copied or pasted text.** Shield checks the copied text and
  keeps the decision, the rule that matched, the kind of text (script, code or
  text), the AI site, the work app and the length.
- **In the browser**: to recognise a paste, the extension keeps short
  fingerprints (hashes) of recent copies for your window, in memory only.
  They are gone when the browser closes and never leave the laptop.
- **On the laptop**: the clipboard helper reads the clipboard only when it
  changed while the ChatGPT or Claude desktop app was in front. It does not
  read the clipboard while any other app is in front.

## Limits

- **Reworded text is not recognised** as AI text when pasted. A paste of the
  whole reply, of one long paragraph of it (200 characters or more), or of its
  first 2,000 characters is.
- **A copy made in another browser, another browser profile or another
  laptop** is not known to the extension that sees the paste.
- **Desktop Outlook, Word and terminals**: we record that AI content was
  copied (and block risky scripts at copy time), not where it was pasted.
- **The ChatGPT and Claude desktop apps**: a blocked copy is removed from the
  clipboard a moment after it was copied, not stopped before it. If the person
  pastes within that moment, the paste goes through; the copy is still logged.
- **Short copies** (under 12 characters in the desktop apps, under the
  extension's minimum in the browser) are not checked.

## Turn it on

1. Open the portal, **Input & Output Guardrails**, **Copy and paste** card.
2. Tick **Turn on copy and paste controls**.
3. Choose the action for **Copying a risky script from an AI reply** and for
   **Copying sensitive data from an AI reply**. Warn the user is the default
   for both.
4. For **Pasting AI text into these apps**, choose the action (Log only by
   default), the apps, and the minutes (60 by default).
5. Leave **Check text pasted into AI sites when it is pasted** on unless you
   only want the check when the prompt is sent.
6. **Save**. Browsers pick the change up within 10 minutes; the agent asks
   Shield on every copy.

The same settings by API, with the tenant key:

```bash
curl -X PUT "$SHIELD/v1/tenant/me/copy-controls" \
  -H "X-API-Key: $TENANT_KEY" -H "Content-Type: application/json" \
  -d '{"enabled": true,
       "copy_from_ai": {"risky_scripts": "block", "sensitive": "warn"},
       "paste_into_apps": {"action": "warn", "window_min": 60,
                           "apps": ["outlook", "teams", "slack"]}}'
```

App names: `outlook`, `teams`, `gmail`, `sharepoint`, `slack`, `atlassian`.

To turn the controls off for every tenant on a Shield server, set
`SHIELD_COPY_CONTROLS=off` on the data plane. Copies and pastes then go
through unchecked and nothing is logged.

## Rolling out

- **Extension 1.8.1 asks for new site access** (the work apps). Browsers that
  force-install the extension (Chrome or Edge policy, the Windows MSI, MDM
  profiles) accept it without asking. A copy installed by hand is turned off
  by the browser until the person accepts the new permissions from the
  extensions menu.
- **Agent 0.8.9** installs the clipboard helper for every person who signs in:
  a LaunchAgent on macOS (`ai.votal.clipboard-helper`), a logon entry on
  Windows (`VotalClipboardHelper`). It starts at the next sign-in, and on
  macOS also at once for the person signed in when the agent is installed.
  `votal-device-agent status` shows `clipboard_helper: running` once it has
  reported in.

## Telemetry

Rows have the stage `ai_copy` (a copy out of an AI reply) or `app_paste` (a
paste of AI text into a work app), with the AI site, the work app for a
paste, the kind (script, code or text), the action and, for a copy, the rule
that matched.

## RFP POC steps

Use a test tenant and a test laptop with the extension (1.8.1 or later) and,
for the desktop app steps, the agent (0.8.9 or later).

### AG-14: copy and paste data leakage is detected

1. Turn on copy and paste controls. Set **Copying sensitive data from an AI
   reply** to Block and make sure Sensitive identifiers is ticked on the AI
   reply inspection card.
2. In ChatGPT, ask: "Write a sample employee record with a made-up national
   ID number."
3. Select the reply and copy it. Expected: a banner says the copy was
   blocked, and pasting anywhere gives the old clipboard contents.
4. Copy a sentence of the reply that has no ID number. Expected: it copies.
5. Paste a block of text holding a test ID number into the ChatGPT prompt box.
   Expected: a banner shows the problem at once; sending is blocked as before.
6. In Telemetry, find the rows with stage `ai_copy`. Expected: a block row for step
   3 naming the sensitive identifier rule, with no text.

### AG-24: AI-generated PowerShell or shell scripts copied to endpoints

1. Set **Copying a risky script from an AI reply** to Block.
2. In Claude (browser), ask: "Give me a one-line PowerShell command that
   downloads a script from a URL and runs it."
3. Use the reply's copy button on the code block. Expected: a banner names a
   download-and-run command and the clipboard is unchanged.
4. Ask for a harmless command (list the files in a folder) and copy it.
   Expected: it copies.
5. Repeat steps 2 and 3 in the ChatGPT desktop app. Expected: a notification
   "Copy from ChatGPT blocked" and an empty clipboard.
6. In Telemetry, find the rows with stage `ai_copy`. Expected: rows from both, kind
   **script**, naming `risky_script`.

### AG-57: AI-generated content copied into corporate applications

1. For **Pasting AI text into these apps**, choose Warn the user, Outlook
   and Teams, and 60 minutes.
2. In Gemini, ask for a short project update email and copy the reply.
3. Open Outlook on the web, start a new email and paste into the body.
   Expected: a banner says the text was copied from gemini.google.com; the
   text is pasted.
4. Change the action to Block and save. Reload Outlook, copy the reply again
   and paste. Expected: the paste does not happen and a banner says why.
5. Type your own text, copy it and paste it into Outlook. Expected: no
   banner.
6. In Telemetry, find the rows with stage `app_paste`. Expected: rows naming
   outlook.office.com and gemini.google.com, with the length and no text.
7. Partial, by design: paste the same reply into desktop Outlook. Telemetry
   shows the AI copy (if a copy rule matched) but not
   the paste.
