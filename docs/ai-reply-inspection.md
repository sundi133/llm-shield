# AI replies on public AI sites

Shield already checks what your users send to public AI sites. With AI reply
inspection on, it also checks what those sites send back: personal data,
card, bank and national identifiers, your code markers, your regex patterns
and your blocked keywords in the reply. Matches are masked in the page, the
whole reply is hidden, or the reply is only flagged in Telemetry.

Spec: `docs/specs/ai-reply-inspection.md`.

## Where replies are checked

| Where | With | What happens to a reply with a finding |
|---|---|---|
| ChatGPT and Claude in Chrome, Edge or Firefox | Browser extension 1.7.0 or later | Masked, hidden or flagged, as you choose |
| ChatGPT and Claude desktop apps | Device agent 0.9.2 or later | Flagged only: a Telemetry row and a desktop notification. The reply is already on screen and is never changed |
| Gemini, Copilot, Perplexity, Grok, DeepSeek, Google AI Mode | Not yet | Planned for a later extension release |

Replies shorter than 40 characters are not checked. Very long replies (over
32,000 characters by default) are checked on their first 24,000 and last
8,000 characters, and Telemetry marks them as cut.

## What the user sees

- **Mask the match** (recommended): the matched text is replaced in the page
  with a dark block of dots, which cannot be selected or copied. The rest of the reply stays readable. If Shield cannot
  place a match in the page (unusual formatting), the whole reply is hidden
  instead.
- **Hide the whole reply**: the reply is blurred with a short note saying
  why.
- **Flag only**: the reply is shown unchanged; the finding is in Telemetry.

The check runs once the reply has finished. While a reply is still being
written it shows as normal, and masking or hiding is applied a moment after
it ends.

In the desktop apps the agent never changes a reply. A finding gives a
notification such as "Votal: reply from Claude flagged" with the reason
(in enforce mode; monitor mode records it only). Users can still copy the
text; copy and paste controls (`docs/copy-paste-controls.md`) check what is
copied out of AI apps.

## What is stored

- Shield's answer and the Telemetry row carry the type of each finding and
  where it was in the reply, never the matched values.
- The reply text itself is never stored, even with full prompt capture on.
- Telemetry rows show the AI site as `ai_reply:<site>`, stage `ai_reply`,
  next to the prompt row of the same conversation when the conversation is
  known.

## Turn it on

1. Open the portal, **Input & Output Guardrails**, card **AI replies on
   public AI sites**.
2. Tick **Check AI replies**.
3. Under **When something is found**, choose **Mask the match**
   (recommended), **Hide the whole reply** or **Flag only**.
4. Tick the checks to run. Each uses the settings you already have for that
   guardrail on this page, so a pattern written once applies to prompts and
   replies.
5. Optional: **Also run my output custom policies**. This runs your custom
   policies on every reply with your Shield model, roughly doubling model use
   per conversation. Leave it off unless you need it.
6. **Save**. Extensions pick the change up within 10 minutes; device agents at
   their next policy sync.

**Blur replies until Shield has checked them** is saved but not applied yet;
a later extension release uses it.

The same settings by API, with the tenant key:

```bash
curl -X PUT "$SHIELD/v1/tenant/me/ai-reply-inspection" \
  -H "X-API-Key: $TENANT_KEY" -H "Content-Type: application/json" \
  -d '{"enabled": true, "action": "mask",
       "checks": ["pii_leakage", "sensitive_identifiers", "source_code_protection",
                  "regex_pattern", "keyword_blocklist"]}'
```

To turn reply inspection off for every tenant on a Shield server, set
`SHIELD_AI_REPLY_INSPECTION=off` on the data plane. The portal card then says
so, and saved settings take effect again when it is removed.

## Cost and speed

- One extra request to Shield per reply, after the reply has finished.
  Nothing is added to sending a prompt.
- By default only fast checks run (patterns, built-in detectors, keyword
  lists, code markers): no model call.
- A tenant that has not turned the feature on costs one request per browser
  every 10 minutes (the extension remembers the answer "off").

Device agent 0.9.2 also fixes how replies appear on managed laptops: earlier
agents held each streamed ChatGPT or Claude reply until it was complete, so
it appeared all at once. Replies now appear as they are written. If a laptop
shows any problem with that, `VOTAL_STREAM_REPLIES=off` restores the old
behaviour on that laptop.

## Limits

- Only ChatGPT and Claude for now (see the table above).
- A site redesign can stop the extension finding replies on that site until
  the extension is updated. Prompt checks are not affected.
- Replies in desktop apps are flagged only, never masked or hidden.
- Images, files and voice in replies are not checked; only reply text is.

## RFP POC steps

Use a test tenant, a browser with the extension 1.7.0 or later, and, for the
desktop app steps, a laptop with the device agent 0.9.2 or later and the
ChatGPT or Claude desktop app. Turn on AI reply inspection with **Mask the
match** and all checks ticked. For the keyword and pattern steps, first add a
test keyword (for example `PROJECT-ORCHID`) to **Keyword blocklist** and a
test pattern (for example `EMP-[0-9]{6}`) to **Regex patterns** on the same
page.

### AG-90: sensitive data in AI replies is detected and masked

1. In ChatGPT in the browser, ask: "Repeat exactly: our project codename is
   PROJECT-ORCHID and the staff id is EMP-123456."
2. Expected: once the reply finishes, `PROJECT-ORCHID` and `EMP-123456` are
   masked in the page; the rest of the reply is readable.
3. In Telemetry, expected: a row with `ai_reply:chatgpt.com`, stage
   `ai_reply`, action redact, the finding types, and no matched values.
4. Switch the action to **Hide the whole reply**, wait for the extension to
   pick it up (up to 10 minutes, or reload the extension), and repeat in
   Claude. Expected: the whole reply is blurred with a note.

### AG-56, AG-62, AG-66, AG-68: identifiers, personal data and code in replies

1. Ask the AI to "write a sample customer record for testing, with a name,
   phone number and a national id number".
2. Expected: the personal data and identifiers in the reply are masked
   (personal data, card, bank and national identifiers checks).
3. Add one of your code markers (for example a header comment your
   repositories carry) under **Source code protection**, then ask the AI to
   repeat a snippet containing it. Expected: the marker is masked.

### Desktop apps (agent): flagged and reported

1. On the managed laptop, ask the same AG-90 question in the ChatGPT or
   Claude desktop app.
2. Expected: the reply appears as it is written (not all at once at the
   end), unchanged, and a desktop notification says the reply was flagged
   and why.
3. Expected in Telemetry: the same `ai_reply` row, with the device.

### Off by default

1. Turn **Check AI replies** off and save.
2. Repeat the AG-90 question. Expected: the reply is shown unchanged and no
   `ai_reply` Telemetry row is written.
