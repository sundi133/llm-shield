# Spec: Copy and paste controls around AI apps

Status: draft, awaiting approval (2026-12-08). Spec 3 of the NDML RFP "Not supported" set.

## 1. Problem & outcome

Nothing in Shield watches copy or paste:
- The extension screens a paste into an AI site only when it carries files;
  plain text passes and is checked later, when the prompt is sent
  (`examples/browser-extension/content.js:718-722`).
- No code in the device agent reads the clipboard.
- Cross-app flow rules (`core/xflow`) cover agent tool calls only.

That fails three RFP items:
- **AG-14**: copy/paste-based data leakage is detected. Partial: caught only
  at send time, never at paste time.
- **AG-24**: AI-generated PowerShell or shell scripts copied to endpoints.
  Not supported.
- **AG-57**: AI-generated content copied into corporate applications. Not
  supported.

Outcome:
1. **Copy from an AI site or AI desktop app.** When a user copies text out of
   a reply (selection, Ctrl/Cmd+C, or the site's own Copy button), Shield
   checks it:
   - for risky scripts: download-and-run, Defender or AMSI tampering,
     persistence, credential dumping, log clearing;
   - for the sensitive-data checks of the reply profile (spec 1).

   Depending on policy the user sees a warning, or the copy is refused. Every
   copy of flagged content is a Telemetry row.
2. **Paste into a corporate web app.** On the corporate web apps the tenant
   lists (Outlook, Teams, Gmail, SharePoint, OneDrive, Slack, Jira,
   Confluence), the extension recognises a paste whose text was copied from
   an AI site in the last hour. Depending on policy it logs, warns, or
   refuses the paste. The decision is local: no network wait on paste.
3. **Paste into an AI site.** Pasted text is screened when it is pasted, not
   only when sent. The user gets the warning before typing more; the send-time
   check still enforces.

Observable success:
- **Copy check.** Copy a PowerShell download cradle from a ChatGPT reply on a
  POC laptop, with copy checks set to block. The clipboard is left unchanged,
  a banner says why, and Telemetry has an `ai_copy` row naming `risky_script`.
- **Paste check.** Paste a ChatGPT reply into Outlook on the web, with
  paste-into-apps set to warn. A banner says the text came from ChatGPT, and
  Telemetry has an `app_paste` row.

Non-goals:
- **Reading the clipboard in general.** Only content copied from AI sites and
  AI apps is inspected; nothing else on the clipboard is read.
- **Desktop paste detection** (Outlook desktop, Word, a terminal). The OS
  reports copies, not pastes. Detecting pastes would need a keyboard or
  accessibility hook, which is invasive and needs PPPC approval on Mac. The
  RFP answer states this limit.
- **Stopping a script from running.** That is the customer's EDR and
  PowerShell logging. Shield stops or flags the copy.
- **Screenshots.** They are covered by OCR on upload (#603).

## 2. Plane & latency contract

**Data plane**: `/guardrails/output` with `context.source` set to `ai_copy`
(reuses spec 1's reply profile). A new fast-tier guardrail, `risky_script`,
joins that profile, so it also flags scripts in replies.

**Admin plane**: a "Copy and paste" settings card.

**Settings read**: new `GET /v1/shield/extension-settings`, cached by the
browser for 10 minutes. It is not under `/guardrails/*`.

**Guard path**: no added latency to any existing call.
- **Copy from AI.** One new call per copy of a reply, on copy only. With
  `block`, the copy waits for the verdict: at most 1.5 s (fast tier, no LLM),
  then it follows `failOpen`. With `warn` or `log`, the copy happens at once
  and the check runs after.
- **Paste into apps.** Purely local: a hash lookup in `chrome.storage.session`.
  The Telemetry row is posted after the paste.
- **Paste into AI.** One `/guardrails/input` call per paste of at least 40
  characters, asynchronous. The paste is never delayed.

## 3. Data model

Tenant config `tenant:{tenant_id}` gains an optional block. Absent means off.

```json
"copy_controls": {
  "enabled": false,
  "copy_from_ai": {"risky_scripts": "warn", "sensitive": "warn"},   // log | warn | block
  "paste_into_apps": {"action": "log", "window_min": 60,
                      "apps": ["outlook", "teams", "gmail", "sharepoint", "slack", "atlassian"]},
  "paste_into_ai": {"check_at_paste": true}
}
```

App names map to fixed host lists in the extension:
- outlook: `outlook.office.com`, `outlook.cloud.microsoft`, `outlook.live.com`
- teams: `teams.microsoft.com`, `teams.cloud.microsoft`
- gmail: `mail.google.com`
- sharepoint: `*.sharepoint.com`, `onedrive.live.com`
- slack: `app.slack.com`
- atlassian: `*.atlassian.net`

Copy provenance lives only in the browser, in `chrome.storage.session`
(memory only, cleared when the browser quits). Each entry is
`{h: sha256(normalised text), site, kind: "script"|"code"|"text", ts}`. The
store holds at most 200 entries, and entries older than `window_min` are
dropped. Text is never stored, only its hash. A paste matches when its own
normalised hash equals an entry, or when the hash of its first 2,000 characters
matches. That catches partial pastes of long replies.

**No new Redis keys.** Telemetry reuses the `/guardrails/output` audit row
(spec 1):

| Field | Value |
|---|---|
| `metadata.stage` | `ai_copy` or `app_paste` |
| `metadata.destination` | the AI site, or the corporate app |
| `metadata.copy_kind` | `script`, `code` or `text` |

No text is stored unless the tenant has full capture on.

**Device agent (desktop apps, task 5)**: provenance is not needed. The helper
checks content when it is copied from the ChatGPT or Claude desktop app.

## 4. API / interface

`GET /v1/shield/extension-settings` (data plane, `X-API-Key`). Read only, and
the same answer for every caller of a tenant:

```json
{"copy_controls": {...}, "ai_reply_inspection": {"enabled": true, "action": "mask",
 "hold_while_streaming": false}, "ttl_s": 600}
```

`POST /guardrails/output`, copy check:

```json
{"output": "<copied text>", "context": {"source": "ai_copy", "destination": "chatgpt.com"}}
```

The response is the same as spec 1's, plus `copy_action: "log|warn|block|pass"`.

`POST /guardrails/output`, paste Telemetry (fire and forget, no verdict used):

```json
{"output": "", "context": {"source": "app_paste", "destination": "outlook.office.com",
 "origin_site": "chatgpt.com", "copy_kind": "script", "chars": 812}}
```

**`risky_script` guardrail** (`guardrails/output/risky_script.py`): fast-tier
regex rules. Each rule has a category, a severity and a short reason.

| Category | Examples |
|---|---|
| download and run | `iwr`, `irm`, `Invoke-WebRequest` or `DownloadString` piped to `iex` or `Invoke-Expression`; `curl` or `wget` piped to `sh` or `bash`; `certutil -urlcache`; `bitsadmin /transfer`; `mshta http`; `rundll32` with `javascript:` |
| hidden or encoded PowerShell | `-EncodedCommand` or `-enc` with base64; `-w hidden -nop` |
| defence tampering | `Set-MpPreference -Disable*`; `Add-MpPreference -ExclusionPath`; AMSI bypass strings; `netsh advfirewall ... state off` |
| persistence | `reg add ...\Run`; `schtasks /create`; writing to LaunchAgents or LaunchDaemons; `crontab` edits |
| credential access | mimikatz, `sekurlsa`, `procdump` on lsass, `reg save hklm\sam` |
| log clearing | `wevtutil cl`, `Clear-EventLog` |

A rule matches only in a code-like context: inside a code block, or on a line
that starts with a shell or PowerShell token. This keeps prose that merely
mentions "mimikatz" from tripping it.

**Extension changes:**
- **`copy_watch.js`** (AI sites). It handles `copy` and `cut` events in the
  reply area. A small page-world script wraps `navigator.clipboard.writeText`
  and `write` so the sites' own Copy buttons are seen. Chrome and Edge inject
  it with `world: "MAIN"`; Firefox uses `wrappedJSObject`, which `content.js`
  already uses.
- **`paste_watch.js`** (corporate apps). It handles `paste` events in the
  capture phase.
- **Manifest**: new `host_permissions` and content-script matches for the
  apps above, plus the `scripting` permission.

**Device agent (task 5)**: a user-session helper.
- macOS: a LaunchAgent. Windows: a logon task in the user's session.
- It watches clipboard changes (macOS pasteboard change count; Windows
  `AddClipboardFormatListener`) and reads the content only when the
  foreground app is an AI desktop app from the catalog.
- It hands the text to the service over the loopback local API. The service
  checks it as `ai_copy`, and the helper shows the warning or clears the
  clipboard.

## 5. Security & backward compatibility

**Defaults**
- Off by default per tenant. Nothing changes until an admin turns it on.
- Kill switch `SHIELD_COPY_CONTROLS=off` makes the settings endpoint answer
  `enabled: false`.

**New extension permissions** (corporate app hosts, `scripting`)
- Force-installed fleets (MDM, GPO, the Windows MSI) accept new permissions
  silently.
- Manually installed or unpacked copies get Chrome's "new permissions"
  prompt, and the extension is disabled until the user accepts.
- The release notes and the kit README say so. This is the migration note.

**Privacy**
- Only text copied from AI sites and AI apps is sent to Shield.
- Paste provenance is a local hash.
- The desktop helper never reads the clipboard while a non-AI app is
  frontmost.
- All of this goes in the customer guide and the portal card.

**Client-side control**: a user can disable the extension, or retype the text
instead of copying it. Stated plainly.

**Authz**: settings are per tenant, read with the tenant key the extension
already holds. Nothing in the answer is secret.

## 6. Packaging & deploy

- **Dependencies**: none new on the server. The agent helper uses `pyobjc`
  AppKit on macOS. Task 5 checks whether the bundle already ships it.
  Windows uses `ctypes`.
- **New modules**:
  - `guardrails/output/risky_script.py`: data plane, registered in the
    guardrail registry.
  - `api/routes_extension_settings.py`: data plane.
- **Dockerfile.admin**: if the portal imports either module (for example to
  validate rules), add it, and the test there will check.
- **Releases**: data-plane and admin images; extension 1.8.0 (copy and paste)
  after spec 1's 1.7.x; agent release (task 5).
- **Env flags**: `SHIELD_COPY_CONTROLS=off`.

## 7. Failure modes & edge cases

- **The site's Copy button bypasses DOM events.** The page-world wrapper
  covers it. If a site changes how it copies, copies go unseen. A daily
  `copy_hook_missing` self-check (a reply was shown and its Copy button
  clicked, but no hook fired) makes this visible in Telemetry.
- **Shield slow or down on a blocking copy.** After 1.5 s, apply `failOpen`:
  allow the copy with a "could not be checked" note, or refuse it.
- **Huge copies.** Over 32k characters, send the first 24k and the last 8k,
  as in spec 1. The provenance hash still covers the full text.
- **Edited before pasting.** An exact or first-2,000-character match fails
  once the text has been reworded. That is accepted and documented: the
  control catches copy and paste, not retyped or reworded text.
- **Paste matches only part of a long reply.** This is covered by hashing
  each paragraph of 200 characters or more as its own entry, up to 20 per copy.
- **Multiple browsers or profiles.** Provenance is per browser profile. Copy
  in Chrome and paste in Edge is not matched. Documented.
- **Browser restarts.** Session storage is cleared, so earlier copies are
  forgotten. Acceptable.
- **False positives** on security teaching content (a reply that explains
  mimikatz). The code-context rule reduces them. The default action is `warn`,
  not `block`.
- **Desktop helper not running** (user logged in before install). The
  service starts it at the next logon. Health shows `clipboard_helper:
  missing`.

## 8. Test plan (Definition of Done)

- **Server**
  - `risky_script`: every rule fires on a code-context sample and does not
    fire on prose mentioning the same word. Samples are harmless strings
    that only match the patterns.
  - `ai_copy` maps actions.
  - The settings endpoint answers when the feature is off, when it is on, and
    under the kill switch.
  - Existing output tests pass untouched.
- **Extension (jsdom)**
  - The copy event and the wrapped `clipboard.writeText` are both seen.
  - `block` clears the copy; `warn` lets it through with a banner.
  - The provenance store: TTL, cap, paragraph hashes.
  - Paste into a listed app: match, no match, expired entry. The paste is
    never delayed by the network.
  - Paste into an AI site starts the check.
  - The manifest lists the new hosts, and a regression test ties each app
    name to its hosts.
- **Agent (task 5)**
  - Foreground-app gating: no read while a non-AI app is in front.
  - The helper and service round trip over the local API.
  - The clipboard is cleared on block.
- **Full suite**: green in a clean venv, and the CI `pytest` gate passes.

## Tasks (one PR each, in order)

1. **Server**: the `risky_script` guardrail, added to the reply profile, and
   `ai_copy` and `app_paste` handling in `/guardrails/output`. Tests.
2. **Server**: `GET /v1/shield/extension-settings` (copy controls plus
   spec 1's reply settings), the kill switch, and the portal "Copy and paste"
   card. Tests.
3. **Extension 1.8.0**: `copy_watch.js` (events plus the page-world Copy
   button wrapper) and paste-time screening on AI sites. Tests.
4. **Extension 1.8.1**: `paste_watch.js` on corporate web apps, provenance,
   the new host permissions, and the release note. Tests.
5. **Agent**: the user-session clipboard helper for the ChatGPT and Claude
   desktop apps (macOS LaunchAgent, Windows logon task), and health
   reporting.
6. **Docs**: customer guide, privacy note, and the RFP POC steps for AG-14,
   AG-24 and AG-57 (no em dashes).

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-14 | Supported: paste into AI checked at paste time, send-time check still enforces |
| AG-24 | Supported for copies from AI sites (extension) and from the ChatGPT and Claude desktop apps (agent) |
| AG-57 | Supported for corporate web apps; desktop Outlook, Word and terminals: Partial (we know AI content was copied, not where it was pasted) |
