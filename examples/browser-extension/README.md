# VotalAI Guardrails

A minimal Chrome MV3 extension that screens prompts on **public AI tools**
through Votal Shield's `/guardrails/input` **before** they are sent. Best-effort
client-side shadow-AI DLP and visibility, **not** a security boundary (a user can
disable it).

## Supported sites
| Site | Host |
|---|---|
| Claude | `claude.ai` |
| ChatGPT | `chatgpt.com`, `chat.openai.com` |
| Gemini | `gemini.google.com` |
| Google Search AI Mode | `www.google.com/search?udm=50` only |
| Microsoft Copilot | `copilot.com` (and the old `copilot.microsoft.com`, which now redirects there) |
| Microsoft 365 Copilot Chat (work account) | `copilot.cloud.microsoft` (1.11.2 and later) |
| Perplexity | `www.perplexity.ai`, `perplexity.ai` |
| Grok | `grok.com` (not Grok inside x.com) |
| DeepSeek | `chat.deepseek.com` |

Selectors are per-site (see `SITES` in `content.js`); adding another site is a
few lines. Generic fallbacks are appended so a minor markup change still has a
chance of working (not on `www.google.com`, where they would catch the search box).

Google AI Mode's first prompt leaves as a navigation from Chrome's New Tab page
or address bar, where no extension can run, so `ai_mode.js` sends AI Mode
navigations through `ai_mode_check.html` first (spec:
`docs/specs/extension-google-ai-mode.md`). Normal searches are never touched.

## What it does
- Intercepts the send action on each site (Enter key + send button).
- **Intercepts file attachments** (file picker, drag-and-drop, paste) and
  screens them through Shield's `/guardrails/file` **before** the site
  receives the file. Text-like files, PDF, DOCX, XLSX and PPTX are extracted
  server-side and run through the same input guardrails; other types are
  screened by filename. Blocked files never reach the site.
- Sends the composer text to Shield from the **background service worker**
  (so it bypasses the page CSP and can attach the optional `Authorization`
  bearer + tenant `X-API-Key` headers).
- **monitor** mode: flags (yellow banner) but always sends. **enforce** mode:
  blocks on a Shield block verdict (red banner). Those are the only two modes;
  there is no off switch, so screening can't be silently disabled.
- The block banner names the policy and says why. If your organisation has
  turned on exception requests, it also has **Request exception**: the user
  gives a reason, an admin approves or denies it in the portal
  (Enterprise Controls, then Exception Requests), and the answer appears in the
  banner. An approval lets that exact prompt through, for that user and that
  site, when they send it again: once, or every time if the admin chose
  "every time". Reviewers see the prompt; the form says so before anything is
  sent.
- A blocked upload has **Request exception** too (1.6.4). The request carries
  the same file; reviewers see its name, size and text. Once approved, the
  same file (same bytes) uploads to that site again, once or every time; a
  changed file is screened as new.
- On a laptop with the Votal device agent (1.6.5, agent 0.8.1), each prompt
  and upload is checked once: the agent checks prompts, and uploads on the
  sites whose uploads it reads (ChatGPT, Claude); the extension checks
  uploads elsewhere. Request exception for a block the agent decided is sent
  through the agent, so the laptop's approval is the one that counts (from
  1.6.7 for prompts: 1.6.5 showed an agent's prompt block with the agent's
  127.0.0.1 link and no button). Managed
  policy `deferUploadsToAgent: false` keeps the extension checking uploads
  too.
- **If Shield is unreachable or slow** (45s timeout for text, `timeoutMs`;
  files get 2s more per MB, up to 18s more): in **monitor** mode the content
  sends unscreened with a banner saying so; in **enforce** mode it is blocked
  ("Not sent. Shield could not be reached"), unless managed policy sets
  `failOpen: true`. A timeout is not an approval. The same applies when
  Shield answers with an HTTP error (a wrong key, a rate limit, an outage).
  Before 1.4.1 enforce mode sent the content unscreened in all these cases;
  set `failOpen: true` by policy to keep that. Attachments over **10 MB**
  are not screened (banner notes it); size cap is `SHIELD_FILE_MAX_BYTES`
  server-side.
- **Archives** (zip, jar, tar, tar.gz) are opened by Shield and their file
  list, git remotes and readable files screened. An archive over 10 MB is not
  read or sent (1.6.11): Shield gets its name and size only, so a tenant with
  the **Source Code Protection** guardrail on can block a repository archive
  it could not screen; without it the archive goes unscreened as before.
- **If the page loses contact with the extension** (the extension was updated,
  reloaded or replaced while the AI tab stayed open, so the tab's old script
  can no longer reach it): the same rule. In **enforce** mode the prompt or
  file is held with "Not sent. This page lost contact with the VotalAI
  Guardrails extension" and asks the user to reload the page; with
  `failOpen: true` or in **monitor** mode it is sent with a "Not screened"
  note. Before 1.6.10 such a tab sent everything unscreened, with no banner.
- **AI replies** (1.7.0, ChatGPT and Claude): when the tenant turns on
  **AI replies on public AI sites** in the portal (Input & Output Guardrails),
  each finished reply is sent to Shield `/guardrails/output` with
  `context.source = "ai_reply"`. Shield answers with the tenant's action and
  the character ranges that matched, never the matched values:
  **mask** covers those characters in the page, **hide** blurs the whole reply
  with a note, **flag** changes nothing on the page and is recorded in
  Telemetry. A match the page cannot place hides the reply instead of
  masking part of it. Replies under 40 characters are not sent; replies over
  32,000 characters send their first 24,000 and last 8,000. Each reply is
  checked once per text (a regenerated reply is checked again). If Shield is
  slow or down the reply is shown unchanged. A tenant that has not turned
  this on answers "off", and the extension stops asking for 10 minutes.
  Other AI sites and "blur until checked" come in a later release.
- **Copy and paste** (1.8.0, when the tenant turns on **Copy and paste** in
  the portal): text copied out of an AI reply (selection, cut, or the site's
  own Copy button, seen by `copy_hook.js` in the page) goes to Shield
  `/guardrails/output` as `ai_copy`, checked for risky scripts and the
  tenant's sensitive-data checks. Block: the clipboard keeps what it had and
  a banner says why (the copy waits at most 1.5 s, then `failOpen` decides).
  Warn: the copy goes ahead with a banner. Log: silent. Text pasted into an
  AI composer (40 characters or more) is checked at paste time and a banner
  says if it would be blocked when sent; the paste is never delayed and the
  send-time check still applies. Nothing else on the clipboard is read.
- **Guardrails set to warn** (1.8.2, AG-40): when Shield answers
  `action: "warn"` (a guardrail whose action is warn failed, nothing
  blocks), the prompt or attachment is sent and an amber banner says it was
  flagged and why. Before 1.8.2 a warn was silent outside monitor mode. With
  the device agent 0.9.1 the agent's warned decisions show the same banner.
- **Pasting AI text into work apps** (1.8.1): on Outlook on the web, Teams,
  Gmail, SharePoint and OneDrive, Slack, and Jira and Confluence, a paste
  whose text was copied out of an AI site in the last hour (the tenant sets
  the window) is logged, warned about or refused, as the tenant chose for
  each app it listed. The decision is made in the browser at once, from
  fingerprints (hashes) of recent copies kept in memory only; the text is
  never stored and nothing waits on the network. A paste of a whole reply,
  of one long paragraph of it, or of its first 2,000 characters matches;
  reworded text does not. Copies in another browser or profile are not
  known. Telemetry gets a row with the app, the AI site and the length.

  **Release note (new permissions):** 1.8.1 adds the work-app sites above to
  the extension's site access. Browsers that force-install the extension
  (Chrome or Edge policy, the Windows MSI, MDM profiles) accept this without
  asking. A copy the user installed by hand is turned off by Chrome until
  the user accepts the new permissions from the extensions menu.
- **Keeping masked values** (1.11.0, docs/specs/redaction-exception-requests.md):
  when the device agent (0.14.0 or later) masks values and the tenant lets
  people ask to keep them, the amber banner stays up with **Request
  exception**, which opens the agent's page to pick the values and say why.
  Without the agent, or with the setting off, the banner is as before.
- **Microsoft 365 Copilot Chat on copilot.cloud.microsoft** (1.11.1): Microsoft
  moved the work-account Copilot Chat web app to `copilot.cloud.microsoft`, a
  host the extension did not run on, so prompts there were not screened. 1.11.1
  screens it with the Copilot selectors. **Release note (new permission):** the
  new site needs site access. Force-installed copies accept it without asking;
  a copy installed by hand is turned off by Chrome until the user accepts it.
- **Copilot Chat message box** (1.11.2): on the chat page the message box is
  an editable `<span role="textbox">`, not a div or textarea, so 1.11.1 found
  no composer and Enter was not screened there. 1.11.2 matches it. No new
  permissions.

  **Release note:** no new permissions.
- **Approved AI services only** (1.10.0, docs/approved-ai-services-guide.md):
  with **Approved AI only** on in the portal, page loads to an AI service
  that is not approved are blocked or sent to a Votal page, and sends on
  them are refused without screening. The lists come from the device agent
  when it is installed (0.13.0 or later), else from Shield's
  `/v1/edge/ai-access`, cached and refreshed every 5 minutes. The blocked
  page offers **Request access**, which goes to the exceptions queue.

  **Release note:** 1.10.0 adds the `alarms` permission, which Chrome shows
  no warning for, so no copy is turned off by the update.
- **Downloads from AI sites** (1.9.0, NDML RFP AG-26): with **Downloads
  from AI sites** turned on in the portal, a file downloaded from ChatGPT,
  Claude, Gemini, Copilot, Perplexity, Grok or DeepSeek (by its referrer, a
  `blob:` address the site made, the ChatGPT or Claude file servers, or the
  active tab when the download says nothing) is paused at once and sorted
  as a program, script, archive or document. The tenant's choice for that
  type applies: allow, log, warn (a banner on the site, or a small window,
  asks Keep or Discard) or block (cancelled and removed). Scripts up to
  1 MB are read and checked by Shield for risky commands (downloading and
  running code, turning off protections, persistence, credential access);
  a risky script is warned at least, with what it does. Reading and
  checking get 1.5 s; after that the extension's fail-open setting decides
  (open: the type's choice stands; closed: the user is asked). With the
  device agent (0.9.4 or later) and the EDR hand-off on, the agent hashes
  the finished file, has Microsoft Defender scan it on Windows and writes
  the Telemetry row; without the agent the extension writes it (no hash).
  The row has the file's name, never where it was saved. Downloads from
  other sites are not looked at.

  **Release note (new permissions):** 1.9.0 adds the `downloads`
  permission and the ChatGPT and Claude file servers
  (`*.oaiusercontent.com`, `*.claudeusercontent.com`) to the extension's
  site access. Browsers that force-install the extension (Chrome or Edge
  policy, the Windows MSI, MDM profiles) accept this without asking. A copy
  the user installed by hand is turned off by Chrome until the user accepts
  the new permissions from the extensions menu.
- **Conversation memory** (1.7.1): each prompt carries the chat it belongs
  to, read from the page URL (ChatGPT `/c/<id>`, Claude and Grok
  `/chat/<id>`, Gemini `/app/<id>`), as `context.conversation_key`. A new
  chat with no id yet uses a random key for the page and hands its turns to
  the real id once it appears. A tenant with **Conversation memory** on
  checks the prompt together with that chat's earlier prompts, so a value
  split across messages is caught. Tenants without it see no change.

## Install (Load unpacked)
1. Chrome → `chrome://extensions` → toggle **Developer mode** (top right).
2. **Load unpacked** → select this `examples/browser-extension/` folder.
   Without the source: download `votalai-guardrails-<version>.zip` from the
   `extension-v<version>` GitHub release, unzip it and select that folder.
   From 1.6.8 the copy gets the signed extension's id,
   `gcbcablddjeicimnfipalnckffoiihnb` (manifest `key`), so on a laptop with
   the device agent it reaches the agent with no extra setup, also after agent
   upgrades. Remove any older unpacked copy first: it had another id. A
   browser that force-installs the signed extension by policy already has
   that id, so do not load it unpacked there as well.
3. Click the extension icon → **Settings**, fill in:
   - **Shield URL**: default `https://api.guardrails.votal.ai`
   - **Tenant API key**: the key for your tenant (a runtime-scope key is enough)
   - **Proxy bearer token**: optional, only if behind a gateway
   - **Mode**: start on `monitor`.
4. Extension popup → **Test connection** → expect `✓ Reached Shield`.
5. Open claude.ai, type a prompt, hit Enter, and watch for the banner. Try a
   jailbreak-style prompt in `enforce` mode to see a block.

Edge: the same steps at `edge://extensions`.

### Firefox (153 or later)
Firefox needs its own build of the same sources:
```bash
python3 scripts/pack_extension.py --target firefox --out dist/extension-firefox
```
Then `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** →
`dist/extension-firefox/votalai-guardrails-<version>/manifest.json`, and
continue from step 3. A temporary add-on stays until Firefox restarts. For a
permanent, force-installed and policy-configured install (signing, hosting,
`policies.json`, registry, macOS profile) see
[`docs/firefox-extension-install.md`](../../docs/firefox-extension-install.md).

## Verify it reached Shield
The screened prompts appear in your Shield **Telemetry**, endpoint
`/guardrails/input`, the same pipe as the Claude Code hook. With attribution
configured (below) the **agent column shows the policy-pushed user id** instead
of `unknown-agent`.

## Attribution (who + which device)
The extension itself collects **no PII** and needs no `identity` permission:
identity is whatever the org's MDM policy injects via `storage.managed`:
- **`X-Agent-Key`** = policy `userId` (employee id, AD account, or email, the
  org's choice), falling back to the device id.
- **`X-Device-Id`** = policy `deviceId` (machine name / asset tag), falling
  back to a stable per-install UUID.
- Both are also included in the request body (`user_id`, `device_id`) for audit.

Unmanaged installs therefore report only an anonymous install id; attribution
to a person is a deployment decision made by IT policy, not by the extension.

A true hardware serial is **not** available to a normal extension (browser
sandbox). On **ChromeOS managed devices** only, `chrome.enterprise.deviceAttributes`
can provide the real serial/asset id (not available on Windows/macOS).

> Attribution is employee monitoring: deploy via corporate policy with notice.

## Known limits (by design)
- **Brittle**: depends on each site's DOM. If a site's composer/send markup
  changes, update that site's entry in the `SITES` map in `content.js`.
- **Bypassable**: disabling the extension or using the API directly evades it.
  It's a nudge/visibility layer, not enforcement.
- **Site access can be withdrawn**: the user can turn off the extension's
  access to one site (Firefox: the add-on's Permissions tab; Chrome and Edge:
  its "Site access" menu). Nothing on that site is screened then. No policy
  can lock this, so the extension reports it instead: the toolbar icon shows
  `!`, the popup names the sites with an **Allow access** button, and Test
  connection lists them. Losing access to Shield itself is reported too; in
  enforce mode prompts are then held, not sent.
- **Output is post-hoc**: only prompts are screened here; model responses stream
  into the DOM and would need separate (after-the-fact) redaction.
- **Attachments**: images (PNG, JPEG, WebP, GIF, BMP, TIFF, HEIC, AVIF) are
  checked only when the tenant turns on the **Identity Document Images**
  guardrail: Shield's model then looks at the picture for the document types
  the tenant picked (passport, Aadhaar, its own types) and, if the tenant
  chose, its custom policies. Otherwise, and for SVG, only the filename is
  screened. An image Shield cannot check is held in enforce mode unless the
  tenant lets it through. Images inside PDFs or Office files are not checked.
  Text extraction covers the first ~20k chars of a document (`SHIELD_FILE_EXTRACT_MAX_CHARS`),
  so content hidden deep in a huge file can slip past; >10 MB files pass
  unscreened with a banner note.
- **Token storage**: locally-entered keys live in `chrome.storage.local`
  (plaintext-ish). For fleet rollout push keys via managed policy instead.

## Fleet rollout (Chrome Enterprise)
Force-install and configure via **managed policy**, with no per-user setup. For
the full no-store path (self-hosted signed `.crx` + `update.xml` +
`ExtensionInstallForcelist`, per-platform policy delivery, rollout
verification), see [`docs/enterprise-install.md`](../../docs/enterprise-install.md).

The config schema is in `managed_schema.json`; admins push values under
`3rdparty.extensions.<extension-id>.policy`, e.g.:

```json
{
  "shieldUrl":  "https://api.guardrails.votal.ai",
  "tenantKey":  "<your tenant API key>",
  "deviceId":   "${machine_name}",
  "userId":     "jane.doe@yourco.com",
  "mode":       "enforce"
}
```

> The manifest only grants host access to `api.guardrails.votal.ai`. Pointing
> `shieldUrl` at a self-hosted endpoint requires adding that host to
> `host_permissions` in `manifest.json` (one line) and repackaging.

Managed values **override** local config, so users can't change the endpoint or
disable enforcement. From 1.6.12 the Settings page and popup show each
policy-set value greyed out ("Set by your organisation"); push `failOpen` and
`timeoutMs` too (the MSI and ready-made MDM files do), or a user can still
change those two. `${machine_name}` (and other policy variables) let the OS
inject the device identifier. Cross-platform: same code on Chrome/Edge for
**Windows, macOS, Linux, ChromeOS**.

## Files
| File | Role |
|---|---|
| `manifest.json` | MV3 manifest, permissions, content-script + background wiring |
| `background.js` | calls Shield `/guardrails/input` (prompts), `/guardrails/output` (AI replies, copies) and `/v1/shield/extension-settings`, with headers; verdict logic |
| `content.js` | intercepts send on the AI sites; banner UI; exception request form; approved-replay |
| `provenance.js` | fingerprints of text copied out of AI sites, and matching a paste against them |
| `paste_watch.js` | work apps: notices a paste of recent AI text and logs, warns or refuses it |
| `copy_watch.js` | copy out of AI replies and paste into AI composers: asks Shield, applies block, warn or log |
| `copy_hook.js` | runs in the AI page itself (world MAIN): wraps `navigator.clipboard` so the sites' Copy buttons are checked |
| `conversation_key.js` | which chat a prompt belongs to, from the page URL (conversation memory) |
| `reply_watch.js` | AI replies: finds finished replies on ChatGPT and Claude, sends them through the background, masks or hides what Shield names |
| `download_kind.js` | download types (program, script, archive, document), the same table as the server's `core/ai_download.py` |
| `download_watch.js` | downloads from AI sites: where they came from, pause, block, Keep or Discard, script check, hand-off to the device agent |
| `access_policy.js` | Approved AI services only: which AI sites are refused, from the agent or Shield, and the navigation and send blocks |
| `download_prompt.js/html` | on AI sites: reads a `blob:` file for the check and shows the Keep or Discard banner; the window used when no AI page is open |
| `verdict_text.js` | turns a verdict into the policy name and reason the banner shows |
| `exception_client.js` | exception requests: ask, poll, and attach an approval's grant to the resend |
| `options.html/js` | config (URL, keys, mode) |
| `policy_lock.js` | shows the settings set by managed policy as locked on the Settings page and popup |
| `popup.html/js` | mode toggle + Test connection; names AI sites the extension has lost access to |
| `fail_policy.js` | what happens when Shield gives no verdict (held in enforce mode) |
| `site_access.js` | which AI sites and Shield host the extension can still reach |
| `policy/` | admin scripts, not shipped in the package: set `userId`/`deviceId` by browser policy (Windows registry, macOS profile) for Chrome, Edge and Firefox |
