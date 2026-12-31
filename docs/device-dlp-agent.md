---
title: Device DLP agent
layout: default
nav_order: 71
permalink: /device-dlp-agent/
description: Check prompts to AI tools on Mac and Windows laptops before they leave the device, with your DLP rules and your own Shield guardrails. Rolled out with Jamf, Kandji, Intune or an RMM tool from one kit.
---

# Votal device agent: admin guide

The Votal device agent checks what employees send to AI tools (ChatGPT, Claude,
Gemini, Copilot, API clients and CLIs) on their Mac or Windows laptop, before it
leaves the laptop. It applies your DLP rules first, then your own Shield
guardrails for what rules cannot see, custom policies included (for example a
policy against sharing prices or margins): allow, redact or block. The typed
message, already redacted by your rules, goes to your Shield for that check.
The laptop runs no AI model ([The model: your Shield
guardrails](#the-model-your-shield-guardrails)).

Laptops report the decision, the destination, the app, a hash and a length.
Short excerpts with sensitive values masked are opt-in.

Only want to try it? [Protect one laptop](/endpoint-quickstart/) installs it
by hand on one Windows PC or Mac. For a step by step company rollout, use the
[runbook for SecOps](/endpoint-secops-runbook/).

## What you need

- **An MDM or RMM tool:** Jamf Pro or Kandji for Macs, Intune for Windows (and
  Macs), or for Windows only, Kaseya or another RMM tool that can run an
  installer as System.
- **Laptops:** macOS 14 or later, or Windows 10 or 11 (x64). The installer is
  about 25 MB (Windows) or 30 MB (macOS); the agent runs no AI model.
- **Shield set up for devices.** On Votal's hosted Shield this is already
  done: skip the table. If your company runs its own Shield, its
  administrator sets these:

  | Setting | What it is for |
  |---|---|
  | `SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY` | Signs the policy laptops enforce. Without it laptops do not enroll. |
  | `SHIELD_DEVICE_CA_MASTER_KEY` | 64 hex characters (for example from `openssl rand -hex 32`). Each company's Mac root certificate is derived from it; no two companies share one. |
  | `SHIELD_DEVICE_AGENT_SHIELD_URL` | The https address laptops use to reach Shield. Rollout kits carry it. |
  | `SHIELD_BROWSER_EXTENSION_IDS` | Optional: the Votal browser extension, included in every kit. Votal's is `gcbcablddjeicimnfipalnckffoiihnb`. |
  | `SHIELD_BROWSER_EXTENSION_UPDATE_URL` | Optional: where Chrome and Edge install the extension from. Defaults to Votal's hosted package, `https://storage.googleapis.com/votal-public/extension/update.xml`. Set the Chrome Web Store's update URL only for an extension installed from the store. |

- **The browser extension is optional.** Without it, browser prompts are still
  checked by the agent's local proxy.

## Roll it out

### 1. Start in monitor mode

In the portal, open **Endpoints > Endpoint DLP > Policy**. The DLP policy
starts in `monitor`: laptops record what they would have done and change
nothing. Leave it there until you have looked at the results. Rules come from
your Data Policies.

### 2. Restrict enrollment to your laptops (recommended)

A rollout kit contains an enrollment token, and once deployed it can be read on
the laptops it was deployed to. To make sure only your own laptops can enroll:

1. Export the computer or device list from your MDM as CSV. Any column whose
   header contains "Serial" is used.
2. Under **Company inventory**, upload the file.

A laptop whose serial number is not in the list is then refused, even with a
valid token, and the attempt raises an alert. Serial numbers are hashed on
arrival; Votal does not keep them as uploaded. Upload again when you add
laptops: each upload replaces the list. **Clear** turns the restriction off.

### 3. Download a rollout kit

Under **Rollout kits**, enter the fleet (for example `sales`) and choose the
MDM. For Intune, choose Windows, Mac or both. Then:

- **Include the proxy setting:** leave it on unless your laptops already have a
  proxy (PAC) configuration. The kit then gives you the lines to add to yours.
- **Laptops and days:** how many laptops the kit's token may enroll, and for
  how long (up to 365 days).

Click **Download rollout kit**. The zip contains a new enrollment token and is
its only copy: keep it like a password and delete it once uploaded.

### 4. Upload it to your MDM

The kit's `README.md` has the exact steps for your MDM. In short:

| MDM | Upload | Health check |
|---|---|---|
| Jamf Pro | the `.pkg` (a policy, once per computer) and `Votal-Device-Agent.mobileconfig` (a configuration profile) | extension attribute |
| Kandji | the `.pkg` (a Custom App) and `Votal-Device-Agent.mobileconfig` (a Custom Profile) | audit script |
| Intune, Windows | the `.msi` (a line-of-business app, with the arguments from `install-command.txt`); from agent 0.4.0 that is all, older kits also have platform scripts | remediation detection script |
| Kaseya or another RMM tool, Windows | the `.msi`, run as System with the `msiexec` line from `install-command.txt` | `detect.ps1` as a monitor |
| Intune, Mac | the `.pkg` (a macOS app) and `Votal-Device-Agent.mobileconfig` (a custom profile) | custom attribute |

To try a Windows rollout first, including from a Mac with no Windows laptop,
follow [Test the device agent on Windows](/device-agent-windows-test/).

To try a Mac kit on one Mac without MDM, install the `.pkg` with
`sudo installer` and double-click
`macos/Votal-Device-Agent-test-without-MDM.mobileconfig` (from agent 0.4.1
kits). It is the MDM profile without the managed login item, which macOS
accepts only from an MDM server, and without the Chrome and Edge extension
install, which those browsers block on a Mac without MDM (load the extension
unpacked there instead); the kit's `README.md` has the steps.

The kit's `get-installer` script downloads the installer and checks that it is
the release's and signed by Votal before you upload it. The Mac profile holds
everything a Mac needs: the agent's settings, the root certificate, the proxy
setting, the browser extension, and a managed login item so employees cannot
turn the agent off. Order does not matter: the agent waits for its settings.

### 5. Watch laptops arrive

Laptops appear under **Devices** as they enroll, usually within minutes of the
installer and profile arriving, with their state, mode, agent version and last
heartbeat. A laptop that stops reporting (uninstalled, offline for a long time,
or tampered with) is marked stale after an hour. The kit's health check shows
the same in your MDM.

### 6. Turn on enforcement

When the monitor-mode results look right for a fleet, set it to `enforce` in
the DLP policy (`fleet_modes`, for example `{"sales": "enforce"}`). Laptops pick
it up at their next policy check, within about five minutes.

By default, even in enforce mode:

- Known secrets that match your rules are redacted before sending.
- Prompts your rules block, or your Shield guardrails block, are blocked.
- A guardrail that warns is recorded, and the prompt is sent.

Your Shield guardrails decide with the actions you set on them (Input and
Output Guardrails). A custom policy set to block, for example one against
sharing prices or margins, blocks in fleets set to enforce.

## The model: your Shield guardrails

Prompts your rules did not block are checked by your Shield's input
guardrails, custom policies included. From agent 0.5.3 this is the only model:
there is no model on the laptop and no choice to make.

| | |
|---|---|
| What leaves the laptop | Only the newest message the user typed (no earlier turns, no tool output or reminders a coding agent adds), after your rules redacted it (at most 8,000 characters), to your Shield |
| What Shield stores | The message's hash and length, not its text, and guardrail names, not their explanations. With `capture_excerpt`, the first 200 characters; with `capture_full` (agent 0.5.5 or later), the whole message |
| Laptop needs | Network access to your Shield; no model, no extra disk or memory |

**What is sent.** Only what the user typed: the last user message the agent
finds in the request, or the browser extension's text box. The background
requests AI apps send by themselves (often tens of kilobytes) are not sent;
your rules still check them. A message a rule already blocked is not sent.
Values a rule redacts (emails, keys, IDs) are replaced before sending.

**How long a prompt waits.** Up to the wait you set (5 seconds by default;
measured from a laptop: 1.1 seconds typical, 2.9 seconds for 95 in 100). If
Shield has not answered by then, `fail_mode` decides (`allow` sends the prompt;
`block` holds every AI prompt while Shield is slow or unreachable), and
Shield's late answer is recorded as what it would have done.

**Capacity.** Each laptop asks at most 60 times a minute and asks once per
message (the proxy and the browser extension share one answer). These checks
count against your tenant's guardrail rate limit like any other check: size it
for your laptops times the messages each sends in a busy minute.

**Moving from the local model (agent 0.5.3).** Earlier agents could run a
small model on the laptop (Tev1 0.8B, through Ollama). From 0.5.3:

- There is one installer per OS, with no Ollama and no `-lite` variant.
- A policy that was on the local model moves to Shield, with a wait of at
  least 5 seconds. The portal says so on the Model card; save the policy to
  confirm.
- Upgrading a laptop that had the full installer deletes the Ollama folder and
  the model store (several hundred MB) when the agent next starts.
- Agents older than 0.5.0 keep their local model until they are upgraded.
  Kits made for them, or for the full installer, are listed as stale:
  download new ones.

## What employees see

| Situation | What happens |
|---|---|
| Nothing sensitive | Nothing. The prompt is sent as typed. |
| A secret your rules redact | The value is replaced (for example with `[AWS_KEY]`) and the prompt is sent. With masked-value requests on (agent 0.14.0), the person can ask to keep some of the values; see "Keeping masked values". |
| Blocked | The AI tool shows an error: "Blocked by your company's AI data policy", with the reason. |
| A blocked file or image (with upload screening on) | The upload fails in the AI app; the file is not sent. ChatGPT says "Upload failed because of a network issue", so from agent 0.7.0 a desktop notification gives the reason (see "Block notifications"). |
| A blocked prompt in the ChatGPT desktop app | The app shows a generic error. With **Blocked uploads and prompts** set, a desktop notification gives the reason. |

## Alerts

Shield can tell your webhooks, and through them your SOC, when a laptop blocks
a prompt or when its agent is stopped. Subscribe a webhook (Settings, Webhooks)
to:

- **`device_dlp_blocked`**: a laptop blocked a prompt. It arrives within about a
  minute when the laptop is online, or when it reconnects (marked `delayed`). At
  most one per laptop and category every 5 minutes; the rest are counted. It
  names the laptop, the AI service, the category and the rules, never the prompt.
- **`device_agent_alert`**, with a `reason`:
  - `restarted_without_reboot`: the agent started again without saying it was
    stopping, and the machine did not reboot (it was killed and relaunched);
  - `stopped`: the agent was stopped while the machine kept running, for more
    than 15 minutes (reported when it comes back);
  - `capture_disabled`: the laptop's proxy setting no longer points at the agent;
  - `uninstalled`: the agent was uninstalled from the laptop (agent 0.9.3 or
    later). Sent at once, since no heartbeat follows. Upgrades do not raise it;
  - `silent`: no heartbeat for longer than you chose (off unless you set it);
  - `returned`: healthy again.

Sleep, reboots, shutdowns and agent upgrades never raise an alert.

Settings, in the device DLP policy's optional `alerts` section:

```json
"alerts": {"dlp_blocks": true, "tamper": true, "silent_after_s": 0}
```

`silent_after_s` is off (0) by default because laptops sleep every night. Set
it to 900 seconds or more to be told when a laptop stops reporting.

**For a POC fleet:** subscribe a webhook to both events, set `fail_mode` to
`block` (so AI services are not reached directly when the agent is down), and
test with users who are not local administrators.

**What this cannot catch:** an administrator who stops the agent and never
lets it run again. That laptop shows as stale in the fleet view, and as
`silent` if you turned silence alerts on. Making the agent impossible to stop
is an operating system and MDM control, not something the agent can do.

## Keeping it current

- **A new kit:** download one whenever you need it, for example when the token
  is running out. Tick **Revoke this fleet's earlier kits** to retire the old
  token. Upload the new profile over the old one (it has the same identifier).
  Laptops already enrolled are unaffected either way.
- **Kits marked out of date:** the list says why.
  - The root certificate was reissued: upload the profile from a new kit.
  - The policy has an AI service the root does not cover: download a new kit;
    it reissues the root for you.
  - A newer agent version exists: upload the new installer.
- **Revoking a kit** stops its token enrolling more laptops. Laptops it
  enrolled keep working; revoke any of them under **Devices**.
- **Reinstalling a laptop:** if its previous install reported in the last 24
  hours, revoke the old device first. Otherwise Shield refuses the new
  enrollment and raises an alert. This stops anyone who has read the token from
  taking over a colleague's laptop by claiming its serial number. After 24
  silent hours the old device is replaced automatically. To go back to
  replacing immediately, set `SHIELD_DEVICE_REENROLL_LIVE=replace` on Shield.

### Upgrading Windows laptops to 0.5.3

- **AI traffic starts being inspected.** Before 0.5.3, a Windows install with
  `INCLUDEPROXY=1` set the PAC address but not the "use setup script" switch
  that browsers and AI desktop apps read, so their traffic went straight to the
  AI sites. From 0.5.3 the installer turns the switch on (and the kit's
  `set-pac.ps1` does too). After the upgrade, **restart browsers and AI desktop
  apps** (the ChatGPT app: Quit from its tray icon). To keep the old behaviour,
  install without `INCLUDEPROXY`, or set capture to off in the policy.
- **Health checks get stricter.** Laptops that showed capture "ok" while
  nothing was routed now show "missing" until the upgrade, and capture alerts
  may fire for them. `verify` also prints when AI traffic was last seen.
- **Upgrades keep the laptop enrolled.** Upgrading from 0.5.2 or older copies
  the device key aside and puts it back, so the laptop keeps its device ID and
  no token use is spent. `UPGRADEKEEPSTATE=0` turns this off.
- **Pasted tokens.** Spaces and invisible characters in the enrollment token
  are removed; copy it from the kit file all the same.

For day-to-day operation (leaked tokens, lost laptops, false blocks, emergency
rollback, outages, key rotation, upgrades), see the
[Device DLP runbook](/device-dlp-runbook/).

## Certificate trust on macOS

To inspect AI traffic, the agent needs a certificate that apps trust. Since
macOS 11, only an MDM profile can make a certificate trusted without the user
approving it. So Macs work like this:

- **Your company has one root certificate,** in the kit's profile. It is
  limited to the AI services in your policy: macOS refuses it for any other
  site.
- **Each Mac has its own certificate under that root.** It is valid for 7 days
  and renewed daily. The Mac creates its key and never sends it anywhere. A
  device you revoke gets no renewal, so its certificate stops working within a
  week.
- **If a Mac cannot renew for more than 7 days** (for example, long offline),
  AI traffic passes uninspected and this is recorded. If your policy's
  `fail_mode` is `block`, AI services are unreachable instead, until it
  renews.

Windows needs none of this: the agent trusts its own certificate on the laptop.

Apps that refuse the certificate are handled by the policy's
`pinned_host_action`: logged and passed through (the default), or blocked.

**Adding an AI service later** (or turning on Google Search AI Mode) needs a
root that covers it: download a new kit, which reissues the root, and upload
its profile. Until then, agent 0.5.7 and later leave that service alone on
Macs, so it keeps working uninspected; the Devices page shows "not inspected".

## Microsoft Copilot

Copilot is screened on `copilot.com`, where Microsoft moved it, and on the old
`copilot.microsoft.com`. `copilot.com` needs agent 0.7.1 or later and, on Macs,
the reissued root's profile. See the runbook, "Microsoft Copilot on
copilot.com".

**Microsoft 365 Copilot Chat on the web** (work account) lives at
`copilot.cloud.microsoft`. It is screened by extension 1.11.2 with agent
0.18.1, which treat it as an AI host by default and whenever the policy lists
another Copilot host. Older agents need the host added to `ai_hosts`. See the
runbook, "Microsoft 365 Copilot Chat on copilot.cloud.microsoft".

## Google Search AI Mode

Turn on **Google Search AI Mode** under Endpoint DLP > Policy to screen prompts
typed into AI Mode on `www.google.com`, in any browser on the laptop. Normal
Google searches are not read. A blocked first prompt shows a page that says
"Not sent to Google AI Mode"; a blocked follow-up shows AI Mode's own error.
It needs agent 0.5.7 or later and, on Macs, the reissued root's profile. See
the runbook, "Google Search AI Mode", for the steps and trade-offs.

## Files and images uploaded to AI apps

Turn on **Screen files and images uploaded to ChatGPT and Claude** under
Endpoint DLP > Policy to check every file or image a user attaches in ChatGPT
(chatgpt.com and the ChatGPT desktop app) or Claude (claude.ai and Claude
Desktop). The agent holds the upload, sends the file to your Shield's
`/guardrails/file`, and in enforce mode stops it when a guardrail blocks it:
the app shows its own upload error. In monitor mode the file is sent and the
verdict recorded.

- **Which guardrails apply.** Text files, PDFs and Word, Excel and PowerPoint
  files (both current and the older Office 97-2003 .doc, .xls and .ppt; for
  the older formats the visible text is read, without formatting, and a
  password-protected file is reported as not screenable) are checked by your text policies (regex patterns such as a PAN or Aadhaar number, custom
  policies). Images need **Read Text in Images** (reads the text in an image
  so the same policies apply) and **Identity Document Images** (recognises a
  photo of an ID card) turned on in your guardrails. Without them an image of
  a PAN card is not blocked.
- **Agent and certificate.** It needs agent 0.6.0 or later. ChatGPT uploads go
  to `oaiusercontent.com`, so on Macs the reissued root's profile is needed
  before ChatGPT uploads are inspected (download a new kit). Claude needs no
  new root.
- **Limits.** A file over 10 MB is sent and noted, never blocked for its size.
  Uploads are passed or blocked, never changed. Images may take a few seconds
  to check: the agent waits for an image for at least 15 seconds (or your
  wait, if longer). If Shield cannot answer, `fail_mode` decides, as for
  prompts.
- **Claude text files.** Claude (web and desktop) sends a text file's
  contents inside the chat message rather than uploading it. From agent
  0.21.0 those files are checked as uploads too.
- **Which apps.** ChatGPT and Claude are ticked by default. Perplexity,
  Gemini, Grok and DeepSeek can be ticked from agent 0.21.0. Perplexity
  uploads go to `ppl-ai-file-upload.s3.amazonaws.com` and Gemini uploads to
  `push.clients6.google.com`, so Macs need the reissued root's profile, as
  for ChatGPT. **Any other
  upload to an AI site (generic)**, agent 0.21.0 or later, checks every file
  sent as a form upload to any AI host in your policy, including apps not
  listed. Each such upload waits for Shield, so it is off unless ticked.
- **Turning it off on one laptop.** Set `VOTAL_FILE_SCREENING=off` in the
  agent's environment and restart it. That setting can only turn screening
  off. `VOTAL_FILE_SCREENING_APPS=chatgpt,claude` limits one laptop to the
  apps listed, and can only narrow the policy.

See the runbook, "Screening uploads", for checking a laptop.

## Block notifications

Some AI apps hide the reason for a block. ChatGPT shows "Upload failed because
of a network issue" for any upload that does not go through, and its desktop
app shows a generic error for a dropped message. From agent 0.7.0 the agent
tells the person itself, with a desktop notification within a second of the
block:

> **Votal: upload to ChatGPT blocked**
> Blocked by your company's AI data policy: Custom input policy 'PII data
> block policy': ...

Choose what is notified under Endpoint DLP > Policy, **Tell people when
something is blocked**:

| Setting | Notifies on |
|---|---|
| Blocked uploads (default) | files and images the agent blocked |
| Blocked uploads and prompts | the above, plus prompts the agent blocked (web requests, Google AI Mode, ChatGPT desktop messages) |
| Off | nothing |

- **What it shows.** The service name and the same reason the app shows
  inline for a blocked prompt, at most 200 characters. Never the file name
  (a name such as "Aadhaar of Ravi.png" can itself be sensitive) and never
  the prompt text.
- **What it does not show.** Blocks the browser extension reports (it shows
  its own banner), coding-agent hooks and command-line tools (they print the
  reason), redactions, and anything in monitor mode (nothing was blocked).
- **How often.** At most one notification every 10 seconds per laptop; the
  next one says "...and N more blocked in the last minute". The same file to
  the same service is notified once per 2 minutes, because ChatGPT retries a
  failed upload.
- **On a Mac** the notification is listed under **Script Editor** in
  Notification Center (the agent posts it with the system's `osascript`). The
  kit's MDM profile allows Script Editor notifications, as banners, hidden on
  the lock screen, so no Mac asks first. Without that profile, macOS uses the
  person's own Script Editor settings, which may show the text on a locked
  screen.
- **On Windows** it is a small dialog box with a warning icon and an OK
  button, on top of other windows, not a toast in the corner (the agent runs
  as a service, outside the person's session, and a toast needs a program
  inside it). It does not wait for the click and closes itself after 20
  seconds. Nothing needs to be allowed first.
- **Nobody at the screen.** When no one is logged in at the console (login
  window, fast user switching), nothing is shown and `notify_no_user` is
  counted.
- **Turning it off on one laptop.** Set `VOTAL_BLOCK_NOTIFICATIONS=off` in
  the agent's environment and restart it. That setting can only turn
  notifications off.
- **Upgrading.** Nothing changes until a laptop runs agent 0.7.0 and blocks an
  upload, which needs upload screening turned on. Choose **Off** first if you
  do not want notifications. Older agents ignore the setting.

Each laptop's heartbeat counts `notify_shown`, `notify_coalesced`,
`notify_no_user`, `notify_failed` and `notify_unsupported` (the device's
`counters` in `GET /v1/tenant/me/devices`). `votal-device-agent notify-check`
on a laptop says whether the build can show them (`api_ok`).

## Exceptions in coding agents

From agent 0.15.0, when Shield blocks a prompt in Claude Code (including the
Code tab of the Claude desktop app), Codex or GitHub Copilot, and the tenant
lets users request exceptions, the block message ends with a link to the
agent's page:

> Blocked by Votal Shield: (policy): (reason) Ask for an exception at
> http://127.0.0.1:47823/exception/...

Open the link in a browser, say why the prompt is needed, and send. When an
administrator approves it, submit the same prompt again. The approval covers
that coding agent on this computer only. It works the same on Windows and
macOS.

## Keeping masked values

From agent 0.14.0 a person can ask to keep values the agent masked, for
example their own team's email addresses that a scheduled Claude routine
needs. It is off until you turn on **Let users ask to keep masked values**
under Policy Exceptions > Settings > Masked values.

What the person sees:

- **In the browser** (extension 1.11.0): the amber "values were replaced"
  banner stays up with a **Request exception** button. It opens the agent's
  page at `http://127.0.0.1:47823/redacted/...`.
- **In a desktop app** (Claude, ChatGPT and the others the agent inspects): the
  agent replaces the values silently, so it posts a desktop notification,
  "Votal: values masked in your message to Claude", ending "To keep some of
  them, open 127.0.0.1:47823/redacted". At most one per rule and AI app every
  10 minutes. Turn it off with **Notify the user when values are masked in a
  desktop app**, or with **Tell people when something is blocked** set to
  Off.
- **The page** lists what was masked in the last hour. The person ticks the
  values to keep and says why. Only the ticked values and the masked message
  go to Shield; the values stay on the laptop until then.

What you choose when you approve, for that person and that AI app only:

| Choice | What the agent does |
|---|---|
| These values, every time (the default) | Sends those exact values unmasked from now on. Other values the same rule matches are still masked. |
| Anything the rule masks, every time | The rule stops masking anything that person sends to that AI app. |
| These values, once | Sends them unmasked on the next message to that AI app, then masks them again. |

Every-time approvals can end after 30, 90 or 365 days, and are listed under
**Standing exceptions**, where you can revoke them.

- **How the laptop learns.** The agent fetches its approved values when an
  approval arrives and then every 15 minutes. A revoke takes effect within 15
  minutes. Until the first fetch, or with Shield unreachable before it, the
  agent masks as before; after that it keeps using the last list it fetched.
- **What Shield keeps.** The values themselves only while the request waits.
  At the decision, or when the request expires, they are deleted; what is
  kept is a salted hash of each value (the salt is per tenant) and a preview
  such as `a***@votal.ai`. The agent compares hashes, so the approved values
  are never stored in the policy bundle.
- **Rules that can never be kept.** List rule ids under **Rules whose values
  can never be kept** (for example `aws-key`, or `builtin:card_number` for a
  built-in detector). Requests for them are refused and the page does not
  offer them.
- **Telemetry.** A message where approved values were kept records which
  rules let values through (`kept`), never the values.
- **Upgrading.** Nothing changes until you turn the setting on. Agents
  before 0.14.0 and extensions before 1.11.0 keep masking as before and offer
  no request; Shield ignores the setting for them. Turning it off stops new
  requests, and laptops stop keeping approved values at their next fetch
  (within 15 minutes); the approvals stay listed and come back if you turn it
  on again.

## Firefox

Firefox keeps its own proxy setting and its own certificate store, so the
system proxy setting and the root certificate do not reach it. Rollout kits
include Firefox's enterprise policy by default (**Include Firefox** in the
portal, `include_firefox` in the API). It sends AI services to the agent,
trusts the root certificate from the system store, and turns off HTTP/3, which
would go around the proxy. On a Mac it is part of the profile; on Windows it is
in `set-pac.ps1` (or `firefox-policy.ps1` when the kit leaves out the proxy
setting). `verify` reports "Firefox policy".

## Command-line tools and SDKs

CLIs, SDKs and command-line agents (curl, Python, Node, the OpenAI and
Anthropic SDKs, Codex) cannot read the PAC file and mostly keep their own
certificate list. Build the kit with **Cover terminals and SDKs**
(`terminal_coverage: true`). It sets the `TerminalCoverage` setting (in the Mac
profile, or `TERMINALCOVERAGE=1` in the Windows install command), and the agent
then:

- writes `trust/ca-bundle.pem` (the system's own roots plus the agent's
  certificate) and `trust/device-ca.pem` next to its state folder;
- points `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` and `CURL_CA_BUNDLE` at the
  bundle, and `NODE_EXTRA_CA_CERTS` at the agent's certificate. Those first
  three replace a program's own certificate list, so they never point at the
  agent's certificate alone, and are left unset if the system roots cannot be
  exported;
- sets `HTTPS_PROXY` and `HTTP_PROXY` to `http://127.0.0.1:47824` for new
  terminals.

Terminals never wait on the agent. On a Mac the settings are a marked block in
`/etc/zshenv` and `/etc/profile` that applies only while the agent answers, so
a terminal opened while it is down goes direct. On Windows they are machine
environment variables, removed when the service stops. A proxy or certificate
bundle your company already sets is kept, and `verify` reports it. An employee
can opt out in a terminal with `export VOTAL_TERMINAL_PROXY=off` (Mac): this is
a default, not a control. Only egress rules make the agent unavoidable.

Traffic to other sites goes through the agent untouched and is never
decrypted. Java, WSL, Docker containers and the fish shell are not covered.

## Uninstall

- **macOS:** download the uninstall script and run it as root (Jamf and
  Kandji can run it as a script), then remove the profile:

  ```bash
  curl -fsSLO https://raw.githubusercontent.com/sundi133/llm-shield/main/packages/votal-device-agent/packaging/macos/uninstall.sh
  ```

  ```bash
  sudo sh uninstall.sh
  ```
- **Windows:** uninstall the app in Intune or your RMM tool (`msiexec /x`).
  From agent 0.4.0 this also removes the proxy, Firefox and extension
  policies the installer set, and puts back any value it replaced. With an
  older agent, also remove the proxy and extension
  settings the kit's scripts made.

Uninstalling removes the device key and the agent's certificate. Revoke the
device in the portal so its key stops working immediately.

## Troubleshooting

On a laptop, as an administrator, `verify` prints one line per check with the
reason for any failure:

- macOS: `sudo "/Library/Application Support/Votal/DeviceAgent/bin/votal-device-agent" verify`
- Windows: `"C:\Program Files\Votal\DeviceAgent\votal-device-agent.exe" verify`

The agent's log (its state, and one line per decision when the model is
Shield's, never prompt text) is `/Library/Logs/Votal/agent.log` on macOS and
`C:\ProgramData\Votal\DeviceAgent\logs\agent.log` on Windows (agent 0.5.2
and later).

| Check | If it fails |
|---|---|
| MDM settings | The profile (Mac) or install arguments (Windows) have not arrived, or a value is wrong; the line says which. Check the kit's scope in the MDM. |
| agent.json | The settings have not been written yet. It appears once the MDM settings arrive. |
| managed.json | Linux only: the settings file is readable by other users or not owned by root, so the agent ignores it (it holds the enrollment token). Run `sudo chmod 600` on it and `sudo chown root:root`. |
| enrolled | The line gives the reason. "Invalid or expired enrollment token" or "no uses left": download a new kit. "Still reporting": the laptop's previous install is enrolled; revoke it and the agent enrolls within an hour. "Not in the company inventory": add the laptop's serial number to the inventory. |
| agent running | The agent service is not running. Check `/Library/Logs/Votal/agent.log` (Mac) or the service in Windows. |
| policy bundle | "fallback": the laptop cannot reach Shield, or the pinned key does not match this Shield. The laptop still redacts known secrets. |
| decision model | "shield_refused" means Shield refused the laptop's key (the device was revoked, or Shield is older than this agent and does not accept device keys on `/guardrails/input`); "shield_unreachable" means the laptop cannot reach Shield or Shield answered with an error. |
| local proxy | On a Mac it starts once the Mac has its certificate, so check "enrolled" first. |
| capture | Whether the system proxy setting still points at the agent. On Windows (0.5.3 and later) this reads the "use setup script" switch apps actually use, not only the PAC address. "overridden": another PAC file or a proxy is in effect, often pushed by a VPN client or changed by hand. Remove it, or add the agent's lines to that PAC file and list it in the policy's `capture.allowed_pac_urls`. "missing": no proxy setting at all (the profile or script is missing, or capture is off). "unknown": the settings could not be read. "idle" (0.5.3 and later) passes: the setting is right, but no AI traffic reached the agent for 24 hours (the policy's `capture.idle_after_h`; 0 turns it off). Usually the laptop was not used for AI, or browsers and AI apps were not restarted after the install. The portal shows it as "idle: no AI traffic" and sends no alert for it. |
| device CA trusted | On a Mac, the profile with the root certificate is missing or out of date: upload the one from a current kit. |
| browser extension host | The extension ids in the kit do not match the installed extension. |
| audit chain | The local decision log was altered. Report it: this is a tamper signal. |
| Firefox policy | Firefox is installed but its policy is missing, so prompts typed in Firefox are not checked. Build a kit with Firefox included and upload the new profile (Mac) or `set-pac.ps1` (Windows). |
| proxy set by install | The installer was given `INCLUDEPROXY=1` but the machine PAC, or its "setup script flag", is not the agent's: something changed it after install (often a VPN client or a group policy). Run the installer again (repair), or remove the other setting. |
| Firefox policy set by install | The installer was given `INCLUDEFIREFOX=1` but the Firefox policy is missing or changed. Run the installer again (repair). |
| extension forced | The installer was given `EXTENSIONUPDATEURL` but Chrome's or Edge's forced extension list lacks the Votal extension. Run the installer again (repair); check another policy is not replacing the list. |
| installer policies | The agent could not read the registry to check the three lines above. Run `verify` as an administrator. |
| AI traffic seen | Not critical. "none since the agent started": no browser or AI app has sent AI traffic through the agent yet. Restart them (they read the proxy setting when they start) and open an AI site. If it stays at none, check "capture" and "proxy set by install". |
| terminal coverage | Only checked when the kit turns terminal coverage on. "no CA bundle": the system root store could not be exported, so the CA bundle variables are not set (proxy and Node still work). "no block": a shell startup file could not be written. "set by another tool": a variable was already set and the agent left it alone. |

`votal-device-agent status` prints the running agent's own view, asked over its loopback port; it changes nothing. If the agent is not running it says so; `status --offline` builds the agent in the command instead (that rewrites `agent.json` from the MDM settings). Both need Administrator (Windows) or `sudo` (Mac).

## Privacy

- The agent reads prompts only for AI services in your policy.
- It sends Votal a verdict, category, destination, app, device, time, and the
  prompt's hash and length.
- With the model on the laptop, it never sends the prompt text. Excerpts (the
  first 200 characters, with every rule match masked) are off unless you turn
  on `capture_excerpt`.
- With Shield's model, it sends the message the user typed, after your rules
  redacted it, to your own Shield to be checked. Shield stores its hash and
  length, not its text, and the names of the guardrails that fired and of your
  policies the message broke, not their explanations, unless you turn on `capture_excerpt` (then the first 200
  characters) or `capture_full` (then the whole message, up to 8,000
  characters, with the explanations; agent 0.5.5 or later, older agents keep
  sending what `capture_excerpt` says). Tell employees before you turn on
  `capture_full`, and check with your privacy or works-council process.
- Only the newest message the user typed goes to Shield. A coding agent's
  tool output and reminders are not sent; your rules still check them on the
  laptop.
- With upload screening on, each file or image attached in ChatGPT or Claude
  is sent to your own Shield to be checked. Shield stores its name, size,
  SHA-256 and verdict, not its content, unless `capture_excerpt` (the first
  200 characters of its text) or `capture_full` (the first 400) is on. The
  agent's log names the AI service, the kind of file and the verdict, never
  the file name.
- The signed-in user is recorded only with `capture_user` on (agent 0.11.0
  or later; off by default). Then Shield stores, per laptop, the user's key
  (the Windows SID, or the Mac account name), the account name, the UPN when
  Windows has it, and when that user was first and last seen. A laptop's list
  of users keeps the last 30 days; revoking a device deletes it. Each check
  and each runtime event names the user signed in at the console when it
  happened; nothing is recorded while no one is signed in. The user is never
  used to decide a verdict. Turning it off stops laptops reading and sending
  it on their next policy sync.
- Decisions are kept on the laptop in a tamper-evident log until they are
  uploaded.

## Setting up without a kit

For another MDM, or to build the configuration yourself, the pieces a kit
contains are in `packages/votal-device-agent/packaging/`:

- **macOS:** profile templates in `macos/mdm/` for settings, proxy and
  extension. The root certificate profile is under **MDM settings** in the
  portal. The values (Shield URL, tenant, pinned key) are shown there too.
- **Windows:** from agent 0.4.0 one `.msi` does everything. Besides the
  settings below, it takes `INCLUDEPROXY=1` (the machine PAC), `INCLUDEFIREFOX=1`
  (the Firefox policy) and `EXTENSIONUPDATEURL=<https URL>` (forces the
  `EXTENSIONIDS` extensions in Chrome and Edge from that URL). It records what
  it set, removes it on uninstall, and never removes a value someone else set.
  Run it as System; `/qn /norestart` for an unattended install; exit code 3010
  means a restart is pending.
- **Windows (all versions):** the MSI takes the settings as properties
  (`SHIELDURL`, `TENANTID`, `FLEET`, `PINNEDPUBLICKEY`, `ENROLLMENTTOKEN`,
  `EXTENSIONIDS`), written to `HKLM\SOFTWARE\Policies\Votal\DeviceAgent`, and
  `windows/intune/set-pac.ps1` sets the proxy.
- **Tokens:** create them under **Enrollment tokens** (up to 90 days; kits allow
  365).
