---
title: "Spec: desktop notifications when the device agent blocks"
layout: default
nav_exclude: true
permalink: /specs/device-agent-block-notifications/
description: The laptop agent tells the person why something was blocked with a macOS or Windows notification, because apps such as ChatGPT show only "Upload failed because of a network issue" for a blocked upload.
---

# Spec: desktop notifications when the device agent blocks

> Status: **APPROVED** (2026-12-03, "approved, build task 0"). Task 0: macOS
> done and passed (section 10); Windows not run on a laptop yet. Tasks 1 to 4
> built for macOS and Windows (agent 0.7.0; "build for mac first then for
> windows", then "now do for windows as well"). The Windows sender is built to
> the documented API; the release check on a Windows 11 laptop confirms it.
> Asked for: "Upload failed because of a network issue will be gone now and
> policy msg will be shown?" The agent cannot change what ChatGPT shows, so the
> agent shows the reason itself.
> Planes:
> - **device agent** (laptop): a notifier that shows one desktop notification
>   per block, off the request path;
> - **admin**: one Device DLP policy setting and its portal control;
> - **data**: none.

## 1. Problem & outcome

On 2026-12-02 a ChatGPT image upload with personal data was blocked correctly
by the agent (agent 0.6.0, `file_block` counted, Telemetry row written), but
the person saw only ChatGPT's own text: "Upload failed because of a network
issue". ChatGPT uploads files straight to `*.oaiusercontent.com` and ignores
the body of a failed upload, so the agent's 403 with "Blocked by your
company's AI data policy: ..." is never shown. The same happens when a
WebSocket message is dropped (ChatGPT desktop prompts): the app shows a
generic error.

**Outcome.** When the agent blocks an upload, the person sees a notification
within a second:

> **Votal: upload to ChatGPT blocked**
> Your company's AI data policy blocked this file: Custom input policy 'PII
> data block policy': message contains a partial Primary Account Number...

Optionally (tenant setting), the same for blocked prompts.

**Non-goals.**
- Changing ChatGPT's or any app's own error text.
- Letting an upload through to storage and failing a later ChatGPT call to get
  ChatGPT to show our text (weakens the block; considered and rejected).
- A menu bar or tray app, notification history, or a "request an exception"
  button in the notification (later, with the exception-request work).
- Notifications for redactions, monitor-mode verdicts or allowed requests.
- Linux.

## 2. Plane & latency contract

- **Device agent only at runtime.** The notifier runs in a background thread
  after the block response is already set on the flow. It never delays the
  403, never calls Shield, and a failure to notify changes nothing about the
  block.
- **Admin plane:** one optional field in the existing Device DLP policy and a
  portal control. It reaches laptops in the signed bundle like every policy
  field.
- **Guard path:** untouched. No change to `/guardrails/*`, `cap/mint` or
  `tools/call`.

## 3. Data model

No new Redis keys. One optional field in the existing Device DLP policy
(`dlp_policy:{tenant_id}`, `core/dlp/device_store.py`) and so in the signed
bundle:

```json
"block_notifications": "uploads"
```

| Value | Notifies on |
|---|---|
| absent or `"uploads"` (default) | file and image uploads the agent blocked (`source == "proxy-file"`) |
| `"all"` | the above, plus prompts the agent blocked in the proxy (`source == "proxy"`: HTTP bodies, Google AI Mode, WebSocket messages) |
| `"off"` | nothing |

Not notified, whatever the value: blocks the browser extension reports
(`source == "extension"`, it shows its own banner), coding-agent hooks and the
CLI (the tool prints the reason), and monitor-mode verdicts (nothing was
blocked).

The agent keeps in memory only: the time of the last notification, a count of
blocks not shown since, and the `(sha256, destination)` pairs shown in the
last 120 seconds. Nothing is written to disk.

## 4. API / interface

**Policy.** `PUT /v1/tenant/me/dlp-policy` (admin plane, existing route,
`X-API-Key`) accepts `block_notifications` with the three values above;
anything else is a 422 with the field named. Stored only when not
`"uploads"`, so existing policies and their hashes do not change.

**Portal.** Device DLP > Policy gets a select, "Tell people when something is
blocked": "Blocked uploads (default)", "Blocked uploads and prompts", "Off",
with a help line saying the notification shows Shield's reason (never the file
name) and that ChatGPT hides the reason for uploads.

**Agent: what is shown.**
- Title: `Votal: upload to <service> blocked` or
  `Votal: message to <service> blocked`, where `<service>` comes from a fixed
  map (`chatgpt.com`, `oaiusercontent.com` -> ChatGPT; `claude.ai`,
  `anthropic.com` -> Claude; `gemini.google.com` -> Gemini;
  `copilot.microsoft.com` -> Copilot; `www.google.com` -> Google AI Mode;
  otherwise the host).
- Body: the decision's `notice` (what the app shows inline for a blocked
  prompt today: "Blocked by your company's AI data policy: <Shield's reason or
  the rule>"), at most 200 characters. Never the file name, never prompt text.
  When blocks were coalesced: "...and N more blocked in the last minute."

**Agent: how it is shown.** The agent runs as root (macOS LaunchDaemon) or
LocalSystem (Windows service), outside the person's session, so it shows the
notification in the session of the person at the console:

- **macOS:** console user from `stat -f %Su /dev/console` and its uid from
  `id -u <user>` (system tools; `SCDynamicStoreCopyConsoleUser` would need
  PyObjC, which the agent does not bundle); `root`, `loginwindow` or empty
  means no one to tell. Then
  `launchctl asuser <uid> sudo -u <user> /usr/bin/osascript -e 'on run argv' -e 'display notification (item 2 of argv) with title (item 1 of argv)' -e 'end run' <title> <body>`.
  Title and body go in as arguments, never pasted into the script, so text
  from Shield cannot run as AppleScript. Timeout 5 s, output discarded.
  macOS lists these notifications under Script Editor.
- **Windows:** `WTSGetActiveConsoleSessionId`, then `win32ts.WTSSendMessage`
  (pywin32, already a dependency for the service) with title, body,
  `MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST`, a 20-second
  timeout and no wait. This is a small dialog box, not a toast: a toast needs
  a process in the person's session, which the agent does not have.

**Agent: limits.** At most one notification every 10 seconds per laptop;
blocks in between are counted and named in the next one. The same file or
message to the same service is notified once per 120 seconds (ChatGPT retries
a failed upload; on the test Mac one upload gave two or three blocks).

**Laptop switch.** `VOTAL_BLOCK_NOTIFICATIONS=off` in the agent's environment
turns it off on one laptop; it can only turn notifications off.

**Counters** (heartbeat): `notify_shown`, `notify_coalesced`,
`notify_no_user`, `notify_failed`.

## 5. Security & backward compatibility

- **Default `uploads`, a new behavior on upgrade.** It only fires when an
  upload is blocked, which needs file screening (opt-in, new in 0.6.0), so no
  existing deployment sees a change until it turns file screening on. Prompt
  notifications are opt-in (`all`). Escape hatches: the policy value `off`
  and `VOTAL_BLOCK_NOTIFICATIONS=off`. Migration note in the admin guide.
- **No command injection.** macOS passes text as `osascript` arguments
  (`on run argv`), Windows passes it to an API; nothing is built into a shell
  string. Tests cover quotes, backslashes, newlines and AppleScript syntax in
  the reason.
- **What appears on screen.** The same sentence the app already shows inline
  for a blocked prompt. Shield's reason can quote a label from the content
  (for example "labeled as 'Customer statement'"). Notifications can appear
  on a locked screen depending on the person's OS settings; the admin guide
  says so, and `off` exists. The file name is never shown (it can itself be
  sensitive, for example "Aadhaar of Ravi.png").
- **Runs as the console user, not root.** `sudo -u` drops to the person
  before `osascript` runs; on Windows the dialog is drawn by the system in the
  person's session.
- **Older agents** ignore the field. Older portals never write it.

## 6. Packaging & deploy

- No new Python dependencies. macOS uses system binaries (`launchctl`,
  `sudo`, `osascript`, `stat`, `id`); Windows uses `win32ts` from pywin32, already
  bundled. **Risk:** PyInstaller may not pick up `win32ts`; add
  `--hidden-import win32ts` in `packaging/windows/build_msi.ps1`, and the
  existing Windows installer CI job imports it in the built service.
- No `Dockerfile.admin` change: `core/dlp/device_policy.py` is already in the
  admin image.
- Agent release `device-agent-v0.7.0` (new capability) with
  `DEFAULT_AGENT_VERSION` and the installer version table.
- Images to rebuild: admin plane (portal and policy validation). The data
  plane is unchanged.
- MDM (optional, task 4): a notification settings payload in the Mac kit
  profile allowing Script Editor's notifications (`com.apple.ScriptEditor2`),
  if task 0 shows macOS asks the person first.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| No one logged in, fast user switching, login window | not shown, `notify_no_user` |
| `osascript` or `WTSSendMessage` fails or takes over 5 s | killed, `notify_failed`; the block is unchanged |
| Script Editor notifications turned off by the person (macOS) | macOS drops it silently; counted as shown (the agent cannot tell) |
| Many blocks at once (a script, a retry storm) | one notification per 10 s, with "and N more" |
| ChatGPT retries the same upload | one notification per file per service per 120 s |
| Shield unreachable and `fail_mode: block` | notified like any block, reason "Shield could not check this file" |
| Monitor mode | nothing blocked, nothing shown |
| Reason empty | body falls back to the rule or category sentence `_notice` already builds |
| Reason over 200 characters | cut at a word boundary, with an ellipsis |
| Agent shutting down | pending notifications are dropped |
| Thread pool busy | one worker thread with a queue of 5; the oldest queued is dropped, counted as coalesced |

Fail-open in every direction: notifying never blocks, delays or allows
anything.

## 8. Test plan (Definition of Done)

- **Policy:** `block_notifications` accepts the three values, rejects others
  (422 naming the field), stored only when not the default, bundle carries
  it, hash of an existing policy unchanged.
- **Portal:** the select renders the stored value and writes or removes the
  field (node tests, as for `file_screening`).
- **Notifier** (no OS calls; a fake runner records what would run):
  - which decisions notify per setting (proxy-file, proxy, extension, cli,
    hook, monitor);
  - the title per service and the body (notice, 200-character cut, no file
    name);
  - the 10-second rate and coalescing text, the 120-second dedupe;
  - `VOTAL_BLOCK_NOTIFICATIONS=off`, and that the env cannot turn it on;
  - macOS argv exactly as specified, with hostile text (quotes, `"&
    do shell script "`, newlines) passed as plain arguments;
  - Windows call arguments and the 20-second timeout, with `win32ts` stubbed;
  - no console user, runner failure and timeout give the right counter and
    never raise.
- **Proxy:** a blocked upload sets the 403 before the notifier runs, and a
  notifier that hangs does not delay the response.
- **Manual, task 0 and the release check:** a blocked ChatGPT upload on this
  Mac shows the notification; the same on a Windows 11 laptop.
- Clean-venv full suite green; CI green.

## 9. Tasks (one PR each, in order)

0. **Measure (no code merged).** On this Mac (macOS, agent running as root)
   and a Windows 11 laptop: run the exact commands of section 4 from a root
   or LocalSystem context and record whether the notification appears, any
   permission prompt, how macOS attributes it, and the Windows dialog's look.
   Gate: if macOS needs a prompt the person must accept, task 4 adds the MDM
   payload; if `osascript` from a daemon cannot post at all on current macOS,
   stop and revise this spec (the fallback is a small signed helper app).
1. **Admin plane:** `block_notifications` in the Device DLP policy and bundle,
   portal select and help line. Tests.
2. **Agent:** `notify.py` (service names, text, limits, dedupe, macOS and
   Windows senders behind one interface, the laptop switch) and counters.
   Tests.
3. **Agent:** call the notifier from the proxy's block branches (HTTP, upload,
   Google AI Mode, WebSocket), off the request path; `win32ts` hidden import.
   Tests.
4. **Docs and release:** admin guide section (no em dashes), runbook check
   steps, the MDM payload if task 0 needs it, agent 0.7.0 and tag after merge,
   manual check on Mac and Windows.

## 10. Task 0 findings (2026-12-03)

**macOS (this Mac, agent 0.6.0 installed, macOS 27).** A one-shot
LaunchDaemon (`/Library/LaunchDaemons/ai.votal.notifytest.plist`, root,
system domain, removed afterwards) ran the exact command of section 4 twice.
Log:

```
run as uid=0 (root), launchd domain: System
console user: jyotirmoysundi uid=501
  [Votal: upload to ChatGPT blocked] exit=0 in .191s
  [Votal: message to Claude blocked] exit=0 in .132s
no injection: /tmp/votal-injected absent
```

- Both notifications appeared (confirmed by the person at the Mac) and are
  listed in Notification Center under **Script Editor**.
- No permission prompt was reported on this Mac. Whether a Mac that has never
  shown a Script Editor notification asks first is not confirmed, so task 4
  keeps the MDM notification settings payload for `com.apple.ScriptEditor2`
  (harmless where already allowed).
- Under 0.2 s per notification, from a root daemon in the system domain:
  `launchctl asuser` plus `sudo -u` reaches the console user's session, so no
  helper app is needed. The fallback in section 9 is not needed.
- The second notification carried AppleScript in its text
  (`"& do shell script "touch /tmp/votal-injected" & "`); the file was not
  created, so text passed as `on run argv` arguments is not run.
- The test scripts are kept outside the repo (task 0 merges no code).

**Windows.** Not run on a laptop yet. `notify-test-windows.ps1` (kept with
the macOS test scripts) makes the same `WTSSendMessage` call from SYSTEM
through a one-time scheduled task. The Windows sender was built to the
documented API without it:

- console session from `WTSGetActiveConsoleSessionId`; none (`0xFFFFFFFF`),
  session 0 or an empty `WTSUserName` (the sign-in screen) is no one to tell;
- only the installed service notifies: the process token's user is
  LocalSystem (`S-1-5-18`, the same in every language); a person running the
  agent by hand shows nothing;
- `win32ts`, `win32api`, `win32security` and `win32con` are hidden imports in
  `build_msi.ps1`, and both installer workflows run
  `votal-device-agent notify-check` on the built exe and fail when `win32ts`
  is missing.

What is still unproven until a laptop runs it: that Windows 11 draws the box
from session 0 without a prompt, and how it looks.

