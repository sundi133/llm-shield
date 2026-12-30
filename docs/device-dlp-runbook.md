---
title: Device DLP runbook
layout: default
nav_order: 72
permalink: /device-dlp-runbook/
description: Day-to-day operation of the Votal device agent after rollout, with step-by-step procedures for leaked tokens, lost laptops, false positives, emergency rollback, outages, key rotation and upgrades.
---

# Device DLP runbook

For the admins who run the Votal device agent once it is rolled out. Setting
it up is in the [admin guide](/device-dlp-agent/). Every procedure here says
what to do, how long it takes to take effect, and what to check afterwards.

In the portal, everything is under **Endpoints > Endpoint DLP** unless stated.
The page itself is headed **Device DLP**.

## How fast changes reach laptops

| Change | Reaches a laptop |
|---|---|
| DLP policy (mode, rules, categories, thresholds) | At its next policy check, within about 5 minutes when online |
| Shield guardrails (keywords, custom policies, a guardrail turned on) | The next prompt; the same text typed again within 60 seconds keeps its earlier answer (10 minutes before agent 0.8.2), and an upload of the same file within 10 minutes keeps its earlier answer |
| Revoking a device | At once, on every Shield server |
| Revoking a kit or token | At once: no further enrollments |
| A new MDM profile or installer | When the MDM delivers it (minutes to hours; laptops must be online and checked in) |
| A new pinned signing key in the profile | After the agent restarts on that laptop |
| An offline laptop | Keeps its last policy: fully for 24 hours, then for 7 days of grace (reported as a stale policy), then only redacts known secrets |

## Routine checks

| How often | Check | Where | Act when |
|---|---|---|---|
| Daily | Stale devices | Devices (the count at the top) | A laptop is stale that should be online: see "A laptop stopped reporting" |
| Daily | Refused enrollments | The decision audit (see Reference) or your SIEM: events "device enrollment refused" | Any: see "Alert: enrollment refused" |
| Weekly | Kits running out | Rollout kits: laptops left and expiry | Under 10 % left, or expiring within 30 days: download a new kit |
| Weekly | Out-of-date kits | Rollout kits: the warning under the status | Any: follow the warning |
| Weekly | Model health | Devices: states (agents before 0.5.3 only); `verify` on a sample of laptops | `model_*` states from older agents: upgrade them. `shield_unreachable` or `shield_refused` in `verify`: see "Many laptops cannot use the model" |
| Weekly | Blocks | The decision audit | A rule or guardrail blocking good work: see "Users report a false block" |
| After adding laptops | Company inventory | Company inventory | Upload the MDM's latest export |

## Alert: enrollment refused

Shield refuses an enrollment, and raises a high-severity event, when:

| The event says | Meaning | Do |
|---|---|---|
| "a device ... with this serial is still reporting" | Someone enrolled with the serial of a laptop that reported in the last 24 hours | If you reinstalled that laptop: revoke its old device; it enrolls within an hour. If not: treat as an attempt to take over a colleague's laptop, and see "An enrollment token leaked" |
| "... is not in the company inventory" | A laptop outside your inventory tried to enroll | A new laptop: upload the latest MDM export. Unknown host name: see "An enrollment token leaked" |

The event names the claimed host name, the fleet, and the kit token it used.

## An enrollment token leaked

A rollout kit, its profile, or the Windows install arguments were exposed, or
you see enrollments you cannot explain.

1. **Stop the token.** Rollout kits (or Enrollment tokens), **Revoke**. Effect:
   at once. Laptops it already enrolled keep working.
2. **Find what it enrolled.** `GET /v1/tenant/me/devices` lists every device
   with `enrollment_token_id` and `enrolled_at`. The kit list shows the kit's
   `token_id`. Revoke any device you do not recognise.
3. **Close the gap.** Upload your MDM's serial export to Company inventory, if
   you have not, so only your laptops can enroll.
4. **Replace the kit.** Download a new kit for the fleet with **Revoke this
   fleet's earlier kits** ticked, and upload its profile (Mac) or install
   arguments (Windows) over the old ones.

Check afterwards: no new unexpected devices over the next days, and
refused-enrollment alerts for anything still using the old token.

## A laptop is lost or stolen, or an employee leaves

1. **Revoke the device** under Devices. Its key stops working at once: it can no
   longer fetch policy, renew its certificate or report.
2. **Remove it from the inventory:** upload the MDM export without it.
3. **Wipe or retire it in your MDM,** as for any company laptop.

What remains: a Mac keeps its own AI-only certificate until it expires, at most
7 days after its last renewal. Someone holding the laptop and able to intercept
a colleague's network traffic could use it against AI services only, within
that window. It cannot be used for any other site.

## A laptop stopped reporting

A device shows as stale after an hour without a heartbeat.

1. **Is it on?** Asleep, shut down or offline laptops go stale. They report again
   when back online.
2. **On the laptop, run `verify`** (see Reference) and follow the admin guide's
   troubleshooting table.
3. **Logs:**
   - macOS: `/Library/Logs/Votal/agent.log`.
   - Windows: `C:\ProgramData\Votal\DeviceAgent\logs\agent.log`, and the
     Votal Device Agent service in Services.
4. **Reinstall if needed.** If it reported in the last 24 hours, revoke the old
   device first, then reinstall through the MDM.

A laptop whose agent was stopped or removed by a local administrator shows the
same way. The heartbeat is how you see it: this is detection, not prevention.

## Users report a false block

1. **Find the decision** in the decision audit: the reason names the rule, or
   the Shield guardrail that blocked it.
2. **Fix the cause, from narrowest to widest:**
   - **A rule** (the reason names it): adjust it in Data Policies.
   - **A Shield guardrail** (the reason names it, for example
     `custom_policy_input`): review that policy's wording, or set the
     guardrail to warn, in Input Guardrails.
3. **Meanwhile,** put the fleet in `monitor` (see below) if the blocks stop
   work: decisions are still recorded.

The policy editor validates every change before saving.

## Users ask for an exception (agent 0.8.0)

When **Let users request exceptions** is on (**Policies > Policy
Exceptions**), a person whose message or upload Shield blocked can ask for an
exception from the laptop:

- The block message in the app ends with "Ask for an exception at
  http://127.0.0.1:47823/exception/...", for apps that show it.
- The notification says "To ask for an exception, open 127.0.0.1:47823/blocked".
  That page lists what Shield blocked on this computer in the last hour, with a
  reason box for each. Notifications cannot hold a link, so the person types
  the address into a browser.

Before agent 0.8.4, sending the form on that page answered "Refused. Requests
are only accepted from this page." in every browser, and so did the reason
page (`/justify/...`). Upgrade to 0.8.4. Requests made with the extension's
**Request exception** button were not affected.

Before agent 0.8.5, an approved prompt could still be blocked in Claude's
desktop app and Claude Code. When the person sends again after a block (for
example "try now"), the app puts the new text in the same message as the
blocked prompt, so the agent saw a new prompt that the approval did not cover.
From 0.8.5 the agent finds the approved prompt inside that message, lets the
approval apply to it, and checks the new text on its own as usual. Upgrade to
0.8.5.

Before agent 0.8.6, Claude (claude.ai and the desktop app) could answer and
then show "Can't connect. Retrying" for ever. The browser's Network tab shows
every `StreamTimeline` request answered 403 with `blocked_by_votal_dlp`. That
call carries the reply stream, not a prompt, but the agent read its binary body
as text; a redact rule in the policy (for example an email mask) matched it,
and a binary body cannot be redacted, so it was blocked. From 0.8.6 the agent
screens only the prompt the person typed in Claude and passes Claude's other
calls. Upgrade to 0.8.6. Until then, setting the fleet to monitor stops the
blocks. To screen those calls again on one laptop, set the environment
variable `VOTAL_SCREEN_CLAUDE_RPC=on` for the agent.

Requests arrive on the Exception Requests page with the laptop's name
(`device:dev_...`, and its hostname). When you approve, choose:

- **This prompt (or file), every time** (the default): the same text, or the
  same file, passes for that laptop and AI app from now on.
- **Anything this policy blocks, every time**: for that laptop and AI app.
- **Once**: the next send only.

Every-time approvals are listed under **Standing exceptions**, with how often
each was used, and can be revoked there (within 15 seconds). Turning
exception requests off pauses them all.

Only blocks Shield decided can be asked about. A block by a rule in the
laptop's own policy (the reason names the rule) is fixed in Data Policies.
The agent keeps blocked prompts and uploads in memory for an hour, and sends
them to Shield only when the person submits the form.

### Prompts blocked in Claude Code, Codex and Copilot (agent 0.15.0)

The Code tab of the Claude desktop app, the Claude Code CLI, Codex and GitHub
Copilot check prompts with the agent's hooks, not through the proxy. Before
agent 0.15.0 their block message had no way to ask for an exception. From
0.15.0, on Windows and macOS, the message ends with "Ask for an exception at
http://127.0.0.1:47823/exception/...". The person copies the address into a
browser, says why, and the request arrives here with the AI app named
`claude-code`, `codex` or `copilot`.

An approval for one of them applies only to that coding agent on that laptop:
approving in Claude Code does not release the same prompt in ChatGPT, or the
reverse. Once approved, the person submits the prompt again. A once-approval
needs the agent to have picked up the approval, which it checks for every 30
seconds while a request is pending; an every-time approval works from the next submit.

Hooks installed without the device agent (the hooks plugin with a tenant key)
have no page to open, so their block message is unchanged.

### An exception approved in the browser is still blocked (before agent 0.16.0)

On a laptop with both the browser extension and the device agent, two checks
see one browser send: the extension's, then the agent proxy's. They match
only when the extension reaches the agent, through the browser's native
messaging host. Then both check as the laptop (`device:dev_...`) and one
approval covers both. When it cannot reach the agent, the extension asks
Shield on its own, as the person's email, and an approval for that email does
not cover the agent's check: the person approved in the browser is blocked
again by the agent.

Before agent 0.16.0 the host was registered only for the extension ids in the
MDM setting `ExtensionIDs` (empty in a kit made without them) and never for
Firefox. From 0.16.0 the agent always registers Votal's own extension for
Chrome, Edge and Firefox, plus any ids MDM lists. Nothing to configure.

To check a laptop:

- **Devices:** the Capture column shows **Extension cannot reach the agent**
  for a laptop with no browser registered, and on hover which browsers are
  registered and when an extension last reached the agent.
- **On the laptop:** `votal-device-agent verify` has a "browser extension
  host" line with the same.
- **Telemetry:** a browser prompt row shows the person's email when the
  extension went to Shield on its own, and the laptop's `device:` name when it
  went through the agent.

If a laptop shows it after upgrading, run `votal-device-agent install-hooks`
as administrator (or reinstall), then restart the browser. Until then the
person can ask again from 127.0.0.1:47823/blocked after the agent's block; an
every-time approval of that request covers the agent from then on.

**Windows, agent 0.16.0: registered but still asked twice.** On 0.16.0 the
service rewrites `agent.json` on every start and the new file is readable by
SYSTEM and Administrators only. The browser starts the native host as the
signed-in user, so the host cannot read it and the extension goes to Shield on
its own. `verify` shows "no extension has said hello since the agent
started". Fixed in 0.16.1. Until a laptop upgrades, run as administrator after
each service start (reboot, upgrade, restart), then reload the extension:

```
icacls "%ProgramData%\Votal\DeviceAgent\state\agent.json" /grant *S-1-5-32-545:R
```

### `verify` shows FAIL audit chain (agents before 0.16.2)

Before 0.16.2 two decisions recorded at the same moment could both take the
same place in the log ("sequence jumps to 67 at record 68"), or on Windows
tear each other's line ("record 68 cannot be read"). The check then failed
for good. 0.16.2 records one decision at a time. On its first start it sets
a log broken in one of those two ways aside, unchanged, as
`forked-<time>.jsonl` in the audit folder, and starts a new log whose first
entry holds the old file's SHA-256. `verify` then shows "chain intact,
restarted ... the earlier log is kept as forked-...jsonl". Shield receives a
high-severity event for the restart, and the old log's unsent entries are
still uploaded.

Any other break (an entry changed, or entries removed) is not healed and
stays FAIL. Treat it as possible tampering: keep the audit folder and compare
it with what Shield received for that laptop.

## Users ask to keep masked values (agent 0.14.0)

Redaction is not a block, so it has its own switch: **Let users ask to keep
masked values** under Policy Exceptions > Settings > Masked values (off by
default; exception requests themselves must also be on). With it on, a person
whose message had values masked can ask, from the extension banner (extension
1.11.0) or the desktop notification, to keep some of them. Details of what
they see: docs/device-dlp-agent.md, "Keeping masked values".

Requests arrive on the Policy Exceptions page with a **Masked values** badge.
Filter the list with **Masked values** to see only these. Opening one shows
the rule, the AI app, the message as it was sent (masked), the person's reason
and the values they want kept. Approve with:

- **These values, every time** (the default).
- **Anything the rule masks, every time**: use it for a rule that should not
  apply to that person and AI app at all.
- **These values, once**.

Every-time approvals are listed under **Standing exceptions** as "Values
masked by ...", with previews only. Revoking one takes up to 15 minutes to
reach the laptop. The plaintext values are deleted when you decide or when the
request expires, so a decided request shows previews only.

If one rule draws many requests, the rule is probably too broad: narrow its
pattern in Data Policies instead of approving each person.

Audit events: `redaction_exception_requested`, `redaction_exception_approved`,
`redaction_exception_denied` and `redaction_exception_allow_revoked`. None of
them carry the values.

### Laptops with both the agent and the browser extension (agent 0.8.1, extension 1.6.5)

One check, one request and one approval per message or upload:

- The extension asks the agent first about each prompt (as before) and, from
  1.6.5, about each upload on a site whose uploads the agent reads (ChatGPT and
  Claude). If the agent checks it, the extension does not. On other sites the
  extension checks uploads itself.
- **Request exception** in the extension's banner, for a block the agent
  decided, is sent through the agent, so the request is under the laptop's
  name and its approval is the one the agent checks. Before this, an approval
  made from the extension did not release the agent's block, and a blocked
  upload on ChatGPT showed only "Upload failed because of a network issue".
- An approval "once" covers both the extension's check and the message going
  out. "Every time" covers every later check.
- ChatGPT uploads are recorded and approved as `chatgpt.com`, not the storage
  host the file goes to (`<region>.oaiusercontent.com`), so an approval holds
  whatever region ChatGPT uses. Requests asked under a storage host with agent
  0.8.0 need one more approval after the upgrade.
- To keep the extension checking uploads itself, set the managed extension
  policy `deferUploadsToAgent` to `false`.
- The extension finds the agent only through native messaging, which the
  agent allows for the extension ids MDM lists. A copy loaded unpacked (a
  different id) cannot reach the agent: both then check, under two identities.

## Turn enforcement off now

When blocking is disrupting work and you need it off before you understand
why:

1. **In the DLP policy,** set `mode` to `monitor`. If a fleet has its own entry
   in `fleet_modes`, set that to `monitor` too, or remove it.
2. **Save.** Online laptops switch within about 5 minutes; everything is still
   recorded.

To stop inspecting AI traffic altogether, the last resort:

- Remove the proxy setting: on Mac, remove the kit's profile, or use a kit
  generated without the proxy setting; on Windows, delete the machine's
  `AutoConfigURL`.
- Or set `SHIELD_DEVICE_AGENT=off` on Shield to stop new enrollments.

## Shield is unreachable

Laptops keep enforcing without Shield:

- They keep their last policy for 24 hours, then 7 days of grace, then only
  redact known secrets.
- Decisions queue in the laptop's local log and upload when Shield is back.
- Enrollment and certificate renewal wait.

After an outage, devices may show as stale until their next heartbeat, a few
minutes after Shield returns. No action is needed.

### A new laptop cannot reach Shield to enroll

The agent keeps running and tries again every 5 minutes (agent 0.8.3). Its
log (`%ProgramData%\Votal\DeviceAgent\logs\agent.log` on Windows) and
`votal-device-agent status` say `Shield could not be reached at <host>`. The
usual cause is the laptop's network: a firewall or proxy refusing
`<host>:443`. Allow it, and the laptop enrolls at the next try.

Agents before 0.8.3 crashed instead: on Windows the service stopped at every
start with `WIN32_EXIT_CODE 1066` and service-specific error `0x20000001`,
and the log ended in `service crashed: URLError(...)`. Upgrade to 0.8.3; the
network still has to allow Shield.

On Windows, the service runs as SYSTEM, so a proxy set only for the
signed-in user does not apply to it. To check what the service sees, run in
an administrator Command Prompt:

```
curl.exe -sS -o NUL -w "%{http_code}\n" https://api.guardrails.votal.ai/health
netsh winhttp show proxy
reg query "HKU\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer
```

## Many laptops cannot use the model

The decision model is your Shield's `/guardrails/input`. A laptop reports
`shield_unreachable`, `shield_timeout` or `shield_refused` in `verify` and
`status`, and each failed check is in the decision audit with that
`model_state`. (The Devices page does not show Shield's state yet.)

- **The rules still apply:** known secrets are still redacted and rule blocks
  still block. If `fail_mode` is `block`, AI services are blocked instead while
  Shield cannot answer.
- **`shield_unreachable` or `shield_timeout`:** check Shield's health and the
  laptops' network path to it (VPN, proxy). A wait under 5 seconds times out
  often; Shield's p95 measured from a laptop was 2.9 s.
- **`shield_refused`:** Shield refused the device key: the device was revoked,
  or the Shield it talks to is older than device keys on `/guardrails/input`.
  Re-enroll a revoked laptop with a new kit.
- **Load on Shield:** each laptop asks at most 60 times a minute, once per
  typed message, and backs off for 10 minutes after a refusal. Expect about
  (laptops) x (AI messages per laptop in a busy minute) calls a minute on the
  guard path, and size the data plane and the tenant's guardrail rate limit
  for it.

## An AI service is added to the policy

1. **Add the host** to `ai_hosts` in the DLP policy. Windows laptops and the
   proxy pick it up within minutes.
2. **For Macs, download a new kit.** It reissues the root certificate to cover
   the host. Upload its profile. Until the new profile arrives, that host is
   not inspected on Macs: agent 0.5.7 and later leave it alone, so the site
   keeps working, and the Devices page shows "N not inspected" in the Capture
   column. Older agents route it anyway and the site fails to load on those
   Macs until the profile arrives.

## Upgrade the agent

1. **Read the release notes** for the new version (Votal device agent releases on
   GitHub). A signed release is required for Intune on Mac.
2. **Download a kit, then the installer.** Once your Shield offers the new
   version, download a new kit; its `get-installer` script fetches and checks
   the new installer. Your Shield administrator can pin a version with
   `SHIELD_DEVICE_AGENT_VERSION`.
3. **Upload the installer to your MDM** as an update to the existing package or
   app, scoped as before. Profiles do not need to change.
4. **Check** the Agent column under Devices as laptops update.

### AI sites stop being inspected after a day (agents before 0.7.3)

Before 0.7.3, a restart of the agent's local proxy could fail: on Macs once a
day when the laptop's certificate is renewed, on Windows when the policy adds
an AI service. The agent kept running, but AI traffic went straight to the
sites, uninspected, until the agent restarted. The agent log shows
`Error logged during startup, exiting...` with no later `proxy restarted` line.

Upgrade to 0.7.3. It frees the port before restarting, retries, and restarts
the proxy within a minute if it is ever down. To check a laptop:
`votal-device-agent status` shows `"proxy_running": true`. On an older agent,
restart it (`sudo launchctl kickstart -k system/ai.votal.device-agent` on a
Mac, `Restart-Service VotalDeviceAgent` on Windows).

### The proxy restarts every 5 minutes on Macs (agents before 0.7.6)

**Symptom:** on a Mac, agent.log has
`proxy restarted on 47824 (the intermediate CA was renewed)` every 5 minutes,
and a `not inspecting <host>: this laptop's CA does not cover them yet` line.
Each restart drops the browser's connections to AI sites; a request in flight
fails, and the browser may go straight to the site, uninspected, for a few
minutes.

**Cause:** the policy lists an AI host that the tenant root (in the MDM
profile) does not. Agents before 0.7.6 renewed their certificate at every sync
to cover it, but Shield can only issue certificates for hosts the root lists,
so the renewal never covered it and repeated forever.

1. **Upgrade to 0.7.6.** It renews for a new host only when the root covers
   it; otherwise the host stays uninspected with the `not inspecting` line,
   and the certificate is renewed once a day as normal.
2. **To inspect the new host:** reissue the tenant root (the portal shows
   "The policy has AI hosts this root does not cover" with a **Reissue root**
   button), then push the new MDM profile. Macs pick up the new root at their
   next daily renewal.
3. **On an older agent, until then:** reissue the root as above, or remove
   the host from the fleet's AI hosts.

Windows laptops (device CA mode) are not affected.

### Signing in to an AI service fails with the agent on (agents before 0.7.5)

Before 0.7.5, the agent ran the policy's redact rules on the AI service's own
sign-in requests. A rule that masks emails, JWTs or phone numbers rewrote the
account email, the Google sign-in token or the number for a code, so the
service refused the sign-in (ChatGPT, Claude, Codex and Claude Code logins
included). Prompts were unaffected.

Upgrade to 0.7.5. Sign-in requests (an `auth.`, `auth0.`, `login.`,
`accounts.` or `sso.` host, or a path with an `auth`, `oauth`, `login`,
`signin` or `signup` segment) are passed untouched, not recorded and not sent
to Shield. On an older agent, sign in once with the agent stopped, or remove
the email, JWT and phone redact rules from the fleet's policy. To screen
sign-in requests again on one laptop, set `VOTAL_SCREEN_SIGN_IN=on` in the
agent's environment.

## Rotate the enrollment token

Kits last up to 365 days. Before a kit expires or runs out:

1. Download a new kit with **Revoke this fleet's earlier kits** ticked.
2. Upload its profile (Mac) or install arguments (Windows).

Enrolled laptops are not affected. Only laptops that have not enrolled yet
need the new token.

## Rotate Shield's keys

These are Shield administrator operations. They are rare, and each has an
effect on laptops; plan them.

**The policy signing key** (`SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY`) is pinned on
every laptop.

1. Change it on Shield.
2. Download a new kit for every fleet, and upload the profiles and install
   arguments.
3. Restart the agent on laptops with an MDM script (see Reference). The pinned
   key is read when the agent starts.

Until a laptop has the new profile and has restarted, it refuses the new
policy and keeps the last one it verified: fully for 24 hours, then 7 days of
grace. No protection is lost if you finish within about a week. The same key
signs robot and runtime-profile bundles; coordinate with their owners.

**The device CA master key** (`SHIELD_DEVICE_CA_MASTER_KEY`) is Macs only.

1. Change it on Shield.
2. Reissue the root (the Reissue root button under MDM settings, or
   `POST /v1/tenant/me/devices/root-ca/reissue`).
3. Download new kits and upload the profiles.

Until a Mac has both the new root profile and a renewed certificate (renewal
is daily), apps on it may refuse the agent's certificate for AI services. They
are then passed through uninspected for an hour at a time, and each one is
recorded. Expect up to a day of reduced inspection on Macs.

## Large fleets (the device indexes)

Shield keeps indexes of your devices (by serial, hostname, fleet, state and
last heartbeat), so an enrollment, and a page of the Devices list, cost the
same at ten laptops as at ten thousand. You do not need to do anything: they
are built on first use after an upgrade and refreshed hourly.

If counts under Devices look wrong (for example right after an upgrade of
only some Shield servers), rebuild them: `POST /v1/tenant/me/devices/reindex`.
It takes effect at once.

If you suspect the indexes themselves, set `SHIELD_DEVICE_INDEX=off` on
Shield. Enrollment and the Devices list then read the whole fleet each time,
as before the indexes (slower for large fleets, same answers). Setting it back
to `on` rebuilds them on next use.

## Storing whole prompts (`capture_full`)

With `privacy.capture_full: true` in the DLP policy, Shield keeps the whole
message each laptop sent it, up to 8,000 characters, and shows it in
Telemetry. Laptops need agent 0.5.5 or later; older agents keep sending
what `capture_excerpt` says.

- **Size:** at most about 8 KB per telemetry row. The agent asks Shield at
  most 60 times a minute, so the worst case is about 480 KB a minute per
  laptop; real use is a few checks an hour per person.
- **Turning it off:** new rows store nothing (or 200 characters with
  `capture_excerpt`). Rows already stored stay until telemetry retention
  removes them.

## Microsoft Copilot on copilot.com (agent 0.7.1)

Consumer Copilot moved from `copilot.microsoft.com` to `copilot.com`; the old
address now redirects there. Agents before 0.7.1 only knew the old address, so
Copilot prompts were not screened.

1. **Upgrade laptops to agent 0.7.1.** It screens `copilot.com` whenever the
   policy lists `copilot.microsoft.com`, so a saved policy needs no edit. The
   default policy lists both.
2. **For Macs, reissue the root.** The kit list marks kits out of date because
   the policy now has an AI service the root does not cover. Download a new kit
   (it reissues the root) and upload the new profile to your MDM. Until it
   arrives, Copilot keeps working on Macs but is not inspected there. Windows
   laptops pick it up on the next policy sync.
3. **Check one laptop.** Type a prompt your rules block into Copilot on
   `copilot.com`. The block notification names Copilot, and `agent.log` shows
   `shield: copilot.com ...`.

## Microsoft 365 Copilot Chat on copilot.cloud.microsoft (agent 0.18.1, extension 1.11.2)

Microsoft moved the work-account Copilot Chat web app to
`copilot.cloud.microsoft`. Prompts there were not screened: the extension did
not run on the site, and once it did, the agent answered its checks with "not
an AI host" without asking Shield, because the host was not in `ai_hosts`.

1. **Upgrade laptops to agent 0.18.1 and the extension to 1.11.2.** Agent
   0.18.1 screens `copilot.cloud.microsoft` whenever the policy lists
   `copilot.com` or `copilot.microsoft.com`, so a saved policy needs no edit.
   The default policy lists it. On an older agent, add the host to `ai_hosts`
   yourself; that works on any agent version.
2. **For Macs, reissue the root.** As for `copilot.com`: download a new kit and
   upload its profile. Until it arrives, the extension's checks on the site
   are screened, but the agent does not decrypt the site's traffic on Macs,
   and Copilot keeps working. The agent does not renew its certificate for a
   host the root does not list, so there is no restart loop.
3. **Secure web gateway:** redeploy with the new `squid.conf`, which decrypts
   `copilot.cloud.microsoft` like `copilot.com`.
4. **Check one laptop.** Reload the Copilot tab and type a prompt your rules
   block. The extension shows the Votal Shield banner and `agent.log` shows
   `shield: copilot.cloud.microsoft app='browser' ... block`.

## A Windows agent that crashed left git and coding agents offline (agent 0.18.2)

**Symptom:** after a reboot, `VotalDeviceAgent` is stopped or keeps stopping,
`agent.log` shows `service crashed: JSONDecodeError(...)` (or any other
`service crashed` line), and git, Claude Code, Cursor, Codex and npm fail with
"connection refused" to `127.0.0.1:47824`. Browsers still work.

**Why:** with terminal coverage on, the agent sets `HTTP_PROXY`, `HTTPS_PROXY`
and `NODE_USE_ENV_PROXY` as machine variables. Before 0.18.2 they stayed when
the service died, pointing every new process at a proxy that was gone. On
0.16.0 and 0.16.1 a torn line in the audit log (two decisions written at once)
was enough to crash the service at its next start. 0.18.2 keeps the service
running when its first sync fails, sets the variables only while the proxy
answers, removes them if the service fails, and lets Windows restart the
service after 5 s, 30 s and then every 60 s.

1. **Get the laptop working now** (admin PowerShell), then open new terminals
   and restart the coding apps:

   ```powershell
   foreach ($v in 'HTTP_PROXY','HTTPS_PROXY','NO_PROXY','NODE_USE_ENV_PROXY') {
     [Environment]::SetEnvironmentVariable($v, $null, 'Machine') }
   ```

2. **Upgrade to agent 0.18.2** with the laptop's original install properties
   (through Intune or your RMM, supersede the old app). At start it skips the
   torn lines, sets the damaged log aside as `forked-<time>.jsonl` and starts a
   new one. The variables come back on their own once the proxy answers.
3. **If you cannot upgrade today:** stop the service, move `pending.jsonl`,
   `head.json` and `uploaded.json` out of
   `C:\ProgramData\Votal\DeviceAgent\state\audit\` into a backup folder,
   and start the service. Records not yet uploaded stay in the backup.
4. **Check one laptop:** `sc qfailure VotalDeviceAgent` lists three restarts,
   `agent.log` shows `running, loopback API`, and the device is not stale in
   Endpoint DLP > Devices.

## AI sites show "502 Bad Gateway" behind a firewall that inspects TLS

**Symptom:** every AI site behind the agent shows `502 Bad Gateway` with
`Certificate verify failed: self-signed certificate in certificate chain` (or
`unable to get local issuer certificate`). Other sites work. It starts when the
network begins inspecting TLS: FortiGate SSL deep inspection, Zscaler,
Netskope, a Forcepoint proxy.

**Cause:** the firewall re-signs the agent's own connection to the AI site with
its root. The browsers trust that root (it is in the machine trust store);
agents before 0.7.2 checked AI sites against their bundled roots only, which
do not hold it. Agent 0.7.2 and later record a Telemetry row for the site:
`upstream certificate for chatgpt.com not trusted (issuer: ...)`, naming the
firewall's root.

1. **Upgrade to agent 0.7.2.** On Windows and macOS it trusts the machine
   store plus its bundled roots by default, so nothing else is needed when the
   firewall's root is in the machine store (Windows `LocalMachine\Root`, macOS
   `System.keychain`, where group policy and MDM put it).
2. **Root only in a user's store, or agent before 0.7.2:** export the
   firewall's root to a PEM file on the laptop and set the managed setting
   `UpstreamCA` to its full path. On Windows, as administrator:

   ```powershell
   $c = Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root | ? Subject -like '*Fortinet*' | select -First 1
   "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($c.RawData,'InsertLineBreaks') + "`n-----END CERTIFICATE-----" | Set-Content C:\ProgramData\firewall-ca.pem
   New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Votal\DeviceAgent' -Name UpstreamCA -Value C:\ProgramData\firewall-ca.pem -PropertyType String -Force
   Restart-Service VotalDeviceAgent
   ```

3. **Or exempt AI sites from inspection on the firewall.** The agent still
   inspects them on the laptop. If another DLP product reads AI traffic through
   the firewall's decryption, it stops seeing it.
4. **Escape hatch:** `UpstreamTrust` = `bundled` restores the 0.7.1 behaviour
   (bundled roots only). Set it only on laptops already on 0.7.2: older agents
   reject the value and keep their previous settings.

The agent reads the trust store when it starts: after adding a root, restart
the agent (`Restart-Service VotalDeviceAgent`, or on a Mac
`sudo launchctl kickstart -k system/ai.votal.device-agent`).

## AI sites show "502 Bad Gateway" with a timeout, then recover

**Symptom:** an AI site shows `502 Bad Gateway` with
`[WinError 121] The semaphore timeout period has expired` (Windows) or
`timed out` (macOS) for a while, then works again by itself.

**Cause:** the agent could not open its own connection to the AI site. Common
causes: an endpoint DLP or firewall product (for example Forcepoint DLP on the
laptop) holding or dropping connections from the agent, which it sees as an
unknown app; or one dead address for the site (often its IPv6 route).
Browsers race a site's addresses and skip a dead one; agents before 0.7.4
tried them one at a time and waited about 21 seconds on each.

1. **Upgrade to agent 0.7.4.** It races the addresses like a browser, and it
   logs every failed connection to an AI site, once a minute per site:

   ```
   2026-12-04T12:15:23+05:30 votal-device-agent: upstream connect failed: chatgpt.com:443 (104.18.32.47) after 21.0 s: [WinError 121] The semaphore timeout period has expired
   ```

2. **Read the log** next time it happens. Every line has a timestamp from
   0.7.4, so it can be matched to the time a user saw the 502:
   - Windows: `C:\ProgramData\Votal\DeviceAgent\logs\agent.log` (older lines
     in `agent.log.1`):

     ```powershell
     Select-String -Path C:\ProgramData\Votal\DeviceAgent\logs\agent.log* -Pattern "connect failed|crashed|shield_timeout" | Select-Object -Last 20
     ```

   - macOS: `grep -E "connect failed|crashed|shield_timeout" /Library/Logs/Votal/agent.log | tail -20`

   `shield_timeout` lines at the same time mean the agent could not reach
   Shield either: the laptop's network, not the AI site.
3. **Endpoint DLP or firewall software on the laptop:** ask its admin to
   exclude `C:\Program Files\Votal\DeviceAgent\votal-device-agent.exe` (macOS:
   `/Library/Application Support/Votal/DeviceAgent/bin/votal-device-agent`)
   from network inspection. The agent already applies your AI policy to this
   traffic.

**The Windows service stops with Event 7024** (`terminated with the following
service-specific error: %%536870913`): the agent raised an error while
starting. From 0.7.4 the error and its traceback are in agent.log
(`service crashed: ...`); before 0.7.4 they are only in the Windows Event
Viewer, under Windows Logs > Application.

## Google Search AI Mode (`google_ai_mode`)

Prompts typed into Google Search AI Mode (`www.google.com/search?udm=50`) are
screened like any other AI prompt when the policy has `google_ai_mode: true`
(Endpoint DLP > Policy > Google Search AI Mode). Laptops need agent 0.5.7 or
later; older agents ignore the switch.

1. **Turn it on** in the portal and save the policy. Do not add
   `www.google.com` to `ai_hosts` by hand: Shield moves it into the switch.
2. **For Macs, reissue the root.** Download a new kit (it reissues the root),
   or use Reissue root under Enrollment, and upload the new profile to your
   MDM. Until it arrives, Google keeps working on Macs and AI Mode is not
   inspected there. Windows laptops pick it up on the next policy sync.
3. **Check one laptop.** Type a prompt your rules block into AI Mode: the page
   says "Not sent to Google AI Mode". `agent.log` shows
   `shield: www.google.com ...`, and Telemetry shows the row with destination
   `www.google.com`. A normal search with the same words is not touched.

What to know:

- **All `www.google.com` traffic goes through the agent** on the laptop and
  is decrypted there. Only AI Mode prompts are read; normal searches, Images,
  News and Google's own page requests are not read, logged or sent anywhere.
  Other Google services (`mail.google.com`, `docs.google.com`,
  `accounts.google.com`) do not go through the agent.
- **Redact blocks.** A prompt in the address cannot be rewritten, so a redact
  rule blocks the AI Mode prompt instead.
- **Each laptop's certificate can sign for `www.google.com`** while it is valid
  (at most 7 days), as for every other AI host.
- **Pinned apps.** If `pinned_host_action` blocks by default, set
  `pinned_host_action.hosts["www.google.com"]` to `allow_and_log`, so apps
  that refuse the laptop certificate keep Google.
- **`fail_mode: block`** blocks AI Mode prompts while Shield is unreachable,
  as for every AI host. Normal searches are never affected.
- **Turning it off:** clear the checkbox and save. Laptops stop sending
  Google to the agent on their next policy sync. The root keeps covering
  `www.google.com` until it is next reissued.

## Screening uploads (`file_screening`)

Files and images attached in ChatGPT (web and desktop app) or Claude (web and
Claude Desktop) are sent to Shield's `/guardrails/file` when the policy has
`file_screening: true` (Endpoint DLP > Policy > Screen files and images
uploaded to ChatGPT and Claude). Laptops need agent 0.6.0 or later; older
agents ignore the switch.

1. **Turn on the image guardrails** if images should be checked: Read Text in
   Images and Identity Document Images. Text files, PDFs, Word, Excel and PowerPoint
   files are checked by your text policies without them.
2. **Turn it on** in the portal and save the policy.
3. **For Macs, reissue the root** so it covers `oaiusercontent.com`, where
   ChatGPT uploads go: download a new kit, or use Reissue root under
   Enrollment, and upload the new profile. Until it arrives, Claude uploads
   are screened and ChatGPT uploads are not. Windows laptops pick it up on the
   next policy sync.
4. **Check one laptop.** Attach a test image or file your policies block (for
   example an image of the text `PAN ABCDE1234F`, with Read Text in Images
   on). In enforce mode the upload fails in the app: ChatGPT says "Upload
   failed because of a network issue" (it does not show the policy message).
   `agent.log` shows a `shield: <host> ... block ... image ...` line, without
   the file name, and Telemetry shows the row with the file name and verdict.
   Agent 0.6.1 and later always write a block to `agent.log`; on 0.6.0 the
   line can be missing on a busy laptop, so check Telemetry.

What to know:

- **Shield's capacity.** Each laptop sends at most 20 files a minute, and the
  data plane accepts at most `SHIELD_DEVICE_FILE_PER_MIN` (default 30) a
  minute from each laptop's key (over that it answers 429). A file over
  either limit is not checked and `fail_mode` decides. An image with both image guardrails on takes a few
  seconds to check.
- **Over 10 MB** a file is sent and noted, never blocked for its size. From
  agent 0.8.7 an archive over 10 MB (zip, jar, tar, tgz, gz) is the exception:
  its name and size go to Shield without its content. If the tenant's
  `source_code_protection` guardrail is on, Shield treats it as an archive it
  could not open and applies that guardrail's action (block, warn or log) for
  an AI site not marked sanctioned in Discovery. With the guardrail off it is
  sent and noted as before. No exception request is offered for it.
- **Which apps.** Under the checkbox, one box per app. ChatGPT and Claude
  are ticked by default. Perplexity, Gemini, Grok and DeepSeek need agent
  0.21.0 or later (measured on their websites; the Perplexity desktop app is
  not checked yet). Microsoft Copilot shows as not available yet until the
  agent supports it (docs/specs/device-agent-more-app-uploads.md).
- **Perplexity needs a root reissue on Macs.** Its files go to
  `ppl-ai-file-upload.s3.amazonaws.com`, which laptops route only while
  Perplexity is ticked. The portal warns until the root for Macs covers it;
  reissue it and push the new profile, or Perplexity uploads on Macs are not
  inspected (Perplexity keeps working).
- **Gemini, the same.** Its files go to `push.clients6.google.com`, Google's
  shared upload host, routed only while Gemini is ticked. Only uploads whose
  Origin is gemini.google.com are screened; other Google uploads through
  that host pass untouched. A Gemini upload sent in parts (large files) is
  sent and noted (`file_unscreened`), never screened in part.
- **Text files attached in Claude (agent 0.21.0).** claude.ai and Claude
  Desktop never upload a text file (.txt, .md, code): they read it and send
  its text inside the chat message. The agent takes each attached file out of
  that message and checks it as an uploaded file, so a file Shield blocks
  blocks the message, as pasting the same text would. The heartbeat counter
  `file_claude_attached` counts these. Agents before 0.21.0 let them through.
- **Upload hosts are upload-only.** A request on a host routed only for an
  app's uploads (`oaiusercontent.com`, the Perplexity bucket,
  `push.clients6.google.com`) that is not a screened upload is passed
  untouched, never read as a prompt.
- **Any other upload (generic).** Agent 0.21.0 or later. Every
  `multipart/form-data` POST or PUT with a file in it, on any AI host in the
  policy, is held and each file is checked, so it covers apps nobody has
  measured yet. The cost is a wait on every such request, which is why it is
  off unless ticked. It misses apps that upload the raw file (not a form) or
  in chunks. A listed app that is unticked is still covered by generic when
  its upload is a form upload (Claude, Grok, DeepSeek), so ticking generic
  never loses an app when the agent learns it by name.
- **Unticking an app** stops its screening from agent 0.21.0. Agents before
  0.21.0 screen ChatGPT and Claude whatever is ticked, and nothing else.
- **One laptop, fewer apps:** `VOTAL_FILE_SCREENING_APPS=chatgpt,claude` in
  the agent's environment limits that laptop to the apps listed. It can only
  narrow the policy, never add an app.
- **Files attached in Claude Code and Codex** (agent 0.22.0) have their own
  switch, with the coding agent hooks: see
  [Files attached to a prompt]({{ "/claude-code-runtime-guardrails/#files-attached-to-a-prompt" | relative_url }}).
  The heartbeat counters are `hook_file_checked`, `hook_file_blocked` and
  `hook_file_unreadable`.
- **Is an app changing its uploads?** The heartbeat counter
  `file_unmatched_ai_upload` counts multipart and binary bodies over 64 KB on
  AI hosts that no matcher took.
- **`fail_mode: block`** blocks every upload while Shield is unreachable.
- **One laptop off:** `VOTAL_FILE_SCREENING=off` in the agent's environment,
  then restart the agent.
- **Turning it off:** clear the checkbox and save. Laptops stop on their next
  policy sync.

## Block notifications (`block_notifications`)

From agent 0.7.0 the agent shows a desktop notification with Shield's reason
when it blocks an upload (default) or, with **Blocked uploads and prompts**,
a prompt (Endpoint DLP > Policy > Tell people when something is blocked). It
exists because ChatGPT shows "Upload failed because of a network issue" for
a blocked upload.

**Check one Mac.**

1. Upgrade it to agent 0.7.0 and confirm: `votal-device-agent version` prints
   `0.7.0`, or the device list shows the version.
2. With upload screening on and the fleet in enforce mode, attach a test
   file your policies block in ChatGPT (for example an image of the text
   `PAN ABCDE1234F`).
3. Within a second a notification "Votal: upload to ChatGPT blocked" appears
   with the reason, and it is listed in Notification Center under Script
   Editor. The file name is not in it.
4. Attach the same file again within 2 minutes: no second notification (the
   same file to the same service is notified once per 2 minutes).

**Check one Windows laptop.** The same steps, signed in at the laptop (not
over Remote Desktop to another session). A small "Votal: upload to ChatGPT
blocked" box with a warning icon and OK appears on top and closes itself
after 20 seconds. `votal-device-agent notify-check` in an administrator
prompt prints `"api_ok": true`.

**Nothing appears.**

| Check | What it means |
|---|---|
| The device's `notify_shown` counter went up | The agent posted it: macOS dropped it. Look in System Settings > Notifications > Script Editor (allowed, banners), and Focus / Do Not Disturb. The kit's MDM profile sets this for you. |
| `notify_no_user` went up | No one was logged in at the console, or another user was (fast user switching). |
| `notify_failed` went up | macOS: `osascript` failed or took over 5 seconds; run the agent's command by hand as root to see the error (section 4 of `docs/specs/device-agent-block-notifications.md`). Windows: `WTSSendMessage` failed; run `votal-device-agent notify-check` and check `api_ok`. |
| `notify_unsupported` went up | The agent is not running as the installed service (root on macOS, LocalSystem on Windows), or the OS is not macOS or Windows. |
| No counter moved | The block was not an upload by the agent (the extension shows its own banner), the setting is Off, the laptop has `VOTAL_BLOCK_NOTIFICATIONS=off`, the fleet is in monitor mode, or the agent is older than 0.7.0. |

**Turn it off.** Choose Off and save; laptops stop on their next policy sync.
One laptop: `VOTAL_BLOCK_NOTIFICATIONS=off` in the agent's environment, then
restart the agent.

## See who is signed in (`capture_user`)

From agent 0.11.0 the agent can report who is signed in at each laptop, so
Devices and Telemetry name a person, not only a hostname. It is off until you
turn it on: Endpoint DLP > Policy > **Record the signed-in user**, then
Save. Laptops pick it up on their next policy sync.

**What it records.**

| Where | What you see |
|---|---|
| Devices, User column | Who is signed in at the console now (Windows: `DOMAIN\account` or `AzureAD\account`, and the UPN when Windows has it; Mac: the local account). Hover for the account's SID or key, other sessions on the laptop, and every user of the last 30 days. |
| Devices, Search by: user | Laptops one of whose users of the last 30 days starts with what you type: the account (`jdoe`), `DOMAIN\jdoe` or the UPN (`jdoe@example.com`). Most recent use first. |
| Telemetry, device rows | "jdoe on LAPTOP-1", with **Verified** when that laptop's own heartbeat reported this user, **Not verified** when only the check named them. No badge means Shield could not look it up just then. Telemetry search also matches the user's name. |
| The agent's own decisions | Each runtime event carries the user's key and name. |

**What Verified means.** The laptop reported this user. The agent runs as
LocalSystem (Windows) or root (Mac), so the person at the keyboard cannot
change what it sends, but it is not a directory sign-in proof. A renamed
account shows its new name on old rows, because rows keep the SID and the
name is looked up when Telemetry is read.

**Check one laptop.**

1. Upgrade it to agent 0.11.0 (`votal-device-agent version`), turn the
   switch on and save.
2. Wait for a heartbeat (up to 5 minutes; Devices shows Last seen). The User
   column shows the signed-in account.
3. Type a prompt your policy blocks. The Telemetry row says "you on
   LAPTOP-1", Verified.
4. Switch to another user (Windows: sign in as B; Mac: fast user switching).
   Within 10 seconds new rows name B.
5. Sign out with no one else signed in: new rows name no one.

**The User column stays empty.**

| Check | What it means |
|---|---|
| Agent version below 0.11.0 | It does not read the user. Upgrade. |
| `votal-device-agent status` shows `"capture_user": false` | The laptop has not loaded the policy with the switch yet, or its bundle failed verification. Check State is `ok`. |
| `"capture_user": true`, `"user": null` | No one is signed in, or (Mac) only the login window is up. On a Windows machine with two or more people signed in at once (a Remote Desktop server, Citrix), no one is named: hover the column for Sessions. One person over Remote Desktop with no one at the console is named. |
| The UPN is missing | Windows did not have it in the places the agent reads (the Entra identity cache, or Office's signed-in account). The account and SID are still recorded. |

**Turn it off.** Untick the switch and save. Laptops stop reading and
sending the user on their next policy sync. Users already stored age out of
the device record after 30 days; revoking a device deletes them at once.
Rows already in Telemetry keep the name until telemetry retention removes
them.

**Privacy.** This makes laptop records into records about people. Tell
employees and check it with your privacy or works-council process before
turning it on (see Privacy in `docs/device-dlp-agent.md` for exactly what is
stored).

## Directory sync (email, department, groups)

With a directory connected, Devices and Telemetry show each laptop user's
work email, display name and department, Telemetry gets a Department filter,
and Endpoint DLP > Directory lists people and groups. Setup, the two Graph
permissions, the AD CSV export and what is stored are in
`docs/directory-sync.md`.

**Check it works.**

1. Endpoint DLP > Directory shows status **OK**, a last sync time and user and
   group counts.
2. Search a person you know by name or email. Their groups and the laptops
   that reported them in the last 30 days are listed.
3. A blocked prompt from a Windows laptop shows "John Doe on LAPTOP-1" in
   Telemetry, with email and department under it.
4. Choose that department in the Telemetry Department filter. Only that
   department's device rows remain.

**Errors** (status line on the Directory page).

| Error | Cause | Fix |
|---|---|---|
| `token` | Entra refused the sign-in: wrong tenant id or client id, the Secret ID pasted instead of the Value, or the secret expired. The detail shows Entra's `AADSTS` code | Check both ids on the app's Overview page; create a new secret, type it in the Directory page, Save |
| `permission` | `User.Read.All` or `GroupMember.Read.All` is missing or admin consent was not granted | API permissions in the app registration: add both as Application permissions, Grant admin consent |
| `unreachable` | Shield's admin plane cannot reach `login.microsoftonline.com` or `graph.microsoft.com` | Allow both hosts on the admin plane's egress (HTTPS) |
| `rate_limited` | Graph throttled the sync | Nothing; the next run continues. Raise the interval if it persists |
| `config` | No secret is saved, or Graph refused the request itself (the detail shows the HTTP status) | Save the connection again with the secret; if it persists, report the detail |
| `internal` | A Shield bug | Check the admin plane log for `votal.directory` and report it |

A failed sync keeps the last good copy: names, departments and filters keep
working while you fix the error.

**People are missing or show "Not in directory".**

| Check | What it means |
|---|---|
| The person is listed under "Laptop users not in the directory" | The laptop's account matched no directory user. A local Windows or Mac account has no SID in the directory; give the laptop a UPN (sign in to Office) or add the user's UPN to the CSV. |
| An AD account on a CSV import | The `sid` column is empty or wrong for that row. The import result lists rows it could not read. |
| An Entra user synced from on-premises AD | Entra Connect fills `onPremisesSecurityIdentifier`; if it does not, the user matches only by UPN. |
| Just added in Entra | The next delta sync (default every 15 minutes) brings them in; **Sync now** does it at once. |
| Department is empty | The directory has no department for that user. Fix it in AD or Entra; the next sync shows it on old rows too. |

**Removed people.** A user deleted in Entra, or missing from a new CSV, is
marked removed and still names old Telemetry rows for 30 days, then is
deleted. Disabled accounts stay and show "Account disabled".

**Start over.** **Full sync** reads everything again and removes what Entra no
longer has. **Disconnect** deletes the connection, the secret and the whole
copy at once. `SHIELD_DIRECTORY=off` on both planes turns the feature off
without deleting anything.

## Policies by person, group, department and fleet

A laptop's prompts and uploads can run the team rule assigned to the person
signed in, their AD or Entra groups, their department or the laptop's fleet.
Finance can be stricter than Operations, and one named person can be allowed
what their group is not. Nobody ever gets less than the global policy. The
customer guide is "Policies by person (laptops)" in `docs/team-policies.md`.

**What it needs.**

| Requirement | Where |
|---|---|
| Agent 0.11.0 or later (0.12.0 to apply a user switch within 10 seconds) | `votal-device-agent version` |
| **Record the signed-in user** on | Endpoint DLP > Policy (see "See who is signed in" above) |
| A connected directory, for user, group and department assignments | Endpoint DLP > Directory (see "Directory sync" above). Fleet assignments work without one. |
| `SHIELD_IDENTITY_SCOPES=on` | Both planes: the guardrail server (it applies the policies) and the admin portal (it only decides whether the card warns that they are off). Off by default. Read live, no restart. |

**Set it up.**

1. Set `SHIELD_IDENTITY_SCOPES=on` on the guardrail server and on the admin
   portal. The guardrail server is the one that applies the policies; the
   portal reads the flag only to show its warning, so set on the guardrail
   server alone the policies work but the card still says they are off.
2. Input & Output Guardrails > **+ New team rule**. Under **Who gets it**,
   choose **People, groups, departments or fleets**, name the rule, set its
   guardrails and save. The chip says "people"; no request header selects it.
   An existing header rule can be assigned too.
3. In the **People and groups** card, tick **Apply these assignments to
   laptops**. Add an assignment: choose Department, Group, User or Fleet, pick
   the name from the directory, choose the team rule, then **Save
   assignments**.
4. Under **Effective policy for a person**, pick someone. It lists their
   layers and, for each guardrail, the layer that set it, or "global".

**Which rule wins.**

- Precedence is user, then group, then department, then fleet, all on top
  of the global policy.
- A more specific layer **replaces** a less specific one's setting for the
  same guardrail; it is not added to it. If the fleet rule blocks the word
  `alpha` and the Finance rule blocks `perplexity` in the same keyword
  blocklist, a Finance user's blocklist is global's words plus `perplexity`
  only. Repeat a word in every rule that should keep it.
- Two groups at the same level: the higher **Priority** wins outright. Equal
  priorities combine the strict way: the stronger action, both denylists,
  only what both allowlists allow.
- The global policy is applied last as a floor: a guardrail global has on
  stays on at an action no weaker, global's keywords and patterns stay, and
  allowlists can only narrow. The effective view lists every place this
  happened under "Held at the global policy".

Worked example: global warns on Perplexity prompts; rule `finance` blocks
them; rule `cfo-override` warns. Department Finance gets `finance`, user CFO
gets `cfo-override`. A Finance analyst is blocked, the CFO is warned, and
everyone else is warned by global.

**Who is matched.**

- The user is the one the laptop's own heartbeat reported: the console user,
  or the only active session when nobody is at the console. A user named on
  a request but not reported by that laptop is ignored for policy.
- Matching uses the account's SID only. Mac local accounts, and anyone the
  directory matched only by UPN, get the fleet layer only: the effective view
  says so.
- A Windows machine with two or more active sessions and nobody at the
  console (a Remote Desktop server) gets the fleet layer only.

**How fast changes apply.**

| Change | Live on laptops |
|---|---|
| Saving assignments, or a directory sync that moves someone to another department or group | After the next recompute (the directory sync thread, every 30 seconds) plus up to 60 seconds of guard-path cache. `POST /v1/tenant/me/policy-scopes/identity/recompute` queues one by hand |
| Editing the team rule itself | Within a minute, like any team rule |
| A laptop moved to another fleet | At its next heartbeat |
| Another user signs in at the laptop | Within 10 seconds on agent 0.12.0; at the next heartbeat (up to 5 minutes) on 0.11.0. Until then the previous user's layers apply, never less than global |

**Check it works.**

1. The effective view for a Finance user lists the Department layer, and the
   Finance rule's guardrails show "Department finance" as their source.
2. From that user's laptop, send a prompt the Finance rule blocks. It is
   blocked. The audit row's `policy_scope` is `{"rule": "identity", "value":
   "fleet:sales>dept:finance", "header": "X-Shield-User"}`: the value lists the
   layers that applied. The response header `X-Shield-Policy-Scope` says
   `identity`.
3. Move the user to another department in the directory, **Sync now**, wait a
   minute: the same prompt follows the new department's rule.
4. Switch users at the laptop (agent 0.12.0). Within about 10 seconds the
   new user's rule applies.

**It does not apply.**

| Check | What it means |
|---|---|
| The card says identity policies are off on this server | `SHIELD_IDENTITY_SCOPES` is not `on` on the admin portal. If it is not on the guardrail server either, live traffic gets the global and header policies; if it is, the policies apply and only the warning is wrong. |
| Saving is refused: "Turn on Record the signed-in user" | Turn that switch on in the DLP policy first. |
| The effective view says "only fleet assignments apply" | The laptop user is not in the directory, or matched only by UPN. See "People are missing" under Directory sync. |
| The effective view says "Laptops get this within a minute or two" | The stored layers have not been rebuilt since the last change. Wait for the next sync tick (30 seconds), or queue a recompute with the API above. If it stays, check the admin plane log for `votal.directory.chains`. |
| An assignment shows "(deleted)" | Its team rule was deleted. Assign another rule or remove the assignment. |
| A guardrail is not as loose as the rule says | The global floor kept it. The effective view lists it under "Held at the global policy". |
| `policy_scope` names a header team, not `identity` | The call did not come from a device key (an app, a gateway, the browser extension). Only the device agent's calls use identity policies. |

**Trust.** A local administrator on a laptop can change what the agent
reports, so they could claim another person's layers. That can loosen a
person's policy only as far as the global floor. Keep anything that must
hold for everyone in the global policy, not only in a department or group
rule.

**Turn it off.** Untick **Apply these assignments to laptops** and save:
laptops go back to the global and header policies within a minute, and the
stored layers are deleted at the next recompute. `SHIELD_IDENTITY_SCOPES=off` on the guardrail server does the
same for every tenant without changing their settings.

**Migration.** Nothing changes for existing tenants: both switches are off by
default, and header team rules behave exactly as before. To adopt: upgrade
laptops to agent 0.12.0, set `SHIELD_IDENTITY_SCOPES=on` on the guardrail server
and the admin portal, turn on Record the signed-in user, then the card's switch.

**AI apps and exception requests by person (agent 0.20.0).** A team rule can
also set which AI apps its people may open and whether they may request
exceptions, with named approvers. See "AI apps and exception requests by person
(laptops)" in `docs/team-policies.md`. The agent fetches a signed per-user set
(`GET /v1/edge/ai-access/people`) after each heartbeat and when the signed-in
user changes. It keeps the last good copy if Shield cannot be reached, and uses
the fleet's settings when the set has no entry for the user, the set has
expired, or Shield answers 204. A tampered `people.json` fails verification.

| Check | What it means |
|---|---|
| Devices shows "fleet AI apps and exception settings only" | The laptop runs an agent older than 0.20.0. Upgrade it. Shield still refuses a request from someone whose requests are off. |
| A person still opens an app their rule blocks | Their user is not one the heartbeat reported (console or a session), the laptop has not synced since the change (up to a minute), or `SHIELD_IDENTITY_APP_ACCESS=off` is set. The agent log shows `per-user AI apps: updated` on each change. |
| The Request exception link is missing for one person | Their rule sets Exception requests to off, or a lower layer does and nothing more specific turns it on. Effective policy for a person shows which layer decided it. |
| An approver gets 403 | They are not on the most specific layer that names approvers for that person, they tried Approve every time or an AI app access request (admins only), or it is their own request. |

## Move a laptop to another fleet (agent 0.10.0)

Install everyone with one kit, then put each laptop in the fleet whose policy it
should follow. A move needs no reinstall and no new kit.

**Move one laptop.** In **Endpoint DLP > Devices**, click **Move** on its row and
enter the fleet.

**Move many.** Tick the laptops, or the box in the header for the whole page,
enter the fleet in the bar above the list and click **Move to fleet**. Up to 500
at a time. Laptops that could not be moved are listed with the reason.

A fleet name is lowercase letters, digits, `.`, `_` and `-`. A fleet with no
settings of its own follows the tenant defaults, like any fleet.

**What happens.**

1. Shield records the move at once and serves the laptop only the new fleet's
   policy from then on. The audit log records it as `tenant_move_device`, with
   the old and new fleet.
2. At its next heartbeat (within 5 minutes while it is online) the agent fetches
   the move, signed with the key your MDM pinned, checks that it names this laptop,
   and downloads the new fleet's policy.
3. Until that policy verifies, the laptop keeps enforcing the old fleet's policy.
   A move never leaves a laptop unprotected.
4. The row shows **Moving** until the laptop reports the new fleet.

**Check one laptop.** `votal-device-agent status` (see Reference) shows:
- `fleet`: the fleet whose policy it enforces now;
- `assigned_fleet`: the fleet it was moved to;
- `initial_fleet`: the fleet of the kit it was installed with.

**Still Moving after an hour.**

| Cause | What to do |
|---|---|
| The laptop is off or offline | Nothing. It finishes the move when it is back. |
| The agent log says `fleet assignment refused: ...` | The move did not verify (Shield's signing key differs from the pinned one, or the answer was tampered with on the way). The laptop stays on its old fleet. Check the key under "Rotate Shield's keys". |
| The agent log says `fleet ... -> ...` but the row still shows Moving | The new fleet's policy did not download yet; see "A laptop stopped reporting". |

**Agents before 0.10.0 cannot be moved.** **Move** answers "agent_too_old", and
the bulk move skips them. Upgrade the agent first (see "Upgrade the agent"), or
reinstall the laptop with the other fleet's kit.

**Reinstalling a moved laptop.** It keeps its new fleet, even when it is
reinstalled with its original kit, because Shield recognises it by its serial
number. A laptop whose serial number the agent cannot read lands in the kit's
fleet and shows as a new device. With an agent older than 0.10.0, the reinstall
is refused with "this laptop was moved to fleet ..." and no token use is taken:
install 0.10.0, or use that fleet's kit.

**Undo.** Move the laptop back. This also applies to later reinstalls.

## Remove the agent from a fleet

1. **Uninstall through the MDM:**
   - Mac: run the [uninstall script](/device-dlp-agent/#uninstall), then
     remove the profile.
   - Windows: uninstall the app in Intune and remove the proxy and extension
     settings.
2. **Revoke the fleet's kits and devices** in the portal.
3. **Clear the company inventory** if no fleet uses it.

## Reference

**On a laptop**

| | macOS | Windows |
|---|---|---|
| Check everything | `sudo "/Library/Application Support/Votal/DeviceAgent/bin/votal-device-agent" verify` | `"C:\Program Files\Votal\DeviceAgent\votal-device-agent.exe" verify` (as administrator) |
| Agent's own view | same, with `status` | same, with `status` |
| Restart the agent | `sudo launchctl kickstart -k system/ai.votal.device-agent` | `Restart-Service VotalDeviceAgent` |
| Logs | `/Library/Logs/Votal/` | `C:\ProgramData\Votal\DeviceAgent\logs\` |
| Settings from MDM | `/Library/Managed Preferences/ai.votal.device-agent.plist` | `HKLM\SOFTWARE\Policies\Votal\DeviceAgent` |
| Local ports | 47823 (local API and PAC), 47824 (proxy) | same |

**Shield APIs** (tenant key; writes need an admin key when the registry write
gate is enforced)

| Purpose | API |
|---|---|
| Devices, with enrollment token and times | `GET /v1/tenant/me/devices` |
| One page of devices (what the portal uses) | `GET /v1/tenant/me/devices?limit=50`, with optional `fleet`, `state`, `stale=true`, `q` (hostname prefix) and the previous page's `next_cursor` as `cursor` |
| Rebuild the device indexes | `POST /v1/tenant/me/devices/reindex` |
| Revoke a device | `DELETE /v1/tenant/me/devices/{device_id}` |
| Move a device to another fleet | `PATCH /v1/tenant/me/devices/{device_id}` with `{"fleet": "finance"}` |
| Move up to 500 devices | `POST /v1/tenant/me/devices/move` with `{"device_ids": [...], "fleet": "finance"}`; the answer lists `moved` and `skipped` (with `why`) |
| Kits | `GET`, `POST /v1/tenant/me/devices/rollout-kits`; `DELETE .../{kit_id}` |
| Company inventory | `GET`, `PUT`, `DELETE /v1/tenant/me/devices/inventory` |
| Mac root certificate | `GET /v1/tenant/me/devices/root-ca`; `POST .../root-ca/reissue` |
| DLP policy | `GET`, `PUT /v1/tenant/me/dlp-policy` |
| Decision audit (blocks, refusals) | `GET /v1/shield/decisions/{tenant_id}?guardrail=runtime_boundary&tool_name=runtime:dlp` |
