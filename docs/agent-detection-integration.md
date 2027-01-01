---
title: "AI Agent Detection: enforce and integrate"
layout: default
permalink: /agent-detection-integration/
description: "Go from watching AI agents to acting on them: a checklist before you enforce, the feed your firewall or CDN reads, webhooks, safety rules, signed agents and a rollout plan."
---

# AI Agent Detection: enforce and integrate
{: .no_toc }

This guide takes you from **seeing** AI agents to **acting** on them, with the
firewall, CDN or app you already have. Shield gives your edge a list. Your edge
challenges or blocks. Shield is never in the request path and never blocks
anything itself.

**New here?** Read [Detect AI agents: start here](/agent-detection/), then
[add the script](/agent-detection-quickstart/). Setting this up for a customer?
"You" in this guide is the company that owns the website.

1. TOC
{:toc}

## Is it time to enforce?

Enforce when all of these are true:

- You have watched real traffic for **one to two weeks**.
- You have opened the visits marked **Likely AI agent** and agree with them.
- Your own scanners, monitors and automated tests are listed, so they are not
  flagged ([how](/agent-detection-results/#it-was-a-person-or-our-own-tool)).
- If you use decoys, you have looked through **Decoy hits**.
- You know who decides, and that person knows where **Kill switch: clear all**
  is.
- Reports reach Shield [through your own site](/agent-detection-quickstart/#option-b-forward-_shs-through-your-site),
  so ad blockers do not hide visits.

Start with **Challenge**, not **Block**. A person who is challenged by mistake can
still continue.

## What you install
{: #what-the-customer-installs }

| Step | Effort | What changes on your side |
|---|---|---|
| [1. Create a site key](#1-create-a-site-key) | minutes | nothing |
| [2. Add the tag](#2-add-the-tag) | one script line, one CDN route | the tag on protected pages |
| [3. Watch](#3-watch) | one to two weeks of review | nothing |
| [4. Enforce](#4-enforce) | a poller and one edge rule | matching sessions are challenged |
| [5. Decoys (optional)](#5-decoys-optional) | a few edge rules, one robots.txt line | a few paths no visitor uses are forwarded to Shield |

Pages load as fast as before: the tag loads asynchronously, sends small
reports in the background, and never holds up a page or a form. If Shield is
down, your site is unaffected.

## Before you start

Have these ready:

- **The sites to protect**, as origins (for example `https://shop.example.com`).
- **The pages that matter:** sign-up, login, password reset, promotions,
  checkout. The tag goes on these at least.
- **Your edge:** the CDN, WAF or reverse proxy in front of the site, and
  whether it can forward one path (`/_shs/`) to Shield.
- **Whether visitors must consent** to the tag before it runs. That is your
  legal decision; the tag supports both.
- **An owner for enforcement:** the person who decides when watch mode ends.

## 1. Create a site key

See [Step 1 of the quickstart](/agent-detection-quickstart/#step-1-create-a-site-key).
A site key is public: it can only send tag data for your workspace, and only
from the origins you list.

## 2. Add the tag

See [Step 3 of the quickstart](/agent-detection-quickstart/#step-3-add-the-script-to-your-app)
for plain HTML, Next.js, single-page apps, WordPress and tag managers.

### Route `/_shs/` to Shield (recommended)

Forwarding this path keeps the tag on your own site, so ad blockers treat it as
your own code. Use the
[recipes for Nginx, Apache, Cloudflare, CloudFront and Node](/agent-detection-quickstart/#forwarding-recipes).

### Consent

See [Consent](/agent-detection-quickstart/#consent). Shield also drops any report
without consent for a key that requires it.

### Check it works

See [Step 4 of the quickstart](/agent-detection-quickstart/#step-4-check-it-works).

### What the tag collects, and what it never does

- **It collects** counts, timings and hashes: how keys and the pointer were
  used, never which keys; graphics type, screen size, and whether the browser
  says that it is automated.
- **It never reads** what people type, field values, page text, query
  strings or full URLs.
- **It places hidden traps** in forms. People never see them, screen readers and
  keyboards skip them by default, and they are never sent to your server with
  the form.
- **It learns nothing back:** the collector answers every report with an
  empty response, so an attacker can't learn a verdict.

If an ad blocker stops the tag on some pages, those pages simply aren't
covered; nothing breaks.

## 3. Watch

Every workspace starts in **watch mode**. Shield scores sessions and finds
fleets, and the portal shows what it would challenge, but nothing reaches
your edge and no enforcement webhook fires. Notifications (below) are
the exception: they tell your team about detections in watch mode too.

| Portal section | What you see |
|---|---|
| Detections | Each flagged session with plain-language reasons, for example "7 fields changed with no key presses" or "followed a hidden instruction with this session's own code" |
| Fleets | Sessions one controller runs: how many, across how many networks, what linked them, where they went on the site, and the device and browser they shared |
| Enforcement | Every indicator Shield would publish, marked **watch only** |

What each result means, and what to do about it:
[Reading detections](/agent-detection-results/).

Plan on one to two weeks of watch mode on real traffic before enforcing.

### Notifications (email, Slack, webhook)

On the **Notifications** section of the Agent detection page, an administrator
turns on messages to your team when an AI agent is detected:

- **What:** caught by proof, Likely AI agent and new fleets (on by default);
  Needs review and self-declared bots (off by default).
- **How often:** many detections become one message per channel every 5
  minutes (1 minute to 1 hour). The first one after a quiet spell goes out
  within a minute. A session is told once a day, again only if the news gets
  stronger, or when a caught agent comes back: active again after 1 hour of
  quiet (off, 30 minutes to 12 hours), marked "Came back", at most 6 times a
  day per session.
- **Where:** a Slack incoming webhook URL (`https://hooks.slack.com/services/...`,
  never shown again after saving), up to 10 email addresses, and the
  `agent_detection.detected` webhook event (which also reaches the SIEM).
- **Send test** checks each channel, and each shows its last delivery or error.

Messages never include an IP address, a cookie or browser details. Email
needs `RESEND_API_KEY` and a sender (`SHIELD_ALERTS_FROM`, else
`SHIELD_SIGNUP_FROM`) on the scoring worker; the page says when it is not set
up. `SHIELD_AGD_NOTIFY=off` stops all notifications;
`SHIELD_AGD_NOTIFY_RETURN=off` on the scoring worker stops only the "Came
back" ones, for every workspace.

## 4. Enforce

### What gets published

| Indicator | Matched by the edge on | Published for |
|---|---|---|
| Session cookie (`_shs`) | the `_shs` cookie | fleet members, clear agents, and any new session that shows up on a fleet's rare device (stopped once its first report arrives) |
| Browser signature | `User-Agent` plus the `Sec-CH-UA`, `Sec-CH-UA-Platform` and `Sec-CH-UA-Mobile` headers, exactly | fleets and visits caught by proof, and only when that exact signature is rare among your real visitors |
| IP address | the client address (IPv4 exactly, IPv6 by its /64) | visits caught by proof only. Off until you turn it on |

**Proof** means the visit used something only an AI agent would find and use:
a code planted in a decoy, the fake API key, or the code in the hidden trap
field. A high score from behaviour alone never publishes an address. The
address type exists for agents that never load a page with the tag (raw HTTP
clients have no cookie to match), and for agents that drop their cookie.

Switch each type to **Enforce** under **Enforcement**. Then choose:

- **The action for each verdict.** Likely AI agent (challenge by default,
  block is common) and Needs review (challenge). Needs review sessions are
  published only when **Publish Needs review sessions** is ticked: people can
  land there (autofill, screen readers), so keep their action at challenge.
- **How long an indicator lives.** An hour by default for session cookies and
  browser signatures; it renews while the fleet or session is active.
- **The IP lifetime.** 15 minutes by default, 5 to 60. Shared addresses
  (offices, mobile carriers, cloud egress) change hands, so it is short.

With **IP address** on, Shield keeps a proven visit's address for at most the
IP lifetime and nothing else. It is never kept for your own
scanners or for private addresses, and an address is skipped when a person
who typed on the site used the same network. Turning IP off deletes every
kept address and removes every address indicator.

### Pull the feed

Step-by-step commands, a tested poller and a safe test: [Blocking setup for engineers](/agent-detection-blocking-setup/).

Create a **feed token** under **Enforcement**. It is shown once. A feed token
can read the feed and nothing else; it is not an API key.

```bash
curl -sf -H "X-Shield-Feed-Token: $SHIELD_FEED_TOKEN" \
  "https://<shield-host>/v1/agent-detection/indicators?format=nginx" \
  -o /etc/nginx/shield/agd.conf && nginx -s reload
```

Poll every 60 seconds. Send the last `ETag` back as `If-None-Match` and an
unchanged list answers `304` with no body. `format` is `json`, `csv` or
`nginx`. The feed is empty in watch mode and while the kill switch is on.

The Nginx format is for the `http` context. It defines, for each request:

| Variable | Value |
|---|---|
| `$shield_agd_shs`, `$shield_agd_client` | `1` on a match, else `0` (unchanged since the first release) |
| `$shield_agd_ip` | the action for the client address, else empty (a `geo` block on `$remote_addr`) |
| `$shield_agd_shs_action`, `$shield_agd_client_action` | the action for the cookie or the browser signature, else empty |

A complete edge rule that blocks or challenges by each indicator's own action:

```nginx
http {
    include /etc/nginx/shield/agd.conf;
    map "$shield_agd_ip|$shield_agd_shs_action|$shield_agd_client_action" $shield_agd_do {
        default      "";
        "~block"     block;
        "~challenge" challenge;
    }
    server {
        location /_shs/ { ... }          # your forwarding rule from step 2: never challenged
        location / {
            if ($shield_agd_do = block)     { return 403; }
            if ($shield_agd_do = challenge) { return 302 /challenge; }
            proxy_pass http://app;
        }
    }
}
```

Block wins over challenge when several indicators match. Edge rules written
for the first release (`$shield_agd_shs` and `$shield_agd_client`) keep
working unchanged.

**Behind a CDN or load balancer** `$remote_addr` is the CDN, not the visitor.
Set `real_ip` first (for example `set_real_ip_from <CDN ranges>;` and
`real_ip_header X-Forwarded-For;` or the CDN's own client IP header), or the
`geo` block never matches.

Before the first poll, seed the file with the feed's empty answer (fetch it
once in watch mode: every block is there with only its default). The rule
above uses every variable, so Nginx won't load without them. For other edges, use the JSON format. Each indicator has its `type`
(`shs`, `client` or `ip`), exact `value`, `action`, `verdict`
(`clear_agent` or `grey`) and `expires`. Match the `_shs` cookie, the browser
signature string built as
`User-Agent|Sec-CH-UA|Sec-CH-UA-Platform|Sec-CH-UA-Mobile`, or the client
address against the `ip` value (a CIDR: `/32` for IPv4, `/64` for IPv6).

### Webhooks (SOAR and automation)

Subscribe to:

- `agent_fleet.indicators`: a fleet's indicators were published, with its
  size, traits, the pages it visited and the values.
- `agent_fleet.ended`: the fleet went quiet and its indicators lapse.
- `agent_detection.indicator`: the address of a visit caught by proof was
  published. It carries the session, score, action, what the proof was,
  where the address came from and when it expires. It includes the address
  itself only when **Include the IP address in webhook and SIEM events** is
  ticked: the receiving system then keeps it for its own retention.

They are signed like every other Shield webhook, also go to the SIEM
endpoints you configured (Splunk, Sentinel, Elastic, Wazuh or a
generic endpoint), and are sent only when a type is enforced.

- `agent_detection.detected`: AI agents were detected (caught by proof,
  Likely AI agent, a new fleet, and Needs review if chosen). Unlike the events
  above it is sent in watch mode too, once you turn on notifications
  on the Agent detection page. Many detections become one event per digest
  window (5 minutes by default) listing up to 10, each with its verdict,
  score, the plain-language reasons and up to 3 page paths, plus the total.
  It never carries an IP address, a cookie or a user agent. The same digest
  can also go to Slack and email.

### Safety rules you can rely on
{: #safety-rules-the-customer-can-rely-on }

- **Only confident results become indicators:** fleets, clear agents and
  visits caught by proof. Needs review sessions stay in the portal unless
  you choose to publish them, with their own action.
- **An address is published only with proof,** never for your own
  scanners or a private address, and not when a person who typed on the
  site used the same network.
- **A popular device, browser or way of typing never links people.** Shield
  counts how common each one is among your human-like visitors and
  uses only rare ones.
- **Everything expires:** an indicator lasts an hour by default (an address
  15 minutes) and renews only while its fleet or session is still active.
- **Revoke** one indicator in the portal; it stays out for 24 hours.
- **Kill switch:** **Clear all** removes every indicator and pauses
  publishing until someone resumes it. The edge stops challenging at its next
  poll.
- **The default action is a challenge, not a block,** and every change is in
  the enforcement event log and the audit trail.

## 5. Decoys (optional)

Some agents never fill in a form: they look for secrets, admin pages and
internal APIs. Decoys are fake versions of those, on paths no real visitor
needs. Opening one flags nobody. Using what it holds marks a clear agent and
names its session.

Set them up with the [Decoys guide](/agent-detection-decoys/): turn them on,
check the paths, connect them through Nginx, another CDN or your app, and check
that they work.

## Signed AI agents (Web Bot Auth)

Some AI agents sign every request with a key their company publishes, under
the open Web Bot Auth standard (an IETF draft built on RFC 9421 HTTP Message
Signatures). ChatGPT's agent is one. Shield checks those signatures in its
collector and labels the session:

| Detections shows | Meaning |
|---|---|
| **Verified agent: ChatGPT agent (OpenAI)** | The signature checked out against the key OpenAI publishes |
| **Declared agent: chatgpt.com (unverified: its signature didn't check out)** | It claimed to be that agent, but the signature is wrong, expired, made with an unpublished key, or missing |

What it proves: which company runs the agent. It doesn't prove which person
sent it.

What changes with it:

- **Verified agents** are kept out of fleets and never sent to your edge
  feed, and notifications skip them unless you tick **Include verified AI
  agents**.
- **Unverified claims** are scored like any other visitor. Claiming to be an
  agent, in a header or in the browser's name, hides nothing.
- **A signature that doesn't check out at all** (made for another site, or
  not made with the company's key) is evidence on its own: the session moves
  to **Needs review** with the finding "Claims to be an AI agent run by ...,
  but its signature didn't check out". A key the company hasn't published
  yet, an expired signature, or a forwarding rule without `X-Shield-Host`
  only leave the claim unverified.

**Change on upgrade.** Before this, any session that only *claimed* to be an
agent was kept out of fleets and the edge feed. Such sessions are now scored
like everyone else, and can be published to your edge if they are caught.
Operators who need the old behaviour while they check can set
`SHIELD_KYA_TRUST_DECLARED=on` on the collector, worker and admin services.

- **Direct reports** (the `data-collector` snippet) need no change.
- **Reports through your CDN** need one more header in the `/_shs/` rule:
  `X-Shield-Host` with your site's host name (see the
  [forwarding recipes]({{ "/agent-detection-quickstart/#forwarding-recipes" | relative_url }})).
  Shield believes it only together with your forward secret, and only for
  your site key's own origins.
- **Decoys your app forwards** must keep the `Signature`,
  `Signature-Input` and `Signature-Agent` headers and add `X-Shield-Host`.

To check it on your site: in ChatGPT's agent mode, ask it to browse a page
with the tag. Its session on the Detections tab (filter **Declared AI
agents**) should read **Verified agent**. If it reads unverified, the reason
says why.

Shield fetches each operator's published keys every hour, only from https
addresses on the public internet, and keeps the last good keys for 48 hours
if a fetch fails. Operators: `SHIELD_KYA=off` turns the check off.

## Rollout plan

| When | Do |
|---|---|
| Day 1 | Steps 1 and 2 on sign-up and checkout; check the Tag page shows reporting |
| Days 2 to 14 | Watch mode. Review Detections and Fleets with your security team |
| Week 2 or 3 | Step 4: the poller and the edge rule, then enforce session cookies |
| Later | Enforce browser signatures; add webhooks to the SOAR; decoys |

Detection rates depend on your traffic. Watch mode shows what Shield finds on
your own visitors.

## What comes next

- **Detection from SIEM logs** (Splunk, Sentinel, Elastic): checks that need
  no tag, account and network indicators, and evidence added to existing SIEM
  alerts instead of duplicates.
- **Linked assistants:** let a person link their own AI assistant to their
  account with limits ("up to $200 a day"), on top of
  [Know Your Agent](/know-your-agent/).
- **Mobile SDKs** for Android, then iOS.

## Deployment

- **Hosted:** Shield runs the collector, the scoring worker and the feed. You
  add the tag, the `/_shs/` route and the edge rule.
- **On-premises:** the collector and worker run in your cluster from
  the Shield admin image, and the tag can be served from the collector itself.

Operators: see the [deployment runbook]({{ "/agent-detection-deploy/" | relative_url }}).

## FAQ

**Does it slow the site down?** No. The script is about 15 KB, loads
asynchronously, and sends its reports in the background.

**Will real customers get challenged?** Only confident results are
published, only rare signatures are used, the default action is a challenge,
everything expires, and one switch clears it all. Watch mode first shows
exactly what would have been challenged.

**Can an agent just skip the tag?** Then its session sends no reports, and
the tag alone can't judge it. Request summaries from the app or edge cover
that case: see
[Agents that never load your pages](/agent-detection-tagless/).

**What about agents that behave exactly like people?** Shield prefers no
false fleet to catching a perfect imitation: such agents link into a fleet
only through the hidden traps, when one session uses a code shown to another.

**What data does Shield keep?** Session summaries for 24 hours: counts,
timings and hashes. The visitor's network is kept only as a salted hash, and
no typed values, page text or query strings are kept.

**What if the collector is down?** Reports are lost for that time, pages are
unaffected, and detection resumes when it is back.

### Signed agents

**What does "Verified agent" mean?** The agent signed its requests with a key
its company publishes, and Shield checked the signature. It proves who runs
the agent, for example OpenAI. It doesn't prove which person sent it.

**Can a bot pretend to be ChatGPT?** It can claim to be, but without
OpenAI's private key it can't make a valid signature, so Detections shows the
claim as unverified, with the reason.

**Which agents can be verified?** Agents whose company publishes Web Bot Auth
keys and is on Shield's operator list. ChatGPT's agent is the first; more
are added as companies publish keys.

**What if a company's key is stolen?** Signatures made with it pass until the
company replaces the key. Shield picks up the new keys within an hour.

**Does checking signatures slow the site down?** No. The check runs in the
collector, after the page has loaded, and takes well under a millisecond.

**Does a verified agent get let through or blocked?** It's never grouped
into a fleet or sent to your edge, so Shield's indicators don't block it.
To choose what each company's agents may do (allow, agent lane, limit,
challenge, block) at your CDN or in your app, see
[Know Your Agent](/know-your-agent/).

**What about a bot that only claims to be ChatGPT?** It's scored like any
other visitor. If it sends a signature that doesn't check out, that alone
puts it in Needs review.

**Will a real agent ever be flagged by mistake?** Only a signature that
doesn't verify for your site at all counts against a session. A company
rotating its keys, a clock slightly off, or a forwarding rule missing
`X-Shield-Host` leave the claim unverified, never accused.

**Is this your own format?** No. It's the open Web Bot Auth draft and RFC
9421 HTTP Message Signatures, with Ed25519 keys.

### Floods and fake reports

**Can someone flood the collector?** Reports are limited per visitor
address, per site key and per collector. Made-up site keys are refused from
memory once they pass a small budget, and made-up sessions can't fill
Shield's storage. A flood can't affect your pages, which never wait on the
collector.

**Can someone send fake reports to make a bot look human?** The strongest
evidence never comes from the browser's own word: the hidden traps are
checked on the server against codes only Shield can compute, and decoy hits
are seen by Shield directly. Reports are limited, so a flood can't outvote
your real visitors. Routing reports through your own CDN with your forward
secret makes the visitor's address one only your edge can set.

**How accurate is it?** It depends on your traffic, so Shield doesn't quote a
rate up front. Watch mode shows what it finds on your own visitors before
anything is enforced. A signature check is exact: it verifies or it doesn't.
