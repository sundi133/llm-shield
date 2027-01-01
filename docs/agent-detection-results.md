---
title: "AI Agent Detection: reading detections"
layout: default
permalink: /agent-detection-results/
description: For the person who gets the alert. What each result and finding means, what to do about it, how linked visits and fleets work, and what to do when it was a person or your own scanner.
---

# Reading detections

For the person who gets the alert. You do not need to have set anything up.

Open **Agents & Tools > AI Agent Detection**, then **Detections**. It shows the
last 24 hours; pick **Last 7 days**, **30 days** or **90 days** to look further
back when your administrator has turned on detection history.

| List | Use it to |
|---|---|
| **Visitors** | See each visit, its result and the reasons. Start here |
| **Decoy hits** | See every request to a decoy, including ones that flagged nobody |

## What to do with each result

| Result | What to do |
|---|---|
| **Likely AI agent** | Open the visit and read **Why**. If it is not yours, let your edge challenge or block it ([how](/agent-detection-integration/#4-enforce)) |
| **Needs review** | Look at the reasons, and watch whether it repeats. Challenge if you act at all, do not block: autofill and screen readers can look like this |
| **Likely human** | Nothing |
| **No typing seen** | Nothing, unless it repeats. No key was pressed, which is normal for someone who only looked at a page or used a password manager |
| **Decoy only, not scored** | Nothing. It only opened decoy paths and no page with the tag, so there was nothing to score. Usually a scanner, but a person who types the address into a browser looks the same |

Click a visit for its pages, what the visitor did, and its decoy hits.

## What the reasons mean

Each reason is marked **Strong**, enough on its own to need a review, or
**Supporting**, which counts only together with others. They fall into these
groups:

| Kind of reason | In plain words | How sure |
|---|---|---|
| **Touched a decoy planted for AI agents** | It used something Shield planted, such as a fake key, or followed a planted instruction. Only opening a decoy page does not count | Usually proof |
| **Interacted with a trap hidden from people on the page** | It reacted to something people do not see | Strong when it used the hidden instruction's code |
| **Filled in or clicked the page the way software does** | The form was completed in a way that is unusual for a person | A sign. Autofill and accessibility tools can look similar |
| **The browser shows signs of automation software** | The browser appears to be driven by a program | A sign. Your own automated tests do this too |
| **The browser or device changed during the session** | One visit looked like more than one browser | A sign |
| **Claimed to be a known AI agent, but its signature didn't check out** | It named a known company, and the check failed | A sign that someone may be pretending |
| **Unusual graphics, common in cloud browsers** | It looks like it runs on a server, not a desk | Weak. Counts only next to another reason |

The portal gives the exact reason for each visit. This page does not list how
each check works, because attackers read documentation too.

## Which tool it was

The **Tool** column names the software behind a visit or raw client when Shield
can tell, such as a browser automation framework, an HTTP library, a scanner or
an AI agent, with how sure it is:

| Confidence | Means |
|---|---|
| **Verified** | The agent signed its requests and the signature checked out |
| **High** | Two different kinds of evidence agree, for example the browser name and automation traces |
| **Medium** | One kind that is hard to fake: a TLS fingerprint Shield knows, automation traces, or a signature that was not verified |
| **Low** | Only the browser name, which anyone can set. Shown as "Says it is ..." |

Open the visit to see each piece of evidence. **Conflict** means two pieces of
evidence disagree, for example the browser name says Chrome but the connection
looks like a Python script; that mismatch is itself worth a look.

The tool is a label only. It never changes the result, the score or what your
edge does. **Not identified** is normal for most visits.

## Export for an investigation

On **Detections**, click **Export**:

| Format | Use it for |
|---|---|
| **CSV** | A spreadsheet, or your ticketing system |
| **JSON Lines** | A SIEM or a script: one detection per line, lists kept as lists |
| **PDF report** | Sharing: a summary, the tools seen, and the 50 most serious detections with their evidence. It opens in a new tab; use **Print**, then **Save as PDF** |

Pick the range (up to 90 days with detection history on, or your own dates) and the result filter. Every
row carries the times, the visit or client id, the browser name and hints, TLS
fingerprints, a salted network hash, the pages requested, the reasons, the
score, and the tool with its confidence and evidence. Up to 50,000 rows per
file.

- **No IP addresses** are kept, so none are exported. The network hash stays the
  same for one network within your account, so you can still group visits by it.
- **"History is off"** means the file covers only the last 24 hours. Ask your
  administrator to turn on detection history.
- **"Detection history is unavailable"** means Shield could not read it just
  now. Try again, or use **Export last 24 hours**.

Every export is recorded in your audit log.

## Linked visits

**Its codes were used by** means that one visit was shown a planted code and
another visit used it. One program is behind both, so they share the stronger
result.

A **fleet** is a larger group: several visits that look like one controller
running many browsers. **Fleets** shows what linked them and which pages they
went to.

## Agents that say who they are

| Label | Meaning |
|---|---|
| **Verified agent** | It signed its requests, and Shield checked the signature against its company's published key |
| **Declared agent (unverified)** | It says it is that agent. Anyone can claim that, so it is scored like any other visitor |

To decide what verified agents may do on your site, see
[Know Your Agent](/know-your-agent/).

## Alerts

An administrator turns alerts on under **Notifications**: email, Slack, or
webhook. They work before you enforce anything.

- **Several detections arrive as one message**, every 5 minutes by default. The
  first one goes out within about a minute.
- **"Came back"** means an agent you were already told about is active again
  after a quiet period, 1 hour by default. A later visit by the same tool can
  arrive this way instead of as a new visitor.
- **Needs review** is off by default, because it can include people.
- Messages never contain an IP address, a cookie or browser details.

**No alert, but the visit is under Detections?** Check that **Notifications** is
**On**, that the box for that kind of result is ticked, and that **Send test**
works for your channel.

## It was a person, or our own tool

**Your own scanner, monitor or automated test:** add its IP range or browser
name so that it is not flagged again:

- For decoys: **Decoy setup**, the **Your scanners** boxes.
- For request summaries: **Raw clients**, the **Never flag** boxes.

**A real person:** nothing happens to them unless you enforce. If you do:

1. Open **Enforcement** and find the visit under **Indicators**.
2. Click **Revoke**. Your edge stops acting on it the next time it reads the
   feed, and Shield does not publish it again for 24 hours.
3. If many people are affected, use **Kill switch: clear all**, or set the mode
   back to **Watch**, and tell Votal which reason was wrong.
