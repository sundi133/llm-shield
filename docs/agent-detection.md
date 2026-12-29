---
title: "Detect AI agents: start here"
layout: default
permalink: /agent-detection/
description: What Shield's AI agent detection shows you, the three ways to connect it to your website or API, which one to start with, and how an AI agent differs from a flood of traffic.
---

# Detect AI agents: start here

Shield shows you **which visitors to your website or API are AI agents, and
why**. It watches from the side: it is never in front of your site, never slows
a page, and never blocks anything by itself.

**New here?** [Add the script](/agent-detection-quickstart/) first. It is one
line of HTML and takes about 15 minutes.

## How it works

1. **Your site sends Shield small reports**, from visitors' browsers, your CDN
   or your app. You do not install a collector: Shield runs it.
2. **Shield looks for evidence** in each visit, about every 30 seconds.
3. **You see the result** in the portal under **Agents & Tools > AI Agent
   Detection**, and by email, Slack or webhook if you turn those on.
4. **You decide** whether your own CDN, firewall or app acts on it.

## Three ways to connect

An AI agent can reach you in three ways, and each needs its own connection.
You can add them one at a time.

| The agent | Connect with | What you add | Who does it |
|---|---|---|---|
| Uses a browser on your pages, like a person would | [The script](/agent-detection-quickstart/) | One line of HTML | Web developer |
| Looks for passwords, keys and admin pages | [Decoys](/agent-detection-integration/#5-decoys-optional): fake pages no real visitor needs | A forwarding rule on your server or CDN, or in your app | Web or platform developer |
| Calls your sign-in or API directly, and never opens a page | [Request summaries](/agent-detection-tagless/) | A small piece of code in your app or edge | Backend developer |

**Start with the script.** If your question is "would I see an AI pentest?",
add request summaries too. Those tools often never open a page, so the script
alone will not show them.

## An AI agent is not the same as a flood of traffic

Shield judges **what a visitor did**, not how many requests arrived.

| | AI agent | Flood (DDoS) |
|---|---|---|
| Looks like | Often only a few requests | Very many requests |
| Evidence | Does things only software would do, or uses something Shield planted | Usually none, only volume |
| What Shield does | Shows it under **Detections**, with the reasons | Limits how many reports it accepts, to protect its own service |
| Who stops it | Your edge, if you turn on enforcement | Your CDN or firewall |

**Shield does not protect your site from a DDoS.** Keep the protection your
CDN or firewall gives you.

## What a result means

| Result | Meaning |
|---|---|
| **Likely AI agent** | Strong evidence, or several signs together |
| **Needs review** | Some evidence. People can land here too |
| **Likely human** | Nothing that points to an agent |

The strongest evidence is **proof**: the visitor used something Shield planted
that people do not see. Everything else is a sign, and signs are weighed
together. See [Reading detections](/agent-detection-results/).

No detection catches every agent. "Nothing detected" means nothing left
evidence on the parts you connected. It does not mean that no agent came.

## What we collect, and what we never collect

| Collected | Never collected |
|---|---|
| Counts and timings, such as how many keys were pressed | What people type |
| Which page or route was visited | Query values, page text, request bodies |
| Browser type and a one-way hash of the network | Passwords, your cookies, your real API keys |

The full lists: [the script](/agent-detection-quickstart/#what-shield-keeps)
and [request summaries](/agent-detection-tagless/#what-leaves-your-site). If
your visitors must agree first, the script can
[wait for consent](/agent-detection-quickstart/#consent).

## On a trial

Everything on this page works on a trial. The script uses a site key, not an
API key, so visits to your site do not use your workspace's daily requests.
