---
title: "Protect laptops: start here"
layout: default
nav_order: 69
permalink: /endpoint/
description: What Votal's laptop protection does, which part you need (device agent, browser extension or coding-agent hooks), what it stores, and where to start.
---

# Protect laptops: start here

Votal checks what employees send to AI tools **before it leaves the laptop**,
and allows it, masks the sensitive part, or blocks it. It covers AI websites,
desktop apps, command-line tools and coding agents.

**New here?** [Protect one laptop](/endpoint-quickstart/) first. It takes one
Windows PC or Mac and no device management tool.

## Pick your path

| You want to | Use | Go to |
|---|---|---|
| See it work on one laptop | The device agent, installed by hand | [Protect one laptop](/endpoint-quickstart/) |
| Cover a whole company | The device agent, through Intune, Jamf, Kandji or an RMM tool | [Roll out to a fleet](/endpoint-secops-runbook/) |
| Cover browsers only | The browser extension | [Browser extension](/browser-extension-secops-install/) |
| Cover coding agents only | The Claude Code plugin or managed install | [Claude Code](/claude-code-production-rollout/) |

## The three parts

| Part | What it covers | Do you need it? |
|---|---|---|
| **Device agent** | AI websites, desktop apps such as ChatGPT and Claude, and coding agents. Command-line tools when you turn on terminal coverage | For the widest cover, yes |
| **Browser extension** | AI websites in Chrome, Edge and Firefox. Shows the reason for a block in the page | Optional with the agent. Enough on its own if you only care about browsers |
| **Coding-agent hooks** | What Claude Code, Codex and GitHub Copilot run, read and send | Turn on if developers use them. The agent installs them for you |

The agent works without the extension: it checks browser prompts itself. The
extension works without the agent: it asks Shield directly.

## What it runs on

| System | Versions |
|---|---|
| Windows | 10 and 11 (x64) |
| Mac | macOS 14 and later |
| Linux | Ubuntu 22.04 and 24.04, RHEL 9 and compatible. See [Linux and virtual desktops](/vdi-deployment/) |

## How a decision is made

1. **Your rules on the laptop** run first: your data policies, and built-in
   detectors for values such as card numbers.
2. **Your Shield guardrails** check what the rules did not settle.
3. **The fleet's mode** decides what happens. In **monitor**, everything is
   sent and only recorded. In **enforce**, it is masked or blocked.

A fleet is a group of laptops that share a mode, for example `sales`. Every
fleet starts in monitor, so installing the agent blocks nothing.

## What Votal sees and keeps

By default Shield keeps the decision, the AI service, the app, the laptop, the
time, and the prompt's hash and length. **It does not keep the prompt's text.**

- To check a prompt, the agent sends Shield the newest message the person
  typed, after your rules masked it. Shield checks it and does not store it.
- Keeping an excerpt, or the whole message, is off until you turn it on.
- Only the AI services in your policy are inspected.
- A list of the AI apps found on each laptop, and who is signed in, are
  both off until you turn them on.

The full list is under
[Privacy](/device-dlp-agent/#privacy) in the device agent guide.

### Text for your notice to employees

Adapt this to your settings and local law before you use it:

> We use a tool from Votal to keep company and customer data out of public AI
> services. On company laptops it checks messages you send to AI tools such as
> ChatGPT, Claude, Gemini and Copilot, and may mask or block sensitive
> information. It records that a check took place, which AI service and app
> was used, the laptop and the time. It does not store the text of your
> message, and it does not inspect other websites. If something is blocked by
> mistake, contact [team or address].

If you turn on excerpts, whole-message capture, the signed-in user or the
list of AI apps, say so in the notice.

## On a trial

A trial includes 5,000 requests a day, for the whole workspace. Each laptop
uses about 600 a day just staying in sync, and one more for each AI prompt it
checks. Keep a trial to **5 laptops or fewer**. What happens when the limit or
the trial ends: [Laptops on a trial](/self-serve-signup/#laptops-on-a-trial).

## Release status

Current device agent installers are **unsigned pre-releases, for pilots**.
Contact Votal for a signed release before a company rollout. The browser
extension is a normal release.
