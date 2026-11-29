---
title: Stop AI agents leaking data
parent: Buyer guides
nav_order: 3
permalink: /buyer-guides/stop-ai-data-leakage/
description: "How to stop AI agents from leaking sensitive enterprise data: control what people paste into AI tools, what agents read, what agents send out and what models write back."
---

# How to stop AI agents from leaking sensitive enterprise data

## The short answer

Data leaks through AI in four ways:

1. what people paste or upload into AI tools,
2. what agents read and pass on to the model,
3. what agents send out through their tools,
4. what models write back.

Put a control on each of the four, and keep secrets out of the model's context
altogether.

## How Votal Shield does it

### Before data leaves

- **Browser:** the Votal Shield extension for Chrome, Edge and Firefox checks
  prompts and file uploads on ChatGPT, Claude, Gemini and Copilot before they
  are sent. See [Firefox extension install](/firefox-extension-install/).
- **Network:** proxies and firewalls can send AI traffic to Shield over ICAP.
  See [Secure web gateway deployment](/swg-deployment/).
- **Coding agents:** Claude Code and Codex are checked through their hooks.
  See [Claude Code runtime guardrails](/claude-code-runtime-guardrails/).
- **If Shield cannot be reached** in enforce mode, the prompt or file is held,
  not sent.

### What it recognizes

- Card numbers, bank account numbers (IBAN) and personal data.
- National ID numbers through regex rules, for example India's PAN and Aadhaar.
- Credentials and secrets such as cloud access keys and database connection
  strings.
- Your own document markings, as blocked keywords.
- Policies written in plain language, for example "no exports of customer
  records".

See the [guardrails catalog](/guardrails/).

### What agents read

Tool results are checked after each call. Secrets in a command's output are
masked before the model sees them. See
[Prevent secret leakage](/prevent-secret-leakage/).

### What agents send out

- **Cross-app flow control** follows data within a session. For example, after
  an agent reads a confidential file, it cannot send that content to an external
  email or chat tool. See [Cross-app flow control](/cross-app-flow-control/).
- **Network allow-lists** in each agent's runtime profile limit where it can
  send anything at all.

### What models write back

Output guardrails check responses, for example for leaked credentials or
personal data, before they reach the user or the next tool.

## What to look at in a demo

1. A card number pasted into ChatGPT is blocked in the browser, with the reason
   shown to the user.
2. Claude Code reads a `deploy.env` file; the cloud keys in it are masked
   before the model sees them.
3. The shadow-mode report shows what would have been stopped last week. See
   [Shadow mode](/shadow-mode/).
