---
title: Prevent prompt injection at runtime
parent: Buyer guides
nav_order: 1
permalink: /buyer-guides/prevent-prompt-injection/
description: "How to prevent prompt injection in autonomous AI agents at runtime: treat everything the agent reads as untrusted, check it, and limit what the agent can do so a missed injection still cannot cause harm."
---

# How to prevent prompt injection in autonomous AI agents at runtime

## The short answer

A better system prompt does not stop prompt injection. An autonomous agent
reads text from many places (user prompts, documents, web pages, tool results,
the descriptions of the tools it can call) and any of them can carry
instructions. Two controls together work:

1. **Detection:** check every input the agent reads, not only the user's
   prompt.
2. **Containment:** limit what the agent is allowed to do, so that an
   injection detection misses still cannot read secrets, change production or
   send data out.

## How Votal Shield does it

### Check what goes in

- **Prompts** are screened for direct injection, jailbreak attempts and
  attempts to extract the system prompt before they reach the model.
- **Tool and MCP results** are checked after each call, before the agent
  sees them. An "ignore all previous instructions" hidden in a file, a web
  page or an API response is withheld from the agent. This is the most common
  path for indirect injection.
- **MCP tool descriptions** are scanned for poisoned instructions before an
  agent is allowed to use a server. See [MCP scanner](/mcp-scanner/).

### Limit what the agent can do

- **A runtime profile per agent** says which tools, files, commands and
  network destinations it may use, and it is enforced on every tool call. An
  injected instruction to read `~/.ssh` or to send data to an unknown site is
  denied even when detection did not catch the injection. See
  [Claude Code runtime guardrails](/claude-code-runtime-guardrails/) and
  [MCP runtime enforcement](/mcp-runtime-enforcement/).
- **Per-action authorization:** sensitive tools require a short-lived,
  single-use capability token bound to that exact action, so one approved call
  cannot be replayed for another.
- **Human approval** for high-risk actions, recorded as a signed, single-use
  grant tied to the approver and the action. See
  [Human-in-the-loop approvals](/hitl-approvals/).
- **Kill switch:** stop a tool or an agent across the tenant at once.

### Roll it out safely

Start in monitor mode to see what would have been blocked, tune the policies,
then switch to enforce. Every decision is recorded with the agent, the policy
and the reason.

## What to look at in a demo

1. A coding agent (Claude Code) reads a file that contains an injected
   instruction. Shield withholds the file's content from the agent and records
   why.
2. The agent then tries to read `~/.ssh/id_rsa`. Its runtime profile denies
   the tool call, whether or not the injection was detected.
3. The Telemetry page shows both decisions, with the policy that made each one.
