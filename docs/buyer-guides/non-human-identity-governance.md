---
title: Non-human identity governance
parent: Buyer guides
nav_order: 2
permalink: /buyer-guides/non-human-identity-governance/
description: "How to enforce non-human identity governance for AI agents: an identity per agent, authority checked per action, short-lived scoped credentials, delegation checks and an inventory that includes unregistered agents."
---

# How to enforce non-human identity governance for AI agents

## The short answer

Give every agent an identity of its own, separate from the person who launched
it and from shared API keys. Check that identity on every sensitive action,
not once at login. Keep credentials short-lived and scoped, check each hop when
agents call other agents, and keep an inventory of every agent, including the
ones nobody registered.

## How Votal Shield does it

### An identity per agent

- Each agent gets its own identity, tied to the person who launched it, the
  running instance and the exact build. See
  [Non-human identity](/non-human-identity/).
- Workloads can prove who they are with certificates (mTLS, SPIFFE) instead of
  shared secrets. See the
  [agent certificate identity runbook](/agent-cert-identity-runbook/).
- Identity is checked continuously, not only at the start of a session. See
  [Continuous identity](/continuous-identity/).

### Authority per action

- A sensitive action needs a short-lived, single-use capability token for that
  exact action. A token cannot be replayed or reused for a different tool.
- High-risk actions can require a person's approval, recorded as a signed,
  single-use grant. See [Human-in-the-loop approvals](/hitl-approvals/).

### Scoped, expiring credentials

- API keys carry scopes and an expiry and can be rotated.
- Credentials Shield holds for MCP servers have their own expiry, rotation
  and scope.

### Delegation

When one agent calls another, each hop is checked, so a sub-agent cannot gain
authority that its caller did not have.

### Inventory, including shadow agents

AI Discovery lists the agents, MCP servers and models in use, and flags agents
that appear in traffic but were never registered.

### Impersonation

AI Agent Detection spots automated agents that pretend to be people or
ordinary browsers on your web properties. See
[AI agent detection](/agent-detection-integration/).

### Audit

Every decision is recorded with the agent, its instance, the user, the policy
and the reason. A tamper-evident audit trail is available as an option.

## What to look at in a demo

1. The agent registry and AI Discovery, with an agent that is in use but was
   never registered.
2. A capability token used once for its tool, then refused when replayed and
   refused when used for a different tool.
3. An action that needs approval, approved by a named person, with the grant
   in the audit trail.
