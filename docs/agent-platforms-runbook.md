---
title: Agent platforms runbook (Workload Authorization Grant)
layout: default
nav_order: 85
permalink: /agent-platforms-runbook/
description: "Trust an agent platform such as Claude Managed Agents, Claude Tag, Defakto or Okta, so each of its agents gets its own short-lived token for one MCP server from a signed Workload Authorization Grant, with no shared key."
---

# Agent platforms runbook

For the administrators who connect agent platforms to Shield's MCP gateway.
In the portal, everything here is under **MCP Gateway, then Agent platforms**.
Spec: `docs/specs/workload-authz-grant.md`.

## How it works

An agent platform (Claude Managed Agents, Claude Tag, Defakto, Okta and others)
runs agents and signs a short statement for each one: "this is agent X, it wants
a token for Shield". That signed statement is a **Workload Authorization Grant**
(WAG, IETF `draft-carleton-workload-authz-grant`).

1. You **trust the platform** once: its issuer URL and where its signing keys
   are. Shield never accepts keys from the grant itself.
2. When an agent connects to one of your MCP servers through the gateway, the
   platform sends Shield a fresh grant for that agent and names the server.
3. Shield checks the grant (signature, issuer, audience, expiry, one-time use,
   the server belongs to your organization) and returns an access token for
   **that one server**, valid for at most 10 minutes. No refresh token.
4. The first grant from an agent creates it in **Who can call your servers**
   as its own entry, kind `agent`. Its calls are audited under its own name,
   and you can suspend that one agent without touching the others.

The agent acts as itself, never on behalf of a person. Its roles are the ones
you give the platform (and, if you allow it, roles the platform asserts).

## Before you start

Shield needs these on **both** the admin portal and the guardrail server, since
both answer `/oauth/token`:

| Setting | Value |
|---|---|
| `SHIELD_WAG_ENABLED` | `on` (off by default; with it off nothing changes and the panel is hidden) |
| `SHIELD_OAUTH_ISSUER_URL` | Shield's public URL, the same on both. A grant must be addressed to this URL (or this URL plus `/oauth/token`). Without it every grant is refused with "server issuer not configured". |
| `SHIELD_PUBLIC_GATEWAY_URL` | the public gateway URL (falls back to `SHIELD_PUBLIC_BASE_URL`), the same on both |

Optional:

| Setting | Default | When to change it |
|---|---|---|
| `SHIELD_WAG_JTI_REPLAY` | `on` | `off` only if a platform cannot send a fresh `jti` per grant. With it off a stolen grant can be replayed until it expires. |
| `SHIELD_WAG_ALLOW_PRIVATE_JWKS` | `off` | `on` for a platform installed inside your network whose keys are on a private address. Leave it off on internet-facing installs. |

From the platform you need its **issuer URL**, and either its JWKS URL or the
fact that it publishes OAuth metadata at the issuer (then Shield finds the keys
itself). The platform's admin console or documentation lists both.

## Trust a platform

In the portal, **MCP Gateway**, panel **Agent platforms**:

1. **Platform**: pick the preset (it fills the name and how keys are found) or
   **Other**.
2. **Issuer**: paste the platform's issuer URL exactly. It must be `https`.
3. **Signing keys**:
   - **Find from the issuer**: Shield reads the platform's metadata and its
     `jwks_uri`. Use this when the platform publishes metadata.
   - **JWKS URL**: the URL of the platform's public keys.
   - **Paste a JWK Set**: for a platform whose keys are not online. Public keys
     only; Shield refuses a set containing private key parts. You must paste
     the new set yourself when the platform rotates.
4. **Roles every agent gets**: the gateway roles that decide which tools the
   agents may call (the same roles as for people and service accounts).
5. **New agents wait for approval**: tick it to approve each new agent by hand
   (see below). Unticked, a new agent can work from its first grant.
6. **Trust this platform**.

With the API (an administrator key that passes the registry write gate):

```bash
curl -s -X POST "$SHIELD/v1/tenant/me/agent-platforms" -H "X-API-Key: $KEY" -H 'content-type: application/json' -d '{"name":"Claude (Anthropic)","issuer":"https://ISSUER","keys":{"mode":"discovery"},"default_roles":["mcp-reader"]}'
```

`keys` is `{"mode":"discovery"}`, `{"mode":"jwks_uri","jwks_uri":"https://..."}`
or `{"mode":"jwks","jwks":{"keys":[...]}}`.

Then, at the platform, give the agent your gateway URL for the server
(`https://<gateway>/gateway/t/<tenant>/<route>/mcp`). The route must accept
verified callers; agents with a WAG token are verified callers, so "Accept only
signed-in users and service accounts" can stay on.

### Check it before an agent tries

Open **Details** on the platform and use **Test an assertion**: paste a grant
from the platform's debug output, optionally with the server URL. Shield runs
every check against this platform and shows each as pass or fail with the
reason. It uses nothing up, creates no agent and issues no token, so you can
test the same grant again or let the agent use it afterwards.

## Options per platform

Under **Details** (or `PATCH /v1/tenant/me/agent-platforms/{id}`):

| Option | Default | Meaning |
|---|---|---|
| `default_roles` | none | roles every agent of the platform gets |
| `role_claim` + `allowed_roles` | off | read extra roles from this claim in the grant, keeping only those listed in `allowed_roles` |
| `allowed_scopes` | `mcp` | scopes an agent may ask for |
| `allowed_resources` | any of your gateway URLs | restrict the platform's agents to these server URLs |
| `new_agents` | `active` | `pending` to approve each new agent |
| `max_agents` | 1000 | new agents beyond this are refused |
| `max_assertion_ttl` | 3600 s | a grant living longer than this is refused |
| `tenant_claim` | none | for a platform shared by several Shield organizations: only grants whose claim matches this value are yours |

The issuer cannot be changed: a new issuer is another platform. Changes apply
from an agent's next token.

## Day to day

| To | Do |
|---|---|
| Approve a new agent | **Who can call your servers**, the row says `agent (awaiting approval)`: **Approve**. Its next grant gets a token. |
| Stop one agent | Its row: **Suspend**. Refused at the gateway within 15 seconds, other agents unaffected. **Reactivate** to undo. |
| Pause a whole platform | **Disable**. New tokens are refused; tokens already issued work for at most 10 more minutes. Answer yes to the second question to also suspend every agent now (they stay suspended when you enable it again). |
| Stop trusting a platform | **Remove**. Every agent it created is removed and refused within 15 seconds. They stay in the audit trail by name. Cannot be undone. |
| See who an agent is | Its row shows its nickname and its id at the platform; **Details** on the platform lists its most recent agents and when each was last seen. |

Every change to a platform is in the admin audit log
(`agent_platform_created`, `_updated`, `_disabled`, `_enabled`, `_removed`).
Agent tool calls are audited with `identity_method=oauth_workload_agent`, the
agent's principal id, the platform id, the agent's id at the platform and its
nickname.

## Key rotation

With **Find from the issuer** or **JWKS URL**, Shield caches the keys for an
hour and fetches them again at once (at most once a minute) when a grant names
a key it does not know, so platform rotations need nothing from you. If the
platform's key URL is down, Shield keeps using the keys it has for up to 24
hours. With a **pasted JWK Set**, paste the new set before the platform starts
using the new key.

## When an agent is refused

The platform sees the reason in the `/oauth/token` answer. The usual ones:

| Message | What to do |
|---|---|
| `platform not trusted` | No active platform matches the grant's issuer: check the issuer is exactly the registered one and the platform is not disabled. |
| `ambiguous platform registration` | Two organizations trust the same platform without a tenant claim: set `tenant_claim` on each. |
| `server issuer not configured` | Set `SHIELD_OAUTH_ISSUER_URL` on both planes. |
| `... different authorization server (aud)` | The platform addresses grants to another URL: give it `SHIELD_OAUTH_ISSUER_URL` exactly. |
| `signature does not verify` / `could not fetch the platform's signing keys` | Wrong key source, or the key URL is unreachable from Shield. Use **Test an assertion**. Private address: see `SHIELD_WAG_ALLOW_PRIVATE_JWKS`. |
| `typ must be oauth-wag+jwt` | The platform sent an ordinary JWT, not a WAG. |
| `assertion already used` | The platform reused a grant; it must mint a new one per exchange. |
| `has expired` / `issued in the future` | Clock difference over 60 seconds between the platform and Shield. |
| `lives longer than this platform allows` | Raise `max_assertion_ttl`, or ask the platform for shorter grants. |
| `resource is required` / `invalid_target` | The platform must name your gateway URL for the server, of your organization, and within `allowed_resources` if set. |
| `invalid_scope` | Add the scope to `allowed_scopes`, or the platform should ask for `mcp`. |
| `agent is awaiting approval` | Approve it in **Who can call your servers**. |
| `agent is suspended or removed` | Reactivate it, or it was removed with its platform. |
| `agent limit reached` | Raise `max_agents`, or remove agents you no longer use. |
| `temporarily_unavailable` (503) | Shield cannot reach Redis; the grant is refused rather than accepted unchecked. Retry. |

## Turn it off

Set `SHIELD_WAG_ENABLED=off` on both planes and restart. Grants are refused as
before, the metadata stops advertising the grant, and the panel is hidden.
Registrations and agents stay in Redis and come back when you turn it on.
Tokens already issued expire within 10 minutes; suspend agents first to cut
them off at once.
