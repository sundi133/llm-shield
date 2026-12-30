---
title: "Spec: Tool call rate limits counted per tenant"
layout: default
nav_exclude: true
permalink: /specs/tool-rate-limit-tenant-scope/
description: The tool call rate limits count by agent name and session id. Add the tenant, so each tenant's agents have their own limits.
---

# Spec: Tool call rate limits counted per tenant

> Status: **APPROVED and BUILT 2026-12-29.** Branch `fix/tool-rate-tenant-scope`.

## 1. Problem & outcome

`tool_call_rate_limiting` (`guardrails/agentic/tool/tool_call_rate_limiting.py`)
keeps three counts: per agent and tool, per agent, and per session. None
includes the tenant. When two tenants use the same agent name, or the same
session id, their calls add up to one limit.

**Reproduced** on `/v1/shield/tool/check` with the shipped config
(`global_limit: 100` in 60 s): 110 calls by one tenant's `research-bot`, then
the next call by another tenant's own `research-bot`, its second in all, was
blocked.

**Outcome:** each tenant's agents and sessions have their own counts. Within
one tenant nothing changes: same limits, same windows, same messages.

`guardrails/input/rate_limiter.py` has followed this rule since #531.

**Non-goals**

- Changing any limit value, or adding per-tenant limit settings.
- Sharing counts between worker processes or replicas. Counts are in memory,
  per process, as today, so the effective limit still grows with the number of
  workers.
- Any other guard.

## 2. Plane & latency contract

- **Plane:** data. The admin plane carries the same module through
  `core/mcp/enforcement.py`, so its image is rebuilt too.
- **Guard path: yes** (`tools/call` and `/v1/shield/tool/check`). Only the text
  of the count's key changes. No added I/O, lock, await or model call: one
  context variable read and a longer string. Budget: under 0.01 ms per call.

## 3. Data model

In-process only (`storage/state_store.py`). No Redis key and no migration.

| Count | Key today | New key |
|---|---|---|
| Agent and tool | `tool_rate:{agent}:{tool}` | `tool_rate:{tenant}:tool:{agent}:{tool}` |
| Agent, all tools | `tool_rate:{agent}:*` | `tool_rate:{tenant}:agent:{agent}` |
| Session | `tool_rate:sess:{session}:*` | `tool_rate:{tenant}:sess:{session}` |

- The word after the tenant keeps the three kinds of count apart, whatever an
  agent, tool or session is called.
- Tenant ids match `^[a-zA-Z0-9_-]+$` (`storage/tenant_models.py`), so an id
  cannot contain the `:` separator and run into the next part.

**Which tenant.** In this order:

1. `request_tenant_id()` (`guardrails/base.py`): the tenant the server resolved
   from the API key.
2. `context["tenant_id"]`: set by the calling route, never copied from the
   request body. Needed for the lite gateway and for deployments behind an auth
   proxy, where the middleware resolves no key.
3. Neither: the tenant part is empty (`tool_rate::agent:...`). An empty id is
   not a valid tenant id, so this never mixes with a real tenant.

Both callers already pass the tenant: `api/routes_tool.py` (`check_tool`) and
`core/mcp/enforcement.py` (`enforce_tool_call`). Neither needs a change.

**Memory.** The store never drops a key, only old timestamps inside it. Counts
that are shared today become one per tenant, so there are a few more keys.

## 4. API / interface

No endpoint, request, response or setting changes. Messages and `details` stay
the same, and do not gain the tenant.

## 5. Security & backward compatibility

- **Isolation:** one tenant's calls no longer use up another tenant's limit.
- **What changes for customers:** a tenant that was sharing a limit now gets the
  full configured one. No call that is allowed today becomes blocked.
- **No escape-hatch flag (approved).** `CLAUDE.md` asks for one when a default
  changes. Its only use here would be to put tenants back on a shared limit.
  Rollback is the previous image.
- **Missing tenant:** still limited, in the shared "no tenant" count, as today.
  Leaving the tenant out never turns the limit off.

## 6. Packaging & deploy

No new module, dependency, env flag or `Dockerfile.admin` line. Rebuild both
images. Counts start at zero on restart, as on every deploy.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| No agent name or no tool name | Skipped, as today |
| No session id | Session limit skipped, as today |
| No tenant | Limited in the "no tenant" count |
| Key's tenant and context tenant differ | The key's tenant is used |
| Same session id in two tenants | Two counts |
| Agent named `sess`, or with `:` in its name | Stays in its own tenant and its own kind of count |
| Redis down | No effect: the counts are in memory |

Fail-open or fail-closed: unchanged. Over the limit takes the configured action
(`block` in the shipped config).

## 8. Test plan (Definition of Done)

New file `tests/test_tool_rate_limit_tenant_scope.py`:

1. For each of the three limits: tenant A is over its limit, and tenant B's
   agent, tool or session of the same name is still allowed.
2. For each of the three: the limit still blocks within one tenant, at the same
   call number as before.
3. No tenant: still limited, and separate from every real tenant.
4. The key's tenant wins over a different `context["tenant_id"]`.
5. An agent named `sess` does not share a count with a session.
6. End to end through `/v1/shield/tool/check`, with two real tenants and keys.
7. The same through `enforce_tool_call`, so the MCP path is covered.

Tests 1, 6 and 7 must fail on `main` first. Full suite green in a clean venv; CI
`pytest` passes.

## 9. Tasks

One PR: the guard's keys, the tests, and one line in
`docs/agentic-guardrails-guide.md` ("Rate limit tool calls per agent/session"
gains "within a tenant").
