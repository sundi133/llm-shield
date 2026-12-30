---
title: "Spec: Guard session state kept per tenant"
layout: default
nav_exclude: true
permalink: /specs/guard-state-tenant-scope/
description: Agent goals, taint labels, budgets, loop state, delegation chains, token counts, memory counts and confirmations are kept per tenant, and the routes that return them answer for the caller's tenant.
---

# Spec: Guard session state kept per tenant

> Status: **APPROVED and BUILT 2026-12-30.** Follows
> `docs/specs/tool-rate-limit-tenant-scope.md`.

## 1. Problem & outcome

Agent goals, taint labels, budget counters, loop state, delegation chains, context window
token counts, memory counts and pending confirmations are kept in memory by session id,
agent name and memory key. Those names are chosen by the tenant, so two tenants can pick the same ones.

**Outcome:** each tenant has its own state, and the routes that return it answer for the
caller's tenant. Within one tenant nothing changes: same limits,
windows and messages.

**Non-goals:** sharing this state between replicas (it stays per process); any limit value
or per-tenant limit setting.

## 2. Plane & latency contract

- **Data plane**, and the admin plane for `/v1/shield/tool/taint`, which it also serves.
- **Guard path: yes** (`budget_controls` and the taint write after `/tool/output`). One
  context variable read and a longer key. No added I/O, lock or model call.
- Those routes are off the guard path. Their Redis reads run in a worker thread.

## 3. Data model

In memory, where `T` is the tenant id:

| State | Key |
|---|---|
| Goal, action list, drift score | `intent:{T}:{session}:...` |
| Taint labels, graph | `taint:{T}:{session}:...` |
| Budget per agent | `budget:{T}:agent:{agent}:{counter}` |
| Budget per session | `budget:{T}:sess:{session}:{counter}` |
| Loop cooldown, errors, calls | `loop:{T}:{session}:...` |
| Delegation chain | `delegation:{T}:{session}:chain` |
| Context window token counts | `ctx_window:{T}:{session}:tokens` |
| Memory operation counts | `mem_guard:{T}:{session}:{op}s` |
| Memory retention | `retention:{T}:{memory_key}` |
| Pending confirmation | `confirm:{T}:{session}:{token}` |

Tenant ids match `^[a-zA-Z0-9_-]+$`, so an id never contains the `:` separator. Lifetimes
are unchanged, and so are the Redis keys, which already have the tenant.

## 4. API / interface

Paths and success bodies are unchanged.

**Guards** (`state_tenant` in `guardrails/base.py`): the tenant resolved from the API key,
else the one the calling route passes, else an empty id that no tenant can have. A missing
tenant never turns a limit off.

`/v1/shield/memory/check` and `/v1/shield/tool/confirm` pass the tenant the same way as the
other checks, so a confirmation is sent with a key of the tenant whose call asked for it.

**Routes** `POST` and `GET /v1/shield/agent/goal`, `POST /v1/shield/agent/budget`,
`POST /v1/shield/memory/cleanup` and `GET /v1/shield/tool/taint` (`stored_state_tenant` in `core/auth.py`), in order:

1. A tenant key or portal session: its tenant. `X-Tenant-ID` is not used.
2. An admin identity: the tenant named in `X-Tenant-ID`; 400 if none is named.
3. No key resolved, but the request comes from the trusted proxy (`core/proxy_trust.py`):
   the tenant the proxy names in `X-Tenant-ID`.
4. Otherwise 401, or 503 when the key store cannot be reached.

`sk-test-` keys keep working, as the shared sandbox tenant.

## 5. Security & backward compatibility

| Caller | After this change |
|---|---|
| Sends a tenant key | Works, for its own tenant |
| `X-Tenant-ID` from a proxy that sends the shared secret | Works |
| `X-Tenant-ID` alone, or nothing, on those routes | 401 |
| A confirmation sent with no key, for a call made with one | "Confirmation token expired or invalid" |
| `X-Tenant-ID` on the guard checks | Unchanged |

**`SHIELD_GUARD_REQUIRE_KEY=enforce`** now also covers `/v1/shield/agent/check`,
`/v1/shield/memory/check` and `/v1/shield/tool/confirm`: a call there with no valid tenant
key gets a 401. `warn` logs those calls first. No effect when it is `off`, the default.

**Escape hatch:** `SHIELD_GUARD_STATE_TRUST_HEADER=true` accepts `X-Tenant-ID` alone on those
routes, and logs a warning. Off by default. It never lets the header replace a key's
tenant. `README.md` and `docs/enterprise-features.md` carry the migration note.

## 6. Packaging & deploy

No new module or dependency. One env flag. Rebuild both images. In-memory state starts empty
on restart, as on every deploy.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| Key's tenant and the named tenant differ | The key's tenant is used |
| Same session id or agent name in two tenants | Two separate states |
| Agent named `sess` | Shares nothing with the session counters |
| Label recorded after the response | The tenant is taken before the background write |
| Key store down | Routes answer 503. Guards behave as before |

## 8. Test plan

`tests/test_guard_state_tenant_scope.py`: two tenants through the app for each route, the
durable copy, no key, trusted proxy, escape hatch, admin, sandbox and store down; budgets
per agent and per session; labels, goals and drift inside the guards.

`tests/test_session_guards_tenant_scope.py`: loop detection, delegation (also through A2A)
and the context window, with two tenants on one session id, no tenant, and a key's tenant
that differs from the named one.

`tests/test_memory_confirm_tenant_scope.py`: the same for memory counts, retention, cleanup
and confirmation, and a check that every key any guard writes carries the tenant.
