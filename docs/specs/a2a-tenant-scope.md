---
title: "Spec: A2A tasks belong to the caller's tenant"
layout: default
nav_exclude: true
permalink: /specs/a2a-tenant-scope/
description: The A2A task routes take the tenant from the caller's credential, accept a tenant key as a Bearer token, and accept a named tenant only from a trusted proxy.
---

# Spec: A2A tasks belong to the caller's tenant

> Status: **APPROVED and BUILT 2026-12-30.** Uses the helper from
> `docs/specs/guard-state-tenant-scope.md`.

## 1. Problem & outcome

`/a2a/tasks/...` lets one agent hand a task to another. These routes are outside
`ShieldMiddleware`, so they resolve the tenant themselves, by a rule of their own.

**Outcome:** they use the same rule as the other routes that return stored state: the
caller's credential decides the tenant. A tenant key sent as a Bearer token works, as
documented.

**Non-goals:** putting `/a2a/*` under `ShieldMiddleware`; the inter-agent authorization in
`docs/specs/a2a-inter-agent-enforcement.md`, which is unchanged.

## 2. Plane & latency contract

Both planes. Not on the guard path (`/guardrails/*`, `cap/mint`, `tools/call`). One key
lookup per call, cached for 60 s, as before. No added model call.

## 3. Data model

No change. A task already stores its tenant, and lookups compare it.

## 4. API / interface

Paths and success bodies are unchanged. The tenant comes from `stored_state_tenant`
(`core/auth.py`), in order:

1. A tenant key (`X-API-Key`, `X-Tenant-Key` or `Authorization: Bearer`) or a portal
   session: its tenant. `X-Tenant-ID` is not used.
2. An admin identity: the tenant named in `X-Tenant-ID`; 400 if none is named.
3. No key resolved, but the request comes from the trusted proxy (`core/proxy_trust.py`):
   the tenant the proxy names in `X-Tenant-ID`.
4. Otherwise 401, or 503 when the key store cannot be reached.

The guardrail checks and telemetry inside a call use the same tenant.

## 5. Security & backward compatibility

| Caller | After this change |
|---|---|
| Tenant key in `X-API-Key` | Works, for its own tenant |
| Tenant key as a Bearer token | Works (new) |
| `X-Tenant-ID` from a proxy that sends the shared secret | Works |
| `X-Tenant-ID` alone | 401 |

**Escape hatch:** `SHIELD_A2A_TRUST_TENANT_HEADER=true` accepts `X-Tenant-ID` alone and logs
a warning. Off by default. It never lets the header replace a key's tenant, and it is
separate from `SHIELD_GUARD_STATE_TRUST_HEADER`.

## 6. Packaging & deploy

No new module or dependency. One env flag. Rebuild both images.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| Key store down | 503 |
| Another tenant's task id | 404, the same as a missing one |
| Key's tenant and the named tenant differ | The key's tenant is used |

Fails closed.

## 8. Test plan

`tests/test_a2a_tenant_scope.py`, through the app with two tenants: read, send, continue and
cancel with each kind of caller above.
