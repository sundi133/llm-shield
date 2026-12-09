---
title: "Spec: Accept Workload Authorization Grants (WAG) from agent platforms"
layout: default
nav_exclude: true
permalink: /specs/workload-authz-grant/
description: Let an agent from a trusted agent platform (Claude Managed Agents, Claude Tag, Defakto, an Okta-issued grant) exchange a short-lived signed Workload Authorization Grant at Shield's token endpoint for an access token bound to one MCP gateway URL, so every gateway call is tied to a specific agent with its own identity, roles and kill switch, and no shared API key.
---

# Spec: Accept Workload Authorization Grants (WAG) from agent platforms

> Status: **APPROVED 2026-12-08** with the recommended answer to every §11 decision.
> Task 1 built 2026-12-09 on `spec/workload-authz-grant`: `core/oauth/wag.py`,
> `storage/wip_store.py`, `api/routes_oauth.py`, `core/oauth/authz_server.py`,
> `scripts/wag_dev_platform.py`. Task 2 built 2026-12-09 on the same branch:
> `storage/principal_store.py`, `core/oauth/wag.py`, `core/mcp/principal.py`,
> `api/routes_principals.py`, one label in `static/tenant.html`. Task 3 built
> 2026-12-09: `api/routes_wips.py`, `admin_app.py`, `Dockerfile.admin`. Task 4
> built 2026-12-09: `static/tenant.html`. Task 5 docs 2026-12-09:
> `docs/agent-platforms-runbook.md`, `openshift/`; the 9.2 staging run is NOT
> done yet. See "As built" at the end.
> Standard: IETF `draft-carleton-workload-authz-grant-02` (individual draft, informational, 2 Nov 2026)
> and the MCP `ext-auth` experimental "workload identity federation" extension.
> Related: `docs/specs/mcp-verified-callers-and-user-credentials.md` (principals, A2/A3),
> `docs/spec-modular-workload-identity.md`, `docs/specs/agent-cert-identity.md`,
> `api/routes_oauth.py`, `core/oauth/authz_server.py`, `storage/principal_store.py`,
> `core/mcp/principal.py`, `core/mcp/resource.py`.

## 0. Background: what a WAG is

A WAG is a JWT that an agent platform (the draft calls it the **Workload Identity
Platform, WIP**) issues to one agent. The agent sends it to the authorization
server (AS) of the system it wants to use, and gets back an access token.

```
Agent platform (WIP)          Agent                         Shield AS (/oauth/token)        Shield MCP gateway
      |  issue WAG (JWT) ------->|                                     |                              |
      |                          |-- POST grant_type=jwt-bearer ------>|                              |
      |                          |   assertion=<WAG>                   | match iss(+tenant) to a       |
      |                          |   resource=<gateway URL>            | registered WIP, verify sig,  |
      |                          |                                     | typ, aud, exp, jti           |
      |                          |                                     | find/create agent principal  |
      |                          |<-- access_token (aud=resource) -----|                              |
      |                          |-- tools/call  Authorization: Bearer ------------------------------>|
      |                          |                                     |      principal resolved as   |
      |                          |                                     |      the agent, roles apply  |
```

Wire format (draft section 3, 4):

| Item | Value |
|---|---|
| Token request | `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<WAG>`, `resource=<RFC 8707 URI>` |
| Client auth | optional; AS MUST NOT require per-agent client registration |
| WAG JOSE header | `typ: oauth-wag+jwt` (reject anything else), `alg`, `kid` |
| Required claims | `iss` (WIP issuer, https URL), `sub` (agent id, opaque, never reused), `aud` (AS issuer id; token endpoint URL MAY also be accepted), `exp`, `iat`, `jti` |
| Optional claims | `scope` (space-separated), `nickname` (display only, never authz), `tenant`, other WIP claims such as `roles` |
| Agent identity | the pair (WIP registration, `sub`); never `sub` alone |
| Response | access token; **no refresh token**; should not outlive the assertion by much |
| Errors | `invalid_grant` (untrusted WIP / bad assertion), `invalid_scope`, `invalid_target` |
| Discovery | `grant_types_supported` includes `urn:ietf:params:oauth:grant-type:jwt-bearer`; `authorization_grant_profiles_supported` includes `urn:ietf:params:oauth:grant-profile:wag` |

The draft only covers agents acting **as themselves**. It has no user
on-behalf-of claim.

## 1. Problem & outcome

Today an agent running on Claude Managed Agents, Claude Tag or a Defakto-managed
workload can reach Shield's MCP gateway only with a shared credential: a tenant
key, a principal key (`shk_...`) or a client-credentials secret pasted into the
platform. One secret is shared by many agents, nothing ties a call to a specific
agent, and revoking it breaks every agent that uses it. Shield rejects a WAG today
(`unsupported_grant_type` at `api/routes_oauth.py:296`).

**Outcome.** A tenant admin registers a trusted agent platform once (issuer +
keys). From then on, every agent of that platform can get a short-lived access
token for one gateway URL by presenting its own WAG, with no secret held by the
agent. Each agent shows up in the portal's People list as its own principal
(type `workload_agent`), with roles, last-seen, audit trail, suspend and
reactivate, exactly like a service account.

Observable success:
1. With a WIP registered, `POST /oauth/token` with a valid WAG returns 200 and an
   access token whose `aud` is the requested gateway URL, `sub` is a `wag_...`
   principal id, `ptype` is `workload_agent`.
2. That token calls `tools/call` on that gateway and the audit/telemetry row names
   the agent (`identity_method=oauth_workload_agent`, principal id, platform name,
   WAG `sub`, nickname).
3. Suspending that one agent in the portal refuses its next gateway call (same
   15 s principal cache as today) while other agents from the same platform keep
   working.
4. With `SHIELD_WAG_ENABLED` unset, nothing changes: the grant is refused as
   unsupported, metadata is byte-identical to today.

**Non-goals.**
- Shield **issuing** WAGs (Shield as a WIP, so the gateway presents a WAG to an
  upstream MCP server such as Datadog). Separate spec.
- User on-behalf-of / delegation on top of a WAG. The draft does not define it;
  our `act`/delegation work stays where it is.
- Proof of possession (DPoP / mTLS-bound assertions). Draft open issue #9; revisit
  when the draft settles.
- Accepting a WAG anywhere other than `/oauth/token` (for example directly as a
  bearer on the gateway). The draft routes it through the AS.
- Using a WAG on the guard endpoints (`/guardrails/*`) or for `cap/mint`. Those
  keep their current auth. The WAG-derived access token is an MCP gateway token.
- Changing the `oidc_sa` workload-identity provider for `/v1/shield/auth/agent-token`.

## 2. Plane & latency contract

- **Plane: admin/OAuth.** `/oauth/token` and the new registry routes run on the
  admin plane (`admin_app.py:153` mounts `api.routes_oauth`). The data plane also
  mounts the OAuth router (`core/app.py:81`); the new grant is reachable there too
  with identical code, so it works in single-process on-prem installs. No GPU or
  model call.
- **Guard path: not touched.** `/guardrails/*` and `cap/mint` are not changed.
  `tools/call` on the gateway is not changed in shape: a WAG-derived token is a
  normal Shield access token, and `core/mcp/principal.py::_attach_principal`
  already does one cached principal lookup (`_cached_principal`, 15 s) per
  request for `user` and `service_account` tokens. A `workload_agent` token takes
  the same branch with the same single lookup. **Off hot path, no
  guarded-traffic impact.**
- Token endpoint cost (only on the grant, once per token, not per tool call):
  one registry index read, one JWKS cache read (network fetch only on cache miss
  or unknown `kid`), one signature verify, one `SET NX` for `jti`, one principal
  read (and a write on first sight of an agent).

## 3. Data model

All new keys use the existing `storage.tenant_store._get_redis()` client and its
in-memory fallback (`_fallback_store`), like `storage/principal_store.py`.

### 3.1 WIP registrations (new module `storage/wip_store.py`)

```
wip:{tenant}:{wip_id}               JSON, no TTL      one trusted agent platform
wips:{tenant}                       SET of wip_id     list for the portal
wip_by_iss:{sha256(iss)[:24]}       SET of "{tenant}:{wip_id}", no TTL
                                                      global lookup on the token path
```

`wip_id` = `wip_` + 12 hex. Record:

```json
{
  "id": "wip_3f9a1c0d22be",
  "tenant_id": "acme",
  "name": "Claude Managed Agents (prod)",
  "issuer": "https://wip.example.com",          // exact string compare with iss
  "tenant_claim": {"name": "tenant", "value": "org_123"},   // optional; null = any
  "keys": {"mode": "jwks_uri" | "jwks" | "discovery",
           "jwks_uri": "https://.../jwks.json", // mode jwks_uri
           "jwks": {"keys": [...]}},            // mode jwks (public keys only)
  "default_roles": ["mcp-reader"],              // roles every agent gets
  "role_claim": "",                              // optional WAG claim name whose values
                                                 // are honoured ONLY if listed in allowed_roles
  "allowed_roles": [],                           // ceiling for role_claim values
  "allowed_scopes": ["mcp"],                     // ceiling for WAG scope
  "allowed_resources": [],                       // gateway URLs; [] = any of this tenant's
  "new_agents": "active" | "pending",            // pending = created suspended
  "max_agents": 1000,                            // cap on auto-created agents
  "max_assertion_ttl": 3600,                     // reject exp - iat above this
  "status": "active" | "disabled",
  "created_at": 0, "created_by": "...", "updated_at": 0
}
```

Tenant scoping and isolation: a registration belongs to exactly one tenant. The
token path learns the tenant **only** from the matched registration, never from a
header, the `resource` alone, or the assertion's `tenant` claim alone. The
`resource` must then name the same tenant (`core/mcp/resource.parse_resource`),
so a WAG trusted by tenant A cannot get a token for tenant B's gateway even if
both registered the same shared issuer.

Matching (draft section 6.2), on `wip_by_iss:{sha256(iss)}`:
1. Load each `{tenant}:{wip_id}` member; keep `status=active` records whose
   `issuer == iss` exactly.
2. Keep those whose `tenant_claim` is null or whose named claim equals its value.
3. Exactly one left: that is the match. Zero: `invalid_grant` "platform not
   trusted". More than one: `invalid_grant` "ambiguous platform registration" and
   a warning log naming the tenants (admin action needed: add a tenant claim).
4. On create/update the admin route refuses a registration that would make an
   existing one ambiguous **within the same tenant**. Across tenants it is
   allowed only if both carry distinct tenant claims; otherwise 409.

### 3.2 Agents (extend `storage/principal_store.py`)

A WAG agent is a principal, so suspend/reactivate, audit, last-seen, roles,
policy scopes and the gateway's verified-caller logic all apply unchanged.

```
TYPE_WORKLOAD_AGENT = "workload_agent"       TYPES gains it; _ID_PREFIX "wag_"
principal:{tenant}:{pid}                     existing record, type workload_agent
principal_idx:{tenant}:{sha256("wag:"+wip_id+"|"+sub)[:24]}  -> pid   (SET NX)
```

The index input is prefixed `wag:{wip_id}|`, so it can never collide with a
person's `(issuer, sub)` index entry, and keys agents on (registration, `sub`)
as the draft requires.

Record fields added for this type: `wip_id`, `wag_sub`, `nickname` (display only,
truncated to 64, never used for authz), `source: "wag"` (added to `SOURCES`),
`roles` (recomputed on every grant from `default_roles` and the allowed
`role_claim` values), `last_seen_at`.

Creation uses `SET NX` on the index key so two concurrent first grants for one
agent create one principal (the loser re-reads the winner's pid).
`max_agents` is checked with a `SCARD`-style count of agents per WIP kept in:

```
wip_agents:{tenant}:{wip_id}        SET of pid
```

### 3.3 Replay

```
wag_jti:{tenant}:{wip_id}:{sha256(jti)[:32]}   "1", SET NX EX = (exp - now + 60)
```

A second use of the same `jti` within its life is `invalid_grant` "assertion
already used". The draft leaves this optional; we enforce it (one-time use).
Config `SHIELD_WAG_JTI_REPLAY=off` turns it off for a platform that reuses
assertions (documented escape hatch, default on).

### 3.4 Keys

JWKS for a registration are fetched by `core/oauth/jwks_cache.get_jwks`, but
cached **by jwks_uri** (not by issuer), because two tenants can register one
issuer with different key sources. On an unknown `kid`, one forced refresh, at
most once per 60 s per URI. Inline `jwks` mode needs no fetch. `discovery` mode
reads `{issuer}/.well-known/oauth-authorization-server`, then
`/.well-known/openid-configuration`, and requires the metadata `issuer` to equal
the registered issuer exactly.

## 4. API / interface

### 4.1 Token endpoint (both planes mount; behaviour gated by `SHIELD_WAG_ENABLED`)

`POST /oauth/token`, form or JSON, no `X-API-Key`:

| Param | Required | Notes |
|---|---|---|
| `grant_type` | yes | `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| `assertion` | yes | the WAG, at most 16 KiB |
| `resource` | **yes** | one of the matched tenant's gateway URLs (`{gateway}/gateway/t/{tenant}/{route}/mcp`). Missing: `invalid_target`. |
| `scope` | no | ignored if present (scope comes from the assertion, draft section 4) |
| `client_id`, `client_secret` | no | ignored; never required |

Validation order (each failure is a 400 with the stated error; first failure wins):

1. Flag off: `unsupported_grant_type` (today's response, unchanged).
2. Missing/oversized `assertion`: `invalid_request`.
3. Header `typ` not exactly `oauth-wag+jwt`; `alg` not in
   {ES256, ES384, RS256, PS256, EdDSA}; `alg=none` or HS*: `invalid_grant`.
4. Unverified `iss` matched to exactly one registration (3.1): else `invalid_grant`.
5. Signature verified with that registration's keys only (never keys or URLs
   carried in the assertion: `jku`, `x5u`, `jwk` headers are rejected): else `invalid_grant`.
6. `aud` (string, or array containing it) equals our issuer
   (`SHIELD_OAUTH_ISSUER_URL`) or our token endpoint URL: else `invalid_grant`.
7. `exp`, `iat`, `jti`, `sub` present; `exp` in the future (60 s skew); `iat` not
   more than 60 s in the future; `exp - iat <= max_assertion_ttl`: else `invalid_grant`.
8. `jti` not seen (3.3): else `invalid_grant`.
9. `resource` parses to the registration's tenant, and is in `allowed_resources`
   when that list is non-empty: else `invalid_target`.
10. Scope: requested = WAG `scope` (default `"mcp"`); granted = requested ∩
    `allowed_scopes`. Empty intersection: `invalid_scope`.
11. Agent principal found or created (3.2). New agent over `max_agents`:
    `invalid_grant` "agent limit reached for this platform". Principal not
    active (suspended, deprovisioned, or created `pending`): `invalid_grant`
    "agent is suspended or awaiting approval".

Success (200):

```json
{"access_token": "<JWT>", "token_type": "Bearer",
 "expires_in": 600, "scope": "mcp"}
```

No `refresh_token`. `expires_in = min(600, assertion exp - now)`.

The access token is minted by the existing `issue_access_token`
(`core/oauth/authz_server.py:40`) with `audience=resource`,
`client_id="wag:{wip_id}"`, `user_sub=pid`, and extra claims from
`_principal_claims` (`ptype=workload_agent`, `roles`, `idp=<wip issuer>`) plus
`wip=<wip_id>`, `wag_sub=<sub>`, `nickname`. The gateway's existing audience check
(`api/routes_mcp_server.py:_request_oauth_claims`) and revocation check apply
unchanged.

`error_description` says who must act, per draft section 7, for example
"platform not trusted: ask a Shield admin to add this issuer under Settings >
Agent platforms". The response never echoes the list of trusted issuers.

### 4.2 Metadata

`GET /.well-known/oauth-authorization-server` (`build_server_metadata`): when
`SHIELD_WAG_ENABLED=on`, append `urn:ietf:params:oauth:grant-type:jwt-bearer` to
`grant_types_supported` and add
`"authorization_grant_profiles_supported": ["urn:ietf:params:oauth:grant-profile:wag"]`.
Flag off: unchanged output.

### 4.3 Registry admin API (admin plane only, new `api/routes_wips.py`)

Prefix `/v1/tenant/me/agent-platforms`, mounted in `admin_app.py` next to
`routes_principals`. Auth exactly as `api/routes_principals.py::_admin`: a signed-in
portal administrator, or a tenant key that passes the registry write gate. Every
write goes to `log_admin_action`.

| Method | Path | Body / result |
|---|---|---|
| GET | `` | list registrations (keys shown as `kid` + `kty` only) |
| POST | `` | create: `name`, `issuer`, `keys`, optional fields of 3.1 → 201 record |
| GET | `/{wip_id}` | record + agent count + last 20 agents |
| PATCH | `/{wip_id}` | update any field except `issuer` (issuer change = new registration) |
| POST | `/{wip_id}/disable`, `/{wip_id}/enable` | stop / resume issuing tokens for every agent of this platform |
| DELETE | `/{wip_id}` | remove registration; its agents are set `deprovisioned` (kept for audit) |
| POST | `/{wip_id}/test` | body `{assertion}`: run steps 3 to 7 and report each check; does not consume the `jti`, create an agent, or issue a token |

Input checks: `issuer` https URL, no query/fragment, at most 512 chars;
`jwks_uri` https only, not a private/link-local address unless
`SHIELD_WAG_ALLOW_PRIVATE_JWKS=on` (on-prem IdPs; the same flag also allows an
`http://localhost` issuer for the local dev loop in 9.1); inline `jwks` public keys
only (any `d`, `p`, `q` member rejected); at most 20 keys; `default_roles` and
`allowed_roles` validated by the existing `_roles` helper.

Agents use the existing People routes: `GET /v1/tenant/me/principals` lists them
(new type filter value `workload_agent`), `POST .../{pid}/suspend|reactivate`
works as is.

### 4.4 Portal (`static/tenant.html`)

- Settings: new **Agent platforms** card (list, add, edit, disable, delete,
  "Test an assertion"). Add form presets for "Claude (Anthropic)",
  "Defakto", "Okta", "Other" that only prefill the name and key mode; the admin
  always pastes the issuer.
- People: `workload_agent` rows show platform name, nickname, WAG `sub`, last
  seen, status; pending agents get an **Approve** button (= reactivate).

## 5. Security & backward compatibility

- **Default off.** `SHIELD_WAG_ENABLED` unset: grant refused exactly as today,
  metadata unchanged, registry routes return 404. On: still nothing is accepted
  until a tenant admin registers a platform. Two opt-ins, no default change, no
  migration needed.
- **New principal type.** `TYPES` gains `workload_agent`. Every reader of `TYPES`
  today is in `core/mcp/principal.py` (lines 198, 295) and `new_principal_id`;
  they treat any listed type as a principal, which is what we want. The method
  label line `METHOD_OAUTH_USER if ptype == "user" else METHOD_OAUTH_SERVICE_ACCOUNT`
  becomes a lookup with a new `METHOD_OAUTH_WORKLOAD_AGENT`. Portal code that
  branches on `type === 'service_account'` must render the new type (task 4).
  Risk: any code that does `if type != "user"` and assumes service account.
  Task 2 greps for those and adds a test.
- **Trust boundary.** The only thing that makes Shield trust an agent is an admin
  registration. Keys come only from that registration. `jku`/`x5u`/`jwk` headers
  are refused (prevents a self-signed assertion naming its own key).
- **Tenant isolation.** Tenant comes only from the matched registration; the
  `resource` must name the same tenant (4.1 step 9). The global `wip_by_iss`
  index stores only `tenant:wip_id` pointers, not secrets.
- **What a malicious caller can do.** Without a WIP's private key: nothing but
  get `invalid_grant`. With a stolen WAG: use it once (jti replay) until its
  `exp` (capped by `max_assertion_ttl`) for one gateway URL, with that agent's
  roles; the admin can suspend the agent or disable the platform. With a
  compromised WIP signing key: mint any agent of that platform, capped by
  `max_agents`, `allowed_roles`, `allowed_scopes`, `allowed_resources`; the admin
  disables the registration in one click.
- **Role escalation.** WAG-asserted roles never exceed `allowed_roles`; with no
  `role_claim` configured, agents get `default_roles` only. `nickname` is never
  an authz input and is HTML-escaped in the portal.
- **SSRF.** `jwks_uri` and discovery URLs are admin-supplied, https-only, and
  private addresses are refused by default (escape hatch above). Fetch uses
  `core/oauth/tls_trust.httpx_verify()` (honours `SHIELD_OIDC_CA_BUNDLE`), 10 s
  timeout, 256 KiB response cap.
- **Draft churn.** The draft is -02 and the MCP extension is experimental. The
  `typ`, grant-profile URN and claim names live in one module
  (`core/oauth/wag.py`) so a draft revision is a one-file change.
- Escape hatches: `SHIELD_WAG_ENABLED` (master), per-registration `disable`,
  `SHIELD_WAG_JTI_REPLAY=off`, `SHIELD_WAG_ALLOW_PRIVATE_JWKS=on`.

## 6. Packaging & deploy

New files:
- `core/oauth/wag.py` (assertion validation, matching, grant handler). Covered
  by the existing `COPY core/oauth/ core/oauth/` in `Dockerfile.admin:101`.
- `storage/wip_store.py`: imported by the admin plane, **add
  `COPY storage/wip_store.py storage/`** to `Dockerfile.admin`.
- `api/routes_wips.py`: imported by `admin_app.py`, **add
  `COPY api/routes_wips.py api/`** to `Dockerfile.admin`.
- `tests/test_admin_dockerfile_imports.py` enforces both.

Dependencies: none new. `PyJWT[crypto]>=2.8` and `cryptography>=42` are already
in `requirements.txt` and `requirements-admin.txt` (PyJWT's `PyJWK` handles EC,
RSA, OKP). `httpx` already present. Confirm `requirements-test.txt` pulls them in
during the clean-venv run.

Env flags (both planes, since both mount `/oauth/token`):

| Flag | Default | Meaning |
|---|---|---|
| `SHIELD_WAG_ENABLED` | off | master switch |
| `SHIELD_OAUTH_ISSUER_URL` | (existing) | **required** when WAG is on: the `aud` a WAG must carry. With WAG on and this unset, the grant answers `invalid_grant` "server issuer not configured" and logs once at startup. |
| `SHIELD_PUBLIC_GATEWAY_URL` | (existing) | must match on both planes (already required by `core/mcp/resource.py`) |
| `SHIELD_WAG_JTI_REPLAY` | on | one-time `jti` |
| `SHIELD_WAG_ALLOW_PRIVATE_JWKS` | off | allow private-address JWKS URLs |

Rollout: rebuild the admin image and the guardrail-server image (both serve
`/oauth/token`); set `SHIELD_WAG_ENABLED=on` and `SHIELD_OAUTH_ISSUER_URL` on
both; register a platform in the portal. On-prem bundle: add the two env vars,
commented out, to the Kustomize `configMap` with a note.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Redis down on the token path | **Fail closed**: `invalid_grant` "temporarily unavailable" with HTTP 503 (`temporarily_unavailable`). We cannot check replay or principal status, so no token. In-memory fallback only when the deployment has no Redis at all (single worker), same rule as `principal_store`. |
| JWKS fetch fails / times out | Use cached keys if any (even if past TTL, up to 24 h); none: `invalid_grant` "could not fetch the platform's keys". |
| Unknown `kid` | one forced JWKS refresh (rate-limited 60 s per URI), then `invalid_grant`. |
| Key rotation at the WIP | picked up by the forced refresh; inline-`jwks` mode needs an admin edit (documented). |
| Assertion huge / not a JWT / bad base64 | `invalid_request` / `invalid_grant`, no exception leaks. |
| `aud` array | accepted if it contains our issuer or token endpoint URL. |
| `sub` empty or > 256 chars | `invalid_grant`. |
| Same `sub` from two registrations | two distinct agents (keyed by registration). |
| Concurrent first grant for one agent | one principal (`SET NX` on index). |
| `max_agents` race | may overshoot by the number of concurrent first grants; acceptable, documented. |
| Registration disabled mid-flight | next grant refused; already-issued tokens live out their ≤ 600 s unless the admin also suspends agents (disable offers "also suspend all agents"). |
| Registration deleted | agents `deprovisioned`; gateway refuses within the 15 s principal cache. |
| Agent suspended | grant refused; existing tokens refused at the gateway within 15 s (existing behaviour for principals). |
| Clock skew | 60 s leeway on `exp`/`iat`. |
| Flag on, no registrations | every WAG gets `invalid_grant` "platform not trusted". |
| `resource` is the gateway URL of another tenant | `invalid_target`. |
| Metadata `issuer` mismatch in discovery mode | registration test and grant fail with a clear message. |

## 8. Test plan (Definition of Done)

All tests generate keys locally (EC P-256, RSA 2048, Ed25519) with
`cryptography`, serve JWKS through a patched `jwks_cache.fetch_jwks` (no network),
and use the in-memory Redis fallback. Shared fixture `wag_platform` in
`tests/conftest_wag.py` (or a helper module) returns a signer that builds a WAG
with overridable header and claims.

### 8.1 `tests/test_wag_grant.py` (task 1 and 2)

| # | Case | Expect |
|---|---|---|
| G1 | flag off, valid WAG | 400 `unsupported_grant_type`, no Redis writes |
| G2 | flag on, valid WAG (ES256), registered WIP, valid `resource` | 200; token `aud`=resource, `ptype`=workload_agent, `sub` starts `wag_`, `tenant_id` = registration tenant, `wip`, `wag_sub`; no `refresh_token` |
| G3 | same with RS256, PS256, EdDSA | 200 |
| G4 | `typ` missing / `JWT` / `oauth-wag+jwt ` (trailing space) | `invalid_grant` |
| G5 | `alg=none`, `alg=HS256` signed with the JWKS `n` as secret | `invalid_grant` |
| G6 | header carries `jku` / `x5u` / `jwk` pointing at attacker key | `invalid_grant` |
| G7 | signed by a key not in the registration's JWKS | `invalid_grant` |
| G8 | `iss` unregistered | `invalid_grant`, description does not list trusted issuers |
| G9 | `iss` differs only by trailing slash / case | `invalid_grant` (exact match) |
| G10 | `aud` = our issuer; = token endpoint URL; = array containing issuer | 200 each |
| G11 | `aud` = other AS / missing | `invalid_grant` |
| G12 | `exp` past (beyond 60 s skew); `iat` 5 min in future; `exp - iat` > `max_assertion_ttl` | `invalid_grant` |
| G13 | missing `jti` / `sub` / `iat` | `invalid_grant` |
| G14 | same WAG twice | first 200, second `invalid_grant` "already used" |
| G15 | same WAG twice with `SHIELD_WAG_JTI_REPLAY=off` | 200 both |
| G16 | no `resource` | `invalid_target` |
| G17 | `resource` = other tenant's gateway URL; malformed URL; not in `allowed_resources` | `invalid_target` |
| G18 | WAG `scope="mcp admin"`, `allowed_scopes=["mcp"]` | 200, `scope="mcp"` |
| G19 | WAG `scope="admin"` only | `invalid_scope` |
| G20 | `scope` form param `admin` | ignored, granted from assertion |
| G21 | `expires_in` when assertion has 90 s left | ≤ 90 |
| G22 | assertion 20 KiB | `invalid_request` |
| G23 | Redis raising on `SET NX` | 503 `temporarily_unavailable` |
| G24 | `SHIELD_OAUTH_ISSUER_URL` unset with flag on | `invalid_grant` "server issuer not configured" |
| G25 | `client_id`/`client_secret` present but bogus | ignored, 200 |

### 8.2 `tests/test_wag_matching.py` (task 1)

| # | Case | Expect |
|---|---|---|
| M1 | two tenants register same issuer with distinct `tenant_claim` values | each WAG maps to its own tenant |
| M2 | two tenants same issuer, neither has tenant claim | second registration rejected 409 at the admin API; if forced into storage, grant returns `invalid_grant` ambiguous |
| M3 | tenant claim configured, WAG lacks the claim | `invalid_grant` |
| M4 | registration `disabled` | `invalid_grant` |
| M5 | WAG `tenant` claim names tenant B, registration is tenant A | token is for tenant A only (claim used only for matching) |
| M6 | JWKS fetch fails, cached keys exist | 200 |
| M7 | JWKS fetch fails, no cache | `invalid_grant` "could not fetch" |
| M8 | unknown `kid` then rotation adds it | one forced refresh, 200; second unknown `kid` within 60 s does not refetch |
| M9 | discovery mode with metadata `issuer` mismatch | `invalid_grant` |
| M10 | jwks cache keyed by URI: two registrations same issuer, different URIs | each verified with its own keys |

### 8.3 `tests/test_wag_agents.py` (task 2)

| # | Case | Expect |
|---|---|---|
| A1 | first grant creates principal `wag_...`, type workload_agent, source wag, `wip_id`, `wag_sub` | stored, listed in `wip_agents` |
| A2 | second grant same `sub` | same pid, `last_seen_at` updated |
| A3 | same `sub` under two registrations | two pids |
| A4 | person index with same issuer + sub exists | no collision, different pid |
| A5 | concurrent first grants (threads) | exactly one pid |
| A6 | `new_agents=pending` | principal created suspended, grant `invalid_grant` "awaiting approval"; after reactivate, 200 |
| A7 | `max_agents=2`, third new agent | `invalid_grant` "agent limit"; existing agents still 200 |
| A8 | `role_claim=roles`, `allowed_roles=[a]`, WAG `roles=[a,b]` | principal roles = default_roles + [a] |
| A9 | no `role_claim`, WAG has `roles` | ignored |
| A10 | `nickname` 500 chars / with `<script>` | stored truncated to 64; portal escapes (task 4 test) |
| A11 | suspended agent | grant refused |
| A12 | registration deleted | agents `deprovisioned` |

### 8.4 `tests/test_wag_gateway.py` (task 2, end to end in process)

| # | Case | Expect |
|---|---|---|
| E1 | WAG → token → `tools/call` on the named gateway URL | allowed per role; caller `verified`, `identity_method=oauth_workload_agent`, audit row has pid + wip + wag_sub |
| E2 | same token on a different route URL | refused (audience) |
| E3 | suspend agent, call again after cache expiry | refused |
| E4 | `/oauth/revoke` the access token | next call refused |
| E5 | token used on `/guardrails/input` | not accepted as tenant auth (unchanged guard-path auth) |
| E6 | regression: existing `service_account` and `user` tokens | `identity_method` unchanged |

### 8.5 `tests/test_wag_metadata.py` and `tests/test_wips_api.py` (task 1, task 3)

- Metadata flag off: byte-equal to a snapshot of today's document. Flag on:
  contains `jwt-bearer` and the `grant-profile:wag` value.
- Registry API: create/list/get/patch/disable/enable/delete; non-admin portal
  user 403; tenant key failing the write gate 403; other tenant's `wip_id` 404;
  `issuer` http / with query / 600 chars rejected; `jwks_uri` http or
  `127.0.0.1` / `169.254.169.254` / `10.x` rejected unless escape hatch;
  inline JWKS with a private member `d` rejected; > 20 keys rejected; every write
  audited; `/test` endpoint reports each check and does **not** consume the
  `jti` (a real grant with the same WAG still succeeds).
- Flag off: registry routes 404.

### 8.6 Regression guards

- `tests/test_admin_dockerfile_imports.py` passes with the two new COPY lines.
- A test asserting every branch on principal `type` in `core/mcp/principal.py`
  handles all of `TYPES` (fails if someone adds a type without a method label).
- Snapshot test that `/oauth/token` responses for the four existing grant types
  are unchanged.

### 8.7 Done means

- `python -m pytest tests -q` green in a clean venv
  (`python -m venv /tmp/x && /tmp/x/bin/pip install -r requirements-test.txt`).
- CI `pytest` gate green.

## 9. How to test (manual, beyond the unit suite)

### 9.1 Local, with a fake agent platform (no external accounts)

Task 1 ships `scripts/wag_dev_platform.py`, a tiny stand-in WIP: it creates an
EC key in a temp dir, serves `/.well-known/jwks.json` on `localhost:8790`, and
prints a WAG for a given `--sub`, `--aud`, `--scope`, `--ttl`.

```bash
python scripts/wag_dev_platform.py serve --port 8790
```

```bash
export SHIELD_WAG_ENABLED=on SHIELD_WAG_ALLOW_PRIVATE_JWKS=on
export SHIELD_OAUTH_ISSUER_URL=http://localhost:8001 SHIELD_PUBLIC_GATEWAY_URL=http://localhost:8001
python admin_app.py
```

Register the platform in the portal (MCP Gateway > Agent platforms), with the
admin API, or with `python scripts/wag_dev_platform.py register --tenant $TENANT`, which
writes straight into the store:

```bash
curl -s -X POST http://localhost:8001/v1/tenant/me/agent-platforms -H "X-API-Key: $TENANT_KEY" -H 'content-type: application/json' -d '{"name":"dev platform","issuer":"http://localhost:8790","keys":{"mode":"jwks_uri","jwks_uri":"http://localhost:8790/.well-known/jwks.json"},"default_roles":["mcp-reader"],"allowed_scopes":["mcp"]}'
```

(The https-only issuer rule is relaxed only together with
`SHIELD_WAG_ALLOW_PRIVATE_JWKS=on`, for this dev loop.)

Mint a WAG and exchange it:

```bash
WAG=$(python scripts/wag_dev_platform.py mint --sub agent-001 --aud http://localhost:8001 --scope mcp --ttl 300)
```

```bash
curl -s http://localhost:8001/oauth/token -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer --data-urlencode "assertion=$WAG" --data-urlencode "resource=http://localhost:8001/gateway/t/$TENANT/$ROUTE/mcp"
```

Then check, in order:
1. Response has `access_token`, no `refresh_token`; decode it (jwt.io or
   `python -c 'import jwt,sys;print(jwt.decode(sys.argv[1],options={"verify_signature":False}))' $TOKEN`):
   `aud` = the gateway URL, `ptype=workload_agent`, `sub=wag_...`.
2. Run the same `curl` again with the same `$WAG`: `invalid_grant` "already used".
3. Call the gateway `tools/list` / `tools/call` with `Authorization: Bearer $TOKEN`:
   works; portal Telemetry/audit shows the agent.
4. Portal People: agent `agent-001` listed under the platform. Suspend it, wait
   15 s, call again: refused. Reactivate: works.
5. Mint with `--aud http://evil` , with `--ttl 7200`, with a tampered signature
   (`mint --bad-sig`), with `--typ JWT`: each `invalid_grant`.
6. `resource` with another tenant's id: `invalid_target`.
7. `curl /.well-known/oauth-authorization-server`: `jwt-bearer` and
   `grant-profile:wag` present; restart with the flag off: both gone.

### 9.2 Staging, against a real agent platform

Only on a staging host (`staging.*`), public https issuer URL configured:
1. **Claude Managed Agents** (private beta) or **Claude Tag** (public beta):
   follow Anthropic's "Accept Workload Authorization Grants as an MCP server"
   doc to get the platform's issuer and JWKS URL; register it in staging
   Shield; add the staging gateway URL as an MCP server for the agent. Confirm
   the agent's first call does the jwt-bearer exchange (Shield admin log line
   `wag grant ok wip=... agent=...`) and its tool calls appear under the agent's
   own principal.
2. **Defakto** (supports WAG today): same, with its issuer.
3. Use the portal's **Test an assertion** button with a WAG copied from the
   platform's debug output to check matching, signature and `aud` without
   issuing a token.
4. Rotate: ask the platform to rotate keys (or wait for its rotation) and confirm
   grants keep working (forced JWKS refresh).

Status: not run yet (see "As built", task 5). Record the result of 9.2 in
this spec's "As built" section; do not claim
interoperability with a platform we have not run against.

## 10. Task breakdown (one PR each, in order, one branch per batch)

| Task | Scope | Files | Tests |
|---|---|---|---|
| 0 | This spec | `docs/specs/workload-authz-grant.md` | front-matter test |
| 1 | WIP store + assertion validation + grant handler + metadata, behind the flag. Agents keyed but **no principal yet**: token `sub` = `wag:{wip_id}:{sub}`, `ptype` absent (so the gateway treats it as `oauth_legacy`, tenant only). Dev platform script. | `core/oauth/wag.py`, `storage/wip_store.py`, `api/routes_oauth.py`, `core/oauth/authz_server.py`, `core/oauth/jwks_cache.py` (URI cache key), `scripts/wag_dev_platform.py`, `Dockerfile.admin` | 8.1 (except agent rows), 8.2, metadata part of 8.5 |
| 2 | `workload_agent` principal type: JIT create, roles, pending, cap, gateway method label, audit fields | `storage/principal_store.py`, `core/mcp/principal.py`, `core/oauth/wag.py` | 8.3, 8.4, type-branch guard in 8.6 |
| 3 | Registry admin API + audit | `api/routes_wips.py`, `admin_app.py`, `Dockerfile.admin` | 8.5 API part |
| 4 | Portal: Agent platforms card, People rows for agents, Approve for pending | `static/tenant.html` | XSS/escaping test on nickname, render test |
| 5 | Docs: admin runbook ("Trust an agent platform"), on-prem Kustomize env comments, 9.2 staging run recorded | `docs/`, `deploy/` | front-matter test |

Task 1 alone is useful (a tenant-scoped token per agent platform) and safe to
ship behind the flag; task 2 is what makes each agent its own identity.

## 11. Decisions for the reviewer

1. **Agent = new principal type `workload_agent`** (recommended) vs. mapping every
   agent of a platform onto one admin-created service account. The second is
   simpler but loses per-agent suspend and audit, which is the point of WAG.
2. **`resource` required** (recommended, matches the MCP extension's MUST) vs.
   optional with a tenant-wide `shield-oauth` token when omitted.
3. **New agents `active` by default** (recommended, matches the draft's
   accept-on-first-assertion) with `pending` available per platform, vs.
   `pending` by default.
4. **One-time `jti` enforced by default** (recommended) with an off switch.

## As built

### Task 1 (2026-12-09)

Built as specified, with these differences:

- **The one-time `jti` marker is written last**, after every other check
  (resource, scope) passes, not at step 8 of §4.1. A request refused for a
  wrong `resource` therefore does not burn the assertion, and the agent can
  retry with the right URL. Test: `test_a_refused_request_does_not_burn_the_assertion`.
- **Platform keys are cached in `core/oauth/wag.py`**, keyed by URL, instead
  of changing `core/oauth/jwks_cache.py`. The fetch there has no private-address
  guard or size cap, and is shared with the OIDC login path; leaving it untouched
  keeps that path's behaviour exactly as it was. The WAG fetch is https-only,
  refuses private addresses (after DNS) unless `SHIELD_WAG_ALLOW_PRIVATE_JWKS=on`,
  follows no redirects, and caps documents at 256 KiB.
- **Registration conflict rule** (in `storage/wip_store.create_wip`, so task 3's
  API inherits it): two registrations of one issuer, in any tenants, are allowed
  only when both carry a tenant claim and the claims differ. This is the §3.1
  rule stated once.
- **Also refused**: a `crit` header and an `x5c` header (both carry key material
  or semantics we do not support), and a `nbf` in the future.
- **Registering a platform** before task 3 is done in code, or locally with
  `scripts/wag_dev_platform.py register --tenant <t>`.
- **Agent identity in task 1**: the token's `sub` is `wag:{wip_id}:{sub}`, and it
  has no `ptype`, so the gateway resolves the caller as `oauth_legacy` with the
  tenant from the token and `agent_key` = `oauth:wag:{wip_id}:{sub}`. Task 2
  makes each agent a `workload_agent` principal.

Tests: `tests/test_wag_grant.py` (§8.1 G1 to G25 apart from the agent rows),
`tests/test_wag_matching.py` (§8.2 M1 to M10), `tests/test_wip_store.py`
(registration input checks from §8.5, ahead of the API), `tests/test_wag_metadata.py`.
Local check (§9.1) run against the dev platform with a real HTTP key fetch: token
issued with `aud` = gateway URL, replay refused, bad signature / `typ JWT` /
`ttl 7200` refused with `invalid_grant`, another tenant's gateway refused with
`invalid_target`. Not yet run against a real agent platform (§9.2).

### Task 2 (2026-12-09)

Built as specified, with these notes:

- **Agent principal.** `storage.principal_store.upsert_workload_agent` creates
  the `workload_agent` (`wag_` id) on the first grant for (registration, `sub`),
  using `SET NX` on the index so concurrent first grants make one agent. Roles
  are recomputed on every grant from `default_roles` plus allowed `role_claim`
  values; status is never changed by a grant. A `pending` platform creates the
  agent suspended with `pending_approval: true`; reactivating it in People
  approves it and clears the flag on the next grant.
- **Token.** `sub` is now the agent's principal id, with `ptype=workload_agent`,
  `roles`, `idp` (the platform issuer), `wip`, `wag_sub`, `nickname`. The task 1
  form (`wag:{wip_id}:{sub}`, no `ptype`) is gone; it never shipped.
- **Gateway.** `core/mcp/principal.py` maps principal type to method through
  `OAUTH_METHOD_BY_TYPE`; a workload agent is `oauth_workload_agent`, verified,
  acting as its own roles (an `X-User-Role` outside them is refused and
  recorded). `Caller.audit_fields()` adds `wip_id`, `wag_sub`, `agent_nickname`
  for workload agents only, so every other audit row is unchanged.
- **Removing a platform.** `core.oauth.wag.remove_platform` deprovisions every
  agent of the registration (through `core.principal_lifecycle.change_status`,
  so connections are revoked as for anyone else) and then deletes it. Task 3's
  DELETE route calls it.
- **People.** `_view` returns `wip_id`, `wag_sub`, `nickname`,
  `pending_approval`, `last_seen_at` when present; the People table labels
  agents "agent" / "agent (awaiting approval)" instead of "person". The rest of
  the portal work stays in task 4.
- **E5** (a WAG token on `/guardrails/*`) is covered by construction: the guard
  path authenticates with `X-API-Key` in `AuthMiddleware`, and the token's
  audience is one gateway URL, which `_oauth_claims` refuses without it
  (`test_g2_token_is_accepted_by_the_gateway_on_that_url_only`).
- **Audit of a refused agent.** A suspended agent's token is refused with the
  tenant cleared, so, as for a suspended service account today, the gateway
  writes no tenant audit row for that refusal. Unchanged by this work.

Tests: `tests/test_wag_agents.py` (§8.3 A1 to A12, the type-to-method guard from
§8.6, store-down fail-closed), `tests/test_wag_gateway.py` (§8.4 E1 to E4, E6, on
the real `MCPGatewayRouter` with a "verified callers only" route).

### Task 3 (2026-12-09)

Built as specified in §4.3, with these notes:

- **Auth and audit** reuse `api/routes_principals.py`'s `_admin` (portal
  administrator for a session, registry write gate for a key) and `_audit`.
  Reads need only the tenant. Audit actions: `agent_platform_created`,
  `_updated` (field names changed, before/after values, never key material),
  `_disabled` (with `agents_suspended`), `_enabled`, `_removed` (with
  `agents_deprovisioned`).
- **Disable** takes an optional `{"suspend_agents": true}` that also suspends
  every active agent of the platform. **Enable** does not reactivate agents;
  that stays a per-agent decision in People.
- **Delete** calls `core.oauth.wag.remove_platform` (task 2).
- **PATCH** cannot change `issuer` (422): agents are keyed on the registration,
  and a new issuer is another platform. Changing `tenant_claim` re-runs the
  conflict rule against every other registration of the issuer (409).
- **Test an assertion** (`POST /{wip_id}/test`, administrators only, since it can
  make Shield fetch keys) runs every check against this registration only and
  reports each: server issuer, format, header, issuer, tenant claim, signature,
  claims, resource (when given), scope, and whether the `jti` was already used.
  It consumes nothing, creates no agent and issues no token.
- **Inline JWKS** are shown in responses by `kid`, `kty`, `alg`, `crv`, `use` only.
- Mounted on the admin plane only (`admin_app.py`); `Dockerfile.admin` copies
  `api/routes_wips.py`. 404 for every route while `SHIELD_WAG_ENABLED` is off.

Tests: `tests/test_wips_api.py` (§8.5 API part: flag off, CRUD, input checks
including private addresses and private key members, 409 conflicts, other
tenant 404, non-admin 403, registry write gate 403, every write audited, disable
/ enable / delete effects on grants, the test endpoint not consuming the `jti`,
and that `admin_app` mounts the routes, non-vacuously on nested-router FastAPI).

### Task 4 (2026-12-09)

All in `static/tenant.html`, no server change:

- **Agent platforms panel** on the MCP Gateway page, right under "Who can call
  your servers" (agents appear in that list, so the two sit together). Hidden
  until `GET /v1/tenant/me/agent-platforms` answers, so a server with
  `SHIELD_WAG_ENABLED` off shows nothing. Refreshes with the People list.
- **Register form**: platform preset (Claude, Defakto, Okta, Other) fills the
  name and key mode; issuer; signing keys found from the issuer, a JWKS URL, or
  a pasted JWK Set; roles every agent gets; "new agents wait for approval".
- **List**: name, issuer and key source in one cell (keys are shown by URL or
  count, never material), agent count, roles, status, and Details, Disable or
  Enable, Remove. Disable asks a second question: also suspend every agent.
  Remove and Disable confirm first.
- **Details**: edit roles, allowed scopes, max agents and approval; the 20 most
  recent agents with status and last seen; and "Test an assertion" (paste a WAG
  and optionally the server URL) showing each check as pass or fail with its
  detail.
- **People rows for agents**: named by nickname with the platform's agent id
  underneath (or by the id alone when there is no nickname); kind `agent` or
  `agent (awaiting approval)`; a pending agent's Reactivate button reads
  **Approve**. Approval clears `pending_approval` on the agent's next grant
  (task 2).
- Every server-supplied string goes through `_esc`, including values put back
  into edit inputs.

Tests: `tests/test_wag_portal.py` runs the render functions under node (list,
detail, test result, key summary never showing material, agent rows, Approve
for pending, escaping of name, issuer, roles, nickname, `wag_sub` and check
details) and checks the wiring (panel placement and hidden start, People
refresh loads platforms, a failed list keeps the panel hidden, every call goes
to the platform API, destructive actions confirm first). Checked by hand in a
browser against the admin app: register, list, details, save, disable and
enable, test an assertion (every check passed), and Approve on a pending agent.

### Task 5 (2026-12-09)

- **Admin runbook**: `docs/agent-platforms-runbook.md` ("Trust an agent
  platform"): how it works, settings on both planes, trusting a platform in the
  portal or API, testing a grant, per-platform options, day-to-day actions,
  key rotation, every refusal message with what to do, and turning it off.
  Linked from `docs/enterprise-features.md` §9.
- **On-prem**: the bundle is `openshift/` (Kustomize), which sets optional
  settings with `oc set env` rather than a ConfigMap, so the note went where
  the other optional URLs are: an "Agent platforms (optional)" section in
  `openshift/README.md`, and a comment in the headers of
  `openshift/base/admin.yaml` and `openshift/base/guardrail.yaml`. Nothing is
  set by default.
- **9.1 local run**: done during task 1 with real HTTP key fetching (token
  issued; replay, bad signature, `typ` JWT, a 7200 s grant and another
  tenant's resource each refused) and the portal checked in a browser in task 4.
- **9.2 staging run: not done.** It needs this branch deployed to a staging
  Shield with a public https `SHIELD_OAUTH_ISSUER_URL`, and an account on a
  real platform (Claude Managed Agents or Claude Tag, or Defakto). Until it is
  run, Shield implements the draft and is tested against a stand-in platform
  only; interoperability with a named platform is not claimed. When it is run,
  record here per platform: issuer, key mode, whether the first grant issued a
  token (`wag grant ok` log line), whether tool calls showed the agent's own
  principal, and whether a key rotation kept grants working.

Tests: the docs front-matter and link tests cover the new page; the OpenShift
manifest tests still pass with the new comments.
