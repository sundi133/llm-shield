# Spec: AI inventory, identity-provider source (Okta and Microsoft Entra ID)

Status: APPROVED 2026-11-30. Built on spec/idp-discovery-source (tasks 1 to 6). Task 0 not run: see Amendment 1.
Builds on `docs/specs/ai-discovery.md` (the `idp` source it left for later),
`docs/specs/discovery-running-mcp-graph-posture.md` (resource hints) and
`docs/specs/discovery-user-on-device.md`. Supersedes the discovery part (task 2,
section 3.1) of the unapproved draft `docs/spec-okta-parity-agent-identity.md`
for SaaS AI apps; that draft's shadow-agent work on `unregistered:{tenant}` is
not touched here.

## 1. Problem & outcome

Every AI inventory source today watches a laptop, a proxy, a log or a repo. AI
that runs inside a SaaS product, or a SaaS AI app that reads company data
through OAuth, never shows up there:

- ChatGPT, Claude, Glean, Otter.ai or Fireflies.ai granted read access to
  mailboxes, calendars or files by an admin or by each user;
- AI apps set up for single sign-on, and who actually signs in to them;
- AI agents that the identity provider itself registers (Microsoft Entra Agent
  ID for Copilot Studio and Azure AI Foundry agents).

The identity provider already knows all three. This spec adds a read-only
connector for Okta and for Microsoft Entra ID that polls them, matches what
it finds against the AI catalog, and records it in the same inventory, under
source `idp`.

**Observable success.** A tenant admin connects their Entra tenant with an app
registration that has read-only Graph permissions. Within one poll:

- AI Inventory lists "ChatGPT" with source `idp`, the 37 users who consented,
  and a grant row: "Microsoft Entra, user consent, Mail.Read, Files.Read.All,
  offline_access → mail, files, offline access".
- "Microsoft 365 Copilot agent: HR helper" appears as kind `agent`, from Entra
  Agent ID, with its owner.
- An Okta source shows "Glean" as an SSO app with 412 assigned users and the
  212 who signed in during the last 30 days.

The source's status row shows when it last polled, the counts, and any error.

**Non-goals.**
- Changing anything in the IdP: revoking a consent or unassigning an app needs
  write scopes and is a separate spec (phase 2, "Revoke consent" action).
  Connectors here use read-only credentials by design.
- Google Workspace third-party app tokens, Salesforce connected apps, Slack
  apps. Same shape, later connectors.
- Agents that run inside a SaaS product and never appear in the IdP (for
  example Salesforce Agentforce, unless its connected app is granted in the IdP).
- Guessing that an unknown app is AI from its name. An IdP app becomes an
  entry only when it matches the catalog (built-in or the tenant's custom
  entries), or when the IdP itself labels it an agent.
- Shadow-agent records (`unregistered:{tenant}`) and the agent registry.
- Sovereign clouds (Entra US Gov, China) and Okta classic-engine quirks beyond
  what Task 0 finds.

## 2. Plane & latency contract

- **Admin plane only.** A poller thread in `admin_app.py` (started like
  `core.dlp.device_watch`) and new admin routes under
  `/v1/tenant/me/discovery/sources`. The data plane (`core/app.py`) is not
  changed and does not import the new modules.
- **Guard path:** not touched. Off hot path, no guarded-traffic impact. Nothing
  is read or written on `/guardrails/*`, `cap/mint` or `tools/call`.
- Outbound calls go only to the tenant's Okta org URL, to
  `login.microsoftonline.com` and to `graph.microsoft.com`, from the admin plane.

## 3. Data model

All keys are tenant-prefixed. `tenant_id` comes from `get_tenant_from_request`
on the routes and from the source record on the poller, never from the IdP's
data.

| Key | Shape | TTL |
|---|---|---|
| `discovery_idp_sources:{t}` | HASH `source_id` → JSON source record (below). At most 5 sources per tenant. | none |
| `discovery_idp_tenants` | SET of tenant ids with at least one enabled source, so the poller does not scan keys. | none |
| `discovery_idp_cursor:{t}:{source_id}` | STRING: the sign-in watermark (Okta System Log `published`, Entra `createdDateTime`, epoch seconds). | 40 days |
| `discovery_idp_lock:{t}:{source_id}:{window}` | INCR lock, as `device_watch_lock`, so one replica polls a source per window. | 2 × window |
| `discovery_grants:{t}:{eid}` | HASH `"{source_id}:{app_id}"` → JSON grant (below). At most 50 per entry. | 90 days, as `discovery_seen` |
| `vault:{t}` | Existing secret vault. The IdP credential is one entry, `ref` = `idp:{source_id}`, `bindings` = the token host. | none |

**Source record.**

```json
{"source_id": "entra-main", "idp": "entra", "enabled": true,
 "entra_tenant": "contoso.onmicrosoft.com",      // or a GUID; Entra only
 "org_url": "",                                 // https://acme.okta.com; Okta only
 "client_id": "…", "secret_ref": "idp:entra-main", "key_id": "",
 "poll_interval_s": 21600,                      // default 6 h, min 3600, max 86400
 "signins": true,                               // Entra sign-ins need P1; Task 0
 "created_at": 0, "updated_at": 0, "created_by": "<portal user or key id>",
 "last_poll_at": 0, "last_ok_at": 0, "last_error": "",
 "last_counts": {"apps": 0, "matched": 0, "grants": 0, "agents": 0, "users": 0}}
```

The credential is never in this record: an Entra client secret, or an Okta
service-app private key (PEM), is sealed in the vault under `secret_ref`, bound
to `login.microsoftonline.com` or the Okta org host. It is read only by the
poller via `storage.vault_store.resolve_secret_value`.

**Grant record** (one per IdP app that matched an inventory entry).

```json
{"idp": "entra", "source_id": "entra-main", "app_id": "<Entra appId | Okta app id>",
 "app_name": "ChatGPT", "publisher": "OpenAI", "verified_publisher": true,
 "sso": true, "consent": "admin" | "user" | "none",
 "users_consented": 37, "users_assigned": 0, "users_signed_in_30d": 21,
 "scopes": ["Mail.Read", "Files.Read.All", "offline_access"],   // max 50
 "resource_hints": ["mail", "files", "offline_access"],
 "first_seen": 0, "last_seen": 0, "last_sign_in": 0}
```

**Who.** Users who consented, are assigned, or signed in become `user:<login>`
subjects on the entry through `inventory.record`, so `SHIELD_DISCOVERY_HASH_USERS`
and `SUBJECTS_MAX` (1,000) apply unchanged. The login is the UPN (Entra) or
Okta login, lower-cased.

**Inventory changes** (`core/discovery/inventory.py`):

- New observation kind `idp_app`: `{kind, idp, app_id, name, publisher, hosts[],
  agent: bool, grant: {…}, subject?: {type: "user", id}}`.
- `resolve()` for `idp_app`, in order: (1) the catalog's new `idp_app_ids`
  signal, (2) any of `hosts` (homepage, sign-on and redirect-URI hosts) through
  the existing `catalog.match_domain`, (3) `agent: true` gives a new entry
  `idp_agent:{idp}:{app_id}` of kind `agent`. Otherwise it is dropped. An
  unmatched host is never turned into a `domain:` entry.
- Catalog entries gain `idp_app_ids`, a list of `"entra:<appId>"` and
  `"okta:<OIN app name>"` strings. Custom entries accept it too
  (`validate_custom`). Task 1 fills it for well-known AI apps where the ids are
  verified in Task 0. Host matching covers the rest.
- `graph.py` gains a scope-to-hint map (Graph and Okta scopes → `mail`,
  `calendar`, `files`, `contacts`, `directory`, `chat`, `sites`, `offline_access`).
  Grants feed edges `catalog:<app> → resource` into `/graph`.

## 4. API / interface

Admin plane, router in a new `api/routes_discovery_sources.py`, mounted by
`admin_app.py`. Auth is the portal session or tenant key, as other
`/v1/tenant/me/discovery/*` routes. Writes call `require_config_write`.

| Method & path | Request | Response |
|---|---|---|
| `GET /v1/tenant/me/discovery/sources` | none | `{sources: [record without secrets, plus status]}` |
| `POST /v1/tenant/me/discovery/sources` | `{idp, source_id, org_url \| entra_tenant, client_id, secret \| private_key, key_id?, poll_interval_s?, signins?}` | 201 + record. Before saving, it fetches a token and makes one read call (10 s timeout). On failure, 400 `{error: "token" \| "permission" \| "unreachable", detail}` and nothing is stored. |
| `PATCH /v1/tenant/me/discovery/sources/{source_id}` | `{enabled?, poll_interval_s?, signins?, secret? \| private_key?}` | 200 + record. A new credential is tested as on create. |
| `DELETE /v1/tenant/me/discovery/sources/{source_id}` | none | 204. Removes the record, cursor and vault entry. Inventory data stays and ages out in 90 days. |
| `POST /v1/tenant/me/discovery/sources/{source_id}/poll` | none | 202. At most once a minute per source (429 otherwise). |
| `GET /v1/tenant/me/discovery/inventory/{entry_id}` (existing) | none | Adds `grant_list` (at most 200) and `grant_total`. |

`GET /inventory?source=idp` already works and needs no change.

**What each connector reads** (read-only; exact endpoints and permission names
are confirmed in Task 0, marked V):

| IdP | Credential | Permissions | Reads |
|---|---|---|---|
| Microsoft Entra ID | App registration, client secret (certificate later) | Graph application: `Application.Read.All`, `DelegatedPermissionGrant.Read.All` (V1), `AuditLog.Read.All` for sign-ins (needs P1, V2) | `servicePrincipals` (appId, displayName, publisher, homepage, replyUrls), `oauth2PermissionGrants` (consent type, scopes, user), `appRoleAssignedTo` (app permissions), `auditLogs/signIns` since the cursor, Entra Agent ID agent identities (V3, may be beta) |
| Okta | OAuth 2.0 service app, client credentials with `private_key_jwt` | `okta.apps.read`, `okta.users.read`, `okta.logs.read` (V4) | `/api/v1/apps` (label, OIN name, sign-on URLs, redirect URIs), app user assignments, `/api/v1/apps/{id}/grants` (scope consents, V5), System Log `user.authentication.sso` events since the cursor |

**Portal** (`static/tenant.html`, AI Inventory):

- **Identity providers** card: Connect Okta or Connect Microsoft Entra, with the
  exact permissions to grant listed inline. Each source row shows its last poll,
  counts, error, Poll now and Remove.
- **Details** for an entry with grants: an "Access granted in your identity
  provider" table with app, IdP, consent (admin for everyone, or N users),
  scopes, what they reach, and last sign-in. Every value is escaped.

## 5. Security & backward compatibility

- **Default: off.** Nothing polls until a tenant connects a source. Existing
  inventory, routes and the data plane do not change. `SHIELD_DISCOVERY_IDP=off`
  stops the poller and makes `POST /sources` return 503. Existing sources are
  kept, and polling resumes when the flag is cleared.
- **Read-only credentials.** The portal asks only for read permissions. If the
  test call shows a write scope on Okta (granted scopes are in the token
  response), the source is saved with a warning.
- **Secrets.** Sealed in the vault with destination bindings. They are never
  returned by any route, logged, or put in errors (errors are reduced to
  `token`, `permission`, `unreachable` or `rate_limited` plus the IdP's error
  code). The vault needs `SECRET_VAULT_KEK` on the admin plane. Without it,
  `POST /sources` returns 503 with "the secret vault is not configured".
- **SSRF.** An Okta `org_url` must be `https://` and pass
  `core.url_safety.validate_outbound_url` at save time and again before every
  call (DNS checked). It must end in `.okta.com`, `.oktapreview.com` or
  `.okta-emea.com`, unless the tenant lists the host in
  `SHIELD_DISCOVERY_IDP_OKTA_HOSTS` (custom domains). Entra hosts are fixed.
  Redirects are not followed.
- **Authz.** Only config writers (`require_config_write`) can add, change or
  remove a source. Readers see the source list without secrets. A malicious
  config writer can point a source at their own Okta org, which only adds
  inventory rows for their own tenant, and costs their own rate limit.
- **Untrusted IdP data.** App names, publishers and URIs are user-controlled
  in the IdP. They are length-capped (100 or 200 chars), stored as data,
  escaped in the portal, and never used as keys without hashing.
- **Privacy.** Only logins, counts, scopes and app metadata are stored. No
  tokens, no sign-in IP addresses, no device details from sign-in logs.

## 6. Packaging & deploy

- New modules:
  - `core/discovery/idp.py`: connectors, scope map, `poll_source`.
  - `core/discovery/idp_poller.py`: thread, locks, tenant set.
  These are already shipped by `COPY core/discovery/ core/discovery/`.
  `api/routes_discovery_sources.py` is new and needs its own `COPY` line in
  `Dockerfile.admin` (guarded by `tests/test_admin_dockerfile_imports.py`).
- **Dependencies.** `httpx` and `PyJWT[crypto]` are already in
  `requirements.txt`, `requirements-admin.txt` and, through `-r`,
  `requirements-test.txt`. No new dependencies.
- **Env flags.** `SHIELD_DISCOVERY_IDP` (default on; `off` is the kill switch),
  `SHIELD_DISCOVERY_IDP_OKTA_HOSTS` (optional), `SECRET_VAULT_KEK` (existing,
  required to connect).
- **Rollout.** Rebuild the admin image only. On prod, set `SECRET_VAULT_KEK` on
  the admin plane first: per earlier checks the vault admin API is not
  deployed there yet.

## 7. Failure modes & edge cases

Discovery is visibility, never enforcement, so every failure is fail-open: a
source that cannot poll leaves the inventory as it was.

| Case | Behaviour |
|---|---|
| Token request fails (401, revoked secret, expired Entra secret) | Poll stops. `last_error = token`, cursor unchanged. One `discovery_source_error` event per source per day in `/events`. |
| Missing permission (403 on one call) | That read is skipped and the rest run. `last_error` names the permission. Without `AuditLog.Read.All` or P1, sign-ins are skipped with "sign-ins need Entra ID P1". |
| Rate limited (429, Graph throttling) | Honour `Retry-After` up to 60 s, then stop this poll and keep the cursor. The next poll resumes. |
| Huge tenant (50k apps, millions of sign-ins) | Page limits per poll: 20,000 apps, 50,000 grants, 200,000 sign-in events. The cursor advances only past processed pages. Inventory writes go through `record()` in batches of `OBS_MAX` (1,000). |
| Hundreds of tenants | One thread. Each window it polls sources whose interval is due, up to 4 at a time, with a 10 minute budget per source. |
| Redis down | The poll is skipped (the lock cannot be taken) and nothing is called. |
| Vault entry deleted by the user | `last_error = "credential missing: reconnect"`, polling stops. |
| Two replicas | INCR lock per source per window. The loser does nothing. |
| App matches two catalog entries | The `idp_app_ids` match wins over hosts. Among hosts, the first catalog match wins, as `match_domain` does today. |
| Same app in Okta and Entra | One entry with two grant rows (field key includes `source_id`). |
| Source removed mid-poll | The poll re-reads the record before each write and stops if it is gone. |
| Consent revoked in the IdP | The next full read stores the grant with `consent: "none"` and fewer users. The row is dropped when it was not seen for 90 days. The inventory never invents a revocation. |
| Empty IdP, or no AI apps | `last_counts` all zero, `last_ok_at` set, no inventory writes. |
| Bad input on POST | Unknown `idp`, `source_id` not matching `^[a-z0-9][a-z0-9-]{0,39}$`, a sixth source, interval out of range, or a non-Okta host: 400 with the field named. |

## 8. Test plan (Definition of Done)

New `tests/test_discovery_idp.py`. IdP HTTP is faked with `httpx.MockTransport`,
never a live call in CI.

- Entra: service principals, delegated grants (admin and user), app role
  assignments and sign-ins become one entry with a correct grant row, users and
  hints. Agent identities become `idp_agent:` entries of kind `agent`.
- Okta: apps, assignments, grants and SSO events, as above. `private_key_jwt`
  assertion has the right `aud`, `iss`, `sub` and a short `exp`.
- Matching: `idp_app_ids` wins; host match through redirect URIs; unmatched
  app dropped and no `domain:` entry; custom catalog `idp_app_ids` honoured.
- Users: consented, assigned and signed-in users recorded; hashing with
  `SHIELD_DISCOVERY_HASH_USERS`; cap at `SUBJECTS_MAX`.
- Cursor: sign-ins after the watermark only; cursor kept on failure; advances
  only past processed pages.
- Failures: 401, 403 on one read, 429 with `Retry-After`, timeout, vault entry
  missing, Redis down, every row in section 7.
- Lock: two pollers, one poll.
- Routes: create tests credentials before saving and stores nothing on failure;
  secrets never in any response or log (`caplog`); `require_config_write`
  enforced; tenant B cannot list, change, delete or poll tenant A's source;
  `SHIELD_DISCOVERY_IDP=off` returns 503 and stops the poller; missing
  `SECRET_VAULT_KEK` returns 503.
- SSRF: `http://`, IP literal, private address, metadata host and non-Okta host
  rejected at save and at poll time (DNS rebinding case).
- Detail: `grant_list` paged and sorted, `grant_total` correct; old entries
  without grants unchanged (back-compat).
- Portal: escaping of app names, publishers and scopes in the Details table and
  source rows (string checks, as `test_discovery_user_device.py`).
- Packaging: `test_admin_dockerfile_imports.py` passes with the new route file;
  the data plane does not import `core.discovery.idp`.
- Full suite green in a clean venv; CI `pytest` gate passes.

## 9. Tasks (one PR each, in order)

0. **Verification gate (no product code).** Against an Okta developer org and an
   Entra test tenant, confirm V1 to V5: exact permission names, the grant and
   agent-identity endpoints (and whether Agent ID is beta-only), the sign-in
   P1 requirement, Okta app grant listing, and the `idp_app_ids` of ChatGPT,
   Claude, Glean, Otter.ai, Fireflies.ai, Microsoft 365 Copilot and Perplexity.
   Record the results as an amendment to this spec. Anything not confirmed is
   cut or moved.
1. **Inventory and catalog.** The `idp_app` kind, `resolve()`, `idp_app_ids`
   (built-in and custom), `discovery_grants`, scope hints, `grant_list` on detail,
   graph edges. Tests.
2. **Entra connector and poller.** `core/discovery/idp.py` (Entra),
   `idp_poller.py`, locks, cursor, failure handling, the startup hook. Tests
   with a fake Graph.
3. **Okta connector.** `private_key_jwt`, apps, assignments, grants, System Log.
   Tests with a fake Okta.
4. **Source routes.** `routes_discovery_sources.py`, vault storage,
   credential test, SSRF checks, the kill switch, `Dockerfile.admin` line.
   Tests.
5. **Portal.** The Identity providers card and the grants table in Details.
   Escaping tests.
6. **Docs.** A customer setup guide for each IdP (permissions to grant, what is
   read, what is stored) and an update to the discovery handout's "Not covered
   today" list. No em dashes.

## 10. Invariant check

| Invariant | Status |
|---|---|
| Off the hot path | Admin plane only. Data plane untouched. |
| Two planes | Admin plane. Stated in section 2. |
| `Dockerfile.admin` allowlist | One new `COPY` for `api/routes_discovery_sources.py` (task 4). `core/discovery/` is copied whole. |
| Dependencies | None new (`httpx`, `PyJWT[crypto]` already declared). |
| Secure by default, non-breaking | Off until a source is connected. `SHIELD_DISCOVERY_IDP=off` kill switch. No default changes. |
| Self-contained PRs | Each task carries its own tests and any Dockerfile line it needs. |

## Amendment 1 (2026-11-30, during the build)

**Task 0 did not run.** No Okta org or Entra tenant was available, and the
build machine's egress policy blocks learn.microsoft.com and developer.okta.com,
so the endpoint and permission names in section 4 were not checked against the
vendors' documentation either. The connectors use them as written. What limits
the risk:

- every IdP-specific name is in `core/discovery/idp.py`;
- connecting a source fetches a token and makes one read before anything is
  saved, so a wrong name fails at setup with the IdP's error code;
- every read after the app listing is optional: a 400, 403 or 404 skips it and
  leaves a note on the source naming the permission to grant.

The first real connection to each IdP is the verification. Least certain:
the Entra Agent ID listing (`/beta/servicePrincipals/microsoft.graph.agentIdentity`),
`DelegatedPermissionGrant.Read.All` as the least-privileged permission for
consents, and Okta's app grants listing. `idp_app_ids` stays empty on built-in
catalog entries until the ids are confirmed; matching uses hosts until then.

**Changes from the approved text.**

| Section | Was | Now | Why |
|---|---|---|---|
| 4 | `grant_list` on `GET /inventory/{entry_id}` | `GET /v1/tenant/me/discovery/grants?entry_id=` in the new route file | Keeps `api/routes_discovery.py` unchanged |
| 4 | Entra permissions listed three | Adds `User.Read.All` | Consent and assignment records carry user object ids; names need it. Without it the counts stay and the names do not |
| 4 | Okta `/apps/{id}/grants` as "scope consents" | Okta API scopes granted to an AI app on the org (`okta.appGrants.read`) | Okta is not the consent hub for third-party data the way Entra is; its grants are org API scopes |
| 3 | Sign-ins read since the cursor | Entra: one query per matched app, filtered on the server. Okta: System Log, oldest first | A busy tenant's other sign-ins are never read; Okta's order lets a capped poll resume exactly |
| 5 | Vault needs `SECRET_VAULT_KEK` | Also `SECRET_VAULT_ENABLED=true` | The vault is opt-in |
| 3 | Grant record fields | Adds `writes` (any scope that changes or sends) and `agent` | Shown as "can write" in Details |
| 4 | Graph | Grants add `granted` edges app to resource in `graph.edges()` | Same vocabulary as MCP hints |

**Not done.** Updating the customer discovery handout waits until this is
deployed, so it does not promise what prod does not run yet.
