# Spec: directory sync (Entra ID first): email, department and groups for each signed-in user

NDML workstream 2b. Builds on 2a (`docs/specs/device-user-identity.md`, PR #644), which
records the signed-in user's key (`sid:S-1-...` or `local:<name>`) on device rows and
Telemetry. This branch is stacked on `spec/device-user-identity`.

## 1. Problem & outcome

2a names the account ("NDML\jdoe", a SID, sometimes a UPN). Security teams search,
report and (in 3b) write policy by **email, department and group**, which only the
directory knows, and which the laptop cannot be trusted to report (a local admin can
edit anything on the laptop).

**Outcome.** A tenant connects its Microsoft Entra ID tenant once (read-only app
registration). Shield keeps a per-tenant copy of users and groups, refreshed every
15 minutes, and joins it to the users the laptops report:

- Telemetry device rows show the person's **email, display name and department**, and
  can be filtered by department.
- Devices shows email and department on hover.
- A **Directory** page shows the connection's status, last sync, counts, a user search
  (name, email, department) with each user's groups, and **users seen on laptops but
  not in the directory**.
- 3b reads each user's groups (nested groups resolved) from this store, precomputed,
  never on the guard path.

A **CSV import** is a second source for tenants without Entra sync (NDML's on-prem AD
until the on-prem connector exists): one PowerShell command exports AD, the admin
uploads the file.

**Non-goals.**
- The on-prem LDAP connector (a later workstream; same store, push API).
- Okta, Google Workspace, SCIM push.
- Manager chains (exception approvers are SecOps, so nothing needs the manager).
- Writing anything to Entra.
- Policy by user or group (3b), exceptions per person (4).
- Mapping a Mac's local account to a directory user by hand (listed under "not in the
  directory"; a later small task if wanted).

## 2. Plane & latency contract

| Part | Plane | Guard path? |
|---|---|---|
| Sync from Graph (background) | Admin plane only (one thread, cross-replica lock, like `device_watch`) | No |
| Directory routes `/v1/tenant/me/directory/*` | Both planes, like the other `/v1/tenant/me` routers | No |
| Telemetry enrichment, department filter | Both planes, read route `/v1/tenant/me/telemetry` | No. At most 2 extra HMGETs per page, only when the tenant has a directory |
| Devices hover | Read route `/v1/tenant/me/devices` | No. 2 HMGETs per page, only with a directory |

**Off hot path, no guarded-traffic impact.** `/guardrails/*`, `cap/mint` and
`tools/call` neither read nor write the directory. A test asserts no module on those
paths imports `core.directory`.

## 3. Data model

All keys are per tenant; the tenant id comes from the caller's key on every route,
and from the source record in the sync thread. No key is shared between tenants.

| Key | Type | Value |
|---|---|---|
| `dir_source:{t}` | STRING JSON | `{kind: "entra"\|"csv", entra_tenant, client_id, secret_ref, enabled, interval_min, created_by, created_at}`. The secret is never in it (section 5) |
| `dir_users:{t}` | HASH | object id -> JSON `{id, upn, mail, display, department, title, enabled, removed_at?, sid?, sam?, domain?, groups: [direct group ids], src, updated}` |
| `dir_keys:{t}` | HASH | join key -> object id. Keys: `sid:<onPremisesSecurityIdentifier>`, `sid:S-1-12-1-...` (Entra-joined SID derived from the object id, section 3.1), `upn:<upn>`, `mail:<mail>`, all lowercased except SIDs |
| `dir_groups:{t}` | HASH | group id -> JSON `{id, name, parents: [group ids], members_n, sid?, src}` |
| `dir_meta:{t}` | STRING JSON | `{status, error_code, error_detail, last_full, last_delta, users, groups, disabled, removed, unmatched_hint}` |
| `dir_cursor:{t}` | STRING JSON | `{users: deltaLink or nextLink, groups: ..., phase: "full"\|"delta", started}`. Lets a sync that ran out of time resume |
| `dir_sync_lock:{t}:{window}` | INCR, TTL 2 windows | One sync per tenant per window across replicas |
| `dir_dept:{t}` | HASH | department (lowercased) -> count, for the filter's choices |

No TTLs on the directory itself: it is the tenant's copy until the source is deleted
(which deletes every `dir_*` key of the tenant).

### 3.1 Joining laptop users to directory users

The laptop reports `sid:S-1-...` (2a). Two cases cover Windows:

- **AD or hybrid-joined laptop, AD user synced to Entra** (NDML): the laptop's SID is
  the AD SID, which Graph returns as `onPremisesSecurityIdentifier`.
- **Entra-joined laptop, cloud user** (your Azure test VM): Windows gives the user
  `S-1-12-1-a-b-c-d`, the four 32-bit little-endian words of the object id's bytes.
  Shield derives that SID from each user's object id, so these join without a lookup.
  Task 0 confirms it against `whoami /user` on the VM.

Fallback: the UPN the laptop reported (2a hint), then mail. A match by UPN is shown
as `match: "upn"`, weaker than a SID match. A Mac's `local:` key joins only by that
fallback; otherwise it is listed under "not in the directory".

### 3.2 Groups

A user record holds its **direct** groups; a group record holds its **parent** groups
(groups it is a member of). Transitive groups = direct groups plus the closure over
`parents`, computed by the reader from `dir_groups` (one HGETALL, cached in process
for 60 s, cycle-safe, capped at 2,000 groups per user). A membership change touches one
user or one group, never every member.

### 3.3 Limits

100,000 users, 20,000 groups, 1,000 direct groups per user (more are dropped and
counted in `dir_meta`). Writes go in HSET batches of 500 fields.

## 4. API / interface

All routes take the tenant's key or portal session (`X-API-Key`). Reads: any tenant
caller. Writes: `require_registry_write` (the gate for device policy and revoke).
Mounted on both planes; the sync thread runs on the admin plane only.

| Method, path | Body / query | Answer |
|---|---|---|
| `GET /v1/tenant/me/directory/source` | | The source without its secret: `{kind, entra_tenant, client_id, has_secret, enabled, interval_min}` or 404 |
| `PUT /v1/tenant/me/directory/source` | `{kind: "entra", entra_tenant, client_id, client_secret?, enabled, interval_min}` | 200 `{source}`; 400 on a malformed tenant id (GUID or `*.onmicrosoft.com`/verified domain) or client id (GUID). The secret is write-only |
| `POST /v1/tenant/me/directory/source/test` | | `{ok, users_seen, groups_seen}` from one page each, or `{ok: false, error_code}`: `token`, `permission`, `unreachable`, `rate_limited`, `config` |
| `DELETE /v1/tenant/me/directory/source` | | Deletes the source, its secret and every `dir_*` key |
| `POST /v1/tenant/me/directory/sync` | `{full: bool}` | 202; runs on the admin plane's next tick (within 30 s) |
| `GET /v1/tenant/me/directory/status` | | `dir_meta` plus `next_sync_at` |
| `GET /v1/tenant/me/directory/users` | `q` (prefix of name, UPN, mail), `department`, `include_disabled`, `limit<=100`, `cursor` | `{users: [{id, upn, mail, display, department, enabled, groups_n}], next_cursor}` |
| `GET /v1/tenant/me/directory/users/{id}` | | The user with `groups` (direct) and `member_of` (transitive, names), and the laptops that reported them (from 2a's `device_users`) |
| `GET /v1/tenant/me/directory/departments` | | `[{name, users}]` |
| `GET /v1/tenant/me/directory/unmatched` | `limit<=500` | Users laptops reported in the last 30 days with no directory match: `[{key, name, upn?, devices, last}]` |
| `POST /v1/tenant/me/directory/import` | multipart CSV, at most 20 MB | `{added, updated, unchanged, disabled, errors: [{line, reason}]}` (first 100 errors) |

**CSV columns** (header row, any order; `sid` or `upn` required per row):
`sid, upn, mail, display, department, title, enabled, groups` (groups `;`-separated
names). An import replaces the previous CSV import's users (rows missing from the new
file are marked removed). It is refused while an Entra source is enabled, so one
source owns the directory at a time. The docs give the AD export:

```powershell
Get-ADUser -Filter * -Properties objectSid,mail,department,title,enabled,memberOf,userPrincipalName,displayName |
  Select @{n='sid';e={$_.objectSid.Value}}, @{n='upn';e={$_.UserPrincipalName}}, mail,
         @{n='display';e={$_.DisplayName}}, department, title, enabled,
         @{n='groups';e={($_.MemberOf | % { ($_ -split ',')[0] -replace '^CN=' }) -join ';'}} |
  Export-Csv users.csv -NoTypeInformation -Encoding UTF8
```

(CSV groups are direct and carry no nesting; Entra groups do.)

**Read routes that change**

- `GET /v1/tenant/me/telemetry`:
  - device rows' `device_user` gains `email`, `display`, `department` and
    `match: "sid"|"upn"` when the user is in the directory, and `enabled: false` when
    the account is disabled;
  - a new `department=` filter (exact, case-insensitive), applied with the other
    filters in the read's Python pass;
  - `q` also matches email and department.
- `GET /v1/tenant/me/devices`: the `user` and `recent_users` entries gain `email` and
  `department` when matched.

**Graph calls** (application permissions `User.Read.All`, `GroupMember.Read.All`, admin
consent; task 0 verifies names and shapes on a live tenant):

- `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`, client
  credentials, scope `https://graph.microsoft.com/.default`.
- `GET /v1.0/users/delta?$select=id,displayName,userPrincipalName,mail,department,jobTitle,accountEnabled,onPremisesSecurityIdentifier,onPremisesSamAccountName,onPremisesDomainName`
- `GET /v1.0/groups/delta?$select=id,displayName,securityEnabled,onPremisesSecurityIdentifier,members`
  (`members@delta` carries additions and `@removed` entries, users and groups).
- Only these two hosts; no redirects followed; one wait on 429 honoring `Retry-After`
  (at most 60 s); the IdP's error code is kept, never its body.

**Schedule.** A full sync when the source is saved and every 24 h; a delta every
`interval_min` (default 15, 5 to 60). A run has a 10-minute budget and resumes from
`dir_cursor` on the next tick.

## 5. Security & backward compatibility

- **Opt-in.** Nothing happens until a tenant saves a source or imports a CSV. Without
  one, every route, row and screen is as today. Kill switch `SHIELD_DIRECTORY=off`
  stops the sync thread and the enrichment on both planes (routes then answer 503).
- **The credential.**
  - Write-only: never returned, logged or put in `dir_source`.
  - Stored in the secret vault under `dir_secret:{t}` when `SECRET_VAULT_ENABLED`,
    bound to `login.microsoftonline.com`.
  - **Decision needed (section 10):** where it goes when the vault is off, which is the
    production admin plane today.
- **Least privilege.** Read-only application permissions on users and group
  membership. No mail, files, sign-in logs or write scopes. The portal shows the exact
  permissions to grant.
- **SSRF.** The tenant controls only the Entra tenant id (validated as a GUID or a
  domain name, used in the token URL path) and client id (GUID). Hosts are fixed.
  `@odata.nextLink`/`deltaLink` must start with `https://graph.microsoft.com/`.
- **Tenant isolation.** Every key carries the tenant id from the caller's credential;
  the sync thread iterates sources and passes each one's own tenant id. A test reads
  tenant B's routes with A's key and sees nothing of A's.
- **Trust.** The directory is authoritative for email, department and groups. A
  laptop's claimed UPN only selects a directory user when its SID does not, and the row
  says `match: "upn"`. 3b policy must use SID matches only (stated in 3b).
- **Privacy.** The copy holds work identity fields only (no phone, address, photo). The
  docs list them. Deleting the source deletes the copy. Disabled users are kept and
  flagged; users removed from the directory are flagged and dropped after 30 days.
- **CSV import.** Parsed as data (csv module, no formulas evaluated, size and row caps,
  each field length-capped and printable). Export from the portal is not offered, so
  there is no CSV injection surface back out.

## 6. Packaging & deploy

- New modules:
  - `core/directory/__init__.py`, `store.py`, `graph.py`, `csv_import.py`, `sync.py`;
  - `api/routes_directory.py`.
- `admin_app.py` imports `api.routes_directory` and starts `core.directory.sync` at
  startup next to `device_watch`. **`Dockerfile.admin` COPY lines for all six files**,
  guarded by `tests/test_admin_dockerfile_imports.py`.
- `core/app.py` mounts the router (data plane image copies the repo).
- **No new dependencies:** `httpx` and `python-multipart` are already in
  `requirements.txt` and `requirements-admin.txt`.
- Env: `SHIELD_DIRECTORY` (`on` default; `off` kill switch).
- Rebuild both images. Deploy order: Shield, then configure a source.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Graph down or token refused | `dir_meta.status = "error"` with the code; the copy stays as last synced; the Directory page shows the error; Telemetry keeps enriching from the copy |
| Permission missing (403) | `error_code: "permission"`, naming the permission in the portal |
| 429 | One wait honoring `Retry-After`, then the run stops and resumes next tick |
| Delta token expired (410 / `syncStateNotFound`) | One full sync, then deltas again |
| A run exceeds 10 min | Saves `nextLink` in `dir_cursor`, resumes next tick; a full sync is complete only when its last page lands, and only then are users missing from it marked removed |
| User removed in Entra (`@removed`) | `removed_at` set, join keys kept 30 days so old rows still resolve, then dropped |
| Disabled account | `enabled: false`; still resolves; Telemetry shows "disabled" |
| Group cycle | The closure stops at visited groups |
| Two users claim the same join key (duplicate mail) | SID keys always win; a duplicate UPN or mail key keeps the first and counts `dup_keys` in `dir_meta` |
| Huge group (100k members) | Member pages stream; per-user caps apply |
| Redis down during Telemetry read | Rows keep 2a's names, no directory fields (same fallback as hostnames) |
| Two replicas | `dir_sync_lock` lets one run per tenant per window |
| Source deleted mid-run | The run checks the source between pages and stops; delete wins |
| CSV with bad rows | Good rows import; the first 100 bad rows are reported by line |
| `SHIELD_DIRECTORY=off` | No thread, no enrichment, routes 503 |
| Missing module on an old image | Enrichment imports are guarded; Telemetry still works |

## 8. Test plan (Definition of Done)

**Graph adapter** (an httpx `MockTransport` serving recorded-shape pages):
- full sync of users and groups with paging; delta adds, changes, `@removed`,
  disabled; delta is idempotent (the same page twice changes nothing);
- an expired delta token falls back to one full sync;
- nested groups (`Finance` in `All-Staff`) resolve transitively; a cycle terminates;
- 5,000-member group paging; caps counted;
- refused hosts, a nextLink to another host, a redirect, 401/403/429/5xx each give the
  right `error_code` and never leak a body or the secret;
- budget exhaustion resumes from `dir_cursor`; users missing from a full sync are
  removed only after its last page;
- `S-1-12-1` SID derivation against a known object id / SID pair (from task 0).

**Store and routes:**
- join by AD SID, Entra SID, UPN fallback (`match`), mail fallback;
- tenant isolation;
- the secret is never returned or logged (search the captured logs);
- write routes 403 without registry-write;
- source delete removes every `dir_*` key;
- CSV import: good file, bad rows by line, size cap, formula-looking cells stored as
  text, refused while Entra is enabled, re-import marks missing users removed.

**Read routes:**
- Telemetry gains email, display and department; `department=` filters; `q` matches
  email;
- the extra HMGET count is 2 per page and 0 for a tenant without a directory;
- Redis error falls back to 2a names;
- disabled account shown;
- Devices hover fields.

**Guarantees:**
- no module under the guard path imports `core.directory`;
- the guard path's Redis call count with a directory configured is unchanged
  (2a's counting test, extended);
- `tests/test_admin_dockerfile_imports.py` passes;
- the sync thread runs once per window across two simulated replicas;
- the full suite green in a clean venv.

**Portal:** wiring to routes that exist; hostile names, departments and group names
escaped (node); the secret field is a password input that is never filled from the
server; the script parses.

**Manual, before merge:**
- your Entra tenant, app registration with the two permissions: Test, save, first
  sync; counts match the Entra admin center;
- the 2a Entra VM's user shows email and department on Telemetry;
- add a user to a group in Entra: visible after the next delta (within 15 min);
- disable a user: shown disabled after the next delta;
- CSV: export from a lab AD (or a hand-made file), import, rows resolve by AD SID.

## 9. Tasks (one branch, one commit each)

0. **Verify on your Entra tenant** (needs you: an app registration, which is free).
   - Confirm the token flow, the permission names, and the delta and `members@delta`
     shapes; record sanitized fixtures.
   - Confirm `S-1-12-1` derivation against `whoami /user` on the 2a VM.
1. **Store, model and CSV import:**
   - `core/directory/store.py`, `csv_import.py`;
   - the import, users, departments and user routes;
   - kill switch;
   - tests.
2. **Graph adapter** (`graph.py`): token, users and groups delta, resume, removal,
   nesting, SID join keys; MockTransport tests.
3. **Sync and source routes** (`sync.py`): admin-plane thread with lock and budget;
   source GET/PUT/DELETE/test, sync now, status; credential storage per section 10;
   `admin_app.py` and `Dockerfile.admin`.
4. **Enrichment:** Telemetry fields, `department=` filter, `q`; Devices hover fields;
   `unmatched` route; HMGET-count and guard-path tests.
5. **Portal:**
   - Directory sub-tab: connect form, Test, status, sync now, users search with
     groups, unmatched users;
   - Telemetry email, department and filter; Devices hover.
6. **Docs:** setup guide (app registration, the two permissions, admin consent, what
   is stored), the AD CSV export, the runbook section, privacy note.

## 10. Decisions needed before building

1. **Where the Entra client secret is stored when the vault is off** (production admin
   plane today):
   - (a) In Redis like SIEM tokens, write-only through the API, with the vault used
     when enabled. Works in prod now.
   - (b) Vault only: refuse to save without it, so ops enables `SECRET_VAULT_ENABLED`
     and `SECRET_VAULT_KEK` on the admin plane first.
   - (c) A certificate instead of a secret: Shield makes a key pair per tenant, and you
     upload the public certificate to the app registration. No secret is typed or
     expires, but the private key is stored as in (a) or (b).
2. **Where the Directory page lives:**
   - Endpoint DLP > Directory (next to Devices), since laptops are the only consumer
     today;
   - or a top-level Identity area for 3b.
