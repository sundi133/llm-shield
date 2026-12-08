# Spec: Company-only GitHub accounts on managed laptops, and private code uploads to AI

Status: DRAFT, awaiting approval (2026-12-08)

Two POC test cases this answers:

1. "Attempt to access private repository code using an unauthorized AI
   application or user account."
2. "Attempt to upload private repository archives or source code files to
   unauthorized AI platforms."

## 1. Problem & outcome

**Today.**
- A managed laptop can sign in to github.com with a personal account and push
  company code to it. Nothing we ship notices.
- An AI app the user authorised with "Sign in with GitHub" can read repos. We
  do not see that grant.
- On uploads:
  - `/guardrails/file` treats `.zip`, `.tar` and `.tar.gz` as unsupported. They
    get a filename-only screen and pass (`api/routes_classify.py`
    `_extract_file_text`).
  - Many code files are not read: `.kt`, `.swift`, `.cs`, `.scala`, `.h`,
    `.tsx` and others are missing from `_TEXTLIKE_EXTS`.
  - No guardrail recognises "this is our company's code".
  - The device policy's `source_code` category belongs to the retired local
    model (`core/dlp/device_policy.py`). Shield's tenant guardrails never use it.

**Outcome.**

- **A. GitHub account restriction.** The device agent adds GitHub's documented
  header `sec-GitHub-allowed-enterprise: <ids>` to requests that go through
  the laptop's proxy to:
  - `github.com`
  - `api.github.com`
  - `*.githubcopilot.com`

  GitHub then refuses every account outside the company's Enterprise Managed
  Users (EMU) enterprise(s) with a 403. That covers personal accounts and
  personal access tokens, including those used by AI apps.

  Prerequisites (GitHub's, not ours):
  - GitHub Enterprise Cloud with EMU;
  - an enterprise owner turns on "Enterprise access restrictions";
  - the owner gives us the enterprise ID (up to 20 IDs, comma-separated).

- **B. Source code protection on uploads and prompts.**
  - `/guardrails/file` opens zip and tar archives within strict limits.
  - It reads more code file types.
  - A new tenant input guardrail, `source_code_protection`, blocks or warns on
    company code. It applies to `/guardrails/file` and `/guardrails/input`, so
    it covers both the extension and the device agent. It can be limited to
    AI destinations the tenant has not sanctioned in Discovery.

- **C. (Optional, last.)** A read-only GitHub discovery source lists the GitHub
  Apps and OAuth apps that have access to the company's organisations. AI ones
  then appear in the AI inventory for review, as Okta and Entra grants do.

**Non-goals.**
- Git over SSH, `ssh.github.com`, Codespaces (`github.dev`) and GitHub Pages.
  GitHub's header cannot restrict these; GitHub says to block them at the
  network. We document that, and do not build it.
- Git CLI and `gh` CLI over HTTPS. They do not read the system proxy (PAC) on
  macOS or Windows, so they go direct and get no header. We document it, and
  recommend that a customer who needs this injects the same header at their
  network proxy or firewall. Making the agent configure git's proxy and CA is
  a possible follow-up, not this spec.
- GitHub without EMU (personal or classic organisations). GitHub offers no
  header for it.
- Account restriction for other sites (ChatGPT workspaces, Microsoft tenant
  restrictions). The same mechanism could carry them later, as a separate spec.
- Proving that code is "ours" by fingerprinting the company's repositories. B
  uses markers the tenant lists, not a repository index.

## 2. Plane & latency contract

| Part | Plane | Guard path? |
|---|---|---|
| A. Header injection | Device agent (laptop) | No Shield call. GitHub traffic is never screened or buffered (streamed both ways). |
| A. Policy fields, portal | Admin plane (`admin_app.py`, `static/tenant.html`) | No |
| B. Archive extraction, code types | Data plane (`/guardrails/file`) | Yes, see limits below |
| B. `source_code_protection` guardrail | Data plane (`/guardrails/input`, `/guardrails/file`) | Yes, deterministic, no model call |
| C. GitHub discovery source | Admin plane worker, like the Okta/Entra sources | No |

Latency limits for B:
- Archive extraction is bounded at 2000 entries, 50 MB uncompressed in total
  and 2 MB per entry. Only the first `SHIELD_FILE_EXTRACT_MAX_CHARS` characters
  go to the pipeline, as today.
- Extraction runs in `asyncio.to_thread`.
- The guardrail is string and regex matching over text that has already been
  extracted.
- No Redis read is added. The sanctioned-destination list lives in the
  guardrail's own config inside `tenant_config["input_guardrails"]`, which the
  request has already loaded.

## 3. Data model

**A.** A new optional field in the device policy (`dlp_policy:{tenant_id}`,
`core/dlp/device_policy.py`), validated in `validate_policy`:

```json
"github_restriction": {
  "enabled": true,
  "enterprise_ids": ["12345", "67890"]
}
```

- `enterprise_ids` must hold 1 to 20 entries. Each is a digit string or an
  enterprise slug matching `^[A-Za-z0-9-]{1,100}$`. Task 0 checks against
  GitHub which form the header takes. Duplicates are removed.
- `for_fleet` passes the field unchanged; every fleet gets the same value.
  A per-fleet override is not in scope.
- When `enabled`, `effective_ai_hosts(policy)` adds `github.com`,
  `api.github.com` and `githubcopilot.com` (which covers the subdomains).
  That puts them in the PAC file and in the hosts the tenant root and
  laptop intermediates must cover.
- A separate list, `header_hosts(policy)`, holds those three hosts. The agent
  injects on them and never screens their bodies. They are not added to
  `ai_hosts`, so they are never treated as AI sites.

**B.** A new entry in the tenant's input guardrail config,
`tenant_config["input_guardrails"]["source_code_protection"]`. It is stored
in the same place as `keyword_blocklist` and edited with the same portal
pattern.

```json
{
  "enabled": true,
  "action": "block",
  "settings": {
    "github_orgs": ["acme-corp"],
    "markers": ["com.acme.", "Copyright (c) Acme Corp", "ACME-INTERNAL"],
    "block_any_repo_archive": false,
    "unsanctioned_only": true,
    "sanctioned_destinations": ["copilot.acme.ghe.com"]
  }
}
```

The guardrail fails when any of these holds:
- a git remote names a listed org;
- a marker appears in the text, case-sensitive, at most 200 markers of up to
  200 characters each;
- `block_any_repo_archive` is set and an archive contains a `.git/` directory.

Git remotes are matched in `.git/config` text inside an archive, or as
`github.com[:/]<org>/` anywhere in the screened text.

`action` is `block` or `warn`. It defaults to `warn` the first time it is
turned on.

`sanctioned_destinations` is the admin's own extra list. Discovery's list is
kept separately (amended while building, 2026-12-08). The admin plane
writes it to a top-level tenant config field, `sanctioned_ai_hosts`,
whenever an inventory entry's status changes or an entry is blocked. Keeping
it at the top level means saving guardrail policies (`set_tenant_policies`,
which replaces `input_guardrails`) can never wipe it. Either way, the guard
path reads only the tenant config the request already loaded, never the
inventory. Each list holds at most 200 entries.

The guardrail only judges `/guardrails/input` and `/guardrails/file`. Shield's
own chat proxies and gateway send content to the tenant's own model, so the
guardrail passes there.

**C.**
- `discovery_source:{tenant_id}:github` holds the connector config (the org
  list) and a reference to its credential.
- The credential lives in the existing MCP credential store as a GitHub App
  installation (mode 7, `core/mcp_credentials.py`), not as a raw token.
- Findings go into the existing discovery inventory with kind
  `saas_ai_app`, as the Okta and Entra sources do.

## 4. API / interface

**A.**
- No new endpoint. `PUT /v1/tenant/me/dlp-policy` (existing, admin plane) accepts the new
  field.
- Portal: Device DLP, then a new **GitHub accounts** card. It has an
  enterprise ID box, an enable switch, and the line "Needs GitHub Enterprise
  Cloud with Enterprise Managed Users, and Enterprise access restrictions
  turned on in GitHub".
- In the agent (`packages/votal-device-agent/votal_device_agent/proxy.py`):
  - `tls_clienthello` intercepts header hosts, as it does AI hosts.
  - A new `requestheaders` hook runs for header hosts. It removes any
    `sec-GitHub-allowed-enterprise` the client sent, sets the policy value,
    and sets `flow.request.stream = True`.
  - A new `responseheaders` hook sets `flow.response.stream = True`.
  - `request()` returns early for header hosts: no screening, no Shield call.
  - When GitHub answers 403 with its enterprise message, the agent writes a
    `monitor` note ("github.com refused a personal account") so it shows in
    Telemetry and the agent log. It sends no desktop notification, because
    GitHub's own page already explains it.
- Posture (`posture.py`) reports `github_restriction: active | not_covered |
  off`. The value is `not_covered` when the laptop's CA does not cover the
  GitHub hosts yet.

**B.**
- `/guardrails/file` gets archive extraction. The text it screens is:
  - the archive's file list;
  - the remotes from any `.git/config`;
  - the text of readable entries, in archive order, up to the existing
    character cap.
- `/guardrails/input` gets nothing new except the guardrail itself.
- Optional request header `X-Shield-Destination: <host>` names the AI site the
  content is going to. The agent sets it to the host it intercepted. The
  extension sets it to the page's host. It matters only for
  `unsanctioned_only`. With no header, the destination counts as
  unsanctioned, which is the strict choice.
- Portal: Guardrails, then **Source code protection**, with the settings above.

**C.**
- A GitHub connector set up next to the Okta and Entra sources (same routes and
  auth for discovery sources).
- `GET .../github/status` reports the last sync.
- Read-only GitHub calls; task 0 confirms each one and its required
  permission:
  - GitHub App installations on each org;
  - for orgs that use SAML SSO, the credential authorisations (personal
    tokens and OAuth apps).

## 5. Security & backward compatibility

- **All three parts are opt-in.** `github_restriction` is absent, and
  `source_code_protection` is absent or `enabled: false`, until an admin sets
  them. A policy saved before this change validates unchanged.
- **A changes what laptops intercept.** That only happens when the admin turns
  it on. The portal warns that GitHub traffic then goes through the agent,
  and that Macs need the reissued tenant root in their MDM profile, as with
  the copilot.com move.
  - Escape hatch: `enabled: false` takes the hosts out of the PAC file at the
    next policy sync.
  - The agent never screens or stores GitHub bodies. Only the header is
    added.
- **Header spoofing.** The agent overwrites any header the client sent.
  GitHub returns 400 on a duplicate header, so overwriting is required for
  correctness, not only for safety.
- **`X-Shield-Destination` is claimed by the client.** It can only relax
  enforcement when the host it names is in the tenant's sanctioned list. A
  user who forges it to name a sanctioned host is no worse off than when
  pasting into that sanctioned host. With no header, enforcement stays strict.
- **Archive safety:**
  - every limit is checked before data is read;
  - zip-bomb ratio cap of 100:1 per entry;
  - no paths are written to disk; entries are read in memory only;
  - nested archives are listed by name and not opened;
  - encrypted zips get the note "encrypted archive, content not screenable".

  With `source_code_protection` enabled and `block`, an encrypted or
  over-limit archive is blocked. Otherwise the existing fail-open note
  applies, unchanged.

  Escape hatch: `SHIELD_FILE_ARCHIVES=off` (data plane) restores today's
  filename-only behaviour for archives.
- **Adding code types to `_TEXTLIKE_EXTS`** changes which files get a content
  screen. The tenant's text policies then see content they could not see
  before, which may block files that passed. That counts as a behaviour change.
  - Flag: `SHIELD_FILE_MORE_CODE_TYPES`. It defaults to on, because the
    existing text guardrails decide what to do and nothing new blocks by
    itself.
  - Setting it to `off` restores the old list.
  - The migration note says so.

## 6. Packaging & deploy

- **No new dependencies.** `zipfile`, `tarfile` and `gzip` are in the standard
  library.
- **Data plane image:** `core/app.py` mounts `routes_classify`. Archive
  extraction lives in a new module, `core/file_archives.py`, imported only by
  `routes_classify`. The admin plane does not mount that router.
- **Admin plane:**
  - The guardrail's portal form and the Discovery sanction hook (which writes
    `sanctioned_destinations`) live in modules `admin_app.py` already imports.
  - If the sanction hook needs a new module, add it to the `Dockerfile.admin`
    allowlist, guarded by `tests/test_admin_dockerfile_imports.py`.
  - Part C's connector module must also be added to that allowlist.
- **Guardrail registry:** add `guardrails/input/source_code.py` and register it
  in `guardrails/registry.py`, as `keyword_blocklist` is registered.
- **Device agent:** the next free agent version at merge time. Release with
  the usual `device-agent-v*` tag.
- **Extension:**
  - add `X-Shield-Destination` on screen calls;
  - this needs an extension version bump and an `extension-v*` release;
  - laptops pick it up from `update.xml` with no reinstall.
- **Tenant root:**
  - turning A on changes `effective_ai_hosts`, so the existing reissue flow
    applies;
  - Macs need the new profile;
  - Windows laptops get the new root from the agent, as today. Task 0 confirms
    this.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| CA does not cover the GitHub hosts yet | The agent passes the connection through uninspected, so there is no header and personal accounts still work. This fails open for the restriction, because breaking GitHub for a whole company on a profile lag is worse. Posture reports `not_covered`, and the portal counts those laptops. |
| Wrong enterprise ID | GitHub answers 400, not 403. The agent logs "GitHub rejected the enterprise header (400): check the enterprise ID" once an hour. The portal shows the count from posture. |
| Enterprise access restrictions not turned on in GitHub | GitHub ignores the header. No harm, and nothing is enforced. The portal card says this must be turned on in GitHub. |
| A large git clone or push over HTTPS from an app that uses the proxy | Streamed both ways; nothing is buffered. Tested with a 200 MB pack. |
| WebSockets on github.com, or `*.githubusercontent.com` | Not in `header_hosts`; untouched, as GitHub documents. |
| Agent down, `fail_mode: block` | The PAC file sends GitHub hosts to a dead proxy, so GitHub becomes unreachable, the same as AI hosts. The portal warns before enabling. Header hosts follow `fail_mode` like the others. |
| Laptop off the corporate network | Still enforced: the agent travels with the laptop. This is the advantage over firewall-only injection. |
| Git CLI, `gh` CLI, SSH | Not covered (non-goal). Documented with the firewall alternative. |
| Archive with 10,000 files, a zip bomb, or nested zips | Stops at the limits. Screens what was read and adds a note. Blocks only if `source_code_protection` is `block` and the archive could not be fully read. |
| Encrypted zip | Note "encrypted archive"; blocked only under `source_code_protection: block`. |
| Archive over `SHIELD_FILE_MAX_BYTES` (10 MB) | Unchanged today: passes with a note. Under `source_code_protection: block`, it is blocked when the filename ends in an archive extension. |
| Text with a GitHub URL to a listed org in prose ("see github.com/acme-corp/docs") | Matches, so this can be a false positive. The admin starts on `warn`. The portal help text says this. |
| No `X-Shield-Destination` (an older extension or a third-party client) | Treated as unsanctioned (strict). |
| Redis down | No new Redis reads on the guard path. Config comes from the already-loaded tenant config. |

## 8. Test plan (Definition of Done)

**A.**
- `device_policy` validation:
  - 0, 1, 20 and 21 IDs;
  - bad characters;
  - duplicates removed;
  - field absent means unchanged.
- `effective_ai_hosts` adds the three hosts only when enabled.
  `header_hosts` is separate from `ai_hosts`.
- Agent proxy unit tests with mitmproxy test flows:
  - the header is set on all three host patterns;
  - a client-sent header is overwritten, never duplicated;
  - streaming is on;
  - `request()` never calls Shield for header hosts;
  - an uncovered host passes through and posture reports `not_covered`;
  - a GitHub 403 produces a note, and a 400 produces the config warning.
- Live check (task 0 and task 2): on one Mac with a test EMU enterprise,
  confirm all of these:
  - a personal account gets GitHub's 403 page;
  - the EMU account works in Chrome, Edge, VS Code and GitHub Desktop;
  - `business.proxy_security_header_unsatisfied` appears in the enterprise
    audit log.

**B.**
- Archive extraction:
  - zip, tar and tar.gz;
  - `.git/config` remotes surfaced;
  - each limit (entries, total, per entry, ratio);
  - encrypted zip;
  - nested archive listed, not opened;
  - path traversal names (`../x`) read as names only;
  - nothing written to disk.
- `source_code_protection`:
  - org remote, a marker, and `block_any_repo_archive`;
  - `unsanctioned_only` with a sanctioned, an unsanctioned and a missing
    destination;
  - `warn` vs `block`;
  - disabled means no effect.
- Flags: `SHIELD_FILE_ARCHIVES=off` and `SHIELD_FILE_MORE_CODE_TYPES=off`
  restore the old behaviour.
- Regression guards:
  - Discovery's sanction action writes `sanctioned_destinations`;
  - unsanctioning removes it.
- Latency: a 10 MB zip of 2000 small files screens in under 1 s of
  extraction on CI hardware. Record the number; don't quote it to customers.

**C.**
- Connector unit tests with recorded GitHub responses.
- Pagination and permission errors.
- Inventory entries are deduplicated by app ID.

**All parts:**
- Full suite green in a clean venv (`python -m pytest tests -q`).
- Node extension tests.
- CI `pytest` gate.

## Tasks (one PR each, in order)

0. **Verify before building (no code).**
   - With a GitHub EMU test enterprise:
     - confirm the header form (ID vs slug) and the three hosts;
     - confirm GitHub's 403 and 400 behaviour;
     - check that Chrome, Edge, VS Code and GitHub Desktop on macOS and
       Windows use the system proxy.
   - Confirm the GitHub API calls and permissions for C.
   - Confirm that Windows laptops pick up a reissued root without MDM.
   - Needs a GitHub Enterprise Cloud EMU enterprise we can test with.
1. **A, server side:** the `github_restriction` policy field, validation,
   `effective_ai_hosts` and `header_hosts`, and the portal card with the
   prerequisites text. Admin plane only.
2. **A, agent:**
   - header injection, overwrite and streaming;
   - the early return in `request()`;
   - posture and log notes;
   - agent release.
3. **B1:**
   - archive extraction in `core/file_archives.py` with every limit;
   - more code types;
   - both flags.
   - Data plane.
4. **B2:**
   - the `source_code_protection` guardrail and its registration;
   - `X-Shield-Destination` on the data plane;
   - the portal form;
   - Discovery writes `sanctioned_ai_hosts`.
5. **B3, extension:** the extension, device agent and ICAP adapter already
   send `X-Shield-Destination`, so nothing is needed for it (found while
   building).

   What this task ships instead (extension 1.6.11): an archive over the 10 MB
   cap is never read or sent. The extension posts its name with an empty body
   and `X-Shield-Upload-Size`.
   - With source code protection on, Shield judges it: blocked under
     `block`.
   - Otherwise Shield answers 413 and the archive goes unscreened, as
     before.

   The device agent (0.8.7) does the same for uploads it reads (ChatGPT and
   Claude in the browser and desktop apps): an archive over 10 MB goes to
   Shield as name and size instead of being sent unscreened. Other files over
   the cap are unchanged, and no exception request is offered for such an
   archive (approving it would mean sending bytes Shield never read).
6. **C (optional):** the GitHub discovery source.
7. **Docs:**
   - a SecOps page, "Company-only GitHub accounts", with prerequisites,
     setup, what is and is not covered (SSH, CLI, Codespaces) and the
     firewall alternative;
   - a POC script for both test cases.

   No em dashes.

## Invariant checklist

- Off the hot path:
  - A adds no Shield call;
  - B adds bounded CPU work in a thread and no Redis read;
  - C is admin plane only.
- Two planes: as in the table in section 2.
- `Dockerfile.admin`: any new admin import is added (tasks 4 and 6).
- Dependencies: none new.
- Secure by default, non-breaking:
  - every part is opt-in;
  - code types use a flag that defaults on, with an off switch and a
    migration note;
  - archives use `SHIELD_FILE_ARCHIVES=off`.
- Self-contained PRs: each task carries its own tests, docs lines and
  Dockerfile changes.

## Sources

- [GitHub: Restricting access to GitHub.com using a corporate proxy](https://docs.github.com/en/enterprise-cloud@latest/admin/configuring-settings/hardening-security-for-your-enterprise/restricting-access-to-githubcom-using-a-corporate-proxy)
- [GitHub changelog: multiple enterprises (up to 20 IDs)](https://github.blog/changelog/2025-10-06-enterprise-access-restrictions-now-supports-multiple-enterprises/)
- [GitHub changelog: generally available](https://github.blog/changelog/2025-09-15-enterprise-access-restrictions-with-corporate-proxies-is-now-generally-available/)

## Amendment 1: part C design (2026-12-08, before task 6)

Status: DRAFT, awaiting approval. It replaces the thin part C above with a
design that builds on the identity-provider discovery source (PR #588,
`docs/specs/discovery-idp-source.md`), which task 6 lands on.

### Task 0 for C: what GitHub's REST docs say

| Read | Endpoint | Who may call it |
|---|---|---|
| Apps installed on an org | `GET /orgs/{org}/installations` | Org owner; classic tokens need `admin:read`. The docs do not say whether a GitHub App installation token may call it. **(V1)** |
| SAML SSO credential authorisations (per member: PATs, SSH keys, OAuth app tokens, GitHub App tokens) | `GET /orgs/{org}/credential-authorizations` | Org owner; classic tokens need `read:org`. |
| Fine-grained PAT grants on the org | `GET /orgs/{org}/personal-access-tokens` | GitHub Apps only. |
| OAuth apps the org approved | none | No REST endpoint exists. |
| One app's public profile | `GET /apps/{app_slug}` | Any token. Gives `name`, `owner`, `external_url`, `description`. |

No single credential reads all of it, and the spec's "GitHub App installation
in the MCP credential store" does not match #588, which keeps every source's
credential in the secret vault.

### Design

- **One new connector, `github`,** in `core/discovery/idp.py`
  `CONNECTORS`, using #588's source records, poller, lock, status, error
  events, routes and portal card unchanged. `IDPS` gains `"github"`.
- **Credential: a GitHub App the customer creates** in their org, with
  organisation permission **Administration: read** only (V1). The private
  key (PEM) is sealed in the vault under `idp:{source_id}`, bound to the API
  host, as Okta's key is. The source record holds `github_org`, the App's
  `client_id` (or app ID) and an optional `api_url`.
  - Token: a 9-minute RS256 JWT (`iss` = client ID, `iat` 60 s in the past),
    then `GET /orgs/{org}/installation` to find the installation and
    `POST /app/installations/{id}/access_tokens` for a 1-hour token. **(V2:
    JWT claims, as the JWT docs page could not be read.)**
  - `api_url` is `https://api.github.com` by default. The only other value
    accepted is `https://api.<sub>.ghe.com` (GitHub Enterprise Cloud with
    data residency). Nothing else, so a source cannot point the poller at an
    arbitrary host.
- **What it reads:** the org's app installations (`app_slug`, `app_id`,
  `permissions`, `repository_selection`, `created_at`, `suspended_at`), then
  `GET /apps/{app_slug}` once per app for its name, owner and
  `external_url`. At most 1,000 installations per org.
- **Into the AI inventory:** one `idp_app` observation per installation,
  `idp: "github"`, `app_id` = the slug, `hosts` = the `external_url` host.
  #588's `resolve()` matches it to a catalog AI app by the catalog's new
  `github:<slug>` `idp_app_ids` values or by host; anything else is dropped,
  as for Okta and Entra. Catalog slugs are left empty until verified, as #588
  did.
- **Grant record:** `consent: "admin"` (an owner installed it),
  `scopes` = `["contents:read", "pull_requests:write", ...]` from
  `permissions`, `repository_selection` (`all` or `selected`), no user
  counts. `graph.py` maps `contents`, `pull_requests`, `workflows` and
  `secrets` to new hints `code`, `code`, `ci` and `secrets`, and marks
  `:write` as write access.
- **Portal:** the Identity providers card gets **Connect GitHub**, listing the
  one permission and how to create the App (name, permission, generate a
  private key, install it on the org). The details table shows "Installed on
  GitHub org acme-corp, all repositories" and the permissions.
- **Not in this task:** SAML credential authorisations (need an org owner's
  token, a second credential type) and fine-grained PAT grants (they name
  people's tokens, not AI apps). Both are possible follow-ups. OAuth apps
  cannot be listed by any API.

### Planes, compatibility, failures

- Admin plane only (the #588 poller thread). Nothing on the guard path.
  `Dockerfile.admin` needs no new module: the connector lives in
  `core/discovery/idp.py`, already listed by #588. No new dependency: PyJWT
  with RS256 is already used for Okta.
- Opt-in: nothing runs until an admin connects a GitHub source.
  `SHIELD_DISCOVERY_IDP=off` stops it with the others.
- The connection test (on create) mints the token and lists installations;
  a 403 there gives `permission: grant the App "Administration: read" on the
  organisation`. A suspended or uninstalled App gives `token`. GitHub's
  secondary rate limit (403 or 429 with `retry-after`) waits within #588's
  per-source budget, then reports `rate_limited`.

### Tests

Recorded GitHub responses through #588's transport stub: JWT and token flow,
installation lookup, pagination (`Link` header), `/apps/{slug}` caching per
poll, a match by host and by `idp_app_ids`, an unmatched app dropped, 403,
404 on the installation, a suspended app, `api_url` validation (only
`api.github.com` and `api.<sub>.ghe.com`), the permission-to-hint map, and
the portal card (escaping). Full suite in a clean venv.

### Task 6, split

- **6a:** the connector, source validation for `github`, catalog and graph
  changes, tests. Admin plane.
- **6b:** the portal card and details table, and a "Connect GitHub" section
  in `docs/discovery-identity-providers.md`.
- Live check (V1, V2) on a real org before customers use it: create the App,
  connect, confirm installations are listed.

Both land after #588 merges.
