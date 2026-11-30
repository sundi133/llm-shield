---
title: "Spec: AI discovery, running tools, MCP resource graph and device posture"
layout: default
nav_exclude: true
permalink: /specs/discovery-running-mcp-graph-posture/
description: Extends AI discovery with which AI tools are actually running and by whom, what each discovered MCP server gives access to (an agent to MCP server to resource graph), and a device security posture snapshot from the device agent.
---

# Spec: AI discovery, running tools, MCP resource graph and device posture

> Status: **APPROVED and built** (tasks 1 to 4; see "As built" at the end).
> Branch `feat/discovery-running-tools`.
> Builds on: `docs/specs/ai-discovery.md` (approved and built),
> `docs/specs/device-dlp-agent.md` (the device agent).
> Related: `docs/specs/agent-os-events.md` (approved; per-event process
> telemetry for agent trees). This spec does not overlap it: it reports a daily
> "this catalog tool ran here" fact, not events.
> Origin: four pieces of the Go detector in `sundi133/nexus-agent`
> (`internal/detector`, `internal/platform`) that Shield's Python collector
> does not have. One of the four, per-project Claude Code MCP servers
> (`~/.claude.json` `projects.<path>.mcpServers`), is **already built**
> (`discovery._servers_from`, covered in `tests/test_ai_discovery_device.py`)
> and is not part of this spec.

## 1. Problem & outcome

The inventory answers "what AI is installed here". Three questions it cannot
answer yet:

| Gap | Today | Why it matters |
|---|---|---|
| **Is it used?** | The collector sees bundles, executables, extensions, binaries on `PATH` and open ports. An app installed a year ago and never opened looks the same as one in daily use. | Review effort goes to tools people actually run. "Unsanctioned and running" is the alert worth sending. |
| **What can the MCP servers reach?** | An entry holds the server name, command base name, package and host. Nothing says that `@modelcontextprotocol/server-postgres` reaches a database, or which client uses it. | The risk of an MCP server is the resource behind it. Security teams ask "which AI agents can touch our databases or GitHub". |
| **Is the laptop itself sound?** | The device record holds agent health, not the laptop's security state. | Policies and reviews need "managed and encrypted" before trusting an AI tool on a device. |

**Outcome**

1. **Running.** Inventory entries show which devices (and OS users) ran the
   tool in the last 24 hours, with `last_running`. The portal's inventory can
   filter on "running".
2. **MCP resource graph.** Each MCP server entry carries `resource_hints`
   (for example `database:postgres`, `github`, `filesystem`), and the
   inventory exposes the edges client to MCP server to resource for the tenant.
3. **Device posture.** Each device record shows five checks (disk encryption,
   firewall, OS protection, app control, antivirus) as `pass`, `fail` or
   `unknown`, with when they were collected.

Observable success: on a Mac with Cursor open and a Postgres MCP server in
`~/.cursor/mcp.json`, the tenant sees Cursor as running on that device with
the OS user, an edge `catalog:cursor -> mcp:<id> -> database:postgres`, and the
device's FileVault state.

**Non-goals**

- Process events, command lines or process trees (that is
  `agent-os-events.md`).
- Blocking or killing processes.
- Reading MCP server arguments or env values. Resource hints use only the
  fields the device already reports (section 5).
- Posture remediation, compliance scoring or policy conditions on posture.
  This spec records posture; using it in decisions is a later spec.
- Linux posture. The device agent ships for macOS and Windows; the collector
  returns no posture on other systems.
- New dependencies on the laptop (no `psutil`; standard library and OS tools).

## 2. Plane & latency contract

- **Laptop:** collection runs on the agent's existing heartbeat thread, at most
  hourly (running) and at most daily (posture). Nothing on the prompt, proxy or
  hook path waits on it.
- **Data plane:** the existing `POST /v1/devices/heartbeat` (device key). Two
  optional heartbeat fields: `ai_inventory` observations of a new kind
  `process`, and `posture`. Both are recorded after validation; neither can fail
  the heartbeat.
- **Admin plane:** one new read route for the graph; the existing inventory and
  device list routes return the new fields.
- **Guard path untouched:** `/guardrails/*`, `cap/mint`, `tools/call` and the
  hook route are not changed. Off hot path, no guarded-traffic impact.

## 3. Data model

### 3.1 Catalog (`core/discovery/catalog.py`)

New optional entry field `process_names`: exact process names (case-sensitive,
`.exe` stripped on Windows) that mean "this tool is running". `_e()` gains a
`process_names=()` parameter. `device_bundle()` adds a `processes` list to the
bundle catalog, the same way it carries `binaries`.

Matching uses `process_names`, plus the entry's `binaries`, plus the base names
of its Windows `app_ids` (`Claude.exe` -> `Claude`). The explicit field is
needed where the process name is neither (for example Cursor's macOS process
`Cursor`). Matching is **case-sensitive**: `Claude` (Claude Desktop) and
`claude` (Claude Code) are different products, a collision the Go detector hit
in practice.

### 3.2 Observation (device to server)

New observation kind `process`, added to `inventory.OBS_KINDS`:

```json
{"kind": "process", "process": "Cursor", "users": ["ana"]}
```

- `process`: a catalog process name only. The collector never reports a
  process name that is not in the catalog.
- `users`: OS users that ran it in the window, at most 10, each at most 64
  characters. Subject to `SHIELD_DISCOVERY_HASH_USERS` like other user
  identifiers.
- The window is 24 hours: the collector keeps the set of catalog processes seen
  since the start of the current UTC day and reports the set. The set grows
  during a day and resets at midnight, so the inventory digest changes at most
  a few times a day and does not churn with every open and close.

### 3.3 Inventory (`core/discovery/inventory.py`)

`resolve()` maps a `process` observation to `catalog:{id}` through the catalog
(no new entry kinds; an unmatched process is dropped).

| Key | Shape | Notes |
|---|---|---|
| `discovery_running:{tenant}:{entry_id}` | HASH `{subject}` -> last seen running (epoch s) | New. Subjects `device:<name>` and `user:<id>`. At most 1,000 subjects per entry. TTL 90 days, as `discovery_seen` |
| entry `last_running` | int, epoch s | New field on the existing entry JSON |
| entry `running` | `{device: n, user: n}` counts over the last 24 hours | Recomputed on update, like `subjects` |
| entry `signals.mcp.resource_hints` | list of strings, at most 10 | New, MCP server entries only (3.4) |

Tenant scoping is unchanged: every key carries the tenant from the device key.

### 3.4 Resource hints and the graph (`core/discovery/graph.py`, new)

`resource_hints(mcp: dict) -> list[str]` matches a fixed keyword table against
`server_name`, `command`, `package` and `host` only. Examples:

| Keyword (token) | Hint |
|---|---|
| `github`, `gitlab`, `bitbucket` | `github`, `gitlab`, `bitbucket` |
| `postgres`, `supabase`, `neon` / `mysql`, `mariadb` / `sqlite` / `mongo` / `redis` / `snowflake` / `bigquery` / `clickhouse` | `database:<engine>` |
| `filesystem` | `filesystem` |
| `slack`, `jira`, `confluence`, `atlassian`, `linear`, `notion`, `gdrive`, `gmail`, `salesforce`, `stripe`, `sentry` | the service name |
| `aws`, `gcp`, `azure` / `kubernetes`, `k8s` / `docker` | `cloud:<provider>` / `kubernetes` / `docker` |
| `puppeteer`, `playwright`, `browser` | `browser` |
| `shell`, `terminal` | `shell` |

Matching is on tokens split at `/ @ - _ . :`, not substrings, so `laws` is
not `aws`. Hints are computed on the server at `record()` time and stored on
the entry. Computing them on the server means no agent change and they also
apply to MCP servers from the code scan.

The graph is derived on read, not stored:

```json
{"edges": [
  {"from": "catalog:cursor", "to": "mcp:3f2a...", "relation": "uses_mcp", "devices": 4},
  {"from": "mcp:3f2a...", "to": "resource:database:postgres", "relation": "accesses"}
]}
```

`uses_mcp` comes from `signals.mcp.client` (the collector already reports the
client: `claude-code`, `cursor`, `vscode`, `windsurf`, `codex`, ...), mapped to a
catalog id by a fixed table in `graph.py`; unmapped clients appear as
`client:<name>`.

### 3.5 Device posture (`core/dlp/devices.py`)

Heartbeat field, optional:

```json
"posture": {"collected_at_s_ago": 1200,
            "checks": [{"id": "disk_encryption", "status": "pass"},
                       {"id": "firewall", "status": "fail"}]}
```

- `id`: one of `disk_encryption`, `firewall`, `os_protection`, `app_control`,
  `antivirus`. Others are dropped.
- `status`: `pass`, `fail` or `unknown`. No free-text detail is sent (OS tool
  output can name volumes and users).
- Stored in the device's `seen` record as `posture: {at, checks}`, `at`
  computed on the server from `collected_at_s_ago` like `agent_started_at`.
  Invalid values are dropped, never a reason to refuse the heartbeat.

| Check | macOS | Windows |
|---|---|---|
| `disk_encryption` | `fdesetup status` | `manage-bde -status %SystemDrive%` |
| `firewall` | `socketfilterfw --getglobalstate` | `netsh advfirewall show allprofiles state` (all profiles on) |
| `os_protection` | `csrutil status` (SIP) | registry `EnableLUA` = 1 (UAC) |
| `app_control` | `spctl --status` (Gatekeeper) | `unknown` in v1 |
| `antivirus` | XProtect bundle present | `Get-MpComputerStatus` antivirus and real-time on |

Every command runs through the agent's existing `platform.run` with a timeout,
never through a shell.

## 4. API / interface

| Route | Plane | Change |
|---|---|---|
| `POST /v1/devices/heartbeat` | data, device key | Accepts `process` observations in `ai_inventory` and the `posture` field |
| `GET /v1/tenant/me/discovery/inventory` | admin | Entries carry `running`, `last_running`; MCP entries carry `resource_hints`. New query filter `running=true` (ran in the last 24 hours) |
| `GET /v1/tenant/me/discovery/inventory/{entry_id}` | admin | Adds running subjects (paged, like `subjects`) |
| `GET /v1/tenant/me/discovery/graph?resource=&client=` | admin, **new**, read | `{edges: [...]}` from 3.4, at most 2,000 edges, tenant from the portal session or tenant key as the other discovery routes |
| `GET /v1/tenant/me/devices` | admin | Each device carries `posture` when reported |

Device policy (`core/discovery/policy.py`, the existing `discovery` section)
gains two optional booleans, both default `false`:

```json
"discovery": {"enabled": true, "running": true, "posture": true, "blocked_hosts": []}
```

`running` needs `enabled`. `posture` is independent of `enabled` (it is not AI
inventory) but lives in the same section to avoid another policy block.

Portal (`static/tenant.html`): a "Running" column and filter on the inventory;
resource hints as chips on MCP entries; posture as five icons on the device
list. The graph view itself is a later task; the route is enough for the API
and export.

## 5. Security & backward compatibility

- **Defaults.** Both new collectors are off until the tenant sets
  `discovery.running` or `discovery.posture`. Policies without them keep their
  hash (fields stored only when `true`). No existing behavior changes.
- **Privacy.**
  - Running: only catalog process names leave the laptop, never a process list,
    path, command line, PID or parent. OS user names follow the existing
    `SHIELD_DISCOVERY_HASH_USERS` rule.
  - Resource hints: computed from fields already sent. The collector still
    never reads MCP `args` or `env` into a report. Trade-off accepted: a server
    whose resource shows only in its arguments (for example a connection
    string) gets no hint.
  - Posture: status values only, no tool output.
- **Spoofing.** As today, device observations and posture are trusted only
  from an enrolled device key, attributed to that device. A device can claim to
  be encrypted when it is not; posture is reported, not attested. The spec says
  so in the portal tooltip.
- **Older agents** send neither field; older servers ignore unknown heartbeat
  fields (`devices.heartbeat` already does) and drop unknown observation kinds
  (`record()` counts them as dropped). Either can be upgraded first.

## 6. Packaging & deploy

- New module `core/discovery/graph.py`. `Dockerfile.admin` already copies
  `core/discovery/` as a directory, so no Dockerfile change; the import test
  (`tests/test_admin_dockerfile_imports.py`) guards it.
- No new pip dependencies, server or laptop. The laptop uses `ps` (macOS),
  `tasklist` (Windows) and the OS tools in 3.5.
- Device agent: new release through the existing kit flow;
  `_version.py` and `core/dlp/kits.py DEFAULT_AGENT_VERSION` bumped together.
- No env flags beyond the existing `SHIELD_DISCOVERY_HASH_USERS`.
- Rebuild: data plane image (heartbeat), admin image (routes, portal), device
  agent installers.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| `ps` / `tasklist` missing, slow or failing | Running set unchanged for this pass; inventory still sent; no error to the server |
| A posture command needs privileges the agent lacks, or times out | That check is `unknown` |
| Localized Windows output (`netsh`, `manage-bde`) | Parsers match the English tokens; anything else is `unknown`, never `fail` |
| Process name shared by an unrelated program (for example `code`) | Only names in the catalog count, case-sensitive; generic names are left out of `process_names` |
| More than 10 users ran a tool | First 10 sorted, the rest dropped |
| Day boundary while the agent sleeps | The set resets at the first collection after midnight UTC |
| Redis down | As today: the heartbeat records what it can; inventory recording fails silently and logs |
| MCP server with no hint | `resource_hints: []`; still in the graph with a `uses_mcp` edge |
| Client name not in the mapping | Edge from `client:<name>` |
| Huge tenants | Graph capped at 2,000 edges, sorted by device count, with `truncated: true` |

Fail-open: none of this decides anything, so every failure means less data,
never a blocked prompt or heartbeat.

## 8. Test plan (Definition of Done)

1. Catalog: `process_names` in `_e()` and the bundle; matching includes
   binaries and Windows `app_ids` base names; **`Claude` vs `claude` resolve to
   different entries**; `.exe` stripped; case-sensitive.
2. Collector, running: on fixture `ps` and `tasklist` output, reports only
   catalog names, with users; never a non-catalog process, path or PID; the
   daily set grows and resets at midnight; failing tool keeps the set; off
   unless `discovery.running`.
3. Inventory: `process` observations resolve to catalog entries, write running
   subjects with TTL and caps, set `last_running` and `running` counts; unknown
   process dropped; `running=true` filter.
4. Resource hints: each table row; token matching (`laws` is not `aws`,
   `pg-mcp` alone is no hint); at most 10; computed for device and repo-scan
   MCP entries.
5. Graph route: edges for client mapping, unmapped client, no-hint server,
   cap and `truncated`, tenant isolation, portal auth.
6. Posture, collector: fixture outputs for each check on macOS and Windows,
   including localized and error output giving `unknown`; no detail text sent;
   at most daily; off unless `discovery.posture`.
7. Posture, server: valid checks stored with server-side `at`; unknown ids and
   statuses dropped; bad shapes never fail the heartbeat; shown on the device
   list.
8. Policy: `running` and `posture` validation; stored only when true (policy
   hash unchanged for existing tenants).
9. Regression: an agent without the new fields and a server without them
   interoperate (old-shape heartbeats and observations).
10. Full suite green in a clean venv (`python -m pytest tests -q`); CI `pytest`
    gate passes.

## Tasks (one branch, one PR, one commit per task)

1. **Running AI tools.** Catalog `process_names` and bundle; collector
   (`ps` / `tasklist`, daily set, policy switch); `process` observation;
   inventory running subjects, `last_running`, filter. Tests 1 to 3, 8, 9.
2. **MCP resource graph.** `core/discovery/graph.py` (hints, client mapping,
   edges), hints stored on record, `GET /discovery/graph`, portal chips.
   Tests 4, 5.
3. **Device posture.** Collector checks for macOS and Windows, heartbeat field,
   `seen.posture`, device list, portal icons, policy switch. Tests 6 to 8.
4. **Release.** Agent version bump, kit, docs (`ai-discovery.md` cross-link,
   device agent README). Full suite in a clean venv.

## As built (task 1)

- **Sampling.** The process list is sampled every 5 minutes (when the
  heartbeat asks for the inventory), not hourly, so a tool used for ten minutes
  still counts. What is reported is still the daily set, so the digest and the
  heartbeat payload change only when a new tool or user appears that day.
- **CLI agents under node.** On macOS, a `node`, `bun` or `deno` process is
  matched by the script it runs: its name (`/opt/homebrew/bin/gemini`) or the
  npm package it sits in (`node_modules/@qwen-code/qwen-code/...`), matched
  against the bundle's `processes[].npm` (agent entries only; `npm:ollama` is a
  client SDK). The arguments are read on the laptop only to match. On Windows,
  `tasklist` gives image names only, so CLI agents that run as `node.exe` are
  not seen as running in v1 (their native binaries, such as `claude.exe`, are).
- **Generic names.** `catalog.GENERIC_PROCESS_NAMES` (`q`, `chat`, `node`,
  `python`, ...) never count as running, though they still match as installed
  binaries or apps.
- **Policy.** `discovery.running: true` without `discovery.enabled` is refused.
- **Catalog version** 2026.11.1; `packages/shield-mcp/.../ai_signals.py`
  regenerated (version only).
- **Portal.** A "Ran in the last day" filter and summary card, a `running`
  badge on entries, and the devices and users that ran it in the details.
- **Suite.** 63 failures in this environment, 62 of them identical on `main`
  (MCP OAuth, hook-script and plugin tests that need network or shell tools
  here); the 63rd was the signals version, fixed.

## As built (task 2)

- **Clients.** An MCP server entry has one identity across clients (its host,
  or command and package), and `signals.mcp.client` kept only the last client
  that reported it. Task 2 adds `signals.mcp.clients`, every client seen (at
  most 10), so the graph shows that Cursor and Claude Code both use the same
  server. Entries recorded before this fall back to `client`.
- **Hints** are stored on `record()` and, for entries recorded before task 2,
  computed when the graph is read. `vscode` maps to `catalog:github-copilot`
  (Copilot agent mode reads VS Code's `mcp.json`).
- **Graph response** carries `nodes` (name and kind for each id) besides
  `edges` and `truncated`, so a client can label the graph without reading
  every entry. `resource=database` matches every `database:*` hint; `client=`
  takes a client name (`cursor`) or a node id (`catalog:cursor`).
- **Portal.** Hint chips on MCP server rows; "Reaches" and "Used by" in the
  details. The graph view itself remains a later task.
- `tests/test_ai_discovery.py::test_mcp_servers_keep_no_secrets_or_arguments`
  now expects the two derived fields; its no-secret assertions are unchanged.

## As built (task 3)

- **Sending.** The agent collects the five checks at most once a day and sends
  the cached snapshot with every heartbeat, with `collected_at_s_ago`. The
  device's `seen` record is rewritten on each heartbeat, so this keeps the
  latest posture on it without a separate store; when the policy switch is
  turned off, posture stops being sent and drops off the device list.
- **Windows antivirus** passes when Defender's antivirus and real-time
  protection are on, or when Windows Security Center lists another product
  whose scanner state is on (a third-party antivirus turns Defender off; that
  is not a failure). On Windows Server, which has no Security Center, a
  Defender that is off reads `fail`, and no Defender reads `unknown`.
- **macOS antivirus** is `pass` when XProtect is present and `unknown`, not
  `fail`, when it is not.
- **Server.** `_posture_state` keeps known check ids with known statuses (the
  first of a duplicate id wins); an age outside 0 to 30 days counts as now.
  Nothing about posture can refuse a heartbeat.
- **Portal.** A Posture column on the device list: "N/5 pass" or "N failing",
  with each check and the collection time in the tooltip, which also says the
  agent reports posture and nothing attests it.
- **Policy.** `discovery.posture` does not need `discovery.enabled`; the bundle
  carries the switch without the AI catalog.
- **Suite.** 62 failures in this environment, exactly the set that fails on
  `main`; no new ones.

## As built (task 4)

- Device agent version 0.3.0 (`_version.py` and `core/dlp/kits.py
  DEFAULT_AGENT_VERSION`, kept equal by the existing test). After merge, tag
  `device-agent-v0.3.0` on main so the release workflow builds the installers
  (`packages/votal-device-agent/README.md`, Releasing). Until that release
  exists, new rollout kits default to a version with no published installers.
- The device agent README lists the AI inventory and posture collectors and
  their policy switches; `docs/specs/ai-discovery.md` links here.
