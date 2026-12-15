---
title: "Spec: Overview redesign"
layout: default
nav_exclude: true
permalink: /specs/overview-redesign/
description: "Rebuild the tenant portal Overview around what needs action: an attention grid, range-aware numbers, blocks over time from blocked rows, AI inventory and device health, with no new endpoint."
---

# Spec: Overview redesign

Status: approved 2026-12-14 ("write the spec and build it"), from the mockup
reviewed against Bank Co's live numbers.

## 1. Problem & outcome

The Overview is the page every admin lands on (`/tenant#page/overview`). On a
real tenant (bankco, 2026-12-14) it:

- shows **Blocked 9** next to **Top Triggered Guardrails: "No guardrails
  triggered yet"**. The guardrail card counts failed checks in the latest 200
  rows of *all* traffic, so blocks older than the 200 newest passes never
  reach it. The two cards contradict each other.
- leaves out what most needs action: 77 of 86 discovered AI assets are
  ungoverned and 2 of 3 devices have stopped reporting. Neither is on the page.
- spends two of seven tiles on the tenant id and plan (the sidebar already
  shows both) and one on "Active Agents 0", which counts only keys that were
  registered on the tenant record and reads as "no agents" next to 22 shadow
  agents.
- lists the last five messages of any status as "Recent activity", which on a
  busy tenant is five passes and says nothing.

Outcome: one page that answers, in order, *what needs me*, *how much traffic
and how much was stopped*, *what stopped it and when*, and *what AI and which
devices we have*, with every number linking to the page where it is fixed.

### Layout (top to bottom)

1. **Header**: tenant name, plan and guardrail count in one line; range as a
   segmented control (24h, 7d, 14d, 30d); a Refresh button.
2. **First run** card (unchanged; self-serve trial with no keys).
3. **Needs attention**: a grid of tiles, worst first. Each has a count, a
   one-line label and the button that opens the fixing page.
   | Tile | Source | Opens |
   |---|---|---|
   | Agent controls not enforcing (`off/total`) | `/v1/tenant/me/posture` | Input & Output Guardrails (`policies`) |
   | Shadow agents | `/v1/governance/agents` `shadow_count` | Agent Registry |
   | AI assets ungoverned (of N found) | `/v1/tenant/me/discovery/inventory?limit=1` `summary` | AI Inventory |
   | Agents with no owner | `/v1/governance/agents/unowned` | Governance |
   | Devices not reporting (of N) | `/v1/tenant/me/devices?limit=1` `summary.stale` | Endpoint DLP |
   | Component drift / no baseline | `/v1/tenant/me/aibom/drift` | AI Bill of Materials |
   | Unused grants | diffed from the governance response | Governance |

   Tiles with a count above zero sort first (red: controls off, shadow agents;
   amber: the rest; grey: unused grants), clean tiles last and dimmed. The rule
   from the old Findings card holds: a check that could not run shows `--`
   and the reason, never `0`. A source the tenant has not set up (404 on
   inventory or devices) drops its tile instead of showing an error.
4. **Numbers for the range**: requests screened, blocked (with block rate),
   tool calls (with blocked tool calls), exceptions pending (with approved
   and denied), daily quota used today (requests today of the daily limit).
   Each opens the page behind it.
5. **Blocks over time** (bars per day; per hour for 24h) and **What blocked**
   (guardrails that failed on blocked requests). Both come from one read of
   blocked requests only, so they always agree with the Blocked number. If the
   range holds more than 200 blocks the cards say they show the latest 200.
6. **AI in use** (assets by kind, governed vs ungoverned bar, new this week)
   and **Endpoints** (devices, reporting vs stale bar, fleets).
7. **Recent blocks** (when, guardrail, where: source plus host or agent) and
   **Guardrails on** (input and output chips).
8. **Tool activity**, only when the range has tool calls.

### Nothing lost

Every view on the old Overview is still on the page:

| Old | Now |
|---|---|
| Welcome title, session badge, first-run card | Unchanged |
| Range select (24h, 7d, 14d, 30d) | Segmented control, same ranges |
| Findings: shadow, unowned, unused grants, drift, controls off | Needs attention tiles, plus AI inventory and devices |
| Tenant ID tile | Header line ("Tenant bankco") |
| Plan tile | Header line and the sidebar badge |
| Requests, Blocked, Tool calls, Block rate tiles | Numbers row (block rate under Blocked) |
| Active Agents (registered) | Line under AI in use |
| Top Triggered Guardrails | What blocked (from blocked rows) plus "Flagged, not blocked" (warn, redact, mask, monitor counts and their guardrails) |
| Tool Activity | Tool activity card, shown when the range has tool calls |
| Recent Activity (time, agent, message, status, tools, latency) | Recent card, "All activity" view; "Blocks" is the default view |
| Active Guardrails chips | Guardrails on, split input and output |

Non-goals: a requests-per-day line (needs ClickHouse time series; tenants on
Redis telemetry get 422 from `/analytics/timeseries`), any new endpoint, any
change to another page, saving the chosen range.

## 2. Plane & latency contract

Admin plane only: `static/tenant.html`. Off hot path, no guarded-traffic
impact. The page reads existing admin GET endpoints; nothing under
`/guardrails/*`, `cap/mint` or `tools/call`.

Read cost per Overview load: the old Overview code made 6 requests; the new
one makes 10 (adds blocked-only telemetry, devices `limit=1`, inventory
`limit=1`, exception counts). All four are already made by other portal pages, are
tenant-scoped and return summaries the server already keeps.

## 3. Data model

None. No Redis keys, no new stored state.

## 4. API / interface

No new or changed endpoints. Reads:

- `GET /v1/tenant/me/telemetry?limit=200&since=` (summary + tool activity)
- `GET /v1/tenant/me/telemetry?limit=200&status=block&since=` (blocks)
- `GET /v1/tenant/me/usage`, `/v1/tenant/me/posture`
- `GET /v1/governance/agents`, `/v1/governance/agents/unowned`
- `GET /v1/tenant/me/aibom/drift`
- `GET /v1/tenant/me/discovery/inventory?limit=1`
- `GET /v1/tenant/me/devices?limit=1`
- `GET /v1/tenant/me/exceptions/counts`

All with the portal's `X-API-Key`, as today.

## 5. Security & backward compatibility

- Visual change to one page; no default or behaviour changes elsewhere. No
  flag: the old layout had no settings to preserve.
- Every value from an API that reaches HTML goes through `_esc()` (names,
  guardrail ids, fleet names, sources, hosts) or `Number()` (counts). Tab
  names on buttons are literals.
- Element ids other code or tests use are kept: `welcome-title`,
  `session-badge`, `first-run-card`, `first-run-sub`, `overview-findings-card`,
  `overview-findings`, `overview-stats`, `overview-policies`,
  `overview-tool-activity`.
- A late response from a previous range must not overwrite the current one: a
  load counter drops stale results.

## 6. Packaging & deploy

No Python changes, no imports, no dependencies, no Dockerfile change. Ships
with the next admin image (`Dockerfile.admin` already copies
`static/tenant.html`).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| One finding source fails | That tile shows `--` and the error; others render |
| All finding sources fail | "No checks could run. This is a connectivity problem, not a clean tenant." |
| All checks ran, nothing found | "Nothing needs attention. All checks ran." |
| Inventory or devices 404 (not set up) | Tile dropped; card shows "Not set up" with a link |
| Telemetry read fails | Numbers show `--`, charts say "Could not load" |
| No blocks in range | "No blocks in this range", chart axis still drawn |
| More than 200 blocks in range | Chart and breakdown note "latest 200 of N blocks" |
| Blocked row with no failed guardrail recorded | Counted under "Not recorded" |
| Quota limit 0 or missing | Quota tile shows `--` |
| Range changed twice quickly | Only the last load renders |
| Narrow window | Grids fall to 2 then 1 column |

## 8. Test plan (Definition of Done)

`tests/test_tenant_overview.py`:

- markup keeps the ids above and has the new sections in order.
- the range control has 24h/7d/14d/30d with 7d selected.
- node-run unit tests of the pure helpers: day/hour bucketing, guardrail
  breakdown from blocked rows (including "Not recorded"), tile ordering
  (non-zero by severity first, clean last), error tiles never show 0.
- no API value reaches HTML unescaped in the new render functions (every
  `${...}` interpolation is `_esc(`, a `Number`, or a local literal).
- the blocks read uses `status=block`.
- the stale-load guard is present.
- script parses (`node --check`).

`tests/test_portal_theme.py` stays green (tokens only, no font under 12px).
Full suite green in a clean venv; screenshots light and dark at 1440px and
narrow.

## Screenshots

Harness data shaped like Bank Co's live counts (2026-12-14).

![Overview, light](assets/overview-redesign/overview-light.jpg)

![Overview, dark](assets/overview-redesign/overview-dark.jpg)
