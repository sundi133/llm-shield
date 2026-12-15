---
title: "Spec: Portal regrouping (fewer, task-shaped sidebar groups)"
layout: default
nav_exclude: true
permalink: /specs/portal-regrouping/
description: "Regroup the tenant portal sidebar from 8 groups and 31 visible pages into 4 work areas plus two collapsed groups, add page search and per-page addresses, without changing any page, loader, API or page label."
---

# Spec: Portal regrouping

> Status: **DRAFT 2026-12-14**, awaiting approval. Decisions in §11.
> Branch `spec/portal-regrouping`, from `main` 819dfc12.

## 0. Where we are (read from `main`)

- The tenant portal is one file, `static/tenant.html` (26,301 lines). Its
  sidebar (`<aside class="sidebar">`, lines 3488 to 3680) has an ungrouped
  Overview, then **7 labelled groups with 31 more pages** plus the external
  Playground link. All 32 pages are shown at once, except Traces and
  Analytics, which appear only when ClickHouse serves them
  (`nav-traces` / `nav-analytics`, toggled from capabilities at line 26116).
- Every page is a `.nav-item[data-tab="<name>"]` whose pane is
  `#tab-<name>`. **One delegated click handler** (line 20861) hides all panes,
  shows the chosen one, moves the highlight and calls that page's loader by
  name. A second handler (line 23801) also loads custom policies for
  `policies`.
- Pages are opened from code in 9 places, all by clicking the nav item:
  `_gotoTab(name)` (Overview findings; AI Inventory to `mcp-gateway` and
  `agents`), inline `document.querySelector('.nav-item[data-tab=...]').click()`
  buttons (`workflow-controls` twice, `agents`, `policies`), `firstRunKey()`
  (`apis`) and the AI Inventory device filter (`ai-inventory`).
- 10 badges live inside nav items (`nav-badge-*`, `ex-nav-count`), set by
  their pages' loaders.
- The address bar does not name the page: a refresh always returns to
  Overview, and a page cannot be linked. The only hashes read are the login
  forms `#signup`, `#link`, `#key` (`LOGIN_HASHES`, line 8972).
- The existing comment over the sidebar already states the rule this spec
  keeps: groups are labels only; every `data-tab` and loader is unchanged.
  `tests/test_tenant_nav_groups.py` enforces the current groups, 32 unique
  `data-tab`s each with a pane, and the 10 badges.
- Docs: 24 pages under `docs/` name portal pages by their **label** (for
  example **MCP Gateway**, **Runtime Profiles**, **Input & Output
  Guardrails**). 4 places give a path through a **group**:
  `docs/agent-detection-integration.md` ("**Security Operations**, then
  **AI Agent Detection**"), `examples/ai-discovery-demo/README.md` and
  `seed.py` ("AI Assets > AI Inventory"), `lab/agent-traffic/DEMO.md`
  ("Security Operations, AI Agent Detection"). `docs/secops-quickstart.md`
  uses "Security Operations" as its own title, not a portal path.

## 1. Problem & outcome

**Problem.** 31 pages in 8 groups named after when features shipped ("AI
Assets", "Runtime Protection", "Security Operations", "Votal AI Platform"),
all open at once. A new admin cannot tell where to start, and an existing one
scrolls past robotics, model routing and agent authentication to reach
Telemetry.

**Outcome.** The sidebar shows Overview and **4 work areas**; setup and rare
pages sit in **2 groups that start collapsed**. Any page can be found by
typing its name, and has an address that survives a refresh and can be sent
to a colleague. **No page, loader, API call, page label or `data-tab` name
changes.**

| Group | Starts | Pages (label, `data-tab`) |
|---|---|---|
| *(none)* | shown | Overview `overview` |
| **Policies** | open | Input & Output Guardrails `policies`, Policy Exceptions `exception-requests`, Emergency Controls `kill-switch` |
| **Activity** | open | Telemetry `telemetry`, Activity Log `activity`, Traces `traces`\*, Analytics `analytics`\*, Guardrail Metrics `guardrail-metrics`, Executive Reports `board-report` |
| **Agents & Tools** | open | AI Inventory `ai-inventory`, Agent Registry `agents`, Tool Registry `tool-policies`, MCP Gateway `mcp-gateway`, AI Agent Detection `agent-detection`, Governance `governance`, AI Bill of Materials `aibom` |
| **Endpoints** | open | Endpoint DLP `device-dlp`, Cross-App Flows `cross-app-flow`, Runtime Profiles `runtime-profiles` |
| **Settings** | collapsed | People `people`, APIs & SDKs `apis`, Playground (external), Webhooks `webhooks`, Inbound Webhooks `inbound-webhooks`, SIEM Integration `siem`, Usage `usage`, System Health `system-health` |
| **Advanced** | collapsed | Agent Identities `agent-identity`, Authentication & Permissions `agent-authentication`, Model Routing `model-routing`, Operations Center `workflow-controls`, Robotics Guardrails `embodied-guard` |

\* shown only with ClickHouse, as today.

Visible on first load: **20 items, 18 without ClickHouse** (was 31 and 29).
All 32 `data-tab`s are still in the sidebar, exactly once.

**Observable success.**
- Every one of the 32 pages opens from the sidebar, from search and from its
  address, and its loader runs (same API calls as today).
- Every in-page button that opens another page still does, and the target
  group opens to show it.
- A badge on a page inside a collapsed group is still visible as a dot on the
  group's header.
- Pages, labels and docs links to pages are unchanged; the 4 doc mentions of
  old group names are updated.

**Non-goals.**
- Merging pages (for example Telemetry, Traces and Analytics as one page with
  views). That is phase 2, its own spec, once this one has shipped and we see
  which pages people open.
- Renaming pages, changing page content, the Overview checklist, the super
  admin portal (`static/admin.html`), or `enhanced-admin-portal.html`.
- Hiding pages by plan, role or usage.
- Server-side preferences: the collapsed state is per browser.

## 2. Plane & latency contract

| Change | Plane | Guard path |
|---|---|---|
| Sidebar markup, CSS, a few small JS functions in `static/tenant.html` | admin (CPU portal, served by `admin_app.py`) | No |

No API, no server code, no Redis key. Page loaders are called exactly as
today; collapsing a group loads nothing and calls nothing.

## 3. Data model

No server state. One browser key:

| Key | Where | Value | Default |
|---|---|---|---|
| `shield.portal.nav` | `localStorage` | `{"groups": {"settings": true}, "rail": false}` (group id to open, icon rail on) | absent = the defaults in §1 |

Unknown group ids in the stored value are ignored; a parse error means
defaults. Nothing tenant-specific or secret is stored.

**Page address.** `#page/<data-tab>`, for example `/tenant#page/telemetry`.
The `page/` prefix keeps it apart from the login hashes `#signup`, `#link`,
`#key`, which keep working unchanged.

## 4. Interface (portal behaviour)

**Groups.** Each group header is a `<button class="nav-group-toggle"
aria-expanded="true|false" aria-controls="nav-group-<id>">` holding the
label; the items stay in the same `.nav-section` under it. Clicking toggles
and saves. Overview has no header, as today.

**Opening a page anywhere** (sidebar, `_gotoTab`, inline buttons, search,
address) goes through the **existing** click handler, because every path
still ends in `.nav-item[data-tab=x].click()`. One addition in that handler,
before the loaders: if the item's group is collapsed, expand it (not saved,
so it collapses again next visit) and scroll the item into view in the
sidebar.

**Badge roll-up.** A collapsed group's header shows a small dot when any badge
inside it is visible (non-empty text or class `visible`), checked by a
`MutationObserver` on the group's badges, so no loader needs changing.

**Search (Jump to).** A "Jump to" row at the top of the sidebar opens a
dialog; so do Ctrl+K / Cmd+K and `/` (only when no field has focus and no
other dialog is open; neither works before sign-in). The list is read from the
sidebar each time (hidden items such as Traces and Analytics without
ClickHouse never appear). Typing filters case-insensitively: label start,
then anywhere in the label, then the group name ("settings" lists Settings).
Arrows move, Enter opens (by clicking the sidebar item), Escape closes and
returns focus. Labels are written with `textContent`.

**Addresses.**
- Opening a page sets `#page/<name>` with `history.replaceState` (no new
  history entry per click, and no `hashchange`, so `applyLoginHash` is not
  triggered).
- After sign-in, if the address is `#page/<name>` and that item exists and is
  not hidden, open it; otherwise Overview, as today.
- `hashchange` to `#page/<name>` while signed in opens it (links pasted into
  the same tab); an unknown or hidden name puts back the address of the page
  on screen.
- Traces and Analytics appear only after the ClickHouse check answers, so an
  address naming one is retried once after it, unless another page was
  opened meanwhile.
- "Copy link" in the page bar copies `origin + /tenant#page/<name>`; without
  clipboard access it leaves the address in the bar and says so.
- Before sign-in, `#page/...` is ignored by `LOGIN_HASHES` (not one of its
  three names) and kept for after sign-in.

### 4.1 Visual design (approved direction 2026-12-14)

Monochrome, compact, in the portal's existing tokens, light and dark:

- **Top bar of the sidebar (52px)**: tenant initials, tenant name, plan
  (moved from the footer: `sidebar-tenant-name`, `sidebar-tenant-plan`). Its
  bottom border lines up with a 52px bar above every page.
- **Jump to (⌘K / Ctrl+K)**: the page search of task 2 opens as a centred
  dialog listing pages with their group; arrows, Enter, Escape.
- **Rows**: 30px, a fixed 20px icon slot, label, counts right-aligned in a
  fixed column; group labels 28px in muted small text with a chevron.
- **Footer**: "Collapse" (sidebar shrinks to a 53px icon rail with the label
  as tooltip; remembered per browser) and the user menu.
- **User menu** holds what the footer holds today: Change password (only when
  password sign-in shows it now), Dark mode, Sign out.
- **Page bar (52px)**: breadcrumb "group > page" and "Copy link" (task 3).
  Each page keeps its own header, title and controls underneath.
- The sidebar list scrolls on its own; the top bar and footer stay fixed.
  Opening a page scrolls its row into view.

### 4.2 Nothing lost: every element of today's frame

| Today | After |
|---|---|
| 32 pages (`data-tab`) | same 32, regrouped (frozen by test) |
| Traces, Analytics shown only with ClickHouse | same rule, in Activity |
| Playground opens `/playground` in a new tab | same, in Settings, external icon |
| 10 badges (`nav-badge-*`, `ex-nav-count`) | same ids on the same pages; dot on a collapsed group |
| Tenant name and plan (footer) | sidebar top bar, same element ids |
| Change password (shown only with password sign-in) | user menu, same id and rule |
| Dark mode toggle `#theme-toggle` | user menu, same id, same `shield.portal.theme` key |
| Sign out | user menu |
| Read-only banner `#config-readonly-banner` | unchanged, first thing under the page bar |
| Page headers, their controls (Overview range, session badge, first-run card), edit-mode banners | unchanged inside each page |
| Narrow windows (under 900px the sidebar stacks above the page) | same; the icon rail is not offered there |
| Login screen, toasts, dialogs | unchanged |
| Panes with no menu item today: Decisions, Performance, Architecture, the in-portal Playground pane | unchanged: still not in the menu (as today); whether to expose or delete them is a separate question |

## 5. Security & backward compatibility

- **Nothing removed.** Every page stays reachable from the sidebar, now also
  by search and address. The default sidebar shows fewer items; that is the
  intended change and it is reversible (open a group, and it stays open).
- **No new XSS surface.** The address value is used only to look up
  `.nav-item[data-tab="..."]` among existing items; it is never written into
  HTML. Lookup is by exact match against the set of `data-tab` values read
  from the DOM (no selector built from raw input). Search filters existing
  labels by `textContent` and writes nothing user-typed into HTML.
- **Login hashes** keep their exact behaviour; a test pins it.
- **Escape hatch.** Not an env flag (static markup), but every change is in
  one commit per task and revertable alone. A user who wants everything
  visible opens the two groups once.
- **Docs.** Page labels do not change, so the 24 docs that name pages stay
  correct. The 4 mentions of old group names change in the same PR as the
  sidebar.

## 6. Packaging & deploy

- Only `static/tenant.html`, tests and docs change. `Dockerfile.admin`
  already has `COPY static/ static/`; no new module, dependency or env flag.
- Rebuild and deploy the admin image. The data plane is untouched.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| `localStorage` blocked or full (private mode, policy) | Defaults every visit; toggling still works for the session; no error shown. |
| Stored value malformed or has old group ids | Ignored, defaults. |
| `_gotoTab` or an inline button targets a page in a collapsed group | Group expands, item highlighted and scrolled into view, loader runs (same as today). |
| `#page/traces` without ClickHouse | Item is hidden: Overview opens, address cleared. |
| `#page/<unknown>` or `#page/` | Overview, address cleared. |
| `#page/...` before sign-in, then sign-in | Opens that page after sign-in. Sign-out returns to the sign-in card as today. |
| Session expiry redirect to sign-in | Address kept, page reopens after signing in again. |
| Search with no match | "No page matches" line; Enter does nothing. |
| `/` typed in a text field | Typed normally; only focuses search when no input, textarea, select or contenteditable has focus. |
| Badge set while its group is collapsed | Dot on the group header within one mutation tick. |
| Authentication & Permissions page polling | Its 10-second timer starts and stops exactly as today (start on open, stop on any other page). |
| Narrow window | Search and toggles use the existing sidebar width; no layout change below it. |
| Dark and light theme | Headers and dot use existing tokens (`--c-fg-muted`, `--c-primary`). |

## 8. Test plan (Definition of Done)

Update `tests/test_tenant_nav_groups.py` (static parse, no browser):
- Groups and order exactly as §1; Overview ungrouped and first.
- **Still exactly 32 unique `data-tab`s, each with a `#tab-<name>` pane**
  (existing test kept).
- **The set of `data-tab`s equals today's set** (frozen list), so a
  regrouping can never drop or rename a page.
- **Every page label is unchanged** (frozen map `data-tab -> label`).
- All 10 badges still present once (existing test kept).
- Traces and Analytics markup unchanged (`class="nav-item hidden"
  data-tab="traces" id="nav-traces"`, relied on by
  `tests/test_clickhouse_portal.py`).
- Settings and Advanced start collapsed; the four work areas start open.
- Playground stays in Settings with `window.open('/playground'`.
- Every `data-tab` string used by `_gotoTab(...)` or
  `.nav-item[data-tab=...]` anywhere in the file exists in the sidebar.
- The delegated handler is still the only place that shows panes.

New `tests/test_portal_nav_behaviour.py` (pure functions run under node, as
`tests/test_wag_portal.py` does; skipped without node):
- Collapsed-state parse: missing, malformed, unknown ids, valid.
- Address parse: `#page/telemetry` -> `telemetry`; `#page/` / unknown /
  hidden -> none; `#signup`, `#link`, `#key` -> none (left to login).
- Search filter: case, substring, hidden items excluded, empty query = all.
- Badge roll-up decision: empty, text, `visible` class.

Docs guard `tests/test_docs_portal_groups.py`: no file under `docs/`,
`examples/` or `lab/` (specs excluded) gives a portal path through an old
group label, meaning an old label followed by `>`, `,` or `then` and a page
label (so a document titled "Security Operations Quickstart" is not
flagged). Old labels: "AI Assets", "Runtime Protection", "Security
Operations", "Governance & Reporting", "Developer Tools", "Votal AI
Platform", "Identity & Access".

Browser sweep before merge (admin app locally, built-in browser): open each
of the 32 pages from the sidebar, from search and from its address; no
console errors; each page's first API call appears in the network log; each
in-page "go to" button lands on its page with the group open; screenshots of
the default sidebar in light and dark.

Full suite green in a clean venv; CI `pytest` gate passes.

## 9. How to test by hand

1. Run the admin app locally, sign in with a tenant key.
2. The sidebar shows Overview, Policies, Activity, Agents & Tools, Endpoints
   open; Settings and Advanced closed.
3. Overview, "View agents" on a finding: Agents & Tools stays open, Agent
   Registry opens.
4. Open Settings, reload: still open. Close it, open Overview's
   "Operations Center" button (Advanced): Advanced opens, page loads.
5. Type "siem" in search, Enter: SIEM Integration opens. Press `/` in a text
   field: it types a slash.
6. Open Telemetry, reload: Telemetry again. Copy the address into a new
   signed-out window, sign in: Telemetry opens.
7. `/tenant#signup` still opens sign-up.

## 10. Task breakdown (one branch, one commit per task)

| Task | Scope | Files |
|---|---|---|
| 0 | This spec | `docs/specs/portal-regrouping.md` |
| 1 | Visual design of 4.1 (top bar, rows, icon rail, user menu, page bar), new groups, collapsible headers, auto-expand on open, badge roll-up; frozen page set and labels in tests; the 4 group-path mentions and the docs guard | `static/tenant.html`, `tests/test_tenant_nav_groups.py`, `tests/test_portal_nav_behaviour.py`, `tests/test_docs_portal_groups.py`, `docs/agent-detection-integration.md`, `examples/ai-discovery-demo/README.md`, `examples/ai-discovery-demo/seed.py`, `lab/agent-traffic/DEMO.md` |
| 2 | Jump to (⌘K / Ctrl+K and `/`) dialog | `static/tenant.html`, tests |
| 3 | Page addresses `#page/<name>`, reopen after refresh and sign-in | `static/tenant.html`, tests |

Each task is shippable alone; the browser sweep runs on each.

## 11. Decisions for the reviewer

1. **The grouping in §1.** Recommended as written. The judgement calls:
   Emergency Controls in Policies (needed fast in an incident), Runtime
   Profiles in Endpoints (agent hooks on laptops), Operations Center and Model
   Routing in Advanced.
2. **Group names**: Policies, Activity, Agents & Tools, Endpoints, Settings,
   Advanced.
3. **Settings and Advanced start collapsed** and remember being opened.
   Recommended yes.
4. **Refresh keeps the current page** (task 3). Recommended yes; today it
   always returns to Overview.
5. **Phase 2 (merging pages) as a separate spec** after this ships.
   Recommended yes, so this change stays small and safe.
