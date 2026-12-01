# Spec: Tenant portal visual refresh (chatcn-style tokens, light and dark)

Status: **approved 2026-11-30.** Tasks 0 to 5 merged in #585; task 6 on `feat/portal-visual-refresh-runtime`; tasks 7 and 8 follow.

One line: restyle every page of the tenant portal (`static/tenant.html`) after
chatcn.dev/pro, with one set of design tokens and components, in light and dark,
changing nothing a user can do.

## 1. Problem & outcome

Operators testing AI Inventory and Endpoint DLP found the portal's controls and
text unprofessional. The causes are structural, not one bad page:

- **Two token layers, then inline overrides.** The `<style>` block defines tokens
  twice (an original layer at the top, a "Nexus" layer at the end), but the markup
  and the JS templates carry **2,371 inline `style=` attributes**, **515 hex
  colours** and **247 `rgba()` values**, so most pages ignore the tokens.
- **Text too small and too varied.** Inline font sizes include 10, 10.5, 11, 11.5,
  12, 12.5 and 13px (365 uses below 12px).
- **Controls that do not line up.** `select` and `input` are `width:100%`
  globally, so a filter row stacks into full-width bars (AI Inventory), while
  `input[type=search]` gets no padding or height. Buttons, selects and inputs have
  three different heights in one row (Device DLP).
- **Leftovers from an old dark theme** (glow gradients, `#c7d2fe` text,
  light-on-light badges) and shouty uppercase labels with wide tracking.
- **No dark mode.**

Outcome, observable:
- Every sidebar page and the sign-in screen use one token set and one component
  style; a reviewer flipping through all 32 pages sees the same type scale,
  control height, border, radius and colour use.
- A light/dark switch in the sidebar footer (and on the sign-in screen) that
  persists per browser. Light stays the default.
- After the last task, `static/tenant.html` has no hex colour literal outside the
  token blocks (tiny allowlist, section 8) and no inline font size below 12px,
  enforced by a test.

Non-goals:
- No behaviour, API, route, data-model or copy changes (wording fixes are a
  separate request). Element ids, classes read by JS and `onclick` handlers stay.
- No page restructuring or new features (no new charts, no layout redesigns
  beyond aligning existing controls).
- The super-admin `/admin` page and other static pages (`static/*.html` other
  than `tenant.html`) are out of scope; they can adopt the tokens later.
- No framework (React, Tailwind, shadcn components). Plain CSS in the same file.

### Reference: what we take from chatcn.dev/pro

Read from the live site's CSS (its `--chatcn-*` variables):
- **Neutral "ink" palette**: true greys, near-black text `#0a0a0a`, muted
  `#525252`, subtle `#6a6a6a`; hairline borders `#e1e1e1`-ish; white cards.
- **Primary action is ink**, not a brand colour (black button on light, white on
  dark). Colour is reserved for status and links.
- **Ring shadows**: a 1px alpha ring plus a soft drop instead of heavy shadows.
- **Radius scale** 4 / 6 / 8 / 12 / 16; controls 8px, cards 12px.
- **Type**: tight negative tracking on headings (h1 -0.035em, h2 -0.024em),
  14px body, 13px controls, 12px meta; sentence-case labels, no uppercase.
- **Status colours as text + tint + hairline** (`red`, `red-bg`, `red-border`),
  never solid fills; red only for failures.
- **Focus ring**: `0 0 0 1px grey, 0 0 0 4px alpha` instead of a coloured glow.

## 2. Plane & latency contract

- **Admin plane only**: `static/tenant.html` (plus its two helpers
  `static/inbox-ui.js`, `static/agent-detection-ui.js`), served by `admin_app.py`.
- **Off the hot path, no guarded-traffic impact.** No change to `core/app.py`,
  `/guardrails/*`, `cap/mint` or `tools/call`. Static file only.

## 3. Data model

None. One browser-local preference: `localStorage["shield.portal.theme"]` =
`"light"` | `"dark"` (absent means light). No server state, no Redis keys.

## 4. API / interface

No endpoints. The interface is CSS:

### 4.1 Tokens (new `--c-*`, `--r-*`, `--sh-*`, `--t-*`, `--control-h*`)

| Token | Light | Dark | Use |
|---|---|---|---|
| `--c-bg` | `#ffffff` | `#0a0a0a` | page |
| `--c-bg-subtle` | `#fafafa` | `#111111` | sidebar, table header, modal footer |
| `--c-card` | `#ffffff` | `#121212` | cards, controls, modals |
| `--c-inset` | `#f7f7f7` | `#0d0d0d` | code, JSON, wells inside cards |
| `--c-fill` / `-hover` / `-active` | `#f5f5f5` / `#eeeeee` / `#e8e8e8` | `#171717` / `#1f1f1f` / `#262626` | hover, selected |
| `--c-border` / `-hover` / `-strong` | `#e5e5e5` / `#d1d1d1` / `#bebebe` | `#262626` / `#383838` / `#4a4a4a` | hairlines |
| `--c-fg` / `-muted` / `-subtle` / `-faint` | `#0a0a0a` / `#525252` / `#6a6a6a` / `#9e9e9e` | `#f5f5f5` / `#a4a4a4` / `#868686` / `#636363` | text levels |
| `--c-primary` / `-fg` / `-hover` | `#0a0a0a` / `#ffffff` / `#2e2e2e` | `#f5f5f5` / `#0a0a0a` / `#d4d4d4` | primary button, switch on |
| `--c-link` | `#1f6dd8` | `#5ba5f6` | links, selected tab marker |
| `--c-{red,amber,green,blue,purple}` (+ `-bg`, `-border`) | chatcn light values | chatcn dark values (alpha tints) | status text, tint, hairline |
| `--r-xs..xl` | 4 / 6 / 8 / 12 / 16px | same | radius |
| `--sh-xs`, `--sh-sm`, `--sh-lg`, `--sh-xl` | alpha ring + soft drop | ring + inset highlight + deeper drop | elevation |
| `--focus-ring` | `0 0 0 1px #525252, 0 0 0 4px rgba(0,0,0,.08)` | grey / white alpha | keyboard focus |
| `--t-xs..2xl` | 12 / 13 / 14 / 16 / 20 / 24px | same | type scale (12px floor) |
| `--control-h`, `-sm`, `-lg` | 32 / 28 / 36px | same | buttons, inputs, selects |

The existing names (`--bg`, `--bg-2`, `--text`, `--text-dim`, `--text-muted`,
`--border`, `--accent`, `--success`, `--warn`, `--danger`, `--sidebar-*`,
`--radius*`, `--shadow-*`, ...) are **re-pointed at the new tokens**, so every
existing `var(--x)` adopts the new look and the dark theme without edits, and
`tests/test_portal_css_tokens.py` keeps passing. `--accent` becomes the link
blue; primary buttons use `--c-primary` (ink).

Font: keep **Inter** and **JetBrains Mono**, which the page already loads from
Google Fonts. No new font or CDN dependency. Body 14px, tracking -0.006em;
page titles 24px/600/-0.024em; card titles 15px/600; labels 13px/500; meta 12px.

### 4.2 Components (CSS on the existing class names)

- **Buttons**: inline-flex, 32px high (28px `.small`), 8px radius, 13px/500.
  Default = outline (card bg, hairline, `--sh-xs`); `.primary` = ink;
  `.danger` = outline with red text, red tint on hover; press scale 0.98;
  disabled 50% opacity.
- **Inputs, selects, textarea**: one height (32px), card background, hairline,
  8px radius, grey focus ring; selects get a drawn chevron; placeholders `--c-fg-faint`.
  Controls inside a flex row or `.section-toolbar` keep their natural width
  instead of stretching to 100%. Checkboxes and radios use `accent-color` ink.
- **Tables** (`.gov-table`, `.telemetry-table`, `.ep-table` and the 38 unclassed
  tables): 36px header on `--c-bg-subtle`, 12px/500 sentence-case header text,
  13px cells, hairline rows, hover `--c-bg-subtle`.
- **Cards and stat tiles**: 12px radius, hairline, `--sh-xs`, 20px padding;
  stat label 12px muted sentence case, value 24px/600 tabular figures.
- **Sub-tabs** (`.dd-subtab`, `.dpl-subtab`, the `tp-` and other tab rows): 32px
  underline tabs, 13px/500, muted until selected, selected = `--c-fg` text with a
  2px `--c-fg` underline. Inline styles move to the class; the JS keeps toggling
  `.active` and stops writing colours into `style`.
- **Badges / chips / status chips**: 20px, 6px radius, 12px/500, status text on
  its tint with an inset hairline. Plan badges keep `text-transform: capitalize`;
  `.badge-id` keeps none.
- **Sidebar**: `--c-bg-subtle` rail, sentence-case group labels in `--c-fg-faint`,
  32px items, 13px/500, hover `--c-fill-hover`, active `--c-fill-active` with
  `--c-fg` text; ink logo tile; nav badges ink pills.
- **Page header**: title + description left, toolbar right when the header has a
  `.section-toolbar`; description max 78ch.
- **Toasts / inline alerts**: status tint + hairline + status text, 8px radius.
- **Modals**: scrim `--c-scrim`, card with 12px radius and `--sh-xl`, footer on
  `--c-bg-subtle`.
- **Switch**: off = `--c-border-hover`, on = ink, grey focus ring.
- **Sign-in**: card 16px radius, `--sh-lg`, 36px controls, ink primary button.
- **Theme switch**: a small outline button in the sidebar footer ("Dark mode" /
  "Light mode") and a corner icon button on the sign-in screen. A five-line
  inline script in `<head>` sets `html[data-theme]` from localStorage before
  first paint, so there is no flash.

### 4.3 How pages adopt them

1. The new layer is appended **last** in the `<style>` block (it wins the
   cascade at equal specificity). The two older layers stay until the final
   task deletes rules the new layer fully replaces.
2. Page batches then remove the inline overrides that block the tokens:
   - hex / `rgba()` colours in `style=` and in JS templates become `var(--c-*)`;
   - inline font sizes map to the scale (10 to 11.5px become 12px; 12.5px becomes 13px);
   - repeated inline patterns become classes (`.kpi`, `.empty-state`,
     `.filter-bar`, `.subtab`) defined once in the layer.
3. The replacement is mechanical (a script over the batch's line range), then
   reviewed by eye on each page in light and dark.

## 5. Security & backward compatibility

- **Default unchanged in function**: light theme stays the default; dark is opt-in
  per browser. No escape-hatch env flag is needed because nothing functional
  changes; the old look is one revert away.
- No new script source, no new external request, no `innerHTML` of new
  untrusted data. The theme value read from localStorage is compared against a
  two-value allowlist before it is applied.
- CSP: the page already runs inline script; the head snippet adds no new source.

## 6. Packaging & deploy

- No new Python module, no `Dockerfile.admin` change, no new pip or JS
  dependency. The admin image already copies `static/`.
- Rollout: merge, Railway redeploys the admin plane; nothing to configure.

## 7. Failure modes & edge cases

- **Inline style written by JS at runtime** (31 `el.style.color/background/...`
  writes, mostly tab toggles): each is moved to a class toggle in its batch;
  where a value is data-driven (a bar width, a score colour) it switches to a
  token (`var(--c-red)`).
- **`:has()`** (page-header toolbar) needs Chrome 105, Safari 15.4, Firefox 121;
  older browsers fall back to today's stacked header.
- **Selector on inline `display:flex`** (`[style*="display:flex"] > select`) is
  a bridge for rows not yet given a `.filter-bar` class; batches replace it with
  the class where they touch a row.
- **Third-party widgets** (hCaptcha) keep their own theme.
- **Colours a user must tell apart** (severity, governed vs not) keep distinct
  hues in both themes; red stays reserved for failures and blocks.
- **localStorage unavailable** (private mode): theme falls back to light, no error.
- **Charts and inline SVG** (43 `<svg>`): stroke and fill use `currentColor` or
  tokens; no canvas charts exist.

## 8. Test plan (Definition of Done)

New `tests/test_portal_theme.py`:
- Every `--c-*` token defined in `:root` is also defined in
  `html[data-theme="dark"]` (no colour left light-only).
- The head theme script exists and only accepts `"light"` / `"dark"`.
- **Ratchet**: count of hex / `rgba()` colour literals outside the token blocks
  and count of inline `font-size` below 12px are each at or below a ceiling
  constant. Each page batch lowers the ceilings; the last task sets them to 0
  (allowlist: the inline SVG data-URI chevrons and the hCaptcha theme string).
- The sidebar has the theme switch and it calls only the theme function.

Existing guards that must stay green: `test_portal_css_tokens.py`,
`test_tenant_nav_groups.py`, `test_guardrail_card_layout.py` and the ~35 other
tests that read `static/tenant.html`.

Manual, per task, in the built-in browser against a local admin server (port
8151, no Redis): each page of the batch in light and dark at 1440 and 1024
wide; tab switching, modals, filters and toggles still work; console has no new
errors. Pages that need a signed-in tenant for data are checked once at the end
with a real sign-in (the user signs in; the local Shield hook blocks the agent
from creating a test tenant).

Full suite `python -m pytest tests -q` green in a clean venv before the PR.

## 9. Tasks (one commit each, one PR at the end)

| # | Task | Scope |
|---|---|---|
| 0 | This spec + before/after screenshots | `docs/specs/portal-visual-refresh.md`, `docs/specs/assets/portal-visual-refresh/` |
| 1 | Tokens + base components | New last CSS layer (4.1, 4.2), legacy names re-pointed, row-control and page-header fixes. Class-level CSS only, no markup change: every colour literal in the old style rules becomes a token (251 declarations), CSS font sizes below 12px move to the scale, and the page families' own controls, labels and pills (`wf-`, `dp-`, `mcp-`, telemetry, governance) join the shared components. |
| 2 | Dark theme + switch | Dark token block, head script, sidebar and sign-in switch, `tests/test_portal_theme.py` with initial ceilings. |
| 3 | Shared patterns | One underline style for the five tab families (`.subtab-row` on their rows; buttons keep their classes, lose inline styles; JS toggles only `.active`, and `exTab` now sets it). `.filter-bar` on the five filter rows above tables, `.empty-state` on empty table cells. The CSS that was injected from JS at runtime (Tool Registry cards, SDK code blocks, endpoint table) moves into the style block with tokens. Summary tiles reuse `.stat` (no new `.kpi`). The `.wf-hero` leftovers were already fixed in task 1. |
| 4 | Pages: Overview + AI Assets | Overview, AI Inventory, Agent Registry, Tool Registry (with the policy editor and its modals), AI Bill of Materials. Also: `.callout` for the "controls live here" notes, AI Inventory summary on `.stat` tiles, and the portal-wide `showToast` becomes a neutral card with a status edge. |
| 5 | Pages: Identity & Access + sign-in + shared modals | Agent Identities, Authentication & Permissions, People, login screen, modals. |
| 6 | Pages: Runtime Protection | Input & Output Guardrails (with team policies, custom policies and the shadow-mode report), MCP Gateway, Model Routing, Runtime Profiles (with Claude Code coverage), Endpoint DLP (with the device kit), Cross-App Flows, Robotics Guardrails. Also the stragglers from tasks 4 and 5 the id scan missed: policy-from-purpose, agent permission matrices and the Overview finding row. |
| 7 | Pages: Security Operations | Operations Center, Activity Log, Telemetry, Traces, Analytics, Guardrail Metrics, AI Agent Detection (`agent-detection-ui.js`), Kill Switch. |
| 8 | Pages: Governance, Developer Tools, Platform | Governance, Exception Requests, Board Report, APIs, Webhooks, Inbound Webhooks (`inbox-ui.js`), SIEM, Usage, System Health. Ceilings to 0; delete superseded old-layer rules. |

## 10. Before / after (task 0 preview)

Taken in the built-in browser against a local admin server with an empty demo
tenant (no Redis, so cards show empty or "could not be checked" states). "After"
is the branch after tasks 1 to 5 (the dark shot shows the sidebar switch).

| Page | Before | After |
|---|---|---|
| Overview | ![](assets/portal-visual-refresh/overview-before.jpg) | ![](assets/portal-visual-refresh/overview-after.jpg) |
| Overview, dark | | ![](assets/portal-visual-refresh/overview-after-dark.jpg) |
| AI Inventory | ![](assets/portal-visual-refresh/ai-inventory-before.jpg) | ![](assets/portal-visual-refresh/ai-inventory-after.jpg) |
| Endpoint DLP | ![](assets/portal-visual-refresh/device-dlp-before.jpg) | ![](assets/portal-visual-refresh/device-dlp-after.jpg) |
