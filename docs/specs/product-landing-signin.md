# Spec: product landing page and redesigned sign-in

Status: approved 2026-12-11 (D1, D2, D3 as recommended). Branch `spec/product-landing-signin`.
Mockups (local, untracked): `artifacts/landing-designs/landing.html` and
`artifacts/landing-designs/signin.html`.

## 1. Problem & outcome

`GET /` on the admin service (shield.votal.ai) redirects to `/tenant`, which
shows a bare sign-in card (`admin_app.py:1262`, since #525). A visitor who
does not already know the product sees no description of it, no way to start
a trial except a small "Create an account" link, and no route to the docs.

**Outcome.**

1. **Landing page.** With `SHIELD_LANDING_PAGE=on`, `GET /` serves a product
   page (`static/landing.html`):
   - a top bar with the product sections, Docs, **Sign in** and **Start free trial**;
   - the four areas from the mockup, each with its features and a link to its guide:
     your AI apps, agents and MCP, employee AI use, rollout and audit;
   - where it runs, a closing call to action and a footer.
2. **Sign-in screen.** `/tenant` keeps every way in that exists today and gets a
   two-column layout: a product panel on the left and the sign-in card on the right.
   - **Kept:** SSO by organisation, email and password, Forgot password, Email me
     a sign-in link, API key, Create an account, the first-run card and the theme toggle.
   - **New:** the hashes `#signup`, `#link` and `#key` open that form directly, so the
     landing page's buttons land on the right card.

3. **Signed-in people never see the landing page.** Someone who is already signed
   in and opens `/` goes straight to the portal. The landing page is only for
   visitors who are not signed in, and nothing inside the portal links to it.

**Success.**
- A first-time visitor to shield.votal.ai can read what the product does, then reach
  sign-in or sign-up in one click.
- Every existing sign-in path behaves exactly as before.

**Non-goals.**
- No change to any authentication logic, route, cookie, session or captcha
  behaviour. This is markup, CSS and page-level JavaScript only.
- The operator console (`/admin`, `static/admin.html`) is unchanged.
- The docs site home page (`docs/index.md`) is a separate change.
- No analytics or tracking scripts, and no pricing page.
- No server-side rendering. The landing page is a static file.

## 2. Plane & latency contract

**Admin plane only for the landing page; both planes for the sign-in screen.**

- `GET /` is an `admin_app.py` route. The data plane (`core/app.py`) has no `/` route
  and gets none.
- `static/tenant.html` is served by both planes at `/tenant` (`admin_app.py:1299`,
  `core/app.py:252`), so the redesigned sign-in screen appears on both.
- **Off the hot path, no guarded-traffic impact.** Nothing here touches
  `/guardrails/*`, `cap/mint` or `tools/call`. The landing page is one `FileResponse`,
  and its single API call (`GET /v1/signup/config`) already exists and is made by
  the sign-in screen today.

## 3. Data model

None. No Redis keys, no tenant data. The landing page is the same static file
for everyone and reads nothing tenant-scoped.

## 4. API / interface

| Route | Plane | Behaviour |
|---|---|---|
| `GET /` with `SHIELD_LANDING_PAGE` off (default) | admin | Unchanged: `302` to `/tenant`, query kept |
| `GET /` with `SHIELD_LANDING_PAGE=on` and a `shield_portal_session` cookie | admin | `302` to `/tenant`. Someone who signed in with SSO, a password or an email link goes straight to the portal |
| `GET /` with `SHIELD_LANDING_PAGE=on`, no cookie, no query string | admin | `200`, `static/landing.html`. Its first inline script, before anything renders, sends someone who signed in with an API key (the portal keeps it in `localStorage` as `votal_tenant_key`) to `/tenant` with `location.replace`, so the landing page never flashes |
| `GET /` with `SHIELD_LANDING_PAGE=on` and a query string | admin | Unchanged: `302` to `/tenant?<query>`. Links that carry state, such as `/?signup=done`, keep working |
| `GET /tenant` | both | Same file, new layout. No server change |

- **No new auth.** The landing page is public, like `/tenant` today.
- **The only call it makes:** `GET /v1/signup/config`, which is public (`api/routes_signup.py:215`). It decides the main button:
  - `available: true` shows **Start free trial**, linking to `/tenant#signup`;
  - otherwise, the button links to `SHIELD_LANDING_CONTACT_URL` (**Contact us**), or is hidden when that is unset. **Sign in** always shows.
- **Configuration reaches the page** through a small JSON endpoint rather than server-side templating, so the file stays static: `GET /landing-config` (admin plane, public) returns `{"landing": true|false, "contact_url": "...", "docs_url": "..."}`. The URL is validated as `https://` or `mailto:` at startup; anything else is ignored.
  - *Alternative:* read it from `/v1/signup/config`. Rejected, because sign-up config should not carry marketing fields.
- **Docs links** point to `SHIELD_DOCS_URL`, default `https://docs.shield.votal.ai`, returned by the same `/landing-config` endpoint.

**How "signed in" is detected.**
- **Server.** `GET /` checks only that the `shield_portal_session` cookie
  (`api/routes_portal_auth.py:47`) is present. It does not look the session up:
  that would add a Redis read to every landing page view.
  - The cookie is HttpOnly, path `/`, SameSite Lax, so a top-level visit to `/` carries it.
  - A stale or revoked cookie lands on `/tenant`, which checks the session as it
    does today and shows the sign-in card. That is the same place a signed-out
    person ends up from the Sign in button, so a stale cookie costs nothing.
- **Browser.** API-key sign-ins are invisible to the server, hence the
  `localStorage` check above. It reads only whether the key exists, never its value.
- **Inside the portal.** The portal's logo and Sign out keep going to `/tenant`, as
  today. Sign out clears the cookie and the stored key, so the next visit to `/`
  shows the landing page again.
- **Back link.** The sign-in screen's "Back to Votal Shield" link shows only when
  `/landing-config` says the landing page is on. With it off, `/` would only reload
  the sign-in screen.

## 5. Security & backward compatibility

- **Default unchanged.** `SHIELD_LANDING_PAGE` defaults to `off`, so `GET /` still
  redirects. On-premises and partner installs share `admin_app.py` and must not start
  showing a Votal marketing page. We set it to `on` for shield.votal.ai only.
  - Migration note: none needed. Turning it on is the only change, and turning it off
    restores today's redirect at once (read per request).
- **Sign-in screen.** Every element id, function name and conditional-visibility rule
  stays as it is. The existing tests that pin them pass unchanged:
  - `tests/test_email_link_signin.py::test_sign_in_and_sign_up_controls_exist_and_are_wired`
  - `test_controls_show_only_when_the_server_says_they_work`
  - `tests/test_portal_boot_no_login_flash.py`
  - `tests/test_portal_theme.py`
  - the password, SSO and sign-up suites
- **Order of methods (decision D2).** SSO moves above email and password, matching
  the SSO-primary rule already stated in the markup comment. Each block still shows
  only when the server says it works: password when
  `/v1/tenant/auth/password/config` is on, the email link when
  `email_link_available` is set, sign-up when `available` is set.
- **Hashes are read-only UI state.** `#signup`, `#link` and `#key` only choose which
  form is visible.
  - They never pre-fill a field and never submit anything.
  - An unknown hash is ignored.
  - `#signup` falls back to the sign-in card when sign-up is unavailable.
- **No new script origins.** The landing page loads no external scripts. CSS and
  JavaScript are inline, as the current CSP allows (`core/security_headers.py:40`).
  Inter comes from Google Fonts, which the CSP already allows, with a system-font
  fallback, so air-gapped installs still render.
- **Content honesty.** The landing page lists only features merged on `main`, each
  linked to its guide. A test checks that every docs link it uses names a page that
  exists in `docs/`, so the page cannot advertise something that has no guide.
- **Escaping.** The only dynamic values are `contact_url` and `docs_url`. Both are set
  via `element.href`, never via `innerHTML`, and are validated at startup.

## 6. Packaging & deploy

- `Dockerfile.admin` already has `COPY static/ static/` (line 296), so
  `static/landing.html` ships with no change.
- `admin_app.py` imports no new module, so `tests/test_admin_dockerfile_imports.py`
  is unaffected.
- No new pip dependencies.
- **New env flags, admin plane:**
  - `SHIELD_LANDING_PAGE=on|off` (default `off`);
  - `SHIELD_LANDING_CONTACT_URL` (optional);
  - `SHIELD_DOCS_URL` (optional).
- **Rollout:**
  1. Deploy both images; the sign-in redesign appears on both planes.
  2. Set `SHIELD_LANDING_PAGE=on` on the shield.votal.ai admin service.
- **Images to rebuild:** admin and data plane, because `static/tenant.html` changes.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| `/v1/signup/config` fails or is slow on the landing page | Sign in shows at once. Start free trial stays hidden until the config answers; on an error it stays hidden. No spinner blocks the page |
| `SHIELD_LANDING_CONTACT_URL` is unsafe (`javascript:`, `http:`) | Ignored at startup, with one warning log line. The Contact us button stays hidden |
| Signed in with SSO, password or email link, opens `/` | `302` to `/tenant`, straight into the portal |
| Signed in with an API key, opens `/` | The landing page's first script replaces the location with `/tenant` before anything paints |
| Stale or revoked session cookie, opens `/` | `302` to `/tenant`, which shows the sign-in card as it does today |
| `localStorage` blocked (private window, policy) | The check is wrapped in try/catch; the landing page shows |
| `/?anything=...` with the landing page on | `302` to `/tenant?anything=...`, as today |
| `/tenant#signup` when sign-up is off | Sign-in card, no error |
| `/tenant#key` | The API key block opens, as clicking "Use an API key instead" does today |
| A narrow phone screen | Both pages stack into one column. The sign-in product panel is hidden below 920 px. No horizontal scroll at 375 px |
| Theme | Light by default on both pages. The sign-in panel follows the portal theme; the landing page uses the same saved choice (`shield.portal.theme`) and has its own switch |
| JavaScript disabled on the landing page | Content and Sign in still show. Start free trial needs the config call, so it does not show |
| Google Fonts blocked (air-gapped) | System font fallback, no broken layout |

## 8. Test plan (Definition of Done)

**Landing route** (`tests/test_landing_page.py`, new):
- flag off: `GET /` gives `302` to `/tenant` and keeps the query;
- flag on: `GET /` gives `200` with the landing HTML;
- flag on with a query: `302` to `/tenant?query`;
- flag on with a `shield_portal_session` cookie (any value): `302` to `/tenant`, and no
  session store read (spy on `portal_sessions.get_session`);
- the landing page's first script runs under node with `votal_tenant_key` set (it
  calls `location.replace('/tenant')`), unset (it does nothing), and with
  `localStorage` throwing (it does nothing);
- the sign-in screen shows "Back to Votal Shield" only when `/landing-config` says
  `landing: true`;
- the flag is read per request (toggle without restarting);
- `/landing-config` returns validated URLs. `javascript:`, `http:` and data URLs are dropped.

**Landing content** (static checks):
- the top bar has Sign in to `/tenant` and Start free trial to `/tenant#signup`;
- no em dashes;
- no `<script src=` from outside the page;
- every docs link names a page in `docs/` (front-matter `permalink`), so a renamed
  or deleted guide fails the test;
- the page script runs under node with `/v1/signup/config` answering available,
  unavailable and erroring, and the buttons are right in each case.

**Sign-in screen:**
- every id and function the existing suites pin is still present, with no edits to those suites;
- SSO renders before email and password;
- node checks of the hash handler: `#signup` with sign-up available or not, `#link`,
  `#key`, an unknown hash, and an XSS-shaped hash, which must be ignored and never
  reach the DOM;
- the page script parses.

**Visual check:** both pages in the browser pane at 1440 px and 375 px, light and dark, every sign-in method clicked through on a local admin plane.

**Suite:** full suite green in a clean venv; the CI `pytest` gate passes.

## 9. Tasks (one branch, one commit each)

1. **Sign-in screen** (`static/tenant.html`):
   - the two-column layout and product panel;
   - SSO first;
   - the hash handler;
   - tests.
2. **Landing page:**
   - `static/landing.html`, from the mockup with real docs links;
   - the `GET /` flag and `/landing-config` in `admin_app.py`;
   - tests.
3. **Docs:**
   - the operator flags in `docs/signup-and-api-keys.md` (the `/self-serve-signup/` page);
   - a line in `docs/portal-sso.md` on the new layout.

## 10. Decisions (approved 2026-12-11: D1 off by default and on for shield.votal.ai, D2 SSO first, D3 Contact us or hidden)

- **D1. Landing page default.** Recommended: off, turned on for shield.votal.ai
  only. Alternative: on everywhere, with `SHIELD_LANDING_PAGE=off` for on-prem.
- **D2. Order on the sign-in card.** Recommended: SSO first, then email and password.
  Alternative: keep today's order, with password first when it is on.
- **D3. When self-serve sign-up is off.** Recommended: the main button becomes
  Contact us to `SHIELD_LANDING_CONTACT_URL`, or is hidden when that is unset.
  Alternative: always show Start free trial and let the sign-up card explain that
  sign-up is closed.
