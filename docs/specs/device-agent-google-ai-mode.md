---
title: "Spec: Google Search AI Mode on the device agent"
layout: default
nav_exclude: true
permalink: /specs/device-agent-google-ai-mode/
description: The laptop agent screens prompts typed into Google Search AI Mode (www.google.com/search?udm=50), as the browser extension already does. Opt-in per tenant; normal searches are never screened.
---

# Spec: Google Search AI Mode on the device agent

> Status: **APPROVED** (2026-12-02, "approved, build task 1"). Tasks 1-4 built; release and manual Mac test after merge.
> User: "google.com search
> is not supported in ondevice, its supported in extension ... it works in
> extension but can agent also do it? plan and spec".
> Planes:
> - **device agent** (laptop): the proxy screens AI Mode prompts;
> - **admin**: a Device DLP policy switch and the root CA warning;
> - **data**: unchanged. The prompt goes to `/guardrails/input` with the
>   device key, as for every other AI host.

## 1. Problem & outcome

The browser extension screens Google Search AI Mode
(`docs/specs/extension-google-ai-mode.md`). The device agent does not:
`www.google.com` is not in `ai_hosts`, so the PAC sends it DIRECT. Even if a
tenant added it, nothing would be screened, because both AI Mode requests are
**GETs** with the prompt in the URL, and the agent only screens request
bodies (`capture.BODY_METHODS` = POST, PUT, PATCH; `proxy.request` returns
early for anything else).

Measured in Chrome on 2026-12-02 (signed-in account, AI Mode):

| Prompt | Request | Where the prompt is |
|---|---|---|
| First prompt (New Tab AI Mode button, address bar, google.com box) | `GET https://www.google.com/search?udm=50&q=...` (top-level navigation) | `q` |
| Follow-up (the "Ask anything" box on the AI Mode page) | `GET https://www.google.com/async/folif?...&udm=50&...&q=...` (in-page request) | `q` |
| Everything else on the page | `POST /gen_204` (logging), `POST /wizrpcui/.../batchexecute` (page RPCs), `GET` static files from `www.gstatic.com` | not a prompt |

**Outcome.** With the switch on, a prompt typed into AI Mode in any browser on
the laptop (not only browsers with the extension) gets the laptop's DLP rules
and then the Shield check, like a chatgpt.com prompt. Blocks show a page that
says so. It shows in Telemetry as destination `www.google.com`, and in
`agent.log` as `shield: www.google.com ... shield_ok block`.

Observable success: on a Mac with the switch on, the margin prompt typed into
AI Mode (first prompt and a follow-up) is blocked in enforce mode, and a normal
Google search for the same words is not touched.

**Non-goals.**
- Normal Google search, Images, News, Lens, Maps, Gmail, Docs. Only `udm=50`
  requests are read; `mail.google.com`, `docs.google.com` and the rest never
  reach the proxy (section 5).
- Redacting a prompt inside a URL. A redact verdict blocks instead, as in the
  extension ("a redaction cannot be applied to a prompt already in the URL").
- Gemini (`gemini.google.com`), already an AI host.
- AI Overviews on normal results pages: Google writes those, the person typed
  a search, not a prompt.

## 2. Plane & latency contract

- **Device agent only** for the screening. The Shield call is the existing
  `POST /guardrails/input` with the device key; no server change on the guard
  path. Off hot path for every other caller, no guarded-traffic impact.
- **Admin plane:** a switch in Device DLP > Policy (section 4) and the existing
  root CA warning. No new admin imports.
- **Laptop latency.** With the switch on, all `www.google.com` traffic from
  the laptop goes through the local proxy (TLS is decrypted locally, never
  sent anywhere). Normal searches are not screened: one local hop, and Chrome
  uses HTTP/2 over TCP instead of QUIC for that host. AI Mode prompts wait for
  the Shield check like any other AI prompt (`model.wait_ms`, 5 s today).
  This is why the switch is off by default.

## 3. Data model

- **Policy:** one new field, `google_ai_mode` (bool, default `false`), in the
  Device DLP policy (`core/dlp/device_policy.py`, carried in the signed
  bundle like `privacy`). When true, the bundle's effective `ai_hosts`
  includes `www.google.com`. Validation: true or false only.
- **Why a switch and not just an `ai_hosts` entry:** with
  `www.google.com` in `ai_hosts`, the agent would sweep every Google POST
  (`gen_204`, `batchexecute`) with the DLP rules, which means false blocks
  on Google's own page traffic and noise in `agent.log`. The switch turns on
  a dedicated reader that screens only the two AI Mode GETs (section 4).
  A `www.google.com` added to `ai_hosts` by hand is moved into the switch
  (removed from `ai_hosts`, `google_ai_mode` set true) rather than refused:
  `validate_policy` also runs on every read of a stored policy, so a refusal
  would break a tenant that already saved one. A policy whose only AI host is
  `www.google.com` is left as stored. `google_ai_mode: false` is dropped, so
  turning it off restores the policy's original hash. The bundle's `ai_hosts`
  never gains the host (agents before 0.5.7 read it), and neither does the
  read-only `/v1/shield/discovery/lists` answer for proxy shippers, since only AI Mode
  searches are screened, not the whole host. (Amended in task 2.)
- **Redis:** no new keys. The tenant root CA record
  (`device_ca_root:{tenant_id}`, `core/dlp/device_ca.py`) already lists its
  `hosts`; turning the switch on makes `missing_hosts` include
  `www.google.com` until the root is reissued.
- **Telemetry:** unchanged rows (`device_prompt` metadata, destination
  `www.google.com`, `X-Shield-Capture` as the policy says).

## 4. API / interface

**Agent (laptop), `packages/votal-device-agent`:**
- `engine.py`: `google_ai_mode` read from the bundle; `is_ai_host` includes
  `www.google.com` only when it is on (exact host, no subdomains).
- New `capture.screen_url(engine, *, method, host, path, app)`: for
  `www.google.com` only. Screens when the method is GET, the path is `/search`
  or `/async/folif`, and `udm=50`; the prompt is `q` (URL-decoded, trimmed,
  at most 8,000 characters, the same cap as full capture). Same
  `engine.check(..., last_user=q)` call as the other hosts, so rules, Shield,
  monitor and enforce behave as for chatgpt.com.
- `proxy.request`: for `www.google.com`, call `screen_url` and **never**
  `screen_http` (no body sweep of Google's other requests). Other hosts are
  unchanged.
- Verdicts:
  - **allow / flag / monitor:** the request goes to Google unchanged.
  - **block / redact / justify:** `/search` (a page load) gets a 403 HTML page
    "Blocked by your company's AI data policy: not sent to Google AI Mode", plus
    the justify link when there is one; `/async/folif` (in-page) gets a 403
    with the JSON body `blocks.block_response` already builds, and AI Mode
    shows its own error.
  - **No verdict:** the policy's `fail_mode`, as for every host.
- **PAC and CA coverage (applies to every host, found while writing this):**
  today the PAC routes every `ai_hosts` entry to the proxy even when the
  laptop's CA does not cover it (`issue_intermediate` signs the intersection
  of policy hosts and the root's hosts). The proxy then serves a certificate
  the browser rejects, so the site breaks; the portal says "not inspected"
  instead. The agent will route and intercept only hosts its current CA
  covers (`ca.covers`), and report the rest in `status` as
  `capture.uncovered_hosts` and in the heartbeat. For this feature: turning
  the switch on before the new MDM profile is on a Mac leaves Google working
  and uninspected on that Mac, instead of breaking every Google search.

**Admin plane (`static/tenant.html`, Device DLP > Policy):** a checkbox
"Google Search AI Mode (www.google.com, AI Mode only)" that sets
`google_ai_mode`, with the trade-off line from section 2 and, when the root
does not cover it, the existing reissue warning ("Reissue it and upload the
new profile"). Policy writes go through the existing policy route and its
write gate; no new route.

## 5. Security & backward compatibility

- **Default off.** Nothing changes for a tenant until it turns the switch on.
  No escape-hatch flag needed: the switch is the opt-in.
- **Only `www.google.com`.** The CA's name constraint is the DNS subtree
  `www.google.com`, which covers that host and its subdomains (there are
  none in use), and never `google.com`, `mail.google.com`, `accounts.google.com`
  or `docs.google.com`. A stolen laptop CA key can impersonate
  `www.google.com` too while it is valid (at most 7 days): stated in the
  portal line and the runbook.
- **Normal searches are decrypted on the laptop but not read.** The reader
  looks at the method, path and `udm` before anything else and returns at once
  for everything that is not AI Mode. Nothing about normal searches is logged,
  counted or sent to Shield.
- **Turning it on needs the MDM profile updated on Macs.** The tenant root
  must cover `www.google.com`: reissue the root (portal button, or download a
  new kit, which reissues it) and push the new profile. Until then, Macs keep
  Google working and uninspected (section 4 coverage fix). Windows laptops get
  a new device CA on the next policy sync, as for any new host.
- **Pinned apps.** Apps other than browsers that talk to `www.google.com` and
  refuse the local CA hit the existing pinned-app handling. Under
  `pinned_host_action: block` they would lose `www.google.com`; the portal line
  says to keep `www.google.com` at `allow_and_log` there.
- **Extension and agent together** screen the same prompt twice (two Shield
  calls), as on chatgpt.com today. No change.

## 6. Packaging & deploy

- No new dependencies. No new `admin_app.py` imports (the policy module is
  already in `Dockerfile.admin`).
- Agent release **0.5.7**; `DEFAULT_AGENT_VERSION` bump in `core/dlp/kits.py`.
- Rebuild both images (policy validation and portal).
- Rollout per tenant: turn the switch on, reissue the root or download a new
  kit, push the new profile to Macs, check one Mac with the manual test below.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| `q` missing or empty (`/search?udm=50` with no prompt) | Pass, nothing sent |
| `q` over 8,000 characters | First 8,000 checked, `truncated` noted, as for bodies |
| `udm=50` repeated, or `udm=500` / `udm=5` | Exactly one `udm` equal to `50`, else not AI Mode (same as the extension's `isAiModeUrl`) |
| A `q` with `%`-escapes, `+` for spaces, non-UTF-8 bytes | `urllib.parse` decoding, replacement characters, never raises |
| POST to `www.google.com` (gen_204, batchexecute) | Never screened, never logged |
| Google renames `/async/folif` or moves the prompt out of `q` | Follow-ups stop being screened; first prompts still are. A test pins the two paths so a change is a code change; `agent.log` notes AI Mode GETs to other `/async/` paths at debug level for diagnosis |
| Switch on, root not reissued (Mac) | `www.google.com` not routed, not intercepted; `status` lists it in `uncovered_hosts`; portal shows the reissue warning |
| Agent down | The PAC's `fail_mode` as today: `allow` sends Google DIRECT, `block` makes `www.google.com` unreachable. The portal line says `fail_mode: block` blocks all Google search while the agent is down |
| Shield slow or down | `fail_mode`, as for every AI host |
| Monitor mode | Checked and logged, never blocked |

## 8. Test plan (Definition of Done)

- **Policy:** `google_ai_mode` defaults false, must be a bool, is carried in the
  bundle and `for_fleet`; `www.google.com` in `ai_hosts` by hand is moved into
  the switch (left alone when it is the only host); `false` is dropped; effective
  hosts include it only when on; the tenant root, each laptop's intermediate and
  a new Mac kit cover it once on.
- **Reader (`screen_url`):** first prompt and follow-up shapes from the table in
  section 1 (real URLs from the measurement, with tokens replaced); not AI
  Mode (`udm` missing, `2`, `500`, repeated), wrong host, wrong path, POST,
  empty `q`, huge `q`, bad escapes; block, redact (blocks), justify, allow,
  monitor; the HTML page for `/search` and JSON for `/async/folif`.
- **Proxy:** a POST to `www.google.com` with a secret in the body is not swept
  and not logged; a chatgpt.com POST is still screened (regression).
- **Coverage:** PAC and `tls_clienthello` skip hosts the CA does not cover;
  `status` and the heartbeat report `uncovered_hosts`; a covered host is
  unchanged (regression for all current hosts).
- **Portal:** the checkbox round-trips the field; the reissue warning shows
  when the root misses `www.google.com`.
- Full suite green in a clean venv; CI `pytest`, `macOS pkg`, `Windows msi`
  pass.
- **Manual on a Mac** (after release): switch on, new kit, profile installed;
  margin prompt as an AI Mode first prompt and as a follow-up is blocked in
  enforce; a normal search for the same words is not; `agent.log` shows
  `shield: www.google.com ... shield_ok block`; Telemetry shows the row.

## 9. Tasks (one PR each, in order)

0. **Measurement** (done, section 1). Repeat on Windows Chrome and Edge in
   task 4's manual test.
1. **CA coverage in the agent (every host):** route and intercept only covered
   hosts; `uncovered_hosts` in `status` and the heartbeat; tests. Agent
   0.5.7-dev, no release.
2. **Policy switch:** `google_ai_mode` in `core/dlp/device_policy.py`
   (validation, bundle, effective hosts, a hand-added `www.google.com` moved
   into the switch); kits and root coverage use the effective hosts; tests.
   Built.
3. **Agent reader:** `capture.screen_url`, the proxy routing for
   `www.google.com`, the HTML block page; tests; version 0.5.7 and
   `DEFAULT_AGENT_VERSION`. Built: the engine adds `www.google.com` to its
   AI hosts only when the bundle's switch is on (so PAC, CA and coverage
   follow), `Engine.reads_urls` routes it to `screen_url`, and both
   `screen_http` and WebSocket screening skip it.
4. **Portal + docs:** the Policy checkbox and warning; `docs/device-dlp-agent.md`
   and the runbook (turning it on, profile update, `fail_mode` note); release
   `device-agent-v0.5.7`; manual Mac test.
