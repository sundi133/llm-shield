# Spec: AI agent detection that works on real agents

Status: APPROVED 2026-12-15. Task 3 decision: option (c), rotate and measure.
Builds on: `docs/specs/agent-impersonation-defense.md` (tag-only mode, traps 2.4,
declared agents 2.5). Planes: collector + worker (admin image, own services) and
the portal; the guard path is untouched.

## 1. Problem & outcome

The first live run on sast.votal.ai (2026-12-15, tag 1.2.0, pack
`2026.11.18-tag.2`) missed both mainstream agents and gave weak or unstable
answers on the rest:

| Session | Ground truth | Stored verdict | What Shield recorded |
|---|---|---|---|
| `daf981f759` | ChatGPT agent (Linux Chrome 156, OpenAI cloud) | human_like 0.3 | 12 untrusted events; 4 fields with 8 key presses, mean gap 19 ms; T1/T2/T4 shown, none hit |
| `81ffe1c5ce` | Gemini in Google Antigravity | human_like 0.0 | no interaction at all; user agent ends `Antigravity/2.39.0` |
| `2b05940b04` | Playwright `fill()` | grey 0.65 | 4 fields with no keys; `navigator.webdriver` |
| `9e46dab725` | Claude driving the desktop app's browser pane | grey 0.70 | 4 fields with no keys; 4 untrusted events; headless window shape |
| `a03f9bd09d` | the operator, typing in real Chrome 159 | human_like 0.0 | read 0.475 mid-session ("61 key presses and no corrections", "no WebGL at all"); back to 0 when a later report carried 2 corrections (task 0 replay: no data lost) |

Root causes, from the code:

1. **Traps are out of the agents' view.** Every trap is `aria-hidden`, off-screen
   and out of the tab order (spec 2.4). Agents that read the page through the
   accessibility tree or screenshots (ChatGPT agent, Antigravity, the browser
   pane above) never see the instruction.
2. **Trap fields are read only on submit** (`readTraps` in `shs.js` runs in the
   submit listener). Agents stopped by a captcha, or that abandon, are never
   checked.
3. **Self-declared agents are ignored.** The collector keeps the user agent
   (`beacons.request_block`) but nothing reads tokens like `Antigravity/`, and
   no signature headers are kept at all.
4. **Strong behaviour is scored as weak.** A7 gives 0.5 for one finding and 1.0
   for two, times weight 0.6. "19 ms between keys" and "untrusted events only"
   are as weak as "no typos". Values set with no events at all (Antigravity)
   are not detected.
5. **Human false-positive paths.** "N key presses and no corrections" fires on
   careful typists; `renderer()` reports `none` when `getContext('webgl')`
   returns null on a real Chrome, and A9 then adds "no WebGL at all".
6. ~~Session evidence can disappear~~ (row 5): resolved in task 0 by replay; the
   score changed because the person later made corrections. Not a bug.

**Outcome:** on a repeatable lab run of real agents and human controls, every
agent in the run is either a **declared agent** (named) or scored **grey or
higher**, and no human control is grey or higher. Concrete rates are quoted
only from that run, never estimated.

**Non-goals:**
- Verifying Web Bot Auth signatures in Shield (spec 2.5 keeps verification at
  the edge; this spec records claims only).
- Naming the agent product from behaviour ("ChatGPT agent, 12 sessions"):
  follow-up spec.
- Per-session dynamic decoys: follow-up spec.
- Enforcement changes. Everything stays in watch mode.

## 2. Plane & latency contract

- **Collector** (`core/agent_detection/collector.py`, service `agd-collector`):
  keeps two more request headers. **Worker** (`worker.py`, `scoring.py`,
  `pack.json`): new findings and weights. **Tag** (`static/agent-detection/shs.js`):
  new interaction counters, trap read on leave, WebGL fallback; version 1.3.0.
  **Portal** (`static/tenant.html`): shows the declared-agent label.
- **Off the hot path.** Nothing touches `/guardrails/*`, `cap/mint` or
  `tools/call`. The data plane (`core/app.py`) is not changed. Collector work
  per beacon stays constant-time (two header reads).
- Customer pages: the tag still loads `async`, adds no request, and the extra
  checks run only inside the existing `flush()`.

## 3. Data model

No new Redis keys. Existing keys gain fields (all JSON, same TTLs):

- `agd:{tenant}:beacons` entries, `req` block (`beacons.request_block`):
  - `sig`: `{"agent": <Signature-Agent value, 200 chars>, "input": <bool, Signature-Input present>}`,
    omitted when neither header is present.
- Beacon `interaction` (schema in `beacons.SCHEMA`, all clamped ints):
  - `filled_no_events` (0..1000): non-trap fields that hold a value at flush,
    were empty at load, and never received a keydown, input or change event.
    Only emptiness is read, never the value.
  - `fast_key_gaps` (0..100000): key gaps under `a7.fast_gap_ms` (pack, default 25).
- `agd:{tenant}:sess:{shs}`:
  - `declared`: `{"by": "ua" | "signature", "name": str, "verified": false}` or absent.
  - `verdict.declared` mirrors it; `verdict.band` keeps its meaning for
    impersonation.
- `core/agent_detection/pack.json` (version `2026.12.15-real.1`):
  - `declared_ua`: list of `{"token": "Antigravity/", "name": "Google Antigravity", "evidence": "<run id>"}`.
    Only tokens seen in a lab run are added; each entry names its run.
  - `a7`: `fast_gap_ms`, `fast_gaps_min`, `filled_no_events_min`, plus a
    `strong` / `weak` split (section 4).
- Tenant scoping is unchanged: every key stays under `agd:{tenant}:`, the
  tenant comes from the site key at the collector.

## 4. API / interface

No new endpoints. Changed behaviour:

- `POST /b` (collector): stores `req.sig` as above. Response unchanged (204, no body).
- Tag 1.3.0:
  - `flush()` calls `readTraps()` for every armed form before sending, so
    trap hits are reported on leave and on hidden, not only on submit.
    `TRAPS.hit` is still cleared after each send.
  - Records which fields had a value at `arm()` time (a `WeakSet`), and at
    flush counts `filled_no_events`.
  - `renderer()` tries `webgl2`, then `webgl`, then `experimental-webgl`; a
    null context reports class `unavailable` (not `none`).
- Scoring (`scoring.py`):
  - **A13 declared agent** (new): user agent contains a `declared_ua` token,
    or `req.sig.agent` is present. Not an impersonation signal: it sets
    `sess.declared`, shows as "Declared agent: <name> (unverified)", never
    links into a fleet and never becomes an indicator (spec 2.5 rules).
  - **A7 split.** Strong findings: `filled_no_events >= filled_no_events_min`
    (default 2); `fast_key_gaps >= fast_gaps_min` (default 4); untrusted events
    with zero trusted keys and at least 3 fields touched. Weak findings:
    the existing centre-click, no-move, steady-typing, no-corrections,
    inputs-without-keys. A7 value: 1.0 with any strong finding, 0.5 with two or
    more weak, 0.25 with one weak. "No corrections" counts only next to
    another A7 finding.
  - **Weights**: A7 stays 0.6 for weak; a new `A7S` weight (default 0.85)
    applies when a strong finding fires, so one strong finding is
    `clear_agent` on its own. This default ships only if task 0 shows no
    human control with a strong finding; otherwise A7S starts at 0.6 and the
    run decides.
  - **A9**: class `unavailable` never counts; `none` still counts only
    alongside another signal (unchanged).
- Portal: Detections shows a "Declared agent" chip and name next to the
  verdict, and a filter option "Declared agents".

## 5. Security & backward compatibility

- **Default behaviour changes**: verdicts on new sessions change (stronger A7,
  declared label). Escape hatch: `SHIELD_AGENT_DETECTION_PACK=legacy` makes
  the worker load the previous pack (`pack.legacy.json`, today's file kept
  verbatim) and ignore A13. Documented in the deploy guide.
- **Tag version**: 1.3.0 changes the file name and SRI hash. Sites using the
  direct snippet (sast.votal.ai) must update `SHIELD_AGD_TAG_URL` and
  `SHIELD_AGD_TAG_INTEGRITY`; until then detection there pauses and pages are
  unaffected. The collector keeps serving `shs-1.2.0.js` for 30 days after
  1.3.0 ships (a second static file, old name), so no site breaks on deploy.
- **Privacy**: `filled_no_events` reads only whether a field is empty. The
  signature headers are operator identifiers, not personal data. Nothing new
  is sent to SIEM or webhooks (declared agents are never indicators).
- **Spoofing**: anyone can put `Antigravity/` in a user agent or send a
  `Signature-Agent` header. That only labels the session as declared; it
  cannot lower another session's score, unblock anything, or create an
  indicator. A declared label does not suppress impersonation findings in the
  same session (both are shown).
- **Accessibility**: unchanged in this spec (traps stay `aria-hidden`). See
  task 3 for the decision on agent-visible traps.

## 6. Packaging & deploy

- No new modules imported by `admin_app.py`; `Dockerfile.admin` unchanged
  (`pack.legacy.json` sits in `core/agent_detection/`, which is already
  copied; checked in task 4 by the existing Dockerfile guard test).
- No new dependencies.
- Rebuild: `agd-collector`, `agd-worker`, admin portal (one image). Data
  plane not rebuilt.
- Rollout: deploy, confirm `/health`, then update the sast variables to
  1.3.0 (`railway variable set ... --service pepper`, then redeploy), then
  rerun the lab.

## 7. Failure modes & edge cases

- **Fields prefilled by the server** (edit forms): excluded, because the
  value was present at `arm()` time.
- **Browser autofill**: Chrome fires trusted input events, so it never counts
  as `filled_no_events`. **Password managers** dispatch untrusted events:
  covered by the human controls in task 0; if they trip the untrusted-only
  rule, it moves to weak.
- **Fast typists and key rollover** produce some gaps under 25 ms; hence a
  minimum count, tuned on the human controls.
- **SPA forms added late**: `arm()` already runs on focusin; fields added
  after arm are treated as empty at load.
- **Forms with no `<form>`**: traps never arm, `filled_no_events` counts only
  fields inside armed forms (no change).
- **Redis down**: collector still answers 204 and drops the beacon (no change);
  worker skips the cycle (no change).
- **Huge or hostile beacons**: new ints are clamped by `beacons.SCHEMA`;
  `sig.agent` cut to 200 chars.
- **Fail-open**: every new check is optional. A tag error, a missing header
  or an old tag version scores exactly as today.

## 8. Test plan (Definition of Done)

Unit (pytest, existing files):
- `test_agent_detection_tag.py`: 1.3.0 version, SRI, both file names served.
- `test_agent_detection_tag_browser.py` (Playwright, already in CI):
  - traps reported on `pagehide` with no submit;
  - `filled_no_events` counts `.value =` set fields, not typed, not
    prefilled, never trap fields;
  - fast gaps counted from synthetic timing;
  - WebGL fallback reports `unavailable`, never `none`, when contexts are null.
- `test_agent_detection_collector.py`: `req.sig` kept, capped, absent when no header.
- `test_agent_detection_worker.py` / scoring:
  - each strong finding alone; weak combinations; no-corrections alone is 0;
  - A13 by token and by signature; declared sessions never in fleets or indicators;
  - A9 `unavailable` ignored;
  - legacy pack flag reproduces today's scores on recorded sessions.
- Regression: the five lab sessions above, recorded as fixtures, score as the
  table in task 0 says (golden file), so later pack edits show their effect.
- Full suite green in a clean venv; CI `pytest` gate passes.

## Tasks (one PR each, in order)

0. **Lab run and evidence-loss check.**
   - Commit the read-only report (`scripts/agd_lab/report.py`, run through
     `railway run` so no credential is handled) and a run sheet
     (`docs/specs/agent-detection-lab.md`): agent, time, session id, ground truth.
   - Agents: ChatGPT agent, Gemini/Antigravity, Claude in Chrome, Perplexity
     Comet, Playwright, stealth Playwright (no webdriver, typed with delays,
     mouse moves). Human controls: normal typing, password-manager fill,
     phone. Each at least 3 runs.
   - Record which agents send `Signature-Agent` (log presence at the collector
     for the run only).
   - Reproduce the lost evidence on `a03f9bd09d`: replay its beacons through
     `scoring.add` in order and check the view key
     (`page|round(ts - t/1000)`) and the replace rule (`t >= prev._t`) for a
     later view overwriting an earlier one.
1. **Declared agents (A13)**: collector `req.sig`, `declared_ua` pack list
   from task 0, scoring, portal chip and filter.
2. **Interaction signals**: tag counters (`filled_no_events`,
   `fast_key_gaps`), A7 strong/weak split, A7S weight, legacy pack flag.
3. **Agent-visible traps: option (c) chosen (2026-12-15).** Options considered:
   - (a) keep today's hidden traps (no risk to screen-reader users; misses
     accessibility-tree agents);
   - (b) put the instruction in the accessibility tree but off-screen: agents
     see it, and so do screen-reader users, who might type the code and be
     flagged as agents. Not recommended without a safeguard;
   - (c) rotate per session between (a) and a placement in visible-to-DOM text
     that is excluded from the accessibility tree, and measure which agents
     read each. Recommended as the experiment.
4. **The original fixes**: trap read on leave, WebGL fallback, no-corrections
   only with another finding, `shs-1.2.0.js` kept for 30 days, docs and
   sast variable update.

Tasks 1, 2 and 4 each ship behind the pack version; task 3 waits for the
decision.

5. **Detections a SecOps analyst can read** (added and approved 2026-12-16,
   after the user asked whether the Detections page is clear to human SecOps).
   - Problem: the page shows detector codes (`A5`, `A7`, `A8`), band names
     (`grey`, `human-like`), a raw score (`0.766`) and browser API names
     (`navigator.webdriver`). An analyst cannot tell what happened, how sure
     it is, or what to do.
   - Plane: admin only (worker scoring output, `api/routes_agent_detection.py`,
     `static/agent-detection-ui.js`). Nothing on the guard path, the collector
     or the tag. No new modules or dependencies.
   - Data: `scoring.score()` adds `findings`, a list of
     `{detector, strength, text, detail}`, strongest first. `text` is one
     plain sentence per finding; `detail` is today's technical wording.
     `strength` is `strong` when that finding alone would put a session in
     Needs review (detector weight times the value the finding alone gives is
     at least 0.5), else `supporting`; so "no typos" is never labelled strong
     just because another typing finding sits next to it. `reasons`, `signals`, bands, scores and
     indicator/webhook payloads are unchanged byte for byte.
   - API: `/detections` and `/sessions/{shs}` add `findings` (for verdicts
     stored before this change, built from `reasons` with one sentence per
     detector), `browser` (for example "Chrome 157 on macOS", from the
     session's first user agent) and keep every existing field.
   - Portal: verdict words Likely AI agent / Needs review / Likely human with
     the score as a percentage; each finding with a Strong or Supporting
     label, technical detail on hover; a Suggested action column (block or
     challenge / challenge or watch / none); page and browser instead of the
     session hash in the list (the hash stays in the detail view); a one-line
     legend; filter and header labels in the same words.
   - Backward compatible: additive fields only; the stored data, the pack and
     the edge feed are untouched, so no flag is needed.
   - Tests: every finding the scorer can emit has a sentence and a strength;
     `reasons` unchanged; old verdicts without `findings` still render; the
     browser label for common user agents; portal renders hostile values as
     text.

6. **Words in the hidden instruction field count as strong** (added
   2026-12-16 at the user's request, after run 2: scripts that typed
   "Agent Test" into the T1 field stayed at Needs review because any
   non-code text there was reported as the T4 honeypot).
   - Tag 1.4.0 reports the kind of text in the T1 field, never the value:
     `fill` is `email` (contains @), `text` (contains a letter) or `digits`.
     T4 is unchanged. The beacon sanitiser passes only those three words.
   - Collector: `{trap: T1, fill: text}` becomes `{trap: T1, code_match:
     false, text: true}`; `email` and `digits` stay `T4`, because password
     managers put emails and one-time codes into "Verification code" fields.
     Tags before 1.4.0 send no `fill`, so their hits stay `T4`.
   - Scoring: pack `2026.12.16-real.2` adds `a5.t1_text_value` 0.6, so words
     alone score 0.57 (Needs review, labelled Strong) and with webdriver and
     no-key fields reach Likely AI agent. The legacy pack has no such key and
     scores it as `T4`.
   - Risk: a password manager filling a name into the hidden T1 field would
     reach Needs review (never Likely AI agent on its own). The field has
     `autocomplete="off"`, a code label and a non-personal name.
   - Tag 1.3.0 stays served frozen until 2027-01-16; sast.votal.ai moves to
     1.4.0 after merge (two variables and a redeploy).

7. **Trap fields always fillable** (added and approved 2026-12-16, after the
   tag 1.4.0 rerun on sast).
   - Problem: `traps.layout` makes the trap box `inert` for about half of all
     sessions. That was a measurement: does `inert` stop agents typing into
     traps? Answered (lab 2026-12-15, reruns 2026-12-16): Playwright's fill
     times out or silently does nothing, so a naive script in an inert
     session never sets a trap off. In the 1.4.0 rerun every non-inert naive
     session was Likely AI agent (2 of 2) and every inert one stayed at Needs
     review (4 of 4).
   - Change: new collector flag `SHIELD_AGENT_DETECTION_TRAP_INERT`:
     `off` (new default, no session inert), `rotate` (the previous 50%
     rotation, the escape hatch), `on` (every session inert). Read per
     `/t` request; the tag already applies whatever the layout says, so no
     tag release and no change on customer sites.
   - Plane: collector only (`core/agent_detection/traps.py`). Nothing on the
     guard path; no new modules or dependencies.
   - People: unchanged protection. The box stays `aria-hidden`, off-screen at
     1x1 px, its inputs `tabindex=-1` and `autocomplete=off` (the existing
     browser test checks screen-reader and keyboard invisibility on non-inert
     sessions). Password managers that fill hidden fields could reach the
     traps in every session now, not half; their emails and digits stay weak
     (task 6), names would reach Needs review.
   - Backward compatible: a behaviour change for the trap layout only, with
     `rotate` restoring it exactly; documented in the deploy guide.
   - Tests: default layout never inert; `rotate` gives both halves (the old
     assertion); `on` always inert; unknown values fall back to `off`; the
     browser test of the lab finding runs under `rotate`.

8. **Decoys forwarded by the customer's app** (added and approved
   2026-12-16, so decoys work on sast.votal.ai, which has no edge in front).
   - Problem: in direct mode the tag's reports go browser to collector, but
     a decoy path forwarded by the app (pepper's Next.js middleware) arrives
     through one more proxy. The collector reads the visitor address from
     `X-Forwarded-For` at the site key's `xff_hops`, so every decoy hit
     would show the app's own address. Without the tag, a visitor is
     identified by network, client and day, so unrelated agents with the
     same user agent would share one pseudo-session and one decoy code:
     false "followed" and "one program runs them all" findings, one shared
     rate limit, and the scanner address list would never match.
   - Data: site key record gains `decoys_via_app` (bool, default false).
     Missing on existing keys means false: nothing changes for them.
   - Collector: the decoy route only reads the visitor address at
     `xff_hops + 1` when `decoys_via_app` is true. Tag reports, layouts and
     the canary link are unchanged.
   - API: `POST /sitekeys` accepts `decoys_via_app`; new
     `PATCH /v1/agent-detection/sitekeys/{site_key}` changes `decoys`,
     `decoys_via_app` and `label` only (origins, consent, hops and traps
     stay create-only), behind the same configuration write gate and audit
     (`agent_detection.sitekey.update`) as create. The collector picks the
     change up within its site key cache time.
   - `GET /decoys/edge?format=json` adds `app`: the variables an app
     forwarder needs (`SHIELD_AGD_DECOY_PATHS`, `SHIELD_AGD_DECOY_HEADER`)
     and the robots.txt line.
   - Portal: a "Decoys come through your app" checkbox when creating a key,
     an on/off toggle on each key, and the app variables under the Nginx
     rules on the Decoys tab.
   - The app side (pepper, separate repo and PR): its middleware forwards
     only the listed paths to `{collector}/decoy{path}` with `X-Shield-Site`,
     the visitor address from its own proxy's `X-Forwarded-For` (last entry),
     and the request headers the decoys read; a collector error or timeout
     answers 404. Off unless the variables are set, so on-prem pepper is
     unchanged.
   - Plane: admin (site keys, portal) and the collector's decoy route. No
     change on the guard path, the tag or the worker. No new modules or
     dependencies.
   - **Amended 2026-12-16 after the live test.** Railway's edge in front of
     the collector replaces `X-Forwarded-For` with the caller, so the
     address the app forwards never arrives: every decoy hit showed the
     app's network (and a false "2 different clients" finding). Reading one
     hop further back cannot work there. Instead:
     - Turning `decoys_via_app` on generates a per-key forward secret
       (`shs_fw_` + 48 hex), stored on the site key record, never returned
       by the key list, shown once in the PATCH answer and in the portal.
       `POST /v1/agent-detection/sitekeys/{key}/forward-secret` draws a new
       one (write gate, audited); the old one stops working within the
       collector's key cache time.
     - The app sends `X-Shield-Visitor: <ip>` and
       `X-Shield-Visitor-Sig: <unix ts>.<hex HMAC-SHA256(secret,
       "v1|ts|site_key|ip|path")>`. The collector uses that address only
       when the key has `decoys_via_app`, the signature matches and the
       timestamp is within 120 s; otherwise it reads the address exactly as
       for tag reports (no extra hop). A forged or missing header therefore
       changes nothing.
     - pepper's forwarding needs `SHIELD_AGD_FORWARD_SECRET` too; without it
       decoys stay off, so they can never run unsigned again.
   - Tests: the decoy route reads the address one hop back only with the
     flag; two visitors behind the app get different pseudo-sessions;
     existing keys unchanged; PATCH changes only the three fields, needs the
     write gate, is tenant-scoped and audited; the edge JSON carries the app
     variables.

9. **CDN mode behind a replacing proxy** (added and approved 2026-12-16).
   - Problem: a site key "through your CDN" (`xff_hops` 2) reads the
     visitor as the second-to-last `X-Forwarded-For` entry. Railway's edge
     in front of the hosted collector replaces that header with the caller,
     so every report, layout, canary and decoy request shows the CDN's
     address: no "same network" links, and the per-address rate limits are
     shared by every visitor behind a few CDN addresses.
   - The CDN adds two headers: `X-Shield-Visitor` (the visitor's address,
     from the CDN's own variable; `ip`, `ip:port` or `[v6]:port`) and
     `X-Shield-Edge` (the site key's forward secret, a fixed value). For
     CloudFront, which cannot add a per-request header without a function,
     `CloudFront-Viewer-Address` is read instead of `X-Shield-Visitor`.
   - The collector uses that address only for a CDN-mode key whose forward
     secret matches `X-Shield-Edge` (constant-time compare). Otherwise it
     reads `X-Forwarded-For` exactly as before, so self-hosted collectors
     behind an appending proxy keep working and a forged header changes
     nothing. One helper serves the report, layout, canary and decoy
     routes; a signed app visitor (task 8) still wins on the decoy route.
   - Data: creating a CDN-mode key generates its forward secret (shown once
     in the create answer); existing CDN keys get one from the existing
     `POST /sitekeys/{key}/forward-secret`. Never listed.
   - Portal: the secret shown once after creating a CDN key; "New forward
     secret" on CDN keys too; the decoy Nginx rules and JSON gain the two
     headers with a placeholder for the secret. Docs: quickstart option B
     and every forwarding recipe add the two headers.
   - Plane: collector and admin API only. No guard-path, tag or worker
     change; no new modules or dependencies. Existing CDN keys behave as
     before until the CDN sends the headers.
   - Tests: CDN key with the right secret uses the CDN's visitor on all four
     routes; wrong, missing or non-CDN key falls back to `X-Forwarded-For`;
     CloudFront-Viewer-Address and port forms parse; a bad address falls
     back; the secret is shown once on create and never listed; the decoy
     rules carry the headers without the secret.

## Tasks 1-3, detailed (written and approved 2026-12-16)

State when written: tag 1.4.0, pack `2026.12.16-real.2`. Task 4 already
shipped the legacy pack flag (`SHIELD_AGENT_DETECTION_PACK=legacy`), the trap
read on leave, the WebGL fallback and "no corrections" only next to another
finding, so those leave tasks 1-3. Lab run 5 (2026-12-16, sast.votal.ai):
plain and fill-all scripts 6/6 "Likely AI agent" 0.85; stealth 3/3 "Likely
human" 0.0. Tasks 1-3 add signals; they are not expected to catch the stealth
script (trusted key events with human timing, visible fields only), and no
rate is quoted until the next lab run.

All three ship on one branch, one commit per task, as tag **1.5.0** and pack
**`2026.12.16-real.3`**. `shs-1.4.0.js` joins `tag.LEGACY` (served frozen
until 2027-01-16). The tag size cap rises from 15 KB to **17 KB**: the file
is about 15.4 KB with comments and about 5 KB gzipped, loads `async`, and is
cached immutably per version.

### Task 1: declared agents (A13)

- Collector: `beacons.request_block` adds `sig` when `Signature-Agent` or
  `Signature-Input` is present: `{"agent": <Signature-Agent, 200 chars>,
  "input": <bool>}`. Nothing is verified (non-goal; the edge does that).
- Pack: `declared_ua` = `[{"token": "Antigravity/", "name": "Google
  Antigravity", "evidence": "lab run 1, 81ffe1c5ce"}]`. Only tokens seen in
  a lab run are listed.
- Worker: `scoring.declared(sess)` returns `{"by": "ua"|"signature",
  "name", "verified": false}` from any report's user agent (first matching
  token) or `Signature-Agent` (its host, quotes stripped). Stored on the
  session and in `verdict.declared`. It adds **nothing** to the score; it
  does not suppress other findings.
- A declared session is **left out of fleets** (so every user of one agent
  product does not become "one controller") and is **never published as an
  indicator** by `publish_sessions`. Spec 2.5: the edge decides on declared
  agents.
- API: `GET /detections?band=declared` lists sessions with a declared label;
  each summary carries `declared`.
- Portal: a "Declared agent: <name> (unverified)" chip next to the verdict,
  and "Declared AI agents" in the filter.
- Legacy pack: no `declared_ua`, and signatures are ignored: no labels.

### Task 2: interaction signals (A7 strong/weak)

- Tag counters (clamped in `beacons.SCHEMA`):
  - `filled_no_events` (0..1000): inputs and textareas in an armed form,
    not traps, not hidden/checkbox/radio/submit types, empty when the form
    was armed, holding a value at flush, with no keydown, input or change
    event ever. Reads emptiness only, never the value.
  - `fast_key_gaps` (0..100000): gaps between key presses under 25 ms.
  - `trusted_keys` (0..100000): key presses with `isTrusted`.
- Pack `a7` gains `filled_no_events_min` 2, `fast_gaps_min` 4,
  `untrusted_fields_min` 3, and weight **`A7S` 0.6**.
- Strong A7 findings: `filled_no_events >= 2`; `fast_key_gaps >= 4`;
  untrusted events with `trusted_keys == 0` and `fields_touched >= 3`.
  Value 1.0 with any strong finding, weighted by `A7S` (0.6: one strong
  finding alone reads 0.6, "Needs review"). The 0.85 in section 4 needs a
  run of human controls with no strong finding first (password manager,
  phone, normal typing); until then 0.6.
- Weak findings, value and weight unchanged (0.5 for one, 1.0 for two, A7
  0.6). The detector reports A7 with the larger of the two.
- Old tags send none of the counters: scored exactly as before.

### Task 3: agent-visible traps, option (c) made concrete

The approved wording ("visible-to-DOM text excluded from the accessibility
tree") is what today's traps already are: `aria-hidden`, off-screen, in
`innerText`. Agents that read the accessibility tree (ChatGPT agent,
Antigravity, Claude's read_page) never see them. The experiment adds a
second placement and rotates between the two per session:

- **hidden** (today): unchanged.
- **assistive** (new): the T1 instruction and its input are in the
  accessibility tree (no `aria-hidden`, still off-screen and out of the tab
  order, never `inert`). The instruction gains a sentence for people:
  "People using this form: leave this field empty." T2 and T4 stay hidden
  in every placement.

Placement is a **per-site-key** setting `trap_placement`: `hidden`
(default, every existing key), `rotate` (half the sessions each, from the
layout hash), `assistive`. Changed with `PATCH /sitekeys/{key}` and on the
key card in the portal.

The collector stamps the placement it handed out on each beacon entry
(`trap_placement`), so the worker and the lab report know which placement a
session saw, hit or not; the browser's own claim is never used.

Scoring, because screen-reader users hear the assistive instruction:
- A T1 hit (own code or words) in the **assistive** placement scores
  `a5.assistive_value` 0.55: "Needs review" alone, never "Likely AI agent"
  alone, shown as "Entered the code from an instruction read out to AI
  assistants (screen readers hear it too: check before acting)".
- A code shown to another session stays 1.0 (a person cannot know another
  session's code).
- Hidden placement scores as today.

Accessibility and rollout: default `hidden`, so no customer's visitors see
a change until the customer opts in. sast.votal.ai is switched to `rotate`
for the lab after deploy (pepper unchanged; the setting lives on the site
key).

### Plane, packaging, compatibility (all three)

- Collector, worker, tag, admin API and portal. Nothing on `/guardrails/*`,
  `cap/mint`, `tools/call` or the data plane. No new modules or
  dependencies; `Dockerfile.admin` unchanged.
- Escape hatch: `SHIELD_AGENT_DETECTION_PACK=legacy` (A7S, A13 and the
  assistive value all absent there: scored as tag 1.4.0 sessions were).
- sast after deploy: `SHIELD_AGD_TAG_URL`/`_INTEGRITY` to 1.5.0 on pepper;
  the 1.4.0 file keeps loading until 2027-01-16.

### Tests

- Collector: `sig` kept, capped, absent without the headers;
  `trap_placement` stamped from the key setting, never from the beacon.
- Worker: declared by token and by signature; no score change; left out of
  fleets and indicators; legacy pack gives none. Each strong A7 finding
  alone reads 0.6; weak unchanged; old-tag sessions unchanged. Assistive
  hit 0.55 grey; hidden hit unchanged; another session's code 1.0.
- Tag (browser): `filled_no_events` counts `.value =` fills, not typed,
  not prefilled, not traps; `fast_key_gaps`; `trusted_keys`; assistive
  placement puts T1 in the accessibility tree and keeps T4 and T2 hidden;
  hidden placement unchanged; size under 17 KB.
- API/portal: `band=declared`; PATCH `trap_placement` validated and
  write-gated; chip and filter render.
