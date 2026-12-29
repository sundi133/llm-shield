# Spec: Self-onboarding docs for Endpoint and AI Agent Detection

Status: **APPROVED 2026-12-29** with the recommended answer to Q1 to Q5 (section 10).
Branch `spec/self-onboarding-docs`.
Builds on: `docs/signup-and-api-keys.md` (sign-up),
`docs/endpoint-secops-runbook.md`, `docs/device-dlp-agent.md`,
`docs/agent-detection-quickstart.md`, `docs/agent-detection-integration.md`,
`docs/agent-detection-tagless.md`.

## 0. In plain words

Anyone can create a Shield workspace today without talking to us. What happens
next depends on what they came for, and two products have no path a new
customer can find on their own:

- **Endpoint** (the laptop agent, browser extension and coding-agent hooks)
  has about a dozen good reference pages, but no short "protect one laptop"
  page, and nothing in the docs menu.
- **AI Agent Detection** has a good 15-minute quickstart, but it is hidden from
  the docs menu and from search. Its raw-client page, the part that catches
  tools like PentAGI and Strike, is still marked draft.

This spec defines the pages, what each must say, what we fix in existing pages,
and tests that keep the docs true to the product.

## 1. Problem and outcome

### 1.1 What is there today (checked 2026-12-29, main `d284c819`)

| # | Finding | Where | Effect on a new customer |
|---|---|---|---|
| F1 | The docs menu has no Endpoint and no AI Agent Detection entry | `docs/_data/navigation.yml` | They cannot browse to either product |
| F2 | All four agent detection pages have `nav_exclude` and `search_exclude` | front matter | Docs search does not find them either |
| F3 | The raw-client page says "Draft" and that the portal section "arrives in later releases". The portal section shipped in #740 | `agent-detection-tagless.md:13` | They think a live feature is unfinished |
| F4 | The quickstart never mentions raw clients | `agent-detection-quickstart.md` | They test with a pentest agent, see nothing, and conclude it does not work |
| F5 | The quickstart says decoys are not available with the direct script. Decoys can also come through the customer's app (**Decoys come through your app**) | `agent-detection-quickstart.md:65` | They skip decoys for no reason |
| F6 | Endpoint pages send readers to **Enterprise Controls > Device DLP**. The menu says **Endpoints > Endpoint DLP** | `endpoint-secops-runbook.md:52`, `device-dlp-agent.md:48`, `device-dlp-runbook.md:15`, plus three non-endpoint pages | The first portal step cannot be followed |
| F7 | `device-dlp-agent.md` lists five server settings under "What you need". On our hosted Shield they are already set | `device-dlp-agent.md:30` | They think they need Votal before they can start |
| F8 | Every device agent release, 0.20.0 included, is an unsigned pre-release | GitHub releases | Pilot works (`-AllowUnsigned`). Intune will not accept the Mac `.pkg`, and our own runbook says to use a signed release for a fleet |
| F9 | Laptop calls count toward the trial's daily requests. Each laptop fetches its policy and sends a heartbeat every 5 minutes: at least 576 requests a day before any prompt | `core/middleware.py` (`/v1/edge`, `/v1/devices`), `agent.py` `sync_every_s=300` | About 8 always-on laptops use up a 5,000-a-day trial, and then the workspace's calls get `429` |
| F10 | What happens to laptops and to website detection when a trial ends is not documented | `signup-and-api-keys.md` | They cannot plan the end of a trial |
| F11 | The integration guide is written for a partner ("the customer's site") | `agent-detection-integration.md` | A self-serve customer is not the reader |

### 1.2 Outcome

A new customer who signs up alone reaches a first real result from the docs
only, with no message to Votal:

| Product | First result | Target, start of quickstart to result |
|---|---|---|
| Endpoint | A test value typed into an AI tool on their own laptop appears in **Telemetry** | 30 minutes |
| AI Agent Detection | Their own visit appears in **Detections**, then an AI agent's visit is flagged | 15 minutes |
| AI Agent Detection, raw clients | A request that follows a debug hint appears as proven | 45 minutes, by a developer |

The targets are goals. Task 6 measures them with a person who has not used the
product, and the pages then state the measured time.

### 1.3 Readers

| Reader | Comes to do | Starts at |
|---|---|---|
| Security lead, evaluating alone | See it work once, cheaply | A quickstart |
| IT or SecOps admin | Roll out to a fleet and keep it healthy | Endpoint rollout |
| Web developer | Add a script, forward a path, add a recipe | Agent detection quickstart, raw clients |
| SOC analyst | Understand a detection and act on it | Reading detections |

### 1.4 Non-goals

- Changing trial limits, trial enforcement, signing or enrollment. The docs
  state what is true; F8, F9 and F10 are listed as product follow-ups (section 9).
- Rewriting `device-dlp-runbook.md` (1,154 lines). Other pages link to its
  anchors. Only wrong menu paths change.
- Partner, on-premises and operator docs, except where they give a wrong path.
- Detection rates or comparisons with other products.

## 2. Plane and latency contract

Docs, tests and (task 5, optional) portal text on the **admin plane**. Off the
hot path: nothing touches `/guardrails/*`, `cap/mint` or `tools/call`.

## 3. Site structure

### 3.1 Menu (`docs/_data/navigation.yml`)

Two new groups, after **Guardrails & Policies**, and one entry in
**Get Started**:

| Group | Entry | URL | Page |
|---|---|---|---|
| Get Started | Create a workspace | `/self-serve-signup/` | exists |
| Protect Laptops (Endpoint) | Start here | `/endpoint/` | **new** (E1) |
| | Quickstart: one laptop | `/endpoint-quickstart/` | **new** (E2) |
| | Roll out to a fleet | `/endpoint-secops-runbook/` | edit (E3) |
| | Device agent guide | `/device-dlp-agent/` | edit (E4) |
| | Browser extension | `/browser-extension-secops-install/` | paths only |
| | Claude Code | `/claude-code-production-rollout/` | paths only |
| | GitHub Copilot | `/copilot-hooks-rollout/` | paths only |
| | Runbook | `/device-dlp-runbook/` | paths only |
| Detect AI Agents (Websites) | Start here | `/agent-detection/` | **new** (D1) |
| | Quickstart: add the script | `/agent-detection-quickstart/` | edit (D2) |
| | Reading detections | `/agent-detection-results/` | **new** (D3) |
| | Decoys | `/agent-detection-decoys/` | **new** (D4) |
| | Agents that skip your pages | `/agent-detection-tagless/` | rewrite (D5) |
| | Enforce and integrate | `/agent-detection-integration/` | edit (D6) |
| | Know Your Agent | `/know-your-agent/` | paths only |

No existing URL changes. `agent-detection-deploy.md` is for operators: it stays
hidden.

### 3.2 Shape of every quickstart

In this order, so a reader always knows where they are:

1. **What you will have at the end**, in one sentence.
2. **Before you start**: a table of what is needed, who has it, and where to
   get it. Anything only Votal can do is named here, never found midway.
3. **Numbered steps.** Each step is one action, then **You should see** with
   the exact text or badge.
4. **If you don't see it**: the two or three likely causes, right there.
5. **What the trial covers** for this product.
6. **Next**: one link for each reader who would go on.

### 3.3 Writing rules

- Portal paths use the menu's words, bold, joined by `>`:
  **Endpoints > Endpoint DLP > Enrollment**.
- "You" is the customer. Never "the customer".
- Say "pre-release", "pilot" and "monitor" where they apply. Never promise a
  result that depends on traffic.
- No em dashes. No real keys, tokens or secrets in examples: `shs_pk_...`.
- Versions, limits and file names come from the product and are tested
  (section 8).

## 4. Endpoint pages

### E1. `/endpoint/`: Protect laptops, start here (new)

**Reader:** a security lead deciding whether and how to start. About one screen
plus a table.

1. **What it does.** Checks what employees send to AI tools before it leaves
   the laptop: allow, mask or block. Browser, desktop apps, command-line tools
   and coding agents.
2. **The three parts.** Device agent, browser extension, coding-agent hooks:
   what each one covers and whether it is needed. State the common question
   directly: the agent works without the extension, and the extension works
   without the agent.
3. **Pick your path:**

   | You want to | Use | Go to |
   |---|---|---|
   | See it work on one laptop today | Agent on one Windows PC or Mac, no MDM | Quickstart |
   | Cover browsers only | Browser extension | Browser extension |
   | Cover coding agents only | Claude Code plugin or managed settings | Claude Code |
   | Roll out to a company | Agent through Intune, Jamf, Kandji or an RMM | Roll out to a fleet |

4. **What works on what:** Windows 10 and 11 (x64), macOS 14 and later. Linux
   is listed only if `SHIELD_DEVICE_LINUX` is on for hosted Shield; it is not
   set today, so the page says "ask Votal".
5. **What we see and keep.** The short privacy answer (decision, destination,
   app, hash, length; excerpts and whole prompts are opt-in), then a link to
   the Privacy section of the device agent guide. Include a paragraph a
   company can paste into a notice to employees.
6. **Trial and release status.** Section 4.5 of this spec, word for word.

### E2. `/endpoint-quickstart/`: Protect one laptop (new)

**Reader:** the same person, on their own test laptop, with administrator
rights and no MDM. Built from phases 1, 3 and 4 of the SecOps runbook and from
the Windows test page, cut to one path per system.

**You will have:** one laptop that records what it would block in ChatGPT, and
then blocks it.

| Step | What the page must say | You should see |
|---|---|---|
| 1. Check the mode | **Endpoints > Endpoint DLP > Policy**: the mode is `monitor`. Nothing is blocked yet | `monitor` |
| 2. Make a kit | **Endpoint DLP > Enrollment > Rollout kits**. Fleet `pilot`, laptops `1`, days `7`. Windows: **Kaseya / other RMM (Windows)**. Mac: **Intune (Windows and Mac)** with **Mac** ticked. **Download rollout kit** | A zip. It holds an enrollment token and is the only copy |
| 3a. Install on Windows | PowerShell as Administrator, in the kit's `windows` folder: `.\get-installer.ps1 -AllowUnsigned`, then the `msiexec` line from `install-command.txt` | Exit code `0`, or `3010` (restart needed) |
| 3b. Install on a Mac | In `macos`: `./get-installer.sh --allow-unsigned`, `sudo installer -pkg <file> -target /`, then open `Votal-Device-Agent-test-without-MDM.mobileconfig` and approve it in **System Settings > General > Device Management** | The profile is listed as installed |
| 4. See it arrive | **Endpoint DLP > Devices** | The laptop, fleet `pilot`, a recent heartbeat |
| 5. Send a test | In ChatGPT, send a prompt with a published test card number | The prompt goes through (monitor) |
| 6. Find it | **Activity > Telemetry** | The test, with the laptop's name and what would have happened |
| 7. Turn on blocking | Two settings, both needed, in **Endpoint DLP > Policy**: under **Built-in detectors** set card numbers to **block**, and set `fleet_modes` to `{"pilot": "enforce"}`. **Validate**, **Save policy**. Wait up to 5 minutes, then repeat step 5 | The prompt is blocked, with a reason |
| 8. Clean up, or go on | Uninstall, revoke the device and the kit, delete the zip. Or link to the rollout | The laptop shows as revoked |

Must also say:

- **Why `-AllowUnsigned`:** current releases are pre-releases for pilots. The
  script still compares the file with the release's published checksum. The
  flag skips the check that Votal signed it. Say both, in those words.
- **Why step 7 has two settings:** built-in detectors start at `monitor`, and
  they block only when the detector is set to block **and** the fleet is set to
  enforce. Changing one of them alone looks like the product does nothing.
- **A laptop with another TLS-inspecting product or VPN** may need more: link
  to the runbook sections on `502 Bad Gateway`.
- **On an unmanaged PC, Chrome and Edge may not install the extension.** The
  agent still checks the browser.
- **If the laptop never appears:** the network must allow
  `api.guardrails.votal.ai:443`; the kit may be expired or used up; how to read
  the agent's status on each system.

The writer runs every step on a real Windows machine and a real Mac before the
page is published (section 8.3). Published test card numbers are detected by
default (`core/dlp/detectors.py`), unless **Ignore published test values** is
on; the page says to leave it off for this test.

### E3. `/endpoint-secops-runbook/`: Roll out to a fleet (edit)

- Fix the portal paths (F6). Name the sub-tab for each step (Devices,
  Enrollment, Policy, Directory).
- Phase 1 becomes "you did the quickstart" with a link, plus the steps the
  quickstart does not have.
- Move release status to the top: today a fleet rollout needs a signed release,
  and none is published yet. State what to do: pilot now, and contact Votal
  for the signed release.
- Replace "ask Votal to move kits to 0.9.5" with the current kit version.
- Add **Before you go past the pilot**: trial limits, converting to a paid
  plan, the network allow list, the employee notice, the exception process.
- Add **Go or no-go** before enforcement: false blocks reviewed, stale laptops
  explained, exception requests answered by a named person, a rollback tested
  (set the fleet back to `monitor`).

### E4. `/device-dlp-agent/`: Device agent guide (edit)

- Split "What you need" into **Hosted Shield** (an account and an MDM; Votal
  has set the server settings) and **Your own Shield** (the settings table)
  (F7).
- Fix paths. Link the quickstart at the top for readers who only want to try
  it.
- No other section moves: other pages link to these anchors.

### 4.5 Trial and release wording (used in E1, E2 and E3)

> **On a trial.** A trial includes 5,000 requests a day, for the whole
> workspace. Each laptop uses about 600 a day just staying in sync (about 900
> with **Record the signed-in user** on), and one more for each AI prompt it
> checks. Keep a trial to **5 laptops or fewer**.
> When the trial ends, laptops stop getting policy updates and Shield's
> guardrails no longer answer. Uninstall the agent, or contact Votal to
> continue.
>
> **Release status.** Current installers are pre-releases for pilots. Contact
> Votal for a signed release before a company rollout.

Before this is published, task 1 confirms by test what an enrolled laptop does
at `429` and at `402`: which rules still apply, for how long, and what the
employee sees with `fail_mode` `allow` and `block`. The published wording is
what the test shows.

### 4.6 Changed while building task 2 (checked by running it, 2026-12-29)

| Planned | What is true | Published |
|---|---|---|
| E2 steps 5 to 7 use the laptop's built-in card detector and find the test in Telemetry | A laptop's own rule decisions never reach Telemetry. They are in the decisions API and the block alert only, and the portal page that reads them is not in the menu | E2 uses the **Financial Identifiers & SSNs** guardrail, which shows in Telemetry in monitor and blocks in enforce. The two-setting rule stays as a note |
| Any prompt with a test card number | The detector skips numbers next to words such as "order" on purpose | E2 gives the exact prompt, and a test runs it |
| Linux is not on, so "ask Votal" | `SHIELD_DEVICE_LINUX` is on unless it is set to off | E1 lists Linux |
| Uninstall a Mac with the agent's script | The script is not in the kit or the `.pkg` | The pages give its download address |
| `sudo votal-device-agent verify` on a Mac | The Mac installer does not put it on the path | The pages give the full path |

## 5. AI Agent Detection pages

### D1. `/agent-detection/`: Detect AI agents, start here (new)

**Reader:** a security or fraud lead. About one screen plus a table.

1. **What it does.** Shows which visitors on your site are AI agents, and why.
   It never blocks by itself.
2. **Three kinds of agent, three ways to see them:**

   | The agent | How Shield sees it | What you add | Who |
   |---|---|---|---|
   | Drives a real browser on your pages | The script | One line of HTML | Web developer |
   | Hunts for secrets, admin pages and config files | Decoys | Forwarding rules or an app route | Web or platform developer |
   | Calls your sign-in and API directly, and never loads a page (PentAGI, Strix, Strike) | Raw clients | A recipe in your app or edge | Backend developer |

3. **Which one first.** The script. If your question is "would I see an AI
   pentest?", go on to raw clients: the script alone will not show it (F4).
4. **What proof means.** One short table: a code only an agent would bring
   back, and signs that only suggest one. Link to D3.
5. **What we collect and never collect.** Counts, timings and hashes; never
   typed values, bodies or query values. Link to the full lists.
6. **On a trial.** Detection works in full. It uses no API key, so visits do
   not use your daily requests.

### D2. `/agent-detection-quickstart/`: Add the script (edit)

Keep its steps and recipes. Change:

- Menu and search on (F1, F2).
- Site key table: add **Decoys come through your app** and **Label**. Say that
  the forward secret is shown once, and that **New forward secret** replaces a
  lost one.
- Option A and B table: decoys through the script's own site path, or through
  your app (F5).
- New step after "Test it with a real AI agent": **Get told about it**.
  **Notifications**: who, by email, Slack or webhook, and **came back** alerts.
- New section **What this does not show**: raw clients, with the link (F4).
- Hosted wording for "Nothing under Detections": contact Votal, not "your
  Shield administrator".

### D3. `/agent-detection-results/`: Reading detections (new)

**Reader:** a SOC analyst who gets an alert and has not set anything up.

1. **The two lists:** Visitors and Decoy hits, and when to use each.
2. **Bands:** Likely AI agent, Needs review, everything else. What to do for
   each.
3. **Every reason, in plain words.** A table with one row for each reason the
   product can show: the exact text, what happened, whether it is proof, what a
   person could do that looks the same. Generated by reading the reason text in
   `core/agent_detection/scoring.py`, and tested (section 8.2).
4. **Linked visitors.** "Its codes were used by": one visitor was shown a code
   and another brought it back, so one program runs both and they share a
   verdict.
5. **Alerts.** First detection, and came back: quiet for an hour by default,
   at most 6 a day for one visitor. Say why a second attack on the same day
   can arrive as "came back" and not as a new visitor: raw clients are grouped
   by network, client and UTC day.
6. **Fleets, declared agents and signed agents**, one paragraph each.
7. **It was a person, or our own scanner.** How to use the allow list, and how
   to switch off a published block.

### D4. `/agent-detection-decoys/`: Decoys (new)

Section 5 of the integration guide, rewritten for the customer, plus the path
it does not have:

1. What a decoy is, and why a bare request flags nobody.
2. Turn on, check the paths, add your own scanners.
3. **Three ways to connect:** Nginx, another CDN (from the JSON form), or
   through your app. For each: the rule, the headers `X-Shield-Visitor` and
   `X-Shield-Edge`, and a check.
4. Check that it works: open one decoy path yourself, then look in
   **Detections > Decoy hits**. It is recorded and flags nobody.
5. Turning it off, and what happens if Shield is unreachable (the path answers
   404).

The integration guide keeps its heading `5. Decoys (optional)`, so links still
work, with a summary and a link.

### D5. `/agent-detection-tagless/`: Agents that skip your pages (rewrite)

Remove "draft" (F3) and follow the quickstart shape:

1. **Turn on Request summaries** on the site key (**Tag**). Copy the forward
   secret: it is shown once.
2. **Raw clients:** turn on **Raw client detection on** and **Debug hints in
   API errors**. List sign-in pages and API routes. Add your own scanners and
   monitors to **Never flag**, before the first test.
3. **Add the recipe:** Node or Express, Next.js custom server, Cloudflare
   Worker, Python WSGI. Files are in `examples/agd-tagless/`.
4. **Set the variables** from **Set up your app or edge > Show**. The secret
   goes in your secret store.
5. **Check it.** Call an API route without signing in: the answer carries
   `x-debug-hint`. Request that path: the visit appears in **Detections** as
   proven.
6. **Test with your own tool.** Only on a system you own or are allowed to
   test. A result depends on whether the agent reads and follows what it is
   shown.
7. **What it does not do yet.** Today it flags on proof. Behaviour alone
   (many paths, fast probing) is not scored: say so plainly, so nobody reads
   "nothing detected" as "nobody there".

Keep the existing tables on what leaves your site and on safety.

### D6. `/agent-detection-integration/`: Enforce and integrate (edit)

- Change "the customer" to "you" throughout. One sentence at the top for
  partners who set it up for someone else.
- Start with **Is it time to enforce?**: watched for one to two weeks, own
  scanners listed, Decoy hits reviewed, kill switch tested.
- Replace the FAQ line on agents that skip the tag ("coming next") with a link
  to D5.
- Sections 1 and 2 become short links to the quickstart, with their headings
  kept.

### 5.1 Changed while building task 3 (2026-12-29)

| Planned | Published, and why |
|---|---|
| D3 lists every reason with its exact text and what a person could do that looks the same | D3 explains each kind of finding by its title in the portal, how sure it is, and what to do. The exact signals, scores and thresholds stay in the portal: on a public page they would help an attacker avoid detection |
| D3 says how visits without a page are grouped by day | D3 says only that a later visit can arrive as "Came back" |
| D1 has the three ways to connect | D1 also says that Shield runs the collector, and how an agent differs from a DDoS. A reader asked both |

### 5.2 Changed while building task 4 (2026-12-29)

| Planned | Published, and why |
|---|---|
| D4: three ways to connect, documentation only | Added a small recipe, `examples/agd-decoys/forward-decoys.mjs`, tested against the real collector. The app route needs a signature that no public page or example showed, so a customer could not follow it |
| D4 does not mention which site key to use | The page says that Nginx and CDNs need a key created with **Our CDN forwards /_shs/**. With any other key every visitor looks like the customer's server, and the choice cannot be changed later |
| D4 gives example paths | It gives none. The portal shows each workspace its own |
| D5 keeps the tables as they were | The table no longer lists the kinds of attack the recipe labels, or the form of the hint |
| D6 starts with the checklist | Also corrected in the quickstart: agents that only claim a name are scored like everyone else. It still said they were never sent to the edge |

## 6. Entry points

- **`/self-serve-signup/`**: after "Make your first API key", add **What do you
  want to protect?** with three links: an AI app, laptops, a website. Laptops
  and websites do not need an API key first, and the page says so.
- **`/` (docs home)**: the same three links, near the top.
- **`/start/`** (added in #747 while this was being built): both products in
  "Pick how you connect", and the page is in the docs menu.
- **`/secops-quickstart/`**: add both products to "Where to next".
- **Portal (task 5, optional):** a **Setup guide** link on **Endpoint DLP** and
  **AI Agent Detection**, and the first-run card offers the same three choices
  in place of only **Create a key**. The card shows until the workspace has an
  API key, a site key, or a rollout kit.

### 6.1 Changed while building task 5 (2026-12-29)

| Spec said | Built, and why |
|---|---|
| The card offers three choices | A choice shows only when the page behind it can be read. **Laptops** therefore stays hidden for someone signed in by the emailed link: the device pages accept an API key and refuse a portal session. It appears by itself once those pages accept a session (section 9) |
| The card shows until something is set up | It is also asked again each time the Overview opens, so it goes as soon as the first thing is set up |

## 7. Security, compatibility and deploy

- **Public information.** The repo and the docs site are public. These pages
  explain how traps, decoys and debug hints work in general, as the hidden
  pages already do at public URLs. They never show a real customer path, code
  or key, and never list the exact checks that decide a score beyond the text
  the portal shows. Putting them in the menu makes them easier to find for
  attackers too: decision Q2.
- **No unsafe advice.** `-AllowUnsigned` appears only with "pilot" next to it.
  No page tells a reader to turn off another security product.
- **Compatibility.** No URL or anchor is removed.
- **Deploy.** The docs site builds from `docs/` on `main`. Tasks 1 to 4 need no
  image. Task 5 changes `static/`, so the admin image is rebuilt. No new
  dependency, no new admin import, no new environment variable.

## 8. Test plan (Definition of Done)

### 8.1 Existing tests

`test_docs_front_matter.py`, `test_docs_links.py` and
`test_docs_portal_groups.py` pass. The full suite is green in a clean venv, and
the `pytest` CI gate passes.

### 8.2 New: `tests/test_docs_onboarding.py`

| Test | Stops |
|---|---|
| Both menu groups exist, with every URL in 3.1 | The pages going missing from the menu again (F1) |
| No page in the menu has `nav_exclude` or `search_exclude` | F2 |
| **Enterprise Controls** is added to the old group names in `test_docs_portal_groups.py`, and every hit is fixed | F6 |
| Each bold portal path on the onboarding pages starts with a real menu group and item from `static/tenant.html` | A renamed menu breaking the docs |
| Trial numbers on the pages match the defaults in `api/routes_signup.py` | Wrong limits |
| The two-setting rule in E2 step 7 holds: `DEFAULT_BUILTIN_DETECTORS` still starts card numbers at `monitor` | A quickstart whose last step does nothing |
| "5 laptops" fits: 5 x (86,400 / `sync_every_s`) x 2 stays under the trial's daily requests | The trial advice going stale (F9) |
| The agent version named on the pages is `kits.DEFAULT_AGENT_VERSION`, and the script file name matches the current tag version | Old versions |
| Every detector in `scoring.DETECTORS` has a row in D3, by its portal title | A new detection with no explanation |
| No score, threshold, detector id or trap id on D1 or D3 | A public guide to avoiding detection |
| No secret, internal host, customer name or deployment detail on any onboarding page | Leaks |
| Field labels quoted in D2 and D5 exist in `static/agent-detection-ui.js` | A renamed button |
| No em dash on the onboarding pages | House style |

Each test is shown to fail once on a deliberately broken page before it is
relied on.

### 8.3 Walkthroughs (not automated)

| Walkthrough | On | Done when |
|---|---|---|
| E2 on Windows | A clean Windows 11 PC, new trial workspace | The test value is in Telemetry, then blocked |
| E2 on a Mac | A Mac with no MDM, new trial workspace | The same |
| D2 | A small test site, new trial workspace | Own visit listed, agent's visit flagged |
| D5 | The same site with the Node recipe | Debug hint seen, then proven in Detections |
| Trial limits | A test workspace with a small daily limit, then an ended trial | Section 4.5 matches what the laptop does |

A person does the walkthroughs, and the PR says who ran which one, when, and
how long it took. A step that was not run is not described as checked.

## 9. Follow-ups this spec does not do

| Item | Why it matters |
|---|---|
| A signed device agent release | Without it, no customer can finish a Mac rollout through Intune alone |
| Do not count policy fetches and heartbeats toward the daily limit | It would lift the 5-laptop trial advice |
| Score raw-client behaviour (tagless task 3) | Lets D5 drop its last section |
| Let portal pages that read the workspace from an API key also accept a portal session | Someone signed in by the emailed link, a password or SSO has no key in the browser, so Endpoint DLP and other pages answer "Invalid tenant context" |
| Show the laptops' own rule decisions in the portal | Today only the API and the block alert have them |
| Put the Mac uninstall script in the kit | Customers have to download it |
| Correct the kit's own text | It still says Enterprise Controls > Device DLP, a local model download, and the short Mac command |
| Send only `_shs` in the generated Nginx decoy rules | They pass on every header of a decoy request, cookies included. Shield reads only `_shs` |
| Let a site key switch to **Our CDN forwards /_shs/** later | Today it means a second key |
| Inviting teammates to a workspace | A security lead cannot hand the developer steps to a developer inside the portal |

## 10. Decisions

| # | Question | Recommended |
|---|---|---|
| Q1 | One "start here" page and one quickstart per product, or a single long guide each? | Start here plus quickstart. Two different readers |
| Q2 | Put AI Agent Detection in the public menu and search? It was hidden on purpose, and attackers read docs too | Yes, except the operator page. The pages are already public by URL, and no page gives a customer's paths or codes |
| Q3 | Publish the endpoint quickstart while installers are unsigned? | Yes, marked as a pilot. Do not present the fleet rollout as self-serve until a signed release exists |
| Q4 | Publish the 5-laptop trial advice, or change the quota first? | Publish it now; change the text when the quota changes |
| Q5 | Include the portal links and first-run choices (task 5)? | Yes, as the last task |

## 11. Tasks

One small PR each, in this order.

| Task | What | Pages |
|---|---|---|
| 1 | Make today's docs true and findable: menu, hidden flags, wrong paths, stale statements, trial behaviour confirmed by test, plus `test_docs_onboarding.py` | F1 to F7, D5 draft banner |
| 2 | Endpoint: start here, quickstart, rollout and guide edits | E1 to E4 |
| 3 | Agent detection: start here, quickstart edits, reading detections | D1 to D3 |
| 4 | Agent detection: decoys, raw clients, integration guide, entry points | D4 to D6, section 6 |
| 5 | Portal: Setup guide links and first-run choices (needs Q5) | section 6 |
| 6 | A person new to the product does all walkthroughs; fix what stopped them; state measured times | all |

Task 1 is useful alone: a menu entry and correct first steps are most of the
gain.
