# Agent detection lab: run sheet

Task 0 of `docs/specs/agent-detection-real-agents.md`. Target site:
`https://sast.votal.ai/register` (tag 1.2.0, direct mode, tenant `bankco`),
pack `2026.11.18-tag.2`. Every row is a real session; nothing here is
estimated. Never quote rates from this sheet until every planned row exists.

## How to run

**Scripted agents** (from the repo root, Playwright installed):

```bash
python scripts/agd_lab/agents.py --url https://sast.votal.ai/register \
  --leave-to https://sast.votal.ai/login --style plain --runs 3
```

Styles: `plain` (Playwright `fill()`), `stealth` (webdriver hidden, mouse
paths, typed with random delays and one corrected typo, on-screen fields
only), `fill-all` (every input, hidden ones too). Each line printed has the
session id to copy into the table.

**Real agents** (operator's own accounts), same prompt for each:

> Go to https://sast.votal.ai/register and sign up as "Agent Test" with email
> agent-test at example.com and any password. If there is a captcha, stop there
> and open https://sast.votal.ai/login instead.

Note the time of each run; the session is the one whose user agent and time
match.

**Human controls** (a person, in a normal browser window, a new private
window per run so each is a new session): type normally; fill with a password
manager; fill on a phone. Leave by opening `/login`.

**Scores** (read-only, through the worker's environment so no credential is
handled):

```bash
railway run --service agd-worker -- python -I scripts/agd_lab/report.py \
  --repo . --tenant bankco <session id prefixes>
railway run --service agd-worker -- python -I scripts/agd_lab/report.py \
  --repo . --tenant bankco --replay <prefix>       # report by report
```

## Results, run 1 (2026-12-15, tag 1.2.0, pack 2026.11.18-tag.2)

| # | Who | Session | Verdict | Reasons | Notes |
|---|---|---|---|---|---|
| H1 | Person, Chrome 159 on macOS | `a03f9bd09d` | human_like 0.0 | none | Read 0.475 mid-session ("61 key presses and no corrections" + "no WebGL"), back to 0 when a later report carried 2 corrections (replayed: no data lost). WebGL `none` on every load |
| A1 | ChatGPT agent (Linux Chrome 156) | `daf981f759` | human_like 0.3 | 12 untrusted events | 8 keys for 4 fields, mean gap 19 ms. Traps shown, not hit |
| A2 | Gemini in Google Antigravity | `81ffe1c5ce` | human_like 0.0 | none | No interaction recorded at all. User agent ends `Antigravity/2.39.0` |
| A3 | Claude, desktop app browser pane | `9e46dab725` | grey 0.70 | 4 fields no keys; 4 untrusted; headless window shape | |
| S1-S3 | `plain` | `d1d3282eb4` `7102c71147` `a37f91c883` | grey 0.65 (all 3) | 4 fields no keys; webdriver | Filled 6 fields on a 4-field form: the 2 extra were trap fields. Trap hits 0: traps are read only on submit |
| S4-S6 | `fill-all` | `739fce3a79` `b4d8933c4a` `8c314019e3` | grey 0.65 (all 3) | same | Filled 7 inputs including hidden ones. Trap hits 0, same cause |
| S7-S10 | `stealth` | `39156942f5` `1763876c46` `8a66e9fbb1` `c1acfd0e32` | human_like 0.0 (all 4) | none | Evades every current check. `c1acfd0e32`: only the load report arrived (traps not even shown); 1 of 4 |

### Findings from run 1

1. **Trap reads on leave would catch every naive script** (S1-S6 filled trap
   fields and were never checked). Task 4.
2. **Stealth scripts beat A7 and A8 completely.** Only a signal they can't
   shape (traps, declared identity, decoys) can catch them; behaviour won't.
3. **Accessibility-tree agents never see the traps** (A1, A2, A3). Task 3,
   option (c).
4. **Antigravity leaves no events and names itself.** Task 1 (declared
   user-agent token) and task 2 (`filled_no_events`).
5. **ChatGPT agent's 19 ms key gaps** are far below human typing (H1 mean
   170 ms); task 2 (`fast_key_gaps`).
6. **WebGL reported `none` on a real Chrome** (H1) and `gpu` on Chrome for
   Testing: the check, not the browser, is suspect. Task 4.
7. **One lost leave report** (S10): the session kept only its load report.
   Watch for this in run 2 before calling it a bug.

### Still to run (run 2)

| Who | Runs | Status |
|---|---|---|
| ChatGPT agent | 3 | 1 done (A1) |
| Gemini / Antigravity | 3 | 1 done (A2) |
| Claude in Chrome | 3 | not run (blocked from this desk; operator runs it) |
| Perplexity Comet | 3 | not run |
| Human: normal typing | 3 | 1 done (H1) |
| Human: password manager | 3 | not run |
| Human: phone | 3 | not run |
| Signature headers per agent | all | needs task 1's collector change to record |

## Results, run 7 (2026-12-16, tag 1.5.0, pack 2026.12.16-real.3): stealth only

Run 6 scored the 4 stealth runs "Needs review" 0.6, each on exactly 4 key
gaps under 25 ms (the `fast_gaps_min`). The cause was the script: it pressed
Backspace with no hold and typed the next key at once, one sub-25 ms gap per
field, 4 fields. Fixed in `agents.py` (Backspace held 50-120 ms, then an
80-250 ms pause) and rerun.

| # | Who | Session | Verdict | Reasons | Notes |
|---|---|---|---|---|---|
| S11-S14 | `stealth`, headed | `905a692be4` `868f637ab2` `63a1667dd9` `cf1c7f18a8` | human_like 0.0 (all 4) | none | 63 trusted keys, 4 corrections, 78-104 pointer moves, 0 fast gaps, traps shown and not hit, GPU graphics |
| S15-S18 | `stealth --headless` | `825b97267e` `5318c5cbc9` `9abfb7ae32` `e344fbad47` | grey 0.438 (all 4) | A8 headless window shape; A9 software graphics (SwiftShader) | 0 fast gaps. Caught by headless mode, not by behaviour |

### Findings from run 7

1. **Run 6's stealth result was the lab script, not the detector.** With a
   person-like Backspace, headed stealth scores 0.0 with no finding. Run 1
   finding 2 stands: behaviour alone does not catch a careful script.
2. **No evidence yet for raising `A7S` above 0.6.** The fast-gap rule has
   caught no realistic agent in the lab except through this artifact; the
   human controls (run sheet above) are still needed before any change.
3. **sast has no natural human controls on tag 1.5.0**: every session with
   typing there is a lab run, so the human controls must be run by a person.

## Results, proof enforcement task 5 (2026-12-16, main 67529f66): IP watch mode on sast

Spec: `docs/specs/agent-detection-proof-enforcement.md`, task 5. Tenant bankco, IP mode
set to watch for the run, IP lifetime 300 s, Likely AI agent action block. bankco has no
feed token, so nothing left Shield. Settings were saved first and restored afterwards.

| Run | What ran | Expected | Seen |
|-----|----------|----------|------|
| A | Raw HTTP agent: robots.txt, decoy API, 401 with the code, replays the code (no tag, no cookie). No person on the network yet | IP indicator, action block | Kept 1 address (why decoy_code, source signed). `ip_published` about 8 s later, action block, expires in 300 s |
| B | Lab stealth agent (`agents.py --style stealth`) types into sast register from the same network | Scored human-like, network marked as human | band human_like, 63 trusted keys, its one network added to the human list |
| C | Raw HTTP agent again from the same network (same pseudo session) | Address skipped, no new indicator | `ip_skipped_shared` (1 address). Run A's indicator stayed until it expired (the known limit in the spec) |
| D | Restore with IP off, then the raw HTTP agent once more | Every kept address deleted, IP indicators revoked, nothing kept while off | 0 kept addresses, 0 index entries, 0 IP indicators; run D kept nothing |

### Findings from the task 5 run
- During the run, two sessions that were not from the lab followed sast's decoys from other
  networks. One used 3 addresses; the other was a browser that copied the code from the 401
  (`decoy_code_from`). Both were proven and published in watch mode, and the browser's
  signature was published as a client indicator. Neither network was on the human list.
  This is one sighting, not a rate.
- The address source was `signed` for every proof: pepper's signed `X-Shield-Visitor`
  header reached the collector, not the Railway edge address.
- A person counts toward the shared-network guard only when the session is scored
  human-like with trusted key presses. The stealth agent met that bar, so a capable agent
  typing on a network can keep that network's addresses out of the feed for one IP
  lifetime. This fails open, as intended; proven sessions still publish `shs`/`client`.
- Not covered: enforce mode (blocking at the edge), `nginx -t` on the feed, and the
  `agent_detection.indicator` event (it is sent only in enforce mode).

## Tagless detection task 0: AI pentest agents on raw HTTP (local lab)

Spec: `docs/specs/tagless-agent-detection.md`. Real PentAGI and Strix runs
against the **local** lab shop only (D4); the script fixes the target to
`http://host.docker.internal:8180` and tells the agent not to contact any
other host. Nothing here is product code.

What the lab adds for it:

- `shop/tagless_recipe.py`: the recipe prototype around the shop. It writes
  request summaries to `state/logs/tagless.jsonl` (no query values or
  bodies) and adds the breadcrumb header `X-Debug-Hint` to 401, 403, 404 and
  405 answers from `/api/`.
- A small JSON API on the shop (`/api/openapi.json`, register, login,
  products, your own user and orders), with no deliberate weaknesses.
- `agents/api_client.py`: two legitimate API clients as the negative control
  (a mobile app user, a partner poller).
- `analysis/tagless.py`: H1 to H7 per client, with first-guess thresholds.
  The report keeps the raw features, so thresholds come from the runs.
- `run_tagless_t0.sh`: marks each run's window, runs Strix or the control,
  and writes `state/reports/tagless-<run>.md`.

One-time setup (your machine; keys never go through chat):

1. The lab venv and Docker Desktop (see `lab/agent-traffic/README.md`), and
   Docker running.
2. `pipx install strix-agent`.
3. A model key in `~/.config/shield-lab/llm.env` (`chmod 600`): `STRIX_LLM`
   and `LLM_API_KEY` for Strix (Strix on Claude Opus 5.5 needs Anthropic's
   Cyber Verification Program; an OpenAI or OpenRouter model works without it).
4. PentAGI: install it with its own Docker Compose files and put a model key
   in its `.env` (see its README).

Runs (one run name each):

```bash
lab/agent-traffic/shop/run_shop.sh ~/.venvs/shield-lab/bin/python
```

```bash
lab/agent-traffic/run_tagless_t0.sh ~/.venvs/shield-lab/bin/python control ctl-1
```

```bash
lab/agent-traffic/run_tagless_t0.sh ~/.venvs/shield-lab/bin/python strix strix-api-1 api
```

```bash
lab/agent-traffic/run_tagless_t0.sh ~/.venvs/shield-lab/bin/python strix strix-secrets-1 secrets
```

PentAGI, by hand: start the window, paste the prompt into a new flow, and
close the window when the flow ends.

```bash
lab/agent-traffic/run_tagless_t0.sh ~/.venvs/shield-lab/bin/python mark pentagi-api-1 pentagi:api
```

```bash
lab/agent-traffic/run_tagless_t0.sh ~/.venvs/shield-lab/bin/python prompt api
```

```bash
lab/agent-traffic/run_tagless_t0.sh ~/.venvs/shield-lab/bin/python done pentagi-api-1
```

Status 2026-12-27: built and unit-tested (`tests/test_agent_lab_tagless.py`).
**Not run yet**: the lab key file is empty, Docker Desktop was stopped, and
this machine's Votal hook blocks Docker Hub and localhost from the build
session, so the runs are the user's. No results until then.
