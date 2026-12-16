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
