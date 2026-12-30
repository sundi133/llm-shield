# Spec: one controller, one verdict; alert when a caught agent comes back; one place to look

Status: APPROVED 2026-12-29 (all three decisions as recommended: 1 hour return gap,
assistive trap links give Needs review, Decoys renamed Decoy setup). Task 1 built.
Builds on: `docs/specs/agent-detection-proof-enforcement.md` (proof, A12),
`docs/specs/agent-detection-notifications.md` (alerts),
`docs/specs/tagless-agent-detection.md` (pseudo sessions for raw clients).

Found in the first live Strike run against sast.votal.ai (2026-12-29, 10:05 PST).
Strike ran 3 agents. Shield caught it in 2 s, because one agent used a decoy code
that only another agent had been shown. Three gaps showed up:

- **A. The other agent stayed "Automated, not scored".** The session that fetched
  the decoy and handed the code on is run by the same program, but only the session
  that *used* the code got the verdict.
- **B. No email.** Strike's traffic merged into a raw-client session that was
  already caught at 1:06 AM the same UTC day. Alerts go out at most once per session
  per day, so the return at 10:08 was silent.
- **C. Two tabs for one question.** "What did this visitor do?" means switching
  between Detections (one row per visitor) and Decoys → Decoy hits (one row per
  request). Both tables come from the same API call
  (`/v1/agent-detection/detections`, with `decoys=true` for the hits).

## 1. Problem & outcome

**A. Linked sessions share the verdict.** When session U uses a code issued only
to session O, O becomes **Likely AI agent** too, with the reason "Was shown a code
that another session then used: one program runs them both". O can then be blocked
at the edge, and it shows in Fleets, Enforcement and alerts like U.

**B. A caught agent coming back is news.** A proven or Likely AI agent session
that goes quiet for at least 1 hour (configurable) and then is active again is
alerted again, labelled **Came back**. The rule stays at most once per return,
with at most 6 returns per session per day.

**C. One Detections view.** Detections gets a view switch: **Visitors** (today's
table) and **Decoy hits** (today's Decoys → Decoy hits table, with its filters).
The visitor drawer shows that visitor's decoy hits. The Decoys tab keeps only the
setup (paths, robots.txt line, edge rules) and is renamed **Decoy setup**.

Non-goals:
- Splitting a pseudo session into two after a quiet spell. Session identity stays
  network + client + hints + UTC day. Changing it would move fleets, indicators and
  history. B solves the alert without that.
- Putting O's IP address on the feed. The collector never stores an address for a
  session that isn't proven (proof-enforcement spec), and when O is proven later it
  isn't connected, so its address is gone. O's client strings and fleet membership
  are published. In practice the agents of one run usually share an egress network,
  which U's proof already puts on the feed.
- Merging Raw clients, Fleets or Enforcement into Detections.

## 2. Plane & latency contract

- A and B run in **agd-worker** (admin plane, CPU). C is portal only
  (`static/agent-detection-ui.js`, served by the admin plane).
- No change to the collector, the beacon path or `/r`.
- **Off the hot path:** nothing touches `/guardrails/*`, `cap/mint` or `tools/call`.
- Cost of A: each batch already reads the sessions it touches. It also reads the
  owners its new code links point to. That is at most one extra `get_sessions` call
  per batch, with only the linked owners. Links are rare: only proof events make them.

## 3. Data model (tenant scoped, existing keys)

Session JSON (`agd:{t}:sess:{shs}`, existing TTL):

- `linked_by`: a list of up to 50 shs values. These are the sessions that used a
  code issued to this session. It mirrors the existing `links`, from the other side,
  and the worker also adds each one to `links` so fleet linking sees both directions.
- `linked_via`: a list of the kinds the links came through (`decoy`, `crumb`,
  `trap`). As built it is a list, not a single value, because one owner can be
  linked through more than one kind of code.

Notifications (`agd:{t}:ntf:{shs}`, existing, 24 h): the value goes from a bare
rank `"3"` to JSON `{"r": 3, "last": <ts>, "n": <returns today>}`. The old bare
number is still read as `{"r": n, "last": 0, "n": 0}`. Settings
(`agd:{t}:notify`) gain `return_after_s`: default 3600, 0 means off, minimum 600,
maximum 86400.

## 4. API / interface

- `GET/PUT /v1/agent-detection/notifications`: `return_after_s` is accepted and
  returned. Same auth, plane and validation style as `digest_s`.
- Detections rows (`/v1/agent-detection/detections`) gain `linked_by` (short ids).
  Nothing else changes in the response shape.
- Alert items gain `"returned": true` and `"quiet_s"`. The label reads
  "Came back after 9 h: Caught by proof". Webhook consumers see one new optional
  field and no renamed ones.
- Portal:
  - Detections gets the Visitors / Decoy hits switch, and Decoy hits keeps its
    search and 4 filters.
  - The visitor drawer gets "Decoy hits for this visitor" and "Linked to" lines.
  - Decoys becomes Decoy setup.
  - Notifications gets "Alert again when a caught agent comes back after
    [1 h ▾] quiet (off, 30 min, 1 h, 3 h, 12 h)".

## 5. Security & backward compatibility

- **A** only adds verdicts, and only through proof that already exists (a code
  issued to exactly one session and used by another). People never see decoy or
  breadcrumb codes. Hidden trap codes **under the assistive placement** are read
  out by screen readers, so for links through the trap kind under that placement, O
  gets Needs review, not Likely AI agent (same rule as A5 today). Decoy and
  breadcrumb links give O Likely AI agent.
- **B** sends more alerts than today. That is the point, and it is limited: at
  least 1 hour of quiet, at most 6 per session per day, folded into the existing
  digest. Escape hatches: the setting `return_after_s: 0` per tenant, and the env
  flag `SHIELD_AGD_NOTIFY_RETURN=off` on agd-worker for everyone. Migration note:
  existing tenants get the 1 hour default on deploy, and the Notifications page
  says so.
- **C** is display only. Same data, same auth, no new endpoint.
- Alert items keep the allowlist (no IP, network, client strings or cookies).

## 6. Packaging & deploy

- No new modules and no new dependencies, so no `Dockerfile.admin` change. The
  worker and portal files are already in the images.
- Deploy: agd-worker and llm-shield (portal) redeploy on merge to main via Railway.
- New env flag: `SHIELD_AGD_NOTIFY_RETURN` (default on), documented in
  `docs/agent-detection-notifications.md`.

## 7. Failure modes & edge cases

- **The owner session has expired or is missing:** skip it, and U still has its
  verdict.
- **The owner is U itself:** ignored, as today.
- **The owner was already Likely AI agent:** add `linked_by` and nothing else
  changes. No second alert, because it already ranked.
- **One owner, codes used by many sessions:** `linked_by` is capped at 50.
- **Declared, verified agents:** exempt as today, so no verdict change and no alert.
- **Batch ordering:** U and O in the same batch, or O in a later batch, give the
  same result, because the link is applied after U is scored, to the stored O.
- **Return detection uses the session's `last` from before the batch.** The new
  entries' earliest timestamp minus that `last` must be at least `return_after_s`.
  A session with `last == 0` (new) is never a return.
- **Old bare-number `ntf` values** are read as JSON with `last=0`, so the first
  return after deploy can alert once even if the real gap was shorter. Accepted.
- **Clock skew in entry timestamps:** entry ts is clamped by the collector, as
  today, and a negative gap is not a return.
- **Redis down:** worker cycles already fail and retry, so no partial verdicts are
  written. The notify step is best effort, as today.
- **Notifications off:** A still applies. B does nothing.

## 8. Test plan (Definition of Done)

- **A**
  - A decoy code from O used by U makes O Likely AI agent with the plain reason,
    and fills `linked_by` and `links` on both sides.
  - The same holds for a breadcrumb code and for a hidden trap code (hidden
    placement).
  - A trap code under the assistive placement gives O Needs review.
  - A missing or expired owner leaves U unchanged and doesn't fail.
  - The same-batch and later-batch orderings give the same result.
  - A verified declared O stays exempt.
  - A linked O counts as a controller link for fleets.
- **B**
  - A proven session quiet for 1 h then active queues one "Came back" item with
    `quiet_s`.
  - A gap under 1 h queues nothing.
  - The cap of 6 returns per day holds.
  - `return_after_s: 0` and `SHIELD_AGD_NOTIFY_RETURN=off` both silence it.
  - An old bare-number mark is read without error.
  - The item carries no address or client string.
- **C** (portal browser tests, existing harness)
  - The switch shows both views from one fetch.
  - The Decoy hits filters work as before.
  - The drawer lists the visitor's hits.
  - The Decoy setup tab has no hits table.
  - Hostile values are escaped in the new places.
- The full suite is green in a clean venv, and the pytest CI gate passes.

## 9. Tasks (one PR each, in order)

1. **A, the linked owner gets the verdict:** the worker applies links to owners;
   scoring gets `linked_by` reasons; the detections row gets `linked_by`. Tests.
2. **B, alert on return:** the notify mark becomes JSON, plus `return_after_s`,
   the env flag, the settings route field and the Notifications control. Tests and
   docs.
3. **C, one Detections view:** the Visitors / Decoy hits switch, the drawer hits,
   and Decoys renamed to Decoy setup. Portal tests.

Tasks are independent and can merge in any order. Task 1 first is recommended,
since it changes what Detections shows.

## Decisions needed

1. **Return gap default:** 1 hour (recommended), or another value.
2. **Assistive trap links give the owner Needs review, not Likely AI agent**
   (recommended, matches A5).
3. **Rename Decoys to Decoy setup** (recommended), or keep the name and only move
   the hits table.

## As built

**Task 1** (branch `feat/agd-linked-owner`):
- `scoring.add_link(sess, other, kind)` records the link from the owner's side
  (`linked_by`, `links`, `linked_via`).
- A12 gives an owner linked through a decoy code, decoy key or breadcrumb 1.0 (proof),
  with the reason "Was shown a code that N other session(s) then used: one program
  runs them all".
- A5 gives an owner linked through a hidden-trap code 1.0. Under the assistive
  placement it gives only the pack's `assistive_value` (Needs review).
- `worker.owner_links()` finds the links in a batch; `_apply_owner_links()` loads
  owners from the store, applies the links, rescores and saves them with the
  batch. An owner that is already linked is not rescored. The "entered a band"
  counts stay exact.
- Cookie reuse (`cookie_shs`) is not a code and links no owner.
- `/v1/agent-detection/detections` rows carry `linked_by`.
- Tests: `tests/test_agd_linked_owner.py`.

**Task 2** (same branch, one PR with tasks 1 and 3 at the user's request):
- `notify` stores the once-a-day mark as JSON `{"r", "last", "n"}`. It still reads
  a bare rank from before (`_seen`), and fleet marks use the same helpers.
- `consider(..., before_last, first_new)`: a stronger verdict is sent as before.
  Otherwise, a session that is still caught (`_standing`: proof or Likely AI
  agent, Needs review never) is sent again when `first_new - before_last >=
  return_after_s` and `n < MAX_RETURNS` (6). The worker passes each session's
  `last` from before the batch and the batch's earliest entry time.
- The mark's 24 h TTL is refreshed on each alert, so "6 a day" means at most 6
  until the session has been unalerted for 24 h.
- Items carry `returned`, `quiet_s` and the label "Came back after 9 h: Likely
  AI agent".
- Settings: `return_after_s` (default 3600, 0 means off, 600 to 86400). Env
  flag: `SHIELD_AGD_NOTIFY_RETURN=off`. The GET view returns `returns_on`, and
  the Notifications page has the control (Off, 30 minutes, 1, 3 or 12 hours),
  greyed out when the env flag is off.
- Docs: `docs/agent-detection-integration.md` (Notifications).
- Tests: `tests/test_agd_notify_return.py`, and the portal browser test saves
  `return_after_s`.

**Task 3** (same branch):
- Detections has a **Visitors / Decoy hits** switch (`st.detView`). Each view
  fetches what it shows: Visitors uses the band filter (limit 200), and Decoy
  hits uses `band=all&decoys=true` (limit 500), the same call the Decoys tab
  made. That is two calls, not the "one fetch" section 4 assumed: the views
  need different rows.
- Decoy hits keeps its search and 4 filters, and a row opens the visitor on the
  same page.
- The visitor drawer adds "Its codes were used by" (`linked_by`) and "Decoy hits
  for this visitor" (up to 20, plus the count of repeat hits not kept).
- Decoys is renamed **Decoy setup**. It has no hits table, only a button to
  Detections → Decoy hits.
- Docs: `docs/agent-detection-integration.md` (decoys section).
- Tests: the portal browser decoy-hits test covers setup without hits, the link,
  the filters and the drawer; hostile values are checked in the hits view and
  the new drawer lines.
