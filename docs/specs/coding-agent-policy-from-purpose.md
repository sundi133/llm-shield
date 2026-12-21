---
title: "Spec: policy from purpose for coding agents"
layout: default
nav_exclude: true
permalink: /specs/coding-agent-policy-from-purpose/
description: Draft a least-privilege runtime profile for Claude Code, Codex and Copilot from what the team does and what its laptops were seen doing, ask what the evidence cannot answer, and apply only what a person approves.
---

# Spec: policy from purpose for coding agents

> Status: **APPROVED 2026-12-19** with the recommended decisions: collection opt-in, one
> profile per coding agent, removals offered but never preselected. Task 0 in progress.
> Builds on `docs/specs/policy-from-purpose.md` (built, PR #504: registry agents through
> `tool/check`, `cap/mint` and the MCP gateway) and `docs/specs/runtime-live-policy.md`
> section 5.2 (the runtime advisor). Same rule as both: deterministic first, never more
> than observed, nothing changes until a person approves.

## 1. Problem & outcome

Coding agents on laptops (Claude Code, the Code tab of the Claude desktop app, Codex,
Copilot) are governed by a **runtime profile**: `network.allow`, `filesystem`
(`read_only`, `read_write`, `deny`), `process` (`allow_binaries`, `deny_commands`,
`ask_commands`) and `tool_policies` (`core/runtime_policy/model.py`). The hook route
judges every tool call against it (`api/routes_hooks.py`, `core/runtime_policy/hooks.py`).

Those profiles are written by hand, and it shows:

- **Too narrow.** On 2026-12-17 the bankco `claude-code` profile denied a developer's
  `curl https://sast.votal.ai/robots.txt` and a read of the Chrome profile folder, both
  legitimate for that person's work. Each deny costs a developer a context switch and
  an admin a ticket.
- **Too broad.** The easy fix is a wide allow-list, which is how least privilege is lost.

What Shield has today, and what is missing:

| Input | Today |
|---|---|
| What the team is for | The profile's free-text `description`; nothing per team |
| What was **denied** | Every hook call becomes a runtime event (`rt_events.ingest`). The runtime advisor turns **network** denies into `network_allow` suggestions per profile (`core/runtime_policy/advisor.py`). File and process denies become nothing, by design |
| What was **allowed** | Only in telemetry (ASIM rows) and `hook_seen` (the last call per laptop). There is no per-profile picture of what developers actually use, so nothing can say an allow is unused |
| Policy from purpose | Built for registry agents (`core/policy_learning/`), **not wired to the hook route** |

**Outcome.** For one coding-agent runtime profile, Shield drafts a set of changes:
- **Additions:** the hosts, binaries, command families, paths and MCP tools the team needs.
- **Asks:** risky commands moved to `ask_commands`, so a person confirms in Claude Code instead of being blocked.
- **Removals:** allows nobody used in the window.

Every line says why: seen on N laptops by M people, implied by the purpose, or both, and its risk. Where the purpose and the evidence disagree, or a line would loosen a file or process boundary, the draft asks a question instead of proposing. The owner sees which of the window's calls the draft would have denied, applies the lines they accept, and the profile's existing history and rollback cover the change.

**Non-goals**
- Any automatic mode. Nothing is applied without a person.
- Separate profiles per fleet or team. The draft shows the evidence by fleet, but writes the one profile the coding agent is bound to. Per-fleet profiles are a later spec.
- Sandboxes (OpenShell, Kubernetes): the runtime advisor's job, unchanged.
- Prompt policies (`tool_policies.before_prompt`) and data policies. They need content, which this spec never stores.
- Agent discovery, and red-team testing of the result.

## 2. Plane & latency contract

- **Data plane, guard path, observation only.** The hook routes
  (`/v1/shield/hooks/claude-code`, `/codex`, `/copilot`) already hand each decision to a
  background task after answering. Observation adds one in-process dictionary update in
  that background task, under a lock, with no I/O. A background thread flushes to Redis
  every 30 s (the `core/policy_learning/observe.py` pattern).
  - **Hook response latency: unchanged (0 ms added)**, because the work runs after the answer is sent.
  - **Budget:** under 0.05 ms of background CPU per call, benchmarked.
  - A flush failure drops that batch and is logged; it never affects a call.
  - `/guardrails/*`, `cap/mint` and `tools/call` are untouched.
- **Admin plane:** drafting, questions, simulation, review and apply. Off the guard path. Drafting may call the configured model through `core.llm_backend`, so it takes a few seconds and runs asynchronously from the portal's point of view.

## 3. Data model

All keys tenant-scoped by name. TTL 30 days (`SHIELD_POLICY_LEARNING_TTL_DAYS`, shared with v1), refreshed on write.

| Key | Shape | Notes |
|---|---|---|
| `policylearn:hook:{tenant}:{profile}` | HASH `{kind}\|{shape}` → JSON `{calls, outcomes: {allowed, denied, asked}, first_seen, last_seen, devices: [h8...], users: [h8...], fleets: {fleet: calls}, agents: [claude_code \| codex \| copilot]}` | One field per shape. `devices`/`users`: up to 50 salted 8-character hashes each, used only to count spread. Caps per kind (task 0): `exec` 1,000, `file` 1,000, `net` 2,000, `mcp` 500, other tools 200. Over a cap, shapes seen on one laptop only are dropped first, then the least seen; `_dropped` is counted |
| `policydraft:hook:{tenant}:{profile}` | JSON `{id, created_at, created_by, window_days, base_hash, purpose, items: [...], questions: [...], model: {used, name, error}}` | One current draft per profile. `base_hash` is `profile_hash()` of the profile when drafted |
| draft item | `{id, op: add \| ask \| remove, target, value, evidence: {calls, devices, users, fleets, from_purpose, reason}, risk, status: pending \| accepted \| rejected \| stale}` | `target` is a profile path: `network.allow`, `process.allow_binaries`, `process.ask_commands`, `filesystem.read_write`, `filesystem.read_only`, `tools` (MCP) |
| question | `{id, text, about: [item ids], options, answer}` | Closed list of options, as in v1 |

**Shapes, never content.** This is what makes it acceptable to collect from developer laptops.

| Kind | Shape kept | Never kept |
|---|---|---|
| `net` | host, port, method, first path segment when it is a short word (at most 24 characters, at most 2 hyphens), otherwise `/*` (`api.github.com:443 GET /repos`) | query strings, full paths, article slugs, bodies; URLs containing a shell variable (`$x`, `${x}`) are not recorded |
| `exec` | program basename plus one subcommand for known multi-command tools (`git push`, `npm install`, `kubectl apply`), only when the subcommand is a lowercase word; `python3 -m <module>`, `bash -c`; a script is reduced to its extension (`script .sh`) | arguments, flags, file and script names, environment |
| `file` | path relative to `@project` or `~`, cut to two directory levels, last segment `*` (`@project/src/*`, `~/.aws/*`), plus the operation (read or write) | file names, contents |
| `mcp` | server and tool name (`mcp__github__create_issue`) | arguments |

**Shape parser rules (task 0).** The hook's own Bash parser (`hooks._bash`) splits on every
newline and is right to be conservative for denies, but used for shapes it turned heredoc bodies
and multi-line strings into thousands of fake programs. The shape parser is separate and:
strips heredoc bodies; treats a newline as a separator only outside quotes; does not split on
redirections (`2>&1`, `>&2`, `&>`); skips `for`, `select` and `case` headers; accepts a program only
if it has at least 2 characters and is not all capitals or digits; drops a subcommand that is not a
lowercase word (that is what kept `git -C /some/path` out). Shell function names and `while read`
variables still get through (about 5% of exec shapes in the sample); the spread threshold keeps
them out of drafts.

**Collection is opt-in.** This is new collection from employee laptops, so it is off by default. It is turned on per tenant by `policy_learning_hooks: true` in the tenant config, with a portal switch on the profile page. The process-wide `SHIELD_POLICY_LEARNING=off` also stops it. Turning it off deletes the profile's `policylearn:hook:*` keys.

## 4. API / interface

### 4.1 Routes (admin plane)

Prefix `/v1/tenant/me/runtime-profiles/{name}/learn`. Reads need the tenant. Writes go through `require_config_write`; apply goes through the same path as `PUT /v1/tenant/me/runtime-profiles/{name}`, so profile history and drift detection record it.

| Method and path | Does |
|---|---|
| `GET .../observations?days=14&fleet=` | Shapes seen for this profile, with spread and outcomes |
| `POST .../draft` `{window_days: 14, use_model: true, purpose?: "..."}` | Build or rebuild the draft. `purpose` overrides the profile `description` for this draft only |
| `GET .../draft` | The current draft |
| `PUT .../draft/answers` `{question_id: option}` | Answer questions; the draft is rebuilt with the answers |
| `PUT .../draft/items/{item_id}` `{status}` | Decide one line; `POST .../draft/items:accept-low-risk` decides every low-risk addition |
| `POST .../draft/simulate` | Replays the window's observed shapes against the profile with the accepted lines: allowed, asked, denied, before and after |
| `POST .../draft/apply` | Writes the accepted lines to the profile. 409 if the profile changed since the draft (`base_hash`). Resolves the runtime advisor's pending suggestions that the applied lines cover |

Portal: **Runtime Profiles**, a profile, new **Suggested changes** tab:
- the collection switch and the window;
- the questions first;
- then the lines grouped as add, ask and remove, each with its evidence, fleets and risk;
- the simulation (calls denied today that the draft allows, and the reverse);
- Apply.

The coding-agents card links to it ("12 suggested changes for `claude-code`").

### 4.2 How a draft is built

Deterministic first; the model only adds and explains.

1. **Spread threshold.** A shape becomes an `add` item only if it was **allowed or asked** and seen on at least 2 laptops or by 2 people (or on every laptop when the fleet has 1). One laptop's habits never become the team's policy.
2. **Denied shapes become questions, never items.** For example: "`sast.votal.ai` was denied 4 times on 1 laptop: allow it for everyone?" The runtime advisor's pending network suggestions are read in as the same kind of question, so a deny is never offered twice.
3. **Boundaries never loosen by evidence.** Two kinds of line become a question with a warning, and are never preselected:
   - a `file` shape under `filesystem.deny`, or under a protected path (`~/.ssh`, `~/.aws`, `~/.config/gcloud`, keychains, browser profile folders, `/etc`);
   - an `exec` shape matching `deny_commands`.

   This is the advisor's rule for file and process denies, kept.
4. **Purpose.** With `use_model` and a configured model, the model gets the purpose, the profile, and the observed shapes (shapes only), and returns JSON:
   - for each shape, `needed: yes | no | unsure` and a one-line reason;
   - up to 5 questions;
   - up to 10 `ask` candidates: commands the purpose suggests a person should confirm, such as `git push --force`-like families, deploy tools or package publishing.

   The answer is validated against a schema, and anything not in the observed or candidate set is dropped. A malformed answer means no model input, and the draft says so. A line implied only by the purpose is offered with `from_purpose`, never preselected.
5. **Risk**, deterministic:
   - **High:**
     - hosts in `advisor.EXFIL_DOMAINS`, or any write method to a host not seen before;
     - exec of shells, interpreters with `-c`, network tools (`curl`, `wget`, `nc`, `ssh`, `scp`), package publishing and deploy tools;
     - writes outside `@project`;
     - MCP tools whose name has a high verb (v1's `draft.HIGH_VERBS`).
   - **Medium:** other writes and new binaries.
   - **Low:** reads inside `@project`, and GETs to package registries and source hosts already in the profile's domain family.
6. **Asks.** A high-risk `exec` addition is offered as `ask` (into `process.ask_commands`) instead of a plain allow. Codex cannot ask (the hook route turns ask into deny there), so the item notes that Codex users will be denied instead.
7. **Removals.** A `network.allow` entry or `allow_binaries` entry with zero matching calls in a window of at least 14 days, on a profile with at least 3 active laptops, becomes a `remove` item, never preselected. A smaller window or fleet is not enough evidence to remove anything.
8. **Questions** also come from the rules without the model: the denied-shape questions, the boundary questions, and "the purpose says *backend*, but `npm publish` was seen on 3 laptops: keep it as ask?".

## 5. Security & backward compatibility

- **Nothing changes by default.** Collection is opt-in per tenant, drafting happens only on request, and applying needs a person with config write.
- **Poisoning.** A compromised agent's behaviour could otherwise become evidence for allowing it. Three rules limit this:
  - only allowed or asked calls count as positive evidence;
  - the spread threshold (2 laptops or 2 people);
  - boundaries never loosen without an explicit, warned answer.

  The worst case is a person approving a line they read; the line shows its spread and risk.
- **Privacy.** Shapes only (section 3), salted hashes for spread, 30-day TTL, opt-in, deleted when turned off. Telemetry and `hook_seen` are unchanged. Works councils and HR may still want notice: the docs say exactly what is kept.
- **Apply is a normal profile write.** It is validated by `model.py`, recorded in profile history, rolled back from there, and reaches laptops the way every profile change does. A `base_hash` mismatch refuses the apply, so a draft never overwrites a hand edit.
- **Escape hatches:**
  - `policy_learning_hooks: false` per tenant;
  - `SHIELD_POLICY_LEARNING=off` process-wide;
  - `SHIELD_RUNTIME_POLICY=off` still turns every hook check off, as today.

## 6. Packaging & deploy

- **New modules:**
  - `core/policy_learning/hook_observe.py`, data plane: imported by `api/routes_hooks.py`;
  - `core/policy_learning/hook_draft.py`, admin plane;
  - `api/routes_runtime_profile_draft.py`, admin plane.
- **`Dockerfile.admin`:** add `core/policy_learning/hook_draft.py`, `hook_observe.py` (the draft reads it) and `api/routes_runtime_profile_draft.py`. `tests/test_admin_dockerfile_imports.py` enforces it.
- **Dependencies, env and images:**
  - no new dependencies;
  - no new env flags beyond reusing `SHIELD_POLICY_LEARNING` and `SHIELD_POLICY_LEARNING_TTL_DAYS`;
  - rebuild both images.
- **No agent release.** The device agent and the hook scripts are unchanged.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Redis down at flush | Batch dropped, logged; hook calls unaffected |
| Buffer full (more than 50,000 pending shapes in a process) | Further observations dropped until the next flush, counted |
| Profile edited after drafting | Apply returns 409 (`base_hash`); items marked `stale`; rebuild |
| Profile bound to no coding agent, or no hook traffic | Draft says "no evidence" and offers only purpose-implied lines, unselected |
| Model unreachable, slow or malformed | Deterministic draft, `model.error` set, no purpose lines |
| Huge, unusual commands (minified one-liners, generated paths) | Shapes cap length and depth; over a per-kind cap, single-laptop shapes are dropped first |
| A shape seen in monitor mode only | Stored as what enforce would have decided, with a `monitor` count (task 1). The draft treats a call that went through in monitor as allowed evidence and labels it "seen in monitor"; one enforce would have denied stays a question |
| Codex and `ask` | Item notes Codex denies instead; the simulation shows Codex calls as denied |
| Collection turned off mid-window | Keys deleted; drafts that used them stay readable, marked "evidence deleted" |
| Several admin planes or workers | Draft writes are last-writer-wins per profile; apply holds the existing per-profile lock (`advisor.profile_lock`) |

## 8. Test plan (Definition of Done)

**Observation**
- Each tool kind maps to the right shape (net, exec with subcommand, file at two levels, mcp).
- No argument, query, file name or content is ever stored. A property test feeds random commands and paths and asserts that stored shapes contain none of the random tokens.
- The opt-in setting and the kill switch gate it, and turning it off deletes the keys.
- The background-CPU benchmark stays under 0.05 ms per call, and the hook route's response is unchanged.

**Draft**
- The spread threshold applies.
- Denied shapes become questions only; boundary and protected paths never become items.
- Exfil hosts are high risk.
- High-risk exec becomes `ask`, and Codex shows the note.
- Removals appear only on a window of 14+ days with 3+ laptops.
- A malformed model answer falls back to the deterministic draft.
- Model output naming unseen shapes is dropped.

**Apply and simulate**
- Simulate before and after; apply writes a profile `model.py` accepts.
- A `base_hash` mismatch gives 409.
- Advisor suggestions covered by the apply are resolved.
- Profile history records the actor.

**Plumbing and CI**
- `Dockerfile.admin` imports test.
- Full suite green in a clean venv; CI `pytest`.

**Live check (task 5):** bankco `claude-code` profile, `mac-test` fleet. One week of collection, a draft, the simulation shown to the owner. Nothing is applied without the owner.

## Tasks

0. **Measure.** DONE 2026-12-19, results below. Report only; no code merged.
1. **Observe (data plane):** DONE 2026-12-19. `core/policy_learning/hook_observe.py`, wired into
   the Claude Code, Codex and Copilot PreToolUse paths as a background task (only when the agent
   has a profile). The decision recorded is the one before Codex and Copilot turn `ask` into
   deny, so the draft can still offer `ask`. Opt-in `policy_learning_hooks`; `set_enabled(off)`
   deletes every profile's shapes and the salt (the portal switch and its route come in tasks 2
   and 4). Device and user ids are stored as salted 8-character hashes; the salt is per tenant
   and deleted with the data. Background CPU per call, median and p99 on a laptop: `git status`
   0.009 / 0.010 ms, a 5-part pipeline 0.028 / 0.033 ms, Read 0.004 / 0.005 ms, MCP
   0.002 / 0.002 ms, all under the 0.05 ms budget. Tests: `tests/test_hook_policy_learning.py`.
2. **Draft (admin plane):** DONE 2026-12-19. `core/policy_learning/hook_draft.py` and
   `api/routes_runtime_profile_draft.py` (admin plane only, in `Dockerfile.admin`), plus
   `GET|PUT /v1/tenant/me/policy-learning/hooks {enabled}` for the opt-in switch. Building it showed
   what the hooks actually enforce on a laptop, which narrows what a line can be:
   - reads are denied only by `filesystem.deny`, so a read never needs a line (a denied read is a
     notice);
   - programs are checked only when `allow_binaries` is set, and by name, so a program line is
     `/usr/bin/<name>` and only offered then;
   - MCP tools have no allow-list in a profile, so an MCP deny (Tool Registry rule) is a notice;
   - something allowed needs no line, and something denied is a question (step 2), so every
     `add` line comes from an "allow" answer. The deterministic lines that need no answer are
     `ask` for publish and deploy commands seen allowed, and removals, both never suggested.

   Tests: `tests/test_hook_policy_draft.py`.
3. **Purpose:** DONE 2026-12-19. `core/policy_learning/hook_purpose.py`, called once per
   `POST .../learn/draft` (`use_model` defaults to true; answering reuses the stored result). The
   model gets the purpose, a profile summary and the shapes (at most 300, most used first), never
   device or user ids. What it can do, checked against what was observed:
   - annotate each denied question with `purpose: {needed, reason}` (shown, never answered);
   - offer `ask` lines for commands seen allowed (`from_purpose`, never suggested);
   - raise up to 5 questions about observed commands, plus one per command it says the team
     does not need, with fixed answers "Ask each time" or "Keep as it is";
   - a host, folder or MCP tool it says is not needed becomes a notice, never a removal.

   Any failure (no model, 20 s timeout, malformed answer) gives the deterministic draft with
   `model.error` set. Tests: `tests/test_hook_policy_purpose.py`.
4. **Portal and apply:** DONE 2026-12-19.
   - `POST .../learn/draft/apply` writes the accepted lines through the profile write path:
     - registry write gate, profile lock and validation;
     - profile history with reason `suggested changes:{draft id}`;
     - check cache invalidation and an admin audit (`tenant_runtime_profile_suggestions_apply`).
   - It answers 409 when the profile changed since the build (the draft is marked stale) and 422
     when nothing is accepted or the result is not a valid profile.
   - Applied lines become `applied`, and the draft's `base_hash` moves to the new hash.
   - Pending Advisor suggestions for a host:port the applied lines now allow are approved with
     reason "covered by suggested changes".
   - Portal: a **Suggested changes** card under Advisor in Runtime Profiles has the opt-in switch,
     window, purpose, questions, changes, notices, Accept low-risk, Simulate and Apply. Each
     laptop's profile in Coding agents on laptops links to it. Every laptop or model value is
     escaped (`xfEsc`), which is pinned by a test.
   - Customer doc: `docs/coding-agent-suggested-changes.md` ("What is collected" is written to be
     handed to a privacy team).
   - Tests: `tests/test_hook_policy_apply.py`.
5. **Live check** on bankco, results in the lab doc.

## Decisions (approved 2026-12-19)

1. **Collection opt-in** (recommended) or on by default with opt-out, as v1 does for registry agents? The recommendation is opt-in, because this is employee-laptop activity.
2. **One profile per coding agent** (recommended for this spec), or per-fleet profiles now?
3. **Offer removals of unused allows?** Recommended yes, never preselected, with the 14-day and 3-laptop floor.

## Task 0 results (2026-12-19)

**Source.** Bankco has one laptop enrolled (`mac-test`), and every Claude Code tool call on it goes
through the hook, so its local Claude Code transcripts hold the same calls the hook judged, with
more history than the hook has been on for. A throwaway script applied the section 3 rules to them
on the laptop and printed counts only. Production telemetry was not read. Codex: 235 calls in
total, none in the last 7 days, too few to conclude anything.

| Window | Tool calls | exec | file | net | mcp | other tools | All shapes |
|---|---|---|---|---|---|---|---|
| 7 days | 4,906 | 172 | 49 | 41 | 43 | 10 | 315 |
| 30 days | 31,712 | 325 | 163 | 147 | 63 | 13 | 711 |

**What it means**

- **Small and concentrated.** One heavy user produces about 300 shapes a week. 35 to 40 exec
  shapes, about 20 file shapes and about 20 MCP tools cover 90% of uses. A draft will be dozens
  of lines, not hundreds, which is reviewable.
- **The long tail is network.** Half the net shapes in 30 days were seen once (76 of 147), and
  they grow with people, not with time. A 50-person team could pass 2,000 net shapes in the
  30-day TTL while exec and MCP overlap almost entirely across people. Hence per-kind caps, with
  single-laptop shapes dropped first (section 3).
- **The parser matters more than the cap.** The first pass, splitting like the hook does, gave
  8,316 exec shapes in 7 days, almost all heredoc lines (`assert`, `const`, `if`). The rules in
  section 3 bring it to 172. The same pass dropped 278 subcommands that were values
  (`git -C <path>`), 122 URLs with shell variables, and 673 script names reduced to `script .<ext>`.
- **Privacy check.** After the rules, a scan for value-like shapes (long tokens, long digit runs)
  found only article slugs in net paths (`darkreading.com GET /<article-title>`), so the net rule
  now keeps the first path segment only when it is a short word.
- **Spread could not be measured** with one laptop. The fleet-of-one rule (section 4.2 step 1)
  applies on bankco; a second tenant with several developers is needed before task 5 to check
  the 2-laptop threshold.
- **Load.** About 1,000 tool calls a day for one heavy user, and the distinct shapes per 30-second
  flush are a handful, so the flush writes stay small.
