---
title: "Spec: policy from purpose for coding agents"
layout: default
nav_exclude: true
permalink: /specs/coding-agent-policy-from-purpose/
description: Draft a least-privilege runtime profile for Claude Code, Codex and Copilot from what the team does and what its laptops were seen doing, ask what the evidence cannot answer, and apply only what a person approves.
---

# Spec: policy from purpose for coding agents

> Status: **DRAFT 2026-12-19, awaiting approval.**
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
| `policylearn:hook:{tenant}:{profile}` | HASH `{kind}\|{shape}` → JSON `{calls, outcomes: {allowed, denied, asked}, first_seen, last_seen, devices: [h8...], users: [h8...], fleets: {fleet: calls}, agents: [claude_code \| codex \| copilot]}` | One field per shape. `devices`/`users`: up to 50 salted 8-character hashes each, used only to count spread. At most 2,000 fields per profile; beyond that the least-seen are dropped and `_dropped` is counted |
| `policydraft:hook:{tenant}:{profile}` | JSON `{id, created_at, created_by, window_days, base_hash, purpose, items: [...], questions: [...], model: {used, name, error}}` | One current draft per profile. `base_hash` is `profile_hash()` of the profile when drafted |
| draft item | `{id, op: add \| ask \| remove, target, value, evidence: {calls, devices, users, fleets, from_purpose, reason}, risk, status: pending \| accepted \| rejected \| stale}` | `target` is a profile path: `network.allow`, `process.allow_binaries`, `process.ask_commands`, `filesystem.read_write`, `filesystem.read_only`, `tools` (MCP) |
| question | `{id, text, about: [item ids], options, answer}` | Closed list of options, as in v1 |

**Shapes, never content.** This is what makes it acceptable to collect from developer laptops.

| Kind | Shape kept | Never kept |
|---|---|---|
| `net` | host, port, method, first path segment (`api.github.com GET /repos`) | query strings, full paths, bodies |
| `exec` | program basename plus one subcommand for known multi-command tools (`git push`, `npm install`, `kubectl apply`) | arguments, flags, file names, environment |
| `file` | path relative to `@project` or `~`, cut to two directory levels, last segment `*` (`@project/src/*`, `~/.aws/*`), plus the operation (read or write) | file names, contents |
| `mcp` | server and tool name (`mcp__github__create_issue`) | arguments |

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
| Huge, unusual commands (minified one-liners, generated paths) | Shapes cap length and depth; more than 2,000 shapes per profile drops the least seen |
| A shape seen in monitor mode only | Counts as allowed evidence; the draft labels it "seen in monitor" |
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

0. **Measure.** From one week of bankco telemetry (ASIM rows for `claude_code`), count distinct shapes per kind under the section 3 rules, to confirm the 2,000-field cap and the spread threshold. Report only; no code merged.
1. **Observe (data plane):** `hook_observe.py`, wired into the three hook routes' background tasks, the opt-in setting, delete on off, the benchmark.
2. **Draft (admin plane):** deterministic draft (steps 1-3 and 5-8), simulate, routes, `Dockerfile.admin`.
3. **Purpose:** the model step, questions and `ask` candidates (step 4).
4. **Portal and apply:** the Suggested changes tab, apply through the profile write path, advisor reconciliation, docs (what is collected, for privacy notices).
5. **Live check** on bankco, results in the lab doc.

## Decisions for the approver

1. **Collection opt-in** (recommended) or on by default with opt-out, as v1 does for registry agents? The recommendation is opt-in, because this is employee-laptop activity.
2. **One profile per coding agent** (recommended for this spec), or per-fleet profiles now?
3. **Offer removals of unused allows?** Recommended yes, never preselected, with the 14-day and 3-laptop floor.
