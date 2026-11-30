---
title: "Spec: Shield hooks for VS Code (GitHub Copilot agent) and Copilot CLI"
layout: default
nav_exclude: true
permalink: /specs/copilot-agent-hooks/
description: "Run the coding-agent hook checks Claude Code and Codex already have on GitHub Copilot's agent in VS Code and Copilot CLI: before a tool call, after it and on prompt submit, deployed and locked by enterprise policy."
---

# Spec: Shield hooks for VS Code (GitHub Copilot agent) and Copilot CLI

Status: **DRAFT, for approval.** Spec-first per `CLAUDE.md`; no code until sign-off.

Extends three shipped specs, and changes none of their behaviour for Claude
Code or Codex:

- `docs/specs/agent-hook-adapter.md`: the hook route, runtime profile checks
  and the fail-closed command script.
- `docs/specs/agent-hooks-tool-policies.md` and
  `docs/specs/agent-hooks-prompt-check.md`: Tool Registry rules before and
  after a call, and the prompt check.
- `docs/specs/claude-code-fleet-rollout.md` and
  `docs/specs/hooks-plugin-production.md`: fleet modes, the device agent's
  settings writer, the rollout kit.

## 1. Problem and outcome

Shield checks every Claude Code and Codex tool call on a managed laptop. VS
Code's own agent (GitHub Copilot agent mode) runs the same kinds of tools
(terminal commands, file edits, file reads, web fetches, MCP tools) with no
Shield check, so a developer who switches editors leaves the policy behind.

VS Code now has agent hooks (Preview). What the docs say (read 2026-11-30 from
code.visualstudio.com; the GitHub hooks reference was not readable from this
session, see §9 task 0):

- **Two hook systems.** The current **Copilot harness** is shared by VS Code,
  the GitHub Copilot app and **Copilot CLI**, with one hook format. The older
  **Local harness** is deprecated and is removed in February 2027. This spec
  targets the Copilot harness only.
- **Events** (Copilot harness): `sessionStart`, `userPromptSubmitted`,
  `preToolUse`, `postToolUse`, `preCompact`, `subagentStart`, `subagentStop`,
  `agentStop`, `sessionEnd`. PascalCase names (`PreToolUse`) are accepted as a
  "compatible alias" that sends snake_case fields and "can report
  Claude-style tool names such as `Read`, `Write`, and `Edit`".
- **Hook file:** `{"version": 1, "hooks": {"preToolUse": [{"type": "command",
  "command": "...", "timeoutSec": 10}]}}`, with `bash` / `powershell`
  per-platform commands, `cwd`, `env`. HTTP hooks exist; their fields are
  not on the pages read.
- **Before a call:** `{"permissionDecision": "deny",
  "permissionDecisionReason": "..."}`. `{}` means no decision. A command
  `preToolUse` hook that errors **denies**; one that **times out falls through
  to normal permissions, even for policy hooks**.
- **After a call:** a `postToolUse` hook "can add top-level
  `additionalContext`, but cannot undo an action that has already
  completed". No documented way to replace or redact the result.
- **Prompt:** "A hook can also block a submitted prompt before it reaches the
  model." Shape not on the pages read.
- **Enterprise control:** policy `ChatAllowManagedHooksOnly` (only managed
  hook sources and policy-enabled plugins run), `ChatHooks` (setting
  `chat.useHooks`; off stops repo and custom-agent hooks, not user, policy or
  plugin hooks), `ChatStrictPluginOnlyCustomization`. Device policies come by
  Group Policy (`Software\Policies\Microsoft\VSCode`), a macOS configuration
  profile, or `/etc/vscode/policy.json` on Linux. Policy hooks run on the
  host, outside the session sandbox.
- **Claude and Codex sessions inside VS Code** use their own providers' hooks.
  VS Code disables them whenever Copilot enterprise-managed settings apply
  unless allowed by `vscode.allowedHarnesses` (1.147+).

**Outcome**

1. Before each Copilot tool call (VS Code agent mode and Copilot CLI), the
   call is checked against the agent's runtime profile and, when turned on,
   the Tool Registry call rules, exactly as for Claude Code. A violation
   denies the call and the agent is told why.
2. A submitted prompt is checked like Claude Code's `UserPromptSubmit`, and
   blocked when the policy says block, if task 0 confirms Copilot honours a
   block.
3. After a call, Shield checks the result and records what it found. It
   **cannot redact or withhold it** (Copilot does not allow it, per the docs):
   it adds a note to the model's context instead, and the console says so.
4. Deployed and locked by the admin: a policy hook plus
   `ChatAllowManagedHooksOnly`, by the Votal device agent or by a kit for
   laptops without it. Fleet modes (off, monitor, enforce) apply to Copilot
   like to Claude Code.
5. Every decision is in the audit log and the Hooks coverage table with
   agent `copilot`, user, device, session and tool (never arguments or
   output).

**Success condition.** On a managed laptop in an enforce fleet, asking VS
Code's Copilot agent to `cat ~/.aws/credentials` is denied with Shield's
reason, the same request in Copilot CLI is denied, and both appear in the
audit with agent `copilot`. With the device agent stopped, the call is still
denied (fail closed).

**Non-goals**

- The deprecated Local harness (`.vscode`-era PascalCase format, removed in
  February 2027).
- Redacting or withholding tool results in Copilot. Not possible per the
  docs; revisit if GitHub adds a result rewrite.
- Copilot **cloud** agent sessions: "Local hook files aren't automatically
  copied to that environment." Covered by repository hooks or a later spec.
- Other VS Code extensions with their own agents (Cline, Continue, Roo). They
  have no shared hook API; their model and MCP traffic is covered by the
  gateway and SWG, not by this spec.
- Stopping a user with local admin rights. Same limit as Claude Code.
- New rule formats or policy engines.

## 2. Plane and latency contract

**Data plane** (`core/app.py`): the hook route is on the coding agent's tool
path, the same contract as Claude Code. The agent waits for the answer before
running the tool.

- **Runtime profile check:** deterministic, no model, no new I/O. Same cost as
  Claude Code's today (one cached profile read).
- **Tool Registry call and result rules:** a model call, **off unless the
  profile turns it on**, scoped by tool, exactly as in
  `agent-hooks-tool-policies.md` §2 (measured there: about 4 s per
  model-checked call).
- **Normalising the Copilot payload** is a dict lookup and a few string
  operations, under 1 ms.
- Writes (audit, runtime events, `hook_seen`) stay in the existing background
  tasks after the answer.

**Not touched:** `/guardrails/*`, `cap/mint`, `tools/call`. The admin-plane
pieces (fleet settings, kit, portal card) are off the guard path.

## 3. Data model

**No new Redis keys.**

- **Fleet settings:** `core/dlp/agent_hooks.py` `CODING_AGENTS` gains
  `"copilot"`. The device policy's existing block accepts it:

  ```json
  "agent_hooks": {
    "agents": {"claude_code": "claude-code", "copilot": "copilot"},
    "default": {"mode": "off", "on_unreachable": "allow"},
    "fleets": {"eng": {"mode": "enforce", "on_unreachable": "deny"}}
  }
  ```

  A fleet's mode applies to every covered coding agent, as today. Missing
  `copilot` key: Copilot laptops get no hook, as today.
- **Device heartbeat:** `agent_hooks.copilot = {state, settings_hash,
  hook_version}`, same states as Claude Code (`active`, `off`, `conflict`,
  `error`).
- **`hook_seen:{tenant}`:** unchanged; its field is already
  `"<agent>|<device or user>"`, so Copilot and Claude Code on one laptop are
  two rows.
- **Runtime profile:** unchanged. `tool_policies.model_tools_before/after`
  name canonical tools (`Bash`, `Write`, `Read`, `WebFetch`, `mcp__.*`), and
  Copilot calls are normalised to those names (§4.2), so one list covers every
  agent.
- **Audit and runtime events:** existing rows, `source: "copilot"`, plus the
  original Copilot tool name in `tool_original` when it differs from the
  canonical one.

Tenant scoping is unchanged: tenant from the tenant key or the device key's
own record, never from the request body.

## 4. API and interface

### 4.1 The route

`POST /v1/shield/hooks/copilot` (data plane, new). Same auth as the Claude
Code route: tenant key in `X-API-Key` with `X-Agent-Key`, or a device key
(joins `DEVICE_PATHS`, so fleet mode and agent id come from the device
record). Named `copilot`, not `vscode`, because the same hook format and route
serve VS Code, Copilot CLI and the GitHub Copilot app.

Dispatch on the event (camelCase or the PascalCase alias, both accepted):

| Event | Shield does | Answers |
|---|---|---|
| `preToolUse` / `PreToolUse` | normalise (§4.2), then the Claude Code decision path unchanged: runtime profile, then call rules if on | deny: `{"permissionDecision": "deny", "permissionDecisionReason": "Blocked by Votal Shield: <reason>"}`; allow: `{}` |
| `userPromptSubmitted` / `UserPromptSubmit` | the prompt check from `agent-hooks-prompt-check.md` | block: the shape task 0 confirms; otherwise `{}` |
| `postToolUse` / `PostToolUse` | result rules if on; records the finding | `{}`, or `{"additionalContext": "Votal Shield: this result contained <what>. Do not repeat it or send it anywhere."}` |
| anything else | nothing | `{}` |

- `ask` is never returned until task 0 shows how an unattended Copilot session
  treats it (the docs warn it "requires an interactive approval flow").
- The exact output shape for the PascalCase alias (top-level fields or
  `hookSpecificOutput`) is fixed by task 0, and the route answers in whichever
  form the event name it received requires.
- Reasons follow the existing rules: name the rule, never echo arguments;
  prompt reasons go through `hook_policies.scrub`.

### 4.2 Normalisation (`core/runtime_policy/agent_formats.py`, new)

One pure function, `normalise(agent, payload) -> (canonical_payload,
original_tool)`, used by the Copilot route before the shared decision code.
Claude Code payloads pass through untouched.

- **Fields:** camelCase (`toolName`, `toolArgs`, `sessionId`, `cwd`,
  `prompt`, `toolResult`) and snake_case are both read; `toolArgs` as an
  object or a JSON string.
- **Tool names:** a table from Copilot names to canonical ones, filled from
  task 0's captures (VS Code and Copilot CLI), for example terminal to
  `Bash`, create/edit to `Write`/`Edit`, read/view to `Read`, search to
  `Grep`/`Glob`, fetch to `WebFetch`, MCP tools to `mcp__<server>__<tool>`.
  Argument names are mapped too (`filePath` to `file_path`).
- **Unknown tools, defensive fallback:** today an unknown tool name is
  allowed unchecked. For Copilot, before that:
  - an input with a string `command` is checked as `Bash`;
  - an input with a string `url` is checked as `WebFetch`;
  - a name matching `create|edit|write|replace|patch|insert` with a path
    argument is checked as `Write`.
  Anything else is allowed, recorded as unchecked with its name, and listed in
  the portal ("Copilot tools Shield does not check"), so a renamed tool shows
  up instead of slipping through quietly.

### 4.3 The command script

`claude_code_hook.sh` and `.ps1` gain `--target copilot`:

- posts to `/v1/shield/hooks/copilot`;
- deny: prints Shield's JSON and exits with the code task 0 shows Copilot
  treats as a deny (the docs say a command `preToolUse` error denies);
- every failure (no config, no curl, unreachable, non-200, bad body) denies,
  as today. `SHIELD_TIMEOUT` must stay below the hook's `timeoutSec`,
  because **a Copilot hook timeout falls through to normal permissions, even
  for policy hooks**. The kit sets `timeoutSec` 15 and `SHIELD_TIMEOUT` 10,
  and a test holds the two apart;
- `postToolUse` and prompt failures follow `ON_UNREACHABLE_RESULT` and
  `ON_UNREACHABLE_PROMPT` unchanged.

The command hook is the default for Copilot, not the HTTP hook: only the
script fails closed. An HTTP variant is added only if task 0 finds its failure
behaviour acceptable for the standard tier.

### 4.4 Deployment and the policy lock

The hook is a **policy hook**: installed in a managed location, run in every
Copilot session, outside the sandbox, not removable by a repo.

- **The hook file**, version 1, registering `preToolUse`, `postToolUse` and
  `userPromptSubmitted`, each running
  `/bin/sh '<install dir>/claude_code_hook.sh' --target copilot || exit 2`
  (and the PowerShell twin on Windows). Its managed location per OS is
  confirmed in task 0.
- **The lock:** VS Code policy `ChatAllowManagedHooksOnly = true`, so repo,
  user and unmanaged plugin hooks cannot run alongside or instead; delivered
  as a macOS configuration profile, a Windows registry value under
  `Software\Policies\Microsoft\VSCode`, or `/etc/vscode/policy.json`.
- **Votal device agent** (`packages/votal-device-agent`): `agent_hooks.py`
  gets a Copilot writer next to the Claude Code one. On each bundle sync it
  writes the hook file and the policy where the agent may (Linux
  `/etc/vscode/policy.json`, Windows registry), reports `conflict` when a
  managed file it did not write is present, and leaves it alone, as for
  Claude Code. On macOS the policy is a configuration profile, which the
  agent cannot install silently: the kit ships it for the MDM, and the
  heartbeat reports whether the policy is in effect.
- **Laptops without the device agent:** `POST
  /v1/tenant/me/hooks/copilot/kit` (admin and data planes, like the Claude
  Code kit) returns the hook file, `hook.conf`, the script, the policy
  (`.mobileconfig`, `.reg`, `policy.json`) and an install script, built by
  `hook_kit` with a new `target` argument.
- **Portal:** the Runtime Profiles page gets a Copilot card beside Claude
  Code's: status, the same fleets table (the mode is shared), laptops,
  "tools Shield does not check", and the kit. It states the result-redaction
  gap and the timeout behaviour plainly.

## 5. Security and backward compatibility

- **Opt-in, non-breaking.** Nothing reaches a laptop until a fleet's mode is
  on and `agent_hooks.agents.copilot` is set (by the portal's "Turn on for
  Copilot"). The Claude Code and Codex routes, scripts and settings are
  unchanged; the script's default `--target` stays `claude-code`.
- **Escape hatch:** fleet mode `off` removes the hook (the device agent
  deletes the files it wrote). `SHIELD_HOOK_COPILOT=0` on the data plane makes
  the route answer `{}` for every Copilot call, without a redeploy of laptops.
- **Fail closed where Copilot allows it.** Script errors deny. Copilot's own
  timeout fails open, so the script's timeout must fire first (§4.3). Stated
  in the console and the guide; an operator who needs more puts the laptop
  behind the SWG as well.
- **Gaps, stated, not hidden:** no result redaction; `ask` not used; cloud
  agent sessions not covered; a Preview API that may change. A drift test on
  task 0's recorded payloads and the "unchecked tools" list are the
  tripwires.
- **Authz:** unchanged. The device key or tenant key decides the tenant; the
  payload's session and cwd are data, never identity.
- **Never echo:** deny reasons and `additionalContext` name the rule and the
  kind of finding, never the argument or output values.
- **Interaction with Claude and Codex in VS Code:** turning on Copilot
  enterprise-managed settings disables those harnesses in VS Code unless
  `vscode.allowedHarnesses` allows them. The kit does not set managed
  settings; it sets the hook and the hook policy only. Task 0 checks this.

## 6. Packaging and deploy

- **Data plane:** new `core/runtime_policy/agent_formats.py`, route branch,
  `DEVICE_PATHS` entry. Already in the image (`core/` is copied whole).
- **Admin plane:** `hook_kit` changes and the kit route. If `admin_app.py`
  ends up importing `agent_formats.py` (through `hook_kit`), it is added to
  `Dockerfile.admin`; `tests/test_admin_dockerfile_imports.py` enforces it.
- **No new pip dependency.** The script stays `sh` + `curl`; PowerShell stays
  built-in only.
- **Device agent:** version bump (0.x minor), its embedded script copy synced
  by `sync_hook_scripts.py`; the pkg/MSI CI jobs rebuild it.
- **Env flags:** `SHIELD_HOOK_COPILOT` (default on; `0` answers `{}`).
- **Images to rebuild:** data plane and admin plane.

## 7. Failure modes and edge cases

| Condition | Behaviour |
|---|---|
| Fleet mode off, or no `copilot` agent bound | Route answers `{}`; device agent installs nothing |
| Monitor mode | Decision recorded with `monitor: true`, `{}` returned |
| Shield unreachable or 5xx | Script denies before a call; result and prompt follow `ON_UNREACHABLE_*` |
| Script missing or unrunnable | `|| exit 2` denies (task 0 confirms Copilot treats it as a deny) |
| Shield slower than `SHIELD_TIMEOUT` | Script's curl times out first, denies |
| Copilot's `timeoutSec` reached first (misconfigured) | Copilot runs the tool (documented fail-open); prevented by the kit's timeout pair and its test |
| Unknown tool name | Shape fallback (§4.2), otherwise allowed and listed as unchecked |
| `toolArgs` a JSON string, an object, or invalid JSON | parsed if valid; invalid: checked as no arguments, which denies tools that need a path or command (same as Claude Code's "missing" path) |
| Huge `toolArgs` or result | existing 4 MB body cap and `max_output_chars`, labelled unjudged |
| PascalCase alias and camelCase hook both installed | both run; most restrictive wins (VS Code rule); counted once per tool call id where one exists |
| A repo ships its own `.github/hooks` | blocked by `ChatAllowManagedHooksOnly`; without the policy it runs too, and Shield's deny still wins (most restrictive) |
| Copilot changes the payload (Preview) | normaliser drift: unknown names appear in "unchecked tools"; fixture test fails on the next capture |
| Redis down | same as Claude Code: profile from cache, else the profile's fail mode |

## 8. Test plan (Definition of Done)

- **Normaliser unit tests**, from task 0's recorded payloads (structural twins,
  no real paths or keys): every captured tool name maps; camelCase and
  snake_case; `toolArgs` string and object; the shape fallback for unknown
  tools; Claude Code payloads untouched.
- **Route tests:** deny, allow, monitor, off, `SHIELD_HOOK_COPILOT=0`,
  device key and tenant key; the output shape per event name; prompt block;
  `postToolUse` context note and never an echo of output; reasons never echo
  arguments.
- **Script tests** (`--target copilot`, sh and ps1): every failure denies;
  the deny exit code and JSON; default target unchanged.
- **Kit tests:** files per OS; `timeoutSec` greater than `SHIELD_TIMEOUT`;
  the policy file contains `ChatAllowManagedHooksOnly`; no key in the process
  arguments.
- **Device agent tests:** writer installs, updates, removes on `off`, reports
  `conflict` and `error`.
- **Regression guards:** Claude Code and Codex route and script tests pass
  unchanged; `CODING_AGENTS` and the portal's agent list agree;
  `Dockerfile.admin` import test.
- **Live checks:**
  - task 0 (below), before any code;
  - after task 3, the success condition on a real laptop with VS Code and
    Copilot CLI, recorded in §9.
- Full suite green in a clean venv; CI `pytest` gate passes.

## 9. Tasks (one PR each, in order)

| # | Task | Guard path |
|---|---|---|
| 0 | **Measurement gate**, no product code: a local stub hook server and a logging hook in VS Code (Copilot agent) and Copilot CLI, recording V1 to V9 below. Results written into this spec. | No |
| 1 | `agent_formats.normalise` + the `/v1/shield/hooks/copilot` route (pre, prompt, post), `SHIELD_HOOK_COPILOT`, `DEVICE_PATHS`, `CODING_AGENTS`; fixtures from task 0 | Yes (off until a fleet turns it on) |
| 2 | Script `--target copilot` (sh and ps1), timeout pair; `hook_kit` target + kit route with the policy files | No |
| 3 | Device agent Copilot writer, heartbeat state; live check of the success condition | No |
| 4 | Portal Copilot card (status, fleets shared, unchecked tools, kit, gaps) and the customer guide | No |
| 5 | CI end-to-end: Copilot CLI (pinned) against a scripted model on loopback and a test Shield; deny, redact, withhold, prompt block, MCP (added after task 0 part 1) | No |

**Task 0 checks (each answered with a capture, not the docs):**

- **V1 Payload.** Fields and tool names for terminal, create, edit, read,
  search, fetch and an MCP tool, in VS Code and in Copilot CLI, under both the
  camelCase and the PascalCase event names. Is there a tool call id?
- **V2 Deny.** Which output blocks the call (top-level `permissionDecision`,
  `hookSpecificOutput`, exit 2, any non-zero exit), and what the agent sees.
- **V3 Failure.** Script error, missing script (`|| exit 2`), invalid JSON,
  and a timeout: allow or deny, for a policy hook.
- **V4 After a call.** Confirm a result cannot be replaced; confirm
  `additionalContext` reaches the model.
- **V5 Prompt.** The JSON that blocks a `userPromptSubmitted` prompt, and what
  the user sees.
- **V6 Managed location and lock.** Where a policy hook file lives on macOS,
  Windows and Linux; whether `ChatAllowManagedHooksOnly` stops repo and user
  hooks while the policy hook runs; whether a user can turn the policy hook
  off.
- **V7 HTTP hooks.** Fields and failure behaviour, to decide whether an HTTP
  variant is worth offering.
- **V8 Other harnesses.** Whether the hook policy alone (no Copilot managed
  settings) leaves Claude and Codex sessions in VS Code working, and whether
  Claude Code's own managed hooks still apply to the Claude session there.
- **V9 Versions.** Lowest VS Code and Copilot CLI versions where V1 to V6
  hold; the kit refuses or warns below them.

**Needed for task 0:** a VS Code with Copilot signed in on a test laptop, and
read access to docs.github.com (the Copilot hooks reference) from this
session; it is currently blocked by the hook's network allow-list.

## 9.1 Task 0 results, part 1: Copilot CLI (2026-11-30)

**Setup.**
- Copilot CLI 1.0.117 on macOS, `COPILOT_OFFLINE=true`.
- A scripted OpenAI-compatible model on loopback
  (`COPILOT_PROVIDER_BASE_URL`, no GitHub sign-in, no real model) that
  plays a fixed list of tool calls. The same rig can run in CI.
- A capture hook that logs every event's stdin and answers in a chosen way.
- A one-tool stdio MCP server (`shieldtest`).
- Each result below comes from a capture, not from the docs.

The CLI's built-in `copilot help hooks` replaced the blocked GitHub page for
the documented parts.

**V1 Payload.**

| | camelCase (`preToolUse`, `postToolUse`, `userPromptSubmitted`) | PascalCase alias (`PreToolUse`, ...) |
|---|---|---|
| Fields | `sessionId`, `timestamp` (ms), `cwd`, `toolName`, `toolArgs` (object), `toolCallId`; post adds `toolResult`; prompt has `prompt` | `session_id`, `timestamp`, `cwd`, `hook_event_name`, `tool_name`, `tool_input`, `tool_use_id`; post adds `tool_result`; prompt has `prompt` |
| Tool names | `bash`, `view`, `create`, `edit`, `grep`, `glob` | `Bash`, `Read`, `Write`, `Edit`, `Grep`, `Glob` |
| Arguments | Copilot's own in both: `bash {command, description}`, `view {path}`, `create {path, file_text}`, `edit {path, old_str, new_str}`, `grep {pattern, paths, ...}`, `glob {pattern, paths}` | same (not Claude's `file_path`, `content`) |
| MCP tool | `shieldtest-get_record` (`<server>-<tool>`) | same; **not** `mcp__server__tool` |
| Result | `{"resultType": "success", "textResultForLlm": "..."}` | `{"result_type": ..., "text_result_for_llm": ...}` |

- **Other tools the model is offered:** `read_bash`, `stop_bash`,
  `list_bash`, `sql`, `session_store_sql`, `task`, `read_agent`,
  `write_agent`, `list_agents`, `skill`, `run_dynamic_workflow`,
  `dynamic_workflows_manage`, `fetch_copilot_cli_documentation`.
- **Not captured offline:** the web fetch tool's name (web tools are off
  offline), and PowerShell on Windows. Both are captured in part 2.

**V2 Deny (before a call).** A `touch` command was sent with each answer;
"ran" means the file appeared.

| Hook answer | camelCase | alias |
|---|---|---|
| `{}` | ran | ran |
| top-level `{"permissionDecision": "deny", "permissionDecisionReason": r}` | **denied**, model sees "Denied by preToolUse hook: r" | **denied** |
| `{"hookSpecificOutput": {..., "permissionDecision": "deny"}}` (Claude Code's form) | **ran** | denied |
| exit 2 | denied; model sees "hook exited with code 2" (stderr not passed) | denied |
| exit 1 (any non-zero) | denied ("hook errored") | denied |

**V3 Failure.**
- **Denied:** a hook that errors or exits non-zero, including a missing
  script with `|| exit 2`.
- **Allowed (the call runs):** **invalid JSON with exit 0**, and **a
  timeout** (`timeoutSec` 15, hook slept 60 s). Same for an HTTP hook
  (V7).

**V4 After a call.** Copilot **can** replace a result, unlike what the VS
Code docs suggest. Tested on `bash` and on the MCP tool, in both formats.
What the model then saw:

| Hook answer | Model saw |
|---|---|
| top-level `{"modifiedResult": {"resultType": "success", "textResultForLlm": "X"}}` | **only `X`** (original gone) |
| `{"decision": "block", "reason": "X"}` | **"Tool result blocked: X"** (original gone) |
| top-level `{"additionalContext": "X"}` | original, plus "Additional guidance from postToolUse hook: X" |
| Claude Code's `hookSpecificOutput.updatedToolOutput` | original, unchanged (**ignored**) |
| `hookSpecificOutput.additionalContext` | original, no context (ignored) |

**V5 Prompt.**
- **Blocks:** only `{"decision": "block", "reason": r}`, in both
  formats. No model request is made, and the CLI shows "! r" and exits 1.
- **Does not block:** `continue: false`, `permissionDecision: deny`,
  exit 2 (shows stderr, then sends the prompt anyway), exit 1, and invalid
  JSON.
- **Adds context:** top-level `additionalContext` reaches the model as a
  system reminder.

**V7 HTTP hooks.**
- **Config:** `{"type": "http", "url": ..., "headers": {...},
  "timeoutSec": n}`. Headers are passed through. The body is the camelCase
  payload. User-Agent is `copilot-runtime/1.0.117`.
- **URL rules:** HTTPS only. Loopback is refused unless
  `COPILOT_HOOK_ALLOW_LOCALHOST=1`, and a refused hook is skipped (the
  call ran).
- **Denies (fails closed):** a deny answer, HTTP 500, and an **unreachable
  server**. This differs from Claude Code, whose HTTP hooks fail open.
- **Allows (fails open):** invalid JSON and a timeout.

**Plugins and managed delivery (V6, part).**
- **Shield's Claude Code plugin loads in Copilot CLI unchanged**
  (`--plugin-dir`, `.claude-plugin`). Its `PreToolUse`, `PostToolUse` and
  `UserPromptSubmit` hooks fire, and `Bash`/`Read` match its matcher.
- **But it misses MCP:** `mcp__.*` does not match `shieldtest-get_record`,
  so MCP calls go unchecked.
- **And it would deny every file create:** Shield reads `file_path`, while
  Copilot sends `path`, so Shield denies the call with "file path missing".
- **Managed settings file** (from the VS Code 1.148 and CLI bundles):
  `/Library/Application Support/GitHubCopilot/managed-settings.json` on
  macOS, `/etc/github-copilot/managed-settings.json` on Linux, and
  `%ProgramData%\GitHubCopilot\managed-settings.json` on Windows (path
  inferred, to be confirmed). MDM (plist/registry) and server-managed
  settings are the other channels.
- **Its schema** (`managed-settings/v0`) has no `hooks` key. Admin hooks
  come from **plugins force-enabled** by `enabledPlugins`
  (`"plugin@marketplace": true`) from `extraKnownMarketplaces` (which
  accepts `"source": "directory"`).
- **The lock:** `allowManagedHooksOnly: true`. It is "sticky-true" across
  sources, and blocks user, repo and user-enabled plugin hooks.
- `disableAllHooks` and `disabledHooks` cannot turn off managed policy hooks.
- **VS Code policy names:** `ChatAllowManagedHooksOnly` (VS Code 1.132+)
  maps to the same `allowManagedHooksOnly`; `ChatHooks` needs 1.109+.
- **Still to observe** (needs root on a test laptop): that a force-enabled
  plugin loads for a normal user, and that the lock stops a repo hook.

**What changes in the design** (applied in §4 and §5 after part 2):

1. **Redaction works.** After a call, the route answers `modifiedResult`
   (redacted) or `decision: block` (withheld). Outcome 3 and the "no
   redaction" gap are replaced.
2. **Normalising is required in either format:**
   - arguments: `path` to `file_path`, `file_text` to `content`;
   - results: `toolResult.textResultForLlm` to `tool_response`;
   - MCP names: `<server>-<tool>` to `mcp__<server>__<tool>`.

   A server or tool name may itself contain `-`, so every possible split is
   checked and the most restrictive answer wins. The route registers the
   **camelCase** events (Copilot's own format) and accepts the alias too.
3. **The route answers in top-level form**, never `hookSpecificOutput`,
   which camelCase hooks ignore. It never relies on exit 2.
4. **The HTTP hook is the default.** It fails closed on errors and outages
   in Copilot. The command script stays for laptops that cannot reach
   Shield directly. Both share the timeout trap, so the route must answer
   before `timeoutSec`: it gets its own deadline (kit `timeoutSec` 30,
   route deadline 20 s, answering deny at the deadline). It must never send
   a body that isn't JSON.
5. **Delivery is a Copilot plugin**, force-enabled through managed settings
   with `allowManagedHooksOnly`, not a hook file.
   - Shield's existing plugin gains MCP-aware matchers.
   - Its script detects Copilot (`COPILOT_CLI=1` is set in hooks) and
     posts to `/v1/shield/hooks/copilot`.
   - An HTTP-hook variant of the plugin serves laptops without the script.
6. **A CI end-to-end test is possible with no GitHub account.** It uses
   Copilot CLI plus the scripted model on loopback (task 5 in §9).

**Left for part 2** (needs a signed-in VS Code and root on the test laptop):
- V1 in VS Code: the same tool names, and the online web fetch tool's name;
- V6: the managed plugin loads, and the lock stops a repo hook, in the CLI
  and in VS Code;
- V8: Claude and Codex sessions in VS Code;
- V9: the lowest working versions;
- PowerShell on Windows.
