---
title: "Spec: Shield hooks for VS Code (GitHub Copilot agent) and Copilot CLI"
layout: default
nav_exclude: true
permalink: /specs/copilot-agent-hooks/
description: "Run the coding-agent hook checks Claude Code and Codex already have on GitHub Copilot's agent in VS Code and Copilot CLI: before a tool call, after it and on prompt submit, deployed and locked by enterprise policy."
---

# Spec: Shield hooks for VS Code (GitHub Copilot agent) and Copilot CLI

Status: **APPROVED 2026-11-30.** Task 0 is done (§9.1, §9.2), and §1, §4, §5
and §7 are revised to match what it measured. **All five tasks are built**
(§10). Task 3's live check is done in Copilot CLI except for the
root-installed managed settings; that, VS Code with a Copilot licence, and
Windows stay open (§9.3).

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
session). **Where task 0 measured something different, §9.1 and §9.2 win;
the design in §4 follows the measurements.**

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
  completed". (Measured in task 0: it **can** replace what the model sees,
  with `modifiedResult` or `decision: block`.)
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
   blocked when the policy says block (`decision: block`, verified).
3. After a call, the result is checked against the result rules, as for
   Claude Code: secrets and personal data are **redacted** before the model
   sees them (`modifiedResult`), and a result that must not be shown is
   **withheld** (`decision: block`). Both verified in task 0.
4. Deployed and locked by the admin: Shield's hooks plugin, force-enabled
   through Copilot managed settings with `allowManagedHooksOnly`, by the
   Votal device agent or by a kit for laptops without it. Fleet modes (off,
   monitor, enforce) apply to Copilot like to Claude Code.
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
| `userPromptSubmitted` / `UserPromptSubmit` | the prompt check from `agent-hooks-prompt-check.md` | block: `{"decision": "block", "reason": "Blocked by Votal Shield: <policy>: <reason>"}`; warn: `{"additionalContext": "..."}`; otherwise `{}` |
| `postToolUse` / `PostToolUse` | result rules if on, as in `agent-hooks-tool-policies.md` | redacted: `{"modifiedResult": {"resultType": "success", "textResultForLlm": "<sanitized>"}, "additionalContext": "Shield redacted <what> from this result."}`; withheld: `{"decision": "block", "reason": "Shield withheld this result: <reason>"}`; allowed: `{}` |
| anything else | nothing | `{}` |

- **Top-level fields only**, for both event styles. camelCase hooks ignore
  `hookSpecificOutput` (a deny in that form let the call run), and both
  styles ignore `updatedToolOutput` (§9.1 V2, V4).
- **Always valid JSON, always before the deadline.** Copilot runs the tool
  when a hook answers non-JSON or times out (V3, V7). The route has its own
  deadline, `SHIELD_HOOK_COPILOT_DEADLINE_S` (default 20, below the kit's
  `timeoutSec` 30); a check still running at the deadline answers by the
  policy's fail mode (deny by default), never by silence. Every error path,
  an unhandled exception included, answers JSON.
- `ask` is never returned: in a `-p` or unattended session nobody answers it.
- `modifiedResult.resultType` keeps the original's value where Copilot sent
  one (`success`, `failure`).
- Reasons follow the existing rules: name the rule, never echo arguments;
  prompt reasons go through `hook_policies.scrub`.

### 4.2 Normalisation (`core/runtime_policy/agent_formats.py`, new)

One pure function, `normalise(agent, payload) -> (canonical_payload,
original_tool)`, used by the Copilot route before the shared decision code.
Claude Code payloads pass through untouched.

- **Fields:** camelCase (`sessionId`, `toolName`, `toolArgs`, `toolCallId`,
  `toolResult`) and the alias's snake_case (`session_id`, `tool_name`,
  `tool_input`, `tool_use_id`, `tool_result`) are both read. `toolArgs` as an
  object or a JSON string. `timestamp` as epoch milliseconds (camelCase) or
  an ISO string (the alias, in VS Code).
- **Tool names** (captured, §9.1):

  | Copilot (camelCase) | Alias | Canonical | Arguments mapped |
  |---|---|---|---|
  | `bash` (`powershell` on Windows, assumed) | `Bash` | `Bash` | `command` |
  | `view` | `Read` | `Read` | `path` to `file_path` |
  | `create` | `Write` | `Write` | `path` to `file_path`, `file_text` to `content` |
  | `edit` | `Edit` | `Edit` | `path` to `file_path`, `old_str`/`new_str` to `old_string`/`new_string` |
  | `grep` | `Grep` | `Grep` | `paths[0]` to `path` |
  | `glob` | `Glob` | `Glob` | `paths[0]` to `path` |
  | `<server>-<tool>` | same | `mcp__<server>__<tool>` | unchanged |

  Copilot's session tools (`read_bash`, `stop_bash`, `list_bash`, `sql`,
  `session_store_sql`, `task`, `read_agent`, `write_agent`, `list_agents`,
  `skill`, `run_dynamic_workflow`, `dynamic_workflows_manage`,
  `fetch_copilot_cli_documentation`) are allowed as not checked, like
  Claude Code's `TodoWrite`.
- **MCP split.** Built-in tool names never contain `-`; any other name with
  `-` is an MCP tool. A server or tool name may itself contain `-`, so every
  split point is evaluated and the most restrictive answer wins.
- **Results:** `toolResult.textResultForLlm` (or the alias's
  `tool_result.text_result_for_llm`) is the `tool_response` text the result
  rules see.
- **Unknown tools, defensive fallback:** today an unknown tool name is
  allowed unchecked. For Copilot, before that:
  - an input with a string `command` is checked as `Bash`;
  - an input with a string `url` is checked as `WebFetch`;
  - a name matching `create|edit|write|replace|patch|insert` with a path
    argument is checked as `Write`.
  Anything else is allowed, recorded as unchecked with its name, and listed in
  the portal ("Copilot tools Shield does not check"), so a renamed tool shows
  up instead of slipping through quietly.

### 4.3 The hook: HTTP by default, command script as the fallback

Copilot's **HTTP hooks fail closed** on an error answer and on an
unreachable Shield (§9.1 V7), unlike Claude Code's. So the default needs
nothing installed beyond the plugin:

- **HTTP variant (default):** `{"type": "http", "url":
  "https://<shield>/v1/shield/hooks/copilot", "headers": {"X-API-Key": ...,
  "X-Agent-Key": "copilot"}, "timeoutSec": 30}` for `preToolUse`,
  `postToolUse` and `userPromptSubmitted`. It fails open only on a timeout or
  a non-JSON body, both prevented by the route (§4.1).
- **Command variant:** for laptops that reach Shield through the Votal device
  agent (local secret on loopback, which HTTP hooks refuse) or that must keep
  the key out of a JSON file. `claude_code_hook.sh` and `.ps1` gain
  `--target copilot`, and switch to it on their own when `COPILOT_CLI=1` is
  set (Copilot sets it in every hook), so one plugin serves Claude Code and
  Copilot. The script posts to `/v1/shield/hooks/copilot` and prints
  Shield's JSON. On any failure:
  - before a call, it exits 1 (Copilot denies on any non-zero exit,
    verified);
  - after a call, it follows `ON_UNREACHABLE_RESULT`;
  - on a prompt, it follows `ON_UNREACHABLE_PROMPT`, and a prompt failure
    that must block prints `{"decision": "block", ...}`, because exit codes
    never block a prompt.

  `SHIELD_TIMEOUT` stays below `timeoutSec`; a test holds the two apart.

### 4.4 Deployment and the policy lock

Copilot's managed settings have no `hooks` key. Admin hooks come from a
**plugin force-enabled by managed settings** (§9.1).

- **The plugin:** Shield's existing `votal-shield-hooks` plugin
  (`.claude-plugin`), which already loads in Copilot unchanged, with:
  - matchers extended to Copilot's MCP names
    (`Bash|Write|Edit|...|mcp__.*|[^-]+-.+`, harmless in Claude Code);
  - the script's Copilot auto-switch above;
  - an HTTP-hook build of the plugin for the default variant, generated per
    tenant by the kit.
- **Managed settings**, in one of these places:
  - `/Library/Application Support/GitHubCopilot/managed-settings.json` (macOS);
  - `/etc/github-copilot/managed-settings.json` (Linux);
  - `%ProgramData%\GitHubCopilot\managed-settings.json` (Windows);
  - or the MDM plist / registry equivalents.

  ```json
  {
    "extraKnownMarketplaces": {"votal": {"source": {"source": "directory",
      "path": "/Library/Application Support/Votal/copilot-marketplace"}}},
    "enabledPlugins": {"votal-shield-hooks@votal": true},
    "allowManagedHooksOnly": true
  }
  ```

  `allowManagedHooksOnly` is sticky-true across managed sources. It blocks
  user, repository and user-enabled plugin hooks, and `disableAllHooks` and
  `disabledHooks` cannot turn off managed hooks. The same file governs VS
  Code: VS Code's `ChatAllowManagedHooksOnly` policy (1.132+) maps to it.
- **Votal device agent** (`packages/votal-device-agent`): `agent_hooks.py`
  gets a Copilot writer next to the Claude Code one. On each bundle sync it:
  - writes the marketplace folder and the managed settings file
    (root-owned, like Claude Code's);
  - reports `conflict` when a managed settings file it did not write is
    present, and leaves that file alone;
  - removes both on `off`.
- **Laptops without the device agent:** `POST
  /v1/tenant/me/hooks/copilot/kit` (both planes, like the Claude Code kit),
  built by `hook_kit` with a new `target` argument. It returns:
  - the plugin folder;
  - the managed settings file;
  - a `.mobileconfig` and a `.reg` for MDM;
  - an install script.
- **Portal:** the Runtime Profiles page gets a Copilot card beside Claude
  Code's: status, the same fleets table (the mode is shared), laptops,
  "tools Shield does not check", the kit, and the gaps in §5.

## 5. Security and backward compatibility

- **Opt-in, non-breaking.** Nothing reaches a laptop until a fleet's mode is
  on and `agent_hooks.agents.copilot` is set (by the portal's "Turn on for
  Copilot"). The Claude Code and Codex routes, scripts and settings are
  unchanged; the script's default `--target` stays `claude-code`.
- **Escape hatch:** fleet mode `off` removes the hook (the device agent
  deletes the files it wrote). `SHIELD_HOOK_COPILOT=0` on the data plane makes
  the route answer `{}` for every Copilot call, without a redeploy of laptops.
- **Fail closed where Copilot allows it.** HTTP errors, an unreachable
  Shield and script errors deny. Copilot runs the tool on a hook timeout or
  a non-JSON answer, so the route always answers valid JSON before its own
  deadline (§4.1). Stated in the console and the guide; an operator who
  needs more puts the laptop behind the SWG as well.
- **Gaps, stated, not hidden:**
  - `ask` is not used.
  - Cloud agent sessions are not covered.
  - It is a Preview API that may change.
  - VS Code's tool names are assumed equal to the CLI's (§9.2).
  - The managed plugin and the lock are not yet observed live (§9.2,
    checked in task 3).

  The tripwires are a drift test on task 0's recorded payloads and the
  "unchecked tools" list.
- **Authz:** unchanged. The device key or tenant key decides the tenant; the
  payload's session and cwd are data, never identity.
- **Never echo:** deny reasons and `additionalContext` name the rule and the
  kind of finding, never the argument or output values.
- **Interaction with Claude and Codex in VS Code:** turning on Copilot
  enterprise-managed settings disables those harnesses in VS Code unless
  `vscode.allowedHarnesses` allows them. The kit's managed settings file
  turns this on, so the kit adds `"vscode": {"allowedHarnesses": [...]}` for
  the harnesses the tenant uses (default: Claude and Codex both allowed, so
  nothing a developer uses today disappears). Checked live in task 3.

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
| Shield unreachable or 5xx | HTTP hook and script both deny before a call (verified); after a call and on a prompt, the HTTP hook errors (deny) and the script follows `ON_UNREACHABLE_*` |
| Script missing or unrunnable | any non-zero exit denies (verified) |
| A check slower than the route deadline | route answers by the policy's fail mode (deny by default) before Copilot's `timeoutSec` |
| Copilot's `timeoutSec` reached first (misconfigured) | Copilot runs the tool (verified fail-open); prevented by the kit's deadline pair and its test |
| Route answers non-JSON (a bug) | Copilot runs the tool (verified); every route path answers JSON, held by a test |
| Unknown tool name | Shape fallback (§4.2), otherwise allowed and listed as unchecked |
| `toolArgs` a JSON string, an object, or invalid JSON | parsed if valid; invalid: checked as no arguments, which denies tools that need a path or command (same as Claude Code's "missing" path) |
| Huge `toolArgs` or result | existing 4 MB body cap and `max_output_chars`, labelled unjudged |
| PascalCase alias and camelCase hook both installed | both run; most restrictive wins (VS Code rule); counted once per tool call id where one exists |
| A repo ships its own `.github/hooks` | blocked by `allowManagedHooksOnly`; without it the repo hook runs too, and Shield's deny still wins (a deny from any hook blocks) |
| `toolResult` missing or not text | result rules see an empty result; nothing to redact; `{}` |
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
- **Script tests** (`--target copilot` and the `COPILOT_CLI=1` switch, sh
  and ps1):
  - every failure exits non-zero before a call;
  - prompt failures print a block when configured;
  - the default target is unchanged.
- **Kit tests:**
  - files per OS;
  - `timeoutSec` is greater than the route deadline and `SHIELD_TIMEOUT`;
  - managed settings contain `allowManagedHooksOnly` and the force-enabled
    plugin;
  - matchers cover `server-tool` names;
  - no key in the process arguments.
- **The route never answers non-JSON:** every error path, exceptions
  included.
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

## 9.2 Task 0 results, part 2: VS Code (2026-11-30), and what stays open

**VS Code 1.148.0 on macOS**, with the same test repo (`.github/hooks`
registering both event styles), opened as a trusted folder.

- **The hooks run in VS Code**, through the same Copilot runtime as the CLI
  (the log names it `RemoteAgentHostProtocol`). `sessionStart`,
  `userPromptSubmitted` (with `prompt`) and `sessionEnd` fired, with the same
  fields as the CLI.
- **One difference from the CLI:** in the PascalCase alias, `timestamp` is
  an ISO string (`2026-11-30T12:04:59.655Z`), not epoch milliseconds. The
  normaliser accepts both (§4.2).
- **Tool events were not captured in VS Code.** The test GitHub account has
  no Copilot licence: the models call returned `403 "unauthorized: not
  licensed to use Copilot"`, so no model ran and no tool was called.
- **Decision (user, 2026-11-30):** record VS Code's tool payloads as **the
  same as the CLI's**, and move on. The grounds:
  - VS Code runs the same runtime;
  - the payloads match for every event captured;
  - task 5's CI test runs on Copilot CLI.

  The VS Code web fetch tool's name stays unknown. It is covered by the
  unknown-tool fallback (a string `url` argument is checked as `WebFetch`),
  and it will show up in "tools Shield does not check" if it is ever missed.

**Still open, closed by the live check in task 3** (on a laptop with a
Copilot licence and root, before the guide in task 4 ships):

- **V6:** a force-enabled managed plugin loads for a normal user, and
  `allowManagedHooksOnly` stops a repository hook. The rig for this is in
  `examples/agent-hooks/copilot-task0`. It needs the managed settings file
  in `/Library/Application Support/GitHubCopilot/`, which was not installed
  in this session.
- **V8:** Claude and Codex sessions in VS Code once managed settings apply,
  with `vscode.allowedHarnesses`.
- **V9:** the lowest versions where this holds. Copilot CLI 1.0.117 and
  VS Code 1.148.0 are the versions tested; the kit warns below them until
  older ones are checked.
- **Windows:** the shell tool's name (`powershell` is assumed) and the
  `%ProgramData%` path.

**Blocker for task 1, outside this spec:** the user's own Shield hook
withholds `api/routes_hooks.py` from this session (the route that task 1
extends). Task 1 needs that file readable, or a split in which the new
route lives in its own module and calls only the shared functions in
`core/runtime_policy/`.

## 9.3 Task 3 live check (2026-12-10)

**Copilot CLI 1.0.117 on macOS**, with task 0's scripted model on loopback
and its HTTP stub playing Shield. The plugin folders were built by
`hook_kit.copilot_plugin_files` (task 2), with the URL pointed at the stub.
The plugin was registered at user level (`copilot plugin marketplace add
<folder>`, then `copilot plugin install votal-shield-hooks@votal`), which
writes the same `extraKnownMarketplaces` and `enabledPlugins` keys the
managed settings carry.

- **The plugin manifest is accepted.** Copilot lists it as a live plugin
  "loaded from a local marketplace directory, never copied", so the device
  agent's updates to the folder reach the next session.
- **HTTP hooks inside a plugin's `hooks.json` run.** All three events
  posted to `/v1/shield/hooks/copilot?event=...` with `X-Agent-Key`:
  `userPromptSubmitted`, `preToolUse` and `postToolUse` (with
  `tool_result`).
- **The payloads are the PascalCase alias** (`hook_event_name`,
  `tool_name: "Bash"`, `tool_input`, `tool_use_id`), because the plugin's
  `hooks.json` uses Claude's PascalCase keys. The route reads both forms.
- **Deny works in both variants.** The stub's deny stopped the call (no
  file written); Copilot showed "Denied by preToolUse hook: Blocked by Votal
  Shield: ...".
- **Fail closed in both variants.** A 500 from Shield stopped the call: the
  HTTP hook by itself, the command hook through the script's exit 2.
- **The command variant** (the device agent's form: `/bin/sh <script>
  --config <conf> --target copilot --event <Event>`) ran for all three
  events and posted `?event=PreToolUse` and so on.

**Still open** (each needs something this session does not have):

- **V6, root:** the same plugin force-enabled from
  `/Library/Application Support/GitHubCopilot/managed-settings.json` for a
  normal user, and `allowManagedHooksOnly` stopping a repository hook. Run
  as root on a test Mac: the device agent's `apply` (or the kit's
  `install-votal-copilot.sh`), then task 0's `make_workspace.sh` repository
  hook, and check that only the Votal hook fires.
- **VS Code with a Copilot licence**, and V8 (Claude and Codex sessions in
  VS Code once managed settings apply).
- **Windows:** the `%ProgramData%\GitHubCopilot` path and the shell tool's
  name.

## 10. Amendments made while building

**Task 1 (2026-12-09).**

- **The event comes from the hook URL.** A camelCase body does not name its
  event (task 0, V1), so each hook registers
  `/v1/shield/hooks/copilot?event=preToolUse` (or `postToolUse`,
  `userPromptSubmitted`). Without `?event=`, the route reads the alias's
  `hook_event_name`, then the body's shape (a result means after a call, a
  tool name means before it, a prompt means a prompt). Task 2's kit writes the
  `?event=` URLs.
- **Events keep `source: "claude_code"`**, not a new `copilot` source (§3).
  The Telemetry tab merges coding-agent decisions by that source, so a new one
  would hide Copilot's. Copilot rows carry `detail.agent_format = "copilot"`,
  `detail.tool_original` (when the name was mapped) and `detail.unchecked`
  (when the tool was allowed without a check). Task 4's "tools Shield does
  not check" list reads `unchecked`.
- **Refusals are answered as denies, not HTTP errors.** A missing
  `X-Agent-Key`, a key bound to another agent, an admin key or an unreadable
  body gets a 200 with Copilot's deny (or block) and the reason, so the
  developer sees why. An unknown event gets both forms at once
  (`permissionDecision: deny` and `decision: block`).
- **At the deadline,** a device caller gets its fleet's `on_unreachable`;
  a tenant-key caller gets a deny.
- **Device paths:** `/v1/shield/hooks/copilot` joins `DEVICE_PATHS`, and so
  does `/v1/shield/hooks/codex`, which was missing: the device agent has
  posted Codex hook calls there since `rmm-kit-codex-hooks` task 3, and the
  middleware refused the device key with 403, so Codex on enrolled laptops
  got the fleet's `on_unreachable` answer instead of Shield's.
- **Session tools** are the 13 captured in task 0 only. A tool that sends
  input to a shell is not one of them, so it falls back on its shape (a
  `command` is checked as Bash).

**Task 2 (2026-12-09).**

- **No environment switch.** The script takes `--target copilot` from the
  hook command only. `COPILOT_CLI=1` does not switch it (§4.3 proposed it):
  the environment is the user's, and every other setting already refuses it.
  The kit and the device agent write `--target copilot` explicitly, so one
  plugin serving both agents is not needed.
- **`--event`** names the event, because a camelCase input does not. Without
  it the script reads `hook_event_name`, then the input's shape, like the
  route. The script adds `?event=` to the URL it posts to.
- **Its own config file:** `copilot-hook.conf` beside `hook.conf` (managed
  path, or `~/.votal/`), so a Copilot key bound to the `copilot` agent never
  replaces Claude Code's. `SHIELD_AGENT` defaults to `copilot` for it.
- **A denial is exit 2 plus Copilot's JSON** (`permissionDecision: deny`):
  either alone blocks (task 0, V2), and the JSON carries the reason. Shield
  never asks Copilot; an `ask` from Shield is treated as an answer the script
  does not understand, which denies.
- **No matcher** in the plugin's hooks: every tool reaches Shield, which
  checks what it knows, allows Copilot's session tools and records the rest
  as unchecked, so a renamed tool shows up in the portal instead of slipping
  past a matcher.
- **Kit:** `POST /v1/tenant/me/hooks/copilot/kit` (both planes), variant
  `http` by default. It returns the managed settings, the marketplace folder
  (`.claude-plugin/marketplace.json`, the plugin's `plugin.json` and
  `hooks/hooks.json`), an install script (`install-votal-copilot.sh` or
  `.ps1`) and, for the command variant, the script and `copilot-hook.conf`.
  Hook entries carry both `timeout` and `timeoutSec` (30). The installers
  never overwrite Copilot managed settings they did not write (exit 3). The
  Windows paths are inferred, as in §9.1, and checked in task 3. The regulated
  tier is allowed with the HTTP variant, which already denies on an outage.
- **Not verified yet:** that Copilot loads an `http` hook from a plugin's
  `hooks.json` (task 0 measured HTTP hooks in a repository's hook file), and
  that it accepts the plugin manifest written here. Both are part of task 3's
  live check; the command variant is the fallback.
- The `.mobileconfig` and `.reg` files of §4.4 are left out: the managed
  settings file is the one channel task 0 confirmed. They follow when the
  MDM keys are confirmed.

**Task 3 (2026-12-10).**

- **The device agent writes the plugin into its own hooks folder**
  (`<install>/hooks/copilot-marketplace`, root-owned, readable by users)
  and Copilot's managed settings at the paths in §4.4. The plugin's hooks
  run the script and `hook.conf` that Claude Code's hook already uses, with
  `--target copilot --event <Event>`, for `PreToolUse`, `PostToolUse` and
  `UserPromptSubmit`. No matcher, as in the kit; a drift test holds the
  agent's plugin and the kit's command variant to the same shape.
- **Off** leaves both files empty but valid (`{}` and `{"hooks": {}}`), as
  Claude Code's does, so a running session follows the change. Managed
  settings the agent did not write are `conflict` and never touched, on or
  off.
- **The loopback route carries the event:** the script posts to
  `/v1/local/copilot/hook?event=<Event>`, and the agent asks Shield's
  `/v1/shield/hooks/copilot?event=<Event>`. Without `?event=`, the agent
  reads the event like the route does (`hook_event_name`, then the shape).
- **The agent checks Shield's answer is one Copilot reads** (top-level
  fields only): `permissionDecision: deny` before a call, `modifiedResult`
  or `decision: block` after it, `decision: block` or `additionalContext`
  on a prompt. Anything else counts as no answer.
- **No answer, with the fleet's `on_unreachable: deny`:** deny before a
  call, block the prompt, and **withhold the result** after a call (the
  result never reaches the model unchecked). With `allow`, `{}`.
- Agent 0.9.5; `HOOK_VERSION` 3 in the heartbeat. The script change is one
  line: the loopback URL keeps `?event=` for Copilot.
- `vscode.allowedHarnesses` (§5) is still left out: V8 is not measured, and
  writing a key whose effect is unknown into a file that locks VS Code is
  the larger risk. It follows the VS Code check.

**Task 4 (2026-12-10).**

- **Shared parts stay in one card.** Status ("Turn on for GitHub Copilot"),
  the fleets table and the laptops list are in **Coding agents on laptops**,
  as Codex's are: the fleet mode is shared, so a second fleets table would
  be two switches for one setting. The fleets table gains a **Copilot hook**
  column and the laptops list an **Agent** column.
- **The GitHub Copilot card** beside it holds what only Copilot has: its
  status line, "Tools Shield does not check", the gaps (§5) and the kit for
  laptops without the device agent.
- **One new Redis key**, against §3's "no new Redis keys": the unchecked
  tools list needs a store, because those calls otherwise reach only
  telemetry, which has no cheap per-tenant query. `hook_unchecked:{tenant}`
  is a hash of `"copilot|<tool>"` to `{tool, agent, first_seen, last_seen,
  calls, device, user}`, written by the route's background task at most once
  every 10 minutes per tool, capped at 200 tools per tenant, never on the
  answer path. Copilot's session tools are not listed.
- `GET /v1/tenant/me/hooks/copilot` (both planes) returns the list, the
  session tools, Copilot's status and the kit's choices. `/enable` names a
  created agent "GitHub Copilot (laptops)".
- **Customer guide:** `docs/copilot-hooks-rollout.md`, linked from the docs
  index. A test holds its numbers (deadline, timeout, escape hatch, paths)
  to the code.

**Task 5 (2026-12-10).**

- `tests/test_copilot_cli_e2e.py`, CI job **copilot cli (linux)**: the real
  Copilot CLI, pinned to 1.0.117, offline against a scripted
  OpenAI-compatible model (`tests/e2e_support/fake_openai.py`, task 0's
  `model_stub.py` in-process). No GitHub account or licence.
- **The test Shield is the real app**, not a fake: Shield's FastAPI app is
  served on loopback through `tests/e2e_support/asgi_bridge.py` (Starlette's
  TestClient behind an HTTP server), so the run covers Copilot, the kit's
  plugin, the normaliser and the route together, with no uvicorn in the test
  requirements. Only the two model-backed guards and the prompt check are
  stubbed, as in the route tests.
- **The plugin is the kit's own** (`hook_kit.copilot_plugin_files`), enabled
  by the kit's managed-settings keys written to Copilot's user settings (a
  test cannot write `/Library` or `/etc`).
- **Cases:** a denied command never runs and the model is told why; a
  redacted result reaches the model only as Shield's replacement; a withheld
  result never reaches it; a blocked prompt makes no model turn; an MCP tool
  (`shieldtest-get_record`) is checked as `mcp__shieldtest__get_record` and
  denied by its Tool Registry rule; an unreachable Shield denies; the
  fail-closed command hook denies.
- **Redaction note:** in the test profile, Bash results are judged by the
  model guard, so the stub does the redacting. The Secrets patterns alone
  cover only tools outside `model_tools_after`; that is existing behaviour
  of the shared result check, not Copilot's.
- **Linux only.** Windows (PowerShell hooks, `%ProgramData%`) is not in CI
  yet, matching §9.3.

