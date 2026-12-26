# Spec: Shield checks for OpenCode (prompts, tool calls, tool results)

Status: approved by the user in the request ("write spec for OpenCode and do it",
2026-12-25). Tasks 0 to 4 built on `feat/opencode-hooks`; live check in 9.2.

## 1. Problem and outcome

Shield checks Claude Code, Codex and GitHub Copilot on laptops: every tool call
before it runs, every tool result before the model sees it, and every prompt
before the model runs. OpenCode (anomalyco/opencode, formerly sst/opencode) is
the open-source coding agent CrowdStrike Falcon AIDR already lists. It is not
covered: a developer on a covered laptop can run OpenCode and nothing is
checked.

Outcome: on a laptop whose fleet covers OpenCode (Devices, Coding agents), the
Votal device agent installs a machine-wide OpenCode plugin. The plugin asks
Shield, through the device agent on loopback, about:

* each tool call before it runs (deny: the call fails and the model sees
  "Blocked by Votal Shield: <reason>"),
* each tool result before the model sees it (redact or withhold),
* each prompt before the model runs (blocked: the model never sees the text),

under the same runtime profile, Tool Registry rules and prompt policies as the
other coding agents, in monitor or enforce per fleet.

Non-goals:
* OpenCode V1 (1.x, `opencode-ai` on npm). V1 plugins use a different API
  (`server()` returning `tool.execute.before`). V2 is the current line (2.6.7,
  2026-12-22). The device agent does not detect the OpenCode version: on a V1
  laptop the plugin file is written but V1 does not load it. Detecting and
  reporting V1 is a follow-up.
* The OpenCode Desktop GUI plugin surface (`plugin.toml`). The server plugin
  runs for the desktop app too, because the desktop app runs the same server.
* A portal kit for laptops without the device agent (the Copilot kit
  equivalent). Follow-up.

## 2. Plane and latency contract

* **Data plane:** new route `POST /v1/shield/hooks/opencode`, on the guard
  path the same way `/v1/shield/hooks/copilot` is. It runs the existing
  decision code (runtime profile, call rules, result rules, prompt check);
  only the input mapping is new. Off for a tenant until a fleet covers OpenCode,
  and `SHIELD_HOOK_OPENCODE=0` turns the route off (answers `{}`).
* **Admin plane:** the portal's Coding agents card lists OpenCode. Reads only;
  nothing on the guard path.
* **Device agent:** a new writer and a loopback route `/v1/local/opencode/hook`.
* Latency: one Shield call per tool call, result and prompt, the same as
  Copilot. The plugin's own deadline (25 s) is below nothing in OpenCode:
  OpenCode waits for the hook (measured, V7), so the deadline is ours.

## 3. Data model

No new Redis keys. Reused, with `opencode` added where coding agents are listed:

| Where | Change |
|---|---|
| `core/dlp/agent_hooks.py` `CODING_AGENTS`, `DEFAULT_AGENT_IDS` | `opencode` -> registered agent `opencode` |
| `agent_hooks` block of the device DLP policy | `agents.opencode` is now valid |
| `core/policy_learning/hook_observe.py` `AGENTS` | `"opencode": "opencode"` |
| `core/runtime_policy/hook_unchecked` | rows recorded with `agent_format="opencode"` |
| Prompt exceptions destination | `opencode` (the route's target, never caller-sent) |

A tenant that never covers OpenCode keeps its policy hash and bundles.

## 4. API and interface

### 4.1 What OpenCode offers (measured, section 9)

OpenCode V2 plugins are JavaScript modules loaded in-process (Bun). A plugin's
default export is `{ id, setup(ctx) }`; `setup` registers:

| Hook | Can it stop? | Used for |
|---|---|---|
| `ctx.tool.hook("execute.before", e)` | yes: a thrown error rejects the call; the model sees the message (V1) | tool calls |
| `ctx.tool.hook("execute.after", e)` | no, but `e.result` can be replaced (V2) | tool results |
| `ctx.session.hook("prompt", e)` | a throw fails the request with HTTP 500 (V3, unusable); `e.prompt.text` can be rewritten and the rewrite is what is stored, titled and sent (V4) | prompts |
| `ctx.permission.hook("evaluate", e)` | yes: `e.effect = "deny"`, `e.message` (V8) | `fetch` inside Code Mode |

### 4.2 The plugin's request (one wire format, Copilot's camelCase)

The plugin posts to the device agent, `POST http://127.0.0.1:<port>/v1/local/opencode/hook?event=<e>`
with `X-Votal-Local-Secret` (read from the file named in hook.conf), which
forwards to Shield with the device key. Events and bodies reuse Copilot's
camelCase names so the route, the device agent's answer checks and the
fail-mode answers are shared:

| OpenCode hook | `?event=` | Body |
|---|---|---|
| `execute.before` | `preToolUse` | `{sessionId, cwd, toolName, toolArgs, toolCallId, agent, codemode}` |
| `execute.after` (completed) | `postToolUse` | the same plus `toolResult: {resultType: "success", textResultForLlm}` |
| `prompt` | `userPromptSubmitted` | `{sessionId, cwd, prompt}` |
| `permission evaluate`, action `webfetch`, from a Code Mode call | `preToolUse` | `toolName: "webfetch"`, `toolArgs: {url}` |

`textResultForLlm` is the text the model would see: `result.content` when a
string, the text parts of a content array joined, else `JSON.stringify(output)`.

### 4.3 Shield's answers (Copilot's top-level fields)

| Event | Answer | The plugin does |
|---|---|---|
| any | `{}` | nothing |
| `preToolUse` | `{"permissionDecision": "deny", "permissionDecisionReason": r}` | `throw new Error(r)` (the call fails; model sees r) |
| `postToolUse` | `{"modifiedResult": {"textResultForLlm": t}, ...}` | `e.result = {content: t, metadata}` (the original output is dropped) |
| `postToolUse` | `{"decision": "block", "reason": r}` | `e.result = {content: r}` |
| `userPromptSubmitted` | `{"decision": "block", "reason": r}` | `e.prompt.text` = a notice: the prompt was blocked, the reason, and an instruction to tell the user; files and skills attached to the prompt are removed |
| `userPromptSubmitted` | `{"additionalContext": c}` | `c` appended to the prompt text |
| permission (Code Mode fetch) | deny | `e.effect = "deny"`, `e.message = r` |

### 4.4 Tool mapping (`agent_formats.normalise_opencode`)

OpenCode's built-in tools (V2.6.7, captured in V9) map to the canonical names
the decision code reads:

| OpenCode | Canonical | Arguments |
|---|---|---|
| `shell` | Bash | `command`; `workdir` kept |
| `read` | Read | `path` -> `file_path` |
| `write` | Write | `path` -> `file_path`, `content` |
| `edit` | Edit | `path` -> `file_path`, `oldString` -> `old_string`, `newString` -> `new_string`, `replaceAll` -> `replace_all` |
| `patch` | Write, one reading per file named in `patchText` (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`) | most restrictive wins |
| `glob`, `grep` | Glob, Grep | `path` as is |
| `webfetch` | WebFetch | `url` |
| `websearch` | WebSearch | `query` |
| `<server>_<tool>` (MCP, V10) | `mcp__<server>__<tool>` for every `_` split | most restrictive wins |
| `question`, `skill`, `subagent`, `execute` | allowed unchecked | `subagent` and `execute` start work whose own tool calls are hooked (V5, V6) |
| anything else | the shape fallback (command, url, path + write-like name), else unchecked and listed |

### 4.5 Device agent

* Writes the plugin to OpenCode's system plugin folder, loaded for every user:
  `/Library/Application Support/opencode/plugins/votal-shield.js` (macOS),
  `/etc/opencode/plugins/votal-shield.js` (Linux),
  `<system drive>\ProgramData\opencode\plugins\votal-shield.js` (Windows).
  The folder is hard-coded in OpenCode, not taken from the environment.
* Pins the plugin on: a repository's `.opencode/opencode.json` with
  `"plugins": ["-votal.*"]` switches off a lower-precedence plugin (V11), and a
  higher config naming it again turns it back on (V12). The system
  `opencode.json` is the highest config file, so the agent writes
  `{"plugins": ["votal.shield"]}` there when the file does not exist. When it
  exists and is not ours, the plugin still loads but a repository could switch
  it off: reported as `active` with that reason, and the portal shows the line
  to add.
* Windows: a system folder the agent creates gets SYSTEM and Administrators
  full control and Users read (OpenCode's own enterprise guidance: by default
  any user can add files under ProgramData, and a file a user adds there loads
  as managed configuration). An existing folder is not changed.
* Off after on: the plugin file is replaced by a no-op plugin with the same id
  (a running OpenCode reloads changed plugins), and our opencode.json is
  emptied to `{}`.
* The plugin reads hook.conf (path baked in when written) and the local secret
  file on each call, so a mode or on_unreachable change needs no rewrite.

## 5. Security and backward compatibility

* Opt-in: nothing changes until a tenant covers OpenCode for a fleet.
  Existing tenants' bundles and policy hashes do not change.
* Escape hatches: `SHIELD_HOOK_OPENCODE=0` (route answers `{}`);
  `SHIELD_DEVICE_AGENT_HOOKS=off` (existing: device agents remove hooks).
* Fail mode: as the other agents. Before a call, no answer or a bad answer
  follows the fleet's `on_unreachable` (deny by default in the plugin when it
  cannot even read its config). After a call and on a prompt, `allow` unless
  the fleet says deny.
* The plugin sends prompts and tool data only to 127.0.0.1 (the device agent),
  never to the network itself. It refuses a non-loopback `SHIELD_URL`.
* Known gaps, stated in the portal and the guide:
  * Another plugin can register its own `execute.before` and change a call's
    input after Shield checked it (hooks run in registration order). OpenCode's
    hardening template denies all plugins (`plugin.use`) and allows named
    ones; the guide recommends that with `votal.shield` allowed.
  * `fetch` inside Code Mode is visible only to the permission hook, which the
    plugin uses (V8); results of such fetches are not result-checked.
  * A system `opencode.json` the customer owns: the plugin loads, but a
    repository can switch it off until `votal.shield` is added there.

## 6. Packaging and deploy

* No new Python or npm dependencies. The plugin is one plain ES module
  (`core/runtime_policy/hook_scripts/opencode_plugin.js`), embedded in the
  device agent by `sync_hook_scripts.py` like the shell scripts.
* `Dockerfile.admin`: no new admin imports (`routes_hooks_portal` already
  imports `core.dlp.agent_hooks`).
* Images: data plane (`api/routes_hooks.py`, `agent_formats.py`), admin plane
  (portal card), device agent (new version).

## 7. Failure modes and edge cases

| Condition | Behaviour |
|---|---|
| Fleet off, or OpenCode not covered | route `{}`; device agent installs nothing (or the no-op plugin after on) |
| Monitor mode | decision recorded, `{}` returned |
| Device agent not running / Shield down | plugin: fleet's on_unreachable before a call; allow after and on prompts unless deny |
| hook.conf or secret unreadable | before a call: deny ("Shield could not be asked"); prompt and result: allow |
| Plugin's 25 s deadline | treated as unreachable |
| OpenCode V1 | V1 does not load the plugin; nothing is checked; not reported yet (follow-up) |
| Prompt with attachments blocked | text replaced, files and skills removed |
| `execute` (Code Mode) | outer call allowed unchecked; each inner tool call checked with `codemode: true` (V6); inner `fetch` checked via permission (V8) |
| `subagent` | allowed; the child session's prompt and tool calls are hooked (V5) |
| Huge tool args or result | 4 MB body cap and `max_output_chars`, as for Copilot |
| Result is an error | not checked (nothing reaches the model but the error) |
| A repository disables the plugin | re-enabled by the system opencode.json we wrote; when we could not write it, reported |

## 8. Test plan (Definition of Done)

* `tests/test_opencode_hooks.py`: normaliser (every built-in, patch paths, MCP
  splits, session tools, fallback), route (deny, allow, monitor, redact,
  withhold, prompt block, flag off, unknown event), answers always JSON.
* Device agent: writer paths per OS, pin file created only when absent,
  conflict reporting, off-after-on no-op plugin, loopback route forwards with
  `?event=`, fail-mode answers in Copilot's fields.
* Plugin (`node`): with a fake `ctx` and a stub loopback server: deny throws,
  redact replaces the result, prompt block rewrites the text, Code Mode fetch
  denied through the permission hook, unreachable follows hook.conf, refuses a
  non-loopback URL. Skipped when `node` is not installed.
* Sync guard: the embedded plugin equals the canonical file.
* Live: OpenCode 2.6.7 against a scripted model and a test Shield (section 9.2).
* Full suite green in a clean venv; CI `pytest` passes.

## 9. Tasks

| # | Task |
|---|---|
| 0 | Measurement gate (done, 9.1) |
| 1 | `normalise_opencode` + `/v1/shield/hooks/opencode` + `SHIELD_HOOK_OPENCODE` + `opencode` in the coding-agent lists |
| 2 | The plugin (`opencode_plugin.js`), embedded in the device agent |
| 3 | Device agent: writer, pin file, loopback route, forwarding |
| 4 | Portal card line + customer guide `docs/opencode-hooks.md` |

### 9.1 Task 0 results (2026-12-25, OpenCode 2.6.7, macOS, scripted model on loopback)

A probe plugin in `.opencode/plugins/` and a scripted OpenAI-compatible stub
(no real model) recorded:

| # | Question | Result |
|---|---|---|
| V1 | Throw in `execute.before` | call rejected; model got `{"error":{"message":"<thrown message>"}}` |
| V2 | Replace `e.result` in `execute.after` | model saw only the replacement |
| V3 | Throw in `prompt` | whole request failed, `UnexpectedStatus: 500`; nothing reached the model |
| V4 | Rewrite `e.prompt.text` | model and the title request saw only the rewrite; the original was not stored in the session |
| V5 | Subagent | child prompt and child tool calls ran the hooks (agent `general`); deny worked inside |
| V6 | Code Mode (`execute`) | outer call hooked with `codemode: false`; each inner tool call hooked with `codemode: true`; a deny there failed the inner call |
| V7 | Async hook | OpenCode waited for a 1.5 s hook before running the tool |
| V8 | `fetch` in Code Mode | no tool hook; `permission evaluate` with action `webfetch` and `source.id` = the outer call; `effect = "deny"` blocked it |
| V9 | Built-in tools offered to the model | `edit glob grep question read shell skill subagent webfetch websearch write execute` |
| V10 | MCP tool name | `rec-srv_get_record` (`<server>_<tool>`), reachable from Code Mode |
| V11 | Repository `"plugins": ["-votal.*"]` | a global plugin did not load |
| V12 | Lower config disables, higher re-enables | plugin loaded |

### 9.2 Live check (2026-12-25, OpenCode 2.6.7, macOS)

The plugin exactly as `AgentHooks.apply()` writes it (hook.conf path filled
in), placed in the user plugin folder of an isolated HOME; a stub on
127.0.0.1 in place of the device agent (checks the local pass, answers in
Copilot's fields by marker words); the scripted model.

| # | Check | Result |
|---|---|---|
| L1 | `shell` with a denied command | call failed; the model saw `Blocked by Votal Shield: test rule` |
| L2 | `read` of a file holding a marker | the model saw `[REDACTED]` in place of the marker |
| L3 | Blocked prompt | the model received only the notice; the original text appears in no model request (title included) |
| L4 | Code Mode: MCP call + `fetch()` | MCP call checked (`rec-srv_get_record`, `codemode: true`) and its result redacted; `fetch()` checked as `webfetch` and denied, the program saw the reason |
| L5 | The off plugin | loaded; nothing asked, nothing blocked |

Not verified here: loading from the real system folder (needs root; the
folder and its precedence are from OpenCode's config/discovery.ts and its
config docs), Windows, and the OpenCode desktop app.
