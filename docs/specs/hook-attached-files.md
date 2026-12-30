# Spec: files attached in the Claude Code and Codex desktop apps

Status: APPROVED 2026-12-29 (D1 to D3 as recommended). Extends
`docs/specs/agent-hooks-prompt-check.md` and the rule in
`docs/specs/agent-extension-one-upload-check.md` that a
file gets the same answer however it is sent.

## 1. Problem and outcome

A file attached in the Code tab of the Claude desktop app, or in the Codex desktop app, reaches
the model without its contents being checked. The same file is blocked in Claude chat and in
ChatGPT (both seen on 2026-12-29 with agent 0.21.0).

What the apps recorded on a Mac, 2026-12-29:

| App | What the app adds for an attached file | How the contents reach the model |
|---|---|---|
| Claude Code tab | `@"/path/file.txt"` in the prompt | The app reads the file itself and puts the text in the request. The transcript shows no tool call by the model |
| Codex desktop | `# Files mentioned by the user:` then `## file.txt: /path/file.txt` | Not observed: that chat failed on a retired model before any read. Expected: the model reads it with a shell command |

The prompt hook runs in both apps, but it checks only the prompt text, which holds the path.

**Outcome.** With the setting on, the prompt hook also checks each attached file with
`/guardrails/file`, the check browser uploads get. A blocked file blocks the prompt: "Blocked by
Votal Shield: pricing.txt: <reason>".

**Success.** `pricing.txt`, blocked in Claude chat, is also refused in the Code tab and in Codex.
A harmless file goes through. Telemetry has a row for each.

**Non-goals.**
- Files the model opens later by itself, or a path typed as plain words. That is a tool call,
  a separate check (decision D3).
- Folders. An attached folder is noted, not walked.
- Cowork, Copilot and OpenCode.
- Changing a file. It is passed or blocked, never masked.

## 2. Plane and latency

- **Device agent** (`packages/votal-device-agent`): the work. **Admin plane**: one policy field and
  one checkbox. **Data plane**: no change; it reuses `/guardrails/file`.
- `/guardrails/*`, `cap/mint` and `tools/call` code is untouched. Shield gets one more
  `/guardrails/file` call per attached file.
- The person waits for the file check before the prompt starts. Files run at the same time as each
  other and as the prompt check. The whole hook must answer inside its 30 s limit: files get 20 s
  in all, then `fail_mode` decides.

## 3. Data model

No Redis keys. Device policy, `agent_hooks.check_attached_files`: boolean, default `false`, stored
only when set, resolved per fleet like the rest of `agent_hooks`.

New heartbeat counters: `hook_file_checked`, `hook_file_blocked`, `hook_file_unreadable`.

## 4. How it works

1. The hook script gets the prompt, as today.
2. For a prompt event only, it runs a new helper in the agent's own binary,
   `votal-device-agent hook-files --target <claude-code|codex>`, as the signed-in person.
3. The helper finds the attached paths, reads each file, and sends the bytes to the agent on
   loopback with the same credentials the hook uses.
4. The agent runs the existing `engine.check_file`, so size limits, caching, telemetry, exception
   requests and `fail_mode` behave as for uploads.
5. Any block blocks the prompt.

**Why the helper reads the file, not the agent service.** The service runs as root (SYSTEM on
Windows). Letting a prompt name a file for root to read would expose files the person cannot open.
On a Mac the service may also be refused access to Downloads, Desktop and Documents. A helper
started by the app has the person's own rights. Task 0 checks this.

**Finding paths.** Claude Code: `@"..."` and `@path`, relative to the hook's `cwd`. Codex: only the
`## name: /absolute/path` lines in the "Files mentioned" block. At most 20 files, 10 MB each.
Regular files only; no devices, pipes or network paths.

## 5. Security and compatibility

- **Opt-in.** Nothing changes until an admin ticks the box. `VOTAL_HOOK_FILES=off` on a laptop turns
  it off there and can only turn it off.
- **Older agents** ignore the field. The portal says it needs the new version.
- File contents and full paths are never logged. Telemetry gets the file name, as uploads do.
- **The file could change** between the check and the app's read. Accepted: the person already
  controls the file, and the aim is to stop leaks, not someone set on evading it.
- A prompt can look like a Codex file block. The worst case is an extra check of a file that person
  can already read.

## 6. Packaging

- Agent version bump (0.22.0) and `DEFAULT_AGENT_VERSION`. No new dependency.
- Hook scripts: `core/runtime_policy/hook_scripts/*.sh` and `*.ps1`, synced into the agent.
- Admin image rebuild for the checkbox. `Dockerfile.admin` already copies all of `core/dlp/`.
- Docs: the device DLP runbook and the hooks guide.

## 7. Failure modes

| Case | Result |
|---|---|
| Shield unreachable, slow or over 20 s | `fail_mode`: block, or let through and record it |
| File missing or not readable by the person | Let through and counted: the app cannot read it either |
| File over 10 MB | Let through and noted, as for uploads |
| More than 20 files | The first 20 are checked; the rest follow `fail_mode` |
| Folder or image | Folder: noted. Image: checked, as for uploads |
| Helper crashes or is missing | `fail_mode`. The prompt text check still runs |
| No attached file | The helper is not started, so no added wait |

## 8. Test plan

- Path finding: quotes, spaces, unicode, relative paths, several files, email addresses and `@name`
  that are not files, a pasted fake Codex block.
- The hook end to end through the real scripts (sh and PowerShell) for both apps: blocked file, clean
  file, blocked prompt with a clean file, two files with one blocked.
- Every row of section 7. The service process never opens the path itself.
- Setting off: requests and answers byte-identical to today.
- Live, by a person: Code tab and Codex desktop on a Mac, then on Windows.
- Full suite in a clean venv, and CI.

## 9. Tasks

0. **Measure, no product code.** Record what each prompt hook receives for an attached file: whether
   the path is there, whether the hook runs before the file is read, and whether a block stops the
   contents. Check that a helper started by the app can read Downloads. If a prompt hook does not
   see the path, stop and revise this spec.
1. Agent: helper, path finding, loopback route, file check (Claude Code and Codex).
2. Admin: policy field and checkbox; docs.
3. Release the agent and run the live tests.

## 10. Decisions needed

- **D1. Default.** Recommended: off, an admin turns it on. Alternative: on wherever file screening
  and hooks are already on, which changes behavior for existing customers.
- **D2. Which switch.** Recommended: its own checkbox under coding agent hooks. Alternative: reuse
  "Screen files and images uploaded to AI apps".
- **D3. Files the model opens itself.** Recommended: a second spec. The agent sets up no
  after-call hook today, so tool results are not checked on laptops it manages.

## 11. Task 0 results (2026-12-29, macOS)

Method: each desktop app's own engine, a fake model on the same Mac, throwaway settings folders and
made-up files. Codex used a recorder hook. Claude Code ran with the managed Votal hook left on, so
its hook input could not be recorded.

| Question | Codex 0.180.0-alpha.5.1 | Claude Code 2.1.358 |
|---|---|---|
| Does the prompt hook run? | Yes, once trusted | Yes, the managed Votal hook |
| Does it receive the path? | **Yes**, the whole "Files mentioned" block, absolute path | Expected, not proven: the saved prompt holds `@"/path"`, and 2.1.289 was measured to pass the prompt text |
| How do the contents reach the model? | The model runs a shell command; the second request holds the text | The app adds the text to the first request |
| Is the hook done before contents are sent? | Yes | Yes. The app reads the file first, but calls the model after the hook |
| Does a block stop it? | **Yes**: no model call | Yes on 2.1.289 (agent-hooks-prompt-check.md 9.1); not repeated |
| Can a process started by the app read Downloads? | Not checked | Yes |

Two findings change the work:

- **F1. Codex does not load the agent's managed hooks this way.** The agent writes
  `requirements.toml` with `hooks.managed_dir` and a `hooks.json` in that folder. With a test
  install of the same shape, this version reads `managed_dir` but lists no hooks from the folder
  and runs none. The requirements it reports have their own list for each event, all empty, so
  the hooks probably belong in `requirements.toml` itself. Until this is fixed, Codex on managed
  laptops may run no Votal hook at all.
- **F2. The prompt check is a separate switch.** The managed Claude Code hook answered in 0.3 s and
  let through typed text that is blocked in Claude chat. `before_prompt` is off unless the agent's
  profile sets it. The attached file check must not depend on it.

Update, same day: 0.155.1 does not load the folder's hooks either, so this never worked. Both
versions load the same hooks, without warnings, when written as `[[hooks.PreToolUse]]` and
`[[hooks.UserPromptSubmit]]` tables in a user `config.toml`. Task 0b writes those tables into
`requirements.toml`.

Checked on a real Mac the same day, with the generated file installed in `/etc/codex`: both versions
list the two hooks as managed, need no trust step, ignore a user's own hook, and run the prompt hook
and the tool hook in a turn (fake model). Not checked: a block by a tenant policy in the desktop app,
and Windows.

Revised tasks: **0b** (new, first): make the agent's managed Codex hooks load in the current
desktop app, checked on a real Mac. Then 1 to 3 as in section 9.

## 12. As built, task 1 (2026-12-29)

- **A second prompt hook, not a change to the first.** The shared hook script is part of a released,
  checksummed plugin, so it stays as it is. The agent adds its own hook beside it: `hook_files.sh`
  on macOS and Linux, the agent's binary directly on Windows. The apps run both; either can refuse
  the prompt. Not yet seen in the apps themselves (task 3).
- **No attached file.** On macOS and Linux a text search decides whether to start the binary, so a
  prompt with an `@` that is not a file starts it once and nothing is sent. On Windows it always starts.
- **`VOTAL_HOOK_FILES=off`** is read by the agent service, not from the person's environment, which
  they could change.
- **Monitoring.** A block needs the fleet's hooks and the device policy both on enforce. Otherwise
  the file is checked and recorded, and the prompt goes through.
- **Limits.** Uploads and attached files share Shield's 20 files a minute per laptop; past that,
  `fail_mode` decides.
- **The switch is for the tenant** (task 2): one checkbox in the **Coding agents on laptops** card,
  stored as `agent_hooks.check_attached_files`, and it follows each fleet's mode. When off, the
  stored policy and the laptops' bundles are what they were before it existed.
- **Source code protection** sees the destinations `claude-code` and `codex`, which are not sites in
  the AI Inventory. The guide says to list them in `sanctioned_destinations` where that is wanted.
- **Task 0b** is done (section 11): the managed Codex hooks load and run.
