---
title: OpenCode rollout
layout: default
nav_order: 34
permalink: /opencode-hooks/
description: Check OpenCode on every developer laptop, before each tool call, after it and on each prompt, with the same policies and fleet modes as Claude Code, Codex and GitHub Copilot.
---

# OpenCode rollout
{: .no_toc }

Votal Shield checks OpenCode (version 2 and later) at three points:
**before each tool call** (a call your policy forbids never runs), **after
it** (sensitive values in the result are redacted, or the result is withheld,
before the model reads it) and **on each prompt** (a request your policy
forbids never reaches the model). The same runtime profiles, Tool Registry
rules and fleet modes apply as for Claude Code, Codex and GitHub Copilot.
This guide is for the administrator rolling it out.
{: .fs-6 .fw-300 }

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## How it works

OpenCode has no command hooks. Its extension point is plugins, small
JavaScript modules it loads in process. The Votal device agent installs
Shield's plugin, `votal.shield`, in OpenCode's system plugin folder, which
OpenCode loads for every user on the laptop, in the terminal and in the
OpenCode desktop app alike.

The plugin asks the device agent on the laptop (127.0.0.1 only), which asks
Shield with the laptop's device key. Nothing is stored in the plugin: no key,
no Shield address. Shield maps OpenCode's tool names (for example `shell`,
`read`, `edit`, `patch`, and MCP tools named `server_tool`) to the names your
policies already use (`Bash`, `Read`, `Edit`, `Write`, `mcp__server__tool`),
so one profile covers every coding agent.

| Point | What the developer and the model see |
|---|---|
| Before a tool call | The call fails with `Blocked by Votal Shield: <the rule>`; the model sees the same reason |
| After a tool call | The model sees the redacted text, or a note that the result was withheld |
| On a prompt | The model receives only a notice that the message was blocked, with the reason, and tells the developer; files attached to the prompt are dropped |

Code Mode (`execute`) programs are covered too: each tool call inside the
program is checked on its own, and a `fetch()` inside the program is checked
as a web fetch. Subagents' prompts and tool calls are checked the same way.

## Before you start

1. **Device agent 0.19.0 or later** on the laptops. Laptops without the
   device agent are not covered yet.
2. **OpenCode 2.** Tested with OpenCode 2.6.7 (npm `@opencode/cli`). OpenCode
   1.x (npm `opencode-ai`) uses a different plugin interface and is not
   checked.
3. **Policies.** In the portal, **Runtime Profiles**, the
   **coding-agent-baseline** profile is a starting point. Turn on the checks
   you want in its `tool_policies` (before the call, after it, on the
   prompt). A profile you already use for Claude Code works unchanged.

## Turn it on

1. **Runtime Profiles**, card **Coding agents on laptops**: **Turn on for
   OpenCode**. This creates the **coding-agent-baseline** profile if you have
   none, binds it to the agent `opencode`, and covers OpenCode on your
   fleets.
2. **Set each fleet's mode** in the same card. The mode is shared with the
   other coding agents:
   - **Monitor** records what Shield would block and lets everything through.
   - **Enforce** lets Shield decide.
   - **If Shield can't be reached:** **deny** refuses tool calls, blocks
     prompts and withholds results when a laptop gets no answer; **allow**
     lets them through.
3. **Wait for the next sync** (a few minutes). The agent writes two files:

   | OS | Plugin | Pin |
   |---|---|---|
   | macOS | `/Library/Application Support/opencode/plugins/votal-shield.js` | `/Library/Application Support/opencode/opencode.json` |
   | Linux | `/etc/opencode/plugins/votal-shield.js` | `/etc/opencode/opencode.json` |
   | Windows | `C:\ProgramData\opencode\plugins\votal-shield.js` | `C:\ProgramData\opencode\opencode.json` |

   The pin names the plugin in OpenCode's highest-precedence configuration,
   so a repository cannot switch it off. Restart OpenCode sessions that were
   already open.
4. **Check one laptop.** In the fleets table, the **OpenCode hook** column
   counts laptops by state:
   - **hook active:** installed. If the laptop's record has a reason, an
     `opencode.json` in the system folder was already there and the agent
     left it alone: add `"votal.shield"` to its `"plugins"` list, or a
     repository could switch the plugin off.
   - **error:** the files could not be written; the reason is in the
     laptop's record.

On Windows, when the agent creates `C:\ProgramData\opencode`, only SYSTEM and
Administrators can write there, as OpenCode recommends (by default any user
can add files under ProgramData, and OpenCode would load them as managed
configuration). A folder that already existed is not changed: check its
permissions.

## Recommended: allow only named plugins

Any plugin OpenCode loads runs in the same process as Shield's and can change
a tool call after Shield has checked it. To close that, allow only the plugins
you approve, with OpenCode's managed policies (in the system `opencode.json`,
macOS managed preferences `ai.opencode.managed`, or the Windows policy key
`HKLM\SOFTWARE\Policies\opencode`). Keep `votal.shield` on the allow list.
See OpenCode's own policies documentation for the exact keys.

## Check that it works

On a covered laptop, start OpenCode in a project and ask for something your
policy forbids, for example running `openssl enc` on a file. The tool call
fails and OpenCode shows:

```
Blocked by Votal Shield: <the rule>
```

In the portal the decision is in the decision audit (guardrail
`runtime_boundary`), with agent format `opencode`.

## Tools Shield does not check

Shield checks the shell, file reads, writes, edits and patches, searches,
web fetches and searches, and MCP tools. OpenCode's own session tools
(questions to the developer, skills, subagents and Code Mode programs, whose
inner calls are checked on their own) are not checked on purpose. A new tool
Shield cannot place is allowed and recorded, so it shows up instead of
slipping through. Tell Votal about one that should be checked.

## What is not covered

- **OpenCode 1.x.**
- **Laptops without the device agent.** A portal kit, as for Copilot, is
  planned.
- **Results of `fetch()` inside a Code Mode program** are not checked (the
  call itself is).
- **Other plugins** can change calls after Shield checks them unless you
  allow only named plugins (above).

## Turning it off

Set the fleet to **off**, or remove OpenCode from the card. On the next sync
the agent replaces the plugin with one that does nothing and empties its
`opencode.json`, so open sessions stop asking Shield.

Escape hatches for operators: `SHIELD_HOOK_OPENCODE=0` on the data plane makes
the OpenCode route answer with no decision; `SHIELD_DEVICE_AGENT_HOOKS=off`
turns every coding agent's hooks off on all laptops.

## Troubleshooting

| Symptom | Check |
|---|---|
| Every tool call is blocked with "its settings on this laptop could not be read" | The device agent's `hooks/hook.conf` or its local pass file is missing or unreadable. Restart the agent, or reinstall it. |
| Calls are blocked with "Shield could not be reached" | The fleet is set to deny when Shield cannot be reached, and the agent could not reach Shield. Check the agent's status. |
| Nothing is checked | Check the OpenCode version (`opencode --version`, 2.x needed), that the plugin file exists, and that no `opencode.json` you own in the system folder leaves `votal.shield` out. |
