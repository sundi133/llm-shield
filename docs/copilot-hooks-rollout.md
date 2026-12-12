---
title: GitHub Copilot rollout (VS Code and Copilot CLI)
layout: default
nav_order: 32
permalink: /copilot-hooks-rollout/
description: Check GitHub Copilot's agent in VS Code and Copilot CLI on every developer laptop, before each tool call, after it and on each prompt, with the same policies and fleet modes as Claude Code, locked so developers cannot switch it off.
---

# GitHub Copilot rollout (VS Code and Copilot CLI)
{: .no_toc }

Votal Shield checks GitHub Copilot's agent, in VS Code's agent mode and in
Copilot CLI, at three points: **before each tool call** (a call your policy
forbids never runs), **after it** (secrets and personal data in the result are
redacted, or the result is withheld, before the model reads it) and **on each
prompt** (a request your policy forbids never reaches the model). The same
runtime profiles, Tool Registry rules and fleet modes apply as for Claude Code
and Codex. This guide is for the administrator rolling it out.
{: .fs-6 .fw-300 }

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## How it works

Copilot's managed settings cannot hold hooks themselves. Instead they turn on
a Votal plugin from a folder on the laptop and set `allowManagedHooksOnly`,
so Copilot runs only managed hooks: a developer cannot add their own hooks,
in a repository or in their settings, or turn Shield's off.

The plugin's hooks ask Shield on every tool call, every result and every
prompt. Shield normalises Copilot's tool names (for example `bash`, `create`,
`edit`, and MCP tools named `server-tool`) to the names your policies already
use (`Bash`, `Write`, `Edit`, `mcp__server__tool`), so one profile covers
Claude Code, Codex and Copilot.

| | Laptops with the Votal device agent | Laptops without it |
|---|---|---|
| Who installs | The device agent (0.9.5 or later), on its next sync | Your MDM, with files built in the portal |
| Key on the laptop | None: the agent asks Shield with its device key | A runtime key bound to the agent |
| Mode per fleet (off, monitor, enforce) | Yes | No: enforces from the start |
| Shows in the portal as | The fleet's **Copilot hook** state, and each laptop's calls | Each laptop's calls |

## Before you start

1. **Policies.** In the portal, **Runtime Profiles**, the
   **coding-agent-baseline** profile is a starting point. Turn on the checks
   you want in its `tool_policies` (before the call, after it, on the prompt).
   A profile you already use for Claude Code works unchanged.
2. **Versions.** Tested with Copilot CLI 1.0.117 and VS Code 1.148.0 (VS Code
   needs 1.109 or later for hooks, and 1.132 or later for the managed-hooks
   lock).
3. **Claude or Codex inside VS Code.** Copilot's managed settings may affect
   other agents' sessions inside VS Code. This is still being checked: if
   your developers use them, try one laptop first.

## Laptops with the Votal device agent

1. **Turn it on.** **Runtime Profiles**, card **Coding agents on laptops**:
   **Turn on for GitHub Copilot**. This creates the **coding-agent-baseline**
   profile if you have none, binds it to the agent `copilot`, and covers
   Copilot on your fleets.
2. **Set each fleet's mode** in the same card. The mode is shared with Claude
   Code and Codex:
   - **Monitor** records what Shield would block and lets everything through.
   - **Enforce** lets Shield decide.
   - **If Shield can't be reached:** **deny** refuses tool calls, blocks
     prompts and withholds results when a laptop gets no answer; **allow**
     lets them through.
3. **Wait for the next sync** (a few minutes). The agent writes the plugin
   into its own hooks folder and Copilot's managed settings:

   | OS | Managed settings |
   |---|---|
   | macOS | `/Library/Application Support/GitHubCopilot/managed-settings.json` |
   | Linux | `/etc/github-copilot/managed-settings.json` |
   | Windows | `C:\ProgramData\GitHubCopilot\managed-settings.json` |

   Restart VS Code and Copilot CLI sessions that were already open.
4. **Check one laptop.** In the fleets table, the **Copilot hook** column
   counts laptops by state:
   - **hook active:** installed;
   - **settings conflict:** Copilot managed settings that someone else wrote
     are already there. The agent never overwrites them: merge the
     `extraKnownMarketplaces`, `enabledPlugins` and `allowManagedHooksOnly`
     keys into yours, using the files the portal builds (below) as the
     example;
   - **error:** the files could not be written; the reason is in the
     laptop's record.

Turning a fleet **off** leaves Copilot's managed settings and the plugin's
hooks empty but in place, so open sessions stop asking Shield without a
restart.

## Laptops without the Votal agent

1. **Mint a laptop key**, bound to the agent, with your settings key or a
   signed-in admin. Whoever reads it off a laptop can only screen calls, as
   that agent:

   ```bash
   curl -s -X POST https://shield.votal.ai/v1/tenant/me/api-keys -H "X-API-Key: $SETTINGS_KEY" -H "Content-Type: application/json" -d '{"label": "copilot laptops", "agent": "copilot"}'
   ```

2. **Build the files.** Card **GitHub Copilot**, **Laptops without the Votal
   agent**:
   - **HTTP hook** (default): nothing to install beyond the plugin folder.
     Copilot denies a call when Shield answers with an error or cannot be
     reached. The key is in the plugin's `hooks.json`, which every user on
     the laptop can read.
   - **Fail-closed hook:** a small script and its own config,
     `copilot-hook.conf`, for laptops that must keep the key out of the
     plugin.
   - **Shield URL:** `https://api.guardrails.votal.ai` (not the portal's).
   - **Key:** the laptop key. **Build files** refuses a key Shield would
     refuse, and the key is not stored.
3. **Deploy** with your MDM or RMM:

   | OS | Run | As |
   |---|---|---|
   | macOS, Linux | `install-votal-copilot.sh` | root, for example a Jamf, Kandji or Intune script |
   | Windows | `install-votal-copilot.ps1` | Administrator, for example an Intune or Kaseya script |

   The installer writes the plugin folder, the hook and its config (fail-closed
   hook only) and Copilot's managed settings. It never overwrites Copilot
   managed settings someone else wrote: it stops (exit code 3) and says so.
4. **Check one laptop**, as below, then widen. Kit installs enforce from the
   start, so pilot on a small group and review the decision audit first.

## Check that it works

On a covered laptop, open Copilot CLI or VS Code's agent mode and ask for
something your policy forbids, for example running `openssl enc` on a file.
Copilot shows:

```
Denied by preToolUse hook: Blocked by Votal Shield: <the rule>
```

In the portal the laptop appears in **Laptops** with agent `copilot`, and
the decision is in the decision audit (guardrail `runtime_boundary`).

## Tools Shield does not check

Copilot's hooks are a Preview API, so tool names can change. Shield checks
the shell, file reads, writes and edits, searches, web fetches and MCP tools.
A tool it cannot place is allowed and listed in the **GitHub Copilot** card
under **Tools Shield does not check**, so a renamed or new tool shows up
instead of slipping through. Copilot's own session tools (reading a shell's
output, its task list, sub-agents) are not checked on purpose and are not
listed. Tell Votal about a listed tool that should be checked.

## What is not covered

- **No confirmation prompts.** Copilot hooks cannot ask a person to confirm.
  A rule that would ask in Claude Code denies in Copilot.
- **Only Copilot on the laptop.** Copilot's cloud agent, which works on
  GitHub's machines, is not covered.
- **Timeouts.** Copilot runs a tool when a hook takes longer than its limit
  (30 seconds) or answers something it cannot read. Shield always answers
  within 20 seconds, by the fleet's **If Shield can't be reached** setting
  (deny for kit installs), so this does not happen in normal operation.
- **Still being checked:** the managed-hooks lock on a laptop, Windows
  paths, and VS Code's tool names (assumed the same as Copilot CLI's).

## Turning it off

- **One fleet:** set its mode to **off**.
- **Everywhere at once, without touching laptops:** Votal can set
  `SHIELD_HOOK_COPILOT=0` on the guardrail server. Shield then answers every
  Copilot hook with no decision, and Copilot carries on as if no hook were
  installed.
- **Kit installs:** remove the plugin folder and Copilot's managed settings
  with your MDM.

## Troubleshooting

What a developer sees after "Blocked by Votal Shield:", and what to do:

| Message | Cause | Fix |
|---|---|---|
| `Shield answered HTTP 403` | An admin-scoped key, or a key bound to another agent | Use a runtime key bound to `copilot` |
| `Shield could not be reached at ...` | No route to Shield | Check the laptop's network or proxy; calls are refused until it is back |
| `... needs a person's confirmation, which Copilot hooks cannot ask for` | A rule that asks in Claude Code | Allow or deny that rule for this agent instead |
| `hook config ... is missing or unreadable` | Fail-closed hook without its config | Rerun the installer |
| The fleets table shows **settings conflict** | Copilot managed settings someone else wrote | Merge the three keys, as above |
