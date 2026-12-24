---
title: Suggested changes for coding-agent profiles
layout: default
nav_order: 87
permalink: /coding-agent-suggested-changes/
description: Let Shield learn what Claude Code, Codex and Copilot do on your developers' laptops, and suggest the narrowest runtime profile changes that fit, which you review and apply.
---

# Suggested changes for coding-agent profiles
{: .no_toc }

A runtime profile written by hand is usually too narrow, so developers keep
hitting blocks, or too broad, so least privilege is lost. Shield can learn what
your coding agents (Claude Code, Codex, GitHub Copilot) actually do on
laptops and suggest changes to the profile. Nothing changes until an
administrator applies them.

1. TOC
{:toc}

## Turn it on

Learning is **off** by default, because it records activity from employee
laptops.

1. In the portal, open **Runtime Profiles** and select the profile your coding
   agents use.
2. In **Suggested changes**, tick **Learn from coding-agent hooks**. This
   applies to every profile in your tenant.
3. Let developers work for a few days. Fourteen days or more gives the best
   suggestions, and is needed before Shield suggests removing anything.

With the API: `PUT /v1/tenant/me/policy-learning/hooks` with
`{"enabled": true}`, using an admin key.

## What is collected

Only the **shape** of each tool call, never its content.

| Kind of call | What Shield keeps | Never kept |
|---|---|---|
| A command | The program and, for tools like `git` or `npm`, one subcommand (`git push`). A script is kept as its extension (`script .sh`) | Arguments, flags, file names, script names, environment variables, output |
| A file write or read | Read or write, and the folder two levels deep (`@project/src/*`, `~/.config/*`) | File names, file contents |
| A web request | Host, port, method and the first part of the path when it is a short word (`api.github.com:443 GET /repos`) | Query strings, the rest of the path, article titles, request and response bodies |
| An MCP tool | The tool's name (`mcp__github__create_issue`) | Arguments and results |

For each shape Shield also keeps how many times it was allowed, denied or
asked, when it was first and last seen, which fleets it came from, and which
agent made it. Laptops and people are kept only as 8-character codes, made
with a random key unique to your tenant, so Shield can count how many laptops
did something without storing who.

Shapes are kept for 30 days after they were last seen. **Turning learning off
deletes everything learned**, for every profile, together with the key behind
the laptop and person codes.

You can show your works council or privacy team this section as it is.

## Review the suggestions

Click **Build suggestions**. You can type what the team does (for example
"backend payments team; never deploys from laptops"). Otherwise Shield uses
the profile's description.

- **Questions come first.** Anything that was denied is never changed
  directly. Shield asks, for example: "sast.example.com was denied 4 times on
  1 laptop. Allow it for everyone using this profile?" Your answer is what
  turns it into a change.
- **Protected folders warn.** A question about writing to a folder that holds
  credentials or system files (`~/.ssh`, `~/.aws`, browser profiles, `/etc`)
  says so in red.
- **Changes** list what would be added, which commands would ask the
  developer to confirm (publishing and deploying), and which allows nobody
  used. Each line shows why it is there and its risk. Only lines you accept,
  or that come from your answers, are applied.
- **Notices** list blocks Shield does not loosen here, such as a command
  matching a denied pattern.
- **Simulate** replays the window's calls and shows what would change.
- **Apply** writes the accepted changes into the profile. History keeps the
  previous version, so you can go back. Laptops pick up the change on their
  next check.

If the profile was edited after the suggestions were built, Apply refuses and
asks you to build them again.

## The purpose step

When a model is configured, Shield also asks it what the team's purpose
implies. It sees the purpose text, a summary of the profile and the shapes
above, never laptop or person codes. Its answers are checked against what was
actually seen, and it can only:

- say on each question whether the purpose suggests the access is needed;
- suggest commands a person should confirm each time;
- ask up to five questions about commands it saw.

Nothing it suggests is pre-ticked. If the model is unavailable, the
suggestions are built without it.

## Limits to know

- **One laptop's habits are not enough.** Shield shows how many laptops and
  people did something, so you can tell a team habit from one person's.
- **Codex and Copilot cannot ask.** When a command is set to ask each time,
  Codex and Copilot deny it instead, because they have no way to ask the
  developer.
- **Reads are not restricted.** On laptops, reads are blocked only by the
  profile's denied folders, so Shield never suggests a read rule.
- **Programs are checked by name**, and only when the profile lists allowed
  programs.
