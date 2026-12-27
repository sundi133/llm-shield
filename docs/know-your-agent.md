---
title: "Know Your Agent: decide what signed AI agents may do"
layout: default
nav_exclude: true
search_exclude: true
permalink: /know-your-agent/
description: "Set a policy per AI agent company (allow, agent lane, limit, challenge, block) and enforce it at your CDN or in your app with Shield's edge recipes."
---

# Know Your Agent

Some AI agents (ChatGPT agent, for example) sign every request with a key
their company publishes, under the open Web Bot Auth standard. Shield already
checks those signatures on your detections (see
[Signed AI agents](/agent-detection-integration/#signed-ai-agents-web-bot-auth)).
Know Your Agent lets you decide what each company's agents may do on your
site, and enforce it where your traffic already flows: your CDN or your app.

Shield never sits in the path of a visitor's request. Your edge downloads
the company keys and your policy from Shield once a minute, then checks each
request itself.

## How it works

1. A request arrives at your CDN (or your app) with a Web Bot Auth signature.
2. The recipe checks the signature against the company's published keys,
   which come from your Shield feed.
3. It applies your policy, then either answers the request itself
   (challenge, block, too many requests) or forwards it to your site with two
   headers your code can trust:

```
X-KYA-Agent: verified; operator="https://chatgpt.com"; kid="..."
X-KYA-Action: agent_lane
```

The recipe always removes any `X-KYA-*` header that arrives from the
internet first, so a visitor can't send its own.

## Turn it on

1. **Make a feed token.** Portal: Agent detection, then Enforcement, then
   Feed tokens. It's the same token the indicator feed uses, and it can read
   the feed and nothing else.
2. **Deploy a recipe** for your CDN or app (below). With no policy set, it
   only labels verified agents: nothing is blocked or slowed.
3. **Set a policy** when you're ready: Portal, AI Agent Detection, then
   Signed agents, then Policy (or with the API, below).

## See which agents visit

Portal: AI Agent Detection, then **Signed agents**:

- **Agents:** per company, how many sessions in the last 24 hours were
  **verified**, only **claimed** to be its agent, or sent a **forged**
  signature; their top pages; and what your policy tells your edge to do.
  Agents that only name themselves in their browser name are listed too,
  as "Not signed".
- **Policy:** the same settings as the table below, in plain words.
- **Companies:** the agent companies Shield can verify, their keys and last
  fetch, plus adding your own or no longer trusting one.

Shield doesn't see what your edge did with each request (it decides on its
own), so the Agents view shows what your policy tells it to do.

## Your policy

| Field | What it means | Default |
|---|---|---|
| `default_verified` | What a verified agent may do when its company has no entry | `allow` |
| `operators` | Per company, by its origin: `{"action": ..., "per_minute": ...}` | none |
| `unverified_claim` | Claims to be an agent, but its signature can't be checked (unknown key, expired, no signature) | `detect` |
| `forged` | Sends a signature that doesn't check out for your site | `challenge` when `challenge_url` is set, otherwise `detect` |
| `challenge_url` | Your own step-up page, for `challenge` (a path like `/verify`, or an https URL) | none |
| `action_paths` | Named groups of paths, like `{"checkout": ["/checkout*"]}` (a trailing `*` means "starts with") | none |

Actions for a verified agent:

| Action | What happens |
|---|---|
| `allow` | Forwarded, with the two headers |
| `agent_lane` | Forwarded, with `X-KYA-Action: agent_lane` so your app can give agents their own handling |
| `limit` | Like `agent_lane`, plus at most `per_minute` requests per minute for that company. Over it: `429` with `Retry-After`. Counted per edge instance, so it's approximate |
| `challenge` | Sent to your `challenge_url` (`302`) |
| `block` | `403` |

Actions for unverified and forged claims: `detect` (forwarded with no
headers; the detection tag scores it as usual), `challenge` or `block`.

Example:

```json
{
  "default_verified": "allow",
  "operators": {
    "https://chatgpt.com": {"action": "limit", "per_minute": 120}
  },
  "unverified_claim": "detect",
  "forged": "challenge",
  "challenge_url": "/verify"
}
```

Set it in the portal (Signed agents, then Policy), or with your tenant admin key:

```bash
curl -X PUT "https://<shield>/v1/kya/policy" \
  -H "X-API-Key: $SHIELD_ADMIN_KEY" -H "Content-Type: application/json" \
  -d @policy.json
```

A policy that doesn't make sense is refused with the reason, for example
`challenge needs challenge_url: your site's own step-up page`.
`GET /v1/kya/policy` shows the current one, and `DELETE /v1/kya/policy` goes
back to no policy (labels only).

Letting a person link their own assistant to their account with limits
(`require_grant_for`) comes in a later release.

## Which companies

`GET /v1/kya/operators` lists the agent companies Shield knows, how many keys
each has, when they were last fetched and any error.

- **Add your own:** `POST /v1/kya/operators` with
  `{"origin": "https://agents.example.com", "name": "Example agent"}`. Shield
  reads its key directory
  (`/.well-known/http-message-signatures-directory`) once before adding it,
  and refuses an origin with no keys.
- **Stop trusting one:** `DELETE /v1/kya/operators/agents.example.com`. For a
  company Shield added, this only affects your account: its agents are then
  unverified on your site. Add it back with `POST` to undo.

## Recipes

All recipes are in
[examples/kya-edge](https://github.com/sundi133/llm-shield/tree/main/examples/kya-edge).
Each one reads the feed at most once a minute, keeps the last copy when
Shield can't be reached, and forwards the request unchanged if anything goes
wrong, so your site never waits on Shield.

| Where | File | Notes |
|---|---|---|
| Cloudflare Workers | `cloudflare-worker.mjs` + `kya-edge.mjs` | Variables `SHIELD_FEED_URL` and `SHIELD_FEED_TOKEN` |
| CloudFront (Lambda@Edge, viewer request) | `lambda-edge.mjs` + `kya-edge.mjs` | Node 20 or later. Lambda@Edge has no environment variables: set the feed URL and token in the file, or read them from SSM at start |
| Node app (Express, Connect, plain http) | `node-middleware.mjs` + `kya-edge.mjs` | Node 20 or later |
| Python app (Flask, Django, any WSGI) | `kya_edge.py` | Needs only `cryptography`. Also exposes `decide()` for any framework |

The feed URL is
`https://<shield>/v1/agent-detection/indicators?format=json`; the recipes
read its `agents` block.

**Behind plain nginx:** nginx can't check these signatures on its own. Use
the Node or Python recipe in your app. Recipes for nginx with njs and for
Fastly Compute are planned.

**Host header:** the signature covers the host the agent called. The app
recipes read `Host` by default. If your proxy rewrites it, pass the original
host instead (`hostHeader: "x-forwarded-host"` in Node, `host_header=
"HTTP_X_FORWARDED_HOST"` in Python), but only when your proxy always sets that
header and overwrites a visitor's own.

## Questions

**Does this change anything before I set a policy?** No. With no policy the
recipes forward every request and only add the two headers for verified
agents.

**What if Shield is down?** Your edge keeps the last feed it downloaded and
carries on. Requests are never held waiting for Shield.

**What happens when a company rotates its keys?** Shield fetches the new
keys within an hour. Until then, signatures made with the new key read as
unverified (never forged), so your `unverified_claim` action applies.

**Does the kill switch stop this too?** Yes. Clearing indicators in the
portal also empties the policy in the feed, so the recipes go back to labels
only until you resume.
