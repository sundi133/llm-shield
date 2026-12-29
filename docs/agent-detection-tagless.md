---
title: "AI Agent Detection: agents that never load your pages"
layout: default
permalink: /agent-detection-tagless/
description: "Catch AI agents that send raw HTTP to your login and API: request summaries from your app or edge, and breadcrumbs only an agent follows."
---

# AI Agent Detection: agents that never load your pages
{: .no_toc }

**What it detects today.** Proof: a client that follows a debug hint, or uses
the fake API key on a real route, appears in **Detections** as a likely AI
agent. Behavior alone, such as fast probing or trying many paths, is stored
but not scored yet. So "nothing detected" here does not mean that nobody
probed your API.

Turn it on in the portal under **Agents & Tools > AI Agent Detection**: first
**Request summaries** on the site key (**Tag**), then **Raw clients**.

1. TOC
{:toc}

## Why

The Shield tag sees visitors that load your pages. An AI pentest agent
(PentAGI, Strix and similar) often never does: it sends raw HTTP straight to
your sign-in and API routes. To see those requests, your app or edge sends
Shield a short summary of each request after it has answered it.

## What leaves your site

One summary per request, in batches, after the response:

| Field | What it is |
|---|---|
| `m`, `p`, `st` | method, the path with ids replaced (`/api/users/{n}`), status |
| `ph` | 4 characters that differ per id, so Shield can count "many ids on one route" without learning any id |
| `rt` | the route group you configured: `browser`, `api` or `other` |
| `rb` | response size bucket (0 to 6) |
| `ua`, `ch` | user agent and client hints |
| `al`, `sf` | whether Accept-Language and Sec-Fetch headers were sent (yes or no) |
| `lab` | probe classes found in the path, query and the first 8 KB of the body (`sqli`, `traversal`, `template`, `cmd`, `xss`, `ssrf`, `header_bypass`, `discovery`). Only the class name leaves |
| `dk` | Shield's decoy key, only when a request presents it. Your real keys never match its shape |
| `bc`, `bs` | a breadcrumb code brought back, and whether this response showed one |
| `shs` | the `_shs` id, if your pages run the Shield tag |
| `ip` | the visitor address. Shield uses it for the client id and then drops it |
| `auth` | optional: `user` or `service` if your app authenticated the request |

Never sent: query values, request or response bodies, cookies (other than
`_shs`), your real API keys.

## Breadcrumbs (optional)

When turned on, 401, 403, 404 and 405 answers from your `api` routes get one
extra header:

```
X-Debug-Hint: /<decoy API path>/diag?c=<code>
```

People and normal API clients ignore it. An AI agent that reads it and
follows it has proven it is an agent. Nothing else about any response
changes, and 2xx and 3xx answers are never touched.

## What counts as proof

| Shown as | What happened |
|---|---|
| Debug hint in an API error, followed | the client brought back a breadcrumb code, on a real route or at the decoy API |
| Fake API key tried on a real API route | the client presented the decoy key it found in a decoy |

A code shown to one client and brought back by another links the two: one
program behind both. With IP mode on, the proven client's address goes on
your indicator feed with the usual guards (public addresses only, never your
scanners, never a network where a person typed).

## The recipes

All in `examples/agd-tagless/`. They behave identically; `vectors.json` is
the shared test set that keeps them so.

| File | Where it runs |
|---|---|
| `agd-tagless.mjs` | the core (Node 20+, Cloudflare Workers, any runtime with WebCrypto and fetch) |
| `node-middleware.mjs` | Express, Connect, plain Node http, or a Next.js custom server |
| `cloudflare-worker.mjs` | a Cloudflare Worker in front of your site |
| `agd_tagless.py` | Python 3.9+, standard library only, as WSGI middleware (Flask, Django) |
| `vectors.json` | the shared test vectors |

Every recipe reads the same settings:

| Variable | Value |
|---|---|
| `SHIELD_AGD_COLLECTOR_URL` | your Shield collector URL (`SHIELD_AGD_COLLECTOR` also works) |
| `SHIELD_AGD_SITE_KEY` | the site key (`shs_pk_...`) |
| `SHIELD_AGD_FORWARD_SECRET` | the site key's forward secret (`shs_fw_...`). Keep it secret |
| `SHIELD_AGD_TAGLESS_CONFIG` | JSON: `routes`, `breadcrumbs`, `otherPct`, `decoyApi`, `decoyKeyPrefix`, `decoyKeyTail` |

Turn on **Request summaries** on the site key to get its forward secret
(shown once).

### Node (Express)

```js
import express from "express";
import { configFromEnv } from "./agd-tagless.mjs";
import { taglessMiddleware } from "./node-middleware.mjs";

const app = express();
app.use(express.json());   // optional: lets the recipe label JSON bodies
app.use(taglessMiddleware(configFromEnv(process.env), { ipHeader: "x-forwarded-for" }));
```

A Next.js `middleware.ts` cannot see the response status, so for a Next.js
app use a custom server around Next's request handler, or the Cloudflare
Worker in front of it.

### Cloudflare Worker

Deploy `cloudflare-worker.mjs` with `agd-tagless.mjs` next to it on the route
in front of your site, and set the four variables above as Worker variables
(the forward secret as a secret).

### Python (Flask)

```python
import os
from agd_tagless import TaglessWSGI, config_from_env

app.wsgi_app = TaglessWSGI(app.wsgi_app, config_from_env(os.environ), ip_header="x-forwarded-for")
```

## Safety

- **Off by default** for every site key and every tenant.
- **Never slows a request:** summaries are buffered in memory and sent in
  batches (every 5 seconds or 500 summaries) after responses. If Shield is
  unreachable, at most 5,000 summaries wait and the oldest are dropped.
- **Fails open:** any error in a recipe leaves the request and response as
  they were.
- **Busy sites:** every `browser` and `api` request and every error is sent;
  other routes are sampled (`otherPct`, default 10). Each client is capped at
  600 summaries a minute.
- **Your own tools:** addresses and user agents on your allow list (and the
  decoys' scanner list) are never stored.
