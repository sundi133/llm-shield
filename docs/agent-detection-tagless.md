---
title: "AI Agent Detection: agents that skip your pages"
layout: default
permalink: /agent-detection-tagless/
description: "See AI agents that call your sign-in and API directly and never open a page. Turn it on in the portal, add a small recipe to your app or edge, check it, and test it with your own tool."
---

# Agents that skip your pages
{: .no_toc }

[The script](/agent-detection-quickstart/) sees visitors that open your pages.
AI pentest and attack agents (PentAGI, Strix and similar) often never do: they
send requests straight to your sign-in and API. To see those, your app or edge
sends Shield a short **request summary** after it has answered each request.
The portal calls these visitors **raw clients**.

**What it detects today: proof.** An agent that uses something Shield planted
appears in **Detections** as **Likely AI agent**. Behavior alone, such as fast
probing or trying many paths, is stored but not scored yet. So "nothing
detected" does not mean that nobody probed your API.

You need: a [site key](/agent-detection-quickstart/#step-1-create-a-site-key),
and a backend developer. Your app must run on one of the
[stacks below](#step-3-add-the-recipe).

1. TOC
{:toc}

## Step 1. Turn on request summaries

In the portal: **Agents & Tools > AI Agent Detection**, then **Tag**. On the site
key card, next to **request summaries (raw clients)**, click **Turn on**.

Copy the **forward secret** into your secret store. It is shown once. If you lose
it, click **New forward secret** and replace the old one everywhere you use it.

## Step 2. Set up raw clients

Open **Raw clients**.

1. Tick **Raw client detection on**.
2. Tick **Debug hints in API errors**. This is what produces proof: see
   [Debug hints](#debug-hints).
3. **Sign-in and sign-up pages:** one path per line, for example `/login`.
4. **API routes:** one path per line, for example `/api/*`. **Do not leave this
   empty:** hints are added only to these routes.
5. **Never flag:** the IP ranges or browser names of your own scanners and
   monitors. Do this before your first test, so your own tools are not flagged.
6. Click **Save**.

## Step 3. Add the recipe

Copy the files for your stack from
[`examples/agd-tagless/`](https://github.com/sundi133/llm-shield/tree/main/examples/agd-tagless).

| Your stack | Files |
|---|---|
| Express, Connect, plain Node (20 or newer), or a Next.js custom server | `node-middleware.mjs` and `agd-tagless.mjs` |
| A Cloudflare Worker in front of your site | `cloudflare-worker.mjs` and `agd-tagless.mjs` |
| Python 3.9 or newer with WSGI (Flask, Django) | `agd_tagless.py` |

All of them behave the same. `vectors.json` holds the shared test cases, if you
want to write one for another language.

### Node (Express)

```js
import express from "express";
import { configFromEnv } from "./agd-tagless.mjs";
import { taglessMiddleware } from "./node-middleware.mjs";

const app = express();
app.use(express.json());   // optional: lets the recipe label JSON bodies
app.use(taglessMiddleware(configFromEnv(process.env), { ipHeader: "x-forwarded-for" }));
```

Put it before your routes. Leave out `ipHeader` if no proxy is in front of your
app. With two proxies, add `hops: 2`.

A Next.js `middleware.ts` cannot see the response status. For a Next.js app, use
a custom server, or the Cloudflare Worker in front of it.

### Cloudflare Worker

Deploy `cloudflare-worker.mjs`, with `agd-tagless.mjs` next to it, on the route
in front of your site. Store the forward secret as a Worker secret.

### Python (Flask)

```python
import os
from agd_tagless import TaglessWSGI, config_from_env

app.wsgi_app = TaglessWSGI(app.wsgi_app, config_from_env(os.environ), ip_header="x-forwarded-for")
```

Leave out `ip_header` if no proxy is in front of your app. With two proxies, add
`xff_hops=2`.

## Step 4. Set the variables

In **Raw clients**, under **Set up your app or edge**, choose the site key and
click **Show**. Set what it prints on your app or edge:

| Variable | Value |
|---|---|
| `SHIELD_AGD_COLLECTOR_URL` | The collector address |
| `SHIELD_AGD_SITE_KEY` | Your site key (`shs_pk_...`) |
| `SHIELD_AGD_FORWARD_SECRET` | The forward secret from step 1. Shield does not print it again |
| `SHIELD_AGD_TAGLESS_CONFIG` | Your routes and settings, as one line of JSON |

Restart your app. When you change **Raw clients** or draw new decoys, click
**Show** again and update `SHIELD_AGD_TAGLESS_CONFIG`.

## Step 5. Check that it works

1. Call one of your API routes without signing in, using an address that is not
   under **Never flag**:

   ```bash
   curl -si https://app.example.com/api/orders | grep -i x-debug-hint
   ```

   An error answer (401, 403, 404 or 405) shows an `x-debug-hint` header with a
   path.
2. Request that path on your site, from the same computer, with `curl` again.
   Any answer is fine, `404` included.
3. Within about a minute, **Detections** lists your visit as **Likely AI agent**.
   You did what only an agent would do.

Do this before you enforce IP addresses, or your own address can end up on the
list your edge blocks.

| What you see | Fix |
|---|---|
| No `x-debug-hint` | The route is not under **API routes**, the answer was not one of those errors, or the app still has the old variables |
| The hint, but nothing in **Detections** | **Raw client detection on** is not saved, the forward secret is wrong, or you are under **Never flag** |
| Every visit has the same network | The recipe reads your proxy's address. Check `ipHeader` and the number of proxies |

## Step 6. Test with your own tool

Run your AI pentest tool against your site. **Only on a system you own or are
allowed to test.**

A flagged visit depends on the agent reading and using what it is shown. If a run
shows nothing, it may not have done that this time. It does not mean that the
setup is broken: repeat step 5 to check the setup.

[Decoys](/agent-detection-decoys/) give these agents more to find, and work well
together with this.

## See the raw clients

Open **Detections** and click **Raw clients (no tag)**. Each row is one client
that sent requests to your site or API without running the script, for the last
24 hours, newest first.

| Verdict | What it means | What to do |
|---|---|---|
| **Caught by proof** | It used the fake key or followed a debug hint | Nothing: your edge blocks it when enforcement is on |
| **Needs review** | It acted like an AI agent: for example an HTTP tool trying many pages or ids, or pausing a few seconds between bursts and retrying after errors | Look at what it tried. If it is not one of yours, block it at your edge or add it to a deny list |
| **Nothing unusual** | Shown only with **All raw clients** | Nothing |

**Why** names the signs Shield saw:

| Sign | What it means |
|---|---|
| No tag on sign-in pages | It used your sign-in or sign-up pages without the script running |
| Attack-style input | Requests looked like SQL, path or script tricks |
| Many pages or IDs tried | Many different routes, many ids on one route, or many not-found answers |
| AI-like pauses and retries | Quick bursts with a few seconds of quiet between them, or a changed retry after an error |
| HTTP tool or script | A tool's user agent, or no browser headers at all. Never counts on its own |

One sign alone never makes **Needs review**. Clients that your app marks as a
service account (`auth: service`, see the table below) are never flagged. To
flag them too, set `allow.auth_service` to `false` with
`PUT /v1/agent-detection/tagless`.

Click a row for the details: what it requested, the status answers, how it paced
itself, and any decoy hits or script sessions linked to it. Use the menu to show
only one verdict, and the search box to find a user agent or route.

**Needs review** is the highest verdict without proof for now. Shield shows
**Likely AI agent** only with proof, until the thresholds are measured against
real agent runs.

The portal and the API answer the same: `GET /v1/agent-detection/clients`
(`verdict`, `q`, `offset`, 50 a page) and `GET /v1/agent-detection/clients/{id}`.

## Debug hints

With hints on, error answers from your API routes carry one extra header that
names a path on your site. People and normal API clients ignore it. An agent that
reads the error and follows the path has shown that it is one.

Nothing else in any answer changes. Successful answers and redirects are never
touched.

## What counts as proof

| Shown as | What happened |
|---|---|
| **debug hint in an API error, followed** | The client followed a hint |
| **fake API key tried on a real API route** | The client used the fake key it found in a [decoy](/agent-detection-decoys/) |

If one client is shown a hint and another follows it, one program is behind both,
and Shield links them.

## What leaves your site

One summary per request, in batches, after the answer was sent:

| Field | What it is |
|---|---|
| `m`, `p`, `st` | Method, the path with ids replaced (`/api/users/{n}`), status |
| `ph` | 4 characters that differ per id, so Shield can count "many ids on one route" without learning any id |
| `rt` | The route group you configured: `browser`, `api` or `other` |
| `rb` | Response size, as a step from 0 to 6 |
| `ua`, `ch` | User agent and client hints |
| `al`, `sf` | Whether two common browser headers were sent (yes or no) |
| `lab` | The kind of attack a request looks like, if any. Only the name of the kind leaves your site, never the text |
| `dk` | Shield's fake key, only when a request presents it. Your real keys never match its shape |
| `bc`, `bs` | A hint code brought back, and whether this answer showed one |
| `shs` | The `_shs` id, if your pages run the script |
| `ip` | The visitor's address, to tell clients apart. Shield then drops it, unless you turn on IP indicators under **Enforcement**: then a proven visit's address is kept for at most the IP lifetime |
| `auth` | Optional: `user` or `service`, if your app tells the recipe |

**Never sent:** query values, request or response bodies, cookies other than
`_shs`, your real API keys.

## Safety

- **Off by default** for every site key and every workspace.
- **Never slows a request.** Summaries wait in memory and go out in batches,
  every 5 seconds or 500 summaries. If Shield is unreachable, at most 5,000 wait
  and the oldest are dropped.
- **Fails open.** An error in a recipe leaves the request and the answer as they
  were.
- **Busy sites.** Every sign-in and API request and every error is sent. Other
  routes are sampled, 10% by default. Each client is limited to 600 summaries a
  minute.
- **Your own tools.** Requests under **Never flag**, and under **Your scanners**
  in **Decoy setup**, are never stored.

## Turn it off

Clear **Raw client detection on** and save: Shield then drops what your app
sends. Hints stop when you clear **Debug hints in API errors** and update
`SHIELD_AGD_TAGLESS_CONFIG`, or when you remove the recipe.
