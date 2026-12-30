---
title: "AI Agent Detection: decoys"
layout: default
permalink: /agent-detection-decoys/
description: "Plant a few fake paths on your site that no real visitor needs. How to turn decoys on, connect them through Nginx, another CDN or your own app, check them, and turn them off."
---

# Decoys
{: .no_toc }

Some AI agents never fill in a form. They look for passwords, keys, admin
pages and internal APIs. **Decoys** are fake versions of those things, on paths
that no real visitor needs. They hold no real data.

**Opening a decoy flags nobody.** Simple scanners open such paths on every
website, all day. Only a visitor that **uses what it found there** is marked
**Likely AI agent**, because a person or a simple scanner would not.

You need: a [site key](/agent-detection-quickstart/#step-1-create-a-site-key),
and someone who can change your web server, CDN or app.

1. TOC
{:toc}

## Step 1. Turn decoys on

In the portal: **Agents & Tools > AI Agent Detection**, then **Decoy setup**.

1. Tick **Decoys on**.
2. **Your key format:** how your own keys start, for example `acme_pk_`. The
   fake key then looks like yours. Formats of cloud and SaaS providers are
   refused, so secret scanners do not react to it.
3. **Your site runs on:** pick the closest match.
4. **Your scanners:** add the IP ranges or browser names of your own pentest,
   monitoring and attack-surface tools. They still get an answer, but nothing is
   recorded.
5. Click **Save**.

## Step 2. Check the paths

**This site's decoys** lists the paths drawn for your workspace alone. **Make
sure that none of them exists on your site.** A path you forward to Shield no
longer reaches your own server.

If one does exist, add it to **Paths that exist on your site** and save, or
click **Draw a new set**. After any change, repeat step 3.

Keep the list to yourself. A decoy works only while visitors do not know about
it.

## Step 3. Connect the paths

Choose the first one that fits:

| You have | Use |
|---|---|
| Nginx in front of your site | [Nginx](#nginx) |
| A CDN or another web server | [Another CDN or server](#another-cdn-or-server) |
| Only your app, for example on a hosting platform | [Your app](#your-app) |

**The site key matters.** Shield must know the real visitor's address, or every
visitor looks like your server. For Nginx or a CDN, use a site key that was
created with **Our CDN forwards /_shs/ to the collector** ticked. This cannot be
changed later. If your key does not have it, create a second site key with it,
only for the decoys. Your script can keep its own key.

### Nginx

1. In **Decoy setup**, choose the site key next to **Edge rules for** and click
   **Show**.
2. Paste the `location` blocks inside your site's `server { }` block.
3. Replace `YOUR_FORWARD_SECRET` with the key's forward secret.
4. Test and reload: `nginx -t && nginx -s reload`.

If Nginx is behind a load balancer, set `real_ip` first, so that
`$remote_addr` is the visitor.

### Another CDN or server

Forward each path in the list to the collector, with `/decoy` in front of it.
Paths that end in `/` include everything below them.

| | Value |
|---|---|
| Send to | `https://<collector>/decoy` followed by the path and its query |
| Add `X-Shield-Site` | Your site key |
| Add `X-Shield-Visitor` | The visitor's address, as your CDN sees it |
| Add `X-Shield-Edge` | The forward secret |
| Keep | `User-Agent`, `Sec-CH-UA*`, `Authorization`, `X-API-Key`, and the header named under **This site's decoys** |
| Cookies | Send only `_shs`. Drop your site's own cookies |
| Request body | Do not send it. Shield does not read it |
| If Shield does not answer | Return `404` |
| Caching | Off for these paths |

The collector address is in the rules that **Show** prints.

### If you set this up before 30 December 2026

The older rules also passed on your site's own cookies and anything typed into
the fake login page. Shield never stored them, but they do not need to leave
your site. Click **Show** and paste the new Nginx rules, or check the two rows
above on your CDN. [Your app](#your-app) is not affected.

### Your app

Use this when nothing in front of your app can forward a path.

1. On the site key card (**Tag**), next to **decoys come through your app**,
   click **Turn on**. Copy the forward secret: it is shown once.
2. Copy
   [`forward-decoys.mjs`](https://github.com/sundi133/llm-shield/blob/main/examples/agd-decoys/forward-decoys.mjs)
   into your project. It needs Next.js middleware, a Cloudflare Worker, or Node
   20 or newer.
3. Set these variables on your app:

   | Variable | Value |
   |---|---|
   | `SHIELD_AGD_COLLECTOR_URL` | The collector address |
   | `SHIELD_AGD_SITE_KEY` | Your site key |
   | `SHIELD_AGD_FORWARD_SECRET` | The forward secret. Keep it in your secret store |
   | `SHIELD_AGD_DECOY_PATHS`, `SHIELD_AGD_DECOY_HEADER` | From **Decoy setup**, **Show** |

4. Call it before your own routes. In a Next.js `middleware.ts`:

   ```js
   import { NextResponse } from "next/server";
   import { decoyConfig, forwardDecoy, visitorAddress } from "./forward-decoys.mjs";

   const cfg = decoyConfig({
     SHIELD_AGD_COLLECTOR_URL: process.env.SHIELD_AGD_COLLECTOR_URL,
     SHIELD_AGD_SITE_KEY: process.env.SHIELD_AGD_SITE_KEY,
     SHIELD_AGD_FORWARD_SECRET: process.env.SHIELD_AGD_FORWARD_SECRET,
     SHIELD_AGD_DECOY_PATHS: process.env.SHIELD_AGD_DECOY_PATHS,
     SHIELD_AGD_DECOY_HEADER: process.env.SHIELD_AGD_DECOY_HEADER,
   });

   export async function middleware(request) {
     const decoy = await forwardDecoy(cfg, request, visitorAddress(request));
     return decoy || NextResponse.next();
   }
   ```

   If your middleware has a `matcher`, make sure it covers the decoy paths.

`visitorAddress` expects one proxy in front of your app. For two, use
`visitorAddress(request, 2)`. The recipe signs the address with your forward
secret, so nobody else can claim to be your app. It sends only the decoy paths,
never a request body, and no cookie except Shield's own `_shs`.

## Step 4. Add the robots.txt line

Add the `Disallow` line from **Decoy setup** to your `robots.txt`. Search
engines and other well-behaved crawlers then stay away.

## Step 5. Add the fake key to your pages (optional)

This needs [the script](/agent-detection-quickstart/) on your pages. Create the
site key with **Decoy key on pages** ticked. The script then adds a fake key to
the page code, where people never see it.

## Step 6. Check that it works

1. Wait a minute after saving, then open one of the decoy paths in your browser.
   You should see a fake page or file, not your own site.
2. Open **Detections**, then **Decoy hits**. Your visit is there within a minute,
   as **opened it**. It flags nobody.

| What you see | Fix |
|---|---|
| Your own "not found" page | The rule is not active, or does not cover that path |
| A `404` with nothing of yours on it | **Decoys on** is not saved, or the site key is wrong |
| The fake page, but no decoy hit | Your address or browser is under **Your scanners** |
| Every hit has the same network | Shield sees your server, not the visitor. Check the site key and the visitor address in step 3 |

What the results mean: [Reading detections](/agent-detection-results/).

## If Shield is unreachable

The decoy paths answer `404`, like any path that does not exist. The rest of
your site is not involved.

## Turn it off

Remove the rules, the app code and the `robots.txt` line. Then clear **Decoys
on** and save. If you only clear the box, the paths answer `404`.
