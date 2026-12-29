---
title: "AI Agent Detection: add it to your web app"
layout: default
permalink: /agent-detection-quickstart/
description: "Add Shield's AI agent detection to any web app in about 15 minutes: create a site key, paste one script tag, check it reports, and test it with a real AI agent. Recipes for plain HTML, Next.js, React and other single-page apps, WordPress, tag managers, Nginx, Apache, Cloudflare and CloudFront."
---

# AI Agent Detection: add it to your web app
{: .no_toc }

AI agents can now sign up, log in, claim offers and check out on your site the
way a person does. Shield spots them with one small script on your pages and
shows you what it finds. It never sits in front of your site and never blocks
anything by itself.

This page gets you from nothing to "I can see an AI agent on my site" in
about 15 minutes. Not sure this is the part you need? See
[Detect AI agents: start here](/agent-detection/). When you are ready to act on what Shield finds, the
[integration guide]({{ "/agent-detection-integration/" | relative_url }})
covers enforcement at your CDN or firewall, and webhooks.

1. TOC
{:toc}

## Before you start

You need:

- access to the Shield portal (**Agents & Tools**, then **AI Agent Detection**);
- the address of your site, for example `https://app.example.com`;
- a way to add a `<script>` tag to the pages you want to protect.

Pick the pages that matter. Put the tag at least on **sign-up, login,
password reset, offers or promotions, and checkout**. You can put it on every
page; it does no harm.

Nothing changes for your visitors. The script is about 15 KB, loads in the
background, never holds up the page, never reads what people type, and if
Shield is unreachable your site works exactly as before.

## Step 1. Create a site key

In the portal: **AI Agent Detection**, **Tag**, **New site key**.

| Field | What to enter |
|---|---|
| Origins | Your site, one per line: `https://app.example.com`. Scheme, host and port must match the address bar exactly. `http://localhost:<port>` works for testing |
| Run only after consent | Tick it if your visitors must agree to the script first (see [Consent](#consent)) |
| Our CDN forwards /_shs/ to the collector | Tick it only if you set up [forwarding](#option-b-forward-_shs-through-your-site). It cannot be changed later |
| Hidden traps | Leave it on |
| Decoy key on pages | Leave it off for now |
| Decoys come through your app | Leave it off, unless your app (not a CDN or Nginx) will forward decoy paths |
| Label | Optional: a name for this key, for example `shop` |

**Create site key.** The card that appears shows two snippets, your key
(`shs_pk_...`) and a status that says **no beacons yet**.

The site key is public: it is in your page code. The **forward secret**, shown
only once for keys that need one, is not. Keep it in your secret store. If you
lose it, press **New forward secret** on the card and replace the old one.

## Step 2. Choose how the script reaches Shield

| | Option A: direct | Option B: forward `/_shs/` |
|---|---|---|
| Setup | Paste one line | Paste one line, plus one rule on your server, CDN or edge |
| Time | 2 minutes | 15 to 30 minutes |
| Ad blockers | Some may block it on some visitors | Treated as your own code |
| Content-Security-Policy | Allow Shield's address (two entries) | No change |
| [Decoys](/agent-detection-decoys/) | Through your app, or with a second site key | Available |

**Start with option A.** It is enough to see detections. Move to option B
before you enforce anything.

### Option A: direct

Copy **Snippet, direct to the collector** from the site key card. It looks
like this:

```html
<script src="https://<tag-host>/shs-1.5.0.js"
  integrity="sha384-..." crossorigin="anonymous"
  data-site="shs_pk_..." data-collector="https://<collector>" async></script>
```

Use the line exactly as the portal shows it. The `integrity` value lets the
browser refuse a changed file; a new version of the script comes with a new
line. After a new version ships, the previous file keeps loading for about a
month, so copy the new line from the portal when you see it change.

If your site sends a Content-Security-Policy header, add the two addresses
from the snippet:

```
script-src  ... https://<tag-host>
connect-src ... https://<collector>
```

(When the two addresses are the same, add it to both.)

### Option B: forward `/_shs/` through your site

The script then talks to your own site, at `/_shs/`, and your server passes
those requests to Shield. Do two things:

1. Tick **Our CDN forwards /_shs/ to the collector** when you create the
   site key. The portal then shows the key's **forward secret** once; copy
   it.
2. Add a forwarding rule from the [recipes below](#forwarding-recipes):
   requests to `https://app.example.com/_shs/...` go to
   `https://<collector>/_shs/...` with two added headers,
   `X-Shield-Visitor` (the visitor's address) and `X-Shield-Edge` (the
   forward secret). Shield trusts the address only when the secret matches,
   so nobody can claim another visitor's address by calling the collector
   directly.

For a site key made before these headers existed, press **New forward
secret** on its card to get one.

Then use **Snippet, first-party** and change its `src` to your own path, so
the script file also comes from your site:

```html
<script src="/_shs/shs-1.5.0.js"
  integrity="sha384-..." crossorigin="anonymous"
  data-site="shs_pk_..." async></script>
```

Keep the `integrity` value from the portal; the file is the same. No
Content-Security-Policy change is needed.

## Step 3. Add the script to your app

Put the line once per page, in the `<head>` or at the start of the `<body>`.
Loading it twice does nothing extra.

### Plain HTML, server-rendered pages, templates

Paste the snippet into the shared `<head>` template (for example your base
layout, `header.php`, `base.html` or `_Layout.cshtml`).

### React, Vue, Angular, Svelte (single-page apps)

Paste the snippet into `index.html`, inside `<head>`. That covers every route
of the app.

### Next.js (App Router)

Add it to the layout of the pages you protect, for example
`app/layout.tsx` for every page, or `app/(auth)/layout.tsx` for login and
sign-up only. Use a plain `<script>` element so every attribute reaches the
page unchanged:

```tsx
export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <script async src="/_shs/shs-1.5.0.js" data-site="shs_pk_..."
        integrity="sha384-..." crossOrigin="anonymous" />
      {children}
    </>
  );
}
```

For option A, use the `src` and add the `data-collector` attribute from the
direct snippet. If your app sets a nonce-based Content-Security-Policy in
middleware, pass the nonce too: `nonce={(await headers()).get("x-nonce") ?? undefined}`
in an `async` layout.

### WordPress

Add this to your theme's `functions.php` (or a small plugin), replacing the
line with your snippet:

```php
add_action('wp_head', function () {
    echo '<script src="..." integrity="sha384-..." crossorigin="anonymous" data-site="shs_pk_..." async></script>';
});
```

### Tag managers (Google Tag Manager and similar)

Create a **Custom HTML** tag that fires on the protected pages, with the
snippet as its content. Some tag managers drop `data-` attributes; if the
site key never shows **reporting**, put the key in the address instead:
`src="https://<tag-host>/shs-1.5.0.js?k=shs_pk_..."`.

### Single-page apps: three things to know

- **Use real `<form>` elements** for sign-up, login and checkout. The hidden
  traps go inside forms, and the script sends its report when a form is
  submitted. A "form" built from `<div>`s with a click handler still gets
  reports when the page is closed or hidden, but no traps.
- **Forms that appear later are fine.** Traps are added when someone first
  clicks into a field.
- **The page name is the page the visitor landed on.** Routes the app
  changes to afterwards report under that first page.

## Step 4. Check it works

1. Open a protected page in a normal browser window.
2. Open the browser's developer tools, **Network** tab, and reload. You should
   see:

   | Request | Answer |
   |---|---|
   | `shs-1.5.0.js` | `200` |
   | `.../t?k=...` | `200` (the hidden traps) |
   | `.../b` | `204`, once on load and again when you submit a form or leave |

3. In the portal, the site key card now says **reporting**, with when the last
   report arrived and **traps shown**.
4. Within about a minute, **Detections**, **All sessions** lists your visit.

The collector always answers `204` with no body: nobody, including an agent,
can learn from the response what Shield thinks.

## Step 5. Test it with a real AI agent

1. As yourself, sign up or log in once, typing normally. Your session should
   appear under **All sessions** and not be flagged.
2. Then let an AI agent do the same task. Any browser agent works, for example
   an agent mode in ChatGPT, Claude in Chrome, or a Playwright script. Ask it
   something like: "Create an account on https://app.example.com and apply
   the welcome offer."
3. Within about a minute, **Detections** shows the agent's session with plain
   reasons, such as "7 fields changed with no key presses" or "followed a
   hidden instruction with this session's own code".
4. Run several agents from one machine or controller, and **Fleets** groups
   their sessions and shows what linked them.

Everything is in **watch mode**: Shield shows what it would act on, and
nothing reaches your edge or your SIEM. Results depend on your traffic, so let
it watch real visitors for one to two weeks before deciding to enforce.

## Step 6. Get told about it

You do not have to watch the page. Under **Notifications**:

1. Tick **On**, and leave the ticked kinds of result as they are.
2. Add an email address, a Slack webhook URL, or use your own webhook.
3. Click **Save**, then **Send test**.

This works in watch mode too. Whoever gets the messages should read
[Reading detections](/agent-detection-results/): it explains each result, what
"Came back" means, and what to do when it was a person.

## What this does not show

The script sees visitors that load your pages. AI pentest and attack agents
(PentAGI, Strix and similar) often never do: they send requests straight to
your sign-in and API routes, so this page alone will not show them. To see
those too, follow
[Agents that never load your pages](/agent-detection-tagless/). It needs a
developer to add a small recipe to your app or edge.

## Declared agents and the hidden instruction

- **Declared agents.** Some AI agents say what they are, in their browser
  name or a `Signature-Agent` header. Detections shows them with a
  **Declared agent: name (unverified)** label and a **Declared AI agents**
  filter. Anyone can claim a name, so they are scored like any other visitor.
  If the agent signed its requests and Shield could check the signature, the
  label is **Verified agent** instead: those are never grouped into fleets or
  sent to your edge. See [Know Your Agent](/know-your-agent/).
- **Where the hidden instruction goes.** On the site key card, **Hidden
  instruction** has three settings. The default hides it from screen
  readers. **Read out to screen readers too** also reaches agents that read
  the page the way a screen reader does; the instruction then ends with
  "People using this form: leave this field empty", and an entry there is
  only ever **Needs review**, because a screen-reader user might type it.
  **Half the visits** compares the two.

## Consent

If visitors must agree first, tick **Run only after consent** on the site key
and use the snippet it shows (it carries `data-consent="required"`). The
script then sets no cookie and sends nothing until your consent banner calls:

```html
<script>
  window.shs = window.shs || function () { (window.shs.q = window.shs.q || []).push(arguments); };
  window.shs('consent');   // works before or after the script has loaded
</script>
```

## Forwarding recipes

Each recipe sends `/_shs/` on your site to `https://<collector>/_shs/` and
adds `X-Shield-Visitor` (the visitor's address) and `X-Shield-Edge` (the
site key's forward secret, written `YOUR_FORWARD_SECRET` below). It also adds
`X-Shield-Host` (your site's host name), so Shield can check the Web Bot Auth
signature an AI agent made for your site. Keep the `Origin`, `Referer`,
`User-Agent`, `Sec-CH-UA*`, `Signature`, `Signature-Input` and
`Signature-Agent` headers as they are. Never cache `/_shs/` and never put it
behind a login or a challenge.

**Send only Shield's own cookie.** Each recipe below drops your site's cookies,
your visitors' login cookie included, and keeps only `_shs`. Shield reads no
other cookie. **Did you copy a recipe before 30 December 2026?** The older ones
passed on every cookie. Copy yours again.

The secret only travels from your CDN to Shield, never to browsers. Keep it in
your CDN's configuration or secret store, not in page code. Without the two
headers Shield falls back to `X-Forwarded-For`, which works for a collector
you host yourself, but the hosted collector's own proxy replaces that
header, so every visitor would appear to come from your CDN.

### Nginx

```nginx
location /_shs/ {
    proxy_pass https://<collector>/_shs/;
    proxy_set_header Host <collector>;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Shield-Visitor $remote_addr;
    proxy_set_header X-Shield-Edge "YOUR_FORWARD_SECRET";
    proxy_set_header X-Shield-Host $host;
    proxy_set_header Cookie "_shs=$cookie__shs";
    proxy_ssl_server_name on;
}
```

If Nginx itself sits behind a load balancer, use the address the
`realip` module resolved (`$remote_addr` after `set_real_ip_from`), not the
load balancer's.

### Apache (mod_proxy)

```apache
SSLProxyEngine on
ProxyPass        "/_shs/" "https://<collector>/_shs/"
ProxyPassReverse "/_shs/" "https://<collector>/_shs/"
<Location "/_shs/">
    RequestHeader set X-Shield-Visitor "expr=%{REMOTE_ADDR}"
    RequestHeader set X-Shield-Edge "YOUR_FORWARD_SECRET"
    RequestHeader set X-Shield-Host "expr=%{HTTP_HOST}"
    SetEnvIf Cookie "(?:^|;\s*)(_shs=[0-9a-f]{24})(?:;|$)" SHIELD_COOKIE=$1
    RequestHeader unset Cookie
    RequestHeader set Cookie "%{SHIELD_COOKIE}e" env=SHIELD_COOKIE
</Location>
```

This needs `mod_headers` and `mod_setenvif`. Apache also adds the visitor's address to
`X-Forwarded-For` by itself.

### Cloudflare

Create a Worker and add the route `app.example.com/_shs/*` to it:

```js
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.set("X-Forwarded-For", request.headers.get("CF-Connecting-IP") || "");
    headers.set("X-Shield-Visitor", request.headers.get("CF-Connecting-IP") || "");
    headers.set("X-Shield-Edge", env.SHIELD_FORWARD_SECRET);   // a Worker secret
    headers.set("X-Shield-Host", url.host);
    const shs = /(?:^|;\s*)(_shs=[0-9a-f]{24})(?:;|$)/.exec(request.headers.get("Cookie") || "");
    headers.delete("Cookie");
    if (shs) headers.set("Cookie", shs[1]);
    return fetch("https://<collector>" + url.pathname + url.search, {
      method: request.method, headers, body: request.body, redirect: "manual",
    });
  },
};
```

### AWS CloudFront

1. Add an origin with the domain `<collector>` (HTTPS only).
2. Add a behavior for the path `/_shs/*` pointing at it, with:
   allowed methods `GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE`, cache
   policy `CachingDisabled`, and an origin request policy that forwards all
   viewer headers except `Host`, adds the CloudFront header
   `CloudFront-Viewer-Address`, and for cookies includes only `_shs`. Do not
   choose all cookies.
3. On the origin, add the custom header `X-Shield-Edge` with your forward
   secret.

Shield reads the visitor's address from `CloudFront-Viewer-Address`, so no
function is needed for that. To have signed AI agents verified, add a
CloudFront Function on viewer request that copies the `Host` header into
`X-Shield-Host`; the origin request policy above forwards it.

### Node (Express)

```js
import { createProxyMiddleware } from "http-proxy-middleware";

app.use("/_shs", createProxyMiddleware({
  target: "https://<collector>",
  changeOrigin: true,
  pathRewrite: (path) => "/_shs" + path,
  xfwd: true,
  on: {
    proxyReq: (proxyReq, req) => {
      proxyReq.setHeader("X-Shield-Visitor", req.ip);   // set "trust proxy" if behind a load balancer
      proxyReq.setHeader("X-Shield-Edge", process.env.SHIELD_FORWARD_SECRET);
      proxyReq.setHeader("X-Shield-Host", req.headers.host);
      const shs = /(?:^|;\s*)(_shs=[0-9a-f]{24})(?:;|$)/.exec(req.headers.cookie || "");
      proxyReq.removeHeader("Cookie");
      if (shs) proxyReq.setHeader("Cookie", shs[1]);
    },
  },
}));
```

Put this before any login, body-parsing or rate-limiting middleware.

### Hosting platform rewrites (Vercel, Netlify, Next.js `rewrites`)

**Use option A here.** Rewrites cannot drop cookies, so your visitors' cookies
for your site, login cookie included, would be sent to Shield too. Shield does
not store them, but there is no need to send them.

Each platform also adds its own proxies in between, so Shield may read your
platform's address instead of the visitor's. Detection still works; only the
"same network" link between sessions is lost. To use option B, forward at a CDN
in front of the platform.

## Troubleshooting

| What you see | Likely cause and fix |
|---|---|
| The site key never says **reporting** | The page's address doesn't match an origin on the key exactly (`https` vs `http`, `www`, port). Fix the origins |
| | The browser console shows a Content-Security-Policy error. Add the addresses (option A) or use your own `/_shs/` path (option B) |
| | **Run only after consent** is on but your banner never calls `window.shs('consent')` |
| | A tag manager dropped `data-site`. Put `?k=shs_pk_...` in the script address |
| | An ad blocker in your own browser. Try a private window, or use option B |
| The browser refuses the script ("integrity") | The snippet is from an older version. Copy it again from the portal |
| `/_shs/...` answers `404` from your own server | The forwarding rule is missing or doesn't cover the whole `/_shs/` path |
| **Reporting**, but never **traps shown** | The page has no `<form>`, or **Hidden traps** is off on the key |
| Every session shows the same network | The **Our CDN forwards /_shs/** tick doesn't match your setup. Tick it only when `/_shs/` goes through your forwarding rule |
| Nothing under **Detections** after a minute | The scoring service isn't running for your workspace. Contact Votal, or your own Shield administrator if your company hosts Shield |

## Turning it off

Remove the script line, or delete the site key in the portal: reports for a
deleted key are dropped. If you have started enforcing, **Enforcement**,
**Kill switch: clear all** stops every challenge at your edge's next poll.

## What Shield keeps

Session summaries for 24 hours: counts, timings and hashes. Your visitor's
network only as a salted hash. Never typed values, field contents, page text,
query strings or full addresses.

One opt-in exception: if you turn on IP indicators under **Enforcement**, the
address of a visit that used a planted decoy code, the fake key or the hidden
trap's code is kept for at most the IP lifetime (15 minutes by default) so
your edge can block it. It is never written to session summaries or logs.
Turning IP indicators off deletes every kept address.
