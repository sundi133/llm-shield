---
title: "AI Agent Detection: blocking setup for engineers"
layout: default
permalink: /agent-detection-blocking-setup/
description: "Copy-paste setup for the engineer who runs your edge: a feed token, a tested poller, one Nginx rule, a safe test, then the order to turn on enforcement and how to undo it."
---

# Blocking setup for engineers
{: .no_toc }

This page is for the engineer who runs your Nginx, CDN or WAF. It takes about
an hour. At the end, AI agents that Shield detects on your site are challenged
or blocked at your edge.

How it fits together: Shield publishes a short list of what to stop (session
cookies, browser signatures and, if you allow it, addresses). Your edge
downloads that list once a minute and checks each request against its local
copy. Shield is never in your request path. If Shield can't be reached, your
edge keeps the last list and carries on.

For the reasoning behind each setting, see
[Enforce and integrate](/agent-detection-integration/).

1. TOC
{:toc}

## Before you start

| You need | Why |
|---|---|
| The script live on your pages, in watch mode for a week or more | So you have seen what Shield would stop before it stops anything. See the [quickstart](/agent-detection-quickstart/) |
| `/_shs/` forwarded to Shield | Recommended. See the [forwarding recipes](/agent-detection-quickstart/#forwarding-recipes) |
| A challenge page on your site, for example `/challenge` | Your own CAPTCHA or interstitial. Shield does not provide one |
| Shell access to the Nginx hosts, and curl 7.55 or later | For the poller below |
| Your Shield host | Shown in the portal, in the command under **Feed for your edge** |

Nothing in this guide blocks anyone until Step 6. Steps 1 to 5 are safe in
watch mode, where the feed is empty.

## Step 1. Create a feed token

1. In the portal, open **AI Agent Detection**, then the **Enforcement** tab.
2. Under **Feed for your edge**, type a label (for example `prod edge`) and
   click **New feed token**.
3. Copy the token. It is shown once.

A feed token can read the feed and nothing else; it is not an API key. Use one
token per edge or environment, so you can delete one without touching the
others.

Store it on each Nginx host as a header file that only root can read. Keeping
it in a file means it never shows up in the process list:

```bash
sudo mkdir -p /etc/shield
sudo sh -c 'umask 077; printf "X-Shield-Feed-Token: %s\n" "PASTE_TOKEN_HERE" > /etc/shield/agd-feed.header'
```

## Step 2. Seed the list file

Nginx refuses to start if the rule in Step 3 refers to variables that don't
exist yet. Create the file with the feed's empty answer first:

```bash
sudo mkdir -p /etc/nginx/shield
sudo tee /etc/nginx/shield/agd.conf > /dev/null <<'EOF'
# Shield AI agent detection indicators, seed file, 0 entries
map $cookie__shs $shield_agd_shs {
    default 0;
}
map "$http_user_agent|$http_sec_ch_ua|$http_sec_ch_ua_platform|$http_sec_ch_ua_mobile" $shield_agd_client {
    default 0;
}
geo $shield_agd_ip {
    default "";
}
map $cookie__shs $shield_agd_shs_action {
    default "";
}
map "$http_user_agent|$http_sec_ch_ua|$http_sec_ch_ua_platform|$http_sec_ch_ua_mobile" $shield_agd_client_action {
    default "";
}
EOF
```

This is exactly what the feed returns when nothing is published.

## Step 3. Add the edge rule

Add this to your Nginx configuration. The `include` and the `map` go in the
`http` block; the `if` lines go in each `location` you want to protect.

```nginx
http {
    include /etc/nginx/shield/agd.conf;

    # One decision per request. Block wins over challenge.
    map "$shield_agd_ip|$shield_agd_shs_action|$shield_agd_client_action" $shield_agd_do {
        default      "";
        "~block"     block;
        "~challenge" challenge;
    }

    server {
        # Never challenge the script's own path or the challenge page itself,
        # or a challenged visitor can never get through.
        location /_shs/     { ... }   # your forwarding rule
        location /challenge { ... }   # your challenge page

        location / {
            if ($shield_agd_do = block)     { return 403; }
            if ($shield_agd_do = challenge) { return 302 /challenge; }
            proxy_pass http://app;
        }
    }
}
```

**Behind a CDN or load balancer,** `$remote_addr` is the CDN, not the
visitor, so address matching never fires. Tell Nginx where the real client
address is before the rule runs:

```nginx
set_real_ip_from 203.0.113.0/24;    # your CDN or load balancer ranges
real_ip_header   X-Forwarded-For;   # or your CDN's client IP header
real_ip_recursive on;
```

Optional, so you can count challenges in your own logs: add
`shield=$shield_agd_do` to your `log_format`.

Check and reload:

```bash
sudo nginx -t && sudo nginx -s reload
```

## Step 4. Install the poller

This script downloads the list, and only when it changed (it sends the last
`ETag` back, and an unchanged list answers `304` with no body). It keeps the
last good list when Shield can't be reached, when the answer isn't a list, or
when a new list fails `nginx -t`.

Save it as `/usr/local/bin/shield-agd-feed` and set your Shield host in `URL`:

```sh
#!/bin/sh
# Pull the Shield AI agent detection feed into Nginx. Run it every minute.
# Keeps the last good list when Shield can't be reached or a new list fails nginx -t.
set -u
URL="https://<shield-host>/v1/agent-detection/indicators?format=nginx"
OUT=/etc/nginx/shield/agd.conf
HDR=/etc/shield/agd-feed.header    # one line: X-Shield-Feed-Token: <your token>
ETAG_FILE=/var/lib/shield-agd/etag

mkdir -p "$(dirname "$ETAG_FILE")"
TMP=$(mktemp "$OUT.new.XXXXXX") || exit 1
trap 'rm -f "$TMP" "$TMP.hdr"' EXIT

set -- -H @"$HDR"
[ -s "$ETAG_FILE" ] && set -- "$@" -H "If-None-Match: $(cat "$ETAG_FILE")"

CODE=$(curl -sS --max-time 10 -o "$TMP" -D "$TMP.hdr" -w '%{http_code}' "$@" "$URL") || exit 0
case "$CODE" in
  304) exit 0 ;;
  200) ;;
  *) echo "shield-agd: feed answered $CODE, keeping the last list" >&2; exit 0 ;;
esac
grep -q '^map \$cookie__shs \$shield_agd_shs ' "$TMP" \
  || { echo "shield-agd: unexpected answer, keeping the last list" >&2; exit 0; }

cp -p "$OUT" "$OUT.prev"
chmod 644 "$TMP"
mv "$TMP" "$OUT"
if nginx -t -q; then
  nginx -s reload
  tr -d '\r' < "$TMP.hdr" | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' > "$ETAG_FILE"
else
  echo "shield-agd: the new list failed nginx -t, restoring the last one" >&2
  mv "$OUT.prev" "$OUT"
fi
```

Make it executable, run it once by hand, and schedule it every minute:

```bash
sudo chmod 755 /usr/local/bin/shield-agd-feed
sudo /usr/local/bin/shield-agd-feed && head -1 /etc/nginx/shield/agd.conf
echo '* * * * * root /usr/local/bin/shield-agd-feed 2>&1 | logger -t shield-agd' | sudo tee /etc/cron.d/shield-agd
```

The first line of the file now reads
`# Shield AI agent detection indicators, generated <time>, 0 entries`. In watch
mode it stays at 0 entries.

Running several Nginx hosts? Install the token file, seed file, rule and poller
on each one. They all read the same list.

## Step 5. Test the rule before you enforce

This proves your edge acts on the list, without waiting for a real agent and
without affecting anyone else.

1. Open your site in a browser. In the developer tools, copy the value of your
   `_shs` cookie.
2. Pause the poller for a few minutes (comment out the line in
   `/etc/cron.d/shield-agd`).
3. In `/etc/nginx/shield/agd.conf`, inside the `map $cookie__shs $shield_agd_shs_action`
   block, add one line with your cookie value:

   ```nginx
       "YOUR_SHS_VALUE" "challenge";
   ```

4. Run `sudo nginx -t && sudo nginx -s reload`, then load any protected page.
   You land on `/challenge`. Other browsers are unaffected.
5. Put the poller line back and run `sudo /usr/local/bin/shield-agd-feed`
   once. Your test line is gone and you can browse normally again.

## Step 6. Turn on enforcement, one handle at a time

On the **Enforcement** tab, switch one handle from **Watch** to **Enforce**
and click **Save**. Your edge acts on it at its next poll, within a minute.

| Order | Handle | What it stops | Before you turn it on |
|---|---|---|---|
| 1 | **Session cookie** | A detected session, from its next request | Nothing extra |
| 2 | **Browser signature** | New sessions from a fleet's rare browser profile | A few days on session cookies with no complaints |
| 3 | **IP address** | Scripts that never keep a cookie (curl, raw HTTP tools), for the IP lifetime | `real_ip` set (Step 3), if you are behind a CDN |

Settings on the same tab:

- **Likely AI agent:** the action for confident detections. Start with
  `challenge`; `block` is common once you trust it.
- **Needs review:** keep it at `challenge`. It reaches your edge only if
  **Publish Needs review sessions** is ticked, and it can include people
  (autofill, screen readers).
- **Lifetime (min):** how long a cookie or signature stays on the list, 60 by
  default. It renews while the session or fleet is still active.
- **IP lifetime (min):** 15 by default, 5 to 60. Shared addresses change
  hands, so keep it short.
- `log` as an action publishes the entry but the rule above ignores it:
  useful to see matches in your access log before you act on them.

An address is published only for a visit caught by proof (it used a planted
decoy code, the fake key or the hidden trap's code), never for behaviour alone,
never for your own scanners or private addresses.

## Step 7. Watch it and know how to undo it

**Day to day**

- The **Indicators** table on the Enforcement tab shows each entry, why it is
  there, its action, and when it expires.
- **Recent enforcement events** on the same tab logs every change, and every
  change is also in the audit trail.
- Each feed answer carries an `X-Indicator-Count` header:
  `curl -sI -H @/etc/shield/agd-feed.header "https://<shield-host>/v1/agent-detection/indicators?format=nginx"`.

**Undo, from smallest to largest**

| To | Do this | Takes effect |
|---|---|---|
| Let one visitor through | **Revoke** its row in the Indicators table. It stays off the list for 24 hours | At the next poll |
| Stop one kind of match | Switch that handle back to **Watch** | At the next poll |
| Stop everything now | **Kill switch: clear all**. The feed empties and stays empty until someone clicks **Resume** | At the next poll |
| Cut Shield out entirely | Remove the `if` lines and reload Nginx | Immediately |

Entries also expire on their own: an hour for cookies and signatures, the IP
lifetime for addresses.

## Other edges (CDN, WAF, your app)

Use the JSON feed: `GET /v1/agent-detection/indicators?format=json` with the
same `X-Shield-Feed-Token` header.

```json
{
  "generated": 1767225600.0,
  "edge_client_key": "$http_user_agent|$http_sec_ch_ua|$http_sec_ch_ua_platform|$http_sec_ch_ua_mobile",
  "indicators": [
    {"id": "...", "type": "shs", "value": "...", "action": "challenge",
     "verdict": "clear_agent", "fleet_id": null, "reason": "...", "expires": 1767229200.0}
  ]
}
```

Match each request against the list you downloaded:

| `type` | Compare `value` with |
|---|---|
| `shs` | the `_shs` cookie, exactly |
| `client` | the browser signature built from the request headers (below), exactly |
| `ip` | the client address. The value is a CIDR: `/32` for IPv4, `/64` for IPv6 |

The browser signature is four request headers joined with `|`, an absent
header being an empty string:

```text
User-Agent|Sec-CH-UA|Sec-CH-UA-Platform|Sec-CH-UA-Mobile
```

Then apply `action` (`block` wins over `challenge`; `log` means record only).
Rules for any edge:

- Poll every 60 seconds, send the last `ETag` as `If-None-Match`, and treat
  `304` as "unchanged".
- Keep the last list when the feed can't be reached. Never call Shield per
  request.
- If anything goes wrong on your side, let the request through.
- The feed is empty in watch mode and while the kill switch is on.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Nginx won't start: unknown variable `$shield_agd_...` | The list file is missing or empty. Redo Step 2 |
| Poller logs `feed answered 401` | The token was deleted or mistyped. Create a new one (Step 1) |
| First line always says `0 entries` | Still in watch mode, the kill switch is on, or nothing is detected right now. Check the Indicators table |
| Address entries never match | Nginx sees the CDN's address. Set `real_ip` (Step 3) |
| A challenged visitor loops back to the challenge | `/challenge` or `/_shs/` is inside a protected `location`. Exempt both |
| An agent's first request got through | Expected. A session is listed after Shield scores it, and your edge picks it up at its next poll. Later requests are stopped |
| Poller logs `failed nginx -t` | Your edge keeps the previous list. Run `nginx -t` to see the error, and send it to Votal support |
