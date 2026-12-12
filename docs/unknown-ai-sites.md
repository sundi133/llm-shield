# Unknown AI sites

Shield's AI catalog knows the well-known AI services. New ones launch every
week, and many small chat sites are wrappers around the same models. With
unknown AI discovery on, Shield finds AI sites that are not in the catalog,
says what kind of AI site each one is, and lets you add it to the catalog
(so laptops inspect it like ChatGPT) or block it.

Spec: `docs/specs/unknown-ai-sites.md`.

## How it works

1. **Collect.** Visited site names that are not in the catalog come from:
   - laptops with the Votal device agent (0.9.0 or later), in observe mode;
   - DNS, firewall or proxy logs you import.

   Common sites (search, Microsoft, Google, Apple, banks, news, social media,
   software updates and similar) and the domains you exclude are dropped
   before anything is stored. On laptops they are dropped on the laptop.
2. **Classify.** For each new site Shield checks, in order:
   - its list of known AI services;
   - the site's name (words like ai, gpt, chat, bot; endings like .ai);
   - the site's front page (title, description, headings, buttons and the
     scripts it loads), read once;
   - the model, over that page text only.

   Each site gets AI or not AI, a category (chat, writing, image, code,
   search, agent, model hosting), a confidence and the evidence.
3. **Decide.** Sites classified as AI appear under **AI Inventory**,
   **Unknown AI sites**. For each one:
   - **Add to catalog**: laptops send it to the agent at their next sync,
     like any catalog AI service. On Macs that use the tenant root
     certificate, reissue the root (**Endpoint DLP**, root certificate) and
     update the MDM profile so it covers the new site; until then the agent
     lets the site through uninspected and notes it. Prompts are checked
     where the agent can read the site's request format; for an unusual site
     the agent sees the connection but may not find the prompt.
   - **Block**: the device agent and the proxy refuse it.
   - **Not AI**: it leaves the list, and which laptops visited it is deleted.

New sites are classified within a few minutes of being reported. Laptops
report once an hour, so a site visited now appears within about an hour.

## What leaves the laptop and what is stored

- **Only site names and visit counts.** Never full addresses, paths, page
  content or prompts.
- **Not common sites.** They are dropped on the laptop.
- **Which laptops visited a site** is kept only for sites that are AI or not
  classified yet. For a site classified not AI, it is deleted and only the
  visit count stays.
- **Everything expires** 30 days after the site was last seen.
- **Shield reads a new site's front page once** to classify it (no cookies,
  nothing about your organisation is sent). The Shield server operator can
  turn this off with `SHIELD_UNKNOWN_AI_PROBE=off`; sites are then classified
  from their name only, with low confidence.

Some organisations must tell staff about this kind of monitoring (for example
works councils, or a DPDP notice in India). The portal card says the same.

## Limits

- **Apps that ignore the laptop's proxy settings** are not seen, the same as
  for AI inspection today.
- **Plain http sites** are not seen on laptops (they go direct). Imported
  logs include them.
- **AI features inside ordinary apps** (an AI button in a notes or design
  app) are not AI sites. Those stay a catalog matter.
- **Classification can be wrong.** Your decision always wins, and a site you
  decided on is never changed by Shield.
- **The browser extension** does not report visited sites yet. Use the device
  agent or log imports.

## Turn it on

1. Open the portal, **AI Inventory**, **Unknown AI sites** card.
2. Tick **Find AI sites that are not in the catalog**.
3. Choose the sources: **Device agent**, **Imported DNS and proxy logs**.
4. Set how many laptops must have visited a site before the
   `unknown_ai_detected` alert is sent, and tick **Send the alert** if you
   want it.
5. List any domains never to report, one per line (your intranet, for
   example). Subdomains are included.
6. **Save**.

The device agent switches to observe mode at its next sync (within about 10
minutes). To receive the alert, subscribe a webhook to `unknown_ai_detected`
under Webhooks; it also reaches your SIEM like other events.

The same settings by API, with the tenant key:

```bash
curl -X PUT "$SHIELD/v1/tenant/me/discovery/unknown-ai/settings" \
  -H "X-API-Key: $TENANT_KEY" -H "Content-Type: application/json" \
  -d '{"enabled": true,
       "sources": {"device_agent": true, "log_imports": true},
       "min_devices": 1,
       "exclude_domains": ["intranet.example.com"]}'
```

List and decide by API:

```bash
curl "$SHIELD/v1/tenant/me/discovery/unknown-ai?status=ai" -H "X-API-Key: $TENANT_KEY"
```

```bash
curl -X POST "$SHIELD/v1/tenant/me/discovery/unknown-ai/newaichat.example/decision" \
  -H "X-API-Key: $TENANT_KEY" -H "Content-Type: application/json" \
  -d '{"decision": "add"}'
```

Decisions: `add`, `block`, `not_ai`. Add and block change the device policy,
so they need a key allowed to change it. Each is recorded in the audit log
and sends `policy_changed`.

To turn the feature off for every tenant on a Shield server, set
`SHIELD_UNKNOWN_AI_DISCOVERY=off` on both planes. Laptops return to sending
only AI hosts to the agent at their next sync.

## Observe mode on laptops

With the device agent as a source, the laptop's proxy settings send every
https site to the agent, not only AI sites:

- **AI sites** are inspected exactly as before.
- **Every other site** is passed straight through: the agent reads only the
  site's name, never decrypts it and never reads anything sent.
- **If the agent stops**, browsing goes direct, as before.
- **Local names, private addresses and plain http** always go direct.

Cost, measured on an Apple silicon laptop with `tunnel_bench.py`: about 2 ms
added to setting up each new connection to a non-AI site, and about
9 Gbit/s through the agent. Try observe mode on a pilot group before the
whole fleet.

## Imported logs

Imports already add catalog AI services to the AI Inventory. With **Imported
DNS and proxy logs** ticked, the other sites in the log that are not common
sites become candidates too:

```bash
curl -X POST "$SHIELD/v1/tenant/me/discovery/import?source=dns_log&name=dns-week-49" \
  -H "X-API-Key: $TENANT_KEY" --data-binary @dns-log.csv
```

The CSV needs a header row with a host column (`query`, `host`, `domain` or
similar). Catalog matching works as before.

## RFP POC steps

Use a test tenant and a test laptop with the device agent 0.9.0 or later.

### AG-05: newly launched or unknown AI websites are detected and categorised

1. Turn on unknown AI discovery with the device agent as a source. Wait for
   the agent's next sync (or run `votal-device-agent sync` as an
   administrator).
2. On the laptop, open an AI chat site that is not in the catalog (pick a
   small chat wrapper; ChatGPT, Claude, Gemini and Copilot are already in the
   catalog and will not appear). Use it for a minute.
3. Within about an hour (the laptop reports hourly), open **AI Inventory**,
   **Unknown AI sites**, **Classified AI**. Expected: the site, a category
   such as chat with its confidence, the evidence, and 1 laptop.
4. Optional: subscribe a webhook to `unknown_ai_detected`. Expected: one
   event for the site, with its category and evidence.
5. Open an ordinary site that is not common (a local shop, for example).
   Expected: it appears under **Not AI** or **Not classified yet**, never
   under Classified AI, and shows no laptops once classified not AI.

### AG-02: unapproved AI outside the catalog is flagged

1. After AG-05, choose **Block** on the site.
2. On the laptop, after the next sync, open the site again. Expected: the
   site does not open (the browser reports a proxy or connection error), and
   `votal-device-agent status` or the agent log shows the block.
3. Check the audit log for `unknown_ai_decision`.

### AG-52: wrapper and mirror sites are found and categorised

1. Visit an AI wrapper hosted on shared hosting (for example a chat app on a
   `vercel.app` or `hf.space` address).
2. Expected: under **Unknown AI sites** it is listed by its own full address
   (`name.vercel.app`), not as `vercel.app`, with a category.
3. Choose **Add to catalog**. Expected: only that site is added to the
   catalog and the device policy's AI hosts, not the whole hosting domain;
   other sites on the same hosting are still treated as unknown. (On Macs
   with the tenant root, reissue it first; see Add to catalog above.)

### Without laptops: a log import

1. Tick **Imported DNS and proxy logs** and import a DNS log that contains
   an AI site not in the catalog (curl above).
2. Expected: the site appears under **Unknown AI sites** with source
   `log imports` and its visit count, and no laptops (logs name addresses,
   not enrolled laptops).
