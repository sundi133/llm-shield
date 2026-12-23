---
title: Block or screen your own AI sites and apps
layout: default
nav_order: 90
permalink: /custom-ai-sites-and-apps/
description: "Add any AI website or desktop app, including your company's own internal AI tools, to Votal Shield: block it outright, or let people use it while every prompt is checked by your guardrails."
---

# Block or screen your own AI sites and apps
{: .no_toc }

Votal Shield already knows the common AI services: ChatGPT, Claude, Gemini,
Copilot, Perplexity, Grok, DeepSeek and more. You can add any other AI site or
desktop app, including AI tools your own teams built, in one of two ways:

- **Block it**: nobody can use it, with an optional way to ask for access.
- **Screen it**: people can use it, and every prompt is checked by your
  guardrails first (block, redact, or ask for an exception), exactly as for
  ChatGPT.

Both are settings in your device policy. No code, and no new agent version.

1. TOC
{:toc}

## Before you start

| You need | For |
|---|---|
| The Votal device agent on the laptops | Blocking and screening apps and sites (0.13.0 or later for blocking) |
| Permission to change the device policy | Saving the changes |
| The hostname the app talks to | Both. See "Find the hostname" below |

The Votal browser extension screens only the AI sites it was built for. Sites
and apps you add yourself are enforced by the device agent.

## Find the hostname

A site or app is identified by the hostname it sends prompts to, for example
`assistant.acme.example` or `api.some-ai-tool.example`. To find it:

- **From your laptops.** In the portal, open **AI Inventory**. It lists the AI
  sites and apps your laptops actually use, with their hostnames.
- **From the app team.** For an internal app, ask its team for the API
  hostname the app calls.
- **From the browser.** For a website, open it, open the browser's developer
  tools, go to **Network**, send a message, and note the host of the request
  that carries your message.

## Option 1: block a site or app

1. Open the device policy (see "Using the API" below).
2. Add the hostname to `extra_denied`:

```json
"ai_access": {
  "default": {"mode": "open"},
  "extra_denied": ["some-ai-tool.example"],
  "request_access": true
}
```

3. Save. Laptops pick up the change at their next policy sync, normally within
   a few minutes.

People who open the site see that it is blocked by company policy. With
`request_access` on, they can ask for access, and an administrator approves or
denies the request in the portal.

To go further and allow only the services you approve, set `"mode":
"allowlist"` and list them under `approved`. Every other AI service is then
refused. A fleet (for example Engineering) can have its own list. You can
turn this on in the portal: open **AI Inventory** and use the **Approved AI
only** card. A service you approve there stays allowed; to approve one nobody
has used yet, add its hostname to `approved` in the policy.

## Option 2: screen prompts on a site or app

Use this for AI tools you want people to keep using, such as your company's own
assistant, while your rules still apply.

1. Open the device policy.
2. Add the hostname to `ai_hosts`. This list replaces the default one, so keep
   the hosts already there and add yours at the end:

```json
"ai_hosts": [
  "chatgpt.com",
  "claude.ai",
  "gemini.google.com",
  "assistant.acme.example"
]
```

3. Save. Windows and Linux laptops start screening the host within minutes.
4. **Macs only:** download a new rollout kit and upload its configuration
   profile to your MDM. The new profile lets the agent inspect the added host.
   Until it arrives, Macs leave that host alone, so the app keeps working but is
   not screened, and the **Devices** page shows "not inspected" in the Capture
   column.

You can list up to 200 hosts.

### What Shield can read

The agent reads the message the person typed and sends it to your guardrails.
It understands the request formats most AI apps use:

- the OpenAI and Anthropic API formats (`messages`, `input`, `prompt`), which
  most in-house AI apps are built on;
- any other JSON request, by collecting the text it carries.

If an app sends its messages in a binary or unusual format, the agent cannot
read the individual prompt. You can still block the app (Option 1), or ask
Votal to add support for that app.

## Desktop apps

Desktop apps are covered the same way as websites: add the hostname the app
talks to. Whether it works depends on how the app connects:

| How the app connects | Result |
|---|---|
| Uses the system proxy settings and the system certificate store (most apps, including Electron and Microsoft Edge WebView2 apps) | Fully covered: blocked or screened as you set |
| Refuses the laptop's certificate (certificate pinning) | The agent cannot read its traffic. Choose per host with `pinned_host_action`: `allow_and_log` lets it through and records it (the default), `block` refuses it |
| Ignores the system proxy settings | The agent does not see it. Block it at your firewall or secure web gateway instead |

Example: refuse a pinned app instead of letting it through:

```json
"pinned_host_action": {
  "default": "allow_and_log",
  "hosts": {"api.some-ai-tool.example": "block"}
}
```

## Your own AI applications: the gateway option

For AI applications your company builds, you can also put Votal Shield in the
application's own path, so every prompt is checked on the server whatever
device people use:

- Point the application's OpenAI-compatible base URL at your Shield gateway
  instead of the model provider. No other code change.
- Prompts and responses are checked against the same policies, and the
  application gets a normal response or a policy refusal.

This is the most reliable option for in-house apps, because it does not
depend on laptops. See [Connect your client](/connect-your-client/) and
[AI gateway interoperability](/ai-gateway-interoperability/).

## Check that it works

1. On one laptop with the agent, open the site or app.
2. Send a test message that your rules block, for example the test card number
   `4111 1111 1111 1111`.
3. **Blocked site:** the site does not load and shows the company policy page.
4. **Screened site:** the message is blocked, and a desktop notice appears.
5. In the portal, open **Telemetry**. The row shows the hostname and the
   decision.
6. If the message went through and no row appears, look in the agent's log on
   the laptop. A line saying "no typed message found" means the agent saw the
   traffic but could not read the prompt: block the host instead, or contact
   Votal.

## Using the API

Everything on this page is part of the device policy:

- Read it: `GET /v1/tenant/me/dlp-policy`
- Change it: `PUT /v1/tenant/me/dlp-policy` with the whole policy

Read the policy first, change the fields above, and send the whole policy back.

## Troubleshooting

| Symptom | Check |
|---|---|
| The app still works after you blocked it | The laptop's agent is older than 0.13.0, or the app talks to a different hostname. Check **AI Inventory** for the hostname it uses. |
| The site is not screened on Macs | The Mac has not received the new configuration profile. Download a new kit and upload its profile. |
| The app stops working after you add it to `ai_hosts` | The app pins its certificate. Set its host to `allow_and_log` in `pinned_host_action`, or block it. |
| The agent's log says "no typed message found" for the host | The app's request format is not readable. Block it, or ask Votal for support. |
| Nothing appears in Telemetry and nothing in the agent's log | The app ignores the system proxy. Block it at your firewall or secure web gateway. |
