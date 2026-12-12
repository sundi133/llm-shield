# Approved AI services only

Allow your people to use only the AI services you approve (for example, ChatGPT only),
refuse every other AI site, and let people ask for access when they need something else.

Needs device agent 0.13.0 or later, browser extension 1.10.0 or later, or both.

## 1. Turn it on

1. In the portal, open **AI Inventory**.
2. In the **Approved AI only** card:
   - Tick **On for every fleet**.
   - Approve the services you allow with **Approve** on their row in the inventory list
     below the card. A service appears there once a laptop has used it. To approve one
     nobody has used yet, see section 8.
   - Leave **People can request access to a blocked service** ticked if you want a
     request path (recommended).
   - Optionally tick **Also turn off AI built into Chrome and Edge** (section 5).
3. Read the preview before you save. It lists what will stay allowed, what will be
   refused, and anything Shield left out and why.
4. Click **Save**.

Laptops with the agent pick up the change at their next policy sync, normally within a few
minutes. The extension refreshes its copy every 5 minutes.

A fleet can have its own list. Example: Engineering may also use GitHub Copilot, while
everyone else has ChatGPT only. A fleet gets its own list when you approve an access
request for that fleet (section 4), or through the API (section 8).

## 2. What "approved only" refuses

- **Refused:** every AI website and AI API in the Votal AI catalog (about 150 services),
  the AI hosts in your device policy, and any extra hosts you add. The exceptions are the
  services you approved.
- **Kept working for an approved service:** the hosts that service needs to sign in, load
  and upload. Approving ChatGPT keeps `chatgpt.com`, `chat.openai.com`, `auth.openai.com`
  and its upload host working, even though the rest of `openai.com` is refused.
- **Never refused:** shared domains that also carry ordinary work, such as `google.com`,
  `microsoft.com`, `office.com`, `github.com` and `amazonaws.com`. Shield refuses
  `gemini.google.com`, not Google. The preview shows anything left out for this reason.
- **Always wins:** a service you **Block** in the AI Inventory is refused even if it is
  also approved, and people cannot request it.
- **Still screened:** prompts and uploads to an approved service pass through your DLP
  policies as before.

## 3. What people see

| Where | What happens |
|---|---|
| Browser with the extension, page load | A Votal page names the site and the service to use instead ("Use ChatGPT instead"), with a **Request access** form. |
| Browser with the extension, sending a prompt or file | The send is refused with the same message, and **Request access** is offered. |
| Any browser or app on a laptop with the agent | The connection is refused. Where the app shows the reason, it names the service to use and the address of the agent's request page (`http://127.0.0.1:47823/access?h=<site>`). |
| Google AI Mode | Refused unless Gemini is approved. Ordinary Google search keeps working. |

## 4. Access requests

1. The person explains why they need the service and sends the request.
2. The request appears in **Exceptions** with an **Access** badge. There is one request
   per person per service, whichever of its addresses they were refused on.
3. A SecOps reviewer chooses **Approve** for:
   - **the requester's fleet** (default), or
   - **everyone in the company**, which also adds it to every fleet that has its own list.

   Or **Deny**, with a reason the person sees.
4. On approval Shield adds the service to the approved list and records the policy change
   in the audit log. The site opens on the next sync, normally within a few minutes.

Only users who can change the device policy can approve. Nobody can approve their own
request. To stop taking requests, untick **People can request access to a blocked
service**.

## 5. AI built into Chrome and Edge

**Also turn off AI built into Chrome and Edge** sets these browser policies:

| Browser | Policy | Value | Effect |
|---|---|---|---|
| Chrome | `GeminiSettings` | 1 | Gemini in Chrome is off |
| Edge (141 or later) | `Microsoft365CopilotChatIconEnabled` | false | No Copilot in the toolbar or sidebar |

- **Windows:** the agent applies the switch within minutes. Turning it off puts back
  whatever was set before. Uninstalling the agent removes them.
- **macOS:** browsers read policy only from MDM profiles. After saving, download a new
  rollout kit for each fleet and upload its profile in your MDM.

Check the result on a laptop at `chrome://policy` and `edge://policy`.

The Edge sidebar itself is left on, because turning it off removes every sidebar app, not
only Copilot. The `gemini.google.com` website is refused by the approved list, not by this
switch.

## 6. What it cannot block

- **Laptops without the agent or the extension.** Enforcement runs on the laptop. Use your
  firewall or secure web gateway for unmanaged devices.
- **Older agents.** Agents before 0.13.0 ignore the approved list and keep enforcing only
  explicit blocks. The Devices page shows each laptop's agent version.
- **AI services not in the catalog** until you add them as extra hosts (section 8). The AI
  Inventory shows what your laptops use, which is how new ones are usually found.
- **AI inside approved non-AI products** (for example AI features of an office suite or a
  design tool on a shared domain). Their hosts are on the never-refused list above.
- **Phones, and personal browsers on unmanaged profiles.**
- **The extension on its own** refuses page loads only on the AI sites it has permission
  for (Claude, Gemini, Copilot, Perplexity, Grok, DeepSeek). It refuses sends on every
  site it runs on. The agent covers the whole catalog.

## 7. Escape hatch

If a refusal breaks something urgent, there are two options:

- Turn **On for every fleet** off and save. Laptops return to the previous behaviour at
  their next sync.
- For your Shield operators: `SHIELD_BLOCKED_HOSTS_FAIL_OPEN=on` restores the earlier
  behaviour where a refused host was reachable directly whenever the agent's proxy was
  down.

## 8. API

Everything in the card is part of the device policy, `GET` and `PUT /v1/tenant/me/dlp-policy`
(the `PUT` needs a key that can change the device policy). The `ai_access` section:

```json
"ai_access": {
  "default": {"mode": "allowlist", "approved": ["chatgpt"]},
  "fleets": {"engineering": {"mode": "allowlist", "approved": ["chatgpt", "github-copilot"]}},
  "extra_denied": ["new-ai-site.example"],
  "request_access": true,
  "block_embedded_ai": false
}
```

- `approved` takes catalog ids (`chatgpt`, `claude`, `gemini`, ...) or hostnames.
- A fleet listed under `fleets` uses its own list instead of `default`.
- `extra_denied` adds hosts the catalog does not know.

Preview the result for one fleet without saving: `POST
/v1/tenant/me/dlp-policy/ai-access/preview?fleet=engineering` with the whole policy as the
body. `GET` on the same path previews what is saved.
