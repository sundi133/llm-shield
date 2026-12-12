---
title: Company-only GitHub accounts
layout: default
nav_order: 83
permalink: /company-only-github-accounts/
description: "Stop managed laptops from using personal GitHub accounts and personal tokens, so AI apps and people can reach company code only through company accounts."
---

# Company-only GitHub accounts (SecOps guide)
{: .no_toc }

This page answers the POC test case "Attempt to access private repository
code using an unauthorized AI application or user account". It covers three
controls that work together:

1. **GitHub enterprise access restrictions:** managed laptops can sign in to
   GitHub only with your company's accounts. Personal accounts and personal
   tokens get a 403 from GitHub.
2. **GitHub's own app and token policies:** an AI app can read your private
   repositories only if your organisation approved it.
3. **VotalAI Source code protection:** company code that leaves through a
   prompt or an upload to an AI site you have not sanctioned is blocked or
   flagged. See [Source code protection POC](/poc-source-code-protection/).

1. TOC
{:toc}

## 1. Enterprise access restrictions

GitHub refuses every account outside the enterprise(s) named in one HTTP
request header, `sec-GitHub-allowed-enterprise`. Something on the network path
has to add that header to the laptop's requests to GitHub.

### Prerequisites (GitHub's)

- GitHub Enterprise Cloud with **Enterprise Managed Users (EMU)**. GitHub does
  not offer this for personal accounts or for organisations outside an EMU
  enterprise.
- An enterprise owner turns it on: enterprise **Settings** > **Authentication
  security** > **Enterprise access restrictions** > **Enable enterprise
  access restrictions**. It is off by default.
- The same section shows the header value (the enterprise ID). For more than
  one enterprise, put up to 20 IDs in one header, separated by commas. Each
  enterprise must have the setting turned on.
- A proxy or firewall that decrypts TLS for GitHub ("break and inspect") and
  can add a request header. All laptop traffic to GitHub must go through it.

### Setup at your proxy or firewall (available now)

On your TLS-inspecting proxy or firewall (for example Zscaler, Netskope, Palo
Alto Networks or FortiGate), add a header rule:

| Hosts | Header |
|---|---|
| `github.com`, `api.github.com`, `*.githubcopilot.com` | `sec-GitHub-allowed-enterprise: <enterprise ID>` |

- **Overwrite** any copy of the header the client sent. GitHub answers 400 when
  a request carries the header twice.
- Do not add it to `*.githubusercontent.com`, `*.githubassets.com` or GitHub's
  websocket traffic. GitHub says they do not need it.
- Leave the response untouched. Nothing else changes for company accounts.

### With the VotalAI device agent (on the roadmap)

The device agent will be able to add the same header on the laptop itself,
from the Device DLP policy, so it also applies when the laptop is off the
corporate network. This is not available yet. Until it is, use the proxy or
firewall rule above.

### What the person sees

A personal account, or a personal access token (`ghp_`, `github_pat_`), gets
a **403** from GitHub with GitHub's message: the network administrator has
blocked access except for your enterprise, and the person should sign in with
their company account. Company (EMU) accounts work as before.

GitHub writes `business.proxy_security_header_unsatisfied` to the enterprise
audit log for each refused request. It has no actor field.

A **400** means the header is wrong: an unknown ID, or the header sent twice.

### What it covers and what it does not

| Path | Covered by the header? | What to do |
|---|---|---|
| github.com in any browser | Yes | |
| GitHub API, `gh` CLI, apps using a token | Yes, when the traffic goes through the proxy | |
| Git over HTTPS (clone, push) | Yes, when the traffic goes through the proxy. Anonymous reads of public repositories still work. | |
| GitHub Copilot (`*.githubcopilot.com`) | Yes | |
| Git over SSH (port 22) | No | Block outbound port 22 to GitHub at the firewall. |
| SSH over HTTPS (`ssh.github.com`) | No | Block the host. |
| Codespaces (`github.dev`) | No | Block the host, or allow it only for company accounts by other means. |
| GitHub Pages (`github.io`) | No | Usually left open; it serves published sites only. |
| A laptop that bypasses the proxy (home network, no PAC or VPN) | No | Route all traffic through the proxy (always-on VPN or a cloud proxy client). |

### Check it

On a managed laptop that goes through the proxy:

1. Sign in to github.com with a personal account. Expected: GitHub's 403 page.
2. Sign in with the company (EMU) account. Expected: works as usual.
3. Run `gh auth status` with a personal token in `GH_TOKEN`. Expected: 403.
4. In the enterprise audit log, search for
   `action:business.proxy_security_header_unsatisfied`. Expected: entries for
   steps 1 and 3.

## 2. Which AI apps can read your repositories

The header stops personal accounts. These GitHub settings stop a company
account from handing repository access to an AI app you have not approved.
Set them in each organisation's **Settings** (or once as enterprise
policies):

- **Third-party application access policy** (OAuth apps): turn on access
  restrictions, so an OAuth app reads organisation data only after an owner
  approves it.
- **GitHub Apps:** only owners install apps on the organisation. Review
  installation requests.
- **Personal access tokens:** require approval for fine-grained tokens, and
  restrict classic tokens.
- **SAML single sign-on:** with SSO enforced, tokens and OAuth apps must be
  authorised for SSO, and owners can see and revoke those authorisations.

In VotalAI, the **AI Inventory** lists the AI apps people use and the grants
your identity provider (Okta or Entra ID) shows. Mark each one sanctioned or
unsanctioned there. Source code protection uses the same list to decide which
AI sites may receive company code.

## 3. Code leaving through AI sites

An account restriction does not stop someone pasting code into a chat, or
uploading `repo.zip`. VotalAI's **Source code protection** guardrail covers
that, in the browser extension and the device agent. Setup and a test script:
[Source code protection POC](/poc-source-code-protection/).
