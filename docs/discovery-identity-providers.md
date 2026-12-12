---
title: Find AI apps through your identity provider
layout: default
nav_order: 76
permalink: /discovery-identity-providers/
description: "Connect Okta or Microsoft Entra ID to the AI Inventory to see the AI apps your people granted access to company data, signed in to, or registered as agents. Read-only."
---

# Find AI apps through your identity provider
{: .no_toc }

Laptops, the proxy and network logs show the AI tools people run. They cannot
see AI that works inside a SaaS product, or a SaaS AI app that reads your mail
and files through OAuth. Your identity provider already knows about both.
Connect Okta or Microsoft Entra ID, and the AI Inventory shows:

- AI apps that were granted access to company data, by an admin for everyone
  or by each user, and which scopes they hold;
- AI apps set up for single sign-on, who is assigned, and who signed in during
  the last 30 days;
- AI agent identities registered in Entra (Microsoft Entra Agent ID), where
  your tenant has them.

Discovery is read-only. Votal never changes anything in your directory.

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

## What Votal reads, and what it keeps

Votal lists the apps in your directory and keeps only the ones its AI catalog
recognizes, plus your own catalog entries and anything the directory labels an
agent. Every other app is ignored and not stored. For each AI app it keeps:

| Kept | Not kept |
|---|---|
| App name, publisher, whether the publisher is verified | Tokens, secrets, passwords |
| Consent type (admin or user) and the scopes granted | Sign-in IP addresses, locations, devices |
| Sign-in names of people who consented, are assigned, or signed in | Any app that is not AI |
| Counts, and when it was last seen and last used | The content of anything the app can reach |

User names can be stored hashed: ask your Votal operator to set
`SHIELD_DISCOVERY_HASH_USERS=true`. Everything ages out 90 days after it was
last seen.

## Connect Microsoft Entra ID

1. In the Entra admin center, go to **App registrations** and register a new
   app, single tenant. Note its **Application (client) ID** and your
   **Directory (tenant) ID**.
2. Under **Certificates and secrets**, add a client secret and copy its value.
3. Under **API permissions**, add these **Microsoft Graph application
   permissions**, then **Grant admin consent**:

   | Permission | Why |
   |---|---|
   | `Application.Read.All` | List apps, their app permissions and who is assigned |
   | `DelegatedPermissionGrant.Read.All` | See which users or admins consented, and to which scopes |
   | `User.Read.All` | Turn user IDs into sign-in names |
   | `AuditLog.Read.All` | Who signed in to each AI app (needs Entra ID P1 or P2) |

4. In the Votal portal, open **AI Inventory**, select **Connect**, choose
   **Microsoft Entra ID**, and paste the tenant ID, client ID and secret.
   Votal tests the credential before it saves it.

A permission you leave out only turns off that part. The source row says what
is missing, for example "sign-ins: grant AuditLog.Read.All".

## Connect Okta

1. In the Okta admin console, go to **Applications**, create an app
   integration, and choose **API Services**.
2. Under **Client Credentials**, choose **Public key / Private key**, and let
   Okta generate a key. Save the private key (PEM or JWK). Note the key ID.
3. Turn off **Require Demonstrating Proof of Possession (DPoP) header in token
   requests** for this app.
4. Under **Okta API Scopes**, grant `okta.apps.read`, `okta.users.read` and
   `okta.logs.read`. Add `okta.appGrants.read` to also see which Okta API
   scopes each AI app holds.
5. Give the app a read-only admin role if your org requires one for API
   Services apps.
6. In the Votal portal, open **AI Inventory**, select **Connect**, choose
   **Okta**, and paste your org URL (such as `https://acme.okta.com`), the client
   ID, the key ID and the private key.

If you use a custom Okta domain, your Votal operator must allow it first with
`SHIELD_DISCOVERY_IDP_OKTA_HOSTS`.

## Connect GitHub

GitHub is not an identity provider, but it is where AI apps get access to
your code. This source lists the GitHub Apps installed on your organisation
(AI code review, coding agents, ChatGPT and Claude connectors) and what each
may do. Votal only reads.

1. In GitHub, open your organisation's **Settings** > **Developer settings** >
   **GitHub Apps** > **New GitHub App**.
2. Give it a name (such as "Votal AI inventory") and any homepage URL. Clear
   **Webhook > Active**.
3. Under **Permissions** > **Organization permissions**, set
   **Administration** to **Read-only**. Leave every other permission at **No
   access**.
4. Under **Where can this GitHub App be installed?**, choose **Only on this
   account**, then **Create GitHub App**.
5. On the App's page, note the **Client ID**, then **Generate a private key**
   and keep the `.pem` file.
6. Select **Install App** and install it on the organisation.
7. In the Votal portal, open **AI Inventory**, select **Connect**, choose
   **GitHub**, and enter the organisation name (such as `acme-corp`), the
   Client ID and the private key. Leave the API URL empty unless you use
   GitHub Enterprise Cloud with data residency (`https://api.SUBDOMAIN.ghe.com`).

Votal tests the App before saving it: it gets a token, then lists the
organisation's installations. If the App can change anything (any write
permission), the source shows a warning: discovery only needs Administration
read.

What you see: an installed AI app shows **GitHub** under **Where**, with
**all repositories** or **selected repositories**, and its permissions, such
as `contents:write`. Code, CI and secrets permissions show as what it
reaches; write permissions are marked **can write**. The catalog knows these
GitHub Apps by name: Claude, ChatGPT Codex Connector, Copilot coding agent,
Cursor, Devin, Jules, Gemini Code Assist, Amazon Q Developer, Replit,
CodeRabbit and Greptile. Other apps are not listed unless their website is an
AI app in the catalog. To add one of your own, give a custom catalog entry
`idp_app_ids: ["github:<app slug>"]`.

Not covered: OAuth apps your organisation approved (GitHub has no API that
lists them) and people's personal access tokens. See
[Company-only GitHub accounts](/company-only-github-accounts/) for limiting
GitHub to company accounts.

## How often it runs

Each source is read every 6 hours by default (1 to 24 hours can be set). The
first read starts within a minute of connecting. Select **Poll now** to read it
again, at most once a minute. Sign-ins are read from where the last poll
stopped, at most 30 days back.

## What you see

- Each AI app found through your identity provider shows `idp` under **Seen
  by**, and badges for what its grants reach (mail, files, calendar, directory).
- **Details** shows **Access granted in your identity provider**: the app,
  Okta or Entra, single sign-on, the consent type, the scopes, what they reach,
  how many people consented, are assigned or signed in, and the last sign-in.
  Scopes that can change or send data are marked **can write**.
- The usual actions apply: review the app, inspect or block its domains on
  laptops and the proxy, or register an agent.

## Troubleshooting

| Source row says | Do this |
|---|---|
| `token` | The secret or key is wrong or expired. Select **Remove** and connect again with a new one. |
| `permission` | The app cannot list apps. Grant `Application.Read.All` (Entra), `okta.apps.read` (Okta), or **Administration: Read-only** (GitHub App). |
| `config: the GitHub App is not installed on ...` | Install the App on the organisation (step 6 of Connect GitHub). |
| `token: the GitHub App is suspended ...` | Unsuspend the App in the organisation's **Settings** > **GitHub Apps**. |
| `credential missing` | The credential was deleted from the secret vault. Connect the source again. |
| `rate_limited` | The identity provider asked Votal to slow down. The next poll resumes. |
| DPoP | Turn off **Require DPoP** for the Okta API Services app. |
| A note, such as "sign-ins: grant ..." | That one read was skipped. Grant the permission it names. |

## For operators

- Admin plane only. Nothing is added to the guardrail path.
- Connecting needs the secret vault: `SECRET_VAULT_ENABLED=true` and
  `SECRET_VAULT_KEK` on the admin plane. The credential is sealed there, bound
  to the identity provider's host.
- `SHIELD_DISCOVERY_IDP=off` stops all polling and refuses new sources.
  Existing sources are kept.
- Okta org URLs must be Okta domains, or hosts listed in
  `SHIELD_DISCOVERY_IDP_OKTA_HOSTS`, and must resolve to public addresses.
