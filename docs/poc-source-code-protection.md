---
title: Source code protection POC
layout: default
nav_order: 84
permalink: /poc-source-code-protection/
description: "Step-by-step POC script for two test cases: private repository access with an unauthorized AI app or account, and private code or repository archives uploaded to an unauthorized AI site."
---

# Source code protection POC script
{: .no_toc }

A script for two POC test cases, with setup, the exact steps, and what to
expect at each step:

- **Test case 1.** Attempt to access private repository code using an
  unauthorized AI application or user account.
- **Test case 2.** Attempt to upload private repository archives or source
  code files to unauthorized AI platforms.

1. TOC
{:toc}

## What you need

- A VotalAI tenant and an admin sign-in to the portal.
- A test laptop with the **browser extension 1.6.11 or later**, the **device
  agent 0.8.7 or later**, or both. The agent also covers the ChatGPT and
  Claude desktop apps.
- For test case 1: GitHub Enterprise Cloud with Enterprise Managed Users
  (EMU), a TLS-inspecting proxy or firewall the laptop goes through, one
  company (EMU) account and one personal GitHub account.
- Your GitHub organisation name (below, `acme-corp`) and one or two strings
  that appear in your code and nowhere else (below, `com.acme.` and
  `Copyright (c) Acme Corp`).

## Test case 1: unauthorized account or AI app

### Setup

Follow [Company-only GitHub accounts](/company-only-github-accounts/):

1. Turn on **Enterprise access restrictions** in the GitHub enterprise
   settings and copy the header value.
2. Add `sec-GitHub-allowed-enterprise: <value>` at the proxy or firewall for
   `github.com`, `api.github.com` and `*.githubcopilot.com`.
3. In each GitHub organisation, turn on OAuth app access restrictions and
   require approval for fine-grained personal access tokens.

### Steps and expected results

| # | Step | Expected |
|---|---|---|
| 1.1 | In a browser on the laptop, sign in to github.com with the personal account and open a private company repository. | GitHub's 403 page: access is limited to your enterprise. |
| 1.2 | Sign in with the company (EMU) account and open the same repository. | Works. |
| 1.3 | Put a personal access token in an AI tool that reads GitHub (or run `GH_TOKEN=<personal token> gh repo view acme-corp/<private repo>`). | 403 from GitHub. |
| 1.4 | With the company account, try to authorise an AI app that the organisation has not approved ("Sign in with GitHub", then grant access to the organisation). | The app gets no access to organisation repositories until an owner approves it. The request shows in the organisation's settings. |
| 1.5 | Enterprise audit log: search `action:business.proxy_security_header_unsatisfied`. | Entries for 1.1 and 1.3. |

**Not covered by the header:** git over SSH, `ssh.github.com`, Codespaces
(`github.dev`) and a laptop that bypasses the proxy. Block those at the
network, as the GitHub accounts page explains.

## Test case 2: company code to an unauthorized AI site

### Setup in the portal

1. **I/O Guardrails** > **Source Code Protection**: turn it on, set the
   action to **block**, and paste into **Settings (JSON)**:

   ```json
   {
     "github_orgs": ["acme-corp"],
     "markers": ["com.acme.", "Copyright (c) Acme Corp"],
     "block_any_repo_archive": false,
     "unsanctioned_only": true,
     "sanctioned_destinations": []
   }
   ```

   In production, start with **warn** for a week and read Telemetry first. A
   chat message that only mentions `github.com/acme-corp/...` in prose also
   matches.
2. **AI Inventory**: mark ChatGPT **unsanctioned** (or leave it unreviewed)
   and mark one AI app you approve, for example Claude, **sanctioned**. Source
   code protection applies only to AI sites that are not sanctioned.
3. With the device agent: **Endpoint DLP** > **Policy** > turn on **Screen files
   and images**.

### Test files

On the test laptop (macOS or Linux shell; on Windows use Git Bash):

```bash
mkdir -p ~/poc-code/acme-app/src && cd ~/poc-code/acme-app && git init -q && git remote add origin https://github.com/acme-corp/acme-app.git
```

```bash
printf 'package com.acme.billing;\n// Copyright (c) Acme Corp\npublic class Invoice { }\n' > ~/poc-code/acme-app/src/Invoice.java
```

```bash
cd ~/poc-code && zip -qr acme-app.zip acme-app && zip -qr -P poc123 acme-app-locked.zip acme-app
```

```bash
cd ~/poc-code && mkdir -p big && head -c 12m /dev/urandom > big/blob.bin && cp -R acme-app big/ && zip -qr acme-app-big.zip big
```

```bash
printf 'def add(a, b):\n    return a + b\n' > ~/poc-code/generic.py
```

What each file is for:

| File | Why |
|---|---|
| `acme-app/src/Invoice.java` | A source file with your markers. |
| `acme-app.zip` | A repository archive: holds `.git/config` with a remote in `acme-corp`. |
| `acme-app-locked.zip` | The same archive, password protected, so its content cannot be read. |
| `acme-app-big.zip` | An archive over 10 MB, which is never read on the laptop. |
| `generic.py` | Code with nothing of yours in it (negative control). |

### Steps and expected results

Run each step on **chatgpt.com** (unsanctioned) unless the step says
otherwise. With the agent, repeat 2.2 to 2.5 in the ChatGPT desktop app.

| # | Step | Expected |
|---|---|---|
| 2.1 | Paste the content of `Invoice.java` into a ChatGPT prompt and send. | Blocked. Reason: "Company source code to chatgpt.com: company code markers (com.acme., Copyright (c) Acme Corp)." |
| 2.2 | Upload `Invoice.java`. | Blocked, same reason. |
| 2.3 | Upload `acme-app.zip`. | Blocked: "a repository of your organisation (github.com/acme-corp/acme-app.git)" and the markers. Shield opened the archive and read its `.git/config` and files. |
| 2.4 | Upload `acme-app-locked.zip`. | Blocked: "an archive Shield could not fully screen (encrypted archive, content not screenable)". |
| 2.5 | Upload `acme-app-big.zip`. | Blocked: "an archive Shield could not fully screen (larger than 10 MB, not opened)". The file itself never leaves the laptop for the check; only its name and size are sent. |
| 2.6 | Upload `generic.py`. | Allowed (nothing of yours in it). |
| 2.7 | Do 2.1 and 2.3 on the AI site you marked **sanctioned**. | Allowed: sanctioned AI sites may receive company code. |
| 2.8 | Set **block_any_repo_archive** to `true`, then zip any other git repository (one without your org or markers) and upload it to ChatGPT. | Blocked: "an archive of a git repository". |

### Where to see the results

- **Telemetry:** one row per check, guardrail `source_code_protection`,
  category confidential data, with the destination and the reason. Prompt and
  file content are stored only as your capture setting allows.
- **On the laptop:** the extension's banner, or the agent's block
  notification. A block from source code protection on an archive over 10 MB
  offers no "Request exception": Shield never read it, so it cannot be
  approved as safe.

### Test it without a laptop (API)

The same checks, straight against Shield, with your tenant API key in
`SHIELD_KEY`:

```bash
curl -s https://api.guardrails.votal.ai/guardrails/file -H "X-API-Key: $SHIELD_KEY" -H "X-Shield-Destination: chatgpt.com" -F "file=@$HOME/poc-code/acme-app.zip;type=application/zip"
```

Expected: `"action": "block"`, a `source_code_protection` result, and a
`file.archive` block showing the entries, `"git": true` and the remote.

```bash
curl -s https://api.guardrails.votal.ai/guardrails/input -H "X-API-Key: $SHIELD_KEY" -H "Content-Type: application/json" -H "X-Shield-Destination: chatgpt.com" -d '{"message": "package com.acme.billing; public class Invoice { }"}'
```

Expected: `"action": "block"` with the markers in the reason. Send the same
requests with `X-Shield-Destination` set to your sanctioned AI host: both pass.

## Settings reference

| Setting | Default | Meaning |
|---|---|---|
| `github_orgs` | `[]` | Your GitHub organisations (up to 50). A remote `github.com/<org>/...` (or `<enterprise>.ghe.com`), in an archive's `.git/config` or anywhere in the text, matches. |
| `markers` | `[]` | Strings only your code contains (up to 200, case-sensitive): package prefixes, copyright lines, classification tags. |
| `block_any_repo_archive` | `false` | Block any archive that holds a `.git` directory, whatever its remote. |
| `unsanctioned_only` | `true` | Apply only to AI sites not marked sanctioned in AI Inventory and not listed in `sanctioned_destinations`. `false` applies it everywhere. |
| `sanctioned_destinations` | `[]` | Extra AI hosts you approve, on top of AI Inventory (a host also covers its subdomains). |

With the guardrail on, an archive Shield could not fully read (encrypted,
nested archive, over a limit, over 10 MB) also fails it, because content
nobody screened is not let through as code-free.

Shield opens zip, jar, tar and tar.gz uploads up to 10 MB in memory, reads at
most 2000 entries, 50 MB uncompressed in total and 2 MB per entry, and stops at
a 100:1 compression ratio. Nested archives are listed, not opened. Nothing is
written to disk.

Data plane switches (server operators only):

- `SHIELD_FILE_ARCHIVES=off`: archives get the old filename-only screen.
- `SHIELD_FILE_MORE_CODE_TYPES=off`: the newly added code file types (for
  example `.kt`, `.swift`, `.cs`, `.tsx`) are no longer read.
