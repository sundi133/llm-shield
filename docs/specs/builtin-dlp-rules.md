---
title: "Spec: Built-in DLP rules"
layout: default
nav_exclude: true
permalink: /specs/builtin-dlp-rules/
description: "399 tested data protection rules that ship with Shield, stored once, run on CPU without a model, and switched on by category, country and industry."
---

# Spec: Built-in DLP rules

**Status: approved 2026-12-31, with the three recommendations in section 10. All seven tasks are built.**

## 1. Problem & outcome

Shield has 16 ready-made rules for sensitive data: 10 general and 6 for India. A customer
who wants wider coverage has to write rules by hand or pay for a model call per policy.

**Outcome.** Shield ships about 340 rules in 10 categories. An admin picks countries and
industries, sees which rules are on, and sets each category or rule to **off**, **warn** or
**block**. Rules run on CPU and call no model.

| Category | Asked for | Target | What the rules look for | Suggested action |
|---|---|---|---|---|
| API keys and access tokens | 40 to 60 | 60 | Provider tokens with a fixed prefix or shape | Block |
| Credentials, passwords, secrets | 40 to 60 | 40 | Private keys, connection strings, password assignments, cloud config files | Block |
| Government and national IDs | 30 to 50 | 50 | ID numbers for about 35 countries, beside the ID's name | Warn, block after review |
| Personal information | 40 to 60 | 40 | Labelled fields: date of birth, address, phone, vehicle, employee and student numbers | Warn |
| Banking and financial | 30 to 50 | 30 | Account and branch codes by country, UPI, loan, KYC, payroll and tax records | Warn, block after review |
| Health | 20 to 30 | 20 | Medical record and insurance numbers, diagnosis and medicine codes beside patient fields | Warn |
| Source code and IP | 20 to 30 | 20 | Licence and confidentiality headers, private package and repository settings | Warn |
| Confidential documents | 20 to 30 | 20 | Document markings, board, merger, legal and pricing labels | Warn |
| Exfiltration and transfers | 30 to 50 | 30 | Bulk records, encoded blocks, uploads to file sharing and webhook sites | Warn only |
| AI and prompt data leakage | 30 to 50 | 30 | Requests for hidden instructions, stored data, or other people's data | Warn only |
| **Total** | **300 to 470** | **340** | | |

**Changed 2026-12-31:** every rule in the first eight categories suggests **block**, also where
the table says warn. The admin's setting still decides, and nothing is on by default.

**Shipped: 399 rules.** 91, 46, 68, 40, 32, 22, 20, 20, 30 and 30, in the order of the table.

**The number is a target, not a promise.** A rule ships only if it passes section 8. If a
category yields fewer good rules, it ships with fewer.

**What rules cannot do**
- Judge meaning. The last two categories catch known wording only, so they add to the
  model checks and never replace them.
- Find a name, an address or confidential text that has no label.

**Non-goals**
- Masking the matched text. Version 1 has off, warn and block.
- Tool calls, `cap/mint` and the device agent's own code. The agent gets these rules
  through `/guardrails/input`, as it does today.
- Card numbers, IBAN, US routing numbers, SWIFT, US SSN. The `sensitive_identifiers` check
  already verifies these. The portal lists it beside the rules.
- Changing or removing a customer's own Sigma policies.

## 2. Plane & latency contract

- **Data plane:** one new CPU check. **Admin plane:** the catalog, the settings and the page.
- **Touches the guard path** (`/guardrails/*` and the chat proxies that use the same
  checks). `cap/mint` and `tools/call` do not change.
- **Limit with every rule on: 5 ms at p95 for 2 KB and 20 ms at p95 for 64 KB**, on
  a laptop. A CI machine needed 24 to 32 ms for 64 KB, so a test holds it to 50 ms there.
  With the check off, the cost is zero.
- **Cut-off:** 25 ms up to 16K characters, then rising to 100 ms at 64K, so that a slow
  server still judges a long message in full (changed 2026-12-31, approved). Blocking rules
  are judged first.

First timing, with 470 made-up rules in the current engine on a busy laptop:

| Rules | 2 KB, p50 / p95 | 64 KB, p50 / p95 |
|---|---|---|
| Each has a fixed word or prefix | 2.9 / 4.6 ms | 3.1 / 4.5 ms |
| No fixed word | 4.6 / 17.8 ms | 16.6 / 17.1 ms |

So **every rule must contain a fixed word or prefix**, which lets the engine skip it at
once. A rule reads only the text near its fixed words, so a long message costs little more
than a short one. The engine also hashes each rule on every request; the built-in set is compiled once
at start instead.

## 3. Data model

**Rules** are files in the image: `core/dlp_rules/packs/<category>.yml`, in the same Sigma
format as today. Extra fields sit under `votal`:

| Field | Example | Meaning |
|---|---|---|
| `category` | `government_ids` | One of the 10 categories |
| `countries` | `[IN]` | Empty means everywhere |
| `industries` | `[banking]` | Empty means all |
| `stages` | `[input, output]` | Prompts, replies or both |
| `checksum` | `{selection: number, validator: verhoeff}` | The number must also pass this check |
| `window` | `400` (the default) | How far from a fixed word the rule reads, in characters. A test checks that it covers the pattern |
| `tests` | `match`, `no_match` | Samples run in CI |

`checksum` reuses `core/dlp/validators.py`. Plain Sigma has no checksum, so it works only
for built-in rules.

**Customer settings** live in the tenant record, `tenant:{tenant_id}`, under
`input_guardrails.builtin_dlp` and `output_guardrails.builtin_dlp`:

```json
{"enabled": true, "action": "warn",
 "settings": {"countries": ["IN"], "industries": ["banking"],
              "categories": {"api_keys": "block", "government_ids": "warn"},
              "rules": {"<rule id>": "off"}}}
```

- One name serves both stages. The request config says whether it is a prompt or a reply.
- A single rule set to warn or block runs without its country being picked.
- No rule text is copied into the record. Copying 470 rules would add about 620 KB to it.
- A rule's own setting wins, then its category's. A rule that is not set is off.
- Rule ids never change. A removed rule's id is ignored.
- No new Redis key and no TTL. Changes appear in the existing policy version history.
- Tenant comes from the API key, as for every other guardrail setting.

## 4. API / interface

Mounted with the existing tenant router on both planes. Auth is `X-API-Key` or a portal
session.

| Method and path | Does |
|---|---|
| `GET /v1/tenant/me/dlp-rules` | The catalog and this customer's setting for each rule. Filters: `category`, `country`, `industry`, `q`, `limit`, `offset` |
| `PUT /v1/tenant/me/dlp-rules` | Saves `{"stages": {"input", "output"}, "settings"}`: where the rules run, and one settings block for both. 422 for an unknown category, country, action or rule id |
| `POST /v1/tenant/me/dlp-rules/test` | Runs sample text, up to 20,000 characters, and returns the rules that match, also those that are off. Takes unsaved settings. Stores nothing |

**Verdict.** One result named `builtin_dlp` with the strictest action among the matches. Its
details list rule ids, titles and categories: every rule that blocks, because an approved
exception releases only the rules it names, and warnings up to 20 in all. **The matched value is never
returned or stored.**

**Portal.** A **Built-in DLP rules** page under data policies: pick countries and
industries, set each category, open a category to change single rules, and test a sample.

## 5. Security & backward compatibility

- **Existing customers:** nothing changes until an admin turns rules on.
- **New customers:** API keys and credentials start as **warn**. A warn is recorded and the
  message goes through. This covers sign-up and workspaces an operator creates, for prompts
  and replies. Settings sent by whoever creates the workspace are kept.
  `SHIELD_DLP_RULES_DEFAULT=off` stops this for a whole install.
- `SHIELD_DLP_RULES=off` turns the check off everywhere.
- Writes need the same permission as other guardrail settings (`require_config_write`).
- **Teams** can only make a customer's settings stricter, never weaker. `core/policy_scopes.py`
  locks unknown settings to the global value, so it needs a merge step for this one: the
  team's settings are kept beside the global ones and the stricter wins for each rule.
- **Exceptions.** A message that an approved exception would release still gets every other
  check first, as with `SHIELD_SIGMA_FIRST`.
- Monitor mode records matches and blocks nothing.
- All samples are invented. Secret-shaped samples are stored as templates and built in
  memory during tests, so the public repository holds no key-shaped text.

## 6. Packaging & deploy

- New package `core/dlp_rules/`. The data plane images copy all of `core/`.
  **`Dockerfile.admin` needs `COPY core/dlp_rules/ core/dlp_rules/`** in the same pull request.
- No new dependency.
- Register `builtin_dlp` in `config/default.yaml` (off), the portal's guardrail list,
  `storage/telemetry_rows.py` and `storage/guardrail_metrics.py`.
- Rebuild both images. New rules arrive with a new image, on-prem included.
- Settings: `SHIELD_DLP_RULES`, `SHIELD_DLP_RULES_DEFAULT`, `SHIELD_DLP_RULES_BUDGET_MS`
  (default 25, four times that for 64K characters).

## 7. Failure modes & edge cases

| Case | Result |
|---|---|
| Time budget runs out | The message passes this check, with `timeout: true` in the details and a log line. With `SHIELD_CUSTOM_POLICY_FAIL_OPEN=0` it blocks if a block rule did not run |
| A rule file is missing or broken | That category is not loaded, the page says so, and the server still starts. CI fails first |
| Empty message | Passes |
| Very large message | The existing input size limits and the time budget apply |
| Redis is down | Same as other settings: the cached copy is used |
| A customer already imported the same rule | Both report it. The stricter action wins |
| Two admins save at once | The last save wins, and both are in the version history |

## 8. Test plan (Definition of Done)

**For every rule**
- At least 3 samples that must match and 3 near misses that must not.
- No match on a shared set of at least 300 ordinary messages, including code, logs, order
  numbers, dates and phone numbers.
- Has a fixed word or prefix, a unique id, a category and valid country codes.
- A rule suggested as **block** also needs a fixed prefix, a checksum, or the name of the
  thing beside it.

**For the check**
- Each setting level: off, warn, block, category, single rule, country, industry.
- Off gives the same calls and verdicts as before. No model call when on.
- The matched value never appears in the reply, telemetry or logs.
- Team merge, exceptions, monitor mode, timeout and a broken file.
- The latency limits in section 2.
- `tests/test_admin_dockerfile_imports.py`, the full suite in a clean environment, and CI.

These tests show that rules behave as written. They do not measure how often rules match
real customer traffic, so we quote no accuracy figure. Warn mode gives that answer.

## 9. Tasks

1. **The check itself**: loader, settings, checksum, registration, limits, with 14 of the
   16 existing sensitive data rules. US SSN and card numbers stay out, as section 1 says.
2. **API keys and credentials**: 137 rules with the 8 from task 1 (91 and 46), against a
   target of 100.
3. **Government IDs, personal and banking**: 140 rules with the 5 from task 1 (68, 40 and
   32), for 54 countries. IDs with a public check digit rule are verified.
4. **Portal page and API.**
5. **Health, source code and confidential documents**: 61 rules (22, 20 and 19 more).
6. **Exfiltration and AI leakage**: 60 rules. They suggest warn only, because they judge
   wording, not data. 20 of the AI rules look at prompts only and 8 at replies only.
7. **Defaults for new customers, and customer docs** (`docs/builtin-dlp-rules.md`).

Task 1 is one pull request. Tasks 2 to 7 are one commit each in a second one, as asked.

## 10. Decisions, approved as recommended

1. **What starts on for new customers?** Recommended: API keys and credentials only, as
   warn. The rest starts when the admin picks a country or industry.
2. **What about the "Add ready-made rules" button for India?** It is built and not released.
   Recommended: remove it and move its 6 rules here, so there is one place for built-in
   rules.
3. **Is about 340 the right first target?** Recommended: yes. Add more only where warn mode
   shows a gap.
