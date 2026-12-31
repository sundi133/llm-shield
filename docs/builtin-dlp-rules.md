---
title: Built-in DLP rules
layout: default
nav_order: 79
permalink: /builtin-dlp-rules/
description: Ready-made rules that find API keys, passwords, national IDs, bank details, health records and other sensitive data in prompts and AI replies. Pick countries and industries, set each category to off, warn or block, and test a sample.
---

# Built-in DLP rules
{: .no_toc }

Shield ships with 399 ready-made rules for sensitive data. They run on the
server's CPU and call no AI model. You choose which ones are on, and whether a
match warns or blocks.
{: .fs-6 .fw-300 }

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## What the rules look for

| Category | Setting name | Rules | Examples |
|---|---|---|---|
| API keys and access tokens | `api_keys` | 91 | Cloud, code hosting, payment, chat and AI provider keys |
| Credentials, passwords and secrets | `credentials` | 46 | Private keys, database addresses with a password, `.env` files |
| Government and national IDs | `government_ids` | 68 | ID, tax and passport numbers for 54 countries |
| Personal information | `personal` | 40 | Date of birth, home address, employee number, CV |
| Banking and financial | `banking` | 32 | Account numbers, card security codes, payslips, tax forms |
| Health | `health` | 22 | Medical record numbers, diagnoses, prescriptions, lab results |
| Source code and IP | `source_code` | 20 | Proprietary file headers, private repositories, database dumps |
| Confidential documents | `confidential` | 20 | Document markings, board papers, merger plans, price floors |
| Exfiltration and transfers | `exfiltration` | 30 | Long contact lists, uploads to file sharing sites |
| AI and prompt data leakage | `ai_leakage` | 30 | Requests for hidden instructions or other people's chats |

See [every rule by name](/builtin-dlp-rules-list/).

Where a country publishes how its check digit works, the rule verifies the
number, not only its shape.

Card numbers, IBAN, US routing numbers, SWIFT codes and US Social Security
numbers have their own check. See
[Built-in financial detectors](/builtin-financial-detectors/).

## Turn the rules on

1. In the portal, open **Policies > Built-in DLP Rules**.
2. Turn on **Prompts** (typed prompts and text from uploaded files), **AI
   replies**, or both.
3. Add your countries and industries. A rule for one country runs only when you
   add that country.
4. Set each category to **Off**, **Warn** or **Block**. If its rules need a country you have
   not added, the page says so under the category and lets you add one there.
5. Press **Save Changes** in the bar at the top. New requests use the settings within two minutes.

Start with **Warn**. A warning lets the message through and records the match,
so you can see in **Activity > Telemetry** what a rule finds in your own
traffic before you block anything.

We suggest **Block** for the first eight categories once you have looked at
their matches. We suggest **Warn** only for the last two: they judge wording,
so an ordinary question can match.

### Change one rule

Open a category and pick a setting for the rule. Use the search box and the
settings filter to find it. A rule's own
setting wins over its category, and it runs even if you have not added its
country.

### Test a sample

Paste a made-up sample at the bottom of the page and press **Test**. The page
lists every rule that matches, also rules that are off, and uses the settings
on screen even if you have not saved them. The sample is not stored.

## New and existing workspaces

- **New workspaces** start with API keys and credentials set to **Warn**, for
  prompts and replies. Nothing is blocked until you choose it.
- **Existing workspaces** do not change. Every rule is off until you turn it on.

## Teams

If you use [team policies](/team-policies/), a team can make a rule stricter
than the global setting, never weaker. For example, a team can block what the
whole company only warns about.

## When a prompt is blocked

The user sees the names of the rules that matched. If your workspace lets
people ask for an exception, they can request one as for any other policy. An
approved exception covers only the rules it names.

## What is recorded

Telemetry shows the rule's name, its category and the action. The result of
the check never contains the matched value.

## Use the API

Send your key in `X-API-Key`. Saving needs a key or a sign-in that may change
the configuration.

| Request | What it does |
|---|---|
| `GET /v1/tenant/me/dlp-rules` | Lists the rules and your settings. Filters: `category`, `country`, `industry`, `q`, `limit`, `offset` |
| `PUT /v1/tenant/me/dlp-rules` | Saves your settings and replaces the old ones |
| `POST /v1/tenant/me/dlp-rules/test` | Says which rules match `{"text": "..."}` |

A body for `PUT`:

```json
{
  "stages": {"input": true, "output": false},
  "settings": {
    "countries": ["IN", "GB"],
    "industries": ["banking"],
    "categories": {"api_keys": "block", "government_ids": "warn"},
    "rules": {"in-pan": "block"}
  }
}
```

`input` means prompts and uploaded text. `output` means AI replies.

## Settings for your own servers

| Setting | Default | What it does |
|---|---|---|
| `SHIELD_DLP_RULES` | on | `off` stops the check for every workspace |
| `SHIELD_DLP_RULES_DEFAULT` | on | `off` stops new workspaces from starting with the two categories on |
| `SHIELD_DLP_RULES_BUDGET_MS` | `25` | The most time, in milliseconds, the check may take for one message of up to 16,384 characters. The limit then rises steadily to four times this at 65,536 characters (100 ms by default), and is never over one second |

If the time runs out, the message passes this check and the result says
`timeout: true`. To block instead when a blocking rule did not finish, set
`SHIELD_CUSTOM_POLICY_FAIL_OPEN=0`.

New rules arrive with a new Shield version. Your settings stay as they are, and
a new rule in a category follows that category's setting.

## Limits

- A rule needs a fixed prefix or a word beside the value. A name, an address or
  an account number with no label is not found. Use
  [a custom policy](/sigma-policies/) for text that only a person or a model
  could judge.
- The rules warn or block. They do not mask the value.
- We do not publish an accuracy figure, because it depends on your traffic.
  Use **Warn** to measure it.
