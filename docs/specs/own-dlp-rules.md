---
title: "Spec: Add your own DLP rule"
layout: default
nav_exclude: true
permalink: /specs/own-dlp-rules/
description: "A form on the Built-in DLP Rules page where a customer types words or an example of a number, and Shield writes the rule."
---

# Spec: Add your own DLP rule

**Status: approved with the recommendations in section 10. Tasks 1 to 3 are built.**

## 1. Problem & outcome

A customer can already write a data rule as a Sigma policy, but on another page
(Input & Output Guardrails) and in YAML with regular expressions. The Built-in DLP Rules
page does not mention it. An admin who wants to stop a project name or a customer number
from leaving has to learn a rule language first.

**Outcome.** The Built-in DLP Rules page has a card, **Your own rules**. An admin picks one
of two kinds, tests it and saves it. No YAML and no regular expressions.

| Kind | The admin types | Shield finds |
|---|---|---|
| **Words** | `Project Falcon`, `Project Neptune` | Any of them as whole words, in any letter case and with any spacing |
| **Number or code** | One example: `ACME-20417733` | `ACME-` and then any 8 digits, not as part of a longer code |

**Done when** an admin who has never seen Sigma adds a rule of each kind, sees it match a
sample before saving, and a real prompt is blocked with the rule's name.

**Non-goals**
- A new rule engine. A rule from the form is an ordinary Sigma custom policy.
- Rules about meaning. The card links to **+ Custom Policy**, where a natural language
  policy does that.
- Masking the matched text. Built-in rules do not mask either.
- Check digits, file fingerprints, and uploading long word lists.
- Rules for one team. **+ Custom Policy** in a team's view already does that.

## 2. Plane & latency contract

- **Admin plane and data plane:** new endpoints beside `/v1/tenant/me/dlp-rules`, in a router
  both already mount. The page is on the admin plane.
- **No new code on the guard path** (`/guardrails/*`, the chat proxies). `cap/mint` and
  `tools/call` do not change. The rules run in the existing Sigma pass of
  `custom_policy_input` and `custom_policy_output`, within its limits: 100 enabled rules per
  stage, 250 ms per rule and 500 ms for all.
- **Measured on a laptop with 100 rules of the kinds the form writes** (median of 15 runs):

| 100 rules | 2 KB | 64 KB |
|---|---|---|
| 20 words each | 1.0 ms | 6.7 ms |
| A code with fixed letters | 0.9 ms | 7.9 ms |
| Digits only, with a second word that is common | 1.3 ms | 10.4 ms |

A customer with no rules of their own pays nothing.

## 3. Data model

No new Redis key. A rule is stored where every custom policy is, in the tenant's config:
`{stage}_guardrails.custom_policy_{stage}.settings.policies[]`, with `format: "sigma"`.

- **One rule in the form is one policy per stage**, because a policy has one stage. A rule for
  prompts and replies is two policies with the same form ID.
- **What the admin typed** is kept inside the stored rule, so the form can open it again:

```yaml
title: Acme customer number
logsource: {product: votal, service: shield, category: llm_input}
votal:
  form: {id: 5f0c2a, kind: code, example: ACME-20417733, letters: fixed, also: []}
detection:
  code:
    message|re|i: '(?<![A-Za-z0-9])ACME\-\d{8}(?![A-Za-z0-9])'
  condition: code
level: high
```

- The Sigma loader keeps a top-level field it does not know, such as `votal`, and matching
  ignores it. Checked with the current code.
- **If someone edits the YAML by hand**, the form no longer describes the rule. On each read
  Shield builds the rule again from `votal.form` and compares. When they differ, the card says
  **Edited as a Sigma rule** and links to the policy instead of opening the form.
- Tenant scope: the tenant comes from the key or the session, as for every `/me` route.

### How the rule is built

- **Words:** 1 to 50 entries of 2 to 80 characters. Special characters are taken literally.
  Whole words only, in any script.
- **Number or code:** an example of 4 to 64 characters. Each run of digits becomes "this many
  digits". Letters stay as typed, or become "any letters" when the admin ticks **Letters
  change too**. Other characters stay as typed. The form shows the result in words:
  *ACME- and then 8 digits*.
- **Also mentions (optional, for a code):** up to 10 words. The rule matches only when the
  message contains one of them, anywhere.
- **A code with no fixed letters must have "Also mentions".** Without it, "8 digits" would
  match dates, phone numbers and order numbers. The form says so.

## 4. API / interface

All under `/v1/tenant/me/dlp-rules/own`, with `X-API-Key` or a portal session, on both planes.

| Request | What it does |
|---|---|
| `GET /own` | Lists the rules made with the form, one entry per form ID |
| `POST /own` | Creates one. `201` with the entry |
| `PUT /own/{id}` | Replaces one, for both stages at once |
| `DELETE /own/{id}` | Deletes it from both stages |
| `POST /own/test` | Builds the rule and runs it on a sample. Stores nothing |

```json
{
  "name": "Acme customer number",
  "kind": "code",
  "example": "ACME-20417733",
  "letters": "fixed",
  "also": [],
  "stages": {"input": true, "output": false},
  "action": "warn"
}
```

`kind: "words"` has `words: [...]` instead of `example`, `letters` and `also`. An entry adds
`id`, `enabled`, `summary` (the rule in words), `edited` and the policy ID per stage. `action`
is `warn` or `block`. Off is `enabled: false`.

- Wrong input: `422` with every problem in one list, as the page already shows.
- No free slot: `409` naming the stage that is full. Unknown ID: `404`.
- **Both stages are written in one save** (`set_tenant_policies`), so a rule is never half
  saved.
- `POST /v1/tenant/me/dlp-rules/test` also runs the saved rules of this kind, in a new field
  `own_matches`. The fields it has today do not change.

### The page

A card between **Rules** and **Test a sample**, built from the page's existing pieces:

- A list: name, what it finds in words, Prompts / AI replies, Off / Warn / Block, Edit, Delete.
- **+ Add your own rule** opens the form in the card: name, kind, the words or the example, the
  rule in words as they type, where to check, the action, a sample, **Test** and **Save rule**.
- Under the name: *People see this name when a prompt is blocked. Do not put the secret in it.*
- A line under the list: *Need a rule about meaning, or a full pattern?* with a link to Input &
  Output Guardrails.
- If the custom policy check is switched off for a stage, the card says that the rules do not
  run and links to the switch.

## 5. Security & backward compatibility

- **Additive.** Nothing is on by default and no existing policy changes.
- Create, change and delete need `require_config_write`, are audited, and appear in version
  history. Viewers see the list with read-only controls.
- **The admin never supplies a pattern.** Every character typed is escaped and every repeat
  has a fixed length, so a rule cannot stall or match more than the form says.
- A customer's words can themselves be confidential. They are stored in the config like any
  policy, but the audit entry this API writes records only the name, kind, stages, action and
  number of words. The sample is not stored or logged.
- A block names the rule. It does not show the words or the matched text.
- Exceptions and monitor mode work as for any custom policy.
- `SHIELD_DLP_RULES=off` stops the built-in rules only. Own rules are custom policies and keep
  running. The page says so when that setting is off.

## 6. Packaging & deploy

- New `core/dlp_rules/own.py`. `Dockerfile.admin` already copies the `core/dlp_rules/` folder
  and `api/routes_dlp_rules.py`, so it needs no change.
- No new dependency, environment setting or migration.
- Rebuild both images. On-prem gets it with the next image and needs nothing else.

## 7. Failure modes & edge cases

| Case | Result |
|---|---|
| Empty or too many words | `422`. Duplicates are dropped |
| A word of 2 letters | Allowed, with a note that it may match often |
| An example with no digits, and letters fixed | `422`: use Words instead |
| An example with no fixed letters and no "Also mentions" | `422` that says why |
| The example matches a built-in rule for a real key or ID | A note: use a made-up example with the same shape |
| Punctuation, accents, Hindi or other scripts | Matched as typed |
| The limit of 100 is reached in one stage | `409`, and neither stage is saved |
| A rule edited or deleted on the other page | Shown as edited, or gone from the list. A rule left in one stage is listed for that stage |
| Two admins save at the same time | The last save wins, as for all custom policies today |
| Redis is down | The save returns an error and the form keeps what was typed. Matching is unchanged |
| A rule runs out of time | An evaluation error: `SHIELD_CUSTOM_POLICY_FAIL_OPEN` decides, and the message passes by default |

## 8. Test plan (Definition of Done)

- **Building:** each kind matches its example, other values of the same shape, and any letter
  case. It does not match a longer code, a longer word, or a different shape. The words shown
  to the admin agree with the rule.
- **Escaping:** every special character of a regular expression, typed as a word and in an
  example, matches only itself.
- **Speed:** 100 rules on 64 KB of repeated near matches stay within the stage's time limit.
- **API:** create, list, change and delete for one stage and for both, one save per change,
  every row of section 7, no write for a viewer, no words or sample in this API's audit entry,
  and another tenant's rule is `404`.
- **Enforcement:** a prompt through `/guardrails/input` and a reply through
  `/guardrails/output` are warned and blocked with the rule's name.
- **Round trip:** export, import and open in the form again. A hand-edited rule shows as edited.
- **Page:** its code runs in Node for the form's messages, and it is checked in a browser at
  phone and desktop width, light and dark.
- Full suite green in a clean venv, and CI passes.

## 9. Tasks

1. **Rules and API.** `core/dlp_rules/own.py`, the five endpoints, `own_matches`, tests.
2. **Page.** The card, the form and the links, with tests.
3. **Docs.** A section in `docs/builtin-dlp-rules.md` and a link from `docs/sigma-policies.md`.

Each task can be reviewed alone. They can go in one pull request, as tasks 2 to 7 of the
built-in rules did.

## 10. Questions

1. **What does a new rule do until the admin chooses?** Recommended: **Warn**, as everywhere
   else on the page. The admin sees matches first and then switches to Block.
2. **How is it saved?** Recommended: its own **Save rule** button, at once. The page's Save
   Changes bar stays for the built-in rules, so an unsaved change there is not saved by accident.
3. **Is Words plus Number or code enough to start with?** Recommended: yes. Word lists from a
   file and check digits can follow if customers ask.
