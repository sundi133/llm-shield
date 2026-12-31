---
title: "Spec: Telemetry names every policy a message broke"
layout: default
nav_exclude: true
permalink: /specs/telemetry-policy-tags/
description: "Each Telemetry row stores and shows every policy that was violated, with its action, instead of only the most serious one."
---

# Spec: Telemetry names every policy a message broke

**Status: approved 2026-12-31 with the recommendations in section 10. Both tasks are built.**

## 1. Problem & outcome

One guardrail, `custom_policy_input`, checks all of a customer's own policies. When a message
breaks two of them, its Telemetry row says "2 custom input policy violation(s). Worst: ..."
and names only one. The API response lists them all, but the row does not keep the list.

- An administrator can't see which other policies were broken.
- Searching for a policy's name misses the rows where it was not the most serious one, and
  every row that only warned.
- On laptops that don't store prompt text, the guardrail message is left out because it can
  quote the prompt. The policy name goes with it, so the row names no policy at all.

**Success:** every row lists all violated policies with their action, as tags, and a search
for a policy's name finds them. No prompt text is added to any row.

**Non-goals**

- Counts, charts or filters per policy. The stored list makes them possible later.
- Filling in rows that were written before this change.
- Policies the model flagged below the confidence threshold. They did not count.
- Changes to verdicts, or to the names in the "triggered guardrails" list that existing
  reports and exports use.
- Claude Code, Codex and Copilot rows. They already record the policy names.

## 2. Plane & latency contract

Both planes. The data plane writes the list, the admin plane reads and shows it.

On the guard path, but only in the log entry that `/guardrails/*` already writes: it copies a
few short strings from a result already in memory. No model call, Redis call or wait is added.
`cap/mint` does not change.

## 3. Data model

No new key, table or column. Each guardrail entry that failed gets one more field, in the
`input_guardrails` and `output_guardrails` lists of the existing row:

```json
{"guardrail": "custom_policy_input", "passed": false, "action": "block", "message": "...",
 "policies": [
   {"id": "p7", "name": "No customer records", "action": "block"},
   {"id": "p1", "name": "No tax advice", "action": "warn"}
 ]}
```

- Most serious first, at most 20. Names are cut at 200 characters and ids at 100. When there
  are more, `policies_total` holds the real number.
- Only the id, name and action. **Never** the reason, the message or matched text.
- Left out when there is nothing to list, so clean rows don't grow. A usual row grows by about
  100 bytes a policy.
- The row belongs to the same customer as today, with the same retention. In ClickHouse it is
  part of the `metadata` column, so no migration is needed.

## 4. API / interface

**Writing.** One helper builds the list from a result's `violation_details`, with
`primary_violation` as the fallback. Every place that writes these entries uses it: the input,
file, output and tool-output checks, the gateway (normal and streamed), agent chat, and the
extension's reply and copy checks.

Custom policies, Sigma policies and the built-in data rules all fill in `violation_details`,
so all three are covered. One gap to close: output policies don't put an `action` in that
list today. It is added, as input policies already do.

**Reading.** `GET /v1/tenant/me/telemetry` returns `policies` inside each guardrail entry. No
new parameter. The search field `q` also looks in these names, in both the Redis and the
ClickHouse reader.

**Portal, Telemetry tab**

- Under the message: up to two tags with the policy names, then "+3 more". Red for block,
  amber for warn and redact, in the existing pill style.
- In Details, under the guardrail: every policy with its action.
- Older rows have no list and look as they do today.
- The search box hint becomes "message, policy, tool, block reason, agent".

## 5. Security & backward compatibility

- Additive. Existing fields keep their names and values. A reader that ignores unknown fields
  is not affected.
- **Laptop privacy:** policy names are the customer's own configuration, not prompt text, so
  they are stored even when the prompt is not. The reason stays left out, because the model
  wrote it and it can quote the prompt. Privacy docs that list what is stored get one line.
- Names are written by administrators and shown to them, so they are escaped in the page.
- Row access does not change: the same signed-in roles and tenant keys as today.
- **On by default**, because it adds only names the administrator chose.
  `SHIELD_TELEMETRY_POLICY_NAMES=off` stops storing them.

## 6. Packaging & deploy

No new dependency. The helper is a small pure module used by the data plane. The
portal's search uses it too, so it is in `Dockerfile.admin`. Rebuild
both images. They can be updated in either order: an old portal ignores the list, and a new
portal shows older rows as before.

## 7. Failure modes & edge cases

| Case | What happens |
|---|---|
| A result has no list, or an unexpected shape | The entry is written as today, without `policies` |
| The helper fails | Same. Logging never affects the verdict |
| A policy has no name | Its id is shown |
| A policy was renamed later | The row keeps the name it had then; the id still matches |
| Two policies share a name | Both are listed, told apart by id |
| Over 20 violated policies | 20 are kept, and the total is shown |
| Monitor mode | Listed with the action it has in the result. The page shows a block as "would block", in blue |
| Browser reply and copy checks | The customer's setting for that check decides what happens, so no policy shows a stricter action than that |
| An approved exception let the message through | The row lists what the final result still reports |

## 8. Test plan

- Helper: custom, Sigma and built-in rules; order; limits; missing and wrong shapes; and that
  a reason or matched text never gets in.
- Every place in section 4 writes the list. A test fails if a new place writes guardrail
  entries without the helper.
- Laptop rows that don't store text contain the policy names and none of the prompt's words.
- Grouped policy checks on and off give the same list.
- Search finds a policy that was not the most serious one, with the same rows from Redis and
  ClickHouse. CI did not run that comparison against a real ClickHouse; now it does.
- `off` gives today's rows exactly. `Dockerfile.admin` import test stays green.
- Browser check of the Telemetry tab: one policy, several, more than two, a name with HTML in
  it, an old row, phone width, light and dark.
- Full suite green in a clean venv, and CI passes.

## 9. Tasks

1. The helper, all writers, the output `action`, the setting, and the tests.
2. Search in both readers, the tags in the portal, and docs.

Both fit in one PR.

## 10. Decisions (approved)

| Question | Decision |
|---|---|
| Store policy names on laptop rows that don't keep the prompt | Yes, names only |
| Default | On, with an off switch |
| Tags on the row, or only in Details | Both, two on the row |
