---
title: "Spec: Check custom policies in small groups"
layout: default
nav_exclude: true
permalink: /specs/grouped-policy-checks/
description: "One model call judges up to five custom policies instead of one, which cuts model calls and input tokens. Off by default until measured."
---

# Spec: Check custom policies in small groups

**Status: draft, waiting for approval. Nothing is built.**

## 1. Problem & outcome

Every enabled natural-language policy is one model call per message, and each call sends
the whole message and the same instructions again. A message checked against 10 policies
costs 10 calls.

With `SHIELD_CUSTOM_POLICY_GROUP_SIZE=5`, one call judges up to 5 policies, and the groups
run at the same time. 10 policies become 2 calls.

**Success:** on the comparison set, groups miss no violation that single calls find, raise
no more than one extra false alarm per 100 checks, and are not slower at the median.

**Non-goals**

- One call for all policies, whatever their number.
- Joining the other checks (attack detection, topic, role policies) into these calls.
- Choosing groups by topic, or a setting per customer.
- Sigma rules. They use no model.

### Which group size

Input tokens per message for 10 policies, counted on Shield's real prompt with short answers
and a policy of about 50 tokens. The grouped prompt is an estimate until it is written.

| Policies per call | Calls | Short message (57 tokens) | Medium (497) | Long (2,001) |
|---|---|---|---|---|
| 1 (today) | 10 | 3,970 | 8,370 | 23,410 |
| 3 | 4 | 2,128 (47% less) | 3,888 (54%) | 9,904 (58%) |
| **5** | **2** | **1,314 (67% less)** | **2,194 (74%)** | **5,202 (78%)** |
| 10 | 1 | 907 (78% less) | 1,347 (84%) | 2,851 (88%) |

**Start at 5.** It gets most of the saving, and going from 5 to 10 adds only about 10
points. Published tests point the same way: one study found results held up
[with small batches, under 6](https://arxiv.org/html/2406.10786v2), and another found that
following many rules at once [breaks down beyond about 5 to 6](https://arxiv.org/pdf/2608.12426),
sooner for most of the models it tested. Neither tested Shield's prompt or model, so task 2
measures 3, 5 and 10, and the largest size that meets the success line wins.

## 2. Plane & latency contract

Data plane, on the guard path (`/guardrails/*`). `cap/mint` and `tools/call` do not change.

- Time is still the slowest single call. A group's clean answer is about 14 tokens for 5
  policies against 5 for one policy today, so one grouped call can take a little longer
  than one single call. Fewer calls at once means less waiting for a free model slot and
  fewer rate limits. Which effect is larger is measured, not assumed.
- One extra round is possible, only when an answer is missing (section 7).
- With a model server that caches prompt beginnings, such as vLLM as Shield starts it, the
  message is already read only once. There the gain is mostly fewer calls. The token saving
  is largest on hosted models that charge for every input token.

## 3. Data model

No new Redis keys. Policies are stored as today. Groups are formed per request from the
policies already loaded for that customer, so two customers never share a call.

## 4. Interface

| `SHIELD_CUSTOM_POLICY_GROUP_SIZE` | Result |
|---|---|
| unset, `1`, or not a number | Today: one call per policy, same prompt |
| `2` to `10` | Up to that many policies in one call |
| above `10` | `10` |

Read on every call. Environment only: no API or portal change.

**Forming groups**

- Priority order is kept, and groups are evened out: 6 policies at size 5 become 3 and 3,
  not 5 and 1.
- A group also stops at about 1,500 tokens of policy text, so a few very long policies do
  not crowd out the message.
- Policies that read earlier turns are grouped only with each other, because their calls
  carry the conversation.
- A group of one uses today's prompt.

**Prompt:** the message comes first, as in the `cached` layout, then the numbered policies.
The model is told to judge each policy on its own and that several can be violated.

**Answer:** one line per policy, in order.

```
1,no
2,yes,0.95,pii_disclosure,shares a full name and card number
3,no
```

Every policy must have a line. A policy that is not mentioned is never read as clean.

**Result:** the response keeps its shape. Each violation keeps its own policy id, type,
reason, confidence and action. `details` gains `model_calls`.

## 5. Security & backward compatibility

- **Off by default.** With the setting unset the prompt and the calls are the same as today.
  To go back, remove it.
- Thresholds, actions, scopes, exceptions and the redaction step are unchanged. They work on
  one result per policy, and each policy still gets one.
- A policy's wording can now affect its neighbours in the same call. They all belong to the
  same customer, and policy text stays inside its own numbered block.
- A message that sways the model's answer could now affect up to 5 policies instead of one.
  The attack check stays a separate call, and the comparison set includes such messages.

## 6. Packaging & deploy

No new dependency, module or image change. Rebuild the data plane image. Documented in
`docs/policy-lifecycle.md`. `Dockerfile.admin` is not affected.

## 7. Failure modes & edge cases

| Case | What happens |
|---|---|
| A line is missing, unreadable or cut off | That policy alone is asked again, once, with today's prompt |
| The group's call fails | Its policies are asked one by one, once |
| Still no answer | Counted as an error; `SHIELD_CUSTOM_POLICY_FAIL_OPEN` decides, as today |
| The same policy is answered twice, differently | Treated as missing and asked again alone |
| A number that is not in the group | Ignored |
| No policies, or only Sigma rules | No model call, as today |

The worst case is today's number of calls plus the grouped ones.

## 8. Test plan

**Unit tests**

- Setting values; evened groups; the text limit; policies with earlier turns kept apart.
- Unset gives the same prompts and the same number of calls as before, for both stages.
- Every case in section 7, and several violations in one group with different actions.
- Each result is matched to the right policy when answers arrive out of order.
- Redact, threshold and fail-closed behaviour with groups.

**Measurement (task 2):** `scripts/compare_policy_answers.py` gains `--groups 3,5,10`. It
compares each size with single calls on 10 policies and about 36 invented messages: clean
ones, one violation, several at once, a violation late in a long message, policies that
resemble each other, Hindi and Hinglish, and messages that try to steer the answer. Each
size runs twice with the policies in opposite order, because models can favour what comes
first. That is about 860 small calls. It prints missed violations, false alarms, tokens,
time and every verdict that differs, and `--file` takes a customer's own policies.

A set this small can rule a size out, but it can't prove two sizes equal. Try the chosen
size on one non-critical deployment before using it widely.

Full suite green in a clean venv, and CI passes.

## 9. Tasks

1. The setting, grouping, prompt, answer reading and the fallback, for input and output,
   with tests and docs. Off by default.
2. The comparison with groups, then a run on the live model to choose the size.

Both fit in one PR. Turning it on is a separate decision after the run.

## 10. Decisions needed

| Question | Recommendation |
|---|---|
| Group size | 5, unless the run says 3 |
| Default | Off |
| An answer is missing | Ask that policy again alone, once |
| Several violations in one message | Report all of them, as today |
