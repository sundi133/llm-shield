---
title: "Spec: Check custom policies in small groups"
layout: default
nav_exclude: true
permalink: /specs/grouped-policy-checks/
description: "One model call screens up to five custom policies, and only a possible violation is checked alone. Off by default."
---

# Spec: Check custom policies in small groups

**Status: approved with groups of 5, off by default. Built and measured (section 9).**

One change from the approved draft: a group can only **clear** a policy. Every "yes" is
checked again with the one-policy call. The first eval showed why, see section 9.

## 1. Problem & outcome

Every enabled natural-language policy is one model call per message, and each call sends
the whole message and the same instructions again. A message checked against 10 policies
costs 10 calls.

With `SHIELD_CUSTOM_POLICY_GROUP_SIZE=5`, one call screens up to 5 policies, and the groups
run at the same time. A clean message against 10 policies needs 2 calls instead of 10. A
possible violation needs one more call, today's check for that policy.

**Success:** on the comparison set, groups miss no violation that single calls find, raise
no more than one extra false alarm per 100 checks, and are not slower at the median.

**Non-goals**

- One call for all policies, whatever their number.
- Joining the other checks (attack detection, topic, role policies) into these calls.
- Choosing groups by topic, or a setting per customer.
- Sigma rules. They use no model.

### Which group size

Input tokens per message for 10 policies, counted on Shield's real prompt with short answers
and a policy of about 50 tokens. These are the estimates the size was chosen from.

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
sooner for most of the models it tested. Neither tested Shield's prompt or model, so
section 9 measures it.

## 2. Plane & latency contract

Data plane, on the guard path (`/guardrails/*`). `cap/mint` and `tools/call` do not change.

- A clean message takes one round, as today, with fewer calls waiting for a model slot.
- A message with a possible violation takes two rounds, one after the other.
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
The model answers yes or no for each, and yes when unsure.

```
1,no
2,yes
3,no
```

Only a clear `no` clears a policy. A yes, a missing line or an unclear one goes to the
one-policy check, which gives the verdict, the reason and the confidence.

**Result:** the response keeps its shape, and `details` gains `model_calls`.

## 5. Security & backward compatibility

- **Off by default.** With the setting unset the prompt and the calls are the same as today.
  To go back, remove it.
- Every block, warning and redaction comes from the same one-policy check as today, so
  thresholds, actions, reasons, scopes and exceptions are unchanged. What a group can get
  wrong is clearing a policy it should not.
- A policy's wording can now affect its neighbours in the same call. They all belong to the
  same customer, and policy text stays inside its own numbered block.
- A message that sways the model's answer could now affect up to 5 policies instead of one.
  The attack check stays a separate call, and the comparison set includes such a message.

## 6. Packaging & deploy

No new dependency, module or image change. Rebuild the data plane image. Documented in
`docs/policy-lifecycle.md`. `Dockerfile.admin` is not affected.

## 7. Failure modes & edge cases

| Case | What happens |
|---|---|
| A yes, or a line that is missing, unreadable, cut off or answered two ways | That policy is checked alone, once |
| The group's call fails | Its policies are checked one by one, once |
| Still no answer | Counted as an error; `SHIELD_CUSTOM_POLICY_FAIL_OPEN` decides, as today |
| An error that has no message, such as a refused connection | Counted as an error. Before this change it read as a pass, with groups or without |
| A policy is missing a field | Only that policy gets an error |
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

- A grouped check gives the same result as single checks on violations, reason included.

**Measurement:** `scripts/compare_policy_groups.py` runs the real input check on 72 invented
messages against 10 policies, 720 checks a pass: clean messages, one violation, several at
once, a violation inside a long message, policies that resemble each other, Hindi and
Hinglish, and a message that tries to steer the answer. Each size also runs with the
policies in the opposite order. `--file` takes a customer's own policies and messages.

Full suite green in a clean venv, and CI passes.

## 9. Results

Run on 2026-12-31 with `qwen/qwen3.5-9b` through OpenRouter, against the same labels.

**First design: the group gives the verdict.** It missed nothing, but raised 9 false alarms
at 5 per call against 2 for single calls, in 360 checks. When the policy a message really
violated was in another group, the model picked a related one from its own. Five wordings
did not fix it, so the design changed to screening with a confirmation.

**Built design: the group screens, a possible violation is checked alone** (720 checks):

| | 1 per call (today) | 5 per call | 5, order reversed |
|---|---|---|---|
| Missed violations | 0 | 0 | 0 |
| False alarms | 2 | 2 | 2 |
| Verdicts that differ from today | | 0 | 0 |
| Model calls | 720 | 195 | 192 |
| Calls per clean message | 10 | 2 | 2 |
| Input tokens, clean messages | 125,610 | 36,750 (71% less) | 37,106 |
| Input tokens, all messages | 273,300 | 98,830 (64% less) | 97,723 |
| Output tokens, all messages | 10,323 | 3,830 (63% less) | 3,812 |
| Time, clean message, median | 1,029 ms | 403 ms | 506 ms |
| Time, slowest tenth of all messages | 1,296 ms | 1,585 ms | 1,558 ms |

10 per call was also run: nothing missed, 1.0 calls per clean message and 26,233 input tokens
on clean messages (79% less). It is not the default advice, because one call then decides
for every policy at once and the extra saving is small.

**Limits.** Invented messages, one model, one provider and one day. 43 violations with none
missed cannot prove that none ever will be. Times include the network from a laptop. Half
the messages here are violations; real traffic has far fewer, so it saves closer to the
clean figures. Compare on your own policies before turning it on.

Short single answers (`SHIELD_CUSTOM_POLICY_ANSWER=short`) were measured in the same
session: nothing missed, but 8 false alarms against 2 in 360 checks. Grouping saves more
tokens without that, so prefer it and leave the answer setting at `full`.

## 10. Tasks

1. The setting, grouping, prompt, answer reading and the confirmation, for input and output,
   with tests and docs. Off by default. Done.
2. The comparison script and a run on a real model. Done.

Turning it on is a separate decision.
