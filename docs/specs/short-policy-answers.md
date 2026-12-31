---
title: "Spec: Shorter answers for custom policies"
layout: default
nav_exclude: true
permalink: /specs/short-policy-answers/
description: "The guardrail model gives a reason only when a custom policy is violated, which cuts output tokens on every clean message."
---

# Spec: Shorter answers for custom policies

**Status: built, off by default, waiting for a run on a real model.**

## 1. Problem & outcome

Each natural-language policy is one model call per message. The model answers
`false,0.90,none,no policy violation found` even when the message is clean, and most
messages are. Output tokens cost more than input tokens and are written one at a time,
so they also take time.

With `SHIELD_CUSTOM_POLICY_ANSWER=short` a clean answer is `false,0.90`. A violation
still has its type and a reason, now under 12 words.

**Non-goals:** one call for several policies, and the other checks. Most of those already
answer with a verdict only. The role policy check also writes a reason and can follow.

## 2. Plane & latency contract

Data plane, on the guard path (`/guardrails/*`). It changes prompt text only and adds no
call. `cap/mint` and `tools/call` do not change.

## 3. Interface

| `SHIELD_CUSTOM_POLICY_ANSWER` | Result |
|---|---|
| unset, `full` or anything else | Today's prompt, byte for byte |
| `short` | A reason only for a violation |

Read on every call. No new key, endpoint, dependency or image change.

## 4. Risks

- The verdict is the first thing the model writes in both formats, so the reason never
  influenced it. The new wording still could, so it stays off until it is measured.
- A message shown for a clean check has no reason. Blocks and warnings keep theirs.
- A shorter reason also reaches the redaction step for output policies.

## 5. Test plan

- `full` and unset give the same prompt as before, in both layouts and both stages.
- Short answers are read correctly, also with extra spaces, quotes or labels.
- `scripts/compare_policy_answers.py` asks a real model both ways and lists the output
  tokens, the time and every verdict that differs. Turn `short` on only when it
  misses no violation that `full` finds.
