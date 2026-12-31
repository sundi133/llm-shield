---
title: Policy Lifecycle (Monitor → Enforce)
layout: default
nav_order: 6
permalink: /policy-lifecycle/
description: Start from an industry template, run it in monitor mode to see what would block, then flip to enforce — the safe way to ship a guardrail policy.
---

# Policy Lifecycle — Templates, Monitor, Enforce
{: .no_toc }

The safe path to a live guardrail policy, for security and platform operators.
You never have to author a policy from a blank page, and you never have to flip a
brand-new policy straight to "block" in production and hope.
{: .fs-6 .fw-300 }

<details open markdown="block">
<summary>Table of contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## The three moves

1. **Start from a template** — pick an industry preset instead of an empty config.
2. **Run in monitor mode** — the policy evaluates every request and records what it
   *would* block, but does not block anything. Review it against real traffic.
3. **Flip to enforce** — once the would-block list looks right, the same policy starts
   blocking. One field changes; nothing else moves.

All endpoints below are admin routes — send your admin key as `X-Admin-Key`.

---

## Step 1 — Pick a template

```bash
curl -s http://SHIELD/v1/admin/policy-templates -H "X-Admin-Key: $ADMIN_KEY"
```

```json
{ "templates": [
  { "id": "general",            "name": "General Baseline",                 "recommended_mode": "monitor", ... },
  { "id": "healthcare",         "name": "Healthcare (HIPAA)",               "recommended_mode": "monitor", ... },
  { "id": "financial_services", "name": "Financial Services (PCI DSS / SOX)","recommended_mode": "monitor", ... }
]}
```

Inspect the full guardrail set before applying:

```bash
curl -s http://SHIELD/v1/admin/policy-templates/healthcare -H "X-Admin-Key: $ADMIN_KEY"
```

---

## Step 2 — Apply it (lands in monitor mode)

```bash
curl -s -X POST http://SHIELD/v1/admin/tenants/acme/apply-template \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"template_id": "healthcare"}'
```

```json
{
  "status": "applied",
  "tenant_id": "acme",
  "template_id": "healthcare",
  "policy_mode": "monitor",
  "input_guardrail_count": 5,
  "output_guardrail_count": 4,
  "note": "Policy is in MONITOR mode — it records what would block but does not enforce. Review, then PUT policy-mode 'enforce'."
}
```

The template replaces the tenant's input/output guardrails and sets `policy_mode: monitor`
(its recommended mode). Traffic is **not** affected yet.

> Want to apply but go straight to enforcing? Pass `{"template_id": "...", "mode": "enforce"}`.

---

## Step 3 — Watch what *would* block

In monitor mode, every decision still runs. A request that the policy *would* block
comes back allowed, but tagged so you (and your SIEM) can see it:

**Tool / agent check** (`POST /v1/shield/tool/check`) and **input check**
(`POST /guardrails/input`) both return:

```json
{
  "allowed": true,
  "action": "monitor",
  "would_block": ["toxicity", "pii_detection"],
  "guardrail_results": [
    { "guardrail": "toxicity", "passed": false, "action": "block", "enforced": false, ... }
  ]
}
```

- `action: "monitor"` — a would-be block was suppressed (vs `"block"` when enforcing).
- `would_block` — exactly which guardrails would have fired. This is your review list.
- `enforced: false` on a result — that finding was observed, not acted on.

These flow into the audit log and SIEM events too, so you can review in the telemetry
dashboard or your own tooling: *"what would this policy have blocked over the last day?"*

Check the current mode any time:

```bash
curl -s http://SHIELD/v1/admin/tenants/acme/policy-mode -H "X-Admin-Key: $ADMIN_KEY"
# {"tenant_id": "acme", "policy_mode": "monitor"}
```

---

## Step 4 — Flip to enforce

When the would-block list looks right — no surprising false positives — enforce it:

```bash
curl -s -X PUT http://SHIELD/v1/admin/tenants/acme/policy-mode \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"mode": "enforce"}'
```

Now the same policy blocks: `allowed: false`, `action: "block"`. Nothing about the
guardrails changed — only whether their findings are enforced. You can flip back to
`monitor` at any time with the same endpoint.

Every apply and every mode flip is written to the admin audit log
(`apply_policy_template`, `set_policy_mode`) with the actor and timestamp.

---

## Mental model

| | Monitor (dry-run) | Enforce |
|---|---|---|
| Guardrails evaluate | yes | yes |
| Findings recorded / audited | yes | yes |
| Request actually blocked | **no** | yes (on `block`) |
| Top-level `action` on a would-be block | `monitor` | `block` |
| `would_block` list populated | yes | yes |

**Safety guarantee.** Enforce mode is the original behavior, untouched — the monitor
logic only ever *relaxes* a decision, and only for a tenant that explicitly opted into
`monitor`. A tenant with no `policy_mode` set enforces, exactly as before.

---

## Notes

- **Propagation.** Tenant config is cached per process (short TTL), so a mode flip can
  take a few seconds to take effect on every worker.
- **`warn` / `log` are unchanged.** Monitor mode only suppresses *blocks*. Guardrails
  set to `warn` or `log` behave identically in both modes.
- **Per-guardrail monitor** (running only *some* guardrails in dry-run while others
  enforce) is a natural extension of `resolve_mode()` in `core/policy_mode.py` — not
  wired yet.
- **Managed admin credentials need the scope.** A managed credential (`shadm_...`)
  issued with an explicit scope needs `tenants:write` on the tenant to apply a
  template or change its mode, and `tenants:read` to read the mode or the template
  catalog. The root `SHIELD_ADMIN_KEY`, SSO operators and credentials issued without
  a scope are unaffected. Before this check, any managed credential could switch any
  tenant to monitor mode. If a scoped credential now gets 403 here, issue one with
  `tenants:write` for the tenants it manages (`POST /v1/admin/credentials`) and
  revoke the old one; a credential's scope cannot be edited in place.

## Seeing which policies a message broke

When a message breaks several policies, its row on the portal's Telemetry tab
names all of them, most serious first. The row shows two, and **Details** shows
every one with its action. Searching for a policy's name finds each row where it
was broken, not only those where it was the most serious.

This covers your own policies, Sigma policies and the built-in data rules. Each
row keeps up to 20 policies: the name, the id and the action, never the reason or
the matched text. Laptop rows that don't store the prompt name the policies too.
Rows written before this was added show the most serious policy only, and a
renamed policy keeps its old name on old rows.

**`SHIELD_TELEMETRY_POLICY_NAMES`** (default `on`) on the guardrail server: set it
to `off` to stop storing the list.

## Tuning a custom policy that missed

A custom policy that returns `"violations": 0` is not always a clean scan. The
`custom_policy_input` / `custom_policy_output` response carries two extra fields
whenever they apply:

| Field | Meaning | What to do |
|---|---|---|
| `suppressed_by_threshold` | The model DID flag the content, but below the confidence threshold (`0.8` for every policy, see `SHIELD_CUSTOM_POLICY_THRESHOLD` below), so it was not acted on. Each entry has the policy, the confidence, and the threshold it missed. | Sharpen the policy's `prompt` so the model commits. |
| `errors` | The policy could not be evaluated at all (LLM error, unparseable verdict). `policies_evaluated` drops below `policies_checked`. | Investigate the upstream. These are NOT passes. |

Long, multi-topic messages are the common cause of a low-confidence miss: the
evaluator is told to scan every sentence rather than summarise the message, but
a violating clause buried in a long unrelated request still scores lower than
the same clause on its own. Watch `suppressed_by_threshold` before assuming a
policy simply does not fire.

**`SHIELD_CUSTOM_POLICY_FAIL_OPEN`** (default `1`) controls what happens to a
policy that failed to evaluate. The default lets it pass, which is the historic
behavior. Set it to `0` when your custom policies are the control rather than
defense in depth, and an unevaluated policy will block instead.

**`SHIELD_CUSTOM_POLICY_THRESHOLD`** (default `0.8`) is the confidence a
custom policy verdict must reach to count, the same for every policy. A
policy's stored `confidence_threshold` is ignored, and the portal no longer
offers a per-policy slider. This replaced per-policy thresholds after a policy
saved at `1.0` never fired: the evaluator reports `0.99` on a clear hit, so
every detection was suppressed. Set a number from `0.5` to `1.0` to use that
value for every policy, or `policy` to go back to each policy's own threshold.
An out-of-range or unreadable value means `0.8`. Read on every call, so it
takes effect without a restart.

**Migration:** a policy saved above `0.8` now fires on verdicts between `0.8`
and its old threshold, and one saved below `0.8` now needs `0.8`. If you tuned
thresholds on purpose, set `SHIELD_CUSTOM_POLICY_THRESHOLD=policy` on the
guardrail server before upgrading.

**`SHIELD_CUSTOM_POLICY_PROMPT_LAYOUT`** (default `cached`) sets how each
policy's prompt is laid out. Every enabled natural-language policy is one
model call on the same text, sent at the same time. `cached` puts the text
first and the policy last, so a model server with prefix caching (vLLM with
`--enable-prefix-caching`, as Shield starts it, or a hosted API that caches
prefixes) reads the text once per request instead of once per policy. The
answer format is the same, and a request that contains the text end marker
can't close the text early. Read on every call, so it takes effect without a
restart.

**Upgrading:** earlier releases put the policy first. If a policy's verdicts
change after upgrading, set `SHIELD_CUSTOM_POLICY_PROMPT_LAYOUT=legacy` to get
the original prompt back exactly, and tell us which policy and text.

**`SHIELD_CUSTOM_POLICY_ANSWER`** (default `full`) sets how much the model writes
back for each natural-language policy. `short` asks for a reason only when the
policy is violated, which saves output tokens on every clean message. Verdicts
are read the same way. Before you turn it on, compare both on your own model and
policies with `scripts/compare_policy_answers.py`. Read on every call.
In our own eval `short` missed nothing but raised more false alarms than `full`
(8 against 2 in 360 checks), so prefer grouping, below, to save tokens.

**`SHIELD_CUSTOM_POLICY_GROUP_SIZE`** (default `1`, at most `10`) lets one model
call screen several natural-language policies. Start with `5`. The grouped call
can only clear a policy: each possible violation is checked again with that
policy's own call, so blocks, reasons and thresholds are the same as today. A
clean message against 10 policies then needs 2 model calls instead of 10. A
message with a possible violation needs one more round, which adds time.
Policies that read earlier turns are grouped only with each other. The response
details show `model_calls`. Compare on your own model and policies first with
`scripts/compare_policy_groups.py`. Read on every call.

**Policies that could not be checked:** an error without a message, such as a
refused connection to the model, now counts as an error like any other. It used
to be reported as a pass, also with `SHIELD_CUSTOM_POLICY_FAIL_OPEN=0`.

### A `redact` policy on output returns redacted text

When an output policy's action is `redact`, the guardrail makes one extra model
call to reproduce the response with only the violating spans replaced by
`[REDACTED]`, and the gateway, the OpenAI-compatible route, and agent chat
return that text instead of the original. The response carries
`redacted_text` and `redacted: true`. If the model cannot produce a usable
redaction (nothing returned, text unchanged, cut off, or the call failed) the
response is withheld with `action: block` and `redaction_failed` naming the
reason. A redaction is never silently replaced by the original.

Before this change a `redact` verdict returned the original response under a
`redact` label. Tenants who relied on that for detection only should set the
policy action to `warn`. **`SHIELD_CHAT_REDACTION=off`** restores the old
verdict-only behavior for rollback; it is not a supported mode.

The same rule holds for `pii_leakage` with `auto_redact: true`, which now writes
its masked text to `redacted_text` (it used to write `redacted_output`, which
nothing read).

## Where to next

- [Guardrails Catalog]({{ "/guardrails/" | relative_url }}) — what each guardrail in a template does
- [Agentic Integration Guide]({{ "/agentic-integration-guide/" | relative_url }}) — tool RBAC and data policies
- [Developer Quickstart]({{ "/dev-quickstart/" | relative_url }}) — protect an agent in three steps
