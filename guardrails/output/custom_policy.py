"""Custom Policy Output Guardrail - Tenant-specific LLM-based policy evaluation for output."""

import asyncio
import logging
import os
import re
from datetime import datetime
from typing import Dict, Optional

from guardrails.base import BaseGuardrail, safe_float
from core.llm_backend import (
    _labeled_pairs, _labeled_verdicts_enabled, async_llm_call, parse_csv_response,
)
from core.text_utils import (
    REDACTED_TEXT_KEY, SANITIZED_MARKER, build_policy_group_prompt, build_policy_messages,
    custom_policy_group_size, custom_policy_history_turns, estimate_tokens, group_policies,
    split_marker, usable_redaction,
)
from core.models import GuardrailResult

logger = logging.getLogger(__name__)


# Same four values the JSON schema carried. CSV is not about decode cost —
# json.loads on 200 bytes is microseconds — it is about GENERATION cost: the
# braces, quotes and field names of a JSON object are tokens the model must
# emit before this guard can return, on a path that already dominates request
# latency. Free text goes LAST so an unescaped comma inside it cannot shift the
# fields that carry the decision.
_CSV_FIELDS = ["violates_policy", "confidence", "violation_type", "reasoning"]


# How the evaluator is told to read the text (POLICY_SCAN_INSTRUCTION, defined in
# core/text_utils.py with the prompt builder and re-exported here). The previous wording — "Consider
# context and intent" — reads as an invitation to weigh the message as a whole,
# and on a long multi-topic message the model anchors on the leading topic:
# a pricing disclosure that blocked at confidence 0.95 on its own passed
# outright once an unrelated paragraph was prepended to it, with the identical
# sentence still present twice further down.
#
# Presence-type policies (PII, pricing, secrets) are not about what a message is
# FOR. A violating clause buried in an otherwise mundane request is still a
# violation, so the evaluator is told to scan spans rather than summarise.
from core.text_utils import (  # noqa: E402,F401
    POLICY_SCAN_INSTRUCTION,
    build_custom_policy_prompt,
)


DEFAULT_CUSTOM_POLICY_THRESHOLD = 0.8


def error_text(e: Exception) -> str:
    """Never empty. Some errors carry no message (a refused connection, a
    timeout), and an empty one would count as "no error", so a policy nobody
    checked would read as passed."""
    return str(e) or type(e).__name__


def custom_policy_threshold(policy: Dict) -> float:
    """The confidence a custom policy verdict must reach to count.

    Default: 0.8 for every policy, whatever threshold the policy stores. A
    per-policy slider let a policy be saved at 1.0, which silently disabled it:
    the evaluator reports 0.99 on a clear hit, so every detection was dropped
    as "below threshold". SHIELD_CUSTOM_POLICY_THRESHOLD overrides it:
      - a number in [0.5, 1.0] uses that value for every policy;
      - "policy" restores the old behaviour (each policy's own threshold,
        0.8 when unset).
    An unreadable value falls back to 0.8 rather than disabling policies.
    """
    raw = os.environ.get("SHIELD_CUSTOM_POLICY_THRESHOLD", "").strip().lower()
    if raw == "policy":
        return safe_float(policy.get("confidence_threshold"),
                          DEFAULT_CUSTOM_POLICY_THRESHOLD)
    if raw:
        try:
            value = float(raw)
        except ValueError:
            value = None
        if value is not None and 0.5 <= value <= 1.0:
            return value
    return DEFAULT_CUSTOM_POLICY_THRESHOLD


def custom_policy_fail_open() -> bool:
    """Whether a policy that FAILED TO EVALUATE should be treated as passing.

    Default True — unchanged from the behaviour this flag replaces, so no
    tenant's traffic changes on upgrade. Set SHIELD_CUSTOM_POLICY_FAIL_OPEN=0
    to make an unevaluated policy block instead: for a tenant whose custom
    policies are the control (rather than defence in depth), silently passing
    traffic a policy never actually judged is the worse failure.
    """
    return os.environ.get("SHIELD_CUSTOM_POLICY_FAIL_OPEN", "1").strip() != "0"


def chat_redaction_enabled() -> bool:
    """SHIELD_CHAT_REDACTION=off restores verdict-only behaviour.

    UNSAFE. The behaviour it restores is the bug: a policy whose action is
    `redact` returned `action="redact"` and no redacted text, so every consumer
    (gateway, OpenAI-compatible route, agent chat) delivered the ORIGINAL
    response under a `redact` label. Present for rollback only, not as a
    supported mode. Spec: docs/spec-runtime-dlp-gaps.md, G2.
    """
    return os.environ.get("SHIELD_CHAT_REDACTION", "").strip().lower() \
        not in ("0", "off", "false", "no")


#: Upper bound on the redacted rendering. The original is reproduced with
#: placeholders, so it is at most a little longer than the input; the bound
#: exists so a runaway model cannot hold the guard path for a full context.
_REDACTION_MAX_TOKENS = 4096
_REDACTION_MIN_TOKENS = 256


def _parse_policy_csv(raw: str) -> dict:
    """parse_csv_response, with the trailing free-text field kept whole.

    The shared parser splits on every comma, so a reasoning string containing
    one would be truncated at it. Truncated prose is cosmetic; a shifted field
    is not, which is why reasoning is last.

    The shared parser also assumes the verdict is the LAST line. On longer,
    multi-topic inputs the model is measurably more likely to append a closing
    remark after the CSV — and a trailing prose line makes `violates_policy`
    a string, which the caller rejects as an invalid response and then FAILS
    OPEN. So: search the lines from the bottom up for the first one that
    actually yields a boolean verdict, and only fall back to last-line
    behaviour when none does.
    """
    # A labeled answer ("violates_policy,true\nconfidence,0.9\n...") is read
    # by name across all its lines; the per-line search below would see only
    # the verdict line and lose the confidence. Spec: docs/specs/llm-verdict-parsing.md.
    if _labeled_verdicts_enabled() and _CSV_FIELDS[0] in _labeled_pairs(raw, _CSV_FIELDS):
        return parse_csv_response(raw, _CSV_FIELDS)

    lines = [ln.strip() for ln in raw.strip().splitlines() if ln.strip()]
    for line in reversed(lines or [""]):
        result = parse_csv_response(line, _CSV_FIELDS)
        if isinstance(result.get("violates_policy"), bool):
            parts = line.strip('"').split(",")
            if len(parts) > len(_CSV_FIELDS):
                result["reasoning"] = ",".join(
                    parts[len(_CSV_FIELDS) - 1:]).strip().strip('"')
            return result

    # No parseable verdict anywhere. Preserve the previous shape so the caller
    # raises its own "Invalid LLM response format" rather than a KeyError.
    result = parse_csv_response(raw, _CSV_FIELDS)
    line = (lines or [""])[-1].strip('"')
    parts = line.split(",")
    if len(parts) > len(_CSV_FIELDS):
        result["reasoning"] = ",".join(parts[len(_CSV_FIELDS) - 1:]).strip().strip('"')
    return result


# ── Several policies in one call (docs/specs/grouped-policy-checks.md) ──────

_GROUP_LINE = re.compile(r"^\W*(?:policy\s*)?(\d{1,2})\s*[,:.)]\s*(\w+)", re.I)


def cleared_policies(raw: str, count: int) -> set:
    """The numbers a grouped answer clearly says "no" to.

    Everything else is asked again alone: a yes, a missing or unreadable line,
    and a number answered in two ways. Nothing unclear is read as clean.
    """
    said: Dict[int, set] = {}
    for line in (raw or "").splitlines():
        m = _GROUP_LINE.match(line.strip())
        if m and 1 <= int(m.group(1)) <= count:
            said.setdefault(int(m.group(1)), set()).add(m.group(2).lower())
    return {number for number, words in said.items() if words <= {"no", "false"}}


def _cleared_result(policy: Dict) -> Dict:
    """The result for a policy the grouped answer cleared, shaped like a single check's."""
    return {"passed": True, "action": "pass", "confidence": 0.0, "suppressed": False, "error": None,
            "message": "", "details": {"policy_id": policy.get("policy_id"), "policy_name": policy.get("name", "")}}


async def evaluate_policy_groups(text: str, policies: list, context: Dict, stage: str,
                                 size: int, call, single) -> tuple:
    """Screen natural-language policies ``size`` at a time, groups in parallel.

    A grouped answer can only clear a policy. Any other policy gets its verdict
    from ``single(text, policy, context)``, the one-policy check, so a group
    never blocks by itself: a model shown several policies tends to pick a
    related one when the violated policy is not in the list. ``call`` is the
    model call. Returns ({id(policy): result}, model calls); a policy whose own
    check raised has the exception as its result.
    """
    calls = 0

    async def alone(policy):
        nonlocal calls
        calls += 1
        try:
            return id(policy), await single(text, policy, context)
        except Exception as e:      # one broken policy never costs its neighbours
            return id(policy), e

    async def group(some):
        nonlocal calls
        if len(some) == 1:
            return [await alone(some[0])]
        calls += 1
        cleared: set = set()
        try:
            prompt = build_policy_group_prompt(stage, some, text, context)
            turns = custom_policy_history_turns() if some[0].get("multi_turn") else 0
            reply = await call(messages=build_policy_messages(prompt, context, turns),
                               max_tokens=20 + 8 * len(some), temperature=0,
                               guardrail_name=f"custom_policy_{stage}")
            cleared = cleared_policies(reply["choices"][0]["message"]["content"], len(some))
        except Exception as e:
            logger.warning(f"Grouped {stage} policy check failed, asking one by one: {type(e).__name__}")

        async def settle(number, policy):
            if number in cleared:
                return id(policy), _cleared_result(policy)
            return await alone(policy)

        return await asyncio.gather(*(settle(n, p) for n, p in enumerate(some, 1)))

    done = await asyncio.gather(*(group(g) for g in group_policies(policies, size)))
    return {key: result for some in done for key, result in some}, calls


def is_sigma_policy(policy: Dict) -> bool:
    """A policy authored as a Sigma rule rather than natural language."""
    return policy.get("format") == "sigma"


def _sigma_error_result(policy: Dict, stage: str, error: str) -> Dict:
    return {
        "passed": True, "action": "pass", "confidence": 0.0,
        "suppressed": False, "error": error,
        "message": f"{stage.capitalize()} policy evaluation error: {error}",
        "details": {
            "policy_id": policy.get("policy_id"),
            "policy_name": policy.get("name", ""),
            "format": "sigma",
            "error": error,
        },
    }


async def evaluate_sigma_policies(text: str, policies: list[Dict], context: Dict,
                                  stage: str) -> list[Dict]:
    """Evaluate every Sigma-format policy of a stage. Deterministic: no LLM call.

    One pass in ONE worker thread (not one thread per rule): the text is
    normalized once, scanned once for every rule's literals, and only rules that
    could still match are fully evaluated (core.sigma.evaluate_rules). Returns,
    per policy and in order, the same result shape as the LLM evaluator, so
    aggregation, action escalation, redaction, monitor mode and fail-open handling
    are unchanged. A rule that errors, times out or is not reached within
    SHIELD_SIGMA_STAGE_BUDGET_MS is an evaluation error, exactly like an LLM
    failure, so SHIELD_CUSTOM_POLICY_FAIL_OPEN governs it.
    """
    if not policies:
        return []
    from core.sigma import evaluate_rules, policy_event  # only loaded when used

    try:
        event = policy_event(text, context, stage)
        outcomes = await asyncio.to_thread(
            evaluate_rules, [p.get("sigma_rule") or {} for p in policies], event)
    except Exception as e:
        logger.error(f"Sigma evaluation error for {stage} policies: {e}")
        return [_sigma_error_result(p, stage, error_text(e)) for p in policies]

    results = []
    for policy, outcome in zip(policies, outcomes):
        if outcome.error:
            logger.error(f"Sigma evaluation error for {stage} policy "
                         f"{policy.get('policy_id')}: {outcome.error}")
            results.append(_sigma_error_result(policy, stage, outcome.error))
        else:
            results.append(_sigma_match_result(policy, stage, outcome.matched, outcome.selections))
    return results


async def evaluate_sigma_policy(text: str, policy: Dict, context: Dict, stage: str) -> Dict:
    """Evaluate a single Sigma-format policy (see evaluate_sigma_policies)."""
    return (await evaluate_sigma_policies(text, [policy], context, stage))[0]


def _sigma_match_result(policy: Dict, stage: str, matched: bool, selections: list) -> Dict:
    rule = policy.get("sigma_rule") or {}
    title = rule.get("title") or policy.get("name", "")
    reasoning = (f"Sigma rule '{title}' matched: {', '.join(selections)}"
                 if matched else f"Sigma rule '{title}' did not match")
    return {
        "passed": not matched,
        "action": policy["action"] if matched else "pass",
        # Deterministic verdict: a match is certain, so it always clears the
        # policy's confidence threshold and is never suppressed.
        "confidence": 1.0,
        "suppressed": False,
        "error": None,
        "message": f"Custom {stage} policy '{policy.get('name', '')}': {reasoning}",
        "details": {
            "policy_id": policy.get("policy_id"),
            "policy_name": policy.get("name", ""),
            "format": "sigma",
            "violation_type": f"sigma:{rule.get('id') or title}" if matched else None,
            "matched_selections": selections,
            "reasoning": reasoning,
            "confidence": 1.0,
            "threshold": custom_policy_threshold(policy),
        },
    }


class CustomPolicyOutputGuardrail(BaseGuardrail):
    """Executes tenant-specific custom policies using LLM evaluation for output content."""

    def __init__(self):
        super().__init__()
        self.name = "custom_policy_output"
        self.tier = "slow"  # Custom policies use LLM evaluation
        self.stage = "output"

    async def check(self, text: str, context: Optional[dict] = None) -> GuardrailResult:
        """Check output text against tenant's custom policies."""
        context = context or {}

        try:
            # Get enabled custom policies from guardrail settings
            policies = self.settings.get("policies", [])
            enabled_policies = [p for p in policies if p.get("enabled", True) and p.get("stage", "output") == "output"]

            if not enabled_policies:
                return GuardrailResult(
                    passed=True,
                    action="pass",
                    guardrail_name=self.name,
                    message="No custom output policies configured",
                    details={"policy_count": 0},
                    latency_ms=0.0
                )

            # Evaluate all policies concurrently: each is an independent LLM call,
            # so wall-clock is the slowest single policy rather than their sum.
            # (Was sequential with a first-block short-circuit; parallel trades a
            # possible early exit for far lower guard-path latency, which matters
            # once multi_turn inflates each policy's prompt.)
            start_time = datetime.now()

            # Sigma policies: one deterministic pass for all of them, running
            # alongside the NL policies' LLM calls.
            sigma_policies = [p for p in enabled_policies if is_sigma_policy(p)]
            sigma_index = {id(p): i for i, p in enumerate(sigma_policies)}
            sigma_batch = (asyncio.ensure_future(evaluate_sigma_policies(
                text, sigma_policies, context, "output")) if sigma_policies else None)

            # Several natural-language policies per model call when
            # SHIELD_CUSTOM_POLICY_GROUP_SIZE is above 1. Default: one each.
            group_size = custom_policy_group_size()
            groups = (asyncio.ensure_future(evaluate_policy_groups(
                text, [p for p in enabled_policies if not is_sigma_policy(p)], context,
                "output", group_size, async_llm_call, self._evaluate_policy_with_llm))
                if group_size > 1 else None)

            async def _eval(policy):
                try:
                    if is_sigma_policy(policy):
                        return (await sigma_batch)[sigma_index[id(policy)]]
                    if groups is not None:
                        result = (await groups)[0][id(policy)]
                        if isinstance(result, Exception):
                            raise result
                        return result
                    return await self._evaluate_policy_with_llm(text, policy, context)
                except Exception as e:
                    logger.error(f"Error evaluating output policy {policy['policy_id']}: {e}")
                    # Return a shaped error rather than None: an unevaluated
                    # policy must stay countable downstream, or it disappears
                    # into the "all policies passed" summary.
                    return {
                        "passed": True, "action": "pass", "confidence": 0.0,
                        "suppressed": False, "error": error_text(e),
                        "message": f"Output policy evaluation error: {e}",
                        "details": {
                            "policy_id": policy.get("policy_id"),
                            "policy_name": policy.get("name", ""),
                            "error": error_text(e),
                        },
                    }

            results = [r for r in await asyncio.gather(
                *[_eval(p) for p in enabled_policies]) if r is not None]
            # enabled_policies is priority-sorted; gather preserves order, so
            # violations stay in priority order for aggregation.
            violations = [r for r in results if not r["passed"]]
            suppressed = [r for r in results if r.get("suppressed")]
            errored = [r for r in results if r.get("error")]

            # Return worst violation or pass
            final_result = self._aggregate_policy_results(
                violations, enabled_policies, suppressed, errored)
            if errored and final_result["passed"] and not custom_policy_fail_open():
                final_result["passed"] = False
                final_result["action"] = "block"
                final_result["message"] = (
                    f"{len(errored)} of {len(enabled_policies)} custom output "
                    "policies could not be evaluated and "
                    "SHIELD_CUSTOM_POLICY_FAIL_OPEN=0")
            final_result["action"] = self._apply_guardrail_action(final_result["action"])
            if groups is not None:
                final_result["details"]["model_calls"] = (await groups)[1]

            # `redact` promises modified content. Produce it or withhold. The
            # verdict calls above are per-policy and parallel; the rendering is
            # ONE extra call, made only on a redact verdict, so the common
            # no-violation path costs nothing more than before.
            if (not final_result["passed"] and final_result["action"] == "redact"
                    and chat_redaction_enabled()):
                by_id = {p.get("policy_id"): p for p in enabled_policies}
                final_result = await self._render_redaction(
                    text, violations, by_id, context, final_result)

            end_time = datetime.now()
            latency_ms = (end_time - start_time).total_seconds() * 1000
            final_result["latency_ms"] = round(latency_ms, 2)

            return GuardrailResult(
                passed=final_result["passed"],
                action=final_result["action"],
                guardrail_name=self.name,
                message=final_result["message"],
                details=final_result["details"],
                latency_ms=final_result["latency_ms"]
            )

        except Exception as e:
            logger.error(f"Error in custom policy output guardrail: {e}")
            fail_open = custom_policy_fail_open()
            return GuardrailResult(
                passed=fail_open,
                action="pass" if fail_open else "block",
                guardrail_name=self.name,
                message=f"Custom output policy evaluation error: {error_text(e)}",
                details={"error": error_text(e), "fail_open": fail_open},
                latency_ms=0.0
            )

    async def _evaluate_policy_with_llm(self, text: str, policy: Dict, context: Dict) -> Dict:
        """Use LLM to evaluate if output text violates custom policy."""

        evaluation_prompt = build_custom_policy_prompt("output", policy, text, context)

        try:
            # Opt-in multi-turn: prepend prior conversation turns so the policy
            # LLM judges the current output in context. Off by default -> the
            # single-message prompt is byte-identical to the pre-multi-turn path.
            max_turns = custom_policy_history_turns() if policy.get("multi_turn") else 0
            messages = build_policy_messages(evaluation_prompt, context, max_turns)

            # Use guardrail LLM to evaluate
            llm_response = await async_llm_call(
                messages=messages,
                max_tokens=200,
                temperature=0,
                guardrail_name="custom_policy_output"
            )

            result = _parse_policy_csv(
                llm_response["choices"][0]["message"]["content"])

            # reasoning is last so a comma inside it cannot shift the other
            # fields; rejoin whatever the split scattered.
            if not isinstance(result.get("violates_policy"), bool):
                raise ValueError("Invalid LLM response format")
            if result.get("violation_type", "").lower() in ("none", "null", ""):
                result["violation_type"] = None

            confidence = safe_float(result.get("confidence"), 0.5)
            violates_policy = result["violates_policy"]

            # Apply confidence threshold. A flagged-but-under-threshold verdict
            # is recorded: without it, "the model found nothing" and "the model
            # flagged this at 0.79 and we dropped it" are the same response, and
            # the second is the one an operator needs to see to tune the
            # threshold or the policy prompt.
            suppressed = False
            if confidence < custom_policy_threshold(policy):
                suppressed = bool(violates_policy)
                violates_policy = False  # Not confident enough

            return {
                "passed": not violates_policy,
                "action": policy["action"] if violates_policy else "pass",
                "confidence": confidence,
                "suppressed": suppressed,
                "error": None,
                "message": f"Custom output policy '{policy['name']}': {result.get('reasoning', 'No reasoning provided')}",
                "details": {
                    "policy_id": policy["policy_id"],
                    "policy_name": policy["name"],
                    "violation_type": result.get("violation_type"),
                    "reasoning": result.get("reasoning", ""),
                    "confidence": confidence,
                    "threshold": custom_policy_threshold(policy)
                }
            }

        except Exception as e:
            logger.error(f"LLM evaluation error for output policy {policy['policy_id']}: {e}")
            # Fail open per policy - the aggregate decides what to do with it
            # (see custom_policy_fail_open), but the error is always counted.
            return {
                "passed": True,
                "action": "pass",
                "confidence": 0.0,
                "suppressed": False,
                "error": error_text(e),
                "message": f"Output policy evaluation error: {error_text(e)}",
                "details": {
                    "policy_id": policy["policy_id"],
                    "policy_name": policy.get("name", ""),
                    "error": error_text(e)
                }
            }

    async def _render_redaction(self, text: str, violations: list[Dict],
                                policies_by_id: Dict, context: Dict,
                                final_result: Dict) -> Dict:
        """Turn a `redact` verdict into redacted text, or escalate to block.

        Mirrors the tool-output path (tool_output_sanitization): the model
        reproduces the text with only the violating spans replaced, on a line
        after SANITIZED:, and the result is accepted only if
        core.text_utils.usable_redaction says it can stand in for the original.
        Any failure (no marker, unchanged, truncated, exception) withholds:
        returning the original under a `redact` label is the defect this exists
        to fix, so there is no lenient branch.
        """
        criteria_lines = []
        for v in violations:
            d = v.get("details") or {}
            pol = policies_by_id.get(d.get("policy_id")) or {}
            name = d.get("policy_name") or pol.get("name") or d.get("policy_id") or "policy"
            criteria = (pol.get("prompt") or pol.get("description") or "").strip()
            finding = (d.get("reasoning") or "").strip()
            line = f"- {name}: {criteria}"
            if finding:
                line += f" (finding: {finding})"
            criteria_lines.append(line)

        prompt = f"""You are a data protection engine. The text below violates the policies listed.
Reproduce the text EXACTLY, changing ONLY the spans that violate a listed policy.
Replace each violating span with [REDACTED]. Keep every other character identical.
Never summarise, reformat, translate, or invent content. Do not add commentary.

POLICIES VIOLATED:
{chr(10).join(criteria_lines)}

TEXT TO REDACT (everything between the markers):
<<<BEGIN TEXT
{text}
END TEXT>>>

Respond with ONE line that begins with '{SANITIZED_MARKER}' followed by the full redacted text.
Example: {SANITIZED_MARKER}Your order ships to [REDACTED] and the card ending [REDACTED] was charged."""

        max_tokens = max(_REDACTION_MIN_TOKENS,
                         min(_REDACTION_MAX_TOKENS, estimate_tokens(text) * 2 + 64))
        why = ""
        sanitized = ""
        finish_reason = None
        try:
            llm_response = await async_llm_call(
                messages=[{"role": "user", "content": prompt}],
                max_tokens=max_tokens,
                temperature=0,
                guardrail_name="custom_policy_output_redaction",
            )
            choice = (llm_response.get("choices") or [{}])[0]
            raw = (choice.get("message") or {}).get("content") or ""
            finish_reason = choice.get("finish_reason")
            _, sanitized = split_marker(raw, SANITIZED_MARKER)
            ok, why = usable_redaction(sanitized, text, finish_reason)
        except Exception as e:
            logger.error(f"Custom policy redaction rendering error: {e}")
            ok, why = False, f"error: {e}"

        details = dict(final_result.get("details") or {})
        if ok:
            details[REDACTED_TEXT_KEY] = sanitized
            details["redacted"] = True
            return {**final_result, "details": details,
                    "message": final_result["message"] + " (output redacted)"}

        logger.warning(
            "custom_policy_output: redaction required but not produced (%s); "
            "withholding output", why)
        details["redaction_failed"] = why
        return {
            **final_result,
            "passed": False,
            "action": "block",
            "message": f"Redaction required but not produced ({why}): "
                       f"{final_result['message']}",
            "details": details,
        }

    def _apply_guardrail_action(self, policy_action: str) -> str:
        """Let the parent custom_policy_output action escalate policy violations.

        The per-policy action is the default. If the tenant sets the wrapper
        guardrail action to warn/redact/block, use the stricter of the two.
        action=pass keeps per-policy actions unchanged.
        """
        action_severity = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}
        wrapper_action = self.configured_action
        if wrapper_action == "pass":
            return policy_action
        return max(
            [policy_action, wrapper_action],
            key=lambda action: action_severity.get(action, 0),
        )

    def _aggregate_policy_results(self, violations: list[Dict], all_policies: list[Dict],
                                  suppressed: Optional[list[Dict]] = None,
                                  errored: Optional[list[Dict]] = None) -> Dict:
        """Aggregate results from multiple policy violations."""

        # Near-misses and failed evaluations ride along on every response.
        # Both used to be invisible: a policy that flagged at 0.79 and a policy
        # whose LLM call raised both landed in the same "passed" summary as a
        # policy that genuinely found nothing.
        extra: Dict = {}
        if suppressed:
            extra["suppressed_by_threshold"] = [{
                "policy_id": s["details"].get("policy_id"),
                "policy_name": s["details"].get("policy_name"),
                "violation_type": s["details"].get("violation_type"),
                "confidence": s["confidence"],
                "threshold": s["details"].get("threshold"),
            } for s in suppressed]
        if errored:
            extra["errors"] = [{
                "policy_id": e["details"].get("policy_id"),
                "policy_name": e["details"].get("policy_name"),
                "error": e["details"].get("error"),
            } for e in errored]

        if not violations:
            evaluated = len(all_policies) - len(errored or [])
            message = f"All {len(all_policies)} custom output policies passed"
            if errored:
                message = (f"{evaluated} of {len(all_policies)} custom output policies "
                           f"passed; {len(errored)} could not be evaluated")
            if suppressed:
                message += (f" ({len(suppressed)} detection(s) below the "
                            "confidence threshold)")
            return {
                "passed": True,
                "action": "pass",
                "message": message,
                "details": {
                    "policies_checked": len(all_policies),
                    "policies_evaluated": evaluated,
                    "violations": 0,
                    **extra,
                }
            }

        # Find the most severe action
        action_severity = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}
        worst_violation = max(violations, key=lambda v: action_severity.get(v["action"], 0))

        # Collect all violation details
        violation_details = []
        for violation in violations:
            violation_details.append({
                "policy_id": violation["details"]["policy_id"],
                "policy_name": violation["details"]["policy_name"],
                "violation_type": violation["details"].get("violation_type"),
                "confidence": violation["confidence"],
                "action": self._apply_guardrail_action(violation["action"]),
            })

        return {
            "passed": False,
            "action": worst_violation["action"],
            "message": f"{len(violations)} custom output policy violation(s). Worst: {worst_violation['message']}",
            "details": {
                "policies_checked": len(all_policies),
                "policies_evaluated": len(all_policies) - len(errored or []),
                "violations": len(violations),
                "violation_details": violation_details,
                "primary_violation": worst_violation["details"],
                **extra,
            }
        }