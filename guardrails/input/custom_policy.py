"""Custom Policy Input Guardrail - Tenant-specific LLM-based policy evaluation for input."""

import asyncio
import logging
from datetime import datetime
from typing import Dict, Optional

from guardrails.base import BaseGuardrail, safe_float
from core.llm_backend import async_llm_call
from guardrails.output.custom_policy import (
    _parse_policy_csv,
    custom_policy_fail_open,
    custom_policy_threshold,
    error_text,
    evaluate_policy_groups,
    evaluate_sigma_policies,
    is_sigma_policy,
)
from core.models import GuardrailResult
from core.text_utils import (
    build_custom_policy_prompt,
    build_policy_messages,
    custom_policy_group_size,
    custom_policy_history_turns,
)

logger = logging.getLogger(__name__)


class CustomPolicyInputGuardrail(BaseGuardrail):
    """Executes tenant-specific custom policies using LLM evaluation for input content."""

    def __init__(self):
        super().__init__()
        self.name = "custom_policy_input"
        self.tier = "slow"  # Custom policies use LLM evaluation
        self.stage = "input"

    async def check(self, text: str, context: Optional[dict] = None) -> GuardrailResult:
        """Check input text against tenant's custom policies."""
        context = context or {}

        try:
            # Get enabled custom policies from guardrail settings
            policies = self.settings.get("policies", [])
            enabled_policies = [p for p in policies if p.get("enabled", True) and p.get("stage", "input") == "input"]

            if not enabled_policies:
                return GuardrailResult(
                    passed=True,
                    action="pass",
                    guardrail_name=self.name,
                    message="No custom input policies configured",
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
                text, sigma_policies, context, "input")) if sigma_policies else None)

            # Several natural-language policies per model call when
            # SHIELD_CUSTOM_POLICY_GROUP_SIZE is above 1. Default: one each.
            group_size = custom_policy_group_size()
            groups = (asyncio.ensure_future(evaluate_policy_groups(
                text, [p for p in enabled_policies if not is_sigma_policy(p)], context,
                "input", group_size, async_llm_call, self._evaluate_policy_with_llm))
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
                    logger.error(f"Error evaluating input policy {policy['policy_id']}: {e}")
                    # Return a shaped error rather than None: an unevaluated
                    # policy must stay countable downstream, or it disappears
                    # into the "all policies passed" summary.
                    return {
                        "passed": True, "action": "pass", "confidence": 0.0,
                        "suppressed": False, "error": error_text(e),
                        "message": f"Input policy evaluation error: {e}",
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

            end_time = datetime.now()
            latency_ms = (end_time - start_time).total_seconds() * 1000

            # Return worst violation or pass
            final_result = self._aggregate_policy_results(
                violations, enabled_policies, suppressed, errored)
            if errored and final_result["passed"] and not custom_policy_fail_open():
                final_result["passed"] = False
                final_result["action"] = "block"
                final_result["message"] = (
                    f"{len(errored)} of {len(enabled_policies)} custom input "
                    "policies could not be evaluated and "
                    "SHIELD_CUSTOM_POLICY_FAIL_OPEN=0")
            final_result["action"] = self._apply_guardrail_action(final_result["action"])
            if groups is not None:
                final_result["details"]["model_calls"] = (await groups)[1]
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
            logger.error(f"Error in custom policy input guardrail: {e}")
            fail_open = custom_policy_fail_open()
            return GuardrailResult(
                passed=fail_open,
                action="pass" if fail_open else "block",
                guardrail_name=self.name,
                message=f"Custom input policy evaluation error: {error_text(e)}",
                details={"error": error_text(e), "fail_open": fail_open},
                latency_ms=0.0
            )

    async def _evaluate_policy_with_llm(self, text: str, policy: Dict, context: Dict) -> Dict:
        """Use LLM to evaluate if input text violates custom policy."""

        evaluation_prompt = build_custom_policy_prompt("input", policy, text, context)

        try:
            # Opt-in multi-turn: prepend prior conversation turns so the policy
            # LLM judges the current message in context. Off by default -> the
            # single-message prompt is byte-identical to the pre-multi-turn path.
            max_turns = custom_policy_history_turns() if policy.get("multi_turn") else 0
            messages = build_policy_messages(evaluation_prompt, context, max_turns)

            # Use guardrail LLM to evaluate
            llm_response = await async_llm_call(
                messages=messages,
                max_tokens=200,
                temperature=0,
                guardrail_name="custom_policy_input"
            )

            result = _parse_policy_csv(
                llm_response["choices"][0]["message"]["content"])

            # Validate LLM response
            if not isinstance(result.get("violates_policy"), bool):
                raise ValueError("Invalid LLM response format")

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
                "message": f"Custom input policy '{policy['name']}': {result.get('reasoning', 'No reasoning provided')}",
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
            logger.error(f"LLM evaluation error for input policy {policy['policy_id']}: {e}")
            # Fail open per policy - the aggregate decides what to do with it
            # (see custom_policy_fail_open), but the error is always counted.
            return {
                "passed": True,
                "action": "pass",
                "confidence": 0.0,
                "suppressed": False,
                "error": error_text(e),
                "message": f"Input policy evaluation error: {error_text(e)}",
                "details": {
                    "policy_id": policy["policy_id"],
                    "policy_name": policy.get("name", ""),
                    "error": error_text(e)
                }
            }

    def _apply_guardrail_action(self, policy_action: str) -> str:
        """Let the parent custom_policy_input action escalate policy violations.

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
            message = f"All {len(all_policies)} custom input policies passed"
            if errored:
                message = (f"{evaluated} of {len(all_policies)} custom input policies "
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
            "message": f"{len(violations)} custom input policy violation(s). Worst: {worst_violation['message']}",
            "details": {
                "policies_checked": len(all_policies),
                "policies_evaluated": len(all_policies) - len(errored or []),
                "violations": len(violations),
                "violation_details": violation_details,
                "primary_violation": worst_violation["details"],
                **extra,
            }
        }