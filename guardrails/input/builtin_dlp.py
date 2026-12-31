"""The DLP rules that ship with Shield, as one CPU check.

Spec: docs/specs/builtin-dlp-rules.md. Off by default. The tenant's settings say
which rules run and whether each warns or blocks, so the guardrail's own
`action` decides nothing here. One name serves prompts and replies: the stage
comes from the request's config (core/tenant_pipeline.py). The matched value is
never in the result.

Settings: countries, industries, categories, rules (core/dlp_rules).
"""
from __future__ import annotations

from typing import Optional

from core import dlp_rules
from core.models import GuardrailResult
from guardrails.base import BaseGuardrail

#: Matches listed in a result. Every blocking rule is listed even past this: an
#: approved exception releases only the rules it names.
MAX_LISTED = 20


class BuiltinDlpGuardrail(BaseGuardrail):
    name = "builtin_dlp"
    tier = "fast"
    stage = "input"

    def __init__(self):
        dlp_rules.catalog()         # compile at start, not on the first request

    @property
    def enabled(self) -> bool:
        return dlp_rules.enabled() and super().enabled

    async def check(self, content: str, context: Optional[dict] = None) -> GuardrailResult:
        stage = (self._get_request_config() or {}).get("stage", self.stage)
        on = dlp_rules.active(self.settings, stage)
        res = dlp_rules.scan(content or "", on, stage)
        details: dict = {"rules_on": len(on), "timeout": bool(res.unjudged)}
        found = [{"policy_id": r.id, "policy_name": r.title, "category": r.category, "action": a}
                 for r, a in res.matches]
        if found:
            blocking = sum(f["action"] == "block" for f in found)
            details.update(matched=len(found), primary_violation=found[0],
                           violation_details=found[:max(MAX_LISTED, blocking)])
        if not (found and found[0]["action"] == "block") and self._must_block(res.unjudged):
            return GuardrailResult(
                passed=False, action="block", guardrail_name=self.name,
                message="Built-in data rules could not finish and SHIELD_CUSTOM_POLICY_FAIL_OPEN=0",
                details={"rules_on": len(on), "timeout": True})
        if not found:
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                   message="No built-in data rule matched", details=details)
        names = ", ".join(f["policy_name"] for f in found[:5])
        more = f" and {len(found) - 5} more" if len(found) > 5 else ""
        return GuardrailResult(passed=False, action=found[0]["action"], guardrail_name=self.name,
                               message=f"Built-in data rules matched: {names}{more}", details=details)

    @staticmethod
    def _must_block(unjudged: list) -> bool:
        """A blocking rule did not run, and the operator chose to fail closed."""
        from guardrails.output.custom_policy import custom_policy_fail_open
        return any(a == "block" for _r, a in unjudged) and not custom_policy_fail_open()
