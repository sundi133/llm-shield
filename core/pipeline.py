import asyncio
import contextvars
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from core.models import GuardrailResult, PipelineResult
from guardrails.base import BaseGuardrail
from guardrails.registry import get_by_stage, get_by_tier

TIERS = ("fast", "medium", "slow")


@dataclass
class Screening:
    """One message's checks. After a block has stopped the pipeline early, set
    `all_tiers` and run it again inside the same `screening()` block: the tiers
    already run keep their results and only the rest run."""
    all_tiers: bool = False
    stopped_early: bool = False
    done: dict[str, list[GuardrailResult]] = field(default_factory=dict)


_screening: contextvars.ContextVar[Optional[Screening]] = contextvars.ContextVar(
    "_screening", default=None)


@contextmanager
def screening():
    """For a caller that may let a blocked message through (an approved
    exception): it must do so only on a result with every tier in it. One
    message per block."""
    run = Screening()
    token = _screening.set(run)
    try:
        yield run
    finally:
        _screening.reset(token)


async def _run_guardrail(
    guardrail: BaseGuardrail, content: str, context: Optional[dict] = None
) -> GuardrailResult:
    """Run a single guardrail, catching exceptions gracefully."""
    start = datetime.now()
    try:
        result = await guardrail.check(content, context)
        return result
    except Exception as e:
        elapsed = (datetime.now() - start).total_seconds() * 1000
        return GuardrailResult(
            passed=False,
            action="log",
            guardrail_name=guardrail.name,
            message=f"Guardrail error: {str(e)}",
            details={"error": str(e)},
            latency_ms=round(elapsed, 2),
        )


async def _run_tier(
    guardrails: list[BaseGuardrail],
    content: str,
    context: Optional[dict] = None,
) -> list[GuardrailResult]:
    """Run all guardrails in a tier in parallel."""
    if not guardrails:
        return []
    tasks = [_run_guardrail(g, content, context) for g in guardrails]
    results = await asyncio.gather(*tasks, return_exceptions=False)
    return list(results)


def _has_block(results: list[GuardrailResult]) -> bool:
    """Check if any result is a block action."""
    return any(not r.passed and r.action == "block" for r in results)


async def run_pipeline(
    guardrails: list[BaseGuardrail],
    content: str,
    context: Optional[dict] = None,
) -> PipelineResult:
    """Run the three-tier guardrail pipeline with early exit.

    1. Run all fast-tier guardrails in parallel (CPU-only, <1ms).
    2. If any fast-tier guardrail blocks, return immediately.
    3. Run all medium-tier guardrails in parallel (small LLM, ~100-150ms).
    4. If any medium-tier guardrail blocks, return immediately.
    5. Run all slow-tier guardrails in parallel (large LLM, ~500-700ms).
    6. Return the combined PipelineResult.

    A block does not stop it when the caller's screening() asks for all tiers.
    """
    start = datetime.now()
    run = _screening.get() or Screening()
    by_tier = {t: [g for g in guardrails if g.enabled and g.tier == t] for t in TIERS}
    results: list[GuardrailResult] = []
    run.stopped_early = False
    for i, tier in enumerate(TIERS):
        if tier not in run.done:
            run.done[tier] = await _run_tier(by_tier[tier], content, context)
        results.extend(run.done[tier])
        if _has_block(run.done[tier]) and not run.all_tiers:
            run.stopped_early = any(by_tier[t] for t in TIERS[i + 1:])
            break

    return PipelineResult(
        allowed=not _has_block(results),
        results=results,
        total_latency_ms=round((datetime.now() - start).total_seconds() * 1000, 2),
    )


async def run_input_pipeline(
    content: str,
    context: Optional[dict] = None,
) -> PipelineResult:
    """Run the guardrail pipeline for input content."""
    input_guardrails = get_by_stage("input")
    return await run_pipeline(input_guardrails, content, context)


async def run_output_pipeline(
    content: str,
    context: Optional[dict] = None,
) -> PipelineResult:
    """Run the guardrail pipeline for output content."""
    output_guardrails = get_by_stage("output")
    return await run_pipeline(output_guardrails, content, context)
