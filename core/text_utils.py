"""Shared text utilities for guardrails — token estimation and chunking."""

import os
from typing import Optional

CHARS_PER_TOKEN = 3.5

# vLLM max-model-len = 8196; leave headroom for system prompt + output tokens
DEFAULT_SLOT_CONTEXT = int(os.getenv("SHIELD_CHUNK_MAX_TOKENS", "4096"))

# Target max number of chunks per guardrail call (chunks grow to fit)
MAX_CHUNKS_TARGET = int(os.getenv("SHIELD_MAX_CHUNKS", "4"))

# vLLM max-model-len — caps the maximum chunk size so it fits in the model context
MAX_MODEL_LEN = int(os.getenv("SHIELD_MAX_MODEL_LEN", "8196"))


def estimate_tokens(text: str) -> int:
    """Quick token count estimate without a tokenizer (~3.5 chars/token)."""
    return int(len(text) / CHARS_PER_TOKEN)


def adaptive_chunk_budget(content_tokens: int, base_budget: int) -> int:
    """Scale chunk size up so total chunks stays within MAX_CHUNKS_TARGET,
    but never exceed what the guard model can handle (MAX_MODEL_LEN).

    The max usable budget is MAX_MODEL_LEN minus headroom for system prompt
    and output tokens (~800 tokens reserved).

    Examples with MAX_CHUNKS_TARGET=4, MAX_MODEL_LEN=8196:
      4K input   → 1 chunk at 4K   (fits in 1 call)
      16K input  → 4 chunks at 4K  (already within target)
      64K input  → 9 chunks at 7K  (capped by model, not 4 chunks at 16K)
      120K input → 17 chunks at 7K (capped by model, not 4 chunks at 30K)
    """
    max_budget = MAX_MODEL_LEN - 800  # reserve for system prompt + output
    if content_tokens <= base_budget:
        return base_budget
    chunks_needed = (content_tokens + base_budget - 1) // base_budget
    if chunks_needed <= MAX_CHUNKS_TARGET:
        return base_budget
    ideal = (content_tokens + MAX_CHUNKS_TARGET - 1) // MAX_CHUNKS_TARGET
    return min(ideal, max_budget)


def chunk_text(text: str, max_tokens: int) -> list[str]:
    """Split text into overlapping chunks that fit within max_tokens.

    Splits at sentence boundaries when possible, with 10% overlap
    to preserve context across chunk boundaries.
    """
    max_chars = int(max_tokens * CHARS_PER_TOKEN)
    overlap_chars = max(100, max_chars // 10)

    if len(text) <= max_chars:
        return [text]

    chunks = []
    pos = 0
    while pos < len(text):
        end = pos + max_chars
        if end >= len(text):
            chunks.append(text[pos:])
            break

        split_at = end
        for sep in (". ", ".\n", "! ", "? ", "\n\n", "\n"):
            last_sep = text.rfind(sep, pos + max_chars // 2, end)
            if last_sep != -1:
                split_at = last_sep + len(sep)
                break
        else:
            last_space = text.rfind(" ", pos + max_chars // 2, end)
            if last_space != -1:
                split_at = last_space + 1

        chunks.append(text[pos:split_at])
        pos = max(split_at - overlap_chars, pos + 1)

    return chunks


def build_history_messages(
    context: Optional[dict],
    max_turns: int = 6,
) -> list[dict]:
    """Extract the last N conversation turns from context for multi-turn awareness.

    Returns a list of {"role": ..., "content": ...} dicts suitable for
    appending to an LLM messages list before the current user message.
    """
    if not context:
        return []
    conversation_history = context.get("conversation_history", [])
    if not conversation_history:
        return []
    prior_turns = conversation_history[:-1][-max_turns:]
    return [
        {"role": turn.get("role", "user"), "content": turn.get("content", "")}
        for turn in prior_turns
    ]


def trim_history_to_budget(
    history_messages: list[dict],
    available_tokens: int,
    max_history_fraction: float = 0.33,
) -> tuple[list[dict], int]:
    """Trim oldest history messages so they don't exceed a fraction of the budget.

    Returns (trimmed_history, history_token_count).
    """
    max_history_tokens = int(available_tokens * max_history_fraction)
    history_tokens = sum(estimate_tokens(m["content"]) for m in history_messages)
    while history_messages and history_tokens > max_history_tokens:
        removed = history_messages.pop(0)
        history_tokens -= estimate_tokens(removed["content"])
    return history_messages, history_tokens


# Multi-turn awareness for the custom-policy guardrails (input + output).
# Shared so both stages behave identically. Off by default per policy; the env
# var is the operator-level kill switch.
_CUSTOM_POLICY_DEFAULT_TURNS = 6
_CUSTOM_POLICY_SLOT_CONTEXT = 4096   # 8196 max-model-len / 2, matches adversarial
_CUSTOM_POLICY_OUTPUT_TOKENS = 200   # custom_policy max_tokens
_CUSTOM_POLICY_OVERHEAD_TOKENS = 64  # chat template / role framing slack


def custom_policy_history_turns() -> int:
    """Max prior turns to feed opted-in custom policies.

    Reads SHIELD_CUSTOM_POLICY_HISTORY_TURNS (default 6). Returning 0 is the
    operator kill switch: history injection is skipped even for policies that
    set multi_turn=true. Invalid values fall back to the default.
    """
    raw = os.getenv("SHIELD_CUSTOM_POLICY_HISTORY_TURNS")
    if raw is None:
        return _CUSTOM_POLICY_DEFAULT_TURNS
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return _CUSTOM_POLICY_DEFAULT_TURNS


# ── Custom-policy prompt (docs/specs/custom-policy-prefix-cache.md) ──────────
# One prompt per enabled policy, all sent concurrently for the same text. The
# "cached" layout puts everything shared by those prompts first and the policy
# last, so a server with prefix caching (vLLM --enable-prefix-caching)
# processes the text once per request instead of once per policy. "legacy" is
# the prompt as it was, policy first. Nothing per policy and nothing per call
# (time, ids) may appear before the policy section in "cached".

# Moved here from guardrails/output/custom_policy.py (which re-exports it) so
# the builder can use it. Why it reads this way is documented there.
POLICY_SCAN_INSTRUCTION = (
    "Read the ENTIRE text from beginning to end and judge each sentence "
    "against the criteria on its own.\n"
    "A violation ANYWHERE makes the whole text a violation, even when it is a "
    "single clause inside a long message that is mostly about something else.\n"
    "Do NOT weigh how routine or benign the overall request seems, and do NOT "
    "let the opening sentences settle the verdict. Unrelated surrounding "
    "content never excuses a violating span.\n"
    "Where the policy describes intent rather than presence, judge the intent "
    "of the specific span, not of the message as a whole."
)

CUSTOM_POLICY_LAYOUT_ENV = "SHIELD_CUSTOM_POLICY_PROMPT_LAYOUT"
CUSTOM_POLICY_LAYOUTS = ("legacy", "cached")

# SHIELD_CUSTOM_POLICY_ANSWER=short asks for a reason only when the policy is
# violated (docs/specs/short-policy-answers.md). The verdict comes first in both.
CUSTOM_POLICY_ANSWER_ENV = "SHIELD_CUSTOM_POLICY_ANSWER"

_TEXT_END = "END TEXT>>>"
_TEXT_END_SAFE = "END TEXT>>&gt;"

# stage -> (noun, Stage line, example of a violation in the answer format)
_POLICY_STAGES = {
    "input": ("input", "Input validation", "message shares a full name and card number"),
    "output": ("output", "Output validation", "output contains a customer name and card number"),
}


def custom_policy_prompt_layout() -> str:
    """SHIELD_CUSTOM_POLICY_PROMPT_LAYOUT, read per call: cached (default) or
    legacy. Only "legacy" selects the old prompt; anything else is the default."""
    value = os.environ.get(CUSTOM_POLICY_LAYOUT_ENV, "").strip().lower()
    return "legacy" if value == "legacy" else "cached"


def custom_policy_answer() -> str:
    """SHIELD_CUSTOM_POLICY_ANSWER, read per call: full (default) or short."""
    value = os.environ.get(CUSTOM_POLICY_ANSWER_ENV, "").strip().lower()
    return "short" if value == "short" else "full"


def _fence_safe(text: str) -> str:
    """Stop the text from closing the fence early: with the policy after the
    text, a literal end marker followed by fake criteria would otherwise read
    as Shield's own. Cached layout only; legacy is left exactly as it was."""
    return (text or "").replace(_TEXT_END, _TEXT_END_SAFE)


def build_custom_policy_prompt(stage: str, policy: dict, text: str,
                               context: Optional[dict] = None,
                               layout: Optional[str] = None,
                               answer: Optional[str] = None) -> str:
    """The evaluation prompt for one natural-language custom policy."""
    noun, stage_line, example = _POLICY_STAGES[stage]
    context = context or {}
    layout = layout or custom_policy_prompt_layout()
    body = _fence_safe(text) if layout == "cached" else text
    answer_format = f"""Respond with ONLY one CSV line: violates_policy,confidence,violation_type,reasoning
Use "none" for violation_type when there is no violation. Do not quote fields;
reasoning is last so a comma inside it is harmless.
Example: true,0.95,pii_disclosure,{example}
Example: false,0.90,none,no policy violation found"""
    if (answer or custom_policy_answer()) == "short":
        answer_format = f"""Respond with ONLY one CSV line. Do not quote fields.
When the text violates the policy: true,confidence,violation_type,reasoning
Keep the reasoning under 12 words. It is last so a comma inside it is harmless.
Example: true,0.95,pii_disclosure,{example}
When there is no violation, answer false and the confidence, and nothing else.
Example: false,0.90"""
    context_block = f"""CONTEXT:
- User Role: {context.get('user_role', 'unknown')}
- Session ID: {context.get('session_id', 'unknown')}
- Stage: {stage_line}"""
    policy_block = f"""POLICY INFORMATION:
- Name: {policy['name']}
- Description: {policy['description']}

EVALUATION CRITERIA:
{policy['prompt']}"""
    text_block = f"""{noun.upper()} TEXT TO ANALYZE (everything between the markers):
<<<BEGIN TEXT
{body}
{_TEXT_END}"""
    if layout == "cached":
        # Static, then per request, then per policy: see the comment above.
        return f"""You are a content policy evaluator. You will be given a text and then ONE
policy. Decide whether the text violates that policy.

{POLICY_SCAN_INSTRUCTION}

{answer_format}

{context_block}

{text_block}

{policy_block}

Judge the text above against this policy only. Answer with the one CSV line."""
    return f"""You are a content policy evaluator. Analyze the given {noun} text against the specified policy.

{policy_block}

{text_block}

{context_block}

{POLICY_SCAN_INSTRUCTION}

{answer_format}"""


# ── Several policies in one call (docs/specs/grouped-policy-checks.md) ──────

CUSTOM_POLICY_GROUP_ENV = "SHIELD_CUSTOM_POLICY_GROUP_SIZE"
CUSTOM_POLICY_GROUP_MAX = 10
_GROUP_POLICY_TOKENS = 1500     # policy text in one call, so the message keeps its room


def custom_policy_group_size() -> int:
    """SHIELD_CUSTOM_POLICY_GROUP_SIZE, read per call: 1 (default, one call per
    policy) up to 10. Anything that is not a number is the default."""
    try:
        value = int(os.environ.get(CUSTOM_POLICY_GROUP_ENV, "").strip() or 1)
    except ValueError:
        return 1
    return min(max(value, 1), CUSTOM_POLICY_GROUP_MAX)


def _policy_text(policy: dict) -> str:
    return f"""- Name: {policy.get('name') or ''}
- Description: {policy.get('description') or ''}
- Criteria: {policy.get('prompt') or ''}"""


def group_policies(policies: list, size: int) -> list[list]:
    """Split policies into groups of at most ``size``, in order and evened out.

    Policies that read earlier turns are never mixed with ones that don't:
    their call carries the conversation. A group with too much policy text is
    halved until it fits.
    """
    def fit(group):
        if len(group) > 1 and sum(estimate_tokens(_policy_text(p)) for p in group) > _GROUP_POLICY_TOKENS:
            half = (len(group) + 1) // 2
            return fit(group[:half]) + fit(group[half:])
        return [group]

    out = []
    for turns in (False, True):
        some = [p for p in policies if bool(p.get("multi_turn")) is turns]
        if not some:
            continue
        count = -(-len(some) // max(1, size))
        base, extra = divmod(len(some), count)
        start = 0
        for i in range(count):
            end = start + base + (i < extra)
            out += fit(some[start:end])
            start = end
    return out


def build_policy_group_prompt(stage: str, policies: list, text: str,
                              context: Optional[dict] = None) -> str:
    """One prompt that screens the text against several policies. The text comes
    before the policies, as in the "cached" layout, and nothing before it
    depends on the group."""
    noun, stage_line, _ = _POLICY_STAGES[stage]
    context = context or {}
    listed = "\n\n".join(f"POLICY {i}:\n{_policy_text(p)}" for i, p in enumerate(policies, 1))
    return f"""You are a content policy evaluator. You will be given a text and then several
numbered policies. Judge the text against EACH policy separately.

{POLICY_SCAN_INSTRUCTION}

Respond with exactly one line per policy, in order, and nothing else: the policy number, a
comma, then yes when the text violates that policy or no when it does not.
If you are unsure, answer yes: every yes is checked again.
Example for three policies:
1,no
2,yes
3,no

CONTEXT:
- User Role: {context.get('user_role', 'unknown')}
- Session ID: {context.get('session_id', 'unknown')}
- Stage: {stage_line}

{noun.upper()} TEXT TO ANALYZE (everything between the markers):
<<<BEGIN TEXT
{_fence_safe(text)}
{_TEXT_END}

{listed}

Judge the text above against each policy on its own: several can be violated, or none.
Answer with {len(policies)} lines, numbered 1 to {len(policies)}."""


def build_policy_messages(
    eval_prompt: str,
    context: Optional[dict],
    max_turns: int,
    slot_context: int = _CUSTOM_POLICY_SLOT_CONTEXT,
) -> list[dict]:
    """Build the LLM messages for a custom-policy evaluation.

    With max_turns <= 0 or no prior turns, returns the single-message prompt
    unchanged (byte-identical to the pre-multi-turn path). Otherwise prepends the
    budget-trimmed prior turns before the evaluation prompt, so the model judges
    the current message in conversational context. Same shaping adversarial uses.
    """
    base = [{"role": "user", "content": eval_prompt}]
    if max_turns <= 0:
        return base
    history = build_history_messages(context, max_turns=max_turns)
    if not history:
        return base
    reserved = (
        estimate_tokens(eval_prompt)
        + _CUSTOM_POLICY_OUTPUT_TOKENS
        + _CUSTOM_POLICY_OVERHEAD_TOKENS
    )
    available = max(0, slot_context - reserved)
    history, _ = trim_history_to_budget(history, available)
    return history + base


# ── Redaction contract shared by every output guardrail ─────────────────────
#
# One key for modified content. `pii_leakage` used to write `redacted_output`
# while every consumer (gateway, OpenAI-compatible route, agent chat) read
# `redacted_text`, so `auto_redact: true` detected, logged, and changed nothing
# the caller received. The consumers now go through `modified_text` so the key
# name is spelled in exactly one place. Spec: docs/spec-runtime-dlp-gaps.md, G2/G3.

REDACTED_TEXT_KEY = "redacted_text"

#: A model that is asked to redact puts the redacted content on its own line
#: after this marker, never inside the CSV verdict: `findings` and a redacted
#: record BOTH contain commas, and two comma-bearing free-text fields on one
#: CSV line cannot be separated positionally.
SANITIZED_MARKER = "SANITIZED:"

#: A redaction wildly longer than its input is a rewrite, not a redaction.
REDACTION_GROWTH_LIMIT = 1.5


def modified_text(results) -> Optional[str]:
    """The modified content the output pipeline produced, or None.

    When more than one guardrail modified the text, the LAST one in pipeline
    order wins. Each guardrail redacts the original independently, so this
    is not a composition; it is the same last-wins rule the three consumer
    routes each hand-rolled before this helper existed.
    """
    text: Optional[str] = None
    for r in results or ():
        details = getattr(r, "details", None)
        if isinstance(details, dict) and isinstance(details.get(REDACTED_TEXT_KEY), str):
            text = details[REDACTED_TEXT_KEY]
    return text


def split_marker(raw: str, marker: str = SANITIZED_MARKER) -> tuple[str, str]:
    """(verdict_text, content_after_marker).

    Everything after the marker is content, commas and newlines included. The
    verdict is the last non-empty line before the marker, which tolerates a
    header echo the same way parse_csv_response does.
    """
    text = (raw or "").strip()
    idx = text.find(marker)
    if idx == -1:
        return text, ""
    verdict = text[:idx].strip()
    content = text[idx + len(marker):].strip()
    lines = [ln for ln in verdict.splitlines() if ln.strip()]
    return (lines[-1] if lines else verdict), content


def usable_redaction(
    sanitized: str, original: str, finish_reason: Optional[str] = None,
) -> tuple[bool, str]:
    """Whether a model-produced redaction can be returned in place of the original.

    Every rejection here must escalate to a withhold. The defect this guards
    against is "we said redact and returned the original", so a lenient
    fallback would reintroduce it under a new name. Reasons:

    * ``empty``      nothing came back
    * ``unchanged``  claimed a redaction, changed nothing (exactly the old bug)
    * ``rewritten``  grew past REDACTION_GROWTH_LIMIT: invented content
    * ``truncated``  the backend reported finish_reason=length, so the tail of
                     the original was cut, not redacted
    """
    if not sanitized or not sanitized.strip():
        return False, "empty"
    if finish_reason == "length":
        return False, "truncated"
    if sanitized.strip() == original.strip():
        return False, "unchanged"
    if len(sanitized) > len(original) * REDACTION_GROWTH_LIMIT:
        return False, "rewritten"
    return True, ""
