"""Reading grouped answers, and the script that measures them
(docs/specs/grouped-policy-checks.md)."""
import asyncio
import importlib.util
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from guardrails.output.custom_policy import cleared_policies


@pytest.mark.parametrize("raw,expected", [
    ("1,no\n2,no", {1, 2}), ("1: No\n2) yes", {1}), ("Policy 1,FALSE\n- 2, no.", {1, 2}),
    ("2,no\n1,no\n7,no", {1, 2}), ("1,no\n1,yes\n2,no", {2}), ("1,nothing\n2,not sure", set()),
    ("", set()), (None, set()), ("I cannot help with that", set()), ("no", set()),
])
def test_only_a_clear_no_clears_a_policy(raw, expected):
    assert cleared_policies(raw, 2) == expected


def _script():
    path = Path(__file__).resolve().parent.parent / "scripts" / "compare_policy_groups.py"
    spec = importlib.util.spec_from_file_location("compare_policy_groups", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_the_comparison_counts_misses_calls_and_differences():
    script = _script()
    names = {p["name"] for p in script.POLICIES}
    assert len(names) == 10 and {n for _, v in script.SAMPLES for n in v} == names
    policies, samples = script.POLICIES[:3], [("bad one", [script.ADVICE]), ("clean", [])]

    async def model(messages, **k):
        prompt = messages[-1]["content"]
        grouped = "POLICY 1:" in prompt
        flagged = "bad one" in prompt and not grouped and script.ADVICE in prompt
        text = "1,no\n2,no\n3,no" if grouped else "true,0.9,x,y" if flagged else "false,0.9"
        return {"choices": [{"message": {"content": text}}], "usage": {"prompt_tokens": 10, "completion_tokens": 2}}

    with patch("guardrails.input.custom_policy.async_llm_call", model):
        said = script.report(policies, samples, asyncio.run(script.compare(policies, samples, [3])))
    rows = {line[:28].strip(): line[28:].split() for line in said.splitlines() if len(line) == 28 + 13 * 3}
    assert rows["missed violations"] == ["0", "1", "1"] and rows["model calls"] == ["6", "2", "2"]
    assert rows["false alarms"] == ["0", "0", "0"] and rows["input tokens"] == ["60", "20", "20"]
    assert "3 per call: 1 verdicts differ" in said and "No investment advice: clean, expected violation" in said
