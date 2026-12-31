"""Shorter answers from the model for custom policies (docs/specs/short-policy-answers.md)."""
import asyncio
from unittest.mock import patch

import pytest

from core.text_utils import CUSTOM_POLICY_ANSWER_ENV, build_custom_policy_prompt, custom_policy_answer
from guardrails.output.custom_policy import _parse_policy_csv
from tests.test_custom_policy_prompt_layout import CTX, GUARDS, policy

STAGES = pytest.mark.parametrize("stage", ["input", "output"])


@pytest.fixture(autouse=True)
def _unset(monkeypatch):
    monkeypatch.delenv(CUSTOM_POLICY_ANSWER_ENV, raising=False)


@pytest.mark.parametrize("value,expected", [(None, "full"), ("", "full"), ("full", "full"), ("yes", "full"),
                                            ("short", "short"), (" SHORT ", "short")])
def test_only_short_changes_anything(monkeypatch, value, expected):
    if value is not None:
        monkeypatch.setenv(CUSTOM_POLICY_ANSWER_ENV, value)
    assert custom_policy_answer() == expected


@STAGES
@pytest.mark.parametrize("layout", ["cached", "legacy"])
def test_short_changes_the_answer_format_and_nothing_else(stage, layout):
    make = lambda a: build_custom_policy_prompt(stage, policy(1), "some text", CTX, layout, a)   # noqa: E731
    full, short = make("full"), make("short")
    assert make(None) == full and "no policy violation found" in full
    i = full.index("Respond with ONLY one CSV line")
    j = full.index("no policy violation found") + len("no policy violation found")
    k = short.index("Example: false,0.90") + len("Example: false,0.90")
    assert short[:i] == full[:i] and short[k:] == full[j:]
    assert "no policy violation found" not in short


@pytest.mark.parametrize("raw", ["false,0.90", "false", " False, 0.9 \n", "false,0.90,none,", '"false,0.90"',
                                 "violates_policy,false\nconfidence,0.9", "false,0.90,none,no policy violation found"])
def test_a_short_clean_answer_is_read_as_clean(raw):
    assert _parse_policy_csv(raw)["violates_policy"] is False


@STAGES
@pytest.mark.parametrize("raw,passed,reason", [("false,0.90", True, None),
                                               ("true,0.95,pii,full name, and card", False, "full name, and card"),
                                               ("true,0.95", False, "")])
def test_the_guardrails_read_short_answers(monkeypatch, stage, raw, passed, reason):
    monkeypatch.setenv(CUSTOM_POLICY_ANSWER_ENV, "short")
    cls, mod = GUARDS[stage]
    sent = []

    async def model(*a, **k):
        sent.append(k["messages"][-1]["content"])
        return {"choices": [{"message": {"content": raw}}]}

    g = cls()
    pol = {**policy(0), "action": "block", "stage": stage}
    g._temp_config = {"settings": {"policies": [pol]}, "action": "pass"}
    with patch(f"{mod}.async_llm_call", model):
        out = asyncio.run(g.check("text", {}))
    assert "answer false and the confidence, and nothing else" in sent[0]
    assert out.passed is passed and out.action == ("pass" if passed else "block")
    assert not out.details.get("errors")
    if reason:
        assert reason in str(out.details)


# ── the compare script ──────────────────────────────────────────────────

def _script():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "scripts" / "compare_policy_answers.py"
    spec = importlib.util.spec_from_file_location("compare_policy_answers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_compare_script_counts_tokens_and_lists_differences():
    script = _script()
    policies = [{"name": "A", "description": "d", "prompt": "about A"}]
    samples = [("clean one", []), ("bad one", ["A"]), ("odd one", ["A"]), ("broken one", [])]

    async def model(messages, **k):
        prompt = messages[0]["content"]
        short = "and nothing else" in prompt
        if "broken one" in prompt:
            raise RuntimeError("no model")
        bad = "bad one" in prompt or ("odd one" in prompt and not short)
        text = "true,0.95,x,why" if bad else "false,0.9" if short else "false,0.9,none,no policy violation found"
        return {"choices": [{"message": {"content": text}}], "usage": {"completion_tokens": 3 if short else 12}}

    with patch("core.llm_backend.async_llm_call", model):
        rows = asyncio.run(script.compare(policies, samples))
    said = script.report(rows)
    assert [r["text"] for r in rows if r["full"]["verdict"] != r["short"]["verdict"]] == ["odd one"]
    assert "Verdicts that differ: 1 of 4" in said and "full=violation short=clean expected=violation | odd one" in said
    counts = {line[:28].strip(): line[28:].split() for line in said.splitlines() if len(line) == 48}
    assert counts["output tokens, all checks"] == ["36", "9"] and counts["missed violations"] == ["0", "1"]
    assert counts["no readable answer"] == ["1", "1"] and "no model" in said


def test_the_compare_samples_name_real_policies():
    script = _script()
    names = {p["name"] for p in script.POLICIES}
    assert all(set(v) <= names for _t, v in script.SAMPLES)
    assert {n for _t, v in script.SAMPLES for n in v} == names and sum(not v for _t, v in script.SAMPLES) >= 8
