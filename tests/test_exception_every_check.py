"""An approved exception releases only a message that every check has seen.

The real routes with the model stubbed, so a model call is counted, not
assumed: prompts, uploads and coding-agent prompts.
"""
import asyncio
import copy
from types import SimpleNamespace

import pytest

from core.models import GuardrailResult
from core.pipeline import run_pipeline, screening
from tests.test_exception_files import _approve, _ask_file, _upload
from tests.test_prompt_exception_always import _approve_always, _fresh_rules, _rules  # noqa: F401  (fixture)
from tests.test_prompt_exceptions import (  # noqa: F401  (fixture)
    ALICE, ALICE_AT_CHATGPT, ASK, BAD, KEY, REVIEW, SETTINGS, TENANT, TENANT_CFG, _ask, app)

ADVICE = "stock tips"            # what the stubbed model says breaks the policy
BOTH = f"the {BAD} numbers and {ADVICE}"
CONFIG = {**TENANT_CFG, "input_guardrails": {
    "keyword_blocklist": {"enabled": True, "action": "block", "settings": {"keywords": [BAD]}},
    "custom_policy_input": {"enabled": True, "action": "pass", "settings": {"policies": [{
        "policy_id": "n1", "name": "No advice", "description": "", "prompt": "Block advice",
        "action": "block", "stage": "input", "enabled": True, "format": "natural_language"}]}}}}


@pytest.fixture
def shield(app, monkeypatch):  # noqa: F811
    from starlette.testclient import TestClient
    calls = []

    async def model(messages, guardrail_name="", **_):
        calls.append(guardrail_name)
        hit = ADVICE in messages[-1]["content"]
        return {"choices": [{"message": {"content": "true,0.95,advice,why" if hit else "false,0.9,none,ok"}}]}

    monkeypatch.setattr("guardrails.input.custom_policy.async_llm_call", model)
    monkeypatch.setattr("core.middleware._get_cached_tenant",
                        lambda *a, **k: (TENANT, copy.deepcopy(CONFIG)))
    client = TestClient(app)
    assert client.put(SETTINGS, json={"enabled": True}, headers=KEY).status_code == 200

    def send(text, **headers):
        calls.clear()
        r = client.post("/guardrails/input", json={"message": text},
                        headers={**ALICE_AT_CHATGPT, **headers})
        assert r.status_code == 200, r.text
        return r.json()

    return SimpleNamespace(client=client, send=send, calls=calls)


def _failed(out):
    return sorted(g["guardrail"] for g in out["guardrail_results"] if not g["passed"])


def test_a_standing_exception_waives_only_what_it_names(shield):
    assert shield.send(BOTH)["action"] == "block" and shield.calls == []    # no exception: as before
    assert _approve_always(shield.client, scope="policy", prompt=f"the {BAD} numbers")[1].status_code == 200

    out = shield.send(f"the {BAD} numbers")
    assert out["action"] == "pass" and out["exception"]["waived"] == ["keyword_blocklist"]
    assert shield.calls == ["custom_policy_input"]

    out = shield.send(BOTH)
    assert out["action"] == "block" and out["safe"] is False and "exception" not in out
    assert _failed(out) == ["custom_policy_input", "keyword_blocklist"]
    assert [g["guardrail"] for g in out["guardrail_results"]].count("keyword_blocklist") == 1
    assert _rules(shield.client)[0]["uses"] == 1                            # only the release counts


def test_a_one_time_grant_waives_only_what_was_approved(shield):
    def approved():
        r = _ask(shield.client, prompt=BOTH)
        assert r.status_code == 201, r.text
        rid = r.json()["request_id"]
        assert shield.client.post(f"{REVIEW}/{rid}/approve", json={"reason": "ok"},
                                  headers=KEY).status_code == 200
        return ([b["guardrail"] for b in r.json()["blocked_by"]],
                shield.client.get(f"{ASK}/{rid}", headers=ALICE).json()["grant"])

    shield.send(BOTH)
    names, grant = approved()
    assert names == ["keyword_blocklist"]
    out = shield.send(BOTH, **{"x-shield-exception-grant": grant})
    assert out["action"] == "block" and out["exception_error"] == "new_violation"

    # Asking again names everything that blocks it, so a second approval works.
    names, grant = approved()
    assert sorted(names) == ["custom_policy_input", "keyword_blocklist"]
    assert shield.send(BOTH, **{"x-shield-exception-grant": grant})["action"] == "pass"


def _two_policies(monkeypatch, second="block"):
    """Only custom policies: "No advice" blocks ADVICE, "No pay data" acts on "salaries"."""
    cfg = copy.deepcopy(CONFIG)
    del cfg["input_guardrails"]["keyword_blocklist"]
    policies = cfg["input_guardrails"]["custom_policy_input"]["settings"]["policies"]
    policies.append({**policies[0], "policy_id": "n2", "name": "No pay data",
                     "prompt": "Block pay", "action": second})
    monkeypatch.setattr("core.middleware._get_cached_tenant", lambda *a, **k: (TENANT, copy.deepcopy(cfg)))

    async def model(messages, **_):
        text = messages[-1]["content"]
        hit = ADVICE in text if "Block advice" in text else "salaries" in text
        return {"choices": [{"message": {"content": "true,0.95,x,why" if hit else "false,0.9,none,ok"}}]}
    monkeypatch.setattr("guardrails.input.custom_policy.async_llm_call", model)


@pytest.mark.parametrize("second,verdict", [("block", "block"), ("warn", "pass")])
def test_an_exception_for_one_custom_policy_does_not_waive_another(shield, monkeypatch, second, verdict):
    _two_policies(monkeypatch, second)
    _approve_always(shield.client, scope="policy", prompt=ADVICE)
    assert shield.send(ADVICE)["action"] == "pass"
    assert shield.send(f"{ADVICE} and salaries")["action"] == verdict


def test_a_request_names_every_custom_policy_that_blocks(shield, monkeypatch):
    _two_policies(monkeypatch)
    out = _ask(shield.client, prompt=f"{ADVICE} and salaries").json()
    assert [b["policy"] for b in out["blocked_by"]] == ["No advice", "No pay data"]


def test_an_upload_exception_waives_only_what_it_names(shield):
    rid = _ask_file(shield.client, data=BAD.encode()).json()["request_id"]
    _approve(shield.client, rid, reason="Board pack", always={"scope": "policy"})
    assert _upload(shield.client, data=f"{BAD} pack".encode())["action"] == "pass"
    out = _upload(shield.client, data=BOTH.encode())
    assert out["action"] == "block" and _failed(out) == ["custom_policy_input", "keyword_blocklist"]


def test_an_excused_file_label_does_not_skip_reading_the_file(shield, monkeypatch):
    label = GuardrailResult(passed=False, action="block", guardrail_name="purview_dlp",
                            message="label", details={"policy_id": "lab-1"})
    monkeypatch.setattr("api.routes_classify._purview_label_check", lambda *a: label.model_copy(deep=True))
    blocked = _upload(shield.client, data=b"plain")
    assert blocked["action"] == "block" and blocked["file"]["extracted_chars"] == 0   # as before

    rid = _ask_file(shield.client, data=b"plain").json()["request_id"]
    _approve(shield.client, rid, reason="Board pack", always={"scope": "policy"})
    assert _upload(shield.client, data=b"plain")["action"] == "pass"
    out = _upload(shield.client, data=ADVICE.encode())
    assert out["action"] == "block" and _failed(out) == ["custom_policy_input", "purview_dlp"]


# ── the pipeline ────────────────────────────────────────────────────────

class _Check:
    enabled = True

    def __init__(self, name, tier, action):
        self.name, self.tier, self.action, self.runs = name, tier, action, 0

    async def check(self, content, context=None):
        self.runs += 1
        return GuardrailResult(passed=self.action == "pass", action=self.action, guardrail_name=self.name)


def test_finishing_a_stopped_pipeline_runs_only_what_is_left():
    fast, slow = _Check("f", "fast", "block"), _Check("s", "slow", "pass")

    async def go():
        with screening() as run:
            first = await run_pipeline([fast, slow], "x")
            assert not first.allowed and run.stopped_early and slow.runs == 0
            run.all_tiers = True
            full = await run_pipeline([fast, slow], "x")
        assert not full.allowed and not run.stopped_early
        assert [r.guardrail_name for r in full.results] == ["f", "s"] and (fast.runs, slow.runs) == (1, 1)
        await run_pipeline([fast, slow], "x")                  # outside: stops at the block again
        assert (fast.runs, slow.runs) == (2, 1)
    asyncio.run(go())


def test_nothing_left_to_run_is_not_stopping_early():
    async def go():
        with screening() as run:
            assert not (await run_pipeline([_Check("f", "fast", "block")], "x")).allowed
        assert run.stopped_early is False
    asyncio.run(go())
