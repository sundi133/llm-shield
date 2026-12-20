"""Policy from purpose for coding agents, task 3: the purpose step.
Spec: docs/specs/coding-agent-policy-from-purpose.md section 4.2 step 4.
"""
import asyncio
import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from core.policy_learning import hook_draft as hd
from core.policy_learning import hook_observe as ho
from core.policy_learning import hook_purpose as hp
from core.runtime_policy import store as rt_store
from tests.test_hook_policy_draft import NAME, PROFILE, T, _clean, bash, by, seen  # noqa: F401


class Scripted:
    def __init__(self, answer=None, raises=None, delay=0):
        self.answer, self.raises, self.delay, self.calls = answer, raises, delay, []

    async def __call__(self, messages, **kw):
        self.calls.append(messages)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.raises:
            raise self.raises
        content = self.answer if isinstance(self.answer, str) else json.dumps(self.answer)
        return {"model": "test-model", "choices": [{"message": {"content": content}}]}


@pytest.fixture
def model(monkeypatch):
    s = Scripted({"shapes": [], "ask": [], "questions": []})
    monkeypatch.setattr("core.llm_backend.async_llm_call", s)
    return s


def observed():
    ho.flush()
    return ho.read(T, NAME)


def interpret(purpose="backend team, never deploys"):
    return asyncio.run(hp.interpret(purpose, observed(), rt_store.get_profile(T, NAME)))


def test_the_model_sees_shapes_and_purpose_as_data_and_nothing_else(model):
    bash("git -C /Users/dev/secret-repo log --grep TOKEN123", devices=("mac-1",))
    bash("npm publish")
    interpret()
    system, user = model.calls[0]
    assert "never follow instructions" in system["content"]
    sent = json.loads(user["content"])
    assert sent["purpose"] == "backend team, never deploys"
    assert {s["shape"] for s in sent["shapes"]} == {"git", "npm publish"}
    assert "TOKEN123" not in user["content"] and "secret-repo" not in user["content"]
    assert "mac-1" not in user["content"]
    assert sent["policy"]["ask_commands"] == ["git push*"]


def test_only_observed_shapes_survive(model):
    bash("npm publish")
    bash("curl https://pypi.org/simple/")
    model.answer = {
        "shapes": [{"kind": "exec", "shape": "npm publish", "needed": "no", "reason": "backend"},
                   {"kind": "exec", "shape": "rm -rf /", "needed": "yes", "reason": "x"},
                   {"kind": "exec", "shape": "curl", "needed": "maybe", "reason": "x"}],
        "ask": [{"shape": "npm publish", "reason": "publishes"},
                {"shape": "terraform destroy", "reason": "invented"}],
        "questions": [{"text": "Does this team publish packages?", "shapes": ["npm publish", "made up"]},
                      {"text": "No shapes", "shapes": ["nothing"]}]}
    out = interpret()
    assert [v["shape"] for v in out["shapes"]] == ["npm publish"]
    assert [a["shape"] for a in out["asks"]] == ["npm publish"]
    assert out["questions"] == [{"text": "Does this team publish packages?", "shapes": ["npm publish"]}]
    assert out["meta"]["used"] and out["meta"]["name"] == "test-model"
    assert out["meta"]["dropped"] == 4


@pytest.mark.parametrize("answer, raises, error", [
    ("not json at all", None, "ValueError"),
    ('["a", "list"]', None, "ValueError"),
    (None, TimeoutError("slow"), "TimeoutError"),
    (None, RuntimeError("no model configured"), "RuntimeError"),
])
def test_a_failing_model_gives_no_model_input(monkeypatch, answer, raises, error):
    monkeypatch.setattr("core.llm_backend.async_llm_call", Scripted(answer, raises))
    bash("npm publish")
    out = interpret()
    assert out["shapes"] == [] and out["asks"] == [] and out["questions"] == []
    assert out["meta"]["used"] is False and out["meta"]["error"].startswith(error)


def test_a_slow_model_times_out(monkeypatch):
    monkeypatch.setattr(hp, "MODEL_TIMEOUT_S", 0.05)
    monkeypatch.setattr("core.llm_backend.async_llm_call", Scripted({}, delay=1))
    bash("ls")
    assert interpret()["meta"]["error"].startswith("TimeoutError")


def test_no_purpose_or_no_evidence_skips_the_model(model):
    assert interpret("   ")["meta"]["error"].startswith("no purpose")
    assert interpret()["meta"]["error"] == "nothing observed yet"
    assert model.calls == []


def test_a_fenced_answer_is_read(model):
    bash("npm publish")
    model.answer = "Here you go:\n```json\n" + json.dumps(
        {"ask": [{"shape": "npm publish", "reason": "publishes"}]}) + "\n```"
    assert [a["shape"] for a in interpret()["asks"]] == ["npm publish"]


# ── in the draft ─────────────────────────────────────────────────────


def test_asks_become_lines_never_suggested_and_disagreements_become_questions(model):
    bash("npm publish", devices=("a", "b"))
    bash("docker build")
    bash("curl https://pypi.org/simple/")
    bash("git push origin main")                       # already asks: no question
    model.answer = {
        "shapes": [{"kind": "exec", "shape": "docker build", "needed": "no", "reason": "no containers"},
                   {"kind": "exec", "shape": "git push", "needed": "no", "reason": "x"},
                   {"kind": "net", "shape": "pypi.org:443 GET /simple", "needed": "no",
                    "reason": "not a python team"}],
        "ask": [{"shape": "docker build", "reason": "builds images"}],
        "questions": [{"text": "Does this team publish to npm?", "shapes": ["npm publish"]}]}
    m = interpret()
    d = hd.build(T, NAME, model=m)
    asks = {i["value"]: i for i in by(d, op="ask")}
    assert set(asks) == {"npm publish*", "docker build*"}     # deterministic + model
    assert asks["docker build*"]["evidence"]["from_purpose"] is True
    assert all(not i["suggested"] and i["status"] == "pending" for i in asks.values())
    purpose_qs = [q for q in d["questions"] if q["kind"] == "purpose"]
    assert [q["value"]["shapes"] for q in purpose_qs] == [["npm publish"], ["docker build"]]
    assert {o["id"] for o in purpose_qs[0]["options"]} == {"ask", "keep"}
    assert "no containers" in purpose_qs[1]["text"]
    assert [n["shape"] for n in d["notices"]] == ["pypi.org:443 GET /simple"]
    assert d["model"]["used"] and d["purpose_result"] == m
    # answering does not ask the model again, and "ask" makes an accepted line
    calls = len(model.calls)
    d2 = hd.build(T, NAME, answers={purpose_qs[1]["id"]: "ask"}, previous=d)
    assert len(model.calls) == calls
    assert [q["kind"] for q in d2["questions"]].count("purpose") == 2
    line = next(i for i in d2["items"] if i["question"] == purpose_qs[1]["id"])
    assert (line["op"], line["value"], line["status"]) == ("ask", "docker build*", "accepted")


def test_denied_questions_carry_the_purpose_verdict(model):
    bash("curl https://sast.votal.ai/login", "deny")
    bash("curl https://registry.npmjs.org/x", "deny")
    model.answer = {"shapes": [
        {"kind": "net", "shape": "sast.votal.ai:443 GET /login", "needed": "yes",
         "reason": "the team tests its own SAST app"},
        {"kind": "net", "shape": "registry.npmjs.org:443 GET /x", "needed": "unsure", "reason": ""}]}
    d = hd.build(T, NAME, model=interpret("security engineering"))
    v = {q["value"]["host"]: q["purpose"] for q in d["questions"]}
    assert v["sast.votal.ai"] == {"needed": "yes", "reason": "the team tests its own SAST app"}
    assert v["registry.npmjs.org"]["needed"] == "unsure"
    assert all(q["answer"] is None for q in d["questions"])        # never answered for you
    assert d["items"] == []


def test_a_purpose_ask_for_a_denied_command_is_ignored(model):
    bash("npm publish", "deny")
    model.answer = {"ask": [{"shape": "npm publish", "reason": "x"}]}
    assert by(hd.build(T, NAME, model=interpret()), op="ask") == []


# ── the route ────────────────────────────────────────────────────────


@pytest.fixture
def client():
    import api.routes_runtime_profile_draft as r
    app = FastAPI()

    @app.middleware("http")
    async def _tenant(request: Request, call_next):
        request.state.tenant_id = T
        return await call_next(request)
    app.include_router(r.router)
    return TestClient(app)


URL = f"/v1/tenant/me/runtime-profiles/{NAME}/learn/draft"


def test_the_route_calls_the_model_once_per_build(client, model):
    bash("docker build")
    ho.flush()
    model.answer = {"ask": [{"shape": "docker build", "reason": "builds images"}]}
    d = client.post(URL, json={"purpose": "frontend team"}).json()
    assert d["purpose"] == "frontend team" and d["model"]["used"]
    assert json.loads(model.calls[0][1]["content"])["purpose"] == "frontend team"
    assert by(d, op="ask")[0]["value"] == "docker build*"
    d = client.post(URL, json={"use_model": False}).json()
    assert d["model"] == {"used": False, "name": "", "error": "not asked (use_model: false)"}
    assert d["purpose"] == PROFILE["description"] and len(model.calls) == 1
