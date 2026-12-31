"""Telemetry rows name every policy a message broke (docs/specs/telemetry-policy-tags.md)."""
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import telemetry_policies as tp

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("SHIELD_TELEMETRY_POLICY_NAMES", raising=False)


def broke(*policies, **more):
    return {"primary_violation": {"policy_id": "x", "policy_name": "X", "reasoning": "SECRET"}, **more,
            "violation_details": [{"policy_id": i, "policy_name": n, "action": a, "violation_type": "SECRET",
                                   "reasoning": "SECRET"} for i, n, a in policies]}


def result(details, action="block", passed=False, name="custom_policy_input", message="SECRET"):
    return {"guardrail": name, "passed": passed, "action": action, "message": message, "details": details}


def test_all_policies_most_serious_first_and_nothing_else():
    [e] = tp.entries([result(broke(("a", "A", "warn"), ("b", "B", "block"), ("c", "C", "redact")))],
                     keep_messages=False)
    assert e["policies"] == [{"id": "b", "name": "B", "action": "block"}, {"id": "c", "name": "C", "action": "redact"},
                             {"id": "a", "name": "A", "action": "warn"}]
    assert "SECRET" not in json.dumps(e) and "policies_total" not in e


def test_an_object_result_gives_the_same_entry():
    d = result(broke(("a", "A", "block")))
    r = SimpleNamespace(guardrail_name=d["guardrail"], **{k: d[k] for k in ("passed", "action", "message", "details")})
    assert tp.entries([r]) == tp.entries([d])


def test_limits():
    [e] = tp.entries([result(broke(*((f"p{i}" + "i" * 200, "n" * 500, "block") for i in range(30))))])
    assert len(e["policies"]) == 20 and e["policies_total"] == 30
    assert len(e["policies"][0]["name"]) == 200 and len(e["policies"][0]["id"]) == 100


def test_names_ids_and_duplicates():
    [e] = tp.entries([result(broke(("a", "", "block"), ("b", "Same", "block"), ("c", "Same", "block"),
                                   ("b", "Same", "block"), ("", "", "block")))])
    assert [(p["id"], p["name"]) for p in e["policies"]] == [("a", "a"), ("b", "Same"), ("c", "Same")]


@pytest.mark.parametrize("details", [None, {}, [], "x", {"violation_details": 3}, {"violation_details": [None, 4]},
                                     {"primary_violation": "x"}])
def test_an_unexpected_shape_is_left_out(details):
    assert tp.entries([result(details, message="m")]) == [
        {"guardrail": "custom_policy_input", "passed": False, "action": "block", "message": "m"}]


def test_fallbacks_passed_results_and_the_cap():
    [e] = tp.entries([result({"primary_violation": {"policy_id": "x", "policy_name": "X"}}, action="warn")])
    assert e["policies"] == [{"id": "x", "name": "X", "action": "warn"}]
    assert "policies" not in tp.entries([result(broke(("a", "A", "block")), passed=True)])[0]
    assert tp.policy_fields(broke(("a", "A", "block")), "warn", at_most=True)["policies"][0]["action"] == "warn"
    assert tp.entries(None) == []


def test_off_gives_the_old_rows(monkeypatch):
    monkeypatch.setenv("SHIELD_TELEMETRY_POLICY_NAMES", "off")
    assert set(tp.entries([result(broke(("a", "A", "block")))])[0]) == {"guardrail", "passed", "action", "message"}


def test_names_for_search():
    row = {"input_guardrails": tp.entries([result(broke(("a", "A", "warn"), ("b", "B", "block")))]),
           "output_guardrails": [{"guardrail": "x"}, None, {"policies": "x"}, {"policies": [{"id": "c", "name": "C"}, 3]}]}
    assert tp.names(row) == ["B", "A", "C"]
    assert tp.names({"input_guardrails": None}) == [] and tp.names(None) == []


def test_every_writer_uses_the_helper():
    """These three check no policies: one fixed guardrail each."""
    fixed = {"api/routes_mcp.py", "api/routes_topic.py", "api/routes_action.py"}
    by_hand = re.compile(r'"(?:in|out)put_guardrails":\s*\[\s*\{\s*"guardrail"')
    found = {str(p.relative_to(ROOT)) for d in ("api", "core", "storage") for p in (ROOT / d).rglob("*.py")
             if by_hand.search(p.read_text(encoding="utf-8"))}
    # The two browser checks add the helper's fields to their own short entries.
    assert found - fixed == {"core/ai_reply.py", "core/copy_controls.py"}
    for name in found - fixed:
        assert '.get("policies")' in (ROOT / name).read_text(encoding="utf-8")


def test_the_page_escapes_names():
    page = (ROOT / "static/tenant.html").read_text(encoding="utf-8")
    body = page[page.index("function telemetryPolicyTag("):page.index("function telemetryPolicyList(")]
    assert body.count("${escapeHtml(name)}") == 2 and "${name}" not in body


# ── through the routes ───────────────────────────────────────────────────

from tests.test_device_remote_model_server import DEVICE_KEY, PROMPT, REASON, TENANT_KEY, client  # noqa: E402,F401

DETAILS = {"violation_details": [
    {"policy_id": "p1", "policy_name": "No tax advice", "action": "warn", "violation_type": REASON},
    {"policy_id": "p2", "policy_name": "No pricing", "action": "block", "violation_type": REASON}],
    "primary_violation": {"policy_id": "p2", "policy_name": "No pricing", "reasoning": REASON}}
TAGS = [{"id": "p2", "name": "No pricing", "action": "block"}, {"id": "p1", "name": "No tax advice", "action": "warn"}]


@pytest.fixture
def two_policies(client, monkeypatch):  # noqa: F811
    async def blocked(message, context, start):
        return {"safe": False, "action": "block", "inference_time_ms": 5,
                "guardrail_results": [result(DETAILS, message=REASON)]}
    monkeypatch.setattr("api.routes_classify._classify_with_defaults", blocked)
    return client


def test_a_laptop_row_names_the_policies_and_none_of_the_prompt(two_policies):
    two_policies.post("/guardrails/input", json={"message": PROMPT}, headers={"X-API-Key": DEVICE_KEY})
    row = two_policies.entries[-1]
    [e] = row["metadata"]["input_guardrails"]
    assert e["policies"] == TAGS and e["message"] == "" and row["input_text"] == ""
    assert "62%" not in json.dumps(row) and REASON not in json.dumps(row)


def test_an_api_row_keeps_its_message_and_gains_the_list(two_policies):
    answer = two_policies.post("/guardrails/input", json={"message": PROMPT}, headers={"X-API-Key": TENANT_KEY})
    [e] = two_policies.entries[-1]["metadata"]["input_guardrails"]
    assert e == {"guardrail": "custom_policy_input", "passed": False, "action": "block", "message": REASON,
                 "policies": TAGS}
    assert "policies" not in answer.json()["guardrail_results"][0]      # the answer does not change


def test_the_browser_reply_and_copy_rows_name_them_but_the_answer_does_not(monkeypatch):
    import asyncio
    from core import ai_reply, copy_controls
    r = SimpleNamespace(passed=False, action="block", details=DETAILS)

    async def run(text, tenant_config, settings, ctx):
        return [("custom_policy_output", r)]
    monkeypatch.setattr(ai_reply, "run_checks", run)
    ids = dict(tenant_id="t", agent_id="", device_id="d", run_id="r")
    cfg = {"input_guardrails": {}, "output_guardrails": {}, ai_reply.CONFIG_KEY: {"enabled": True, "action": "flag"}}
    ctx = {"destination": "chatgpt.com"}
    body = asyncio.run(ai_reply.inspect("hello", cfg, ai_reply.tenant_settings(cfg), ctx))
    assert "No pricing" not in json.dumps(body)
    [e] = ai_reply.telemetry_row(body, ctx, **ids)["metadata"]["output_guardrails"]
    # "flag" only marks the reply, so neither policy may read as a block.
    assert [(p["name"], p["action"]) for p in e["policies"]] == [("No tax advice", "warn"), ("No pricing", "warn")]
    assert e["message"] == ""
    row = copy_controls.telemetry_row(copy_controls.SOURCE_COPY, body, ctx, **ids)
    assert row["metadata"]["output_guardrails"][0]["policies"] == e["policies"]


def test_output_policies_say_their_action():
    import asyncio
    from unittest.mock import patch
    from guardrails.output.custom_policy import CustomPolicyOutputGuardrail
    g = CustomPolicyOutputGuardrail()
    g._temp_config = {"action": "pass", "settings": {"policies": [
        {"policy_id": i, "name": i.upper(), "description": "d", "prompt": "x", "action": a, "enabled": True, "stage": "output"}
        for i, a in (("a", "warn"), ("b", "block"))]}}

    async def llm(*a, **k):
        return {"choices": [{"message": {"content": "true,0.99,hit,reason"}}]}
    with patch("guardrails.output.custom_policy.async_llm_call", llm):
        r = asyncio.run(g.check("text", {}))
    [e] = tp.entries([r])
    assert e["policies"] == [{"id": "b", "name": "B", "action": "block"}, {"id": "a", "name": "A", "action": "warn"}]


# ── search ───────────────────────────────────────────────────────────────


def test_search_finds_every_policy_and_the_read_returns_them(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_tenant_self as rts
    for k in ("SHIELD_CLICKHOUSE_URL", "SHIELD_TELEMETRY_BACKEND"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "off")
    monkeypatch.setattr("storage.tenant_store._get_redis", lambda: None)

    def row(i, guardrails):
        return {"id": f"r{i}", "timestamp": f"2026-12-30T01:00:0{i}Z", "agent_key": "a", "input_text": "hello",
                "action_taken": "block", "latency_ms": 1,
                "metadata": {"kind": "agent_chat_telemetry", "tenant_id": "t1", "stage": "input",
                             "tool_calls": [], "input_guardrails": guardrails}}

    async def query(*a, **k):
        return [row(1, tp.entries([result(DETAILS, message="m")])),
                row(2, [{"guardrail": "custom_policy_input", "passed": False, "action": "block", "message": "m"}])]
    monkeypatch.setattr(rts.audit_logger, "query", query)
    app = FastAPI()

    @app.middleware("http")
    async def tenant(request, call_next):
        request.state.tenant_id, request.state.tenant_config = "t1", {}
        return await call_next(request)
    app.include_router(rts.router)
    c = TestClient(app)

    def ask(**params):
        r = c.get("/v1/tenant/me/telemetry", params=params)
        assert r.status_code == 200, r.text
        return next(v for v in r.json().values() if isinstance(v, list))
    assert len(ask()) == 2                       # the row without a list still shows
    [hit] = ask(q="TAX advice")                  # broken, but not the most serious one
    assert hit["input_guardrails"][0]["policies"] == TAGS
    assert ask(q="not a policy") == []


def test_clickhouse_search_reads_the_same_names():
    from storage.telemetry_queries import _HAYSTACK
    for part in ("'policies'", "'name'", "'input_guardrails'", "'output_guardrails'"):
        assert part in _HAYSTACK
