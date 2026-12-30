"""Goals, taint labels and budgets are kept per tenant.

Spec: docs/specs/guard-state-tenant-scope.md. Two tenants can use the same
session id or agent name; each one sees and uses only its own state.
"""

import asyncio
import time
import uuid
from unittest.mock import AsyncMock, patch

import pytest

from config.schema import AuthConfig, GuardrailConfig, ShieldConfig
from guardrails.base import _request_tenant
from storage.state_store import agentic_state

SESSION, BOT = "s1", "research-bot"
GOAL, TAINT, BUDGET = "/v1/shield/agent/goal", "/v1/shield/tool/taint", "/v1/shield/agent/budget"
CHECK = "/v1/shield/agent/check"
HOURLY = 1000
READS = {
    "goal": lambda c, h: c.get(GOAL, params={"session_id": SESSION}, headers=h),
    "taint": lambda c, h: c.get(TAINT, params={"session_id": SESSION}, headers=h),
    "budget": lambda c, h: c.post(BUDGET, json={"agent_key": BOT, "session_id": SESSION}, headers=h),
}
EMPTY = {"goal": lambda b: b["goal"] is None,
         "taint": lambda b: b["active_taints"] == {} and b["taint_graph"] == {},
         "budget": lambda b: b["usage"] == {}}
OF_A = {"goal": lambda b: b["goal"]["goal"] == "goal of A",
        "taint": lambda b: b["active_taints"]["tc1"]["tool_name"] == "tool_of_a"
        and b["taint_graph"]["tc1"][0]["to"] == "tc2",
        "budget": lambda b: b["usage"]["tokens_hourly"] == 100 and b["usage"]["session_tokens"] == 100}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    from storage import tenant_store
    for env in ("SHIELD_TRUSTED_PROXY_SECRET", "SHIELD_TRUSTED_PROXY_IPS", "SHIELD_ADMIN_KEY",
                "SHIELD_GUARD_STATE_TRUST_HEADER", "SHIELD_GUARD_REQUIRE_KEY",
                "SHIELD_WORKLOAD_IDENTITY_PROVIDERS", "REDIS_URL", "UPSTASH_REDIS_REST_URL"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    for store in ("intent.intent_store", "taint.taint_store"):
        monkeypatch.setattr(f"guardrails.agentic.{store}._get_redis", lambda: None)

    def wipe():
        for prefix in ("intent:", "taint:", "budget:"):
            for k in agentic_state.keys(prefix):
                agentic_state.delete(k)
            for k in [k for k in tenant_store._fallback_store if k.startswith(prefix)]:
                del tenant_store._fallback_store[k]
    wipe()
    yield
    wipe()


@pytest.fixture
def config(monkeypatch):
    import config.schema as cs
    cfg = ShieldConfig(
        guardrails={"budget_controls": GuardrailConfig(enabled=True, action="block", settings={
            "per_agent": {"default": {"max_tokens_hourly": HOURLY}},
            "per_session": {"max_tokens": HOURLY}})},
        auth=AuthConfig(enabled=False), telemetry={}, llm_backend={})
    monkeypatch.setattr(cs, "config", cfg)
    return cfg


@pytest.fixture
def client(config):
    from starlette.testclient import TestClient
    with patch("core.app.load_config", return_value=config):
        from core.app import create_app
        return TestClient(create_app())


def _tenant(name):
    from storage.tenant_store import create_tenant
    key = "sk-" + uuid.uuid4().hex
    tid = f"{name}-{uuid.uuid4().hex[:8]}"
    create_tenant(tid, {"name": tid, "plan": "enterprise", "input_guardrails": {},
                        "output_guardrails": {}}, api_keys=[key])
    return tid, {"X-API-Key": key}


def _spend(client, headers, tokens, session=SESSION):
    r = client.post(CHECK, headers=headers, json={
        "agent_key": BOT, "session_id": session, "tokens_used": tokens,
        "guardrails": ["budget_controls"]})
    assert r.status_code == 200, r.text
    return r.json()["allowed"]


@pytest.fixture
def a_and_b(client):
    """Tenant A with a goal, a label and some usage; tenant B with nothing."""
    from guardrails.agentic.taint.taint_store import record_flow_edge, record_taint
    (a, ka), (b, kb) = _tenant("tenant-a"), _tenant("tenant-b")
    r = client.post(GOAL, headers={**ka, "X-Tenant-ID": a},
                    json={"session_id": SESSION, "agent_key": BOT, "goal": "goal of A"})
    assert r.status_code == 200, r.text
    record_taint(SESSION, "tc1", "tool_of_a", ["SSN"], tenant_id=a)
    record_flow_edge(SESSION, "tc1", "tc2", ["SSN"], tenant_id=a)
    assert _spend(client, ka, 100)
    return (a, ka), (b, kb)


# ── the three reads ──────────────────────────────────────────────────


@pytest.mark.parametrize("kind", READS)
def test_a_tenant_reads_its_own_state(client, a_and_b, kind):
    (_, ka), _b = a_and_b
    r = READS[kind](client, ka)
    assert r.status_code == 200 and OF_A[kind](r.json()), r.text


@pytest.mark.parametrize("kind", READS)
@pytest.mark.parametrize("names_a", [False, True])
def test_another_tenant_reads_only_its_own(client, a_and_b, kind, names_a):
    (a, _), (_, kb) = a_and_b
    r = READS[kind](client, {**kb, **({"X-Tenant-ID": a} if names_a else {})})
    assert r.status_code == 200 and EMPTY[kind](r.json()), r.text


@pytest.mark.parametrize("kind", ["goal", "taint"])      # budgets are in memory only
def test_the_durable_copy_follows_the_same_rule(client, a_and_b, kind):
    (a, ka), (_, kb) = a_and_b
    for prefix in ("intent:", "taint:"):
        for k in agentic_state.keys(prefix):
            if not k.endswith(":graph"):
                agentic_state.delete(k)
    assert EMPTY[kind](READS[kind](client, {**kb, "X-Tenant-ID": a}).json())
    assert OF_A[kind](READS[kind](client, ka).json())


@pytest.mark.parametrize("kind", READS)
def test_no_key_is_refused(client, a_and_b, kind):
    (a, _), _b = a_and_b
    for headers in ({}, {"X-Tenant-ID": a}, {"X-API-Key": "sk-unknown", "X-Tenant-ID": a}):
        assert READS[kind](client, headers).status_code == 401, headers


def test_a_goal_cannot_be_replaced_from_another_tenant(client, a_and_b):
    (a, ka), (_, kb) = a_and_b
    body = {"session_id": SESSION, "agent_key": BOT, "goal": "goal of B"}
    assert client.post(GOAL, headers={"X-Tenant-ID": a}, json=body).status_code == 401
    assert client.post(GOAL, headers={**kb, "X-Tenant-ID": a}, json=body).status_code == 200
    assert READS["goal"](client, ka).json()["goal"]["goal"] == "goal of A"
    assert READS["goal"](client, kb).json()["goal"]["goal"] == "goal of B"


@pytest.mark.parametrize("kind", READS)
def test_a_trusted_proxy_may_name_the_tenant(client, a_and_b, kind, monkeypatch):
    (a, _), (_, kb) = a_and_b
    monkeypatch.setenv("SHIELD_TRUSTED_PROXY_SECRET", "proxy-secret")
    proxy = {"X-Tenant-ID": a, "X-Shield-Proxy-Token": "proxy-secret"}
    assert OF_A[kind](READS[kind](client, proxy).json())
    assert READS[kind](client, {**proxy, "X-Shield-Proxy-Token": "wrong"}).status_code == 401
    assert EMPTY[kind](READS[kind](client, {**proxy, **kb}).json())      # the key still decides


@pytest.mark.parametrize("kind", READS)
def test_the_escape_hatch_accepts_the_header_but_not_over_a_key(client, a_and_b, kind, monkeypatch):
    (a, _), (_, kb) = a_and_b
    monkeypatch.setenv("SHIELD_GUARD_STATE_TRUST_HEADER", "true")
    assert OF_A[kind](READS[kind](client, {"X-Tenant-ID": a}).json())
    assert READS[kind](client, {}).status_code == 401
    assert READS[kind](client, {"X-Tenant-ID": "a:b"}).status_code == 401
    assert EMPTY[kind](READS[kind](client, {**kb, "X-Tenant-ID": a}).json())


@pytest.mark.parametrize("kind", READS)
def test_an_admin_names_the_tenant(client, a_and_b, kind, monkeypatch):
    (a, _), _b = a_and_b
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "root-key")
    admin = {"X-Admin-Key": "root-key"}
    assert OF_A[kind](READS[kind](client, {**admin, "X-Tenant-ID": a}).json())
    assert READS[kind](client, admin).status_code == 400


@pytest.mark.parametrize("kind", READS)
def test_a_sandbox_key_reads_back_what_it_saved(client, a_and_b, kind, monkeypatch):
    from guardrails.agentic.tool import tool_output_sanitization as tos
    monkeypatch.setattr(tos, "async_llm_call", AsyncMock(return_value={"choices": [
        {"message": {"content": "true,warn,0.95,ssn found"}, "finish_reason": "stop"}]}))
    monkeypatch.setattr(tos.ToolOutputSanitizationGuardrail, "_load_policies_text",
                        staticmethod(lambda t, tool_name="", user_role="": "No SSNs."))
    sandbox = {"X-API-Key": "sk-test-demo"}
    assert EMPTY[kind](READS[kind](client, sandbox).json())
    client.post(GOAL, headers=sandbox, json={"session_id": SESSION, "agent_key": BOT, "goal": "goal of A"})
    assert _spend(client, sandbox, 100)
    r = client.post("/v1/shield/tool/output", headers=sandbox, json={
        "session_id": SESSION, "agent_key": BOT, "tool_name": "tool_of_a", "tool_call_id": "tc1",
        "tool_output": "the record"})
    assert r.status_code == 200, r.text
    for _ in range(50):                             # the label is written in the background
        body = READS[kind](client, sandbox).json()
        if not EMPTY[kind](body):
            break
        time.sleep(0.02)
    if kind == "taint":
        assert body["active_taints"]["tc1"]["tool_name"] == "tool_of_a"
    else:
        assert OF_A[kind](body)


@pytest.mark.parametrize("kind", READS)
def test_key_store_down_is_a_503(client, a_and_b, kind, monkeypatch):
    (a, _), _b = a_and_b
    monkeypatch.setattr("core.auth._store_is_degraded", lambda: True)
    r = READS[kind](client, {"X-API-Key": "sk-not-cached", "X-Tenant-ID": a})
    assert r.status_code == 503


# ── the budgets themselves ───────────────────────────────────────────


@pytest.mark.parametrize("sessions", [("x", "y"), (SESSION, SESSION)], ids=["agent", "session"])
def test_one_tenant_over_budget_does_not_block_another(client, config, sessions):
    if sessions[0] == sessions[1]:                  # leave only the session limit
        config.guardrails["budget_controls"].settings["per_agent"] = {}
    (_, ka), (_, kb) = _tenant("tenant-a"), _tenant("tenant-b")
    assert not _spend(client, ka, HOURLY + 1, sessions[0])
    assert _spend(client, kb, 10, sessions[1])
    assert not _spend(client, ka, 1, sessions[0])   # and A stays blocked


def _budget(tenant, tokens, *, agent=BOT, session=None, key_tenant=None):
    from guardrails.agentic.scope.budget_controls import BudgetControlsGuardrail

    async def run():
        _request_tenant.set(key_tenant)
        return await BudgetControlsGuardrail().check("", {
            "agent_key": agent, "session_id": session, "tokens_used": tokens, "tenant_id": tenant})
    return asyncio.run(run()).passed


@pytest.mark.parametrize("missing", [None, ""])
def test_calls_with_no_tenant_are_still_limited_on_their_own(config, missing):
    assert not _budget(missing, HOURLY + 1)
    assert not _budget(missing, 1)
    assert _budget("tenant-a", 1)


def test_the_tenant_of_the_key_wins_over_the_one_in_the_context(config):
    assert not _budget("tenant-b", HOURLY + 1, key_tenant="tenant-a")
    assert not _budget("tenant-a", 1)
    assert _budget("tenant-b", 1)


def test_an_agent_named_like_a_session_counter_shares_nothing_with_it(client, config):
    _, ka = _tenant("tenant-a")
    assert _spend(client, ka, 100, "s9")
    r = client.post(BUDGET, headers=ka, json={"agent_key": "sess"})
    assert r.json()["usage"] == {}


# ── taint and goals inside the guards ────────────────────────────────


def _run(guard, tenant, ctx, *, temp=None, key_tenant=None):
    async def run():
        _request_tenant.set(key_tenant)
        if temp:
            guard._temp_config = temp
        return await guard.check("", {"session_id": SESSION, "agent_key": BOT, "tenant_id": tenant, **ctx})
    return asyncio.run(run())


def test_a_label_restricts_only_the_tenant_it_belongs_to(config):
    from guardrails.agentic.taint.taint_store import record_taint
    from guardrails.agentic.taint.taint_tracking import DataTaintTrackingGuardrail
    record_taint(SESSION, "tc1", "tool_of_a", ["SSN"], tenant_id="tenant-a")
    ctx = {"input_sources": ["tc1"], "data_clearance": "public"}
    assert not _run(DataTaintTrackingGuardrail(), "tenant-a", ctx).passed
    assert _run(DataTaintTrackingGuardrail(), "tenant-b", ctx).passed
    assert not _run(DataTaintTrackingGuardrail(), "tenant-b", ctx, key_tenant="tenant-a").passed


def test_tool_output_labels_are_recorded_for_the_tenant_of_the_key(config):
    from core.models import GuardrailResult
    from guardrails.agentic.taint.taint_store import get_taint_labels
    from guardrails.agentic.tool.tool_output_sanitization import _record_taint_for
    token = _request_tenant.set("tenant-a")
    try:
        _record_taint_for(
            {"session_id": SESSION, "tool_call_id": "tc1", "tool_name": "t", "tenant_id": "tenant-b"},
            GuardrailResult(passed=False, action="redact", guardrail_name="tool_output_sanitization",
                            message="", details={"findings": "ssn"}))
    finally:
        _request_tenant.reset(token)
    assert get_taint_labels(SESSION, "tc1", tenant_id="tenant-a")
    assert get_taint_labels(SESSION, "tc1", tenant_id="tenant-b") is None


def test_goals_actions_and_drift_are_per_tenant(config):
    from guardrails.agentic.intent.goal_drift_detection import GoalDriftDetectionGuardrail
    from guardrails.agentic.intent.intent_store import get_drift_score, get_goal
    temp = {"enabled": True, "action": "block", "settings": {"always_use_llm": True}}
    drift = {"choices": [{"message": {"content": "true,goal_deviation,0.9"}}]}

    def check(tenant, ctx):
        return _run(GoalDriftDetectionGuardrail(), tenant, ctx, temp=temp)
    for t in ("tenant-a", "tenant-b"):
        assert check(t, {"goal": f"goal of {t}"}).message == "Goal registered for session"
    assert get_goal(SESSION, tenant_id="tenant-a")["goal"] == "goal of tenant-a"

    with patch("core.llm_backend.async_llm_call", new=AsyncMock(return_value=drift)) as llm:
        check("tenant-a", {"current_action_summary": "action of a"})
        check("tenant-b", {"current_action_summary": "action of b"})
    prompt = llm.await_args.kwargs["messages"][0]["content"]
    assert "goal of tenant-b" in prompt and "action of b" in prompt
    assert "goal of tenant-a" not in prompt and "action of a" not in prompt
    # One drifting action each: the second did not add to the first.
    assert get_drift_score(SESSION, tenant_id="tenant-a") == pytest.approx(0.27)
    assert get_drift_score(SESSION, tenant_id="tenant-b") == pytest.approx(0.27)
