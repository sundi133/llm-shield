"""Tool call rate limits are counted per tenant.

Spec: docs/specs/tool-rate-limit-tenant-scope.md. The three counts (agent and
tool, agent, session) used to leave the tenant out, so tenants whose agents or
sessions had the same name shared one limit.
"""

import asyncio
import uuid
from unittest.mock import patch

import pytest

from config.schema import AuthConfig, GuardrailConfig, ShieldConfig
from guardrails.agentic.tool.tool_call_rate_limiting import ToolCallRateLimitingGuardrail
from guardrails.base import _request_tenant
from storage.state_store import agentic_state

LIMIT = 3
BOT, TOOL = "research-bot", "calculator_add"
# One limit at a time, so each test knows which count blocked.
LIMITS = {
    "tool": {"per_tool_limits": {TOOL: LIMIT}},
    "agent": {"global_limit": LIMIT},
    "session": {"per_session_limits": {"global": LIMIT}},
}


def _config(settings):
    return ShieldConfig(
        guardrails={"tool_call_rate_limiting": GuardrailConfig(
            enabled=True, action="block", settings={"window_seconds": 60, **settings})},
        auth=AuthConfig(enabled=False), telemetry={}, llm_backend={})


@pytest.fixture(autouse=True)
def _fresh_counts():
    agentic_state._windows.clear()
    yield
    agentic_state._windows.clear()


@pytest.fixture
def limits(monkeypatch):
    import config.schema as cs
    return lambda settings: monkeypatch.setattr(cs, "config", _config(settings))


def call(tenant, *, agent=BOT, tool=TOOL, session="s1", key_tenant=None):
    """One check. `key_tenant` is the tenant the server resolved from the key."""
    async def run():
        _request_tenant.set(key_tenant)
        return await ToolCallRateLimitingGuardrail().check("", {
            "agent_key": agent, "tool_name": tool, "session_id": session, "tenant_id": tenant})
    return asyncio.run(run()).passed


@pytest.mark.parametrize("kind", LIMITS)
def test_one_tenant_over_its_limit_does_not_block_another(limits, kind):
    limits(LIMITS[kind])
    assert [call("tenant-a") for _ in range(LIMIT + 1)] == [True] * LIMIT + [False]
    assert [call("tenant-b") for _ in range(LIMIT + 1)] == [True] * LIMIT + [False]


def test_the_session_limit_still_adds_up_across_agents_of_one_tenant(limits):
    limits(LIMITS["session"])
    assert [call("tenant-a", agent=f"bot-{i}") for i in range(LIMIT + 1)] == [True] * LIMIT + [False]


def test_the_agent_limit_still_adds_up_across_its_tools(limits):
    limits(LIMITS["agent"])
    assert [call("tenant-a", tool=f"tool-{i}") for i in range(LIMIT + 1)] == [True] * LIMIT + [False]


@pytest.mark.parametrize("missing", [None, ""])
def test_calls_with_no_tenant_are_still_limited_on_their_own(limits, missing):
    limits(LIMITS["agent"])
    assert [call(missing) for _ in range(LIMIT + 1)] == [True] * LIMIT + [False]
    assert call("tenant-a")


def test_the_tenant_of_the_key_wins_over_the_one_in_the_context(limits):
    limits(LIMITS["agent"])
    for _ in range(LIMIT):
        assert call("tenant-b", key_tenant="tenant-a")
    assert not call("tenant-a")                     # counted for the key's tenant
    assert call("tenant-b")                         # and not for the one named


def test_an_agent_named_like_a_session_count_shares_nothing_with_it(limits):
    limits({**LIMITS["session"], "per_tool_limits": {"s1:*": LIMIT}})
    for _ in range(LIMIT):
        assert call("tenant-a", agent="sess", tool="s1:*", session="other")
    assert call("tenant-a", session="s1")


# ── through the real entry points ────────────────────────────────────


def _tenant(name):
    from storage.tenant_store import create_tenant
    key = "sk-" + uuid.uuid4().hex
    tid = f"{name}-{uuid.uuid4().hex[:8]}"
    create_tenant(tid, {"name": tid, "plan": "enterprise", "input_guardrails": {},
                        "output_guardrails": {}}, api_keys=[key])
    return tid, key


@pytest.fixture
def no_redis(monkeypatch):
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)


def test_tool_check_counts_each_tenants_agent_on_its_own(limits, no_redis, monkeypatch):
    from starlette.testclient import TestClient
    import config.schema as cs
    import guardrails.agentic.tool.payload_risk as payload_risk

    async def clean(**kw):                          # the model's answer: nothing wrong
        return {"choices": [{"message": {"content": "false,0.9,none,low,clean"}, "finish_reason": "stop"}]}
    monkeypatch.setattr(payload_risk, "async_llm_call", clean)

    limits(LIMITS["agent"])
    with patch("core.app.load_config", return_value=cs.config):
        from core.app import create_app
        client = TestClient(create_app())

    def check(key):
        r = client.post("/v1/shield/tool/check", headers={"X-API-Key": key, "X-User-Role": "analyst"},
                        json={"agent_key": BOT, "tool_name": TOOL, "tool_params": {"a": 1}})
        assert r.status_code == 200, r.text
        [rate] = [g for g in r.json()["guardrail_results"] if g["guardrail"] == "tool_call_rate_limiting"]
        return rate["passed"]

    keys = []
    for name in ("tenant-a", "tenant-b"):
        _, key = _tenant(name)
        r = client.post("/v1/agents/registry", headers={"X-API-Key": key, "X-User-Role": "analyst"},
                        json={"agent_id": BOT, "tools": [TOOL], "role_permissions": {"analyst": [TOOL]}})
        assert r.status_code == 200, r.text
        keys.append(key)
    assert [check(keys[0]) for _ in range(LIMIT + 1)] == [True] * LIMIT + [False]
    assert check(keys[1])


def test_mcp_tool_calls_count_each_tenants_agent_on_its_own(limits, no_redis, monkeypatch):
    from core.mcp import enforcement

    limits(LIMITS["agent"])
    # Only this guard: the others are not what this test is about.
    monkeypatch.setattr(enforcement, "_tool_guard_chain", lambda: [ToolCallRateLimitingGuardrail()])

    def check(tenant):
        async def run():
            _request_tenant.set(None)               # the gateway passes the tenant itself
            return await enforcement.enforce_tool_call(
                TOOL, {"a": 1}, agent_key=BOT, user_role="analyst", tenant_id=tenant,
                tenant_config={}, session_id="s1")
        out = asyncio.run(run())
        [rate] = [g for g in out["results"] if g["guardrail"] == "tool_call_rate_limiting"]
        return rate["passed"]

    a, b = _tenant("tenant-a")[0], _tenant("tenant-b")[0]
    assert [check(a) for _ in range(LIMIT + 1)] == [True] * LIMIT + [False]
    assert check(b)
