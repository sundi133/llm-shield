"""Loop state, delegation chains and token counts are kept per tenant.

Spec: docs/specs/guard-state-tenant-scope.md. Two tenants can use the same
session id; what one does in it never changes the other's checks.
"""

import asyncio
import types
import uuid
from unittest.mock import patch

import pytest

from config.schema import AuthConfig, GuardrailConfig, ShieldConfig
from guardrails.agentic.monitoring.context_window_guardrails import ContextWindowGuardrailsGuardrail
from guardrails.agentic.scope.delegation_control import DelegationControlGuardrail
from guardrails.agentic.scope.loop_detection import LoopDetectionGuardrail
from guardrails.base import _request_tenant
from storage.state_store import agentic_state

SESSION = "s1"
# case: (guard, the calls that lead up to a trip, the call that then trips)
GUARDS = {
    "loop_cooldown": (LoopDetectionGuardrail,
                      [{"tool_name": "search", "tool_params_hash": "h"}] * 3,
                      {"tool_name": "other"}),
    "loop_errors": (LoopDetectionGuardrail,
                    [{"tool_name": f"t{i}", "error": True} for i in range(4)],
                    {"tool_name": "t9", "error": True}),                # the fifth in a row
    "delegation": (DelegationControlGuardrail,
                   [{"agent_key": "a1", "delegate_to": "a2"}],
                   {"agent_key": "a2", "delegate_to": "a1"}),           # back to a1
    "context_window": (ContextWindowGuardrailsGuardrail,
                       [{"total_tokens": 100}] * 2,
                       {"total_tokens": 900}),                          # nine times more
}


@pytest.fixture(autouse=True)
def cfg(monkeypatch):
    import config.schema as cs
    cfg = ShieldConfig(guardrails={cls.name: GuardrailConfig(enabled=True, action="block", settings={})
                                   for cls, *_ in GUARDS.values()},
                       auth=AuthConfig(enabled=False), telemetry={}, llm_backend={})
    monkeypatch.setattr(cs, "config", cfg)

    def wipe():
        for k in [k for p in ("loop:", "delegation:", "ctx_window:") for k in agentic_state.keys(p)]:
            agentic_state.delete(k)
    wipe()
    yield cfg
    wipe()


def call(kind, tenant, ctx, key_tenant=None):
    async def run():
        _request_tenant.set(key_tenant)
        return await GUARDS[kind][0]().check("", {
            "agent_key": "bot", "session_id": SESSION, "tenant_id": tenant, **ctx})
    return asyncio.run(run())


def lead_up(kind, tenant, key_tenant=None):
    for ctx in GUARDS[kind][1]:
        call(kind, tenant, ctx, key_tenant)


def trips(kind, tenant, key_tenant=None):
    return not call(kind, tenant, GUARDS[kind][2], key_tenant).passed


@pytest.mark.parametrize("kind", GUARDS)
def test_one_tenants_session_does_not_affect_another(kind):
    lead_up(kind, "tenant-a")
    assert not trips(kind, "tenant-b")
    assert trips(kind, "tenant-a")              # still enforced for its own tenant


@pytest.mark.parametrize("kind", GUARDS)
@pytest.mark.parametrize("missing", [None, ""])
def test_calls_with_no_tenant_are_still_checked_on_their_own(kind, missing):
    lead_up(kind, missing)
    assert not trips(kind, "tenant-a")
    assert trips(kind, missing)


@pytest.mark.parametrize("kind", GUARDS)
def test_the_tenant_of_the_key_wins_over_the_one_in_the_context(kind):
    lead_up(kind, "tenant-b", key_tenant="tenant-a")
    assert not trips(kind, "tenant-b")
    assert trips(kind, "tenant-a")


def test_a_message_shows_only_the_tenants_own_chain():
    call("delegation", "tenant-a", {"agent_key": "a1", "delegate_to": "a2"})
    call("delegation", "tenant-b", {"agent_key": "b1", "delegate_to": "b2"})
    r = call("delegation", "tenant-b", {"agent_key": "b2", "delegate_to": "b1"})
    assert not r.passed and r.details["chain"] == ["b1", "b2"]


# ── through the real entry points ────────────────────────────────────


def _tenant(name):
    from storage.tenant_store import create_tenant
    key = "sk-" + uuid.uuid4().hex
    tid = f"{name}-{uuid.uuid4().hex[:8]}"
    create_tenant(tid, {"name": tid, "plan": "enterprise", "input_guardrails": {},
                        "output_guardrails": {}}, api_keys=[key])
    return {"X-API-Key": key}


@pytest.mark.parametrize("kind", GUARDS)
def test_agent_check_keeps_each_tenants_session_apart(kind, cfg, monkeypatch):
    from starlette.testclient import TestClient
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    with patch("core.app.load_config", return_value=cfg):
        from core.app import create_app
        client = TestClient(create_app())
    guard, before, last = GUARDS[kind]

    def check(headers, ctx):
        r = client.post("/v1/shield/agent/check", headers=headers, json={
            "agent_key": "bot", "session_id": SESSION, "guardrails": [guard.name], **ctx})
        assert r.status_code == 200, r.text
        return r.json()["allowed"]
    ka, kb = _tenant("tenant-a"), _tenant("tenant-b")
    for ctx in before:
        check(ka, ctx)
    assert check(kb, last)
    assert not check(ka, last)


def test_a2a_keeps_each_tenants_chain_apart(monkeypatch):
    import api.routes_a2a as a2a
    monkeypatch.setattr(a2a, "_A2A_AUTHZ_GUARDS", [("delegation_control", DelegationControlGuardrail)])

    def blocked(tenant, agent, to):
        request = types.SimpleNamespace(state=types.SimpleNamespace(agent_key=agent),
                                        headers={}, client=None)
        return asyncio.run(a2a._run_a2a_authz(
            request, tenant, {"metadata": {"to_agent": to}}, SESSION))["blocked"]
    assert not blocked("tenant-a", "a1", "a2")
    assert not blocked("tenant-b", "a2", "a1")
    assert blocked("tenant-a", "a2", "a1")
