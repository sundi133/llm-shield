"""Memory counts, retention and confirmations are kept per tenant, and every
key any guard writes to the in-memory store carries the tenant.

Spec: docs/specs/guard-state-tenant-scope.md.
"""

import asyncio
import re
import time
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from config.schema import AuthConfig, GuardrailConfig, ShieldConfig
from guardrails.agentic.memory.memory_guardrails import MemoryGuardrailsGuardrail
from guardrails.agentic.memory.memory_retention_policies import MemoryRetentionPoliciesGuardrail
from guardrails.agentic.tool.sensitive_action_confirmation import SensitiveActionConfirmationGuardrail
from guardrails.base import _request_tenant
from storage.state_store import StateStore, agentic_state

SESSION, TOOL, WRITES = "s1", "delete_account", 2
CHECK, CLEANUP = "/v1/shield/memory/check", "/v1/shield/memory/cleanup"
CONFIRM = "/v1/shield/tool/confirm"


@pytest.fixture(autouse=True)
def cfg(monkeypatch):
    import config.schema as cs
    from storage import tenant_store
    for env in ("SHIELD_TRUSTED_PROXY_SECRET", "SHIELD_TRUSTED_PROXY_IPS", "SHIELD_ADMIN_KEY",
                "SHIELD_GUARD_STATE_TRUST_HEADER", "SHIELD_GUARD_REQUIRE_KEY",
                "SHIELD_WORKLOAD_IDENTITY_PROVIDERS"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    cfg = ShieldConfig(guardrails={
        "memory_guardrails": GuardrailConfig(
            enabled=True, action="block", settings={"max_writes_per_session": WRITES}),
        "memory_retention_policies": GuardrailConfig(enabled=True, action="block", settings={}),
        "sensitive_action_confirmation": GuardrailConfig(
            enabled=True, action="block", settings={"require_confirmation": [TOOL]}),
    }, auth=AuthConfig(enabled=False), telemetry={}, llm_backend={})
    monkeypatch.setattr(cs, "config", cfg)

    def wipe():
        for k in [k for p in ("mem_guard:", "retention:", "confirm:") for k in agentic_state.keys(p)]:
            agentic_state.delete(k)
    wipe()
    yield cfg
    wipe()


@pytest.fixture
def client(cfg):
    from starlette.testclient import TestClient
    with patch("core.app.load_config", return_value=cfg):
        from core.app import create_app
        return TestClient(create_app())


def _tenant(name):
    from storage.tenant_store import create_tenant
    key = "sk-" + uuid.uuid4().hex
    tid = f"{name}-{uuid.uuid4().hex[:8]}"
    create_tenant(tid, {"name": tid, "plan": "enterprise", "input_guardrails": {},
                        "output_guardrails": {}}, api_keys=[key])
    return tid, {"X-API-Key": key}


@pytest.fixture
def two(client):
    return (*_tenant("tenant-a"), *_tenant("tenant-b"))


def run(guard, tenant, ctx, key_tenant=None):
    async def go():
        _request_tenant.set(key_tenant)
        return await guard().check("", {"agent_key": "bot", "session_id": SESSION,
                                        "tenant_id": tenant, **ctx})
    return asyncio.run(go())


# ── memory ───────────────────────────────────────────────────────────


def _write(client, headers):
    r = client.post(CHECK, headers=headers, json={
        "agent_key": "bot", "operation": "write", "memory_key": "notes", "memory_value": "v",
        "session_id": SESSION, "guardrails": ["memory_guardrails", "memory_retention_policies"]})
    assert r.status_code == 200, r.text
    return r.json()["allowed"]


def test_one_tenant_over_its_memory_limit_does_not_block_another(client, two):
    _, ka, _, kb = two
    assert [_write(client, ka) for _ in range(WRITES + 1)] == [True] * WRITES + [False]
    assert _write(client, kb)
    assert not _write(client, ka)


def test_memory_calls_with_no_tenant_are_still_limited_on_their_own(client, two):
    a, ka, _, _ = two
    assert [_write(client, {}) for _ in range(WRITES + 1)] == [True] * WRITES + [False]
    assert _write(client, {"X-Tenant-ID": a})       # a named tenant still works on a check
    assert _write(client, ka) and not _write(client, ka)    # and counts with its key's calls


def _expired_entry(client, headers, memory_key):
    """Save an entry for the caller, then move its expiry to the past."""
    before = set(agentic_state.keys("retention:"))
    assert client.post(CHECK, headers=headers, json={
        "agent_key": "bot", "operation": "write", "memory_key": memory_key,
        "memory_value": "v", "guardrails": ["memory_retention_policies"]}).json()["allowed"]
    [key] = set(agentic_state.keys("retention:")) - before
    agentic_state.set(key, {**agentic_state.get(key), "expires_at": time.time() - 1})


def test_retention_is_checked_against_the_tenants_own_entry(client, two):
    _, ka, _, kb = two
    _expired_entry(client, ka, "notes")

    def read(headers):
        return client.post(CHECK, headers=headers, json={
            "agent_key": "bot", "operation": "read", "memory_key": "notes",
            "guardrails": ["memory_retention_policies"]}).json()["allowed"]
    assert read(kb)
    assert not read(ka)


def test_cleanup_purges_only_the_callers_entries(client, two, monkeypatch):
    a, ka, _, kb = two
    _expired_entry(client, ka, "notes:retention:of-a")

    def expired(headers):
        r = client.post(CLEANUP, headers=headers)
        return r.json()["details"]["expired_keys"] if r.status_code == 200 else r.status_code
    assert expired({}) == 401
    assert expired({"X-Tenant-ID": a}) == 401
    assert expired({**kb, "X-Tenant-ID": a}) == []
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "root-key")
    assert expired({"X-Admin-Key": "root-key"}) == 400
    assert expired(ka) == ["notes:retention:of-a"]
    assert expired(ka) == []


# ── confirmation ─────────────────────────────────────────────────────


def _token(tenant, key_tenant=None):
    r = run(SensitiveActionConfirmationGuardrail, tenant, {"tool_name": TOOL}, key_tenant)
    assert r.action == "pending_confirmation"
    return r.details["confirmation_token"]


def _confirm(client, headers, token):
    return client.post(CONFIRM, headers=headers, json={
        "session_id": SESSION, "confirmation_token": token, "tool_name": TOOL}).json()["allowed"]


def test_a_confirmation_counts_only_in_the_tenant_that_asked(client, two):
    a, ka, _, kb = two
    token = _token(a)
    assert not _confirm(client, kb, token)
    assert not _confirm(client, {**kb, "X-Tenant-ID": a}, token)
    assert not _confirm(client, {}, token)
    assert _confirm(client, ka, token)              # still there for its own tenant
    assert not _confirm(client, ka, token)          # once


def test_a_confirmation_with_no_tenant_still_works(client):
    assert _confirm(client, {}, _token(None))


def test_the_tenant_of_the_key_decides_for_a_confirmation(client, two):
    a, ka, b, kb = two
    token = _token(b, key_tenant=a)
    assert not _confirm(client, kb, token)
    assert _confirm(client, ka, token)


def test_mcp_tool_calls_ask_for_confirmation_in_their_own_tenant(client, two, monkeypatch):
    from core.mcp import enforcement
    a, ka, _, kb = two
    monkeypatch.setattr(enforcement, "_tool_guard_chain",
                        lambda: [SensitiveActionConfirmationGuardrail()])

    async def go():
        _request_tenant.set(None)                   # the gateway passes the tenant itself
        return await enforcement.enforce_tool_call(
            TOOL, {}, agent_key="bot", user_role="analyst", tenant_id=a,
            tenant_config={}, session_id=SESSION)
    [ask] = [g for g in asyncio.run(go())["results"] if g["guardrail"] == "sensitive_action_confirmation"]
    token = ask["details"]["confirmation_token"]
    assert not _confirm(client, kb, token)
    assert _confirm(client, ka, token)


# ── every key carries the tenant ─────────────────────────────────────

ROOT = Path(__file__).resolve().parent.parent
DRIFT = {"choices": [{"message": {"content": "true,goal_deviation,0.9"}}]}


def _everything(tenant):
    """Run every guard and store that keeps state, once, for one tenant.
    Returns the files covered."""
    from guardrails.agentic.intent import goal_drift_detection as drift
    from guardrails.agentic.monitoring import context_window_guardrails as window
    from guardrails.agentic.scope import budget_controls, delegation_control, loop_detection
    from guardrails.agentic.taint import taint_store, taint_tracking
    from guardrails.agentic.tool import tool_call_rate_limiting as rate

    def with_settings(guard, **settings):
        def make():
            g = guard()
            g._temp_config = {"enabled": True, "action": "block", "settings": settings}
            return g
        return make
    run(with_settings(budget_controls.BudgetControlsGuardrail,
                      per_agent={"default": {"max_tokens_hourly": 9}}, per_session={"max_tokens": 9}),
        tenant, {"tokens_used": 1})
    for _ in range(3):
        run(loop_detection.LoopDetectionGuardrail, tenant, {"tool_name": "t"})
    run(delegation_control.DelegationControlGuardrail, tenant, {"delegate_to": "other"})
    run(window.ContextWindowGuardrailsGuardrail, tenant, {"total_tokens": 5})
    run(with_settings(rate.ToolCallRateLimitingGuardrail, per_tool_limits={"t": 9}, global_limit=9,
                      per_session_limits={"global": 9}), tenant, {"tool_name": "t"})
    for guard in (MemoryGuardrailsGuardrail, MemoryRetentionPoliciesGuardrail):
        run(guard, tenant, {"operation": "write", "memory_key": "k", "memory_value": "v"})
    run(SensitiveActionConfirmationGuardrail, tenant, {"tool_name": TOOL})
    goal = with_settings(drift.GoalDriftDetectionGuardrail, always_use_llm=True)
    run(goal, tenant, {"goal": "g"})
    with patch("core.llm_backend.async_llm_call", new=AsyncMock(return_value=DRIFT)):
        run(goal, tenant, {"current_action_summary": "x"})
    taint_store.record_taint(SESSION, "tc1", "t", ["SSN"], tenant_id=tenant)
    run(taint_tracking.DataTaintTrackingGuardrail, tenant, {"input_sources": ["tc1"], "tool_call_id": "tc2"})
    return {"scope/budget_controls.py", "scope/loop_detection.py", "scope/delegation_control.py",
            "monitoring/context_window_guardrails.py", "tool/tool_call_rate_limiting.py",
            "memory/memory_guardrails.py", "memory/memory_retention_policies.py",
            "tool/sensitive_action_confirmation.py", "intent/intent_store.py", "taint/taint_store.py"}


def test_every_guard_state_key_carries_the_tenant(monkeypatch):
    """A new guard that keeps state must be added to _everything, and put the
    tenant right after the prefix: state_tenant(ctx) in guardrails/base.py."""
    written = []
    for name in ("set", "increment"):
        real = getattr(StateStore, name)
        monkeypatch.setattr(StateStore, name, lambda self, key, *a, _real=real, **kw: (
            written.append(key) if self is agentic_state else None, _real(self, key, *a, **kw))[1])
    try:
        covered = _everything("tenant-x")
    finally:
        for key in set(written):
            agentic_state.delete(key)
    assert len({k.split(":")[0] for k in written}) == len(covered)
    assert [k for k in written if k.split(":")[1] != "tenant-x"] == []

    users = {str(p.relative_to(ROOT / "guardrails/agentic")) if p.is_relative_to(ROOT / "guardrails/agentic")
             else str(p.relative_to(ROOT))
             for folder in ("guardrails", "api", "core", "storage")
             for p in (ROOT / folder).rglob("*.py")
             if re.search(r"\bagentic_state\b", p.read_text(encoding="utf-8"))}
    # api/routes_agent.py only reads, with the budget guard's own key builders.
    assert users - {"storage/state_store.py", "api/routes_agent.py"} == covered


# ── SHIELD_GUARD_REQUIRE_KEY ─────────────────────────────────────────

CALLS = {
    "/v1/shield/agent/check": {"agent_key": "bot", "session_id": SESSION, "tool_name": "t"},
    CHECK: {"agent_key": "bot", "operation": "read", "memory_key": "notes"},
    CONFIRM: {"session_id": SESSION, "confirmation_token": "none", "tool_name": TOOL},
}


@pytest.mark.parametrize("path", CALLS)
@pytest.mark.parametrize("mode,status", [("off", 200), ("warn", 200), ("enforce", 401)])
def test_enforce_needs_a_key_on_the_checks(client, two, monkeypatch, path, mode, status):
    a, ka, _, _ = two
    monkeypatch.setenv("SHIELD_GUARD_REQUIRE_KEY", mode)
    for headers in ({}, {"X-Tenant-ID": a}, {"X-API-Key": "sk-unknown"}):
        assert client.post(path, headers=headers, json=CALLS[path]).status_code == status, headers
    assert client.post(path, headers=ka, json=CALLS[path]).status_code == 200


def test_enforce_leaves_an_admin_able_to_read_stored_state(client, two, monkeypatch):
    monkeypatch.setenv("SHIELD_GUARD_REQUIRE_KEY", "enforce")
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "root-key")
    r = client.post("/v1/shield/agent/budget", json={"agent_key": "bot"},
                    headers={"X-Admin-Key": "root-key", "X-Tenant-ID": two[0]})
    assert r.status_code == 200, r.text
