"""A2A tasks belong to the caller's tenant, decided by its credential.

Spec: docs/specs/a2a-tenant-scope.md. Through the real app, two tenants.
"""

import asyncio
import uuid
from unittest.mock import patch

import pytest

from config.schema import AuthConfig, ShieldConfig
from core.a2a.task import create_task, get_task

TEXT_A, TEXT_B = "message of A", "message of B"


def _message(text, task_id=None):
    params = {"message": {"role": "user", "parts": [{"type": "text", "text": text}]}}
    return {"jsonrpc": "2.0", "id": 1, "params": {**params, **({"id": task_id} if task_id else {})}}


CALLS = {
    "read": lambda c, t, h: c.get(f"/a2a/tasks/{t}", headers=h),
    "continue": lambda c, t, h: c.post("/a2a/tasks/send", json=_message(TEXT_B, t), headers=h),
    "cancel": lambda c, t, h: c.post(f"/a2a/tasks/{t}/cancel", json={"id": 1}, headers=h),
}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    from core.a2a import task
    from storage import tenant_store
    for env in ("SHIELD_TRUSTED_PROXY_SECRET", "SHIELD_TRUSTED_PROXY_IPS", "SHIELD_ADMIN_KEY",
                "SHIELD_A2A_TRUST_TENANT_HEADER", "SHIELD_GUARD_STATE_TRUST_HEADER",
                "SHIELD_WORKLOAD_IDENTITY_PROVIDERS", "SHIELD_A2A_ENFORCE",
                "REDIS_URL", "UPSTASH_REDIS_REST_URL"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    monkeypatch.setattr(task, "_get_redis", lambda: None)
    monkeypatch.setattr(task, "_in_memory_tasks", {})


@pytest.fixture
def seen(monkeypatch):
    """The tenant each guardrail check inside a send was run for."""
    import api.routes_a2a as a2a
    tenants = []

    async def check_input(text, request):
        tenants.append(getattr(request.state, "tenant_id", None))
        return {"safe": True}

    async def check_output(text, request):
        tenants.append(getattr(request.state, "tenant_id", None))
        return {}
    monkeypatch.setattr(a2a, "_run_input_guardrails", check_input)
    monkeypatch.setattr(a2a, "_run_output_guardrails", check_output)
    return tenants


@pytest.fixture
def client(monkeypatch, seen):
    import config.schema as cs
    from starlette.testclient import TestClient
    cfg = ShieldConfig(guardrails={}, auth=AuthConfig(enabled=False), telemetry={}, llm_backend={})
    monkeypatch.setattr(cs, "config", cfg)
    with patch("core.app.load_config", return_value=cfg):
        from core.app import create_app
        return TestClient(create_app())


def _tenant(name):
    from storage.tenant_store import create_tenant
    key = "sk-" + uuid.uuid4().hex
    tid = f"{name}-{uuid.uuid4().hex[:8]}"
    create_tenant(tid, {"name": tid, "plan": "enterprise", "input_guardrails": {},
                        "output_guardrails": {}}, api_keys=[key])
    return tid, key


@pytest.fixture
def two():
    """(tenant A, its key, a task of A, tenant B, its key)"""
    (a, ka), (b, kb) = _tenant("tenant-a"), _tenant("tenant-b")
    task = asyncio.run(create_task(messages=[_message(TEXT_A)["params"]["message"]], tenant_id=a))
    return a, ka, task.id, b, kb


def _untouched(task_id):
    task = asyncio.run(get_task(task_id))
    return task.status == "submitted" and len(task.messages) == 1


def _reached(r):
    return r.status_code == 200 and TEXT_A in r.text


@pytest.mark.parametrize("call", CALLS)
@pytest.mark.parametrize("header", ["X-API-Key", "Authorization"])
def test_a_tenant_uses_its_own_task(client, two, call, header):
    _, ka, task, b, _ = two
    key = {header: f"Bearer {ka}" if header == "Authorization" else ka}
    assert _reached(CALLS[call](client, task, {**key, "X-Tenant-ID": b}))


@pytest.mark.parametrize("call", CALLS)
@pytest.mark.parametrize("names_a", [False, True])
def test_another_tenant_cannot(client, two, call, names_a):
    a, _, task, _, kb = two
    r = CALLS[call](client, task, {"X-API-Key": kb, **({"X-Tenant-ID": a} if names_a else {})})
    assert "not found" in r.text and TEXT_A not in r.text
    assert _untouched(task)


@pytest.mark.parametrize("call", CALLS)
def test_no_key_is_refused(client, two, call):
    a, _, task, _, _ = two
    for headers in ({}, {"X-Tenant-ID": a}, {"X-API-Key": "sk-unknown", "X-Tenant-ID": a}):
        r = CALLS[call](client, task, headers)
        assert r.status_code == 401 and "Authentication required" in r.json()["error"], headers
    assert _untouched(task)


def test_a_new_task_belongs_to_the_tenant_of_the_key(client, two, seen):
    a, _, _, b, kb = two
    r = client.post("/a2a/tasks/send", json=_message(TEXT_B), headers={"X-API-Key": kb, "X-Tenant-ID": a})
    assert r.json()["result"]["tenant_id"] == b
    assert seen == [b, b]                     # and so do the checks run on it
    r = client.post("/a2a/tasks/send", json=_message(TEXT_B), headers={"X-Tenant-ID": a})
    assert r.status_code == 401


@pytest.mark.parametrize("call", CALLS)
def test_a_trusted_proxy_may_name_the_tenant(client, two, call, monkeypatch):
    a, _, task, _, kb = two
    monkeypatch.setenv("SHIELD_TRUSTED_PROXY_SECRET", "proxy-secret")
    proxy = {"X-Tenant-ID": a, "X-Shield-Proxy-Token": "proxy-secret"}
    assert CALLS[call](client, task, {**proxy, "X-Shield-Proxy-Token": "wrong"}).status_code == 401
    assert "not found" in CALLS[call](client, task, {**proxy, "X-API-Key": kb}).text
    assert _reached(CALLS[call](client, task, proxy))


@pytest.mark.parametrize("call", CALLS)
def test_the_escape_hatch_accepts_the_header_but_not_over_a_key(client, two, call, monkeypatch):
    a, _, task, _, kb = two
    monkeypatch.setenv("SHIELD_GUARD_STATE_TRUST_HEADER", "true")       # a different flag
    assert CALLS[call](client, task, {"X-Tenant-ID": a}).status_code == 401
    monkeypatch.setenv("SHIELD_A2A_TRUST_TENANT_HEADER", "true")
    assert "not found" in CALLS[call](client, task, {"X-API-Key": kb, "X-Tenant-ID": a}).text
    assert _reached(CALLS[call](client, task, {"X-Tenant-ID": a}))


def test_an_admin_names_the_tenant(client, two, monkeypatch):
    a, _, task, _, _ = two
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "root-key")
    assert _reached(CALLS["read"](client, task, {"X-Admin-Key": "root-key", "X-Tenant-ID": a}))
    assert CALLS["read"](client, task, {"X-Admin-Key": "root-key"}).status_code == 400


def test_a_sandbox_key_uses_the_sandbox_tenant(client, two):
    r = client.post("/a2a/tasks/send", json=_message(TEXT_B), headers={"X-API-Key": "sk-test-demo"})
    assert r.json()["result"]["tenant_id"] == "test-tenant-001"


def test_key_store_down_is_a_503(client, two, monkeypatch):
    a, _, task, _, _ = two
    monkeypatch.setattr("core.auth._store_is_degraded", lambda: True)
    r = CALLS["read"](client, task, {"X-API-Key": "sk-not-cached", "X-Tenant-ID": a})
    assert r.status_code == 503 and "error" in r.json()
