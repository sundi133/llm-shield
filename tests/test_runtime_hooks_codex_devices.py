"""Codex hooks for Votal device agent callers (docs/specs/rmm-kit-codex-hooks.md
task 3): the fleet switch covers Codex next to Claude Code."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from api import routes_hooks
from core.dlp import agent_hooks
from core.dlp import devices as dv
from core.runtime_policy import hooks as rt_hooks

PRE = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s1",
       "tool_input": {"command": "ls"}}


@pytest.fixture
def client(monkeypatch):
    seen = []

    def setting_for(tenant_id, fleet, coding_agent, now=None):
        seen.append((tenant_id, fleet, coding_agent))
        return dict(STATE["setting"], agent=coding_agent.replace("_", "-"))

    monkeypatch.setattr(dv, "caller_device_cached",
                        lambda request: ("acme", "dev_1", {"fleet": "eng"}))
    monkeypatch.setattr(agent_hooks, "setting_for", setting_for)
    monkeypatch.setattr(routes_hooks, "_requires_profile", lambda request, tenant_id: False)
    app = FastAPI()
    app.include_router(routes_hooks.router)
    c = TestClient(app)
    c.seen = seen
    return c


STATE = {"setting": {"mode": "off", "on_unreachable": "allow"}}


@pytest.fixture(autouse=True)
def _mode():
    STATE["setting"] = {"mode": "off", "on_unreachable": "allow"}
    yield


def test_codex_is_a_coding_agent_the_fleet_switch_covers():
    assert "codex" in agent_hooks.CODING_AGENTS
    assert agent_hooks.DEFAULT_AGENTS == {"claude_code": "claude-code"}   # bundles unchanged
    assert agent_hooks.DEFAULT_AGENT_IDS["codex"] == "codex"
    errors: list[str] = []
    block = agent_hooks.validate({"agents": {"claude_code": "claude-code", "codex": "codex"},
                                  "fleets": {"eng": {"mode": "enforce"}}}, errors,
                                 valid_fleet=lambda f: True, max_fleets=10)
    assert not errors and block["agents"]["codex"] == "codex"
    assert agent_hooks.resolve({"agent_hooks": block}, "eng")["agents"]["codex"] == "codex"


def test_a_block_without_agents_still_covers_claude_code_only():
    errors: list[str] = []
    block = agent_hooks.validate({"fleets": {}}, errors, valid_fleet=lambda f: True, max_fleets=10)
    assert block["agents"] == {"claude_code": "claude-code"}


def test_device_callers_get_codex_hooks_now(client):
    r = client.post("/v1/shield/hooks/codex", json=PRE)
    assert r.status_code == 200 and r.json() == {}                     # off: nothing checked
    assert client.seen == [("acme", "eng", "codex")]
    client.post("/v1/shield/hooks/claude-code", json=PRE)
    assert client.seen[-1] == ("acme", "eng", "claude_code")


def test_an_enforced_codex_deny_answers_in_codex_shape(client, monkeypatch):
    STATE["setting"] = {"mode": "enforce", "on_unreachable": "allow"}
    monkeypatch.setattr(rt_hooks, "decide", lambda cp, payload, hosts: rt_hooks.Decision(
        "deny", "tool", "Bash", "not allowed here"))
    r = client.post("/v1/shield/hooks/codex", json=PRE).json()
    out = r.get("hookSpecificOutput") or {}
    assert r.get("decision") == "block" or out.get("permissionDecision") == "deny", r
    assert "not allowed here" in str(r)


def test_monitor_records_and_lets_codex_through(client, monkeypatch):
    STATE["setting"] = {"mode": "monitor", "on_unreachable": "allow"}
    monkeypatch.setattr(rt_hooks, "decide", lambda cp, payload, hosts: rt_hooks.Decision(
        "deny", "tool", "Bash", "not allowed here"))
    assert client.post("/v1/shield/hooks/codex", json=PRE).json() == {}


def test_a_codex_prompt_from_a_device_goes_to_the_prompt_check(client, monkeypatch):
    STATE["setting"] = {"mode": "enforce", "on_unreachable": "allow"}
    called = {}

    async def prompt(request, background, **kw):
        called.update(kw)
        return {"decision": "block", "reason": "Blocked by Votal Shield: x"}
    monkeypatch.setattr(routes_hooks, "_user_prompt_submit", prompt)
    r = client.post("/v1/shield/hooks/codex",
                    json={"hook_event_name": "UserPromptSubmit", "prompt": "encrypt a file"})
    assert r.json()["decision"] == "block"
    assert called["target"] == routes_hooks.TARGET_CODEX and called["device_id"] == "dev_1"
    assert called["fleet"] == "eng" and called["agent"] == "codex"
