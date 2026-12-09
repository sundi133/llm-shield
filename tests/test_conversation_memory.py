"""Conversation memory on /guardrails/input (docs/specs/conversation-memory.md, task 1).

Test data: keywords and a regex only (no real identifiers).
"""
from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

from core import conversation_memory as cm

GUARDS = {
    "keyword_blocklist": {"enabled": True, "action": "block",
                          "settings": {"keywords": ["project falcon"], "case_insensitive": True}},
    "regex_pattern": {"enabled": True, "action": "block", "settings": {"patterns": [
        {"pattern": r"INT-\d{3} \d{3}", "description": "internal ticket", "action": "block"}]}},
}
ON = {cm.CONFIG_KEY: {"enabled": True}}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    cm.reset_for_tests()
    monkeypatch.delenv(cm.KILL_ENV, raising=False)
    # Store synchronously so the next request sees the turn.
    monkeypatch.setattr(cm, "append_bg", lambda key, msg, s, previous_key=None:
                        cm._append_sync(key, msg, s, previous_key))
    yield
    cm.reset_for_tests()


@pytest.fixture(scope="module")
def app():
    import config.schema as cs
    saved = cs.config
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()
    cs.config = saved


def _client(app, device="laptop-1", **extra):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    t = "cm" + uuid.uuid4().hex[:10]
    key = "sk-cm-" + uuid.uuid4().hex
    create_tenant(t, {"name": t, "input_guardrails": dict(GUARDS), **extra}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key, "X-Device-Id": device,
                                 "X-Shield-Destination": "chatgpt.com"})
    c.tenant, c.key = t, key
    return c


def _say(c, text, conv="conv-1", **ctx):
    body = {"message": text, "context": {"conversation_key": conv, **ctx}} if conv else {"message": text}
    r = c.post("/guardrails/input", json=body)
    assert r.status_code == 200, r.text
    return r.json()


# ── settings ────────────────────────────────────────────────────────────────

def test_absent_block_is_off():
    assert cm.tenant_settings({"name": "t"}) is None
    s = cm.normalize_settings({"enabled": True})
    assert (s["max_turns"], s["ttl_s"], s["custom_policies"]) == (8, 1800, True)


def test_strict_validation():
    _, errors = cm.validate_settings({"max_turns": 99, "joined_checks": ["nope"], "x": 1})
    assert len(errors) == 3
    assert cm.validate_settings({"enabled": True, "max_turns": 4})[1] == []


def test_a_chat_needs_a_device_and_a_key():
    assert cm.chat_key("t", "", "chatgpt.com", "c1") is None
    assert cm.chat_key("t", "d", "chatgpt.com", "") is None
    a = cm.chat_key("t", "d1", "chatgpt.com", "c1")
    assert a.startswith("shield:convmem:t:") and a != cm.chat_key("t", "d2", "chatgpt.com", "c1")


# ── through the route ───────────────────────────────────────────────────────

def test_a_phrase_split_across_turns_is_blocked_on_the_second(app):
    c = _client(app, **ON)
    assert _say(c, "the codename is project")["action"] == "pass"
    out = _say(c, "falcon and it ships in may")
    assert out["action"] == "block" and out["safe"] is False
    hit = [g for g in out["guardrail_results"] if g["guardrail"] == "keyword_blocklist" and not g["passed"]]
    assert hit and hit[0]["message"].startswith(cm.JOINED_PREFIX)
    assert hit[0]["details"]["joined_turns"] == 2
    assert out["conversation_memory"] == {"joined": True}


def test_a_pattern_split_across_turns(app):
    c = _client(app, **ON)
    _say(c, "ticket INT-204")
    assert _say(c, "511 please")["action"] == "block"


def test_off_by_default_and_without_a_key_nothing_is_read(app):
    calls = []
    real = cm._read_sync
    with patch.object(cm, "_read_sync", side_effect=lambda *a: calls.append(a) or real(*a)):
        c = _client(app)                       # memory off
        _say(c, "the codename is project")
        assert _say(c, "falcon")["action"] == "pass"
        c2 = _client(app, **ON)                # memory on, but no conversation key
        _say(c2, "the codename is project", conv=None)
        assert _say(c2, "falcon", conv=None)["action"] == "pass"
    assert calls == []


def test_a_blocked_turn_is_not_stored(app):
    c = _client(app, **ON)
    assert _say(c, "project falcon is the plan")["action"] == "block"
    key = cm.chat_key(c.tenant, "laptop-1", "chatgpt.com", "conv-1")
    assert cm._read_sync(key, 8) == []


def test_the_same_turn_twice_is_stored_once(app):
    c = _client(app, **ON)
    _say(c, "hello there")
    _say(c, "hello there")
    key = cm.chat_key(c.tenant, "laptop-1", "chatgpt.com", "conv-1")
    assert len(cm._read_sync(key, 8)) == 1


def test_turns_are_trimmed_to_max_turns(app):
    c = _client(app, **{cm.CONFIG_KEY: {"enabled": True, "max_turns": 2}})
    for i in range(5):
        _say(c, f"turn number {i}")
    key = cm.chat_key(c.tenant, "laptop-1", "chatgpt.com", "conv-1")
    assert cm._texts(cm._read_sync(key, 20)) == ["turn number 3", "turn number 4"]


def test_another_device_does_not_see_this_chat(app):
    c = _client(app, **ON)
    _say(c, "the codename is project")
    from starlette.testclient import TestClient
    other = TestClient(app, headers={"X-API-Key": c.key, "X-Device-Id": "laptop-2",
                                     "X-Shield-Destination": "chatgpt.com"})
    assert _say(other, "falcon")["action"] == "pass"


def test_another_chat_on_the_same_device_is_separate(app):
    c = _client(app, **ON)
    _say(c, "the codename is project", conv="a")
    assert _say(c, "falcon", conv="b")["action"] == "pass"


def test_memory_that_cannot_be_read_judges_the_prompt_alone(app):
    c = _client(app, **ON)
    _say(c, "the codename is project")
    with patch.object(cm, "_read_sync", side_effect=ConnectionError("redis down")):
        assert _say(c, "falcon")["action"] == "pass"
    assert cm.stats["unavailable"] == 1


def test_kill_switch(app, monkeypatch):
    c = _client(app, **ON)
    _say(c, "the codename is project")
    monkeypatch.setenv(cm.KILL_ENV, "off")
    assert _say(c, "falcon")["action"] == "pass"


def test_turns_move_from_the_tab_key_to_the_real_chat_id(app):
    c = _client(app, **ON)
    _say(c, "the codename is project", conv="tab:7:1")
    # The first prompt with the real id is judged with the tab's turns...
    assert _say(c, "falcon", conv="chat-99", previous_key="tab:7:1")["action"] == "block"
    # ...and a sent one moves them under the real id.
    assert _say(c, "unrelated question", conv="chat-99", previous_key="tab:7:1")["action"] == "pass"
    assert cm._read_sync(cm.chat_key(c.tenant, "laptop-1", "chatgpt.com", "tab:7:1"), 8) == []
    moved = cm._texts(cm._read_sync(cm.chat_key(c.tenant, "laptop-1", "chatgpt.com", "chat-99"), 8))
    assert moved == ["the codename is project", "unrelated question"]


def test_a_finding_the_earlier_turns_had_alone_is_not_repeated(app):
    """A warn-level keyword in turn 1 must not turn every later turn into a hit."""
    guards = {"keyword_blocklist": {"enabled": True, "action": "warn",
                                    "settings": {"keywords": ["draft"]}}}
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    t, key = "cm" + uuid.uuid4().hex[:10], "sk-cm-" + uuid.uuid4().hex
    create_tenant(t, {"name": t, "input_guardrails": guards, **ON}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key, "X-Device-Id": "d"})
    assert _say(c, "here is my draft")["action"] == "warn"
    out = _say(c, "thanks, looks good")
    assert out["action"] == "pass" and "conversation_memory" not in out


def test_monitor_mode_still_applies_to_a_joined_block(app):
    c = _client(app, **ON, policy_mode="monitor")
    _say(c, "the codename is project")
    out = _say(c, "falcon")
    assert out["action"] == "monitor" and out["safe"] is True
    assert "keyword_blocklist" in out["would_block"]


def test_an_exception_grant_skips_the_joined_check(app):
    c = _client(app, **ON)
    _say(c, "the codename is project")
    r = c.post("/guardrails/input", json={"message": "falcon", "context": {"conversation_key": "conv-1"}},
               headers={"x-shield-exception-grant": "anything"})
    assert r.json()["action"] == "pass"


def test_custom_policies_get_the_earlier_turns_as_history(app):
    seen = {}
    import api.routes_classify as rc
    real = rc._classify_tenant

    async def spy(message, guardrails, context, start):
        seen["history"] = context.get("conversation_history")
        return await real(message, guardrails, context, start)
    c = _client(app, **ON)
    _say(c, "hello there")
    with patch.object(rc, "_classify_tenant", spy):
        _say(c, "and again")
    assert seen["history"] == [{"role": "user", "content": "hello there"}]


class _FakeRedis:
    """redis-py shaped: lists of bytes, TTLs recorded."""
    def __init__(self):
        self.lists, self.ttl = {}, {}

    def lrange(self, k, a, b):
        v = self.lists.get(k, [])
        n = len(v)
        a = max(0, n + a) if a < 0 else a
        b = n + b if b < 0 else b
        return v[a:b + 1]

    def rpush(self, k, v):
        self.lists.setdefault(k, []).append(v.encode() if isinstance(v, str) else v)

    def ltrim(self, k, a, b):
        self.lists[k] = self.lrange(k, a, b)

    def expire(self, k, s):
        self.ttl[k] = s

    def delete(self, k):
        self.lists.pop(k, None)


def test_the_redis_path_trims_sets_the_ttl_and_moves_tab_turns():
    r = _FakeRedis()
    s = cm.normalize_settings({"enabled": True, "max_turns": 3, "ttl_s": 600})
    with patch.object(cm, "_redis", return_value=r):
        for i in range(5):
            cm._append_sync("tab", f"t{i}", s, None)
        cm._append_sync("tab", "t4", s, None)                 # same as newest: not stored twice
        assert cm._texts(cm._read_sync("tab", 8)) == ["t2", "t3", "t4"]
        assert r.ttl["tab"] == 600
        cm._append_sync("real", "t5", s, "tab")
        assert cm._texts(cm._read_sync("real", 8)) == ["t3", "t4", "t5"]
        assert "tab" not in r.lists and r.ttl["real"] == 600


# ── settings API and portal (task 4) ────────────────────────────────────────

import pathlib  # noqa: E402
import re  # noqa: E402

SETTINGS = "/v1/tenant/me/conversation-memory"


def test_settings_start_off_and_say_which_checks_are_set_up(app):
    r = _client(app).get(SETTINGS).json()
    assert r["settings"]["enabled"] is False and r["settings"]["max_turns"] == 8
    by = {c["name"]: c["configured"] for c in r["checks"]}
    assert list(by) == list(cm.JOINED_CHECKS)
    assert by["keyword_blocklist"] is True and by["source_code_protection"] is False
    assert r["server_off"] is False


def test_save_turns_memory_on_for_the_next_prompt(app):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    t, key = "cm" + uuid.uuid4().hex[:10], "sk-cm-" + uuid.uuid4().hex
    create_tenant(t, {"name": t, "input_guardrails": dict(GUARDS)}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key, "X-Device-Id": "d1"})
    _say(c, "the codename is project")
    assert _say(c, "falcon")["action"] == "pass"            # off: judged alone
    with patch("api.routes_conversation_memory_settings.log_admin_action") as audit:
        r = c.put(SETTINGS, json={"enabled": True, "max_turns": 4, "ttl_s": 600})
    assert r.status_code == 200, r.text
    assert audit.call_args.kwargs["action"] == "tenant_set_conversation_memory"
    _say(c, "the codename is project")
    assert _say(c, "falcon")["action"] == "block"


def test_a_partial_save_keeps_the_other_fields(app):
    c = _client(app)
    c.put(SETTINGS, json={"enabled": True, "max_turns": 5})
    s = c.put(SETTINGS, json={"custom_policies": False}).json()["settings"]
    assert (s["enabled"], s["max_turns"], s["custom_policies"]) == (True, 5, False)


@pytest.mark.parametrize("bad", [{"max_turns": 1}, {"max_turns": 21}, {"ttl_s": 30}, {"ttl_s": "60"},
                                 {"joined_checks": ["pii_leakage"]}, {"enabled": "yes"},
                                 {"surprise": 1}])
def test_bad_values_are_refused_not_corrected(app, bad):
    r = _client(app).put(SETTINGS, json=bad)
    assert r.status_code == 422 and r.json()["detail"]["errors"]


def test_a_viewer_cannot_change_it(app, monkeypatch):
    c = _client(app)
    viewer = {"sub": "v1", "email": "viewer", "is_admin": False, "issuer": "votal-password"}
    monkeypatch.setattr("core.auth.portal_principal", lambda request: viewer)
    assert c.put(SETTINGS, json={"enabled": True}).status_code == 403


def test_settings_never_return_stored_turns(app):
    c = _client(app, **ON)
    _say(c, "the codename is project")
    assert "codename" not in c.get(SETTINGS).text


def test_settings_say_when_the_server_switch_is_off(app, monkeypatch):
    monkeypatch.setenv(cm.KILL_ENV, "off")
    assert _client(app).get(SETTINGS).json()["server_off"] is True


def test_the_admin_plane_mounts_the_settings():
    import admin_app
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    t, key = "cm" + uuid.uuid4().hex[:10], "sk-cm-" + uuid.uuid4().hex
    create_tenant(t, {"name": t}, api_keys=[key])
    r = TestClient(admin_app.app).get(SETTINGS, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    assert r.json()["settings"]["enabled"] is False


HTML = (pathlib.Path(__file__).resolve().parents[1] / "static" / "tenant.html").read_text()


def test_portal_card_loads_with_the_guardrails_page_and_saves_every_field():
    assert 'id="cm-card"' in HTML and "arLoad(); cmLoad(); cpcLoad(); dlLoad(); }" in HTML
    m = re.search(r"^async function cmSave\(\)[\s\S]*?^}", HTML, re.M)
    assert m
    for field in ("enabled", "max_turns", "ttl_s", "joined_checks", "custom_policies"):
        assert f"{field}:" in m.group(0)
    assert "'/conversation-memory', { method: 'PUT'" in m.group(0)
    assert 'onclick="cmSave()"' in HTML and "Privacy:" in HTML


def test_a_code_marker_split_at_a_space_is_caught(app):
    """source_code_protection reads the request's destination: the joined
    check must run with it, or every joined code check would pass."""
    code = {"source_code_protection": {"enabled": True, "action": "block",
                                       "settings": {"markers": ["Copyright Example Corp"]}}}
    c = _client(app, **ON, input_guardrails=code)
    assert _say(c, "here is the header: Copyright Example")["action"] == "pass"
    out = _say(c, "Corp. All rights reserved. def main(): pass")
    assert out["action"] == "block"
    assert any(g["guardrail"] == "source_code_protection" and not g["passed"]
               for g in out["guardrail_results"])
