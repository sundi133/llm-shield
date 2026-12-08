"""docs/specs/device-full-prompt-capture.md: a tenant can keep the whole prompt
each laptop sent to Shield (privacy.capture_full), and the agent sends Shield
only what the person typed in the newest message."""
from __future__ import annotations

import hashlib
import json

import pytest

from tests.test_device_agent import ROOT, audit  # noqa: F401  (sys.path, fixture)
from tests.test_device_agent_shield_model import (DEVICE_KEY as AGENT_KEY, FakeShield,
                                                  shield_engine)
from tests.test_device_remote_model_server import (DEVICE_KEY, PROMPT, REASON, TENANT_KEY,
                                                   client)  # noqa: F401  (fixture)

from core.dlp.device_policy import PolicyError, for_fleet, validate_policy
from icap.extract import extract

TYPED = "summarise the attached quarterly numbers for the board"
REMINDER = ("<system-reminder>\nCodebase and user instructions are shown below.\n"
            "# How we build LLM Shield\n</system-reminder>")


# ── policy ───────────────────────────────────────────────────────────


def test_capture_full_defaults_off_and_is_carried_in_the_bundle():
    assert validate_policy({})["privacy"]["capture_full"] is False
    p = validate_policy({"privacy": {"capture_full": True}})
    assert p["privacy"] == {"capture_excerpt": False, "capture_full": True, "server_screen": False}
    assert for_fleet(p, "sales")["privacy"]["capture_full"] is True


@pytest.mark.parametrize("bad", ["yes", 1, None])
def test_capture_full_must_be_true_or_false(bad):
    with pytest.raises(PolicyError) as e:
        validate_policy({"privacy": {"capture_full": bad}})
    assert any("privacy.capture_full" in m for m in e.value.errors)


# ── Shield's telemetry ──────────────────────────────────────────────


def test_full_keeps_the_whole_message_and_the_reasons(client):
    long_prompt = PROMPT + " " + "x" * 3000
    resp = client.post("/guardrails/input", json={"message": long_prompt},
                       headers={"X-API-Key": DEVICE_KEY, "X-Shield-Capture": "full"})
    assert resp.status_code == 200
    entry = client.entries[-1]
    assert entry["input_text"] == long_prompt
    meta = entry["metadata"]
    assert meta["device_prompt"]["capture"] == "full"
    assert meta["device_prompt"]["input_len"] == len(long_prompt)
    assert meta["device_prompt"]["input_sha256"] == hashlib.sha256(long_prompt.encode()).hexdigest()
    assert meta["block_reason"] == REASON
    assert meta["input_guardrails"][0]["message"] == REASON


def test_full_stops_at_8000_characters(client):
    huge = "y" * 9000
    client.post("/guardrails/input", json={"message": huge},
                headers={"X-API-Key": DEVICE_KEY, "X-Shield-Capture": "FULL"})
    entry = client.entries[-1]
    assert entry["input_text"] == huge[:8000]
    assert entry["metadata"]["device_prompt"]["input_len"] == 9000


def test_full_from_a_non_device_key_changes_nothing(client):
    resp = client.post("/guardrails/input", json={"message": PROMPT + "z" * 900},
                       headers={"X-API-Key": TENANT_KEY, "X-Shield-Capture": "full"})
    assert resp.status_code == 200
    entry = client.entries[-1]
    assert len(entry["input_text"]) == 500
    assert "device_prompt" not in entry["metadata"]


def test_the_redis_row_keeps_8000_only_for_full_device_rows():
    from storage.audit_log import _input_cap
    assert _input_cap({"device_prompt": {"capture": "full"}}) == 8000
    assert _input_cap({"device_prompt": {"capture": "excerpt"}}) == 500
    assert _input_cap({"kind": "agent_chat_telemetry"}) == 500
    assert _input_cap(None) == 500


def test_the_redis_write_keeps_the_full_prompt(monkeypatch):
    import storage.audit_log as al

    written = []

    class R:
        def zadd(self, key, mapping):
            written.extend(json.loads(k) for k in mapping)

        def __getattr__(self, name):
            return lambda *a, **k: 0

    monkeypatch.setattr(al, "_get_redis", lambda: R())
    monkeypatch.setattr(al.clickhouse_sink, "mode", lambda: "off")
    text = "q" * 6000
    al.AuditLogger()._write_sync({"input_text": text, "metadata": {
        "tenant_id": "bankco", "device_prompt": {"capture": "full"}}})
    al.AuditLogger()._write_sync({"input_text": text, "metadata": {"tenant_id": "bankco"}})
    assert [len(w["input_text"]) for w in written] == [6000, 500]


def test_the_clickhouse_row_follows_the_same_cap(monkeypatch):
    from storage.telemetry_rows import _input_fields
    monkeypatch.setenv("SHIELD_CLICKHOUSE_STORE_INPUT_TEXT", "on")
    assert len(_input_fields("w" * 6000, 8000)["input_text"]) == 6000
    assert len(_input_fields("w" * 6000)["input_text"]) == 500
    monkeypatch.setenv("SHIELD_CLICKHOUSE_STORE_INPUT_TEXT", "")
    assert _input_fields("w" * 6000, 8000)["input_text"] == ""


@pytest.mark.parametrize("header,mode", [("full", "full"), ("excerpt", "excerpt"),
                                         ("", "hash"), ("everything", "hash")])
def test_middleware_capture_modes(header, mode):
    from starlette.requests import Request
    from core.telemetry_middleware import _device_capture
    req = Request({"type": "http", "headers": [(b"x-api-key", DEVICE_KEY.encode()),
                                               (b"x-shield-capture", header.encode())]})
    assert _device_capture(req) == mode


def test_middleware_full_scrub_keeps_text_and_reasons():
    from core.telemetry_middleware import _scrub_for_device
    long_prompt = PROMPT + "y" * 4000
    text, body, resp = _scrub_for_device(
        "full", long_prompt, {"message": long_prompt},
        {"guardrail_results": [{"guardrail": "g", "message": REASON}]})
    assert text == long_prompt and body["message"] == long_prompt
    assert resp["guardrail_results"][0]["message"] == REASON


# ── the agent ───────────────────────────────────────────────────────


def _engine(fake, privacy):
    eng = shield_engine(fake)
    eng.policy["privacy"] = {"capture_excerpt": False, "capture_full": False,
                             "server_screen": False, **privacy}
    return eng


@pytest.mark.parametrize("privacy,header", [
    ({"capture_full": True}, "full"),
    ({"capture_full": True, "capture_excerpt": True}, "full"),
    ({"capture_excerpt": True}, "excerpt"),
    ({}, "hash"),
])
def test_the_agent_asks_shield_to_keep_what_the_policy_says(privacy, header):
    fake = FakeShield("pass")
    _engine(fake, privacy).check(TYPED, "chatgpt.com", source="extension")
    assert fake.calls[0]["headers"]["X-Shield-Capture"] == header


def test_the_laptop_audit_excerpt_stays_200_characters_with_full_on(audit):  # noqa: F811
    fake = FakeShield("pass")
    eng = _engine(fake, {"capture_full": True, "capture_excerpt": True})
    d = eng.check("p" * 1000, "chatgpt.com", source="extension")
    assert d.excerpt is not None and len(d.excerpt) <= 200


# ── only the newest typed prompt ────────────────────────────────────


def _claude_code_body(newest_content):
    return json.dumps({"model": "claude", "system": "You are Claude Code.", "messages": [
        {"role": "user", "content": "an earlier question"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash",
                                           "input": {"command": "git status"}}]},
        {"role": "user", "content": newest_content},
    ]}).encode()


def test_typed_drops_system_reminders_and_tool_results():
    ex = extract(_claude_code_body([
        {"type": "tool_result", "tool_use_id": "t1", "content": "## main...origin/main"},
        {"type": "text", "text": REMINDER},
        {"type": "text", "text": TYPED},
    ]), "api.anthropic.com", "/v1/messages")
    assert ex.typed == TYPED
    # Rules (Tier 1) still sweep everything, and ICAP's last_user is unchanged.
    for part in ("## main...origin/main", "How we build LLM Shield", "an earlier question", TYPED):
        assert part in ex.text
    assert "## main...origin/main" in ex.last_user


def test_a_reminder_inside_the_typed_block_is_removed():
    ex = extract(_claude_code_body(REMINDER + "\n" + TYPED), "api.anthropic.com", "/v1/messages")
    assert ex.typed == TYPED


def test_a_tool_result_step_has_nothing_typed():
    ex = extract(_claude_code_body([
        {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "ok"}]},
        {"type": "text", "text": REMINDER},
    ]), "api.anthropic.com", "/v1/messages")
    assert ex.typed == ""
    assert ex.last_user        # ICAP behaviour unchanged


def test_openai_chat_sends_the_newest_user_turn_only():
    body = json.dumps({"model": "gpt", "messages": [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "first thing I typed"},
        {"role": "assistant", "content": "answer"},
        {"role": "user", "content": TYPED},
    ]}).encode()
    assert extract(body, "api.openai.com", "/v1/chat/completions").typed == TYPED


def test_chatgpt_web_shape():
    body = json.dumps({"action": "next", "messages": [
        {"id": "m1", "author": {"role": "user"},
         "content": {"content_type": "text", "parts": [TYPED]}}],
        "model": "auto"}).encode()
    assert extract(body, "chatgpt.com", "/backend-api/conversation").typed == TYPED


def test_other_shapes_leave_typed_unset():
    body = json.dumps({"contents": [{"role": "user", "parts": [{"text": TYPED}]}]}).encode()
    ex = extract(body, "generativelanguage.googleapis.com", "/v1beta/models/x:generateContent")
    assert ex.typed is None and ex.last_user == TYPED


def test_the_agent_proxy_sends_shield_only_the_typed_prompt():
    from votal_device_agent.capture import screen_http
    fake = FakeShield("pass")
    eng = _engine(fake, {"capture_full": True})
    screen_http(eng, method="POST", host="api.anthropic.com", path="/v1/messages",
                headers={"content-type": "application/json"},
                raw_body=_claude_code_body([
                    {"type": "tool_result", "tool_use_id": "t1", "content": "## main...origin/main"},
                    {"type": "text", "text": REMINDER},
                    {"type": "text", "text": TYPED}]))
    assert [c["body"]["message"] for c in fake.calls] == [TYPED]


def test_the_agent_proxy_does_not_send_a_tool_result_step():
    from votal_device_agent.capture import screen_http
    fake = FakeShield("pass")
    eng = _engine(fake, {"capture_full": True})
    out = screen_http(eng, method="POST", host="api.anthropic.com", path="/v1/messages",
                      headers={"content-type": "application/json"},
                      raw_body=_claude_code_body([
                          {"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]))
    assert fake.calls == []
    assert out.decision.model_state == "shield_no_turn"


def test_rules_still_block_a_secret_in_a_tool_result():
    from votal_device_agent.capture import screen_http
    fake = FakeShield("pass")
    eng = _engine(fake, {"capture_full": True})
    out = screen_http(eng, method="POST", host="api.anthropic.com", path="/v1/messages",
                      headers={"content-type": "application/json"},
                      raw_body=_claude_code_body([
                          {"type": "tool_result", "tool_use_id": "t1", "content": "TOPSECRET plan"}]))
    assert out.decision.verdict == "block" and fake.calls == []


# ── 0.5.6: a user message with nothing typed after the prompt ───────


def _chatgpt_body(*messages):
    return json.dumps({"action": "next", "model": "auto", "messages": list(messages)}).encode()


def _user(content):
    return {"id": "m", "author": {"role": "user"}, "content": content}


def test_chatgpt_desktop_extra_user_message_does_not_hide_the_prompt():
    # The ChatGPT desktop app sends the typed prompt, then a user message with
    # nothing typed in it. 0.5.5 read only that last one and sent Shield nothing.
    body = _chatgpt_body(
        _user({"content_type": "text", "parts": [TYPED]}),
        _user({"content_type": "multimodal_text",
               "parts": [{"content_type": "image_asset_pointer", "asset_pointer": "file-service://x"}]}),
        _user({"content_type": "user_editable_context", "user_profile": "", "user_instructions": ""}))
    assert extract(body, "chatgpt.com", "/backend-api/f/conversation").typed == TYPED


def test_the_agent_checks_the_desktop_prompt_with_shield():
    from votal_device_agent.capture import screen_http
    fake = FakeShield("block")
    eng = _engine(fake, {"capture_full": True})
    out = screen_http(eng, method="POST", host="chatgpt.com", path="/backend-api/f/conversation",
                      headers={"content-type": "application/json"},
                      raw_body=_chatgpt_body(_user({"content_type": "text", "parts": [TYPED]}),
                                             _user({"content_type": "text", "parts": []})))
    assert [c["body"]["message"] for c in fake.calls] == [TYPED]
    assert out.decision.verdict == "block"


def test_an_earlier_turn_is_not_sent_again():
    body = json.dumps({"model": "gpt", "messages": [
        {"role": "user", "content": "first thing I typed"},
        {"role": "assistant", "content": "answer"},
        {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:,"}}]},
    ]}).encode()
    assert extract(body, "api.openai.com", "/v1/chat/completions").typed == ""


def test_a_tool_result_after_a_typed_user_message_is_still_a_tool_step():
    body = json.dumps({"model": "claude", "messages": [
        {"role": "user", "content": "run the tests"},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]},
    ]}).encode()
    assert extract(body, "api.anthropic.com", "/v1/messages").typed == ""


def test_an_assistant_prefill_still_finds_the_prompt():
    body = json.dumps({"model": "claude", "messages": [
        {"role": "user", "content": TYPED},
        {"role": "assistant", "content": "{"},
    ]}).encode()
    assert extract(body, "api.anthropic.com", "/v1/messages").typed == TYPED
