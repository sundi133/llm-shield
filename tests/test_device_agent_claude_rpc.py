"""Agent 0.8.6: claude.ai's background calls are not prompts.

Found on a Windows laptop (agent 0.8.5, 2026-12-08): in claude.ai and the
Claude desktop app, Claude answered and then showed "Can't connect. Retrying"
for ever. Every StreamTimeline call (the Connect-RPC stream that carries the
reply) came back 403 `blocked_by_votal_dlp`. The agent read its binary
protobuf body as raw text, a tenant redact rule (an email mask, an id rule)
matched something in it, and protobuf cannot be redacted, so the call was
blocked. ChatGPT and Codex were fine: their bodies are JSON.

Only a turn (PerformAction with the typed text) is a prompt. Every other
claude.ai Connect-RPC call is passed, counted and never sent to Shield. The
typed prompt is still screened exactly as before."""
from __future__ import annotations

import pytest

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, audit)
    audit, engine_for, make_policy, shield_model)
from tests.test_device_agent_sign_in import EMAIL, SIGN_IN_BREAKERS
from tests.test_icap_extract import claude_turn, pb_len
from votal_device_agent import capture
from votal_device_agent.capture import is_claude_rpc, screen_http

RPC = "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/"
PROTO = "application/proto"


def eng(shield_model, audit=None):
    p = make_policy()
    p["rules"] = p["rules"] + SIGN_IN_BREAKERS
    return engine_for(p, shield_model, audit=audit)


def post(e, path, body, host="claude.ai", ct=PROTO):
    return screen_http(e, method="POST", host=host, path=path,
                       headers={"content-type": ct}, raw_body=body, app="Claude")


def stream_timeline() -> bytes:
    """The kind of body StreamTimeline sends: ids and account state, no typed
    text. The email is what the bankco email-mask rule matches."""
    return (pb_len(1, pb_len(1, "sess_0000test") + pb_len(2, "00000000-0000-4000-8000-000000000001"))
            + pb_len(3, pb_len(1, EMAIL) + pb_len(2, "org-00000000")))


@pytest.mark.parametrize("method,body", [
    ("StreamTimeline", stream_timeline()),
    ("ReportViewing", pb_len(1, "00000000-0000-4000-8000-000000000001") + pb_len(2, EMAIL)),
    ("PerformAction", claude_turn(None, tools=(EMAIL,))),   # an action with no typed text
])
def test_a_call_with_no_typed_prompt_is_passed_unscreened(shield_model, audit, method, body):
    e = eng(shield_model, audit)
    out = post(e, RPC + method, body)
    assert out.kind == "pass"
    assert "no typed prompt" in out.reason
    assert e.counters.get("claude_rpc_passed") == 1
    assert shield_model.seen == [], "never sent to Shield"


def test_before_the_fix_the_stream_was_blocked(shield_model, monkeypatch):
    """The switch restores 0.8.5's behaviour, which is the bug: the email in
    the stream body is redactable text inside protobuf, so it was blocked."""
    monkeypatch.setenv(capture.SCREEN_CLAUDE_RPC_ENV, "on")
    out = post(eng(shield_model), RPC + "StreamTimeline", stream_timeline())
    assert out.kind == "block"
    assert out.status == 403 and b"blocked_by_votal_dlp" in out.body


def test_the_typed_prompt_is_still_screened(shield_model):
    """A turn is a prompt: the same redact rule still applies to it. Protobuf
    cannot be rewritten, so a prompt holding an email is blocked, as before."""
    out = post(eng(shield_model), RPC + "PerformAction", claude_turn(f"mail {EMAIL} the plan"))
    assert out.kind == "block"
    assert out.reason == "redaction not applicable"


def test_a_clean_typed_prompt_passes(shield_model):
    out = post(eng(shield_model), RPC + "PerformAction", claude_turn("who is the prime minister of india"))
    assert out.kind == "pass"
    assert "no typed prompt" not in out.reason
    assert shield_model.seen, "the typed prompt is asked about"


@pytest.mark.parametrize("host,path,expected", [
    ("claude.ai", RPC + "StreamTimeline", True),
    ("claude.ai:443", RPC + "StreamTimeline?x=1", True),
    ("api.claude.ai", "/claudeai-rpc/x.Y/Z", True),
    ("CLAUDE.AI", "/ClaudeAI-RPC/x.Y/Z", True),
    ("claude.ai", "/api/organizations/x/chat_conversations/y/completion", False),
    ("claude.ai.evil.example", RPC + "StreamTimeline", False),
    ("notclaude.ai", RPC + "StreamTimeline", False),
    ("chatgpt.com", RPC + "StreamTimeline", False),
])
def test_only_claude_ai_rpc_calls_match(host, path, expected):
    assert is_claude_rpc(host, path) is expected


def test_the_same_body_elsewhere_is_still_screened(shield_model):
    """Only claude.ai's RPC path is exempt: the same bytes to another AI host,
    or to claude.ai's JSON API, go through the rules as before."""
    e = eng(shield_model)
    assert post(e, RPC + "StreamTimeline", stream_timeline(), host="chatgpt.com").kind == "block"
    assert post(e, "/api/organizations/x/chat_conversations/y/completion",
                stream_timeline()).kind == "block"
