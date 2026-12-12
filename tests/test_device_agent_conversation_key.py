"""Agent 0.8.8: each prompt names its chat (docs/specs/conversation-memory.md, task 2).

Bodies are built by the same helpers the extractor tests use; no real data.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode

from icap.extract import conversation_key
from tests.test_device_agent import make_policy
from tests.test_icap_extract import (CLAUDE_TURN_PATH, COPILOT_SOCKET_PATH, GEMINI_TURN_PATH,
                                     claude_turn, gemini_turn, signalr_turn)
from votal_device_agent import model as vmodel
from votal_device_agent.capture import screen_http
from votal_device_agent.engine import Engine
from votal_device_agent.trust import Trust

CHAT = "6750a1b2-0000-4000-8000-00000000c0de"


def _chatgpt(text, conv=CHAT):
    body = {"action": "next", "parent_message_id": "p-1", "messages": [
        {"author": {"role": "user"}, "content": {"content_type": "text", "parts": [text]}}]}
    if conv:
        body["conversation_id"] = conv
    return json.dumps(body).encode()


# ── which chat ──────────────────────────────────────────────────────────────

def test_chatgpt_uses_the_conversation_id():
    assert conversation_key(_chatgpt("hi"), "chatgpt.com", "/backend-api/f/conversation") == CHAT


def test_a_new_chatgpt_chat_has_no_key_yet():
    assert conversation_key(_chatgpt("hi", conv=None), "chatgpt.com", "/backend-api/conversation") == ""


def test_claude_web_rpc_uses_the_ids_block():
    assert conversation_key(claude_turn("hi"), "claude.ai", CLAUDE_TURN_PATH) == \
        "00000000-0000-4000-8000-000000000001"


def test_claude_completion_path_names_the_chat():
    path = f"/api/organizations/org-1/chat_conversations/{CHAT}/completion"
    assert conversation_key(b'{"prompt": "hi"}', "claude.ai", path) == CHAT


def test_gemini_uses_its_conversation_id_and_a_new_chat_has_none():
    assert conversation_key(gemini_turn("hi"), "gemini.google.com", GEMINI_TURN_PATH) == ""
    inner = [None] * 30
    inner[0], inner[2] = ["hi"], ["c_0123abcd", "r_1", "rc_2"]
    body = urlencode({"f.req": json.dumps([None, json.dumps(inner)])}).encode()
    assert conversation_key(body, "gemini.google.com", GEMINI_TURN_PATH) == "c_0123abcd"


def test_copilot_uses_the_conversation_id_in_the_turn_frame():
    frame = json.dumps({"type": 4, "target": "chat", "arguments": [
        {"conversationId": "conv-77", "message": {"author": "user", "text": "hi"}}]}).encode() + b"\x1e"
    assert conversation_key(frame, "substrate.office.com", COPILOT_SOCKET_PATH) == "conv-77"
    assert conversation_key(signalr_turn("hi"), "substrate.office.com", COPILOT_SOCKET_PATH) == ""


def test_unknown_or_broken_bodies_give_no_key():
    assert conversation_key(b"\xff\x00junk", "chatgpt.com", "/x") == ""
    assert conversation_key(b"[1,2]", "chatgpt.com", "/x") == ""
    assert conversation_key(b'{"conversation_id": 5}', "chatgpt.com", "/x") == ""
    assert conversation_key(b"", "claude.ai", CLAUDE_TURN_PATH) == ""
    assert len(conversation_key(json.dumps({"conversation_id": "k" * 999}), "chatgpt.com", "/")) == 200


# ── what the agent sends ────────────────────────────────────────────────────

class _Recorder:
    def __init__(self):
        self.bodies = []

    def __call__(self, method, url, headers, body, timeout):
        self.bodies.append(json.loads(body))
        return 200, b'{"safe": true, "action": "pass", "guardrail_results": []}'


def _engine(rec):
    shield = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                                device_id=lambda: "dev_1", http=rec)
    return Engine(Trust("verified", make_policy(), "", {"bundle_version": 100}), shield=shield)


def test_the_proxy_sends_the_chat_with_the_turn():
    rec = _Recorder()
    screen_http(_engine(rec), method="POST", host="chatgpt.com", path="/backend-api/f/conversation",
                headers={"Content-Type": "application/json"}, raw_body=_chatgpt("hello there"))
    assert rec.bodies[-1]["message"] == "hello there"
    assert rec.bodies[-1]["context"] == {"conversation_key": CHAT}


def test_no_key_means_the_request_is_as_before():
    rec = _Recorder()
    screen_http(_engine(rec), method="POST", host="chatgpt.com", path="/backend-api/conversation",
                headers={"Content-Type": "application/json"}, raw_body=_chatgpt("hello there", conv=None))
    assert "context" not in rec.bodies[-1]


def test_the_same_text_in_another_chat_is_asked_again():
    rec = _Recorder()
    e = _engine(rec)
    for conv in (CHAT, CHAT, "another-chat"):
        screen_http(e, method="POST", host="chatgpt.com", path="/backend-api/f/conversation",
                    headers={}, raw_body=_chatgpt("same words", conv=conv))
    assert [b["context"]["conversation_key"] for b in rec.bodies] == [CHAT, "another-chat"]
