"""Agent 0.7.5: signing in to an AI service works with the agent on
(docs/specs/device-agent-sign-in.md).

Found on a Mac (bankco, agent 0.7.4, 2026-12-04): sign-in failed with the agent
running. The tenant's redact rules (an email mask, a JWT rule, a phone rule)
rewrote the sign-in request itself, so the AI service got
"<email redacted by Shield>" as the account name, "[REDACTED_SECRET]" as the
Google ID token and "[REDACTED_PHONE]" as the number for the code. Sign-in
requests are now passed untouched, unrecorded and never sent to Shield.
Prompts on the same hosts are still screened."""
from __future__ import annotations

import json

import pytest

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, audit)
    audit, engine_for, make_policy, shield_model)
from votal_device_agent import capture
from votal_device_agent.capture import is_sign_in, screen_http

EMAIL = "jane.doe" + "@" + "example.com"
# A fake JWT, built here so secret scanners do not flag a literal token.
JWT = ".".join(["eyJ" + "hbGciOiJub25lIn0", "eyJ" + "zdWIiOiJ0ZXN0In0", "ZmFrZS1zaWduYXR1cmU"])
# The kind of redact rules the bankco policy carried when sign-in broke.
SIGN_IN_BREAKERS = [
    {"id": "email-mask", "regex": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
     "action": "redact", "severity": "medium", "replacement": "<email redacted>"},
    {"id": "jwt", "regex": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
     "action": "redact", "severity": "high", "replacement": "[REDACTED_SECRET]"},
    {"id": "phone", "regex": r"\+\d{1,3}[ .-]?\d{3}[ .-]\d{3}[ .-]\d{4}\b",
     "action": "redact", "severity": "high", "replacement": "[REDACTED_PHONE]"},
]


def eng(shield_model, audit=None):
    p = make_policy()
    p["rules"] = p["rules"] + SIGN_IN_BREAKERS
    return engine_for(p, shield_model, audit=audit)


def post(e, host, path, body, ct="application/json"):
    raw = json.dumps(body).encode() if isinstance(body, dict) else body
    return screen_http(e, method="POST", host=host, path=path,
                       headers={"content-type": ct}, raw_body=raw, app="Chrome")


# Sign-in requests as the services send them (shapes as of 2026-12, values fake).
SIGN_INS = [
    ("auth.openai.com", "/api/accounts/authorize/continue",
     {"username": {"value": EMAIL, "kind": "email"}}),
    ("auth.openai.com", "/api/accounts/passwordless/send-otp", {"phone_number": "+1 415 555 0100"}),
    ("auth.openai.com", "/oauth/token", {"grant_type": "refresh_token", "refresh_token": JWT}),
    ("claude.ai", "/api/auth/send_magic_link", {"email_address": EMAIL, "recaptcha_token": "x"}),
    ("claude.ai", "/api/auth/verify_google", {"credential": JWT}),
    ("chatgpt.com", "/api/auth/signin/google?prompt=login", {"csrfToken": "x", "callbackUrl": "/"}),
    ("console.anthropic.com", "/v1/oauth/token", {"code": "abc", "code_verifier": "v", "state": EMAIL}),
    ("www.perplexity.ai", "/api/auth/signin/email", {"email": EMAIL}),
    ("chat.deepseek.com", "/api/v0/users/login", {"email": EMAIL, "password": "pw"}),
    ("auth.mistral.ai", "/self-service/login", {"identifier": EMAIL}),
]


@pytest.mark.parametrize("host, path, body", SIGN_INS)
def test_sign_in_requests_pass_untouched(shield_model, audit, host, path, body):
    e = eng(shield_model, audit)
    out = post(e, host, path, body)
    assert out.kind == "pass" and out.new_body is None and out.decision is None
    assert out.reason == "sign-in request: not screened"
    # Not sent to Shield, not recorded: the account's email stays off telemetry.
    assert shield_model.seen == [] and list(audit.records()) == []
    assert e.counters.get("sign_in_passed") == 1


def test_before_the_fix_these_rules_rewrote_the_sign_in(shield_model, monkeypatch):
    # The escape hatch restores the old behaviour: proves the cases above are
    # real breakages, not requests the rules never touched.
    monkeypatch.setenv(capture.SCREEN_SIGN_IN_ENV, "on")
    e = eng(shield_model)
    out = post(e, "auth.openai.com", "/api/accounts/authorize/continue",
               {"username": {"value": EMAIL, "kind": "email"}})
    assert out.kind == "rewrite" and EMAIL.encode() not in out.new_body
    out = post(e, "claude.ai", "/api/auth/verify_google", {"credential": JWT})
    assert out.kind == "rewrite" and b"[REDACTED_SECRET]" in out.new_body


@pytest.mark.parametrize("host, path", [
    ("chatgpt.com", "/backend-api/conversation"),
    ("chatgpt.com", "/backend-api/f/conversation"),
    ("claude.ai", "/api/organizations/0d3f/chat_conversations/9a1b/completion"),
    ("api.openai.com", "/v1/chat/completions"),
    ("api.anthropic.com", "/v1/messages?beta=true"),
    ("api.openai.com", "/v1/responses"),
    ("gemini.google.com", "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"),
    ("chatgpt.com", "/backend-api/accounts/check"),     # "accounts" counts only as a host label
    ("authors.example.com", "/v1/chat"),                # a label that only starts with auth
    ("chatgpt.com", "/backend-api/authorize-thing"),    # a segment that only starts with auth
])
def test_prompts_are_still_screened(host, path):
    assert not is_sign_in(host, path)


def test_a_prompt_on_a_sign_in_host_is_still_screened_with_the_escape_hatch_off(shield_model):
    # A chat prompt to chatgpt.com keeps its email redacted after the fix.
    e = eng(shield_model)
    body = {"messages": [{"author": {"role": "user"},
                          "content": {"content_type": "text", "parts": [f"mail {EMAIL} now"]}}]}
    out = post(e, "chatgpt.com", "/backend-api/conversation", body)
    assert out.kind == "rewrite" and EMAIL.encode() not in out.new_body


@pytest.mark.parametrize("host, path, want", [
    ("auth.openai.com", "/", True),
    ("auth.openai.com:443", "/x", True),
    ("AUTH.OpenAI.com", "/x", True),
    ("auth0.openai.com", "/u/login", True),
    ("login.example.ai", "/", True),
    ("accounts.x.ai", "/", True),
    ("auth.ai", "/", False),                 # a registrable name, not a sub-host
    ("claude.ai", "/api/AUTH/x", True),
    ("claude.ai", "https://claude.ai/api/auth/x?y=1", True),
    ("claude.ai", "/api/x?next=/login", False),      # the query is not the path
    ("claude.ai", "", False),
    ("", "", False),
])
def test_what_counts_as_sign_in(host, path, want):
    assert is_sign_in(host, path) is want


@pytest.mark.parametrize("value, screened", [("on", True), ("1", True), ("TRUE", True),
                                             ("off", False), ("", False), ("nope", False)])
def test_escape_hatch_values(monkeypatch, value, screened):
    monkeypatch.setenv(capture.SCREEN_SIGN_IN_ENV, value)
    assert is_sign_in("auth.openai.com", "/x") is (not screened)
