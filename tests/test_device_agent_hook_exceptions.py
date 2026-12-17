"""The device agent's side of exception requests for hook-blocked prompts
(docs/specs/hook-prompt-exceptions.md, task 2): keep the block, end the
reason with the page's link, and send an approved once-grant.

Shield's side (remembering, releasing) is tests/test_hook_prompt_exceptions.py.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent.agent import Agent
from votal_device_agent.exceptions import Exceptions, prompt_sha

SETTING = {"agents": {"claude_code": "claude-code", "codex": "codex", "copilot": "copilot"},
           "mode": "enforce", "on_unreachable": "deny"}
TEXT = "Patient Emirates ID 784-1990-1234567-1, summarise the case"
PROMPT = {"hook_event_name": "UserPromptSubmit", "prompt": TEXT, "session_id": "s1"}
REASON = "Blocked by Votal Shield: Malaffi: Identifiable patient health information"
BLOCK = {"decision": "block", "reason": REASON}
BASE = "http://127.0.0.1:47823"


def _agent(answer=BLOCK, requests_on=True, fail=False, base=BASE):
    calls = []

    def hook_http(method, url, headers, body):
        calls.append((url, dict(headers), json.loads(body)))
        if fail:
            raise OSError("down")
        return 200, {}, json.dumps(answer).encode()
    policy = {"agent_hooks": SETTING, "exception_requests": requests_on}
    engine = SimpleNamespace(policy=policy, counters={}, exception_base=base)
    fake = SimpleNamespace(
        engine=engine, creds=SimpleNamespace(api_key="vdk_test"), revoked=False,
        hook_http=hook_http, cfg=SimpleNamespace(shield_url="https://shield.example/"),
        HOOK_ROUTES=Agent.HOOK_ROUTES, _hook_answer_ok=Agent._hook_answer_ok,
        _copilot_answer_ok=Agent._copilot_answer_ok, _copilot_event=Agent._copilot_event,
        exceptions=Exceptions(SimpleNamespace(), policy=lambda: engine.policy,
                              base_url="https://shield.example"))
    fake._hook_setting = lambda: Agent._hook_setting(fake)
    fake.calls = calls
    return fake


def _call(fake, ca="claude_code", body=PROMPT):
    return Agent.coding_agent_hook(fake, ca, body, user="ana")


def test_a_blocked_prompt_ends_with_the_exception_link():
    fake = _agent()
    out = _call(fake)
    assert out["decision"] == "block"
    assert out["reason"].startswith(REASON + " Ask for an exception at " + BASE + "/exception/")
    token = out["reason"].rsplit("/", 1)[1]
    b = fake.exceptions.get(token)
    assert b.kind == "prompt" and b.destination == "claude-code" and b.text == TEXT
    assert b.reason == "Malaffi: Identifiable patient health information"   # no prefix


def test_each_coding_agent_is_its_own_destination():
    for ca, dest in (("claude_code", "claude-code"), ("codex", "codex")):
        fake = _agent()
        token = _call(fake, ca)["reason"].rsplit("/", 1)[1]
        assert fake.exceptions.get(token).destination == dest
    fake = _agent()
    body = {"prompt": TEXT, "sessionId": "s1"}
    out = Agent.coding_agent_hook(fake, "copilot", body, user="ana", event="userPromptSubmitted")
    assert fake.exceptions.get(out["reason"].rsplit("/", 1)[1]).destination == "copilot"


def test_requests_off_the_answer_is_unchanged():
    fake = _agent(requests_on=False)
    assert _call(fake) == BLOCK
    assert fake.exceptions.recent() == []


def test_passes_warnings_and_tool_calls_get_no_link():
    assert _call(_agent({})) == {}
    note = {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "x"}}
    assert _call(_agent(note)) == note
    deny = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "Blocked by Votal Shield: x"}}
    pre = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    fake = _agent(deny)
    assert _call(fake, body=pre) == deny and fake.exceptions.recent() == []


def test_an_unreachable_shield_block_gets_no_link():
    fake = _agent(fail=True)
    out = _call(fake)
    assert out["decision"] == "block" and "exception" not in out["reason"]
    assert fake.exceptions.recent() == []


def test_no_loopback_page_no_link():
    fake = _agent(base="")
    assert _call(fake) == BLOCK


def test_an_approved_once_grant_is_sent_on_the_next_call_only():
    fake = _agent({})
    fake.exceptions._grants[(prompt_sha(TEXT), "claude-code")] = ("g.r.a.n.t", 9e12)
    fake.exceptions._grants[(prompt_sha(TEXT), "codex")] = ("other", 9e12)
    _call(fake)
    _call(fake)
    assert fake.calls[0][1]["X-Shield-Exception-Grant"] == "g.r.a.n.t"
    assert "X-Shield-Exception-Grant" not in fake.calls[1][1]
    # Another prompt never carries it.
    fake2 = _agent({})
    fake2.exceptions._grants[(prompt_sha(TEXT), "claude-code")] = ("g", 9e12)
    _call(fake2, body={**PROMPT, "prompt": "something else"})
    assert "X-Shield-Exception-Grant" not in fake2.calls[0][1]
