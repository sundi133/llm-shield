"""Exception requests for prompts the coding-agent hook blocked
(docs/specs/hook-prompt-exceptions.md, task 1).

The real app and the real hook route; only the custom policy's model call is
faked (tests/test_prompt_hook_route.py). The block is remembered under the
coding agent's name, a request for it is accepted, and an approval releases
the prompt on the hook, for that coding agent only.
"""
import json

import pytest

from tests.test_prompt_hook_route import (  # noqa: F401  (fixtures)
    ENCRYPT, _clean, _policy, _prompt, _tenant, app, events, model)

ASK = "/v1/shield/exceptions"
REVIEW = "/v1/tenant/me/exceptions"
BLOCKED = "please do file encryption on a.txt"
OTHER = "file encryption for b.txt too"            # the same policy blocks it
WHO = {"X-Agent-Key": "claude-code", "X-Shield-User": "dev"}


@pytest.fixture(autouse=True)
def _signing(monkeypatch):
    from core import prompt_exception_rules as pxr
    monkeypatch.setenv("SHIELD_APPROVAL_TOKEN_PRIVATE_KEY", "11" * 32)
    pxr.reset_caches()
    yield
    pxr.reset_caches()


def _send(t, text, target="claude-code", **headers):
    return t.c.post(f"/v1/shield/hooks/{target}", content=json.dumps(_prompt(text)),
                    headers={"Content-Type": "application/json", **WHO, **headers}).json()


def _on(t, **extra):
    r = t.c.put(f"{REVIEW}/settings", json={"enabled": True, **extra})
    assert r.status_code == 200, r.text


def _ask(t, text=BLOCKED, destination="claude-code"):
    r = t.c.post(ASK, headers=WHO, json={"prompt": text, "destination": destination,
                                         "reason": "My own test file"})
    assert r.status_code in (200, 201), r.text
    return r.json()["request_id"]


def _approve(t, rid, scope=None):
    body = {"reason": "Their own test file"}
    if scope:
        body["always"] = {"scope": scope}
    r = t.c.post(f"{REVIEW}/{rid}/approve", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_off_by_default_the_answer_is_unchanged(app, model, events):
    t = _tenant(app, ENCRYPT)
    out = _send(t, BLOCKED)
    assert out == {"decision": "block",
                   "reason": out["reason"]} and out["reason"].startswith("Blocked by Votal Shield")


def test_a_hook_block_is_remembered_and_can_be_asked_about(app, model, events):
    from core import prompt_exceptions as pe
    t = _tenant(app, ENCRYPT)
    _on(t)
    assert _send(t, BLOCKED)["decision"] == "block"
    remembered = pe.recent_block(t.id, "claude-code", "claude-code", BLOCKED)
    assert remembered and remembered[0]["policy"] == "No file encryption"
    rid = _ask(t)
    rec = t.c.get(f"{REVIEW}/{rid}").json()
    assert rec["destination"] == "claude-code"
    assert rec["blocked_by"][0]["policy"] == "No file encryption"


def test_this_prompt_every_time_releases_it_on_that_coding_agent_only(app, model, events):
    t = _tenant(app, ENCRYPT)
    _on(t)
    _send(t, BLOCKED)
    rid = _ask(t)
    rule = _approve(t, rid, "prompt")["decision"]["always"]
    for _ in range(3):
        assert _send(t, BLOCKED) == {}
    ev = events[-1]["detail"]
    assert ev["prompt_check_exception"]["rule_id"] == rule["rule_id"]
    assert ev["prompt_check_exception"]["scope"] == "prompt"
    assert _send(t, OTHER)["decision"] == "block"               # another prompt
    assert _send(t, BLOCKED, "codex")["decision"] == "block"     # another coding agent


def test_anything_this_policy_blocks_every_time(app, model, events):
    t = _tenant(app, ENCRYPT, _policy("pol-secret", "Secret material"))
    _on(t)
    _send(t, BLOCKED)
    _approve(t, _ask(t), "policy")
    assert _send(t, OTHER) == {}
    assert _send(t, "share the secret material")["decision"] == "block"


def test_a_one_time_grant_releases_the_prompt_once(app, model, events):
    t = _tenant(app, ENCRYPT)
    _on(t)
    _send(t, BLOCKED)
    rid = _ask(t)
    _approve(t, rid)
    grant = t.c.get(f"{ASK}/{rid}", headers=WHO).json()["grant"]
    hdr = {"X-Shield-Exception-Grant": grant}
    assert _send(t, OTHER, **hdr)["decision"] == "block"         # not this prompt: kept
    assert _send(t, BLOCKED, **hdr) == {}
    assert events[-1]["detail"]["prompt_check_exception"]["scope"] == "once"
    assert _send(t, BLOCKED, **hdr)["decision"] == "block"       # spent


def test_a_broken_store_keeps_the_block(app, model, events, monkeypatch):
    from core import prompt_exception_rules as pxr
    t = _tenant(app, ENCRYPT)
    _on(t)
    _send(t, BLOCKED)
    _approve(t, _ask(t), "prompt")

    def down(*a, **k):
        raise ConnectionError("store down")
    monkeypatch.setattr(pxr, "match", down)
    assert _send(t, BLOCKED)["decision"] == "block"


def test_a_hard_rule_is_never_released(app, model, events):
    t = _tenant(app, ENCRYPT)
    _on(t)
    _send(t, BLOCKED)
    _approve(t, _ask(t), "prompt")
    _on(t, non_appealable=["custom_policy_input"])
    assert _send(t, BLOCKED)["decision"] == "block"


def test_passes_and_monitor_mode_do_no_lookup(app, model, events, monkeypatch):
    from core import prompt_exception_rules as pxr
    calls = []
    monkeypatch.setattr(pxr, "match", lambda *a, **k: calls.append(1))
    t = _tenant(app, ENCRYPT)
    _on(t)
    assert _send(t, "explain how TLS works") == {}
    m = _tenant(app, ENCRYPT, mode="monitor")
    _on(m)
    assert _send(m, BLOCKED) == {}
    assert calls == []


# ── an approval waives only what it names, after every check has run ─────

def _keyword_tenant(app, monkeypatch):
    """ENCRYPT plus a keyword list, both run on prompts."""
    from storage import tenant_store
    create = tenant_store.create_tenant

    def with_keywords(tid, cfg, **kw):
        cfg["input_guardrails"]["keyword_blocklist"] = {
            "enabled": True, "action": "block", "settings": {"keywords": ["hardword"]}}
        return create(tid, cfg, **kw)

    monkeypatch.setattr(tenant_store, "create_tenant", with_keywords)
    t = _tenant(app, ENCRYPT, tool_policies={"before_prompt": True, "prompt_guards": ["*"]})
    _on(t)
    return t


def test_a_standing_exception_waives_only_what_it_names(app, model, events, monkeypatch):
    t = _keyword_tenant(app, monkeypatch)
    both = "hardword and " + BLOCKED
    assert _send(t, "a hardword here")["decision"] == "block" and model == []
    _approve(t, _ask(t, "a hardword here"), "policy")
    assert _send(t, "another hardword") == {} and model == ["pol-encrypt"]
    model.clear()
    assert _send(t, both)["decision"] == "block" and model == ["pol-encrypt"]
    # The new request names both, so approving it releases the prompt.
    rid = _ask(t, both)
    named = t.c.get(f"{REVIEW}/{rid}").json()["blocked_by"]
    assert sorted(b["guardrail"] for b in named) == ["custom_policy_input", "keyword_blocklist"]
    _approve(t, rid)
    grant = t.c.get(f"{ASK}/{rid}", headers=WHO).json()["grant"]
    assert _send(t, both, **{"X-Shield-Exception-Grant": grant}) == {}


def test_checks_that_cannot_finish_keep_the_block(app, model, events, monkeypatch):
    import asyncio
    t = _keyword_tenant(app, monkeypatch)
    _send(t, "a hardword here")
    _approve(t, _ask(t, "a hardword here"), "policy")

    async def timed_out(*_a, **_k):
        raise asyncio.TimeoutError
    monkeypatch.setattr("core.tenant_pipeline.run_pipeline", _stop_after_the_block(timed_out))
    assert _send(t, "a hardword here")["decision"] == "block"


def _stop_after_the_block(then):
    from core.pipeline import run_pipeline
    calls = []

    async def run(*a, **k):
        calls.append(1)
        return await (run_pipeline if len(calls) == 1 else then)(*a, **k)
    return run


def test_a_redact_policy_still_stops_a_prompt_excused_from_another(app, model, events):
    """A prompt cannot be rewritten on the hook, so redact blocks there."""
    t = _tenant(app, ENCRYPT, _policy("pol-secret", "Secret material", action="redact"))
    _on(t)
    _send(t, BLOCKED)
    _approve(t, _ask(t), "policy")
    assert _send(t, BLOCKED) == {}
    assert _send(t, BLOCKED + " with secret material")["decision"] == "block"
