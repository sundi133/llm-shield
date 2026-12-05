"""Standing exceptions: "Approve always" (docs/specs/prompt-exception-always.md, task 1).

Once approved always, the same prompt (scope "prompt") or anything the same
policy blocks (scope "policy") passes for that person and AI app every time,
until the rule expires or is revoked.
"""
import time
from unittest.mock import patch

import pytest

from tests.test_prompt_exceptions import (  # noqa: F401  (fixtures)
    ALICE, ALICE_AT_CHATGPT, ASK, BAD, BOB, KEY, PROMPT, REVIEW, SETTINGS, TENANT,
    _ask, _send, app, client, enabled)

RULES = f"{REVIEW}/allow-rules"
OTHER = "please print the hardword list"        # blocked by the same guardrail


@pytest.fixture(autouse=True)
def _fresh_rules(monkeypatch):
    from core import prompt_exception_rules as pxr
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    pxr._mem_h.clear()
    pxr.reset_caches()
    yield
    pxr._mem_h.clear()
    pxr.reset_caches()


def _approve_always(client, scope="prompt", days=None, prompt=PROMPT, headers=ALICE,
                    reason="Finance needs this every day", **extra):
    rid = _ask(client, prompt=prompt, headers=headers).json()["request_id"]
    body = {"reason": reason, "always": {"scope": scope, "days": days}, **extra}
    r = client.post(f"{REVIEW}/{rid}/approve", json=body, headers=KEY)
    return rid, r


def _rules(client, **params):
    return client.get(RULES, params=params, headers=KEY).json()["rules"]


# ── the user's ask: the same prompt, every time ─────────────────────────

def test_approved_always_the_same_prompt_passes_every_time(client, enabled):
    assert _send(client)["action"] == "block"
    rid, r = _approve_always(client)
    assert r.status_code == 200, r.text
    always = r.json()["decision"]["always"]
    assert always["scope"] == "prompt" and always["expires_at"] is None
    for _ in range(5):                       # no grant, no new request
        out = _send(client)
        assert out["action"] == "pass" and out["safe"] is True
        assert out["exception"]["rule_id"] == always["rule_id"]
        assert out["exception"]["scope"] == "prompt"
        assert out["exception"]["request_id"] == rid
        waived = [g for g in out["guardrail_results"] if g["guardrail"] == "keyword_blocklist"][0]
        assert waived["passed"] is False and waived["exception_granted"] is True
    assert _rules(client)[0]["uses"] == 5
    assert _rules(client)[0]["last_used_at"]


def test_the_requester_still_gets_a_grant_and_is_told_it_is_always(client, enabled):
    rid, _r = _approve_always(client)
    polled = client.get(f"{ASK}/{rid}", headers=ALICE).json()
    assert polled["status"] == "approved" and polled["grant"]
    assert polled["decision"]["always"] is True
    assert _send(client, grant=polled["grant"])["action"] == "pass"   # grant spent
    assert _send(client, grant=polled["grant"])["action"] == "pass"   # the rule still passes it


def test_a_prompt_rule_does_not_release_a_different_prompt(client, enabled):
    _approve_always(client)
    out = _send(client, prompt=OTHER)
    assert out["action"] == "block" and "exception" not in out
    # Outer whitespace is the same prompt (the request's hash ignores it).
    assert _send(client, prompt=f"  {PROMPT}\n")["action"] == "pass"


def test_a_policy_rule_releases_other_prompts_the_policy_blocks(client, enabled):
    _rid, r = _approve_always(client, scope="policy", days=90)
    assert r.status_code == 200
    assert _send(client)["action"] == "pass"
    out = _send(client, prompt=OTHER)
    assert out["action"] == "pass" and out["exception"]["scope"] == "policy"
    rule = _rules(client)[0]
    assert rule["guardrails"] == ["keyword_blocklist"] and "prompt_sha256" not in rule
    assert rule["expires_at"] - rule["created_at"] == 90 * 86400


@pytest.mark.parametrize("headers", [
    {**BOB, "x-shield-destination": "ChatGPT"},          # another person
    {**ALICE, "x-shield-destination": "Claude"},          # another AI app
    ALICE,                                                # no AI app named
])
def test_a_rule_is_for_one_person_and_one_ai_app(client, enabled, headers):
    _approve_always(client, scope="policy")
    out = _send(client, headers=headers)
    assert out["action"] == "block" and "exception" not in out


# ── what a rule never covers ────────────────────────────────────────────

def _block(*results):
    return {"safe": False, "action": "block",
            "guardrail_results": [{"passed": False, "action": "block", **r} for r in results]}


def _rule(**over):
    base = {"rule_id": "pxa_" + "a" * 20, "scope": "policy", "user_id": "u", "destination": "d",
            "guardrails": ["custom_policy_input"], "policy_ids": ["pol_1"], "expires_at": None,
            "approver": "user:admin", "request_id": "pex_" + "b" * 20}
    base.update(over)
    return base


def _with(rule, settings=None):
    from core import prompt_exception_rules as pxr
    import json
    pxr._mem_h.setdefault(pxr._key("t"), {})[rule["rule_id"]] = json.dumps(rule)
    pxr._mem_h.setdefault(pxr._user_key("t", rule["user_id"]), {})[rule["rule_id"]] = json.dumps(rule)
    pxr.reset_caches()
    return patch("core.prompt_exceptions.get_settings",
                 return_value={"enabled": True, "non_appealable": [], **(settings or {})})


def test_matching_covers_only_the_policy_it_was_made_for():
    from core import prompt_exception_rules as pxr
    p1 = {"guardrail": "custom_policy_input", "details": {"policy_id": "pol_1"}}
    p2 = {"guardrail": "custom_policy_input", "details": {"policy_id": "pol_2"}}
    extra = {"guardrail": "pii_detection"}
    with _with(_rule()):
        assert pxr.match("t", "u", "d", "x", _block(p1))
        assert pxr.match("t", "u", "d", "x", _block(p2)) is None            # another policy
        assert pxr.match("t", "u", "d", "x", _block(p1, extra)) is None     # a new violation
        assert pxr.match("t", "u", "d", "x", {"safe": True, "action": "pass",
                                              "guardrail_results": []}) is None
        assert pxr.match("t", "", "d", "x", _block(p1)) is None             # nobody


def test_a_non_appealable_guardrail_and_the_setting_off_are_never_covered():
    from core import prompt_exception_rules as pxr
    p1 = {"guardrail": "custom_policy_input", "details": {"policy_id": "pol_1"}}
    with _with(_rule(), {"non_appealable": ["custom_policy_input"]}):
        assert pxr.match("t", "u", "d", "x", _block(p1)) is None
    with _with(_rule(), {"enabled": False}):
        assert pxr.match("t", "u", "d", "x", _block(p1)) is None


def test_an_expired_rule_is_ignored_and_removed_from_the_list(client, enabled):
    from core import prompt_exception_rules as pxr
    _approve_always(client, days=30)
    assert _send(client)["action"] == "pass"
    later = time.time() + 31 * 86400
    pxr.reset_caches()
    with patch("core.prompt_exception_rules.time.time", return_value=later):
        assert _send(client)["action"] == "block"
        assert _rules(client) == []
    assert pxr._read_rules(TENANT) == {}


def test_the_setting_off_suspends_rules_and_on_restores_them(client, enabled):
    _approve_always(client)
    client.put(SETTINGS, json={"enabled": False}, headers=KEY)
    assert _send(client)["action"] == "block"
    client.put(SETTINGS, json={"enabled": True}, headers=KEY)
    assert _send(client)["action"] == "pass"


# ── approving, listing, revoking ────────────────────────────────────────

@pytest.mark.parametrize("always,reason", [
    ({"scope": "everything"}, "ok reason"),
    ({"scope": "prompt", "days": 7}, "ok reason"),
    ({"scope": "prompt", "days": True}, "ok reason"),
    ({"scope": "prompt", "extra": 1}, "ok reason"),
    ("yes", "ok reason"),
    ({"scope": "prompt"}, ""),                            # a reason is required
])
def test_a_bad_always_is_400_and_leaves_the_request_pending(client, enabled, always, reason):
    rid = _ask(client).json()["request_id"]
    r = client.post(f"{REVIEW}/{rid}/approve", json={"reason": reason, "always": always},
                    headers=KEY)
    assert r.status_code == 400, r.text
    assert client.get(f"{REVIEW}/{rid}", headers=KEY).json()["status"] == "pending"
    assert _rules(client) == []


def test_approve_once_is_unchanged_and_makes_no_rule(client, enabled):
    rid = _ask(client).json()["request_id"]
    r = client.post(f"{REVIEW}/{rid}/approve", json={"reason": "ok"}, headers=KEY)
    assert r.status_code == 200 and "always" not in r.json()["decision"]
    assert _rules(client) == []


def test_a_second_decision_is_409_and_makes_no_rule(client, enabled):
    rid = _ask(client).json()["request_id"]
    assert client.post(f"{REVIEW}/{rid}/approve", json={}, headers=KEY).status_code == 200
    r = client.post(f"{REVIEW}/{rid}/approve",
                    json={"reason": "again", "always": {"scope": "prompt"}}, headers=KEY)
    assert r.status_code == 409
    assert _rules(client) == []
    r = client.post(f"{REVIEW}/pex_{'0' * 20}/approve",
                    json={"reason": "nope", "always": {"scope": "prompt"}}, headers=KEY)
    assert r.status_code == 404


def test_the_person_who_asked_cannot_approve_it_always(client, enabled):
    rid = _ask(client).json()["request_id"]
    with patch("api.routes_exception_review._actor", return_value="user:" + ALICE["x-agent-key"]):
        r = client.post(f"{REVIEW}/{rid}/approve",
                        json={"reason": "mine", "always": {"scope": "policy"}}, headers=KEY)
    assert r.status_code == 403
    assert _rules(client) == []


def test_the_cap_is_per_person_not_per_tenant(client, enabled, monkeypatch):
    from core import prompt_exception_rules as pxr
    assert pxr.MAX_PER_USER == 500 and not hasattr(pxr, "MAX_RULES")
    monkeypatch.setattr(pxr, "MAX_PER_USER", 1)
    assert _approve_always(client)[1].status_code == 200
    rid, r = _approve_always(client, prompt=OTHER)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "too_many_rules"
    assert ALICE["x-agent-key"] in r.json()["detail"]["message"]
    assert client.get(f"{REVIEW}/{rid}", headers=KEY).json()["status"] == "pending"
    # Someone else in the same tenant is not affected.
    assert _approve_always(client, headers=BOB)[1].status_code == 200


def test_an_expired_rule_does_not_count_toward_the_cap(client, enabled, monkeypatch):
    from core import prompt_exception_rules as pxr
    monkeypatch.setattr(pxr, "MAX_PER_USER", 1)
    _approve_always(client, days=30)
    with patch("core.prompt_exception_rules.time.time", return_value=time.time() + 31 * 86400):
        assert _approve_always(client, prompt=OTHER)[1].status_code == 200


def test_a_block_reads_only_that_persons_rules(client, enabled):
    from core import prompt_exception_rules as pxr
    _approve_always(client, headers=BOB)
    _approve_always(client)
    pxr.reset_caches()
    real = pxr._read_user_rules
    seen = []
    with patch("core.prompt_exception_rules._read_user_rules",
               side_effect=lambda t, u: seen.append(u) or real(t, u)), \
            patch("core.prompt_exception_rules._read_rules",
                  side_effect=AssertionError("the guard path must not read every rule")):
        assert _send(client)["action"] == "pass"
    assert seen == [ALICE["x-agent-key"]]
    assert set(pxr._read_user_rules(TENANT, ALICE["x-agent-key"])) == {
        r["rule_id"] for r in _rules(client, user=ALICE["x-agent-key"])}


def test_revoke_removes_the_rule_from_the_persons_list_too(client, enabled):
    from core import prompt_exception_rules as pxr
    _approve_always(client)
    rule_id = _rules(client)[0]["rule_id"]
    client.delete(f"{RULES}/{rule_id}", headers=KEY)
    assert pxr._read_user_rules(TENANT, ALICE["x-agent-key"]) == {}


def test_the_list_is_paged(client, enabled):
    _approve_always(client)
    _approve_always(client, prompt=OTHER)
    _approve_always(client, headers=BOB)
    first = client.get(RULES, params={"limit": 2}, headers=KEY).json()
    assert len(first["rules"]) == 2 and first["total"] == 3 and first["next_offset"] == 2
    assert first["max_per_user"] == 500
    rest = client.get(RULES, params={"limit": 2, "offset": 2}, headers=KEY).json()
    assert len(rest["rules"]) == 1 and rest["next_offset"] is None


def test_list_filters_and_revoke(client, enabled):
    _approve_always(client)
    _approve_always(client, scope="policy", prompt=OTHER, headers=BOB)
    listed = client.get(RULES, headers=KEY).json()
    assert listed["total"] == 2 and listed["revoke_applies_within_s"] == 15
    assert [r["user_id"] for r in _rules(client, user=ALICE["x-agent-key"])] == [ALICE["x-agent-key"]]
    assert _rules(client, destination="Claude") == []
    rule_id = _rules(client, user=ALICE["x-agent-key"])[0]["rule_id"]

    assert _send(client)["action"] == "pass"
    assert client.delete(f"{RULES}/{rule_id}", headers=KEY).status_code == 204
    assert _send(client)["action"] == "block"            # this worker: at once
    assert client.delete(f"{RULES}/{rule_id}", headers=KEY).status_code == 404
    assert client.delete(f"{RULES}/not-a-rule", headers=KEY).status_code == 404
    assert len(_rules(client)) == 1


def test_audit_records_creation_and_revocation(client, enabled):
    with patch("api.routes_exception_review.log_admin_action") as log:
        _approve_always(client)
        rule_id = _rules(client)[0]["rule_id"]
        client.delete(f"{RULES}/{rule_id}", headers=KEY)
    actions = [c.kwargs["action"] for c in log.call_args_list]
    assert "prompt_exception_rule_created" in actions
    assert "prompt_exception_rule_revoked" in actions
    for c in log.call_args_list:
        assert PROMPT not in str(c.kwargs["metadata"])


# ── the guard path ──────────────────────────────────────────────────────

def test_a_pass_verdict_reads_nothing(client, enabled):
    with patch("core.prompt_exception_rules._read_user_rules") as read, \
            patch("core.prompt_exception_rules._cached") as cached:
        out = _send(client, prompt="what is the capital of France?")
    assert out["action"] == "pass"
    read.assert_not_called()
    cached.assert_not_called()


def test_rules_are_read_once_per_15_seconds_per_worker(client, enabled):
    from core import prompt_exception_rules as pxr
    _approve_always(client)
    real = pxr._read_user_rules
    with patch("core.prompt_exception_rules._read_user_rules", side_effect=real) as read:
        for _ in range(4):
            assert _send(client)["action"] == "pass"
        assert read.call_count == 1
        with patch("core.prompt_exception_rules.time.time", return_value=time.time() + 16):
            _send(client)
        assert read.call_count == 2


def test_a_rule_written_by_another_worker_applies_within_15_seconds(client, enabled):
    from core import prompt_exception_rules as pxr
    rid, _r = _approve_always(client, prompt=OTHER)
    assert _send(client)["action"] == "block"                 # caches the rules
    rec = __import__("core.prompt_exceptions", fromlist=["x"]).get(TENANT, rid)
    other = pxr.build({**rec, "prompt_sha256": pxr.pe.prompt_sha256(PROMPT)},
                      scope="prompt", days=None, approver="user:admin", reason="x")
    pxr._hset(pxr._key(TENANT), other["rule_id"], __import__("json").dumps(other))
    pxr._hset(pxr._user_key(TENANT, other["user_id"]), other["rule_id"], __import__("json").dumps(other))
    assert _send(client)["action"] == "block"                 # still cached
    with patch("core.prompt_exception_rules.time.time", return_value=time.time() + 16):
        assert _send(client)["action"] == "pass"


def test_store_down_keeps_the_block_and_says_why(client, enabled):
    _approve_always(client)
    from core import prompt_exception_rules as pxr
    pxr.reset_caches()
    with patch("core.prompt_exception_rules._read_user_rules", side_effect=ConnectionError("down")):
        out = _send(client)
    assert out["action"] == "block" and out["exception_error"] == "rule_check_failed"


def test_feature_off_tenant_pays_one_cached_settings_read(client):
    from core import prompt_exceptions as pe
    real = pe.get_settings
    with patch("core.prompt_exceptions.get_settings", side_effect=real) as gs, \
            patch("core.prompt_exception_rules._read_user_rules") as read:
        for _ in range(3):
            assert _send(client)["action"] == "block"
    assert gs.call_count == 1
    read.assert_not_called()
