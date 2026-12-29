"""Exception requests by identity, task 5: who may decide and read
(docs/specs/identity-ai-access-exceptions.md §4.3)."""
from __future__ import annotations

import pytest

from api import routes_exception_review as rev
from core import auth
from core import exception_approvers as xa
from core import prompt_exceptions as pe
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_agent_exceptions import scripted  # noqa: F401  (fixture)
from tests.test_identity_exception_creation import _ask, _memo, _tenant_on, lap  # noqa: F401
from tests.test_identity_guard_path import CFO, JDOE, KB, PS, _clean, kw, org  # noqa: F401

REVIEW = "/v1/tenant/me/exceptions"
LEAD = "lead@example.com"          # approves for finance (dept)
BOSS = "boss@example.com"          # approves for cfo (user)
CFO_MAIL = "cfo@ndml.test"         # the CFO's directory UPN (test_identity_guard_path CSV)


def _rule(shield, rid, words, action, exceptions):
    r = shield.put(f"{PS}/rules/{rid}", json={"assigned_only": True, "match": {},
                                               "input_guardrails": {KB: kw(words, action)},
                                               "exceptions": exceptions})
    assert r.status_code == 200, r.text


@pytest.fixture
def team(org, lap):
    from storage import signup_store
    for e in (LEAD, BOSS, CFO_MAIL):
        signup_store.add_member(org.tenant_id, e, "viewer")
    _rule(org, "finance", ["perplexity"], "block", {"requests": "on", "approvers": [LEAD]})
    _rule(org, "cfo", ["board"], "warn", {"requests": "on", "approvers": [BOSS]})
    _tenant_on(org)
    return org


@pytest.fixture
def signed_in(monkeypatch):
    """signed_in("x@example.com") signs a non-admin in with Shield's own sign-in."""
    def sign(email, admin=False):
        p = {"kind": "user", "sub": email, "email": email, "name": "", "is_admin": admin,
             "issuer": "votal-password"}
        monkeypatch.setattr(auth, "portal_principal", lambda request: p)
    return sign


@pytest.fixture
def audit_rows(monkeypatch):
    rows = []
    monkeypatch.setattr(rev, "log_admin_action", lambda **k: rows.append(k))
    return rows


def _request(team, lap, user):
    status, body = _ask(team, lap, user)
    assert status == 201, body
    return body["request_id"]


def test_an_approver_decides_their_own_scope_only(team, lap, signed_in, audit_rows):
    jdoe_req = _request(team, lap, JDOE)
    signed_in(LEAD)
    r = team.post(f"{REVIEW}/{jdoe_req}/approve", json={"reason": "ok"})
    assert r.status_code == 200, r.text
    row = [x for x in audit_rows if x["action"] == "prompt_exception_approved"][-1]
    assert row["metadata"]["as"] == "approver" and row["metadata"]["rules"] == ["finance"]
    assert row["actor"] == f"user:{LEAD}"


def test_the_most_specific_layer_decides_who_approves(team, lap, signed_in):
    cfo_req = _request(team, lap, CFO)
    signed_in(LEAD)                                     # finance is a lower layer than cfo
    assert team.post(f"{REVIEW}/{cfo_req}/deny", json={"reason": "no"}).status_code == 403
    signed_in(BOSS)
    assert team.post(f"{REVIEW}/{cfo_req}/deny", json={"reason": "no"}).status_code == 200


def test_a_viewer_who_is_not_named_is_refused_as_today(team, lap, signed_in):
    rid = _request(team, lap, JDOE)
    signed_in("someone@example.com")
    r = team.post(f"{REVIEW}/{rid}/approve", json={"reason": "ok"})
    assert r.status_code == 403 and "viewer" in r.text


def test_approve_always_is_for_admins(team, lap, signed_in):
    rid = _request(team, lap, JDOE)
    signed_in(LEAD)
    r = team.post(f"{REVIEW}/{rid}/approve",
                  json={"reason": "fine", "always": {"scope": "user_destination", "days": 30}})
    assert r.status_code == 403 and r.json()["detail"]["error"] == "admin_only"
    assert pe.get(team.tenant_id, rid)["status"] == "pending"


def test_removing_an_approver_removes_the_right_at_once(team, lap, signed_in):
    rid = _request(team, lap, JDOE)
    _rule(team, "finance", ["perplexity"], "block", {"requests": "on"})
    signed_in(LEAD)
    assert team.post(f"{REVIEW}/{rid}/approve", json={"reason": "ok"}).status_code == 403


def test_the_kill_switch_turns_approver_rights_off(team, lap, signed_in, monkeypatch):
    rid = _request(team, lap, JDOE)
    monkeypatch.setenv("SHIELD_IDENTITY_APP_ACCESS", "off")
    signed_in(LEAD)
    assert team.post(f"{REVIEW}/{rid}/approve", json={"reason": "ok"}).status_code == 403


def test_self_approval_is_refused_by_directory_upn(team, lap, signed_in):
    _rule(team, "cfo", ["board"], "warn", {"requests": "on", "approvers": [CFO_MAIL]})
    rid = _request(team, lap, CFO)
    signed_in(CFO_MAIL)
    r = team.post(f"{REVIEW}/{rid}/approve", json={"reason": "mine"})
    assert r.status_code == 403 and r.json()["detail"]["error"] == "self_approval"
    signed_in("admin@example.com", admin=True)          # an admin is held to it too
    signed_in(CFO_MAIL, admin=True)
    r = team.post(f"{REVIEW}/{rid}/approve", json={"reason": "mine"})
    assert r.status_code == 403 and r.json()["detail"]["error"] == "self_approval"


def test_bulk_deny_skips_what_is_not_yours(team, lap, signed_in):
    jdoe_req = _request(team, lap, JDOE)
    cfo_req = _request(team, lap, CFO)
    signed_in(LEAD)
    r = team.post(f"{REVIEW}/deny", json={"request_ids": [jdoe_req, cfo_req], "reason": "no"})
    assert r.status_code == 200, r.text
    assert r.json()["denied"] == [jdoe_req]
    assert r.json()["skipped"] == [{"request_id": cfo_req, "status": "not_your_scope"}]


def test_mine_filter_and_badge(team, lap, signed_in):
    jdoe_req = _request(team, lap, JDOE)
    cfo_req = _request(team, lap, CFO)
    signed_in(BOSS)
    got = team.get(f"{REVIEW}?mine=1").json()
    assert [r["request_id"] for r in got["requests"]] == [cfo_req]
    assert team.get(f"{REVIEW}/counts").json()["mine"] == 1
    everything = team.get(REVIEW).json()                 # reading is unchanged by default
    assert {r["request_id"] for r in everything["requests"]} == {jdoe_req, cfo_req}
    # Both are in finance (the CFO is in the Finance department too). Requests made
    # in the same second tie on expires_at and are then ordered by id, so compare sets.
    assert {r["request_id"] for r in team.get(f"{REVIEW}?rule=finance").json()["requests"]} \
        == {jdoe_req, cfo_req}


def test_reviewers_only_limits_reading(team, lap, signed_in):
    jdoe_req = _request(team, lap, JDOE)
    cfo_req = _request(team, lap, CFO)
    settings = {**pe.get_settings(team.tenant_id), "reviewers_only": True}
    assert team.put(f"{REVIEW}/settings", json=settings).status_code == 200
    signed_in("someone@example.com")
    assert team.get(REVIEW).status_code == 403
    signed_in(BOSS)
    assert [r["request_id"] for r in team.get(REVIEW).json()["requests"]] == [cfo_req]
    assert team.get(f"{REVIEW}/{jdoe_req}").status_code == 404
    assert team.get(f"{REVIEW}/{cfo_req}").status_code == 200
    assert team.get(f"{REVIEW}/counts").json() == {"tenant_id": team.tenant_id, "mine": 1}
    assert team.get(f"{REVIEW}/allow-rules").status_code == 403
    signed_in("admin@example.com", admin=True)
    assert len(team.get(REVIEW).json()["requests"]) == 2
    # A settings save that predates the switch keeps it.
    old = {k: v for k, v in settings.items() if k != "reviewers_only"}
    assert team.put(f"{REVIEW}/settings", json=old).json()["settings"]["reviewers_only"] is True


def test_webhooks_carry_the_scope_never_people(team, lap):
    rid = _request(team, lap, CFO)
    fields = rev.scope_fields(pe.get(team.tenant_id, rid))
    assert fields["scope"].endswith("user:cfo") and "cfo" in fields["rules"]
    assert "@" not in str(fields)


# ── units ────────────────────────────────────────────────────────────


def test_effective_approvers_units():
    cfg = {"policy_scopes": {"rules": [
        {"id": "a", "exceptions": {"approvers": ["x@example.com"]}},
        {"id": "b", "exceptions": {"approvers": ["y@example.com"]}},
        {"id": "c", "exceptions": {"approvers": ["z@example.com"]}}]}}
    rec = {"rules": ["a", "b", "c"], "rule_layers": [["fleet", "a"], ["group", "b"], ["group", "c"]]}
    assert xa.effective_approvers(cfg, rec) == (["y@example.com", "z@example.com"], ["b", "c"])
    assert xa.effective_approvers(cfg, {"rules": ["a"]}) == (["x@example.com"], ["a"])
    assert xa.effective_approvers(cfg, {}) == ([], [])
