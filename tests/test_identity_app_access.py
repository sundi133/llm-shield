"""AI app access and exception settings by identity, task 1: the resolver,
rule validation and the effective view
(docs/specs/identity-ai-access-exceptions.md §3, §4.4)."""
from __future__ import annotations

import pytest

from core import identity_app_access as iaa
from core.discovery import catalog
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_identity_assignments import (  # noqa: F401  (fixtures)
    PS, SID, _assign, _clean, _eff, org, uid,
)

CAT = catalog.entries("")


def cfg(*rules):
    return {"tenant_id": "t1", "policy_scopes": {"rules": list(rules)}}


def rule(rid, ai=None, exc=None):
    r = {"id": rid, "assigned_only": True, "match": {}}
    if ai is not None:
        r["ai_access"] = {"mode": "inherit", "approved": [], "blocked": [], **ai}
    if exc is not None:
        r["exceptions"] = {"requests": "inherit", "non_appealable": [], "approvers": [], **exc}
    return r


def allow_policy(*approved, fleets=None):
    return {"ai_access": {"default": {"mode": "allowlist", "approved": list(approved)},
                          "fleets": fleets or {}}}


def apps(config, policy, chain, fleet="", **kw):
    return iaa.resolve_ai_access(config, policy, fleet, chain, CAT, **kw)


# ── §3.1 AI apps ─────────────────────────────────────────────────────


def test_no_sections_keeps_the_fleet_setting():
    got = apps(cfg(rule("a")), allow_policy("chatgpt"), [("group", "a", 0)])
    assert got["mode"] == "allowlist" and "chatgpt.com" in got["approved"]
    assert "chat.deepseek.com" in got["denied"] or "deepseek.com" in got["denied"]
    assert got["blocked"] == [] and got["from"] == "default"


def test_open_tenant_with_a_group_block():
    got = apps(cfg(rule("fin", {"blocked": ["deepseek", "perplexity"]})), {}, [("group", "fin", 0)])
    assert got["mode"] == "open" and got["denied"] == []
    assert {"deepseek.com", "chat.deepseek.com", "perplexity.ai"} <= set(got["blocked"])


def test_a_layer_mode_replaces_the_mode_and_list():
    c = cfg(rule("fin", {"mode": "allowlist", "approved": ["claude"]}))
    got = apps(c, allow_policy("chatgpt"), [("dept", "fin", 0)])
    assert "claude.ai" in got["approved"] and "chatgpt.com" not in got["approved"]
    assert got["from"] == "dept:fin"


def test_inherit_approved_relaxes_the_fleet_allowlist_d2():
    c = cfg(rule("eng", {"approved": ["deepseek"]}))
    got = apps(c, allow_policy("chatgpt"), [("group", "eng", 0)])
    assert "chatgpt.com" in got["approved"] and "deepseek.com" in got["approved"]
    assert not any(h.endswith("deepseek.com") for h in got["denied"])


def test_a_more_specific_layer_unblocks_what_a_group_blocked():
    c = cfg(rule("fin", {"blocked": ["deepseek"]}), rule("cfo", {"approved": ["deepseek"]}))
    got = apps(c, {}, [("group", "fin", 0), ("user", "cfo", 0)])
    assert got["blocked"] == []
    # ...and the other way round: the user's block wins over the group's approval.
    c = cfg(rule("eng", {"approved": ["deepseek"]}), rule("me", {"blocked": ["deepseek"]}))
    got = apps(c, allow_policy("chatgpt"), [("group", "eng", 0), ("user", "me", 0)])
    assert "deepseek.com" in got["blocked"] and "deepseek.com" not in got["approved"]


def test_peers_higher_priority_wins():
    c = cfg(rule("a", {"blocked": ["deepseek"]}), rule("b", {"blocked": ["perplexity"]}))
    got = apps(c, {}, [("group", "a", 5), ("group", "b", 1)])
    assert "deepseek.com" in got["blocked"] and "perplexity.ai" not in got["blocked"]


def test_peers_equal_priority_allowlist_beats_open_and_lists_combine():
    c = cfg(rule("a", {"mode": "open", "blocked": ["deepseek"]}),
            rule("b", {"mode": "allowlist", "approved": ["chatgpt", "claude"], "blocked": ["perplexity"]}),
            rule("c", {"mode": "allowlist", "approved": ["claude"]}))
    got = apps(c, {}, [("group", "a", 0), ("group", "b", 0), ("group", "c", 0)])
    assert got["mode"] == "allowlist"
    assert "claude.ai" in got["approved"] and "chatgpt.com" not in got["approved"]   # intersected
    assert {"deepseek.com", "perplexity.ai"} <= set(got["blocked"])                  # unioned


def test_the_floor_extra_denied_and_never_deny():
    policy = allow_policy("chatgpt")
    policy["ai_access"]["extra_denied"] = ["new-ai.example"]
    c = cfg(rule("eng", {"mode": "allowlist", "approved": ["chatgpt"]}))
    got = apps(c, policy, [("group", "eng", 0)])
    assert "new-ai.example" in got["denied"]
    assert not any(h in ("google.com", "microsoft.com") for h in got["denied"])
    # A rule block that would also block a shared service never reaches the device.
    c = cfg(rule("x", {"blocked": ["google.com", "gemini"]}))
    got = apps(c, {}, [("group", "x", 0)])
    assert "google.com" not in got["blocked"] and "gemini.google.com" in got["blocked"]


def test_companion_domains_still_approved():
    c = cfg(rule("eng", {"mode": "allowlist", "approved": ["chatgpt"]}))
    got = apps(c, {}, [("group", "eng", 0)])
    assert "auth.openai.com" in got["approved"]


def test_a_removed_catalog_id_is_skipped():
    c = cfg(rule("x", {"blocked": ["no-such-ai", "deepseek"]}))
    got = apps(c, {}, [("group", "x", 0)])
    assert "deepseek.com" in got["blocked"] and not any("no-such-ai" in h for h in got["blocked"])


def test_requests_off_turns_site_requests_off():
    got = apps(cfg(rule("a")), allow_policy("chatgpt"), [("group", "a", 0)], requests_off=True)
    assert got["request_access"] is False


def test_fleet_override_is_the_base():
    policy = allow_policy("chatgpt", fleets={"finance": {"mode": "allowlist", "approved": ["claude"]}})
    got = apps(cfg(), policy, [], fleet="finance")
    assert "claude.ai" in got["approved"] and got["from"] == "fleet"


def test_same_chain_same_result():
    c = cfg(rule("fin", {"blocked": ["deepseek"]}))
    assert apps(c, {}, [("group", "fin", 0)]) == apps(c, {}, [("group", "fin", 0)])


# ── §3.2 exception settings ──────────────────────────────────────────


TENANT_ON = {"enabled": True, "non_appealable": ["secrets_detection"]}
TENANT_OFF = {"enabled": False, "non_appealable": []}


def test_requests_inherit_is_the_tenant():
    assert iaa.resolve_exceptions(cfg(rule("a", exc={})), [("group", "a", 0)], TENANT_ON)["requests"] is True
    assert iaa.resolve_exceptions(cfg(), [], TENANT_OFF)["requests"] is False


def test_requests_most_specific_wins_and_off_beats_on_at_a_tie():
    c = cfg(rule("fin", exc={"requests": "off"}), rule("cfo", exc={"requests": "on"}),
            rule("hr", exc={"requests": "off"}), rule("x", exc={"requests": "on"}))
    got = iaa.resolve_exceptions(c, [("dept", "fin", 0), ("user", "cfo", 0)], TENANT_OFF)
    assert got["requests"] is True and got["requests_from"] == "user:cfo"
    got = iaa.resolve_exceptions(c, [("group", "hr", 0), ("group", "x", 0)], TENANT_ON)
    assert got["requests"] is False


def test_non_appealable_unions_and_approvers_come_from_the_most_specific_layer():
    c = cfg(rule("fin", exc={"non_appealable": ["pii_detection"], "approvers": ["lead@example.com"]}),
            rule("pay", exc={"approvers": ["pay@example.com"]}),
            rule("aud", exc={"approvers": ["aud@example.com"]}))
    got = iaa.resolve_exceptions(c, [("dept", "fin", 0), ("group", "pay", 0), ("group", "aud", 3)],
                                 TENANT_ON)
    assert got["non_appealable"] == ["pii_detection", "secrets_detection"]
    assert got["approvers"] == ["aud@example.com", "pay@example.com"] and got["approvers_from"] == "group"
    assert got["rules"] == ["fin", "aud", "pay"] or set(got["rules"]) == {"fin", "aud", "pay"}


def test_approvers_for_and_rules_approved_by():
    c = cfg(rule("fin", exc={"approvers": ["lead@example.com"]}), rule("hr", exc={}))
    assert iaa.approvers_for(c, ["fin", "hr", "gone"]) == {"fin": ["lead@example.com"]}
    assert iaa.rules_approved_by(c, "Lead@Example.com") == ["fin"]
    assert iaa.rules_approved_by(c, "") == []


# ── validation ───────────────────────────────────────────────────────


def errs(section, value):
    e: list = []
    (iaa.normalize_ai_access if section == "ai_access" else iaa.normalize_exceptions)(value, "r", e)
    return e


def test_validation_limits_and_shapes():
    assert errs("ai_access", {"mode": "allowlist", "approved": ["chatgpt"], "blocked": ["deepseek"]}) == []
    assert errs("ai_access", {"mode": "closed"})
    assert errs("ai_access", {"approved": ["x"] * 51})
    assert errs("ai_access", {"blocked": ["Not A Host!"]})
    assert errs("ai_access", {"colour": "red"})
    assert any("both approved and blocked" in e for e in
               errs("ai_access", {"approved": ["deepseek"], "blocked": ["deepseek"]}))
    assert errs("exceptions", {"requests": "sometimes"})
    assert errs("exceptions", {"approvers": ["not-an-email"]})
    assert errs("exceptions", {"approvers": [f"a{i}@example.com" for i in range(21)]})
    assert errs("exceptions", {"non_appealable": ["Bad Name"]})
    out = iaa.normalize_exceptions({"approvers": ["Lead@Example.com", "lead@example.com"]}, "r", [])
    assert out["approvers"] == ["lead@example.com"]


def test_validate_rule_checks_sections_only_for_touched_rules():
    from core.policy_scopes import validate_rule
    bad = {**rule("x"), "ai_access": {"mode": "closed"}}
    assert any("ai_access.mode" in e for e in validate_rule(bad, {}))
    assert not any("ai_access" in e for e in validate_rule(bad, {}, check_stages=False))
    assert validate_rule(rule("y"), {}) == []


def test_approver_errors_needs_members():
    r = rule("x", exc={"approvers": ["in@example.com", "out@example.com"]})
    got = iaa.approver_errors(r, "rules.x", lambda e: e == "in@example.com")
    assert got == ["rules.x.exceptions.approvers: out@example.com is not a member of this workspace"]


def test_kill_switch(monkeypatch):
    assert iaa.enabled()
    monkeypatch.setenv("SHIELD_IDENTITY_APP_ACCESS", "off")
    assert not iaa.enabled()


# ── routes ───────────────────────────────────────────────────────────


def _member(shield, email):
    from storage import signup_store
    signup_store.add_member(shield.tenant_id, email, "viewer")


def test_rule_save_stores_sections_and_checks_approvers(org):
    r = org.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {},
                                              "exceptions": {"approvers": ["nobody@example.com"]}})
    assert r.status_code == 422 and "not a member" in r.text
    _member(org, "lead@example.com")
    r = org.put(f"{PS}/rules/finance", json={
        "assigned_only": True, "match": {},
        "ai_access": {"blocked": ["deepseek"]},
        "exceptions": {"requests": "on", "approvers": ["Lead@Example.com"]}})
    assert r.status_code == 200, r.text
    assert r.json()["rule"]["exceptions"]["approvers"] == ["lead@example.com"]
    assert r.json()["rule"]["ai_access"] == {"mode": "inherit", "approved": [], "blocked": ["deepseek"]}
    r = org.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {},
                                              "ai_access": {"mode": "nope"}})
    assert r.status_code == 422


def test_a_save_without_the_sections_keeps_them_and_null_removes(org):
    org.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {},
                                          "ai_access": {"blocked": ["deepseek"]}})
    r = org.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {}})
    assert r.json()["rule"]["ai_access"]["blocked"] == ["deepseek"]
    r = org.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {}, "ai_access": None})
    assert "ai_access" not in r.json()["rule"]


def test_effective_view_lists_ai_apps_and_exceptions(org):
    _member(org, "lead@example.com")
    org.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {},
                                          "ai_access": {"blocked": ["deepseek"]},
                                          "exceptions": {"requests": "off", "approvers": ["lead@example.com"]}})
    _assign(org)
    got = _eff(org, user=uid(SID[1104]))
    assert "deepseek.com" in got["ai_access"]["blocked"]
    assert got["exceptions"]["requests"] is False and got["exceptions"]["requests_from"] == "dept:finance"
    assert got["exceptions"]["approvers"] == ["lead@example.com"]


def test_effective_view_without_sections_and_with_the_kill_switch(org, monkeypatch):
    _assign(org)
    got = _eff(org, user=uid(SID[1104]))
    assert got["ai_access"]["blocked"] == [] and got["ai_access"]["mode"] == "open"
    monkeypatch.setenv("SHIELD_IDENTITY_APP_ACCESS", "off")
    got = _eff(org, user=uid(SID[1104]))
    assert got["ai_access"] is None and got["exceptions"] is None
