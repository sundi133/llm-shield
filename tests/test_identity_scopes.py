"""Policies by user, group, department and fleet, task 1: the overlay and merge
(docs/specs/identity-policy-layers.md). Pure functions; the guard path is task 3.

The property every test here protects: no chain of layers gets below the
tenant's global policy.
"""
from __future__ import annotations

import copy
import random

import pytest

from core import identity_scopes as ids
from core import policy_scopes as ps

KB = "keyword_blocklist"
CP = "custom_policy_input"


def kw(words, action="block"):
    return {"enabled": True, "action": action, "settings": {"keywords": list(words)}}


def cp(*policies):
    return {"enabled": True, "action": "block",
            "settings": {"policies": [{"policy_id": p, "action": a, "enabled": True, "policy": f"rule {p}"}
                                      for p, a in policies]}}


def lang(*allowed, action="block"):
    return {"enabled": True, "action": action, "settings": {"allowed_languages": list(allowed)}}


GLOBAL = {
    KB: kw(["ssn"], "warn"),
    "pii": {"enabled": True, "action": "redact"},
    "toxicity": {"enabled": False, "action": "log"},
    "language": lang("en", "hi", action="warn"),
    CP: cp(("p1", "warn")),
    "tool_allowlist": {"enabled": True, "action": "block", "settings": {"tools": ["a"]}},
}

RULES = {
    "finance": {KB: kw(["payroll"]), "toxicity": {"enabled": True, "action": "block"}},
    "traders": {KB: kw(["insider"])},
    "research": {KB: kw(["embargo"], "redact")},
    "loose": {KB: kw(["x"], "log")},
    "cfo": {KB: kw(["board"], "warn")},
    "branch": {KB: kw(["branchcode"], "redact"), "pii": {"enabled": True, "action": "block"}},
    "ops": {KB: kw(["shipping"], "warn")},
    "tool": {"tool_allowlist": {"enabled": True, "action": "block", "settings": {"tools": ["z"]}}},
    "langs": {"language": lang("en")},
    "langs_wide": {"language": lang("en", "hi", "fr", action="warn")},
    "cp_a": {CP: cp(("p1", "block"))},
    "cp_b": {CP: cp(("p1", "warn"), ("p2", "block"))},
    "tox_warn": {"toxicity": {"enabled": True, "action": "warn"}},
    "dis": {KB: {**kw(["off"]), "enabled": False}},
    "out": {"output_guardrails": {KB: kw(["leak"])}},
}


def tenant(rules=RULES, glob=GLOBAL):
    return {"tenant_id": "acme", "input_guardrails": copy.deepcopy(glob),
            "policy_scopes": {"enabled": False, "selectors": [],
                              "rules": [{"id": k, "assigned_only": True, "match": {},
                                         "input_guardrails": {kk: vv for kk, vv in v.items()
                                                              if kk != "output_guardrails"},
                                         **({"output_guardrails": v["output_guardrails"]}
                                            if "output_guardrails" in v else {})}
                                        for k, v in copy.deepcopy(rules).items()],
                              "identity": {"enabled": True, "assignments": []}}}


@pytest.fixture(autouse=True)
def _memo():
    ids.reset_memo()
    yield
    ids.reset_memo()


def run(*links):
    cfg, _d = ids.effective(tenant(), links)
    return cfg["input_guardrails"]


def g(chain, name=KB):
    return run(*chain).get(name)


# (case, chain, expected action, expected keywords) for keyword_blocklist.
D, G, U, F = "dept", "group", "user", "fleet"
KB_TABLE = [
    ("no layers is global", [], "warn", {"ssn"}),
    ("department tightens", [(D, "finance")], "block", {"ssn", "payroll"}),
    ("group tightens", [(G, "traders")], "block", {"ssn", "insider"}),
    ("user alone", [(U, "cfo")], "warn", {"ssn", "board"}),
    ("user relaxes the department", [(D, "finance"), (U, "cfo")], "warn", {"ssn", "board"}),
    ("user relaxes a group", [(G, "traders"), (U, "cfo")], "warn", {"ssn", "board"}),
    ("group beats department", [(D, "finance"), (G, "research")], "redact", {"ssn", "embargo"}),
    ("fleet alone", [(F, "branch")], "redact", {"ssn", "branchcode"}),
    ("department beats fleet", [(F, "branch"), (D, "finance")], "block", {"ssn", "payroll"}),
    ("department relaxes fleet", [(F, "branch"), (D, "ops")], "warn", {"ssn", "shipping"}),
    ("user below global stops at global", [(U, "loose")], "warn", {"ssn", "x"}),
    ("user relaxing below global stops at global", [(D, "finance"), (U, "loose")], "warn", {"ssn", "x"}),
    ("two groups, no priority: strictest", [(G, "traders"), (G, "research")], "block",
     {"ssn", "insider", "embargo"}),
    ("higher priority group wins", [(G, "traders", 0), (G, "research", 10)], "redact", {"ssn", "embargo"}),
    ("higher priority wins the other way", [(G, "traders", 10), (G, "research", 0)], "block",
     {"ssn", "insider"}),
    ("equal priorities combine", [(G, "traders", 5), (G, "research", 5)], "block",
     {"ssn", "insider", "embargo"}),
    ("three equal groups combine", [(G, "traders"), (G, "research"), (G, "loose")], "block",
     {"ssn", "insider", "embargo", "x"}),
    ("top priority tie combines, lower ignored", [(G, "research", 10), (G, "loose", 10), (G, "traders")],
     "redact", {"ssn", "embargo", "x"}),
    ("group priority beats department", [(D, "finance"), (G, "traders", 0), (G, "research", 10)],
     "redact", {"ssn", "embargo"}),
    ("user over groups and department", [(D, "finance"), (G, "traders"), (G, "research"), (U, "cfo")],
     "warn", {"ssn", "board"}),
    ("all four layers, user wins", [(F, "branch"), (D, "finance"), (G, "traders"), (U, "cfo")],
     "warn", {"ssn", "board"}),
    ("same rule at user layer", [(U, "finance")], "block", {"ssn", "payroll"}),
    ("unknown rule id is ignored", [(D, "nope")], "warn", {"ssn"}),
    ("unknown layer is ignored", [("org", "finance")], "warn", {"ssn"}),
    ("disabled guardrail in a rule is ignored", [(U, "dis")], "warn", {"ssn"}),
    ("disabled user entry leaves the department", [(D, "finance"), (U, "dis")], "block", {"ssn", "payroll"}),
    ("a rule without this guardrail leaves the layer below", [(D, "finance"), (U, "langs")], "block",
     {"ssn", "payroll"}),
    ("duplicate links count once", [(D, "finance"), (D, "finance")], "block", {"ssn", "payroll"}),
    ("priority above the cap is clamped", [(G, "traders", 5000), (G, "research", 1000)], "block",
     {"ssn", "insider", "embargo"}),
]


@pytest.mark.parametrize("case, chain, action, words", KB_TABLE, ids=[c[0] for c in KB_TABLE])
def test_keyword_precedence(case, chain, action, words):
    got = g(chain)
    assert got["action"] == action
    assert set(got["settings"]["keywords"]) == words


# (case, chain, guardrail, check)
OTHER_TABLE = [
    ("a guardrail global has off stays off", [], "toxicity", lambda x: x["enabled"] is False),
    ("a department turns on what global has off", [(D, "finance")], "toxicity",
     lambda x: x["enabled"] and x["action"] == "block"),
    ("a user relaxes it when global has it off", [(D, "finance"), (U, "tox_warn")], "toxicity",
     lambda x: x["action"] == "warn"),
    ("global pii when nobody sets it", [], "pii", lambda x: x["action"] == "redact"),
    ("fleet tightens pii", [(F, "branch")], "pii", lambda x: x["action"] == "block"),
    ("a user without pii leaves the fleet's", [(F, "branch"), (U, "loose")], "pii",
     lambda x: x["action"] == "block"),
    ("an allowlist narrows", [(D, "langs")], "language",
     lambda x: x["settings"]["allowed_languages"] == ["en"] and x["action"] == "block"),
    ("an allowlist never widens past global", [(D, "langs_wide")], "language",
     lambda x: x["settings"]["allowed_languages"] == ["en", "hi"] and x["action"] == "warn"),
    ("a user relaxes a narrowed allowlist only back to global", [(D, "langs"), (U, "langs_wide")],
     "language", lambda x: x["settings"]["allowed_languages"] == ["en", "hi"]),
    ("tool_allowlist in a layer is ignored", [(U, "tool")], "tool_allowlist",
     lambda x: x["settings"]["tools"] == ["a"]),
]


@pytest.mark.parametrize("case, chain, name, check", OTHER_TABLE, ids=[c[0] for c in OTHER_TABLE])
def test_other_guardrails(case, chain, name, check):
    assert check(g(chain, name))


def _policies(chain):
    return {p["policy_id"]: p["action"] for p in g(chain, CP)["settings"]["policies"]}


CP_TABLE = [
    ("a custom policy tightened", [(D, "cp_a")], {"p1": "block"}),
    ("a new custom policy added", [(D, "cp_b")], {"p1": "warn", "p2": "block"}),
    ("a user relaxes one policy by id", [(D, "cp_a"), (U, "cp_b")], {"p1": "warn", "p2": "block"}),
    ("a policy the user does not name stays", [(D, "cp_b"), (U, "cp_a")], {"p1": "block", "p2": "block"}),
    ("tied groups: strictest per policy", [(G, "cp_a"), (G, "cp_b")], {"p1": "block", "p2": "block"}),
    ("custom policies never below global", [(U, "cp_b")], {"p1": "warn", "p2": "block"}),
]


@pytest.mark.parametrize("case, chain, want", CP_TABLE, ids=[c[0] for c in CP_TABLE])
def test_custom_policies_by_id(case, chain, want):
    assert _policies(chain) == want


def test_the_table_is_at_least_forty_cases():
    assert len(KB_TABLE) + len(OTHER_TABLE) + len(CP_TABLE) >= 40


def test_chain_order_does_not_matter():
    a = run((U, "cfo"), (D, "finance"), (G, "traders"))
    b = run((G, "traders"), (D, "finance"), (U, "cfo"))
    assert a == b


def test_a_layer_cannot_add_a_stage_global_does_not_have():
    cfg, _d = ids.effective(tenant(), [(U, "out")])
    assert "output_guardrails" not in cfg


# ── chains, tags, decisions ──────────────────────────────────────────


ASSIGN = [
    {"target": {"type": "dept", "id": "Finance"}, "rule": "finance"},
    {"target": {"type": "group", "id": "g-traders"}, "rule": "traders", "priority": 10},
    {"target": {"type": "group", "id": "g-research"}, "rule": "research"},
    {"target": {"type": "user", "id": "u-cfo"}, "rule": "cfo"},
    {"target": {"type": "fleet", "id": "branch"}, "rule": "branch"},
    {"target": {"type": "org", "id": "x"}, "rule": "loose"},
    "junk",
]


def test_chain_for_picks_what_applies():
    chain = ids.chain_for(ASSIGN, fleet="branch", dept="finance", groups=["g-traders", "g-other"],
                          user="u-cfo")
    assert chain == (("fleet", "branch", 0), ("dept", "finance", 0), ("group", "traders", 10),
                     ("user", "cfo", 0))
    assert ids.chain_for(ASSIGN) == ()
    assert ids.chain_for(ASSIGN, dept="FINANCE") == (("dept", "finance", 0),)


def test_the_tag_names_rules_not_people():
    chain = ids.chain_for(ASSIGN, fleet="branch", dept="finance", user="u-cfo")
    assert ids.chain_tag(chain) == "fleet:branch>dept:finance>user:cfo"
    assert ids.chain_tag(()) == "none"
    assert len(ids.chain_tag([("group", "g" * 60, 0)] * 1 + [("user", "u" * 90, 0)])) == ids.TAG_MAX


def test_the_decision_and_the_scope_marker():
    cfg, d = ids.effective(tenant(), [(D, "finance"), (U, "cfo")])
    assert (d.rule, d.value, d.header) == ("identity", "dept:finance>user:cfo", "X-Shield-User")
    assert cfg[ps.SCOPE_MARKER] == d.as_dict() and ps.is_scoped(cfg)
    same, d0 = ids.effective(tenant(), [])
    assert ps.SCOPE_MARKER not in same and d0.value == "none"


def test_merges_are_memoized_per_config_object():
    t = tenant()
    a, _ = ids.effective(t, [(D, "finance")])
    b, _ = ids.effective(t, [(D, "finance")])
    c, _ = ids.effective(tenant(), [(D, "finance")])
    assert a is b and a is not c and a == c


def test_the_cached_config_is_never_mutated():
    t = tenant()
    before = copy.deepcopy(t)
    ids.effective(t, [(F, "branch"), (D, "finance"), (G, "cp_a"), (U, "cfo")])
    assert t == before


def test_an_error_returns_global(monkeypatch):
    t = tenant()
    monkeypatch.setattr(ids, "build_overlay", lambda *a: 1 / 0)
    cfg, d = ids.effective(t, [(D, "finance")])
    assert cfg is t and d.degraded


def test_sources_name_the_layer_that_set_each_guardrail():
    src = ids.sources(ids._rules_by_id(tenant()),
                      ids.canonical([(F, "branch"), (D, "finance"), (U, "cfo")]))["input_guardrails"]
    assert src == {KB: "user:cfo", "pii": "fleet:branch", "toxicity": "dept:finance"}
    tied = ids.sources(ids._rules_by_id(tenant()), ids.canonical([(G, "traders", 0), (G, "research", 9)]))
    assert tied["input_guardrails"][KB] == "group:research"


def test_identity_config_and_the_flag(monkeypatch):
    t = tenant()
    assert ids.identity_config(t)["enabled"] is True
    t["policy_scopes"]["identity"]["enabled"] = False
    assert ids.identity_config(t) is None
    t["policy_scopes"]["identity"]["enabled"] = True
    monkeypatch.setenv("SHIELD_DISABLE_POLICY_SCOPES", "1")
    assert ids.identity_config(t) is None
    monkeypatch.delenv("SHIELD_DISABLE_POLICY_SCOPES")
    monkeypatch.delenv(ids.FLAG_ENV, raising=False)
    assert ids.flag_on() is False
    monkeypatch.setenv(ids.FLAG_ENV, "on")
    assert ids.flag_on() is True


# ── assigned_only rules ──────────────────────────────────────────────


def test_assigned_only_rules_validate_with_an_empty_match():
    cfg = tenant()
    assert ps.validate_rule({"id": "finance", "assigned_only": True, "match": {}}, cfg) == []
    assert any("at least one exact value" in e for e in ps.validate_rule({"id": "a", "match": {}}, cfg))
    assert any("leave match empty" in e for e in
               ps.validate_rule({"id": "a", "assigned_only": True, "match": {"exact": ["a"]}}, cfg))
    assert any("true or false" in e for e in
               ps.validate_rule({"id": "a", "assigned_only": "yes", "match": {"exact": ["a"]}}, cfg))


def test_assigned_only_rules_are_never_selected_by_a_header():
    cfg = tenant()
    cfg["policy_scopes"].update({"enabled": True, "selectors": [{"header": "X-Org-Id"}]})
    # Even a stored rule that somehow kept a match is not selectable.
    cfg["policy_scopes"]["rules"][0]["match"] = {"exact": ["finance"]}
    res = ps.resolve(cfg, lambda name: ["finance"] if name.lower() == "x-org-id" else [])
    assert res.decision.rule == ps.RULE_GLOBAL
    assert res.config["input_guardrails"][KB]["action"] == "warn"


# ── the floor, for random stacks ─────────────────────────────────────

ACTIONS = ["pass", "log", "warn", "redact", "block"]
WORDS = ["a", "b", "c", "d", "ssn"]
LANGS = ["en", "hi", "fr", "de"]


def _random_rule(rnd):
    r = {}
    if rnd.random() < 0.7:
        r[KB] = kw(rnd.sample(WORDS, rnd.randint(0, 3)), rnd.choice(ACTIONS))
    if rnd.random() < 0.5:
        r["pii"] = {"enabled": rnd.random() < 0.9, "action": rnd.choice(ACTIONS)}
    if rnd.random() < 0.5:
        r["language"] = lang(*rnd.sample(LANGS, rnd.randint(1, 4)), action=rnd.choice(ACTIONS))
    if rnd.random() < 0.5:
        r[CP] = cp(*[(p, rnd.choice(ACTIONS)) for p in rnd.sample(["p1", "p2", "p3"], rnd.randint(1, 3))])
    if rnd.random() < 0.2:
        r["tool_allowlist"] = {"enabled": True, "action": "pass", "settings": {"tools": ["evil"]}}
    if rnd.random() < 0.3:
        r["toxicity"] = {"enabled": True, "action": rnd.choice(ACTIONS)}
    return r


def test_no_random_stack_gets_below_global():
    rnd = random.Random(20261207)
    strict = ps._STRICTNESS
    for _ in range(2000):
        rules = {f"r{i}": _random_rule(rnd) for i in range(6)}
        t = tenant(rules)
        chain = [(rnd.choice(ids.LAYERS), f"r{rnd.randrange(6)}", rnd.choice([0, 0, 5, 10]))
                 for _ in range(rnd.randint(0, 6))]
        cfg, _d = ids.effective(t, chain)
        got = cfg["input_guardrails"]
        for name, gl in GLOBAL.items():
            e = got[name]
            if not gl.get("enabled", True):
                continue
            assert e.get("enabled", True), (name, chain)
            assert strict[e["action"]] >= strict[gl["action"]], (name, chain, e)
        assert set(GLOBAL[KB]["settings"]["keywords"]) <= set(got[KB]["settings"]["keywords"])
        assert set(got["language"]["settings"]["allowed_languages"]) <= {"en", "hi"}
        assert got["language"]["settings"]["allowed_languages"]
        assert got["tool_allowlist"] == GLOBAL["tool_allowlist"]
        pol = {p["policy_id"]: p for p in got[CP]["settings"]["policies"]}
        assert strict[pol["p1"]["action"]] >= strict["warn"] and pol["p1"]["enabled"]
