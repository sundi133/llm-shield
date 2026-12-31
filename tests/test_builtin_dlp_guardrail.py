"""The built-in DLP rules as a guardrail (docs/specs/builtin-dlp-rules.md, task 1):
settings, teams, exceptions, monitor mode, time limit, and the real routes."""
import json
from types import SimpleNamespace

import pytest

from core import dlp_rules
from core.dlp_rules import active
from core.policy_scopes import _validate_local_stage, merge_stage
from tests.test_prompt_exception_always import _approve_always, _fresh_rules  # noqa: F401  (fixture)
from tests.test_prompt_exceptions import (  # noqa: F401  (fixture)
    ALICE_AT_CHATGPT, KEY, SETTINGS, TENANT, TENANT_CFG, app)

AWS = "AKIA" + "A1B2C3D4E5F6G7H8"                       # built here, so no key-shaped text on disk
SLACK = "xoxb-" + "481516234248-a1B2c3D4e5F6"
PAN = "PAN ABCPE1234F"


def _cfg(enabled=True, action="warn", **settings):
    return {"builtin_dlp": {"enabled": enabled, "action": action, "settings": settings}}


def _ids(settings, stage="input"):
    return {r.id: a for r, a in active(settings, stage)}


# ── which rules run ─────────────────────────────────────────────────────

def test_nothing_is_on_until_it_is_set():
    assert _ids({}) == _ids({"countries": ["IN"]}) == {}


def test_a_category_turns_on_its_rules_and_a_rule_can_differ():
    got = _ids({"categories": {"api_keys": "block"}, "rules": {"slack-token": "off", "github-token": "warn"}})
    assert got["aws-access-key-id"] == "block" and got["github-token"] == "warn"
    assert "slack-token" not in got and "private-key-block" not in got


def test_a_country_rule_needs_its_country_or_its_own_setting():
    on = {"categories": {"government_ids": "warn"}}
    assert "in-pan" not in _ids(on) and "in-pan" not in _ids({**on, "countries": ["DE"]})
    assert _ids({**on, "countries": ["DE", "IN"]})["in-pan"] == "warn"
    assert _ids({"rules": {"in-pan": "block"}}) == {"in-pan": "block"}


def test_an_industry_rule_needs_its_industry(monkeypatch):
    import dataclasses
    rule = dataclasses.replace(dlp_rules.catalog().rules[0], industries=frozenset({"banking"}))
    monkeypatch.setattr(dlp_rules, "catalog", lambda: SimpleNamespace(rules=(rule,), literals=frozenset()))
    on = {"categories": {rule.category: "warn"}}
    assert _ids(on) == {} and _ids({**on, "industries": ["banking"]}) == {rule.id: "warn"}


@pytest.mark.parametrize("bad", [None, [], "x", {"categories": []}, {"rules": 1, "countries": "IN"},
                                 {"categories": {"api_keys": "redact"}}, {"categories": {"api_keys": ["block"]}},
                                 {"rules": {"no-such-rule": "block"}}, {"team": "x"}])
def test_bad_settings_turn_nothing_on_and_never_raise(bad):
    assert _ids(bad) == {}


# ── teams can only be stricter ──────────────────────────────────────────

@pytest.mark.parametrize("team,expected", [
    ({"categories": {"api_keys": "off"}}, "warn"),
    ({"rules": {"aws-access-key-id": "off"}}, "warn"),
    ({"rules": {"aws-access-key-id": "block"}}, "block"),
    ({"categories": {"api_keys": "block"}}, "block"),
])
def test_a_team_makes_a_rule_stricter_never_weaker(team, expected):
    merged = merge_stage(_cfg(categories={"api_keys": "warn"}), _cfg(**team))
    assert _ids(merged["builtin_dlp"]["settings"])["aws-access-key-id"] == expected
    assert _validate_local_stage("input_guardrails", _cfg(**team),
                                 _cfg(categories={"api_keys": "warn"}), "team") == []


def test_a_team_adds_a_country_without_changing_the_rest():
    merged = merge_stage(_cfg(countries=["DE"], categories={"government_ids": "warn"}),
                         _cfg(countries=["IN"], categories={"government_ids": "block"}))
    assert _ids(merged["builtin_dlp"]["settings"])["in-pan"] == "block"


# ── over HTTP ───────────────────────────────────────────────────────────

@pytest.fixture
def shield(app, monkeypatch):  # noqa: F811
    """send(text, stage, headers) with the tenant config in `shield.cfg`."""
    from starlette.testclient import TestClient
    cfg = {**TENANT_CFG, "input_guardrails": {}, "output_guardrails": {}}
    monkeypatch.setattr("core.middleware._get_cached_tenant", lambda *a, **k: (TENANT, cfg))
    client = TestClient(app)

    def send(text, stage="input", **headers):
        r = client.post(f"/guardrails/{stage}", headers={**KEY, **headers},
                        json={"message" if stage == "input" else "output": text})
        assert r.status_code == 200, r.text
        return r.json()

    return SimpleNamespace(cfg=cfg, send=send, client=client)


def _result(out):
    return next((g for g in out["guardrail_results"] if g["guardrail"] == "builtin_dlp"), None)


@pytest.mark.parametrize("stage", ["input", "output"])
@pytest.mark.parametrize("level", ["warn", "block"])
def test_a_match_is_named_and_its_value_is_not(shield, stage, level):
    shield.cfg[f"{stage}_guardrails"] = _cfg(categories={"api_keys": level})
    out = shield.send(f"use {AWS} please", stage)
    assert out["action"] == level and out["safe"] is (level == "warn")
    got = _result(out)
    assert got["details"]["violation_details"] == [{
        "policy_id": "aws-access-key-id", "policy_name": "AWS access key ID",
        "category": "api_keys", "action": level}]
    assert AWS not in json.dumps(_result(out)) and "AWS access key ID" in got["message"]
    assert shield.send("hello there", stage)["action"] == "pass"


def test_a_rule_for_replies_only_does_not_run_on_prompts(shield, monkeypatch):
    import dataclasses
    real = dlp_rules.catalog()
    rules = tuple(dataclasses.replace(r, stages=("output",)) for r in real.rules)
    monkeypatch.setattr(dlp_rules, "catalog", lambda: dataclasses.replace(real, rules=rules))
    for stage in ("input", "output"):
        shield.cfg[f"{stage}_guardrails"] = _cfg(categories={"api_keys": "block"})
    assert shield.send(AWS)["action"] == "pass" and shield.send(AWS, "output")["action"] == "block"


@pytest.mark.parametrize("stage", ["input", "output"])
def test_a_request_can_bring_its_own_settings(shield, monkeypatch, stage):
    """Per-request checks, by either spelling, with the rules of their stage."""
    import dataclasses
    real = dlp_rules.catalog()
    rules = tuple(dataclasses.replace(r, stages=(stage,)) for r in real.rules)
    monkeypatch.setattr(dlp_rules, "catalog", lambda: dataclasses.replace(real, rules=rules))
    text = "message" if stage == "input" else "output"
    del shield.cfg[f"{stage}_guardrails"]           # a tenant's own checks win over the request's
    for name in ("builtin-dlp", "builtin_dlp"):
        body = {text: AWS, stage if stage == "input" else "guardrails": {
            name: {"enabled": True, "settings": {"categories": {"api_keys": "block"}}}}}
        out = shield.client.post(f"/guardrails/{stage}", headers=KEY, json=body).json()
        assert _result(out)["action"] == "block", out


def test_the_strictest_match_decides_and_blocks_come_first(shield):
    shield.cfg["input_guardrails"] = _cfg(categories={"api_keys": "warn"}, rules={"slack-token": "block"})
    out = shield.send(f"{AWS} and {SLACK}")
    assert out["action"] == "block"
    assert [v["policy_id"] for v in _result(out)["details"]["violation_details"]] == \
        ["slack-token", "aws-access-key-id"]


def test_monitor_mode_records_and_blocks_nothing(shield):
    shield.cfg.update(input_guardrails=_cfg(categories={"api_keys": "block"}), policy_mode="monitor")
    out = shield.send(AWS)
    assert out["safe"] is True and out["would_block"] == ["builtin_dlp"]


def test_the_install_switch_and_the_default_are_off(shield, monkeypatch):
    shield.cfg["input_guardrails"] = _cfg(categories={"api_keys": "block"})
    monkeypatch.setenv("SHIELD_DLP_RULES", "off")
    assert _result(shield.send(AWS)) is None
    monkeypatch.delenv("SHIELD_DLP_RULES")
    shield.cfg["input_guardrails"] = {}
    assert _result(shield.send(AWS)) is None

    import yaml
    from pathlib import Path
    default = yaml.safe_load((Path(__file__).parent.parent / "config" / "default.yaml").read_text())
    assert default["guardrails"]["builtin_dlp"]["enabled"] is False


def test_an_exception_covers_only_the_rule_it_names(shield):
    shield.cfg["input_guardrails"] = _cfg(categories={"api_keys": "block"})
    assert shield.client.put(SETTINGS, json={"enabled": True}, headers=KEY).status_code == 200
    assert _approve_always(shield.client, scope="policy", prompt=f"key {AWS}")[1].status_code == 200
    assert shield.send(f"again {AWS}", **ALICE_AT_CHATGPT)["action"] == "pass"
    assert shield.send(f"{AWS} and {SLACK}", **ALICE_AT_CHATGPT)["action"] == "block"


# ── running out of time ─────────────────────────────────────────────────

@pytest.mark.parametrize("fail_open,level,action", [("1", "block", "pass"), ("0", "block", "block"),
                                                    ("0", "warn", "pass")])
def test_out_of_time_is_recorded_and_the_operator_decides(shield, monkeypatch, fail_open, level, action):
    monkeypatch.setenv("SHIELD_CUSTOM_POLICY_FAIL_OPEN", fail_open)
    monkeypatch.setattr(dlp_rules, "budget_s", lambda length=0: -1.0)
    shield.cfg["input_guardrails"] = _cfg(categories={"api_keys": level})
    out = shield.send(AWS)
    assert out["action"] == action and _result(out)["details"]["timeout"] is True
    assert _result(shield.send("hello"))["details"]["timeout"] is False    # nothing to judge


@pytest.mark.parametrize("value,seconds", [("", 0.025), ("x", 0.025), ("0", 0.001), ("40", 0.04), ("9999", 1.0)])
def test_the_time_limit_setting(monkeypatch, value, seconds):
    monkeypatch.setenv("SHIELD_DLP_RULES_BUDGET_MS", value)
    assert dlp_rules.budget_s() == seconds


@pytest.mark.parametrize("length,ms", [(2048, 25), (16384, 25), (40960, 62.5), (65536, 100), (10**7, 100)])
def test_a_long_message_gets_more_time(monkeypatch, length, ms):
    monkeypatch.delenv("SHIELD_DLP_RULES_BUDGET_MS", raising=False)
    assert dlp_rules.budget_s(length) == pytest.approx(ms / 1000)
    monkeypatch.setenv("SHIELD_DLP_RULES_BUDGET_MS", "900")
    assert dlp_rules.budget_s(length) <= 1.0


def test_the_scan_uses_the_time_for_its_length(monkeypatch):
    asked = []
    monkeypatch.setattr(dlp_rules, "budget_s", lambda length=0: asked.append(length) or 1.0)
    dlp_rules.scan("x" * 50_000, [(dlp_rules.catalog().rules[0], "warn")])
    assert asked == [50_000]


def test_a_proxy_reply_uses_the_reply_rules():
    """Chat proxies add the tenant's checks to the defaults, stage included."""
    from core.tenant_pipeline import UNION, resolve_tenant_guardrails
    configs, guards = resolve_tenant_guardrails("output", _cfg(categories={"api_keys": "warn"}), {}, UNION)
    assert configs["builtin_dlp"]["stage"] == "output" and "builtin_dlp" in [g.name for g in guards]
