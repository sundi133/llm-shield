"""Purview spec task 3: the importer, the rule evaluator and the export script.
Spec: docs/specs/purview-dlp-integration.md sections 3, 7 and 8.
"""
import copy
import json
import os
import re

import pytest

from core.dlp import purview_eval as pe
from core.dlp import purview_import as pi

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures", "purview")
CC = "50842eb7-edc8-4019-85dd-5a5c1f2bb085"
EMP = "a44669fe-0d48-453d-a9b1-2cc83f2cba77"
PROJ = "c1f3a4b2-5d6e-4f70-8a9b-0c1d2e3f4a5b"
MYNUM = "d2e4b5c3-6e7f-4081-9bac-1d2e3f4a5b6c"
BROKEN = "e3f5c6d4-7f80-4192-acbd-2e3f4a5b6c7d"
TENANT = "11111111-2222-3333-4444-555555555555"
HR = "0e1f2a3b-4c5d-4e6f-8a7b-9c0d1e2f3a4b"
HR_SUB = "1f2a3b4c-5d6e-4f70-8b9c-0d1e2f3a4b5c"
VISA = "4111 1111 1111 1111"
VISA_BAD = "4111 1111 1111 1112"


def _pack():
    with open(os.path.join(FIX, "rulepack.xml"), encoding="utf-8") as f:
        return f.read()


def _sit(gid, name, lo="85", mn="1", mx="-1"):
    return {"name": name, "id": gid, "minCount": mn, "maxCount": mx, "minConfidence": lo,
            "maxConfidence": "100"}


def export(**over):
    base = {
        "schema": "shield-purview-export/1", "exported_at": "2026-12-20T00:00:00Z",
        "entra_tenant_id": TENANT,
        "labels": [
            {"ImmutableId": HR, "DisplayName": "Highly Restricted", "EncryptionEnabled": False},
            {"ImmutableId": HR_SUB, "DisplayName": "Highly Restricted - Finance",
             "ParentId": HR},
            {"ImmutableId": "2a3b4c5d-6e7f-4081-9cad-1e2f3a4b5c6d", "DisplayName": "Retired",
             "Disabled": True},
            {"DisplayName": "No GUID"},
        ],
        "dlp_policies": [{"Name": "PCI", "Mode": "Enable"},
                         {"Name": "Pilot", "Mode": "TestWithNotifications"}],
        "dlp_rules": [
            {"Name": "Block PCI to AI", "ImmutableId": "aaaaaaaa-0000-4000-8000-000000000001",
             "ParentPolicyName": "PCI", "BlockAccess": True,
             "ContentContainsSensitiveInformation": [_sit(CC, "Credit Card Number", "85", "5")]},
            {"Name": "Employee ids", "ImmutableId": "aaaaaaaa-0000-4000-8000-000000000002",
             "ParentPolicyName": "Pilot", "BlockAccess": True,
             "ContentContainsSensitiveInformation": [_sit(EMP, "Contoso Employee ID", "75")]},
            {"Name": "Project names", "ImmutableId": "aaaaaaaa-0000-4000-8000-000000000003",
             "ParentPolicyName": "PCI", "NotifyUser": ["Owner"],
             "ContentContainsSensitiveInformation": [_sit(PROJ, "Contoso Project Code", "65")]},
            {"Name": "Japan", "ParentPolicyName": "PCI", "BlockAccess": True,
             "ContentContainsSensitiveInformation": [_sit(MYNUM, "Japan My Number")]},
            {"Name": "Broken", "ParentPolicyName": "PCI",
             "ContentContainsSensitiveInformation": [_sit(BROKEN, "Broken Regex Type", "75")]},
            {"Name": "Off", "Disabled": True, "ParentPolicyName": "PCI",
             "ContentContainsSensitiveInformation": [_sit(CC, "Credit Card Number")]},
            {"Name": "Missing SIT", "ParentPolicyName": "PCI",
             "ContentContainsSensitiveInformation": [_sit("99999999-9999-4999-8999-999999999999",
                                                          "Gone")]},
            {"Name": "Sender only", "ParentPolicyName": "PCI", "BlockAccess": True},
        ],
        "sit_rulepacks": [_pack()],
    }
    base.update(over)
    return base


@pytest.fixture
def draft():
    return pi.import_export(export(), file_sha256="abc")


def _item(d, kind, name):
    return next(i for i in d["report"]["items"] if i["kind"] == kind and i["name"] == name)


def _rule(d, name):
    return next(r for r in d["rules"] if r["name"] == name)


# ── import ────────────────────────────────────────────────────────────


def test_the_report_accounts_for_every_input_item(draft):
    r = draft["report"]
    n_inputs = 4 + 8 + 6                                    # labels, rules, SIT entities
    assert len(r["items"]) == n_inputs
    assert r["mapped"] + r["approximated"] + r["skipped"] + r["unused"] == n_inputs


def test_draft_shape_is_the_active_config_in_monitor(draft):
    assert draft["schema"] == 1 and draft["mode"] == "monitor" and not draft["fail_closed"]
    assert draft["source"] == {"file_sha256": "abc", "exported_at": "2026-12-20T00:00:00Z",
                               "entra_tenant_ids": [TENANT]}
    assert draft["label_defaults"] == {"unknown_label": "monitor",
                                       "foreign_tenant_label": "monitor",
                                       "encrypted_unreadable": "monitor"}


def test_labels_map_by_guid_and_sublabels_inherit(draft):
    labs = {lab["id"]: lab for lab in draft["labels"]}
    assert set(labs) == {HR, HR_SUB}
    assert labs[HR]["action"] == "monitor" and labs[HR_SUB]["action"] is None
    assert labs[HR_SUB]["parent_id"] == HR
    assert _item(draft, "label", "Retired")["reason"] == "disabled in Purview"
    assert _item(draft, "label", "No GUID")["status"] == "skipped"


def test_a_function_maps_to_a_validator_and_evidence_to_near(draft):
    p85 = next(p for p in draft["patterns"] if p["pattern_id"] == f"sit:{CC}:85")
    assert p85["validator"] == "credit_card"
    assert p85["near"] == {"terms": ["card verification", "cvv", "expiry", "mastercard", "visa"],
                           "window": 300, "min": 1}
    assert _item(draft, "sit", "Credit Card Number")["status"] == "mapped"


def test_a_custom_checksum_maps_to_weighted_mod(draft):
    p = next(p for p in draft["patterns"] if p["sit_id"] == EMP)
    assert p["validator"] == {"name": "weighted_mod", "weights": [1, 2, 3, 4], "modulus": 10,
                              "check_digit": "last"}
    assert p["near"]["window"] == 100


def test_a_keyword_list_becomes_a_whole_word_regex(draft):
    p = next(p for p in draft["patterns"] if p["sit_id"] == PROJ)
    assert re.search(p["regex"], "about project falcon today")
    assert not re.search(p["regex"], "project falconry")


def test_skips_name_their_reason(draft):
    assert "has no Shield validator" in _item(draft, "sit", "Japan My Number")["reason"]
    assert "does not compile here" in _item(draft, "sit", "Broken Regex Type")["reason"]
    assert _item(draft, "sit", "Unused Type")["status"] == "unused"
    assert "not imported" in _item(draft, "rule", "Japan")["reason"]
    assert _item(draft, "rule", "Off")["reason"] == "disabled in Purview"
    assert "not in the rule package" in _item(draft, "rule", "Missing SIT")["reason"]
    assert "no sensitive information type condition" in _item(draft, "rule", "Sender only")["reason"]


def test_actions_and_test_modes(draft):
    assert _rule(draft, "Block PCI to AI")["action"] == "block"
    assert _rule(draft, "Project names")["action"] == "warn"
    emp = _rule(draft, "Employee ids")
    assert emp["action"] == "monitor" and emp["purview_mode"] == "TestWithNotifications"
    assert "imported as monitor" in _item(draft, "rule", "Employee ids")["reason"]


def test_confidence_picks_the_patterns(draft):
    cond = _rule(draft, "Block PCI to AI")["any_of"][0]["all_of"][0]
    assert cond["pattern_ids"] == [f"sit:{CC}:85"] and cond["min_count"] == 5
    assert cond["max_count"] is None


def test_only_patterns_a_rule_counts_on_are_kept(draft):
    ids = {p["pattern_id"] for p in draft["patterns"]}
    assert f"sit:{CC}:75" not in ids                       # the rule asks for 85+
    assert all(p["sit_id"] != "f4a6d7e5-8091-42a3-bdce-3f4a5b6c7d8e"
               for p in draft["patterns"])


def test_grouped_and_across_types_and_exceptions():
    e = export(dlp_rules=[{
        "Name": "Cards with employee ids", "ParentPolicyName": "PCI", "BlockAccess": True,
        "ContentContainsSensitiveInformation": [{"operator": "And", "groups": [
            {"name": "a", "operator": "Or", "sensitivetypes": [_sit(CC, "Credit Card Number")]},
            {"name": "b", "operator": "Or", "sensitivetypes": [_sit(EMP, "Contoso Employee ID",
                                                                    "75")]}]}],
        "ExceptIfContentContainsSensitiveInformation": [_sit(PROJ, "Contoso Project Code", "65")],
    }])
    d = pi.import_export(e)
    r = d["rules"][0]
    assert len(r["any_of"]) == 1 and len(r["any_of"][0]["all_of"]) == 2
    assert r["except_any_of"][0]["all_of"][0]["sit_id"] == PROJ


def test_an_advanced_rule_maps_its_sensitive_types_and_names_what_it_dropped():
    adv = {"Version": "1.0", "Condition": {"Operator": "And", "SubConditions": [
        {"ConditionName": "ContentContainsSensitiveInformation", "Value": [{"groups": [
            {"Operator": "Or", "Name": "Default", "Sensitivetypes": [
                {"Name": "Credit Card Number", "Id": CC, "Mincount": 2, "Maxcount": -1,
                 "Confidencelevel": "High"}]}]}]},
        {"ConditionName": "ContentExtensionMatchesWords", "Value": ["xlsx"]}]}}
    d = pi.import_export(export(dlp_rules=[{"Name": "Adv", "ParentPolicyName": "PCI",
                                            "BlockAccess": True,
                                            "AdvancedRule": json.dumps(adv)}]))
    r = d["rules"][0]
    assert r["any_of"][0]["all_of"][0]["min_count"] == 2
    item = _item(d, "rule", "Adv")
    assert item["status"] == "approximated" and "ContentExtensionMatchesWords" in item["reason"]


def test_without_checksum_is_opt_in():
    xml = _pack().replace('validators="Validator_employee"', 'validators="Validator_missing"')
    strict = pi.import_export(export(sit_rulepacks=[xml]))
    assert "no Shield equivalent" in _item(strict, "sit", "Contoso Employee ID")["reason"]
    loose = pi.import_export(export(sit_rulepacks=[xml]), allow_no_checksum=True)
    assert _item(loose, "sit", "Contoso Employee ID")["status"] == "approximated"


def test_caps(monkeypatch):
    monkeypatch.setattr(pi, "MAX_RULES", 1)
    d = pi.import_export(export())
    assert len(d["rules"]) == 1
    assert any("over the cap" in i.get("reason", "") for i in d["report"]["items"])


def test_bad_files_fail_with_a_reason():
    with pytest.raises(pi.ImportError_, match="not JSON"):
        pi.import_bytes(b"\x00not json")
    with pytest.raises(pi.ImportError_, match="unknown export schema"):
        pi.import_bytes(json.dumps({"schema": "other/9"}).encode())
    with pytest.raises(pi.ImportError_, match="cannot be read"):
        pi.import_export(export(sit_rulepacks=["<RulePackage><broken"]))


def test_entity_expansion_is_refused():
    bomb = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><RulePackage>&b;</RulePackage>')
    with pytest.raises(pi.ImportError_):
        pi.import_export(export(sit_rulepacks=[bomb]))


def test_the_three_raw_exports_work_too():
    e = export()
    d = pi.import_parts(json.dumps(e["labels"]).encode(), json.dumps(e["dlp_rules"]).encode(),
                        _pack().encode("utf-16"))
    assert {r["name"] for r in d["rules"]} >= {"Block PCI to AI", "Project names"}


def test_the_export_with_a_utf8_byte_order_mark_as_powershell_writes_it():
    data = json.dumps(export()).encode("utf-8-sig")
    assert pi.import_bytes(data)["rules"]


# ── evaluation ────────────────────────────────────────────────────────


def test_five_valid_cards_trip_five_or_more_and_four_do_not(draft):
    five = "visa " + ", ".join([VISA] * 5)
    four = "visa " + ", ".join([VISA] * 4 + [VISA_BAD])
    v5, v4 = pe.evaluate(draft, five), pe.evaluate(draft, four)
    assert v5["action"] == "block" and v5["fired"][0]["rule_name"] == "Block PCI to AI"
    assert v4["action"] == "allow" and not v4["fired"]


def test_cards_without_evidence_do_not_count_at_85(draft):
    assert pe.evaluate(draft, "order " + ", ".join([VISA] * 5))["action"] == "allow"


def test_test_mode_rule_monitors_and_warn_rule_warns(draft):
    assert pe.evaluate(draft, "employee E12340")["action"] == "monitor"
    assert pe.evaluate(draft, "employee E12345")["action"] == "allow"   # checksum fails
    assert pe.evaluate(draft, "Project Osprey kickoff")["action"] == "warn"


def test_strongest_action_wins_and_every_fired_rule_is_listed(draft):
    text = "visa " + ", ".join([VISA] * 5) + " Project Falcon"
    v = pe.evaluate(draft, text)
    assert v["action"] == "block" and len(v["fired"]) == 2


def test_max_count_and_exceptions():
    d = pi.import_export(export(dlp_rules=[{
        "Name": "One or two cards", "ParentPolicyName": "PCI", "BlockAccess": True,
        "ContentContainsSensitiveInformation": [_sit(CC, "Credit Card Number", "75", "1", "2")],
        "ExceptIfContentContainsSensitiveInformation": [_sit(PROJ, "Contoso Project Code",
                                                             "65")]}]))
    assert pe.evaluate(d, VISA)["action"] == "block"
    assert pe.evaluate(d, ", ".join([VISA] * 3))["action"] == "allow"
    assert pe.evaluate(d, VISA + " Project Falcon")["action"] == "allow"


def test_overlapping_confidence_patterns_count_a_span_once():
    d = pi.import_export(export(dlp_rules=[{
        "Name": "Two cards", "ParentPolicyName": "PCI", "BlockAccess": True,
        "ContentContainsSensitiveInformation": [_sit(CC, "Credit Card Number", "75", "2")]}]))
    assert len(d["rules"][0]["any_of"][0]["all_of"][0]["pattern_ids"]) == 2
    assert pe.evaluate(d, "visa " + VISA)["action"] == "allow"         # one card, two patterns
    assert pe.evaluate(d, "visa " + VISA + " and " + VISA)["action"] == "block"


def test_details_never_carry_matched_values(draft):
    v = pe.evaluate(draft, "visa " + ", ".join([VISA] * 5))
    assert "4111" not in json.dumps(v)


def test_long_text_is_truncated_and_a_deadline_is_reported(draft):
    v = pe.evaluate(draft, "x" * (pe.MAX_SCAN_CHARS + 10))
    assert v["truncated"] is True
    v2 = pe.evaluate(draft, "visa " + VISA, deadline_s=-1)
    assert v2["timeout"] is True and v2["action"] == "allow"


def test_no_config_or_no_text_is_allow(draft):
    assert pe.evaluate(None, "x")["action"] == "allow"
    assert pe.evaluate(draft, "")["action"] == "allow"


# ── labels ────────────────────────────────────────────────────────────


def _cfg(draft, **actions):
    d = copy.deepcopy(draft)
    for lab in d["labels"]:
        if lab["id"] in actions:
            lab["action"] = actions[lab["id"]]
    return d


def test_label_by_guid_and_sublabel_takes_its_parent(draft):
    cfg = _cfg(draft, **{HR: "block"})
    assert pe.label_action(cfg, [{"id": HR, "site_id": TENANT}])["action"] == "block"
    sub = pe.label_action(cfg, [{"id": HR_SUB, "site_id": TENANT}])
    assert sub["action"] == "block" and sub["label_name"] == "Highly Restricted - Finance"
    cfg2 = _cfg(draft, **{HR: "block", HR_SUB: "warn"})
    assert pe.label_action(cfg2, [{"id": HR_SUB, "site_id": TENANT}])["action"] == "warn"


def test_foreign_unknown_disabled_and_encrypted_labels(draft):
    cfg = _cfg(draft, **{HR: "block"})
    cfg["label_defaults"] = {"unknown_label": "warn", "foreign_tenant_label": "monitor",
                             "encrypted_unreadable": "block"}
    f = pe.label_action(cfg, [{"id": HR, "site_id": "99999999-0000-4000-8000-000000000000"}])
    assert f["action"] == "monitor" and f["site_match"] is False
    u = pe.label_action(cfg, [{"id": "77777777-0000-4000-8000-000000000000", "site_id": TENANT}])
    assert u["action"] == "warn"
    assert pe.label_action(cfg, [{"id": HR, "site_id": TENANT, "enabled": False}]) is None
    assert pe.label_action(cfg, [], encrypted=True) == {"source": "encrypted_unreadable",
                                                        "action": "block"}
    assert pe.label_action(cfg, []) is None


def test_label_reader_objects_work(draft):
    from core.dlp.purview_labels import Label
    cfg = _cfg(draft, **{HR: "block"})
    assert pe.label_action(cfg, [Label(id=HR, site_id=TENANT)])["action"] == "block"


# ── the export script ─────────────────────────────────────────────────


def test_the_export_script_is_read_only():
    with open(os.path.join(ROOT, "scripts", "purview", "Export-ShieldPurview.ps1")) as f:
        src = f.read()
    verbs = set(re.findall(r"\b([A-Z][a-z]+)-(?:Dlp|Label|IPPS|Connection)", src))
    assert verbs <= {"Get", "Connect"}, verbs
    assert '"shield-purview-export/1"' in src
    for field in ("ContentContainsSensitiveInformation", "AdvancedRule", "BlockAccess",
                  "SerializedClassificationRuleCollection", "ImmutableId", "ParentId"):
        assert field in src
