"""Purview spec task 2: named validators and the proximity condition on floor rules.
Spec: docs/specs/purview-dlp-integration.md section 3.
"""
import pytest

from core.dlp import floor, validators as v

CARD_RX = r"\b(?:\d[ -]?){15}\d\b"
VISA_OK = "4111 1111 1111 1111"
VISA_BAD = "4111 1111 1111 1112"


def _rule(**kw):
    return {"pattern_id": "cc", "regex": CARD_RX, "replacement": "[CC]",
            "description": "card", "action": "detect", **kw}


@pytest.mark.parametrize("name,good,bad", [
    ("luhn", "79927398713", "79927398710"),
    ("credit_card", "4111-1111-1111-1111", "4111-1111-1111-1112"),
    ("iban_mod97", "GB82 WEST 1234 5698 7654 32", "GB82 WEST 1234 5698 7654 33"),
    ("aba", "011000015", "011000016"),
    ("us_ssn", "123-45-6789", "000-45-6789"),
    ("verhoeff", "2363", "2364"),
])
def test_each_named_validator(name, good, bad):
    assert v.validate(name, good) and not v.validate(name, bad)
    assert v.check_spec(name) is None


def test_weighted_mod_like_a_purview_checksum():
    # ISBN-10 style: weights 10..2, mod 11, (11 - r) % 11 is the last digit.
    spec = {"name": "weighted_mod", "weights": [10, 9, 8, 7, 6, 5, 4, 3, 2], "modulus": 11,
            "subtract": True}
    assert v.check_spec(spec) is None
    assert v.validate(spec, "030640615-2")
    assert not v.validate(spec, "0306406153")
    assert not v.validate(spec, "03064061")                    # wrong length
    first = {"name": "weighted_mod", "weights": [1, 1], "modulus": 10, "check_digit": "first"}
    assert v.validate(first, "523") and not v.validate(first, "524")
    # remainder 10 has no digit: Purview maps it, here to 0.
    mapped = {"name": "weighted_mod", "weights": [10], "modulus": 11, "remainder_map": {"10": 0}}
    assert v.validate(mapped, "10") and not v.validate(mapped, "11")


@pytest.mark.parametrize("spec", ["nope", {"name": "weighted_mod"},
                                  {"name": "weighted_mod", "weights": [1], "modulus": 1},
                                  {"name": "weighted_mod", "weights": ["1"], "modulus": 10},
                                  {"name": "weighted_mod", "weights": [1], "modulus": 10,
                                   "check_digit": "middle"}, 5])
def test_unusable_specs_are_named_and_never_pass(spec):
    assert v.check_spec(spec)
    assert v.validate(spec, "4111111111111111") is False


def test_without_a_validator_any_sixteen_digits_count():
    r = floor.evaluate(f"a {VISA_OK} b {VISA_BAD}", {"sanitization_rules": [_rule()]})
    assert r.violations[0]["count"] == 2


def test_with_luhn_only_the_valid_number_counts():
    r = floor.evaluate(f"a {VISA_OK} b {VISA_BAD}",
                       {"sanitization_rules": [_rule(validator="luhn")]})
    assert r.violations[0]["count"] == 1


def test_validator_and_threshold_count_together():
    """The spec's success condition: 5 valid cards trip '5 or more', 4 do not."""
    pol = lambda: {"sanitization_rules": [_rule(validator="luhn", action="redact")],  # noqa: E731
                   "thresholds": [{"pattern_id": "cc", "max_count": 4}]}
    five = " ".join([VISA_OK] * 5)
    four_and_bad = " ".join([VISA_OK] * 4 + [VISA_BAD])
    assert floor.evaluate(five, pol()).had_block
    assert not floor.evaluate(four_and_bad, pol()).had_block


def test_near_needs_a_supporting_word_within_the_window():
    rule = _rule(validator="luhn", near={"terms": ["visa", "card number"], "window": 20})
    pol = {"sanitization_rules": [rule]}
    assert floor.evaluate(f"my Visa is {VISA_OK}", pol).applied
    assert floor.evaluate(f"{VISA_OK} is the card number", pol).applied
    assert not floor.evaluate(f"order id {VISA_OK}", pol).applied
    far = "visa " + "x" * 40 + " " + VISA_OK
    assert not floor.evaluate(far, pol).applied


def test_near_is_whole_word_and_case_insensitive():
    pol = {"sanitization_rules": [_rule(near={"terms": ["visa"], "window": 30})]}
    assert floor.evaluate(f"VISA: {VISA_OK}", pol).applied
    assert not floor.evaluate(f"visas {VISA_OK}", pol).applied
    assert not floor.evaluate(f"envisage {VISA_OK}", pol).applied


def test_near_min_counts_distinct_terms():
    pol = {"sanitization_rules": [_rule(near={"terms": ["visa", "expiry", "cvv"],
                                              "window": 40, "min": 2})]}
    assert not floor.evaluate(f"visa visa {VISA_OK}", pol).applied
    assert floor.evaluate(f"visa {VISA_OK} expiry 12/29", pol).applied


def test_near_window_is_clamped():
    rule = _rule(near={"terms": ["visa"], "window": 10 ** 9})
    text = "visa " + "x" * (floor.NEAR_WINDOW_MAX + 50) + " " + VISA_OK
    assert not floor.evaluate(text, {"sanitization_rules": [rule]}).applied


def test_a_broken_near_never_counts():
    pol = {"sanitization_rules": [_rule(near={"terms": []})]}
    assert not floor.evaluate(VISA_OK, pol).applied


def test_existing_rules_behave_exactly_as_before():
    plain = {"pattern_id": "ssn", "regex": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[SSN]",
             "description": "ssn", "action": "redact"}
    r = floor.evaluate("ssn 000-45-6789", {"sanitization_rules": [plain]})
    assert r.sanitized == "ssn [SSN]"
    r2 = floor.evaluate("ssn 000-45-6789", {"sanitization_rules": [{**plain, "validator": None,
                                                                    "near": None}]})
    assert r2.sanitized == "ssn [SSN]"


def test_writes_reject_unknown_validators_and_bad_near():
    problems = floor.validate_policy_floor({"sanitization_rules": [
        _rule(pattern_id="a", validator="mod99"),
        _rule(pattern_id="b", near={"terms": "visa"}),
        _rule(pattern_id="c", near={"terms": ["visa"], "window": 0}),
        _rule(pattern_id="d", near={"terms": ["visa"], "min": True}),
        _rule(pattern_id="ok", validator={"name": "weighted_mod", "weights": [1, 2],
                                          "modulus": 10}, near={"terms": ["x"], "window": 5}),
    ]})
    assert len(problems) == 4
    assert "rule 'a': unknown validator" in problems[0]
    assert all("'ok'" not in p for p in problems)


def test_the_route_schema_carries_both_fields():
    from api.routes_data_policies import DataSanitizationRule
    r = DataSanitizationRule(**_rule(validator="luhn", near={"terms": ["visa"]}))
    assert r.validator == "luhn" and r.near == {"terms": ["visa"]}
    assert DataSanitizationRule(**_rule()).validator is None
