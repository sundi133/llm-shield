"""The public list of built-in DLP rules is generated and must match the rules."""
from core import dlp_rules
from scripts import build_dlp_rules_doc as doc


def test_the_page_matches_the_rules():
    assert doc.PAGE.read_text(encoding="utf-8") == doc.render(), \
        "run: python scripts/build_dlp_rules_doc.py"


def test_every_rule_is_listed_once_and_no_pattern_is():
    page = doc.render()
    for rule in dlp_rules.catalog().rules:
        assert page.count(f"| `{rule.id}` |") == 1
    assert "(?i)" not in page and "(?:" not in page and "\\b" not in page
