"""The engineer blocking-setup page (docs/agent-detection-blocking-setup.md)
hands out a seed file and an edge rule. If the feed's Nginx format changes
and the page doesn't, Nginx refuses to start on the customer's edge."""

import re
from pathlib import Path

from core.agent_detection import indicators as ind

PAGE = Path(__file__).resolve().parent.parent / "docs" / "agent-detection-blocking-setup.md"


def _seed() -> str:
    m = re.search(r"sudo tee /etc/nginx/shield/agd.conf > /dev/null <<'EOF'\n(.*?)\nEOF\n", PAGE.read_text(), re.S)
    assert m, "seed block not found on the page"
    return m.group(1)


def test_the_seed_is_the_feeds_empty_answer():
    want = ind.as_nginx([], now=0).splitlines()[1:]          # drop the generated-at comment
    got = _seed().splitlines()[1:]
    assert [l for l in got if l] == [l for l in want if l]


def test_every_variable_the_rule_uses_is_in_the_seed():
    text = PAGE.read_text()
    seed = _seed()
    rule = re.search(r"```nginx\nhttp \{(.*?)```", text, re.S).group(1)
    for var in set(re.findall(r"\$shield_agd_[a-z_]+", rule)) - {"$shield_agd_do"}:
        assert var in seed, var


def test_the_poller_checks_for_the_feeds_first_map():
    first_map = ind.as_nginx([], now=0).splitlines()[1]
    assert first_map.startswith("map $cookie__shs $shield_agd_shs ")
    assert r"grep -q '^map \$cookie__shs \$shield_agd_shs '" in PAGE.read_text()


def test_no_em_dashes_on_a_customer_page():
    assert "\u2014" not in PAGE.read_text()
