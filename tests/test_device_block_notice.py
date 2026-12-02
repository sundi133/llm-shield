"""The block notice the AI app shows for a Shield block reads as a sentence:
Shield's "N custom input policy violation(s). Worst:" wrapper is dropped, and a
long reason is cut at a sentence or word end, never inside an opened quote or
bracket (it used to end in '("6' in the ChatGPT app)."""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_device_agent_shield_model import MARGIN, FakeShield, shield_engine
from votal_device_agent.engine import NOTICE_REASON_BYTES, shield_notice_reason, shorten

PREFIX = "Blocked by your company's AI data policy: "
# What prod Shield answered for the margin prompt on 2026-12-02 (custom policy wording).
LONG = ("1 custom input policy violation(s). Worst: Custom input policy 'pricing confidential "
        "data policy': The text explicitly discloses confidential pricing information including a "
        "specific profit margin (\"62%\") and supplier cost (\"400 AED\"), which the policy forbids "
        "sharing with external parties.")


def _balanced(text: str) -> bool:
    return (text.count("(") == text.count(")") and text.count("[") == text.count("]")
            and text.count('"') % 2 == 0)


def test_the_margin_block_reads_as_a_sentence():
    d = shield_engine(FakeShield("block", reason=LONG)).check(MARGIN, "chatgpt.com", source="extension")
    assert d.action == "block"
    assert d.notice.startswith(PREFIX + "Custom input policy 'pricing confidential data policy': ")
    assert "violation(s)" not in d.notice and "Worst:" not in d.notice
    assert d.notice.endswith("...") and _balanced(d.notice)
    assert len(d.notice.encode()) <= len(PREFIX) + NOTICE_REASON_BYTES
    assert not d.notice[:-3].endswith((" ", "(", '"', ","))


def test_a_short_reason_is_shown_whole():
    d = shield_engine(FakeShield("block", reason="discloses pricing")).check(
        MARGIN, "chatgpt.com", source="extension")
    assert d.notice == PREFIX + "discloses pricing"


@pytest.mark.parametrize("text, limit, want", [
    ("short", 50, "short"),
    ("one two three. four five six seven eight nine", 30, "one two three."),
    ("a" * 300, 50, "a" * 47 + "..."),
    ("the company's policy forbids it entirely and always", 30, "the company's policy..."),
    ('a quote "62%" then more words here and here', 22, 'a quote "62%" then...'),
    ('cost ("400 AED") and more words follow here', 14, "cost..."),
])
def test_shorten(text, limit, want):
    got = shorten(text, limit)
    assert got == want and len(got.encode()) <= limit


def test_shorten_counts_bytes_and_never_splits_a_character():
    got = shorten("héllo wörld ünïcode text here", 12)
    assert len(got.encode()) <= 12 and got.endswith("...")
    got.encode().decode()          # a whole UTF-8 string


def test_the_wrapper_is_only_shields_own_prefix():
    assert shield_notice_reason("Prompt injection detected") == "Prompt injection detected"
    assert shield_notice_reason("2 custom output policy violation(s). Worst: X") == "X"


def test_websocket_close_reasons_fit_the_protocol():
    """RFC 6455 caps a close reason at 123 bytes; the proxy cuts it the same way."""
    src = (Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"
           / "votal_device_agent" / "proxy.py").read_text()
    assert "ws.close_reason = shorten(" in src and ", 123)" in src
    d = shield_engine(FakeShield("block", reason=LONG)).check(MARGIN, "chatgpt.com", source="extension")
    reason = shorten(d.notice, 123)
    assert len(reason.encode()) <= 123 and _balanced(reason) and reason.endswith("...")
