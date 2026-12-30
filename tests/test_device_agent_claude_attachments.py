"""claude.ai sends a text file attached to a chat turn inside the turn itself
(binary protobuf PerformAction, field 2.15), never as an upload. Measured on
claude.ai web 2026-12-29; Claude Desktop loads the same app. The agent screens
each attached file as an uploaded file, and the typed text stays the prompt
screen's. Synthetic bytes only; the "PAN" is the standard test value."""
from __future__ import annotations

import asyncio
import gzip

import pytest

from tests.test_device_agent import make_policy  # noqa: F401  (sys.path)
from tests.test_device_agent_file_screening import PAN_TEXT, FakeFileShield, _flow
from votal_device_agent import capture
from votal_device_agent import model as vmodel
from votal_device_agent.engine import Engine
from votal_device_agent.trust import Trust
from votal_device_agent.uploads import claude_attachments, is_claude_turn

PATH = "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/PerformAction"
HEADERS = {"Content-Type": "application/proto"}


def _varint(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def _len(num: int, data: bytes) -> bytes:
    return _varint(num << 3 | 2) + _varint(len(data)) + data


def _vint(num: int, v: int) -> bytes:
    return _varint(num << 3) + _varint(v)


def _att(name: str, text: bytes, mime: str = "text/plain") -> bytes:
    return (_len(1, name.encode()) + _vint(2, len(text)) + _len(3, mime.encode())
            + _len(4, text) + _len(7, b"0" * 64))


def _turn(typed: str = "Reply with OK only.", *atts: bytes) -> bytes:
    """The measured shape: 1 session, 2 the action (2.1/2.2 ids, 2.3 typed,
    2.12 tz, 2.13 locale, 2.15 attachments, then flags)."""
    session = _len(1, _len(1, b"sess_test0000000000") + _vint(2, 2)) + _len(14, b"en-US")
    action = (_len(1, b"0" * 36) + _len(2, b"1" * 36) + _len(3, typed.encode())
              + _len(12, b"America/Los_Angeles") + _len(13, b"en-US")
              + b"".join(_len(15, a) for a in atts) + _vint(18, 1) + _vint(59, 9))
    return _len(1, session) + _len(2, action)


def _engine(apps=None, mode="enforce"):
    over = {"ai_hosts": ["claude.ai"], "mode": mode, "fail_mode": "allow", "file_screening": True}
    if apps is not None:
        over["file_screening_apps"] = list(apps)
    fake = FakeFileShield()
    shield = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                                device_id=lambda: "dev_1", http=fake)
    e = Engine(Trust("verified", make_policy(**over), "", {"bundle_version": 100}), shield=shield)
    e.recorded = []
    e.on_record = e.recorded.append
    return e, fake


def _up(e, body, headers=HEADERS, path=PATH):
    return capture.screen_upload(e, method="POST", host="claude.ai", path=path, headers=headers,
                                 raw_body=body, app="test")


def test_the_parser_reads_every_attached_file_and_nothing_else():
    body = _turn("hi", _att("pricing.txt", b"margin 62%"), _att("notes.md", b"# x", "text/markdown"))
    files = claude_attachments(body)
    assert [(f.name, f.mime, f.data) for f in files] == [
        ("pricing.txt", "text/plain", b"margin 62%"), ("notes.md", "text/markdown", b"# x")]
    assert claude_attachments(_turn("hi")) == []
    assert claude_attachments(b"\xff\xff\xff not protobuf") == []
    assert claude_attachments(b"") == []


def test_only_the_turn_method_on_claude_is_a_turn():
    assert is_claude_turn("POST", "claude.ai", PATH)
    assert is_claude_turn("POST", "claude.ai", PATH + "?x=1")
    assert not is_claude_turn("GET", "claude.ai", PATH)
    assert not is_claude_turn("POST", "claude.ai", PATH.replace("PerformAction", "StreamTimeline"))
    assert not is_claude_turn("POST", "example.com", PATH)


def test_an_attached_file_shield_blocks_blocks_the_turn():
    e, fake = _engine()
    out = _up(e, _turn("Reply with OK only.", _att("pricing.txt", PAN_TEXT)))
    assert out.kind == "block" and out.status == 403
    assert b'filename="pricing.txt"' in fake.seen[0] and b"Reply with OK only." not in fake.seen[0]
    assert e.counters["file_claude_attached"] == 1


def test_a_clean_attachment_leaves_the_typed_text_to_the_prompt_screen():
    e, fake = _engine()
    assert _up(e, _turn("hello", _att("a.txt", b"harmless"))) is None
    assert len(fake.seen) == 1


def test_a_turn_without_attachments_is_untouched():
    e, fake = _engine()
    assert _up(e, _turn("hello")) is None and fake.seen == []


def test_unticking_claude_or_screening_off_reads_nothing():
    for e, fake in (_engine(["chatgpt"]),):
        assert _up(e, _turn("hi", _att("p.txt", PAN_TEXT))) is None and fake.seen == []
    over = {"ai_hosts": ["claude.ai"], "mode": "enforce"}
    e = Engine(Trust("verified", make_policy(**over), "", {"bundle_version": 100}),
               shield=vmodel.ShieldModel("https://shield.test", key=lambda: "k", device_id=lambda: "d",
                                         http=FakeFileShield()))
    assert _up(e, _turn("hi", _att("p.txt", PAN_TEXT))) is None


def test_monitor_mode_sends_the_turn_and_records_the_verdict():
    e, fake = _engine(mode="monitor")
    assert _up(e, _turn("hi", _att("p.txt", PAN_TEXT))) is None
    assert fake.seen and any(getattr(r, "verdict", "") == "block" for r in e.recorded)


def test_a_compressed_turn_is_read():
    e, fake = _engine()
    body = gzip.compress(_turn("hi", _att("p.txt", PAN_TEXT)))
    out = _up(e, body, headers={**HEADERS, "Content-Encoding": "gzip"})
    assert out.kind == "block"


def test_the_proxy_blocks_the_turn_before_the_prompt_screen():
    pytest.importorskip("mitmproxy")
    from votal_device_agent.proxy import DeviceProxyAddon
    e, fake = _engine()
    f = _flow("POST", "claude.ai", PATH, HEADERS, _turn("Reply with OK only.", _att("p.txt", PAN_TEXT)))
    asyncio.run(DeviceProxyAddon(e).request(f))
    assert f.response is not None and f.response.status_code == 403
    assert "ABCDE1234F" not in f.response.text
