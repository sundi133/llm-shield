"""Agent 0.8.7: an archive over 10 MB goes to Shield as its name and size.

docs/specs/github-account-restriction-and-code-uploads.md, part B. Before, the
agent sent any upload over FILE_MAX_BYTES unscreened, so a 60 MB `repo.zip`
left a laptop for ChatGPT with no check at all. Now the agent sends the
archive's name with an empty body and `X-Shield-Upload-Size`, and Shield's
source_code_protection decides; Shield answers 413 when that guardrail is off
and the upload is sent and noted as before. Other files over the cap are
unchanged.
"""

from __future__ import annotations

import json

import pytest

from tests.test_device_agent_file_screening import FakeFileShield, _engine
from votal_device_agent import engine as vengine
from votal_device_agent import model as vmodel

BIG = vmodel.FILE_MAX_BYTES + 1


class ProbeShield(FakeFileShield):
    """Blocks any upload that declares its size (source_code_protection on),
    or answers 413 for it when `guard_off` (the guardrail is off)."""

    def __init__(self, guard_off: bool = False):
        super().__init__()
        self.guard_off, self.headers = guard_off, []

    def __call__(self, method, url, headers, body, timeout):
        self.headers.append(dict(headers))
        if "X-Shield-Upload-Size" in headers:
            self.seen.append(body)
            if self.guard_off:
                return 413, b'{"detail": "too large"}'
            return 200, json.dumps({
                "safe": False, "action": "block",
                "guardrail_results": [{"guardrail": "source_code_protection", "passed": False,
                                       "action": "block",
                                       "message": "Company source code to chatgpt.com: "
                                                  "archive not fully screened"}],
                "file": {"kind": "archive", "note": "archive not fully screened: larger than 10 MB, not opened"},
            }).encode()
        return super().__call__(method, url, headers, body, timeout)


@pytest.mark.parametrize("name,mime,expected", [
    ("repo.zip", "application/zip", True),
    ("REPO.ZIP", "", True),
    ("lib.jar", "", True),
    ("src.tar", "", True),
    ("src.tgz", "", True),
    ("src.tar.gz", "application/gzip", True),
    ("blob", "application/zip", True),
    ("blob", "application/x-tar; charset=binary", True),
    ("deck.docx", "application/zip", False),      # a .docx is a zip; not an archive upload
    ("data.xlsx", "application/zip", False),
    ("movie.mp4", "video/mp4", False),
    ("blob", "application/octet-stream", False),
    ("", "", False),
])
def test_is_archive_matches_shield_and_the_extension(name, mime, expected):
    from core.file_archives import is_archive as shield_is_archive
    assert vengine.is_archive(name, mime) is expected
    assert shield_is_archive(name, mime) is expected


def test_an_oversize_archive_is_sent_as_name_and_size_and_can_be_blocked():
    fake = ProbeShield()
    e, _ = _engine(fake)
    d = e.check_file("repo.zip", "application/zip", b"P" * BIG, "chatgpt.com")
    assert d.action == "block" and d.model_state.startswith("shield_")
    assert "source_code_protection" in d.rule_ids and "Company source code" in d.reason
    h = fake.headers[-1]
    assert h["X-Shield-Upload-Size"] == str(BIG)
    assert h["X-Shield-Destination"] == "chatgpt.com"
    assert "X-Shield-Exception-Grant" not in h
    body = fake.seen[-1]
    assert b'filename="repo.zip"' in body and b"P" * 64 not in body   # no content sent
    assert len(body) < 2048
    assert getattr(d, "_exc", None) is None                            # no request offered


def test_monitor_mode_records_it_and_lets_it_go():
    fake = ProbeShield()
    e, _ = _engine(fake, mode="monitor")
    d = e.check_file("repo.tgz", "", b"P" * BIG, "chatgpt.com")
    assert d.action == "allow" and d.verdict == "block"
    assert e.recorded and e.recorded[-1] is d


def test_with_the_guardrail_off_it_is_sent_and_noted_as_before():
    fake = ProbeShield(guard_off=True)
    e, _ = _engine(fake, fail_mode="block")
    d = e.check_file("repo.zip", "application/zip", b"P" * BIG, "chatgpt.com")
    assert d.action == "allow" and d.model_state == "shield_file_too_large"
    assert "over 10 MB was not screened" in d.reason
    assert fake.headers and "X-Shield-Upload-Size" in fake.headers[-1]


def test_a_big_file_that_is_not_an_archive_is_not_sent_to_shield():
    fake = ProbeShield()
    e, _ = _engine(fake, fail_mode="block")
    for name, mime in (("talk.mp4", "video/mp4"), ("deck.docx", "application/zip")):
        d = e.check_file(name, mime, b"x" * BIG, "chatgpt.com")
        assert d.action == "allow" and d.model_state == "shield_file_too_large"
    assert fake.headers == []


def test_probes_are_never_cached():
    fake = ProbeShield()
    e, _ = _engine(fake)
    e.check_file("a.zip", "application/zip", b"A" * BIG, "chatgpt.com")
    e.check_file("b.zip", "application/zip", b"B" * BIG, "chatgpt.com")
    assert len(fake.headers) == 2
    assert fake.headers[0]["X-Shield-Upload-Size"] == fake.headers[1]["X-Shield-Upload-Size"]


def test_a_small_archive_is_still_sent_whole():
    fake = ProbeShield()
    e, _ = _engine(fake)
    d = e.check_file("small.zip", "application/zip", b"PK-small", "chatgpt.com")
    assert d.action == "allow"
    assert "X-Shield-Upload-Size" not in fake.headers[-1]
    assert b"PK-small" in fake.seen[-1]


def test_judge_file_declared_size_sends_an_empty_body():
    fake = ProbeShield()
    shield = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                                device_id=lambda: "dev_1", http=fake)
    ans = shield.judge_file("repo.zip", "application/zip", b"ignored", destination="claude.ai",
                            capture="hash", timeout_s=5, declared_size=BIG)
    assert ans["action"] == "block" and ans["kind"] == "archive"
    assert b"ignored" not in fake.seen[-1]
    assert fake.headers[-1]["X-Shield-Upload-Size"] == str(BIG)
