"""Task 4 of docs/specs/device-agent-file-screening.md: the agent screens a
file or image uploaded to ChatGPT or Claude with Shield's /guardrails/file
and, in enforce mode, blocks it when a guardrail blocks it.

Synthetic bytes only; the "PAN" is the standard test value ABCDE1234F."""
from __future__ import annotations

import asyncio
import gzip
import json

import pytest

from tests.test_device_agent import (  # noqa: F401  (sys.path; fixtures shield_app, shield)
    LAPTOP, ROOT, SK, make_policy, pub, shield, shield_app)
from tests.test_device_agent_uploads import (
    BLOB, BLOB_HOST, BLOB_PATH, CHATGPT_PUT, CLAUDE_HEADERS, CLAUDE_PATH, PNG, WEBP, _claude_body,
    _exchange)
from votal_device_agent import capture
from votal_device_agent import engine as vengine
from votal_device_agent import model as vmodel
from votal_device_agent import sync as vsync
from votal_device_agent.engine import Engine
from votal_device_agent.trust import Trust
from votal_device_agent.uploads import NameBook

PAN_TEXT = b"Statement for PAN ABCDE1234F"
BLOCK_REASON = "Contains a PAN number"


class FakeFileShield:
    """Answers like /guardrails/file: block when the file holds ABCDE1234F,
    warn on WARNME, else pass. mode: ok, down, slow, refused, too_large, note."""

    def __init__(self):
        self.seen, self.mode, self.timeouts = [], "ok", []

    def __call__(self, method, url, headers, body, timeout):
        assert url.endswith("/guardrails/file") and headers["X-API-Key"].startswith("vdk_")
        self.timeouts.append(timeout)
        if self.mode == "down":
            raise OSError("connection refused")
        if self.mode == "slow":
            raise TimeoutError("timed out")
        if self.mode == "refused":
            return 403, b'{"error": "device_key_scope"}'
        if self.mode == "too_large":
            return 413, b'{"detail": "too large"}'
        self.seen.append(body)
        failed = b"ABCDE1234F" in body
        warn = b"WARNME" in body
        action = "block" if failed else "warn" if warn else "pass"
        return 200, json.dumps({
            "safe": not failed, "action": action,
            "guardrail_results": [{"guardrail": "regex_pattern", "passed": not (failed or warn),
                                   "action": action, "message": BLOCK_REASON if failed else ""}],
            "file": {"kind": "image" if b"image/" in body else "",
                     "note": "the Shield model on this server does not accept images"
                     if self.mode == "note" else None}}).encode()


def _engine(fake=None, *, mode="enforce", fail_mode="allow", screening=True, status="verified",
            hosts=("chatgpt.com", "claude.ai"), timeout_ms=5000):
    over = {"ai_hosts": list(hosts), "mode": mode, "fail_mode": fail_mode}
    if screening:
        over["file_screening"] = True
    p = make_policy(**over)
    p["model_timeout_ms"] = timeout_ms
    fake = fake or FakeFileShield()
    shield = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                                device_id=lambda: "dev_1", http=fake)
    e = Engine(Trust(status, p, "", {"bundle_version": 100}), shield=shield)
    e.recorded = []
    e.on_record = e.recorded.append
    return e, fake


# ── the switch ───────────────────────────────────────────────────────


def test_off_by_default():
    e, _ = _engine(screening=False)
    assert e.file_screening is False and not e.is_ai_host(BLOB_HOST)


def test_on_routes_chatgpts_upload_host():
    e, _ = _engine()
    assert e.file_screening is True
    assert "oaiusercontent.com" in e.ai_hosts and e.is_ai_host(BLOB_HOST)
    assert not e.is_ai_host("notoaiusercontent.com")


def test_a_listed_upload_host_is_not_repeated():
    e, _ = _engine(hosts=("chatgpt.com", "claude.ai", "oaiusercontent.com"))
    assert e.ai_hosts.count("oaiusercontent.com") == 1


@pytest.mark.parametrize("value", ["off", "OFF", "0", "false", "no"])
def test_the_laptop_switch_turns_it_off(monkeypatch, value):
    monkeypatch.setenv(vengine.FILE_SCREENING_ENV, value)
    e, _ = _engine()
    assert e.file_screening is False and not e.is_ai_host(BLOB_HOST)


def test_the_laptop_switch_cannot_turn_it_on(monkeypatch):
    monkeypatch.setenv(vengine.FILE_SCREENING_ENV, "on")
    assert _engine(screening=False)[0].file_screening is False


def test_off_on_fallback_policy():
    assert _engine(status="fallback")[0].file_screening is False


# ── check_file ───────────────────────────────────────────────────────


def test_a_file_shield_blocks_is_blocked_in_enforce():
    e, fake = _engine()
    d = e.check_file("statement.pdf", "application/pdf", PAN_TEXT, "chatgpt.com", app="ChatGPT")
    assert d.action == "block" and d.verdict == "block" and d.source == "proxy-file"
    assert BLOCK_REASON in d.notice and "regex_pattern" in d.rule_ids
    assert d.prompt_len == len(PAN_TEXT) and d.model_state == "shield_ok"
    assert e.counters["file_checked"] == 1 and e.counters["file_block"] == 1
    assert e.recorded == [d]


def test_monitor_mode_sends_it_and_records_the_verdict():
    e, _ = _engine(mode="monitor")
    d = e.check_file("statement.pdf", "application/pdf", PAN_TEXT, "chatgpt.com")
    assert d.action == "allow" and d.verdict == "block" and e.recorded == [d]


def test_a_clean_file_passes_and_is_recorded():
    e, _ = _engine()
    d = e.check_file("notes.txt", "text/plain", b"lunch menu", "claude.ai")
    assert d.action == "allow" and d.verdict == "allow" and e.counters["file_pass"] == 1
    assert e.recorded == [d]                # every file Shield judged


def test_a_warning_is_monitor():
    e, _ = _engine()
    d = e.check_file("a.txt", "text/plain", b"WARNME", "claude.ai")
    assert d.action == "allow" and d.verdict == "monitor" and e.counters["file_warn"] == 1


def test_images_wait_at_least_15_seconds_and_files_the_policy_wait():
    e, fake = _engine(timeout_ms=5000)
    e.check_file("scan.webp", "image/webp", WEBP, "chatgpt.com")
    e.check_file("IMG_1.HEIC", "application/octet-stream", b"heic", "chatgpt.com")
    e.check_file("a.pdf", "application/pdf", b"%PDF", "chatgpt.com")
    assert fake.timeouts == [15.0, 15.0, 5.0]
    e2, fake2 = _engine(timeout_ms=30000)
    e2.check_file("scan.png", "image/png", PNG, "claude.ai")
    assert fake2.timeouts == [30.0]


@pytest.mark.parametrize("mode, state", [("down", "shield_unreachable"), ("slow", "shield_timeout"),
                                         ("refused", "shield_refused")])
def test_shield_unavailable_follows_fail_mode(mode, state):
    e, fake = _engine(fail_mode="allow")
    fake.mode = mode
    d = e.check_file("a.pdf", "application/pdf", PAN_TEXT, "chatgpt.com")
    assert d.action == "allow" and d.model_state == state and "not screened" in d.reason
    assert e.counters["file_unscreened"] == 1 and e.recorded == [d]
    e, fake = _engine(fail_mode="block")
    fake.mode = mode
    d = e.check_file("a.pdf", "application/pdf", PAN_TEXT, "chatgpt.com")
    assert d.action == "block" and "fail_mode is block" in d.reason


def test_too_large_is_always_sent_even_under_fail_mode_block():
    e, fake = _engine(fail_mode="block")
    d = e.check_file("big.zip", "application/zip", b"x" * (vmodel.FILE_MAX_BYTES + 1), "chatgpt.com")
    assert d.action == "allow" and d.model_state == "shield_file_too_large"
    assert "over 10 MB was not screened" in d.reason and fake.seen == []
    fake.mode = "too_large"                  # Shield's own cap answers 413
    d = e.check_file("b.pdf", "application/pdf", b"small", "chatgpt.com")
    assert d.action == "allow" and d.model_state == "shield_file_too_large"


def test_shields_note_is_kept():
    e, fake = _engine()
    fake.mode = "note"
    d = e.check_file("scan.png", "image/png", PNG, "claude.ai")
    assert "does not accept images" in d.reason


def test_the_log_line_never_carries_the_name_or_content():
    e, _ = _engine()
    lines = []
    e.log = lines.append
    e.check_file("Aadhaar of Ravi.png", "image/png", PNG + PAN_TEXT, "claude.ai")
    assert lines and "Ravi" not in lines[0] and "ABCDE" not in lines[0] and "image/png" in lines[0]


# ── screen_upload ────────────────────────────────────────────────────


def test_a_chatgpt_upload_with_a_pan_is_blocked():
    e, fake = _engine()
    names = NameBook()
    names.remember(*_exchange("pan card.txt"))
    out = capture.screen_upload(e, method="PUT", host=BLOB_HOST, path=BLOB_PATH,
                                headers={**CHATGPT_PUT, "Content-Type": "text/plain"},
                                raw_body=PAN_TEXT, names=names, app="ChatGPT")
    assert out.kind == "block" and out.status == 403
    assert BLOCK_REASON in json.loads(out.body)["error"]["message"]
    assert b'filename="pan card.txt"' in fake.seen[0]


def test_a_claude_upload_with_a_pan_is_blocked():
    e, fake = _engine()
    body = _claude_body(PAN_TEXT, "statement.txt", "text/plain")
    out = capture.screen_upload(e, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS, raw_body=body)
    assert out.kind == "block"
    assert json.loads(out.body)["error"]["type"] == "permission_error"   # Anthropic's shape


def test_a_clean_upload_passes():
    e, _ = _engine()
    out = capture.screen_upload(e, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS, raw_body=_claude_body())
    assert out.kind == "pass" and out.decision.verdict == "allow"


@pytest.mark.parametrize("kw", [
    dict(method="POST", host="chatgpt.com", path="/backend-api/conversation",
         headers={"Content-Type": "application/json"}, raw_body=b'{"a":1}'),
    dict(method="PUT", host="example.com", path=BLOB_PATH, headers=CHATGPT_PUT, raw_body=WEBP),
])
def test_not_an_upload_is_left_to_the_prompt_screen(kw):
    e, fake = _engine()
    assert capture.screen_upload(e, **kw) is None and fake.seen == []


def test_switch_off_screens_nothing():
    e, fake = _engine(screening=False)
    out = capture.screen_upload(e, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS, raw_body=_claude_body(PAN_TEXT))
    assert out is None and fake.seen == []


def test_an_upload_with_no_file_is_sent_and_noted():
    e, fake = _engine()
    out = capture.screen_upload(e, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS, raw_body=b"garbage")
    assert out.kind == "pass" and out.reason == "no file part" and fake.seen == []
    assert e.counters["file_unscreened"] == 1 and e.recorded


def test_a_declared_encoding_is_undone_an_uploaded_gz_is_not():
    e, fake = _engine()
    out = capture.screen_upload(e, method="PUT", host=BLOB_HOST, path=BLOB_PATH,
                                headers={**CHATGPT_PUT, "Content-Encoding": "gzip"},
                                raw_body=gzip.compress(PAN_TEXT))
    assert out.kind == "block"
    gz = gzip.compress(b"harmless")
    capture.screen_upload(e, method="PUT", host=BLOB_HOST, path=f"/files/{BLOB}x/raw",
                          headers=CHATGPT_PUT, raw_body=gz)
    assert gz in fake.seen[-1]               # the .gz file itself, as uploaded


# ── the proxy ────────────────────────────────────────────────────────


def _flow(method, host, path, headers, body):
    from mitmproxy.test import tflow, tutils
    f = tflow.tflow(req=tutils.treq(method=method.encode(), host=host, port=443, scheme=b"https",
                                    path=path.encode(), headers=(), content=b""))
    f.request.headers.clear()
    for k, v in headers.items():
        f.request.headers[k] = v
    f.request.raw_content = body
    return f


def test_the_proxy_holds_and_blocks_an_upload():
    pytest.importorskip("mitmproxy")
    from votal_device_agent.proxy import DeviceProxyAddon
    e, fake = _engine()
    addon = DeviceProxyAddon(e)
    f = _flow("POST", "claude.ai", CLAUDE_PATH, CLAUDE_HEADERS,
              _claude_body(PAN_TEXT, "statement.txt", "text/plain"))
    asyncio.run(addon.request(f))
    assert f.response is not None and f.response.status_code == 403
    ok = _flow("POST", "claude.ai", CLAUDE_PATH, CLAUDE_HEADERS, _claude_body())
    asyncio.run(addon.request(ok))
    assert ok.response is None and len(fake.seen) == 2


def test_the_proxy_learns_chatgpt_names_from_the_files_answer():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tutils
    from votal_device_agent.proxy import DeviceProxyAddon
    e, fake = _engine()
    addon = DeviceProxyAddon(e)
    req, ans = _exchange("Aadhaar scan.png")
    create = _flow("POST", "chatgpt.com", "/backend-api/files",
                   {"Content-Type": "application/json"}, req)
    create.response = tutils.tresp(status_code=200, content=ans)
    asyncio.run(addon.response(create))
    put = _flow("PUT", BLOB_HOST, BLOB_PATH, CHATGPT_PUT, WEBP)
    asyncio.run(addon.request(put))
    assert put.response is None
    assert b'filename="Aadhaar scan.png"' in fake.seen[-1]


def test_the_proxy_reads_no_response_with_the_switch_off():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tutils
    from votal_device_agent.proxy import DeviceProxyAddon
    e, _ = _engine(screening=False)
    addon = DeviceProxyAddon(e)
    create = _flow("POST", "chatgpt.com", "/backend-api/files", {}, _exchange()[0])
    create.response = tutils.tresp(status_code=200, content=_exchange()[1])
    asyncio.run(addon.response(create))
    assert len(addon.names) == 0


# ── end to end: portal switch -> signed bundle -> agent -> block ─────


def test_the_portal_switch_reaches_the_agent_through_the_signed_bundle(tmp_path, shield):
    from votal_device_agent.agent import Agent
    resp = shield.put("/v1/tenant/me/dlp-policy",
                      json={"fleet_modes": {"sales": "enforce"}, "file_screening": True})
    assert resp.status_code == 200, resp.text
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    fake = FakeFileShield()
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / "agent"))
    agent = Agent(cfg, http=shield.http, shield_http=fake)
    assert agent.engine.file_screening is False                         # fallback: off
    agent.enroll_if_needed(token, LAPTOP)
    assert agent.sync_once()["bundle"] == "updated"
    assert agent.engine.trust.status == "verified" and agent.engine.file_screening is True
    assert agent.engine.is_ai_host(BLOB_HOST)

    out = capture.screen_upload(agent.engine, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS,
                                raw_body=_claude_body(PAN_TEXT, "pan.txt", "text/plain"))
    assert out.kind == "block" and len(fake.seen) == 1

    # Turned off in the portal: the next sync stops screening.
    shield.put("/v1/tenant/me/dlp-policy", json={"fleet_modes": {"sales": "enforce"},
                                                 "file_screening": False})
    assert agent.sync_once()["bundle"] == "updated"
    assert agent.engine.file_screening is False and not agent.engine.is_ai_host(BLOB_HOST)
