"""docs/specs/device-agent-more-app-uploads.md, task 4 (agent 0.21.0): the
opt-in generic matcher, and the per-app switch it needs.

Generic screens every file part of a multipart POST or PUT on an AI host. It
is off unless `generic` is in the policy's file_screening_apps; a request a
named matcher takes (ChatGPT, Claude) is never generic. The agent now honours
the ticks: an unticked app's uploads are handled as before, and
VOTAL_FILE_SCREENING_APPS narrows one laptop, never widens it.

Synthetic bytes only; the "PAN" is the standard test value ABCDE1234F."""
from __future__ import annotations

import asyncio
import json

import pytest

from tests.test_device_agent import make_policy  # noqa: F401  (sys.path)
from tests.test_device_agent_file_screening import PAN_TEXT, FakeFileShield, _flow
from tests.test_device_agent_uploads import (BLOB_HOST, BLOB_PATH, CHATGPT_PUT, CLAUDE_HEADERS,
                                             CLAUDE_PATH, WEBP, _claude_body)
from votal_device_agent import capture
from votal_device_agent import model as vmodel
from votal_device_agent.engine import FILE_SCREENING_APPS_ENV, Engine
from votal_device_agent.trust import Trust
from votal_device_agent.uploads import multipart_files

HOSTS = ("chatgpt.com", "claude.ai", "perplexity.ai", "chat.deepseek.com")
B = "----VotalTestBoundary7f3a"
HEADERS = {"Content-Type": f"multipart/form-data; boundary={B}"}


def _engine(apps=None, *, mode="enforce", hosts=HOSTS, raw_apps=None):
    over = {"ai_hosts": list(hosts), "mode": mode, "fail_mode": "allow", "file_screening": True}
    if apps is not None:
        over["file_screening_apps"] = list(apps)
    p = make_policy(**over)
    if raw_apps is not None:          # as a newer server might sign it
        p["file_screening_apps"] = list(raw_apps)
    fake = FakeFileShield()
    shield = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                                device_id=lambda: "dev_1", http=fake)
    e = Engine(Trust("verified", p, "", {"bundle_version": 100}), shield=shield)
    e.recorded = []
    e.on_record = e.recorded.append
    return e, fake


def _body(*parts):
    """parts: (field, filename or None, mime, bytes)."""
    out = []
    for field, name, mime, data in parts:
        disp = f'form-data; name="{field}"' + (f'; filename="{name}"' if name is not None else "")
        head = f"--{B}\r\nContent-Disposition: {disp}\r\n" + (f"Content-Type: {mime}\r\n" if mime else "")
        out.append(head.encode() + b"\r\n" + data + b"\r\n")
    return b"".join(out) + f"--{B}--\r\n".encode()


def _up(e, host="perplexity.ai", body=None, headers=HEADERS, method="POST", path="/rest/uploads"):
    return capture.screen_upload(e, method=method, host=host, path=path, headers=headers,
                                 raw_body=body if body is not None else
                                 _body(("file", "notes.txt", "text/plain", PAN_TEXT)), app="test")


# ── off unless ticked ────────────────────────────────────────────────


def test_generic_is_off_by_default():
    e, fake = _engine()
    assert e.file_screening_apps == ("chatgpt", "claude")
    assert _up(e) is None and fake.seen == []


def test_generic_screens_a_file_on_any_ai_host_and_blocks_a_pan():
    e, fake = _engine(["chatgpt", "claude", "generic"])
    out = _up(e)
    assert out.kind == "block" and out.status == 403
    assert b'filename="notes.txt"' in fake.seen[0]
    assert out.decision.destination == "perplexity.ai"         # the app's own host
    assert e.counters["file_generic"] == 1


def test_a_clean_generic_upload_passes_on_any_field_name():
    e, fake = _engine(["generic"])
    out = _up(e, host="chat.deepseek.com",
              body=_body(("meta", None, None, b'{"a":1}'), ("attachment", "a.png", "image/png", WEBP)))
    assert out.kind == "pass" and len(fake.seen) == 1 and b'filename="a.png"' in fake.seen[0]


def test_every_file_is_checked_and_one_bad_file_blocks_the_request():
    e, fake = _engine(["generic"])
    out = _up(e, body=_body(("f1", "ok.txt", "text/plain", b"fine"),
                            ("f2", "pan.txt", "text/plain", PAN_TEXT)))
    assert out.kind == "block" and len(fake.seen) == 2


def test_a_form_post_without_a_file_is_not_an_upload():
    e, fake = _engine(["generic"])
    body = _body(("q", None, None, b"hello"), ("empty", "", "application/octet-stream", b""))
    assert _up(e, body=body) is None and fake.seen == []    # left to the prompt screen


def test_not_multipart_or_not_an_ai_host_is_not_generic():
    e, fake = _engine(["generic"])
    assert _up(e, headers={"Content-Type": "application/json"}, body=b'{"a":1}') is None
    assert _up(e, host="example.com") is None
    assert _up(e, method="PATCH") is None
    assert fake.seen == []


def test_monitor_mode_sends_it_and_records_the_verdict():
    e, fake = _engine(["generic"], mode="monitor")
    out = _up(e)
    assert out.kind == "pass" and out.decision.verdict == "block" and fake.seen


# ── the per-app switch ───────────────────────────────────────────────


def test_an_unticked_named_app_is_left_alone_without_generic():
    e, fake = _engine(["chatgpt"])
    out = capture.screen_upload(e, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS, raw_body=_claude_body(PAN_TEXT))
    assert out is None and fake.seen == []
    assert not e.screens_uploads("claude.ai")          # the extension keeps checking Claude


def test_generic_still_takes_an_unticked_named_apps_multipart_upload():
    """So a tenant with generic ticked never loses an app when its named
    matcher ships."""
    e, fake = _engine(["chatgpt", "generic"])
    out = capture.screen_upload(e, method="POST", host="claude.ai", path=CLAUDE_PATH,
                                headers=CLAUDE_HEADERS, raw_body=_claude_body(PAN_TEXT))
    assert out.kind == "block" and e.counters["file_generic"] == 1
    assert not e.screens_uploads("claude.ai")


def test_unticking_chatgpt_stops_routing_and_screening_its_uploads():
    e, fake = _engine(["claude"], hosts=("chatgpt.com", "claude.ai"))
    assert not e.is_ai_host(BLOB_HOST)
    assert capture.screen_upload(e, method="PUT", host=BLOB_HOST, path=BLOB_PATH,
                                 headers=CHATGPT_PUT, raw_body=WEBP) is None
    assert not e.screens_uploads("chatgpt.com") and e.screens_uploads("claude.ai")
    on, _ = _engine(hosts=("chatgpt.com", "claude.ai"))
    assert on.is_ai_host(BLOB_HOST) and on.screens_uploads("chatgpt.com")


def test_generic_never_tells_the_extension_to_stand_down():
    e, _ = _engine(["generic"])
    assert not e.screens_uploads("perplexity.ai")


def test_the_laptop_switch_narrows(monkeypatch):
    monkeypatch.setenv(FILE_SCREENING_APPS_ENV, "chatgpt, claude")
    e, fake = _engine(["chatgpt", "claude", "generic"])
    assert e.file_screening_apps == ("chatgpt", "claude") and _up(e) is None


def test_the_laptop_switch_never_widens(monkeypatch):
    monkeypatch.setenv(FILE_SCREENING_APPS_ENV, "chatgpt,claude,generic,perplexity")
    e, _ = _engine()
    assert e.file_screening_apps == ("chatgpt", "claude")


def test_unknown_apps_in_a_bundle_are_ignored():
    e, _ = _engine(raw_apps=["claude", "made-up", "generic"])
    assert e.file_screening_apps == ("claude", "generic")


# ── the unmatched counter ────────────────────────────────────────────


def test_a_large_upload_no_matcher_took_is_counted():
    e, fake = _engine()
    big = b"\x00" * (70 * 1024)
    assert capture.screen_upload(e, method="PUT", host="perplexity.ai", path="/x",
                                 headers={"Content-Type": "application/octet-stream"}, raw_body=big) is None
    assert e.counters["file_unmatched_ai_upload"] == 1
    capture.screen_upload(e, method="POST", host="perplexity.ai", path="/x",
                          headers={"Content-Type": "application/json"}, raw_body=big)
    capture.screen_upload(e, method="PUT", host="perplexity.ai", path="/x",
                          headers={"Content-Type": "application/octet-stream"}, raw_body=b"\x00" * 100)
    assert e.counters["file_unmatched_ai_upload"] == 1 and fake.seen == []


# ── multipart reading ────────────────────────────────────────────────


def test_multipart_files_reads_every_file_part_and_keeps_binary_intact():
    files = multipart_files(HEADERS["Content-Type"], _body(
        ("a", "one.bin", "application/octet-stream", b"\r\n--x\x00\xff"),
        ("text", None, None, b"field"), ("b", "../two.txt", "text/plain", b"2")))
    assert [(f.name, f.data) for f in files] == [("one.bin", b"\r\n--x\x00\xff"), ("two.txt", b"2")]


def test_a_request_with_too_many_files_is_screened_on_the_first_twenty():
    e, fake = _engine(["generic"])
    out = _up(e, body=_body(*[(f"f{i}", f"{i}.txt", "text/plain", f"file {i}".encode()) for i in range(25)]))
    assert out.kind == "pass" and len(fake.seen) == 20


# ── the proxy ────────────────────────────────────────────────────────


def test_the_proxy_holds_and_blocks_a_generic_upload():
    pytest.importorskip("mitmproxy")
    from votal_device_agent.proxy import DeviceProxyAddon
    e, fake = _engine(["generic"])
    addon = DeviceProxyAddon(e)
    f = _flow("POST", "perplexity.ai", "/rest/uploads", HEADERS,
              _body(("file", "notes.txt", "text/plain", PAN_TEXT)))
    asyncio.run(addon.request(f))
    assert f.response is not None and f.response.status_code == 403
    assert "ABCDE1234F" not in f.response.text


# ── the server accepts generic ───────────────────────────────────────


def test_the_policy_accepts_generic_and_keeps_the_hash_rule():
    from core.dlp.device_policy import effective_ai_hosts, validate_policy
    p = validate_policy({"ai_hosts": ["perplexity.ai"], "file_screening": True,
                         "file_screening_apps": ["chatgpt", "claude", "generic"]})
    assert p["file_screening_apps"] == ["chatgpt", "claude", "generic"]
    assert effective_ai_hosts(p) == sorted(["perplexity.ai", "oaiusercontent.com"])   # generic adds none
    same = validate_policy({"ai_hosts": ["perplexity.ai"], "file_screening": True,
                            "file_screening_apps": ["claude", "chatgpt"]})
    assert "file_screening_apps" not in same


def test_the_agent_app_lists_mirror_the_server():
    from core.dlp import device_policy as dp
    from votal_device_agent import engine as ve
    assert ve.FILE_SCREENING_APPS == dp.FILE_SCREENING_APPS
    assert ve.DEFAULT_FILE_SCREENING_APPS == dp.DEFAULT_FILE_SCREENING_APPS
    assert {a for _, a in ve.UPLOAD_SITE_APPS} <= set(dp.READY_FILE_SCREENING_APPS)


# ── Grok and DeepSeek (web, measured 2026-12-29) ─────────────────────

GROK_PATH = "/http/upload-file-v2/direct"
DEEPSEEK_PATH = "/api/v0/file/upload_file"


@pytest.mark.parametrize("app,host,path", [("grok", "grok.com", GROK_PATH),
                                           ("deepseek", "chat.deepseek.com", DEEPSEEK_PATH)])
def test_grok_and_deepseek_are_matched_by_name(app, host, path):
    from votal_device_agent.uploads import match_upload
    assert match_upload("POST", host, path, HEADERS) == app
    assert match_upload("POST", host, path + "?x=1", HEADERS) == app
    assert match_upload("GET", host, path, HEADERS) is None
    assert match_upload("POST", host, path, {"Content-Type": "application/json"}) is None
    assert match_upload("POST", host, "/api/other", HEADERS) is None


@pytest.mark.parametrize("app,host,path", [("grok", "grok.com", GROK_PATH),
                                           ("deepseek", "chat.deepseek.com", DEEPSEEK_PATH)])
def test_a_ticked_grok_or_deepseek_upload_with_a_pan_is_blocked(app, host, path):
    e, fake = _engine(["chatgpt", "claude", app], hosts=("grok.com", "chat.deepseek.com"))
    out = _up(e, host=host, path=path)
    assert out.kind == "block" and b'filename="notes.txt"' in fake.seen[0]
    assert "file_generic" not in e.counters                    # as the named app


def test_grok_unticked_is_not_screened_without_generic():
    e, fake = _engine(hosts=("grok.com",))
    assert _up(e, host="grok.com", path=GROK_PATH) is None and fake.seen == []


# ── Perplexity (web, measured 2026-12-29) ────────────────────────────

PPL_HOST = "ppl-ai-file-upload.s3.amazonaws.com"


def _s3_form(data=PAN_TEXT, name="notes.txt"):
    fields = [(k, None, None, b"v") for k in ("X-Amz-Credential", "acl", "policy", "X-Amz-Signature",
                                             "X-Amz-Date", "X-Amz-Algorithm", "Content-Type", "key")]
    return _body(*fields, ("file", name, "text/plain", data))


def test_perplexity_routes_its_bucket_only_while_ticked():
    on, _ = _engine(["chatgpt", "claude", "perplexity"], hosts=("perplexity.ai",))
    off, _ = _engine(hosts=("perplexity.ai",))
    assert on.is_ai_host(PPL_HOST) and not off.is_ai_host(PPL_HOST)
    assert not on.is_ai_host("s3.amazonaws.com") and not on.is_ai_host("other.s3.amazonaws.com")


def test_a_perplexity_upload_is_screened_and_recorded_under_perplexity_ai():
    from votal_device_agent.uploads import match_upload
    assert match_upload("POST", PPL_HOST, "/", HEADERS) == "perplexity"
    assert match_upload("POST", "other-bucket.s3.amazonaws.com", "/", HEADERS) is None
    e, fake = _engine(["perplexity"], hosts=("perplexity.ai",))
    out = _up(e, host=PPL_HOST, path="/", body=_s3_form())
    assert out.kind == "block" and out.decision.destination == "perplexity.ai"
    assert len(fake.seen) == 1 and b'filename="notes.txt"' in fake.seen[0]   # the file, not the policy fields


def test_the_server_and_agent_agree_on_upload_hosts():
    from core.dlp import device_policy as dp
    from votal_device_agent import engine as ve
    assert {a: h for a, h in dp.FILE_UPLOAD_HOSTS_BY_APP.items() if h} == ve.FILE_UPLOAD_HOSTS_BY_APP
    for app, hosts in ve.FILE_UPLOAD_HOSTS_BY_APP.items():
        for h in hosts:
            assert ve.upload_destination(h) != h or app == "claude", (app, h)


# ── Gemini (web, measured 2026-12-29) ────────────────────────────────

GEM_HOST = "push.clients6.google.com"
GEM_ORIGIN = {"Origin": "https://gemini.google.com"}
UID = "AJRbA5Vtest0000upload1d"


def _gem(command, offset=None, origin=GEM_ORIGIN):
    h = {**origin, "Content-Type": "application/x-www-form-urlencoded",
         "x-goog-upload-command": command}
    if offset is not None:
        h["x-goog-upload-offset"] = str(offset)
    return h


def test_gemini_is_matched_only_for_a_whole_file_from_gemini():
    from votal_device_agent.uploads import (is_gemini_partial_upload, is_gemini_upload_start,
                                            match_upload)
    path = f"/upload/?upload_id={UID}&upload_protocol=resumable"
    assert match_upload("POST", GEM_HOST, path, _gem("upload, finalize", 0)) == "gemini"
    assert match_upload("POST", GEM_HOST, path, _gem("upload, finalize", 0, origin={})) is None
    assert match_upload("POST", GEM_HOST, path,
                        _gem("upload, finalize", 0, origin={"Origin": "https://photos.google.com"})) is None
    assert match_upload("POST", GEM_HOST, path, _gem("upload", 0)) is None
    assert match_upload("POST", GEM_HOST, path, _gem("upload, finalize", 8388608)) is None
    assert is_gemini_partial_upload("POST", GEM_HOST, path, _gem("upload", 0))
    assert is_gemini_partial_upload("POST", GEM_HOST, path, _gem("upload, finalize", 8388608))
    assert not is_gemini_partial_upload("POST", GEM_HOST, path, _gem("upload, finalize", 0))
    assert is_gemini_upload_start("POST", GEM_HOST, "/upload/", _gem("start"))
    assert not is_gemini_upload_start("POST", GEM_HOST, "/upload/", _gem("start", origin={}))


def test_gemini_names_come_from_the_start_request_once():
    from votal_device_agent.uploads import NameBook, extract_upload
    names = NameBook()
    url = f"https://{GEM_HOST}/upload/?upload_id={UID}&upload_protocol=resumable"
    assert names.remember_gemini(b"File name: pan card.txt", url) == "gemini:" + UID
    assert names.remember_gemini(b"File name: x.txt", "https://example.com/upload/?upload_id=" + UID) is None
    assert names.remember_gemini(b"not a start", url) is None
    f = extract_upload("gemini", url, {}, PAN_TEXT, names)
    assert (f.name, f.mime, f.data) == ("pan card.txt", "text/plain", PAN_TEXT)
    again = extract_upload("gemini", url, {}, PAN_TEXT, names)
    assert again.name == "attachment" and again.mime == "application/octet-stream"


def test_a_gemini_upload_with_a_pan_is_blocked_and_recorded_under_gemini():
    from votal_device_agent.uploads import NameBook
    e, fake = _engine(["gemini"], hosts=("gemini.google.com",))
    assert e.is_ai_host(GEM_HOST) and e.is_upload_only_host(GEM_HOST)
    names = NameBook()
    names.remember_gemini(b"File name: notes.txt", f"https://{GEM_HOST}/upload/?upload_id={UID}")
    out = capture.screen_upload(e, method="POST", host=GEM_HOST, path=f"/upload/?upload_id={UID}",
                                headers=_gem("upload, finalize", 0), raw_body=PAN_TEXT, names=names)
    assert out.kind == "block" and out.decision.destination == "gemini.google.com"
    assert b'filename="notes.txt"' in fake.seen[0]


def test_a_gemini_chunk_is_sent_and_noted_never_screened_in_part():
    e, fake = _engine(["gemini"], hosts=("gemini.google.com",))
    out = capture.screen_upload(e, method="POST", host=GEM_HOST, path=f"/upload/?upload_id={UID}",
                                headers=_gem("upload", 0), raw_body=PAN_TEXT)
    assert out is None and fake.seen == [] and e.counters["file_unscreened"] == 1


def test_the_proxy_learns_a_gemini_name_and_leaves_other_google_uploads_alone():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tutils
    from votal_device_agent.proxy import DeviceProxyAddon
    e, fake = _engine(["gemini"], hosts=("gemini.google.com",))
    addon = DeviceProxyAddon(e)
    start = _flow("POST", GEM_HOST, "/upload/", _gem("start"), b"File name: pan.txt")
    start.response = tutils.tresp(status_code=200, content=b"",
                                  headers=((b"x-goog-upload-url",
                                            f"https://{GEM_HOST}/upload/?upload_id={UID}".encode()),))
    asyncio.run(addon.response(start))
    put = _flow("POST", GEM_HOST, f"/upload/?upload_id={UID}", _gem("upload, finalize", 0), PAN_TEXT)
    asyncio.run(addon.request(put))
    assert put.response is not None and put.response.status_code == 403
    assert b'filename="pan.txt"' in fake.seen[-1]
    seen = len(fake.seen)
    other = _flow("POST", GEM_HOST, "/upload/", {"Origin": "https://photos.google.com",
                                                 "Content-Type": "application/octet-stream"}, PAN_TEXT)
    asyncio.run(addon.request(other))
    assert other.response is None and len(fake.seen) == seen       # passed untouched, no prompt check
