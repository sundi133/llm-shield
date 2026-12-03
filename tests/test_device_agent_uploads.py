"""Task 3 of docs/specs/device-agent-file-screening.md: the agent recognises
ChatGPT and Claude uploads, takes the file out, and asks Shield's
/guardrails/file about it with the device key.

Request shapes are the ones measured in the spec's section 10. Fixtures hold
synthetic bytes only; the "PAN" is the standard test value ABCDE1234F."""
from __future__ import annotations

import json

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import model as vmodel
from votal_device_agent import uploads as up

BLOB = "file_00000000ac5c81f4a4f14414ce2bd558"
BLOB_PATH = f"/files/{BLOB}/raw?se=2026-12-02&sp=cw&sv=2020-04-08&sr=b&sig=abc"
BLOB_HOST = "sdmntprwestus3.oaiusercontent.com"
CHATGPT_PUT = {"Content-Type": "image/webp", "x-ms-blob-type": "BlockBlob",
               "x-ms-version": "2020-04-08", "x-ms-blob-content-type": "image/webp"}
WEBP = b"RIFF\x24\x00\x00\x00WEBPVP8 " + bytes(range(256)) * 4
CLAUDE_PATH = "/api/0f6c2a6e-1d1b-4c64-9e5c-8d1b6a3f9e21/upload"
BOUNDARY = "----WebKitFormBoundaryq1w2e3r4t5y6u7i8"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\r\n--" + bytes(range(256)) + b"\r\n\r\n" * 3


def _claude_body(file_bytes=PNG, name="id card.png", mime="image/png", extra_first=True):
    parts = []
    if extra_first:
        parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="client_upload_id"\r\n\r\n'
                     f"6f1e1c4e-58a9-4f6e-9a39-2f4c0d1f3a11\r\n".encode())
    parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                 f"Content-Type: {mime}\r\n\r\n".encode() + file_bytes + b"\r\n")
    parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="reuse_first_upload"\r\n\r\n'
                 f"true\r\n--{BOUNDARY}--\r\n".encode())
    return b"".join(parts)


CLAUDE_HEADERS = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}


# ── matching ─────────────────────────────────────────────────────────


def test_chatgpt_blob_put_is_an_upload():
    assert up.match_upload("PUT", BLOB_HOST, BLOB_PATH, CHATGPT_PUT) == up.CHATGPT
    assert up.match_upload("put", "oaiusercontent.com", BLOB_PATH, CHATGPT_PUT) == up.CHATGPT


@pytest.mark.parametrize("method, host, path, headers", [
    ("GET", BLOB_HOST, BLOB_PATH, CHATGPT_PUT),                      # a download
    ("PUT", BLOB_HOST, BLOB_PATH, {"Content-Type": "image/webp"}),   # no blob type
    ("PUT", BLOB_HOST, "/files/x/raw/extra", CHATGPT_PUT),
    ("PUT", "notoaiusercontent.com", BLOB_PATH, CHATGPT_PUT),
    ("PUT", "oaiusercontent.com.evil.io", BLOB_PATH, CHATGPT_PUT),
    ("PUT", "files.example.com", BLOB_PATH, CHATGPT_PUT),
])
def test_not_a_chatgpt_upload(method, host, path, headers):
    assert up.match_upload(method, host, path, headers) is None


def test_claude_upload_post_is_an_upload():
    assert up.match_upload("POST", "claude.ai", CLAUDE_PATH, CLAUDE_HEADERS) == up.CLAUDE


@pytest.mark.parametrize("method, host, path, headers", [
    ("POST", "claude.ai", CLAUDE_PATH, {"Content-Type": "application/json"}),
    ("POST", "claude.ai", "/api/org/chat_conversations", CLAUDE_HEADERS),
    ("POST", "claude.ai", "/api/org/upload/more", CLAUDE_HEADERS),
    ("GET", "claude.ai", CLAUDE_PATH, CLAUDE_HEADERS),
    ("POST", "api.anthropic.com", CLAUDE_PATH, CLAUDE_HEADERS),
])
def test_not_a_claude_upload(method, host, path, headers):
    assert up.match_upload(method, host, path, headers) is None


def test_files_create_is_recognised():
    assert up.is_chatgpt_files_create("POST", "chatgpt.com", "/backend-api/files")
    assert up.is_chatgpt_files_create("POST", "chatgpt.com:443", "/backend-api/files/")
    assert not up.is_chatgpt_files_create("POST", "chatgpt.com", f"/backend-api/files/{BLOB}")
    assert not up.is_chatgpt_files_create("GET", "chatgpt.com", "/backend-api/files")


# ── ChatGPT names ────────────────────────────────────────────────────


def _exchange(name="Aadhaar scan.png", url=None):
    req = json.dumps({"file_name": name, "file_size": 1, "mime_type": "image/png"}).encode()
    ans = json.dumps({"status": "success", "file_id": BLOB,
                      "upload_url": url or f"https://{BLOB_HOST}{BLOB_PATH}"}).encode()
    return req, ans


def test_the_name_travels_from_files_create_to_the_put():
    book = up.NameBook()
    assert book.remember(*_exchange()) == BLOB
    f = up.extract_upload(up.CHATGPT, BLOB_PATH, CHATGPT_PUT, WEBP, book)
    assert f == up.UploadFile("Aadhaar scan.png", "image/webp", WEBP)
    # Taken once: a second PUT of the same id has no name left.
    assert up.extract_upload(up.CHATGPT, BLOB_PATH, CHATGPT_PUT, WEBP, book).name == "attachment"


def test_an_unknown_put_is_screened_as_attachment():
    f = up.extract_upload(up.CHATGPT, BLOB_PATH, CHATGPT_PUT, WEBP, up.NameBook())
    assert f.name == "attachment" and f.data == WEBP


@pytest.mark.parametrize("req, ans", [
    (b"", b"{}"), (b"{}", b""), (b"not json", b"{}"),
    (json.dumps({"file_name": "a"}).encode(), json.dumps({"upload_url": "https://evil.io/files/x/raw"}).encode()),
    (json.dumps({"file_name": "a"}).encode(), json.dumps({"upload_url": 5}).encode()),
    (json.dumps({"file_name": "a"}).encode(), json.dumps(["x"]).encode()),
    (json.dumps({"file_name": 7}).encode(), _exchange()[1]),
    (b"{" + b" " * (up.MAX_FILES_ANSWER + 1) + b"}", _exchange()[1]),
])
def test_bad_exchanges_are_ignored(req, ans):
    book = up.NameBook()
    assert book.remember(req, ans) is None and len(book) == 0


def test_names_expire():
    now = [0.0]
    book = up.NameBook(clock=lambda: now[0])
    book.remember(*_exchange())
    now[0] += up.NAME_TTL_S + 1
    assert book.take(BLOB) is None


def test_the_book_is_bounded():
    book = up.NameBook()
    for i in range(up.NAME_MAX + 50):
        blob = f"file_{i:08d}"
        book.remember(*_exchange(f"n{i}", f"https://{BLOB_HOST}/files/{blob}/raw"))
    assert len(book) <= up.NAME_MAX
    assert book.take(f"file_{up.NAME_MAX + 49:08d}") == f"n{up.NAME_MAX + 49}"


@pytest.mark.parametrize("raw, want", [
    ("C:\\Users\\me\\pan.pdf", "pan.pdf"), ("../../etc/passwd", "passwd"),
    ("a\x00b\nc.png", "abc.png"), ("", "attachment"), ("x" * 400, "x" * 255),
])
def test_names_are_cleaned(raw, want):
    book = up.NameBook()
    book.remember(*_exchange(raw))
    assert up.extract_upload(up.CHATGPT, BLOB_PATH, CHATGPT_PUT, WEBP, book).name == want


# ── Claude multipart ─────────────────────────────────────────────────


def test_the_claude_file_part_is_taken_out_byte_for_byte():
    f = up.extract_upload(up.CLAUDE, CLAUDE_PATH, CLAUDE_HEADERS, _claude_body())
    assert f == up.UploadFile("id card.png", "image/png", PNG)


def test_the_file_part_may_come_first():
    f = up.extract_upload(up.CLAUDE, CLAUDE_PATH, CLAUDE_HEADERS, _claude_body(extra_first=False))
    assert f.data == PNG


def test_a_quoted_boundary():
    h = {"Content-Type": f'multipart/form-data; boundary="{BOUNDARY}"'}
    assert up.extract_upload(up.CLAUDE, CLAUDE_PATH, h, _claude_body()).data == PNG


def test_a_utf8_file_name():
    body = _claude_body(name="pan kaart é.pdf", mime="application/pdf")
    assert up.extract_upload(up.CLAUDE, CLAUDE_PATH, CLAUDE_HEADERS, body).name == "pan kaart é.pdf"


@pytest.mark.parametrize("headers, body", [
    ({"Content-Type": "multipart/form-data"}, _claude_body()),            # no boundary
    (CLAUDE_HEADERS, b""),
    (CLAUDE_HEADERS, b"garbage with no delimiter"),
    (CLAUDE_HEADERS, f"--{BOUNDARY}\r\nno blank line".encode()),
    (CLAUDE_HEADERS, f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"\r\n\r\nx\r\n--{BOUNDARY}--'.encode()),
    (CLAUDE_HEADERS, f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="other"; filename="a"\r\n\r\nx\r\n--{BOUNDARY}--'.encode()),
])
def test_no_file_part_is_none_never_an_error(headers, body):
    assert up.extract_upload(up.CLAUDE, CLAUDE_PATH, headers, body) is None


def test_unknown_kind_and_empty_body():
    assert up.extract_upload("other", "/", {}, b"x") is None
    assert up.extract_upload(up.CHATGPT, BLOB_PATH, CHATGPT_PUT, b"") is None


# ── judge_file ───────────────────────────────────────────────────────

DEVICE_KEY = "vdk_" + "t" * 43


class FakeShield:
    def __init__(self, status=200, answer=None, exc=None):
        self.status, self.exc, self.calls = status, exc, []
        self.answer = answer if answer is not None else {
            "safe": False, "action": "block",
            "guardrail_results": [{"guardrail": "regex_pattern", "passed": False, "action": "block",
                                   "message": "PAN found"},
                                  {"guardrail": "toxicity", "passed": True}],
            "file": {"name": "x", "kind": "image", "note": None}}

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, headers, body, timeout))
        if self.exc:
            raise self.exc
        return self.status, json.dumps(self.answer).encode()


def _model(http, key=DEVICE_KEY, now=None):
    now = now if now is not None else [1000.0]
    return vmodel.ShieldModel("https://shield.example/", key=lambda: key, device_id=lambda: "dev_1",
                              http=http, clock=lambda: now[0])


def _judge(m, data=PNG, name="id card.png", mime="image/png", **kw):
    return m.judge_file(name, mime, data, destination="claude.ai", capture=kw.pop("capture", "hash"),
                        timeout_s=15.0, **kw)


def test_judge_file_posts_the_file_with_the_device_key():
    http = FakeShield()
    ans = _judge(_model(http))
    assert ans["action"] == "block" and ans["guardrails"] == ["regex_pattern"]
    assert ans["reason"] == "PAN found" and ans["kind"] == "image" and ans["note"] == ""
    method, url, headers, body, timeout = http.calls[0]
    assert method == "POST" and url == "https://shield.example/guardrails/file" and timeout == 15.0
    assert headers["X-API-Key"] == DEVICE_KEY and headers["X-Device-Id"] == "dev_1"
    assert headers["X-Shield-Source"] == "device-agent" and headers["X-Shield-Capture"] == "hash"
    assert headers["X-Shield-Destination"] == "claude.ai"
    # Our own multipart parser reads back exactly what was sent.
    f = up._multipart_file(headers["Content-Type"], body)
    assert f == up.UploadFile("id card.png", "image/png", PNG)


def test_the_real_route_parses_what_judge_file_sends(monkeypatch):
    """The wire format against FastAPI's own multipart parser."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_classify as rc
    import storage.audit_log as audit_log_mod
    seen = {}

    async def capture(self, entry):
        seen["entry"] = entry
    monkeypatch.setattr(audit_log_mod.AuditLogger, "log", capture)

    async def passed(message, context, start):
        seen["screened"] = message
        return {"safe": True, "action": "pass", "inference_time_ms": 1, "guardrail_results": []}
    monkeypatch.setattr(rc, "_classify_with_defaults", passed)
    monkeypatch.setattr("storage.tenant_store.resolve_request_tenant_id", lambda req: "", raising=False)
    monkeypatch.setattr("storage.guardrail_metrics.record_results_batch_bg", lambda *a, **k: None)
    monkeypatch.setattr(rc, "_device_file_allowed", lambda *a: _ok())
    app = FastAPI()

    @app.middleware("http")
    async def no_tenant(request, call_next):
        request.state.tenant_config = None
        return await call_next(request)
    app.include_router(rc.router)
    client = TestClient(app)

    def http(method, url, headers, body, timeout):
        r = client.post("/guardrails/file", content=body, headers=headers)
        return r.status_code, r.content

    text = b"Account holder PAN ABCDE1234F"
    ans = _model(http).judge_file('pan "card".txt', "text/plain", text, destination="chatgpt.com",
                                  capture="excerpt", timeout_s=5)
    assert ans["action"] == "pass"
    assert seen["screened"] == "filename: pan 'card'.txt\n\nAccount holder PAN ABCDE1234F"
    meta = seen["entry"]["metadata"]
    assert meta["device_id"] == "dev_1" and meta["file"]["size"] == len(text)
    assert meta["device_prompt"]["capture"] == "excerpt"


async def _ok():
    return True, None


def test_a_repeat_of_the_same_file_is_answered_from_the_cache():
    http = FakeShield()
    m = _model(http)
    _judge(m)
    again = _judge(m)
    assert again["cached"] is True and len(http.calls) == 1
    _judge(m, data=PNG + b"x")
    assert len(http.calls) == 2


def test_the_file_budget_is_separate_from_the_prompt_budget():
    http = FakeShield()
    m = _model(http)
    for i in range(vmodel.FILE_PER_MINUTE):
        _judge(m, data=PNG + bytes([i]))
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(m, data=b"one more")
    assert e.value.state == "shield_skipped_rate"
    assert len(m._calls) == 0                 # prompts untouched


@pytest.mark.parametrize("status", [401, 403])
def test_a_refusal_backs_off_file_calls_only(status):
    now = [1000.0]
    http = FakeShield(status=status, answer={"error": "device_key_scope"})
    m = _model(http, now=now)
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(m)
    assert e.value.state == "shield_refused" and m.file_state == "shield_refused"
    with pytest.raises(vmodel.ModelUnavailable):
        _judge(m, data=b"other")
    assert len(http.calls) == 1               # not asked again
    # An old Shield without the file route must not stop prompt checks.
    assert m._refused_until == 0.0 and m.state == "unknown"
    now[0] += vmodel.SHIELD_REFUSED_BACKOFF_S + 1
    http.status, http.answer = 200, FakeShield().answer
    assert _judge(m, data=b"later")["action"] == "block"


@pytest.mark.parametrize("status, state", [(413, "shield_file_too_large"), (429, "shield_rate_limited"),
                                           (500, "shield_unreachable"), (502, "shield_unreachable")])
def test_http_errors_map_to_states(status, state):
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(_model(FakeShield(status=status, answer={})))
    assert e.value.state == state


@pytest.mark.parametrize("exc, state", [(TimeoutError("slow"), "shield_timeout"),
                                        (OSError("no route"), "shield_unreachable")])
def test_network_errors_map_to_states(exc, state):
    m = _model(FakeShield(exc=exc))
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(m)
    assert e.value.state == state and m.file_state == state and m.state == "unknown"


def test_over_the_size_cap_is_never_sent():
    http = FakeShield()
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(_model(http), data=b"x" * (vmodel.FILE_MAX_BYTES + 1))
    assert e.value.state == "shield_file_too_large" and http.calls == []


def test_not_enrolled():
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(_model(FakeShield(), key=None))
    assert e.value.state == "shield_not_enrolled"


def test_an_unreadable_answer_is_unreachable():
    def http(*a):
        return 200, b"<html>proxy error</html>"
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _judge(_model(http))
    assert e.value.state == "shield_unreachable"


@pytest.mark.parametrize("capture, sent", [("full", "full"), ("excerpt", "excerpt"),
                                           ("hash", "hash"), ("weird", "hash")])
def test_capture_header(capture, sent):
    http = FakeShield()
    _judge(_model(http), capture=capture)
    assert http.calls[0][2]["X-Shield-Capture"] == sent


def test_a_name_cannot_break_the_part_header():
    http = FakeShield()
    _judge(_model(http), name='a"\r\nContent-Type: text/html\r\n\r\nx.png')
    headers, body = http.calls[0][2], http.calls[0][3]
    f = up._multipart_file(headers["Content-Type"], body)
    assert f.data == PNG and f.mime == "image/png" and "\n" not in f.name
