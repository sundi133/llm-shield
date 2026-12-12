"""Agent 0.9.2: AI replies in the ChatGPT and Claude desktop apps, monitor
only (docs/specs/ai-reply-inspection.md, task 5), and streamed replies
passed on as they arrive."""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_053_followups import _agent
from votal_device_agent import notify
from votal_device_agent import reply_tee as rt
from votal_device_agent.model import ModelUnavailable, ShieldModel as Shield
from votal_device_agent.trust import Trust

LONG = "Here is the summary you asked for. The customer account number is in the attached sheet."


def _sse(*events) -> bytes:
    return b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events) + b"data: [DONE]\n\n"


# ── which requests, which apps ──────────────────────────────────────────────

def test_reply_endpoints():
    assert rt.endpoint("POST", "chatgpt.com", "/backend-api/conversation") == "chatgpt"
    assert rt.endpoint("POST", "chatgpt.com", "/backend-api/f/conversation") == "chatgpt"
    assert rt.endpoint("GET", "chatgpt.com", "/backend-api/conversation") is None
    assert rt.endpoint("POST", "chatgpt.com", "/backend-api/conversation/gen_title/abc") is None
    p = "/api/organizations/0b0c1d2e-aaaa-bbbb-cccc-1234567890ab/chat_conversations/9f8e7d6c-1111-2222-3333-444455556666/completion"
    assert rt.endpoint("POST", "claude.ai", p) == "claude"
    assert rt.claude_conversation(p) == "9f8e7d6c-1111-2222-3333-444455556666"
    assert rt.endpoint("POST", "claude.ai", p.replace("/completion", "/retry_completion")) == "claude"
    assert rt.endpoint("POST", "evilclaude.ai", p) is None


def test_desktop_apps_not_browsers():
    assert rt.is_desktop_app("ChatGPT/1.2025.350 (Mac OS X 15.5; arm64; build 1234)")
    assert rt.is_desktop_app("Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Claude/0.14.3 Chrome/134.0 Electron/35.1 Safari/537.36")
    assert not rt.is_desktop_app("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
    assert not rt.is_desktop_app("Mozilla/5.0 (Windows NT 10.0; rv:133.0) Gecko/20100101 Firefox/133.0")


# ── reading the stream ──────────────────────────────────────────────────────

def _read(kind, raw, size=7, max_chars=32000):
    r = rt.ReplyText(kind, max_chars)
    for i in range(0, len(raw), size):              # split anywhere, even mid-line
        r.feed(raw[i:i + size])
    r.finish()
    return r


def test_chatgpt_full_message_events():
    raw = _sse({"message": {"author": {"role": "user"}, "content": {"content_type": "text", "parts": ["hi"]}}},
               {"message": {"author": {"role": "assistant"}, "content": {"content_type": "text", "parts": ["Here is"]}}},
               {"message": {"author": {"role": "assistant"}, "content": {"content_type": "text", "parts": [LONG]}}})
    assert _read("chatgpt", raw).text == LONG


def test_chatgpt_delta_events():
    raw = (b"event: delta_encoding\ndata: \"v1\"\n\n"
           + _sse({"p": "", "o": "add", "v": {"message": {"author": {"role": "assistant"},
                                                          "content": {"content_type": "text", "parts": [""]}}}},
                  {"p": "/message/content/parts/0", "o": "append", "v": "Here is the "},
                  {"v": "summary you asked for. "},
                  {"p": "", "o": "patch", "v": [{"p": "/message/content/parts/0", "o": "append",
                                                 "v": "The customer account number is in the attached sheet."},
                                                {"p": "/message/status", "o": "replace", "v": "finished_successfully"}]}))
    assert _read("chatgpt", raw).text == LONG


def test_claude_deltas_and_old_completions():
    raw = (b"event: message_start\ndata: {\"type\": \"message_start\"}\n\n"
           + _sse({"type": "content_block_delta", "delta": {"type": "text_delta", "text": LONG[:30]}},
                  {"type": "content_block_delta", "delta": {"type": "text_delta", "text": LONG[30:]}},
                  {"type": "message_stop"}))
    assert _read("claude", raw).text == LONG
    assert _read("claude", _sse({"completion": "Hello "}, {"completion": "there"})).text == "Hello there"


def test_cap_garbage_and_huge_lines_never_raise():
    r = _read("claude", _sse(*[{"type": "content_block_delta", "delta": {"text": "x" * 100}}] * 10), max_chars=250)
    assert len(r.text) == 250 and r.truncated
    bad = rt.ReplyText("chatgpt")
    bad.feed(b"data: {not json\n\ndata: [1, 2]\n\n" + b"data: " + b"a" * (rt.MAX_LINE + 10))
    bad.feed(b"\n\n")
    assert bad.finish() == "" and bad.failed >= 2


def test_the_tee_passes_bytes_unchanged_and_ends_once():
    raw = _sse({"type": "content_block_delta", "delta": {"type": "text_delta", "text": LONG}})
    ended = []
    tee = rt.Tee("claude", ended.append)
    out = b"".join(tee(raw[i:i + 5]) for i in range(0, len(raw), 5))
    assert out == raw                                   # byte for byte
    assert tee(b"") == b"" and tee(b"") == b""
    assert len(ended) == 1 and ended[0].text == LONG
    boom = rt.Tee("claude", lambda r: 1 / 0)            # a failing check never breaks the stream
    assert boom(raw) == raw and boom(b"") == b""


def test_stream_switch():
    assert rt.streaming_on({}) and not rt.streaming_on({"VOTAL_STREAM_REPLIES": "off"})


# ── Shield ──────────────────────────────────────────────────────────────────

def _shield(answers, now=None):
    sent = []

    def http(method, url, headers, body, timeout):
        sent.append((url, headers, json.loads(body)))
        a = answers.pop(0)
        return a if isinstance(a, tuple) else (200, json.dumps(a).encode())
    clock = now or (lambda: 1000.0)
    return Shield("https://s.invalid", lambda: "k", device_id=lambda: "dev1", http=http, clock=clock), sent


def test_judge_reply_sends_ai_reply_and_caches_off():
    s, sent = _shield([{"inspection": "on", "reply_action": "mask", "reason": "AWS access key in the reply"},
                       {"inspection": "off", "safe": True, "action": "pass"}])
    a = s.judge_reply(LONG, destination="claude.ai", session_id="c1", truncated=True)
    assert a["reply_action"] == "mask" and a["reason"].startswith("AWS")
    url, headers, body = sent[0]
    assert url.endswith("/guardrails/output") and headers["X-Device-Id"] == "dev1"
    assert body == {"output": LONG, "context": {"source": "ai_reply", "destination": "claude.ai",
                                               "session_id": "c1", "truncated": True}}
    assert s.judge_reply(LONG, destination="claude.ai")["inspection"] == "off"
    assert s.judge_reply(LONG, destination="claude.ai").get("cached") is True and len(sent) == 2
    s2, _ = _shield([(500, b"")])
    with pytest.raises(ModelUnavailable):
        s2.judge_reply(LONG, destination="claude.ai")


# ── the engine ──────────────────────────────────────────────────────────────

class _FakeShield:
    def __init__(self, ans):
        self.ans, self.calls = ans, []

    def judge_reply(self, text, **kw):
        self.calls.append((text, kw))
        if isinstance(self.ans, Exception):
            raise self.ans
        return dict(self.ans)


def _engine(tmp_path, ans, on=True, mode="enforce"):
    agent = _agent(tmp_path)
    e = agent.engine
    policy = {**e.policy, "mode": mode}
    if on:
        policy["ai_reply"] = {"enabled": True, "max_chars": 32000}
    e.set_trust(Trust("verified", policy, "", {"bundle_version": 3}))
    e.shield = _FakeShield(ans)
    return e


def test_a_flagged_reply_gives_a_notification(tmp_path):
    e = _engine(tmp_path, {"inspection": "on", "reply_action": "mask", "reason": "AWS access key in the reply",
                           "ms": 4})
    d = e.check_reply(LONG, "claude.ai", app="Claude/0.14 Electron/35", session_id="c1")
    assert d.warned and d.source == "proxy-reply" and d.action == "allow"
    assert d.notice.startswith("The reply was flagged by your company's AI data policy: AWS access key in the reply.")
    assert notify.wants("uploads", d)
    assert notify.text(d)[0] == "Votal: reply from Claude flagged"
    assert e.shield.calls[0][1]["session_id"] == "c1" and e.counters["reply_mask"] == 1


def test_pass_off_short_and_errors_are_quiet(tmp_path):
    assert _engine(tmp_path, {"inspection": "on", "reply_action": "pass"}).check_reply(LONG, "chatgpt.com") is None
    off = _engine(tmp_path, {"inspection": "off", "reply_action": "pass"})
    assert off.check_reply(LONG, "chatgpt.com") is None and off.counters["reply_inspection_off"] == 1
    short = _engine(tmp_path, {"inspection": "on", "reply_action": "hide"})
    assert short.check_reply("ok, done", "chatgpt.com") is None and short.shield.calls == []
    down = _engine(tmp_path, ModelUnavailable("shield_timeout"))
    assert down.check_reply(LONG, "chatgpt.com") is None and down.counters["reply_shield_timeout"] == 1
    notset = _engine(tmp_path, {"inspection": "on", "reply_action": "hide"}, on=False)
    assert notset.check_reply(LONG, "chatgpt.com") is None and notset.shield.calls == []
    mon = _engine(tmp_path, {"inspection": "on", "reply_action": "hide"}, mode="monitor")
    d = mon.check_reply(LONG, "chatgpt.com")
    assert d.warned and not notify.wants("all", d)       # monitor mode: counted, not notified


def test_shield_puts_ai_reply_in_the_bundle_only_when_on(monkeypatch):
    import api.routes_device_dlp as rdd
    import api.routes_edge as re_
    import storage.tenant_store as ts
    monkeypatch.setattr(rdd, "_load", lambda t: ({"mode": "monitor"}, {}))
    monkeypatch.setattr(re_, "_build_bundle", lambda t: {"rules": [], "blocklists": [], "version": 1})
    monkeypatch.setattr(ts, "get_tenant", lambda t, **k: {"tenant_id": t})
    assert "ai_reply" not in rdd.bundle_policy("t1", "default")
    monkeypatch.setattr(ts, "get_tenant", lambda t, **k: {"ai_reply_inspection": {"enabled": True, "max_chars": 9000}})
    assert rdd.bundle_policy("t1", "default")["ai_reply"] == {"enabled": True, "max_chars": 9000}
    monkeypatch.setenv("SHIELD_AI_REPLY_INSPECTION", "off")
    assert "ai_reply" not in rdd.bundle_policy("t1", "default")


# ── through the real proxy ──────────────────────────────────────────────────

class _Stream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    events: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for data in self.events:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()
            time.sleep(0.25)
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()


class _ProxyEngine:
    def __init__(self, on):
        self.policy = {"ai_reply": {"enabled": True, "max_chars": 32000}} if on else {}
        self.replies, self.notes, self.file_screening = [], [], False

    def is_ai_host(self, host):
        return host in ("localhost", "chatgpt.com", "claude.ai")

    def is_blocked_host(self, host):
        return False

    def reads_urls(self, host):
        return False

    def note(self, *a):
        self.notes.append(a)

    def check(self, *a, **k):
        return None

    def check_reply(self, text, host, **kw):
        self.replies.append((text, host, kw))
        return None


def _through(engine, tmp_path, ua, path="/backend-api/conversation"):
    pytest.importorskip("mitmproxy")
    from votal_device_agent import capture
    from votal_device_agent.proxy import LocalProxy
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Stream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sport = srv.server_address[1]
    proxy = LocalProxy(engine, port=0, confdir=tmp_path / "ca")
    orig = capture.screen_http
    capture_out = capture.Outcome("pass")
    import votal_device_agent.proxy as px
    px.screen_http = lambda *a, **k: capture_out
    try:
        pport = proxy.start()
        s = socket.create_connection(("127.0.0.1", pport))
        body = b'{"conversation_id": "conv-42"}'
        s.sendall((f"POST http://localhost:{sport}{path} HTTP/1.1\r\nHost: localhost:{sport}\r\n"
                   f"User-Agent: {ua}\r\nContent-Type: application/json\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
        t0, times, buf = time.perf_counter(), [], b""
        while not buf.endswith(b"0\r\n\r\n"):
            b = s.recv(65536)
            if not b:
                break
            buf += b
            times.append(time.perf_counter() - t0)
        s.close()
        for _ in range(50):
            if engine.replies or not engine.policy:
                break
            time.sleep(0.05)
        return buf, times
    finally:
        px.screen_http = orig
        proxy.stop()
        srv.shutdown()


def test_a_desktop_reply_streams_unchanged_and_is_checked_at_the_end(tmp_path, monkeypatch):
    events = [b'data: {"p": "/message/content/parts/0", "o": "append", "v": "Here is the summary you asked for. "}\n\n',
              b'data: {"v": "The customer account number is in the attached sheet."}\n\n',
              b"data: [DONE]\n\n"]
    pytest.importorskip("mitmproxy")
    monkeypatch.setattr(_Stream, "events", events)
    # localhost stands in for chatgpt.com: the endpoint match is by host
    monkeypatch.setattr(rt, "_CHATGPT_HOSTS", ("localhost",))
    eng = _ProxyEngine(on=True)
    buf, times = _through(eng, tmp_path, "ChatGPT/1.2025.350 (Mac OS X 15.5; arm64)")
    for e in events:
        assert e in buf                                     # every event, unchanged
    assert times[-1] - times[0] > 0.3                       # arrived over time, not in one lump
    assert eng.replies and eng.replies[0][0] == LONG
    assert eng.replies[0][1] == "localhost" and eng.replies[0][2]["session_id"] == "conv-42"


def test_a_browser_reply_streams_but_is_left_to_the_extension(tmp_path, monkeypatch):
    monkeypatch.setattr(_Stream, "events", [b'data: {"v": "x"}\n\n', b'data: {"v": "y"}\n\n'])
    monkeypatch.setattr(rt, "_CHATGPT_HOSTS", ("localhost",))
    eng = _ProxyEngine(on=True)
    buf, times = _through(eng, tmp_path, "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
    assert b'"x"' in buf and times[-1] - times[0] > 0.15 and eng.replies == []
