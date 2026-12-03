"""Task 1 of docs/specs/device-agent-web-app-readers.md: a "no typed message"
log line names the request it was about.

Gemini, Copilot and claude.ai each moved their prompt to a request the agent
could not read, and agent.log said only "no typed message found", so which
request it was had to be found by capturing traffic. The line now carries the
method and path the proxy saw, never the query string (which can carry
anything) and never the body."""
from __future__ import annotations

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_shield_model import FakeShield, shield_engine

from votal_device_agent.capture import screen_http
from votal_device_agent.engine import REQUEST_LINE_MAX, request_line
from votal_device_agent.ws import screen_ws_message


def _engine():
    eng = shield_engine(FakeShield("pass"))
    lines = []
    eng.log = lines.append
    return eng, lines


def test_the_request_line_drops_the_query_and_fragment():
    assert request_line("POST /v1/processSession?gsessionid=abc&SID=x") == "POST /v1/processSession"
    assert request_line("POST /a/b#frag") == "POST /a/b"
    assert request_line("POST  /a\n/b") == "POST /a /b"           # one line
    assert request_line("") == "" and request_line(None) == ""


def test_the_request_line_is_capped():
    assert len(request_line("POST /" + "x" * 500)) == REQUEST_LINE_MAX


def test_a_no_turn_line_names_the_request_but_not_its_query():
    eng, lines = _engine()
    eng.check('{"telemetry": true}', "chatgpt.com", source="proxy",
              request="POST /backend-api/lat/r?token=SECRET123")
    assert len(lines) == 1 and "shield_no_turn" in lines[0]
    assert "(POST /backend-api/lat/r): not sent" in lines[0]
    assert "SECRET123" not in lines[0] and "telemetry" not in lines[0]


def test_without_a_request_the_line_is_as_before():
    eng, lines = _engine()
    eng.check('{"telemetry": true}', "chatgpt.com", source="proxy")
    assert lines[0].endswith("no typed message found in this request: not sent")


def test_a_screened_turn_does_not_carry_the_request():
    eng, lines = _engine()
    eng.check("write a haiku", "chatgpt.com", source="proxy", last_user="write a haiku",
              request="POST /backend-api/conversation")
    assert lines and "/backend-api" not in lines[0]


def test_the_proxy_passes_method_and_path():
    eng, lines = _engine()
    screen_http(eng, method="post", host="chatgpt.com", path="/backend-api/sentinel/ping?x=1",
                headers={"content-type": "application/json"}, raw_body=b'{"ping": "pong"}')
    assert "(POST /backend-api/sentinel/ping): not sent" in lines[0]


def test_a_websocket_message_names_its_path():
    eng, lines = _engine()
    screen_ws_message(eng, host="claude.ai", path="/api/ws?ticket=SECRET",
                      content=b'{"event": "presence", "data": {"status": "online"}}')
    assert "(WS /api/ws): not sent" in lines[0] and "SECRET" not in lines[0]
