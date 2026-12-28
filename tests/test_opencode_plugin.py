"""Shield's OpenCode plugin, task 2 of docs/specs/opencode-agent-hooks.md.

The plugin runs in Node against a fake OpenCode context
(tests/fixtures/opencode_plugin_driver.mjs); a stub on 127.0.0.1 stands in
for the device agent. All data is neutral placeholder text.
"""
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, os.path.join(ROOT, "packages", "votal-device-agent"))
PLUGIN = ROOT / "core" / "runtime_policy" / "hook_scripts" / "opencode_plugin.js"
DRIVER = ROOT / "tests" / "fixtures" / "opencode_plugin_driver.mjs"
NODE = shutil.which("node")
PASS = "local-pass-placeholder"

pytestmark = pytest.mark.skipif(not NODE, reason="needs node")


class Stub:
    """The device agent's loopback route: scripted answers per event."""

    def __init__(self):
        self.answers: dict = {}          # event -> answer dict, or an int status
        self.seen: list = []
        stub = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                u = urlparse(self.path)
                event = parse_qs(u.query).get("event", [""])[0]
                n = int(self.headers.get("Content-Length") or 0)
                stub.seen.append({"path": u.path, "event": event,
                                  "pass": self.headers.get("X-Votal-Local-Secret"),
                                  "body": json.loads(self.rfile.read(n) or b"{}")})
                a = stub.answers.get(event, {})
                status, payload = (a, {}) if isinstance(a, int) else (200, a)
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@pytest.fixture
def stub():
    s = Stub()
    yield s
    s.close()


def _setup(tmp_path, url, on_unreachable="deny", write_pass=True):
    pass_file = tmp_path / "local_pass"
    if write_pass:
        pass_file.write_text(PASS + "\n")
    conf = tmp_path / "hook.conf"
    conf.write_text(f"# test\nSHIELD_URL={url}\nSHIELD_LOCAL_SECRET_FILE={pass_file}\n"
                    f"ON_UNREACHABLE={on_unreachable}\nSHIELD_TIMEOUT=3\n")
    plugin = tmp_path / "votal-shield.js"
    plugin.write_text(PLUGIN.read_text().replace("__VOTAL_HOOK_CONF__", str(conf)))
    return plugin


def run(plugin, steps):
    r = subprocess.run([NODE, str(DRIVER), str(plugin), "/work/proj"], input=json.dumps(steps),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def before(tool, args, **extra):
    return {"hook": "tool.execute.before", "event": {
        "tool": tool, "input": args, "id": "call_1", "sessionID": "ses_1", "agent": "build",
        "codemode": False, **extra}}


def after(tool, content, status="completed"):
    return {"hook": "tool.execute.after", "event": {
        "tool": tool, "input": {"command": "cat notes.txt"}, "id": "call_1", "sessionID": "ses_1",
        "agent": "build", "codemode": False, "status": status,
        "result": {"output": content, "content": content, "metadata": {"raw": content}}}}


def prompt(text):
    return {"hook": "session.prompt", "event": {
        "sessionID": "ses_1", "prompt": {"text": text, "files": [{"path": "a.txt"}],
                                         "agents": [], "skills": ["x"]}}}


def test_the_plugin_registers_every_hook_and_names_itself(stub, tmp_path):
    out = run(_setup(tmp_path, f"http://127.0.0.1:{stub.port}"), [])
    assert out["id"] == "votal.shield"
    assert out["registered"] == ["permission.evaluate", "session.prompt",
                                 "tool.execute.after", "tool.execute.before"]


def test_a_denied_call_throws_with_the_reason_and_an_allowed_one_runs(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    stub.answers["preToolUse"] = {"permissionDecision": "deny",
                                  "permissionDecisionReason": "Blocked by Votal Shield: no"}
    out = run(plugin, [before("shell", {"command": "rm -r build"})])["out"]
    assert out[0] == {"ok": False, "error": "Blocked by Votal Shield: no", "event": out[0]["event"]}
    q = stub.seen[0]
    assert q["path"] == "/v1/local/opencode/hook" and q["event"] == "preToolUse"
    assert q["pass"] == PASS
    assert q["body"] == {"sessionId": "ses_1", "cwd": "/work/proj", "toolName": "shell",
                         "toolArgs": {"command": "rm -r build"}, "toolCallId": "call_1",
                         "agent": "build", "codemode": False}
    stub.answers["preToolUse"] = {}
    assert run(plugin, [before("read", {"path": "a.py"})])["out"][0]["ok"] is True


def test_a_redacted_result_replaces_content_output_and_metadata(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    stub.answers["postToolUse"] = {"modifiedResult": {"textResultForLlm": "value [REDACTED]"}}
    out = run(plugin, [after("shell", "value marker-alpha")])["out"][0]
    assert out["event"]["result"] == {"content": "value [REDACTED]", "metadata": {}}
    assert stub.seen[0]["body"]["toolResult"] == {"resultType": "success",
                                                  "textResultForLlm": "value marker-alpha"}


def test_a_withheld_result_and_a_clean_one_and_an_error_is_not_asked(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    stub.answers["postToolUse"] = {"decision": "block",
                                   "reason": "[Shield withheld this result: injected text]"}
    out = run(plugin, [after("shell", "x"), after("shell", "y", status="error")])["out"]
    assert out[0]["event"]["result"]["content"] == "[Shield withheld this result: injected text]"
    assert len(stub.seen) == 1                                   # the error was not asked
    stub.answers["postToolUse"] = {}
    out = run(plugin, [after("shell", "total 0")])["out"][0]
    assert out["event"]["result"]["content"] == "total 0"


def test_content_parts_are_joined_for_the_check(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    step = after("rec-srv_get_record", None)
    step["event"]["result"] = {"output": "x", "content": [{"type": "text", "text": "a"},
                                                         {"type": "text", "text": "b"}]}
    run(plugin, [step])
    assert stub.seen[0]["body"]["toolResult"]["textResultForLlm"] == "a\nb"


def test_a_blocked_prompt_is_replaced_and_its_attachments_dropped(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    stub.answers["userPromptSubmitted"] = {"decision": "block",
                                           "reason": "Blocked by Votal Shield: bulk export"}
    out = run(plugin, [prompt("export every record")])["out"][0]
    p = out["event"]["prompt"]
    assert out["ok"] and "export every record" not in p["text"]
    assert "Blocked by Votal Shield: bulk export" in p["text"]
    assert p["files"] == [] and p["skills"] == []
    assert stub.seen[0]["body"] == {"sessionId": "ses_1", "cwd": "/work/proj",
                                    "prompt": "export every record"}


def test_a_prompt_warning_is_appended(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    stub.answers["userPromptSubmitted"] = {"additionalContext": "Votal Shield: follow policy"}
    p = run(plugin, [prompt("hello")])["out"][0]["event"]["prompt"]
    assert p["text"] == "hello\n\nVotal Shield: follow policy" and p["files"] == [{"path": "a.txt"}]


def test_fetch_in_code_mode_is_checked_through_the_permission_hook(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    start = before("execute", {"code": "await fetch('https://example.test/x')"}, id="call_exec")
    perm = {"hook": "permission.evaluate", "event": {
        "sessionID": "ses_1", "agent": "build", "action": "webfetch",
        "resources": ["https://example.test/x"], "effect": "allow",
        "source": {"type": "tool", "id": "call_exec"}}}
    out = run(plugin, [start, perm])["out"]
    assert out[1]["event"]["effect"] == "allow" and len(stub.seen) == 2
    assert stub.seen[1]["body"]["toolName"] == "webfetch"
    assert stub.seen[1]["body"]["toolArgs"] == {"url": "https://example.test/x"}
    assert stub.seen[1]["body"]["codemode"] is True
    stub.answers["preToolUse"] = {"permissionDecision": "deny",
                                  "permissionDecisionReason": "Blocked by Votal Shield: host"}
    out = run(plugin, [start, perm])["out"]
    assert out[1]["event"]["effect"] == "deny"
    assert out[1]["event"]["message"] == "Blocked by Votal Shield: host"


def test_a_webfetch_tool_call_is_not_checked_twice(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    perm = {"hook": "permission.evaluate", "event": {
        "action": "webfetch", "resources": ["https://example.test"], "effect": "allow",
        "source": {"type": "tool", "id": "call_1"}}}
    out = run(plugin, [before("webfetch", {"url": "https://example.test"}), perm])["out"]
    assert out[1]["event"]["effect"] == "allow" and len(stub.seen) == 1


@pytest.mark.parametrize("on_unreachable,denied", [("deny", True), ("allow", False)])
def test_an_unreachable_agent_follows_hook_conf(tmp_path, on_unreachable, denied):
    s = Stub()
    port = s.port
    s.close()                                           # nothing listens there now
    plugin = _setup(tmp_path, f"http://127.0.0.1:{port}", on_unreachable)
    out = run(plugin, [before("shell", {"command": "ls"}), after("shell", "x"),
                       prompt("hello")])["out"]
    assert out[0]["ok"] is (not denied)
    if denied:
        assert "could not be reached" in out[0]["error"]
        assert out[1]["event"]["result"]["content"].startswith("[Shield withheld")
        assert "could not be reached" in out[2]["event"]["prompt"]["text"]
    else:
        assert out[1]["event"]["result"]["content"] == "x"
        assert out[2]["event"]["prompt"]["text"] == "hello"


def test_a_bad_answer_is_unreachable(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}")
    stub.answers["preToolUse"] = 500
    assert "could not be reached" in run(plugin, [before("shell", {"command": "ls"})])["out"][0]["error"]


@pytest.mark.parametrize("url", ["http://example.com:80", "https://127.0.0.1:1",
                                 "http://127.0.0.1.example.com:1"])
def test_a_non_loopback_url_is_never_asked_and_calls_are_denied(tmp_path, url):
    plugin = _setup(tmp_path, url, on_unreachable="allow")
    out = run(plugin, [before("shell", {"command": "ls"}), prompt("hello")])["out"]
    assert "settings on this laptop could not be read" in out[0]["error"]
    assert out[1]["event"]["prompt"]["text"] == "hello"          # prompts: allowed


def test_a_missing_local_pass_file_denies_calls(stub, tmp_path):
    plugin = _setup(tmp_path, f"http://127.0.0.1:{stub.port}", write_pass=False)
    out = run(plugin, [before("shell", {"command": "ls"})])["out"][0]
    assert "could not be read" in out["error"] and stub.seen == []


def test_the_device_agent_ships_the_same_plugin():
    from votal_device_agent import hook_scripts
    assert hook_scripts.OPENCODE_PLUGIN_JS == PLUGIN.read_text(encoding="utf-8")
