"""Task 2 of docs/specs/device-agent-block-notifications.md: the agent's notifier.

No OS calls: a fake runner records what would run, a fake clock drives the
limits."""
from __future__ import annotations

import json
import subprocess
import threading
import time

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import notify
from votal_device_agent.engine import Decision
from votal_device_agent.notify import (
    APPLESCRIPT, MacSender, Notifier, service_name, text, wants)

NOTICE = ("Blocked by your company's AI data policy: Custom input policy "
          "'PII data block policy': message contains a partial Primary Account Number.")


def _d(source="proxy-file", action="block", host="files.oaiusercontent.com",
       sha="a" * 64, notice=NOTICE, **kw) -> Decision:
    return Decision(action=action, verdict="block" if action == "block" else "allow",
                    enforced=action == "block", destination=host, app="chatgpt",
                    source=source, prompt_sha256=sha, prompt_len=10, mode="enforce",
                    trust="managed", notice=notice, **kw)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class FakeSender:
    def __init__(self, result="shown"):
        self.result = result
        self.sent: list = []

    def send(self, title, body):
        self.sent.append((title, body))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _notifier(policy=None, sender=None, env=None, clock=None):
    counters: dict = {}

    def count(name):
        counters[name] = counters.get(name, 0) + 1
    n = Notifier(policy=lambda: policy or {}, count=count,
                 sender=sender if sender is not None else FakeSender(),
                 clock=clock or Clock(), env=env or {}, start_thread=False)
    return n, counters


# ── which decisions notify ───────────────────────────────────────────


@pytest.mark.parametrize("setting,source,action,expected", [
    ("uploads", "proxy-file", "block", True),
    ("uploads", "proxy", "block", False),
    ("all", "proxy-file", "block", True),
    ("all", "proxy", "block", True),
    ("off", "proxy-file", "block", False),
    ("off", "proxy", "block", False),
    (None, "proxy-file", "block", True),          # absent = uploads
    ("loud", "proxy-file", "block", True),        # unknown = uploads
    ("loud", "proxy", "block", False),
    ("all", "extension", "block", False),         # the extension shows its own banner
    ("all", "cli", "block", False),
    ("all", "hook", "block", False),
    ("all", "proxy-file", "allow", False),        # monitor mode: nothing blocked
    ("all", "proxy", "redact", False),
    ("all", "proxy", "justify", False),
])
def test_which_decisions_notify(setting, source, action, expected):
    assert wants(setting, _d(source=source, action=action)) is expected


def test_monitor_mode_never_notifies_through_the_notifier():
    n, c = _notifier(policy={"block_notifications": "all"})
    n.blocked(_d(action="allow"))
    n.drain()
    assert n.sender.sent == [] and c == {}


# ── what is shown ────────────────────────────────────────────────────


@pytest.mark.parametrize("host,name", [
    ("chatgpt.com", "ChatGPT"),
    ("files.oaiusercontent.com", "ChatGPT"),
    ("sdmntprwestus.oaiusercontent.com", "ChatGPT"),
    ("claude.ai", "Claude"),
    ("api.anthropic.com", "Claude"),
    ("gemini.google.com", "Gemini"),
    ("copilot.microsoft.com", "Copilot"),
    ("www.google.com", "Google AI Mode"),
    ("WWW.GOOGLE.COM.", "Google AI Mode"),
    ("mail.google.com", "mail.google.com"),       # not Gemini, not AI Mode
    ("notchatgpt.com", "notchatgpt.com"),         # a suffix, not a subdomain
    ("chat.mistral.ai", "chat.mistral.ai"),
    ("", "an AI app"),
])
def test_service_names(host, name):
    assert service_name(host) == name


def test_titles_for_uploads_and_messages():
    assert text(_d())[0] == "Votal: upload to ChatGPT blocked"
    assert text(_d(source="proxy", host="claude.ai"))[0] == "Votal: message to Claude blocked"


def test_the_body_is_the_notice_and_never_the_file_name():
    title, body = text(_d())
    assert body == NOTICE
    d = _d(notice="")
    d.excerpt = "Aadhaar of Ravi.png"
    assert text(d)[1] == "Blocked by your company's AI data policy."


def test_a_long_reason_is_cut_at_a_word_with_an_ellipsis():
    body = text(_d(notice="Blocked by your company's AI data policy: " + "word " * 100))[1]
    assert len(body) <= notify.BODY_LIMIT and body.endswith("...")
    assert not body[:-3].endswith(" wor")


def test_control_characters_and_newlines_become_spaces():
    body = text(_d(notice="line one\nline two\r\x1b[31mred\x00  end"))[1]
    assert body == "line one line two [31mred end"


def test_coalesced_text_fits_in_the_limit():
    body = text(_d(notice="x " * 300), coalesced=4)[1]
    assert body.endswith(" ...and 4 more blocked in the last minute.")
    assert len(body) <= notify.BODY_LIMIT


# ── limits ───────────────────────────────────────────────────────────


def test_one_per_ten_seconds_and_the_next_names_the_rest():
    clock = Clock()
    n, c = _notifier(clock=clock)
    n.blocked(_d(sha="1" * 64))
    clock.t += 2
    n.blocked(_d(sha="2" * 64))
    clock.t += 2
    n.blocked(_d(sha="3" * 64))
    n.drain()
    assert len(n.sender.sent) == 1 and c == {"notify_shown": 1, "notify_coalesced": 2}
    clock.t += 7                                    # 11 s after the first
    n.blocked(_d(sha="4" * 64))
    n.drain()
    assert n.sender.sent[1][1].endswith(" ...and 2 more blocked in the last minute.")
    clock.t += 11
    n.blocked(_d(sha="5" * 64))
    n.drain()
    assert n.sender.sent[2][1] == NOTICE            # nothing held this time


def test_held_blocks_older_than_a_minute_are_not_named():
    clock = Clock()
    n, _ = _notifier(clock=clock)
    n.blocked(_d(sha="1" * 64))
    clock.t += 1
    n.blocked(_d(sha="2" * 64))
    clock.t += 120
    n.blocked(_d(sha="3" * 64))
    n.drain()
    assert n.sender.sent[1][1] == NOTICE


def test_the_same_file_to_the_same_service_once_per_two_minutes():
    clock = Clock()
    n, c = _notifier(clock=clock)
    n.blocked(_d())
    clock.t += 15
    n.blocked(_d())                                 # ChatGPT retries the upload
    clock.t += 15
    n.blocked(_d(host="claude.ai"))                 # same file, another service
    n.drain()
    assert [t for t, _ in n.sender.sent] == ["Votal: upload to ChatGPT blocked",
                                             "Votal: upload to Claude blocked"]
    assert "notify_coalesced" not in c              # a retry is not "more blocked"
    clock.t += 121
    n.blocked(_d())
    n.drain()
    assert len(n.sender.sent) == 3


def test_a_full_queue_drops_the_oldest():
    clock = Clock()
    n, c = _notifier(clock=clock)
    for i in range(notify.QUEUE_SIZE + 2):
        n.blocked(_d(sha=f"{i:064d}"))
        clock.t += notify.RATE_SECONDS
    assert n._queue.qsize() == notify.QUEUE_SIZE and c["notify_coalesced"] == 2
    n.drain()
    assert len(n.sender.sent) == notify.QUEUE_SIZE


# ── the switches ─────────────────────────────────────────────────────


def test_policy_off_shows_nothing():
    n, c = _notifier(policy={"block_notifications": "off"})
    n.blocked(_d())
    n.drain()
    assert n.sender.sent == [] and c == {}


def test_prompts_need_all():
    n, _ = _notifier()
    n.blocked(_d(source="proxy"))
    n.drain()
    assert n.sender.sent == []
    n, _ = _notifier(policy={"block_notifications": "all"})
    n.blocked(_d(source="proxy", host="chatgpt.com"))
    n.drain()
    assert n.sender.sent[0][0] == "Votal: message to ChatGPT blocked"


@pytest.mark.parametrize("value", ["off", "OFF", " off "])
def test_the_laptop_switch_turns_it_off(value):
    n, _ = _notifier(policy={"block_notifications": "all"}, env={notify.ENV_SWITCH: value})
    n.blocked(_d())
    n.drain()
    assert n.sender.sent == []


@pytest.mark.parametrize("value", ["all", "on", "uploads", "1"])
def test_the_laptop_switch_cannot_turn_it_on(value):
    n, _ = _notifier(policy={"block_notifications": "off"}, env={notify.ENV_SWITCH: value})
    n.blocked(_d())
    n.blocked(_d(source="proxy", sha="b" * 64))
    n.drain()
    assert n.sender.sent == []
    n, _ = _notifier(env={notify.ENV_SWITCH: value})   # default uploads: prompts stay off
    n.blocked(_d(source="proxy"))
    n.drain()
    assert n.sender.sent == []


def test_a_new_bundle_applies_at_once():
    policy = {"block_notifications": "off"}
    counters: dict = {}
    n = Notifier(policy=lambda: policy, count=lambda k: counters.update({k: 1}),
                 sender=FakeSender(), clock=Clock(), env={}, start_thread=False)
    n.blocked(_d(sha="1" * 64))
    policy["block_notifications"] = "uploads"
    n.blocked(_d(sha="2" * 64))
    n.drain()
    assert len(n.sender.sent) == 1


# ── results and failures never raise ─────────────────────────────────


@pytest.mark.parametrize("result,counter", [
    ("shown", "notify_shown"), ("no_user", "notify_no_user"), ("failed", "notify_failed"),
    ("weird", "notify_failed"), (RuntimeError("boom"), "notify_failed")])
def test_sender_results_are_counted(result, counter):
    n, c = _notifier(sender=FakeSender(result))
    n.blocked(_d())
    n.drain()
    assert c == {counter: 1}


def test_no_sender_on_this_os_is_counted():
    counters: dict = {}
    n = Notifier(policy=dict, count=lambda k: counters.update({k: counters.get(k, 0) + 1}),
                 sender=None, clock=Clock(), env={}, start_thread=False)
    n.blocked(_d())
    n.drain()
    assert counters == {"notify_unsupported": 1}


def test_a_broken_policy_or_decision_never_raises():
    def bad_policy():
        raise ValueError("no bundle")
    n = Notifier(policy=bad_policy, count=lambda k: None, sender=FakeSender(),
                 clock=Clock(), env={}, start_thread=False)
    n.blocked(_d())                                 # default applies
    n.blocked(object())                             # not a decision at all
    n.blocked(None)
    n.drain()
    assert len(n.sender.sent) == 1


def test_the_worker_shows_off_the_callers_thread_and_a_slow_sender_does_not_delay_it():
    gate = threading.Event()
    seen = []

    class Slow:
        def send(self, title, body):
            seen.append(threading.current_thread().name)
            gate.wait(5)
            return "shown"
    n = Notifier(policy=dict, count=lambda k: None, sender=Slow(), env={})
    try:
        t0 = time.monotonic()
        for i in range(3):
            n.blocked(_d(sha=f"{i:064d}"))
        assert time.monotonic() - t0 < 0.5
        for _ in range(50):
            if seen:
                break
            time.sleep(0.02)
        assert seen == ["block-notify"]
    finally:
        gate.set()
        n.stop()


def test_stop_drops_pending():
    n, _ = _notifier()
    n.blocked(_d())
    n.stop()
    n.drain()
    n.blocked(_d(sha="b" * 64))
    n.drain()
    assert n.sender.sent == []


# ── the macOS sender ─────────────────────────────────────────────────


class Runner:
    """Records argv; answers stat and id like a Mac with `alice` at the console."""

    def __init__(self, user="alice", uid="501", osascript_rc=0, raise_on=None):
        self.user, self.uid, self.rc, self.raise_on = user, uid, osascript_rc, raise_on
        self.calls: list = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if self.raise_on and argv[0] == self.raise_on:
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        if argv[0] == "/usr/bin/stat":
            return subprocess.CompletedProcess(argv, 0 if self.user is not None else 1,
                                               stdout=(self.user or "") + "\n")
        if argv[0] == "/usr/bin/id":
            return subprocess.CompletedProcess(argv, 0, stdout=self.uid + "\n")
        return subprocess.CompletedProcess(argv, self.rc, stdout="", stderr="")


HOSTILE_TITLE = 'Votal: upload to "x" & do shell script "touch /tmp/p" & " blocked'
HOSTILE_BODY = "a'b\"c\\d\nend tell\ndo shell script \"id\" $(id) `id` ; rm -rf ~"


def test_mac_argv_exactly_as_specified_with_hostile_text():
    run = Runner()
    assert MacSender(run=run).send(HOSTILE_TITLE, HOSTILE_BODY) == "shown"
    assert [a for a, _ in run.calls[:2]] == [
        ["/usr/bin/stat", "-f", "%Su", "/dev/console"], ["/usr/bin/id", "-u", "alice"]]
    argv, kw = run.calls[2]
    assert argv == [
        "/bin/launchctl", "asuser", "501", "/usr/bin/sudo", "-u", "alice",
        "/usr/bin/osascript",
        "-e", "on run argv",
        "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
        "-e", "end run",
        HOSTILE_TITLE, HOSTILE_BODY]
    assert tuple(argv[7:13]) == APPLESCRIPT
    assert kw["timeout"] == notify.SEND_TIMEOUT and kw.get("shell") is not True
    assert all(isinstance(a, str) for a in argv)


@pytest.mark.parametrize("user", ["root", "loginwindow", "", None, "bad user", "a;b", "-x", "-u", "x" * 65])
def test_mac_no_one_to_tell(user):
    run = Runner(user=user)
    assert MacSender(run=run).send("t", "b") == "no_user"
    assert not any(a[0] == "/bin/launchctl" for a, _ in run.calls)


@pytest.mark.parametrize("uid", ["0", "", "abc"])
def test_mac_bad_uid_is_no_user(uid):
    run = Runner(uid=uid)
    assert MacSender(run=run).send("t", "b") == "no_user"


def test_mac_osascript_failure_and_timeout():
    assert MacSender(run=Runner(osascript_rc=1)).send("t", "b") == "failed"
    assert MacSender(run=Runner(raise_on="/bin/launchctl")).send("t", "b") == "failed"
    assert MacSender(run=Runner(raise_on="/usr/bin/stat")).send("t", "b") == "failed"

    def missing(argv, **kw):
        raise FileNotFoundError(argv[0])
    assert MacSender(run=missing).send("t", "b") == "failed"


def test_the_platform_picks_the_sender(monkeypatch):
    monkeypatch.setattr(notify.sys, "platform", "darwin")
    monkeypatch.setattr(notify, "_euid", lambda: 0)
    assert isinstance(notify.default_sender(), MacSender)
    monkeypatch.setattr(notify, "_euid", lambda: 501)      # not the installed daemon
    assert notify.default_sender() is None
    monkeypatch.setattr(notify.sys, "platform", "win32")
    monkeypatch.setattr(notify, "_windows_system", lambda: True)
    assert isinstance(notify.default_sender(), notify.WindowsSender)
    monkeypatch.setattr(notify, "_windows_system", lambda: False)   # a user's own run
    assert notify.default_sender() is None
    monkeypatch.setattr(notify, "_euid", lambda: 0)
    monkeypatch.setattr(notify.sys, "platform", "linux")      # the installed service (0.18.0)
    assert isinstance(notify.default_sender(), notify.LinuxSender)
    monkeypatch.setattr(notify, "_euid", lambda: 1000)        # a user's own run
    assert notify.default_sender() is None
    monkeypatch.setattr(notify.sys, "platform", "freebsd")
    monkeypatch.setattr(notify, "_euid", lambda: 0)
    assert notify.default_sender() is None


def test_not_local_system_off_windows():
    assert notify._windows_system() is False                # no pywin32 here: never raises


# ── the Windows sender ───────────────────────────────────────────────


class FakeTS:
    """win32ts as pywin32 exposes it, recording the calls."""
    WTS_CURRENT_SERVER_HANDLE = 0
    WTSUserName = 5

    def __init__(self, session=2, user="alice", raise_on=None):
        self.session, self.user, self.raise_on = session, user, raise_on
        self.calls: list = []

    def WTSGetActiveConsoleSessionId(self):
        self.calls.append(("console",))
        if self.raise_on == "console":
            raise OSError("no wts")
        return self.session

    def WTSQuerySessionInformation(self, server, sid, cls):
        self.calls.append(("query", server, sid, cls))
        return self.user

    def WTSSendMessage(self, *args):
        self.calls.append(("send",) + args)
        if self.raise_on == "send":
            raise OSError(5, "WTSSendMessage", "Access is denied.")
        return 32000                                        # IDTIMEOUT-like, ignored


def test_windows_call_exactly_as_specified_with_hostile_text():
    ts = FakeTS()
    assert notify.WindowsSender(ts=ts).send(HOSTILE_TITLE, HOSTILE_BODY) == "shown"
    assert ts.calls[:2] == [("console",), ("query", 0, 2, 5)]
    assert ts.calls[2] == ("send", 0, 2, HOSTILE_TITLE, HOSTILE_BODY,
                           0x30 | 0x10000 | 0x40000, 20, False)
    assert notify.WINDOWS_TIMEOUT == 20


@pytest.mark.parametrize("session,user", [
    (0xFFFFFFFF, "alice"),       # no session attached to the console
    (0, "alice"),                # session 0 is services, never a person
    (None, "alice"),
    (2, ""),                     # the sign-in screen
    (2, None),
    (2, "   "),
])
def test_windows_no_one_to_tell(session, user):
    ts = FakeTS(session=session, user=user)
    assert notify.WindowsSender(ts=ts).send("t", "b") == "no_user"
    assert not any(c[0] == "send" for c in ts.calls)


@pytest.mark.parametrize("where", ["console", "send"])
def test_windows_api_errors_are_failed_never_raised(where):
    assert notify.WindowsSender(ts=FakeTS(raise_on=where)).send("t", "b") == "failed"


def test_windows_without_pywin32_is_failed():
    # This test machine has no win32ts: the lazy import fails inside send().
    assert notify.WindowsSender().send("t", "b") == "failed"


def test_windows_through_the_notifier_counts_the_result():
    counters: dict = {}
    n = Notifier(policy=dict, count=lambda k: counters.update({k: counters.get(k, 0) + 1}),
                 sender=notify.WindowsSender(ts=FakeTS()), clock=Clock(), env={},
                 start_thread=False)
    n.blocked(_d())
    n.drain()
    assert counters == {"notify_shown": 1}
    n2 = Notifier(policy=dict, count=lambda k: counters.update({k: counters.get(k, 0) + 1}),
                  sender=notify.WindowsSender(ts=FakeTS(user="")), clock=Clock(), env={},
                  start_thread=False)
    n2.blocked(_d())
    n2.drain()
    assert counters["notify_no_user"] == 1


# ── notify-check (the installer smoke test) ──────────────────────────


def test_check_reports_the_api_and_whether_this_process_would_show(monkeypatch):
    monkeypatch.setattr(notify.sys, "platform", "darwin")
    monkeypatch.setattr(notify.os.path, "exists", lambda p: p == "/usr/bin/osascript")
    monkeypatch.setattr(notify, "_euid", lambda: 501)
    assert notify.check() == {"sender": "macos", "api_ok": True, "active": False}
    monkeypatch.setattr(notify.sys, "platform", "win32")
    monkeypatch.setattr(notify, "_windows_system", lambda: False)
    assert notify.check() == {"sender": "windows", "api_ok": False, "active": False}
    import sys as _sys
    import types as _types
    monkeypatch.setitem(_sys.modules, "win32ts", _types.ModuleType("win32ts"))
    assert notify.check()["api_ok"] is True
    monkeypatch.setattr(notify.sys, "platform", "linux")
    import shutil as _shutil
    monkeypatch.setattr(_shutil, "which", lambda name: f"/usr/bin/{name}")
    assert notify.check() == {"sender": "linux", "api_ok": True, "active": False}
    monkeypatch.setattr(_shutil, "which", lambda name: None)
    assert notify.check()["api_ok"] is False
    monkeypatch.setattr(notify.sys, "platform", "freebsd")
    assert notify.check() == {"sender": None, "api_ok": False, "active": False}


def test_the_cli_prints_the_check(capsys):
    from votal_device_agent.__main__ import _main
    assert _main(["notify-check"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out) == {"sender", "api_ok", "active"}


def test_the_installers_bundle_win32ts_and_ci_checks_it():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    ps1 = (root / "packages/votal-device-agent/packaging/windows/build_msi.ps1").read_text()
    for mod in ("win32ts", "win32api", "win32security", "win32con"):
        assert f"--hidden-import {mod}" in ps1
    for wf in ("device-agent-installers.yml", "device-agent-release.yml"):
        text = (root / ".github/workflows" / wf).read_text()
        assert text.count("notify-check") == 2, wf          # the msi and the pkg


# ── task 3: the proxy calls it after the block is set ────────────────


class Recorder:
    """A notifier that records what the proxy handed it, and whether the flow
    already had its block response at that moment."""

    def __init__(self, flow_ref=None, raise_=False, hang=0.0):
        self.flow_ref, self.raise_, self.hang = flow_ref, raise_, hang
        self.got: list = []

    def blocked(self, d):
        f = self.flow_ref[0] if self.flow_ref else None
        self.got.append((d, None if f is None else (f.response.status_code if f.response
                                                    else "killed" if getattr(f, "killed", False)
                                                    else None)))
        if self.hang:
            time.sleep(self.hang)
        if self.raise_:
            raise RuntimeError("notifier broke")


class FakeEngine:
    file_screening = True

    def __init__(self, google=False):
        self.google = google

    def is_blocked_host(self, host):
        return False

    def reads_urls(self, host):
        return self.google and host == "www.google.com"

    def is_ai_host(self, host):
        return True


def _proxy_flow(method="POST", host="chatgpt.com", path="/backend-api/conversation"):
    from mitmproxy.test import tflow, tutils
    return tflow.tflow(req=tutils.treq(method=method.encode(), host=host, port=443,
                                       scheme=b"https", path=path.encode(), content=b"{}"))


def _outcome(kind, d):
    from votal_device_agent.capture import Outcome
    return Outcome(kind, d, 403, {"Content-Type": "application/json"}, b'{"error":"x"}')


@pytest.mark.parametrize("branch", ["upload", "http", "google"])
def test_each_http_block_branch_notifies_after_the_403_is_set(branch, monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from votal_device_agent import proxy
    d = _d(source="proxy-file" if branch == "upload" else "proxy")
    blocked = _outcome("block", d)
    monkeypatch.setattr(proxy, "screen_upload",
                        lambda *a, **k: blocked if branch == "upload" else None)
    monkeypatch.setattr(proxy, "screen_http", lambda *a, **k: blocked)
    monkeypatch.setattr(proxy, "screen_url", lambda *a, **k: blocked)
    ref = [None]
    rec = Recorder(ref)
    addon = proxy.DeviceProxyAddon(FakeEngine(google=branch == "google"), notifier=rec)
    f = _proxy_flow(method="GET" if branch == "google" else "POST",
                    host="www.google.com" if branch == "google" else "chatgpt.com")
    ref[0] = f
    asyncio.run(addon.request(f))
    assert f.response.status_code == 403
    assert rec.got == [(d, 403)]                    # the 403 was already on the flow


@pytest.mark.parametrize("kind", ["pass", "rewrite"])
def test_passed_and_redacted_requests_do_not_notify(kind, monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from votal_device_agent import proxy
    out = _outcome(kind, _d(source="proxy", action="allow" if kind == "pass" else "redact"))
    out.new_body = b"{}"
    monkeypatch.setattr(proxy, "screen_upload", lambda *a, **k: None)
    monkeypatch.setattr(proxy, "screen_http", lambda *a, **k: out)
    rec = Recorder()
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=rec).request(_proxy_flow()))
    assert rec.got == []


def test_a_websocket_block_notifies_after_the_socket_is_closed(monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    import types
    from votal_device_agent import proxy
    d = _d(source="proxy", host="chatgpt.com")
    monkeypatch.setattr(proxy, "screen_ws_message", lambda *a, **k: d)

    class Msg:
        from_client, content, dropped = True, b"{}", False

        def drop(self):
            self.dropped = True

    class Flow:
        killed = False
        response = None

        def __init__(self):
            self.websocket = types.SimpleNamespace(messages=[Msg()], close_code=None,
                                                   close_reason=None)
            self.request = types.SimpleNamespace(pretty_host="chatgpt.com", path="/ws")

        def kill(self):
            self.killed = True
    f = Flow()
    rec = Recorder([f])
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=rec).websocket_message(f))
    assert f.websocket.messages[0].dropped and f.websocket.close_code == proxy.POLICY_CLOSE_CODE
    assert rec.got == [(d, "killed")]


def test_a_broken_notifier_changes_nothing(monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from votal_device_agent import proxy
    monkeypatch.setattr(proxy, "screen_upload", lambda *a, **k: _outcome("block", _d()))
    f = _proxy_flow()
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=Recorder(raise_=True)).request(f))
    assert f.response.status_code == 403


def test_a_hung_sender_does_not_delay_the_response(monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from votal_device_agent import proxy
    gate = threading.Event()

    class Hung:
        def send(self, title, body):
            gate.wait(10)
            return "shown"
    n = Notifier(policy=dict, count=lambda k: None, sender=Hung(), env={})
    try:
        for i in range(3):
            monkeypatch.setattr(proxy, "screen_upload",
                                lambda *a, i=i, **k: _outcome("block", _d(sha=f"{i:064d}")))
            f = _proxy_flow()
            t0 = time.monotonic()
            asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=n).request(f))
            assert f.response.status_code == 403 and time.monotonic() - t0 < 0.5
    finally:
        gate.set()
        n.stop()


def test_no_notifier_is_the_old_behaviour(monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from votal_device_agent import proxy
    monkeypatch.setattr(proxy, "screen_upload", lambda *a, **k: _outcome("block", _d()))
    f = _proxy_flow()
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine()).request(f))
    assert f.response.status_code == 403


def test_a_real_blocked_upload_reaches_the_notifier():
    """End to end inside the agent: the file screening engine blocks a PAN
    upload to Claude and the notifier gets an upload title and Shield's reason."""
    pytest.importorskip("mitmproxy")
    import asyncio
    from tests.test_device_agent_file_screening import BLOCK_REASON, PAN_TEXT, _engine, _flow
    from tests.test_device_agent_uploads import CLAUDE_HEADERS, CLAUDE_PATH, _claude_body
    from votal_device_agent.proxy import DeviceProxyAddon
    e, _ = _engine()
    sender = FakeSender()
    n = Notifier(policy=lambda: e.policy, count=e._count, sender=sender, env={},
                 start_thread=False)
    f = _flow("POST", "claude.ai", CLAUDE_PATH, CLAUDE_HEADERS,
              _claude_body(PAN_TEXT, "Aadhaar of Ravi.txt", "text/plain"))
    asyncio.run(DeviceProxyAddon(e, notifier=n).request(f))
    n.drain()
    assert f.response.status_code == 403
    [(title, body)] = sender.sent
    assert title == "Votal: upload to Claude blocked"
    assert BLOCK_REASON in body and "Aadhaar" not in body and "Ravi" not in body
    assert e.counters["notify_shown"] == 1


# ── task 3: the agent creates it with the proxy and stops it ─────────


def test_the_agent_hands_the_proxy_a_notifier_reading_the_live_policy(tmp_path, monkeypatch):
    import sys
    import types
    from tests.test_device_capture_check import _agent
    seen = {}

    class FakeProxy:
        def __init__(self, engine, **kw):
            seen.update(kw)

        def start(self):
            return 47824

        def stop(self):
            seen["stopped"] = True
    monkeypatch.setitem(sys.modules, "votal_device_agent.proxy",
                        types.SimpleNamespace(LocalProxy=FakeProxy))
    monkeypatch.setattr(notify, "default_sender", lambda: FakeSender())
    agent = _agent(tmp_path)
    assert agent.notifier is None                   # no proxy, no thread
    assert agent._start_proxy() == 47824
    n = seen["notifier"]
    assert n is agent.notifier and isinstance(n.sender, FakeSender)
    agent.engine.policy = {**agent.engine.policy, "block_notifications": "off"}
    assert n._setting() == "off"                    # a new bundle applies at once
    agent._start_proxy()                            # a proxy restart keeps the same notifier
    assert seen["notifier"] is n
    agent.stop()
    assert n._stopped.is_set()
