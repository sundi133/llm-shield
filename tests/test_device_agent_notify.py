"""Task 2 of docs/specs/device-agent-block-notifications.md: the agent's notifier.

No OS calls: a fake runner records what would run, a fake clock drives the
limits."""
from __future__ import annotations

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
    assert isinstance(notify.default_sender(), MacSender)
    monkeypatch.setattr(notify.sys, "platform", "linux")
    assert notify.default_sender() is None
