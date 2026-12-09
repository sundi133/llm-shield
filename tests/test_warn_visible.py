"""AG-40: a guardrail set to warn is shown to the person (agent 0.9.1,
extension 1.8.2). Before, Shield's {"safe": true, "action": "warn"} was
silent on both."""
from __future__ import annotations

from pathlib import Path

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_053_followups import _agent
from votal_device_agent import notify
from votal_device_agent.engine import Decision

EXT = Path(__file__).resolve().parents[1] / "examples" / "browser-extension"


def _d(**kw):
    base = dict(action="allow", verdict="monitor", enforced=True, destination="chatgpt.com",
                app="ChatGPT/1.2025", source="proxy", prompt_sha256="ab", prompt_len=9,
                mode="enforce", trust="verified")
    base.update(kw)
    return Decision(**base)


class _Shield:
    def __init__(self, ans):
        self.ans = ans

    def judge(self, text, **kw):
        return dict(self.ans)


def _engine(tmp_path, ans):
    agent = _agent(tmp_path)
    e = agent.engine
    e.policy = {**e.policy, "mode": "enforce", "model": "shield"}
    e.uses_shield = lambda: True
    e.shield = _Shield(ans)
    return e


WARN = {"action": "warn", "guardrails": ["toxicity"], "reason": "Toxic language", "ms": 3}


def test_shield_warn_is_sent_and_marked_warned_with_a_notice(tmp_path):
    e = _engine(tmp_path, WARN)
    d = e.check("you idiot", destination="chatgpt.com", app="browser", source="extension")
    assert d.action == "allow" and d.warned is True
    assert d.notice.startswith("Flagged by your company's AI data policy: Toxic language.")
    assert d.public()["warned"] is True
    p = _engine(tmp_path, {"action": "pass", "guardrails": [], "reason": "", "ms": 1}).check(
        "hello", destination="chatgpt.com", app="browser", source="extension")
    assert p.warned is False and p.notice == ""


def test_the_proxy_does_not_notify_what_the_extension_already_showed(tmp_path):
    e = _engine(tmp_path, WARN)
    e.check("you idiot", destination="chatgpt.com", app="browser", source="extension")
    seen = e.check("you idiot", destination="chatgpt.com", app="Mozilla/5.0", source="proxy",
                    last_user="you idiot")
    assert seen.warned and getattr(seen, "_warn_shown", False)
    assert not notify.wants("uploads", seen)
    alone = e.check("you idiot", destination="chatgpt.com", app="ChatGPT/1.2025", source="proxy",
                    last_user="you idiot")
    assert alone.warned and not getattr(alone, "_warn_shown", False)     # a desktop app: notified
    assert notify.wants("uploads", alone)


def test_notification_rules_for_warns():
    w = _d(warned=True, notice="Flagged by your company's AI data policy: Toxic language. It was sent.")
    assert notify.wants("uploads", w) and notify.wants("all", w) and not notify.wants("off", w)
    assert not notify.wants("all", _d(warned=True, enforced=False))      # monitor mode: silent
    assert not notify.wants("all", _d(warned=True, source="extension"))  # the banner shows it
    assert not notify.wants("all", _d())                                  # a plain allow
    title, body = notify.text(w)
    assert title == "Votal: message to ChatGPT flagged" and body.startswith("Flagged by")
    title, _ = notify.text(_d(warned=True, source="proxy-file", notice=""))
    assert title == "Votal: upload to ChatGPT flagged"


def test_the_extension_reads_shield_warn_as_warned():
    bg = (EXT / "background.js").read_text()
    assert bg.count('const warned = !flagged && data.action === "warn"') == 2
    content = (EXT / "content.js").read_text()
    assert "Sent, but flagged by your company's AI policy." in content
    assert "Uploaded, but flagged by your company's AI policy." in content
    assert 'if (d.warned) return { ...base, block: false, warn: true, warned: true };' in (
        EXT / "agent_client.js").read_text()
