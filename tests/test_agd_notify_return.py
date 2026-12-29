"""Spec agd-one-controller-return-alerts, task 2 (B): a caught agent that comes
back after a quiet spell is news again.

Pins: a Likely AI agent quiet for return_after_s then active is queued once,
labelled "Came back after N h", with quiet_s; a shorter gap queues nothing;
at most MAX_RETURNS a day; return_after_s 0 and SHIELD_AGD_NOTIFY_RETURN=off
silence it; a session that is no longer caught is not told; a bare-number
mark from before reads fine; settings validate; the item carries no address
or client string; the portal offers the control.
"""
import json

import pytest

from core.agent_detection import indicators as ind, notify as nt, sitekeys, stream, traps, worker
from storage import tenant_store as ts
from tests.test_agent_detection_worker import SCRIPT, SWIFT, A, _e

SLACK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnopQ2k7"
H = 3600.0


@pytest.fixture
def mem(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv(nt.KILL_ENV, raising=False)
    monkeypatch.delenv(nt.RETURN_ENV, raising=False)
    for m in (stream, sitekeys, traps, ind, nt, worker):
        m._reset_memory_for_tests()
    yield worker.MemoryStore()
    for m in (stream, sitekeys, traps, ind, nt, worker):
        m._reset_memory_for_tests()


@pytest.fixture
def sent(mem, monkeypatch):
    calls = []

    def fake(name):
        async def send(tenant, st, d):
            calls.append((name, d))
        return send
    monkeypatch.setattr(nt, "SENDERS", {n: fake(n) for n in nt.CHANNELS})
    return calls


def _on(**extra):
    return nt.save("acme", {"enabled": True, "channels": {"slack": {"url": SLACK}}, **extra}, who="admin")


def _agent(ts0):
    stream.append("acme", _e("load", device=SWIFT, automation={"webdriver": True}, req={"ts": ts0}))
    stream.append("acme", _e("submit", t=4000, interaction=SCRIPT, req={"ts": ts0 + 3.5}))


def _again(ts0):
    stream.append("acme", _e("submit", t=6000, interaction=SCRIPT, req={"ts": ts0}))


def _slack(sent):
    return [d for n, d in sent if n == "slack"]


def test_a_caught_agent_back_after_an_hour_is_told_again(mem, sent):
    _on()
    _agent(1000.0)
    assert worker.process_tenant(mem, "acme", now=1010.0)["notified"] == 1
    _again(1003.5 + 9 * H)
    out = worker.process_tenant(mem, "acme", now=1010.0 + 9 * H)
    assert out["notified"] == 1
    item = _slack(sent)[-1]["items"][0]
    assert item["id"] == A and item["returned"] is True and item["quiet_s"] == round(9 * H)
    assert item["label"] == "Came back after 9 h: Likely AI agent"
    blob = json.dumps(item)
    assert "net_hash" not in blob and "Mozilla" not in blob and "n1" not in blob


def test_a_shorter_gap_is_not_news(mem, sent):
    _on()
    _agent(1000.0)
    worker.process_tenant(mem, "acme", now=1010.0)
    _again(1003.5 + 0.5 * H)
    assert worker.process_tenant(mem, "acme", now=1010.0 + 0.5 * H)["notified"] == 0


def test_the_gap_is_a_setting(mem, sent):
    _on(return_after_s=1800)
    _agent(1000.0)
    worker.process_tenant(mem, "acme", now=1010.0)
    _again(1003.5 + 0.6 * H)
    assert worker.process_tenant(mem, "acme", now=1010.0 + 0.6 * H)["notified"] == 1
    assert _slack(sent)[-1]["items"][0]["label"].startswith("Came back after 36 min")


def test_at_most_six_returns_a_day(mem, sent):
    _on(digest_s=60)
    _agent(1000.0)
    worker.process_tenant(mem, "acme", now=1010.0)
    told, t = 0, 1003.5
    for _ in range(8):
        t += 1.5 * H
        _again(t)
        told += worker.process_tenant(mem, "acme", now=t + 5)["notified"]
    assert told == nt.MAX_RETURNS


@pytest.mark.parametrize("how", ["setting", "env"])
def test_returns_can_be_turned_off(mem, sent, monkeypatch, how):
    if how == "env":
        monkeypatch.setenv(nt.RETURN_ENV, "off")
        _on()
    else:
        _on(return_after_s=0)
    _agent(1000.0)
    worker.process_tenant(mem, "acme", now=1010.0)
    _again(1003.5 + 9 * H)
    assert worker.process_tenant(mem, "acme", now=1010.0 + 9 * H)["notified"] == 0


def test_a_session_no_longer_caught_is_not_told(mem):
    st = _on()
    sess = {"shs": A, "verdict": {"band": "human_like", "signals": {}}}
    assert nt.consider("acme", st, sess, "human_like", 5000.0, before_last=1000.0, first_new=4999.0) is None


def test_a_bare_rank_from_before_reads_fine(mem):
    st = _on()
    nt._mem["agd:acme:ntf:" + A] = ("2", 10 ** 12)
    assert nt._seen("acme", "ntf:" + A, 1.0) == {"r": 2, "last": 0.0, "n": 0}
    sess = {"shs": A, "verdict": {"band": "clear_agent", "signals": {}, "score": 0.85}}
    assert nt.consider("acme", st, sess, "clear_agent", 9000.0, before_last=1000.0, first_new=8000.0) == "clear_agent"
    assert nt._seen("acme", "ntf:" + A, 9000.0)["n"] == 1


def test_fleet_marks_still_work(mem):
    st = _on()
    assert nt.consider_fleet("acme", st, {"id": "fl_1", "size": 10}, 100.0) is True
    assert nt.consider_fleet("acme", st, {"id": "fl_1", "size": 10}, 200.0) is False


@pytest.mark.parametrize("bad", [-1, 1, 599, 86_401, True, "3600", 3600.5])
def test_return_after_s_is_validated(mem, bad):
    with pytest.raises(ValueError, match="return_after_s"):
        nt.apply_update(nt.default_settings(), {"return_after_s": bad})


def test_defaults_and_stored_values(mem):
    assert nt.default_settings()["return_after_s"] == 3600
    assert _on(return_after_s=0)["return_after_s"] == 0
    assert nt.load("acme")["return_after_s"] == 0


def test_the_portal_offers_the_control():
    js = open("static/agent-detection-ui.js").read()
    assert 'data-ad="nt-return"' in js and "return_after_s: Number($('nt-return').value)" in js
    assert "SHIELD_AGD_NOTIFY_RETURN=off" in js
