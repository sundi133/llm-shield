"""Agent detection notifications, task 2 (docs/specs/agent-detection-notifications.md):
the worker queues what it detects and sends the digest at the end of the
tenant's cycle.

A tenant without notifications costs one settings read and nothing else. It
fires in watch mode. A notifier failure never stops scoring or moves the
cursor wrongly. Active fleets are told once.
"""

import pytest

from api.routes_webhooks import VALID_EVENTS
from core.agent_detection import fleets as fleets_mod, indicators as ind, notify as nt, sitekeys, stream, traps, worker
from storage import tenant_store as ts
from tests.test_agent_detection_worker import GPU, PERSON, SCRIPT, SWIFT, A, B, _e

SLACK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnopQ2k7"


@pytest.fixture
def mem(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv(nt.KILL_ENV, raising=False)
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
            calls.append((name, tenant, d))
        return send
    monkeypatch.setattr(nt, "SENDERS", {n: fake(n) for n in nt.CHANNELS})
    return calls


def _agent_and_person():
    stream.append("acme", _e("load", device=SWIFT, automation={"webdriver": True}))
    stream.append("acme", _e("submit", t=4000, interaction=SCRIPT, req={"ts": 1003.5}))
    stream.append("acme", _e("load", shs=B, device=GPU))
    stream.append("acme", _e("submit", shs=B, t=30_000, interaction=PERSON, req={"ts": 1029.5}))


def _on():
    return nt.save("acme", {"enabled": True, "channels": {"slack": {"url": SLACK}}}, who="admin")


def test_off_costs_nothing_and_sends_nothing(mem, sent):
    _agent_and_person()
    out = worker.process_tenant(mem, "acme", now=1010.0)
    assert out["clear_agent"] == 1 and out["notified"] == 0
    assert sent == []
    assert ind.get_json("acme", "notify_state", None) is None              # nothing written


def test_a_likely_agent_is_one_digest_in_watch_mode(mem, sent):
    _on()
    assert "enforce" not in ind.settings("acme")["modes"].values()           # watch mode
    _agent_and_person()
    out = worker.process_tenant(mem, "acme", now=1010.0)
    assert out["notified"] == 1
    assert sorted(n for n, _, _ in sent) == ["slack", "webhook"]
    d = sent[0][2]
    assert d["count"] == 1 and d["items"][0]["id"] == A and d["items"][0]["label"] == "Likely AI agent"
    assert all(i["id"] != B for i in d["items"])                              # the person is not told

    stream.append("acme", _e("submit", t=6000, interaction=SCRIPT, req={"ts": 1040.0}))
    out = worker.process_tenant(mem, "acme", now=1400.0)
    assert out["entries"] == 1 and out["notified"] == 0 and len(sent) == 2    # same news, not again


def test_a_quiet_cycle_writes_no_state(mem, sent):
    _on()
    worker.process_tenant(mem, "acme", now=1010.0)
    assert ind.get_json("acme", "notify_state", None) is None


def test_a_notifier_failure_never_stops_scoring(mem, sent, monkeypatch):
    _on()

    def boom(*a, **kw):
        raise RuntimeError("redis went away")
    monkeypatch.setattr(nt, "consider", boom)
    monkeypatch.setattr(nt, "flush", boom)
    _agent_and_person()
    out = worker.process_tenant(mem, "acme", now=1010.0)
    assert out["entries"] == 4 and out["clear_agent"] == 1 and out["notified"] == 0
    assert worker.process_tenant(mem, "acme", now=1020.0)["entries"] == 0     # cursor moved on


def test_unreadable_settings_never_stop_scoring(mem, monkeypatch):
    monkeypatch.setattr(nt, "load", lambda t: (_ for _ in ()).throw(RuntimeError("bad")))
    _agent_and_person()
    assert worker.process_tenant(mem, "acme", now=1010.0)["clear_agent"] == 1


def test_kill_switch(mem, sent, monkeypatch):
    _on()
    monkeypatch.setenv(nt.KILL_ENV, "off")
    _agent_and_person()
    out = worker.process_tenant(mem, "acme", now=1010.0)
    assert out["notified"] == 0 and sent == [] and nt.queue_len("acme", 1010.0) == 0


def test_active_fleets_are_told_once(mem, sent, monkeypatch):
    _on()
    fleet = {"id": "fl_0123456789ab", "size": 3, "networks": 2, "members": [A, B, "c" * 24], "traits": {},
             "first_seen": 9990.0, "last_seen": 9995.0, "clients": [], "devices": [], "pages": {"/signup": 3}}
    old = {**fleet, "id": "fl_old", "last_seen": 1.0}                          # went quiet long ago
    monkeypatch.setattr(fleets_mod, "find_fleets", lambda sessions: [fleet, old])
    worker.process_tenant(mem, "acme", now=10_000.0)
    d = sent[0][2]
    assert [i["id"] for i in d["items"]] == ["fl_0123456789ab"] and d["fleets"] == 1
    assert d["items"][0]["why"] == ["3 sessions run by one controller"]
    worker._last_fleet_run.clear()
    worker.process_tenant(mem, "acme", now=10_400.0)
    assert len(sent) == 2                                                     # not again


def test_the_event_can_be_subscribed():
    assert "agent_detection.detected" in VALID_EVENTS
