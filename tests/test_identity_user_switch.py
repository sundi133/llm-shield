"""A user switch reaches Shield within seconds (docs/specs/identity-policy-layers.md,
task 6, agent 0.12.0): Shield picks a laptop's identity policy by the console
user its last heartbeat named, so the agent sends a heartbeat on a change
instead of waiting for the 300 s sync."""
from __future__ import annotations

import json

import pytest

from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_agent_exceptions import scripted  # noqa: F401  (fixture)
from tests.test_device_user_telemetry import ASMITH, JDOE, FakeImpl, _agent
from votal_device_agent import agent as agent_mod


@pytest.fixture
def beats(monkeypatch):
    """The `users.console.key` of every heartbeat sent, in order."""
    from votal_device_agent import sync as vsync
    got: list = []
    real = vsync.heartbeat

    def spy(cfg, creds, payload, store, http=None, hints=None):
        status = real(cfg, creds, payload, store, http=http, hints=hints)
        got.append(((payload.get("users") or {}).get("console") or {}).get("key"))
        return status
    monkeypatch.setattr(vsync, "heartbeat", spy)
    return got


def _seen(shield, agent) -> dict:
    """What Shield holds for the laptop (the guard path reads this)."""
    from core.identity_guard import _hget, k_seen
    raw = _hget(k_seen(shield.tenant_id), agent.creds.device_id)
    return json.loads(raw) if raw else {}


def test_the_version_is_0_12_0_or_later():
    """The early heartbeat on a user switch ships from 0.12.0; kits pin the
    agent's own version."""
    from core.dlp import kits
    from votal_device_agent._version import __version__
    assert tuple(int(x) for x in __version__.split(".")) >= (0, 12, 0)
    assert __version__ == kits.DEFAULT_AGENT_VERSION


def test_a_switch_sends_a_heartbeat_with_the_new_user(tmp_path, shield, scripted, beats):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    agent._user_beat_at = -1e9                      # past the rate limit
    n = len(beats)
    impl.who = ASMITH
    agent.refresh_identity()
    assert beats[n:] == [ASMITH["key"]]
    assert (_seen(shield, agent).get("console_user") or {}).get("key") == ASMITH["key"]


def test_no_change_sends_nothing(tmp_path, shield, scripted, beats):
    agent = _agent(tmp_path, shield, FakeImpl(JDOE))
    agent._user_beat_at = -1e9
    n = len(beats)
    for _ in range(5):
        agent.refresh_identity()
    assert beats[n:] == []


def test_a_sign_out_is_reported_too(tmp_path, shield, scripted, beats):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    agent._user_beat_at = -1e9
    n = len(beats)
    impl.who = None
    agent.refresh_identity()
    assert beats[n:] == [None]


def test_at_most_one_early_heartbeat_per_10_s_and_the_last_user_wins(tmp_path, shield, scripted,
                                                                      beats, monkeypatch):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    t = [1000.0]
    monkeypatch.setattr(agent_mod.time, "monotonic", lambda: t[0])
    agent._user_beat_at = 0.0
    n = len(beats)
    impl.who = ASMITH
    agent.refresh_identity()                        # sent
    impl.who = JDOE
    t[0] += 3
    agent.refresh_identity()                        # held: 3 s since the last one
    assert beats[n:] == [ASMITH["key"]]
    t[0] += 7
    agent.refresh_identity()                        # 10 s: the held change goes now
    assert beats[n:] == [ASMITH["key"], JDOE["key"]]


def test_a_failed_heartbeat_is_retried_on_the_next_refresh(tmp_path, shield, scripted, beats,
                                                           monkeypatch):
    from votal_device_agent import sync as vsync
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    agent._user_beat_at = -1e9
    spy = vsync.heartbeat
    monkeypatch.setattr(vsync, "heartbeat", lambda *a, **k: 0)     # offline
    impl.who = ASMITH
    agent.refresh_identity()
    assert agent._beat_user == JDOE["key"]          # Shield still has the old user
    monkeypatch.setattr(vsync, "heartbeat", spy)
    agent._user_beat_at = -1e9
    n = len(beats)
    agent.refresh_identity()
    assert beats[n:] == [ASMITH["key"]] and agent._beat_user == ASMITH["key"]


def test_switched_off_never_sends_an_early_heartbeat(tmp_path, shield, scripted, beats):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl, capture_user=False)
    agent._user_beat_at = -1e9
    n = len(beats)
    impl.who = ASMITH
    agent.refresh_identity()
    assert beats[n:] == []


def test_before_the_first_heartbeat_the_sync_sends_it(tmp_path):
    from votal_device_agent.agent import Agent
    a = Agent.__new__(Agent)
    a.creds, a.revoked, a._beat_user, a._user_beat_at = object(), False, agent_mod._NOT_SENT, 0.0
    a.identity = None
    a.send_heartbeat = lambda *_: pytest.fail("no early heartbeat before the first one")
    assert a.beat_if_user_changed(now=1e9) is False


def test_an_exception_never_leaves_the_identity_loop(tmp_path, shield, scripted, monkeypatch):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    agent._user_beat_at = -1e9

    def boom():
        raise OSError("no network")
    monkeypatch.setattr(agent, "send_heartbeat", boom)
    impl.who = ASMITH
    agent.refresh_identity()                        # no exception
    assert agent.identity.current()["key"] == ASMITH["key"]


def test_the_console_key_helper():
    k = agent_mod._console_key
    assert k({"users": {"console": {"key": "sid:S-1-5-21-1"}}}) == "sid:S-1-5-21-1"
    for p in ({}, {"users": None}, {"users": {"console": None}}, {"users": "x"}):
        assert k(p) is None
