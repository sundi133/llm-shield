"""Agent 0.7.3: a proxy restart no longer leaves the laptop without a proxy.

docs/specs/device-agent-proxy-restart.md. Found on a Mac (agent 0.7.2):
the tenant intermediate was renewed right after the service started, the
agent stopped its proxy and started a new one, but LocalProxy.stop() only
scheduled the shutdown. The new proxy lost the race for port 47824 ("Error
logged during startup, exiting..."), the failure was swallowed by the sync
loop, and AI traffic went DIRECT, uninspected, until the agent restarted.
"""
from __future__ import annotations

import socket
import sys
import types

import pytest

from tests.test_device_capture_check import _agent  # noqa: F401  (sets sys.path)
from votal_device_agent import agent as agent_mod  # noqa: E402


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 0.5).close()
        return True
    except OSError:
        return False


# ── the real proxy: stop waits, so the same port can be bound again ───

class _Engine:
    policy: dict = {}

    def is_ai_host(self, host):
        return False

    def is_blocked_host(self, host):
        return False


def test_stop_frees_the_port_for_the_next_proxy(tmp_path):
    pytest.importorskip("mitmproxy")
    from votal_device_agent.proxy import LocalProxy
    port = _free_port()
    first = LocalProxy(_Engine(), port=port, confdir=tmp_path)
    assert first.start() == port and first.alive and _listening(port)
    assert first.stop() is True and not first.alive
    # Before 0.7.3 this start raced the old listener and failed.
    second = LocalProxy(_Engine(), port=port, confdir=tmp_path)
    try:
        assert second.start() == port and second.alive and _listening(port)
    finally:
        second.stop()


def test_a_taken_port_fails_the_start_loudly(tmp_path):
    pytest.importorskip("mitmproxy")
    from votal_device_agent.proxy import LocalProxy
    port = _free_port()
    first = LocalProxy(_Engine(), port=port, confdir=tmp_path)
    first.start()
    try:
        with pytest.raises(RuntimeError):
            LocalProxy(_Engine(), port=port, confdir=tmp_path / "b").start()
    finally:
        first.stop()


# ── the agent: restart retries, heal restarts a dead proxy ───────────

class _FakeProxy:
    """Stands in for LocalProxy. `fail` is how many starts raise first."""
    plan: dict = {"fail": 0, "starts": 0, "stops": 0}

    def __init__(self, engine, **kw):
        self.alive = False

    def start(self):
        _FakeProxy.plan["starts"] += 1
        if _FakeProxy.plan["fail"] > 0:
            _FakeProxy.plan["fail"] -= 1
            raise RuntimeError("the local proxy failed to start: SystemExit(1)")
        self.alive = True
        return 47824

    def stop(self):
        _FakeProxy.plan["stops"] += 1
        self.alive = False
        return True


@pytest.fixture
def fake(monkeypatch):
    _FakeProxy.plan = {"fail": 0, "starts": 0, "stops": 0}
    monkeypatch.setitem(sys.modules, "votal_device_agent.proxy",
                        types.SimpleNamespace(LocalProxy=_FakeProxy))
    monkeypatch.setattr(agent_mod, "PROXY_RETRY_S", 0.0)
    return _FakeProxy.plan


_API = types.SimpleNamespace(server=types.SimpleNamespace(server_address=("127.0.0.1", 47823)))


def _running(tmp_path):
    agent = _agent(tmp_path, upstream_trust="bundled")
    agent.local_api = _API                 # started (heal only runs on a running agent)
    assert agent._start_proxy() == 47824
    return agent


def test_restart_retries_a_failed_start(tmp_path, fake, capsys):
    agent = _running(tmp_path)
    fake["fail"] = 2                        # the old listener still holds the port twice
    assert agent._restart_proxy("the intermediate CA was renewed") == 47824
    assert fake["stops"] == 1 and fake["starts"] == 4
    assert agent.proxy.alive and agent.proxy_port == 47824 and agent.proxy_error == ""
    assert "proxy restarted on 47824 (the intermediate CA was renewed)" in capsys.readouterr().out


def test_a_restart_that_keeps_failing_is_reported_then_healed(tmp_path, fake):
    agent = _running(tmp_path)
    fake["fail"] = agent_mod.PROXY_START_TRIES
    assert agent._restart_proxy("the intermediate CA was renewed") is None
    assert agent.proxy is None and agent.proxy_port is None
    assert "restart failed" in agent.proxy_error
    st = agent.status()["capture"]
    assert st["proxy_running"] is False and "restart failed" in st["proxy_error"]
    # The capture check, a minute later: the port is free now.
    agent.check_capture()
    assert agent.proxy.alive and agent.proxy_port == 47824 and agent.proxy_error == ""
    assert agent.status()["capture"]["proxy_running"] is True


def test_heal_restarts_a_proxy_that_ended(tmp_path, fake):
    agent = _running(tmp_path)
    agent.proxy.alive = False               # mitmproxy's thread ended on its own
    assert agent.heal_proxy() is True and agent.proxy.alive
    assert agent.heal_proxy() is False      # alive: nothing to do


def test_heal_leaves_alone_what_never_started(tmp_path, fake):
    agent = _agent(tmp_path, upstream_trust="bundled")
    agent.local_api = _API
    assert agent.heal_proxy() is False and fake["starts"] == 0     # no CA yet, no mitmproxy
    off = _agent(tmp_path / "off", capture="off")
    off.local_api, off.proxy_error = _API, "x"
    assert off.heal_proxy() is False and fake["starts"] == 0
    stopped = _running(tmp_path / "s")
    stopped.proxy.alive = False
    stopped._stop.set()                     # the agent is shutting down
    assert stopped.heal_proxy() is False


def test_ca_renewal_restarts_through_the_retrying_path(tmp_path, fake, monkeypatch):
    agent = _running(tmp_path)
    seen = []
    monkeypatch.setattr(agent, "_restart_proxy", lambda why: seen.append(why) or 47824)
    from votal_device_agent import ca
    monkeypatch.setattr(ca, "ensure_ca", lambda *a, **k: True)
    agent._ensure_ca(restart=True)          # device mode: a rotated CA
    assert seen == ["the device CA was rotated"]
