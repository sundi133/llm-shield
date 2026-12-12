"""Agent 0.9.0: observe mode for unknown AI discovery
(docs/specs/unknown-ai-sites.md, task 4)."""
from __future__ import annotations

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_053_followups import _agent
from votal_device_agent import observe as ob
from votal_device_agent.pac import render
from votal_device_agent.trust import Trust

COMMON = ["google.com", "microsoft.com", "office.com"]


# ── the tally ───────────────────────────────────────────────────────────────

def test_only_uncommon_public_names_are_counted():
    t = ob.Tally(COMMON, ["corp-intranet.example"])
    for h in ["www.google.com", "outlook.office.com", "10.1.2.3", "[::1]", "printer.local",
              "fileserver", "wiki.corp-intranet.example", "", "newaichat.example", "NewAIChat.example.",
              "app.tinywriter.io"]:
        t.see(h)
    assert t.take() == [{"d": "newaichat.example", "n": 2}, {"d": "app.tinywriter.io", "n": 1}]


def test_hourly_report_top_500_and_bounded():
    now = [0.0]
    t = ob.Tally((), (), clock=lambda: now[0])
    for i in range(ob.MAX_TRACKED + 10):
        t.see(f"site{i}.example")
    assert t.dropped == 10
    assert not t.due()
    now[0] = ob.REPORT_EVERY_S
    assert t.due()
    report = t.take()
    assert len(report) == ob.MAX_REPORT and not t.due() and t.take() == []


def test_a_failed_report_is_counted_again():
    t = ob.Tally()
    t.see("newaichat.example")
    report = t.take()
    t.put_back(report)
    t.see("newaichat.example")
    assert t.take() == [{"d": "newaichat.example", "n": 2}]


def test_settings_need_enabled_true():
    assert ob.settings({}) is None and ob.settings({"unknown_ai": {"enabled": "yes"}}) is None
    assert ob.settings({"unknown_ai": {"enabled": True}}) == {"enabled": True}


# ── the PAC ─────────────────────────────────────────────────────────────────

def test_the_observe_pac_sends_other_https_sites_with_direct_fallback():
    pac = render(["chatgpt.com"], 47824, fail_open=False, observe=True)
    assert 'return "PROXY 127.0.0.1:47824";' in pac                     # AI hosts as before
    assert '"PROXY 127.0.0.1:47824; DIRECT"' in pac                     # everything else, never breaking
    assert 'url.substring(0, 6) != "https:"' in pac and "isPlainHostName(host)" in pac
    assert "192\\.168" in pac


def test_without_observe_the_pac_is_unchanged():
    pac = render(["chatgpt.com"], 47824, fail_open=True)
    assert pac.rstrip().endswith('return "DIRECT";\n}') and "Observe mode" not in pac


# ── the proxy: count the name, never decrypt ────────────────────────────────

class _Hello:
    def __init__(self, sni):
        self.sni = sni


class _HelloData:
    def __init__(self, sni):
        self.client_hello, self.ignore_connection = _Hello(sni), False


class _Req:
    def __init__(self, host):
        self.pretty_host = host


class _Flow:
    def __init__(self, host):
        self.request, self.response = _Req(host), None


class _Engine:
    def __init__(self, tally):
        self.notes, self.policy, self.observe_tally = [], {}, tally

    def is_ai_host(self, host):
        return host == "chatgpt.com"

    def is_blocked_host(self, host):
        return host == "blocked.example"

    def note(self, *a):
        self.notes.append(a)


def test_a_non_ai_host_is_counted_and_tunnelled_without_a_certificate():
    proxy = pytest.importorskip("votal_device_agent.proxy")
    pytest.importorskip("mitmproxy")
    tally = ob.Tally()
    a = proxy.DeviceProxyAddon(_Engine(tally), clock=lambda: 1000.0)
    flow = _Flow("newaichat.example")
    a.http_connect(flow)
    assert flow.response is None                         # the tunnel is opened as asked
    hello = _HelloData("newaichat.example")
    a.tls_clienthello(hello)
    assert hello.ignore_connection is True               # passthrough: nothing minted, nothing read
    a.http_connect(_Flow("chatgpt.com"))                 # AI hosts are not counted
    a.http_connect(_Flow("blocked.example"))             # refused, not counted
    assert tally.take() == [{"d": "newaichat.example", "n": 1}]


def test_without_observe_nothing_is_counted():
    proxy = pytest.importorskip("votal_device_agent.proxy")
    pytest.importorskip("mitmproxy")
    a = proxy.DeviceProxyAddon(_Engine(None), clock=lambda: 1000.0)
    a.http_connect(_Flow("newaichat.example"))           # no tally: no error, nothing kept


# ── the agent ───────────────────────────────────────────────────────────────

def _observe(agent, status="verified", **section):
    policy = {**agent.engine.policy, "unknown_ai": {"enabled": True, "common_domains": COMMON,
                                                     "exclude_domains": [], **section}}
    agent.engine.set_trust(Trust(status, policy, "", {"bundle_version": 7}))


def test_the_agent_turns_observe_on_from_a_trusted_bundle(tmp_path):
    agent = _agent(tmp_path)
    assert agent.observe_tally() is None
    _observe(agent)
    assert agent.observe_tally() is agent.engine.observe_tally is not None
    agent.proxy_port = 47824
    assert "PROXY 127.0.0.1:47824; DIRECT" in agent.pac()
    _observe(agent, status="fallback")
    assert agent.observe_tally() is None and agent.engine.observe_tally is None


def test_the_heartbeat_carries_domains_seen_once_an_hour(tmp_path):
    agent = _agent(tmp_path)
    _observe(agent)
    tally = agent.observe_tally()
    tally.see("newaichat.example")
    tally.see("www.google.com")
    assert "domains_seen" not in agent.heartbeat_payload()           # not an hour yet
    tally._last_report -= ob.REPORT_EVERY_S
    assert agent.heartbeat_payload()["domains_seen"] == [{"d": "newaichat.example", "n": 1}]
    assert "domains_seen" not in agent.heartbeat_payload()


def test_shield_puts_the_section_in_the_bundle_only_when_on(monkeypatch):
    import api.routes_device_dlp as rdd
    from core.discovery import unknown_ai as ua
    monkeypatch.setattr(rdd, "_load", lambda t: ({"mode": "monitor"}, {}))
    import api.routes_edge as re_
    monkeypatch.setattr(re_, "_build_bundle", lambda t: {"rules": [], "blocklists": [], "version": 1})
    monkeypatch.setattr(ua, "settings_for", lambda t: None)
    assert "unknown_ai" not in rdd.bundle_policy("t1", "default")
    on = ua.normalize_settings({"enabled": True, "exclude_domains": ["corp.example"]})
    monkeypatch.setattr(ua, "settings_for", lambda t: on)
    sec = rdd.bundle_policy("t1", "default")["unknown_ai"]
    assert sec["enabled"] is True and sec["exclude_domains"] == ["corp.example"]
    assert "google.com" in sec["common_domains"]
    monkeypatch.setattr(ua, "settings_for", lambda t: {**on, "sources": {**on["sources"], "device_agent": False}})
    assert "unknown_ai" not in rdd.bundle_policy("t1", "default")
