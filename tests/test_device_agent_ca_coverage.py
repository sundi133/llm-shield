"""Task 1 of docs/specs/device-agent-google-ai-mode.md: the agent routes and
intercepts only the AI hosts its CA may sign for.

A host the policy added after the tenant root was issued is outside the
laptop's intermediate until the new MDM profile is on the Mac. Before this, the
PAC still sent it to the proxy, the proxy signed a certificate the browser
rejected, and the site failed to load. Now it goes DIRECT, uninspected, and the
agent says so in `status`, the heartbeat and agent.log."""
from __future__ import annotations

import json
import os

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_053_followups import OK, _agent
from votal_device_agent import ca
from votal_device_agent import capture_check as cc

from core.dlp import devices as dv

ROOT_HOSTS = ["chatgpt.com", "claude.ai"]


def _write_meta(ca_dir, hosts):
    os.makedirs(ca_dir, exist_ok=True)
    path = os.path.join(ca_dir, ca.META_FILE)
    with open(path, "w") as f:
        json.dump({"mode": "tenant", "hosts": hosts, "not_after": 4102444800}, f)
    st = os.stat(path)                      # a later write must look newer
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))


# ── name-constraint semantics ───────────────────────────────────────


@pytest.mark.parametrize("host, want", [
    ("chatgpt.com", True), ("ab.chatgpt.com", True), ("CHATGPT.COM.", True),
    ("notchatgpt.com", False), ("chatgpt.com.evil.io", False), ("www.google.com", False),
    ("", False)])
def test_host_in_follows_dns_name_constraints(host, want):
    assert ca.host_in(host, ROOT_HOSTS) is want


def test_permitted_reads_the_ca_metadata(tmp_path):
    assert ca.permitted(tmp_path) == ()
    _write_meta(tmp_path, ["Claude.ai", "chatgpt.com"])
    assert ca.permitted(tmp_path) == ("chatgpt.com", "claude.ai")
    (tmp_path / ca.META_FILE).write_text("not json")
    assert ca.permitted(tmp_path) == ()


# ── the agent: PAC, status, heartbeat ───────────────────────────────


def _covering(tmp_path, root_hosts, policy_hosts):
    agent = _agent(tmp_path)
    agent.engine.ai_hosts = tuple(policy_hosts)
    _write_meta(agent.ca_dir, root_hosts)
    agent.proxy_port = 47824
    return agent


def test_the_pac_sends_only_covered_hosts_to_the_proxy(tmp_path):
    agent = _covering(tmp_path, ROOT_HOSTS, ROOT_HOSTS + ["www.google.com"])
    pac = agent.pac()
    assert '"chatgpt.com"' in pac and '"claude.ai"' in pac
    assert "google" not in pac


def test_status_and_heartbeat_list_the_uncovered_hosts(tmp_path, capsys):
    agent = _covering(tmp_path, ROOT_HOSTS, ROOT_HOSTS + ["www.google.com"])
    assert agent.status()["capture"]["uncovered_hosts"] == ["www.google.com"]
    hb = agent.heartbeat_payload()
    assert hb["capture"]["uncovered_hosts"] == ["www.google.com"]
    assert "not inspecting www.google.com" in capsys.readouterr().out
    agent.heartbeat_payload()                   # said once, not every heartbeat
    assert "not inspecting" not in capsys.readouterr().out


def test_a_reissued_root_covers_the_host_again(tmp_path):
    agent = _covering(tmp_path, ROOT_HOSTS, ROOT_HOSTS + ["www.google.com"])
    assert agent.uncovered_hosts() == ["www.google.com"]
    _write_meta(agent.ca_dir, ROOT_HOSTS + ["www.google.com"])   # the next intermediate
    assert agent.uncovered_hosts() == []
    assert '"www.google.com"' in agent.pac()
    assert "uncovered_hosts" not in agent.heartbeat_payload()["capture"]


def test_every_host_covered_changes_nothing(tmp_path):
    agent = _covering(tmp_path, ROOT_HOSTS, ROOT_HOSTS)
    assert agent.uncovered_hosts() == [] and agent.covered_ai_hosts() == tuple(ROOT_HOSTS)
    assert "uncovered_hosts" not in agent.heartbeat_payload()["capture"]


def test_a_device_ca_covers_its_own_hosts(tmp_path):
    agent = _agent(tmp_path)
    hosts = ROOT_HOSTS + ["www.google.com"]
    agent.engine.ai_hosts = tuple(hosts)
    ca.ensure_ca(agent.ca_dir, hosts, device_name="dev_1")
    agent.proxy_port = 47824
    assert agent.uncovered_hosts() == []


def test_no_proxy_reports_nothing(tmp_path):
    agent = _covering(tmp_path, ROOT_HOSTS, ROOT_HOSTS + ["www.google.com"])
    agent.proxy_port = None
    assert agent.uncovered_hosts() == [] and agent.pac() is None


def test_an_older_shield_gets_the_shape_without_it():
    cur = {**OK, "since": 5, "uncovered_hosts": ["www.google.com"]}
    assert cc.legacy(cur) == {**OK, "since": 5}


# ── the proxy: an uncovered host is tunnelled, not intercepted ──────


class _Hello:
    def __init__(self, sni):
        self.sni = sni


class _HelloData:
    def __init__(self, sni):
        self.client_hello, self.ignore_connection = _Hello(sni), False


class _Engine:
    def __init__(self):
        self.notes, self.policy = [], {}

    def is_ai_host(self, host):
        return host in ("chatgpt.com", "www.google.com")

    def note(self, host, verdict, reason):
        self.notes.append((host, verdict, reason))


def _addon(now):
    proxy = pytest.importorskip("votal_device_agent.proxy")
    return proxy.DeviceProxyAddon(_Engine(), clock=lambda: now[0],
                                  covers=lambda h: ca.host_in(h, ROOT_HOSTS))


def test_an_uncovered_host_is_tunnelled_and_noted_once_an_hour():
    pytest.importorskip("mitmproxy")
    now = [1000.0]
    a = _addon(now)
    for _ in range(3):
        d = _HelloData("www.google.com")
        a.tls_clienthello(d)
        assert d.ignore_connection
    assert len(a.engine.notes) == 1 and "does not cover" in a.engine.notes[0][2]
    now[0] += 3601
    a.tls_clienthello(_HelloData("www.google.com"))
    assert len(a.engine.notes) == 2


def test_fail_mode_block_still_tunnels_an_uncovered_host():
    """A Mac whose MDM profile predates a new default host (oaiusercontent.com,
    oaistatic.com) is not an agent that is down: blocking would break ChatGPT,
    whose scripts load from oaistatic.com."""
    pytest.importorskip("mitmproxy")
    a = _addon([1000.0])
    a.engine.policy = {"fail_mode": "block"}
    a.engine.is_ai_host = lambda h: True
    d = _HelloData("cdn.oaistatic.com")
    a.tls_clienthello(d)
    assert d.ignore_connection
    assert "does not cover" in a.engine.notes[0][2]


def test_a_covered_host_is_still_intercepted():
    pytest.importorskip("mitmproxy")
    a = _addon([1000.0])
    d = _HelloData("chatgpt.com")
    a.tls_clienthello(d)
    assert not d.ignore_connection and a.engine.notes == []


# ── Shield accepts the field ────────────────────────────────────────


def test_shield_keeps_uncovered_hosts():
    got = dv._capture_state({**OK, "uncovered_hosts": ["WWW.Google.com", "chatgpt.com"]})
    assert got["uncovered_hosts"] == ["chatgpt.com", "www.google.com"]


@pytest.mark.parametrize("bad", ["www.google.com", [1, None], ["not a host!"], ["-x.com"], [],
                                 ["a" * 300 + ".com"]])
def test_bad_uncovered_hosts_are_dropped_not_refused(bad):
    got = dv._capture_state({**OK, "uncovered_hosts": bad})
    assert "uncovered_hosts" not in got and got["state"] == "ok"


def test_at_most_50_uncovered_hosts_are_kept():
    got = dv._capture_state({**OK, "uncovered_hosts": [f"h{i}.example.com" for i in range(80)]})
    assert len(got["uncovered_hosts"]) == 50


def test_other_unknown_capture_fields_are_still_refused():
    with pytest.raises(dv.DeviceError):
        dv._capture_state({**OK, "pinned": []})
