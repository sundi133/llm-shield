"""Microsoft 365 Copilot Chat moved to copilot.cloud.microsoft (seen 2026-12-23).

A prompt typed there was not screened. Two gaps, both closed:

1. The browser extension never ran on that host, then ran but missed its span
   composer (extension 1.11.1 / 1.11.2; examples/browser-extension/test/
   sites.test.js).
2. With the device agent installed, the extension asks the agent, and the agent
   answers "not an AI host: passed through untouched" for any host outside the
   policy's ai_hosts, without asking Shield and without a log line. So the host
   is now a default AI host, and a saved policy listing either Copilot host
   brings it along (HOST_ALIASES, server and agent), the way copilot.com was
   added in agent 0.7.1.

A Mac whose tenant root predates the host must not renew its intermediate in a
loop for it (the 0.7.5 incident): covered at the end.
"""
from __future__ import annotations

import time

from tests.test_device_agent import FakeShieldModel, engine_for, make_policy
from tests.test_device_ca_renew_loop import _installed
from tests.test_device_ca import master  # noqa: F401  (fixture)
from tests.test_icap_extract import signalr_turn

from core.ai_download import SITE_NAMES
from core.dlp import device_policy
from core.dlp.device_policy import effective_ai_hosts, validate_policy
from icap.config import DEFAULT_AI_HOSTS as ICAP_HOSTS, IcapConfig
from icap.extract import PROVIDER_COPILOT, extract
from storage.guardrail_metrics import _destination_label
from votal_device_agent import ca as vca
from votal_device_agent import engine as agent_engine
from votal_device_agent.notify import service_name
from votal_device_agent.trust import DEFAULT_AI_HOSTS as AGENT_HOSTS

HOST = "copilot.cloud.microsoft"
SAVED_OLD = ["chatgpt.com", "copilot.microsoft.com"]   # saved before copilot.com
SAVED = ["chatgpt.com", "copilot.microsoft.com", "copilot.com"]   # saved before this move


# ── names and the turn reader ──────────────────────────────────────────────

def test_dashboard_downloads_and_notifications_name_it_copilot():
    assert _destination_label(HOST) == "Copilot"
    assert SITE_NAMES[HOST] == "Copilot"
    assert service_name(HOST) == "Copilot"


def test_the_copilot_turn_is_read_on_copilot_cloud_microsoft():
    got = extract(signalr_turn("Q3 supplier price list"), host=HOST,
                  path="/m365Copilot/Chathub/abc@def")
    assert got.provider == PROVIDER_COPILOT and got.parsed is True
    assert got.last_user == "Q3 supplier price list"


def test_only_chat_paths_on_it_are_read_as_turns():
    got = extract(signalr_turn("hello"), host=HOST, path="/api/settings")
    assert got.provider != PROVIDER_COPILOT


def test_other_cloud_microsoft_hosts_are_not_copilot():
    for host in ("outlook.cloud.microsoft", "teams.cloud.microsoft", "m365.cloud.microsoft"):
        got = extract(signalr_turn("hello"), host=host, path="/chathub")
        assert got.provider != PROVIDER_COPILOT, host
        assert not agent_engine_for([HOST]).is_ai_host(host), host


# ── a default AI host everywhere ───────────────────────────────────────────

def test_a_default_ai_host_on_server_icap_and_agent():
    for hosts in (device_policy.DEFAULT_AI_HOSTS, ICAP_HOSTS, AGENT_HOSTS):
        assert HOST in hosts
    assert HOST in validate_policy({})["ai_hosts"]
    assert IcapConfig().is_ai_host(HOST)


def test_no_wildcard_over_cloud_microsoft():
    # Outlook, Teams and Office live on cloud.microsoft too: never the parent.
    for hosts in (device_policy.DEFAULT_AI_HOSTS, ICAP_HOSTS, AGENT_HOSTS):
        assert "cloud.microsoft" not in hosts


def test_swg_decrypts_it_beside_copilot_com():
    for f, n in (("deploy/swg/squid.conf", 1), ("deploy/swg/squid.public.conf", 2)):
        text = open(f).read()
        assert text.count(".copilot.com .copilot.cloud.microsoft ") == n, f


# ── saved policies (server) ────────────────────────────────────────────────

def test_server_saved_policy_with_a_copilot_host_covers_the_new_one():
    for saved in (SAVED, SAVED_OLD):
        p = validate_policy({"ai_hosts": saved})
        assert p["ai_hosts"] == sorted(saved)            # stored list untouched
        assert HOST in effective_ai_hosts(p), saved


def test_server_alias_only_follows_a_copilot_host():
    p = validate_policy({"ai_hosts": ["chatgpt.com", "claude.ai"]})
    assert HOST not in effective_ai_hosts(p)


def test_server_and_agent_aliases_agree():
    assert agent_engine.HOST_ALIASES == device_policy.HOST_ALIASES


# ── saved policies (agent) ─────────────────────────────────────────────────

def agent_engine_for(hosts, fake=None):
    return engine_for(make_policy(ai_hosts=list(hosts)), fake or FakeShieldModel())


def test_agent_with_a_saved_copilot_host_screens_the_new_one():
    for saved in (SAVED, SAVED_OLD):
        eng = agent_engine_for(saved)
        assert eng.is_ai_host(HOST), saved
        assert eng.is_ai_host("www." + HOST), saved


def test_agent_without_a_copilot_host_leaves_it_alone():
    eng = agent_engine_for(["chatgpt.com"])
    assert not eng.is_ai_host(HOST)


def test_the_extensions_check_is_screened_not_passed_through():
    """The bug: the extension's check for this host came back allow with
    'not an AI host' and Shield was never asked."""
    fake = FakeShieldModel()
    eng = agent_engine_for(SAVED, fake)
    d = eng.check("hello", HOST, source="extension")
    assert d.reason != "not an AI host: passed through untouched"
    assert fake.seen, "Shield was never asked"


# ── Macs whose root predates the host ──────────────────────────────────────

def test_a_mac_root_without_the_host_does_not_renew_in_a_loop(tmp_path, master):  # noqa: F811
    old_root = ["chatgpt.com", "claude.ai", "copilot.microsoft.com", "copilot.com"]
    _installed(tmp_path, old_root, old_root)
    hosts = list(agent_engine_for(SAVED).ai_hosts)
    assert HOST in hosts
    assert vca.status(tmp_path, hosts, time.time()) == "ok"


def test_a_root_that_lists_the_host_renews_once_for_it(tmp_path, master):  # noqa: F811
    old = ["chatgpt.com", "copilot.com"]
    _installed(tmp_path, old + [HOST], old)
    assert vca.status(tmp_path, old + [HOST], time.time()) == "renew"
