"""Consumer Copilot moved from copilot.microsoft.com to copilot.com (the old
host 301s to the new one, seen 2026-12-03). Neither is a suffix of the other,
so every host list that named only the old one stopped screening Copilot.

Covered here: the default AI hosts (agent, server, ICAP), the Copilot turn
reader, block-notification names, and saved policies whose ai_hosts predate
the move (the old host now brings the new one, on the server and the agent).
The Squid ACLs are held to DEFAULT_AI_HOSTS by tests/test_icap_deploy.py."""
from __future__ import annotations

from tests.test_device_agent import FakeShieldModel, engine_for, make_policy
from tests.test_icap_extract import signalr_turn

from core.dlp import device_policy
from core.dlp.device_policy import effective_ai_hosts, validate_policy
from icap.config import DEFAULT_AI_HOSTS as ICAP_HOSTS, IcapConfig
from icap.extract import PROVIDER_COPILOT, extract
from votal_device_agent import engine as agent_engine
from votal_device_agent.notify import service_name
from votal_device_agent.trust import DEFAULT_AI_HOSTS as AGENT_HOSTS

OLD, NEW = "copilot.microsoft.com", "copilot.com"
SAVED = ["chatgpt.com", OLD]       # a tenant list saved before the move


def test_defaults_screen_both_copilot_hosts():
    for hosts in (ICAP_HOSTS, AGENT_HOSTS, device_policy.DEFAULT_AI_HOSTS):
        assert OLD in hosts and NEW in hosts
    assert IcapConfig().is_ai_host(NEW) and IcapConfig().is_ai_host("www." + NEW)
    assert NEW in validate_policy({})["ai_hosts"]


def test_the_copilot_turn_is_read_on_copilot_com():
    got = extract(signalr_turn("price list for Q3"), host=NEW, path="/c/api/chat/chathub")
    assert got.provider == PROVIDER_COPILOT and got.parsed is True
    assert got.last_user == "price list for Q3"


def test_not_claimed_on_a_lookalike_host():
    got = extract(signalr_turn("hello"), host="notcopilot.com", path="/c/api/chat/chathub")
    assert got.parsed is False


def test_block_notifications_name_it_copilot():
    assert service_name(NEW) == "Copilot"
    assert service_name("www." + NEW) == "Copilot"
    assert service_name("notcopilot.com") == "notcopilot.com"


def test_server_saved_policy_with_the_old_host_covers_the_new_one():
    p = validate_policy({"ai_hosts": SAVED})
    assert p["ai_hosts"] == sorted(SAVED)             # stored list untouched
    # Also copilot.cloud.microsoft, M365 Copilot Chat's later move
    # (tests/test_copilot_cloud_microsoft.py).
    assert effective_ai_hosts(p) == sorted(SAVED + [NEW, "copilot.cloud.microsoft"])


def test_server_alias_only_follows_the_old_host():
    p = validate_policy({"ai_hosts": ["chatgpt.com"]})
    assert NEW not in effective_ai_hosts(p)


def test_agent_and_server_aliases_match():
    assert agent_engine.HOST_ALIASES == device_policy.HOST_ALIASES


def test_agent_saved_policy_with_the_old_host_intercepts_the_new_one():
    e = engine_for(make_policy(ai_hosts=SAVED), FakeShieldModel())
    assert e.is_ai_host(NEW) and e.is_ai_host(OLD)
    assert e.ai_hosts.count(NEW) == 1


def test_agent_without_the_old_host_leaves_copilot_alone():
    e = engine_for(make_policy(ai_hosts=["chatgpt.com"]), FakeShieldModel())
    assert not e.is_ai_host(NEW)
