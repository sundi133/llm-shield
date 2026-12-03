"""Task 2 of docs/specs/device-agent-web-app-readers.md: companion hosts.

Gemini sends prompts to geminiweb-pa.clients6.google.com (measured 2026-12-03)
and copilot.microsoft.com now redirects to copilot.com. Neither is an AI host,
so the PAC sent them DIRECT and the agent never saw a prompt. A companion
follows from the host it belongs to: listed gemini.google.com means its API
host is covered too. Companions join the EFFECTIVE hosts (root, laptop CA,
kits, the agent's routing) and never the stored ai_hosts, so a policy keeps its
hash and agents before 0.6.3 see nothing new."""
from __future__ import annotations

import pytest
from cryptography import x509

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, shield)
    ROOT, engine_for, make_policy, shield, shield_app, shield_model)
from tests.test_device_ca import ROOT_URL, _csr, _device, master  # noqa: F401
from tests.test_device_agent_ca_coverage import _covering

from core.dlp import device_policy as dp
from votal_device_agent import engine as agent_engine
from votal_device_agent.blocks import block_response

GEMINI_API, COPILOT = "geminiweb-pa.clients6.google.com", "copilot.com"
POLICY_URL = "/v1/tenant/me/dlp-policy"


def test_the_agent_and_the_server_agree():
    assert agent_engine.COMPANION_HOSTS == dp.COMPANION_HOSTS


# ── the server: effective hosts ──────────────────────────────────────


def test_the_default_policy_covers_both_companions():
    hosts = dp.effective_ai_hosts(dp.validate_policy({}))
    assert GEMINI_API in hosts and COPILOT in hosts
    assert hosts == sorted(hosts)


def test_the_stored_policy_and_its_hash_do_not_change():
    p = dp.validate_policy({})
    assert GEMINI_API not in p["ai_hosts"] and COPILOT not in p["ai_hosts"]
    assert set(p) == set(dp.default_policy())
    assert dp.policy_hash(dp.validate_policy(p)) == dp.policy_hash(p)


def test_a_companion_only_follows_its_listed_parent():
    assert dp.effective_ai_hosts({"ai_hosts": ["chatgpt.com"]}) == ["chatgpt.com"]
    assert dp.effective_ai_hosts({"ai_hosts": ["gemini.google.com"]}) == [
        "gemini.google.com", GEMINI_API]
    assert dp.effective_ai_hosts({"ai_hosts": ["copilot.microsoft.com"]}) == [
        COPILOT, "copilot.microsoft.com"]


def test_only_the_exact_gemini_api_host_never_clients6():
    hosts = dp.effective_ai_hosts({"ai_hosts": ["gemini.google.com"]})
    assert "clients6.google.com" not in hosts and "google.com" not in hosts


def test_a_listed_parent_domain_brings_its_companions_without_repeating_them():
    # google.com covers gemini.google.com AND the API host: nothing to add.
    assert dp.effective_ai_hosts({"ai_hosts": ["google.com"]}) == ["google.com"]
    # microsoft.com covers copilot.microsoft.com, not copilot.com.
    assert dp.effective_ai_hosts({"ai_hosts": ["microsoft.com"]}) == [COPILOT, "microsoft.com"]


def test_a_hand_listed_companion_is_not_repeated():
    got = dp.effective_ai_hosts({"ai_hosts": ["gemini.google.com", GEMINI_API]})
    assert got.count(GEMINI_API) == 1


# ── the tenant root and each laptop's CA ─────────────────────────────


def _nc(cert):
    return {n.value for n in cert.extensions.get_extension_for_class(
        x509.NameConstraints).value.permitted_subtrees}


def test_listing_gemini_makes_the_root_stale_for_its_api_host_too(shield):
    assert shield.put(POLICY_URL, json={"ai_hosts": ["chatgpt.com"]}).status_code == 200
    shield.post(ROOT_URL + "/reissue")
    assert shield.get(ROOT_URL).json()["covers_policy"]
    assert shield.put(POLICY_URL, json={"ai_hosts": ["chatgpt.com", "gemini.google.com"]}
                      ).status_code == 200
    stale = shield.get(ROOT_URL).json()
    assert not stale["covers_policy"]
    assert sorted(stale["missing_hosts"]) == ["gemini.google.com", GEMINI_API]
    again = shield.post(ROOT_URL + "/reissue").json()
    assert GEMINI_API in again["hosts"] and shield.get(ROOT_URL).json()["covers_policy"]


def test_a_laptop_intermediate_covers_the_companions(shield):
    shield.post(ROOT_URL + "/reissue")
    body = _device(shield).post("/v1/devices/ca", json={"csr_pem": _csr()[1]}).json()
    nc = _nc(x509.load_pem_x509_certificate(body["certificate_pem"].encode()))
    assert GEMINI_API in nc and COPILOT in nc


def test_the_stored_policy_never_lists_them(shield):
    got = shield.get(POLICY_URL).json()
    hosts = got.get("policy", got)["ai_hosts"]
    assert GEMINI_API not in hosts and COPILOT not in hosts


# ── the agent ────────────────────────────────────────────────────────


def _engine(shield_model, **over):
    return engine_for(make_policy(**over), shield_model)


def test_the_agent_screens_the_companions_of_listed_hosts(shield_model):
    eng = _engine(shield_model)
    assert eng.is_ai_host(GEMINI_API) and eng.is_ai_host(COPILOT)
    assert eng.is_ai_host("www.copilot.com")
    assert not eng.is_ai_host("people-pa.clients6.google.com")   # another Google API
    assert not eng.is_ai_host("clients6.google.com")


def test_no_parent_no_companion(shield_model):
    eng = _engine(shield_model, ai_hosts=["chatgpt.com"])
    assert not eng.is_ai_host(GEMINI_API) and not eng.is_ai_host(COPILOT)


@pytest.mark.parametrize("off", ["off", "0", "false", "NO"])
def test_a_laptop_can_turn_companions_off(shield_model, monkeypatch, off):
    monkeypatch.setenv(agent_engine.COMPANION_HOSTS_ENV, off)
    eng = _engine(shield_model)
    assert not eng.is_ai_host(GEMINI_API) and not eng.is_ai_host(COPILOT)
    assert eng.is_ai_host("gemini.google.com")


def test_the_pac_routes_a_companion_only_once_the_ca_covers_it(tmp_path):
    policy_hosts = ["gemini.google.com", GEMINI_API]
    agent = _covering(tmp_path, ["gemini.google.com"], policy_hosts)
    assert agent.uncovered_hosts() == [GEMINI_API] and GEMINI_API not in agent.pac()
    agent = _covering(tmp_path / "b", policy_hosts, policy_hosts)
    assert agent.uncovered_hosts() == [] and f'"{GEMINI_API}"' in agent.pac()


def test_a_gemini_api_block_is_google_shaped():
    status, _h, body = block_response(GEMINI_API, "Blocked by policy")
    assert status == 403 and b'"PERMISSION_DENIED"' in body
