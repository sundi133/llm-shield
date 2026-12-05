"""Agent 0.7.6: no CA renewal for a host the tenant root cannot cover.

docs/specs/device-agent-ca-renew-loop.md. Found on a Mac (bankco, agent
0.7.5): the policy listed copilot.com, the tenant root did not, and the agent
renewed its intermediate and restarted its proxy every 5 minutes (341 times),
because Shield constrains every intermediate to the hosts the root lists.
"""
import json
import time
import uuid
from unittest.mock import patch

import pytest

from tests.test_device_agent import LAPTOP, SK, pub  # noqa: F401  (fixtures below)
from tests.test_device_agent import shield, shield_app, shield_model  # noqa: F401
from tests.test_device_ca import MASTER, ROOT_URL, _issue, master  # noqa: F401
from votal_device_agent import ca as vca


def _tenant():
    return "acme-" + uuid.uuid4().hex[:6]


def _installed(tmp_path, root_hosts, policy_hosts):
    """A laptop CA whose root lists root_hosts and whose intermediate was
    issued for policy_hosts (Shield keeps the ones the root lists)."""
    from core.dlp import device_ca
    tenant = _tenant()
    device_ca.issue_root(tenant, root_hosts)
    out = _issue(tenant, "dev_1", vca.csr_pem(tmp_path, "dev_1"), policy_hosts)
    vca.install_intermediate(tmp_path, out["certificate_pem"], out["root_pem"])
    return out


def _meta(tmp_path):
    return json.loads((tmp_path / vca.META_FILE).read_text())


def test_the_roots_hosts_are_kept_with_the_intermediate(tmp_path):
    _installed(tmp_path, ["chatgpt.com", "claude.ai", "grok.com"], ["chatgpt.com", "claude.ai"])
    m = _meta(tmp_path)
    assert m["hosts"] == ["chatgpt.com", "claude.ai"]
    assert m["root_hosts"] == ["chatgpt.com", "claude.ai", "grok.com"]


def test_a_host_outside_the_root_does_not_renew(tmp_path):
    _installed(tmp_path, ["chatgpt.com", "claude.ai"], ["chatgpt.com", "claude.ai"])
    now = time.time()
    assert vca.status(tmp_path, ["chatgpt.com", "claude.ai", "copilot.com"], now) == "ok"


def test_a_host_the_root_permits_renews(tmp_path):
    _installed(tmp_path, ["chatgpt.com", "claude.ai", "grok.com"], ["chatgpt.com", "claude.ai"])
    now = time.time()
    assert vca.status(tmp_path, ["chatgpt.com", "GROK.com"], now) == "renew"
    assert vca.status(tmp_path, ["chatgpt.com", "grok.com", "copilot.com"], now) == "renew"
    assert vca.status(tmp_path, ["chatgpt.com", "copilot.com"], now) == "ok"


def test_expiry_still_renews_whatever_the_coverage(tmp_path):
    _installed(tmp_path, ["chatgpt.com"], ["chatgpt.com"])
    now = time.time()
    assert vca.status(tmp_path, ["chatgpt.com", "copilot.com"], now + 1.5 * 86400) == "renew"
    assert vca.status(tmp_path, ["chatgpt.com", "copilot.com"], now + 8 * 86400) == "expired"


def test_a_subdomain_of_a_root_host_is_not_permitted(tmp_path):
    """Exact names, as Shield issues: microsoft.com in the root does not give
    an intermediate copilot.microsoft.com, so renewing for it would loop."""
    _installed(tmp_path, ["chatgpt.com", "microsoft.com"], ["chatgpt.com"])
    assert vca.status(tmp_path, ["chatgpt.com", "copilot.microsoft.com"], time.time()) == "ok"


def test_metadata_from_0_7_5_renews_once_then_stops(tmp_path):
    out = _installed(tmp_path, ["chatgpt.com"], ["chatgpt.com"])
    m = _meta(tmp_path)
    del m["root_hosts"]                                   # written by 0.7.5 or earlier
    (tmp_path / vca.META_FILE).write_text(json.dumps(m))
    now = time.time()
    assert vca.status(tmp_path, ["chatgpt.com", "copilot.com"], now) == "renew"
    vca.install_intermediate(tmp_path, out["certificate_pem"], out["root_pem"])
    assert vca.status(tmp_path, ["chatgpt.com", "copilot.com"], now) == "ok"


def test_an_unconstrained_root_keeps_the_old_rule():
    assert vca._renewal_covers({"root_hosts": None}, ["copilot.com"]) is True
    assert vca._renewal_covers({"root_hosts": []}, ["copilot.com"]) is False


# ── the agent against Shield ──────────────────────────────────────────

NEW = "newai.example"            # added to the policy after the root was issued

def _tenant_agent(tmp_path, shield, shield_model):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    shield.put("/v1/tenant/me/dlp-policy", json={"fleet_modes": {"sales": "enforce"}})
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / "agent"), ca_mode="tenant", capture="proxy")
    agent = Agent(cfg, http=shield.http, shield_http=shield_model)
    agent.enroll_if_needed(token, LAPTOP)
    agent.sync_once()
    return agent


def test_a_policy_host_outside_the_root_does_not_loop(tmp_path, shield, shield_model):
    agent = _tenant_agent(tmp_path, shield, shield_model)
    root = shield.get(ROOT_URL).json()
    hosts = sorted(set(root["hosts"]) | {NEW})
    shield.put("/v1/tenant/me/dlp-policy", json={"ai_hosts": hosts})   # the root is not reissued
    restarts = []
    agent.proxy, agent.proxy_port = object(), 47824   # running: a renewal would restart it
    agent._restart_proxy = lambda why: restarts.append(why) or 47824
    calls = []
    real = agent._ensure_tenant_ca.__func__

    def counting(self, restart):
        changed = real(self, restart)
        calls.append(changed)
        return changed

    with patch.object(type(agent), "_ensure_tenant_ca", counting):
        before = vca.not_after(agent.ca_dir)
        agent.sync_once()
        agent.sync_once()
    assert NEW in agent.engine.ai_hosts
    assert calls and not any(calls) and restarts == []         # checked, never renewed or restarted
    assert vca.not_after(agent.ca_dir) == before
    assert NEW in agent.uncovered_hosts()             # still reported


def test_a_reissued_root_is_picked_up_by_the_daily_renewal(tmp_path, shield, shield_model):
    agent = _tenant_agent(tmp_path, shield, shield_model)
    root = shield.get(ROOT_URL).json()
    hosts = sorted(set(root["hosts"]) | {NEW})
    shield.put("/v1/tenant/me/dlp-policy", json={"ai_hosts": hosts})
    agent.sync_once()
    assert NEW not in vca.permitted(agent.ca_dir)
    new_root = shield.post(ROOT_URL + "/reissue").json()
    agent.sync_once()                                            # not due yet
    assert NEW not in vca.permitted(agent.ca_dir)
    with patch("time.time", return_value=time.time() + 1.5 * 86400):
        agent.sync_once()                                        # the daily renewal
    assert NEW in vca.permitted(agent.ca_dir)
    assert (agent.ca_dir / vca.CERT_FILE).read_text() == new_root["pem"]
    assert NEW in json.loads((agent.ca_dir / vca.META_FILE).read_text())["root_hosts"]
