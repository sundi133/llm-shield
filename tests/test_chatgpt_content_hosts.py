"""ChatGPT (web and Desktop) uploads files to files.oaiusercontent.com and
loads its app from cdn.oaistatic.com. Both must be default AI hosts in every
list, or uploads go around the device agent, the ICAP adapter and the SWG."""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)

REPO = Path(__file__).resolve().parent.parent
HOSTS = ("oaiusercontent.com", "oaistatic.com")


def _acl_block(conf: str, start: str) -> str:
    """The text of one (backslash-continued) acl line."""
    i = conf.index(start)
    out = []
    for line in conf[i:].splitlines():
        out.append(line)
        if not line.rstrip().endswith("\\"):
            break
    return "\n".join(out)


@pytest.mark.parametrize("host", HOSTS)
def test_device_agent_fallback_lists_it(host):
    from votal_device_agent.trust import DEFAULT_AI_HOSTS
    assert host in DEFAULT_AI_HOSTS


@pytest.mark.parametrize("host", HOSTS)
def test_server_device_policy_lists_it(host):
    from core.dlp.device_policy import DEFAULT_AI_HOSTS
    assert host in DEFAULT_AI_HOSTS


@pytest.mark.parametrize("host", HOSTS)
def test_icap_default_lists_it(host):
    from icap.config import DEFAULT_AI_HOSTS, IcapConfig
    assert host in DEFAULT_AI_HOSTS
    assert IcapConfig().is_ai_host(("files." if host == "oaiusercontent.com" else "cdn.") + host)


@pytest.mark.parametrize("host", HOSTS)
def test_squid_bumps_it(host):
    conf = (REPO / "deploy" / "swg" / "squid.conf").read_text()
    assert f".{host}" in _acl_block(conf, "acl ai_hosts ssl::server_name").split()


@pytest.mark.parametrize("host", HOSTS)
def test_public_proxy_allows_connect_to_it_and_bumps_it(host):
    conf = (REPO / "deploy" / "swg" / "squid.public.conf").read_text()
    assert f".{host}" in _acl_block(conf, "acl ai_dst dstdomain").split()
    assert f".{host}" in _acl_block(conf, "acl ai_hosts ssl::server_name").split()
