"""Microsoft 365 Copilot Chat moved to copilot.cloud.microsoft (seen 2026-12-23).

A prompt typed there was not screened: the browser extension never ran on that
host (fixed in extension 1.11.1, tested in examples/browser-extension/test/
sites.test.js). Covered here: the server names the site "Copilot" on the
Telemetry dashboard and in download notices, and the Copilot SignalR turn
reader accepts the host when a tenant lists it in ai_hosts.

Deliberately NOT a default AI host: where the web app sends its turns is not
measured yet (they may go to substrate.office.com, the m365_copilot switch),
and a new default host makes every Mac kit reissue its root.
"""
from __future__ import annotations

from tests.test_icap_extract import signalr_turn

from core.ai_download import SITE_NAMES
from core.dlp import device_policy
from icap.config import DEFAULT_AI_HOSTS as ICAP_HOSTS
from icap.extract import PROVIDER_COPILOT, extract
from storage.guardrail_metrics import _destination_label

HOST = "copilot.cloud.microsoft"


def test_dashboard_and_download_notices_name_it_copilot():
    assert _destination_label(HOST) == "Copilot"
    assert SITE_NAMES[HOST] == "Copilot"


def test_the_copilot_turn_is_read_on_copilot_cloud_microsoft():
    got = extract(signalr_turn("Q3 supplier price list"), host=HOST,
                  path="/m365Copilot/Chathub/abc@def")
    assert got.provider == PROVIDER_COPILOT and got.parsed is True
    assert got.last_user == "Q3 supplier price list"


def test_only_chat_paths_on_it_are_read_as_turns():
    got = extract(signalr_turn("hello"), host=HOST, path="/api/settings")
    assert got.provider != PROVIDER_COPILOT


def test_other_cloud_microsoft_hosts_are_not_read_as_copilot():
    for host in ("outlook.cloud.microsoft", "teams.cloud.microsoft", "notcopilot.cloud.microsoft.evil.example"):
        got = extract(signalr_turn("hello"), host=host, path="/chathub")
        assert got.provider != PROVIDER_COPILOT, host


def test_not_a_default_ai_host_yet():
    # Changing this means every Mac kit reissues its root: measure the web
    # app's transport first (see the module docstring).
    assert HOST not in device_policy.DEFAULT_AI_HOSTS
    assert HOST not in ICAP_HOSTS


def test_a_tenant_can_list_it_in_ai_hosts():
    p = device_policy.validate_policy({"ai_hosts": ["chatgpt.com", HOST]})
    assert HOST in p["ai_hosts"]
