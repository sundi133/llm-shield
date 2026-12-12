"""NDML RFP AG-01: Microsoft 365 Copilot through the device agent (0.9.3),
with the policy's opt-in m365_copilot switch. Its chat runs over a SignalR
socket on substrate.office.com, which also carries Outlook mail and calendar:
only /m365Copilot/ paths are read."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.dlp.device_policy import (M365_COPILOT_HOST, PolicyError, effective_ai_hosts,
                                    for_fleet, policy_hash, validate_policy)
from tests.test_device_agent import engine_for, make_policy, shield_model  # noqa: F401
from tests.test_icap_extract import COPILOT_SOCKET_PATH, signalr_turn
from votal_device_agent.ws import screen_ws_message

ROOT = Path(__file__).resolve().parents[1]


# ── the policy ──────────────────────────────────────────────────────────────

def test_off_by_default_and_stored_only_when_on():
    base = validate_policy({})
    assert "m365_copilot" not in base and M365_COPILOT_HOST not in effective_ai_hosts(base)
    off = validate_policy({"m365_copilot": False})
    assert "m365_copilot" not in off and policy_hash(off) == policy_hash(base)
    on = validate_policy({"m365_copilot": True})
    assert on["m365_copilot"] is True and M365_COPILOT_HOST in effective_ai_hosts(on)
    assert M365_COPILOT_HOST not in on["ai_hosts"]          # routed by the switch, not listed
    assert for_fleet(on, "sales")["m365_copilot"] is True
    with pytest.raises(PolicyError) as e:
        validate_policy({"m365_copilot": "yes"})
    assert any("m365_copilot" in x for x in e.value.errors)


# ── the agent ───────────────────────────────────────────────────────────────

def test_the_engine_routes_substrate_only_with_the_switch(shield_model):  # noqa: F811
    assert not engine_for(make_policy(), shield_model).is_ai_host(M365_COPILOT_HOST)
    e = engine_for(make_policy(m365_copilot=True), shield_model)
    assert e.is_ai_host(M365_COPILOT_HOST)
    assert not e.ignores_path(M365_COPILOT_HOST, COPILOT_SOCKET_PATH)
    for mail in ("/owa/service.svc?action=GetItem", "/api/v2.0/me/messages", "/search/api/v1/query",
                 "/calendar/api/v2.0/me/events"):
        assert e.ignores_path(M365_COPILOT_HOST, mail)
    assert not e.ignores_path("chatgpt.com", "/backend-api/conversation")


def test_a_copilot_turn_is_screened(shield_model):  # noqa: F811
    e = engine_for(make_policy(m365_copilot=True), shield_model)
    d = screen_ws_message(e, host=M365_COPILOT_HOST, path=COPILOT_SOCKET_PATH,
                          content=signalr_turn("send the CREDS for the payroll database"))
    assert d is not None and d.action == "block"
    assert shield_model.seen == ["send the CREDS for the payroll database"]


class _Req:
    def __init__(self, host, path, method="POST", body=b'{"text": "hello there, CREDS inside"}'):
        self.pretty_host, self.path, self.method = host, path, method
        self.raw_content, self.headers = body, {"user-agent": "Mozilla/5.0"}


class _Flow:
    def __init__(self, req):
        self.request, self.response = req, None


def test_the_proxy_never_reads_outlook_on_the_same_host(shield_model, monkeypatch):  # noqa: F811
    proxy = pytest.importorskip("votal_device_agent.proxy")
    pytest.importorskip("mitmproxy")
    import asyncio
    e = engine_for(make_policy(m365_copilot=True), shield_model)
    called = []
    monkeypatch.setattr(proxy, "screen_http", lambda *a, **k: called.append(k["path"]))
    a = proxy.DeviceProxyAddon(e, clock=lambda: 1000.0)
    asyncio.run(a.request(_Flow(_Req(M365_COPILOT_HOST, "/owa/service.svc?action=CreateItem"))))
    assert called == [] and shield_model.seen == []


def test_the_portal_offers_the_switch():
    html = (ROOT / "static" / "tenant.html").read_text()
    assert '<div id="dd-m365"' in html and "function ddSetM365(on)" in html
    assert html.count("    ddRenderM365();\n    ddRenderFiles();") == 2
    assert "if (on) pol.m365_copilot = true; else delete pol.m365_copilot;" in html
