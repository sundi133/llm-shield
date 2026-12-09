"""NDML RFP AG-47: a block the browser extension asked about raises a
browser_blocked webhook (core/browser_alerts.py), in the background."""
from __future__ import annotations

import asyncio

import pytest

from core import browser_alerts as ba
from core.dlp import devices as dv


class _Req:
    def __init__(self, **headers):
        self.headers = {k.replace("_", "-"): v for k, v in headers.items()}


@pytest.fixture(autouse=True)
def _mem(monkeypatch):
    counts: dict = {}

    def incr(key, ttl):
        counts[key] = counts.get(key, 0) + 1
        return counts[key]
    monkeypatch.setattr(dv, "_incr", incr)
    monkeypatch.delenv(ba.KILL_ENV, raising=False)
    import core.feature_flags as ff
    monkeypatch.setattr(ff, "WEBHOOKS_ENABLED", True, raising=False)
    return counts


def test_only_extension_blocks_to_an_ai_site():
    ext = _Req(x_shield_destination="chatgpt.com")
    assert ba.wanted(ext.headers, True)
    assert not ba.wanted(ext.headers, False)                                   # not a block
    assert not ba.wanted(_Req().headers, True)                                 # an API caller
    assert not ba.wanted(_Req(x_shield_destination="claude.ai", x_shield_source="device-agent").headers, True)


def test_once_per_user_site_and_guardrail_per_window():
    kw = dict(kind="prompt", user="alice", device_id="lap1", destination="chatgpt.com",
              guardrails=["keyword_blocklist"])
    p = ba.payload("t1", now=1000.0, **kw)
    assert p == {"kind": "prompt", "user": "alice", "device_id": "lap1", "destination": "chatgpt.com",
                 "guardrails": ["keyword_blocklist"], "at": 1000.0, "window_s": 300,
                 "source": "browser-extension"}
    assert ba.payload("t1", now=1010.0, **kw) is None                         # same window
    assert ba.payload("t1", now=1010.0, **{**kw, "destination": "claude.ai"}) is not None
    assert ba.payload("t1", now=1010.0, **{**kw, "user": "bob"}) is not None
    assert ba.payload("t1", now=1400.0, **kw) is not None                     # next window
    f = ba.payload("t1", now=1000.0, **{**kw, "kind": "file", "guardrails": ["pii_leakage"],
                                        "file_name": "salaries.xlsx"})
    assert f["file_name"] == "salaries.xlsx" and "message" not in f


def test_the_tenant_cap_sends_one_summary(monkeypatch):
    monkeypatch.setenv("SHIELD_BROWSER_BLOCK_ALERTS_PER_MINUTE", "2")
    out = [ba.payload("t1", kind="prompt", user=f"u{i}", device_id="", destination="chatgpt.com",
                      guardrails=["x"], now=60.0) for i in range(5)]
    assert [o.get("reason") if o else None for o in out] == [None, None, "more", None, None]
    assert out[0]["user"] == "u0"


def test_schedule_runs_in_the_background_and_delivers(monkeypatch):
    sent = []

    async def dispatch(tenant, event, payload):
        sent.append((tenant, event, payload))
    import core.webhook_dispatcher as wd
    monkeypatch.setattr(wd, "dispatch_event", dispatch)

    async def main():
        req = _Req(x_shield_destination="chatgpt.com")
        assert ba.schedule(req, "t1", blocked=True, kind="prompt", user="alice", device_id="lap1",
                           guardrails=["keyword_blocklist"])
        assert sent == []                                    # nothing before the response
        assert not ba.schedule(req, "t1", blocked=False, kind="prompt", user="alice", device_id="",
                               guardrails=[])
        for _ in range(50):
            await asyncio.sleep(0.01)
            if sent:
                break
    asyncio.run(main())
    assert sent and sent[0][:2] == ("t1", "browser_blocked") and sent[0][2]["user"] == "alice"


def test_kill_switch(monkeypatch):
    monkeypatch.setenv(ba.KILL_ENV, "off")
    assert not ba.wanted({"x-shield-destination": "chatgpt.com"}, True)


def test_the_routes_call_it_and_the_event_is_offered():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    src = (root / "api" / "routes_classify.py").read_text()
    assert src.count("_ba.schedule(request, tenant_id, blocked=blocked") == 2
    from api.routes_webhooks import VALID_EVENTS
    assert "browser_blocked" in VALID_EVENTS
    assert 'value="browser_blocked"' in (root / "static" / "tenant.html").read_text()
    from core.siem_dispatcher import _event_status
    assert _event_status("browser_blocked") == "block"
