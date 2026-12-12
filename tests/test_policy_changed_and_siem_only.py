"""Two event-delivery bugs found in the NDML RFP review (2026-12-08).

1. A tenant that forwards events only to a SIEM (Splunk, Sentinel, Elastic,
   Wazuh, generic) got nothing: `dispatch_event` returned when no webhook was
   subscribed, before the SIEM fan-out. Only the SIEM test button worked.
2. `policy_changed` was offered as a webhook event, but nothing sent it.
   Policy writes now send it from the admin audit log.
"""
from __future__ import annotations

import asyncio
import pathlib
import re
import threading
from unittest.mock import AsyncMock, patch

import pytest

from core import webhook_dispatcher as wd
from storage import admin_audit

ROOT = pathlib.Path(__file__).resolve().parents[1]
SIEM_CFG = [{"type": "splunk", "url": "https://siem.example.test/hec", "token": "t", "enabled": True}]


# ── 1. SIEM without a webhook ────────────────────────────────────────────────

def test_siem_only_tenant_gets_the_event():
    siem = AsyncMock()
    with patch.object(wd, "get_webhooks_for_event", return_value=[]), \
         patch("core.siem_dispatcher.dispatch_to_siem", siem), \
         patch.object(wd, "_send_with_retry", AsyncMock(return_value=True)) as send:
        asyncio.run(wd.dispatch_event("t1", "guardrail_blocked", {"x": 1}))
    siem.assert_awaited_once()
    tenant, event = siem.await_args.args
    assert tenant == "t1"
    assert event["event_type"] == "guardrail_blocked" and event["payload"] == {"x": 1}
    send.assert_not_awaited()


def test_webhook_and_siem_both_get_the_event():
    siem = AsyncMock()
    hooks = [{"url": "https://hooks.example.test/a", "secret": "", "events": ["guardrail_blocked"]}]
    with patch.object(wd, "get_webhooks_for_event", return_value=hooks), \
         patch.object(wd, "validate_outbound_url", lambda *a, **k: None), \
         patch("core.siem_dispatcher.dispatch_to_siem", siem), \
         patch.object(wd, "_send_with_retry", AsyncMock(return_value=True)) as send:
        asyncio.run(wd.dispatch_event("t1", "guardrail_blocked", {}))
    send.assert_awaited_once()
    siem.assert_awaited_once()


def test_no_webhook_and_no_siem_sends_nothing():
    with patch.object(wd, "get_webhooks_for_event", return_value=[]), \
         patch("storage.siem_store.get_siem_configs", return_value=[]), \
         patch.object(wd, "_send_with_retry", AsyncMock()) as send:
        asyncio.run(wd.dispatch_event("t1", "guardrail_blocked", {}))
    send.assert_not_awaited()


# ── 2. policy_changed ────────────────────────────────────────────────────────

def _log(action: str, **kw):
    return admin_audit.log_admin_action(
        action=action, actor="admin@tenant", tenant_id="t1", source_ip="10.0.0.1",
        before={"secret": "whole old config"}, after={"secret": "whole new config"},
        metadata={"guardrails": ["pii_detection"]}, **kw)


def _subscribed(*, webhook=True, siem=False):
    hooks = [{"url": "https://hooks.example.test/a", "events": ["policy_changed"]}] if webhook else []
    return (patch("storage.webhook_store.get_webhooks_for_event", return_value=hooks),
            patch("storage.siem_store.get_siem_configs", return_value=SIEM_CFG if siem else []))


async def _in_loop(action: str):
    _log(action)
    await asyncio.sleep(0)            # let the scheduled task run
    await asyncio.sleep(0)


@pytest.mark.parametrize("action", ["tenant_self_update_policies", "create_custom_policy",
                                    "tenant_set_dlp_policy", "policy_scopes_rule_create"])
def test_a_policy_write_sends_policy_changed(action):
    disp = AsyncMock()
    w, s = _subscribed()
    with w, s, patch.object(wd, "dispatch_event", disp):
        asyncio.run(_in_loop(action))
    disp.assert_awaited_once()
    tenant, event_type, payload = disp.await_args.args
    assert (tenant, event_type) == ("t1", "policy_changed")
    assert payload["action"] == action and payload["actor"] == "admin@tenant"
    assert payload["metadata"] == {"guardrails": ["pii_detection"]}
    assert "before" not in payload and "after" not in payload, "configs never leave in the event"


def test_a_siem_only_tenant_also_gets_policy_changed():
    disp = AsyncMock()
    w, s = _subscribed(webhook=False, siem=True)
    with w, s, patch.object(wd, "dispatch_event", disp):
        asyncio.run(_in_loop("update_custom_policy"))
    disp.assert_awaited_once()


def test_other_admin_actions_do_not_send_it():
    disp = AsyncMock()
    w, s = _subscribed()
    with w, s, patch.object(wd, "dispatch_event", disp):
        asyncio.run(_in_loop("tenant_create_api_key"))
    disp.assert_not_awaited()


def test_nobody_subscribed_means_no_event():
    disp = AsyncMock()
    w, s = _subscribed(webhook=False, siem=False)
    with w, s, patch.object(wd, "dispatch_event", disp):
        asyncio.run(_in_loop("create_custom_policy"))
    disp.assert_not_awaited()


def test_escape_hatch_turns_it_off(monkeypatch):
    monkeypatch.setenv(admin_audit.POLICY_CHANGED_ENV, "off")
    disp = AsyncMock()
    w, s = _subscribed()
    with w, s, patch.object(wd, "dispatch_event", disp):
        asyncio.run(_in_loop("create_custom_policy"))
    disp.assert_not_awaited()


def test_sync_caller_without_a_loop_still_sends_it():
    done = threading.Event()

    async def fake(*a, **k):
        done.set()

    w, s = _subscribed()
    with w, s, patch.object(wd, "dispatch_event", fake):
        _log("delete_custom_policy")
        assert done.wait(5), "sent from a background thread"


def test_a_failing_lookup_never_breaks_the_admin_write():
    with patch("storage.webhook_store.get_webhooks_for_event", side_effect=RuntimeError("redis down")):
        entry = _log("create_custom_policy")
    assert entry["action"] == "create_custom_policy"


def test_every_policy_change_action_is_really_audited_somewhere():
    """Drift guard: an action renamed in a route would silently stop the event."""
    src = "\n".join(p.read_text(errors="ignore")
                    for d in ("api", "core") for p in (ROOT / d).rglob("*.py"))
    missing = [a for a in sorted(admin_audit.POLICY_CHANGE_ACTIONS)
               if not re.search(r'["\']' + re.escape(a) + r'["\']', src)]
    assert not missing, f"not audited anywhere: {missing}"
