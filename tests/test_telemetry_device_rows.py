"""Telemetry rows from the laptop device agent say why the message is empty.

A /guardrails/input call made with a device key (vdk_...) stores only the
prompt's SHA-256 and length unless the tenant turned excerpts on
(docs/specs/device-remote-model.md section 3). The portal used to render those
rows as "(empty message)" and "unknown-agent / role unavailable", which read as
a bug. The read route now passes the device fields through and names the
laptop; the portal says "Prompt not stored (device agent, N characters)".
"""
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()
SHA = "ab" * 32


@pytest.fixture(scope="module")
def app():
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    from storage.tenant_store import _fallback_store
    from core.dlp import devices as dv
    _fallback_store.clear()
    dv.reset_memory()
    monkeypatch.setenv("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "off")
    yield
    _fallback_store.clear()
    dv.reset_memory()


def _tenant(app):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    tid = "td" + uuid.uuid4().hex[:10]
    key = "sk-td-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    return SimpleNamespace(id=tid, c=TestClient(app, headers={"X-API-Key": key}))


def _fake_chat(monkeypatch, entries):
    import api.routes_tenant_self as rts

    async def q(filters=None, limit=100, offset=0, tenant_id=None, **_):
        return list(entries)
    monkeypatch.setattr(rts.audit_logger, "query", q)


def _device_entry(tid, *, device_id="dev_0123456789abcdef", capture="hash", text=""):
    """An audit row as /guardrails/input writes it for a device-key call."""
    return {"id": "d-1", "timestamp": "2026-12-02T01:00:00Z", "agent_key": "",
            "input_text": text, "action_taken": "block", "latency_ms": 80,
            "metadata": {"kind": "agent_chat_telemetry", "tenant_id": tid, "stage": "input",
                         "device_id": device_id, "tool_calls": [],
                         "device_prompt": {"input_sha256": SHA, "input_len": 31,
                                           "capture": capture, "source": "device-agent"}}}


def _get(t, **params):
    return t.c.get("/v1/tenant/me/telemetry", params=params).json()


# ── read route ─────────────────────────────────────────────────────────────


def test_device_fields_reach_the_portal(app, monkeypatch):
    t = _tenant(app)
    _fake_chat(monkeypatch, [_device_entry(t.id)])
    row = _get(t)["entries"][0]
    assert row["device_id"] == "dev_0123456789abcdef"
    assert row["device_prompt"] == {"input_sha256": SHA, "input_len": 31,
                                    "capture": "hash", "source": "device-agent"}
    assert row["message"] == ""          # still nothing stored, nothing invented
    assert "device_hostname" not in row  # not enrolled here: the id is shown


def test_hostname_comes_from_the_device_record(app, monkeypatch):
    from core.dlp import devices as dv
    t = _tenant(app)
    dv._hset(dv._devices_key(t.id), "dev_0123456789abcdef",
             {"hostname": "build-mac-07", "key_hash": "secret-hash"})
    _fake_chat(monkeypatch, [_device_entry(t.id)])
    row = _get(t)["entries"][0]
    assert row["device_hostname"] == "build-mac-07"
    assert "secret-hash" not in str(row)


def test_hostname_lookup_failure_keeps_the_page(app, monkeypatch):
    from core.dlp import devices as dv
    t = _tenant(app)
    _fake_chat(monkeypatch, [_device_entry(t.id)])

    def boom(*a, **k):
        raise RuntimeError("store down")
    monkeypatch.setattr(dv, "records_for", boom)
    row = _get(t)["entries"][0]
    assert row["device_id"] == "dev_0123456789abcdef" and "device_hostname" not in row


def test_other_rows_are_unchanged(app, monkeypatch):
    t = _tenant(app)
    _fake_chat(monkeypatch, [{
        "id": "c-1", "timestamp": "2026-12-02T01:00:00Z", "agent_key": "chat-bot",
        "input_text": "hello", "action_taken": "pass", "latency_ms": 9,
        "metadata": {"kind": "agent_chat_telemetry", "tenant_id": t.id, "tool_calls": []}}])
    row = _get(t)["entries"][0]
    assert row["device_prompt"] is None and row["device_id"] is None
    assert row["message"] == "hello"


def test_search_finds_a_device_by_id(app, monkeypatch):
    t = _tenant(app)
    _fake_chat(monkeypatch, [_device_entry(t.id)])
    assert _get(t, q="dev_0123456789")["total"] == 1


def test_guard_path_does_not_read_device_records():
    # The lookup lives on the read route only; /guardrails/input stays I/O-free.
    src = (Path(__file__).resolve().parent.parent / "api" / "routes_classify.py").read_text()
    assert "records_for" not in src


# ── portal wiring ──────────────────────────────────────────────────────────


def _render():
    body = HTML[HTML.index("function renderTelemetryEntries("):]
    return body[:body.index("\nfunction ")]


def test_rows_and_details_use_the_device_helpers():
    render = _render()
    assert "telemetryAgentCell(entry, telemetryDevicePrompt(entry))" in render
    assert "telemetryDeviceMessageCell(entry, telemetryDevicePrompt(entry))" in render
    assert "telemetryDeviceMessageDetail(entry, telemetryDevicePrompt(entry))" in render


def test_device_wording():
    assert "Prompt not stored (device agent" in HTML
    assert "'Device agent'" in HTML or ">Device agent<" in HTML
    assert "Message (excerpt, first 200 characters)" in HTML
    assert "privacy.capture_excerpt: true" in HTML
    assert "privacy.capture_full: true" in HTML and "keeps all of it (up to 8,000 characters" in HTML
    assert "Values your DLP rules mask on the laptop stay masked" in HTML
    assert "entry.device_hostname || entry.device_id" in HTML


def test_device_detection_matches_capture_source_or_hash():
    fn = HTML[HTML.index("function telemetryDevicePrompt("):]
    fn = fn[:fn.index("\n}\n")]
    assert "dp.capture" in fn and "dp.source === 'device-agent'" in fn and "dp.input_sha256" in fn


def test_no_em_dashes_in_new_wording():
    start = HTML.index("// ── Device-agent rows")
    block = HTML[start:HTML.index("function telemetryMessagePreview(")]
    assert "—" not in block.split("\n", 1)[1]
