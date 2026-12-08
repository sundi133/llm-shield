"""Task 1 of docs/specs/device-agent-file-screening.md: a laptop's device key
may call POST /guardrails/file, at most SHIELD_DEVICE_FILE_PER_MIN times a
minute, and the audit row keeps only what the tenant's capture setting allows
(the name, size, verdict and SHA-256 of the bytes always; extracted text only
with excerpts or the full prompt on). Every other caller is unchanged."""
from __future__ import annotations

import hashlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.dlp.devices import DEVICE_PATHS

DEVICE_KEY = "vdk_" + "f" * 43
OTHER_DEVICE_KEY = "vdk_" + "g" * 43
TENANT_KEY = "tenant-test-key"
# 500 characters of "extracted text" holding a test PAN, so a stored excerpt is
# easy to spot and its length easy to check.
FILE_TEXT = ("PAN ABCDE1234F belongs to the account holder. " * 12)[:500]
FILE_BYTES = FILE_TEXT.encode()
REASON = "Contains a PAN: 'PAN ABCDE1234F'"


def test_the_file_route_is_a_device_path():
    assert ("POST", "/guardrails/file") in DEVICE_PATHS


@pytest.mark.parametrize("path", ["/guardrails/output", "/classify", "/classify_output",
                                  "/v1/chat/completions", "/v1/shield/tool/check"])
def test_the_rest_of_the_guard_path_stays_closed(path):
    assert ("POST", path) not in DEVICE_PATHS


# ── through the real middleware ──────────────────────────────────────


@pytest.fixture(scope="module")
def full_app():
    from core.app import create_app
    return TestClient(create_app())


def _scope_refused(resp) -> bool:
    try:
        return resp.status_code == 403 and resp.json().get("error") == "device_key_scope"
    except ValueError:
        return False


def test_middleware_lets_a_device_key_reach_the_file_guardrail(full_app):
    resp = full_app.post("/guardrails/file", files={"file": ("a.txt", b"hello", "text/plain")},
                         headers={"X-API-Key": DEVICE_KEY})
    assert not _scope_refused(resp)


def test_middleware_refusal_names_the_file_route(full_app):
    resp = full_app.post("/guardrails/output", json={"message": "hello"},
                         headers={"X-API-Key": DEVICE_KEY})
    assert _scope_refused(resp)
    assert "/guardrails/file" in resp.json()["detail"]


# ── the route ────────────────────────────────────────────────────────


@pytest.fixture
def client(monkeypatch):
    """The classify router with the pipeline stubbed to block, the audit
    entries captured instead of written, and the rate limiter in memory."""
    import api.routes_classify as rc
    import storage.audit_log as audit_log_mod
    import storage.rate_limiter as rl

    entries = []

    async def capture(self, entry):
        entries.append(entry)
    monkeypatch.setattr(audit_log_mod.AuditLogger, "log", capture)

    async def blocked(message, context, start):
        return {"safe": False, "action": "block", "inference_time_ms": 5,
                "guardrail_results": [
                    {"guardrail": "regex_pattern", "passed": False, "action": "block",
                     "message": REASON},
                    {"guardrail": "toxicity", "passed": True, "action": "pass",
                     "message": "fine"}]}
    monkeypatch.setattr(rc, "_classify_with_defaults", blocked)
    monkeypatch.setattr("storage.tenant_store.resolve_request_tenant_id",
                        lambda req: "bankco", raising=False)
    monkeypatch.setattr("storage.guardrail_metrics.record_results_batch_bg",
                        lambda *a, **k: None)
    monkeypatch.setattr(rl, "_get_redis", lambda: None)
    rl._memory_minute.clear()
    rl._memory_day.clear()

    app = FastAPI()

    @app.middleware("http")
    async def fake_tenant(request, call_next):
        request.state.tenant_id = "bankco"
        request.state.tenant_config = None
        return await call_next(request)

    app.include_router(rc.router)
    c = TestClient(app)
    c.entries = entries
    yield c
    rl._memory_minute.clear()
    rl._memory_day.clear()


def _post(client, key, name="statement.txt", data=FILE_BYTES, **headers):
    return client.post("/guardrails/file", files={"file": (name, data, "text/plain")},
                       headers={"X-API-Key": key, **headers})


def test_device_upload_is_stored_without_its_text(client):
    resp = _post(client, DEVICE_KEY, **{"X-Shield-Source": "device-agent", "X-Device-Id": "dev_1"})
    assert resp.status_code == 200
    entry = client.entries[-1]
    assert entry["input_text"] == "file:statement.txt"
    meta = entry["metadata"]
    assert meta["device_prompt"] == {
        "input_sha256": hashlib.sha256(FILE_BYTES).hexdigest(),
        "input_len": len(FILE_BYTES), "capture": "hash", "source": "device-agent"}
    # A guardrail's explanation can quote the file: names and actions only.
    assert meta["block_reason"] == "regex_pattern"
    assert all(g["message"] == "" for g in meta["input_guardrails"])
    assert meta["blocked"] is True and meta["device_id"] == "dev_1"
    assert meta["file"]["name"] == "statement.txt" and meta["file"]["size"] == len(FILE_BYTES)
    assert "ABCDE1234F" not in str(entry)
    # The laptop still gets the full answer: only what is stored changes.
    body = resp.json()
    assert body["action"] == "block"
    assert body["guardrail_results"][0]["message"] == REASON


def test_device_excerpt_keeps_200_characters(client):
    assert _post(client, DEVICE_KEY, **{"X-Shield-Capture": "excerpt"}).status_code == 200
    entry = client.entries[-1]
    assert entry["input_text"] == "file:statement.txt: " + FILE_TEXT[:200]
    assert entry["metadata"]["device_prompt"]["capture"] == "excerpt"
    assert entry["metadata"]["block_reason"] == REASON


def test_device_full_capture_keeps_what_other_callers_keep(client):
    assert _post(client, DEVICE_KEY, **{"X-Shield-Capture": "full"}).status_code == 200
    entry = client.entries[-1]
    assert entry["input_text"] == "file:statement.txt: " + FILE_TEXT[:400]


def test_unknown_capture_value_is_hash(client):
    assert _post(client, DEVICE_KEY, **{"X-Shield-Capture": "everything"}).status_code == 200
    assert client.entries[-1]["input_text"] == "file:statement.txt"


def test_a_tenant_key_upload_is_unchanged(client):
    assert _post(client, TENANT_KEY).status_code == 200
    entry = client.entries[-1]
    assert entry["input_text"] == "file:statement.txt: " + FILE_TEXT[:400]
    assert "device_prompt" not in entry["metadata"]
    assert entry["metadata"]["block_reason"] == REASON
    assert entry["metadata"]["input_guardrails"][0]["message"] == REASON


# ── the per-device-key cap ───────────────────────────────────────────


def test_a_device_key_is_capped_per_minute(client, monkeypatch):
    monkeypatch.setenv("SHIELD_DEVICE_FILE_PER_MIN", "2")
    assert _post(client, DEVICE_KEY).status_code == 200
    assert _post(client, DEVICE_KEY).status_code == 200
    resp = _post(client, DEVICE_KEY)
    assert resp.status_code == 429
    # Refused before anything is read or recorded.
    assert len(client.entries) == 2
    # The cap is per key: another laptop of the same tenant is not affected.
    assert _post(client, OTHER_DEVICE_KEY).status_code == 200


def test_tenant_keys_are_not_capped(client, monkeypatch):
    monkeypatch.setenv("SHIELD_DEVICE_FILE_PER_MIN", "1")
    for _ in range(3):
        assert _post(client, TENANT_KEY).status_code == 200


def test_a_limiter_that_errors_never_refuses(client, monkeypatch):
    import storage.rate_limiter as rl

    def broken(*a, **k):
        raise RuntimeError("redis down")
    monkeypatch.setattr(rl, "check_and_increment", broken)
    assert _post(client, DEVICE_KEY).status_code == 200


@pytest.mark.parametrize("raw, want", [("30", 30), ("5", 5), ("0", 1), ("-4", 1), ("x", 30), ("", 30)])
def test_the_cap_setting(monkeypatch, raw, want):
    import api.routes_classify as rc
    monkeypatch.setenv("SHIELD_DEVICE_FILE_PER_MIN", raw)
    assert rc._device_file_per_min() == want
