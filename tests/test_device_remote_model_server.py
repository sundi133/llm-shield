"""Task 1 of docs/specs/device-remote-model.md: a laptop's device key may call
POST /guardrails/input (Shield's model for prompts its rules did not settle),
nothing else on the guard path, and what telemetry keeps of a device's prompt
is its hash and length unless the tenant turned excerpts on."""
from __future__ import annotations

import hashlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.dlp.devices import DEVICE_PATHS

DEVICE_KEY = "vdk_" + "t" * 43
TENANT_KEY = "tenant-test-key"
PROMPT = "our margin on this handbag is 62% and the supplier cost is 400 AED"
REASON = "Discloses confidential pricing: 'margin on this handbag is 62%'"


# ── the device key's reach ───────────────────────────────────────────


def test_device_paths_are_exactly_these():
    assert DEVICE_PATHS == {
        ("GET", "/v1/edge/dlp-bundle"),
        ("GET", "/v1/edge/ai-access/people"),     # docs/specs/identity-ai-access-exceptions.md
        ("POST", "/v1/devices/heartbeat"),
        ("POST", "/v1/devices/ca"),
        ("POST", "/v1/shield/runtime/events"),
        ("POST", "/v1/shield/hooks/claude-code"),
        # docs/specs/rmm-kit-codex-hooks.md, docs/specs/copilot-agent-hooks.md
        ("POST", "/v1/shield/hooks/codex"),
        ("POST", "/v1/shield/hooks/copilot"),
        ("POST", "/v1/shield/hooks/opencode"),     # docs/specs/opencode-agent-hooks.md
        ("POST", "/guardrails/input"),
        # docs/specs/device-agent-file-screening.md, task 1
        ("POST", "/guardrails/file"),
        # docs/specs/prompt-exception-always.md, tasks 3 and 5
        ("POST", "/v1/shield/exceptions"),
        ("POST", "/v1/shield/exceptions/file"),
        ("POST", "/v1/shield/exceptions/site"),     # docs/specs/ai-access-allowlist.md, task 6
        # docs/specs/redaction-exception-requests.md, task 1
        ("POST", "/v1/shield/exceptions/redaction"),
        ("GET", "/v1/shield/exceptions/redaction-allows"),
        # docs/specs/device-fleet-reassign.md, task 1
        ("GET", "/v1/devices/fleet-assignment"),
    }
    from core.dlp.devices import DEVICE_PATH_PATTERNS
    assert [(m, rx.pattern) for m, rx in DEVICE_PATH_PATTERNS] == [
        ("GET", r"^/v1/shield/exceptions/pex_[0-9a-f]{20}$")]


@pytest.mark.parametrize("path", ["/guardrails/output", "/classify",
                                  "/v1/chat/completions", "/v1/shield/tool/check"])
def test_the_rest_of_the_guard_path_stays_closed(path):
    assert ("POST", path) not in DEVICE_PATHS


@pytest.fixture(scope="module")
def full_app():
    from core.app import create_app
    return TestClient(create_app())


def _scope_refused(resp) -> bool:
    try:
        return resp.status_code == 403 and resp.json().get("error") == "device_key_scope"
    except ValueError:
        return False


def test_middleware_lets_a_device_key_reach_the_input_guardrail(full_app):
    resp = full_app.post("/guardrails/input", json={"message": "hello"},
                         headers={"X-API-Key": DEVICE_KEY})
    assert not _scope_refused(resp)


def test_middleware_still_refuses_a_device_key_on_the_output_guardrail(full_app):
    resp = full_app.post("/guardrails/output", json={"message": "hello"},
                         headers={"X-API-Key": DEVICE_KEY})
    assert _scope_refused(resp)
    assert "/guardrails/input" in resp.json()["detail"]


# ── what telemetry keeps ─────────────────────────────────────────────


@pytest.fixture
def client(monkeypatch):
    """The classify router with the pipeline stubbed to block, and the audit
    entries captured instead of written."""
    import api.routes_classify as rc
    import storage.audit_log as audit_log_mod

    entries = []

    async def capture(self, entry):
        entries.append(entry)
    monkeypatch.setattr(audit_log_mod.AuditLogger, "log", capture)

    async def blocked(message, context, start):
        return {"safe": False, "action": "block", "inference_time_ms": 5,
                "guardrail_results": [
                    {"guardrail": "custom_policy_input", "passed": False, "action": "block",
                     "message": REASON},
                    {"guardrail": "toxicity", "passed": True, "action": "pass",
                     "message": "fine"}]}
    monkeypatch.setattr(rc, "_classify_with_defaults", blocked)
    monkeypatch.setattr(rc, "_remember_block_bg", lambda *a, **k: None)
    monkeypatch.setattr("storage.tenant_store.resolve_request_tenant_id",
                        lambda req: "bankco", raising=False)
    monkeypatch.setattr("storage.guardrail_metrics.record_results_batch_bg",
                        lambda *a, **k: None)

    app = FastAPI()

    @app.middleware("http")
    async def fake_tenant(request, call_next):
        request.state.tenant_id = "bankco"
        request.state.tenant_config = None
        return await call_next(request)

    app.include_router(rc.router)
    c = TestClient(app)
    c.entries = entries
    return c


def _post(client, key, **headers):
    resp = client.post("/guardrails/input", json={"message": PROMPT},
                       headers={"X-API-Key": key, **headers})
    assert resp.status_code == 200
    return resp, client.entries[-1]


def test_device_prompt_is_stored_as_hash_and_length(client):
    resp, entry = _post(client, DEVICE_KEY, **{"X-Shield-Source": "device-agent",
                                               "X-Device-Id": "dev_1"})
    assert entry["input_text"] == ""
    meta = entry["metadata"]
    assert meta["device_prompt"] == {
        "input_sha256": hashlib.sha256(PROMPT.encode()).hexdigest(),
        "input_len": len(PROMPT), "capture": "hash", "source": "device-agent"}
    # A model's explanation can quote the prompt: names and actions only.
    assert meta["block_reason"] == "custom_policy_input"
    assert all(g["message"] == "" for g in meta["input_guardrails"])
    assert [g["guardrail"] for g in meta["input_guardrails"]] == ["custom_policy_input", "toxicity"]
    assert meta["blocked"] is True and meta["device_id"] == "dev_1"
    assert "62%" not in str(entry)
    # The laptop still gets the full answer: only what is stored changes.
    body = resp.json()
    assert body["action"] == "block"
    assert body["guardrail_results"][0]["message"] == REASON


def test_device_excerpt_keeps_200_characters_when_the_tenant_allows_it(client):
    long_prompt = PROMPT + " " + "x" * 500
    resp = client.post("/guardrails/input", json={"message": long_prompt},
                       headers={"X-API-Key": DEVICE_KEY, "X-Shield-Capture": "excerpt"})
    assert resp.status_code == 200
    entry = client.entries[-1]
    assert entry["input_text"] == long_prompt[:200]
    assert entry["metadata"]["device_prompt"]["capture"] == "excerpt"
    assert entry["metadata"]["block_reason"] == REASON


@pytest.mark.parametrize("capture", ["", "hash", "fully", "EXCERPTS", "yes"])
def test_anything_unknown_is_hash_only(client, capture):
    _resp, entry = _post(client, DEVICE_KEY, **{"X-Shield-Capture": capture})
    assert entry["input_text"] == ""
    assert entry["metadata"]["device_prompt"]["capture"] == "hash"


def test_other_callers_are_unchanged(client):
    _resp, entry = _post(client, TENANT_KEY, **{"X-Shield-Capture": "excerpt"})
    assert entry["input_text"] == PROMPT[:500]
    assert "device_prompt" not in entry["metadata"]
    assert entry["metadata"]["block_reason"] == REASON
    assert entry["metadata"]["input_guardrails"][0]["message"] == REASON


def test_no_key_is_unchanged(client):
    resp = client.post("/guardrails/input", json={"message": PROMPT})
    assert resp.status_code == 200
    assert client.entries[-1]["input_text"] == PROMPT[:500]


# ── the telemetry middleware (request body and response records) ─────


def test_scrub_hash_mode_keeps_no_text():
    from core.telemetry_middleware import _scrub_for_device
    text, body, resp = _scrub_for_device(
        "hash", PROMPT, {"message": PROMPT, "session_id": "s"},
        {"action": "block", "guardrail_results": [{"guardrail": "g", "message": REASON}]})
    assert text == "" and body["message"] == "" and body["session_id"] == "s"
    assert body["message_sha256"] == hashlib.sha256(PROMPT.encode()).hexdigest()
    assert body["message_len"] == len(PROMPT)
    assert resp["guardrail_results"] == [{"guardrail": "g"}]
    assert "62%" not in str((text, body, resp))


def test_scrub_excerpt_mode_keeps_200_characters_and_reasons():
    from core.telemetry_middleware import _scrub_for_device
    long_prompt = PROMPT + "y" * 400
    text, body, resp = _scrub_for_device(
        "excerpt", long_prompt, {"message": long_prompt},
        {"guardrail_results": [{"guardrail": "g", "message": REASON}]})
    assert text == long_prompt[:200] and body["message"] == long_prompt[:200]
    assert resp["guardrail_results"][0]["message"] == REASON


def test_telemetry_middleware_records_a_device_prompt_as_hash(monkeypatch):
    import core.telemetry_middleware as tm
    from core.telemetry_middleware import TelemetryMiddleware
    seen = {}

    async def fake_request(*args):
        seen["request"] = args
    async def fake_response(*args):
        seen["response"] = args
    monkeypatch.setattr(tm, "_record_request_async", fake_request)
    monkeypatch.setattr(tm, "_process_response_telemetry_async", fake_response)

    app = FastAPI()

    @app.post("/guardrails/input")
    async def echo(body: dict):
        return {"action": "block", "echo": body.get("message"),
                "guardrail_results": [{"guardrail": "custom_policy_input", "message": REASON}]}
    app.add_middleware(TelemetryMiddleware)
    c = TestClient(app)

    r = c.post("/guardrails/input", json={"message": PROMPT}, headers={"X-API-Key": DEVICE_KEY})
    assert r.json()["echo"] == PROMPT                  # the caller's answer is untouched
    assert "62%" not in str(seen["request"]) and "62%" not in str(seen["response"])

    r = c.post("/guardrails/input", json={"message": PROMPT}, headers={"X-API-Key": TENANT_KEY})
    assert "62%" in str(seen["request"])               # other callers unchanged
