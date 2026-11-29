"""Task 3 of docs/specs/clickhouse-telemetry.md: the existing telemetry writers
feed ClickHouse, and SHIELD_TELEMETRY_BACKEND decides whether Redis telemetry
keys are still written. Redis lookups (keys, policies) are never touched here."""

import asyncio
import hashlib
import hmac
import json
import os
import time

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core import telemetry as core_telemetry
from core.runtime_policy import events as rt_events
from storage import audit_log, clickhouse_sink as sink, decision_audit, telemetry_context, telemetry_rows

_ENV = ("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND")


class FakeRedis:
    """Records every command; enough of redis-py for the telemetry writers."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def cmd(*args, **kwargs):
            self.calls.append(name)
            return 0
        return cmd


class Captured:
    """Fake ClickHouse: the rows each table received."""

    def __init__(self):
        self.rows = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("query", "")
        table = q.split(".", 1)[1].split()[0] if q.startswith("INSERT") else ""
        for line in request.content.decode().splitlines():
            self.rows.setdefault(table, []).append(json.loads(line))
        return httpx.Response(200)


def _wait(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


@pytest.fixture
def redis(monkeypatch):
    r = FakeRedis()
    monkeypatch.setattr(decision_audit, "_get_redis", lambda: r)
    monkeypatch.setattr(audit_log, "_get_redis", lambda: r)
    return r


@pytest.fixture
def chain(monkeypatch):
    from storage import audit_chain
    seen = []
    monkeypatch.setattr(audit_chain, "enqueue", lambda scope, rec: seen.append(scope))
    return seen


def _set_mode(monkeypatch, tmp_path, mode):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    cap = Captured()
    if mode != "off":
        monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
        monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
        monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "20")
        if mode == "dual":
            monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "dual")
    sink.reset_for_tests(httpx.MockTransport(cap))
    return cap


@pytest.fixture
def mode(monkeypatch, tmp_path):
    def _m(name):
        return _set_mode(monkeypatch, tmp_path, name)
    yield _m
    sink.reset_for_tests()


def _decide(**kw):
    args = dict(tenant_id="t1", action="block", guardrail="sensitive_identifiers",
                agent_key="claude-code", tool_name="Bash", user_role="dev", session_id="s1",
                reason="card number", source_ip="10.0.0.1", metadata={"path": "x"})
    args.update(kw)
    return decision_audit.log_decision(**args)


# ------------------------------------------------------------------ mode switch: decisions

def test_off_writes_redis_exactly_as_before_and_never_queues(mode, redis, chain, monkeypatch):
    mode("off")
    monkeypatch.setattr(sink, "enqueue", lambda *a, **k: pytest.fail("enqueue called"))
    _decide()
    assert redis.calls == ["lpush", "ltrim", "lpush", "ltrim"]
    assert chain == ["decisions:t1"]


def test_dual_writes_both(mode, redis, chain):
    cap = mode("dual")
    _decide()
    assert redis.calls == ["lpush", "ltrim", "lpush", "ltrim"]
    assert _wait(lambda: cap.rows.get("decisions"))
    assert chain == ["decisions:t1"]


def test_clickhouse_mode_skips_redis_telemetry(mode, redis, chain):
    cap = mode("clickhouse")
    entry = _decide()
    assert redis.calls == []                    # no lpush/ltrim on the guard path
    assert chain == ["decisions:t1"]            # the tamper-evident chain still runs
    assert entry["action"] == "block"           # callers get the same entry back
    assert _wait(lambda: cap.rows.get("decisions"))
    row = cap.rows["decisions"][0]
    assert row["tenant_id"] == "t1" and row["agent_id"] == "claude-code"
    assert row["decision"] == "deny" and row["enforcement_status"] == "enforced"
    assert row["action_outcome"] == "prevented" and row["category"] == "pii"
    assert row["severity"] == "high" and row["confidence"] == 1.0
    assert row["action"] == "block" and row["reason"] == "card number"


def test_decision_row_built_off_the_request_thread(mode, redis, monkeypatch):
    mode("clickhouse")
    queued = []
    monkeypatch.setattr(sink, "enqueue", lambda table, row: queued.append((table, row)) or True)
    _decide()
    assert queued[0][0] == "decisions" and callable(queued[0][1])


def test_later_metadata_mutation_does_not_reach_the_row(mode, redis):
    cap = mode("clickhouse")
    meta = {"path": "x", "k": 1}
    _decide(metadata=meta)
    meta["k"] = 2
    assert _wait(lambda: cap.rows.get("decisions"))
    assert json.loads(cap.rows["decisions"][0]["metadata"])["k"] == 1


# ------------------------------------------------------------------ mode switch: request audit

def _audit_entry(text="hello world"):
    return {"agent_key": "a1", "endpoint": "/guardrails/input", "input_text": text,
            "action_taken": "block", "guardrails_triggered": ["pii_detection"], "latency_ms": 12.5,
            "metadata": {"tenant_id": "t1", "kind": "agent_chat_telemetry", "run_id": "run-1",
                         "user_role": "analyst", "policy_scope": "payments", "session_id": "s9"}}


def test_audit_off_is_unchanged(mode, redis):
    mode("off")
    audit_log.AuditLogger()._write_sync(_audit_entry())
    assert redis.calls[0] == "zadd"


def test_audit_dual_writes_both(mode, redis):
    cap = mode("dual")
    audit_log.AuditLogger()._write_sync(_audit_entry())
    assert "zadd" in redis.calls
    assert _wait(lambda: cap.rows.get("request_audit"))


def test_audit_clickhouse_mode_skips_redis(mode, redis, chain):
    cap = mode("clickhouse")
    audit_log.AuditLogger()._write_sync(_audit_entry())
    assert redis.calls == []
    assert chain == ["audit:t1"]
    assert _wait(lambda: cap.rows.get("request_audit"))
    row = cap.rows["request_audit"][0]
    assert row["source"] == "chat_proxy" and row["kind"] == "agent_chat_telemetry"
    assert row["team"] == "payments" and row["session_id"] == "s9" and row["run_id"] == "run-1"
    assert row["trace_id"] == core_telemetry._trace_id_from_run("run-1")
    assert row["guardrails_triggered"] == ["pii_detection"] and row["latency_ms"] == 12.5


def test_prompt_text_off_by_default(mode, redis):
    cap = mode("clickhouse")
    text = "x" * 2000
    audit_log.AuditLogger()._write_sync(_audit_entry(text))
    assert _wait(lambda: cap.rows.get("request_audit"))
    row = cap.rows["request_audit"][0]
    assert row["input_text"] == "" and row["input_hmac"] == "" and row["input_chars"] == 2000


def test_prompt_text_opt_in_truncated_and_hmac(mode, redis, monkeypatch):
    cap = mode("clickhouse")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_STORE_INPUT_TEXT", "1")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_INPUT_HMAC_KEY", "k3y")
    text = "y" * 900
    audit_log.AuditLogger()._write_sync(_audit_entry(text))
    assert _wait(lambda: cap.rows.get("request_audit"))
    row = cap.rows["request_audit"][0]
    assert row["input_text"] == "y" * 500
    assert row["input_hmac"] == hmac.new(b"k3y", text.encode(), hashlib.sha256).hexdigest()


def test_audit_log_passes_request_context_to_the_executor(mode, redis):
    mode("clickhouse")
    seen = []

    class Spy(audit_log.AuditLogger):
        def _write_sync(self, entry, ctx=None):
            seen.append(ctx)

    async def go():
        token = telemetry_context.bind(user_id="alice", span_id="ab" * 8)
        try:
            await Spy().log(_audit_entry())
            await asyncio.sleep(0.05)
        finally:
            telemetry_context.reset(token)
    asyncio.run(go())
    assert seen and seen[0]["user_id"] == "alice"


# ------------------------------------------------------------------ runtime events

def test_runtime_events_queued_with_session_trace(mode, redis):
    cap = mode("clickhouse")
    ev = rt_events.normalize({"source": "claude_code", "kind": "dlp", "decision": "deny",
                              "agent_id": "claude-code", "session_id": "sess-1",
                              "detail": {"verdict": "block", "user": "alice", "device_id": "mac-7",
                                         "monitor": True}})
    asyncio.run(rt_events.ingest("t1", [ev]))
    assert _wait(lambda: cap.rows.get("runtime_events") and cap.rows.get("decisions"))
    rt = cap.rows["runtime_events"][0]
    assert rt["source"] == "coding_agent_hook" and rt["kind"] == "dlp" and rt["decision"] == "deny"
    assert rt["user_id"] == "alice" and rt["device_id"] == "mac-7"
    assert rt["enforcement_status"] == "monitor"
    assert rt["trace_id"] == telemetry_rows.session_trace_id("t1", "sess-1")
    d = cap.rows["decisions"][0]
    assert d["trace_id"] == rt["trace_id"]          # the decision joins the session trace
    assert d["source"] == "coding_agent_hook" and d["user_id"] == "alice"


def test_runtime_events_not_queued_when_off(mode, redis, monkeypatch):
    mode("off")
    monkeypatch.setattr(sink, "enqueue", lambda *a, **k: pytest.fail("enqueue called"))
    ev = rt_events.normalize({"kind": "file", "decision": "allow", "detail": {"op": "read", "path": "/a"}})
    asyncio.run(rt_events.ingest("t1", [ev]))


# ------------------------------------------------------------------ envelope per source

def test_mcp_decision_policy_version_and_no_schema_confusion():
    row = telemetry_rows.decision_row({
        "tenant_id": "t1", "action": "block", "guardrail": "mcp_guard", "agent_key": "fin",
        "tool_name": "crm.lookup", "session_id": "s", "timestamp": "2026-11-29T10:20:30+00:00",
        "metadata": {"path": "mcp_gateway", "policy_version": 7, "schema_version": "tool-v3",
                     "control_plane_mode": "enforce"}})
    assert row["source"] == "mcp_gateway" and row["policy_version"] == 7
    assert "schema_version" not in row          # the tool's schema version is not the envelope's
    assert row["action_attempted"] == "tool_call" and row["resource_type"] == "tool"


def test_monitor_mode_is_flagged_not_prevented():
    for meta in ({"monitor": True}, {"control_plane_mode": "monitor"}, {"mode": "shadow"},
                 {"detail": {"monitor": True}}):
        row = telemetry_rows.decision_row({"tenant_id": "t1", "action": "block",
                                           "guardrail": "pii_detection", "metadata": meta})
        assert row["enforcement_status"] == "monitor", meta
        assert row["action_outcome"] == "flagged", meta


@pytest.mark.parametrize("action,decision,outcome", [
    ("block", "deny", "prevented"), ("pass", "allow", "allowed"), ("warn", "warn", "flagged"),
    ("redact", "redact", "modified"), ("log", "audit", "flagged"), ("weird", "", "")])
def test_action_normalization(action, decision, outcome):
    row = telemetry_rows.decision_row({"tenant_id": "t1", "action": action, "metadata": {}})
    assert (row["decision"], row["action_outcome"]) == (decision, outcome)


def test_guardrail_api_decision_carries_request_trace():
    ctx = {"traceparent": ("4bf92f3577b34da6a3ce929d0e0e4736", "b7ad6b7169203331"),
           "span_id": "00f067aa0ba902b7", "environment": "production", "user_id": "u1",
           "device_id": "d1", "source": "guardrail_api"}
    row = telemetry_rows.decision_row({"tenant_id": "t1", "action": "block",
                                       "guardrail": "adversarial", "metadata": {}}, ctx)
    assert (row["trace_id"], row["span_id"], row["parent_span_id"]) == (
        "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", "b7ad6b7169203331")
    assert row["environment"] == "production" and row["user_id"] == "u1" and row["device_id"] == "d1"
    assert row["category"] == "prompt_injection" and row["confidence"] == 0.0   # model check, no score


def test_run_id_trace_matches_core_spans():
    class State:
        run_id = "run-abc"
    row = telemetry_rows.decision_row({"tenant_id": "t1", "action": "pass", "metadata": {}},
                                      {"state": State(), "span_id": "1" * 16})
    assert row["trace_id"] == core_telemetry._trace_id_from_run("run-abc")
    assert row["parent_span_id"] == core_telemetry._root_span_id("run-abc")


def test_unknown_values_stay_empty():
    row = telemetry_rows.decision_row({"tenant_id": "t1", "action": "block",
                                       "guardrail": "brand_new_check", "metadata": None})
    for col in ("user_id", "device_id", "trace_id", "category", "severity", "environment",
                "agent_instance_id", "data_classification", "rule_id"):
        assert row[col] == "", col
    assert row["policy_id"] == "brand_new_check"


def test_runtime_severity_from_event_wins():
    row = telemetry_rows.decision_row({"tenant_id": "t1", "action": "block",
                                       "guardrail": "runtime_boundary",
                                       "metadata": {"path": "runtime_event", "severity": "critical",
                                                    "source": "osquery", "profile": "coding-agents"}})
    assert row["severity"] == "critical" and row["source"] == "os_events"
    assert row["policy_id"] == "coding-agents"


# ------------------------------------------------------------------ middleware binding

def _app():
    from core.telemetry_middleware import TelemetryMiddleware
    app = FastAPI()
    app.add_middleware(TelemetryMiddleware)

    @app.post("/v1/shield/hooks/claude-code")
    async def hook():
        return {"ctx": {k: v for k, v in telemetry_context.current().items() if k != "state"}}
    return app


def test_middleware_binds_context_when_clickhouse_configured(mode):
    mode("clickhouse")
    r = TestClient(_app()).post("/v1/shield/hooks/claude-code", json={}, headers={
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01",
        "X-Shield-User": "alice\n", "X-Device-Id": "mac-7", "X-Shield-Environment": "Production"})
    ctx = r.json()["ctx"]
    assert ctx["source"] == "coding_agent_hook" and ctx["user_id"] == "alice"
    assert ctx["device_id"] == "mac-7" and ctx["environment"] == "production"
    assert ctx["traceparent"] == ["4bf92f3577b34da6a3ce929d0e0e4736", "b7ad6b7169203331"]
    assert len(ctx["span_id"]) == 16


def test_middleware_binds_nothing_when_off(mode):
    mode("off")
    r = TestClient(_app()).post("/v1/shield/hooks/claude-code", json={},
                                headers={"X-Shield-User": "alice"})
    assert r.json()["ctx"] == {}


@pytest.mark.parametrize("tp", ["junk", "00-" + "0" * 32 + "-b7ad6b7169203331-01",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-" + "0" * 16 + "-01"])
def test_bad_traceparent_ignored(tp):
    assert telemetry_context.parse_traceparent(tp) == ("", "")


def test_environment_header_sanitized():
    assert telemetry_context.environment("prod; DROP") == ""
    assert telemetry_context.environment("Staging-2") == "staging-2"
