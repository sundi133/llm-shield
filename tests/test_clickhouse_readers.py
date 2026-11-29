"""Task 4 of docs/specs/clickhouse-telemetry.md: the existing telemetry readers
answer from ClickHouse in "clickhouse" mode, with the same shapes, filters in
SQL, 503 when the store is down and 400 on a bad query."""

import asyncio
import json
import os
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from storage import audit_log, clickhouse_sink as sink, decision_audit, guardrail_metrics, telemetry_queries
from storage.telemetry_queries import TelemetryQueryError

_ENV = ("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND")


class FakeCH:
    """Answers SELECTs with scripted rows; records SQL and bound parameters."""

    def __init__(self):
        self.queries = []
        self.answers = []          # list of (substring in SQL, rows)
        self.status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        sql = request.content.decode()
        self.queries.append((sql, qs))
        if self.status != 200:
            return httpx.Response(self.status)
        for needle, rows in self.answers:
            if needle in sql:
                return httpx.Response(200, text="".join(json.dumps(r) + "\n" for r in rows))
        return httpx.Response(200, text="")


@pytest.fixture
def ch(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    fake = FakeCH()
    sink.reset_for_tests(httpx.MockTransport(fake))
    monkeypatch.setattr(decision_audit, "_get_redis", lambda: pytest.fail("Redis read in clickhouse mode"))
    yield fake
    sink.reset_for_tests()


def _decision_row(**kw):
    r = {"ts_text": "2026-09-01 08:00:00.250", "tenant_id": "t1", "action": "block",
         "guardrail": "pii_detection", "agent_id": "claude-code", "tool_name": "Bash",
         "user_role": "dev", "session_id": "s1", "reason": "card", "source_ip": "10.0.0.1",
         "metadata": json.dumps({"path": "x"})}
    r.update(kw)
    return r


# ------------------------------------------------------------------ decisions

def test_query_decisions_filters_in_sql_and_keeps_the_shape(ch):
    ch.answers = [("FROM decisions", [_decision_row()])]
    out = decision_audit.query_decisions(tenant_id="t1", action="block", guardrail="pii_detection",
                                         agent_key="claude-code", since="2026-08-01T00:00:00Z",
                                         limit=20, offset=40)
    assert out == [{"timestamp": "2026-09-01T08:00:00.250000+00:00", "tenant_id": "t1",
                    "action": "block", "guardrail": "pii_detection", "agent_key": "claude-code",
                    "tool_name": "Bash", "user_role": "dev", "session_id": "s1", "reason": "card",
                    "source_ip": "10.0.0.1", "metadata": {"path": "x"}}]
    assert len(ch.queries) == 1
    sql, qs = ch.queries[0]
    for frag in ("tenant_id = {tenant_id:String}", "action = {action:String}",
                 "guardrail = {guardrail:String}", "agent_id = {agent_key:String}",
                 "ts >= {since:DateTime64(3)}", "ORDER BY ts DESC"):
        assert frag in sql
    assert qs["param_tenant_id"] == "t1" and qs["param_action"] == "block"
    assert qs["param_since"] == "2026-08-01 00:00:00.000"
    assert qs["param_limit"] == "20" and qs["param_offset"] == "40"
    assert "block" not in sql and "claude-code" not in sql      # values never in SQL text


def test_old_match_is_returned(ch):
    """The defect this spec exists for: Redis fetched (offset + limit) * 4 entries
    and filtered in Python, so an old match was missed. The SQL filter has no window."""
    ch.answers = [("FROM decisions", [_decision_row(ts="2026-09-02 00:00:00.000")])]
    out = decision_audit.query_decisions(tenant_id="t1", action="block", limit=1)
    assert len(out) == 1 and "LIMIT {limit:UInt32}" in ch.queries[0][0]


def test_query_decisions_redis_mode_never_touches_clickhouse(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "dual")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    sink.reset_for_tests(httpx.MockTransport(lambda r: pytest.fail("ClickHouse read in dual mode")))
    monkeypatch.setattr(decision_audit, "_get_redis", lambda: None)
    try:
        assert decision_audit.query_decisions(tenant_id="t1") == []
    finally:
        sink.reset_for_tests()


@pytest.mark.parametrize("kw", [{"since": "yesterday"}, {"until": "2026-13-01"}, {"offset": 100_001},
                                {"tenant_id": None}, {"tenant_id": ""}])
def test_bad_decision_queries_raise_400_errors(ch, kw):
    args = {"tenant_id": "t1", **kw}
    with pytest.raises(TelemetryQueryError):
        decision_audit.query_decisions(**args)
    assert ch.queries == []


def test_store_down_raises_unavailable(ch):
    ch.status = 503
    with pytest.raises(sink.TelemetryStoreUnavailable):
        decision_audit.query_decisions(tenant_id="t1")


# ------------------------------------------------------------------ request audit

def _audit_row(**kw):
    r = {"ts_text": "2026-11-29 10:00:00.500", "ts_ms": "1764410400500", "agent_id": "a1",
         "endpoint": "/guardrails/input", "input_text": "", "action_taken": "block",
         "guardrails_triggered": ["pii_detection"], "latency_ms": 12.5,
         "metadata": json.dumps({"tenant_id": "t1", "kind": "agent_chat_telemetry"})}
    r.update(kw)
    return r


def test_audit_query_page_and_shape(ch):
    ch.answers = [("FROM request_audit", [_audit_row()])]
    out = asyncio.run(audit_log.AuditLogger().query(
        filters={"agent_key": "a1", "action_taken": "block"}, limit=50, offset=10, tenant_id="t1"))
    assert out == [{"timestamp": "2026-11-29T10:00:00.500000", "ts": 1764410400.5, "agent_key": "a1",
                    "endpoint": "/guardrails/input", "input_text": "", "action_taken": "block",
                    "guardrails_triggered": ["pii_detection"], "latency_ms": 12.5,
                    "metadata": {"tenant_id": "t1", "kind": "agent_chat_telemetry"}}]
    sql, qs = ch.queries[0]
    assert "agent_id = {agent_key:String}" in sql and "action_taken = {action_taken:String}" in sql
    assert qs["param_limit"] == "50" and qs["param_offset"] == "10"


def test_audit_query_time_range_returns_the_whole_range_like_redis(ch):
    asyncio.run(audit_log.AuditLogger().query(
        filters={"since": "2026-11-01T00:00:00Z", "until": "2026-11-29T00:00:00Z"},
        limit=1000, tenant_id="t1"))
    sql, qs = ch.queries[0]
    assert "ts >= {since:DateTime64(3)}" in sql and "ts <= {until:DateTime64(3)}" in sql
    assert qs["param_limit"] == str(audit_log._MAX_ENTRIES) and qs["param_offset"] == "0"


def test_audit_query_bad_since_is_an_error_not_open_ended(ch):
    with pytest.raises(TelemetryQueryError):
        asyncio.run(audit_log.AuditLogger().query(filters={"since": "last week"}, tenant_id="t1"))


def test_audit_query_without_tenant_is_refused(ch):
    with pytest.raises(TelemetryQueryError):
        asyncio.run(audit_log.AuditLogger().query(tenant_id=None))


def test_audit_query_runs_off_the_event_loop(ch, monkeypatch):
    seen = []
    real = asyncio.to_thread

    async def spy(fn, *a, **k):
        seen.append(fn)
        return await real(fn, *a, **k)
    monkeypatch.setattr(asyncio, "to_thread", spy)
    asyncio.run(audit_log.AuditLogger().query(tenant_id="t1"))
    asyncio.run(audit_log.AuditLogger().get_stats(tenant_id="t1"))
    assert seen == [telemetry_queries.audit, telemetry_queries.audit_stats]


def test_get_stats_is_two_aggregates(ch):
    ch.answers = [("count() AS total", [{"total": "200", "blocked": "50", "latency_sum": 2500.0}]),
                  ("ARRAY JOIN", [{"name": "pii_detection", "c": "40"}, {"name": "toxicity", "c": "10"}])]
    from datetime import datetime, timezone
    out = asyncio.run(audit_log.AuditLogger().get_stats(
        since=datetime(2026, 11, 1, tzinfo=timezone.utc), tenant_id="t1"))
    assert out == {"total_requests": 200, "block_rate": 0.25, "blocked_count": 50,
                   "top_guardrails": [{"name": "pii_detection", "count": 40},
                                      {"name": "toxicity", "count": 10}],
                   "avg_latency_ms": 12.5}
    assert len(ch.queries) == 2
    assert all(q[1]["param_since"] == "2026-11-01 00:00:00.000" for q in ch.queries)


def test_get_stats_empty(ch):
    out = asyncio.run(audit_log.AuditLogger().get_stats(tenant_id="t1"))
    assert out["total_requests"] == 0 and out["block_rate"] == 0.0 and out["top_guardrails"] == []


# ------------------------------------------------------------------ dashboard

def test_dashboard_counts_the_whole_window_from_groups(ch, monkeypatch):
    monkeypatch.setattr(guardrail_metrics, "_get_redis", lambda: None)
    monkeypatch.setattr(guardrail_metrics, "_daily_totals", lambda t, d: [])
    ch.answers = [
        ("GROUP BY action_taken", [
            {"action_taken": "block", "guardrails_triggered": ["pii_detection"], "agent_id": "a1",
             "device": "mac-1", "destination": "claude.ai", "n": "30000"},
            {"action_taken": "warn", "guardrails_triggered": ["toxicity"], "agent_id": "a2",
             "device": "", "destination": "", "n": "5"}]),
        ("ORDER BY ts DESC LIMIT 10", [
            {"ts_text": "2026-11-29 10:00:00.000", "ts_ms": "1764410400000", "agent_id": "a1",
             "device": "mac-1", "destination": "claude.ai", "guardrails_triggered": ["pii_detection"],
             "input_text": ""}]),
    ]
    out = guardrail_metrics.get_blocked_dashboard("t1", days=30)
    assert out["truncated"] is False and out["scanned"] == 30005
    assert out["summary"]["total"] == 30005 and out["summary"]["blocked"] == 30000
    assert out["summary"]["warned"] == 5
    top = {i["guardrail"]: i for i in out["top_issues"]}
    assert top["pii_detection"]["blocked"] == 30000 and top["toxicity"]["warned"] == 5
    assert out["top_users"][0] == {"agent_key": "a1", "blocked": 30000, "warned": 0}
    assert {d["device_id"] for d in out["top_devices"]} == {"mac-1", "(unknown)"}
    assert out["recent_blocked"][0]["agent_key"] == "a1"
    assert out["recent_blocked"][0]["destination"] == guardrail_metrics._destination_label("claude.ai")
    assert ch.queries[0][1]["param_days"] == "30"


def test_dashboard_redis_mode_unchanged(monkeypatch):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    sink.reset_for_tests()
    monkeypatch.setattr(guardrail_metrics, "_get_redis", lambda: None)
    out = guardrail_metrics.get_blocked_dashboard("t1", days=7)
    assert out["summary"]["total"] == 0 and out["scanned"] == 0


# ------------------------------------------------------------------ HTTP mapping

def _app():
    app = FastAPI()
    telemetry_queries.register_error_handlers(app)

    @app.get("/decisions")
    def d(since: str = ""):
        return decision_audit.query_decisions(tenant_id="t1", since=since or None)
    return app


def test_unavailable_store_is_503(ch):
    ch.status = 500
    r = TestClient(_app()).get("/decisions")
    assert r.status_code == 503 and r.json() == {"error": "telemetry_store_unavailable"}


def test_bad_query_is_400(ch):
    r = TestClient(_app()).get("/decisions", params={"since": "soon"})
    assert r.status_code == 400 and r.json()["error"] == "bad_telemetry_query"


def test_both_apps_register_the_handlers():
    from core.app import create_app
    for app in (create_app(),):
        handlers = app.exception_handlers
        assert sink.TelemetryStoreUnavailable in handlers and TelemetryQueryError in handlers
    import admin_app
    assert sink.TelemetryStoreUnavailable in admin_app.app.exception_handlers
