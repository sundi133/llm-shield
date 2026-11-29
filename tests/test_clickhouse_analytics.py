"""Task 7 of docs/specs/clickhouse-telemetry.md: traces list, trace detail
(waterfall data) and analytics time series, ClickHouse only."""

import json
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from storage import clickhouse_sink as sink, telemetry_analytics as ta, telemetry_queries
from storage.telemetry_queries import TelemetryQueryError

_ENV = ("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND")
T1 = "a" * 32


class FakeCH:
    """Scripted answers by SQL substring (and tenant, for isolation tests)."""

    def __init__(self):
        self.queries = []
        self.answers = []          # (substring, tenant or None, rows)
        self.status = 200

    def __call__(self, request):
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        sql = request.content.decode()
        if qs.get("query", "").startswith("INSERT"):
            return httpx.Response(200)
        self.queries.append((sql, qs))
        if self.status != 200:
            return httpx.Response(self.status)
        for needle, tenant, rows in self.answers:
            if needle in sql and tenant in (None, qs.get("param_tenant_id")):
                return httpx.Response(200, text="".join(json.dumps(r) + "\n" for r in rows))
        return httpx.Response(200, text="")


def _setup(monkeypatch, tmp_path, mode):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    fake = FakeCH()
    if mode != "off":
        monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
        monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
        if mode == "dual":
            monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "dual")
    monkeypatch.setattr(sink, "FIRST_HEARTBEAT_S", float("inf"))
    sink.reset_for_tests(httpx.MockTransport(fake))
    return fake


@pytest.fixture
def ch(monkeypatch, tmp_path):
    yield _setup(monkeypatch, tmp_path, "clickhouse")
    sink.reset_for_tests()


# ------------------------------------------------------------------ trace list

def test_traces_list_filters_and_shape(ch):
    ch.answers = [("ORDER BY started DESC", None, [{
        "trace_id": T1, "agent_key": "claude-code", "source": "coding_agent_hook", "session_id": "s1",
        "started": "2026-11-29 10:02:11.000", "duration_ms": "48210", "spans": "13", "blocks": "1",
        "redactions": "0", "tools": "6", "repeat_calls": "2", "input_tokens": "0", "output_tokens": "0",
        "cost_usd": 0.0}]), ("SELECT count() AS n FROM", None, [{"n": "412"}])]
    out = ta.traces("t1", agent_key="claude-code", verdict="block", team="payments", limit=500)
    assert out["total"] == 412
    t = out["traces"][0]
    assert t["trace_id"] == T1 and t["duration_ms"] == 48210 and t["spans"] == 13
    assert t["blocks"] == 1 and t["tools"] == 6 and t["repeat_calls"] == 2
    assert t["started"] == "2026-11-29T10:02:11+00:00"
    sql, qs = ch.queries[0]
    assert "agent_id = {agent_key:String}" in sql and "team = {team:String}" in sql
    assert "HAVING countIf(verdict = {verdict:String}) > 0" in sql
    assert qs["param_limit"] == "200"                               # capped
    since = datetime.strptime(qs["param_since"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    assert timedelta(days=6, hours=23) < datetime.now(timezone.utc) - since < timedelta(days=7, minutes=1)
    assert "claude-code" not in sql and "payments" not in sql


def test_repeat_calls_counts_identical_tool_inputs_in_sql(ch):
    ta.traces("t1")
    assert "uniqExactIf((tool_name, input_hash), input_hash != '')" in ch.queries[0][0]


# ------------------------------------------------------------------ trace detail

def _span(ts_ms, name, **kw):
    s = {"ts": datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:23],
         "ts_ms": str(ts_ms), "span_id": kw.pop("span_id", name[:16].ljust(16, "0")), "parent_span_id": "p" * 16,
         "name": name, "kind": "hook", "source": "coding_agent_hook", "duration_ms": 10.0, "status": "OK",
         "verdict": "allow", "tool_name": "Bash", "input_hash": "", "input_tokens": 0, "output_tokens": 0,
         "cost_usd": 0.0, "attributes": "{}", "agent_id": "claude-code", "session_id": "s1",
         "user_id": "alice", "device_id": "mac"}
    s.update(kw)
    return s


def test_trace_detail_offsets_tool_runs_and_decisions(ch):
    t = 1_764_410_400_000
    ch.answers = [
        ("FROM spans", "t1", [
            _span(t, "prompt check", attributes=json.dumps({"hook": "UserPromptSubmit"})),
            _span(t + 1000, "tool call check: Bash", duration_ms=20.0, span_id="pre0000000000000",
                  attributes=json.dumps({"hook": "PreToolUse", "tool_use_id": "tu1"})),
            _span(t + 4020, "tool result check: Bash", verdict="block",
                  attributes=json.dumps({"hook": "PostToolUse", "tool_use_id": "tu1"}))]),
        ("FROM decisions", "t1", [{
            "ts": "2025-11-29 10:00:04.030", "ts_ms": str(t + 4030), "span_id": "", "policy_id": "secrets",
            "rule_id": "aws", "category": "secrets", "severity": "high", "decision": "deny",
            "enforcement_status": "enforced", "action_outcome": "prevented", "guardrail": "tool_policy",
            "tool_name": "Bash", "reason": "AWS key in output"}]),
    ]
    out = ta.trace_detail("t1", T1)
    names = [s["name"] for s in out["spans"]]
    assert names == ["prompt check", "tool call check: Bash", "tool run: Bash", "tool result check: Bash"]
    run = out["spans"][2]
    assert run["kind"] == "tool_run" and run["offset_ms"] == 1020 and run["duration_ms"] == 3000.0
    assert run["parent_span_id"] == "pre0000000000000"
    assert out["spans"][3]["offset_ms"] == 4020 and out["spans"][3]["verdict"] == "block"
    assert out["decisions"][0]["offset_ms"] == 4030 and out["decisions"][0]["reason"] == "AWS key in output"
    assert out["truncated"] is False and out["agent_key"] == "claude-code"


def test_unmatched_hook_gives_no_tool_run(ch):
    ch.answers = [("FROM spans", None, [_span(1000, "tool call check: Bash",
                                               attributes=json.dumps({"hook": "PreToolUse", "tool_use_id": "x"}))])]
    assert [s["kind"] for s in ta.trace_detail("t1", T1)["spans"]] == ["hook"]


def test_trace_of_another_tenant_is_not_found(ch):
    ch.answers = [("FROM spans", "t2", [_span(1000, "x")])]
    assert ta.trace_detail("t1", T1) is None
    assert all(q[1]["param_tenant_id"] == "t1" for q in ch.queries)


def test_trace_detail_cap(ch, monkeypatch):
    monkeypatch.setattr(ta, "TRACE_SPAN_CAP", 2)
    ch.answers = [("FROM spans", None, [_span(i, f"s{i}", span_id=f"{i:016d}") for i in range(3)])]
    out = ta.trace_detail("t1", T1)
    assert out["truncated"] is True and len(out["spans"]) == 2


@pytest.mark.parametrize("bad", ["", "xyz", "A" * 32, "a" * 31, "a" * 32 + "' OR 1=1"])
def test_bad_trace_id(ch, bad):
    with pytest.raises(TelemetryQueryError):
        ta.trace_detail("t1", bad)
    assert ch.queries == []


# ------------------------------------------------------------------ time series

def test_cost_by_agent_top_groups_other_and_zero_fill(ch, monkeypatch):
    monkeypatch.setattr(ta, "TOP_GROUPS", 2)
    ch.answers = [("FROM llm_usage", None, [
        {"bucket": "2026-11-27 00:00:00", "grp": "fin", "value": 10.0, "n": "5"},
        {"bucket": "2026-11-29 00:00:00", "grp": "fin", "value": 2.0, "n": "1"},
        {"bucket": "2026-11-27 00:00:00", "grp": "hr", "value": 5.0, "n": "9"},
        {"bucket": "2026-11-27 00:00:00", "grp": "res", "value": 1.0, "n": "1"},
        {"bucket": "2026-11-28 00:00:00", "grp": "ops", "value": 0.5, "n": "1"}])]
    out = ta.timeseries("t1", metric="cost_usd", interval="day", group_by="agent",
                        since="2026-11-27T00:00:00Z", until="2026-11-29T12:00:00Z")
    by = {s["group"]: dict(s["points"]) for s in out["series"]}
    assert list(by) == ["fin", "hr", "other"]
    assert by["fin"] == {"2026-11-27": 10.0, "2026-11-28": 0.0, "2026-11-29": 2.0}
    assert by["other"] == {"2026-11-27": 1.0, "2026-11-28": 0.5, "2026-11-29": 0.0}
    sql = ch.queries[0][0]
    assert "FROM llm_usage" in sql and "agent_id AS grp" in sql and "toStartOfDay(ts)" in sql


def test_non_additive_metric_has_no_other_and_no_fill(ch, monkeypatch):
    monkeypatch.setattr(ta, "TOP_GROUPS", 1)
    ch.answers = [("FROM request_audit", None, [
        {"bucket": "2026-11-27 00:00:00", "grp": "a", "value": 120.0, "n": "50"},
        {"bucket": "2026-11-27 00:00:00", "grp": "b", "value": 900.0, "n": "2"}])]
    out = ta.timeseries("t1", metric="latency_p95", group_by="agent",
                        since="2026-11-27T00:00:00Z", until="2026-11-28T00:00:00Z")
    assert out["series"] == [{"group": "a", "points": [["2026-11-27", 120.0]]}]


def test_ungrouped_series(ch):
    ch.answers = [("FROM decisions", None, [{"bucket": "2026-11-29 10:00:00", "grp": "", "value": "3", "n": "9"}])]
    out = ta.timeseries("t1", metric="blocks", interval="hour",
                        since="2026-11-29T09:00:00Z", until="2026-11-29T11:00:00Z")
    assert out["series"] == [{"group": "", "points": [["2026-11-29T09:00:00Z", 0.0],
                                                      ["2026-11-29T10:00:00Z", 3.0],
                                                      ["2026-11-29T11:00:00Z", 0.0]]}]
    assert "enforcement_status = 'enforced'" in ch.queries[0][0]


@pytest.mark.parametrize("kw", [
    {"metric": "nope"}, {"metric": "cost_usd", "interval": "week"},
    {"metric": "cost_usd", "group_by": "guardrail"},          # no guardrail on llm_usage
    {"metric": "requests", "group_by": "colour"},
    {"metric": "requests", "interval": "hour", "since": "2026-10-01T00:00:00Z", "until": "2026-11-01T00:00:00Z"},
    {"metric": "requests", "since": "2026-11-02T00:00:00Z", "until": "2026-11-01T00:00:00Z"},
    {"metric": "requests", "since": "tomorrow"}])
def test_bad_timeseries_requests(ch, kw):
    with pytest.raises(TelemetryQueryError):
        ta.timeseries("t1", **kw)
    assert ch.queries == []


def test_every_metric_and_group_maps_to_real_columns():
    cols = {t: {c for c, _, _ in sink.TABLES[t]} for t in sink.TABLES}
    for metric, (table, _, _) in ta.METRICS.items():
        assert table in sink.TABLES, metric
    for group, by_table in ta.GROUPS.items():
        for table, col in by_table.items():
            assert col in cols[table], (group, table, col)


# ------------------------------------------------------------------ HTTP

def _client():
    from api.routes_telemetry_analytics import router
    app = FastAPI()
    telemetry_queries.register_error_handlers(app)

    @app.middleware("http")
    async def tenant(request: Request, call_next):
        if request.headers.get("x-test-tenant"):
            request.state.tenant_id = request.headers["x-test-tenant"]
        return await call_next(request)
    app.include_router(router)
    return TestClient(app)


H = {"x-test-tenant": "t1"}


def test_routes_need_a_tenant(ch):
    c = _client()
    for path in ("/v1/tenant/me/telemetry/capabilities", "/v1/tenant/me/traces",
                 f"/v1/tenant/me/traces/{T1}", "/v1/tenant/me/analytics/timeseries?metric=requests"):
        assert c.get(path).status_code == 401, path


def test_routes_501_without_clickhouse(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path, "off")
    c = _client()
    assert c.get("/v1/tenant/me/telemetry/capabilities", headers=H).json() == {
        "backend": "redis", "traces": False, "analytics": False, "retention_days": None}
    for path in ("/v1/tenant/me/traces", f"/v1/tenant/me/traces/{T1}",
                 "/v1/tenant/me/analytics/timeseries?metric=requests"):
        r = c.get(path, headers=H)
        assert r.status_code == 501 and r.json() == {"error": "clickhouse_not_configured"}, path
    sink.reset_for_tests()


def test_routes_served_in_dual_mode(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path, "dual")
    c = _client()
    assert c.get("/v1/tenant/me/telemetry/capabilities", headers=H).json()["traces"] is True
    assert c.get("/v1/tenant/me/traces", headers=H).status_code == 200
    sink.reset_for_tests()


def test_route_errors(ch):
    c = _client()
    assert c.get(f"/v1/tenant/me/traces/{T1}", headers=H).status_code == 404
    assert c.get("/v1/tenant/me/traces/notahex", headers=H).status_code == 400
    assert c.get("/v1/tenant/me/analytics/timeseries?metric=bogus", headers=H).status_code == 400
    ch.status = 503
    r = c.get("/v1/tenant/me/traces", headers=H)
    assert r.status_code == 503 and r.json() == {"error": "telemetry_store_unavailable"}


def test_tenant_comes_from_auth_not_the_query(ch):
    _client().get("/v1/tenant/me/traces?tenant_id=t2", headers=H)
    assert {q[1]["param_tenant_id"] for q in ch.queries} == {"t1"}


def test_admin_plane_mounts_the_routes():
    import admin_app
    from tests.route_tables import flat_routes
    paths = {p for p, _ in flat_routes(admin_app.app)}
    assert len(paths) > 50
    for p in ("/v1/tenant/me/telemetry/capabilities", "/v1/tenant/me/traces",
              "/v1/tenant/me/traces/{trace_id}", "/v1/tenant/me/analytics/timeseries"):
        assert p in paths
