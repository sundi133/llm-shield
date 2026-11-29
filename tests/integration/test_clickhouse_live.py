"""Live check against a real ClickHouse (docs/specs/clickhouse-telemetry.md task 9).

Skipped unless SHIELD_CLICKHOUSE_TEST_URL is set, for example:

    docker compose -f docker-compose.clickhouse.yml up -d
    SHIELD_CLICKHOUSE_TEST_URL=http://localhost:8123 \
    SHIELD_CLICKHOUSE_TEST_USER=shield SHIELD_CLICKHOUSE_TEST_PASSWORD=shield-local-only \
    python -m pytest tests/integration/test_clickhouse_live.py -v

Creates its own database (shield_it_<random>) from the generated schema, writes
through every writer, reads through every reader, and drops the database at the
end. Needs a user that may CREATE and DROP databases.
"""

import asyncio
import os
import secrets
import time

import httpx
import pytest

URL = os.environ.get("SHIELD_CLICKHOUSE_TEST_URL", "").rstrip("/")
USER = os.environ.get("SHIELD_CLICKHOUSE_TEST_USER", "default")
PASSWORD = os.environ.get("SHIELD_CLICKHOUSE_TEST_PASSWORD", "")

pytestmark = pytest.mark.skipif(not URL, reason="set SHIELD_CLICKHOUSE_TEST_URL to run against a real ClickHouse")

TENANT = "it-" + secrets.token_hex(4)


def _admin(sql: str) -> str:
    r = httpx.post(f"{URL}/", content=sql.encode(), timeout=30,
                   headers={"X-ClickHouse-User": USER, "X-ClickHouse-Key": PASSWORD})
    assert r.status_code == 200, f"{r.status_code}: {r.text[:300]}"
    return r.text


def _count(db: str, table: str) -> int:
    return int(_admin(f"SELECT count() FROM {db}.{table} WHERE tenant_id = '{TENANT}'").strip() or 0)


@pytest.fixture(scope="module")
def db():
    from storage import clickhouse_sink as sink
    name = "shield_it_" + secrets.token_hex(4)
    for stmt in sink.schema_sql(name).split(";\n"):
        body = "\n".join(line for line in stmt.splitlines() if not line.startswith("--")).strip()
        if body:
            _admin(body)
    yield name
    _admin(f"DROP DATABASE IF EXISTS {name}")


@pytest.fixture
def ch(db, monkeypatch, tmp_path):
    from storage import clickhouse_sink as sink, decision_audit
    for k in list(os.environ):
        if k.startswith(("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND")) and not k.startswith("SHIELD_CLICKHOUSE_TEST"):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", URL)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_USER", USER)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_PASSWORD", PASSWORD)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_DATABASE", db)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "100")
    monkeypatch.setattr(decision_audit, "_get_redis", lambda: None)
    sink.reset_for_tests()
    yield db
    sink.shutdown(timeout_s=10)
    sink.reset_for_tests()


def _flush():
    from storage import clickhouse_sink as sink
    sink.shutdown(timeout_s=10)
    sink.reset_for_tests()


def test_write_everything_then_read_everything(ch):
    from core import telemetry as core_telemetry
    from core.llm_gateway import dispatch
    from core.llm_gateway.select import Plan
    from core.runtime_policy import events as rt_events
    from storage import audit_log, clickhouse_sink as sink, decision_audit, guardrail_metrics, telemetry_analytics

    assert sink.mode() == "clickhouse"
    # decisions: old block, recent block, a pass
    decision_audit.log_decision(tenant_id=TENANT, action="block", guardrail="pii_detection", agent_key="fin",
                                tool_name="crm.lookup", reason="card", metadata={"policy_version": 3})
    decision_audit.log_decision(tenant_id=TENANT, action="pass", guardrail="none", agent_key="fin", metadata={})
    # request audit (prompt text off by default)
    audit_log.AuditLogger()._write_sync({
        "agent_key": "fin", "endpoint": "/guardrails/input", "input_text": "secret prompt text",
        "action_taken": "block", "guardrails_triggered": ["pii_detection"], "latency_ms": 42.0,
        "metadata": {"tenant_id": TENANT, "kind": "agent_chat_telemetry", "run_id": "run-it"}})
    # a Claude Code session: tool call check, then result check 3 s later
    base = time.time()
    evs = [rt_events.normalize({"source": "claude_code", "kind": "action", "decision": "allow",
                                "agent_id": "claude-code", "session_id": "sess-it", "at": base,
                                "detail": {"hook": "PreToolUse", "tool": "Bash", "tool_use_id": "tu1",
                                           "command": "ls", "tool_policy_ms": 20}}),
           rt_events.normalize({"source": "claude_code", "kind": "dlp", "decision": "deny",
                                "agent_id": "claude-code", "session_id": "sess-it", "at": base + 3,
                                "detail": {"hook": "PostToolUse", "tool": "Bash", "tool_use_id": "tu1",
                                           "verdict": "block"}})]
    asyncio.run(rt_events.ingest(TENANT, evs))
    # a request span and an LLM call
    core_telemetry.emit_span(run_id="run-it", name="/guardrails/input", start_ns=time.time_ns() - 5_000_000,
                             end_ns=time.time_ns(), attributes={"tenant.id": TENANT, "agent.key": "fin"})
    plan = Plan(route={"name": "default"}, targets=[{"id": "p", "model": "m-1",
                                                     "price": {"input_per_mtok": 3.0, "output_per_mtok": 15.0}}])
    cost = dispatch._record(TENANT, plan, [{"target": "p", "outcome": "ok", "ms": 300}], "p",
                            usage={"prompt_tokens": 1000, "completion_tokens": 500})
    _flush()

    # every table received its rows, and the server accepted the types
    assert _count(ch, "decisions") >= 3            # 2 logged + 1 from the hook deny
    assert _count(ch, "request_audit") == 1
    assert _count(ch, "runtime_events") == 2
    assert _count(ch, "spans") >= 4                # 2 hook + 1 request + 1 llm
    assert _count(ch, "llm_usage") == 1
    assert _admin(f"SELECT input_text, input_chars FROM {ch}.request_audit WHERE tenant_id = '{TENANT}' "
                  "FORMAT TSV").rstrip("\n") == "\t18"     # no prompt text, only its length

    # readers, through ClickHouse
    blocks = decision_audit.query_decisions(tenant_id=TENANT, action="block")
    assert {b["guardrail"] for b in blocks} >= {"pii_detection"} and blocks[0]["timestamp"].endswith("+00:00")
    audit = asyncio.run(audit_log.AuditLogger().query(tenant_id=TENANT))
    assert audit[0]["action_taken"] == "block" and audit[0]["latency_ms"] == 42.0
    stats = asyncio.run(audit_log.AuditLogger().get_stats(tenant_id=TENANT))
    assert stats["total_requests"] == 1 and stats["blocked_count"] == 1
    assert stats["top_guardrails"] == [{"name": "pii_detection", "count": 1}]
    dash = guardrail_metrics.get_blocked_dashboard(TENANT, days=7)
    assert dash["truncated"] is False and dash["summary"]["blocked"] == 1

    # traces: the Claude Code session is one trace with a paired tool run
    lst = telemetry_analytics.traces(TENANT, source="coding_agent_hook")
    assert lst["total"] == 1 and lst["traces"][0]["blocks"] == 1
    detail = telemetry_analytics.trace_detail(TENANT, lst["traces"][0]["trace_id"])
    kinds = [s["kind"] for s in detail["spans"]]
    assert kinds == ["hook", "tool_run", "hook"]
    assert 2900 <= detail["spans"][1]["duration_ms"] <= 3100
    assert any(d["decision"] == "deny" for d in detail["decisions"])
    # another tenant cannot see it
    assert telemetry_analytics.trace_detail("someone-else", lst["traces"][0]["trace_id"]) is None

    # analytics
    ts = telemetry_analytics.timeseries(TENANT, metric="cost_usd", group_by="model")
    total = sum(v for s in ts["series"] for _, v in s["points"])
    assert total == pytest.approx(cost) and ts["series"][0]["group"] == "m-1"
    for metric in telemetry_analytics.METRICS:          # every metric's SQL runs on a real server
        telemetry_analytics.timeseries(TENANT, metric=metric)


def test_retry_with_the_same_token_is_deduplicated(ch):
    line = ('{"schema_version":"1.0","event_id":"00000000-0000-4000-8000-000000000001",'
            f'"event_type":"x","ts":"2026-11-29 10:00:00.000","tenant_id":"{TENANT}-dedup"}}\n')
    for _ in range(3):
        r = httpx.post(f"{URL}/", params={"query": f"INSERT INTO {ch}.decisions FORMAT JSONEachRow",
                                          "insert_deduplication_token": "same-token-it"},
                       content=line.encode(), headers={"X-ClickHouse-User": USER, "X-ClickHouse-Key": PASSWORD})
        assert r.status_code == 200, r.text[:200]
    n = _admin(f"SELECT count() FROM {ch}.decisions WHERE tenant_id = '{TENANT}-dedup'").strip()
    assert n == "1"


def test_outage_spools_then_replays_without_loss(ch, monkeypatch, tmp_path):
    from storage import clickhouse_sink as sink, decision_audit
    monkeypatch.setattr(sink, "_BACKOFF_BASE_S", 0)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://127.0.0.1:9")      # nothing listens here
    sink.reset_for_tests()
    for i in range(5):
        decision_audit.log_decision(tenant_id=TENANT + "-outage", action="block", guardrail="g",
                                    reason=f"r{i}", metadata={})
    _flush()
    spool = tmp_path / "spool"
    assert any(p.suffix == ".jsonl" for p in spool.iterdir())
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", URL)                        # ClickHouse is back
    sink.reset_for_tests()
    sink.enqueue("sink_heartbeat", {"shield_node": "it", "pid": 1})         # wakes the writer
    deadline = time.time() + 20
    while time.time() < deadline and any(p.suffix == ".jsonl" for p in spool.iterdir()):
        time.sleep(0.2)
    _flush()
    n = _admin(f"SELECT count() FROM {ch}.decisions WHERE tenant_id = '{TENANT}-outage'").strip()
    assert n == "5"


def test_status_endpoint_sees_this_process(ch, monkeypatch):
    from storage import clickhouse_sink as sink
    monkeypatch.setattr(sink, "FIRST_HEARTBEAT_S", 0.0)
    sink.enqueue("decisions", {"tenant_id": TENANT})
    time.sleep(1.5)
    _flush()
    nodes = sink.fleet_status()
    assert any(n["pid"] == os.getpid() for n in nodes)
