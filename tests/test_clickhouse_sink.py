"""storage/clickhouse_sink.py: optional ClickHouse telemetry writer and reader.
docs/specs/clickhouse-telemetry.md, task 2. Uses httpx.MockTransport; no server."""

import ast
import json
import logging
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from storage import clickhouse_sink as sink

ROOT = Path(__file__).resolve().parent.parent
_ENV = [k for k in os.environ if k.startswith(("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND"))]


class FakeCH:
    """A ClickHouse HTTP endpoint: records inserts, can fail on demand."""

    def __init__(self):
        self.inserts = []           # (table, token, rows, thread id)
        self.queries = []           # (sql, params)
        self.fail = False
        self.status = 503
        self.block = threading.Event()
        self.block.set()
        self.rows_out = []
        self.lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.block.wait(10)
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        q = qs.get("query", "")
        if q.startswith("INSERT"):
            if self.fail:
                return httpx.Response(self.status, text="Code: 60. DB::Exception")
            table = re.search(r"INSERT INTO \w+\.(\w+)", q).group(1)
            rows = [json.loads(x) for x in request.content.decode().splitlines() if x]
            with self.lock:
                self.inserts.append((table, qs.get("insert_deduplication_token"), rows,
                                     threading.get_ident()))
            return httpx.Response(200)
        self.queries.append((request.content.decode(), qs, dict(request.headers)))
        if self.fail:
            return httpx.Response(self.status, text="down")
        return httpx.Response(200, text="".join(json.dumps(r) + "\n" for r in self.rows_out))

    def rows(self, table=None):
        with self.lock:
            return [r for t, _, rows, _ in self.inserts if table in (None, t) for r in rows]


@pytest.fixture
def ch(monkeypatch, tmp_path):
    for k in _ENV:
        monkeypatch.delenv(k, raising=False)
    fake = FakeCH()
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "50")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_RETRY_MAX", "2")
    monkeypatch.setattr(sink, "_BACKOFF_BASE_S", 0)
    monkeypatch.setattr(sink, "FIRST_HEARTBEAT_S", float("inf"))   # tested in test_clickhouse_ops.py
    sink.reset_for_tests(httpx.MockTransport(fake))
    yield fake
    fake.block.set()
    sink.reset_for_tests()


@pytest.fixture
def off(monkeypatch):
    for k in _ENV:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv("SHIELD_CLICKHOUSE_URL", raising=False)
    sink.reset_for_tests()
    yield
    sink.reset_for_tests()


def wait_for(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


def spool_files(tmp_path):
    d = tmp_path / "spool"
    return sorted(p.name for p in d.iterdir() if p.is_file()) if d.exists() else []


# ------------------------------------------------------------------ off

def test_off_when_url_unset(off):
    assert sink.mode() == "off"
    assert not sink.write_enabled() and not sink.read_enabled()
    before = threading.active_count()
    assert sink.enqueue("decisions", {"tenant_id": "t1"}) is False
    assert threading.active_count() == before
    assert sink._sink is None
    assert sink.status()["mode"] == "off"


def test_import_starts_nothing():
    src = (ROOT / "storage" / "clickhouse_sink.py").read_text()
    tree = ast.parse(src)
    for node in tree.body:   # no module-level calls that start threads or connect
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            pytest.fail(f"module-level call at line {node.lineno}")


def test_imports_only_stdlib_and_httpx():
    import sys
    tree = ast.parse((ROOT / "storage" / "clickhouse_sink.py").read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.split(".")[0])
    names.discard("__future__")
    assert names - set(sys.stdlib_module_names) == {"httpx"}


# ------------------------------------------------------------------ config

def test_modes(monkeypatch, ch):
    assert sink.mode() == "clickhouse" and sink.read_enabled()
    monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "dual")
    sink.reset_for_tests(sink._transport)
    assert sink.mode() == "dual" and sink.write_enabled() and not sink.read_enabled()
    monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "bogus")
    sink.reset_for_tests(sink._transport)
    assert sink.mode() == "dual"     # unknown value keeps Redis being written


@pytest.mark.parametrize("db", ["shield; DROP TABLE x", "1abc", "a-b", "x" * 65])
def test_bad_database_name_disables(monkeypatch, ch, db, caplog):
    monkeypatch.setenv("SHIELD_CLICKHOUSE_DATABASE", db)
    sink.reset_for_tests(sink._transport)
    with caplog.at_level(logging.ERROR, logger="votal.clickhouse_sink"):
        assert sink.mode() == "off"
    assert sink.enqueue("decisions", {}) is False
    assert "not a valid identifier" in caplog.text


def test_bad_url_disables(monkeypatch, ch):
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "ftp://x")
    sink.reset_for_tests(sink._transport)
    assert sink.mode() == "off"


# ------------------------------------------------------------------ writes

def test_unknown_table_rejected(ch):
    assert sink.enqueue("policies", {"x": 1}) is False


def test_rows_batched_and_coerced(ch):
    for i in range(3):
        assert sink.enqueue("decisions", {"tenant_id": "t1", "action": "block", "ts": 1764410400.5 + i,
                                          "metadata": {"k": i}, "tool_name": None, "extra": "dropped"})
    assert wait_for(lambda: len(ch.rows("decisions")) == 3)
    assert len(ch.inserts) == 1          # one batch
    r = ch.rows("decisions")[0]
    assert list(r) == [c for c, _, _ in sink.TABLES["decisions"]]
    assert r["ts"] == "2025-11-29 10:00:00.500"
    assert r["metadata"] == '{"k": 0}' and r["tool_name"] == "" and "extra" not in r
    assert re.match(r"^[0-9a-f-]{36}$", r["event_id"]) and r["shield_node"]


def test_batch_size_triggers_flush(monkeypatch, ch):
    monkeypatch.setenv("SHIELD_CLICKHOUSE_BATCH_MAX", "10")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "60000")
    sink.reset_for_tests(sink._transport)
    for i in range(25):
        sink.enqueue("spans", {"tenant_id": "t1", "name": f"s{i}"})
    assert wait_for(lambda: len(ch.rows("spans")) >= 20)
    assert [len(rows) for _, _, rows, _ in ch.inserts[:2]] == [10, 10]


def test_tables_go_to_separate_inserts(ch):
    sink.enqueue("decisions", {"tenant_id": "t1"})
    sink.enqueue("llm_usage", {"tenant_id": "t1", "cost_usd": "0.25", "input_tokens": "12"})
    assert wait_for(lambda: len(ch.inserts) == 2)
    u = ch.rows("llm_usage")[0]
    assert u["cost_usd"] == 0.25 and u["input_tokens"] == 12


def test_guard_path_budget(ch):
    """10,000 enqueues against a ClickHouse that hangs stay under 0.5 s, and the
    calling thread never performs the HTTP request."""
    ch.block.clear()
    me = threading.get_ident()
    t0 = time.perf_counter()
    for i in range(10_000):
        sink.enqueue("decisions", {"tenant_id": "t1", "action": "pass", "reason": "r"})
    assert time.perf_counter() - t0 < 0.5
    ch.block.set()
    assert wait_for(lambda: len(ch.rows("decisions")) == 10_000, 10)
    assert {tid for *_, tid in ch.inserts} and me not in {tid for *_, tid in ch.inserts}


def test_queue_full_drops_and_counts(monkeypatch, ch):
    monkeypatch.setenv("SHIELD_CLICKHOUSE_QUEUE_MAX", "5")
    sink.reset_for_tests(sink._transport)
    ch.block.clear()
    results = [sink.enqueue("decisions", {"tenant_id": "t1"}) for _ in range(50)]
    assert results.count(False) > 0
    assert sink.status()["dropped_total"] >= results.count(False)


def test_enqueue_never_raises(ch, monkeypatch):
    monkeypatch.setattr(sink, "_get_sink", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert sink.enqueue("decisions", {}) is False


def test_oversized_row_truncated(ch):
    sink.enqueue("decisions", {"tenant_id": "t1", "metadata": {"blob": "x" * 200_000}})
    assert wait_for(lambda: ch.rows("decisions"))
    assert ch.rows("decisions")[0]["metadata"] == '{"truncated": true}'
    assert sink.status()["truncated_total"] == 1


# ------------------------------------------------------------------ retry and spool

def test_retry_resends_identical_token(ch):
    calls = []
    orig = ch.__call__

    def flaky(request):
        calls.append(parse_qs(urlparse(str(request.url)).query).get("insert_deduplication_token"))
        if len(calls) == 1:
            return httpx.Response(503)
        return orig(request)
    sink.reset_for_tests(httpx.MockTransport(flaky))
    sink.enqueue("decisions", {"tenant_id": "t1"})
    assert wait_for(lambda: ch.rows("decisions"))
    assert len(calls) == 2 and calls[0] == calls[1]


def test_down_spools_then_replays_with_same_token(ch, tmp_path):
    ch.fail = True
    sink.enqueue("decisions", {"tenant_id": "t1", "reason": "keep me"})
    assert wait_for(lambda: len(spool_files(tmp_path)) == 1)
    # The writer keeps trying to replay (renaming the file to .<pid>.sending
    # while it does), so read the token from either name.
    name = spool_files(tmp_path)[0]
    token = re.search(r"-([0-9a-f]{32})\.jsonl", name).group(1)
    modes = []

    def file_mode():
        for p in (tmp_path / "spool").iterdir():
            if p.is_file() and token in p.name:
                try:
                    modes.append(stat.S_IMODE(p.stat().st_mode))
                    return True
                except FileNotFoundError:
                    return False
        return False
    assert wait_for(file_mode)
    assert modes[-1] == 0o600
    assert stat.S_IMODE((tmp_path / "spool").stat().st_mode) == 0o700
    # status() lists the directory while the writer may be renaming the file
    # for a replay attempt, so one snapshot can miss it.
    assert wait_for(lambda: sink.status()["spool_batches"] == 1)
    assert sink.status()["dropped_total"] == 0
    ch.fail = False
    assert wait_for(lambda: ch.rows("decisions"))
    assert ch.inserts[-1][1] == token
    assert ch.rows("decisions")[0]["reason"] == "keep me"
    assert wait_for(lambda: spool_files(tmp_path) == [])
    assert sink.status()["replayed_rows_total"] == 1


def test_replay_oldest_first(ch, tmp_path):
    ch.fail = True
    for r in ("first", "second", "third"):
        sink.enqueue("decisions", {"tenant_id": "t1", "reason": r})
        assert wait_for(lambda: len(spool_files(tmp_path)) == ["first", "second", "third"].index(r) + 1)
    ch.fail = False
    assert wait_for(lambda: len(ch.rows("decisions")) == 3)
    assert [r["reason"] for r in ch.rows("decisions")] == ["first", "second", "third"]


def test_spool_cap_drops_and_counts(monkeypatch, ch, tmp_path):
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_MAX_MB", "0")
    sink.reset_for_tests(sink._transport)
    ch.fail = True
    sink.enqueue("decisions", {"tenant_id": "t1"})
    assert wait_for(lambda: sink.status().get("dropped_total") == 1)
    assert spool_files(tmp_path) == []


def test_malformed_batch_goes_to_rejected_not_replayed(ch, tmp_path):
    ch.fail, ch.status = True, 400
    sink.enqueue("decisions", {"tenant_id": "t1"})
    assert wait_for(lambda: sink.status().get("rejected_total") == 1)
    rej = tmp_path / "spool" / "rejected"
    assert len(list(rej.iterdir())) == 1
    assert spool_files(tmp_path) == []
    assert sink.status()["failed_rows_total"] == 1


def test_unwritable_spool_dir_falls_back(monkeypatch, ch, tmp_path, caplog):
    ro = tmp_path / "ro"
    ro.mkdir(mode=0o500)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(ro / "spool"))
    sink.reset_for_tests(sink._transport)
    with caplog.at_level(logging.WARNING, logger="votal.clickhouse_sink"):
        sink.enqueue("decisions", {"tenant_id": "t1"})
        assert wait_for(lambda: ch.rows("decisions"))
    if os.geteuid() != 0:
        assert "not writable" in caplog.text
        assert sink.status()["spool_dir"] != str(ro / "spool")


def test_orphaned_sending_file_recovered(ch, tmp_path):
    sink.reset_for_tests(sink._transport)
    d = tmp_path / "spool"
    d.mkdir(mode=0o700, exist_ok=True)
    token = "a" * 32
    line = json.dumps({"tenant_id": "t1", "reason": "orphan"}) + "\n"
    (d / f"1-decisions-{token}.jsonl.999999999.sending").write_text(line)
    sink.enqueue("decisions", {"tenant_id": "t1", "reason": "new"})
    assert wait_for(lambda: {r["reason"] for r in ch.rows("decisions")} == {"orphan", "new"})


def test_shutdown_flushes(ch):
    sink.enqueue("decisions", {"tenant_id": "t1"})
    sink.shutdown(timeout_s=5)
    assert len(ch.rows("decisions")) == 1


def test_shutdown_with_hung_clickhouse_spools(monkeypatch, ch, tmp_path):
    monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "60000")
    sink.reset_for_tests(sink._transport)
    ch.block.clear()
    sink.enqueue("decisions", {"tenant_id": "t1"})   # writer will hang on its insert
    sink.enqueue("decisions", {"tenant_id": "t1"})
    time.sleep(0.05)
    sink.shutdown(timeout_s=0.2)
    assert spool_files(tmp_path)          # nothing silently lost


# ------------------------------------------------------------------ credentials

def test_credentials_sent_as_headers_never_logged(monkeypatch, ch, caplog):
    pw = "pw-" + secrets.token_hex(8)       # generated: no password literal in the repo
    monkeypatch.setenv("SHIELD_CLICKHOUSE_USER", "shield")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_PASSWORD", pw)
    sink.reset_for_tests(sink._transport)
    ch.rows_out = []
    sink.query("SELECT 1 WHERE {tenant_id:String} = 't'", tenant_id="t1")
    hdrs = ch.queries[-1][2]
    assert hdrs["x-clickhouse-user"] == "shield" and hdrs["x-clickhouse-key"] == pw
    assert pw not in ch.queries[-1][0] and pw not in json.dumps(ch.queries[-1][1])
    ch.fail, ch.status = True, 516
    with caplog.at_level(logging.DEBUG):
        sink.enqueue("decisions", {"tenant_id": "t1"})
        time.sleep(0.3)
        with pytest.raises(sink.TelemetryStoreUnavailable) as e:
            sink.query("SELECT 1 WHERE {tenant_id:String} = 't'", tenant_id="t1")
    assert pw not in caplog.text and pw not in str(e.value)
    assert pw not in json.dumps(sink.status())


def test_password_file(monkeypatch, ch, tmp_path):
    f = tmp_path / "pw"
    f.write_text("from-file\n")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_PASSWORD_FILE", str(f))
    sink.reset_for_tests(sink._transport)
    sink.query("SELECT 1 WHERE tenant_id = {tenant_id:String}", tenant_id="t1")
    assert ch.queries[-1][2]["x-clickhouse-key"] == "from-file"


# ------------------------------------------------------------------ reads

def test_query_requires_tenant(ch):
    with pytest.raises(ValueError):
        sink.query("SELECT 1 WHERE tenant_id = {tenant_id:String}", tenant_id="")
    with pytest.raises(ValueError):
        sink.query("SELECT * FROM shield.decisions", tenant_id="t1")


def test_query_binds_values_as_params(ch):
    ch.rows_out = [{"action": "block", "n": 3}]
    sql = ("SELECT action, count() n FROM decisions WHERE tenant_id = {tenant_id:String} "
           "AND action = {action:String} GROUP BY action")
    out = sink.query(sql, {"action": "block' OR 1=1 --"}, tenant_id="t1")
    assert out == [{"action": "block", "n": 3}]
    body, qs, _ = ch.queries[-1]
    assert body == sql                                  # no value in SQL text
    assert qs["param_tenant_id"] == "t1" and qs["param_action"] == "block' OR 1=1 --"
    assert qs["database"] == "shield" and qs["default_format"] == "JSONEachRow"


@pytest.mark.parametrize("params", [{"tenant_id": "other"}, {"bad name": "x"}, {"x": [1, 2]}, {"x": True}])
def test_query_rejects_bad_params(ch, params):
    with pytest.raises((ValueError, TypeError)):
        sink.query("SELECT 1 WHERE tenant_id = {tenant_id:String}", params, tenant_id="t1")


@pytest.mark.parametrize("code", [500, 503, 401, 403, 516])
def test_query_unavailable(ch, code):
    ch.fail, ch.status = True, code
    with pytest.raises(sink.TelemetryStoreUnavailable):
        sink.query("SELECT 1 WHERE tenant_id = {tenant_id:String}", tenant_id="t1")


def test_query_network_error_unavailable(ch):
    def boom(request):
        raise httpx.ConnectError("refused")
    sink.reset_for_tests(httpx.MockTransport(boom))
    with pytest.raises(sink.TelemetryStoreUnavailable):
        sink.query("SELECT 1 WHERE tenant_id = {tenant_id:String}", tenant_id="t1")


def test_query_when_off(off):
    with pytest.raises(sink.TelemetryStoreUnavailable):
        sink.query("SELECT 1 WHERE tenant_id = {tenant_id:String}", tenant_id="t1")


# ------------------------------------------------------------------ envelope

def test_every_event_table_carries_the_envelope():
    names = [c for c, _, _ in sink.ENVELOPE]
    for table in sink.EVENT_TYPES:
        assert [c for c, _, _ in sink.TABLES[table][:len(names)]] == names, table
    assert set(sink.EVENT_TYPES) == set(sink.TABLES) - {"sink_heartbeat", "agd_requests", "agd_detections"}
    for table, cols in sink.TABLES.items():
        assert len({c for c, _, _ in cols}) == len(cols), f"duplicate column in {table}"


def test_decisions_carry_the_security_columns():
    cols = [c for c, _, _ in sink.TABLES["decisions"]]
    for c, _, _ in sink.SECURITY:
        assert c in cols


def test_envelope_defaults_filled(ch, monkeypatch):
    monkeypatch.setattr(sink, "_SHIELD_VERSION", "1.9.0")
    sink.enqueue("spans", {"tenant_id": "t1", "trace_id": "ab" * 16})
    sink.enqueue("decisions", {"tenant_id": "t1"})
    assert wait_for(lambda: ch.rows("spans") and ch.rows("decisions"))
    sp, d = ch.rows("spans")[0], ch.rows("decisions")[0]
    assert sp["schema_version"] == "1.0" and sp["event_type"] == "trace.span"
    assert d["event_type"] == "security.policy_decision" and d["shield_version"] == "1.9.0"
    assert sp["trace_id"] == "ab" * 16 and re.match(r"^[0-9a-f-]{36}$", sp["event_id"])
    assert sp["shield_node"] and d["shield_node"]


def test_caller_values_win_over_defaults(ch):
    sink.enqueue("decisions", {"tenant_id": "t1", "event_type": "tool.execution.completed",
                               "schema_version": "1.1", "user_id": "u-42", "device_id": "dev-7",
                               "agent_instance_id": "inst-1", "trace_id": "t" * 32})
    assert wait_for(lambda: ch.rows("decisions"))
    d = ch.rows("decisions")[0]
    assert (d["event_type"], d["schema_version"], d["user_id"], d["device_id"], d["agent_instance_id"]) == \
        ("tool.execution.completed", "1.1", "u-42", "dev-7", "inst-1")


@pytest.mark.parametrize("col,given,stored", [
    ("severity", "CRITICAL", "critical"), ("severity", "urgent", ""),
    ("enforcement_status", "Monitor", "monitor"), ("enforcement_status", "maybe", ""),
    ("decision", "deny", "deny"), ("decision", "nope", ""),
    ("action_outcome", "prevented", "prevented"), ("action_outcome", None, ""),
])
def test_enum_columns_normalized(ch, col, given, stored):
    sink.enqueue("decisions", {"tenant_id": "t1", col: given})
    assert wait_for(lambda: ch.rows("decisions"))
    assert ch.rows("decisions")[0][col] == stored


def test_security_numbers_coerced(ch):
    sink.enqueue("decisions", {"tenant_id": "t1", "policy_version": "4", "confidence": "0.98"})
    assert wait_for(lambda: ch.rows("decisions"))
    d = ch.rows("decisions")[0]
    assert d["policy_version"] == 4 and d["confidence"] == 0.98


# ------------------------------------------------------------------ schema drift

def test_checked_in_schema_is_generated():
    """deploy/clickhouse/schema.sql must be exactly schema_sql(). Regenerate with
    python -m storage.clickhouse_sink --schema > deploy/clickhouse/schema.sql"""
    assert (ROOT / "deploy" / "clickhouse" / "schema.sql").read_text() == sink.schema_sql()


def test_schema_sql_rejects_bad_database():
    with pytest.raises(ValueError):
        sink.schema_sql("shield; DROP DATABASE x")
    assert "CREATE TABLE IF NOT EXISTS audit_db.decisions" in sink.schema_sql("audit_db")


def test_schema_ttl_dedup_and_sort_keys():
    sql = sink.schema_sql()
    for table in sink.TABLES:
        if table in ("agd_requests", "agd_detections"):   # their own partition, TTL and settings: tests below
            continue
        block = sql.split(f"shield.{table}\n", 1)[1].split(";", 1)[0]
        assert "TTL toDateTime(ts) + INTERVAL" in block, table
        if table != "sink_heartbeat":
            assert "non_replicated_deduplication_window" in block, table
            assert "PARTITION BY toYYYYMM(ts)" in block, table
    assert "ORDER BY (tenant_id, trace_id, ts)" in sql.split("shield.spans\n", 1)[1].split(";", 1)[0]


# ------------------------------------------------------------------ agd_requests
# docs/specs/agd-separate-redis.md section 10.3, test 12 (phase 2 task 7).

def _block(table, sql=None):
    sql = sql or sink.schema_sql()
    return sql.split(f"CREATE TABLE IF NOT EXISTS shield.{table}\n", 1)[1].split(";", 1)[0]


def test_agd_detections_ddl(monkeypatch):
    """docs/specs/agd-attribution-export.md 3.2: no ENVELOPE, no IP column,
    partition by month, newest-per-detection sort, TTL from the days flag."""
    b = _block("agd_detections")
    assert "ENGINE = MergeTree" in b
    assert "PARTITION BY toYYYYMM(inserted)\n" in b
    assert "ORDER BY (tenant_id, toDate(inserted), kind, id, inserted)\n" in b
    assert "TTL toDateTime(inserted) + INTERVAL 90 DAY" in b
    assert "non_replicated_deduplication_window" in b
    cols = [c for c, _, _ in sink.TABLES["agd_detections"]]
    assert not any("ip" == c or c.endswith("_ip") for c in cols)
    assert "net_hashes" in cols and "attr_confidence" in cols
    monkeypatch.setenv("SHIELD_AGD_" + "HISTORY_DAYS", "365")
    assert "TTL toDateTime(inserted) + INTERVAL 365 DAY" in _block("agd_detections")
    monkeypatch.setenv("SHIELD_AGD_" + "HISTORY_DAYS", "junk")
    assert "INTERVAL 90 DAY" in _block("agd_detections")


def test_agd_requests_ddl():
    b = _block("agd_requests")
    assert "ENGINE = MergeTree" in b
    assert "PARTITION BY toDate(inserted)\n" in b
    assert "ORDER BY (tenant_id, toStartOfFiveMinutes(inserted), cid, shs, ts)\n" in b
    assert "TTL toDateTime(inserted) + INTERVAL 86400 SECOND\n" in b
    assert b.rstrip().endswith(
        "SETTINGS ttl_only_drop_parts = 1, non_replicated_deduplication_window = 1000")
    assert re.search(r"\n    inserted +DateTime64\(3, 'UTC'\) DEFAULT now64\(3\),\n", b)
    assert "toYYYYMM" not in b and " DAY" not in b


def test_agd_requests_columns_match_spec():
    cols = {c: t for c, _, t in sink.TABLES["agd_requests"]}
    assert list(cols) == [
        "event_id", "tenant_id", "site_key", "recv", "inserted", "ts", "shs", "cid", "net",
        "m", "p", "ph", "st", "rb", "rt", "ua", "ch_ua", "ch_pf", "ch_mo", "al", "sf", "bs",
        "ja4", "lab", "dk_present", "bc_present", "proof", "auth"]
    assert cols["event_id"] == "UUID" and cols["st"] == "UInt16"
    assert cols["lab"] == "Array(LowCardinality(String))"
    for c in ("rb", "al", "sf", "bs", "dk_present", "bc_present"):
        assert cols[c] == "UInt8", c
    for c in ("p", "ua", "shs", "cid", "net", "ja4"):
        assert cols[c] == "String", c      # high-cardinality, never LowCardinality
    assert not sink.EVENT_TYPES.get("agd_requests")
    assert not {c for c, _, _ in sink.ENVELOPE} - {"event_id", "tenant_id", "ts"} & set(cols)


def test_agd_requests_has_no_ip_or_secret_value_column():
    """No IP column, ever, and decoy keys / breadcrumb codes only as flags."""
    cols = {c for c, _, _ in sink.TABLES["agd_requests"]}
    assert not cols & {"ip", "_ip", "source_ip", "client_ip", "addr", "remote_addr", "xff"}
    assert not cols & {"dk", "bc", "decoy_key", "breadcrumb"}
    assert {"dk_present", "bc_present"} <= cols


def test_ddl_columns_are_never_sent(ch):
    """`inserted` is ClickHouse's own insert time. The writer never sends it, even
    when the caller passes one, so a late replayed batch still gets a fresh value."""
    sink.enqueue("agd_requests", {
        "tenant_id": "t1", "site_key": "sk_1", "inserted": "2020-01-01T00:00:00Z",
        "recv": "2026-12-30T01:00:00.123Z", "ts": "2026-12-30T00:59:59.000Z",
        "cid": "c1", "m": "POST", "p": "/api/login", "st": 401, "rb": 2,
        "lab": ["auth", "probe"], "dk_present": 1, "proof": "t6", "auth": "none"})
    assert wait_for(lambda: ch.rows("agd_requests"))
    r = ch.rows("agd_requests")[0]
    assert "inserted" not in r
    assert list(r) == [c for c, k, _ in sink.TABLES["agd_requests"] if k != "ddl"]
    assert r["recv"] == "2026-12-30 01:00:00.123" and r["ts"] == "2026-12-30 00:59:59.000"
    assert r["st"] == 401 and r["lab"] == ["auth", "probe"] and r["dk_present"] == 1
    assert r["bc_present"] == 0 and r["shs"] == "" and re.match(r"^[0-9a-f-]{36}$", r["event_id"])
    for c in ("schema_version", "event_type", "shield_node", "shield_version"):
        assert c not in r                  # not an event table: no envelope defaults


def test_ddl_kind_only_on_default_columns():
    for table, cols in sink.TABLES.items():
        for c, kind, t in cols:
            assert (kind == "ddl") == (" DEFAULT " in t), (table, c)


def test_every_statement_is_idempotent():
    sql = sink.schema_sql()
    stmts = [s for s in sql.split(";\n") if s.strip() and not all(
        ln.startswith("--") or not ln.strip() for ln in s.splitlines())]
    assert len(stmts) == len(sink.TABLES) + 1
    for st in stmts:
        body = "\n".join(ln for ln in st.splitlines() if not ln.startswith("--")).strip()
        assert body.startswith(("CREATE TABLE IF NOT EXISTS ", "CREATE DATABASE IF NOT EXISTS ")), body[:60]


def test_other_tables_ddl_unchanged_by_overrides():
    """The per-table overrides must not change any table that does not use them."""
    sql = sink.schema_sql()
    for table in ("decisions", "request_audit", "spans", "llm_usage", "runtime_events"):
        b = _block(table, sql)
        assert "PARTITION BY toYYYYMM(ts)\n" in b and "TTL toDateTime(ts) + INTERVAL 90 DAY\n" in b
        assert b.rstrip().endswith("SETTINGS non_replicated_deduplication_window = 1000"), table
    hb = _block("sink_heartbeat", sql)
    assert "PARTITION BY" not in hb and "SETTINGS" not in hb
    assert "TTL toDateTime(ts) + INTERVAL 7 DAY" in hb
