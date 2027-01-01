"""Detection log export, task 3 (docs/specs/agd-attribution-export.md 3.3, 4, 5 and 8).

Pins: CSV and JSON Lines happy paths in the fixed column order with every
evidence field; CSV formula escaping; the limit and the truncated header;
400s, the range cap, 429 past 6 a minute, 503 when ClickHouse is down and the
24-hour fallback with source=recent; the tenant comes from the credential;
the audit carries counts, never rows; the source header; ClickHouse paging;
raw clients in the 24-hour export; no IP anywhere.
"""
import csv
import io
import json
import re

import fakeredis
import pytest

from core.agent_detection import export as agx
from core.agent_detection import history as dlog
from core.agent_detection import hot_store, tagless_score as ts_
from storage import clickhouse_sink
from tests.test_agd_detection_log import T, _human, _run, mem  # noqa: F401
from tests.test_agd_linked_owner import O, U, _owner_fetches_decoy, _user_uses_code

NOW = 2000.0


@pytest.fixture
def client(monkeypatch, mem):  # noqa: F811
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_agent_detection as rad
    monkeypatch.setattr(rad, "_on", lambda: None)
    monkeypatch.setattr(rad, "_tenant", lambda request: request.headers.get("x-test-tenant", T))
    monkeypatch.setattr(rad, "_store", lambda: mem)
    monkeypatch.setattr(rad.time, "time", lambda: NOW + 60)
    monkeypatch.setattr(agx, "LIMITER", agx.RateWindow())
    monkeypatch.setattr(dlog, "enabled", lambda: False)
    monkeypatch.setattr(hot_store, "hot", lambda: None)
    audits = []
    monkeypatch.setattr(rad, "_audit", lambda request, tid, action, **meta: audits.append((tid, action, meta)))
    app = FastAPI()
    app.include_router(rad.router)
    c = TestClient(app)
    c.audits = audits
    return c


def _flag(mem):  # noqa: F811
    _run(mem, _owner_fetches_decoy(), _user_uses_code("D3"), now=NOW)


def _csv(text):
    return list(csv.DictReader(io.StringIO(text)))


# ── happy paths ─────────────────────────────────────────────────────────

def test_csv_from_the_24_hour_store_has_every_evidence_field(client, mem):  # noqa: F811
    _flag(mem)
    r = client.get("/v1/agent-detection/export?from=0&to=3000")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.headers["x-shield-export-source"] == "recent" and r.headers["x-shield-export-rows"] == "2"
    assert "x-shield-export-truncated" not in r.headers
    assert re.fullmatch(r'attachment; filename="agent-detections-acme-\d{8}-\d{8}\.csv"', r.headers["content-disposition"])
    assert r.text.splitlines()[0] == ",".join(agx.COLUMNS)
    rows = {x["id"]: x for x in _csv(r.text)}
    u = rows[U]
    assert u["kind"] == "tag_session" and u["band"] == "clear_agent" and u["confidence_level"] == "Likely AI agent"
    assert u["first_seen"].endswith("Z") and u["last_seen"].startswith("1970-01-01T00:")
    assert u["attr_name"] == "Python requests" and u["attr_confidence"] == "low"
    assert u["attr_evidence"].startswith("ua: python-requests/2.32.3")
    assert u["reasons"] and u["findings"] and u["ua"] == "python-requests/2.32.3"
    assert u["net_hashes"] == "n1" and O in u["links"] and int(u["decoy_hits"]) >= 1 and u["site_key"] == "k"
    assert u["score"] and u["pack"]


def test_json_lines_keep_types_and_column_order(client, mem):  # noqa: F811
    _flag(mem)
    r = client.get("/v1/agent-detection/export?format=json&from=0&to=3000")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-ndjson")
    assert r.headers["content-disposition"].endswith('.jsonl"')
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert len(lines) == 2 and all(list(x) == list(agx.COLUMNS) for x in lines)
    u = next(x for x in lines if x["id"] == U)
    assert isinstance(u["links"], list) and isinstance(u["attr_evidence"], list) and isinstance(u["score"], float)
    assert u["attr_evidence"][0] == {"kind": "ua", "value": "python-requests/2.32.3", "supports": "Python requests"}
    assert u["declared_verified"] is False and u["net_hashes"] == ["n1"]


def test_nothing_in_range_is_a_header_only_csv(client, mem):  # noqa: F811
    r = client.get("/v1/agent-detection/export?from=0&to=3000")
    assert r.status_code == 200 and r.text == ",".join(agx.COLUMNS) + "\r\n"
    assert r.headers["x-shield-export-rows"] == "0"
    assert client.get("/v1/agent-detection/export?format=json&from=0&to=3000").text == ""


def test_band_filters_and_human_sessions_need_all(client, mem):  # noqa: F811
    _flag(mem)
    _run(mem, _human(), now=NOW)
    assert client.get("/v1/agent-detection/export?from=0&to=3000").headers["x-shield-export-rows"] == "2"
    assert client.get("/v1/agent-detection/export?band=all&from=0&to=3000").headers["x-shield-export-rows"] == "3"
    assert client.get("/v1/agent-detection/export?band=grey&from=0&to=3000").headers["x-shield-export-rows"] == "0"


def test_the_range_filters_the_24_hour_store(client, mem):  # noqa: F811
    _flag(mem)
    assert client.get("/v1/agent-detection/export?from=1500&to=1600").headers["x-shield-export-rows"] == "0"


def test_limit_and_truncated_header(client, mem):  # noqa: F811
    _flag(mem)
    r = client.get("/v1/agent-detection/export?limit=1&from=0&to=3000")
    assert r.headers["x-shield-export-rows"] == "1" and r.headers["x-shield-export-truncated"] == "1"
    assert len(_csv(r.text)) == 1


def test_raw_clients_are_exported_from_the_24_hour_store(client, monkeypatch):
    from tests.test_agd_tagless_score import _agent_trace
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(hot_store, "hot", lambda: r)
    monkeypatch.setattr(ts_, "_allow_service", lambda tenant: True)
    recs = _agent_trace(ua="curl/8.5.0")
    end = recs[-1]["ts"] / 1000
    import api.routes_agent_detection as rad
    monkeypatch.setattr(rad.time, "time", lambda: end + 60)     # before the writes: fakeredis expiry reads it
    ts_.score_batch(T, recs, r, now=end + 1)
    got = client.get(f"/v1/agent-detection/export?format=json&kind=raw_client&from={int(end - 3600)}&to={int(end + 60)}")
    assert got.status_code == 200, got.text
    lines = [json.loads(x) for x in got.text.splitlines()]
    assert len(lines) == 1 and lines[0]["kind"] == "raw_client" and lines[0]["score"] is None
    assert lines[0]["confidence_level"] == "Needs review" and lines[0]["attr_name"] == "curl"
    assert "HTTP tool or script" in lines[0]["findings"] and lines[0]["paths"]


# ── ClickHouse source ───────────────────────────────────────────────────

def _log_row(i, **kw):
    return {"kind": "tag_session", "id": f"{i:024x}", "band": "grey", "first_seen": 10.0, "last_seen": 20.0 + i,
            "score": 0.5, "reasons": ["A5: x"], "findings": [{"text": "Typed too evenly"}],
            "attr_evidence": None, "ua": "Mozilla/5.0", **kw}


def test_clickhouse_source_pages_through_the_log(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(agx, "PAGE", 2)
    rows = [_log_row(i) for i in range(5)]
    calls = []

    def fake_read(tenant, *, since, until, bands, kind, limit, offset):
        calls.append((tenant, offset, limit))
        return rows[offset:offset + limit]
    monkeypatch.setattr(dlog, "read", fake_read)
    r = client.get("/v1/agent-detection/export?from=0&to=3000&tenant=other", headers={"x-test-tenant": "acme"})
    assert r.status_code == 200 and r.headers["x-shield-export-source"] == "clickhouse"
    assert r.headers["x-shield-export-rows"] == "5" and len(_csv(r.text)) == 5
    assert [c[1] for c in calls] == [0, 2, 4] and {c[0] for c in calls} == {"acme"}
    assert _csv(r.text)[0]["findings"] == "Typed too evenly"


def test_clickhouse_down_is_503_and_recent_still_works(client, mem, monkeypatch):  # noqa: F811
    _flag(mem)
    monkeypatch.setattr(dlog, "enabled", lambda: True)

    def down(*a, **k):
        raise clickhouse_sink.TelemetryStoreUnavailable("HTTP 503")
    monkeypatch.setattr(dlog, "read", down)
    r = client.get("/v1/agent-detection/export?from=0&to=3000")
    assert r.status_code == 503 and "export the last 24 hours" in r.json()["detail"]
    r = client.get("/v1/agent-detection/export?from=0&to=3000&source=recent")
    assert r.status_code == 200 and r.headers["x-shield-export-source"] == "recent"
    assert r.headers["x-shield-export-rows"] == "2"


def test_a_failure_part_way_is_503_not_a_short_file(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(agx, "PAGE", 2)

    def flaky(tenant, *, offset, **k):
        if offset:
            raise clickhouse_sink.TelemetryStoreUnavailable("timeout")
        return [_log_row(0), _log_row(1)]
    monkeypatch.setattr(dlog, "read", flaky)
    assert client.get("/v1/agent-detection/export?from=0&to=3000").status_code == 503
    assert client.audits == []


def test_declared_band_reads_only_declared_agents(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(dlog, "read", lambda *a, offset=0, **k: [] if offset else
                        [_log_row(1, declared_name="Agent", declared_verified=1), _log_row(2)])
    rows = _csv(client.get("/v1/agent-detection/export?band=declared&from=0&to=3000").text)
    assert [x["declared_name"] for x in rows] == ["Agent"] and rows[0]["declared_verified"] == "true"


# ── refusals, limits, audit ─────────────────────────────────────────────

@pytest.mark.parametrize("qs", ["format=xml", "format=pdf", "band=nope", "kind=x", "source=elsewhere",
                                "from=200&to=100", "from=0&to=99999999", "from=last-week"])
def test_bad_parameters_are_400(client, qs):
    assert client.get(f"/v1/agent-detection/export?{qs}").status_code == 400


def test_more_than_six_a_minute_is_429(client):
    codes = [client.get("/v1/agent-detection/export?from=0&to=3000").status_code for _ in range(7)]
    assert codes[:6] == [200] * 6 and codes[6] == 429
    other = client.get("/v1/agent-detection/export?from=0&to=3000", headers={"x-test-tenant": "beta"})
    assert other.status_code == 200          # per tenant


def test_the_audit_records_counts_never_rows(client, mem):  # noqa: F811
    _flag(mem)
    client.get("/v1/agent-detection/export?format=json&from=0&to=3000")
    assert len(client.audits) == 1
    tid, action, meta = client.audits[0]
    assert (tid, action) == (T, "agd_export")
    assert meta == {"format": "json", "since": 0, "until": 3000, "band": "flagged", "kind": "all", "rows": 2,
                    "truncated": False, "source": "recent"}
    assert "python-requests" not in json.dumps(meta)


# ── escaping and privacy ────────────────────────────────────────────────

@pytest.mark.parametrize("ua", ["=HYPERLINK(\"http://x\")", "+1+2", "-2+3", "@SUM(A1)", "\tcmd", "\rcmd"])
def test_csv_cells_that_look_like_formulas_are_quoted(ua):
    rec = agx.to_export(_log_row(1, ua=ua, paths=[ua]))
    cells = next(csv.reader(io.StringIO(agx.csv_line(rec))))
    i = agx.COLUMNS.index("ua")
    assert cells[i] == "'" + ua and cells[agx.COLUMNS.index("paths")] == "'" + ua


def test_json_is_not_escaped_for_spreadsheets():
    assert json.loads(agx.json_line(agx.to_export(_log_row(1, ua="=x"))))["ua"] == "=x"


def test_no_export_column_or_value_is_an_ip(client, mem):  # noqa: F811
    _flag(mem)
    assert not any(c == "ip" or c.endswith("_ip") for c in agx.COLUMNS)
    text = client.get("/v1/agent-detection/export?format=json&band=all&from=0&to=3000").text
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)
