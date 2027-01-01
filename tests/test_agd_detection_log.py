"""Detection history, task 2 (docs/specs/agd-attribution-export.md 3.2, 4 and 8).

Pins: a row is written on a band change, on new flagged evidence (attribution,
decoy hit, link) and on a first declared agent; nothing for a steady
human-like session or a first quiet score; enqueue failing never breaks
process_tenant; the flag set without ClickHouse stays off with one log; rows
carry no IP; raw clients get rows on a band change; the history route reads
through query() with the tenant bound from the credential, answers enabled
false when off, 503 when ClickHouse is down, 400 on a bad range.
"""
import json
import logging
import re

import pytest

from core.agent_detection import history as dlog
from core.agent_detection import scoring, sitekeys, stream, tagless_score as ts_, traps, worker
from storage import clickhouse_sink
from storage import tenant_store as ts
from tests.test_agd_linked_owner import O, U, _e, _owner_fetches_decoy, _user_uses_code

T = "acme"
FLAG = "SHIELD_AGD_" + "HISTORY"


@pytest.fixture
def rows(monkeypatch):
    """History on, ClickHouse writes captured."""
    got = []
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(clickhouse_sink, "enqueue", lambda table, row: got.append((table, row)) or True)
    return got


@pytest.fixture
def mem(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    for m in (stream, sitekeys, traps, worker):
        m._reset_memory_for_tests()
    yield worker.MemoryStore()
    for m in (stream, sitekeys, traps, worker):
        m._reset_memory_for_tests()


def _run(mem, *entries, now=2000.0):
    for e in entries:
        stream.append(T, e)
    return worker.process_tenant(mem, T, now=now)


def _human(shs="a" * 24, ts=1000.0):
    return {**_e("load", shs, ts), "req": {"ts": ts, "net_hash": "n1", "hints": {}, "origin": "",
                                          "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                                                "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"},
            "device": {"renderer": "Apple M3", "renderer_class": "gpu"}}


# ── when to write ───────────────────────────────────────────────────────

M = dlog.session_mark


def _mark(band, attr=("", ""), decoys=0, links=0, declared=""):
    return (band, attr, decoys, links, declared)


@pytest.mark.parametrize("before,after,want", [
    (_mark(None), _mark("human_like"), False),                         # first quiet score
    (_mark(None), _mark("grey"), True),                                # first score flagged
    (_mark("human_like"), _mark("human_like", decoys=1), False),       # not flagged: no row
    (_mark("grey"), _mark("clear_agent"), True),                       # band change
    (_mark("clear_agent"), _mark("human_like"), True),                 # band change down
    (_mark("grey"), _mark("grey"), False),                             # nothing new
    (_mark("grey"), _mark("grey", attr=("curl", "low")), True),        # new attribution
    (_mark("grey", attr=("curl", "low")), _mark("grey", attr=("curl", "medium")), True),
    (_mark("clear_agent"), _mark("clear_agent", decoys=2), True),      # new decoy hit
    (_mark("clear_agent"), _mark("clear_agent", links=1), True),       # new link
    (_mark("human_like"), _mark("human_like", declared="Agent"), True),  # first declared agent
    (_mark("human_like", declared="Agent"), _mark("human_like", declared="Agent"), False),
    (_mark("none"), _mark("none"), False),                             # raw client, quiet
    (_mark(None), _mark("none"), False),
    (_mark("none"), _mark("needs_review"), True),
    (_mark("proof"), _mark("proof", decoys=3), True),
])
def test_should_write(before, after, want):
    assert dlog.should_write(before, after) is want


# ── the worker writes rows ──────────────────────────────────────────────

def test_a_session_flagged_this_cycle_writes_one_row_without_ip(mem, rows):
    done = _run(mem, _owner_fetches_decoy(), _user_uses_code("D3"))
    assert done["logged"] == 2 and {r["id"] for _, r in rows} == {O, U}
    assert {t for t, _ in rows} == {"agd_detections"}
    _, r = next(x for x in rows if x[1]["id"] == U)
    assert r["kind"] == "tag_session" and r["band"] == "clear_agent" and r["band_before"] == ""
    assert r["tenant_id"] == T and r["site_key"] == "k" and r["net_hashes"] == ["n1"]
    assert O in r["links"] and r["decoy_hits"] >= 1 and r["attr_name"] == "Python requests"
    assert json.loads(r["attr_evidence"])["evidence"][0]["kind"] == "ua"
    assert isinstance(json.loads(r["findings"]), list) and r["reasons"]
    flat = json.dumps(r)
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", flat) and '"ip"' not in flat


def test_a_steady_human_session_writes_nothing(mem, rows):
    _run(mem, _human(), now=2000.0)
    _run(mem, _human(ts=1100.0), now=2100.0)
    assert rows == []


def test_nothing_new_next_cycle_writes_nothing_more(mem, rows):
    _run(mem, _owner_fetches_decoy(), _user_uses_code("D3"))
    n = len(rows)
    _run(mem, _e("load", "b" * 24, 1200.0), now=2200.0)       # an unrelated quiet session
    assert len(rows) == n


def test_history_off_writes_nothing(mem, monkeypatch):
    got = []
    monkeypatch.setattr(clickhouse_sink, "enqueue", lambda table, row: got.append(row) or True)
    monkeypatch.delenv(FLAG, raising=False)
    done = _run(mem, _owner_fetches_decoy(), _user_uses_code("D3"))
    assert got == [] and done["logged"] == 0


def test_enqueue_failing_never_breaks_the_cycle(mem, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)

    def boom(*a, **k):
        raise RuntimeError("clickhouse")
    monkeypatch.setattr(clickhouse_sink, "enqueue", boom)
    done = _run(mem, _owner_fetches_decoy(), _user_uses_code("D3"))
    assert done["clear_agent"] == 2 and done["logged"] == 0
    assert mem.sessions[T][U]["verdict"]["band"] == "clear_agent"


def test_a_row_builder_failing_never_breaks_the_cycle(mem, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(dlog, "session_row", lambda *a, **k: 1 / 0)
    done = _run(mem, _owner_fetches_decoy(), _user_uses_code("D3"))
    assert done["clear_agent"] == 2 and done["logged"] == 0


def test_the_flag_without_clickhouse_stays_off_with_one_log(monkeypatch, caplog):
    monkeypatch.setenv(FLAG, "clickhouse")
    monkeypatch.setattr(clickhouse_sink, "write_enabled", lambda: False)
    monkeypatch.setattr(dlog, "_warned", False)
    with caplog.at_level(logging.ERROR):
        assert dlog.enabled() is False and dlog.enabled() is False
    assert sum("detection history is off" in r.message for r in caplog.records) == 1
    monkeypatch.setattr(clickhouse_sink, "write_enabled", lambda: True)
    assert dlog.enabled() is True
    monkeypatch.setenv(FLAG, "off")
    assert dlog.enabled() is False


# ── raw clients ─────────────────────────────────────────────────────────

def test_a_raw_client_band_change_writes_a_row(rows, monkeypatch):
    from tests.test_agd_tagless_score import _agent_trace
    import fakeredis
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(ts_, "_allow_service", lambda tenant: True)
    recs = _agent_trace(ua="python-requests/2.32.3")
    ts_.score_batch(T, recs, r, now=recs[-1]["ts"] / 1000 + 1)
    got = [row for t, row in rows if row["kind"] == "raw_client"]
    assert len(got) == 1
    row = got[0]
    assert row["band"] == "needs_review" and row["band_before"] == "none"
    assert row["attr_name"] == "Python requests" and row["paths"] and row["requests"] == len(recs)
    assert "signals" in json.loads(row["findings"]) and row["net_hashes"] == []
    rows.clear()
    ts_.score_batch(T, recs[-1:], r, now=recs[-1]["ts"] / 1000 + 2)       # same verdict again
    assert [row for t, row in rows if row["kind"] == "raw_client"] == []


# ── reads ───────────────────────────────────────────────────────────────

def test_read_binds_the_tenant_and_decodes(monkeypatch):
    seen = {}

    def fake_query(sql, params=None, *, tenant_id, timeout_s=None):
        seen.update(sql=sql, params=params, tenant=tenant_id)
        return [{"kind": "tag_session", "id": U, "first_seen_ms": 1000, "last_seen_ms": 5000, "updated_ms": 6000,
                 "band": "clear_agent", "score": "0.91", "findings": "[]", "attr_evidence": "{\"evidence\": []}",
                 "requests": "4", "decoy_hits": "1", "trap_hits": "0", "declared_verified": "0"}]
    monkeypatch.setattr(clickhouse_sink, "query", fake_query)
    got = dlog.read(T, since=100.0, until=200.0, bands=("clear_agent", "grey"), kind="tag_session", limit=10)
    assert seen["tenant"] == T and "{tenant_id:String}" in seen["sql"] and "LIMIT 1 BY kind, id" in seen["sql"]
    assert seen["params"] == {"since": 100000, "until": 200000, "lim": 10, "off": 0, "kind": "tag_session",
                              "b0": "clear_agent", "b1": "grey"}
    assert got[0]["last_seen"] == 5.0 and got[0]["score"] == 0.91 and got[0]["requests"] == 4
    assert got[0]["findings"] == [] and "last_seen_ms" not in got[0]


@pytest.fixture
def client(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_agent_detection as rad
    monkeypatch.setattr(rad, "_on", lambda: None)
    monkeypatch.setattr(rad, "_tenant", lambda request: request.headers.get("x-test-tenant", T))
    app = FastAPI()
    app.include_router(rad.router)
    return TestClient(app)


def test_route_when_off_says_so(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: False)
    r = client.get("/v1/agent-detection/history")
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["detections"] == []


def test_route_reads_the_callers_tenant_only(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    seen = {}

    def fake_read(tenant, **kw):
        seen.update(tenant=tenant, **kw)
        return [{"kind": "raw_client", "id": "c1", "band": "needs_review", "first_seen": 1.0, "last_seen": 2.0,
                 "attr_name": "curl", "attr_category": "http_library", "attr_confidence": "low",
                 "attr_evidence": {"evidence": [{"kind": "ua", "value": "curl/8", "supports": "curl"}], "conflicts": []},
                 "findings": {"signals": {"H5": True}}, "ua": "curl/8", "paths": ["/api/x"]}]
    monkeypatch.setattr(dlog, "read", fake_read)
    r = client.get("/v1/agent-detection/history?tenant=other&kind=raw_client&from=2026-12-01T00:00:00Z"
                   "&to=2026-12-02T00:00:00Z", headers={"x-test-tenant": "acme"})
    assert r.status_code == 200 and seen["tenant"] == "acme" and seen["kind"] == "raw_client"
    assert seen["bands"] == ("clear_agent", "grey", "needs_review", "proof")
    d = r.json()["detections"][0]
    assert d["attribution"]["display"] == "Says it is curl" and d["signals"] == {"H5": True}
    assert d["shs"] is None and d["findings"] == [] and d["pages"] == ["/api/x"]


def test_route_answers_503_when_clickhouse_is_down(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)

    def down(*a, **k):
        raise clickhouse_sink.TelemetryStoreUnavailable("HTTP 503")
    monkeypatch.setattr(dlog, "read", down)
    r = client.get("/v1/agent-detection/history")
    assert r.status_code == 503 and "export the last 24 hours" in r.json()["detail"]


@pytest.mark.parametrize("qs", ["from=200&to=100", "from=0&to=99999999", "from=yesterday", "band=nope",
                                "kind=sessions"])
def test_route_rejects_bad_parameters(client, monkeypatch, qs):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(dlog, "read", lambda *a, **k: [])
    assert client.get(f"/v1/agent-detection/history?{qs}").status_code == 400


def test_route_declared_band_filters_to_declared_agents(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    monkeypatch.setattr(dlog, "read", lambda *a, **k: [
        {"kind": "tag_session", "id": "a" * 24, "band": "human_like", "declared_name": "Agent", "declared_by": "ua"},
        {"kind": "tag_session", "id": "b" * 24, "band": "grey"}])
    d = client.get("/v1/agent-detection/history?band=declared").json()["detections"]
    assert [x["id"] for x in d] == ["a" * 24] and d[0]["declared"]["name"] == "Agent"
