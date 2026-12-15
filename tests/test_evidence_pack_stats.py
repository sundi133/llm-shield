"""Evidence pack audit stats.

storage/evidence_pack.py called the async AuditLogger.get_stats() without
await, so it got a coroutine back and `.get(...)` on it raised: every
POST /v1/tenant/me/compliance/evidence-pack failed. These tests pin the fix:
the pack counts the audit log through get_stats_sync (Redis and ClickHouse),
a bare YYYY-MM-DD start means midnight UTC, and the route runs the
synchronous build on the portal read pool, off the event loop.
"""
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from storage import audit_log
from storage.evidence_pack import generate_evidence_pack

START = "2026-11-01"
START_TS = datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp()


class _Zset:
    """Just the ZSET reads get_stats uses, redis-py and Upstash alike."""

    def __init__(self, rows):
        self.rows = rows                              # [(member, score)]
        self.min_scores = []

    def zrangebyscore(self, key, min_score, max_score):
        self.min_scores.append(float(min_score))
        return [m for m, s in sorted(self.rows, key=lambda x: x[1])
                if s >= float(min_score)]

    def zrevrangebyscore(self, key, max_score, min_score, start=0, num=None, offset=None, count=None):
        # the paged read (storage.audit_log._read_window): record the bound once
        o = offset if offset is not None else start
        if o == 0:
            self.min_scores.append(float(min_score))
        c = count if count is not None else num
        rows = [m for m, s in sorted(self.rows, key=lambda x: -x[1])
                if float(min_score) <= s <= float(max_score)]
        return rows[o:o + c] if c is not None else rows[o:]

    def zrange(self, key, start, stop):
        return [m for m, _ in sorted(self.rows, key=lambda x: x[1])]


def _entry(action, latency=10.0, triggered=()):
    return json.dumps({"action_taken": action, "latency_ms": latency,
                       "guardrails_triggered": list(triggered)})


def _rows():
    return [
        (_entry("pass"), START_TS - 60),                       # before the window
        (_entry("block", triggered=["pii"]), START_TS + 10),
        (_entry("pass"), START_TS + 20),
        (_entry("block", triggered=["pii", "jailbreak"]), START_TS + 30),
        (_entry("pass"), START_TS + 40),
    ]


def test_the_pack_counts_the_audit_log_on_redis():
    r = _Zset(_rows())
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        pack = generate_evidence_pack(tenant_id="t1", start_date=START,
                                      end_date="2026-12-01", framework="generic", fmt="json")
    assert pack["summary"]["total_requests"] == 4
    assert pack["summary"]["blocked_count"] == 2
    assert pack["summary"]["block_rate_pct"] == 50.0
    # midnight UTC, not the server's local midnight
    assert r.min_scores == [START_TS]


def test_the_pack_counts_the_audit_log_on_clickhouse():
    seen = {}

    def fake_stats(tenant_id, since=None):
        seen["args"] = (tenant_id, since)
        return {"total_requests": 7, "blocked_count": 1, "block_rate": 0.1429,
                "top_guardrails": [], "avg_latency_ms": 3.0}

    from storage import telemetry_queries
    with patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=True), \
            patch.object(telemetry_queries, "audit_stats", fake_stats):
        pack = generate_evidence_pack(tenant_id="t1", start_date=START,
                                      end_date="2026-12-01", framework="generic", fmt="json")
    assert pack["summary"]["total_requests"] == 7
    assert pack["summary"]["blocked_count"] == 1
    assert seen["args"] == ("t1", datetime(2026, 11, 1, tzinfo=timezone.utc))


def test_get_stats_sync_matches_get_stats():
    import asyncio
    r = _Zset(_rows())
    lg = audit_log.AuditLogger()
    since = datetime(2026, 11, 1, tzinfo=timezone.utc)
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        want = asyncio.run(lg.get_stats(since=since, tenant_id="t1"))
        got = lg.get_stats_sync(since=since, tenant_id="t1")
    assert got == want
    assert got["total_requests"] == 4


@pytest.fixture(scope="module")
def app():
    import admin_app
    return admin_app.app


def test_the_route_returns_the_pack_and_builds_it_on_the_read_pool(app, monkeypatch):
    from starlette.testclient import TestClient
    import api.routes_evidence as routes_evidence
    from storage.tenant_store import create_tenant

    ran = []
    real = audit_log.run_read

    async def spy(fn, *a, **k):
        ran.append(getattr(fn, "__name__", repr(fn)))
        return await real(fn, *a, **k)
    monkeypatch.setattr(routes_evidence, "run_read", spy)

    tid = "evp" + uuid.uuid4().hex[:8]
    key = "sk-evp-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key})
    with patch.object(audit_log, "_get_redis", return_value=_Zset(_rows())), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        rsp = c.post("/v1/tenant/me/compliance/evidence-pack",
                     json={"start_date": START, "end_date": "2026-12-01"})
    assert rsp.status_code == 200, rsp.text
    assert rsp.json()["summary"]["total_requests"] == 4
    assert ran == ["generate_evidence_pack"]


# ---------------------------------------------------------------- HTML output

_EVIL = '<script>alert(1)</script>'


def test_the_html_pack_escapes_every_tenant_value():
    """Role, guardrail and agent names are tenant-chosen. The pack used to join
    role and guardrail lists into the HTML unescaped; this fix also makes the
    endpoint work, so the HTML is now reachable."""
    from storage.evidence_pack import _render_html
    data = {
        "tenant_id": _EVIL,
        "period": {"start": _EVIL, "end": "2026-12-01"},
        "summary": {},
        "guardrail_effectiveness": [{"guardrail": _EVIL, "trend": _EVIL}],
        "blocked_decisions": [{"timestamp": _EVIL, "guardrail": _EVIL, "tool_name": _EVIL,
                               "user_role": _EVIL, "reason": _EVIL}],
        "admin_actions": [{"timestamp": _EVIL, "action": _EVIL, "actor": _EVIL,
                           "metadata": {"k": _EVIL}}],
        "agent_registry": {_EVIL: {"name": _EVIL, "tools": [], "roles": [_EVIL, "ok"],
                                   "status": _EVIL}},
        "policy_config": {"plan": _EVIL, "input_guardrails": [_EVIL],
                          "output_guardrails": [_EVIL], "rbac_roles": [_EVIL]},
    }
    out = _render_html(data, "generic")
    assert "<script" not in out.lower()
    assert "&lt;script&gt;" in out


def test_the_html_route_sends_a_no_script_csp(app):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant

    tid = "evp" + uuid.uuid4().hex[:8]
    key = "sk-evp-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key})
    with patch.object(audit_log, "_get_redis", return_value=_Zset(_rows())), \
            patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
        rsp = c.post("/v1/tenant/me/compliance/evidence-pack",
                     json={"start_date": START, "end_date": "2026-12-01", "format": "html"})
    assert rsp.status_code == 200, rsp.text
    assert rsp.headers["content-type"].startswith("text/html")
    csp = rsp.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp
    assert ">4<" in rsp.text                      # the total_requests card
