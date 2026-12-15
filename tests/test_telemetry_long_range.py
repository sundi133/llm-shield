"""Long telemetry ranges are read in pages, and a failed read is not "no traffic".

On shield.votal.ai (bankco, 2026-12-15) the Overview showed 2,916 requests for
11 days and 0 for 12, 14 and 30 days: the whole window was read with one
ZREVRANGEBYSCORE, which failed once the range held enough rows, and the
failure was swallowed into an empty list.
"""
import asyncio
import json
import pathlib
import time

import pytest

from storage import audit_log

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAX_REPLY = 600          # rows one call may return before the fake "server" refuses


class Fake:
    """A sorted set behind a server that refuses replies over MAX_REPLY rows,
    as Upstash refuses replies over its size limit."""

    upstash = False

    def __init__(self, n, now=None, fail=False):
        now = now or time.time()
        self.rows = [(json.dumps({"id": i, "ts": now - i * 60, "action_taken": "pass",
                                  "latency_ms": 1.0}), now - i * 60) for i in range(n)]
        self.fail = fail
        self.replies = []
        self.on_page = None

    def _range(self, max_score, min_score):
        if self.fail:
            raise ConnectionError("upstream reset")
        hi = float("inf") if max_score == "+inf" else float(max_score)
        lo = float("-inf") if min_score == "-inf" else float(min_score)
        return [m for m, s in sorted(self.rows, key=lambda x: -x[1]) if lo <= s <= hi]

    def _reply(self, rows):
        if len(rows) > MAX_REPLY:
            raise RuntimeError("ERR max response size exceeded")
        self.replies.append(len(rows))
        if self.on_page:
            self.on_page(self)
        return rows

    def zrevrangebyscore(self, key, max_score, min_score, start=None, num=None, offset=None, count=None):
        if self.upstash and start is not None:
            raise TypeError("upstash takes offset/count")
        if not self.upstash and offset is not None:
            raise TypeError("redis-py takes start/num")
        o = start if start is not None else (offset or 0)
        c = num if num is not None else count
        rows = self._range(max_score, min_score)
        return self._reply(rows[o:o + c] if c is not None else rows)

    def zrangebyscore(self, key, min_score, max_score):
        return self._reply(list(reversed(self._range(max_score, min_score))))


class FakeUpstash(Fake):
    upstash = True


@pytest.fixture(params=[Fake, FakeUpstash], ids=["redis-py", "upstash"])
def shape(request):
    return request.param


def _query(monkeypatch, r, since_s, strict=False):
    monkeypatch.setattr(audit_log, "_get_redis", lambda: r)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - since_s))
    return audit_log.AuditLogger()._query_redis({"since": since}, 1000, 0, "bankco", strict)


def test_long_window_is_read_in_pages(monkeypatch, shape):
    r = shape(3000)                                   # 3000 rows a minute apart
    rows = _query(monkeypatch, r, 4000 * 60)
    assert len(rows) == 3000
    assert [e["id"] for e in rows] == list(range(3000))          # newest first, no gaps
    assert max(r.replies) <= audit_log._ROW_PAGE < MAX_REPLY


def test_window_edges(monkeypatch, shape):
    for n in (0, 1, audit_log._ROW_PAGE, audit_log._ROW_PAGE + 1, 2 * audit_log._ROW_PAGE):
        r = shape(n)
        assert len(_query(monkeypatch, r, 10 ** 7)) == n


def test_rows_written_during_the_read_do_not_repeat(monkeypatch, shape):
    r = shape(1200)

    def write_newer(fake):
        fake.on_page = None
        fake.rows.append((json.dumps({"id": "new", "ts": time.time() + 5}), time.time() + 5))

    r.on_page = write_newer                            # a write lands after page 1
    rows = _query(monkeypatch, r, 2000 * 60)
    ids = [e["id"] for e in rows]
    assert len(ids) == len(set(ids)) == 1200           # the upper bound was pinned


def test_a_failed_read_raises_when_asked(monkeypatch, shape):
    r = shape(10, fail=True)
    with pytest.raises(audit_log.TelemetryReadError):
        _query(monkeypatch, r, 3600, strict=True)
    assert _query(monkeypatch, r, 3600) == []          # other callers: unchanged


def test_query_passes_strict_through(monkeypatch):
    r = Fake(10, fail=True)
    monkeypatch.setattr(audit_log, "_get_redis", lambda: r)
    monkeypatch.setattr(audit_log.clickhouse_sink, "read_enabled", lambda: False)
    with pytest.raises(audit_log.TelemetryReadError):
        asyncio.run(audit_log.AuditLogger().query(
            filters={"since": "2026-01-01T00:00:00Z"}, tenant_id="bankco", strict=True))


def test_stats_read_in_pages(monkeypatch, shape):
    from datetime import datetime, timedelta, timezone
    r = shape(2500)
    monkeypatch.setattr(audit_log, "_get_redis", lambda: r)
    stats = audit_log.AuditLogger()._stats_redis(
        datetime.now(timezone.utc) - timedelta(days=30), "bankco")
    assert stats["total_requests"] == 2500
    assert max(r.replies) <= audit_log._ROW_PAGE


def test_telemetry_route_answers_503_not_an_empty_window():
    src = (ROOT / "api" / "routes_tenant_self.py").read_text()
    fn = src[src.index('@router.get("/me/telemetry")'):]
    fn = fn[:fn.index("\n@router.")]
    assert "strict=True" in fn
    assert "except TelemetryReadError" in fn and "status_code=503" in fn
    # the count repair (which rewrites hour counts from this read) runs only
    # after a read that succeeded
    assert fn.index("except TelemetryReadError") < fn.index("_schedule_count_repair(")


def test_overview_shows_dashes_on_a_failed_read():
    html = (ROOT / "static" / "tenant.html").read_text()
    fn = html[html.index("function _ovRenderNumbers("):]
    fn = fn[:fn.index("\nfunction ")]
    assert "tel.e" in fn and "'--'" in fn
