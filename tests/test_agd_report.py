"""Detection report, task 4 (docs/specs/agd-attribution-export.md 4, D1 A and 8).

Pins: format=pdf returns a print-ready HTML attachment with a no-script CSP;
the cover, counts by verdict and tool category, top tools and the flagged
detections with evidence are there; the most serious come first and only 50
are detailed; every attacker-controlled value is escaped; Arial and no em
dashes; the empty, truncated and 24-hour-only notes; 503 when ClickHouse is
down; the audit records format pdf and counts; the tenant comes from the
credential; no IP.
"""
import re

import pytest

from core.agent_detection import history as dlog
from core.agent_detection import report
from storage import clickhouse_sink
from tests.test_agd_export import _flag, _log_row, client  # noqa: F401
from tests.test_agd_detection_log import mem  # noqa: F401
from tests.test_agd_linked_owner import U

EM_DASH = "\u2014"


def _build(rows, **kw):
    kw.setdefault("limit", 50_000)
    return report.build(rows, tenant="acme", since=0.0, until=86_400.0 * 7, source=kw.pop("source", "clickhouse"),
                        generated=86_400.0 * 7, **kw)


def _attr(name, cat, conf, kind="ua", value="x"):
    import json
    return {"attr_name": name, "attr_category": cat, "attr_confidence": conf,
            "attr_evidence": json.dumps({"evidence": [{"kind": kind, "value": value, "supports": name}],
                                         "conflicts": []})}


# ── content ─────────────────────────────────────────────────────────────

def test_the_report_has_cover_counts_tools_and_evidence():
    rows = [_log_row(1, band="clear_agent", score=0.93, **_attr("Playwright", "automation_framework", "high",
                                                                  "automation", "a browser-control (CDP) client is attached")),
            _log_row(2, band="grey", **_attr("curl", "http_library", "low", value="curl/8.5")),
            _log_row(3, band="human_like"),
            _log_row(4, kind="raw_client", band="needs_review", score=0.0,
                     findings={"signals": {"H5": True}}, **_attr("curl", "http_library", "low", value="curl/8.5"))]
    page, n, truncated = _build(rows)
    assert (n, truncated) == (4, False)
    assert page.startswith("<!DOCTYPE html>") and "font-family: Arial" in page and EM_DASH not in page
    assert "Tenant</td><td>acme" in page and "Detection history (ClickHouse)" in page
    assert "4 (3 flagged; 3 tag visits, 1 raw client)" in page
    assert "<td>Likely AI agent</td><td>1</td>" in page and "<td>Likely human</td><td>1</td>" in page
    assert page.count("<td>Needs review</td>") == 1 and "<td>Needs review</td><td>2</td>" in page   # grey + needs_review
    assert " UTC to " in page.split("Flagged detections", 1)[1] and "T00:" not in page
    assert "<td>HTTP library or script</td><td>2</td>" in page and "<td>Not identified</td><td>1</td>" in page
    tools = page.split("Top 10 tools", 1)[1].split("Flagged detections", 1)[0]
    assert tools.index("curl") < tools.index("Playwright")           # more flagged detections first
    assert "<td>curl</td><td>HTTP library or script</td><td>2</td><td>2</td><td>Low</td>" in tools
    dets = page.split("Flagged detections", 1)[1]
    assert dets.count('class="det"') == 3                             # the human-like one is not detailed
    assert dets.index("1. Likely AI agent · score 93") < dets.index("Needs review")
    assert "Automation trace: <code>a browser-control (CDP) client is attached</code>" in dets
    assert "HTTP tool or script" in dets and "Raw client" in dets


def test_only_the_50_most_serious_are_detailed_most_serious_first():
    rows = [_log_row(i, band="grey", score=i / 1000) for i in range(80)] + [_log_row(500, band="clear_agent", score=0.5)]
    page, n, _ = _build(rows)
    dets = page.split("Flagged detections", 1)[1]
    assert n == 81 and dets.count('class="det"') == 50
    assert "1. Likely AI agent" in dets
    assert f"<code>{500:024x}</code>" in dets and f"<code>{79:024x}</code>" in dets
    assert f"<code>{0:024x}</code>" not in dets                       # the least serious were dropped


def test_attacker_values_are_escaped_and_scripts_cannot_run():
    evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    rows = [_log_row(1, band="clear_agent", ua=evil, paths=[evil], reasons=[evil], findings=[{"text": evil}],
                     ja4s=[evil], links=[evil], **_attr(evil, "scanner", "low", value=evil))]
    page, _, _ = _build(rows)
    assert "<script>" not in page and "<img" not in page and "onerror=alert(2)>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert f'content="{report.CSP.replace(chr(39), "&#x27;")}"' in page and "default-src 'none'" in report.CSP
    assert "script-src" not in report.CSP


def test_empty_range_says_so():
    page, n, _ = _build([])
    assert n == 0 and "No detections in this range." in page and "No tool was identified" in page


def test_human_only_range_says_nothing_flagged():
    page, _, _ = _build([_log_row(1, band="human_like")])
    assert "Nothing flagged in this range." in page


def test_truncated_and_24_hour_only_notes():
    page, n, truncated = _build([_log_row(i) for i in range(5)], limit=3, source="recent")
    assert (n, truncated) == (3, True)
    assert "stopped at 3 detections" in page
    assert "covers only the last 24 hours" in page and "Last 24 hours (history is off or unavailable)" in page


# ── route ───────────────────────────────────────────────────────────────

def test_format_pdf_is_a_print_ready_attachment(client, mem):  # noqa: F811
    _flag(mem)
    r = client.get("/v1/agent-detection/export?format=pdf&from=0&to=3000")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert re.fullmatch(r'attachment; filename="agent-detections-acme-\d{8}-\d{8}\.html"',
                        r.headers["content-disposition"])
    assert r.headers["content-security-policy"] == report.CSP and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-shield-export-rows"] == "2" and r.headers["x-shield-export-source"] == "recent"
    assert "Save as PDF" in r.headers["x-shield-export-note"]
    assert f"<code>{U}</code>" in r.text and "Python requests" in r.text
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", r.text)
    tid, action, meta = client.audits[-1]
    assert (tid, action, meta["format"], meta["rows"]) == ("acme", "agd_export", "pdf", 2)


def test_pdf_reads_the_callers_tenant_and_503s_when_clickhouse_is_down(client, monkeypatch):
    monkeypatch.setattr(dlog, "enabled", lambda: True)
    seen = []

    def down(tenant, **k):
        seen.append(tenant)
        raise clickhouse_sink.TelemetryStoreUnavailable("HTTP 503")
    monkeypatch.setattr(dlog, "read", down)
    r = client.get("/v1/agent-detection/export?format=pdf&tenant=other", headers={"x-test-tenant": "beta"})
    assert r.status_code == 503 and "export the last 24 hours" in r.json()["detail"]
    assert seen == ["beta"] and client.audits == []


def test_pdf_counts_toward_the_rate_limit(client):
    codes = [client.get(f"/v1/agent-detection/export?format={f}&from=0&to=3000").status_code
             for f in ("pdf", "csv", "pdf", "json", "pdf", "csv", "pdf")]
    assert codes[:6] == [200] * 6 and codes[6] == 429


@pytest.mark.parametrize("path", ["core/agent_detection/report.py", "static/agent-detection-ui.js"])
def test_no_em_dashes_in_customer_facing_text(path):
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    text = (root / path).read_text()
    if path.endswith(".js"):                  # only the new export and report wording
        text = text.split("── Export", 1)[1].split("function bandSelect", 1)[0]
    assert EM_DASH not in text
