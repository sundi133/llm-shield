"""Telemetry pagination (docs/specs/telemetry-pagination.md).

The tiles count every request in the range; the table pages through them 200
at a time, says which rows are on screen, and pins the end of the window on
the first page so later pages do not shift while traffic arrives.
"""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HTML = (ROOT / "static" / "tenant.html").read_text()


def _block() -> str:
    i = HTML.index("// Paging (docs/specs/telemetry-pagination.md)")
    return HTML[i:HTML.index("// ── Agents", i)]


def _node(script: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:800]
    return json.loads(r.stdout.strip().splitlines()[-1])


# ── markup ───────────────────────────────────────────────────────────────

def test_pager_sits_under_the_table():
    i = HTML.index('<div id="telemetry-list"></div>')
    assert HTML.index('id="telemetry-pager"', i) - i < 120


def test_pager_css_uses_tokens_only():
    css = HTML[HTML.index(".tel-pager {"):HTML.index(".telemetry-empty {")]
    assert "#" not in css.replace("#tab", "")            # no raw colours
    for size in re.findall(r"font-size:\s*(\d+)px", css):
        assert int(size) >= 12


# ── pager text and buttons (pure) ────────────────────────────────────────

def _pager(cases):
    return _node(_block() + f"""
const out = {json.dumps(cases)}.map(c => telemetryPagerHtml(...c));
console.log(JSON.stringify(out));""")


def test_pager_pages():
    first, middle, last, one, empty, no_total, hostile, repeated = _pager([
        [0, 200, 4836, False],
        [2000, 200, 4836, False],
        [4800, 36, 4836, False],
        [0, 152, 152, False],
        [0, 0, 0, False],
        [0, 200, None, False],
        [0, 200, "<img src=x onerror=alert(1)>", False],
        [200, 200, 4836, True],
    ])
    assert "Showing 1 to 200 of 4,836" in first and "Older" in first and "Newer" not in first
    assert "Showing 2,001 to 2,200 of 4,836" in middle and "Older" in middle and "Newer" in middle
    assert "Showing 4,801 to 4,836 of 4,836" in last and "Older" not in last and "Newer" in last
    assert "Showing 1 to 152 of 152" in one and "<button" not in one
    assert empty == ""
    assert "Showing 1 to 200" in no_total and " of " not in no_total and "Older" in no_total
    assert "<img" not in hostile and "onerror" not in hostile
    assert "Older" not in repeated and "Newer" in repeated   # old server: stop


# ── the loader, run against a fake server ────────────────────────────────

HARNESS = """
const els = {};
function el(id, value) {
  return els[id] = els[id] || { id, value: value || '', innerHTML: '', textContent: '',
    classList: { _c: new Set(), add(c) { this._c.add(c); }, remove(c) { this._c.delete(c); },
                 contains(c) { return this._c.has(c); } } };
}
global.document = { getElementById: id => id.includes('team') || id.includes('dept') ? null : el(id, id === 'telemetry-range' ? '30' : '') };
let TELEMETRY_TEAMS_LOADED = true;
async function loadTelemetryTeams() {}
async function loadTelemetryDepartments() {}
function _sinceDate(d) { return 'SINCE' + d; }
function updateTelemetrySummary() {}
let rendered = [];
function renderTelemetryEntries(e) { rendered = e; }
const TOTAL = 450;
const calls = [];
let ignoreOffset = false;
let fail = false;
async function apiCall(path) {
  const p = new URL('http://x' + path).searchParams;
  calls.push({ offset: p.get('offset'), until: p.get('until'), limit: p.get('limit'), since: p.get('since') });
  if (fail) throw new Error('boom');
  const off = ignoreOffset ? 0 : Number(p.get('offset'));
  const ids = [];
  for (let i = off; i < Math.min(off + 200, TOTAL); i++) ids.push({ id: 'r' + i });
  return { entries: ids, total: TOTAL, summary: {} };
}
"""


def test_paging_through_every_row_with_a_pinned_end():
    out = _node(_block() + HARNESS + """
(async () => {
  await loadTelemetry(true);
  const p1 = els['telemetry-pager'].innerHTML;
  await telemetryPage(1);
  await telemetryPage(1);
  const p3 = els['telemetry-pager'].innerHTML, last = rendered.map(r => r.id);
  await telemetryPage(1);                         // past the end: stays put
  await telemetryPage(-1);
  const back = rendered[0].id;
  console.log(JSON.stringify({ calls, p1, p3, lastFirst: last[0], lastLen: last.length, back, off: TEL_OFFSET }));
})();""")
    calls = out["calls"]
    assert [c["offset"] for c in calls[:3]] == ["0", "200", "400"]
    assert all(c["limit"] == "200" and c["since"] == "SINCE30" for c in calls)
    assert len({c["until"] for c in calls}) == 1 and calls[0]["until"]    # pinned once
    assert "Showing 1 to 200 of 450" in out["p1"]
    assert "Showing 401 to 450 of 450" in out["p3"] and "Older" not in out["p3"]
    assert out["lastFirst"] == "r400" and out["lastLen"] == 50
    assert out["back"] == "r200" and out["off"] == 200


def test_refresh_and_apply_start_again_with_a_new_end():
    out = _node(_block() + HARNESS + """
(async () => {
  await loadTelemetry(true);
  await telemetryPage(1);
  await new Promise(r => setTimeout(r, 5));
  await loadTelemetry();                          // Apply
  console.log(JSON.stringify({ calls, off: TEL_OFFSET }));
})();""")
    c = out["calls"]
    assert c[2]["offset"] == "0" and out["off"] == 0
    assert c[2]["until"] != c[0]["until"]


def test_newer_never_goes_below_zero():
    out = _node(_block() + HARNESS + """
(async () => { await loadTelemetry(true); await telemetryPage(-1);
  console.log(JSON.stringify(calls.map(c => c.offset))); })();""")
    assert out == ["0", "0"]


def test_old_server_that_ignores_offset_cannot_loop():
    out = _node(_block() + HARNESS + """
(async () => { ignoreOffset = true; await loadTelemetry(true); await telemetryPage(1);
  console.log(JSON.stringify({ pager: els['telemetry-pager'].innerHTML })); })();""")
    assert "Older" not in out["pager"] and "Newer" in out["pager"]


def test_a_failed_page_keeps_the_pager():
    out = _node(_block() + HARNESS + """
(async () => { await loadTelemetry(true); fail = true; await telemetryPage(1);
  console.log(JSON.stringify({ pager: els['telemetry-pager'].innerHTML, off: TEL_OFFSET,
    err: els['telemetry-error'].textContent })); })();""")
    assert out["err"] == "boom" and out["off"] == 0
    assert "Showing 1 to 200 of 450" in out["pager"] and "Older" in out["pager"]


def test_a_slow_earlier_page_does_not_overwrite_a_newer_one():
    body = _block()
    fn = body[body.index("async function loadTelemetry("):]
    assert fn.count("if (seq !== TEL_LOAD) return;") == 2   # after the read, and on error
