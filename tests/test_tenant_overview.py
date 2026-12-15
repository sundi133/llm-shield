"""Overview page (docs/specs/overview-redesign.md).

Pins the layout, the pure helpers that turn API rows into the chart, the
block breakdown and the attention order, and the two rules the old page
broke: a check that could not run never shows 0, and the guardrail breakdown
comes from blocked rows so it always agrees with the Blocked number.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()
BLOCK = HTML[HTML.index("// ── Overview (docs/specs/overview-redesign.md)"):HTML.index("// ── Policies CRUD")]
PANE = HTML[HTML.index('<div id="tab-overview"'):HTML.index("<!-- Tool Policies -->")]


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", BLOCK, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^// ──", BLOCK[m.end():], re.M)
    return BLOCK[m.start():m.end() + (nxt.start() if nxt else len(BLOCK))]


def _const(name: str) -> str:
    m = re.search(rf"^const {name} = .*?;\n", BLOCK, re.M | re.S)
    assert m, name
    return m.group(0)


ESC = HTML[HTML.index("function _esc(s) {"):]
ESC = ESC[:ESC.index("\n}\n") + 3]
HELPERS = _fn("_ovNum") + _fn("_ovFmt") + ESC


def _node(src: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30,
                       env={**os.environ, "TZ": "UTC"})
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


# ── Layout ────────────────────────────────────────────────────────────────

def test_ids_other_code_uses_are_kept():
    for i in ("welcome-title", "session-badge", "first-run-card", "first-run-sub",
              "overview-findings-card", "overview-findings", "overview-stats",
              "overview-policies", "overview-tool-activity", "overview-top-guardrails"):
        assert f'id="{i}"' in PANE, i


def test_sections_in_question_order():
    order = ["first-run-card", "overview-findings-card", "overview-stats", "overview-blocks-chart",
             "overview-top-guardrails", "overview-ai", "overview-devices", "overview-recent-blocks",
             "overview-policies", "overview-tool-card"]
    pos = [PANE.index(f'id="{i}"') for i in order]
    assert pos == sorted(pos)


def test_range_control():
    rng = PANE[PANE.index('id="overview-range"'):]
    rng = rng[:rng.index("</div>")]
    assert re.findall(r'data-days="(\d+)"', rng) == ["1", "7", "14", "30"]
    assert re.findall(r'onclick="ovSetRange\((\d+)\)"', rng) == ["1", "7", "14", "30"]
    assert 'data-days="7" aria-pressed="true" class="active"' in rng
    assert "let OV_DAYS = 7;" in BLOCK


def test_tool_card_starts_hidden_and_only_shows_with_tool_calls():
    assert 'class="card ov-card hidden" id="overview-tool-card"' in PANE
    assert "toolCard.classList.toggle('hidden', !tools.length)" in _fn("_ovRenderTools")


# Nothing the old page showed is lost (spec section 1, "Nothing lost").

def test_tenant_id_and_registered_agents_still_shown():
    render = _fn("renderOverview")
    assert "'Tenant ' + t.tenant_id" in render
    assert "const reg = (t.agents || []).length;" in render
    assert 'id="overview-ai-registered"' in PANE


def test_recent_switch_keeps_the_all_activity_table():
    sw = PANE[PANE.index('id="overview-recent-switch"'):]
    sw = sw[:sw.index("</div>")]
    assert re.findall(r"onclick=\"ovSetRecent\('(\w+)'\)\"", sw) == ["blocks", "all"]
    recent = _fn("_ovRenderRecent")
    for col in ("<th>When</th>", "<th>Agent</th>", "<th>Message</th>", "<th>Status</th>",
                "<th>Tools</th>", "<th>Latency</th>"):
        assert col in recent, col
    assert "${_esc(msg || '--')}" in recent          # the old card wrote messages unescaped
    assert "OV_LAST = { tel, blk };" in _fn("loadOverviewAnalytics")


def test_flagged_not_blocked_is_still_shown():
    f = _fn("_ovRenderBlocks")
    assert "ovFlaggedBreakdown(tel.d.entries || [])" in f
    assert "k !== 'pass' && k !== 'block'" in f


def test_flagged_breakdown_skips_blocked_rows():
    g = lambda name, ok: {"guardrail": name, "passed": ok}  # noqa: E731
    rows = [
        {"status": "warn", "input_guardrails": [g("toxicity", False)]},
        {"status": "redact", "output_guardrails": [g("pii_leakage", False), g("pii_leakage", False)]},
        {"status": "block", "input_guardrails": [g("toxicity", False)]},
        {"blocked": True, "status": "", "input_guardrails": [g("toxicity", False)]},
        {"status": "pass", "input_guardrails": [g("toxicity", True)]},
        {"status": "warn"},
    ]
    out = _node(_fn("ovFlaggedBreakdown") + f"console.log(JSON.stringify(ovFlaggedBreakdown({json.dumps(rows)})));")
    assert out == [{"name": "pii_leakage", "count": 1}, {"name": "toxicity", "count": 1}]


def test_old_tiles_are_gone():
    render = _fn("renderOverview")
    for gone in ("<div class=\"stat-label\">Active Agents", "Requests Today"):
        assert gone not in render, gone
    assert "overview-recent-activity" not in HTML


# ── Reads ─────────────────────────────────────────────────────────────────

def test_breakdown_comes_from_blocked_rows_only():
    assert "/v1/tenant/me/telemetry?limit=200&status=block&since=${since}" in _fn("loadOverviewAnalytics")
    f = _fn("_ovRenderBlocks")
    assert "const rows = blk.d.entries || [];" in f
    assert "ovBlockBreakdown(rows)" in f and "ovBucketBlocks(rows, days, Date.now())" in f
    # the all-traffic read is not used for the breakdown any more
    assert "guardrailCounts" not in BLOCK


def test_late_answer_for_an_old_range_is_dropped():
    f = _fn("loadOverviewAnalytics")
    assert f.index("const seq = ++OV_LOAD;") < f.index("await Promise.all(")
    assert f.count("if (seq !== OV_LOAD) return;") == 2          # after each phase
    g = _fn("loadOverviewFindings")
    assert g.index("const seq = ++OV_FIND;") < g.index("await Promise.all(")
    assert g.count("if (seq !== OV_FIND) return;") == 2


def test_not_set_up_is_not_an_error():
    get = _fn("_ovGet")
    assert "if (r.status === 404) return { missing: true };" in get
    find = _fn("loadOverviewFindings") + _fn("_ovRenderFindings")
    for path in ("/v1/tenant/me/aibom/drift", "/v1/tenant/me/discovery/inventory?limit=1",
                 "/v1/tenant/me/devices?limit=1"):
        assert f"_ovGet('{path}')" in find, path
    assert "if (!inv.missing)" in find and "if (!dev.missing &&" in find
    assert "if (drift.missing)" in find and "noBaseline: true" in find


# ── Pure helpers (node) ──────────────────────────────────────────────────

NOW = "Date.UTC(2026, 11, 14, 15, 30)"


def _buckets(rows, days):
    src = _fn("ovBucketBlocks") + (
        f"const b = ovBucketBlocks({json.dumps(rows)}, {days}, {NOW});"
        "console.log(JSON.stringify(b.map(x => [new Date(x.start).toISOString(), x.count])));")
    return _node(src)


def test_daily_buckets_end_today_and_skip_older_rows():
    rows = [{"timestamp": t} for t in (
        "2026-12-14T09:00:00Z", "2026-12-14T15:00:00Z", "2026-12-09T23:59:00Z",
        "2026-12-08T00:00:00Z", "2026-12-07T23:59:59Z", "garbage", "")]
    b = _buckets(rows, 7)
    assert [x[0][:10] for x in b] == [f"2026-12-{d:02d}" for d in range(8, 15)]
    assert [x[1] for x in b] == [1, 1, 0, 0, 0, 0, 2]


def test_hourly_buckets_for_24h():
    rows = [{"timestamp": "2026-12-14T15:10:00Z"}, {"timestamp": "2026-12-13T16:00:00Z"},
            {"timestamp": "2026-12-13T15:59:00Z"}, {"timestamp": "2026-12-14T20:00:00Z"}]
    b = _buckets(rows, 1)
    assert len(b) == 24
    assert b[0][0] == "2026-12-13T16:00:00.000Z" and b[-1][0] == "2026-12-14T15:00:00.000Z"
    assert b[0][1] == 1                      # 16:00 yesterday is the first bucket
    assert b[-1][1] == 2                     # now, plus a row from the future
    assert sum(x[1] for x in b) == 3         # 15:59 yesterday is outside


def test_thirty_day_buckets():
    assert len(_buckets([], 30)) == 30


def _breakdown(rows):
    return _node(_fn("ovBlockBreakdown") + f"console.log(JSON.stringify(ovBlockBreakdown({json.dumps(rows)})));")


def test_breakdown_accounts_for_every_block():
    g = lambda name, ok: {"guardrail": name, "passed": ok}  # noqa: E731
    rows = [
        {"input_guardrails": [g("toxicity", True), g("adversarial_detection", False)]},
        {"input_guardrails": [g("adversarial_detection", False)], "output_guardrails": [g("pii_leakage", False)]},
        {"input_guardrails": [g("custom_policy_input", False), g("custom_policy_input", False)]},
        {"input_guardrails": [g("toxicity", True)]},
        {"block_reason": "device rule"},
        {"input_guardrails": [{"name": "regex_pattern", "passed": False}]},
    ]
    assert _breakdown(rows) == [
        {"name": "adversarial_detection", "count": 2},   # ties by name, case ignored
        {"name": "Not recorded", "count": 2},
        {"name": "custom_policy_input", "count": 1},   # twice in one row counts once
        {"name": "pii_leakage", "count": 1},
        {"name": "regex_pattern", "count": 1},
    ]
    assert _breakdown([]) == []


def _order(tiles):
    src = HELPERS + _const("OV_SEV_RANK") + _fn("ovOrderTiles") + (
        f"console.log(JSON.stringify(ovOrderTiles({json.dumps(tiles)}).map(t => t.k)));")
    return _node(src)


def test_open_items_first_by_severity_then_setup_then_errors_then_clean():
    tiles = [
        {"k": "grants", "sev": "grey", "count": 131},
        {"k": "clean-red", "sev": "red", "count": 0},
        {"k": "unowned", "sev": "amber", "count": 34},
        {"k": "err", "sev": "red", "error": "HTTP 500"},
        {"k": "baseline", "sev": "grey", "noBaseline": True},
        {"k": "shadow", "sev": "red", "count": 22},
        {"k": "devices", "sev": "amber", "count": 2},
        {"k": "posture", "sev": "red", "count": 5},
    ]
    assert _order(tiles) == ["shadow", "posture", "unowned", "devices", "grants",
                             "baseline", "err", "clean-red"]


def _tile(tile):
    return _node(HELPERS + _const("OV_SEV_RANK") + _fn("_ovTile")
                 + f"console.log(JSON.stringify(_ovTile({json.dumps(tile)})));")


def test_a_check_that_could_not_run_never_shows_zero():
    html = _tile({"label": "Shadow agents", "count": 0, "error": "HTTP 503", "tab": "agents", "sev": "red"})
    assert '<span class="ov-tile-n">--</span>' in html
    assert ">0<" not in html and "is-clean" not in html
    assert "Could not be checked: HTTP 503" in html


def test_tile_numbers_and_states():
    assert '<span class="ov-tile-n">5/5</span>' in _tile({"label": "x", "count": 5, "of": 5, "sev": "red", "tab": "policies"})
    assert "sev-red" in _tile({"label": "x", "count": 5, "sev": "red", "tab": "t"})
    clean = _tile({"label": "x", "count": 0, "sev": "red", "tab": "t", "cta": "Fix"})
    assert "is-clean" in clean and "Open &rarr;" in clean
    base = _tile({"label": "x", "noBaseline": True, "sev": "grey", "tab": "aibom", "cta": "Take baseline"})
    assert '<span class="ov-tile-n">Not set</span>' in base and "Take baseline" in base
    # A count that is not a number renders as 0, not as the API's bytes.
    hostile = _tile({"label": "<img src=x>", "count": "<b>9</b>", "sev": "<x>", "tab": "a'b", "cta": "<i>"})
    assert "<img" not in hostile and "<b>" not in hostile and "<i>" not in hostile
    assert '<span class="ov-tile-n">0</span>' in hostile and "a&#39;b" in hostile
    # An unknown severity becomes grey rather than a class name from the caller.
    assert "sev-grey" in _tile({"label": "x", "count": 3, "sev": "\" onclick=\"x", "tab": "t"})


# ── Nothing from an API reaches HTML unescaped ───────────────────────────

# Bare ${x} interpolations in the Overview code. Each is a literal, a number
# computed here, a string built only from those, or text that goes to
# textContent. A new one fails this test until someone checks it.
SAFE_BARE = {"BASE_URL", "path", "since", "r.status", "name", "tab", "label", "id", "go", "num",
             "h", "gPct", "okPct", "okW", "badW", "bars", "axis", "shown", "more", "banner",
             "days", "rangeText", "failed", "open", "ordered.length", "lat", "reg"}


def test_bare_interpolations_are_all_reviewed():
    bare = set(re.findall(r"\$\{([A-Za-z_][\w.]*)\}", BLOCK))
    assert bare <= SAFE_BARE, bare - SAFE_BARE


def test_api_strings_go_through_esc():
    for needle in ("${_esc(src.e.message)}", "${_esc(e.agent_key || e.device_hostname || '--')}",
                   "${_esc(status)}", "${_esc(tools)}", "${_esc(k)}", "${_esc(f.label)}", "${_esc(f.error)}", "${_esc(p.name)}", "${_esc(f)}",
                   "${_esc(OV_KIND_LABEL[k] || k)}", "${_esc(where)}", "${_esc(_ovFailed(e))}",
                   "${_esc(name)}", "${_esc(g)}", "${_esc(inv.e.message)}", "${_esc(dev.e.message)}",
                   "${_esc(blk.e.message)}"):
        assert needle in BLOCK, needle


def test_overview_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    r = subprocess.run([node, "--check", "-"], input=BLOCK, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1000]


# ── Load order (docs/specs/overview-load-order.md) ───────────────────────
# The admin server answers one request at a time, in arrival order, so the
# top of the page is asked for first and the lower cards only after.

def test_numbers_before_blocks():
    f = _fn("loadOverviewAnalytics")
    phase1 = f[:f.index("const [tel] = await Promise.all([telP, usageP, excP]);")]
    assert "telemetry?limit=200&since=" in phase1 and "status=block" not in phase1
    # each number fills in as its own read answers; exception counts asked last
    for p in ("telP.then(tel =>", "usageP.then(usage =>", "excP.then(exc =>"):
        assert p in phase1, p
    assert phase1.index("const telP") < phase1.index("const usageP") < phase1.index("const excP")
    assert f.index("_ovRenderNumbers(") < f.index("status=block")


def test_findings_are_asked_for_first():
    r = _fn("renderOverview")
    assert r.index("loadOverviewFindings();") < r.index("loadOverviewAnalytics();")


def test_numbers_render_with_partial_answers():
    src = (HELPERS + _fn("_ovSet") + _fn("_ovRenderNumbers")
           + "const els = {}; global.document = { getElementById: id => (els[id] = els[id] || { textContent: '' }) };"
           "_ovRenderNumbers(null, null, {d: {pending: 2, approved: 1, denied: 0}}, 'last 7 days');"
           "const a = els['ov-exceptions'].textContent, b = (els['ov-requests-today'] || {}).textContent || '';"
           "_ovRenderNumbers({d: {summary: {messages: 10, by_status: {block: 1}}}}, null, null, 'last 7 days');"
           "console.log(JSON.stringify([a, b, els['ov-requests-today'].textContent, els['ov-exceptions'].textContent]));")
    assert _node(src) == ["2", "", "10", "2"]


def test_core_checks_before_inventory_and_devices():
    f = _fn("loadOverviewFindings")
    phase1 = f[:f.index("_ovRenderFindings(core, null, null);")]
    for path in ("/v1/governance/agents'", "/v1/governance/agents/unowned", "aibom/drift", "/posture"):
        assert path in phase1, path
    assert "discovery/inventory" not in phase1 and "/devices" not in phase1
    assert f.index("_ovRenderFindings(core, null, null);") < f.index("discovery/inventory")


def test_no_all_clear_while_checks_are_out():
    r = _fn("_ovRenderFindings")
    assert "const pending = !inv || !dev;" in r
    assert "open === 0 && failed === 0 && !pending" in r
    assert "checking AI inventory and devices" in r


def test_duplicate_sign_in_reads_are_shared():
    helper = HTML[HTML.index("const SHARED_GETS = new Map();"):]
    helper = helper[:helper.index("\n}\n") + 3]
    assert "SHARED_GETS.delete(path)" in helper            # in-flight only, never stale
    usage = HTML[HTML.index("async function loadUsage() {"):][:200]
    assert "apiGetShared('/v1/tenant/me/usage')" in usage
    assert "apiGetShared('/v1/tenant/me/exceptions/counts')" in HTML[HTML.index("async function exBadgeLoad() {"):][:200]
    f = _fn("loadOverviewAnalytics")
    assert "apiGetShared('/v1/tenant/me/usage')" in f
    assert "apiGetShared('/v1/tenant/me/exceptions/counts')" in f


def test_shared_get_dedupes_concurrent_calls_only():
    helper = HTML[HTML.index("const SHARED_GETS = new Map();"):]
    helper = helper[:helper.index("\n}\n") + 3]
    src = ("let calls = 0; async function apiCall(p) { calls++; await new Promise(r => setTimeout(r, 20)); return {p}; }\n"
           + helper +
           "(async () => { const [a, b] = await Promise.all([apiGetShared('/x'), apiGetShared('/x')]);"
           " const c = await apiGetShared('/x'); await apiGetShared('/y');"
           " console.log(JSON.stringify({calls, same: a === b, again: c !== a})); })();")
    assert _node(src) == {"calls": 3, "same": True, "again": True}
