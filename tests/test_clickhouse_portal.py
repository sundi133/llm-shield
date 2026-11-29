"""Task 8 of docs/specs/clickhouse-telemetry.md: the portal's Traces and
Analytics views. Hidden unless ClickHouse is configured; every server value is
escaped; the chart follows the palette rules (fixed slots, 'other' gray)."""

import json
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", HTML, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^for \(", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _const(name: str) -> str:
    m = re.search(rf"^(?:const|let) {name}\b.*?;\n", HTML, re.M | re.S)
    assert m, name
    return m.group(0)


def _node(src: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


PRELUDE = textwrap.dedent("""
    const els = {};
    const el = id => els[id] || (els[id] = { id, innerHTML: '', value: '', textContent: '', _hidden: true,
      classList: { toggle(c, on) { if (c === 'hidden') els[id]._hidden = !!on; },
                   add(c) { if (c === 'hidden') els[id]._hidden = true; },
                   remove(c) { if (c === 'hidden') els[id]._hidden = false; } } });
    const document = { getElementById: el };
""")


# ------------------------------------------------------------------ static wiring

def test_views_start_hidden_and_load_on_tab_switch():
    assert re.search(r'class="nav-item hidden" data-tab="traces" id="nav-traces"', HTML)
    assert re.search(r'class="nav-item hidden" data-tab="analytics" id="nav-analytics"', HTML)
    assert 'id="tab-traces" class="tab-pane hidden"' in HTML
    assert 'id="tab-analytics" class="tab-pane hidden"' in HTML
    assert "if (tab === 'traces') trLoad();" in HTML and "if (tab === 'analytics') anLoad();" in HTML
    show_app = _fn("showApp")
    assert "chLoadCapabilities();" in show_app


def test_endpoints_used_are_the_task_7_routes():
    for path in ("/v1/tenant/me/telemetry/capabilities", "/v1/tenant/me/traces",
                 "/v1/tenant/me/analytics/timeseries"):
        assert path in HTML


def test_new_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    start = HTML.index("// ── Traces and Analytics (ClickHouse only)")
    end = HTML.index("</script>", start)
    r = subprocess.run([node, "--check", "-"], input=HTML[start:end], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1000]


# ------------------------------------------------------------------ capabilities

@pytest.mark.parametrize("caps,shown", [({"traces": True, "analytics": True}, True),
                                        ({"traces": False, "analytics": False}, False),
                                        (None, False)])
def test_capabilities_toggle_the_nav(caps, shown):
    api = ("async function apiCall() { throw new Error('501'); }" if caps is None
           else f"async function apiCall() {{ return {json.dumps(caps)}; }}")
    out = _node(PRELUDE + api + _fn("chLoadCapabilities") + textwrap.dedent("""
        chLoadCapabilities().then(() => console.log(JSON.stringify({
          traces: !els['nav-traces']._hidden, analytics: !els['nav-analytics']._hidden })));
    """))
    assert out == {"traces": shown, "analytics": shown}


# ------------------------------------------------------------------ waterfall

def test_waterfall_escapes_and_labels_verdicts():
    trace = {"spans": [
        {"name": "tool call check: <img src=x onerror=alert(1)>", "kind": "hook", "offset_ms": 0,
         "duration_ms": 20, "verdict": "allow"},
        {"name": "tool run: Bash", "kind": "tool_run", "offset_ms": 20, "duration_ms": 3000, "verdict": ""},
        {"name": "tool result check: Bash", "kind": "hook", "offset_ms": 3020, "duration_ms": 10, "verdict": "block"}],
        "decisions": [{"offset_ms": 3030, "decision": "deny", "enforcement_status": "enforced",
                       "policy_id": "secrets", "rule_id": "aws", "severity": "high",
                       "reason": "<script>x</script> AWS key"}], "truncated": False}
    src = (PRELUDE + _fn("psEsc") + _const("CH_VERDICT") + _const("CH_KIND_COLOR") + _fn("chMs")
           + _fn("trWaterfall") + f"console.log(JSON.stringify({{h: trWaterfall({json.dumps(trace)})}}));")
    h = _node(src)["h"]
    assert "<img" not in h and "&lt;img src=x" in h
    assert "<script>" not in h and "&lt;script&gt;x" in h
    assert "Blocked" in h and "#d03b3b" in h            # status color AND a text label
    assert "#b8bcc6" in h                                # tool run drawn as its own (gray) bar
    assert "Decisions in this trace" in h and "secrets" in h
    assert "3 steps over 3.0 s" in h


def test_waterfall_monitor_decision_says_would():
    trace = {"spans": [], "decisions": [{"offset_ms": 0, "decision": "deny", "enforcement_status": "monitor",
                                         "policy_id": "p", "rule_id": "", "severity": "", "reason": "r"}]}
    src = (PRELUDE + _fn("psEsc") + _const("CH_VERDICT") + _const("CH_KIND_COLOR") + _fn("chMs")
           + _fn("trWaterfall") + f"console.log(JSON.stringify({{h: trWaterfall({json.dumps(trace)})}}));")
    assert "would deny" in _node(src)["h"]


# ------------------------------------------------------------------ chart rules

def test_colors_follow_the_entity_and_other_is_gray():
    src = (PRELUDE + _const("AN_SLOTS") + "let AN_COLOR = {}, AN_COLOR_GROUP = null, AN_DATA = null;\n"
           + _fn("anColor") + textwrap.dedent("""
        const a1 = anColor('fin'), b1 = anColor('hr'), o = anColor('other'), a2 = anColor('fin');
        console.log(JSON.stringify({ a1, b1, o, a2, slots: AN_SLOTS.length }));
    """))
    out = _node(src)
    assert out["a1"] == out["a2"] == "#2a78d6" and out["b1"] == "#eb6834"
    assert out["o"] == "#868c98" and out["slots"] == 8


def test_palette_fits_the_api_group_cap():
    from storage import telemetry_analytics
    slots = re.search(r"const AN_SLOTS = \[(.*?)\];", HTML).group(1).count("#")
    assert telemetry_analytics.TOP_GROUPS + 1 <= slots      # top groups + 'other'


def test_number_formats():
    src = PRELUDE + _fn("anFmt") + textwrap.dedent("""
        console.log(JSON.stringify([anFmt('cost_usd', 0.0123), anFmt('cost_usd', 12.5), anFmt('block_rate', 0.256),
                                    anFmt('latency_p95', 123.6), anFmt('requests', null)]));
    """)
    assert _node(src) == ["$0.0123", "$12.50", "25.6%", "124 ms", "-"]


def test_chart_has_a_table_view_and_hover():
    body = _fn("anRender")
    assert "an-table" in body and "mousemove" in body and "an-tip" in body
    assert "psEsc(s.group" in body                        # group names escaped everywhere they appear
