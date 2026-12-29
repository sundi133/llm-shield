"""The signed-in user in the portal (docs/specs/device-user-identity.md, task 4):
the Devices User column and search by user, the Telemetry user and badge, and
the Record the signed-in user switch. The page is one hand-written file, so the
wiring and the escaping are checked here; the functions run under node."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static" / "tenant.html").read_text()
HOSTILE = "<img src=x onerror=alert(1)>\"'`${x}"
SID = "sid:S-1-5-21-1004336348-1177238915-682003330-1104"


def _fn(name: str) -> str:
    """One top-level function. When the page declares a name twice (escapeHtml),
    the browser uses the last one, so this does too."""
    found = list(re.finditer(rf"^(?:async )?function {name}\(", HTML, re.M))
    assert found, name
    m = found[-1]
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^//", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _const(name: str) -> str:
    m = re.search(rf"^const {name} = .*?;$", HTML, re.M)
    assert m, name
    return m.group(0)


PRELUDE = """
const els = {};
const document = { getElementById: id => els[id] || (els[id] = { id, innerHTML: '', value: '', placeholder: '' }) };
const msgs = [];
const xfMsg = (id, m, kind) => msgs.push(m);
const xfErrors = e => String(e && e.message);
"""


def _node(fns: list[str], scenario: str, extra: str = "") -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    src = PRELUDE + extra + "\n".join(_fn(n) for n in fns + ["xfEsc", "escapeHtml"])
    r = subprocess.run([node, "-e", src + f"\n(async () => {{ {scenario} }})();"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _no_markup(html: str):
    """A hostile value shows as text: no tag of its own, no broken attribute."""
    assert "<img" not in html and "onerror=alert(1)>" not in html, html
    for attr in re.findall(r'title="([^"]*)"', html):
        assert "<" not in attr, attr


# ── Devices: the User column ─────────────────────────────────────────


def _user_cell(row: dict) -> str:
    return _node(["ddUser", "ddWhen", "ddAgo"],
                 f"console.log(JSON.stringify({{ html: ddUser({json.dumps(row)}) }}));")["html"]


def test_the_user_cell_names_the_console_user_and_lists_the_rest_on_hover():
    html = _user_cell({
        "user": {"key": SID, "name": "NDML\\jdoe", "upn": "jdoe@ndml.in"},
        "recent_users": [{"key": SID, "name": "NDML\\jdoe", "upn": "jdoe@ndml.in", "last": 1796000000},
                         {"key": "local:asmith", "name": "asmith", "last": 1795000000}],
        "sessions": [{"key": "local:asmith", "name": "asmith", "type": "remote", "state": "disconnected"}]})
    assert "<b>NDML\\jdoe</b>" in html and "jdoe@ndml.in" in html
    title = re.search(r'title="([^"]*)"', html).group(1)
    assert "Signed in now: NDML\\jdoe (jdoe@ndml.in)" in title and SID in title
    assert "Other sessions: asmith (remote, disconnected)" in title
    assert "Last 30 days:" in title and "asmith" in title


def test_no_one_signed_in_and_never_reported():
    gone = _user_cell({"user": None, "recent_users": [{"key": SID, "name": "NDML\\jdoe", "last": 1}]})
    assert "no one signed in" in gone and "NDML\\jdoe" in gone
    assert _user_cell({}) == '<span class="muted">-</span>'          # switch off or old agent


def test_a_search_hit_says_who_used_the_laptop_when_they_are_not_on_it_now():
    html = _user_cell({"user": {"key": "local:b", "name": "b"},
                       "matched_user": {"key": SID, "name": "NDML\\jdoe", "last": 1}})
    assert "NDML\\jdoe used it" in html
    same = _user_cell({"user": {"key": SID, "name": "NDML\\jdoe"},
                       "matched_user": {"key": SID, "name": "NDML\\jdoe", "last": 1}})
    assert "used it" not in same


def test_hostile_user_values_are_escaped_in_the_user_cell():
    bad = {"key": SID, "name": HOSTILE, "upn": HOSTILE}
    html = _user_cell({"user": bad, "recent_users": [{**bad, "last": 1}],
                       "sessions": [{**bad, "key": "local:x", "type": HOSTILE, "state": HOSTILE}],
                       "matched_user": {**bad, "key": "local:y", "last": 1}})
    _no_markup(html)


def test_the_device_table_has_the_user_column():
    devices = _fn("ddDevices")
    assert ">User</th>" in devices and "${ddUser(r)}" in devices
    assert devices.index(">User</th>") < devices.index(">Fleet</th>")


# ── Devices: search by user ──────────────────────────────────────────


def _list(scenario: str) -> dict:
    extra = "\n".join([
        _const("DD_PAGE"), _const("DD_TD"),
        "let ddView = { fleet: '', state: '', capture: '', stale: false, q: '', by: 'hostname', cursors: [''], page: 0 };",
        "let ddSeq = 0; let ddQTimer = null; let ddSummary = null; const calls = [];",
        "const SUMMARY = { devices: 3, stale: 0, by_fleet: { sales: 3 }, by_state: { ok: 3 } };",
        "const ROW = { device_id: 'dev_0123456789abcdef', hostname: 'lap-1', fleet: 'sales', os: 'windows',"
        " os_version: '11', agent_version: '0.11.0', state: 'ok', last_seen: 1,"
        " user: { key: 'local:a', name: 'a' } };",
        "const ddApi = async path => { calls.push(path); return path.startsWith('/devices/by-user')"
        " ? { devices: globalThis.EMPTY ? [] : [{ ...ROW, matched_user: { key: 'local:a', name: 'a', last: 1 } }] }"
        " : { devices: [ROW], summary: SUMMARY, next_cursor: 'c1' }; };",
        "let controls = []; const ddRenderControls = s => controls.push(s);",
        "const ddCapture = () => ''; const ddPosture = () => ''; const ddExtension = () => '';",
        # The fleet move's row selection (docs/specs/device-fleet-reassign.md).
        "const ddSel = new Set(); const ddMoveBar = () => {}; const ddSelectNone = () => ddSel.clear();",
    ])
    return _node(["ddSearchBy", "ddSetFilter", "ddQuery", "ddDevices", "ddUser", "ddWhen", "ddAgo", "ddVerLt",
                  "ddFleetState"],
                 scenario, extra)


def test_search_by_user_calls_the_by_user_route_and_hostname_the_paged_list():
    out = _list("""
        await ddDevices();
        ddView.q = 'jd'; await ddDevices();
        ddSearchBy('user'); await new Promise(r => setTimeout(r, 0));
        const ph = els['dd-q'].placeholder;
        console.log(JSON.stringify({ calls, ph, pager: els['dd-pager'].innerHTML,
                                     list: els['dd-list'].innerHTML, controls }));
    """)
    assert out["calls"][0] == "/devices?limit=50"
    assert out["calls"][1] == "/devices?limit=50&q=jd"
    assert out["calls"][2] == "/devices/by-user?q=jd&limit=100"
    assert out["ph"].startswith("Search user")
    assert "Next" not in out["pager"]                           # one list, no pages
    assert "used it" not in out["list"] and "lap-1" in out["list"]
    assert out["controls"][-1]["devices"] == 3                  # the tenant summary is kept


def test_an_empty_user_search_lists_the_devices():
    out = _list("""
        ddView.by = 'user'; await ddDevices();
        console.log(JSON.stringify({ calls }));
    """)
    assert out["calls"] == ["/devices?limit=50"]


def test_no_user_hit_explains_where_users_come_from():
    out = _list("""
        globalThis.EMPTY = true; ddView.by = 'user'; ddView.q = 'nobody'; await ddDevices();
        console.log(JSON.stringify({ list: els['dd-list'].innerHTML }));
    """)
    assert "No laptop had a user matching this in the last 30 days" in out["list"]
    assert "Record the signed-in user is on in the DLP policy" in out["list"]


def test_the_portal_routes_exist():
    routes = (ROOT / "api" / "routes_devices.py").read_text()
    assert '@tenant_router.get("/by-user")' in routes
    assert "`/devices/by-user?${new URLSearchParams({ q: ddView.q, limit: '100' })}`" in _fn("ddDevices")
    assert 'id="dd-q-by"' in HTML and 'onchange="ddSearchBy(this.value)"' in HTML


# ── Telemetry ────────────────────────────────────────────────────────


def _agent_cell(entry: dict) -> str:
    return _node(["telemetryAgentCell", "telemetryDeviceUserBadge"],
                 f"console.log(JSON.stringify({{ html: telemetryAgentCell({json.dumps(entry)}, {{}}) }}));")["html"]


def test_a_device_row_reads_user_on_host_with_the_badge():
    base = {"device_id": "dev_0123456789abcdef", "device_hostname": "LAPTOP-1"}
    ok = _agent_cell({**base, "device_user": {"key": SID, "name": "NDML\\jdoe",
                                              "upn": "jdoe@ndml.in", "verified": True}})
    assert "NDML\\jdoe <span class=\"telemetry-row-sub\">on</span> LAPTOP-1" in ok
    assert ">Verified</span>" in ok and "jdoe@ndml.in" in ok
    claim = _agent_cell({**base, "device_user": {"key": SID, "name": "NDML\\jdoe", "verified": False}})
    assert ">Not verified</span>" in claim
    unknown = _agent_cell({**base, "device_user": {"key": SID, "name": "NDML\\jdoe"}})
    assert "Verified" not in unknown.replace("not verified", "") and "badge" not in unknown
    plain = _agent_cell(base)
    assert ">LAPTOP-1</div>" in plain and " on " not in plain


def test_hostile_values_are_escaped_in_telemetry():
    html = _agent_cell({"device_id": HOSTILE, "device_hostname": HOSTILE,
                        "device_user": {"key": HOSTILE, "name": HOSTILE, "upn": HOSTILE, "verified": False}})
    _no_markup(html)


# ── the policy switch ────────────────────────────────────────────────


def _switch(scenario: str, policy: dict) -> dict:
    extra = f"els['dd-policy'] = {{ value: {json.dumps(json.dumps(policy))} }};\n"
    return _node(["ddPolicyJson", "ddRenderUser", "ddSetUser"], scenario, extra)


def test_the_switch_writes_and_removes_capture_user_only():
    pol = {"privacy": {"capture_excerpt": False}, "ai_hosts": ["chatgpt.com"]}
    out = _switch("""
        ddRenderUser(); const off = els['dd-user'].innerHTML;
        ddSetUser(true); const on = JSON.parse(els['dd-policy'].value); const checked = els['dd-user'].innerHTML;
        ddSetUser(false); const again = JSON.parse(els['dd-policy'].value);
        console.log(JSON.stringify({ off, on, checked, again, msgs }));
    """, pol)
    assert "Record the signed-in user" in out["off"] and " checked " not in out["off"]
    assert "agent 0.11.0" in out["off"] and "30 days" in out["off"]
    assert out["on"]["privacy"] == {"capture_excerpt": False, "capture_user": True}
    assert "checked" in out["checked"]
    assert out["again"] == pol                                   # back to the same policy, same hash
    assert any("Save the policy" in m for m in out["msgs"])


def test_the_switch_works_on_a_policy_without_a_privacy_section():
    out = _switch("""
        ddSetUser(true); console.log(JSON.stringify({ pol: JSON.parse(els['dd-policy'].value) }));
    """, {})
    assert out["pol"] == {"privacy": {"capture_user": True}}


def test_the_switch_is_rendered_on_load_and_after_save_and_gated_by_write_scope():
    assert "ddRenderUser()" in _fn("ddPolicy")
    save = HTML[HTML.index("async function ddSave()"):]
    assert "ddRenderUser()" in save[:save.index("\n}\n")]
    assert 'id="dd-user"' in HTML
    assert "data-config-write" in _fn("ddRenderUser")


def test_no_em_dashes_in_the_new_copy():
    for name in ("ddRenderUser", "ddUser", "telemetryDeviceUserBadge", "ddSearchBy"):
        assert "—" not in _fn(name), name


def test_the_page_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    for block in re.findall(r"<script(?![^>]*src)[^>]*>([\s\S]*?)</script>", HTML):
        r = subprocess.run([node, "-e", "new Function(require('fs').readFileSync(0,'utf8'))"],
                           input=block, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr[:500]
