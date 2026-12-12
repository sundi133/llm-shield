"""The Directory page and the directory facts on Telemetry and Devices
(docs/specs/directory-ad-sync.md, task 5): wired to routes that exist, every
value escaped (run under node with hostile values), the secret never filled."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static" / "tenant.html").read_text()
ROUTES = (ROOT / "api" / "routes_directory.py").read_text()
HOSTILE = "<img src=x onerror=alert(1)>\"'`${x}"


def _fn(name: str) -> str:
    found = list(re.finditer(rf"^(?:async )?function {name}\(", HTML, re.M))
    assert found, name
    m = found[-1]
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^//", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _const(name: str) -> str:
    m = re.search(rf"^const {name} = [\s\S]*?;$", HTML, re.M)
    assert m, name
    return m.group(0)


def _node(fns: list[str], scenario: str, api: dict) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    prelude = f"""
const els = {{}};
const document = {{ getElementById: id => els[id] || (els[id] = {{ id, innerHTML: '', value: '', placeholder: '', classList: {{ add() {{}}, remove() {{}}, contains() {{ return false; }} }} }}) }};
const msgs = [];
const xfMsg = (id, m, kind) => {{ msgs.push(m); document.getElementById(id).innerHTML = m; }};
const xfErrors = e => String(e && e.message);
const API = {json.dumps(api)};
const calls = [];
const ddApi = async (path, opts) => {{ calls.push([path, opts && opts.method || 'GET']); const k = Object.keys(API).find(p => path.startsWith(p)); return API[k]; }};
const apiCall = async path => ddApi(path.replace('/v1/tenant/me', ''));
const confirm = () => true;
let dirQTimer = null; let dirSeq = 0;
{_const("DD_TD")}
{_const("DIR_ERRORS")}
"""
    src = prelude + "\n".join(_fn(n) for n in fns + ["xfEsc", "escapeHtml", "ddAgo"])
    r = subprocess.run([node, "-e", src + f"\n(async () => {{ {scenario} }})();"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _no_markup(html: str):
    assert "<img" not in html and "onerror=alert(1)>" not in html, html
    for attr in re.findall(r'(?:title|data-id|value)="([^"]*)"', html):
        assert "<" not in attr, attr


BAD_USER = {"id": HOSTILE, "display": HOSTILE, "upn": HOSTILE, "mail": HOSTILE, "department": HOSTILE,
            "title": HOSTILE, "sam": HOSTILE, "domain": HOSTILE, "sid": HOSTILE, "enabled": False,
            "groups_n": HOSTILE}


# ── wiring ───────────────────────────────────────────────────────────


def test_the_directory_tab_and_its_pane():
    assert 'data-subtab="directory" onclick="switchDDSubtab(\'directory\')"' in HTML
    assert 'id="dd-sub-directory" class="dd-subtab-pane"' in HTML
    assert "else if (name === 'directory') dirLoad();" in _fn("ddLoadSub")


@pytest.mark.parametrize("route", ["/status", "/source", "/source/test", "/sync", "/users",
                                   "/users/{user_id}", "/departments", "/unmatched", "/import"])
def test_every_route_the_page_calls_exists(route):
    assert f'@router.' in ROUTES and f'("{route}")' in ROUTES
    page = re.sub(r"\{user_id\}", "${encodeURIComponent(id)}", route)
    assert f"/directory{page}" in HTML or f"/v1/tenant/me/directory{page}" in HTML, route


def test_the_secret_field_is_write_only():
    assert 'id="dir-secret" type="password" autocomplete="new-password"' in HTML
    src = _fn("dirSource")
    assert "dir-secret').value" not in src and "has_secret" in src
    assert "document.getElementById('dir-secret').value = '';" in _fn("dirSave")


def test_writes_are_gated_like_other_config():
    pane = HTML[HTML.index('id="dd-sub-directory"'):HTML.index("<!-- ── Enterprise: prompt exception requests")]
    for fn in ("dirTest()", "dirSave()", "dirSync(false)", "dirSync(true)", "dirDelete()", "dirImport()"):
        assert re.search(rf'data-config-write onclick="{re.escape(fn)}"', pane), fn


def test_telemetry_sends_the_department_filter_and_loads_the_choices():
    assert 'id="telemetry-dept-filter"' in HTML
    assert "if (dept) params.set('department', dept);" in HTML
    assert "apiCall('/v1/tenant/me/directory/departments')" in _fn("loadTelemetryDepartments")
    tel = (ROOT / "api" / "routes_tenant_self.py").read_text()
    assert "department: Optional[str] = Query(" in tel


# ── rendering, with hostile values ───────────────────────────────────


def test_the_people_list_and_a_persons_details_escape_everything():
    out = _node(["dirSearch", "dirUser"], """
        await dirSearch(); const list = els['dir-users'].innerHTML;
        await dirUser('x'); const one = els['dir-user'].innerHTML;
        console.log(JSON.stringify({ list, one, calls }));
    """, {"/directory/users?": {"users": [BAD_USER], "next_cursor": None},
          "/directory/users/": {"user": {**BAD_USER, "groups": [{"id": HOSTILE, "name": HOSTILE}],
                                         "member_of": [{"id": HOSTILE, "name": HOSTILE}],
                                         "devices": [{"device_id": HOSTILE, "hostname": HOSTILE, "last": 1}]}}})
    _no_markup(out["list"])
    _no_markup(out["one"])
    assert 'onclick="dirUser(this.dataset.id)"' in out["list"]
    assert out["calls"][0][0] == "/directory/users?limit=50"


def test_status_errors_and_unmatched_escape_everything():
    out = _node(["dirStatus", "dirWhen", "dirUnmatched"], """
        await dirStatus(); const st = els['dir-status'].innerHTML;
        await dirUnmatched(); const un = els['dir-unmatched'].innerHTML;
        console.log(JSON.stringify({ st, un }));
    """, {"/directory/status": {"source": "entra", "status": "error", "error_code": HOSTILE,
                                "error_detail": HOSTILE, "users": HOSTILE, "groups": 1, "enabled": True},
          "/directory/unmatched": {"users": [{"key": HOSTILE, "name": HOSTILE, "upn": HOSTILE,
                                              "devices": HOSTILE, "last": 1}]}})
    _no_markup(out["st"])
    _no_markup(out["un"])


def test_a_permission_error_says_which_permissions():
    out = _node(["dirStatus", "dirWhen"], """
        await dirStatus(); console.log(JSON.stringify({ st: els['dir-status'].innerHTML }));
    """, {"/directory/status": {"source": "entra", "status": "error", "error_code": "permission",
                                "users": 0, "groups": 0, "enabled": True}})
    assert "User.Read.All and GroupMember.Read.All" in out["st"]


def test_department_choices_are_escaped_in_both_places():
    out = _node(["dirDepartments", "loadTelemetryDepartments"], """
        await dirDepartments(); await loadTelemetryDepartments();
        console.log(JSON.stringify({ a: els['dir-dept'].innerHTML, b: els['telemetry-dept-filter'].innerHTML }));
    """, {"/directory/departments": {"departments": [{"name": HOSTILE, "users": HOSTILE}]}})
    _no_markup(out["a"])
    _no_markup(out["b"])


def test_save_sends_the_secret_only_when_typed():
    out = _node(["dirBody"], """
        els['dir-tenant'] = { value: ' contoso.onmicrosoft.com ' }; els['dir-client'] = { value: 'c' };
        els['dir-interval'] = { value: '30' }; els['dir-secret'] = { value: '' };
        const a = dirBody(); els['dir-secret'].value = 'typed'; const b = dirBody();
        console.log(JSON.stringify({ a, b }));
    """, {})
    assert out["a"] == {"entra_tenant": "contoso.onmicrosoft.com", "client_id": "c", "interval_min": 30}
    assert out["b"]["client_secret"] == "typed"


def test_telemetry_and_device_cells_show_directory_facts_escaped():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    entry = {"device_id": "dev_1", "device_hostname": "LAPTOP-1",
             "device_user": {"key": "sid:S-1-5-21-1-2-3-4", "name": "NDML\\jdoe", "display": "John Doe",
                             "email": "jd" + "@" + "ndml.test", "department": "Finance", "match": "sid",
                             "verified": True, "enabled": False}}
    bad = {"device_id": HOSTILE, "device_hostname": HOSTILE,
           "device_user": {k: HOSTILE for k in ("key", "name", "display", "email", "department", "upn")}}
    row = {"user": {"key": "k", "name": "NDML\\jdoe", "display": "John Doe", "email": "jd" + "@" + "ndml.test",
                    "department": "Finance"}, "recent_users": []}
    out = _node(["telemetryAgentCell", "telemetryDeviceUserBadge", "ddUser", "ddWhen"], f"""
        console.log(JSON.stringify({{
          good: telemetryAgentCell({json.dumps(entry)}, {{}}), bad: telemetryAgentCell({json.dumps(bad)}, {{}}),
          dev: ddUser({json.dumps(row)}), devbad: ddUser({json.dumps({"user": bad["device_user"]})}) }}));
    """, {})
    assert "John Doe <span class=\"telemetry-row-sub\">on</span> LAPTOP-1" in out["good"]
    assert "Finance" in out["good"] and "Account disabled" in out["good"] and ">Verified<" in out["good"]
    assert "<b>John Doe</b>" in out["dev"] and "Finance" in out["dev"]
    _no_markup(out["bad"])
    _no_markup(out["devbad"])


def test_no_em_dashes_in_the_new_copy():
    pane = HTML[HTML.index('id="dd-sub-directory"'):HTML.index("<!-- ── Enterprise: prompt exception requests")]
    assert "—" not in pane
    for name in ("dirStatus", "dirSave", "dirDelete", "dirImport", "loadTelemetryDepartments"):
        assert "—" not in _fn(name), name
    assert "—" not in _const("DIR_ERRORS")


def test_the_page_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    for block in re.findall(r"<script(?![^>]*src)[^>]*>([\s\S]*?)</script>", HTML):
        r = subprocess.run([node, "-e", "new Function(require('fs').readFileSync(0,'utf8'))"],
                           input=block, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr[:500]
