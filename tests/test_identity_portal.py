"""People and groups on the Policies page (docs/specs/identity-policy-layers.md,
task 4): wired to routes that exist, every value escaped (run under node with
hostile values), assigned-only team rules saved without a header."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static" / "tenant.html").read_text()
ROUTES = (ROOT / "api" / "routes_policy_scopes.py").read_text()
DIR_ROUTES = (ROOT / "api" / "routes_directory.py").read_text()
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


def _node(fns: list[str], scenario: str, api: dict, pre: str = "") -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    prelude = f"""
const els = {{}};
const mk = id => ({{ id, innerHTML: '', value: '', textContent: '', checked: false, disabled: false, placeholder: '',
  style: {{}}, dataset: {{}}, setAttribute() {{}}, classList: {{ add() {{}}, remove() {{}}, toggle() {{}}, contains() {{ return false; }} }} }});
const document = {{ getElementById: id => els[id] || (els[id] = mk(id)), querySelectorAll: () => [] }};
const API = {json.dumps(api)};
const calls = [];
const route = path => {{ calls.push(path); const k = Object.keys(API).sort((a, b) => b.length - a.length).find(p => path.startsWith(p)); return API[k]; }};
const psApi = async (path, options) => {{ calls.push([path, options && options.method || 'GET', options && options.body]); return route('/ps' + path); }};
const apiCall = async path => route(path);
const ddAgo = t => 'just now';
const setTimeout = () => 0; const clearTimeout = () => 0;
const canWriteConfig = () => true;
let PS = null;
{_const("PS_ID_LAYERS")}
{_const("PS_ID_ORDER")}
let PS_ID = null, PS_ID_DRAFT = null, PS_ID_DIRTY = false, PS_ID_PICK = null, PS_ID_TIMER = null, PS_ID_SEQ = 0;
let PS_EFF_TIMER = null, PS_EFF_SEQ = 0, PS_EFF_PICK = null;
{pre}
"""
    src = prelude + "\n".join(_fn(n) for n in fns + ["psEsc", "psCanWrite", "psW", "psIdApi", "psIdMsg"])
    r = subprocess.run([node, "-e", src + f"\n(async () => {{ {scenario} }})().catch(e => {{ console.error(e); process.exit(1); }});"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _no_markup(html: str):
    assert "<img" not in html and "onerror=alert(1)>" not in html, html
    for attr in re.findall(r'(?:title|data-id|data-label|value)="([^"]*)"', html):
        assert "<" not in attr and '"' not in attr, attr


IDENT = {"version": 7, "identity": {"enabled": True, "assignments": [
    {"target": {"type": "user", "id": HOSTILE}, "rule": HOSTILE},
    {"target": {"type": "group", "id": "g1"}, "rule": "finance", "priority": 5},
    {"target": {"type": HOSTILE, "id": HOSTILE}, "rule": "gone"}]},
    "names": {f"user:{HOSTILE}": HOSTILE, "group:g1": HOSTILE},
    "warnings": [HOSTILE], "server_flag": True, "capture_user": True, "directory": True,
    "chains": {"at": 1, "users": HOSTILE, "stored": HOSTILE}, "fleets": [HOSTILE],
    "rules": [{"id": "finance"}, {"id": HOSTILE}]}


# ── wiring ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("route", ["/identity", "/effective", "/identity/recompute"])
def test_the_routes_exist(route):
    assert f'@tenant_router.get("{route}")' in ROUTES or f'@tenant_router.put("{route}")' in ROUTES \
        or f'@tenant_router.post("{route}"' in ROUTES


def test_the_page_calls_them_and_the_directory_pickers():
    assert "psIdApi('/identity')" in _fn("psIdLoad")
    assert "psIdApi('/identity', { method: 'PUT'" in _fn("psIdSave")
    assert "psIdApi(`/effective?${p}`)" in _fn("psEff")
    src = _fn("psIdSearch")
    for path in ("/v1/tenant/me/directory/users?", "/v1/tenant/me/directory/groups?",
                 "/v1/tenant/me/directory/departments"):
        assert path in src
    assert '@router.get("/groups")' in DIR_ROUTES
    assert "psIdLoad();" in _fn("loadPolicyScopes")


def test_writes_are_gated_like_other_config():
    card = HTML[HTML.index('id="ps-id-card"'):HTML.index('id="ps-discovered-card"')]
    for fn in ("psIdAdd()", "psIdSave()"):
        assert re.search(rf'data-config-write class="[^"]*" onclick="{re.escape(fn)}"', card), fn
    assert 'id="ps-id-enabled" data-config-write' in card


def test_no_em_dashes_in_the_new_copy():
    card = HTML[HTML.index('id="ps-id-card"'):HTML.index('id="ps-discovered-card"')]
    assert "—" not in card
    js = HTML[HTML.index("// ── People and groups (docs/specs"):HTML.index("async function psLoadDiscovered")]
    assert "—" not in js


# ── rendering, with hostile values ───────────────────────────────────


def test_the_assignment_list_escapes_everything():
    out = _node(["psIdLoad", "psIdRender", "psIdLabel", "psIdTypeChanged"], """
        await psIdLoad();
        console.log(JSON.stringify({ list: els['ps-id-list'].innerHTML, warn: els['ps-id-warnings'].innerHTML,
          rules: els['ps-id-rule'].innerHTML, fleets: els['ps-id-fleets'].innerHTML,
          status: els['ps-id-status'].textContent }));
    """, {"/ps/identity": IDENT})
    for k in ("list", "warn", "rules", "fleets"):
        _no_markup(out[k])
    assert out["status"] == "Live"
    assert "(deleted)" in out["list"]           # a rule that is gone is shown, not dropped


def test_picker_results_escape_everything():
    out = _node(["psIdSearch"], """
        PS_ID = { directory: true };
        els['ps-id-q'] = mk('ps-id-q'); els['ps-id-q'].value = 'x';
        els['ps-id-type'] = mk('ps-id-type');
        const res = {};
        for (const t of ['user', 'group', 'dept']) { els['ps-id-type'].value = t; await psIdSearch(); res[t] = els['ps-id-picks'].innerHTML; }
        console.log(JSON.stringify(res));
    """, {"/v1/tenant/me/directory/users": {"users": [{"id": HOSTILE, "display": HOSTILE, "mail": HOSTILE,
                                                       "department": HOSTILE}]},
          "/v1/tenant/me/directory/groups": {"groups": [{"id": HOSTILE, "name": HOSTILE, "members_n": HOSTILE}]},
          "/v1/tenant/me/directory/departments": {"departments": [{"name": "x" + HOSTILE, "users": HOSTILE}]}})
    for k in ("user", "group", "dept"):
        _no_markup(out[k])
        assert "onclick=\"psIdPick(this.dataset.id, this.dataset.label)\"" in out[k]


def test_the_effective_view_escapes_everything():
    eff = {"identity_enabled": True, "server_flag": True, "applies": False, "reason": HOSTILE,
           "user": {"display": HOSTILE, "email": HOSTILE, "department": HOSTILE, "enabled": False},
           "chain": [{"layer": HOSTILE, "rule": HOSTILE, "priority": HOSTILE}],
           "stages": {"input_guardrails": {HOSTILE: {"enabled": True, "action": HOSTILE, "from": f"user:{HOSTILE}"}}},
           "floor_raised": [{"guardrail": HOSTILE, "asked": HOSTILE, "kept": HOSTILE, "by": HOSTILE}],
           "pending_recompute": True}
    out = _node(["psEffRender", "psEffFrom"], f"""
        console.log(JSON.stringify({{ html: psEffRender({json.dumps(eff)}) }}));
    """, {})
    _no_markup(out["html"])
    assert "Account" not in out["html"] and "disabled" in out["html"]


def test_add_builds_the_assignment_and_save_sends_it():
    out = _node(["psIdAdd", "psIdRender", "psIdLabel", "psIdTypeChanged", "psIdSave", "psIdLoad"], """
        PS_ID = { version: 3, rules: [{id: 'finance'}], names: {}, directory: true };
        PS_ID_DRAFT = { enabled: true, assignments: [] };
        els['ps-id-type'] = mk('ps-id-type'); els['ps-id-type'].value = 'dept';
        els['ps-id-q'] = mk('ps-id-q'); els['ps-id-q'].value = 'Finance';
        els['ps-id-rule'] = mk('ps-id-rule'); els['ps-id-rule'].value = 'finance';
        els['ps-id-prio'] = mk('ps-id-prio'); els['ps-id-prio'].value = '9';
        psIdAdd();
        els['ps-id-q'].value = 'finance'; psIdAdd();                       // a duplicate, case aside
        const dupMsg = els['ps-id-msg'].innerHTML;
        els['ps-id-type'].value = 'group'; els['ps-id-q'].value = 'typed'; psIdAdd();  // groups must be picked
        const pickMsg = els['ps-id-msg'].innerHTML;
        PS_ID_PICK = { id: 'g-1', label: 'Traders' }; psIdAdd();
        await psIdSave();
        const put = calls.find(c => Array.isArray(c) && c[1] === 'PUT');
        console.log(JSON.stringify({ body: JSON.parse(put[2]), dupMsg, pickMsg }));
    """, {"/ps/identity": {"version": 4, "identity": {"enabled": True, "assignments": []}, "rules": []}})
    assert out["body"] == {"enabled": True, "expected_version": 3, "assignments": [
        {"target": {"type": "dept", "id": "Finance"}, "rule": "finance"},
        {"target": {"type": "group", "id": "g-1"}, "rule": "finance", "priority": 9}]}
    assert "already has an assignment" in out["dupMsg"]
    assert "Pick the group" in out["pickMsg"]


def test_an_assigned_only_team_rule_saves_without_a_header():
    src = _fn("psSaveTeam")
    assert "} else if (PS_DRAFT.assigned_only) {\n      await psSaveAssignedRule(s.version);" in src
    seg = _fn("psSaveAssignedRule")
    assert "match: {}, assigned_only: true" in seg and "/settings" not in seg
    assert "if (PS_DRAFT.assigned_only) {" in _fn("psShowMatchCheck")
    assert "assigned_only: !!src.assigned_only" in _fn("psSelect")
    assert "if (r.assigned_only) return chip(r.id, psEsc(r.id), hint('people'));" in _fn("psRenderChips")
    assert "{ assigned_only: true, match: {}, input_guardrails: {}, output_guardrails: {} }" in _fn("psNewCreate")


def test_the_page_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    for block in re.findall(r"<script(?![^>]*src)[^>]*>([\s\S]*?)</script>", HTML):
        r = subprocess.run([node, "-e", "new Function(require('fs').readFileSync(0,'utf8'))"],
                           input=block, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr[:500]
