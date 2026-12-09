"""The portal's "Agent platforms" panel and agent rows in "Who can call your
servers" (docs/specs/workload-authz-grant.md, task 4).

The render functions are pure, so they run here under node as
tests/test_mcp_oauth_portal.py does: what is shown, what is offered, and that
platform-supplied text (names, issuers, nicknames, check details) is escaped.
"""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = open(os.path.join(ROOT, "static", "tenant.html"), encoding="utf-8").read()
WAG = HTML[HTML.index("// ── Agent platforms (Workload Authorization Grant"):
           HTML.index("async function mcpRemoveServiceAccount(")]
ESC = HTML[HTML.index("function _esc(s) {"):]
ESC = ESC[:ESC.index("\n}\n") + 3]
PEOPLE = HTML[HTML.index("function mcpPeopleHtml(list) {"):]
PEOPLE = PEOPLE[:PEOPLE.index("\n}\n") + 3]

needs_node = pytest.mark.skipif(not shutil.which("node"), reason="needs node")

EVIL = '"><img src=x onerror=alert(1)>'
PLATFORM = {"id": "wip_abc", "name": "Claude (Anthropic)", "issuer": "https://agents.example",
            "keys": {"mode": "jwks_uri", "jwks_uri": "https://agents.example/jwks.json"},
            "default_roles": ["mcp-reader"], "allowed_scopes": ["mcp"], "max_agents": 1000,
            "new_agents": "active", "status": "active", "agent_count": 2}


def _js(expr: str):
    src = ESC + WAG + PEOPLE + f"\nconsole.log(JSON.stringify({expr}));"
    out = subprocess.run(["node", "-e", src], capture_output=True, text=True, timeout=20)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


# ── markup wiring (no node needed) ─────────────────────────────────────────


def test_the_panel_sits_with_the_people_panel_and_starts_hidden():
    people = HTML.index('id="mcp-people"')
    panel = HTML.index('id="wag-platforms"')
    assert people < panel < HTML.index('<div class="mcp-controls-head">Controls</div>')
    tag = HTML[panel - 60:panel + 80]
    assert "display:none" in tag                    # shown only when the API answers


def test_people_refresh_also_loads_platforms():
    body = HTML[HTML.index("async function loadMcpPeople()"):]
    body = body[:body.index("\n}\n")]
    assert "loadAgentPlatforms();" in body


def test_a_failed_list_keeps_the_panel_hidden():
    body = WAG[WAG.index("async function loadAgentPlatforms()"):]
    body = body[:body.index("\n}\n")]
    catch = body[body.index("catch"):body.index("panel.style.display = '';")]
    assert "panel.style.display = 'none'" in catch and "return" in catch


def test_every_call_goes_to_the_platform_api():
    paths = set(re.findall(r"apiCall\(`([^`]+)`", WAG)) | set(re.findall(r"apiCall\('([^']+)'", WAG))
    assert paths and all(p.startswith("/v1/tenant/me/agent-platforms") for p in paths)


def test_destructive_actions_confirm_first():
    for fn in ("wagDeletePlatform", "wagSetPlatform"):
        body = WAG[WAG.index(f"async function {fn}("):]
        body = body[:body.index("\n}\n")]
        assert body.index("confirm(") < body.index("apiCall(")


# ── rendering (node) ───────────────────────────────────────────────────────


@needs_node
def test_platform_list_shows_status_agents_and_actions():
    html = _js(f"wagPlatformsHtml([{json.dumps(PLATFORM)}])")
    assert "Claude (Anthropic)" in html and "https://agents.example" in html
    assert "mcp-pill-on" in html and ">Disable<" in html and ">Remove<" in html
    assert "approval needed" not in html
    off = _js(f"wagPlatformsHtml([{json.dumps({**PLATFORM, 'status': 'disabled', 'new_agents': 'pending'})}])")
    assert ">Enable<" in off and ">Disable<" not in off and "approval needed" in off


@needs_node
def test_empty_list_says_so():
    assert "No agent platforms trusted yet." in _js("wagPlatformsHtml([])")


@needs_node
def test_key_summary_never_shows_key_material():
    pasted = {"mode": "jwks", "jwks": {"keys": [{"kid": "k1", "kty": "EC"}, {"kid": "k2"}]}}
    assert _js(f"wagKeySummary({json.dumps(pasted)})") == "2 pasted key(s)"
    assert _js("wagKeySummary({mode: 'discovery'})") == "found from the issuer"


@needs_node
def test_detail_prefills_the_editable_fields():
    d = {**PLATFORM, "new_agents": "pending", "agents": [
        {"id": "wag_1", "nickname": "nightly", "wag_sub": "agt_1", "status": "active", "last_seen_at": 1}]}
    html = _js(f"wagPlatformDetailHtml({json.dumps(d)})")
    assert 'id="wag-ed-roles" style="font-size:12px;" value="mcp-reader"' in html
    assert 'value="1000"' in html and 'id="wag-ed-pending" checked' in html
    assert "nightly" in html and "agt_1" in html
    assert "uses nothing up, issues no token" in html
    none = _js(f"wagPlatformDetailHtml({json.dumps({**PLATFORM, 'agents': []})})")
    assert "an agent appears on its first grant" in none


@needs_node
def test_test_result_lists_each_check():
    r = {"ok": False, "checks": [{"check": "signature", "ok": False, "detail": "no key matched"},
                                 {"check": "header", "ok": True, "detail": ""}]}
    html = _js(f"wagTestResultHtml({json.dumps(r)})")
    assert "This assertion would be refused." in html
    assert "fail: signature" in html and "pass: header" in html and "no key matched" in html
    assert "would get a token" in _js("wagTestResultHtml({ok: true, checks: []})")


@needs_node
def test_platform_supplied_text_is_escaped():
    evil = {**PLATFORM, "name": EVIL, "issuer": EVIL, "default_roles": [EVIL],
            "keys": {"mode": "jwks_uri", "jwks_uri": EVIL},
            "agents": [{"id": "wag_1", "nickname": EVIL, "wag_sub": EVIL, "status": EVIL}]}
    for expr in (f"wagPlatformsHtml([{json.dumps(evil)}])",
                 f"wagPlatformDetailHtml({json.dumps(evil)})",
                 f"wagTestResultHtml({json.dumps({'ok': False, 'checks': [{'check': EVIL, 'ok': False, 'detail': EVIL}]})})"):
        html = _js(expr)
        assert "<img" not in html, expr


# ── agent rows in "Who can call your servers" ──────────────────────────────


def _agent(**over):
    a = {"id": "wag_1", "type": "workload_agent", "name": "agt_1", "wag_sub": "agt_1",
         "nickname": "nightly triage", "status": "active", "roles": ["mcp-reader"]}
    a.update(over)
    return a


@needs_node
def test_an_agent_row_shows_its_nickname_and_platform_id():
    html = _js(f"mcpPeopleHtml([{json.dumps(_agent())}])")
    assert "nightly triage" in html and "agt_1" in html and ">agent<" in html
    assert ">Suspend<" in html and ">Keys &amp; clients<" not in html


@needs_node
def test_an_agent_awaiting_approval_gets_approve():
    html = _js(f"mcpPeopleHtml([{json.dumps(_agent(status='suspended', pending_approval=True))}])")
    assert "agent (awaiting approval)" in html and ">Approve<" in html and "reactivate" in html
    plain = _js(f"mcpPeopleHtml([{json.dumps(_agent(status='suspended'))}])")
    assert ">Reactivate<" in plain and ">Approve<" not in plain


@needs_node
def test_an_agent_without_a_nickname_is_named_by_its_platform_id():
    html = _js(f"mcpPeopleHtml([{json.dumps(_agent(nickname=''))}])")
    assert html.count("agt_1") == 1


@needs_node
def test_agent_text_is_escaped_in_people():
    html = _js(f"mcpPeopleHtml([{json.dumps(_agent(nickname=EVIL, wag_sub=EVIL))}])")
    assert "<img" not in html
