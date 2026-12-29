"""The portal's way into the setup guides (docs/specs/self-onboarding-docs.md,
section 6, task 5): a Setup guide link on Endpoint DLP and AI Agent Detection,
and a first-run card with three choices that goes once one of them is set up.

The card's own code runs in Node against a stand-in page. The three lists it
reads are also asked of the real admin app, as a new trial workspace.
"""
import json
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from storage import tenant_store

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "static" / "tenant.html").read_text(encoding="utf-8")
CARD = HTML[HTML.index('id="first-run-card"'):HTML.index('id="overview-findings-card"')]
JS = HTML[HTML.index("async function firstRun() {"):HTML.index("function firstRunKey()")]
# The portal's own reader, so its answer's shape is never guessed here.
OVGET = HTML[HTML.index("async function _ovGet(path) {"):]
OVGET = OVGET[:OVGET.index("\n}\n") + 3]
KEYS, KITS, SITES = ("/v1/tenant/me/api-keys", "/v1/tenant/me/devices/rollout-kits", "/v1/agent-detection/sitekeys")
EMPTY = {KEYS: {"api_keys": []}, KITS: {"kits": []}, SITES: {"site_keys": []}}
DOCS = "https://docs.shield.votal.ai"


def _pane(tab):
    body = HTML[HTML.index(f'<div id="tab-{tab}" class="tab-pane hidden">'):]
    return body[:body.index('<div class="card') if '<div class="card' in body[:4000] else 4000]


# ── links ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("tab,url", [("device-dlp", "/endpoint/"), ("agent-detection", "/agent-detection/")])
def test_the_page_links_to_its_guide(tab, url):
    header = _pane(tab)
    assert f'href="{DOCS}{url}" target="_blank" rel="noopener"' in header and "Setup guide" in header


def test_every_docs_link_in_the_portal_is_a_real_page():
    pages = {m.group(1).strip() for f in (ROOT / "docs").glob("*.md")
             if (m := re.search(r"^permalink: (.+)$", f.read_text(encoding="utf-8"), re.M))}
    src = HTML + (ROOT / "static" / "agent-detection-ui.js").read_text(encoding="utf-8")
    links = set(re.findall(rf"{re.escape(DOCS)}(/[^\"'#?]*)", src))
    assert {"/start/", "/endpoint/", "/agent-detection/"} <= links
    assert links <= pages, links - pages


# ── the card ─────────────────────────────────────────────────────────


def test_the_card_offers_three_choices_each_with_a_guide():
    parts = re.split(r'data-first-run="', CARD)[1:]
    assert [p.split('"', 1)[0] for p in parts] == ["app", "laptops", "website"]
    for part, action, url in zip(parts, ("firstRunKey()", "firstRunLaptops()", "_gotoTab('agent-detection')"),
                                 ("/start/", "/endpoint/", "/agent-detection/")):
        assert f'onclick="{action}"' in part and f'href="{DOCS}{url}"' in part


def test_the_choices_open_pages_that_exist():
    for tab in ("apis", "device-dlp", "agent-detection"):
        assert HTML.count(f'class="nav-item" data-tab="{tab}"') == 1
    fn = HTML[HTML.index("function firstRunLaptops()"):]
    assert "switchDDSubtab('enrollment')" in fn[:200] and 'id="dd-sub-enrollment"' in HTML


def test_the_card_is_asked_again_when_the_overview_opens():
    nav = HTML[HTML.index("// ── Nav ─"):]
    assert "if (tab === 'overview') firstRun();" in nav[:3000]


def _run(answers, trial=None, again=None):
    """Run firstRun(), twice when `again` is given, and say what the card shows."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    src = """
const el = (hidden) => { const c = new Set(hidden ? ['hidden'] : []); return { textContent: '', classList: {
  add: x => c.add(x), remove: x => c.delete(x), toggle: (x, on) => { on ? c.add(x) : c.delete(x); } }, off: () => c.has('hidden') }; };
const title = el(), card = Object.assign(el(true), { querySelector: () => title }), sub = el(), choices = el(), laptops = el(), website = el();
const ids = { 'first-run-card': card, 'first-run-sub': sub, 'first-run-choices': choices };
globalThis.document = { getElementById: i => ids[i],
  querySelector: q => q.includes('laptops') ? laptops : q.includes('website') ? website : null };
let ANSWERS = %s, asked = [];
const TENANT_INFO = %s;
const BASE_URL = '', API_KEY = 'k';
globalThis.fetch = async (p) => { asked.push(p); const a = ANSWERS[p], status = a.status || 200;
  return { status, ok: status < 400, json: async () => a }; };
%s
%s
(async () => {
  await firstRun();
  const again = %s;
  if (again) { ANSWERS = again; await firstRun(); }
  console.log(JSON.stringify({ card: !card.off(), choices: !choices.off(), laptops: !laptops.off(), website: !website.off(),
    title: title.textContent, sub: sub.textContent, asked: asked.length }));
})();
""" % (json.dumps(answers), json.dumps({"trial": trial} if trial else {}), OVGET, JS, json.dumps(again))
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout)


def _trial(days):
    return {"expires_at": time.time() + days * 86400}


def test_a_new_trial_sees_all_three():
    got = _run(EMPTY, _trial(29.5))
    assert got["card"] and got["choices"] and got["laptops"] and got["website"]
    assert "30 more days" in got["sub"]


@pytest.mark.parametrize("path,body", [(KEYS, {"api_keys": [{}]}), (KITS, {"kits": [{}]}), (SITES, {"site_keys": [{}]})])
def test_any_one_of_them_hides_the_card(path, body):
    assert not _run({**EMPTY, path: body}, _trial(5))["card"]
    assert not _run(EMPTY, _trial(5), again={**EMPTY, path: body})["card"]      # back on the Overview, after setting it up


@pytest.mark.parametrize("status", [401, 404, 500])
def test_a_page_that_cannot_be_read_is_not_offered_and_the_others_still_are(status):
    got = _run({**EMPTY, SITES: {"status": status}}, _trial(5))
    assert got["card"] and got["laptops"] and not got["website"]
    got = _run({**EMPTY, KITS: {"status": status}}, _trial(5))
    assert got["card"] and got["website"] and not got["laptops"]
    assert not _run({**EMPTY, KITS: {"status": status}, SITES: {"site_keys": [{}]}}, _trial(5))["card"]


@pytest.mark.parametrize("status", [401, 404, 500])
def test_unreadable_keys_are_not_taken_for_no_keys(status):
    assert not _run({**EMPTY, KEYS: {"status": status}}, _trial(5))["card"]


def test_other_workspaces_never_see_it_and_are_never_asked():
    got = _run(EMPTY)
    assert not got["card"] and got["asked"] == 0


def test_an_ended_trial_says_so_and_offers_nothing():
    got = _run(EMPTY, _trial(-1))
    assert got["card"] and got["title"] == "Your trial has ended" and not got["choices"] and got["asked"] == 0


# ── the lists it reads, on the real admin app ────────────────────────


def test_a_new_trial_workspace_can_read_all_three_lists(monkeypatch):
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    monkeypatch.delenv("SHIELD_AGENT_DETECTION", raising=False)
    import admin_app
    tid, key = "fr-" + uuid.uuid4().hex[:8], "sk-first-run-" + uuid.uuid4().hex
    tenant_store.create_tenant(tid, {"name": "Acme", "plan": "trial",
                                     "trial": {"expires_at": int(time.time()) + 86400}}, [key])
    c = TestClient(admin_app.app, base_url="https://testserver", headers={"X-API-Key": key})
    for path, field in ((KEYS, "api_keys"), (KITS, "kits"), (SITES, "site_keys")):
        r = c.get(path)
        assert r.status_code == 200 and isinstance(r.json()[field], list), (path, r.status_code, r.text[:200])
        assert field == "api_keys" or r.json()[field] == []
    # Signed in by the emailed link, as every new trial is: a cookie and no key.
    from storage.portal_sessions import create_session
    s = TestClient(admin_app.app, base_url="https://testserver")
    s.cookies.set("shield_portal_session", create_session(tid, {"sub": "u"}, is_admin=True))
    assert s.get(KEYS).status_code == 200 and s.get(SITES).status_code == 200
    monkeypatch.setenv("SHIELD_AGENT_DETECTION", "off")
    assert c.get(SITES).status_code == 404                       # the card reads this as "not offered here"
