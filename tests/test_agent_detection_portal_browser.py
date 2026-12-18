"""AI agent detection rev 8, step R7: the portal page in real Chromium
(docs/specs/agent-impersonation-defense.md section 9).

Everything on the page except Shield's own labels came from visitors'
browsers (renderers, pages, user agents) or from people typing into the
portal (labels). The page is rendered against a stubbed API that answers
with hostile values in every field, every section is opened, and no markup
from those values may become a live element or run.

Skips without Playwright and its Chromium (the `agent tag (browser)` CI job
installs both).
"""

import json
import pathlib

import pytest

pw = pytest.importorskip("playwright.sync_api")

REPO = pathlib.Path(__file__).resolve().parent.parent
X = '<img src=x onerror="window.__xss=1">'
SHS = "0" * 24

API = {
    "/v1/agent-detection/stats": {"days": [{"day": "20261118", "beacons": 5}], "fleets_active": 1,
                                  "indicators_active": 1, "enforcement": {"modes": {"shs": "enforce"}, "paused": False}},
    "/v1/agent-detection/tag": {"version": X, "integrity": X, "configured": False, "site_keys": [{
        "site_key": X, "label": X, "origins": [X], "consent": X, "traps": True, "xff_hops": 1,
        "reporting": {"last_beacon": 1, "kinds": {X: 1}, "traps_shown": True},
        "snippet_first_party": X, "snippet_direct": X}]},
    "/v1/agent-detection/detections": {"detections": [{
        "shs": SHS, "last": 1, "band": X, "score": X, "reasons": [X], "fleet_id": X, "pages": [X], "browser": X,
        "findings": [{"detector": X, "strength": X, "text": X, "detail": X}],
        "decoys": [{"decoy": X, "followed": True, "key_match": True}], "pseudo": True, "display": X}]},
    "/v1/agent-detection/decoys/edge": {"nginx": X, "forward": [], "robots_txt_line": X},
    "/v1/agent-detection/decoys": {"enabled": True, "key_prefix": X, "stack": X, "stacks": [X],
        "avoid": [X], "scanners": {"cidrs": [X], "uas": [X]}, "decoys": {X: [X], "D1 admin login": X},
        "robots_txt_line": X, "paths": [X]},
    "/v1/agent-detection/sessions/": {"shs": X, "band": "grey", "score": X, "display": "__proto__", "first": 1, "last": 2,
        "beacons": X, "clients": X, "networks": X, "pack": X, "reasons": [X], "pages": [X],
        "renderer": X, "renderer_class": X, "interaction": {"keys": X, "inputs": X}, "browser": X,
        "findings": [{"detector": X, "strength": "strong", "text": X, "detail": X}],
        "traps": {"shown": [X], "hits": [{"trap": X, "code_from": X}]}, "links": [X]},
    "/v1/agent-detection/fleets": {"fleets": [{"id": X, "member_count": X, "networks": X, "first_seen": 1,
        "last_seen": 2, "traits": {X: X}, "bands": {X: X}, "pages": {X: X},
        "devices": [{"hash": X, "rare": True}], "clients": [{"hash": X, "value": X, "rare": False}]}]},
    "/v1/agent-detection/indicators/preview": {"settings": {"modes": {"shs": X}, "paused": True, "action": X,
        "lifetime_s": X, "ip_lifetime_s": X, "actions": {"clear_agent": X, "grey": X}, "publish_grey": X,
        "events_include_ip": X}, "indicators": [{"id": X, "type": "client", "value": X, "reason": X, "mode": X,
        "expires": 1}, {"id": X, "type": X, "value": X, "reason": X, "mode": X, "action": X, "verdict": X,
        "expires": 1}, {"id": X, "type": "__proto__", "value": X, "reason": X, "mode": X, "action": X,
        "verdict": "__proto__", "expires": 1}], "published": X, "would_publish": X},
    "/v1/agent-detection/feed-tokens": {"feed_tokens": [{"id": X, "label": X, "hint": X, "created": 1}]},
    "/v1/agent-detection/enforcement/log": {"events": [{"ts": 1, "event": X, X: X}]},
    "/v1/agent-detection/notifications": {"settings": {"enabled": True, "digest_s": X, "include_declared": False,
        "triggers": {"proven": True}, "channels": {"webhook": True, "slack": {"set": True, "hint": X, "enabled": True},
                                                    "email": {"to": [X], "enabled": True}}},
        "status": {"slack": {"error": X, "error_at": 1}, "email": {"ok_at": 1}}, "email_ready": True,
        "webhooks_subscribed": X, "event": X, "queued": X},
}


@pytest.fixture(scope="module")
def page():
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"no Chromium for Playwright: {exc}")
        pg = b.new_page()
        pg.on("dialog", lambda d: d.accept())
        pg.set_content("<!doctype html><div id=root></div>")
        pg.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
        pg.evaluate("""api => {
            window.__toasts = [];
            const answer = path => {
                const key = Object.keys(api).sort((a, b) => b.length - a.length).find(k => path.startsWith(k));
                return key ? JSON.parse(JSON.stringify(api[key])) : {};
            };
            window.UI = window.AgentDetectionUI.mount({ root: document.getElementById('root'),
                api: async (path) => answer(path), apiBase: 'https://shield.example',
                toast: (m) => window.__toasts.push(m) });
        }""", API)
        yield pg
        b.close()


def _settle(page):
    page.wait_for_timeout(150)


@pytest.mark.parametrize("section", ["tag", "detections", "fleets", "enforcement", "decoys", "notifications"])
def test_hostile_values_never_become_markup(page, section):
    page.click(f"[data-ad-sec={section}]")
    _settle(page)
    if section == "detections":
        page.click("[data-ad-act=open-session]")
        _settle(page)
    if section == "decoys":
        page.click("[data-ad-act=edge-rules]")
        _settle(page)
    assert page.evaluate("window.__xss") is None
    assert page.evaluate("document.querySelectorAll('#root img').length") == 0
    text = page.inner_text("#root")
    assert 'onerror="window.__xss=1"' in text            # shown as text, not run


def test_detections_read_in_plain_words(page):
    rows = {"detections": [
        {"shs": "1" * 24, "last": 1, "band": "clear_agent", "score": 0.97, "pages": ["/register"],
         "browser": "Chrome 157 on Linux", "reasons": ["A8: navigator.webdriver is set"],
         "findings": [{"detector": "A8", "strength": "strong", "detail": "navigator.webdriver is set",
                       "text": "The browser reports that automation software is controlling it"}]},
        {"shs": "2" * 24, "last": 1, "band": "grey", "score": 0.766, "pages": ["/register"], "browser": "",
         "reasons": [], "findings": [{"detector": "A5", "strength": "supporting", "detail": "d", "text": "Hidden field"}]},
        {"shs": "3" * 24, "last": 1, "band": "human_like", "score": 0, "pages": [], "reasons": [], "findings": []},
        {"shs": "4" * 24, "last": 1, "band": "human_like", "score": 0, "pages": ["/register"], "reasons": [],
         "findings": [], "display": "no_typing"}]}
    own = page.context.browser.new_page()           # its own page: the shared one keeps the hostile stubs
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""rows => window.AgentDetectionUI.mount({ root: document.getElementById('root'),
        api: async p => p.startsWith('/v1/agent-detection/detections') ? JSON.parse(JSON.stringify(rows)) : {},
        toast: () => {} })""", rows)
    own.click("[data-ad-sec=detections]")
    _settle(own)
    text = own.inner_text("#root")
    for want in ("Likely AI agent", "Needs review", "Likely human", "97", "77", "Strong", "Supporting",
                 "The browser reports that automation software is controlling it", "Block or challenge",
                 "Chrome 157 on Linux", "/register", "Suggested action", "No typing seen"):
        assert want in text, want
    for gone in ("clear agent", "grey", "human-like", "0.766", "navigator.webdriver"):
        assert gone not in text, gone
    assert own.locator("[title*='navigator.webdriver is set']").count() == 1    # the detail stays on hover
    own.close()


def test_each_section_renders_its_parts(page):
    page.click("[data-ad-sec=enforcement]")
    _settle(page)
    assert page.locator("text=Publishing is paused").count() == 1
    assert page.locator("[data-ad-act=kill]").count() == 1
    assert page.locator("text=X-Shield-Feed-Token").count() >= 1
    page.click("[data-ad-sec=tag]")
    _settle(page)
    assert page.locator("text=reporting").count() >= 1


def test_decoy_hits_are_one_row_each_searchable_and_filterable(page):
    """The Decoys tab showed raw codes, then grouped lines with no path, time
    or client. Each hit is now its own row with the details, and can be searched."""
    api = {"/v1/agent-detection/decoys": {"enabled": True, "key_prefix": "acme_pk_", "stack": "django",
           "stacks": ["django"], "avoid": [], "scanners": {"cidrs": [], "uas": []}, "robots_txt_line": "Disallow: /_internal/v1/",
           "paths": [], "decoys": {"D1 admin login": "/admin", "D2 config files": ["/.git/config"],
                                   "D4 internal API": "/_internal/v1/", "instruction header": "X-Internal-Auth"}},
           "/v1/agent-detection/tag": {"site_keys": []},
           "/v1/agent-detection/detections": {"scanned": 140, "detections": [
               {"shs": "1" * 24, "last": 100, "band": "clear_agent", "score": 0.97, "decoy_total": 2, "decoys": [
                   {"decoy": "D2", "followed": True, "path": "/config.json.bak", "ts": 90, "net": "fd26c8fddc",
                    "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/159.0.0.0 Safari/537.36"},
                   {"decoy": "D4", "key_presented": True, "key_match": True, "path": "/_internal/v1/users", "ts": 95,
                    "method": "POST", "ua": "python-requests/2.32.3", "net": "aa11bb22cc"}]},
               {"shs": "2" * 24, "last": 50, "band": "human_like", "score": 0, "pseudo": True, "decoy_total": 25,
                "display": "unscored",
                "decoys": [{"decoy": "D1", "path": "/admin", "ts": 40, "ua": "curl/8.7.1", "net": "0123456789"},
                           {"decoy": "D1"}]}]}}
    own = page.context.browser.new_page()
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""api => window.AgentDetectionUI.mount({ root: document.getElementById('root'),
        api: async p => { window.__last = p; const k = Object.keys(api).find(k => p.startsWith(k));
                          return k ? JSON.parse(JSON.stringify(api[k])) : {}; },
        toast: () => {} })""", api)
    own.click("[data-ad-sec=decoys]")
    _settle(own)
    text = own.inner_text("#root")
    for want in ("Fake staff login page", "Fake config files", "Fake internal API (listed in robots.txt)",
                 "Header named in the planted instruction", "Fake API key in the page code",
                 "4 hits from 2 sessions (2 followed an instruction or used the key), from the latest 140 sessions",
                 "23 more repeat hits were counted but not kept",
                 "/config.json.bak", "/_internal/v1/users", "POST", "followed the planted instruction",
                 "used the fake API key", "opened it", "Chrome 159 on macOS", "python-requests/2.32.3", "curl/8.7.1",
                 "fd26c8fddc", "not recorded", "no tag"):
        assert want in text, want
    for gone in ("D1", "D2", "D4", "last 24 h", "key used"):
        assert gone not in text, gone
    rows = lambda: own.locator("[data-ad=dh-table] tbody tr")
    assert rows().count() == 4
    assert "/_internal/v1/users" in rows().first.inner_text()          # newest first
    verdict = rows().first.locator("td").nth(5)                        # pill and score on one line
    assert verdict.evaluate("td => getComputedStyle(td).whiteSpace") == "nowrap"
    assert verdict.inner_text().split() == ["Likely", "AI", "agent", "0.97"]
    own.fill("[data-ad=dh-q]", "curl")
    assert rows().count() == 1 and "/admin" in rows().first.inner_text() and "Showing 1." in own.inner_text("#root")
    own.fill("[data-ad=dh-q]", "fd26c8")
    assert rows().count() == 1 and "/config.json.bak" in rows().first.inner_text()
    own.fill("[data-ad=dh-q]", "")
    own.select_option("[data-ad=dh-what]", "acted")
    assert rows().count() == 2
    own.select_option("[data-ad=dh-what]", "")
    own.select_option("[data-ad=dh-tag]", "none")
    assert rows().count() == 2
    own.select_option("[data-ad=dh-tag]", "")
    own.select_option("[data-ad=dh-verdict]", "unscored")             # scanners: automated, not "Likely human"
    assert rows().count() == 2
    assert all(r.locator("td").nth(5).inner_text().split() == ["Automated,", "not", "scored"] for r in rows().all())
    own.select_option("[data-ad=dh-verdict]", "human_like")
    assert "No hits match." in own.inner_text("#root")
    own.select_option("[data-ad=dh-verdict]", "")
    own.select_option("[data-ad=dh-tag]", "none")
    own.select_option("[data-ad=dh-decoy]", "D4")
    assert "No hits match." in own.inner_text("#root")
    own.close()



ENF = {
    "/v1/agent-detection/stats": {"days": [], "enforcement": {"modes": {"ip": "enforce"}, "paused": False}},
    "/v1/agent-detection/indicators/preview": {"settings": {
        "modes": {"shs": "enforce", "client": "monitor", "ip": "off"}, "action": "challenge",
        "actions": {"clear_agent": None, "grey": "challenge"}, "publish_grey": False, "events_include_ip": False,
        "lifetime_s": 3600, "ip_lifetime_s": 900, "paused": False},
        "indicators": [{"id": "i1", "type": "ip", "value": "8.8.8.8/32", "reason": "proof: decoy_code",
                        "mode": "monitor", "action": "block", "verdict": "clear_agent", "expires": 1}],
        "published": 0, "would_publish": 1},
    "/v1/agent-detection/feed-tokens": {"feed_tokens": []},
    "/v1/agent-detection/enforcement/log": {"events": []},
}


def test_the_enforcement_tab_sets_ip_actions_and_events(page):
    """Proof enforcement, task 4: the IP switch says what is kept, and Save
    sends every new setting (the agent action doubles as the default action)."""
    pg = page.context.browser.new_page()
    try:
        pg.set_content("<!doctype html><div id=root></div>")
        pg.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
        pg.evaluate("""api => {
            window.__puts = [];
            const answer = (path, o) => {
                if (o && o.method === 'PUT') { window.__puts.push([path, JSON.parse(o.body)]); return {}; }
                const key = Object.keys(api).sort((a, b) => b.length - a.length).find(k => path.startsWith(k));
                return key ? JSON.parse(JSON.stringify(api[key])) : {};
            };
            window.AgentDetectionUI.mount({ root: document.getElementById('root'),
                api: async (path, o) => answer(path, o), apiBase: 'https://shield.example', toast: () => {} });
        }""", ENF)
        pg.click("[data-ad-sec=enforcement]")
        pg.wait_for_timeout(150)
        assert pg.input_value("[data-ad=mode-ip]") == "off"
        note = pg.inner_text("[data-ad=ip-note]")
        assert "caught by proof" in note and "deletes every kept address" in note
        assert "\u2014" not in pg.inner_text("#root")                     # no em dashes
        row = pg.inner_text("table.gov-table tbody tr")
        assert "IP address" in row and "block" in row and "Likely AI agent" in row
        pg.select_option("[data-ad=mode-ip]", "enforce")
        pg.select_option("[data-ad=act-agent]", "block")
        pg.check("[data-ad=publish-grey]")
        pg.check("[data-ad=events-ip]")
        pg.fill("[data-ad=ip-lifetime]", "20")
        pg.click("[data-ad-act=save-mode]")
        pg.wait_for_timeout(150)
        [[path, body]] = pg.evaluate("window.__puts")
    finally:
        pg.close()
    assert path == "/v1/agent-detection/enforcement"
    assert body == {"modes": {"shs": "enforce", "client": "monitor", "ip": "enforce"}, "action": "block",
                    "actions": {"clear_agent": None, "grey": "challenge"}, "publish_grey": True,
                    "events_include_ip": True, "lifetime_s": 3600, "ip_lifetime_s": 1200}




def test_notifications_save_sends_the_settings_and_keeps_the_slack_url(page):
    """Save without a new Slack URL keeps the stored one (no url field); the
    email box splits on commas and spaces."""
    at = chr(64)
    page.set_content("<!doctype html><div id=root></div>")          # a fresh root: no earlier mount
    page.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    page.evaluate("""() => { window.__puts = [];
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {},
          api: async (path, o) => {
            if (o && o.method === 'PUT') window.__puts.push(JSON.parse(o.body));
            return { settings: { enabled: true, digest_s: 300, triggers: { proven: true },
                     channels: { webhook: true, slack: { set: true, hint: '...Q2k7', enabled: true },
                                 email: { to: [], enabled: true } } }, status: {}, event: 'e' }; } }); }""")
    page.click("[data-ad-sec=notifications]")
    _settle(page)
    page.fill('[data-ad="nt-email"]', f"a{at}x.example,  b{at}x.example")
    page.check('[data-ad="nt-grey"]')
    page.click("[data-ad-act=nt-save]")
    _settle(page)
    put = page.evaluate("window.__puts[0]")
    assert put["enabled"] is True and put["triggers"]["grey"] is True and put["digest_s"] == 300
    assert put["channels"]["email"]["to"] == [f"a{at}x.example", f"b{at}x.example"]
    assert "url" not in put["channels"]["slack"] and put["channels"]["slack"]["enabled"] is True
