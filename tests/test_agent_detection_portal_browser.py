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
        "site_key": X, "label": X, "origins": [X], "consent": X, "traps": True, "xff_hops": 1, "summaries": True,
        "reporting": {"last_beacon": 1, "kinds": {X: 1}, "traps_shown": True},
        "snippet_first_party": X, "snippet_direct": X}]},
    "/v1/agent-detection/detections": {"detections": [{
        "shs": SHS, "last": 1, "band": X, "score": X, "reasons": [X], "fleet_id": X, "pages": [X], "browser": X,
        "findings": [{"detector": X, "strength": X, "text": X, "detail": X}],
        "decoys": [{"decoy": X, "followed": True, "key_match": True}], "pseudo": True, "display": X}]},
    "/v1/agent-detection/decoys/edge": {"nginx": X, "forward": [], "robots_txt_line": X, "collector": X,
        "app": {"SHIELD_AGD_TAGLESS_CONFIG": {"decoyApi": X, "decoyKeyPrefix": X, "decoyKeyTail": X}}},
    "/v1/agent-detection/tagless": {"enabled": True, "routes": {"browser": [X], "api": [X]},
        "allow": {"cidrs": [X], "uas": [X], "auth_service": True}, "breadcrumbs": {"enabled": True},
        "sample": {"other_pct": 10}, "updated": 1, "updated_by": X},
    "/v1/agent-detection/decoys": {"enabled": True, "key_prefix": X, "stack": X, "stacks": [X],
        "avoid": [X], "scanners": {"cidrs": [X], "uas": [X]}, "decoys": {X: [X], "D1 admin login": X},
        "robots_txt_line": X, "paths": [X]},
    "/v1/agent-detection/sessions/": {"shs": X, "band": "grey", "score": X, "display": "__proto__", "first": 1, "last": 2,
        "linked_by": [X], "decoy_total": 9, "decoys": [{"decoy": X, "path": X, "ts": 1, "followed": True}],
        "beacons": X, "clients": X, "networks": X, "pack": X, "reasons": [X], "pages": [X],
        "renderer": X, "renderer_class": X, "interaction": {"keys": X, "inputs": X}, "browser": X,
        "findings": [{"detector": X, "strength": "strong", "text": X, "detail": X}],
        "traps": {"shown": [X], "hits": [{"trap": X, "code_from": X}]}, "links": [X]},
    # Tagless task 5: raw client rows (every value from the visitor's requests)
    "/v1/agent-detection/clients/": {"id": X, "first": 1, "last": 2, "requests": X, "routes": {X: X},
        "status": {X: X}, "labels": {X: X}, "top": {X: X}, "templates": X, "most_ids": X, "not_found_share": X,
        "browser_requests": X, "browser_no_tag": X, "think_pauses": X, "retries": X, "ua": X, "tool": True,
        "auth": {X: X}, "sessions": [X], "proof": {X: X}, "signals": {"H1": True, X: True}, "band": X,
        "reasons": [X], "pack": X, "measured": False,
        "linked": [{"shs": X, "self": True, "band": X, "last": 1, "decoys": X}]},
    "/v1/agent-detection/clients": {"clients": [{"id": X, "last": 1, "requests": X, "ua": X, "top": {X: X},
        "band": X, "signals": {"H5": True, X: True}}, {"id": X + "2", "last": 1, "requests": 1, "ua": X,
        "top": {}, "band": "__proto__", "signals": {"__proto__": True}}], "next": 50, "scanned": X},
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
    # Know Your Agent task 4
    "/v1/kya/agents": {"since": 1, "window_s": 86400, "scanned": X, "policy_set": True, "unverified_action": X,
        "forged_action": X, "agents": [{"operator": X, "by": "signature", "name": X, "verified": X, "unverified": X,
        "forged": X, "last": 1, "reasons": {X: X}, "pages": [[X, X]], "sessions": [X], "policy_action": X},
        {"operator": X, "by": "ua", "name": X, "verified": 0, "unverified": 1, "forged": 0, "last": 1,
         "reasons": {"browser_name": 1}, "pages": [], "sessions": [], "policy_action": None}]},
    "/v1/kya/policy": {"configured": True, "updated_by": X, "updated_at": 1, "policy": {
        "default_verified": X, "unverified_claim": X, "forged": X, "challenge_url": X,
        "operators": {X: {"action": "limit", "per_minute": X}}, "action_paths": {}}},
    "/v1/kya/operators": {"operators": [{"origin": X, "name": X, "added_by": "tenant", "keys": 1, "fetched": 1,
        "error": X, "removed": False}, {"origin": X + "2", "name": X, "added_by": "votal", "keys": 0,
        "fetched": None, "error": X, "removed": True}]},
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


@pytest.mark.parametrize("section", ["tag", "detections", "hits", "clients", "fleets", "enforcement", "decoys",
                                     "raw", "notifications", "agents"])
def test_hostile_values_never_become_markup(page, section):
    page.click(f"[data-ad-sec={'detections' if section in ('hits', 'clients') else section}]")
    _settle(page)
    if section in ("hits", "clients"):
        page.click(f"[data-ad-act=det-view][data-view={section}]")
        _settle(page)
    if section == "clients":
        page.click("[data-ad-act=open-client] >> nth=0")
        _settle(page)
        page.click("[data-ad=client] [data-ad-act=open-session]")
        _settle(page)
        page.click("[data-ad-act=cl-more]")
        _settle(page)
    if section in ("detections", "hits"):
        page.click("[data-ad-act=open-session]")
        _settle(page)
    if section == "decoys":
        page.click("[data-ad-act=edge-rules]")
        _settle(page)
    if section == "raw":
        page.click("[data-ad-act=tl-vars]")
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


def test_raw_clients_read_in_plain_words_filter_and_page(page):
    """Tagless task 5: client rows in Detections, the detail pane, the verdict
    filter and search reach the route, Show more asks for the next page."""
    rows = {"clients": [
        {"id": "a" * 24, "last": 1, "requests": 21, "ua": "python-requests/2.32.3", "top": {"/api/v1/users/{id}": 9},
         "band": "needs_review", "signals": {"H3": True, "H4": True, "H5": True, "H1": False}},
        {"id": "b" * 24, "last": 1, "requests": 1, "ua": "curl/8.7.1", "top": {"/api/v1/keys": 1}, "band": "proof",
         "signals": {"H6": True}}], "next": 50}
    one = {"id": "a" * 24, "first": 1, "last": 2, "requests": 21, "routes": {"api": 21}, "status": {"4xx": 14, "2xx": 7},
           "labels": {"sqli": 2}, "top": {"/api/v1/users/{id}": 9}, "templates": 12, "most_ids": 9, "not_found_share": 0.48,
           "browser_requests": 0, "browser_no_tag": 0, "think_pauses": 6, "retries": 2, "ua": "python-requests/2.32.3",
           "band": "needs_review", "reasons": ["Tried many pages or IDs, with many not-found answers"],
           "pack": "2027.01.0-tagless.0", "measured": False, "linked": []}
    own = page.context.browser.new_page()
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""([rows, one]) => { window.__calls = [];
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {},
          api: async p => { window.__calls.push(p);
            if (p.startsWith('/v1/agent-detection/clients/')) return JSON.parse(JSON.stringify(one));
            if (p.startsWith('/v1/agent-detection/clients')) return JSON.parse(JSON.stringify(rows));
            return {}; } }); }""", [rows, one])
    own.click("[data-ad-sec=detections]")
    _settle(own)
    own.click("[data-ad-act=det-view][data-view=clients]")
    _settle(own)
    text = own.inner_text("#root")
    for want in ("Raw clients (no tag)", "Needs review", "Caught by proof", "Many pages or IDs tried",
                 "AI-like pauses and retries", "HTTP tool or script", "Used the decoy key", "/api/v1/users/{id}",
                 "Suggested action", "2 shown"):
        assert want in text, want
    for gone in ("needs_review", "H3", "No tag on sign-in pages"):
        assert gone not in text, gone
    own.click(f"[data-ad-act=open-client][data-cid={'a' * 24}]")
    _settle(own)
    detail = own.inner_text("[data-ad=client]")
    for want in ("Tried many pages or IDs, with many not-found answers", "12 different routes", "48% not found",
                 "6 pauses", "2 retries", "first-guess thresholds", "no decoy hits or tag sessions"):
        assert want in detail, want
    own.select_option("[data-ad=cl-verdict]", "proof")
    _settle(own)
    own.fill("[data-ad=cl-q]", "curl")
    own.dispatch_event("[data-ad=cl-q]", "change")
    _settle(own)
    own.click("[data-ad-act=cl-more]")
    _settle(own)
    calls = [c for c in own.evaluate("window.__calls") if c.startswith("/v1/agent-detection/clients")]
    assert f"/v1/agent-detection/clients/{'a' * 24}" in calls
    assert "/v1/agent-detection/clients?verdict=proof&q=&offset=0" in calls
    assert calls[-1] == "/v1/agent-detection/clients?verdict=proof&q=curl&offset=50"
    assert own.locator("[data-ad-act=open-client]").count() == 4          # the next page is appended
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
    or client. Each hit is now its own row with the details, and can be searched.
    Spec agd-one-controller-return-alerts task 3: the hits live on Detections
    (Decoy hits view); the Decoy setup tab keeps the settings and links there."""
    api = {"/v1/agent-detection/decoys": {"enabled": True, "key_prefix": "acme_pk_", "stack": "django",
           "stacks": ["django"], "avoid": [], "scanners": {"cidrs": [], "uas": []}, "robots_txt_line": "Disallow: /_internal/v1/",
           "paths": [], "decoys": {"D1 admin login": "/admin", "D2 config files": ["/.git/config"],
                                   "D4 internal API": "/_internal/v1/", "instruction header": "X-Internal-Auth"}},
           "/v1/agent-detection/tag": {"site_keys": []},
           "/v1/agent-detection/sessions/": {"shs": "2" * 24, "band": "clear_agent", "score": 0.9, "first": 30, "last": 50,
               "linked_by": ["3" * 24], "decoy_total": 25, "pseudo": True, "interaction": {},
               "decoys": [{"decoy": "D1", "path": "/admin", "ts": 40, "ua": "curl/8.7.1", "net": "0123456789"}]},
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
    setup = own.inner_text("#root")
    assert "Decoy setup" in setup and own.locator("[data-ad=dh-table]").count() == 0
    for want in ("Fake staff login page", "Fake config files", "Fake internal API (listed in robots.txt)",
                 "Header named in the planted instruction", "Fake API key in the page code"):
        assert want in setup, want
    own.click("[data-ad-act=det-view][data-view=hits]")                    # the link on Decoy setup
    _settle(own)
    assert own.locator("[data-ad-sec=detections].primary").count() == 1
    assert own.locator("[data-ad-act=det-view][data-view=hits].primary").count() == 1
    text = own.inner_text("#root")
    for want in ("fake staff login page", "4 hits from 2 sessions (2 followed an instruction or used the key), from the latest 140 sessions",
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
    own.select_option("[data-ad=dh-verdict]", "unscored")             # neither "Likely human" nor "automated": it can't tell
    assert rows().count() == 2
    assert all(r.locator("td").nth(5).inner_text().split() == ["Decoy", "only,", "not", "scored"] for r in rows().all())
    own.select_option("[data-ad=dh-verdict]", "human_like")
    assert "No hits match." in own.inner_text("#root")
    own.select_option("[data-ad=dh-verdict]", "")
    own.select_option("[data-ad=dh-tag]", "none")
    own.select_option("[data-ad=dh-decoy]", "D4")
    assert "No hits match." in own.inner_text("#root")
    own.select_option("[data-ad=dh-decoy]", "")
    own.select_option("[data-ad=dh-tag]", "")
    own.fill("[data-ad=dh-q]", "curl")
    rows().first.click()                                               # a hit opens its visitor, same page
    _settle(own)
    box = own.inner_text("[data-ad=session]")
    assert "Decoy hits for this visitor" in box and "/admin" in box and "24 more repeat hits" in box
    assert "Its codes were used by" in box and "3333333333" in box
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
    assert page.input_value('[data-ad="nt-return"]') == "3600"            # 1 hour when nothing is stored
    page.select_option('[data-ad="nt-return"]', "10800")
    page.click("[data-ad-act=nt-save]")
    _settle(page)
    put = page.evaluate("window.__puts[0]")
    assert put["enabled"] is True and put["triggers"]["grey"] is True and put["digest_s"] == 300
    assert put["return_after_s"] == 10800
    assert put["channels"]["email"]["to"] == [f"a{at}x.example", f"b{at}x.example"]
    assert "url" not in put["channels"]["slack"] and put["channels"]["slack"]["enabled"] is True


# ── Know Your Agent task 4: the Signed agents section ────────────────


@pytest.mark.parametrize("view", ["traffic", "policy", "companies"])
def test_signed_agents_views_never_run_hostile_values(page, view):
    own = _kya_page(page, API)          # its own page: other tests re-mount the shared one
    own.click(f"[data-ad-act=kya-view][data-v={view}]")
    _settle(own)
    assert own.evaluate("window.__xss") is None
    assert own.evaluate("document.querySelectorAll('#root img').length") == 0
    assert 'onerror="window.__xss=1"' in own.inner_text("#root")
    own.close()


def _kya_page(page, api):
    own = page.context.browser.new_page()
    own.on("dialog", lambda d: d.accept())
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""api => {
        window.__calls = [];
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {},
            api: async (path, o) => {
                window.__calls.push([path, (o || {}).method || 'GET', (o || {}).body || null]);
                const key = Object.keys(api).sort((a, b) => b.length - a.length).find(k => path.startsWith(k));
                return key ? JSON.parse(JSON.stringify(api[key])) : {};
            } });
    }""", api)
    own.click("[data-ad-sec=agents]")
    _settle(own)
    return own


def test_the_agents_view_reads_in_plain_words(page):
    own = _kya_page(page, {"/v1/kya/agents": {"window_s": 86400, "scanned": 40, "policy_set": True,
        "unverified_action": "detect", "forged_action": "challenge", "agents": [
            {"operator": "https://chatgpt.com", "by": "signature", "name": "ChatGPT agent (OpenAI)", "verified": 12,
             "unverified": 1, "forged": 2, "last": 1, "reasons": {"ok": 12, "bad_signature": 2}, "pages": [["/shop", 9]],
             "policy_action": "limit", "per_minute": 120},
            {"operator": "Google Antigravity", "by": "ua", "name": "Google Antigravity", "verified": 0, "unverified": 3,
             "forged": 0, "last": 1, "reasons": {"browser_name": 3}, "pages": [], "policy_action": None}]}})
    text = own.inner_text("#root")
    for want in ("ChatGPT agent (OpenAI)", "https://chatgpt.com", "Let in, up to a set number of requests a minute (120 a minute)",
                 "Not signed: scored like any other visitor", "last 24 hours", "Score like any other visitor",
                 "Send to your step-up page", "/shop"):
        assert want in text, want
    assert own.locator("[title*=\"signature didn't check out: 2\"]").count() >= 1
    own.close()


def test_saving_the_policy_sends_what_the_form_shows(page):
    own = _kya_page(page, {"/v1/kya/policy": {"configured": False, "policy": {}},
                           "/v1/kya/operators": {"operators": [
                               {"origin": "https://chatgpt.com", "name": "ChatGPT agent", "added_by": "votal", "keys": 2},
                               {"origin": "https://gone.example", "name": "Gone", "added_by": "votal", "removed": True}]}})
    own.click("[data-ad-act=kya-view][data-v=policy]")
    _settle(own)
    assert own.locator("[data-kp-op='https://gone.example']").count() == 0      # not trusted: no row
    own.select_option("[data-ad=kp-default]", "agent_lane")
    own.select_option("[data-ad=kp-forged]", "challenge")
    own.fill("[data-ad=kp-challenge]", "/verify")
    own.select_option("[data-kp-op='https://chatgpt.com']", "limit")
    own.fill("[data-kp-pm='https://chatgpt.com']", "120")
    own.click("[data-ad-act=kya-save]")
    _settle(own)
    put = [c for c in own.evaluate("window.__calls") if c[1] == "PUT"]
    assert put and put[0][0] == "/v1/kya/policy"
    assert json.loads(put[0][2]) == {"default_verified": "agent_lane", "unverified_claim": "detect", "forged": "challenge",
                                     "challenge_url": "/verify",
                                     "operators": {"https://chatgpt.com": {"action": "limit", "per_minute": 120}}}
    own.close()


def test_companies_add_remove_and_trust_again(page):
    own = _kya_page(page, {"/v1/kya/operators": {"operators": [
        {"origin": "https://mine.example", "name": "Ours", "added_by": "tenant", "keys": 1, "fetched": 1},
        {"origin": "https://seed.example:8443", "name": "Seed", "added_by": "votal", "keys": 1, "fetched": 1},
        {"origin": "https://gone.example", "name": "Gone", "added_by": "votal", "keys": 0, "removed": True}]}})
    own.click("[data-ad-act=kya-view][data-v=companies]")
    _settle(own)
    text = own.inner_text("#root")
    assert "Not trusted for your account" in text and "Stop trusting" in text and "Remove" in text
    own.fill("[data-ad=kc-origin]", "https://new.example")
    own.click("[data-ad-act=kya-add]")
    _settle(own)
    own.click("[data-ad-act=kya-remove][data-origin='https://seed.example:8443']")
    _settle(own)
    own.click("[data-ad-act=kya-restore]")
    _settle(own)
    calls = [(c[0], c[1], json.loads(c[2]) if c[2] else None) for c in own.evaluate("window.__calls") if c[1] != "GET"]
    assert calls == [("/v1/kya/operators", "POST", {"origin": "https://new.example", "name": ""}),
                     ("/v1/kya/operators/seed.example%3A8443", "DELETE", None),
                     ("/v1/kya/operators", "POST", {"origin": "https://gone.example"})]
    own.close()


# ── tagless: Raw clients section and the site key summaries toggle ───


def test_raw_clients_save_vars_and_the_summaries_toggle(page):
    page.set_content("<!doctype html><div id=root></div>")
    page.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    page.evaluate("""() => { window.__calls = [];
        const ts = { enabled: false, routes: { browser: ['/login'], api: [] }, breadcrumbs: { enabled: false },
                     allow: { cidrs: [], uas: [], auth_service: true }, sample: { other_pct: 10 } };
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {},
          api: async (path, o) => {
            if (o && o.method) window.__calls.push([o.method, path, o.body ? JSON.parse(o.body) : null]);
            if (path.startsWith('/v1/agent-detection/tagless')) return ts;
            if (path.startsWith('/v1/agent-detection/tag')) return { site_keys: [{ site_key: 'shs_pk_' + 'a'.repeat(24),
              label: 'Shop', origins: [], summaries: false, reporting: {} }] };
            if (path.startsWith('/v1/agent-detection/decoys/edge')) return { collector: 'https://collect.example',
              app: { SHIELD_AGD_TAGLESS_CONFIG: { decoyApi: '/_internal/v1', decoyKeyPrefix: 'acme_pk_', decoyKeyTail: 'zz' } } };
            if (path.startsWith('/v1/agent-detection/sitekeys/')) return { forward_secret: 'shs_fw_' + '1'.repeat(48) };
            return {}; } }); }""")
    page.click("[data-ad-sec=raw]")
    _settle(page)
    page.check('[data-ad="tl-enabled"]')
    page.check('[data-ad="tl-crumbs"]')
    page.fill('[data-ad="tl-api"]', "/api/*\n\n /v2/* ")
    page.fill('[data-ad="tl-cidrs"]', "10.0.0.0/8")
    page.click("[data-ad-act=tl-save]")
    _settle(page)
    method, path, body = page.evaluate("window.__calls[0]")
    assert method == "PUT" and path == "/v1/agent-detection/tagless"
    assert body == {"enabled": True, "breadcrumbs": {"enabled": True},
                    "routes": {"browser": ["/login"], "api": ["/api/*", "/v2/*"]},
                    "allow": {"cidrs": ["10.0.0.0/8"], "uas": [], "auth_service": True}}
    page.click("[data-ad-act=tl-vars]")
    _settle(page)
    out = page.inner_text('[data-ad="tl-out"]')
    assert "SHIELD_AGD_TAGLESS=on" in out and "SHIELD_AGD_COLLECTOR_URL=https://collect.example" in out
    assert '"decoyApi":"/_internal/v1"' in out and '"decoyKeyTail":"zz"' in out and "shs_fw_" not in out
    page.click("[data-ad-sec=tag]")
    _settle(page)
    page.click("[data-ad-act=toggle-summaries]")
    _settle(page)
    patch = [c for c in page.evaluate("window.__calls") if c[0] == "PATCH"][0]
    assert patch[1].startswith("/v1/agent-detection/sitekeys/shs_pk_") and patch[2] == {"summaries": True}
    assert "shs_fw_" in page.inner_text("#root")                  # the new forward secret, shown once


def test_refresh_keeps_the_filters_and_the_open_visitor(page):
    """The refresh icon on each Detections list: new rows and header numbers,
    without losing what the analyst set or opened."""
    own = page.context.browser.new_page()
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""() => {
        window.N = 1; window.HOLD = null; window.CALLS = [];
        const hit = i => ({ shs: String(i).repeat(24), last: 100 + i, band: 'grey', score: 0.5, pages: ['/p' + i], findings: [],
                            decoy_total: 1, decoys: [{ decoy: 'D2', path: '/.env' + i, ts: 100 + i, ua: 'curl/8' }] });
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {}, api: async p => {
            window.CALLS.push(p);
            if (window.HOLD && p.includes('/detections?')) await window.HOLD;
            if (p.includes('/stats')) return { days: [{ beacons: 40 + window.N }] };
            if (p.includes('/detections?')) return { scanned: 9, detections: Array.from({ length: window.N }, (_, i) => hit(i + 1)) };
            if (p.includes('/sessions/')) return { shs: p.split('/').pop(), band: 'grey', score: 0.5, beacons: 700 + window.N };
            if (p.includes('/clients?')) return { clients: [], next: null };
            return {}; } });
    }""")
    button = "[data-ad-act=det-refresh]"
    own.click("[data-ad-sec=detections]")
    _settle(own)
    assert own.get_attribute(button, "aria-label") == "Refresh detections"
    own.click("[data-ad-act=open-session] >> nth=0")
    _settle(own)
    own.evaluate("() => { window.N = 2; window.HOLD = new Promise(r => { window.GO = r; }); }")
    own.click(button)
    assert own.is_disabled(button) and "/p1" in own.inner_text("#root")        # the old rows stay meanwhile
    own.evaluate("() => { window.HOLD = null; window.GO(); }")
    _settle(own)
    text = own.inner_text("#root")
    assert "/p2" in text and "42" in text and "702 reports" in text and not own.is_disabled(button)

    own.click("[data-ad-act=det-view][data-view=hits]")
    _settle(own)
    own.fill("[data-ad=dh-q]", ".env")
    own.evaluate("() => { window.N = 3; }")
    own.click(button)
    _settle(own)
    assert own.input_value("[data-ad=dh-q]") == ".env"
    assert own.locator("[data-ad=dh-table] tbody tr").count() == 3

    # Leaving while it loads: the late answer does not draw over the new list.
    own.evaluate("() => { window.HOLD = new Promise(r => { window.GO = r; }); }")
    own.click("[data-ad-act=det-view][data-view=visitors]")
    own.click("[data-ad-sec=detections]")
    own.click("[data-ad-sec=fleets]")
    own.evaluate("() => { window.HOLD = null; window.GO(); }")
    _settle(own)
    assert own.locator("[data-ad-act=det-refresh]").count() == 0
    own.click("[data-ad-sec=detections]")
    _settle(own)
    own.evaluate("() => { document.querySelector('[data-ad-act=det-view][data-view=clients]').click(); }")
    _settle(own)
    before = own.evaluate("() => window.CALLS.filter(p => p.includes('/clients?')).length")
    own.click(button)
    _settle(own)
    assert own.evaluate("() => window.CALLS.filter(p => p.includes('/clients?')).length") == before + 1
    own.close()


def test_a_rows_details_open_right_under_it(page):
    """Details open in a row under the one clicked (not at the foot of the
    page); the same row again closes them; another row moves them; a refresh
    keeps them under their row; the decoy-hits filter never loses them."""
    own = page.context.browser.new_page()
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""() => {
        const hit = i => ({ shs: String(i).repeat(24), last: 100 + i, band: 'grey', score: 0.5, pages: ['/p' + i], findings: [],
                            decoy_total: 1, decoys: [{ decoy: 'D2', path: '/.env' + i, ts: 100 + i, ua: 'curl/8' }] });
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {}, api: async p => {
            if (p.includes('/stats')) return { days: [{ beacons: 1 }] };
            if (p.includes('/detections?')) return { scanned: 3, detections: [1, 2, 3].map(hit) };
            if (p.includes('/sessions/')) return { shs: p.split('/').pop(), band: 'grey', score: 0.5, beacons: 7 };
            if (p.includes('/clients?')) return { clients: [], next: null };
            return {}; } });
    }""")
    own.click("[data-ad-sec=detections]")
    _settle(own)
    under = """n => { const r = document.querySelector(`tr[data-ad-act=open-session][data-shs="${String(n).repeat(24)}"]`);
                     const d = r && r.nextElementSibling;
                     return !!(d && d.hasAttribute('data-ad-detail') && d.querySelector('[data-ad=session]')); }"""
    own.click(f"tr[data-ad-act=open-session][data-shs='{'2' * 24}']")
    _settle(own)
    assert own.evaluate(under, 2) and own.locator("tr[data-ad-detail]").count() == 1
    assert own.get_attribute(f"tr[data-shs='{'2' * 24}']", "data-ad-open") == ""
    own.click(f"tr[data-ad-act=open-session][data-shs='{'3' * 24}']")        # another row: the details move
    _settle(own)
    assert own.evaluate(under, 3) and not own.evaluate(under, 2) and own.locator("tr[data-ad-detail]").count() == 1
    own.click("[data-ad-act=det-refresh]")                                  # a refresh keeps them under their row
    _settle(own)
    assert own.evaluate(under, 3) and own.locator("tr[data-ad-detail]").count() == 1
    own.click(f"tr[data-ad-act=open-session][data-shs='{'3' * 24}']")        # the same row again: closed
    _settle(own)
    assert own.locator("tr[data-ad-detail]").count() == 0 and own.locator("[data-ad=session]").count() == 1
    assert own.locator("tr[data-ad-open]").count() == 0

    own.click("[data-ad-act=det-view][data-view=hits]")
    _settle(own)
    own.click("[data-ad=dh-table] tr[data-ad-act=open-session] >> nth=0")
    _settle(own)
    assert own.locator("[data-ad=dh-table] tr[data-ad-detail] [data-ad=session]").count() == 1
    own.fill("[data-ad=dh-q]", ".env2")                                     # redrawing the table keeps the box
    _settle(own)
    assert own.locator("[data-ad=session]").count() == 1 and own.locator("tr[data-ad-detail]").count() == 0
    own.click("[data-ad=dh-table] tr[data-ad-act=open-session] >> nth=0")
    _settle(own)
    assert own.locator("[data-ad=dh-table] tr[data-ad-detail] [data-ad=session]").count() == 1
    own.close()


def test_a_linked_session_opens_with_one_click(page):
    """'linked to' and 'Its codes were used by' are links: a listed session
    opens under its own row, an unlisted one replaces the open details."""
    own = page.context.browser.new_page()
    own.set_content("<!doctype html><div id=root></div>")
    own.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
    own.evaluate("""() => {
        window.OPENED = [];
        const S = i => String(i).repeat(24);
        const hit = i => ({ shs: S(i), last: 100 + i, band: 'grey', score: 0.5, pages: ['/p' + i], findings: [] });
        window.AgentDetectionUI.mount({ root: document.getElementById('root'), toast: () => {}, api: async p => {
            if (p.includes('/stats')) return { days: [{ beacons: 1 }] };
            if (p.includes('/detections?')) return { scanned: 2, detections: [1, 2].map(hit) };
            if (p.includes('/sessions/')) { const id = p.split('/').pop(); window.OPENED.push(id);
                return { shs: id, band: 'grey', score: 0.5, links: [S(2)], linked_by: [S(9)], traps: { shown: [], hits: [] } }; }
            return {}; } });
    }""")
    own.click("[data-ad-sec=detections]")
    _settle(own)
    own.click(f"tr[data-ad-act=open-session][data-shs='{'1' * 24}']")
    _settle(own)
    own.click(f"[data-ad=session] button[data-shs='{'2' * 24}']")            # listed: opens under row 2
    _settle(own)
    assert own.evaluate("() => window.OPENED.at(-1)") == "2" * 24
    assert own.evaluate(f"""() => document.querySelector("tr[data-shs='{'2' * 24}']").nextElementSibling
                              .querySelector('[data-ad=session]') !== null""")
    own.click(f"[data-ad=session] button[data-shs='{'9' * 24}']")            # not listed: same panel
    _settle(own)
    assert own.evaluate("() => window.OPENED.at(-1)") == "9" * 24
    assert own.locator("[data-ad=session]").count() == 1 and own.locator("tr[data-ad-detail]").count() == 1
    own.close()
