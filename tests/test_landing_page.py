"""Product landing page at / (docs/specs/product-landing-signin.md, task 2).

Off by default, so / still redirects to the sign-in screen everywhere except
where SHIELD_LANDING_PAGE=on. A signed-in browser never sees it, links that
carry state on / still reach /tenant, and the page advertises only features
that have a guide in docs/."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "static" / "landing.html").read_text()
DOCS_BASE = "https://docs.shield.votal.ai"


@pytest.fixture
def client(monkeypatch):
    for k in ("SHIELD_LANDING_PAGE", "SHIELD_LANDING_CONTACT_URL", "SHIELD_DOCS_URL"):
        monkeypatch.delenv(k, raising=False)
    from starlette.testclient import TestClient
    with patch("storage.tenant_store._get_redis", return_value=None):
        import admin_app
        admin_app._LANDING_WARNED.clear()
        yield TestClient(admin_app.app)


# ── the route ────────────────────────────────────────────────────────


def test_off_by_default_keeps_the_redirect(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/tenant"
    assert client.get("/?signup=done", follow_redirects=False).headers["location"] == "/tenant?signup=done"


@pytest.mark.parametrize("value", ["off", "", "0", "false", "no", "enforce"])
def test_anything_but_on_is_off(client, monkeypatch, value):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", value)
    assert client.get("/", follow_redirects=False).status_code == 302


@pytest.mark.parametrize("value", ["on", "ON", " on ", "1", "true", "yes"])
def test_on_serves_the_page(client, monkeypatch, value):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", value)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 200
    assert "<title>Votal Shield: AI guardrails for apps, agents and employees</title>" in r.text
    assert r.headers["content-type"].startswith("text/html")
    assert r.headers.get("cache-control") == "no-cache"


def test_a_query_still_goes_to_the_sign_in_screen(client, monkeypatch):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", "on")
    for q in ("signup=done", "error=sso_failed", "x"):
        r = client.get(f"/?{q}", follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == f"/tenant?{q}"


def test_a_signed_in_browser_goes_straight_to_the_portal_without_a_session_read(client, monkeypatch):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", "on")
    import storage.portal_sessions as ps
    with patch.object(ps, "get_session", side_effect=AssertionError("no session read on /")):
        client.cookies.set("shield_portal_session", "anything-even-stale")
        r = client.get("/", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/tenant"


def test_read_per_request(client, monkeypatch):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", "on")
    assert client.get("/", follow_redirects=False).status_code == 200
    monkeypatch.setenv("SHIELD_LANDING_PAGE", "off")
    assert client.get("/", follow_redirects=False).status_code == 302


def test_the_sign_in_screen_is_unchanged_by_the_flag(client, monkeypatch):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", "on")
    r = client.get("/tenant")
    assert r.status_code == 200 and 'id="signin-card"' in r.text


# ── /landing-config ──────────────────────────────────────────────────


def test_config_defaults(client):
    assert client.get("/landing-config").json() == {
        "landing": False, "contact_url": "", "docs_url": DOCS_BASE}


def test_config_with_safe_urls(client, monkeypatch):
    monkeypatch.setenv("SHIELD_LANDING_PAGE", "on")
    monkeypatch.setenv("SHIELD_LANDING_CONTACT_URL", "mailto:sales" + "\x40" + "example.com")
    monkeypatch.setenv("SHIELD_DOCS_URL", "https://docs.internal.example/shield")
    assert client.get("/landing-config").json() == {
        "landing": True, "contact_url": "mailto:sales" + "\x40" + "example.com",
        "docs_url": "https://docs.internal.example/shield"}


@pytest.mark.parametrize("bad", [
    "javascript:alert(1)", "http://example.com", "data:text/html,<b>x</b>", "//evil.example",
    "https://ok.example/\"><script>", "https://a b", "ftp://x", "JAVASCRIPT:alert(1)", " ",
])
def test_unsafe_urls_are_dropped(client, monkeypatch, caplog, bad):
    monkeypatch.setenv("SHIELD_LANDING_CONTACT_URL", bad)
    monkeypatch.setenv("SHIELD_DOCS_URL", bad)
    d = client.get("/landing-config").json()
    assert d["contact_url"] == "" and d["docs_url"] == DOCS_BASE


def test_mailto_is_not_a_docs_url(client, monkeypatch):
    monkeypatch.setenv("SHIELD_DOCS_URL", "mailto:docs" + "\x40" + "example.com")
    assert client.get("/landing-config").json()["docs_url"] == DOCS_BASE


def test_an_unsafe_url_is_logged_once(client, monkeypatch, caplog):
    monkeypatch.setenv("SHIELD_LANDING_CONTACT_URL", "javascript:alert(1)")
    import logging
    with caplog.at_level(logging.WARNING, logger="admin_app"):
        client.get("/landing-config")
        client.get("/landing-config")
    hits = [r for r in caplog.records if "SHIELD_LANDING_CONTACT_URL ignored" in r.getMessage()]
    assert len(hits) == 1
    assert "javascript" not in hits[0].getMessage()      # the value itself is not logged


# ── the page ─────────────────────────────────────────────────────────


def test_sign_in_and_trial_links():
    top = PAGE[PAGE.index('<header class="nav"'):PAGE.index("</header>")]
    assert '<a class="ghost" href="/tenant">Sign in</a>' in top
    assert '<a class="btn white js-trial hidden" href="/tenant#signup">Start free trial</a>' in top
    # Every trial button starts hidden; the script shows it only when sign-up is open.
    trials = re.findall(r'<a [^>]*js-trial[^>]*>', PAGE)
    assert len(trials) == 4 and all("hidden" in t for t in trials)


def test_no_em_dashes_no_mockup_label_no_placeholders():
    assert "—" not in PAGE and "&mdash;" not in PAGE
    assert "mock-label" not in PAGE and "signin.html" not in PAGE
    assert 'href="#"' not in PAGE


def test_no_external_script_or_asset_beyond_the_csp():
    assert not re.search(r"<script[^>]+src=", PAGE)
    assert not re.search(r"<img\b", PAGE)
    origins = set(re.findall(r'(?:src|href)="(https?://[^/"]+)', PAGE))
    assert origins <= {"https://fonts.googleapis.com", DOCS_BASE}, origins
    from core.security_headers import _DEFAULT_CSP
    assert "https://fonts.googleapis.com" in _DEFAULT_CSP and "'unsafe-inline'" in _DEFAULT_CSP


def test_the_signed_in_check_runs_first_in_the_head():
    head = PAGE[:PAGE.index("</head>")]
    first = head.index("<script>")
    assert first < head.index("<link href=\"https://fonts") and first < head.index("<style>")
    script = head[first:head.index("</script>")]
    assert "localStorage.getItem('votal_tenant_key')" in script
    assert "window.location.replace('/tenant')" in script


def _doc_paths() -> set:
    paths = {"/"}
    for md in (ROOT / "docs").glob("*.md"):
        text = md.read_text(errors="replace")
        m = re.search(r"^permalink:\s*(\S+)", text[:2000], re.M)
        paths.add(m.group(1) if m else f"/{md.stem}.html")
    return paths


def test_every_docs_link_names_a_page_that_exists():
    known = _doc_paths()
    links = re.findall(r'<a [^>]*data-doc="([^"]+)" href="([^"]+)"', PAGE)
    assert len(links) >= 30
    for path, href in links:
        assert path in known, f"{path} is not a page in docs/"
        assert href == DOCS_BASE + path, (path, href)
    # No docs link without data-doc (it could not follow SHIELD_DOCS_URL).
    assert PAGE.count(f'href="{DOCS_BASE}') == len(links)


def test_every_section_link_has_a_target():
    ids = set(re.findall(r'id="([^"]+)"', PAGE))
    for anchor in set(re.findall(r'href="#([^"]+)"', PAGE)):
        assert anchor in ids, anchor


# ── the page script, under node ──────────────────────────────────────


def _script() -> str:
    body = PAGE[PAGE.index("</footer>"):]
    return body[body.index("<script>") + 8:body.index("</script>")].replace("landingInit();\n</", "</")


def _run(signup, cfg, *, signup_status=200, cfg_status=200, throw=False) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    links = re.findall(r'<a [^>]*data-doc="([^"]+)"', PAGE)[:3]
    src = f"""
const els = [];
const mk = (cls, attrs) => {{ const e = {{ attrs: Object.assign({{}}, attrs), textContent: 'Start free trial',
  classList: {{ s: new Set(cls), add(c) {{ this.s.add(c); }}, remove(c) {{ this.s.delete(c); }} }},
  setAttribute(k, v) {{ this.attrs[k] = v; }}, getAttribute(k) {{ return this.attrs[k]; }} }}; els.push(e); return e; }};
const trials = [mk(['js-trial', 'hidden'], {{ href: '/tenant#signup' }}), mk(['js-trial', 'hidden'], {{ href: '/tenant#signup' }})];
const docs = {json.dumps(links)}.map(p => mk([], {{ 'data-doc': p, href: 'https://docs.shield.votal.ai' + p }}));
const document = {{ querySelectorAll: q => q === '.js-trial' ? trials : docs }};
const answers = {{ '/v1/signup/config': [{signup_status}, {json.dumps(signup)}], '/landing-config': [{cfg_status}, {json.dumps(cfg)}] }};
const fetch = async (p, o) => {{ if ({json.dumps(throw)}) throw new Error('down');
  if (!o || o.credentials !== 'omit') throw new Error('credentials must be omitted');
  const [s, b] = answers[p]; return {{ ok: s === 200, json: async () => b }}; }};
{_script()}
landingInit().then(() => console.log(JSON.stringify({{
  trials: trials.map(t => ({{ shown: !t.classList.s.has('hidden'), href: t.attrs.href, text: t.textContent }})),
  docs: docs.map(d => d.attrs.href) }})));
"""
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


MAIL = "mailto:sales" + "\x40" + "example.com"


def test_sign_up_open_shows_start_free_trial():
    out = _run({"available": True}, {"contact_url": MAIL, "docs_url": DOCS_BASE})
    assert out["trials"] == [{"shown": True, "href": "/tenant#signup", "text": "Start free trial"}] * 2


def test_sign_up_closed_with_a_contact_url_shows_contact_us():
    out = _run({"available": False}, {"contact_url": MAIL})
    assert out["trials"] == [{"shown": True, "href": MAIL, "text": "Contact us"}] * 2


@pytest.mark.parametrize("signup,cfg,kw", [
    ({"available": False}, {"contact_url": ""}, {}),
    ({"available": "true"}, {}, {}),                       # only a real true counts
    (None, None, {"signup_status": 500, "cfg_status": 404}),
    (None, None, {"throw": True}),
    ({"available": False}, {"contact_url": "javascript:alert(1)"}, {}),
    ({"available": False}, {"contact_url": "http://x.example"}, {}),
])
def test_otherwise_the_button_stays_hidden(signup, cfg, kw):
    out = _run(signup, cfg, **kw)
    assert [t["shown"] for t in out["trials"]] == [False, False]


def test_docs_links_follow_the_operator_docs_url():
    out = _run({"available": True}, {"docs_url": "https://docs.internal.example/shield/"})
    paths = re.findall(r'<a [^>]*data-doc="([^"]+)"', PAGE)[:3]
    assert out["docs"] == ["https://docs.internal.example/shield" + p for p in paths]


@pytest.mark.parametrize("bad", ["javascript:alert(1)", "http://x.example", MAIL, None])
def test_an_unsafe_docs_url_leaves_the_links_alone(bad):
    out = _run({"available": True}, {"docs_url": bad})
    paths = re.findall(r'<a [^>]*data-doc="([^"]+)"', PAGE)[:3]
    assert out["docs"] == [DOCS_BASE + p for p in paths]


def test_the_signed_in_check_under_node():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    head = PAGE[:PAGE.index("</head>")]
    script = head[head.index("<script>") + 8:head.index("</script>")]
    for stored, throws, want in (("k", False, ["/tenant"]), (None, False, []), (None, True, [])):
        src = f"""
const calls = [];
const localStorage = {{ getItem: k => {{ if ({json.dumps(throws)}) throw new Error('blocked');
  return k === 'votal_tenant_key' ? {json.dumps(stored)} : null; }} }};
const window = {{ location: {{ replace: u => calls.push(u) }} }};
{script}
console.log(JSON.stringify(calls));"""
        r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr[:800]
        assert json.loads(r.stdout.strip()) == want


# ── theme: light by default ──────────────────────────────────────────


def _theme_script() -> str:
    head = PAGE[:PAGE.index("</head>")]
    second = head.index("<script>", head.index("</script>"))
    return head[second + 8:head.index("</script>", second)]


def _theme_run(stored, *, throws=False, toggles=0) -> list:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    src = f"""
const store = {{ 'shield.portal.theme': {json.dumps(stored)} }}; const seen = [];
const localStorage = {{ getItem: k => {{ if ({json.dumps(throws)}) throw new Error('blocked'); return store[k] ?? null; }},
  setItem: (k, v) => {{ store[k] = v; }} }};
const attrs = {{}};
const document = {{ documentElement: {{ setAttribute: (k, v) => {{ attrs[k] = v; }}, removeAttribute: k => {{ delete attrs[k]; }},
  getAttribute: k => attrs[k] ?? null }} }};
{_theme_script()}
seen.push(attrs['data-theme'] || 'light');
for (let i = 0; i < {toggles}; i++) {{ landingToggleTheme(); seen.push((attrs['data-theme'] || 'light') + ':' + store['shield.portal.theme']); }}
console.log(JSON.stringify(seen));"""
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:800]
    return json.loads(r.stdout.strip())


@pytest.mark.parametrize("stored,want", [(None, "light"), ("light", "light"), ("dark", "dark"),
                                         ("DARK", "light"), ("<x>", "light")])
def test_light_unless_dark_was_chosen(stored, want):
    assert _theme_run(stored) == [want]


def test_blocked_storage_stays_light():
    assert _theme_run(None, throws=True) == ["light"]


def test_the_switch_flips_and_saves_the_shared_setting():
    assert _theme_run(None, toggles=2) == ["light", "dark:dark", "light:light"]


def test_light_is_the_root_palette():
    css = PAGE[PAGE.index("<style>"):PAGE.index("</style>")]
    root = css[css.index(":root {"):css.index("}", css.index(":root {"))]
    assert "--bg: #ffffff" in root and "color-scheme: light" in root
    assert 'html[data-theme="dark"] {' in css
    assert 'onclick="landingToggleTheme()"' in PAGE[PAGE.index('<header class="nav"'):PAGE.index("</header>")]
