"""Two-column sign-in screen (docs/specs/product-landing-signin.md, task 1):
SSO leads, the product panel carries no live data, the address can open the
sign-up, email-link or API-key form (and nothing else), and the link back to
the landing page appears only where / serves one."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()
LOGIN = HTML[HTML.index('<div id="login-screen"'):HTML.index("<!-- Main App -->")]


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", HTML, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^//", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _const(name: str) -> str:
    m = re.search(rf"^const {name} = \{{[\s\S]*?^\}};", HTML, re.M)
    assert m, name
    return m.group(0)


# ── layout ───────────────────────────────────────────────────────────


def test_sso_leads_then_email_and_password():
    assert LOGIN.index('id="sso-block"') < LOGIN.index('id="pw-block"') < LOGIN.index('id="forgot-block"')
    assert LOGIN.index('id="pw-block"') < LOGIN.index('id="link-toggle"') < LOGIN.index('id="key-block"')
    # The divider now opens the password block, so it shows only with it.
    pw = LOGIN[LOGIN.index('id="pw-block"'):LOGIN.index('id="forgot-block"')]
    assert '<div class="login-divider">or with email</div>' in pw


def test_the_product_panel_sits_beside_the_cards_and_hides_on_phones():
    assert '<div id="login-screen" class="login-wrap login-split">' in LOGIN
    assert LOGIN.index('class="login-side"') < LOGIN.index('class="login-main"') < LOGIN.index('id="signup-card"')
    assert LOGIN.index('id="signin-card"') > LOGIN.index('class="login-main"')
    css = HTML[HTML.index("/* Two-column sign-in"):]
    assert re.search(r"@media \(max-width: 920px\) \{[^}]*\{[^}]*\}\s*\.login-side \{ display: none; \}", css)
    # The theme toggle is still the screen's first control.
    assert LOGIN.index("theme-toggle-corner") < LOGIN.index('class="login-side"')


def test_the_panel_is_static_copy_without_an_aside():
    side = LOGIN[LOGIN.index('class="login-side"'):LOGIN.index('class="login-main"')]
    assert "${" not in side and "onclick" not in side
    # The sidebar footer test slices HTML up to the first </aside>.
    assert "<aside" not in side and "</aside>" not in side
    assert "—" not in side


def test_the_panel_colours_are_tokens_with_a_dark_value():
    for tok in ("--c-login-panel", "--c-login-panel-fg", "--c-login-panel-muted", "--c-login-panel-line", "--c-login-glow"):
        dark = HTML[HTML.index('html[data-theme="dark"] {'):]
        assert f"{tok}:" in HTML[HTML.index("Visual refresh v2"):HTML.index('html[data-theme="dark"] {')], tok
        assert f"{tok}:" in dark[:dark.index("}")], tok


def test_no_static_link_to_the_home_page():
    # With the landing page off, / is this screen: a static href="/" would loop.
    assert 'href="/"' not in HTML
    assert '<a id="login-home" class="hidden">' in LOGIN


# ── behaviour, run under node ────────────────────────────────────────


def _node(scenario: str, *, hash_: str = "", cfg=None, landing=None, screen_hidden=False) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    prelude = f"""
const calls = [];
const mk = id => ({{ id, href: null, classList: {{ s: new Set(['hidden']),
  add(c) {{ this.s.add(c); }}, remove(c) {{ this.s.delete(c); }}, contains(c) {{ return this.s.has(c); }} }},
  setAttribute(k, v) {{ this[k] = v; }} }});
const els = {{}};
const document = {{ getElementById: id => els[id] || (els[id] = mk(id)) }};
if (!{json.dumps(screen_hidden)}) document.getElementById('login-screen').classList.remove('hidden');
const window = {{ location: {{ hash: {json.dumps(hash_)}, pathname: '/tenant', search: '' }} }};
const history = {{ replaceState: (a, b, url) => calls.push(['replace', url]) }};
let SIGNUP_CFG = {json.dumps(cfg)};
const BASE_URL = '';
const LANDING = {json.dumps(landing)};
const fetch = async url => {{ calls.push(['fetch', url]);
  if (LANDING === 'error') throw new Error('down');
  if (LANDING === null) return {{ ok: false }};
  return {{ ok: true, json: async () => LANDING }}; }};
function revealSignup() {{ calls.push(['signup']); }}
function revealLink() {{ calls.push(['link']); }}
function revealKey() {{ calls.push(['key']); }}
"""
    src = prelude + _const("LOGIN_HASHES") + "\n" + _fn("applyLoginHash") + "\n" + _fn("initLandingLink")
    r = subprocess.run([node, "-e", src + f"\n(async () => {{ {scenario} }})().catch(e => {{ console.error(e); process.exit(1); }});"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


OPEN = {"available": True, "email_link_available": True}
SHUT = {"available": False, "email_link_available": False}


@pytest.mark.parametrize("hash_,cfg,want", [
    ("#signup", OPEN, "signup"),
    ("#link", OPEN, "link"),
    ("#key", SHUT, "key"),
    ("#signup", SHUT, None),          # sign-up off: the sign-in card stays
    ("#link", SHUT, None),
    ("#signup", None, None),          # the config call failed
])
def test_the_address_opens_a_form_only_where_it_works(hash_, cfg, want):
    out = _node("applyLoginHash(); console.log(JSON.stringify(calls));", hash_=hash_, cfg=cfg)
    opened = [c[0] for c in out if c[0] in ("signup", "link", "key")]
    assert opened == ([want] if want else [])
    assert ["replace", "/tenant"] in out           # used once, then cleared


@pytest.mark.parametrize("hash_", ["", "#", "#agents", "#constructor", "#__proto__", "#toString",
                                   "#<img src=x onerror=alert(1)>", "#signup<script>", "#SIGNUP"])
def test_any_other_address_is_ignored_and_left_alone(hash_):
    out = _node("applyLoginHash(); console.log(JSON.stringify(calls));", hash_=hash_, cfg=OPEN)
    assert out == []


def test_a_signed_in_portal_ignores_it():
    out = _node("applyLoginHash(); console.log(JSON.stringify(calls));", hash_="#signup", cfg=OPEN,
                screen_hidden=True)
    assert out == [["replace", "/tenant"]]


@pytest.mark.parametrize("landing,shown", [
    ({"landing": True}, True), ({"landing": False}, False), ({"landing": "true"}, False),
    ({}, False), (None, False), ("error", False)])
def test_the_back_link_shows_only_when_the_landing_page_is_on(landing, shown):
    out = _node("""await initLandingLink(); const a = document.getElementById('login-home');
                   console.log(JSON.stringify({ shown: !a.classList.contains('hidden'), href: a.href || null, calls }));""",
                landing=landing)
    assert out["shown"] is shown
    assert out["href"] == ("/" if shown else None)
    assert out["calls"] == [["fetch", "/landing-config"]]


def test_it_is_wired_at_load():
    js = HTML[HTML.index("initCaptcha();\nconst SELF_SERVE_READY"):]
    assert js.startswith("initCaptcha();\nconst SELF_SERVE_READY = initSelfServe();\ninitPasswordSignIn();\n"
                         "SELF_SERVE_READY.then(applyLoginHash);\n"
                         "window.addEventListener('hashchange', applyLoginHash);\ninitLandingLink();")


def test_the_page_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    for block in re.findall(r"<script(?![^>]*src)[^>]*>([\s\S]*?)</script>", HTML):
        r = subprocess.run([node, "-e", "new Function(require('fs').readFileSync(0,'utf8'))"],
                           input=block, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr[:500]
