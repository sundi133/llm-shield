"""Tenant portal theme guards (docs/specs/portal-visual-refresh.md).

The portal restyle moves every colour onto one token set with a light and a
dark value. Two things drift silently:

* a token defined for light but not for dark renders the light colour on a
  dark page (white cards, near-black text on black);
* a colour or a tiny font size written straight into markup or a JS template
  ignores the tokens, so that element never follows the theme.

The second is a ratchet: each page batch lowers the ceilings below, and the
last batch sets them to 0. Raising a ceiling means a new hard-coded colour or
sub-12px font crept in; use a ``var(--c-*)`` token or the ``--t-*`` scale.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()

# Ratchet ceilings. Lower them as page batches land; never raise them.
MAX_HEX_COLOURS = 279
MAX_RGB_COLOURS = 46
MAX_SMALL_FONT_SIZES = 181

_TOKEN_BLOCK = re.compile(r'(?:^|\n)\s*(?::root|html\[data-theme="dark"\])\s*\{[^}]*\}')
_HEX = re.compile(r"(?<![&\w])#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b")
_RGB = re.compile(r"\brgba?\(")
_FONT_PX = re.compile(r"font-size:\s*(\d+(?:\.\d+)?)px")


def _block(selector_regex):
    m = re.search(selector_regex + r"\s*\{([^}]*)\}", HTML)
    assert m, f"no block for {selector_regex}"
    return m.group(1)


def _defined(block):
    return set(re.findall(r"(--c-[a-z0-9-]+)\s*:", block))


def _outside_token_blocks():
    return _TOKEN_BLOCK.sub("\n", HTML)


def test_light_tokens_exist():
    light = HTML[HTML.index("Visual refresh v2"):]
    tokens = _defined(re.search(r":root\s*\{([^}]*)\}", light).group(1))
    assert {"--c-bg", "--c-card", "--c-fg", "--c-border", "--c-primary", "--c-red", "--c-green"} <= tokens, tokens


def test_every_colour_token_has_a_dark_value():
    light = HTML[HTML.index("Visual refresh v2"):]
    light_tokens = _defined(re.search(r":root\s*\{([^}]*)\}", light).group(1))
    dark_tokens = _defined(_block(r'html\[data-theme="dark"\]'))
    # Sizes, radii and type are theme-independent; every colour token is not.
    missing = sorted(light_tokens - dark_tokens)
    assert not missing, f"colour tokens with no dark value: {missing}"


def test_theme_is_applied_before_first_paint_from_an_allowlist():
    head = HTML[:HTML.index("</head>")]
    script = head[head.rindex("<script>"):]
    assert "localStorage.getItem('shield.portal.theme')" in script
    assert "t === 'dark' || t === 'light'" in script, "head script must only accept the two known themes"
    assert "setAttribute('data-theme', t)" in script


def test_theme_switch_is_in_sidebar_and_on_sign_in():
    footer = HTML[HTML.index('<div class="sidebar-footer">'):HTML.index("</aside>")]
    assert 'id="theme-toggle"' in footer and 'onclick="togglePortalTheme()"' in footer
    login = HTML[HTML.index('<div id="login-screen"'):]
    assert 'class="theme-toggle theme-toggle-corner' in login[:2000]
    assert "function togglePortalTheme()" in HTML
    # setPortalTheme normalises anything that is not "dark" to light.
    fn = HTML[HTML.index("function setPortalTheme("):]
    assert "theme === 'dark' ? 'dark' : 'light'" in fn[:300]


def test_hard_coded_colours_do_not_grow():
    body = _outside_token_blocks()
    hexes, rgbs = len(_HEX.findall(body)), len(_RGB.findall(body))
    assert hexes <= MAX_HEX_COLOURS, f"{hexes} hex colours outside token blocks (ceiling {MAX_HEX_COLOURS}); use var(--c-*)"
    assert rgbs <= MAX_RGB_COLOURS, f"{rgbs} rgb()/rgba() colours outside token blocks (ceiling {MAX_RGB_COLOURS}); use var(--c-*)"


def test_sub_12px_font_sizes_do_not_grow():
    small = [v for v in _FONT_PX.findall(_outside_token_blocks()) if float(v) < 12]
    assert len(small) <= MAX_SMALL_FONT_SIZES, \
        f"{len(small)} font sizes below 12px (ceiling {MAX_SMALL_FONT_SIZES}); use var(--t-xs) or larger"


def test_css_rules_have_no_colour_literals_or_tiny_fonts():
    # The style block itself is already clean (task 1); keep it that way.
    css = HTML[HTML.index("<style>"):HTML.index("</style>")]
    css = _TOKEN_BLOCK.sub("\n", css)
    assert not _HEX.findall(css), _HEX.findall(css)[:10]
    assert not _RGB.findall(css), "rgb()/rgba() in style rules outside token blocks"
    assert not [v for v in _FONT_PX.findall(css) if float(v) < 12]


SUBTAB_FAMILIES = ["api-sub-tab", "ex-tab", "dd-subtab", "dpl-subtab", "tp-subtab"]


def test_subtabs_take_their_look_from_the_shared_rule():
    # Task 3: tab buttons carry no inline style, and the JS marks the current
    # tab with .active instead of writing colours into style (which the theme
    # cannot reach). exTab used to set colours only, so it must toggle .active.
    for fam in SUBTAB_FAMILIES:
        buttons = re.findall(r'<button class="' + fam + r'(?: active)?"[^>]*>', HTML)
        assert buttons, fam
        assert not [b for b in buttons if "style=" in b], f"{fam} buttons have inline styles"
        assert f".{fam}" in HTML[HTML.index("Sub-tabs (task 3)"):HTML.index("</style>")], fam
    assert "style.borderBottomColor" not in HTML
    ex = HTML[HTML.index("function exTab("):]
    assert "b.classList.toggle('active', on);" in ex[:300]


def test_runtime_css_lives_in_the_style_block():
    # Injected <style> elements load after the stylesheet and override the
    # tokens; keep shared CSS in the one block.
    assert "document.createElement('style')" not in HTML
    css = HTML[HTML.index("<style>"):HTML.index("</style>")]
    assert ".tp-tool-shell" in css and "@keyframes spin" in css
