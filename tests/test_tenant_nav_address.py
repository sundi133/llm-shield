"""Page addresses (docs/specs/portal-regrouping.md, task 3).

/tenant#page/<data-tab> names the page on screen, reopens it after a refresh
or sign-in, and can be copied. The login hashes #signup, #link and #key keep
their own handler. The name from the address is only compared with the
sidebar's data-tab values: never built into a selector or written into HTML.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", HTML, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^\(function|^window\.|^document\.|^// ──",
                    HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _node(src: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("hash_,want", [
    ("#page/telemetry", "telemetry"),
    ("#page/agent-authentication", "agent-authentication"),
    ("#page/", None),
    ("#page", None),
    ("#key", None),
    ("#signup", None),
    ("", None),
    ("#page/Telemetry", None),                   # data-tab values are lower case
    ("#page/a\"]<script>", None),
    ("#page/telemetry/extra", None),
    ("#page/" + "a" * 65, None),
])
def test_parse(hash_, want):
    src = _fn("navPageFromHash") + f"console.log(JSON.stringify(navPageFromHash({json.dumps(hash_)})));"
    assert _node(src) == want


def test_lookup_compares_values_and_builds_no_selector():
    find = _fn("navFindItem")
    assert "n.dataset.tab === tab" in find
    assert "${" not in find and "+ tab" not in find


def test_open_from_address_clicks_the_item_or_falls_back():
    f = _fn("navOpenFromAddress")
    assert "el.click();" in f
    assert "classList.contains('hidden')" in f
    assert "capsReady.then(retry, retry)" in f            # Traces/Analytics after the ClickHouse check
    assert "navPageFromHash(window.location.hash) === tab" in f   # not after the user moved on
    assert "navClearAddress();" in f


def test_opening_a_page_replaces_the_address_without_history():
    on_open = _fn("navOnOpen")
    assert "history.replaceState(null, '', navPageUrl(el.dataset.tab))" in on_open
    assert "pushState" not in HTML[HTML.index("// ── Sidebar groups"):HTML.index("// ── Nav ───")]
    # Auto-opening a closed group for navigation is not remembered.
    assert "navSetGroupOpen(sec, true, false)" in on_open


def test_sign_in_reopens_the_address_after_capabilities_start():
    show = _fn("showApp")
    assert "const capsReady = chLoadCapabilities();" in show
    assert show.rstrip().endswith("navOpenFromAddress(capsReady);\n}") or "navOpenFromAddress(capsReady);" in show[-200:]


def test_hashchange_only_while_signed_in_and_login_hashes_untouched():
    block = HTML[HTML.index("// ── Page addresses"):HTML.index("// ── Jump to a page")]
    assert "window.addEventListener('hashchange'" in block
    assert "app.classList.contains('hidden')" in block
    login = HTML[HTML.index("const LOGIN_HASHES = {"):]
    assert set(re.findall(r"^\s+(\w+): \(\) =>", login[:400], re.M)) == {"signup", "link", "key"}
    assert "Object.prototype.hasOwnProperty.call(LOGIN_HASHES, name)" in _fn("applyLoginHash")


def test_copy_link_button():
    bar = HTML[HTML.index('id="page-bar"'):HTML.index('id="config-readonly-banner"')]
    assert 'id="page-bar-copy"' in bar and 'onclick="navCopyLink()"' in bar
    copy = _fn("navCopyLink")
    assert "navigator.clipboard.writeText(url)" in copy
    assert "window.location.origin + navPageUrl(" in copy


def test_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    start = HTML.index("// ── Sidebar groups (docs/specs/portal-regrouping.md)")
    end = HTML.index("// ── Nav ───", start)
    r = subprocess.run([node, "--check", "-"], input=HTML[start:end], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1000]
