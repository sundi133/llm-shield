"""Jump to a page (docs/specs/portal-regrouping.md, task 2).

The dialog lists the sidebar's own items and opens one by clicking it, so a
page opened from here runs exactly what the sidebar runs. These tests pin the
ranking, the shortcut guards and that nothing typed or listed reaches HTML.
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
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^\(function|^document\.|^// ──", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _node(src: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    r = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


PAGES = [
    {"label": "Overview", "group": ""},
    {"label": "Telemetry", "group": "Activity"},
    {"label": "Activity Log", "group": "Activity"},
    {"label": "SIEM Integration", "group": "Settings"},
    {"label": "Authentication & Permissions", "group": "Advanced"},
    {"label": "People", "group": "Settings"},
]


def _filter(q):
    src = _fn("navJumpFilter") + f"console.log(JSON.stringify(navJumpFilter({json.dumps(PAGES)}, {json.dumps(q)}).map(p => p.label)));"
    return _node(src)


def test_empty_query_lists_every_page_in_sidebar_order():
    assert _filter("") == [p["label"] for p in PAGES]
    assert _filter("   ") == [p["label"] for p in PAGES]


def test_match_is_case_insensitive_and_anywhere_in_the_label():
    assert _filter("SIEM") == ["SIEM Integration"]
    assert _filter("si")[:2] == ["SIEM Integration", "Authentication & Permissions"]


def test_label_start_ranks_before_label_middle_before_group():
    # "activity": "Activity Log" starts with it; Telemetry only by its group.
    assert _filter("activity") == ["Activity Log", "Telemetry"]


def test_group_name_lists_the_group():
    assert _filter("settings") == ["SIEM Integration", "People"]


def test_no_match_is_empty():
    assert _filter("zzz") == []


def test_markup_row_and_dialog():
    side = HTML[HTML.index('<aside class="sidebar">'):HTML.index("</aside>")]
    nav = side[side.index('<nav class="nav-scroll"'):]
    assert nav.index('id="nav-jump"') < nav.index('data-tab="overview"'), "Jump to sits above Overview"
    assert 'onclick="navJumpOpen()"' in side and 'aria-haspopup="dialog"' in side
    dialog = HTML[HTML.index('id="jump-overlay"'):]
    assert 'class="jump-overlay hidden"' in HTML
    assert 'role="dialog" aria-modal="true"' in dialog[:300]
    assert 'id="jump-input" type="text" role="combobox"' in dialog[:600]
    assert 'role="listbox"' in dialog[:1200]


def test_list_is_read_from_the_sidebar_and_skips_hidden_pages():
    pages = _fn("navJumpPages")
    assert ".nav-scroll .nav-item" in pages
    assert "classList.contains('hidden')" in pages   # Traces/Analytics without ClickHouse


def test_nothing_reaches_html():
    render = _fn("navJumpRender")
    assert "innerHTML" not in render and "insertAdjacentHTML" not in render
    assert "textContent = p.label" in render and "textContent = p.group" in render


def test_choosing_clicks_the_sidebar_item():
    assert "p.el.click();" in _fn("navJumpChoose")


def test_shortcuts_only_when_signed_in_and_slash_not_while_typing():
    init = HTML[HTML.index("(function navJumpInit()"):]
    init = init[:init.index("})();")]
    assert "app.classList.contains('hidden')) return;" in init
    assert "String(e.key).toLowerCase() === 'k'" in init
    assert "e.key === '/'" in init and "!navTypingInField(document.activeElement)" in init
    typing = _fn("navTypingInField")
    for tag in ("'input'", "'textarea'", "'select'", "isContentEditable"):
        assert tag in typing


def test_script_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    start = HTML.index("// ── Sidebar groups (docs/specs/portal-regrouping.md)")
    end = HTML.index("// ── Nav ───", start)
    r = subprocess.run([node, "--check", "-"], input=HTML[start:end], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1000]
