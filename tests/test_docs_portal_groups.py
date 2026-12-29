"""Docs must not send readers down sidebar groups that no longer exist.

docs/specs/portal-regrouping.md: the sidebar groups were renamed. A portal
path through an old group label ("AI Assets > AI Inventory", "**Security
Operations**, then **AI Agent Detection**") would point at a heading that is
gone. A document title such as "Security Operations Quickstart" is not a
path and is not flagged.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLD_GROUPS = ["AI Assets", "Runtime Protection", "Security Operations", "Governance & Reporting",
              "Developer Tools", "Votal AI Platform", "Identity & Access", "Enterprise Controls"]
# Old label, optional markdown emphasis, then ">", "→", "->", "," or "then".
PATH = re.compile(r"(?:" + "|".join(re.escape(g) for g in OLD_GROUPS) + r")\**\s*(?:>|→|->|,|then\b)")


def _files():
    for top in ("docs", "examples", "lab"):
        for p in (ROOT / top).rglob("*"):
            if p.suffix in {".md", ".py", ".html", ".txt"} and "specs" not in p.parts and p.is_file():
                yield p


def test_no_portal_path_through_an_old_group():
    hits = []
    for p in _files():
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if PATH.search(line):
                hits.append(f"{p.relative_to(ROOT)}:{n}: {line.strip()[:120]}")
    assert not hits, "old sidebar group in a portal path:\n" + "\n".join(hits)


def test_guard_catches_the_known_shapes():
    assert PATH.search("open AI Assets > AI Inventory")
    assert PATH.search("**Security Operations**, then **AI Agent Detection**")
    assert PATH.search("**Enterprise Controls > Device DLP**")
    assert not PATH.search("see the Security Operations Quickstart")
