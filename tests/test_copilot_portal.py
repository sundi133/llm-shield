"""GitHub Copilot hooks, task 4 of docs/specs/copilot-agent-hooks.md: the
portal (shared coding-agents card, the GitHub Copilot card, the unchecked
tools list) and the customer guide."""

import os
import re

import pytest

from api import routes_hooks
from core.dlp import agent_hooks
from core.runtime_policy import agent_formats as af
from core.runtime_policy import hook_kit, hook_unchecked
from tests.test_claude_code_hook_tool_policies import (  # noqa: F401  (fixtures)
    _clean, _tenant, app, events, guards)
from tests.test_copilot_hooks import _pre

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = open(os.path.join(ROOT, "static", "tenant.html")).read()
_START = HTML.index("// ── Coding agents on laptops")
SCRIPT = HTML[_START:HTML.index("// ── Device DLP (laptop agent)", _START)]
GUIDE = open(os.path.join(ROOT, "docs", "copilot-hooks-rollout.md")).read()


@pytest.fixture(autouse=True)
def _fresh():
    hook_unchecked.reset_for_tests()
    yield


# ── tools Shield does not check ──────────────────────────────────────


def test_unknown_tools_are_listed_and_session_tools_are_not():
    tid = "uc-list"
    assert hook_unchecked.record(tid, tool="think", agent="copilot", device="mac-1", user="ana",
                                 now=1000)
    assert not hook_unchecked.record(tid, tool="read_bash", agent="copilot", device="mac-1",
                                     user="ana", now=1000)          # a session tool
    assert not hook_unchecked.record(tid, tool="", agent="copilot", device="", user="", now=1000)
    assert not hook_unchecked.record(tid, tool="think", agent="copilot", device="mac-2",
                                     user="bo", now=1100)           # throttled
    assert hook_unchecked.record(tid, tool="think", agent="copilot", device="mac-2", user="bo",
                                 now=1000 + hook_unchecked.WRITE_EVERY_S)
    (row,) = hook_unchecked.list_tools(tid)
    assert (row["tool"], row["first_seen"], row["calls"], row["device"]) == \
        ("think", 1000, 2, "mac-2")


def test_the_list_is_capped(monkeypatch):
    monkeypatch.setattr(hook_unchecked, "MAX_TOOLS", 3)
    for i in range(5):
        hook_unchecked.record("uc-cap", tool=f"t{i}", agent="copilot", device="d", user="u")
    assert len(hook_unchecked.list_tools("uc-cap")) == 3
    # A tool already listed still updates.
    hook_unchecked.reset_for_tests()
    assert hook_unchecked.record("uc-cap", tool="t0", agent="copilot", device="d2", user="u")


def test_the_route_lists_an_unknown_tool_after_answering(app, guards, events):
    t = _tenant(app)
    assert _pre(t, "think_harder", {"thought": "x"}) == {}
    assert _pre(t, "read_bash", {"shellId": "1"}) == {}
    tools = [r["tool"] for r in hook_unchecked.list_tools(t.id)]
    assert tools == ["think_harder"]
    d = t.c.get("/v1/tenant/me/hooks/copilot").json()
    assert [r["tool"] for r in d["unchecked"]] == ["think_harder"]
    assert d["session_tools"] == sorted(af.SESSION_TOOLS)
    assert d["variants"] == list(hook_kit.VARIANTS) and d["oses"] == list(hook_kit.OSES)
    assert set(d["status"]) >= {"agent", "profile", "covered"}


def test_a_store_failure_shows_as_unreadable(app, monkeypatch):
    t = _tenant(app)

    def boom(tid, agent_format="copilot"):
        raise RuntimeError("redis down")
    monkeypatch.setattr(hook_unchecked, "list_tools", boom)
    r = t.c.get("/v1/tenant/me/hooks/copilot")
    assert r.status_code == 200 and r.json()["unchecked"] is None


# ── turning it on ────────────────────────────────────────────────────


def test_turn_on_for_copilot_binds_the_agent_and_covers_it(app):
    from api.routes_agents_registry import get_redis_data
    t = _tenant(app)
    r = t.c.post("/v1/tenant/me/hooks/enable", json={"coding_agent": "copilot"})
    assert r.status_code == 200, r.text
    assert r.json()["agent"] == "copilot" and r.json()["status"]["copilot"]["covered"]
    rec = get_redis_data(f"agents:{t.id}")["copilot"]
    assert rec["name"] == "GitHub Copilot (laptops)"
    assert rec["runtime_profile"] == "coding-agent-baseline"
    fleets = t.c.get("/v1/tenant/me/hooks/fleets").json()
    assert fleets["agents"]["copilot"] == "copilot"


# ── the page ─────────────────────────────────────────────────────────


def test_the_shared_card_names_every_coding_agent():
    agents = re.search(r"const CC_AGENTS = (\[.*?\]);", SCRIPT, re.S).group(1)
    assert re.findall(r"\['([a-z_]+)'", agents) == list(agent_hooks.CODING_AGENTS)
    for ca in agent_hooks.CODING_AGENTS:
        assert f"ccStates((f.states || {{}}).{ca})" in SCRIPT, ca
    assert "Copilot hook</th>" in SCRIPT and "<th style=\"${DD_TD}\">Agent</th>" in SCRIPT


def test_the_copilot_card_is_wired():
    for el in set(re.findall(r"getElementById\('(cp-[a-z-]+)'\)", SCRIPT)) | \
            set(re.findall(r"xfMsg\('(cp-[a-z-]+)'", SCRIPT)):
        assert f'id="{el}"' in HTML, el
    assert "ddApi('/hooks/copilot')" in SCRIPT
    assert "ddApi('/hooks/copilot/kit', { method: 'POST'" in SCRIPT
    assert "  cpLoad();\n}" in SCRIPT                      # loaded with the shared card
    card = HTML[HTML.index('id="cp-card"'):HTML.index("</details>", HTML.index('id="cp-card"'))]
    for v in hook_kit.VARIANTS:
        assert f'<option value="{v}">' in card
    for o in hook_kit.OSES:
        assert f'<option value="{o}">' in card
    assert 'id="cp-agent" type="text" value="copilot"' in card
    # Every file the kit builds has a note.
    for os_name in hook_kit.OSES:
        for v in hook_kit.VARIANTS:
            for name in hook_kit.build_copilot(v, os_name, shield_url="https://s.example",
                                               key="rfy_k1234567", agent="copilot"):
                assert f"'{name}':" in SCRIPT or name.startswith("copilot-marketplace/"), name


def test_the_card_states_the_gaps():
    card = HTML[HTML.index('id="cp-card"'):HTML.index('id="cp-standalone"')]
    for needle in ("cannot ask a person to confirm", "cloud agent", "20 seconds",
                   "Tested with Copilot CLI 1.0.117"):
        assert needle in card, needle
    assert f"within {int(routes_hooks.COPILOT_DEADLINE_S)} seconds" in card


# ── the guide ────────────────────────────────────────────────────────


def test_the_guide_matches_the_product():
    assert "—" not in GUIDE and "–" not in GUIDE          # no em or en dashes
    assert f"`{routes_hooks.COPILOT_ENV}=0`" in GUIDE
    assert f"within {int(routes_hooks.COPILOT_DEADLINE_S)} seconds" in GUIDE
    assert f"({hook_kit.HTTP_TIMEOUT_S} seconds)" in GUIDE
    for os_name in ("macos", "linux"):
        assert f"`{hook_kit.COPILOT_PATHS[os_name]['managed']}`" in GUIDE
    assert "`C:\\ProgramData\\GitHubCopilot\\managed-settings.json`" in GUIDE
    for name in ("install-votal-copilot.sh", "install-votal-copilot.ps1", "copilot-hook.conf"):
        assert name in GUIDE
    # The device agent release that installs Copilot hooks, in the guide and the card.
    assert "0.9.5 or later" in GUIDE and "0.9.5 or later" in HTML


def test_the_guide_is_linked():
    assert '/copilot-hooks-rollout/' in open(os.path.join(ROOT, "docs", "index.md")).read()
    assert "permalink: /copilot-hooks-rollout/" in GUIDE
