"""The portal for AI apps and exception requests by person, task 6
(docs/specs/identity-ai-access-exceptions.md §4.4)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    i = HTML.index(f"function {name}(")
    j = HTML.find("\nfunction ", i + 10)
    k = HTML.find("\nasync function ", i + 10)
    ends = [x for x in (j, k) if x != -1]
    return HTML[i:min(ends) if ends else len(HTML)]


def test_the_rule_editor_has_both_sections_for_people_rules_only():
    for el in ("ps-id-sections", "ps-ai-mode", "ps-ai-approved", "ps-ai-blocked",
               "ps-exc-requests", "ps-exc-hard", "ps-exc-approvers"):
        assert f'id="{el}"' in HTML, el
    modes = set(re.findall(r'<option value="([a-z]+)"', HTML[HTML.index('id="ps-ai-mode"'):
                                                             HTML.index('id="ps-ai-approved"')]))
    from core.identity_app_access import AI_MODES, REQUEST_MODES
    assert modes == set(AI_MODES)
    reqs = set(re.findall(r'<option value="([a-z]+)"', HTML[HTML.index('id="ps-exc-requests"'):
                                                            HTML.index('id="ps-exc-hard"')]))
    assert reqs == set(REQUEST_MODES)
    assert "classList.toggle('hidden', !assigned)" in HTML[HTML.index("'ps-id-sections'") - 80:
                                                            HTML.index("'ps-id-sections'") + 80]


def test_an_untouched_section_is_sent_as_it_was_and_an_empty_one_is_removed():
    save = _fn("psSaveAssignedRule")
    assert "ai_access: PS_DRAFT.ai_access || null" in save
    assert "exceptions: PS_DRAFT.exceptions || null" in save
    changed = _fn("psSectionsChanged")
    assert "mode === 'inherit' && !approved.length && !blocked.length) ? null" in changed
    assert "requests === 'inherit' && !hard.length && !approvers.length) ? null" in changed
    # Selecting a rule copies its sections into the draft.
    sel = _fn("psSelect")
    assert "ai_access: src.ai_access || null" in sel and "exceptions: src.exceptions || null" in sel


def test_the_inventory_adds_an_entry_to_one_rule_and_keeps_its_other_settings():
    acts = _fn("aiInvActions")
    assert "Approve for a group" in acts and "Block for a group" in acts
    assert "pfpEsc(groupNames.join(','))" in acts
    put = _fn("aiInvForGroup")
    assert "/v1/tenant/me/policy-scopes/rules/${encodeURIComponent(rule.id)}" in put
    assert "expected_version: scopes.version" in put
    assert "input_guardrails: rule.input_guardrails" in put
    assert "exceptions" not in put.split("JSON.stringify(", 1)[1]   # kept by the server


def test_the_effective_view_shows_apps_and_requests_escaped():
    render = _fn("psEffRender")
    assert "r.ai_access" in render and "r.exceptions" in render
    for expr in ("r.ai_access.blocked.slice(0, 12).join(', ')", "r.exceptions.non_appealable.join(', ')",
                 "r.exceptions.approvers.join(', ')"):
        assert f"psEsc({expr})" in render, expr


def test_requests_i_approve_and_the_scope_column():
    assert 'id="ex-mine"' in HTML and 'id="ex-mine-n"' in HTML
    assert "params.set('mine', '1')" in _fn("exList")
    assert "xfEsc(rec.chain_tag)" in _fn("exRow")
    counts = HTML[HTML.index("async function exCounts"):HTML.index("function exShowPolicy")]
    assert "textContent = c.mine ? String(c.mine) : ''" in counts


def test_the_reviewers_only_switch():
    assert 'id="ex-reviewers-only"' in HTML
    assert "reviewers_only: document.getElementById('ex-reviewers-only').checked" in HTML


def test_devices_warn_on_agents_older_than_0_20_0():
    from core.dlp.kits import DEFAULT_AGENT_VERSION
    assert tuple(int(x) for x in DEFAULT_AGENT_VERSION.split(".")) >= (0, 20, 0)
    assert "ddVerLt(r.agent_version, '0.20.0')" in HTML
    assert "fleet AI apps and exception settings only" in HTML


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_version_compare():
    js = _fn("ddVerLt") + """
const cases = [["0.19.3", "0.20.0", true], ["0.20.0", "0.20.0", false], ["0.20.1", "0.20.0", false],
               ["0.9.9", "0.20.0", true], ["1.0", "0.20.0", false], ["", "0.20.0", false], ["dev", "0.20.0", false]];
for (const [a, b, want] of cases) if (ddVerLt(a, b) !== want) { console.log("bad", a, b); process.exit(1); }
"""
    assert subprocess.run(["node", "-e", js], capture_output=True, timeout=20).returncode == 0
