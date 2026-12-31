"""Portal sidebar regrouping guards (docs/specs/portal-regrouping.md, task 1).

Groups are labels only. These tests freeze what must never be lost when the
sidebar is reorganised: every page (data-tab), its label (docs and support
answers cite them), every badge id, and the controls that moved into the
account menu.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()
SIDE = HTML[HTML.index('<aside class="sidebar">'):HTML.index("</aside>")]

# data-tab -> label, as shipped before the regrouping. Never rename either.
LABELS = {
    "overview": "Overview", "ai-inventory": "AI Inventory", "agents": "Agent Registry",
    "tool-policies": "Tool Registry", "aibom": "AI Bill of Materials", "agent-identity": "Agent Identities",
    "agent-authentication": "Authentication & Permissions", "people": "People",
    "policies": "Input & Output Guardrails", "mcp-gateway": "MCP Gateway", "model-routing": "Model Routing",
    "runtime-profiles": "Runtime Profiles", "device-dlp": "Endpoint DLP", "cross-app-flow": "Cross-App Flows",
    "embodied-guard": "Robotics Guardrails", "workflow-controls": "Operations Center", "activity": "Activity Log",
    "telemetry": "Telemetry", "traces": "Traces", "analytics": "Analytics",
    "guardrail-metrics": "Guardrail Metrics", "agent-detection": "AI Agent Detection",
    "kill-switch": "Emergency Controls", "governance": "Governance", "exception-requests": "Policy Exceptions",
    "board-report": "Executive Reports", "apis": "APIs & SDKs", "webhooks": "Webhooks",
    "inbound-webhooks": "Inbound Webhooks", "siem": "SIEM Integration", "usage": "Usage",
    "system-health": "System Health", "dlp-rules": "Built-in DLP Rules",
}

GROUPS = {
    "policies": ["policies", "dlp-rules", "exception-requests", "kill-switch"],
    "activity": ["telemetry", "activity", "traces", "analytics", "guardrail-metrics", "board-report"],
    "agents-tools": ["ai-inventory", "agents", "tool-policies", "mcp-gateway", "agent-detection",
                     "governance", "aibom"],
    "endpoints": ["device-dlp", "cross-app-flow", "runtime-profiles"],
    "settings": ["people", "apis", "webhooks", "inbound-webhooks", "siem", "usage", "system-health"],
    "advanced": ["agent-identity", "agent-authentication", "model-routing", "workflow-controls",
                 "embodied-guard"],
}
COLLAPSED_BY_DEFAULT = {"settings", "advanced"}

BADGES = ["nav-badge-ai-inventory", "nav-badge-agents", "nav-badge-tools", "nav-badge-mcp",
          "nav-badge-governance", "nav-badge-aibom", "nav-badge-health", "nav-badge-authz",
          "nav-badge-model-routing", "ex-nav-count"]


def _tabs():
    return re.findall(r'<div class="nav-item[^"]*" data-tab="([^"]+)"', SIDE)


def _label(tab):
    m = re.search(r'data-tab="' + re.escape(tab) + r'"[^>]*>.*?<span class="nav-text">(.*?)</span>', SIDE, re.S)
    assert m, tab
    return m.group(1).replace("&amp;", "&").strip()


def _sections():
    out = {}
    for m in re.finditer(r'<div class="(nav-section[^"]*)" data-group="([^"]+)"', SIDE):
        end = SIDE.find('<div class="nav-section', m.end())
        body = SIDE[m.end(): end if end != -1 else len(SIDE)]
        out[m.group(2)] = (m.group(1), re.findall(r'data-tab="([^"]+)"', body))
    return out


def test_every_page_is_in_the_sidebar_exactly_once():
    tabs = _tabs()
    assert sorted(tabs) == sorted(LABELS), set(tabs) ^ set(LABELS)
    assert len(tabs) == len(set(tabs)) == 33


def test_every_page_keeps_its_label():
    for tab, label in LABELS.items():
        assert _label(tab) == label, (tab, _label(tab))


def test_every_page_still_has_its_pane():
    for tab in LABELS:
        assert f'id="tab-{tab}"' in HTML, tab


def test_groups_hold_the_agreed_pages_in_order():
    secs = _sections()
    assert list(secs) == list(GROUPS)
    for gid, tabs in GROUPS.items():
        cls, found = secs[gid]
        assert found == tabs, (gid, found)
        assert ("collapsed" in cls.split()) == (gid in COLLAPSED_BY_DEFAULT), gid
    first = SIDE[SIDE.index('<nav class="nav-scroll"'):SIDE.index('data-group=')]
    assert 'data-tab="overview"' in first


def test_group_headers_are_buttons_with_aria_expanded():
    heads = re.findall(r'<button type="button" class="nav-group-toggle" aria-expanded="(true|false)"', SIDE)
    assert len(heads) == len(GROUPS)


def test_playground_link_kept_in_settings():
    settings = SIDE[SIDE.index('data-group="settings"'):SIDE.index('data-group="advanced"')]
    assert "window.open('/playground'" in settings


def test_clickhouse_pages_stay_hidden_until_enabled():
    assert re.search(r'class="nav-item hidden" data-tab="traces" id="nav-traces"', SIDE)
    assert re.search(r'class="nav-item hidden" data-tab="analytics" id="nav-analytics"', SIDE)


def test_every_badge_kept():
    for b in BADGES:
        assert f'id="{b}"' in SIDE, b


def test_account_controls_kept():
    menu = SIDE[SIDE.index('id="account-menu"'):]
    assert 'id="change-password-button" class="hidden"' in menu
    assert 'id="theme-toggle"' in menu and 'onclick="togglePortalTheme()"' in menu
    assert 'onclick="logout()"' in menu
    top = SIDE[SIDE.index('class="sb-top"'):SIDE.index('<nav class="nav-scroll"')]
    assert 'id="sidebar-tenant-name"' in top and 'id="sidebar-tenant-plan"' in top


def test_page_bar_and_nav_hooks():
    main = HTML[HTML.index('<main class="main">'):]
    assert main.index('id="page-bar"') < main.index('id="config-readonly-banner"')
    assert "const NAV_STATE_KEY = 'shield.portal.nav';" in HTML
    handler = HTML[HTML.index("// ── Nav ───"):]
    assert "navOnOpen(el);" in handler[:1500]
    # _gotoTab still clicks the nav item, so a collapsed group opens via navOnOpen.
    goto = HTML[HTML.index("function _gotoTab(name)"):]
    assert ".click()" in goto[:200]
