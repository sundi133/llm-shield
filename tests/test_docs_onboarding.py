"""The docs a new customer sets up Endpoint and AI Agent Detection from.

docs/specs/self-onboarding-docs.md, section 8.2. Each check pins a way these
pages were, or would have been, wrong: missing from the menu, hidden from
search, naming a portal page that moved, or quoting a trial limit the product
no longer has.
"""
import html
import inspect
import json
import re
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

from tests.test_device_agent_shield_model import MARGIN, FakeShield, shield_engine

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

GROUPS = {
    "Protect Laptops (Endpoint)": {
        "/endpoint-secops-runbook/", "/device-agent-windows-test/", "/device-dlp-agent/",
        "/browser-extension-secops-install/", "/claude-code-production-rollout/",
        "/copilot-hooks-rollout/", "/device-dlp-runbook/"},
    "Detect AI Agents (Websites)": {
        "/agent-detection-quickstart/", "/agent-detection-tagless/",
        "/agent-detection-integration/", "/know-your-agent/"},
}
ONBOARDING = sorted(set().union(*GROUPS.values()) | {"/self-serve-signup/"})


def _front(path: Path) -> dict:
    m = re.match(r"^---\n(.*?)\n---\n", path.read_text(encoding="utf-8"), re.S)
    return (yaml.safe_load(m.group(1)) or {}) if m else {}


PAGES = {_front(p)["permalink"]: p for p in DOCS.rglob("*.md")
         if "specs" not in p.parts and _front(p).get("permalink")}


def _text(url: str) -> str:
    return PAGES[url].read_text(encoding="utf-8")


def _nav() -> dict:
    nav = yaml.safe_load((DOCS / "_data" / "navigation.yml").read_text(encoding="utf-8"))
    return {g["title"]: [i["url"] for i in g["items"]] for g in nav["groups"]}


# ── they can be found ────────────────────────────────────────────────


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_both_products_are_in_the_menu(group):
    assert GROUPS[group] <= set(_nav().get(group, [])), f"{group}: a page left the docs menu"


def test_sign_up_is_in_get_started():
    assert "/self-serve-signup/" in _nav()["Get Started"]


def test_no_page_in_the_menu_is_hidden_from_search():
    hidden = [u for urls in _nav().values() for u in urls if u in PAGES
              and (_front(PAGES[u]).get("search_exclude") or _front(PAGES[u]).get("nav_exclude"))]
    assert not hidden, f"in the menu but marked hidden: {hidden}"


def test_the_operator_page_stays_out_of_the_menu():
    assert "/agent-detection-deploy/" not in [u for urls in _nav().values() for u in urls]


# ── the portal paths are real ────────────────────────────────────────


def _portal_menu() -> dict:
    """{group: {items}} from the sidebar in static/tenant.html."""
    src = (ROOT / "static" / "tenant.html").read_text(encoding="utf-8")
    out, group = {}, None
    for kind, text in re.findall(r'class="(nav-group-label|nav-text)">([^<]+)<', src):
        text = html.unescape(text).strip()
        if kind == "nav-group-label":
            group = text
            out[group] = set()
        elif group:
            out[group].add(text)
    return out


def _bad_paths(text: str, menu: dict) -> list:
    """Bold `**Group > Item ...**` paths whose item is not in that group."""
    bad = []
    for bold in re.findall(r"\*\*([^*]+?)\*\*", text):
        parts = [" ".join(x.split()) for x in bold.split(">")]
        if len(parts) > 1 and parts[0] in menu and parts[1] not in menu[parts[0]]:
            bad.append(" > ".join(parts))
    return bad


#: "Settings > ..." is also Windows', Jamf's and GitHub's menu.
_NOT_ONLY_OURS = {"Settings"}


@pytest.mark.parametrize("url", ONBOARDING)
def test_portal_paths_on_the_page_exist(url):
    menu = {g: i for g, i in _portal_menu().items() if g not in _NOT_ONLY_OURS}
    assert _bad_paths(_text(url), menu) == []


def test_the_path_check_catches_a_moved_page():
    menu = _portal_menu()
    assert "Endpoint DLP" in menu["Endpoints"] and "AI Agent Detection" in menu["Agents & Tools"]
    assert _bad_paths("**Endpoints > Device DLP**", menu) == ["Endpoints > Device DLP"]
    assert _bad_paths("**Endpoints >\nEndpoint DLP > Policy**", menu) == []


@pytest.mark.parametrize("label", ["Request summaries", "Raw clients"])
def test_the_raw_client_steps_name_real_labels(label):
    ui = (ROOT / "static" / "agent-detection-ui.js").read_text(encoding="utf-8")
    assert label in _text("/agent-detection-tagless/") and label.lower() in ui.lower()


# ── they say what is true ────────────────────────────────────────────


def test_trial_limits_match_the_product():
    from api.routes_signup import LIMITS
    page = _text("/self-serve-signup/")
    assert f"| Length | {LIMITS['trial_days'][1]} days |" in page
    assert f"| Requests a day | {LIMITS['trial_requests_per_day'][1]:,} |" in page
    assert f"| Tokens a day | {LIMITS['trial_tokens_per_day'][1]:,} |" in page


def test_the_trial_laptop_advice_fits_the_quota():
    """Each sync is a policy fetch and a heartbeat, plus the people set when the
    signed-in user is recorded."""
    from api.routes_signup import LIMITS
    from votal_device_agent import agent
    cls = next(c for _, c in inspect.getmembers(agent, inspect.isclass)
               if "sync_once" in vars(c) and "start" in vars(c))
    every = inspect.signature(cls.start).parameters["sync_every_s"].default
    syncs = 86400 / every
    assert (syncs * 2, syncs * 3) == (576, 864), 'the page says "about 600" and "about 900"'
    n = int(re.search(r"\*\*(\d+) laptops or fewer\*\*", _text("/self-serve-signup/")).group(1))
    assert n * syncs * 3 < LIMITS["trial_requests_per_day"][1], \
        "the advised laptops alone would use up the trial"


def test_the_raw_client_page_is_not_a_draft():
    assert "draft" not in _text("/agent-detection-tagless/").lower()


def test_the_quickstart_says_what_the_script_cannot_see():
    assert "/agent-detection-tagless/" in _text("/agent-detection-quickstart/")


@pytest.mark.parametrize("url", ONBOARDING)
def test_no_em_dash(url):
    assert "\u2014" not in _text(url)


# ── what "Laptops on a trial" promises (/self-serve-signup/) ──────────


@pytest.mark.parametrize("status", [402, 429])
@pytest.mark.parametrize("fail_mode,action", [("allow", "allow"), ("block", "block")])
def test_a_refused_check_follows_fail_mode(status, fail_mode, action):
    d = shield_engine(FakeShield(status=status), fail_mode=fail_mode).check(
        MARGIN, "chatgpt.com", source="extension")
    assert d.action == action and d.model_state == "shield_unreachable"


@pytest.mark.parametrize("status", [402, 429])
def test_the_laptops_own_rules_still_block(status):
    d = shield_engine(FakeShield(status=status)).check("TOPSECRET plan", "chatgpt.com",
                                                       source="extension")
    assert d.action == "block"


def test_fail_mode_defaults_to_allow():
    from core.dlp import device_policy
    assert '"fail_mode": "allow"' in inspect.getsource(device_policy)


@pytest.mark.parametrize("status", [402, 429])
def test_a_refused_policy_fetch_keeps_the_last_policy(status, tmp_path, monkeypatch):
    from votal_device_agent import sync
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"kept": True}))
    store = SimpleNamespace(
        dir=tmp_path, bundle_path=bundle, fleet="pilot", now=time.time,
        accept=lambda b: pytest.fail("a refused fetch must not replace the policy"))
    monkeypatch.setattr(sync, "_server_time", lambda *a, **k: None)
    out = sync.pull_bundle(SimpleNamespace(shield_url="https://shield.test"),
                           SimpleNamespace(api_key="vdk_x"), store,
                           http=lambda *a, **k: (status, {}, b"{}"))
    assert out == f"refused: HTTP {status}"
    assert json.loads(bundle.read_text()) == {"kept": True}


@pytest.fixture(scope="module")
def app():
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()


@pytest.fixture
def trial_laptop(app, monkeypatch):
    """(tenant id, the laptop's client) in a trial workspace with 6 requests a day."""
    from starlette.testclient import TestClient

    from core.dlp import devices as dv
    from core.runtime_policy import bundle as rt_bundle
    from storage import rate_limiter
    from storage import tenant_store as ts
    from tests.test_device_enrollment import LAPTOP, TOKENS
    dv.reset_memory()
    monkeypatch.setenv("SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY", "3a" * 32)
    monkeypatch.setattr(rate_limiter, "_get_redis", lambda: None)
    rt_bundle.reset_signer_cache_for_tests()
    tid, key = "ob" + uuid.uuid4().hex[:10], "sk-ob-" + uuid.uuid4().hex
    ts.create_tenant(tid, {"name": tid, "plan": "trial", "quota": {"max_requests_per_day": 6},
                           "trial": {"expires_at": int(time.time()) + 3600}}, api_keys=[key])
    r = TestClient(app).post(TOKENS, json={"fleet": "pilot"}, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    dev = TestClient(app).post("/v1/devices/enroll", json=LAPTOP,
                               headers={"X-Enrollment-Token": r.json()["enrollment_token"]})
    assert dev.status_code == 200, dev.text
    yield tid, TestClient(app, headers={"X-API-Key": dev.json()["api_key"]})
    rt_bundle.reset_signer_cache_for_tests()
    dv.reset_memory()


def test_laptop_syncs_use_the_workspaces_daily_requests(trial_laptop):
    _tid, laptop = trial_laptop
    codes = [laptop.get("/v1/edge/dlp-bundle?fleet=pilot").status_code for _ in range(8)]
    assert codes[0] == 200 and codes[-1] == 429, codes
