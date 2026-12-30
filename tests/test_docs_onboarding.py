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
import tempfile
import time
import urllib.parse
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
        "/endpoint/", "/endpoint-quickstart/", "/endpoint-secops-runbook/", "/device-agent-windows-test/", "/device-dlp-agent/",
        "/browser-extension-secops-install/", "/claude-code-production-rollout/",
        "/copilot-hooks-rollout/", "/device-dlp-runbook/"},
    "Detect AI Agents (Websites)": {
        "/agent-detection/", "/agent-detection-results/", "/agent-detection-quickstart/", "/agent-detection-tagless/",
        "/agent-detection-decoys/", "/agent-detection-integration/", "/know-your-agent/"},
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


def test_sign_up_and_the_cloud_start_page_are_in_get_started():
    assert {"/self-serve-signup/", "/start/"} <= set(_nav()["Get Started"])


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
    assert label.lower() in _text("/agent-detection-tagless/").lower() and label.lower() in ui.lower()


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
    # create_app() replaces the config.schema.config singleton: put it back, or
    # every later test file runs with this app's guardrails. Same care as the
    # `app` fixture in tests/test_agent_cert_identity.py, which says why
    # load_config is patched while core.app is imported.
    import config.schema as cs
    original = cs.config
    cfg = original if original is not None else cs.load_config()
    with patch("storage.tenant_store._get_redis", return_value=None):
        with patch("config.schema.load_config", return_value=cfg):
            from core.app import create_app
            application = create_app()
        yield application
    cs.config = original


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


# ── "Protect one laptop" does what it says (/endpoint-quickstart/) ─────


def _quickstart_prompt() -> str:
    """The prompt step 6 tells the reader to send, read from the page."""
    step = _text("/endpoint-quickstart/").split("## 6. Send a test")[1].split("\n## ")[0]
    return re.search(r"```\n(.+?)\n```", step, re.S).group(1).strip()


@pytest.fixture
def one_laptop(app, monkeypatch):
    """check(mode) -> (the laptop's decision, the Telemetry row's status and
    laptop name): the real agent engine asking the real Shield app, in a trial
    workspace set up as the page says."""
    from starlette.testclient import TestClient

    from core.dlp import device_policy
    from core.dlp import devices as dv
    from core.runtime_policy import bundle as rt_bundle
    from storage import audit_log
    from storage import tenant_store as ts
    from tests.test_device_agent import make_policy
    from tests.test_device_enrollment import LAPTOP, TOKENS
    from votal_device_agent.audit import AuditLog
    from votal_device_agent.engine import Engine
    from votal_device_agent.model import ShieldModel
    from votal_device_agent.trust import Trust
    dv.reset_memory()
    monkeypatch.setenv("SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY", "3a" * 32)
    rt_bundle.reset_signer_cache_for_tests()
    stored = []

    async def log(self, entry):
        stored.append({"id": len(stored), "timestamp": "2026-12-29T22:00:00+00:00", **entry})

    async def query(self, *a, **k):
        return list(stored)
    monkeypatch.setattr(audit_log.AuditLogger, "log", log)
    monkeypatch.setattr(audit_log.AuditLogger, "query", query)
    tid, key = "oq" + uuid.uuid4().hex[:10], "sk-oq-" + uuid.uuid4().hex
    ts.create_tenant(tid, {
        "name": tid, "plan": "trial", "trial": {"expires_at": int(time.time()) + 3600},
        "input_guardrails": {"sensitive_identifiers": {          # step 1 of the page
            "enabled": True, "action": "block", "settings": {}}}}, api_keys=[key])
    client = TestClient(app)
    me = {"X-API-Key": key}
    token = client.post(TOKENS, json={"fleet": "pilot"}, headers=me).json()["enrollment_token"]
    dev = client.post("/v1/devices/enroll", json=LAPTOP,
                      headers={"X-Enrollment-Token": token}).json()

    def http(method, url, headers, body, timeout):
        r = client.request(method, urllib.parse.urlparse(url).path, headers=headers, content=body)
        return r.status_code, r.content

    def check(mode, prompt):
        stored.clear()
        policy = make_policy(mode=mode)
        policy["detectors"] = device_policy.detectors_bundle({})
        shield = ShieldModel("https://shield.test", key=lambda: dev["api_key"],
                             device_id=lambda: dev["device_id"], http=http)
        engine = Engine(Trust("verified", policy, "", {"bundle_version": 1}),
                        audit=AuditLog(Path(tempfile.mkdtemp())), shield=shield)
        decision = engine.check(prompt, "chatgpt.com", source="extension")
        rows = client.get("/v1/tenant/me/telemetry?limit=20", headers=me).json()["entries"]
        assert len(rows) == 1, "the prompt is not in Telemetry"
        return decision, rows[0]
    yield check
    rt_bundle.reset_signer_cache_for_tests()
    dv.reset_memory()


def test_the_quickstart_records_then_blocks(one_laptop):
    prompt = _quickstart_prompt()
    d, row = one_laptop("monitor", prompt)                       # steps 6 and 7
    assert d.action == "allow"
    assert row["status"] == "block" and row["block_reason"] == "sensitive_identifiers"
    assert row["device_hostname"] and not row["message"]         # the name, never the text
    d, _row = one_laptop("enforce", prompt)                      # step 8
    assert d.action == "block"
    assert d.notice.startswith("Blocked by your company's AI data policy")
    assert "Blocked by your company's AI data policy" in " ".join(
        _text("/endpoint-quickstart/").split())


def test_the_quickstart_warning_about_wording_is_real(one_laptop):
    d, _row = one_laptop("enforce", "Charge order 4111 1111 1111 1111")
    assert d.action == "allow", "the detector no longer skips order numbers: update step 6"


def test_built_in_detectors_still_need_two_settings():
    """The page says: detector on block AND fleet on enforce."""
    from core.dlp.device_policy import DEFAULT_BUILTIN_DETECTORS, DEFAULT_POLICY
    assert DEFAULT_BUILTIN_DETECTORS["card_number"] == "monitor"
    assert DEFAULT_POLICY["mode"] == "monitor" and DEFAULT_POLICY["fleet_modes"] == {}


def test_a_laptops_own_decisions_are_in_the_api_not_telemetry():
    """"Where laptop decisions show" names this guardrail and tool name."""
    from core.runtime_policy import check, events
    assert check.GUARDRAIL == "runtime_boundary"
    assert 'tool_name=f"runtime:{ev[\'kind\']}"' in inspect.getsource(events)
    page = _text("/endpoint-secops-runbook/")
    assert "guardrail=runtime_boundary&tool_name=runtime:dlp" in page


@pytest.mark.parametrize("url", ["/endpoint-quickstart/", "/endpoint-secops-runbook/"])
def test_mac_commands_use_the_full_path(url):
    """The Mac installer does not put votal-device-agent on the path."""
    assert "sudo votal-device-agent" not in _text(url)


def test_the_mac_uninstall_script_is_where_the_pages_say():
    rel = "packages/votal-device-agent/packaging/macos/uninstall.sh"
    assert (ROOT / rel).is_file()
    for url in ("/endpoint-quickstart/", "/device-dlp-agent/"):
        assert f"https://raw.githubusercontent.com/sundi133/llm-shield/main/{rel}" in _text(url)


def test_the_runbook_names_the_version_kits_install():
    from core.dlp.kits import DEFAULT_AGENT_VERSION
    assert f"New kits install agent {DEFAULT_AGENT_VERSION};" in _text("/endpoint-secops-runbook/")


def test_the_quickstart_names_real_portal_labels():
    src = html.unescape((ROOT / "static" / "tenant.html").read_text(encoding="utf-8"))
    page = " ".join(_text("/endpoint-quickstart/").split())
    for label in ("+ Add guardrail", "Financial Identifiers & SSNs", "Add Policy", "Save Changes",
                  "Rollout kits", "Kaseya / other RMM (Windows)", "Intune (Windows and Mac)",
                  "Download rollout kit", "Built-in detectors", "Last seen", "Validate",
                  "Save policy"):
        assert label in page and label in src, label


# ── AI Agent Detection pages (task 3) ──────────────────────────────────


def _agd_ui() -> str:
    return html.unescape((ROOT / "static" / "agent-detection-ui.js").read_text(encoding="utf-8"))


def test_every_kind_of_finding_is_explained():
    from core.agent_detection import scoring
    page = _text("/agent-detection-results/")
    for did, _fn in scoring.DETECTORS:
        assert f"**{scoring._GENERIC[did]}**" in page, f"{did} has no row in Reading detections"


@pytest.mark.parametrize("url,labels", [
    ("/agent-detection-quickstart/", [
        "New site key", "Run only after consent", "Our CDN forwards /_shs/ to the collector",
        "Hidden traps", "Decoy key on pages", "Decoys come through your app", "Label",
        "Create site key", "New forward secret", "no beacons yet", "Notifications", "Send test"]),
    ("/agent-detection-results/", [
        "Visitors", "Decoy hits", "Likely AI agent", "Needs review", "Likely human", "No typing seen",
        "Automated, not scored", "Its codes were used by", "Verified agent", "Declared agent",
        "Came back", "Decoy setup", "Your scanners", "Raw clients", "Never flag", "Indicators",
        "Revoke", "Kill switch: clear all", "Watch"]),
    ("/agent-detection-decoys/", [
        "Decoy setup", "Decoys on", "Your key format", "Your site runs on", "Your scanners",
        "Paths that exist on your site", "Draw a new set", "This site's decoys", "Edge rules for", "Show",
        "Our CDN forwards /_shs/ to the collector", "Decoy key on pages", "decoys come through your app",
        "Decoy hits", "opened it", "SHIELD_AGD_DECOY_PATHS", "SHIELD_AGD_DECOY_HEADER"]),
    ("/agent-detection-tagless/", [
        "request summaries (raw clients)", "New forward secret", "Raw client detection on",
        "Debug hints in API errors", "Sign-in and sign-up pages", "API routes", "Never flag",
        "Set up your app or edge", "debug hint in an API error, followed",
        "fake API key tried on a real API route", "SHIELD_AGD_TAGLESS_CONFIG"]),
    ("/agent-detection-integration/", ["Kill switch: clear all", "Decoy hits", "Likely AI agent"]),
    ("/agent-detection/", ["Likely AI agent", "Needs review", "Likely human", "Detections"]),
])
def test_agent_detection_pages_name_real_labels(url, labels):
    page, ui = " ".join(_text(url).split()), _agd_ui()
    for label in labels:
        assert label in page and label in ui, label


def test_alert_and_revoke_facts_match_the_product():
    from core.agent_detection import indicators, notify
    st = notify.default_settings()
    assert (st["digest_s"], st["return_after_s"]) == (300, 3600)      # "every 5 minutes", "1 hour"
    assert st["triggers"]["grey"] is False and st["enabled"] is False
    assert indicators.REVOKE_HOLD_S == 86400                          # "for 24 hours"


def test_the_script_name_is_the_version_we_serve():
    """The quickstart shows the file name; the portal gives the current one."""
    from core.agent_detection import tag
    named = set(re.findall(r"shs-(\d+\.\d+\.\d+)\.js", _text("/agent-detection-quickstart/")))
    assert named == {tag.version()}


# ── nothing on a public page that should not be ────────────────────────


@pytest.mark.parametrize("url", ["/agent-detection/", "/agent-detection-results/"])
def test_no_guide_to_avoiding_detection(url):
    """These two pages say what a result means, never how a check decides:
    no detector or trap ids, scores or thresholds."""
    from core.agent_detection import scoring
    page = _text(url)
    ids = [d for d, _ in scoring.DETECTORS] + ["T1", "T2", "T4", "T6", "T7", "D1", "D2", "D3", "D4"]
    assert not [i for i in ids if re.search(rf"\b{i}\b", page)]
    assert not re.search(r"\b0\.\d+\b|\bscores? (of|above|below|over)\b|\bthreshold", page)
    assert "clear_agent" not in page and "weight" not in page.lower().replace("weighed", "")


_LEAKS = re.compile(
    r"sk-[A-Za-z0-9]{8,}|vdk_[A-Za-z0-9]{8,}|shs_(?:pk|fw)_[A-Za-z0-9]{6,}|ghp_[A-Za-z0-9]{8,}"   # keys
    r"|hooks\.slack\.com/services/T[A-Z0-9]{6,}|/Users/[a-z]"                                      # secrets, home folders
    r"|\brailway\b|\bupstash\b|\.internal\b|\brunpod\b"                                          # how we host it
    r"|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}", re.I)                    # private addresses


@pytest.mark.parametrize("url", ONBOARDING)
def test_no_secret_or_internal_detail_on_a_public_page(url):
    assert _LEAKS.findall(_text(url)) == []


def test_the_leak_check_catches_what_it_should():
    for bad in ("sk-abcdefgh12345", "shs_fw_a1b2c3d4", "db.railway.app", "10.1.2.3", "/Users/ana"):
        assert _LEAKS.search(bad), bad
    for fine in ("shs_pk_...", "shs_fw_...", "$SHIELD_KEY", "YOUR_FORWARD_SECRET"):
        assert not _LEAKS.search(fine), fine


# ── decoys, agents that skip your pages, integration, entry points (task 4) ──


def test_the_portal_lists_the_decoy_paths_so_the_public_page_does_not():
    from core.agent_detection import decoys
    page = _text("/agent-detection-decoys/")
    pool = [*decoys.CONFIG_PATHS, *decoys.API_BASES, *decoys.HEADERS, *[p for v in decoys.STACKS.values() for p in v]]
    assert [x for x in pool if re.search(re.escape(x) + r"(?![\w-])", page)] == []


def test_a_hint_needs_api_routes_listed():
    """"Do not leave this empty": a new workspace has no API routes."""
    from core.agent_detection import tagless
    st = tagless.default_settings()
    assert st["routes"]["api"] == [] and st["enabled"] is False and st["breadcrumbs"]["enabled"] is False
    assert "Do not leave this" in _text("/agent-detection-tagless/")


def test_the_recipes_the_pages_point_at_exist():
    for url in ("/agent-detection-decoys/", "/agent-detection-tagless/"):
        found = re.findall(r"github\.com/sundi133/llm-shield/(?:blob|tree)/main/([\w./-]+)", _text(url))
        assert found and all((ROOT / rel).exists() for rel in found), found


def test_the_integration_guide_speaks_to_the_reader():
    """It was written for a partner ("the customer's site")."""
    page = _text("/agent-detection-integration/")
    assert not re.search(r"\bthe customer\b|\bcustomer's\b|\btenant\b", page.replace("#safety-rules-the-customer", ""))
    assert page.index("## Is it time to enforce?") < page.index("## 4. Enforce")


def test_old_links_into_the_integration_guide_still_land():
    page = _text("/agent-detection-integration/")
    ids = {re.sub(r"[^\w\- ]", "", h.replace("`", "").lower()).strip().replace(" ", "-")
           for h in re.findall(r"^#{2,3} (.+)$", page, re.M)} | set(re.findall(r"\{: #([\w-]+) \}", page))
    for old in ("what-the-customer-installs", "before-you-start", "1-create-a-site-key", "2-add-the-tag",
                "route-_shs-to-shield-recommended", "consent", "check-it-works",
                "what-the-tag-collects-and-what-it-never-does", "3-watch", "4-enforce", "pull-the-feed",
                "safety-rules-the-customer-can-rely-on", "5-decoys-optional", "signed-ai-agents-web-bot-auth",
                "what-comes-next", "faq"):
        assert old in ids, old


def test_verified_agents_are_the_only_ones_left_out_of_fleets():
    """The quickstart said this of every agent that names itself."""
    page = " ".join(_text("/agent-detection-quickstart/").split())
    assert "scored like any other visitor" in page
    assert "declared agents are never grouped" not in page


@pytest.mark.parametrize("url", ["/", "/self-serve-signup/"])
def test_a_new_customer_can_pick_what_to_protect(url):
    page = _text(url)
    part = page.split("## What do you want to protect?", 1)[1].split("\n## ", 1)[0]
    assert "/endpoint/" in part and "/agent-detection/" in part


def test_the_cloud_start_page_leads_to_both_products():
    part = _text("/start/").split("## 4. Pick how you connect", 1)[1].split("\n## ", 1)[0]
    assert '"/endpoint/"' in part and '"/agent-detection/"' in part


def test_secops_quickstart_points_at_both_products():
    nxt = _text("/secops-quickstart/").split("## Where to next", 1)[1]
    assert "/endpoint/" in nxt and "/agent-detection/" in nxt


# ── laptop pages need a key in the portal ────────────────────────────


def test_the_laptop_guides_say_to_sign_in_with_a_key_and_the_steps_work(monkeypatch):
    """The laptop pages refuse a sign-in that has no API key. While that is so,
    the guides must say it, in the portal's own words, and the way in must work.
    If the first assert on the session fails, the pages now accept a sign-in:
    take the key step out of the guides (docs/signup-and-api-keys.md too)."""
    from starlette.testclient import TestClient

    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    import admin_app
    from storage.portal_sessions import create_session
    tid, kits = "dk-" + uuid.uuid4().hex[:8], "/v1/tenant/me/devices/rollout-kits"
    tenant_store.create_tenant(tid, {"name": "Acme", "plan": "trial",
                                     "trial": {"expires_at": int(time.time()) + 86400}})
    signed_in = TestClient(admin_app.app, base_url="https://testserver")
    signed_in.cookies.set("shield_portal_session", create_session(tid, {"sub": "u"}, is_admin=True))
    refused = signed_in.get(kits)
    assert refused.status_code == 401
    page = _text("/self-serve-signup/")
    assert refused.json()["detail"] in page
    key = signed_in.post("/v1/tenant/me/api-keys", json={"label": "portal"}).json()["api_key"]   # full access, as the guide says
    assert TestClient(admin_app.app, base_url="https://testserver").get(kits, headers={"X-API-Key": key}).status_code == 200

    portal = (ROOT / "static" / "tenant.html").read_text(encoding="utf-8")
    part = page.split("## Sign in with a key", 1)[1].split("\n## ", 1)[0]
    for label in ("Managing this workspace's settings", "Create Key", "Sign out", "Use an API key instead"):
        assert f"**{label}**" in part and label in portal, label
    for url in ("/endpoint-quickstart/", "/endpoint-secops-runbook/"):
        assert "(/self-serve-signup/#sign-in-with-a-key)" in _text(url), url
