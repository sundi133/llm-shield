"""Built-in DLP rules: the settings API and the portal page
(docs/specs/builtin-dlp-rules.md, task 4)."""
import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from api import routes_dlp_rules as api
from core import dlp_rules
from core.dlp_rules import own as own_rules
from storage import tenant_store

URL = "/v1/tenant/me/dlp-rules"
AWS = "AKIA" + "A1B2C3D4E5F6G7H8"               # built here, so no key-shaped text on disk
BOTH = {"input": True, "output": True}


@pytest.fixture
def make(monkeypatch):
    """make(**tenant config) -> (client, tenant id). The caller is that tenant."""
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    monkeypatch.setattr(tenant_store, "_fallback_store", {})
    app = FastAPI()
    app.include_router(api.router)

    def go(**config):
        t = "dlp" + uuid.uuid4().hex[:10]
        tenant_store.create_tenant(t, {"name": t, **config}, api_keys=["sk-" + uuid.uuid4().hex])
        monkeypatch.setattr(api, "get_tenant_from_request", lambda request: t)
        return TestClient(app), t
    return go


def _put(c, stages=BOTH, **settings):
    return c.put(URL, json={"stages": stages, "settings": settings})


# ── reading ─────────────────────────────────────────────────────────────

def test_nothing_is_on_at_first_and_every_rule_is_listed(make):
    r = make()[0].get(URL).json()
    assert r["stages"] == {"input": False, "output": False}
    assert r["settings"] == {"countries": [], "industries": [], "categories": {}, "rules": {}}
    assert r["total"] == len(r["rules"]) == len(dlp_rules.catalog().rules)
    assert {x["action"] for x in r["rules"]} == {"off"} and {x["setting"] for x in r["rules"]} == {None}
    assert [c["name"] for c in r["categories"]] == list(dlp_rules.CATEGORIES)
    assert r["countries"]["IN"] > 5 and r["not_loaded"] == [] and not r["server_off"]


def test_filters_and_pages(make):
    c = make()[0]
    ids = lambda **q: [r["id"] for r in c.get(URL, params=q).json()["rules"]]      # noqa: E731
    assert "in-pan" in ids(country="in") and "uk-utr" not in ids(country="in")
    assert ids(category="banking", country="GB") == ["uk-sort-code-account", "uk-tax-form"]
    assert ids(q="aws access")[0] == "aws-access-key-id" and ids(q="no such rule at all") == []
    assert ids(industry="banking") == ["suspicious-activity-report"]
    page = c.get(URL, params={"limit": 2, "offset": 2}).json()
    assert [r["id"] for r in page["rules"]] == ids()[2:4] and page["total"] == len(ids())


def test_patterns_and_samples_are_not_sent(make):
    r = make()[0].get(URL).json()
    assert set(r["rules"][0]) == {"id", "title", "description", "category", "countries", "industries",
                                  "stages", "suggested", "setting", "action"}


# ── saving ──────────────────────────────────────────────────────────────

def test_a_save_reaches_the_policy_and_keeps_the_other_guardrails(make):
    c, t = make(input_guardrails={"keyword_blocklist": {"enabled": True}},
                output_guardrails={"pii_leakage": {"enabled": True}})
    with patch.object(api, "log_admin_action") as audit:
        r = _put(c, {"input": True, "output": False}, countries=["IN"], categories={"government_ids": "block"},
                 rules={"in-aadhaar": "warn"})
    assert r.status_code == 200, r.text
    by_id = {x["id"]: x for x in r.json()["rules"]}
    assert by_id["in-pan"]["action"] == "block" and by_id["in-aadhaar"]["action"] == "warn"
    assert by_id["uk-utr"]["action"] == "off"
    saved = tenant_store.get_tenant(t)
    assert saved["input_guardrails"]["keyword_blocklist"] == {"enabled": True}
    assert saved["input_guardrails"]["builtin_dlp"]["enabled"] is True
    assert saved["output_guardrails"] == {"pii_leakage": {"enabled": True}}
    meta = audit.call_args.kwargs["metadata"]
    assert audit.call_args.kwargs["action"] == "tenant_set_dlp_rules"
    assert "builtin_dlp" in json.dumps(meta["guardrails_after"])
    assert "builtin_dlp" not in json.dumps(meta["guardrails_before"])
    assert c.get(URL).json()["settings"] == r.json()["settings"]


def test_a_save_is_in_the_policy_history(make):
    c, t = make()
    with patch.object(tenant_store, "_history_after") as after:
        _put(c, categories={"api_keys": "warn"})
    assert after.call_args.args[0] == t


def test_switching_off_keeps_the_choices(make):
    c, t = make()
    _put(c, categories={"api_keys": "block"})
    r = _put(c, {"input": False, "output": False}, categories={"api_keys": "block"}).json()
    assert r["stages"] == {"input": False, "output": False} and r["settings"]["categories"] == {"api_keys": "block"}
    assert tenant_store.get_tenant(t)["input_guardrails"]["builtin_dlp"]["enabled"] is False


def test_two_stages_set_apart_elsewhere_are_reported(make):
    one = {"enabled": True, "settings": {"categories": {"api_keys": "warn"}}}
    c = make(input_guardrails={"builtin_dlp": {**one, "enabled": False}},
             output_guardrails={"builtin_dlp": {"enabled": True, "settings": {"categories": {"banking": "block"}}}})[0]
    r = c.get(URL).json()
    assert r["stages_differ"] and r["settings"]["categories"] == {"banking": "block"}      # the one that is on
    assert not _put(c, categories={"banking": "block"}).json()["stages_differ"]


def test_a_removed_rule_id_does_not_stop_the_next_save(make):
    c = make(input_guardrails={"builtin_dlp": {"enabled": True, "settings": {
        "countries": ["IN", "ZZ"], "rules": {"gone-rule": "block", "in-pan": "warn"}}}})[0]
    s = c.get(URL).json()["settings"]
    assert s["rules"] == {"in-pan": "warn"} and s["countries"] == ["IN"]
    assert _put(c, **s).status_code == 200


@pytest.mark.parametrize("settings", [
    {"categories": {"nope": "warn"}}, {"categories": {"api_keys": "redact"}}, {"categories": ["api_keys"]},
    {"countries": ["ZZ"]}, {"countries": "IN"}, {"countries": [1]}, {"industries": ["space"]},
    {"rules": {"no-such-rule": "block"}}, {"rules": {"in-pan": ["block"]}}, {"team": {}},
])
def test_a_bad_setting_is_refused_and_nothing_changes(make, settings):
    c, t = make()
    r = _put(c, **settings)
    assert r.status_code == 422 and r.json()["detail"]["errors"]
    assert "builtin_dlp" not in (tenant_store.get_tenant(t).get("input_guardrails") or {})


@pytest.mark.parametrize("body", [{}, {"settings": {}}, {"stages": {"input": True}, "settings": {}},
                                  {"stages": {"input": 1, "output": 0}, "settings": {}},
                                  {"stages": BOTH, "settings": []}])
def test_an_incomplete_body_is_refused(make, body):
    assert make()[0].put(URL, json=body).status_code == 422


def test_a_save_needs_the_configuration_permission(make):
    from fastapi import HTTPException
    c, t = make()
    with patch.object(api, "require_config_write", side_effect=HTTPException(403, "read only")):
        assert _put(c, categories={"api_keys": "warn"}).status_code == 403
    assert "builtin_dlp" not in (tenant_store.get_tenant(t).get("input_guardrails") or {})


# ── trying a sample ─────────────────────────────────────────────────────

def test_a_sample_shows_rules_that_are_off_too(make):
    c = make()[0]
    text = f"key {AWS} and PAN ABCPE1234F"
    r = c.post(URL + "/test", json={"text": text}).json()
    assert r["verdict"] == "pass" and {m["id"]: m["action"] for m in r["matches"]} == {
        "aws-access-key-id": "off", "in-pan": "off"}
    r = c.post(URL + "/test", json={"text": text, "settings": {"categories": {"api_keys": "warn"},
                                                               "rules": {"in-pan": "block"}}}).json()
    assert r["verdict"] == "block" and [m["id"] for m in r["matches"]] == ["in-pan", "aws-access-key-id"]
    assert AWS not in json.dumps(r)
    _put(c, categories={"api_keys": "warn"})
    assert c.post(URL + "/test", json={"text": text}).json()["verdict"] == "warn"       # the saved settings


def test_a_sample_is_neither_stored_nor_logged(make, caplog):
    c, t = make()
    before = json.dumps(tenant_store._fallback_store, sort_keys=True)
    with patch.object(api, "log_admin_action") as audit:
        assert c.post(URL + "/test", json={"text": AWS}).status_code == 200
    assert not audit.called and AWS not in caplog.text
    assert json.dumps(tenant_store._fallback_store, sort_keys=True) == before


@pytest.mark.parametrize("body", [{}, {"text": "  "}, {"text": 5}, {"text": "x" * 20_001},
                                  {"text": "x", "stage": "tool"}, {"text": "x", "settings": {"rules": {"no": "block"}}}])
def test_a_bad_sample_request_is_refused(make, body):
    assert make()[0].post(URL + "/test", json=body).status_code == 422


# ── both servers, and the page ──────────────────────────────────────────

ROOT = Path(__file__).resolve().parent.parent


def test_both_servers_mount_the_routes():
    for f in ("core/app.py", "admin_app.py"):
        assert "app.include_router(dlp_rules_router)" in (ROOT / f).read_text(), f


def test_every_category_has_a_name():
    assert set(api.LABELS) == set(dlp_rules.CATEGORIES)


def test_the_page_uses_ids_that_exist():
    html = (ROOT / "static" / "tenant.html").read_text()
    js = html[html.index("// ── Built-in DLP rules (docs/"):html.index("// ── Copy and paste (docs/")]
    wanted = set(re.findall(r"getElementById\('(bdr-[a-z]+)'\)", js))
    assert wanted and all(f'id="{i}"' in html for i in wanted)
    called = set(re.findall(r'(bdr[A-Z]\w+)\(', html))
    assert all(f"function {f}(" in js for f in called), called
    assert "if (tab === 'dlp-rules') bdrLoad();" in html


def test_a_viewer_cannot_change_the_page():
    """Every control that edits settings carries the portal's read-only marker."""
    html = (ROOT / "static" / "tenant.html").read_text()
    page = html[html.index('<div id="tab-dlp-rules"'):html.index('<div id="tab-exception-requests"')]
    for name in ("bdr-input", "bdr-output", "bdr-country", "bdr-industry", "bdr-save", "bdr-ownadd"):
        assert "data-config-write" in re.search(rf'<[^>]*id="{name}"[^>]*>', page).group(0), name
    js = html[html.index("function bdrSelect("):html.index("function bdrBadge(")]
    assert "bdrLocked()" in js
    own = html[html.index("function bdrOwnList("):html.index("function bdrOwnKind(")]
    for action in ("bdrOwnOpen('${", "bdrOwnDelete(", "bdrOwnSave("):
        assert re.search(r"<button[^`]*\$\{bdrLocked\(\)\}[^`]*" + re.escape(action), own), action


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_a_category_that_waits_for_a_country_says_so_and_offers_it():
    html = (ROOT / "static" / "tenant.html").read_text()
    js = html[html.index("// ── Built-in DLP rules (docs/"):html.index("async function bdrLoad()")]
    select = html[html.index("function bdrLocked()"):html.index("function bdrRender()")]
    rules = [{"id": r.id, "category": r.category, "countries": sorted(r.countries),
              "industries": sorted(r.industries)} for r in dlp_rules.catalog().rules]
    script = f"""
      const arEsc = x => String(x), canWriteConfig = () => true;
      {js}
      {select}
      const rules = {json.dumps(rules)};
      const run = (cat, s) => {{
        BDR.s = {{ countries: [], industries: [], categories: {{ [cat]: 'block' }}, rules: {{}}, ...s }};
        const all = rules.filter(r => r.category === cat), needs = bdrNeeds(all);
        return [needs, needs ? bdrNeedBox({{ name: cat, label: cat }}, all) : ''];
      }};
      const ids = rules.filter(r => r.category === 'government_ids');
      console.log(JSON.stringify([
        run('government_ids', {{}}), run('government_ids', {{ countries: ['IN'] }}),
        run('banking', {{}}), run('api_keys', {{}}),
        run('government_ids', {{ rules: {{ 'in-pan': 'block' }} }}),
        run('government_ids', {{ rules: Object.fromEntries(ids.map(r => [r.id, 'warn'])) }}),
      ]));"""
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    nothing, india, banking, keys, one_rule, all_rules = json.loads(out.stdout)
    assert nothing[0] == "countries" and "Block is set, but no rule here runs until you add a country." in nothing[1]
    in_rules = sum("IN" in r["countries"] for r in rules if r["category"] == "government_ids")
    assert f'<option value="IN">India ({in_rules})</option>' in nothing[1] and "data-config-write" in nothing[1]
    assert india == ["", ""] and keys == ["", ""] and all_rules == ["", ""]
    waiting = sum(bool(r["countries"]) for r in rules if r["category"] == "banking")
    assert banking[0] == "countries" and f"{waiting} more rules start when you add a country." in banking[1]
    assert "67 more rules start when you add a country." in one_rule[1]


# ── new customers (task 7) ──────────────────────────────────────────────

WARN = {"api_keys": "warn", "credentials": "warn"}


def _starts_with(config, stage="input"):
    return (config[f"{stage}_guardrails"].get("builtin_dlp") or {}).get("settings", {}).get("categories")


def test_a_new_customer_starts_with_keys_and_credentials_as_warn():
    new = dlp_rules.with_starter({"input_guardrails": {"toxicity": {"enabled": True}}, "output_guardrails": {}})
    assert _starts_with(new) == _starts_with(new, "output") == WARN
    assert new["input_guardrails"]["toxicity"] == {"enabled": True}
    settings = new["input_guardrails"]["builtin_dlp"]["settings"]
    assert dlp_rules.validate(settings) == (settings, [])
    assert {a for _r, a in dlp_rules.active(settings, "input")} == {"warn"}


def test_the_starter_never_overwrites_or_reaches_the_shared_template(monkeypatch):
    from core.policy_templates import TEMPLATES
    own = {"input_guardrails": {"builtin_dlp": {"enabled": False}}}
    assert dlp_rules.with_starter(own) == own           # their setting, and no output list to add to
    template = TEMPLATES["general"]
    dlp_rules.with_starter({k: template[k] for k in ("input_guardrails", "output_guardrails")})
    assert "builtin_dlp" not in template["input_guardrails"] and "builtin_dlp" not in template["output_guardrails"]
    monkeypatch.setenv("SHIELD_DLP_RULES_DEFAULT", "off")
    assert "builtin_dlp" not in dlp_rules.with_starter({"input_guardrails": {}})["input_guardrails"]


def test_a_customer_an_operator_creates_gets_the_starter(make, monkeypatch):
    from api import routes_tenant
    make()
    monkeypatch.setattr(routes_tenant, "_scope", lambda *a, **k: None)
    monkeypatch.setattr(routes_tenant, "log_admin_action", lambda **k: None)
    app = FastAPI()
    app.include_router(routes_tenant.router)
    path = next(r.path for r in routes_tenant.router.routes if r.name == "create_new_tenant")
    tid = "new" + uuid.uuid4().hex[:8]
    r = TestClient(app).post(path, json={"tenant_id": tid, "name": "New"})
    assert r.status_code == 200, r.text
    assert _starts_with(tenant_store.get_tenant(tid)) == WARN


def test_the_customer_page_matches_the_rules():
    from collections import Counter
    doc = (ROOT / "docs" / "builtin-dlp-rules.md").read_text()
    rows = dict(re.findall(r"^\|[^|\n]+\| `(\w+)` \| (\d+) \|", doc, re.M))
    assert {k: int(v) for k, v in rows.items()} == Counter(r.category for r in dlp_rules.catalog().rules)
    assert f"{len(dlp_rules.catalog().rules)} ready-made rules" in doc
    assert f"for {len(dlp_rules.choices()[0])} countries" in doc
    assert "\u2014" not in doc
    body, mine = map(json.loads, re.findall(r"```json\n(.*?)```", doc, re.S))
    assert dlp_rules.validate(body["settings"])[1] == [] and own_rules.validate(mine)[1] == []
    for name in ("SHIELD_DLP_RULES_DEFAULT", "SHIELD_DLP_RULES_BUDGET_MS"):
        assert name in doc and name in (ROOT / "core" / "dlp_rules" / "__init__.py").read_text()
