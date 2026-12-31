"""Built-in DLP rules: the settings API and the portal page
(docs/specs/builtin-dlp-rules.md, task 4)."""
import json
import re
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from api import routes_dlp_rules as api
from core import dlp_rules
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
