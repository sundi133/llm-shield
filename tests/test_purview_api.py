"""Purview spec task 4: the admin API and the portal tab.
Spec: docs/specs/purview-dlp-integration.md sections 4 and 8.
"""
import json
import os
import time

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

import api.routes_data_policies as rdp
from core.dlp import purview_store as ps
from tests.test_purview_import import CC, HR, HR_SUB, TENANT, VISA, export

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A, B = "tenant-a", "tenant-b"
P = "/v1/data-policies/purview"


class _FakeRedis:
    def __init__(self):
        self.store, self.ttl = {}, {}
        self.down = False

    def get(self, k):
        if self.down:
            raise ConnectionError("down")
        return self.store.get(k)

    def set(self, k, v, ex=None):
        if self.down:
            raise ConnectionError("down")
        self.store[k] = v
        if ex:
            self.ttl[k] = ex

    def delete(self, k):
        self.store.pop(k, None)


@pytest.fixture
def redis(monkeypatch):
    r = _FakeRedis()
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: r)
    ps.reset_for_tests()
    yield r
    ps.reset_for_tests()


def _client(tenant):
    app = FastAPI()
    app.dependency_overrides[rdp.get_tenant_from_request] = lambda: tenant
    app.include_router(rdp.router)
    return TestClient(app)


@pytest.fixture
def ca(redis):
    return _client(A)


@pytest.fixture
def cb(redis):
    return _client(B)


def _upload(c, data=None, **files):
    if data is None and not files:
        data = json.dumps(export()).encode()
    up = {"file": ("shield-purview-export.json", data)} if data is not None else \
        {k: (k, v) for k, v in files.items()}
    return c.post(f"{P}/import", files=up)


def _imported(c):
    r = _upload(c)
    assert r.status_code == 200, r.text
    return r.json()


def test_import_is_a_draft_with_a_24h_ttl_and_changes_nothing(ca, redis):
    d = _imported(ca)
    assert d["draft_id"].startswith("pvd_") and d["summary"]["mapped"] > 0
    key = f"purview_dlp:draft:{A}:{d['draft_id']}"
    assert redis.ttl[key] == 24 * 3600
    assert ca.get(P).json() == {"exists": False}


def test_import_apply_get_patch_rollback_delete(ca):
    d = _imported(ca)
    r = ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={"label_actions": {HR: "block"}})
    assert r.json() == {"version": 1, "mode": "monitor"}
    got = ca.get(P).json()
    assert got["exists"] and got["mode"] == "monitor" and got["version"] == 1
    assert next(lab for lab in got["labels"] if lab["id"] == HR)["action"] == "block"
    assert all("regex" not in p for p in got["patterns"])                 # summary only
    assert ca.patch(P, json={"mode": "enforce"}).json()["mode"] == "enforce"
    d2 = _imported(ca)
    assert ca.post(f"{P}/drafts/{d2['draft_id']}/apply", json={}).json()["version"] == 3
    rb = ca.post(f"{P}/rollback").json()
    assert rb["mode"] == "enforce" and rb["version"] == 4                 # the enforce one back
    assert ca.delete(P).json() == {"deleted": True}
    assert ca.get(P).json() == {"exists": False}
    assert ca.post(f"{P}/rollback").json()["version"] >= 1                 # delete is undoable
    assert ca.get(P).json()["exists"]


def test_apply_can_exclude_rules_and_prunes_their_patterns(ca):
    d = _imported(ca)
    pci = next(r for r in d["rules"] if r["name"] == "Block PCI to AI")
    ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={"exclude": [pci["id"]]})
    got = ca.get(P).json()
    assert all(r["id"] != pci["id"] for r in got["rules"])
    assert all(p["sit_id"] != CC for p in got["patterns"])


@pytest.mark.parametrize("body,detail", [
    ({"mode": "block"}, "mode must be"),
    ({"label_actions": {HR: "explode"}}, "label action must be"),
    ({"label_actions": {"99999999-0000-4000-8000-000000000000": "block"}}, "not in this import"),
    ({"label_defaults": {"nope": "block"}}, "unknown label default"),
    ({"exclude": "rule:x"}, "exclude must be a list"),
])
def test_apply_rejects_bad_bodies(ca, body, detail):
    d = _imported(ca)
    r = ca.post(f"{P}/drafts/{d['draft_id']}/apply", json=body)
    assert r.status_code == 400 and detail in r.json()["detail"]
    assert ca.get(P).json() == {"exists": False}


def test_patch_validates(ca):
    assert ca.patch(P, json={"mode": "enforce"}).status_code == 404
    d = _imported(ca)
    ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={})
    assert ca.patch(P, json={"applied_by": "me"}).status_code == 400
    assert ca.patch(P, json={"enabled": "yes"}).status_code == 400
    assert ca.patch(P, json={}).status_code == 400
    assert ca.patch(P, json={"label_actions": {HR_SUB: None}}).status_code == 200


def test_tenant_b_cannot_read_or_apply_tenant_a_draft(ca, cb):
    d = _imported(ca)
    assert cb.get(f"{P}/drafts/{d['draft_id']}").status_code == 404
    assert cb.post(f"{P}/drafts/{d['draft_id']}/apply", json={}).status_code == 404
    assert cb.post(f"{P}/test", json={"text": "x", "draft_id": d["draft_id"]}).status_code == 404


def test_an_expired_or_made_up_draft_says_re_upload(ca, redis):
    d = _imported(ca)
    redis.store.pop(f"purview_dlp:draft:{A}:{d['draft_id']}")
    r = ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={})
    assert r.status_code == 404 and "re-upload" in r.json()["detail"]
    assert ca.get(f"{P}/drafts/../../x").status_code == 404


def test_413_and_400(ca, monkeypatch):
    monkeypatch.setenv("SHIELD_PURVIEW_IMPORT_MAX_BYTES", "100")
    assert _upload(ca, b"x" * 500).status_code == 413
    monkeypatch.delenv("SHIELD_PURVIEW_IMPORT_MAX_BYTES")
    r = _upload(ca, b"not json")
    assert r.status_code == 400 and "not JSON" in r.json()["detail"]
    assert ca.post(f"{P}/import", files={"other": ("x", b"1")}).status_code == 400


def test_the_three_raw_exports(ca):
    e = export()
    with open(os.path.join(ROOT, "tests/fixtures/purview/rulepack.xml"), encoding="utf-8") as f:
        xml = f.read().encode("utf-16")
    r = _upload(ca, labels=json.dumps(e["labels"]).encode(),
                dlp_rules=json.dumps(e["dlp_rules"]).encode(), sit_rulepack=xml)
    assert r.status_code == 200 and r.json()["rules"]


def test_redis_down_is_503_and_writes_nothing(ca, redis):
    d = _imported(ca)
    redis.down = True
    r = ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={})
    assert r.status_code == 503
    redis.down = False
    assert ca.get(P).json() == {"exists": False}


def test_every_write_needs_the_config_write_gate(ca, monkeypatch):
    d = _imported(ca)
    seen = []

    def refuse(request, tenant_id="", action=""):
        seen.append(action)
        raise HTTPException(status_code=403, detail=f"admin key needed to {action}")
    monkeypatch.setattr(rdp, "require_config_write", refuse)
    calls = [lambda: _upload(ca),
             lambda: ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={}),
             lambda: ca.patch(P, json={"mode": "enforce"}),
             lambda: ca.post(f"{P}/rollback"),
             lambda: ca.delete(P)]
    for call in calls:
        assert call().status_code == 403
    assert len(seen) == 5 and all("Purview" in a for a in seen)
    assert ca.get(P).status_code == 200                       # reads are not gated


def test_dry_run_text_against_a_draft_and_the_active_config(ca):
    d = _imported(ca)
    text = "visa " + ", ".join([VISA] * 5)
    r = ca.post(f"{P}/test", json={"text": text, "draft_id": d["draft_id"]}).json()
    assert r["action"] == "block" and r["content"]["fired"][0]["rule_name"] == "Block PCI to AI"
    assert ca.post(f"{P}/test", json={"text": text}).status_code == 404     # nothing active
    ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={})
    assert ca.post(f"{P}/test", json={"text": "hello"}).json()["action"] == "allow"


def test_dry_run_a_labeled_file(ca):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docMetadata/LabelInfo.xml",
                   '<?xml version="1.0"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.'
                   f'com/office/2020/mipLabelMetadata"><clbl:label id="{{{HR}}}" enabled="1" '
                   f'method="Standard" siteId="{{{TENANT}}}" removed="0"/></clbl:labelList>')
    d = _imported(ca)
    ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={"label_actions": {HR: "block"}})
    r = ca.post(f"{P}/test", files={"file": ("plan.docx", buf.getvalue())}).json()
    assert r["label"]["action"] == "block" and r["label"]["label_name"] == "Highly Restricted"
    assert r["action"] == "block"


# ── the guard path's cached read ──────────────────────────────────────


def test_active_cached_negative_caches_and_survives_redis_down(redis, ca, monkeypatch):
    calls = []
    real = redis.get
    redis.get = lambda k: (calls.append(k), real(k))[1]
    assert ps.active_cached(A) is None and ps.active_cached(A) is None
    assert len(calls) == 1                                    # negative cache
    d = _imported(ca)
    ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={})     # apply invalidates
    assert ps.active_cached(A)["version"] == 1
    monkeypatch.setenv("SHIELD_PURVIEW_CACHE_TTL_S", "0")
    redis.down = True
    assert ps.active_cached(A)["version"] == 1                # last cached value
    assert ps.active_cached("never-seen") is None             # none: pass


def test_a_disabled_config_reads_as_none(redis, ca):
    d = _imported(ca)
    ca.post(f"{P}/drafts/{d['draft_id']}/apply", json={})
    ca.patch(P, json={"enabled": False})
    assert ps.active_cached(A) is None


def test_purview_modules_and_the_script_ship_in_the_admin_image():
    with open(os.path.join(ROOT, "Dockerfile.admin")) as f:
        src = f.read()
    assert "COPY core/dlp/ core/dlp/" in src
    assert "COPY scripts/purview/Export-ShieldPurview.ps1 scripts/purview/" in src


def test_the_export_script_downloads(ca):
    r = ca.get(f"{P}/export-script")
    assert r.status_code == 200 and "Get-DlpComplianceRule" in r.text
    assert "attachment" in r.headers["content-disposition"]


# ── the portal tab ────────────────────────────────────────────────────


def _html():
    with open(os.path.join(ROOT, "static", "tenant.html"), encoding="utf-8") as f:
        return f.read()


def test_the_portal_tab_calls_every_route():
    html = _html()
    assert 'id="pv-tab"' in html and "Microsoft Purview" in html
    assert "const PV_BASE = '/v1/data-policies/purview';" in html
    for rest in ("'/import'", "'/test'", "'/rollback'", "'/export-script'", "'/drafts/'"):
        assert f"PV_BASE + {rest}" in html, rest
    assert "method: 'PATCH'" in html and "method: 'DELETE'" in html and "'/apply'" in html
    assert "Export-ShieldPurview.ps1" in html


def test_the_portal_escapes_what_the_export_says():
    js = html_js = _html().split("// ── Microsoft Purview (Data Policies)", 1)[1] \
        .split("// ── end Microsoft Purview", 1)[0]
    for field in ("it.name", "it.reason", "lab.name", "r.name", "f.rule_name"):
        assert f"xfEsc({field}" in js, field
    import re
    assert not re.search(r"\$\{(it|lab|r|f|p)\.[a-z_]+\}", html_js), "unescaped interpolation"
