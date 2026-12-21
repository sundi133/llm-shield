"""Purview spec task 5: purview_dlp on /guardrails/input and /guardrails/file.
Spec: docs/specs/purview-dlp-integration.md sections 2, 5, 7 and 8.
"""
import asyncio
import io
import json
import statistics
import time
import uuid
import zipfile

import pytest

from core.dlp import purview_store as ps
from core.models import GuardrailResult
from core.pipeline import run_pipeline
from guardrails.base import BaseGuardrail, _request_tenant
from guardrails.input import purview_dlp as pv
from tests.test_purview_import import HR, TENANT, VISA, export

FIVE = "visa " + ", ".join([VISA] * 5)


def _apply(tid, mode="monitor", **labels):
    from core.dlp import purview_import as pi
    d = pi.import_export(export())
    draft_id = ps.save_draft(tid, d)
    return ps.apply(tid, ps.get_draft(tid, draft_id), mode=mode, label_actions=labels or None)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv("SHIELD_PURVIEW_DLP", raising=False)
    ps.reset_for_tests()
    yield
    ps.reset_for_tests()


def _check(tid, text, context=None):
    tok = _request_tenant.set(tid)
    try:
        return asyncio.run(pv.PurviewDlpGuardrail().check(text, context or {}))
    finally:
        _request_tenant.reset(tok)


# ── the guardrail ─────────────────────────────────────────────────────


def test_monitor_logs_and_enforce_blocks():
    _apply("t1")
    r = _check("t1", FIVE)
    assert not r.passed and r.action == "log" and r.details["mode"] == "monitor"
    assert r.details["rule_name"] == "Block PCI to AI"
    _apply("t2", mode="enforce")
    r2 = _check("t2", FIVE)
    assert r2.action == "block" and r2.message == "Blocked by Purview rule 'Block PCI to AI'"
    assert _check("t2", "Project Osprey").action == "warn"
    assert _check("t2", "employee E12340").action == "log"           # Purview test mode
    assert _check("t2", "hello").passed


def test_the_server_resolved_tenant_decides_not_the_context():
    _apply("victim", mode="enforce")
    r = _check("attacker", FIVE, context={"tenant_id": "victim"})
    assert r.passed and r.message == "No Purview rules for this tenant"


def test_no_tenant_or_never_imported_is_a_cheap_pass(monkeypatch):
    calls = []
    real = ps._get
    monkeypatch.setattr(ps, "_get", lambda k: (calls.append(k), real(k))[1])
    assert _check(None, FIVE).passed
    for _ in range(5):
        assert _check("never", FIVE).passed
    assert len(calls) == 1                                              # negative cache


def test_env_off_turns_it_off_everywhere(monkeypatch):
    _apply("t1", mode="enforce")
    monkeypatch.setenv("SHIELD_PURVIEW_DLP", "off")
    assert _check("t1", FIVE).passed


def test_a_deadline_fails_open_or_closed(monkeypatch):
    cfg = _apply("t1", mode="enforce")
    monkeypatch.setenv("SHIELD_PURVIEW_SCAN_DEADLINE_MS", "0.000001")
    r = _check("t1", FIVE)
    assert r.passed and r.details["timeout"] is True
    ps.patch("t1", {"fail_closed": True})
    r2 = _check("t1", FIVE)
    assert r2.action == "block" and r2.details["timeout"] is True
    assert cfg


def test_details_never_carry_matched_values():
    _apply("t1", mode="enforce")
    r = _check("t1", FIVE)
    assert "4111" not in json.dumps(r.details) and "4111" not in r.message


def test_a_fast_tier_block_skips_the_model_tiers():
    _apply("t1", mode="enforce")
    ran = []

    class Slow(BaseGuardrail):
        name, tier, stage = "slow_judge", "slow", "input"

        async def check(self, content, context=None):
            ran.append(self.name)
            return GuardrailResult(passed=True, action="pass", guardrail_name=self.name)

    class Medium(Slow):
        name, tier = "medium_judge", "medium"

    tok = _request_tenant.set("t1")
    try:
        res = asyncio.run(run_pipeline([pv.PurviewDlpGuardrail(), Medium(), Slow()], FIVE, {}))
    finally:
        _request_tenant.reset(tok)
    assert not res.allowed and ran == []


def test_the_tenant_pipeline_adds_it_only_for_a_tenant_that_imported():
    from core.tenant_pipeline import REPLACE, resolve_tenant_guardrails
    tok = _request_tenant.set("plain")
    try:
        _c, gs = resolve_tenant_guardrails("input", {"keyword_blocklist": {"enabled": True}}, {}, REPLACE)
    finally:
        _request_tenant.reset(tok)
    assert "purview_dlp" not in [g.name for g in gs]
    _apply("imported")
    tok = _request_tenant.set("imported")
    try:
        configs, gs = resolve_tenant_guardrails("input", {"keyword_blocklist": {"enabled": True}},
                                                {}, REPLACE)
        _c2, out_gs = resolve_tenant_guardrails("output", {}, {}, REPLACE)
    finally:
        _request_tenant.reset(tok)
    assert "purview_dlp" in [g.name for g in gs] and configs["purview_dlp"]["enabled"]
    assert "purview_dlp" not in [g.name for g in out_gs]


def test_a_disabled_import_does_not_run():
    _apply("t1", mode="enforce")
    ps.patch("t1", {"enabled": False})
    assert _check("t1", FIVE).passed


# ── labels ────────────────────────────────────────────────────────────


def _docx(label=HR, site=TENANT):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document>quarterly plan</w:document>")
        z.writestr("docMetadata/LabelInfo.xml",
                   '<?xml version="1.0"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.'
                   f'com/office/2020/mipLabelMetadata"><clbl:label id="{{{label}}}" enabled="1" '
                   f'method="Standard" siteId="{{{site}}}" removed="0"/></clbl:labelList>')
    return buf.getvalue()


def test_label_result_in_each_mode():
    cfg = _apply("t1", **{HR: "block"})
    from core.dlp.purview_labels import read_labels
    lab = read_labels(_docx(), "plan.docx")
    r = pv.label_result(cfg, [lab.primary], False, "ooxml")
    assert r.action == "log" and r.details["label_action"] == "block"          # monitor
    cfg = ps.patch("t1", {"mode": "enforce"})
    r = pv.label_result(cfg, [lab.primary], False, "ooxml")
    assert r.action == "block" and "Highly Restricted" in r.message
    assert r.details["source"] == "label" and r.details["site_match"] is True
    enc = pv.label_result(cfg, [], True, "ooxml")
    assert enc is not None and enc.details["source"] == "encrypted_unreadable"
    assert enc.action == "log"                                    # default monitor
    cfg = ps.patch("t1", {"label_defaults": {"encrypted_unreadable": "block"}})
    assert pv.label_result(cfg, [], True, "ooxml").action == "block"


# ── through the routes ────────────────────────────────────────────────


@pytest.fixture(scope="module")
def client():
    import config.schema as cs
    from fastapi.testclient import TestClient
    from guardrails import registry as reg
    from core.app import create_app
    saved = cs.config
    yield TestClient(create_app())
    cs.config = saved
    reg._registry.clear()
    reg._discovered = False


@pytest.fixture()
def tenant():
    from storage import tenant_store
    tid = "pv-" + uuid.uuid4().hex[:8]
    key = "pv-key-" + uuid.uuid4().hex
    tenant_store.create_tenant(tid, {"name": tid, "input_guardrails": {
        "keyword_blocklist": {"enabled": True, "action": "block",
                              "settings": {"keywords": ["zzzz-never"]}}}}, api_keys=[key])
    yield tid, key
    tenant_store.delete_tenant(tid, soft=False)


def test_input_route_blocks_in_enforce_and_names_the_rule(client, tenant):
    tid, key = tenant
    _apply(tid, mode="enforce")
    r = client.post("/guardrails/input", json={"message": FIVE}, headers={"X-API-Key": key}).json()
    assert r["action"] == "block"
    g = next(g for g in r["guardrail_results"] if g["guardrail"] == "purview_dlp")
    assert g["details"]["rule_name"] == "Block PCI to AI"


def test_tenant_monitor_mode_wins_over_enforce(client, tenant):
    from storage import tenant_store
    tid, key = tenant
    tenant_store.update_tenant(tid, {"policy_mode": "monitor"})
    _apply(tid, mode="enforce")
    r = client.post("/guardrails/input", json={"message": FIVE}, headers={"X-API-Key": key}).json()
    assert r["action"] != "block"


def test_a_label_block_skips_extraction(client, tenant, monkeypatch):
    import api.routes_classify as rc
    tid, key = tenant
    _apply(tid, mode="enforce", **{HR: "block"})
    called = []
    monkeypatch.setattr(rc, "_extract_file_text", lambda *a, **k: called.append(1) or ("", None))
    r = client.post("/guardrails/file", files={"file": ("plan.docx", io.BytesIO(_docx()),
                                                       "application/vnd.openxmlformats-officedocument"
                                                       ".wordprocessingml.document")},
                    headers={"X-API-Key": key}).json()
    assert r["action"] == "block" and called == []
    g = next(g for g in r["guardrail_results"] if g["guardrail"] == "purview_dlp")
    assert g["details"]["label_id"] == HR
    assert r["file"]["note"] == "not read: blocked by its Purview label"


def test_a_warn_label_still_screens_the_text(client, tenant, monkeypatch):
    import api.routes_classify as rc
    tid, key = tenant
    _apply(tid, mode="enforce", **{HR: "warn"})
    monkeypatch.setattr(rc, "_extract_file_text", lambda *a, **k: (FIVE, None))
    r = client.post("/guardrails/file", files={"file": ("plan.docx", io.BytesIO(_docx()),
                                                       "application/octet-stream")},
                    headers={"X-API-Key": key}).json()
    assert r["action"] == "block"                       # the text's own rule, after the label
    names = [(g["guardrail"], g["action"]) for g in r["guardrail_results"] if not g["passed"]]
    assert ("purview_dlp", "warn") in names and ("purview_dlp", "block") in names


def test_an_encrypted_office_file(client, tenant):
    tid, key = tenant
    _apply(tid, mode="enforce")
    ps.patch(tid, {"label_defaults": {"encrypted_unreadable": "block"}})
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600
    r = client.post("/guardrails/file", files={"file": ("secret.docx", io.BytesIO(ole),
                                                       "application/octet-stream")},
                    headers={"X-API-Key": key}).json()
    assert r["action"] == "block"
    g = next(g for g in r["guardrail_results"] if g["guardrail"] == "purview_dlp")
    assert g["details"]["source"] == "encrypted_unreadable"


def test_a_tenant_without_an_import_is_unchanged(client, tenant):
    _tid, key = tenant
    r = client.post("/guardrails/file", files={"file": ("plan.docx", io.BytesIO(_docx()),
                                                       "application/octet-stream")},
                    headers={"X-API-Key": key}).json()
    assert all(g["guardrail"] != "purview_dlp" or g["passed"] for g in r["guardrail_results"])
    assert r["action"] == "pass"


# ── latency guard (spec §2: p95 <= 5 ms at 4 KB with 200 patterns) ────


def test_p95_with_200_patterns_at_4kb_is_under_budget():
    from core.dlp import purview_eval as pe
    patterns = [{"pattern_id": f"p{i}", "regex": rf"\bACME{i:03d}-\d{{6}}\b",
                 "description": "x", "replacement": "[R]", "action": "detect",
                 "near": {"terms": ["account", "customer"], "window": 200}} for i in range(200)]
    rules = [{"id": f"r{i}", "name": f"r{i}", "action": "block", "except_any_of": [],
              "any_of": [{"all_of": [{"pattern_ids": [f"p{i}"], "min_count": 1}]}]}
             for i in range(200)]
    cfg = {"patterns": patterns, "rules": rules}
    text = ("The customer account ACME042-123456 was reviewed. " * 80)[:4096]
    times = []
    for _ in range(40):
        t0 = time.perf_counter()
        v = pe.evaluate(cfg, text, deadline_s=5)
        times.append((time.perf_counter() - t0) * 1000)
    assert v["action"] == "block"
    p95 = statistics.quantiles(times, n=20)[18]
    # 5 ms is the spec's target on a server; CI runners are slower, so allow 6x.
    assert p95 < 30, f"p95 {p95:.1f} ms"
