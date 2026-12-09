"""Policy version history, compare and restore (ADM-07).

Spec: docs/specs/policy-version-history.md, section 8.
"""
from __future__ import annotations

import pathlib
import re
import uuid
from unittest.mock import AsyncMock, patch

import pytest

from storage import policy_history as ph

ROOT = pathlib.Path(__file__).resolve().parents[1]
PII_ON = {"pii_detection": {"enabled": True, "action": "block", "settings": {}}}
PII_OFF = {"pii_detection": {"enabled": False, "action": "block", "settings": {}}}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    ph.reset_for_tests()
    monkeypatch.delenv(ph.ENABLED_ENV, raising=False)
    monkeypatch.delenv(ph.MAX_ENV, raising=False)
    yield
    ph.reset_for_tests()


def _tid() -> str:
    return "ph" + uuid.uuid4().hex[:10]


# ── the store ────────────────────────────────────────────────────────────────

def test_a_save_records_a_numbered_version():
    t = _tid()
    assert ph.record(t, "guardrails", "tenant", {"a": 1}, actor="user:dana") == 1
    assert ph.record(t, "guardrails", "tenant", {"a": 2}, actor="user:sam") == 2
    vs = ph.versions(t, "guardrails", "tenant")
    assert [v["v"] for v in vs] == [2, 1]
    assert vs[0]["actor"] == "user:sam" and vs[0]["restorable"] and "doc" not in vs[0]
    assert ph.get(t, "guardrails", "tenant", 1)["doc"] == {"a": 1}


def test_the_same_content_twice_records_one_version():
    t = _tid()
    ph.record(t, "guardrails", "tenant", {"a": 1, "b": [1, 2]})
    assert ph.record(t, "guardrails", "tenant", {"b": [1, 2], "a": 1}) is None
    assert len(ph.versions(t, "guardrails", "tenant")) == 1


def test_the_first_save_also_keeps_the_document_it_replaced():
    t = _tid()
    ph.record(t, "device_policy", "tenant", {"mode": "enforce"}, before={"mode": "monitor"})
    vs = ph.versions(t, "device_policy", "tenant")
    assert [(v["v"], v["reason"]) for v in vs] == [(2, "save"), (1, "baseline")]
    assert ph.get(t, "device_policy", "tenant", 1)["doc"] == {"mode": "monitor"}
    ph.record(t, "device_policy", "tenant", {"mode": "monitor"}, before={"mode": "enforce"})
    assert len(ph.versions(t, "device_policy", "tenant")) == 3, "baseline only once"


def test_retention_keeps_the_newest(monkeypatch):
    monkeypatch.setenv(ph.MAX_ENV, "10")
    t = _tid()
    for i in range(15):
        ph.record(t, "guardrails", "tenant", {"i": i})
    vs = ph.versions(t, "guardrails", "tenant")
    assert len(vs) == 10 and vs[0]["v"] == 15 and vs[-1]["v"] == 6


def test_a_huge_document_is_listed_but_not_kept(monkeypatch):
    monkeypatch.setattr(ph, "MAX_DOC_BYTES", 100)
    t = _tid()
    ph.record(t, "guardrails", "tenant", {"x": "y" * 500})
    v = ph.versions(t, "guardrails", "tenant")[0]
    assert v["too_large"] and not v["restorable"]
    assert "doc" not in ph.get(t, "guardrails", "tenant", 1)


def test_the_kill_switch_stops_recording(monkeypatch):
    monkeypatch.setenv(ph.ENABLED_ENV, "off")
    t = _tid()
    assert ph.record(t, "guardrails", "tenant", {"a": 1}) is None
    assert ph.versions(t, "guardrails", "tenant") == []


def test_a_storage_error_never_breaks_the_caller():
    class Broken:
        def lrange(self, *a):
            raise ConnectionError("redis down")
    with patch.object(ph, "_redis", return_value=Broken()):
        assert ph.record(_tid(), "guardrails", "tenant", {"a": 1}) is None
    assert ph.stats["failed"] == 1


def test_tenants_do_not_see_each_other():
    a, b = _tid(), _tid()
    ph.record(a, "guardrails", "tenant", {"a": 1})
    assert ph.versions(b, "guardrails", "tenant") == []


def test_unknown_kinds_are_ignored():
    assert ph.record(_tid(), "something", "tenant", {"a": 1}) is None


# ── diff and mask ────────────────────────────────────────────────────────────

def test_diff_names_each_changed_field():
    a = {"input_guardrails": PII_ON, "policy_mode": "enforce"}
    b = {"input_guardrails": PII_OFF, "policy_mode": "monitor", "policy_scopes": {"x": 1}}
    paths = {c["path"]: c for c in ph.diff(a, b)}
    assert paths["input_guardrails.pii_detection.enabled"] == {
        "path": "input_guardrails.pii_detection.enabled", "from": True, "to": False}
    assert paths["policy_mode"]["to"] == "monitor"
    assert paths["policy_scopes"]["added"] is True


def test_diff_matches_list_items_by_id():
    a = {"policies": [{"id": "p1", "action": "warn"}, {"id": "p2", "action": "block"}]}
    b = {"policies": [{"id": "p2", "action": "block"}, {"id": "p1", "action": "block"}]}
    assert ph.diff(a, b) == [{"path": "policies[id=p1].action", "from": "warn", "to": "block"}]


def test_diff_matches_custom_policies_by_policy_id():
    a = {"policies": [{"policy_id": "c1", "enabled": True}]}
    b = {"policies": [{"policy_id": "c1", "enabled": False}, {"policy_id": "c2", "enabled": True}]}
    paths = [c["path"] for c in ph.diff(a, b)]
    assert paths == ["policies[policy_id=c1].enabled", "policies[policy_id=c2]"]


def test_identical_documents_have_no_diff():
    assert ph.diff({"a": [1, {"b": 2}]}, {"a": [1, {"b": 2}]}) == []


def test_secret_named_fields_are_masked():
    doc = {"settings": {"api_key": "sk-live-123", "webhook_secret": "s", "name": "x",
                        "token_ttl": "", "nested": [{"password": "p"}]}}
    m = ph.mask(doc)
    assert m["settings"]["api_key"] == ph.MASK and m["settings"]["webhook_secret"] == ph.MASK
    assert m["settings"]["nested"][0]["password"] == ph.MASK
    assert m["settings"]["name"] == "x" and m["settings"]["token_ttl"] == ""
    assert doc["settings"]["api_key"] == "sk-live-123", "the original is untouched"


# ── the hooks ────────────────────────────────────────────────────────────────

@pytest.fixture
def tenant():
    from storage.tenant_store import create_tenant
    t = _tid()
    with patch("storage.tenant_store._get_redis", return_value=None):
        create_tenant(t, {"name": t, "input_guardrails": dict(PII_ON)}, api_keys=[f"sk-{t}"])
    return t


def test_set_tenant_policies_records_a_version_and_the_baseline(tenant):
    from storage.tenant_store import set_tenant_policies
    set_tenant_policies(tenant, input_guardrails=PII_OFF, actor="user:dana")
    vs = ph.versions(tenant, "guardrails", "tenant")
    assert [(v["v"], v["reason"], v["actor"]) for v in vs] == [
        (2, "save", "user:dana"), (1, "baseline", "")]
    assert ph.get(tenant, "guardrails", "tenant", 1)["doc"]["input_guardrails"] == PII_ON
    assert ph.get(tenant, "guardrails", "tenant", 2)["doc"]["input_guardrails"] == PII_OFF


@pytest.mark.parametrize("field,value", [("policy_mode", "monitor"),
                                         ("policy_scopes", {"enabled": True, "rules": []}),
                                         ("output_guardrails", {"toxicity": {"enabled": True}})])
def test_update_tenant_records_each_versioned_field(tenant, field, value):
    from storage.tenant_store import update_tenant
    update_tenant(tenant, {field: value}, actor="user:dana")
    head = ph.get(tenant, "guardrails", "tenant", ph.versions(tenant, "guardrails", "tenant")[0]["v"])
    assert head["doc"][field] == value


def test_an_unrelated_tenant_field_makes_no_version(tenant):
    from storage.tenant_store import update_tenant
    update_tenant(tenant, {"password_sign_in": True})
    assert ph.versions(tenant, "guardrails", "tenant") == []


def test_the_merge_in_update_tenant_does_not_corrupt_the_baseline(tenant):
    """update_tenant merges input_guardrails into the cached dict in place: the
    baseline must be the config as it was, not the merged one."""
    from storage.tenant_store import update_tenant
    update_tenant(tenant, {"input_guardrails": {"toxicity": {"enabled": True}}})
    base = ph.get(tenant, "guardrails", "tenant", 1)["doc"]["input_guardrails"]
    assert base == PII_ON


def test_custom_policy_changes_are_versioned_with_who(tenant):
    from storage.custom_policies import disable_custom_policy, save_custom_policy
    p = save_custom_policy(tenant, {"name": "No board minutes", "description": "d",
                                    "prompt": "Block anything quoting board meeting minutes.",
                                    "action": "block"}, created_by="user:dana")
    disable_custom_policy(tenant, p["policy_id"], "user:sam")
    vs = ph.versions(tenant, "guardrails", "tenant")
    assert [v["actor"] for v in vs][:2] == ["user:sam", "user:dana"]
    changes = ph.diff(ph.get(tenant, "guardrails", "tenant", vs[1]["v"])["doc"],
                      ph.get(tenant, "guardrails", "tenant", vs[0]["v"])["doc"])
    assert any(c["path"].endswith(".enabled") and c["to"] is False for c in changes)


def test_device_policy_saves_are_versioned():
    from core.dlp import device_store
    from core.dlp.device_policy import default_policy
    t = _tid()
    with patch("storage.tenant_store._get_redis", return_value=None):
        p = default_policy()
        p["mode"] = "enforce"
        device_store.save_policy(t, p, actor="user:dana")
    vs = ph.versions(t, "device_policy", "tenant")
    assert [v["reason"] for v in vs] == ["save", "baseline"]
    assert ph.get(t, "device_policy", "tenant", 2)["doc"]["mode"] == "enforce"


def test_a_stored_policy_that_no_longer_validates_can_still_be_saved_over():
    from core.dlp import device_store
    from core.dlp.device_policy import default_policy
    from storage.tenant_store import kv_set
    t = _tid()
    with patch("storage.tenant_store._get_redis", return_value=None):
        kv_set(f"dlp_policy:{t}", {"policy": {"mode": "not-a-mode"}})
        device_store.save_policy(t, default_policy(), actor="user:dana")
    vs = ph.versions(t, "device_policy", "tenant")
    assert [v["reason"] for v in vs] == ["save", "baseline"]


def test_hard_delete_removes_the_history(tenant):
    from storage.tenant_store import delete_tenant, set_tenant_policies
    set_tenant_policies(tenant, input_guardrails=PII_OFF)
    assert ph.versions(tenant, "guardrails", "tenant")
    with patch("storage.tenant_store._get_redis", return_value=None):
        delete_tenant(tenant, soft=False)
    assert ph.versions(tenant, "guardrails", "tenant") == []


# ── the API ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def app():
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()


@pytest.fixture
def client(app):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    t = _tid()
    key = "sk-ph-" + uuid.uuid4().hex
    create_tenant(t, {"name": t, "input_guardrails": dict(PII_ON)}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key})
    c.tenant = t
    return c


BASE = "/v1/tenant/me/policy-history"


def _save(c, input_guardrails):
    r = c.put("/v1/tenant/me/policies", json={"input_guardrails": input_guardrails})
    assert r.status_code == 200, r.text


def test_list_view_and_diff_through_the_api(client):
    _save(client, PII_OFF)
    docs = client.get(BASE).json()["documents"]
    assert {(d["kind"], d["name"]) for d in docs} >= {("guardrails", "tenant")}
    vs = client.get(f"{BASE}/guardrails/tenant").json()["versions"]
    assert [v["v"] for v in vs] == [2, 1] and all("doc" not in v for v in vs)
    one = client.get(f"{BASE}/guardrails/tenant/1").json()
    assert one["doc"]["input_guardrails"] == PII_ON
    d = client.get(f"{BASE}/guardrails/tenant/diff", params={"from": "1"}).json()
    assert {"path": "input_guardrails.pii_detection.enabled", "from": True, "to": False} in d["changes"]


def test_restore_puts_the_old_version_back_as_a_new_version(client):
    from storage.tenant_store import get_tenant
    _save(client, PII_OFF)
    with patch("core.webhook_dispatcher.dispatch_event", AsyncMock()) as disp, \
         patch("storage.webhook_store.get_webhooks_for_event",
               return_value=[{"url": "https://hooks.example.test/a", "events": ["policy_changed"]}]):
        r = client.post(f"{BASE}/guardrails/tenant/1/restore", json={"reason": "PII off by mistake"})
    assert r.status_code == 200, r.text
    assert r.json()["restored_from"] == 1 and r.json()["new_version"] == 3
    assert get_tenant(client.tenant)["input_guardrails"] == PII_ON
    v3 = client.get(f"{BASE}/guardrails/tenant/3").json()
    assert v3["reason"] == "restore" and v3["restored_from"] == 1
    assert any(c.args[1] == "policy_changed" and c.args[2]["action"] == "policy_restored"
               for c in disp.await_args_list)


def test_the_list_carries_the_current_hash_for_a_safe_restore(client):
    _save(client, PII_OFF)
    listing = client.get(f"{BASE}/guardrails/tenant").json()
    r = client.post(f"{BASE}/guardrails/tenant/1/restore",
                    json={"reason": "undo", "expected_current_sha": listing["current_sha256"]})
    assert r.status_code == 200, r.text


def test_restore_needs_a_reason(client):
    _save(client, PII_OFF)
    r = client.post(f"{BASE}/guardrails/tenant/1/restore", json={"reason": " "})
    assert r.status_code == 422


def test_restore_refuses_a_stale_view(client):
    _save(client, PII_OFF)
    r = client.post(f"{BASE}/guardrails/tenant/1/restore",
                    json={"reason": "undo", "expected_current_sha": "0" * 64})
    assert r.status_code == 409


def test_restore_of_an_unknown_version_is_404(client):
    r = client.post(f"{BASE}/guardrails/tenant/99/restore", json={"reason": "undo"})
    assert r.status_code == 404


def test_a_signed_in_viewer_cannot_restore(client, monkeypatch):
    _save(client, PII_OFF)
    viewer = {"sub": "v1", "email": "viewer@corp.test", "is_admin": False,
              "issuer": "votal-password", "tenant_id": client.tenant}
    monkeypatch.setattr("core.auth.portal_principal", lambda request: viewer)
    r = client.post(f"{BASE}/guardrails/tenant/1/restore", json={"reason": "undo"})
    assert r.status_code == 403


def test_secrets_are_masked_in_the_api(client):
    _save(client, {"custom_thing": {"enabled": True, "settings": {"api_key": "sk-live-abc"}}})
    one = client.get(f"{BASE}/guardrails/tenant/2").json()
    assert one["doc"]["input_guardrails"]["custom_thing"]["settings"]["api_key"] == ph.MASK


def test_unknown_kind_and_name_are_404(client):
    assert client.get(f"{BASE}/nope/tenant").status_code == 404
    assert client.get(f"{BASE}/guardrails/other").status_code == 404


def test_device_policy_restore_through_the_api(client):
    from core.dlp import device_store
    from core.dlp.device_policy import default_policy
    p = default_policy()
    p["mode"] = "enforce"
    assert client.put("/v1/tenant/me/dlp-policy", json=p).status_code == 200
    vs = client.get(f"{BASE}/device_policy/tenant").json()["versions"]
    assert [v["reason"] for v in vs] == ["save", "baseline"]
    r = client.post(f"{BASE}/device_policy/tenant/1/restore", json={"reason": "back to monitor"})
    assert r.status_code == 200, r.text
    assert device_store.get_policy(client.tenant)["mode"] == "monitor"


def test_runtime_profile_history_compare_and_restore(client):
    from core.runtime_policy import store as rt_store
    rt_store.reset_memory()
    one = {"filesystem": {"read_write": ["@project"], "deny": ["~/.ssh/**"]}}
    two = {"filesystem": {"read_write": ["@project", "/tmp"], "deny": ["~/.ssh/**"]}}
    with patch("core.runtime_policy.store._get_redis", return_value=None, create=True):
        assert client.put("/v1/tenant/me/runtime-profiles/laptop", json=one).status_code == 200
        assert client.put("/v1/tenant/me/runtime-profiles/laptop", json=two).status_code == 200
        listing = client.get(f"{BASE}/runtime_profile/laptop").json()
        assert [v["v"] for v in listing["versions"]] == [2, 1]
        assert listing["versions"][0]["sha256"] == listing["current_sha256"], "live version is marked"
        d = client.get(f"{BASE}/runtime_profile/laptop/diff", params={"from": "1"}).json()
        assert any(c["path"] == "filesystem.read_write" for c in d["changes"])
        r = client.post(f"{BASE}/runtime_profile/laptop/1/restore", json={"reason": "tmp not needed"})
        assert r.status_code == 200, r.text
        assert "/tmp" not in rt_store.get_profile(client.tenant, "laptop")["filesystem"]["read_write"]


# ── regression guards ────────────────────────────────────────────────────────

def test_only_tenant_store_writes_the_tenant_config_key():
    """A writer that bypasses tenant_store would skip version history."""
    pat = re.compile(r"""\.set\(\s*f?["']tenant:\{""")
    offenders = [str(p.relative_to(ROOT)) for d in ("api", "core", "storage")
                 for p in (ROOT / d).rglob("*.py")
                 if p.name != "tenant_store.py" and pat.search(p.read_text(errors="ignore"))]
    assert offenders == []


def test_policy_restored_sends_policy_changed():
    from storage import admin_audit
    assert "policy_restored" in admin_audit.POLICY_CHANGE_ACTIONS


# ── the portal (task 3) ──────────────────────────────────────────────────────

import json as _json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402

HTML = (ROOT / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", HTML, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^for \(|^//", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def test_history_opens_from_guardrails_device_policy_and_activity():
    assert "phOpen('guardrails','tenant')" in HTML
    assert "phOpen('device_policy','tenant')" in HTML
    assert 'id="ph-docs"' in HTML and "phLoadDocs(); }" in HTML
    assert 'id="ph-modal"' in HTML and 'id="ph-reason"' in HTML


def test_restore_asks_for_a_reason_and_confirmation_and_sends_the_live_hash():
    restore = _fn("phRestore")
    assert "reason.length < 3" in restore and "confirm(" in restore
    assert "expected_current_sha: PH.currentSha" in restore
    assert "/restore`" in restore and "method: 'POST'" in restore


def test_restore_is_offered_only_to_those_who_may_write():
    assert "canWriteConfig()" in _fn("phCanRestore") and "canWriteRegistry()" in _fn("phCanRestore")
    assert "phCanRestore(PH.kind)" in _fn("phSelect")


def test_history_calls_read_an_object_detail():
    """A 409 detail is an object; apiCall would show "[object Object]"."""
    block = HTML[HTML.index("const PH = {"):HTML.index("async function loadActivity()")]
    assert "apiCall(" not in block
    assert "d && d.message" in _fn("phCall")


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_values_from_a_policy_are_escaped():
    js = _fn("phEsc") + _fn("phVal")
    probe = "<img src=x onerror=alert(1)>"
    out = subprocess.run(["node", "-e", js + f"\nconsole.log(JSON.stringify([phEsc({_json.dumps(probe)}),"
                          f" phVal({{a: {_json.dumps(probe)}}}), phVal(null)]));"],
                         capture_output=True, text=True, check=True).stdout
    esc, val, none = _json.loads(out)
    assert "<img" not in esc and "&lt;img" in esc
    assert "<img" not in val and "(none)" in none
