"""Tagless settings admin route (docs/specs/tagless-agent-detection.md 4.2):
GET/PUT /v1/agent-detection/tagless, tenant-scoped, validated, gated by the
config write scope and audited."""
import pytest
from starlette.testclient import TestClient

from core.agent_detection import tagless
from storage import tenant_store as ts

ACME, GLOBEX = "acme", "globex"
ACME_ADMIN = "sk-acme-admin-key-aaaaaaaaaaaa"
ACME_RUNTIME = "sk-acme-runtime-key-aaaaaaaaaa"
GLOBEX_ADMIN = "sk-globex-admin-key-aaaaaaaaaa"


@pytest.fixture
def admin(monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "root-key-for-tests-aaaaaaaa")
    monkeypatch.setenv("SHIELD_CONFIG_WRITE_SCOPE", "enforce")
    monkeypatch.delenv("SHIELD_AGENT_DETECTION", raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    tagless._reset_memory_for_tests()
    for tid in (ACME, GLOBEX):
        ts.create_tenant(tid, {"name": tid, "plan": "pro"})
    ts.add_api_key(ACME, ACME_ADMIN, scope=ts.SCOPE_ADMIN)
    ts.add_api_key(ACME, ACME_RUNTIME, scope=ts.SCOPE_RUNTIME)
    ts.add_api_key(GLOBEX, GLOBEX_ADMIN, scope=ts.SCOPE_ADMIN)
    import config.schema as cs
    from config.schema import AuthConfig, PipelineConfig, RBACConfig, ShieldConfig
    monkeypatch.setattr(cs, "config", ShieldConfig(
        rbac=RBACConfig(), pipeline=PipelineConfig(),
        auth=AuthConfig(enabled=True, api_keys=["sk-some-global-key"]),
        telemetry={}, llm_backend={}))
    import admin_app
    yield TestClient(admin_app.app, base_url="https://testserver")
    tagless._reset_memory_for_tests()


def _k(key):
    return {"X-API-Key": key}


def test_defaults_then_round_trip(admin):
    v = admin.get("/v1/agent-detection/tagless", headers=_k(ACME_ADMIN)).json()
    assert v["enabled"] is False and v["breadcrumbs"]["enabled"] is False
    r = admin.put("/v1/agent-detection/tagless", headers=_k(ACME_ADMIN),
                  json={"enabled": True, "breadcrumbs": {"enabled": True},
                        "routes": {"browser": ["/login"], "api": ["/api/*"]}})
    assert r.status_code == 200, r.text
    got = admin.get("/v1/agent-detection/tagless", headers=_k(ACME_ADMIN)).json()
    assert got["enabled"] is True and got["breadcrumbs"]["enabled"] is True and got["routes"]["api"] == ["/api/*"]
    assert got["updated_by"]


def test_invalid_settings_are_refused(admin):
    for bad in ({"routes": {"api": ["no-slash"]}}, {"routes": {"api": ["/a*b"]}}, {"sample": {"other_pct": 101}}):
        assert admin.put("/v1/agent-detection/tagless", headers=_k(ACME_ADMIN), json=bad).status_code == 400, bad
    assert admin.get("/v1/agent-detection/tagless", headers=_k(ACME_ADMIN)).json()["enabled"] is False


def test_tenants_are_separate_and_runtime_keys_cannot_write(admin):
    admin.put("/v1/agent-detection/tagless", headers=_k(ACME_ADMIN), json={"enabled": True})
    assert admin.get("/v1/agent-detection/tagless", headers=_k(GLOBEX_ADMIN)).json()["enabled"] is False
    assert admin.put("/v1/agent-detection/tagless", headers=_k(ACME_RUNTIME), json={"enabled": False}).status_code == 403
    assert admin.get("/v1/agent-detection/tagless").status_code in (401, 403)



def test_edge_json_carries_the_collector_and_tagless_config(admin, monkeypatch):
    from core.agent_detection import decoys, sitekeys
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_COLLECTOR_URL", "https://collect.votal.ai")
    decoys._reset_memory_for_tests()
    sitekeys._reset_memory_for_tests()
    assert admin.put("/v1/agent-detection/decoys", headers=_k(ACME_ADMIN),
                     json={"enabled": True, "key_prefix": "acme_pk_"}).status_code == 200
    key = admin.post("/v1/agent-detection/sitekeys", headers=_k(ACME_ADMIN),
                     json={"origins": ["https://shop.acme.test"], "summaries": True}).json()["site_key"]
    r = admin.get(f"/v1/agent-detection/decoys/edge?format=json&site_key={key}", headers=_k(ACME_ADMIN)).json()
    assert r["collector"] == "https://collect.votal.ai"
    assert set(r["app"]["SHIELD_AGD_TAGLESS_CONFIG"]) == {"decoyApi", "decoyKeyPrefix", "decoyKeyTail"}
