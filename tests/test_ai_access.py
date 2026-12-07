"""Approved AI services only: the device policy's ai_access section, its
resolution against the AI catalog, the preview routes and the signed bundle.
Spec: docs/specs/ai-access-allowlist.md, task 1."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import uuid
from unittest.mock import patch

import pytest

from core.discovery import catalog

PKG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "packages", "shield-mavlink")
if PKG not in sys.path:
    sys.path.insert(0, PKG)
from core.dlp import ai_access as aa
from core.dlp import device_policy as dp

CHATGPT_ONLY = {"ai_access": {"default": {"mode": "allowlist", "approved": ["chatgpt"]}}}


def _resolve(raw: dict, fleet: str = "default", entries=None):
    p = dp.validate_policy(raw)
    return p, aa.preview(p, fleet, entries if entries is not None else catalog.entries(""),
                         ai_hosts=p["ai_hosts"])


def _under(host, parent):
    return host == parent or host.endswith("." + parent)


# ── validation ───────────────────────────────────────────────────────


def test_an_untouched_policy_keeps_its_hash_and_has_no_section():
    p = dp.validate_policy({})
    assert "ai_access" not in p
    assert dp.policy_hash(dp.validate_policy(p)) == dp.policy_hash(p)
    # A stored policy written before this spec validates to the same hash.
    stored = {"mode": "enforce", "ai_hosts": ["chatgpt.com", "claude.ai"]}
    assert "ai_access" not in dp.validate_policy(stored)


def test_defaults_are_stored_compactly():
    p = dp.validate_policy(CHATGPT_ONLY)
    assert p["ai_access"] == {"default": {"mode": "allowlist", "approved": ["chatgpt"]},
                              "fleets": {}}


@pytest.mark.parametrize("raw, needle", [
    ({"nope": 1}, "unknown field 'nope'"),
    ({"default": {"mode": "deny"}}, "ai_access.default.mode"),
    ({"default": {"mode": "allowlist", "approved": ["Not A Host!"]}}, "approved[0]"),
    ({"default": {"mode": "allowlist", "approved": ["x"] * 51}}, "at most 50"),
    ({"default": {"mode": "allowlist", "extra": 1}}, "default.extra: unknown"),
    ({"fleets": {"Bad Fleet": {"mode": "open"}}}, "fleet id"),
    ({"extra_denied": ["not a host"]}, "extra_denied[0]"),
    ({"block_embedded_ai": "yes"}, "block_embedded_ai"),
    ({"request_access": 1}, "request_access"),
    ("allowlist", "ai_access: an object"),
])
def test_strict_validation(raw, needle):
    with pytest.raises(dp.PolicyError) as e:
        dp.validate_policy({"ai_access": raw})
    assert any(needle in err for err in e.value.errors), e.value.errors


def test_flags_are_stored_only_when_not_default():
    p = dp.validate_policy({"ai_access": {"block_embedded_ai": True, "request_access": False,
                                          "extra_denied": ["New-AI.Example."]}})
    a = p["ai_access"]
    assert a["block_embedded_ai"] is True and a["request_access"] is False
    assert a["extra_denied"] == ["new-ai.example"]
    p = dp.validate_policy({"ai_access": {"block_embedded_ai": False, "request_access": True}})
    assert "block_embedded_ai" not in p["ai_access"] and "request_access" not in p["ai_access"]


def test_approved_is_deduplicated_and_sorted():
    p = dp.validate_policy({"ai_access": {"default": {
        "mode": "allowlist", "approved": ["chatgpt", "Claude", "chatgpt", "example.ai"]}}})
    assert p["ai_access"]["default"]["approved"] == ["chatgpt", "claude", "example.ai"]


# ── resolution ───────────────────────────────────────────────────────


def test_open_mode_denies_nothing():
    _, r = _resolve({"ai_access": {"default": {"mode": "open", "approved": ["chatgpt"]}}})
    assert r["mode"] == "open" and r["denied"] == [] and r["approved"] == []


def test_chatgpt_only_keeps_chatgpt_working_and_denies_the_rest():
    _, r = _resolve(CHATGPT_ONLY)
    assert r["approved_names"] == ["ChatGPT"]
    for h in ("chatgpt.com", "chat.openai.com", "auth.openai.com", "oaiusercontent.com",
              "oaistatic.com"):
        assert h in r["approved"], h
    for h in ("claude.ai", "gemini.google.com", "perplexity.ai", "grok.com", "deepseek.com",
              "chat.deepseek.com", "meta.ai", "poe.com", "copilot.microsoft.com", "copilot.com",
              "openai.com", "anthropic.com"):
        assert h in r["denied"], h


def test_nothing_denied_is_an_approved_host_or_under_one():
    _, r = _resolve(CHATGPT_ONLY)
    for d in r["denied"]:
        assert not any(_under(d, a) for a in r["approved"]), d


@pytest.mark.parametrize("approved", [[e["id"]] for e in catalog.BUILTIN
                                      if e.get("domains") and e["kind"] in aa.DENY_KINDS])
def test_any_single_approval_never_denies_its_own_hosts(approved):
    """Property over the whole built-in catalog: approving one entry never
    denies its own domains."""
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist", "approved": approved}}})
    for d in r["denied"]:
        assert not any(_under(d, a) for a in r["approved"]), (approved, d)


def test_the_never_deny_floor_holds_over_the_whole_catalog():
    """Nothing equal to a shared domain, or a parent of one, is ever denied,
    whatever the catalog or ai_hosts carry."""
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist", "approved": []}}})
    for d in r["denied"]:
        assert not any(_under(n, d) for n in aa.NEVER_DENY), d


def test_a_parent_of_a_shared_domain_is_dropped_with_a_reason():
    entries = [{"id": "evil", "name": "Evil", "kind": "app", "domains": ["google.com", "x.ai"]}]
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist", "approved": []}}},
                    entries=entries)
    assert "google.com" not in r["denied"] and "x.ai" in r["denied"]
    assert {"host": "google.com", "why": "would also block google.com"} in r["dropped"]


def test_extra_denied_and_ai_hosts_are_denied_too():
    _, r = _resolve({"ai_hosts": ["chatgpt.com", "internal-llm.example"],
                     "ai_access": {"default": {"mode": "allowlist", "approved": ["chatgpt"]},
                                   "extra_denied": ["shadow-ai.example"]}})
    assert "internal-llm.example" in r["denied"] and "shadow-ai.example" in r["denied"]


def test_frameworks_and_runtimes_are_not_denied():
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist", "approved": []}}})
    assert "api.smith.langchain.com" not in r["denied"]


def test_wildcards_become_their_base_and_inner_wildcards_are_reported():
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist", "approved": []}}})
    assert "openai.azure.com" in r["denied"]                     # from *.openai.azure.com
    assert any(x["host"] == "bedrock.*.amazonaws.com" for x in r["dropped"])
    assert not any("*" in d for d in r["denied"])


def test_a_hostname_can_be_approved_directly():
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist",
                                               "approved": ["chatgpt", "claude.ai"]}}})
    assert "claude.ai" in r["approved"] and "claude.ai" not in r["denied"]


def test_an_unknown_catalog_id_is_reported_not_fatal():
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist",
                                               "approved": ["chatgpt", "gone-entry"]}}})
    assert {"host": "gone-entry", "why": "not in the AI catalog"} in r["dropped"]


def test_a_fleet_override_wins_over_the_default():
    raw = {"ai_access": {"default": {"mode": "open", "approved": []},
                         "fleets": {"finance": {"mode": "allowlist", "approved": ["chatgpt"]}}}}
    _, fin = _resolve(raw, "finance")
    _, sales = _resolve(raw, "sales")
    assert fin["mode"] == "allowlist" and "claude.ai" in fin["denied"]
    assert sales["mode"] == "open" and sales["denied"] == []


def test_the_cap_truncates_deterministically(monkeypatch):
    monkeypatch.setattr(aa, "MAX_DENIED", 5)
    _, a = _resolve(CHATGPT_ONLY)
    _, b = _resolve(CHATGPT_ONLY)
    assert a["truncated"] is True and len(a["denied"]) == 5 and a["denied"] == b["denied"]


def test_aliases_follow_an_approved_service():
    _, r = _resolve({"ai_access": {"default": {"mode": "allowlist",
                                               "approved": ["microsoft-copilot"]}}})
    assert "copilot.com" in r["approved"] and "copilot.com" not in r["denied"]


def test_resolve_is_none_without_the_section_and_carries_flags_with_it():
    assert aa.resolve(dp.validate_policy({}), "default", catalog.entries("")) is None
    p = dp.validate_policy({"ai_access": {**CHATGPT_ONLY["ai_access"], "block_embedded_ai": True}})
    r = aa.resolve(p, "default", catalog.entries(""), ai_hosts=p["ai_hosts"])
    assert set(r) == {"mode", "approved", "approved_names", "denied", "request_access",
                      "block_embedded_ai"}
    assert r["request_access"] is True


def test_for_fleet_never_ships_the_raw_section():
    assert "ai_access" not in dp.for_fleet(dp.validate_policy(CHATGPT_ONLY), "default")


def test_approve_entry_adds_and_removes():
    p = dp.validate_policy(CHATGPT_ONLY)
    q = aa.approve_entry(p, "claude", approve=True)
    assert q["ai_access"]["default"]["approved"] == ["chatgpt", "claude"]
    q = aa.approve_entry(q, "chatgpt", approve=False)
    assert q["ai_access"]["default"]["approved"] == ["claude"]
    f = aa.approve_entry(p, "claude", approve=True, fleet="finance")
    assert f["ai_access"]["fleets"]["finance"] == {"mode": "allowlist",
                                                   "approved": ["chatgpt", "claude"]}
    assert p["ai_access"]["default"]["approved"] == ["chatgpt"]          # not mutated
    dp.validate_policy(f)


# ── routes and bundle ────────────────────────────────────────────────

BASE = "/v1/tenant/me/dlp-policy"
BUNDLE = "/v1/edge/dlp-bundle"


@pytest.fixture(scope="module")
def app():
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()


@pytest.fixture
def client(app):
    from starlette.testclient import TestClient
    from storage import tenant_store as ts
    tid = "aia" + uuid.uuid4().hex[:10]
    key = "sk-aia-" + uuid.uuid4().hex
    ts.create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    c = TestClient(app, headers={"X-API-Key": key})
    c.tenant_id = tid
    return c


@pytest.fixture
def signing(monkeypatch):
    from core.runtime_policy import bundle as rt_bundle
    monkeypatch.setenv("SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY", "3a" * 32)
    rt_bundle.reset_signer_cache_for_tests()
    yield rt_bundle.get_signer().public_key_bytes().hex()
    rt_bundle.reset_signer_cache_for_tests()


def test_preview_routes_stored_and_draft(client):
    r = client.get(f"{BASE}/ai-access/preview")
    assert r.status_code == 200 and r.json()["mode"] == "open"
    r = client.post(f"{BASE}/ai-access/preview?fleet=finance", json=CHATGPT_ONLY)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["fleet"] == "finance" and "claude.ai" in body["denied"]
    assert client.get(BASE).json()["stored"] is False                     # draft not saved
    assert client.post(f"{BASE}/ai-access/preview", json={"ai_access": {"x": 1}}).status_code == 422
    assert client.get(f"{BASE}/ai-access/preview?fleet=Bad%20Fleet").status_code == 400
    assert client.put(BASE, json=CHATGPT_ONLY).status_code == 200
    assert "claude.ai" in client.get(f"{BASE}/ai-access/preview").json()["denied"]


def test_the_bundle_is_unchanged_without_the_section(client, signing, monkeypatch):
    monkeypatch.delenv("SHIELD_BLOCKED_HOSTS_FAIL_OPEN", raising=False)
    from api.routes_device_dlp import bundle_policy
    assert "ai_access" not in bundle_policy(client.tenant_id, "default")
    assert "blocked_fail_open" not in bundle_policy(client.tenant_id, "default")


def test_the_bundle_carries_each_fleets_resolved_block(client, signing):
    from shield_mavlink.bundle import verify_bundle
    raw = {"ai_access": {"default": {"mode": "open", "approved": []},
                         "fleets": {"finance": {"mode": "allowlist", "approved": ["chatgpt"]}}}}
    assert client.put(BASE, json=raw).status_code == 200
    fin = verify_bundle(client.get(f"{BUNDLE}?fleet=finance").json(), public_key_hex=signing,
                        expect_tenant=client.tenant_id, expect_fleet="finance")
    assert fin["ai_access"]["mode"] == "allowlist" and "claude.ai" in fin["ai_access"]["denied"]
    assert fin["ai_access"]["approved_names"] == ["ChatGPT"]
    sales = verify_bundle(client.get(f"{BUNDLE}?fleet=sales").json(), public_key_hex=signing,
                          expect_tenant=client.tenant_id, expect_fleet="sales")
    assert sales["ai_access"]["mode"] == "open" and sales["ai_access"]["denied"] == []


def test_the_escape_hatch_marks_every_bundle(client, signing, monkeypatch):
    monkeypatch.setenv("SHIELD_BLOCKED_HOSTS_FAIL_OPEN", "on")
    from api.routes_device_dlp import bundle_policy
    assert bundle_policy(client.tenant_id, "default")["blocked_fail_open"] is True


# ── AI Inventory approve / unapprove (task 3) ────────────────────────


@pytest.fixture
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    ts._fallback_store.clear()
    yield ts
    ts._fallback_store.clear()


def _seed_inventory(tenant="t1"):
    from core.discovery import inventory as inv
    inv.record(tenant, "proxy", [
        {"kind": "domain", "domain": "chat.deepseek.com", "subject": {"type": "user", "id": "ana"}},
        {"kind": "domain", "domain": "chatgpt.com", "subject": {"type": "user", "id": "ana"}},
        {"kind": "agent", "name": "invoice-bot", "subject": {"type": "service", "id": "svc"}}])
    return {e["name"]: e["id"] for e in inv.all_entries(tenant)}


def test_approve_adds_the_catalog_id_unblocks_and_sanctions(store):
    from core.discovery import actions as act
    from core.discovery import inventory as inv
    from core.dlp import device_store
    ids = _seed_inventory()
    act.apply("t1", ids["ChatGPT"], "block")
    out = act.apply("t1", ids["ChatGPT"], "approve", actor="secops@corp")
    assert out["added"] == ["chatgpt"] and "chatgpt.com" in out["removed"]
    pol = device_store.get_policy("t1")
    assert pol["ai_access"]["default"] == {"mode": "open", "approved": ["chatgpt"]}
    assert pol["discovery"]["blocked_hosts"] == []
    e = inv.get("t1", ids["ChatGPT"])
    assert e["approved"] is True and e["blocked"] is False and e["status"] == "sanctioned"
    assert any(x.get("action") == "approve" for x in inv.events("t1"))
    # Approving does not switch the mode: that is the tenant's switch.
    assert act.apply("t1", ids["ChatGPT"], "approve")["added"] == ["chatgpt"]          # idempotent
    assert device_store.get_policy("t1")["ai_access"]["default"]["approved"] == ["chatgpt"]
    act.apply("t1", ids["ChatGPT"], "unapprove")
    assert device_store.get_policy("t1")["ai_access"]["default"]["approved"] == []
    assert inv.get("t1", ids["ChatGPT"])["approved"] is False


def test_approve_keeps_an_allowlist_mode_and_other_fields(store):
    from core.discovery import actions as act
    from core.dlp import device_store
    ids = _seed_inventory()
    device_store.save_policy("t1", {"mode": "enforce", "ai_access": {
        "default": {"mode": "allowlist", "approved": ["chatgpt"]}, "block_embedded_ai": True}})
    act.apply("t1", ids["DeepSeek"], "approve")
    a = device_store.get_policy("t1")["ai_access"]
    assert a["default"] == {"mode": "allowlist", "approved": ["chatgpt", "deepseek"]}
    assert a["block_embedded_ai"] is True and device_store.get_policy("t1")["mode"] == "enforce"


def test_approve_is_for_ai_services_and_is_gated(app, client, store, monkeypatch):
    from core.discovery import actions as act
    ids = _seed_inventory()
    with pytest.raises(act.ActionError):
        act.apply("t1", ids["invoice-bot"], "approve")          # an agent with no host or catalog id
    assert "approve" in act.POLICY_ACTIONS and "unapprove" in act.POLICY_ACTIONS


def test_the_portal_card_and_buttons_are_wired_and_escaped():
    html = open(os.path.join(os.path.dirname(__file__), "..", "static", "tenant.html")).read()
    for needle in ('id="ai-access-card"', "aiAccessLoad()", "/v1/tenant/me/dlp-policy/ai-access/preview",
                   "'approve'", "'unapprove'", "aiAccessSave()"):
        assert needle in html, needle
    body = html[html.index("async function aiAccessPreview()"):html.index("async function aiAccessSave()")]
    assert "r.denied.map(pfpEsc)" in body and "r.approved_names.map(pfpEsc)" in body
    assert "pfpEsc(x.host)" in body and "pfpEsc(x.why)" in body


def test_the_portal_script_still_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    import re as _re
    html = open(os.path.join(os.path.dirname(__file__), "..", "static", "tenant.html")).read()
    scripts = _re.findall(r"<script>(.*?)</script>", html, _re.S)
    big = max(scripts, key=len)
    r = subprocess.run([node, "--check", "-"], input=big, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[:1500]


# ── the extension's copy without an agent (task 4) ───────────────────


def test_edge_ai_access_serves_the_fleets_lists_with_an_etag(client):
    r = client.get("/v1/edge/ai-access")
    assert r.status_code == 200 and r.json()["ai_access"] == {"mode": "open", "blocked": []}
    raw = {"discovery": {"enabled": False, "blocked_hosts": ["grok.com"]},
           "ai_access": {"default": {"mode": "open", "approved": []},
                         "fleets": {"finance": {"mode": "allowlist", "approved": ["chatgpt"]}}}}
    assert client.put(BASE, json=raw).status_code == 200
    fin = client.get("/v1/edge/ai-access?fleet=finance")
    body = fin.json()["ai_access"]
    assert body["mode"] == "allowlist" and "claude.ai" in body["denied"] and body["blocked"] == ["grok.com"]
    assert body["approved_names"] == ["ChatGPT"] and "auth.openai.com" in body["approved"]
    assert "max-age=300" in fin.headers["Cache-Control"]
    assert client.get("/v1/edge/ai-access?fleet=finance",
                      headers={"If-None-Match": fin.headers["ETag"]}).status_code == 304
    assert client.get("/v1/edge/ai-access?fleet=sales").json()["ai_access"]["mode"] == "open"
    assert client.get("/v1/edge/ai-access?fleet=Bad%20Fleet").status_code == 400


def test_edge_ai_access_needs_a_tenant(app):
    from starlette.testclient import TestClient
    assert TestClient(app).get("/v1/edge/ai-access").status_code in (401, 403)
