"""Each agent of a registered platform is its own workload_agent principal (task 2).

Case ids (A1..) match docs/specs/workload-authz-grant.md §8.3.
"""

from __future__ import annotations

import asyncio
import threading

import jwt
import pytest

import core.mcp.principal as mcp_principal
import storage.principal_store as ps
import storage.wip_store as wip_store
from core.oauth import wag
from tests.wag_helpers import GATEWAY, JWKS_URI, SHIELD, FakeFetch, Platform, register, resource


@pytest.fixture
def fetch(monkeypatch):
    from storage.tenant_store import _fallback_store
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", SHIELD)
    monkeypatch.setenv("SHIELD_PUBLIC_GATEWAY_URL", GATEWAY)
    monkeypatch.delenv("SHIELD_WAG_JTI_REPLAY", raising=False)
    monkeypatch.setattr(wip_store, "_get_redis", lambda: None)
    monkeypatch.setattr(ps, "_get_redis", lambda: None)

    def _clear():
        for k in [k for k in _fallback_store if k.startswith(("principal", "wip_agents:"))]:
            del _fallback_store[k]
        wip_store.clear_for_tests()
        wag.clear_cache_for_tests()
    _clear()
    f = FakeFetch()
    monkeypatch.setattr(wag, "_http_get_json", f)
    yield f
    _clear()


@pytest.fixture
def platform(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    p.reg = register(platform=p, default_roles=["mcp-reader"])
    return p


def _exchange(token, res=None):
    return asyncio.run(wag.exchange(token, res or resource()))


def _claims(result):
    return jwt.decode(result["access_token"], options={"verify_signature": False})


def _refused(token):
    with pytest.raises(wag.WAGError) as e:
        _exchange(token)
    return e.value


def test_a1_first_grant_creates_the_agent(platform):
    c = _claims(_exchange(platform.wag(nickname="triage bot")))
    doc = ps.get_principal("acme", c["sub"])
    assert c["sub"].startswith("wag_") and c["ptype"] == "workload_agent"
    assert c["roles"] == ["mcp-reader"] and c["idp"] == platform.issuer
    assert c["wip"] == platform.reg["id"] and c["wag_sub"] == "agent-001"
    assert doc["type"] == "workload_agent" and doc["source"] == "wag"
    assert doc["status"] == "active" and doc["wip_id"] == platform.reg["id"]
    assert doc["wag_sub"] == "agent-001" and doc["name"] == "triage bot"
    assert doc["issuer"] == platform.issuer and doc["last_seen_at"] > 0
    assert [d["id"] for d in ps.list_workload_agents("acme", platform.reg["id"])] == [doc["id"]]
    assert doc in ps.list_principals("acme")


def test_a2_same_agent_again_is_the_same_principal(platform):
    first = _claims(_exchange(platform.wag()))["sub"]
    second = _claims(_exchange(platform.wag()))["sub"]
    assert first == second
    assert len(ps.list_workload_agents("acme", platform.reg["id"])) == 1


def test_different_subs_are_different_agents(platform):
    a = _claims(_exchange(platform.wag(sub="agent-a")))["sub"]
    b = _claims(_exchange(platform.wag(sub="agent-b")))["sub"]
    assert a != b and len(ps.list_workload_agents("acme", platform.reg["id"])) == 2


def test_a3_same_sub_under_two_platforms_is_two_agents(fetch):
    p1, p2 = Platform(), Platform(issuer="https://other.example.com")
    fetch.docs[JWKS_URI] = p1.jwks()
    fetch.docs["https://other.example.com/jwks"] = p2.jwks()
    register(platform=p1)
    register(platform=p2, keys={"mode": "jwks_uri", "jwks_uri": "https://other.example.com/jwks"})
    a = _claims(_exchange(p1.wag(sub="same")))["sub"]
    b = _claims(_exchange(p2.wag(sub="same")))["sub"]
    assert a != b


def test_a4_no_collision_with_a_person_of_the_same_issuer_and_sub(platform):
    person = ps.upsert_user("acme", issuer=platform.issuer, sub="agent-001")
    agent = _claims(_exchange(platform.wag()))["sub"]
    assert agent != person["id"]
    assert ps.find_user("acme", platform.issuer, "agent-001")["type"] == "user"


def test_a5_concurrent_first_grants_create_one_agent(platform):
    out, errors = [], []

    def go():
        try:
            doc, _ = ps.upsert_workload_agent("acme", wip_id=platform.reg["id"],
                                              issuer=platform.issuer, sub="racer")
            out.append(doc["id"])
        except Exception as exc:        # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=go) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(out)) == 1 and not [e for e in errors if not isinstance(e, RuntimeError)]
    assert len(ps.list_workload_agents("acme", platform.reg["id"])) == 1


def test_a6_pending_platform_needs_approval(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    reg = register(platform=p, new_agents="pending")
    err = _refused(p.wag())
    assert err.error == "invalid_grant" and "awaiting approval" in err.description
    [doc] = ps.list_workload_agents("acme", reg["id"])
    assert doc["status"] == "suspended" and doc["pending_approval"] is True
    from core.principal_lifecycle import change_status
    asyncio.run(change_status("acme", doc["id"], "active"))        # Approve = reactivate
    assert _claims(_exchange(p.wag()))["sub"] == doc["id"]
    assert ps.get_principal("acme", doc["id"])["pending_approval"] is False


def test_a7_agent_cap(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register(platform=p, max_agents=2)
    _exchange(p.wag(sub="a"))
    _exchange(p.wag(sub="b"))
    err = _refused(p.wag(sub="c"))
    assert "agent limit" in err.description
    assert _exchange(p.wag(sub="a"))          # existing agents keep working


def test_a8_role_claim_is_capped_by_allowed_roles(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register(platform=p, default_roles=["base"], role_claim="roles", allowed_roles=["analyst"])
    c = _claims(_exchange(p.wag(roles=["analyst", "admin"])))
    assert c["roles"] == ["base", "analyst"]
    assert ps.get_principal("acme", c["sub"])["roles"] == ["base", "analyst"]


def test_role_claim_as_space_separated_string(fetch):
    p = Platform()
    fetch.docs[JWKS_URI] = p.jwks()
    register(platform=p, role_claim="roles", allowed_roles=["a", "b"])
    assert _claims(_exchange(p.wag(roles="a b admin")))["roles"] == ["a", "b"]


def test_a9_role_claim_ignored_when_not_configured(platform):
    assert _claims(_exchange(platform.wag(roles=["admin"])))["roles"] == ["mcp-reader"]


def test_roles_follow_the_registration_on_the_next_grant(platform):
    pid = _claims(_exchange(platform.wag()))["sub"]
    reg = wip_store.get_wip("acme", platform.reg["id"])
    reg["default_roles"] = ["mcp-writer"]
    import json
    wip_store._put(wip_store._key("acme", reg["id"]), json.dumps(reg))
    assert _claims(_exchange(platform.wag()))["roles"] == ["mcp-writer"]
    assert ps.get_principal("acme", pid)["roles"] == ["mcp-writer"]


def test_a10_nickname_is_truncated_and_never_authz(platform):
    c = _claims(_exchange(platform.wag(nickname="<script>x</script>" + "n" * 500)))
    doc = ps.get_principal("acme", c["sub"])
    assert len(doc["nickname"]) == 64 and len(c["nickname"]) == 64
    assert c["roles"] == ["mcp-reader"]


def test_a11_suspended_agent_is_refused(platform):
    pid = _claims(_exchange(platform.wag()))["sub"]
    ps.set_status("acme", pid, "suspended")
    err = _refused(platform.wag())
    assert "suspended" in err.description
    assert ps.get_principal("acme", pid)["status"] == "suspended"     # never reactivated by a grant


def test_a12_removing_the_platform_deprovisions_its_agents(platform):
    a = _claims(_exchange(platform.wag(sub="a")))["sub"]
    b = _claims(_exchange(platform.wag(sub="b")))["sub"]
    out = asyncio.run(wag.remove_platform("acme", platform.reg["id"]))
    assert out == {"deleted": True, "agents_deprovisioned": 2}
    assert ps.get_principal("acme", a)["status"] == "deprovisioned"
    assert ps.get_principal("acme", b)["status"] == "deprovisioned"
    assert wip_store.get_wip("acme", platform.reg["id"]) is None


def test_agent_store_down_fails_closed(platform, monkeypatch):
    def down(*a, **k):
        raise ConnectionError("redis down")
    monkeypatch.setattr(ps, "upsert_workload_agent", down)
    err = _refused(platform.wag())
    assert err.status == 503 and err.error == "temporarily_unavailable"


def test_every_principal_type_has_a_gateway_method():
    """Regression guard (spec §8.6): a new principal type must not fall
    through to another type's identity_method label."""
    assert set(mcp_principal.OAUTH_METHOD_BY_TYPE) == set(ps.TYPES)
    assert len(set(mcp_principal.OAUTH_METHOD_BY_TYPE.values())) == len(ps.TYPES)
    for t in ps.TYPES:
        assert ps.new_principal_id(t)


def test_people_view_shows_agent_fields(platform):
    from api.routes_principals import _view
    pid = _claims(_exchange(platform.wag(nickname="bot")))["sub"]
    v = _view(ps.get_principal("acme", pid))
    assert v["type"] == "workload_agent" and v["wip_id"] == platform.reg["id"]
    assert v["wag_sub"] == "agent-001" and v["nickname"] == "bot"
    person = _view(ps.upsert_user("acme", issuer="https://idp", sub="u1"))
    assert "wip_id" not in person and "wag_sub" not in person
