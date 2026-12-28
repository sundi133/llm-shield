"""Per-user AI apps and exception settings for laptops, task 2:
GET /v1/edge/ai-access/people (docs/specs/identity-ai-access-exceptions.md §4.1)."""
from __future__ import annotations

import pytest

from api import routes_device_dlp as rdd
from core import identity_guard
from tests.test_device_agent import SK, pub, shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_user_identity import _beat, _enroll
from tests.test_identity_guard_path import CFO, JDOE, OPS, KB, PS, _clean, kw, org  # noqa: F401

PEOPLE = "https://s/v1/edge/ai-access/people"


@pytest.fixture(autouse=True)
def _memo():
    rdd._people_memo.clear()
    yield
    rdd._people_memo.clear()


def _sections(shield):
    """Finance blocks DeepSeek and may not ask; the CFO may use it again."""
    r = shield.put(f"{PS}/rules/finance", json={
        "assigned_only": True, "match": {}, "input_guardrails": {KB: kw(["perplexity"], "block")},
        "ai_access": {"blocked": ["deepseek"]}, "exceptions": {"requests": "off"}})
    assert r.status_code == 200, r.text
    r = shield.put(f"{PS}/rules/cfo", json={
        "assigned_only": True, "match": {}, "input_guardrails": {KB: kw(["board"], "warn")},
        "ai_access": {"approved": ["deepseek"]}, "exceptions": {"requests": "on"}})
    assert r.status_code == 200, r.text


@pytest.fixture
def lap(org):
    _sections(org)
    dev = _enroll(org)
    assert _beat(org, dev, {"console": JDOE, "sessions": [{**CFO, "type": "remote", "state": "active"}]}) == 204
    return dev


def _get(shield, dev, users, etag=None):
    import json
    h = {"X-API-Key": dev["api_key"]}
    if etag:
        h["If-None-Match"] = etag
    status, headers, raw = shield.http("GET", f"{PEOPLE}?users={','.join(users)}", h, b"")
    return status, headers, (json.loads(raw) if status == 200 else None)


def test_people_set_is_signed_and_per_user(org, lap):
    from shield_mavlink.bundle import BundleError, verify_bundle
    status, _h, signed = _get(org, lap, [JDOE["key"], CFO["key"]])
    assert status == 200
    policy = verify_bundle(signed, public_key_hex=pub(SK), expect_tenant=org.tenant_id,
                           expect_fleet="sales")
    assert policy["device_id"] == lap["device_id"]
    jdoe, cfo = policy["users"][JDOE["key"]], policy["users"][CFO["key"]]
    assert "deepseek.com" in jdoe["ai_access"]["blocked"] and jdoe["exception_requests"] is False
    assert jdoe["ai_access"]["request_access"] is False
    assert jdoe["scope"].startswith("fleet:fleet>dept:finance")
    assert cfo["ai_access"]["blocked"] == [] and cfo["exception_requests"] is True
    with pytest.raises(BundleError):
        verify_bundle(signed, public_key_hex=pub(SK), expect_tenant=org.tenant_id, expect_fleet="finance")


def test_users_the_device_did_not_report_are_dropped(org, lap):
    _s, _h, signed = _get(org, lap, [JDOE["key"], OPS["key"], "sid:S-1-5-21-1-2-3-999"])
    assert set(signed["policy"]["users"]) == {JDOE["key"]}


def test_a_user_with_no_sections_on_their_chain_is_left_out(org):
    _sections(org)
    dev = _enroll(org, 2)
    _beat(org, dev, {"console": OPS, "sessions": []})
    _s, _h, signed = _get(org, dev, [OPS["key"]])
    assert signed["policy"]["users"] == {}


def test_device_key_only(org, lap):
    status, _h, _b = org.http("GET", f"{PEOPLE}?users={JDOE['key']}", {"X-API-Key": org.headers["X-API-Key"]}, b"")
    assert status == 401
    status, _h, _b = org.http("GET", PEOPLE, {}, b"")
    assert status == 401


def test_chains_are_read_with_one_hmget(org, lap, monkeypatch):
    calls = []
    real = identity_guard._hmget
    monkeypatch.setattr(identity_guard, "_hmget", lambda k, f: calls.append((k, list(f))) or real(k, f))
    _get(org, lap, [JDOE["key"], CFO["key"]])
    assert len(calls) == 1 and set(calls[0][1]) == {JDOE["key"], CFO["key"]}


def test_hmget_shapes_on_both_clients(monkeypatch):
    from storage import tenant_store

    class Client:                       # redis-py and upstash_redis: hmget(key, *fields)
        def __init__(self, out): self.out, self.seen = out, []
        def hmget(self, key, *fields):
            self.seen.append((key, fields))
            return self.out
    c = Client([b'{"a": 1}', None])
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: c)
    assert identity_guard._hmget("id_chain:t", ["x", "y"]) == ['{"a": 1}', None]
    assert c.seen == [("id_chain:t", ("x", "y"))]
    c2 = Client(['{"a": 1}'])            # upstash returns str; a short reply pads with None
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: c2)
    assert identity_guard._hmget("id_chain:t", ["x", "y"]) == ['{"a": 1}', None]
    assert identity_guard._hmget("id_chain:t", []) == []


def test_etag_304(org, lap):
    _s, headers, _b = _get(org, lap, [JDOE["key"]])
    status, _h, _b = _get(org, lap, [JDOE["key"]], etag=headers["etag"])
    assert status == 304


def test_204_when_off(org, lap, monkeypatch):
    monkeypatch.setenv("SHIELD_IDENTITY_APP_ACCESS", "off")
    assert _get(org, lap, [JDOE["key"]])[0] == 204
    monkeypatch.delenv("SHIELD_IDENTITY_APP_ACCESS")
    monkeypatch.setenv("SHIELD_IDENTITY_SCOPES", "off")
    assert _get(org, lap, [JDOE["key"]])[0] == 204


def test_204_when_no_rule_has_sections(org):
    dev = _enroll(org, 3)
    _beat(org, dev, {"console": JDOE, "sessions": []})
    assert _get(org, dev, [JDOE["key"]])[0] == 204


def test_503_without_a_signing_key(org, lap, monkeypatch):
    from core.runtime_policy import bundle as rt_bundle
    monkeypatch.delenv("SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY")
    rt_bundle.reset_signer_cache_for_tests()
    assert _get(org, lap, [JDOE["key"]])[0] == 503
    rt_bundle.reset_signer_cache_for_tests()


def test_the_fleet_bundle_is_unchanged_by_sections(org):
    dev = _enroll(org, 4)
    h = {"X-API-Key": dev["api_key"]}
    _s, _h, before = org.http("GET", "https://s/v1/edge/dlp-bundle?fleet=sales", h, b"")
    _sections(org)
    _s, _h, after = org.http("GET", "https://s/v1/edge/dlp-bundle?fleet=sales", h, b"")
    import json
    assert json.loads(before)["policy_hash"] == json.loads(after)["policy_hash"]


def test_reported_users_reads_console_sessions_and_recent():
    seen = {"console_user": {"key": "sid:a"}, "sessions": [{"key": "sid:b"}, "junk"],
            "recent_users": [{"key": "sid:a"}, {"key": "local:c"}]}
    assert rdd.reported_users(seen) == ["sid:a", "sid:b", "local:c"]
    assert rdd.reported_users({}) == []
