"""Exception requests for values the device agent masked, task 1 (server).

Spec: docs/specs/redaction-exception-requests.md. The agent masks on the
laptop, so Shield never sees the values: a device asks to keep some, an admin
approves once, these values every time, or the whole rule every time, and the
agent fetches the kept ones as salted hashes.
"""
import hashlib
import time
import unicodedata

import pytest

from tests.test_prompt_exceptions import (  # noqa: F401  (fixtures)
    KEY, SETTINGS, TENANT, app, client)

DEVICE_KEY = "vdk_" + "d" * 43
DEV = {"x-api-key": DEVICE_KEY}
DEV2_KEY = "vdk_" + "e" * 43
DEV2 = {"x-api-key": DEV2_KEY}
ASK = "/v1/shield/exceptions/redaction"
ALLOWS = "/v1/shield/exceptions/redaction-allows"
REVIEW = "/v1/tenant/me/exceptions"
BUNDLE = {"rules": [{"id": "email-mask", "regex": "x", "action": "redact"},
                    {"id": "card-block", "regex": "y", "action": "block"},
                    {"id": "phone-mask", "regex": "z", "action": "redact"}],
          # The shape core.dlp.device_policy.detectors_bundle builds.
          "detectors": {"schema": 1, "decode": True, "ignore_test_values": False,
                        "items": [{"id": "iban", "action": "redact", "severity": "high"},
                                  {"id": "ssn", "action": "block", "severity": "high"}]},
          "blocklists": [], "version": "v1"}


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    from core import redaction_exceptions as rx
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    rx._mem_h.clear()
    rx._mem_kv.clear()
    monkeypatch.setattr("api.routes_edge._build_bundle", lambda tenant_id: BUNDLE)
    yield
    rx._mem_h.clear()
    rx._mem_kv.clear()


@pytest.fixture
def device(monkeypatch):
    """Two live device keys: dev_1 (LAPTOP-9) and dev_2."""
    from core.dlp import devices as dv

    def caller(request):
        from core.auth import _extract_api_key
        key = _extract_api_key(request)
        if not dv.is_device_key(key):
            return None
        dev = "dev_1" if key == DEVICE_KEY else "dev_2"
        return TENANT, dev, {"hostname": "LAPTOP-9" if dev == "dev_1" else "LAPTOP-2"}

    monkeypatch.setattr(dv, "caller_device", caller)
    monkeypatch.setattr(dv, "caller_device_cached", lambda request, now=None: caller(request))


@pytest.fixture
def on(client):
    r = client.put(SETTINGS, json={"redactions": {"enabled": True}}, headers=KEY)
    assert r.status_code == 200, r.text
    return r.json()["settings"]


def _body(**over):
    body = {"destination": "claude.ai",
            "masked_prompt": "email the briefing to <email redacted by Shield>",
            "values": [{"rule_id": "email-mask", "value": "ana@votal.ai"},
                       {"rule_id": "email-mask", "value": "raj@votal.ai"}],
            "reason": "team list for my briefing routine"}
    body.update(over)
    return body


def _ask(client, headers=DEV, **over):
    return client.post(ASK, json=_body(**over), headers=headers)


# ── switched off ─────────────────────────────────────────────────────

def test_off_by_default_nothing_answers(client, device):
    assert client.get(SETTINGS, headers=KEY).json()["settings"]["redactions"]["enabled"] is False
    assert _ask(client).status_code == 404
    assert client.get(ALLOWS, headers=DEV).status_code == 404


def test_prompt_exceptions_on_does_not_turn_redactions_on(client, device):
    client.put(SETTINGS, json={"enabled": True}, headers=KEY)
    assert _ask(client).status_code == 404


def test_bundle_flag_only_when_on(client, on):
    from api.routes_device_dlp import bundle_policy
    out = bundle_policy(TENANT, "default")
    assert out["redaction_requests"] == {"enabled": True, "notify": True, "non_appealable_rules": []}
    client.put(SETTINGS, json={"redactions": {"enabled": False}}, headers=KEY)
    assert "redaction_requests" not in bundle_policy(TENANT, "default")


# ── settings ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("bad", [
    {"redactions": "on"}, {"redactions": {"enabled": "yes"}}, {"redactions": {"notify": 1}},
    {"redactions": {"non_appealable_rules": "email-mask"}},
    {"redactions": {"non_appealable_rules": ["has space"]}}, {"redactions": {"surprise": 1}},
])
def test_invalid_redaction_settings_are_refused(client, bad):
    r = client.put(SETTINGS, json=bad, headers=KEY)
    assert r.status_code in (400, 422), r.text
    assert client.get(SETTINGS, headers=KEY).json()["settings"]["redactions"]["enabled"] is False


def test_a_save_without_redactions_keeps_them(client, on):
    """A portal that predates the block cannot switch it off by saving."""
    r = client.put(SETTINGS, json={"enabled": True, "max_pending_per_user": 4}, headers=KEY)
    assert r.json()["settings"]["redactions"]["enabled"] is True


# ── asking ───────────────────────────────────────────────────────────

def test_a_device_asks_and_the_reviewer_sees_the_values(client, on, device):
    r = _ask(client, headers={**DEV, "x-agent-key": "someone-else"})
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["kind"] == "redaction" and out["status"] == "pending"
    assert out["rules"] == ["email-mask"] and "hashes" not in out
    rid = out["request_id"]
    rec = client.get(f"{REVIEW}/{rid}", headers=KEY).json()
    assert rec["user_id"] == "device:dev_1" and rec["device_name"] == "LAPTOP-9"
    assert rec["kind"] == "redaction"
    assert [v["value"] for v in rec["redaction"]["values"]] == ["ana@votal.ai", "raj@votal.ai"]
    assert rec["redaction"]["values"][0]["preview"] == "a***@votal.ai"
    assert rec["blocked_by"][0]["guardrail"] == "device_redact"
    assert rec["prompt"].startswith("email the briefing")
    # A list row never carries the values.
    rows = client.get(REVIEW, headers=KEY).json()["requests"]
    assert rows and all("value" not in v for v in rows[0]["redaction"]["values"])
    assert "ana@votal.ai" not in str(rows)


def test_the_kind_filter(client, on, device):
    client.put(SETTINGS, json={"enabled": True}, headers=KEY)
    rid = _ask(client).json()["request_id"]
    assert [r["request_id"] for r in
            client.get(REVIEW, params={"kind": "redaction"}, headers=KEY).json()["requests"]] == [rid]
    assert client.get(REVIEW, params={"kind": "block"}, headers=KEY).json()["requests"] == []
    assert client.get(REVIEW, params={"kind": "nope"}, headers=KEY).status_code == 400


def test_detector_values_are_accepted(client, on, device):
    r = _ask(client, values=[{"rule_id": "builtin:iban", "value": "DE89370400440532013000"}])
    assert r.status_code == 201, r.text


@pytest.mark.parametrize("over,needle", [
    ({"values": []}, "values"),
    ({"values": [{"rule_id": "email-mask", "value": f"a{i}@x.io"} for i in range(21)]}, "values"),
    ({"values": [{"rule_id": "email-mask", "value": "x" * 513}]}, "value"),
    ({"values": [{"rule_id": "email-mask", "value": "   "}]}, "value"),
    ({"values": [{"rule_id": "card-block", "value": "4111"}]}, "rule_id"),      # a block rule
    ({"values": [{"rule_id": "builtin:ssn", "value": "123"}]}, "rule_id"),      # a block detector
    ({"values": [{"rule_id": "made-up", "value": "a"}]}, "rule_id"),
    ({"values": ["ana@votal.ai"]}, "values[0]"),
    ({"reason": "x"}, "reason"),
    ({"reason": "x" * 501}, "reason"),
    ({"masked_prompt": 5}, "masked_prompt"),
    ({"destination": ""}, "destination"),
])
def test_bad_requests_are_refused(client, on, device, over, needle):
    r = _ask(client, **over)
    assert r.status_code == 422, r.text
    assert needle in str(r.json())


def test_a_non_appealable_rule_is_refused(client, device):
    client.put(SETTINGS, json={"redactions": {"enabled": True,
                                              "non_appealable_rules": ["email-mask"]}}, headers=KEY)
    r = _ask(client)
    assert r.status_code == 403 and r.json()["detail"]["rules"] == ["email-mask"]


def test_the_same_request_is_reused(client, on, device):
    first = _ask(client).json()["request_id"]
    again = _ask(client, values=list(reversed(_body()["values"])))
    assert again.status_code == 200 and again.json()["request_id"] == first
    # Another AI app is another request.
    assert _ask(client, destination="chatgpt.com").json()["request_id"] != first


def test_the_pending_limit_counts_redaction_requests(client, on, device):
    for i in range(3):
        assert _ask(client, values=[{"rule_id": "email-mask", "value": f"p{i}@x.io"}]).status_code == 201
    assert _ask(client, values=[{"rule_id": "email-mask", "value": "p9@x.io"}]).status_code == 429


def test_long_masked_prompt_is_capped(client, on, device):
    rid = _ask(client, masked_prompt="m" * 5000).json()["request_id"]
    rec = client.get(f"{REVIEW}/{rid}", headers=KEY).json()
    assert len(rec["redaction"]["masked_prompt"]) == 2000


# ── deciding ─────────────────────────────────────────────────────────

def _approve(client, rid, always=None):
    body = {"reason": "team addresses are fine"}
    if always is not None:
        body["always"] = always
    return client.post(f"{REVIEW}/{rid}/approve", json=body, headers=KEY)


def test_approve_these_values_every_time(client, on, device):
    from core import redaction_exceptions as rx
    rid = _ask(client).json()["request_id"]
    r = _approve(client, rid, {"scope": "value"})
    assert r.status_code == 200, r.text
    rec = r.json()
    assert rec["status"] == "approved" and rec["decision"]["redaction"]["scope"] == "value"
    # Plaintext is gone once decided.
    assert "ana@votal.ai" not in str(client.get(f"{REVIEW}/{rid}", headers=KEY).json())
    polled = client.get(f"/v1/shield/exceptions/{rid}", headers=DEV).json()
    salt = rx.salt(TENANT)
    want = [rx.value_hash(salt, "email-mask", v) for v in ("ana@votal.ai", "raj@votal.ai")]
    assert polled["scope"] == "value" and polled["hashes"] == want and "grant" not in polled
    allows = client.get(ALLOWS, headers=DEV)
    assert allows.status_code == 200
    data = allows.json()
    assert data["salt"] == salt and data["refresh_s"] == rx.REFRESH_S
    [allow] = data["allows"]
    assert allow["scope"] == "value" and allow["hashes"] == want
    assert allow["destination"] == "claude.ai" and allow["rule_ids"] == ["email-mask"]
    assert allow["expires_at"] is None
    assert "ana@votal.ai" not in allows.text


def test_default_scope_is_these_values_every_time(client, on, device):
    rid = _ask(client).json()["request_id"]
    assert _approve(client, rid).json()["decision"]["redaction"]["scope"] == "value"


def test_approve_the_whole_rule_every_time(client, on, device):
    rid = _ask(client).json()["request_id"]
    _approve(client, rid, {"scope": "rule", "days": 30})
    [allow] = client.get(ALLOWS, headers=DEV).json()["allows"]
    assert allow["scope"] == "rule" and allow["hashes"] == [] and allow["rule_ids"] == ["email-mask"]
    assert allow["expires_at"] > time.time() + 29 * 86400
    assert client.get(f"/v1/shield/exceptions/{rid}", headers=DEV).json()["hashes"] == []


def test_approve_once_leaves_no_standing_allow(client, on, device):
    etag = client.get(ALLOWS, headers=DEV).headers["etag"]
    rid = _ask(client).json()["request_id"]
    r = _approve(client, rid, {"scope": "once"})
    assert r.status_code == 200, r.text
    polled = client.get(f"/v1/shield/exceptions/{rid}", headers=DEV).json()
    assert polled["scope"] == "once" and len(polled["hashes"]) == 2
    after = client.get(ALLOWS, headers={**DEV, "if-none-match": etag})
    assert after.status_code == 200 and after.json()["allows"] == []   # the version moved


@pytest.mark.parametrize("always", [{"scope": "prompt"}, {"scope": "value", "days": 7},
                                    {"scope": "value", "extra": 1}, "value"])
def test_bad_scopes_leave_the_request_pending(client, on, device, always):
    rid = _ask(client).json()["request_id"]
    assert _approve(client, rid, always).status_code == 400
    assert client.get(f"{REVIEW}/{rid}", headers=KEY).json()["status"] == "pending"


def test_deny_scrubs_and_saves_nothing(client, on, device):
    rid = _ask(client).json()["request_id"]
    r = client.post(f"{REVIEW}/{rid}/deny", json={"reason": "use the team alias"}, headers=KEY)
    assert r.status_code == 200 and r.json()["status"] == "denied"
    assert "raj@votal.ai" not in str(client.get(f"{REVIEW}/{rid}", headers=KEY).json())
    assert client.get(ALLOWS, headers=DEV).json()["allows"] == []
    assert _approve(client, rid).status_code == 409


def test_expiry_scrubs_the_values(client, on, device):
    from core import prompt_exceptions as pe
    rid = _ask(client).json()["request_id"]
    rec = pe.get(TENANT, rid, now=time.time() + 2 * 86400)
    assert rec["status"] == "expired"
    assert all("value" not in v for v in rec["redaction"]["values"])
    assert "ana@votal.ai" not in str(pe.get(TENANT, rid))


def test_allows_are_per_person(client, on, device):
    rid = _ask(client).json()["request_id"]
    _approve(client, rid, {"scope": "value"})
    assert client.get(ALLOWS, headers=DEV2).json()["allows"] == []
    assert client.get(f"/v1/shield/exceptions/{rid}", headers=DEV2).status_code == 404


def test_etag_then_revoke(client, on, device):
    rid = _ask(client).json()["request_id"]
    _approve(client, rid, {"scope": "value"})
    first = client.get(ALLOWS, headers=DEV)
    etag = first.headers["etag"]
    assert client.get(ALLOWS, headers={**DEV, "if-none-match": etag}).status_code == 304
    listed = client.get(f"{REVIEW}/allow-rules", headers=KEY).json()
    [row] = [r for r in listed["rules"] if r.get("kind") == "redaction"]
    assert row["rule_id"].startswith("rxa_") and row["previews"] == ["a***@votal.ai", "r***@votal.ai"]
    assert listed["redaction_revoke_applies_within_s"] == 900
    assert client.delete(f"{REVIEW}/allow-rules/{row['rule_id']}", headers=KEY).status_code == 204
    after = client.get(ALLOWS, headers={**DEV, "if-none-match": etag})
    assert after.status_code == 200 and after.json()["allows"] == []
    assert client.delete(f"{REVIEW}/allow-rules/{row['rule_id']}", headers=KEY).status_code == 404


def test_the_per_person_cap(client, on, device, monkeypatch):
    from core import redaction_exceptions as rx
    monkeypatch.setattr(rx, "MAX_PER_USER", 1)
    a = _ask(client).json()["request_id"]
    _approve(client, a, {"scope": "value"})
    b = _ask(client, destination="chatgpt.com").json()["request_id"]
    r = _approve(client, b, {"scope": "value"})
    assert r.status_code == 409 and r.json()["detail"]["error"] == "too_many_rules"
    assert client.get(f"{REVIEW}/{b}", headers=KEY).json()["status"] == "pending"
    assert _approve(client, b, {"scope": "once"}).status_code == 200   # once needs no slot


def test_an_expired_allow_is_not_served(client, on, device, monkeypatch):
    rid = _ask(client).json()["request_id"]
    _approve(client, rid, {"scope": "value", "days": 30})
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 31 * 86400)
    assert client.get(ALLOWS, headers=DEV).json()["allows"] == []


# ── hashing ──────────────────────────────────────────────────────────

def test_hash_reference_vector():
    from core import redaction_exceptions as rx
    salt = "ab" * 32
    want = hashlib.sha256(bytes.fromhex(salt) + b"email-mask" + b"\x00" + b"ana@votal.ai").hexdigest()
    assert rx.value_hash(salt, "email-mask", "  ana@votal.ai ") == want
    decomposed = unicodedata.normalize("NFD", "José@x.io")
    assert rx.value_hash(salt, "r", decomposed) == rx.value_hash(salt, "r", "José@x.io")
    assert rx.value_hash(salt, "r", "Ana@x.io") != rx.value_hash(salt, "r", "ana@x.io")
    assert rx.value_hash(salt, "a", "v") != rx.value_hash(salt, "b", "v")


def test_salt_is_stable_and_per_tenant():
    from core import redaction_exceptions as rx
    assert rx.salt("t1") == rx.salt("t1") and len(rx.salt("t1")) == 64
    assert rx.salt("t1") != rx.salt("t2")


def test_salt_set_if_absent_on_redis():
    """Two first callers agree: the second set (nx) loses and both read the first."""
    from unittest.mock import patch
    from core import redaction_exceptions as rx

    class R:
        def __init__(self):
            self.d = {}

        def get(self, k):
            return self.d.get(k)

        def set(self, k, v, nx=False):
            if nx and k in self.d:
                return None
            self.d[k] = v
            return True

    r = R()
    r.d["redact_allow_salt:t"] = "cd" * 32
    with patch.object(rx, "_r", lambda: r):
        assert rx.salt("t") == "cd" * 32


def test_previews_hide_the_value():
    from core import redaction_exceptions as rx
    assert rx.preview("ana@votal.ai") == "a***@votal.ai"
    assert rx.preview("sk-live-12345678") == "sk-***78"
    assert rx.preview("abc") == "***"


# ── device paths ─────────────────────────────────────────────────────

def test_device_paths_allow_asking_and_fetching_only():
    from core.dlp.devices import path_allowed
    assert path_allowed("POST", "/v1/shield/exceptions/redaction")
    assert path_allowed("GET", "/v1/shield/exceptions/redaction-allows")
    assert not path_allowed("POST", "/v1/shield/exceptions/redaction-allows")
    assert not path_allowed("GET", "/v1/shield/exceptions/redaction")
    assert not path_allowed("DELETE", "/v1/tenant/me/exceptions/allow-rules/rxa_" + "a" * 16)
