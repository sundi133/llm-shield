"""Device keys may ask for exceptions (docs/specs/prompt-exception-always.md, task 3).

The device agent screens desktop apps' prompts with Shield. A person whose
prompt it blocked can now ask for an exception; the identity is the device,
from its verified key, never from a header.
"""
from unittest.mock import patch

import pytest

from tests.test_prompt_exceptions import (  # noqa: F401  (fixtures)
    ASK, BAD, KEY, PROMPT, REVIEW, SETTINGS, TENANT, app, client, enabled)

DEVICE_KEY = "vdk_" + "d" * 43
DEV = {"x-api-key": DEVICE_KEY, "x-shield-destination": "chatgpt.com"}


@pytest.fixture(autouse=True)
def _fresh_rules(monkeypatch):
    from core import prompt_exception_rules as pxr
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    pxr._mem_h.clear()
    pxr.reset_caches()
    yield
    pxr._mem_h.clear()
    pxr.reset_caches()


@pytest.fixture
def device(monkeypatch):
    """A live device key: dev_1 on LAPTOP-9. `device.revoked = True` revokes it."""
    from core.dlp import devices as dv

    class D:
        revoked = False

    def caller(request):
        from core.auth import _extract_api_key
        key = _extract_api_key(request)
        if not dv.is_device_key(key):
            return None
        if D.revoked:
            raise dv.DeviceError("device key revoked or unknown; enroll again", status=401)
        return TENANT, "dev_1", {"hostname": "LAPTOP-9", "fleet": "sales"}

    monkeypatch.setattr(dv, "caller_device", caller)
    monkeypatch.setattr(dv, "caller_device_cached", lambda request, now=None: caller(request))
    return D


def _ask(client, headers=DEV, prompt=PROMPT):
    return client.post(ASK, json={"prompt": prompt, "destination": "chatgpt.com",
                                  "reason": "Customer asked for it"}, headers=headers)


def test_device_paths_allow_asking_and_polling_only():
    from core.dlp.devices import path_allowed
    assert path_allowed("POST", "/v1/shield/exceptions")
    assert path_allowed("POST", "/v1/shield/exceptions/file")
    assert path_allowed("GET", f"/v1/shield/exceptions/pex_{'a' * 20}")
    assert not path_allowed("GET", "/v1/shield/exceptions/pex_zz")
    assert not path_allowed("GET", f"/v1/shield/exceptions/pex_{'a' * 20}/extra")
    assert not path_allowed("POST", f"/v1/shield/exceptions/pex_{'a' * 20}")
    for path in ("/v1/tenant/me/exceptions", f"/v1/tenant/me/exceptions/pex_{'a' * 20}/approve",
                 "/v1/tenant/me/exceptions/allow-rules", "/v1/shield/exceptions/settings"):
        for m in ("GET", "POST", "DELETE"):
            assert not path_allowed(m, path), (m, path)


def test_the_middleware_lets_a_device_key_ask_but_not_review(client, device):
    r = client.get(f"{REVIEW}", headers={"x-api-key": DEVICE_KEY})
    assert r.status_code == 403 and r.json()["error"] == "device_key_scope"
    assert "exception" in r.json()["detail"]


def test_a_device_asks_and_the_identity_comes_from_its_key(client, enabled, device):
    assert client.post("/guardrails/input", json={"message": PROMPT}, headers=DEV) \
        .json()["action"] == "block"
    # A header claiming to be someone else changes nothing.
    r = _ask(client, headers={**DEV, "x-agent-key": "boss@corp.com", "x-device-id": "dev_other"})
    assert r.status_code == 201, r.text
    rid = r.json()["request_id"]
    rec = client.get(f"{REVIEW}/{rid}", headers=KEY).json()
    assert rec["user_id"] == "device:dev_1" and rec["device_id"] == "dev_1"
    assert rec["device_name"] == "LAPTOP-9"
    # Only that device can read it.
    assert client.get(f"{ASK}/{rid}", headers=DEV).json()["status"] == "pending"
    assert client.get(f"{ASK}/{rid}", headers={**KEY, "x-agent-key": "device:dev_2"}).status_code == 404


def test_a_revoked_device_key_gets_401(client, enabled, device):
    rid = _ask(client).json()["request_id"]
    device.revoked = True
    assert _ask(client).status_code == 401
    assert client.get(f"{ASK}/{rid}", headers=DEV).status_code == 401


def test_approved_always_a_device_prompt_passes_every_time(client, enabled, device):
    rid = _ask(client).json()["request_id"]
    r = client.post(f"{REVIEW}/{rid}/approve",
                    json={"reason": "Ok for this laptop", "always": {"scope": "prompt"}},
                    headers=KEY)
    assert r.status_code == 200, r.text
    polled = client.get(f"{ASK}/{rid}", headers=DEV).json()
    assert polled["status"] == "approved" and polled["grant"]
    for _ in range(3):
        out = client.post("/guardrails/input", json={"message": PROMPT}, headers=DEV).json()
        assert out["action"] == "pass" and out["exception"]["scope"] == "prompt"
    # Another laptop with the same prompt is still blocked.
    device.revoked = False
    from core.dlp import devices as dv
    with patch.object(dv, "caller_device_cached",
                      lambda request, now=None: (TENANT, "dev_2", {"hostname": "OTHER"})):
        assert client.post("/guardrails/input", json={"message": PROMPT},
                           headers=DEV).json()["action"] == "block"


def test_a_one_time_grant_works_for_a_device(client, enabled, device):
    rid = _ask(client).json()["request_id"]
    client.post(f"{REVIEW}/{rid}/approve", json={}, headers=KEY)
    grant = client.get(f"{ASK}/{rid}", headers=DEV).json()["grant"]
    h = {**DEV, "x-shield-exception-grant": grant}
    assert client.post("/guardrails/input", json={"message": PROMPT}, headers=h).json()["action"] == "pass"
    assert client.post("/guardrails/input", json={"message": PROMPT}, headers=h).json()["action"] == "block"


def test_an_unresolvable_device_key_has_no_identity(client, enabled, device):
    from core import prompt_exceptions as pe
    from core.dlp import devices as dv

    from starlette.datastructures import Headers, QueryParams

    class R:
        headers = Headers({"x-api-key": DEVICE_KEY, "x-agent-key": "boss@corp.com"})
        query_params = QueryParams("")
        state = None
    with patch.object(dv, "caller_device_cached", side_effect=dv.DeviceError("gone", status=401)):
        assert pe.requester(R()) == ("", "")


def test_the_bundle_says_whether_requests_are_on(client, monkeypatch):
    from api import routes_device_dlp as rdd
    monkeypatch.setattr("api.routes_edge._build_bundle",
                        lambda t: {"rules": [], "blocklists": {}, "version": "v"})
    assert "exception_requests" not in rdd.bundle_policy(TENANT, "sales")
    client.put(SETTINGS, json={"enabled": True}, headers=KEY)
    assert rdd.bundle_policy(TENANT, "sales")["exception_requests"] is True
