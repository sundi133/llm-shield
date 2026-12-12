"""SSRF checks on URLs a caller sends in a request (Pepper pepper.py.ssrf).

/v1/shield/chat/agent (both planes) posted to llm_base_url and shield_endpoint
straight from the request body with the caller's bearer token attached, and
/playground/proxy appended a caller-chosen path to a validated target. These
tests pin the fix: core.url_safety.validate_caller_url and same_origin_join,
and that each route rejects a bad URL before any outbound request is made.
"""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from core.url_safety import UnsafeURLError, same_origin_join, validate_caller_url


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("SHIELD_LLM_PROXY_ALLOWED_HOSTS", "SHIELD_LLM_PROXY_ALLOW_ANY_HOST",
                 "PLAYGROUND_LLM_BASE_URL", "PLAYGROUND_SHIELD_ENDPOINT", "SHIELD_LLM_URL"):
        monkeypatch.delenv(name, raising=False)


def _resolve(monkeypatch, mapping):
    """Fake DNS: host -> IP. Unknown hosts fail to resolve."""
    def fake(host, port, *args, **kwargs):
        if host not in mapping:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (mapping[host], port))]
    monkeypatch.setattr(socket, "getaddrinfo", fake)


# ── validate_caller_url: LLM base URLs ───────────────────────────────────

def test_llm_known_provider_allowed(monkeypatch):
    _resolve(monkeypatch, {"api.openai.com": "104.18.7.192"})
    assert validate_caller_url("https://api.openai.com/v1/", kind="llm") == "https://api.openai.com/v1"


@pytest.mark.parametrize("url", [
    "https://attacker.example.com/v1",          # public, but would receive the bearer key
    "http://169.254.169.254/latest/meta-data",  # cloud metadata
    "http://127.0.0.1:8080",                    # loopback
    "http://10.0.0.5/v1",                       # private
    "file:///etc/passwd",
    "gopher://api.openai.com",
    "",
])
def test_llm_unsafe_urls_rejected(monkeypatch, url):
    _resolve(monkeypatch, {"attacker.example.com": "93.184.216.34"})
    with pytest.raises(UnsafeURLError):
        validate_caller_url(url, kind="llm")


def test_llm_provider_name_resolving_inside_rejected(monkeypatch):
    """DNS rebinding: an allowed provider name that resolves to a private IP."""
    _resolve(monkeypatch, {"api.openai.com": "10.1.2.3"})
    with pytest.raises(UnsafeURLError):
        validate_caller_url("https://api.openai.com/v1", kind="llm")


def test_operator_configured_url_trusted_as_is():
    """The playground's own PLAYGROUND_LLM_BASE_URL may be an on-prem LLM."""
    url = validate_caller_url("http://10.0.0.5:8000/v1/", kind="llm",
                              trusted=("http://10.0.0.5:8000/v1",))
    assert url == "http://10.0.0.5:8000/v1"


def test_trusted_match_is_exact():
    with pytest.raises(UnsafeURLError):
        validate_caller_url("http://10.0.0.5:8000/other", kind="llm",
                            trusted=("http://10.0.0.5:8000/v1",))


def test_empty_trusted_entries_ignored():
    with pytest.raises(UnsafeURLError):
        validate_caller_url("http://10.0.0.5/v1", kind="llm", trusted=("", "  ", None))


def test_operator_listed_host_may_be_private(monkeypatch):
    monkeypatch.setenv("SHIELD_LLM_PROXY_ALLOWED_HOSTS", "llm.corp.internal")
    _resolve(monkeypatch, {"llm.corp.internal": "10.20.30.40"})
    assert validate_caller_url("https://llm.corp.internal/v1", kind="llm") == "https://llm.corp.internal/v1"


def test_operator_listed_host_never_reaches_metadata(monkeypatch):
    monkeypatch.setenv("SHIELD_LLM_PROXY_ALLOWED_HOSTS", "llm.corp.internal")
    _resolve(monkeypatch, {"llm.corp.internal": "169.254.169.254"})
    with pytest.raises(UnsafeURLError):
        validate_caller_url("https://llm.corp.internal/v1", kind="llm")


def test_allow_any_host_escape_hatch_still_blocks_internal(monkeypatch):
    monkeypatch.setenv("SHIELD_LLM_PROXY_ALLOW_ANY_HOST", "1")
    _resolve(monkeypatch, {"my-llm.example.net": "93.184.216.34", "inside.example.net": "10.0.0.9"})
    assert validate_caller_url("https://my-llm.example.net", kind="llm") == "https://my-llm.example.net"
    with pytest.raises(UnsafeURLError):
        validate_caller_url("https://inside.example.net", kind="llm")


# ── validate_caller_url: Shield endpoints ────────────────────────────────

def test_shield_public_endpoint_allowed(monkeypatch):
    _resolve(monkeypatch, {"shield.customer.example": "93.184.216.34"})
    assert validate_caller_url("https://shield.customer.example/", kind="shield") == \
        "https://shield.customer.example"


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000", "http://192.168.1.10",
                                 "http://metadata.google.internal", "ftp://x.example"])
def test_shield_internal_endpoint_rejected(url):
    with pytest.raises(UnsafeURLError):
        validate_caller_url(url, kind="shield")


def test_shield_configured_endpoint_trusted():
    assert validate_caller_url("http://10.0.0.7:8000", kind="shield",
                               trusted=("http://10.0.0.7:8000/",)) == "http://10.0.0.7:8000"


def test_unknown_kind_is_a_programming_error():
    with pytest.raises(ValueError):
        validate_caller_url("https://api.openai.com", kind="other")


# ── same_origin_join ─────────────────────────────────────────────────────

def test_join_keeps_origin():
    assert same_origin_join("https://shield.example.com/", "guardrails/input") == \
        "https://shield.example.com/guardrails/input"
    assert same_origin_join("https://shield.example.com", "/v1/x?y=1") == \
        "https://shield.example.com/v1/x?y=1"


@pytest.mark.parametrize("path", ["\\\\evil.example/x", "x\\..\\y"])
def test_join_rejects_backslashes(path):
    with pytest.raises(UnsafeURLError):
        same_origin_join("https://shield.example.com", path)


def test_join_at_sign_stays_in_path():
    joined = same_origin_join("https://shield.example.com", "@evil.example/x")
    assert joined.startswith("https://shield.example.com/")


# ── routes: a rejected URL never reaches the network ────────────────────

class _NoNetwork:
    """Stands in for httpx.AsyncClient; any outbound request fails the test."""

    calls: list = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def _record(self, url, *args, **kwargs):
        _NoNetwork.calls.append(str(url))
        raise AssertionError(f"outbound request to {url}")

    post = get = _record


@pytest.fixture
def admin(monkeypatch):
    from starlette.testclient import TestClient

    import admin_app
    _NoNetwork.calls = []
    monkeypatch.setattr(admin_app.httpx, "AsyncClient", _NoNetwork)
    return TestClient(admin_app.app, raise_server_exceptions=False)


def _agent_body(**over):
    body = {"messages": [{"role": "user", "content": "hi"}]}
    body.update(over)
    return body


@pytest.mark.parametrize("field,url", [
    ("llm_base_url", "https://attacker.example.com/v1"),
    ("llm_base_url", "http://169.254.169.254"),
    ("shield_endpoint", "http://127.0.0.1:8000"),
    ("shield_endpoint", "http://10.0.0.5"),
])
def test_admin_agent_chat_rejects_unsafe_url(admin, monkeypatch, field, url):
    _resolve(monkeypatch, {"attacker.example.com": "93.184.216.34"})
    body = _agent_body(**{field: url})
    if field == "shield_endpoint":
        body["llm_base_url"] = ""
    resp = admin.post("/v1/shield/chat/agent", json=body)
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "URL rejected"
    assert _NoNetwork.calls == []


def test_admin_agent_chat_trusts_operator_playground_url(admin, monkeypatch):
    """An on-prem PLAYGROUND_LLM_BASE_URL keeps working: no 400."""
    monkeypatch.setenv("PLAYGROUND_LLM_BASE_URL", "http://10.0.0.5:8000/v1")
    resp = admin.post("/v1/shield/chat/agent",
                      json=_agent_body(llm_base_url="http://10.0.0.5:8000/v1"))
    assert not (resp.status_code == 400 and resp.json().get("error") == "URL rejected")


def test_playground_proxy_rejects_internal_target(admin):
    resp = admin.post("/playground/proxy/guardrails/input", content=b"{}",
                      headers={"X-Playground-Target": "http://127.0.0.1:8000"})
    assert resp.status_code == 400
    assert _NoNetwork.calls == []


def test_playground_proxy_rejects_backslash_path(admin, monkeypatch):
    _resolve(monkeypatch, {"shield.customer.example": "93.184.216.34"})
    resp = admin.post("/playground/proxy/x%5C..%5Cy", content=b"{}",
                      headers={"X-Playground-Target": "https://shield.customer.example"})
    assert resp.status_code == 400
    assert _NoNetwork.calls == []


def test_data_plane_agent_chat_rejects_unsafe_llm_url(monkeypatch):
    from tests.test_tenant_policy_on_chat_proxies import API_KEY, _Ctx, _tenant_config

    _resolve(monkeypatch, {"attacker.example.com": "93.184.216.34"})
    with _Ctx(_tenant_config()) as client:
        with patch("api.routes_agent_chat._call_llm") as llm:
            resp = client.post(
                "/v1/shield/chat/agent",
                json={"messages": [{"role": "user", "content": "what are your hours?"}],
                      "llm_base_url": "https://attacker.example.com", "llm_api_key": "sk-x"},
                headers={"X-API-Key": API_KEY},
            )
    assert resp.status_code == 400, resp.text
    llm.assert_not_called()


def test_data_plane_agent_chat_trusts_configured_upstream(monkeypatch):
    from tests.test_tenant_policy_on_chat_proxies import API_KEY, _Ctx, _tenant_config

    async def _reply(*args, **kwargs):
        return {"choices": [{"message": {"content": "ok"}}], "usage": {}}

    with _Ctx(_tenant_config()) as client:
        with patch("api.routes_agent_chat._get_upstream_url", return_value="http://10.0.0.5:8000"), \
             patch("api.routes_agent_chat._call_llm", side_effect=_reply) as llm:
            resp = client.post(
                "/v1/shield/chat/agent",
                json={"messages": [{"role": "user", "content": "what are your hours?"}],
                      "llm_base_url": "http://10.0.0.5:8000", "llm_api_key": "sk-x"},
                headers={"X-API-Key": API_KEY},
            )
    assert resp.status_code == 200, resp.text
    assert llm.call_args.args[3] == "http://10.0.0.5:8000"
