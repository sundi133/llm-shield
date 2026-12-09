"""Authorization-server metadata advertises the WAG grant only when it is on.
docs/specs/workload-authz-grant.md §4.2.
"""

from __future__ import annotations

from core.oauth.authz_server import build_server_metadata

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
PROFILE = "urn:ietf:params:oauth:grant-profile:wag"

# The document as it was before this change; flag off must reproduce it exactly.
_BEFORE = {
    "issuer": "https://as.example.com",
    "authorization_endpoint": "https://as.example.com/oauth/authorize",
    "token_endpoint": "https://as.example.com/oauth/token",
    "jwks_uri": "https://as.example.com/oauth/jwks",
    "registration_endpoint": "https://as.example.com/oauth/register",
    "revocation_endpoint": "https://as.example.com/oauth/revoke",
    "scopes_supported": ["shield", "guardrails", "agent"],
    "response_types_supported": ["code"],
    "grant_types_supported": [
        "authorization_code", "refresh_token", "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    ],
    "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
    "code_challenge_methods_supported": ["S256"],
    "service_documentation": "https://as.example.com/docs",
}


def test_flag_off_metadata_is_unchanged(monkeypatch):
    monkeypatch.delenv("SHIELD_WAG_ENABLED", raising=False)
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", "https://as.example.com")
    assert build_server_metadata("https://as.example.com") == _BEFORE


def test_flag_on_advertises_grant_and_profile(monkeypatch):
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    monkeypatch.setenv("SHIELD_OAUTH_ISSUER_URL", "https://as.example.com")
    meta = build_server_metadata("https://as.example.com")
    assert meta["grant_types_supported"] == _BEFORE["grant_types_supported"] + [JWT_BEARER]
    assert meta["authorization_grant_profiles_supported"] == [PROFILE]
    # repeated calls do not keep appending
    assert build_server_metadata("https://as.example.com")["grant_types_supported"].count(JWT_BEARER) == 1


def test_well_known_route(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from api.routes_oauth import router
    monkeypatch.setenv("SHIELD_WAG_ENABLED", "on")
    app = FastAPI()
    app.include_router(router)
    meta = TestClient(app).get("/.well-known/oauth-authorization-server").json()
    assert PROFILE in meta["authorization_grant_profiles_supported"]
