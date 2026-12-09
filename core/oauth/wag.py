"""Workload Authorization Grant (WAG): an agent platform's signed statement that
names one agent, exchanged at /oauth/token for a Shield access token.

Standard: IETF draft-carleton-workload-authz-grant-02 and the MCP ext-auth
"workload identity federation" extension. Every name the draft could still
change (typ, grant profile, claim names) lives in this module.

    POST /oauth/token
      grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
      assertion=<WAG, a JWT with typ oauth-wag+jwt>
      resource=<the tenant's MCP gateway URL>

The platform must be registered by a tenant admin (storage/wip_store.py). The
tenant comes from that registration only; keys come from that registration
only, never from the assertion. Off unless SHIELD_WAG_ENABLED=on.

Admin/OAuth plane. Not on the guard path: this runs once per token, and the
token it returns is an ordinary Shield access token at the gateway.

Spec: docs/specs/workload-authz-grant.md (§4.1, task 1)
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import socket
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import jwt as pyjwt

logger = logging.getLogger("votal.oauth.wag")

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:wag"
WAG_TYP = "oauth-wag+jwt"

ALGORITHMS = ("ES256", "ES384", "RS256", "PS256", "EdDSA")
# Header members that carry a key or a key location. A WAG is verified only
# with the registration's keys, so an assertion naming its own key is refused.
_KEY_HEADERS = ("jku", "x5u", "jwk", "x5c")

MAX_ASSERTION_BYTES = 16 * 1024
MAX_ID_LEN = 256
MAX_NICKNAME = 64
SKEW_SECONDS = 60
MAX_TOKEN_TTL = 600
DEFAULT_SCOPE = "mcp"

_KEYS_TTL = 3600            # refetch a platform's keys after an hour
_STALE_KEYS_MAX = 24 * 3600 # keep using cached keys this long if a fetch fails
_FORCED_REFRESH_EVERY = 60  # an unknown kid refetches at most once a minute per URL
_MAX_FETCH_BYTES = 256 * 1024


def enabled() -> bool:
    return os.environ.get("SHIELD_WAG_ENABLED", "").strip().lower() in ("1", "on", "true", "yes")


def replay_check_enabled() -> bool:
    return os.environ.get("SHIELD_WAG_JTI_REPLAY", "on").strip().lower() not in (
        "0", "off", "false", "no")


@dataclass
class WAGError(Exception):
    error: str
    description: str
    status: int = 400

    def body(self) -> dict:
        return {"error": self.error, "error_description": self.description}


def _grant_error(description: str) -> WAGError:
    return WAGError("invalid_grant", description)


# ── platform keys ────────────────────────────────────────────────────────

# url -> {"jwks": dict, "fetched_at": float, "forced_at": float}
_key_cache: dict[str, dict] = {}


def _resolves_private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return True
    return False


async def _http_get_json(url: str) -> dict:
    """GET a small JSON document from a platform. https only, and not to a
    private address unless SHIELD_WAG_ALLOW_PRIVATE_JWKS=on."""
    import httpx
    from core.oauth.tls_trust import httpx_verify
    from storage.wip_store import allow_private

    p = urlparse(url)
    if p.scheme != "https" and not (p.scheme == "http" and allow_private()):
        raise ValueError("platform URLs must be https")
    if not allow_private() and await asyncio.to_thread(_resolves_private, p.hostname or ""):
        raise ValueError("platform URL resolves to a private address")
    async with httpx.AsyncClient(timeout=10.0, verify=httpx_verify(),
                                 follow_redirects=False) as client:
        async with client.stream("GET", url, headers={"Accept": "application/json"}) as resp:
            resp.raise_for_status()
            chunks, size = [], 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > _MAX_FETCH_BYTES:
                    raise ValueError("platform document is too large")
                chunks.append(chunk)
    doc = json.loads(b"".join(chunks))
    if not isinstance(doc, dict):
        raise ValueError("platform document is not a JSON object")
    return doc


async def _cached_fetch(url: str, *, force: bool = False) -> dict:
    """A cached JSON document. Keyed by URL, not issuer: two tenants may register
    one issuer with different key sources."""
    now = time.time()
    entry = _key_cache.get(url)
    if entry and not force and now - entry["fetched_at"] < _KEYS_TTL:
        return entry["jwks"]
    if entry and force and now - entry.get("forced_at", 0) < _FORCED_REFRESH_EVERY:
        return entry["jwks"]
    try:
        doc = await _http_get_json(url)
    except Exception as exc:
        if entry and now - entry["fetched_at"] < _STALE_KEYS_MAX:
            logger.warning("wag: refetch of %s failed (%s); using cached copy", url, exc)
            return entry["jwks"]
        raise
    _key_cache[url] = {"jwks": doc, "fetched_at": now,
                       "forced_at": now if force else (entry or {}).get("forced_at", 0)}
    return doc


async def _discover_jwks_uri(issuer: str, *, force: bool = False) -> str:
    """The jwks_uri from the issuer's own metadata, whose `issuer` must match."""
    last: Exception = ValueError("no metadata")
    for path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
        try:
            meta = await _cached_fetch(issuer.rstrip("/") + path, force=force)
        except Exception as exc:       # noqa: BLE001
            last = exc
            continue
        if meta.get("issuer") != issuer:
            raise _grant_error("the platform's metadata names a different issuer "
                               "than the registration; ask a Shield admin to check it")
        uri = meta.get("jwks_uri")
        if isinstance(uri, str) and uri:
            return uri
        last = ValueError("metadata has no jwks_uri")
    raise last


async def _platform_jwks(wip: dict, *, force: bool = False) -> dict:
    keys = wip.get("keys") or {}
    mode = keys.get("mode")
    if mode == "jwks":
        return keys.get("jwks") or {"keys": []}
    if mode == "jwks_uri":
        uri = keys.get("jwks_uri", "")
    elif mode == "discovery":
        uri = await _discover_jwks_uri(wip["issuer"], force=force)
    else:
        raise _grant_error("the platform registration has no usable keys")
    return await _cached_fetch(uri, force=force)


def _select_keys(jwks: dict, kid: Optional[str]) -> list:
    out = []
    for k in (jwks.get("keys") or [])[:50]:
        if not isinstance(k, dict):
            continue
        if kid is not None and k.get("kid") != kid:
            continue
        if k.get("use") not in (None, "sig"):
            continue
        try:
            out.append(pyjwt.PyJWK(k))
        except Exception:       # noqa: BLE001  unsupported or malformed key
            continue
    return out


async def _verify_signature(assertion: str, wip: dict, header: dict) -> dict:
    kid = header.get("kid")
    alg = header["alg"]
    for attempt in (False, True):
        if attempt and wip.get("keys", {}).get("mode") == "jwks":
            break                          # inline keys: nothing to refetch
        try:
            jwks = await _platform_jwks(wip, force=attempt)
        except WAGError:
            raise
        except Exception as exc:           # noqa: BLE001
            logger.info("wag: keys for platform %s unavailable: %s", wip.get("id"), exc)
            raise _grant_error("could not fetch the platform's signing keys; try again "
                               "or ask a Shield admin to check the registration")
        candidates = _select_keys(jwks, kid)
        if not candidates and kid is None:
            break
        for key in candidates:
            try:
                return pyjwt.decode(
                    assertion, key.key, algorithms=[alg],
                    options={"verify_aud": False, "verify_exp": False,
                             "verify_iat": False, "verify_nbf": False})
            except Exception:      # noqa: BLE001  bad signature, or key/alg mismatch
                continue
        if candidates:
            break                          # a known kid that does not verify: no refetch
    raise _grant_error("the assertion's signature does not verify with the platform's keys")


# ── matching ─────────────────────────────────────────────────────────────


def match_platform(sel: "_Selector") -> dict:
    """The one active registration this assertion belongs to (draft §6.2)."""
    from storage.wip_store import STATUS_ACTIVE, candidates_for_issuer

    iss = sel.iss
    if not iss:
        raise _grant_error("the assertion has no issuer")
    try:
        candidates = candidates_for_issuer(iss)
    except Exception as exc:       # noqa: BLE001  store down: fail closed
        logger.warning("wag: platform registry unavailable: %s", exc)
        raise WAGError("temporarily_unavailable",
                       "Shield cannot check this assertion right now; try again", 503)
    matches = []
    for wip in candidates:
        if wip.get("status") != STATUS_ACTIVE:
            continue
        tc = wip.get("tenant_claim")
        if tc and sel.claim(tc["name"]) != tc["value"]:
            continue
        matches.append(wip)
    if not matches:
        raise _grant_error("platform not trusted: ask a Shield admin to register this "
                           "agent platform's issuer under Agent platforms")
    if len(matches) > 1:
        logger.warning("wag: issuer matches %d registrations (%s); add a tenant claim",
                       len(matches), ", ".join(f"{w['tenant_id']}/{w['id']}" for w in matches))
        raise _grant_error("ambiguous platform registration: ask a Shield admin to set a "
                           "tenant claim on this platform")
    return matches[0]


# ── the grant ────────────────────────────────────────────────────────────


def _audiences() -> tuple[str, ...]:
    from core.mcp.resource import issuer_url
    base = issuer_url()
    return (base, base + "/oauth/token") if base else ()


def _check_claims(claims: dict, wip: dict, now: int) -> None:
    accepted = _audiences()
    aud = claims.get("aud")
    auds = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
    if not any(isinstance(a, str) and a in accepted for a in auds):
        raise _grant_error("the assertion is for a different authorization server (aud)")
    for name in ("sub", "jti"):
        v = claims.get(name)
        if not isinstance(v, str) or not v or len(v) > MAX_ID_LEN:
            raise _grant_error(f"the assertion needs a {name} of at most {MAX_ID_LEN} characters")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool) \
            or not isinstance(iat, (int, float)) or isinstance(iat, bool):
        raise _grant_error("the assertion needs numeric exp and iat")
    if exp <= now - SKEW_SECONDS:
        raise _grant_error("the assertion has expired")
    if iat > now + SKEW_SECONDS:
        raise _grant_error("the assertion was issued in the future")
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and nbf > now + SKEW_SECONDS:
        raise _grant_error("the assertion is not valid yet")
    if exp - iat > int(wip.get("max_assertion_ttl") or 3600):
        raise _grant_error("the assertion lives longer than this platform allows")


def _check_resource(resource: str, wip: dict) -> None:
    from core.mcp.resource import parse_resource
    if not resource:
        raise WAGError("invalid_target", "resource is required: name the MCP gateway URL")
    parsed = parse_resource(resource)
    if not parsed or parsed[0] != wip["tenant_id"]:
        raise WAGError("invalid_target",
                       "resource must be one of this organization's gateway URLs")
    allowed = wip.get("allowed_resources") or []
    if allowed and resource not in allowed:
        raise WAGError("invalid_target", "this platform's agents may not use that resource")


def _granted_scope(claims: dict, wip: dict) -> str:
    requested = claims.get("scope", DEFAULT_SCOPE)
    if not isinstance(requested, str):
        raise WAGError("invalid_scope", "scope must be a space-separated string")
    allowed = set(wip.get("allowed_scopes") or [])
    granted = [s for s in dict.fromkeys(requested.split()) if s in allowed]
    if not granted:
        raise WAGError("invalid_scope", "none of the requested scopes is allowed for this platform")
    return " ".join(granted)


@dataclass(frozen=True)
class _Selector:
    """What an assertion says about who signed it, read BEFORE the signature
    is checked, only to choose the registration whose keys then check it
    (draft §6.2; RFC 7523 picks the issuer's keys the same way). It holds the
    issuer and the string claims a tenant claim can name, nothing else: every
    claim the grant relies on (sub, aud, exp, iat, jti, scope, roles) comes
    from the decode in _verify_signature, which pins alg to ALGORITHMS."""
    iss: str
    strings: tuple = ()

    def claim(self, name: str) -> Optional[str]:
        return dict(self.strings).get(name)


def _b64url_json(segment: str):
    import base64
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _parse(assertion: str) -> tuple[dict, _Selector]:
    """The JOSE header and the selector of a compact JWS, without trusting
    either: the header is checked by _check_header, the selector only picks
    keys."""
    try:
        head, payload, sig = assertion.split(".")
        header, body = _b64url_json(head), _b64url_json(payload)
    except Exception:       # noqa: BLE001  not three base64url JSON segments
        raise _grant_error("the assertion is not a valid JWT")
    if not isinstance(header, dict) or not isinstance(body, dict) or not sig:
        raise _grant_error("the assertion is not a valid JWT")
    iss = body.get("iss")
    strings = tuple(sorted((k, v) for k, v in body.items()
                           if isinstance(k, str) and isinstance(v, str) and k != "iss"))
    return header, _Selector(iss if isinstance(iss, str) else "", strings)


def _check_header(header: dict) -> None:
    if header.get("typ") != WAG_TYP:
        raise _grant_error(f"the assertion's typ must be {WAG_TYP}")
    if header.get("alg") not in ALGORITHMS:
        raise _grant_error("the assertion's signing algorithm is not accepted")
    if any(h in header for h in _KEY_HEADERS):
        raise _grant_error("the assertion may not carry its own key or key location")
    if "crit" in header:
        raise _grant_error("the assertion uses critical header extensions Shield does not support")


async def validate(assertion: str, resource: str, *, now: Optional[int] = None,
                   consume: bool = True) -> dict:
    """Check a WAG and return what a token needs. Raises WAGError.

    consume=False runs every check except the one-time jti marker (the
    registration's "test an assertion" button, task 3).
    """
    if not _audiences():
        logger.warning("wag: SHIELD_OAUTH_ISSUER_URL is not set; every WAG is refused")
        raise _grant_error("server issuer not configured: a Shield admin must set "
                           "SHIELD_OAUTH_ISSUER_URL")
    if not isinstance(assertion, str) or not assertion:
        raise WAGError("invalid_request", "assertion is required")
    if len(assertion.encode()) > MAX_ASSERTION_BYTES:
        raise WAGError("invalid_request", "assertion is too large")
    now = int(time.time()) if now is None else now

    header, sel = _parse(assertion)
    _check_header(header)
    wip = match_platform(sel)
    claims = await _verify_signature(assertion, wip, header)
    tc = wip.get("tenant_claim")
    if claims.get("iss") != wip["issuer"] or (tc and claims.get(tc["name"]) != tc["value"]):
        raise _grant_error("the assertion's issuer changed under its signature")
    _check_claims(claims, wip, now)
    _check_resource(resource, wip)
    scope = _granted_scope(claims, wip)

    if consume and replay_check_enabled():
        from storage.wip_store import claim_jti
        try:
            first = claim_jti(wip["tenant_id"], wip["id"], claims["jti"],
                              int(claims["exp"]) - now + SKEW_SECONDS)
        except Exception as exc:       # noqa: BLE001  fail closed
            logger.warning("wag: replay store unavailable: %s", exc)
            raise WAGError("temporarily_unavailable",
                           "Shield cannot check this assertion right now; try again", 503)
        if not first:
            raise _grant_error("assertion already used: ask the platform for a new one")

    nickname = claims.get("nickname")
    return {
        "wip": wip,
        "sub": claims["sub"],
        "scope": scope,
        "resource": resource,
        "exp": int(claims["exp"]),
        "nickname": nickname[:MAX_NICKNAME] if isinstance(nickname, str) else "",
        "claims": claims,
    }


async def check_assertion(wip: dict, assertion: str, resource: str = "") -> dict:
    """Run the grant's checks for one registration and report each, for the
    admin's "test an assertion" button. Uses only this registration (so it
    reveals nothing about other tenants), and never consumes the jti, creates
    an agent or issues a token."""
    from storage.wip_store import jti_seen
    checks: list[dict] = []

    def add(name: str, ok: bool, detail: str = "") -> bool:
        checks.append({"check": name, "ok": ok, "detail": detail})
        return ok

    def done() -> dict:
        return {"ok": all(c["ok"] for c in checks), "checks": checks}

    if not add("server issuer", bool(_audiences()),
               _audiences()[0] if _audiences() else "SHIELD_OAUTH_ISSUER_URL is not set"):
        return done()
    if not isinstance(assertion, str) or not assertion or \
            len(assertion.encode()) > MAX_ASSERTION_BYTES:
        add("format", False, "assertion is missing or larger than 16 KiB")
        return done()
    try:
        header, sel = _parse(assertion)
        add("format", True, "a JWT")
        _check_header(header)
        add("header", True, f"typ {header.get('typ')}, alg {header.get('alg')}")
    except WAGError as e:
        add("header" if checks and checks[-1]["check"] == "format" else "format",
            False, e.description)
        return done()
    if not add("issuer", sel.iss == wip["issuer"],
               f"assertion iss {sel.iss[:200]!r}, registration {wip['issuer']!r}"):
        return done()
    tc = wip.get("tenant_claim")
    if tc and not add("tenant claim", sel.claim(tc["name"]) == tc["value"],
                      f"{tc['name']} must be {tc['value']!r}"):
        return done()
    try:
        claims = await _verify_signature(assertion, wip, header)
        add("signature", True, f"verified with kid {header.get('kid') or '(none)'}")
    except WAGError as e:
        add("signature", False, e.description)
        return done()
    try:
        _check_claims(claims, wip, int(time.time()))
        add("claims", True, f"sub {str(claims.get('sub'))[:100]!r}, expires {claims.get('exp')}")
    except WAGError as e:
        add("claims", False, e.description)
    if resource:
        try:
            _check_resource(resource, wip)
            add("resource", True, resource)
        except WAGError as e:
            add("resource", False, e.description)
    try:
        add("scope", True, f"granted {_granted_scope(claims, wip)!r}")
    except WAGError as e:
        add("scope", False, e.description)
    jti = claims.get("jti")
    if isinstance(jti, str) and jti:
        used = jti_seen(wip["tenant_id"], wip["id"], jti)
        add("not used yet", not used, "already used" if used else "unused")
    return done()


def agent_roles(wip: dict, claims: dict) -> list[str]:
    """The registration's default roles, plus any role the platform asserts in
    its role claim that the registration allows. Never more than that."""
    roles = list(wip.get("default_roles") or [])
    claim = wip.get("role_claim") or ""
    if claim:
        asserted = claims.get(claim)
        if isinstance(asserted, str):
            asserted = asserted.split()
        allowed = set(wip.get("allowed_roles") or [])
        for r in asserted if isinstance(asserted, list) else []:
            if isinstance(r, str) and r in allowed and r not in roles:
                roles.append(r)
    return roles


def _agent_principal(v: dict) -> dict:
    """Find or create the workload_agent principal for this grant (§3.2) and
    refuse an agent that is suspended, awaiting approval, or over the cap."""
    from storage.principal_store import (AgentLimitReached, STATUS_ACTIVE,
                                         upsert_workload_agent)
    wip = v["wip"]
    try:
        doc, created = upsert_workload_agent(
            wip["tenant_id"], wip_id=wip["id"], issuer=wip["issuer"], sub=v["sub"],
            nickname=v["nickname"], roles=agent_roles(wip, v["claims"]),
            pending=wip.get("new_agents") == "pending",
            max_agents=int(wip.get("max_agents") or 0))
    except AgentLimitReached:
        raise _grant_error("agent limit reached for this platform: ask a Shield admin "
                           "to raise it or remove unused agents")
    except Exception as exc:       # noqa: BLE001  store down: fail closed
        logger.warning("wag: agent store unavailable: %s", exc)
        raise WAGError("temporarily_unavailable",
                       "Shield cannot check this agent right now; try again", 503)
    if created:
        logger.info("wag: new agent %s for platform %s/%s (%s)", doc["id"],
                    wip["tenant_id"], wip["id"], doc["status"])
    if doc.get("status") != STATUS_ACTIVE:
        if doc.get("pending_approval"):
            raise _grant_error("agent is awaiting approval: ask a Shield admin to approve "
                               "it under People")
        raise _grant_error("agent is suspended or removed: ask a Shield admin")
    return doc


async def exchange(assertion: str, resource: str) -> dict:
    """Validate a WAG, find or create the agent's principal, and mint an access
    token that names it. At the gateway the token resolves to a verified
    workload_agent caller with the agent's roles."""
    from core.oauth.authz_server import _principal_claims, issue_access_token

    v = await validate(assertion, resource)
    wip = v["wip"]
    agent = _agent_principal(v)
    now = int(time.time())
    ttl = max(1, min(MAX_TOKEN_TTL, v["exp"] - now))
    principal = {"id": agent["id"], "type": agent["type"], "email": "",
                 "roles": agent.get("roles") or [], "issuer": wip["issuer"]}
    token = issue_access_token(
        client_id=f"wag:{wip['id']}",
        scope=v["scope"],
        tenant_id=wip["tenant_id"],
        user_sub=agent["id"],
        ttl_seconds=ttl,
        audience=v["resource"],
        extra_claims={**_principal_claims(principal), "wip": wip["id"],
                      "wag_sub": v["sub"], "nickname": v["nickname"]},
    )
    logger.info("wag grant ok tenant=%s wip=%s agent=%s",
                wip["tenant_id"], wip["id"], agent["id"])
    return {"access_token": token, "token_type": "Bearer", "expires_in": ttl,
            "scope": v["scope"]}


async def remove_platform(tenant_id: str, wip_id: str) -> dict:
    """Delete a registration and deprovision every agent it created (kept for
    the audit trail). The admin API (task 3) calls this."""
    from core.principal_lifecycle import change_status
    from storage.principal_store import STATUS_DEPROVISIONED, list_workload_agents
    from storage.wip_store import delete_wip
    n = 0
    for doc in list_workload_agents(tenant_id, wip_id):
        if doc.get("status") != STATUS_DEPROVISIONED:
            await change_status(tenant_id, doc["id"], STATUS_DEPROVISIONED)
            n += 1
    return {"deleted": delete_wip(tenant_id, wip_id), "agents_deprovisioned": n}


def clear_cache_for_tests() -> None:
    _key_cache.clear()
