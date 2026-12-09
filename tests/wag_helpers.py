"""Shared helpers for the Workload Authorization Grant tests: a fake agent
platform that signs WAGs with a local key, and a patched key fetch (no network).

Spec: docs/specs/workload-authz-grant.md (§8)
"""

from __future__ import annotations

import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

ISSUER = "https://wip.example.com"
JWKS_URI = "https://wip.example.com/jwks.json"
SHIELD = "https://shield.example.com"
GATEWAY = "https://gw.example.com"
TYP = "oauth-wag+jwt"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"


def resource(tenant: str = "acme", route: str = "tools") -> str:
    return f"{GATEWAY}/gateway/t/{tenant}/{route}/mcp"


def _new_key(alg: str):
    if alg in ("ES256",):
        return ec.generate_private_key(ec.SECP256R1()), jwt.algorithms.ECAlgorithm
    if alg in ("ES384",):
        return ec.generate_private_key(ec.SECP384R1()), jwt.algorithms.ECAlgorithm
    if alg in ("RS256", "PS256"):
        return (rsa.generate_private_key(public_exponent=65537, key_size=2048),
                jwt.algorithms.RSAAlgorithm)
    if alg == "EdDSA":
        return ed25519.Ed25519PrivateKey.generate(), jwt.algorithms.OKPAlgorithm
    raise ValueError(alg)


class Platform:
    """A stand-in agent platform: one signing key, publishes its JWKS."""

    def __init__(self, issuer: str = ISSUER, alg: str = "ES256", kid: str = "k1"):
        self.issuer, self.alg, self.kid = issuer, alg, kid
        self.key, self._algo = _new_key(alg)

    def jwk(self) -> dict:
        import json
        j = json.loads(self._algo.to_jwk(self.key.public_key()))
        j.update(kid=self.kid, use="sig")
        return j

    def jwks(self) -> dict:
        return {"keys": [self.jwk()]}

    def wag(self, *, header: dict | None = None, drop: tuple = (), key=None,
            alg: str | None = None, **claims) -> str:
        now = int(time.time())
        body = {"iss": self.issuer, "sub": "agent-001", "aud": SHIELD,
                "iat": now, "exp": now + 300, "jti": uuid.uuid4().hex, "scope": "mcp"}
        body.update(claims)
        for name in drop:
            body.pop(name, None)
        h = {"typ": TYP, "kid": self.kid}
        h.update(header or {})
        return jwt.encode(body, key or self.key, algorithm=alg or self.alg, headers=h)


class FakeFetch:
    """Replaces core.oauth.wag._http_get_json: serves documents by URL."""

    def __init__(self):
        self.docs: dict[str, dict] = {}
        self.calls: list[str] = []
        self.fail = False

    async def __call__(self, url: str) -> dict:
        self.calls.append(url)
        if self.fail or url not in self.docs:
            raise OSError(f"fetch failed: {url}")
        return self.docs[url]


def register(tenant: str = "acme", platform: Platform | None = None, **over) -> dict:
    from storage.wip_store import create_wip
    kw = {"name": "test platform", "issuer": (platform.issuer if platform else ISSUER),
          "keys": {"mode": "jwks_uri", "jwks_uri": JWKS_URI}}
    kw.update(over)
    return create_wip(tenant, **kw)
