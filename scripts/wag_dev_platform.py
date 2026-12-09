#!/usr/bin/env python3
"""A stand-in agent platform (WIP) for trying the Workload Authorization Grant
locally. Development only: it keeps an EC private key in a local folder.

    python scripts/wag_dev_platform.py serve --port 8790
        serves the public key at http://localhost:8790/.well-known/jwks.json

    python scripts/wag_dev_platform.py register --tenant acme
        registers this platform for a tenant, straight into Shield's store
        (same REDIS_URL / UPSTASH_* env as Shield; needs
        SHIELD_WAG_ALLOW_PRIVATE_JWKS=on for the http://localhost issuer).
        Task 3 adds the admin API that replaces this.

    python scripts/wag_dev_platform.py mint --sub agent-001 --aud http://localhost:8001
        prints a WAG. --ttl, --scope, --nickname, --typ, --bad-sig, --tenant-claim
        make the variants the spec's manual checks need.

Spec: docs/specs/workload-authz-grant.md (§9.1)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

KID = "dev-1"
TYP = "oauth-wag+jwt"


def _key_path(folder: str) -> Path:
    return Path(folder).expanduser() / "wag-dev-platform-key.pem"


def _load_key(folder: str) -> ec.EllipticCurvePrivateKey:
    path = _key_path(folder)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        os.chmod(path, 0o600)
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def _jwks(key: ec.EllipticCurvePrivateKey) -> dict:
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid=KID, use="sig", alg="ES256")
    return {"keys": [jwk]}


def serve(args) -> None:
    body = json.dumps(_jwks(_load_key(args.key_dir))).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/.well-known/jwks.json":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    print(f"issuer  {args.issuer}\njwks    http://localhost:{args.port}/.well-known/jwks.json")
    HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


def register(args) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from storage.wip_store import create_wip
    doc = create_wip(
        args.tenant, name="dev platform", issuer=args.issuer,
        keys={"mode": "jwks_uri",
              "jwks_uri": f"http://localhost:{args.port}/.well-known/jwks.json"},
        tenant_claim=({"name": "tenant", "value": args.tenant_claim}
                      if args.tenant_claim else None),
        allowed_scopes=["mcp"], created_by="wag_dev_platform")
    print(json.dumps(doc, indent=2))


def mint(args) -> None:
    key = _load_key(args.key_dir)
    now = int(time.time())
    claims = {"iss": args.issuer, "sub": args.sub, "aud": args.aud,
              "iat": now, "exp": now + args.ttl, "jti": uuid.uuid4().hex,
              "scope": args.scope}
    if args.nickname:
        claims["nickname"] = args.nickname
    if args.tenant_claim:
        claims["tenant"] = args.tenant_claim
    signer = ec.generate_private_key(ec.SECP256R1()) if args.bad_sig else key
    print(jwt.encode(claims, signer, algorithm="ES256",
                     headers={"typ": args.typ, "kid": KID}))


def main() -> None:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--key-dir", default="~/.shield-wag-dev")
    common.add_argument("--port", type=int, default=8790)
    common.add_argument("--issuer", default=None, help="default http://localhost:<port>")
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", parents=[common])
    r = sub.add_parser("register", parents=[common])
    r.add_argument("--tenant", required=True)
    r.add_argument("--tenant-claim", default="")
    m = sub.add_parser("mint", parents=[common])
    m.add_argument("--sub", required=True)
    m.add_argument("--aud", required=True, help="Shield's SHIELD_OAUTH_ISSUER_URL")
    m.add_argument("--scope", default="mcp")
    m.add_argument("--ttl", type=int, default=300)
    m.add_argument("--nickname", default="")
    m.add_argument("--typ", default=TYP)
    m.add_argument("--tenant-claim", default="")
    m.add_argument("--bad-sig", action="store_true", help="sign with a throwaway key")
    args = ap.parse_args()
    args.issuer = args.issuer or f"http://localhost:{args.port}"
    {"serve": serve, "register": register, "mint": mint}[args.cmd](args)


if __name__ == "__main__":
    main()
