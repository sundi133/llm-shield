#!/usr/bin/env python3
"""Smoke test the GitHub discovery source against a real organisation.

Run from a Shield checkout (repo root):
    python scripts/github_discovery_smoke.py <org> <app client id> <path to .pem> [<app slug to treat as AI>]

No Redis, no portal: an in-memory store and a throwaway vault key. Prints the
connection test, the poll result, and what landed in the AI inventory.
"""
import base64, json, os, sys

os.environ.update(SECRET_VAULT_ENABLED="true", SECRET_VAULT_KEY_PROVIDER="software",
                  SECRET_VAULT_KEK=base64.b64encode(os.urandom(32)).decode())
for k in ("REDIS_URL", "UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN"):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import storage.tenant_store as ts  # noqa: E402
ts._get_redis = lambda: None
from core.discovery import catalog as cat, idp, idp_sources as src, inventory as inv  # noqa: E402
from storage import vault_store  # noqa: E402

org, client_id, pem_path = sys.argv[1:4]
slug = sys.argv[4] if len(sys.argv) > 4 else ""
T = "smoke-tenant"
pem = open(pem_path).read()
if slug:   # make one installed app count as an AI app, to see it end to end
    ts.kv_set(f"discovery_catalog:{T}", cat.validate_custom(
        [{"id": "smoke-ai", "name": f"Smoke: {slug}", "kind": "app", "idp_app_ids": [f"github:{slug}"]}]))

rec = src.validate_new({"idp": "github", "source_id": "github-smoke", "client_id": client_id,
                        "github_org": org}, [])
try:
    print("connection test:", idp.test_connection(T, rec, pem))
except idp.IdpError as e:
    sys.exit(f"connection test failed: {e.code}: {e.detail}")
src.put_source(T, rec)
vault_store.create_vault_entry(T, rec["secret_ref"], pem, [src.credential_binding(rec)])
print("poll:", json.dumps(idp.poll_source(T, "github-smoke"), indent=1))
for e in inv.all_entries(T):
    eid = e.get("entry_id") or e.get("id")
    print("inventory:", eid, e.get("name"))
    for g in inv.grants(T, eid):
        print("   ", g["app_id"], g["repositories"], g["scopes"], "writes" if g["writes"] else "read-only")
