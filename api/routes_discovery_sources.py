"""Identity-provider sources for the AI inventory (admin plane).
Spec: docs/specs/discovery-idp-source.md, section 4.

  GET    /v1/tenant/me/discovery/sources                    the tenant's sources and their status
  POST   /v1/tenant/me/discovery/sources                    connect Okta or Entra (tests the credential first)
  PATCH  /v1/tenant/me/discovery/sources/{source_id}        enable, interval, sign-ins, new credential
  DELETE /v1/tenant/me/discovery/sources/{source_id}        disconnect (inventory data ages out in 90 days)
  POST   /v1/tenant/me/discovery/sources/{source_id}/poll   poll now (once a minute)
  GET    /v1/tenant/me/discovery/grants?entry_id=           what identity providers granted to one entry

The tenant always comes from the caller's key or portal session. Writes need
config-write rights. No route returns or logs a credential. Nothing here is on
the guard path.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from core.auth import get_tenant_from_request, require_config_write
from core.discovery import idp
from core.discovery import idp_sources as src
from core.discovery import inventory as inv

log = logging.getLogger("votal.discovery.idp")
router = APIRouter(prefix="/v1/tenant/me/discovery", tags=["discovery"])
CREDENTIAL_MAX = 8192
GRANTS_SHOWN = 200


class NewSource(BaseModel):
    idp: str = ""
    source_id: str = ""
    client_id: str = ""
    entra_tenant: str = ""
    org_url: str = ""
    key_id: str = ""
    github_org: str = ""        # GitHub only
    api_url: str = ""           # GitHub only: empty for api.github.com
    secret: str = ""            # Entra client secret
    private_key: str = ""       # Okta service app or GitHub App private key (PEM or JWK)
    poll_interval_s: Optional[int] = None
    signins: bool = True
    agents: bool = True


class SourcePatch(BaseModel):
    enabled: Optional[bool] = None
    poll_interval_s: Optional[int] = None
    signins: Optional[bool] = None
    agents: Optional[bool] = None
    secret: Optional[str] = None
    private_key: Optional[str] = None


def _actor(request: Request) -> str:
    who = getattr(request.state, "identity", None) or getattr(request.state, "admin_identity", None)
    return who[:200] if isinstance(who, str) else ""


def _vault_ready() -> bool:
    try:
        from core.secret_vault.keyprovider import get_key_provider, vault_enabled
        if not vault_enabled():
            return False
        get_key_provider()
        return True
    except Exception:
        return False


def _require_on() -> None:
    if not src.enabled():
        raise HTTPException(503, "identity-provider discovery is turned off on this server (SHIELD_DISCOVERY_IDP=off)")


def _credential(rec: dict, secret: Optional[str], private_key: Optional[str]) -> str:
    cred = (secret if rec["idp"] == "entra" else private_key) or ""
    cred = cred.strip()
    if not cred:
        raise HTTPException(400, "secret: the app's client secret" if rec["idp"] == "entra"
                            else "private_key: the GitHub App's private key (.pem)" if rec["idp"] == "github"
                            else "private_key: the service app's private key (PEM or JWK)")
    if len(cred.encode()) > CREDENTIAL_MAX:
        raise HTTPException(400, "the credential is too large")
    return cred


async def _test(tenant_id: str, rec: dict, cred: str) -> dict:
    try:
        return await asyncio.to_thread(idp.test_connection, tenant_id, rec, cred)
    except idp.IdpError as e:
        raise HTTPException(400, {"error": e.code, "detail": e.detail})


def _warning(rec: dict, tested: dict) -> str:
    writes = [s for s in tested.get("scopes") or [] if s.endswith((".manage", ":write", ":admin"))]
    if writes:
        return ("this credential can change the directory (" + ", ".join(sorted(writes))
                + "); discovery only needs read scopes")
    return ""


def _seal(tenant_id: str, rec: dict, cred: str) -> None:
    from storage import vault_store
    try:
        vault_store.create_vault_entry(tenant_id, rec["secret_ref"], cred, [src.credential_binding(rec)])
    except Exception:
        log.warning("idp discovery: could not seal the credential for %s/%s", tenant_id, rec["source_id"])
        raise HTTPException(503, "the secret vault could not store the credential")


@router.get("/sources")
async def list_sources(request: Request):
    tenant_id = get_tenant_from_request(request)
    rows = await asyncio.to_thread(src.list_sources, tenant_id)
    return {"enabled": src.enabled(), "vault_ready": _vault_ready(),
            "sources": [src.public(s) for s in rows], "max": src.SOURCES_MAX}


@router.post("/sources", status_code=201)
async def create_source(body: NewSource, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "connect an identity provider to the AI inventory")
    _require_on()
    if not _vault_ready():
        raise HTTPException(503, "the secret vault is not configured on this server "
                                 "(SECRET_VAULT_ENABLED and SECRET_VAULT_KEK)")
    existing = await asyncio.to_thread(src.list_sources, tenant_id)
    try:
        rec = src.validate_new(body.model_dump(), existing)
    except src.SourceError as e:
        raise HTTPException(e.status, str(e))
    cred = _credential(rec, body.secret, body.private_key)
    tested = await _test(tenant_id, rec, cred)
    now = int(time.time())
    rec.update(created_at=now, updated_at=now, created_by=_actor(request), warning=_warning(rec, tested))
    _seal(tenant_id, rec, cred)
    await asyncio.to_thread(src.put_source, tenant_id, rec)
    return src.public(rec)


@router.patch("/sources/{source_id}")
async def update_source(source_id: str, body: SourcePatch, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change an identity-provider source")
    rec = await asyncio.to_thread(src.get_source, tenant_id, source_id)
    if rec is None:
        raise HTTPException(404, "no such source")
    try:
        if body.poll_interval_s is not None:
            rec["poll_interval_s"] = src.interval(body.poll_interval_s)
    except src.SourceError as e:
        raise HTTPException(e.status, str(e))
    for k in ("enabled", "signins", "agents"):
        if getattr(body, k) is not None:
            rec[k] = bool(getattr(body, k))
    if body.secret is not None or body.private_key is not None:
        _require_on()
        cred = _credential(rec, body.secret, body.private_key)
        tested = await _test(tenant_id, rec, cred)
        rec["warning"] = _warning(rec, tested)
        _seal(tenant_id, rec, cred)
        rec["last_error"] = ""
    rec["updated_at"] = int(time.time())
    await asyncio.to_thread(src.put_source, tenant_id, rec)
    return src.public(rec)


@router.delete("/sources/{source_id}", status_code=204)
async def delete_source(source_id: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "disconnect an identity provider")
    rec = await asyncio.to_thread(src.get_source, tenant_id, source_id)
    if rec is None:
        raise HTTPException(404, "no such source")
    await asyncio.to_thread(src.delete_source, tenant_id, source_id)
    try:
        from storage import vault_store
        vault_store.delete_vault_entry(tenant_id, rec.get("secret_ref") or f"idp:{source_id}")
    except Exception:
        log.warning("idp discovery: could not delete the credential for %s/%s", tenant_id, source_id)
    return Response(status_code=204)


@router.post("/sources/{source_id}/poll", status_code=202)
async def poll_now(source_id: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "poll an identity provider")
    _require_on()
    rec = await asyncio.to_thread(src.get_source, tenant_id, source_id)
    if rec is None:
        raise HTTPException(404, "no such source")
    if not src.take_lock(f"{tenant_id}:{source_id}:manual:{int(time.time()) // 60}", 60):
        return JSONResponse({"detail": "this source was polled in the last minute"}, status_code=429)
    threading.Thread(target=idp.poll_source, args=(tenant_id, source_id), name="idp-poll-now",
                     daemon=True).start()
    return {"queued": True, "source_id": source_id}


@router.get("/grants")
async def entry_grants(request: Request, entry_id: str = ""):
    tenant_id = get_tenant_from_request(request)
    entry_id = entry_id[:300]
    if not entry_id or await asyncio.to_thread(inv.get, tenant_id, entry_id) is None:
        raise HTTPException(404, "no such entry")
    rows = await asyncio.to_thread(inv.grants, tenant_id, entry_id)
    return {"entry_id": entry_id, "grants": rows[:GRANTS_SHOWN], "total": len(rows)}
