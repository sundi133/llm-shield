"""Laptops running the DLP agent. Spec: docs/specs/device-dlp-agent.md §5.2, §6.

  POST   /v1/devices/enroll                                   data plane, enrollment token
  POST   /v1/devices/heartbeat                                data plane, device key
  POST   /v1/devices/ca                                       data plane, device key: CSR -> 7-day CA
  GET    /v1/devices/fleet-assignment                         data plane, device key: its fleet, signed
  GET    /v1/tenant/me/devices/root-ca[.mobileconfig]         both planes: the tenant root, MDM profile
  POST   /v1/tenant/me/devices/root-ca/reissue                both planes: cover new AI hosts
  GET    /v1/tenant/me/devices/rollout-kits                   both planes: kits, never a token
  POST   /v1/tenant/me/devices/rollout-kits                   both planes: a kit (zip), token minted
  DELETE /v1/tenant/me/devices/rollout-kits/{kit_id}          both planes: revoke its token
  GET, PUT, DELETE /v1/tenant/me/devices/inventory            both planes: opt-in serial allow list
  GET    /v1/tenant/me/devices                                both planes, fleet view
  GET    /v1/tenant/me/devices/by-user?q=                     both planes: laptops by recent user
                                                              (docs/specs/device-user-identity.md)
  DELETE /v1/tenant/me/devices/{device_id}                    both planes, revoke
  PATCH  /v1/tenant/me/devices/{device_id}                    both planes: {fleet}, move it
  POST   /v1/tenant/me/devices/move                           both planes: {device_ids, fleet}
                                                              (docs/specs/device-fleet-reassign.md)
  POST   /v1/tenant/me/devices/enrollment-tokens              both planes
  GET    /v1/tenant/me/devices/enrollment-tokens              both planes
  DELETE /v1/tenant/me/devices/enrollment-tokens/{token_id}   both planes

Off the hot path: nothing here runs on /guardrails/*, cap/mint or tools/call.
Token and revoke operations go through the registry write gate, like every
other change to what the tenant's agents may do.
"""

from __future__ import annotations

from fastapi import APIRouter, Body, Header, HTTPException, Request, Response

from core.auth import get_tenant_from_request, require_registry_write
from core.dlp import devices as dv
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/devices", tags=["devices"])
tenant_router = APIRouter(prefix="/v1/tenant/me/devices", tags=["devices"])


def _audit(request: Request, action: str, tenant_id: str, actor: str, metadata: dict) -> None:
    try:
        log_admin_action(action=action, actor=actor, tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata=metadata)
    except Exception:
        pass


def _actor(request: Request, tenant_id: str) -> str:
    try:
        from core.auth import portal_principal
        principal = portal_principal(request)
    except Exception:
        principal = None
    if principal:
        return f"user:{principal.get('email') or principal.get('sub') or '?'}"
    return f"tenant:{tenant_id}"


def _http(e: dv.DeviceError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=str(e))


def _enabled() -> None:
    if not dv.enabled():
        raise HTTPException(status_code=404, detail="the device agent is turned off on this "
                                                    "Shield (SHIELD_DEVICE_AGENT)")


# ── the agent's own calls (data plane) ───────────────────────────────


async def _enrollment_alert(request: Request, alert: dict) -> None:
    """A refused enrollment (over a live device, or from a laptop missing from the
    company inventory): a high-severity event in the tenant's decision audit and
    telemetry, and an admin audit record."""
    from core.runtime_policy import events as rt_events
    tenant_id = alert["tenant_id"]
    why = alert.get("why", "live_serial")
    reason = {"live_serial": "an enrollment claimed the serial of a device that is still "
                             "reporting",
              "not_in_inventory": "an enrollment came from a laptop that is not in the "
                                  "company inventory"}.get(why, why)
    detail = {"verdict": "block", "event": "enrollment_refused", "reason": reason,
              **{k: str(v)[:200] for k, v in alert.items() if k != "tenant_id"}}
    try:
        ev = rt_events.normalize({"source": "custom", "kind": "dlp", "decision": "deny",
                                  "severity": "high", "agent_id": alert.get("device_id", ""),
                                  "agent_instance_id": alert.get("device_id", ""),
                                  "detail": detail})
        await rt_events.ingest(tenant_id, [ev],
                               source_ip=request.client.host if request.client else "")
    except Exception:
        pass
    _audit(request, f"device_enrollment_refused_{why}", tenant_id, "device:unenrolled",
           {k: v for k, v in alert.items() if k != "tenant_id"})


@router.post("/enroll")
async def enroll_device(request: Request, body: dict = Body(...),
                        x_enrollment_token: str = Header("", alias="X-Enrollment-Token")):
    """Exchange an enrollment token (from MDM) for this device's own key."""
    _enabled()
    try:
        out = dv.enroll(x_enrollment_token, body)
    except dv.DeviceError as e:
        if e.alert:
            await _enrollment_alert(request, e.alert)
        raise _http(e)
    _audit(request, "device_enrolled", out["tenant_id"], f"device:{out['device_id']}",
           {"device_id": out["device_id"], "fleet": out["fleet"],
            "hostname": body.get("hostname", "")[:255]})
    return out


@router.post("/heartbeat", status_code=204)
async def device_heartbeat(request: Request, body: dict = Body(...)):
    try:
        caller = dv.caller_device(request)
        if caller is None:
            raise dv.DeviceError("heartbeats come from a device key", status=403)
        tenant_id, device_id, record = caller
        seen = dv.heartbeat(tenant_id, device_id, body, record)
    except dv.DeviceError as e:
        raise _http(e)
    if seen and seen.get("_alerts"):
        # Agent health alerts (docs/specs/device-block-and-stop-alerts.md),
        # delivered without holding the heartbeat's response.
        import asyncio
        from core.dlp import device_alerts
        asyncio.get_running_loop().create_task(
            device_alerts.deliver(tenant_id, device_alerts.EVENT_HEALTH, seen["_alerts"]))
    if isinstance(body.get("domains_seen"), list) and body["domains_seen"]:
        # Unknown AI discovery (docs/specs/unknown-ai-sites.md): recorded in a
        # worker thread, never awaited; a failure loses this hour's report only.
        import asyncio
        asyncio.get_running_loop().run_in_executor(
            None, _domains_seen, tenant_id, device_id, body["domains_seen"])
    events = _ai_inventory(tenant_id, device_id, record, body.get("ai_inventory"))
    if events:
        try:
            from core.discovery import notify
            await notify.dispatch(tenant_id, events)
        except Exception:
            pass
    # The fleet the portal has this device in (docs/specs/device-fleet-reassign.md
    # §4.2). A hint only: the agent acts on the signed assignment, never on this.
    return Response(status_code=204, headers={"X-Votal-Fleet": str(record.get("fleet") or "")})


@router.get("/fleet-assignment")
async def fleet_assignment(request: Request):
    """This device's fleet, signed with the bundle key the laptop pinned at
    install, for its own device id (docs/specs/device-fleet-reassign.md §4.3)."""
    try:
        caller = dv.caller_device(request)
        if caller is None:
            raise dv.DeviceError("a fleet assignment is for a device key", status=403)
    except dv.DeviceError as e:
        raise _http(e)
    tenant_id, device_id, record = caller
    signed = dv.signed_assignment(tenant_id, device_id, record)
    if signed is None:
        raise HTTPException(status_code=503, detail="bundle signing is not configured on this "
                                                    "Shield (SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY)")
    return signed


def _ai_inventory(tenant_id: str, device_id: str, record, observations) -> list:
    """The device agent's AI inventory (docs/specs/ai-discovery.md, task 2),
    attributed to this enrolled device. Never fails the heartbeat. Returns the
    inventory events it raised."""
    if not isinstance(observations, list) or not observations:
        return []
    try:
        from core.discovery import inventory
        name = str((record or {}).get("hostname") or device_id)[:120]
        subject = {"type": "device", "id": name}
        obs = [{**o, "subject": subject} for o in observations[:inventory.OBS_MAX] if isinstance(o, dict)]
        return inventory.record(tenant_id, "device_agent", obs)["events"]
    except Exception:
        import logging
        logging.getLogger("votal.discovery").warning("device %s: AI inventory not recorded", device_id,
                                                     exc_info=True)
        return []


def _domains_seen(tenant_id: str, device_id: str, seen: list) -> dict:
    """Domains a laptop in observe mode saw that are not catalog AI hosts."""
    try:
        from core.discovery import unknown_ai
        return unknown_ai.record(tenant_id, "device_agent", seen, device_id=device_id)
    except Exception:
        import logging
        logging.getLogger("votal.discovery").warning("device %s: domains_seen not recorded", device_id,
                                                     exc_info=True)
        return {}


def _policy_hosts(tenant_id: str) -> list:
    from core.dlp import device_store
    from core.dlp.device_policy import effective_ai_hosts
    return effective_ai_hosts(device_store.get_policy(tenant_id))


@router.post("/ca")
async def device_intermediate_ca(request: Request, body: dict = Body(...)):
    """{csr_pem} -> this laptop's intermediate CA for 7 days, and the tenant root.
    Spec §3.1, task 6 amendment: the root is trusted through MDM, the laptop's
    key never leaves it, and a revoked laptop gets no renewal."""
    from core.dlp import device_ca
    try:
        caller = dv.caller_device(request)
        if caller is None:
            raise dv.DeviceError("a device CA is issued to a device key", status=403)
    except dv.DeviceError as e:
        raise _http(e)
    tenant_id, device_id, record = caller
    try:
        out = device_ca.issue_intermediate(tenant_id, device_id, str(body.get("csr_pem") or ""),
                                           _policy_hosts(tenant_id))
    except device_ca.DeviceCAError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    dv.note_ca(tenant_id, device_id, out["not_after"])
    return out


# ── the tenant's view (both planes) ──────────────────────────────────


def _root(tenant_id: str) -> dict:
    from core.dlp import device_ca
    try:
        return device_ca.get_root(tenant_id, _policy_hosts(tenant_id))
    except device_ca.DeviceCAError as e:
        raise HTTPException(status_code=e.status, detail=str(e))


@tenant_router.get("/root-ca")
async def tenant_root_ca(request: Request):
    """The tenant's device root: what the MDM profile trusts on Macs."""
    tenant_id = get_tenant_from_request(request)
    root = _root(tenant_id)
    return {"tenant_id": tenant_id, **{k: root[k] for k in (
        "pem", "hosts", "fingerprint_sha256", "issued_at", "not_after", "covers_policy",
        "missing_hosts")}}


@tenant_router.get("/root-ca.mobileconfig")
async def tenant_root_ca_profile(request: Request):
    from core.dlp import device_ca
    tenant_id = get_tenant_from_request(request)
    return Response(content=device_ca.mobileconfig(tenant_id, _root(tenant_id)),
                    media_type="application/x-apple-aspen-config",
                    headers={"Content-Disposition":
                             'attachment; filename="votal-device-agent-root.mobileconfig"'})


@tenant_router.post("/root-ca/reissue")
async def reissue_tenant_root_ca(request: Request):
    """A new root certificate (same key) covering the policy's current AI hosts.
    Upload the new profile to MDM; until then, new hosts are not inspected."""
    from core.dlp import device_ca
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "reissue the device root CA")
    try:
        rec = device_ca.issue_root(tenant_id, _policy_hosts(tenant_id))
    except device_ca.DeviceCAError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    _audit(request, "tenant_reissue_device_root_ca", tenant_id, _actor(request, tenant_id),
           {"fingerprint_sha256": rec["fingerprint_sha256"], "hosts": rec["hosts"]})
    return {"tenant_id": tenant_id, **rec}


# ── company inventory (docs/specs/device-rollout-kit.md, task 4) ────
# Declared before DELETE /{device_id}, which would otherwise take "inventory"
# for a device id.

INVENTORY_MAX_BYTES = 16 * 1024 * 1024


@tenant_router.get("/inventory")
async def get_inventory(request: Request):
    tenant_id = get_tenant_from_request(request)
    return {"tenant_id": tenant_id, **dv.inventory_status(tenant_id)}


@tenant_router.put("/inventory")
async def put_inventory(request: Request):
    """Body: the MDM's serial number export (CSV with a "Serial..." column, or
    one serial per line), or JSON. Replaces the inventory; once it is
    non-empty only those laptops can enroll. Serials are hashed on arrival."""
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "replace the device inventory")
    raw = await request.body()
    if len(raw) > INVENTORY_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"body over {INVENTORY_MAX_BYTES} bytes")
    try:
        serials, skipped = dv.parse_serials(raw, request.headers.get("content-type", ""))
        if not serials:
            raise dv.DeviceError("no serial numbers found; to stop restricting enrollment, "
                                 "DELETE the inventory instead")
        meta = dv.set_inventory(tenant_id, serials, actor=_actor(request, tenant_id))
    except dv.DeviceError as e:
        raise _http(e)
    _audit(request, "tenant_set_device_inventory", tenant_id, _actor(request, tenant_id),
           {"count": meta["count"], "skipped": skipped})
    return {"tenant_id": tenant_id, **meta, "skipped": skipped, "enforced": True}


@tenant_router.delete("/inventory")
async def delete_inventory(request: Request):
    """Stop restricting enrollment to the inventory."""
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "clear the device inventory")
    had = dv.clear_inventory(tenant_id)
    _audit(request, "tenant_clear_device_inventory", tenant_id, _actor(request, tenant_id),
           {"had_inventory": had})
    return {"tenant_id": tenant_id, "cleared": had, "enforced": False}


# ── rollout kits (docs/specs/device-rollout-kit.md, task 3) ─────────


def _kit_shield_url(request: Request) -> str:
    """The URL laptops use to reach this Shield's data plane.

    SHIELD_DEVICE_AGENT_SHIELD_URL when set. Otherwise this request's own URL,
    but only when this app mounts the enrollment route (the data plane) and
    the URL is https: a kit generated through the admin plane must not point
    laptops at a host that cannot enroll them.
    """
    import os
    env = os.environ.get("SHIELD_DEVICE_AGENT_SHIELD_URL", "").strip().rstrip("/")
    if env:
        return env
    # url_path_for, not a scan of app.routes: newer FastAPI (0.141+) keeps
    # included routers nested, so their paths are not in app.routes.
    try:
        request.app.url_path_for("enroll_device")
        serves_enroll = True
    except Exception:
        serves_enroll = False
    base = str(request.base_url).rstrip("/")
    if serves_enroll and base.startswith("https://"):
        return base
    raise HTTPException(status_code=503, detail="set SHIELD_DEVICE_AGENT_SHIELD_URL to the https "
                        "URL laptops use to reach this Shield's data plane")


@tenant_router.get("/rollout-kits")
async def list_rollout_kits(request: Request):
    from core.dlp import kits
    tenant_id = get_tenant_from_request(request)
    s = kits.settings()
    return {"tenant_id": tenant_id, "kits": kits.list_kits(tenant_id),
            "defaults": {"agent_version": s["agent_version"], "extension_ids": s["extension_ids"],
                         "extension_update_url": s["extension_update_url"],
                         "votal_extension_id": kits.rk.VOTAL_EXTENSION_ID,
                         "signed_release": bool(s["apple_team_id"]),
                         "mdms": list(kits.rk.MDMS),
                         "platforms": {m: list(p) for m, p in kits.rk.PLATFORMS.items()}}}


@tenant_router.post("/rollout-kits")
async def create_rollout_kit(request: Request, body: dict = Body(...)):
    """A rollout kit for one fleet and MDM, as a zip. It contains a new
    enrollment token, shown nowhere else: the kit is the only copy."""
    from core.dlp import kits
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "create a device rollout kit")
    actor = _actor(request, tenant_id)
    shield_url = _kit_shield_url(request)
    try:
        out = kits.create_kit(tenant_id, body, shield_url=shield_url, actor=actor)
    except kits.KitAPIError as e:
        raise HTTPException(status_code=e.status, detail={"message": str(e), "errors": e.errors}
                            if e.errors else str(e))
    rec = out["record"]
    if out["root_reissued"]:
        _audit(request, "tenant_reissue_device_root_ca", tenant_id, actor,
               {"fingerprint_sha256": rec["root_fingerprint_sha256"], "reason": "rollout kit",
                "kit_id": rec["kit_id"]})
    _audit(request, "tenant_create_rollout_kit", tenant_id, actor,
           {k: rec[k] for k in ("kit_id", "fleet", "mdm", "platforms", "token_id",
                                "expires_at", "uses", "include_proxy", "include_firefox",
                                "terminal_coverage")}
           | {k: rec[k] for k in ("vdi_pool", "vdi_persistent") if k in rec}
           | {"revoked_previous": out["revoked"]})
    name = f"votal-rollout-kit-{rec['fleet']}-{rec['mdm']}.zip"
    return Response(content=out["zip"], media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
        "X-Votal-Kit-Id": rec["kit_id"], "X-Votal-Root-Reissued": "1" if out["root_reissued"]
        else "0"})


@tenant_router.delete("/rollout-kits/{kit_id}")
async def revoke_rollout_kit(kit_id: str, request: Request):
    from core.dlp import kits
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "revoke a device rollout kit")
    rec = kits.revoke_kit(tenant_id, kit_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="rollout kit not found")
    _audit(request, "tenant_revoke_rollout_kit", tenant_id, _actor(request, tenant_id),
           {"kit_id": kit_id, "fleet": rec.get("fleet"), "token_id": rec.get("token_id")})
    return {"tenant_id": tenant_id, "kit_id": kit_id, "revoked": True}


_PAGE_PARAMS = ("limit", "cursor", "fleet", "state", "stale", "q", "capture", "pool")


@tenant_router.get("")
async def list_devices(request: Request):
    """Every device (no query: unchanged), or one page of them with a tenant-wide
    summary (limit=1..500, optional cursor, fleet, state, stale=true, q=hostname
    prefix). Spec: docs/specs/device-fleet-scale.md §4."""
    tenant_id = get_tenant_from_request(request)
    try:
        from core.dlp import device_store
        expected = device_store.get_policy(tenant_id)["model"].get("digest", "")
    except Exception:
        expected = ""
    params = request.query_params
    if "limit" not in params:
        if any(k in params for k in _PAGE_PARAMS):
            raise HTTPException(status_code=400,
                                detail="limit is required with cursor, fleet, state, stale or q")
        out = dv.list_devices(tenant_id, expected_digest=expected)
        _directory(tenant_id, out.get("devices") or [])
        return {"tenant_id": tenant_id, **out}
    from core.dlp import device_index
    try:
        out = device_index.page(tenant_id, **device_index.parse_page_params(params),
                                expected_digest=expected)
    except dv.DeviceError as e:
        raise _http(e)
    _directory(tenant_id, out.get("devices") or [])
    # VDI pools (docs/specs/vdi-multi-session.md §4), on the first page only:
    # the Devices page's pool cards. Absent for a tenant without pools.
    if not params.get("cursor"):
        pools = dv.pools_summary(tenant_id, expected)
        if pools:
            out["pools"] = pools
    return {"tenant_id": tenant_id, **out}


def _directory(tenant_id: str, rows: list) -> None:
    """Email and department from the tenant's directory on each row's users
    (docs/specs/directory-ad-sync.md). Nothing for a tenant without one."""
    try:
        from core.directory import enrich
        enrich.device_rows(tenant_id, rows)
    except Exception:       # noqa: BLE001 - an image without the module, or a store error
        pass


@tenant_router.get("/pools")
async def list_device_pools(request: Request):
    """VDI pools (docs/specs/vdi-multi-session.md §4): one line per pool with
    its member count and live members. Empty for a tenant without VDI."""
    tenant_id = get_tenant_from_request(request)
    try:
        from core.dlp import device_store
        expected = device_store.get_policy(tenant_id)["model"].get("digest", "")
    except Exception:
        expected = ""
    return {"tenant_id": tenant_id, "pools": dv.pools_summary(tenant_id, expected)}


@tenant_router.get("/by-user")
async def devices_by_user(request: Request, q: str = "", limit: int = 50):
    """Laptops whose recent users match `q` (the start of an account name,
    with or without its domain, or a UPN), most recently used first.
    Spec: docs/specs/device-user-identity.md §4."""
    tenant_id = get_tenant_from_request(request)
    try:
        from core.dlp import device_store
        expected = device_store.get_policy(tenant_id)["model"].get("digest", "")
    except Exception:
        expected = ""
    from core.dlp import device_index
    try:
        rows = device_index.by_user(tenant_id, q, limit, expected_digest=expected)
    except dv.DeviceError as e:
        raise _http(e)
    _directory(tenant_id, rows)
    return {"tenant_id": tenant_id, "q": q.strip().lower()[:device_index.Q_MAX], "devices": rows}


@tenant_router.post("/reindex")
async def reindex_devices(request: Request):
    """Rebuild this tenant's device indexes from the device records (after a
    suspected drift; the indexes otherwise refresh hourly on their own)."""
    from core.dlp import device_index
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "rebuild the device indexes")
    try:
        out = device_index.force_rebuild(tenant_id)
    except dv.DeviceError as e:
        raise _http(e)
    _audit(request, "tenant_reindex_devices", tenant_id, _actor(request, tenant_id), out)
    return {"tenant_id": tenant_id, **out}


@tenant_router.post("/enrollment-tokens")
async def create_enrollment_token(request: Request, body: dict = Body(...)):
    """{fleet, uses (default 50), expires_in_days (default 7)}. The token is
    shown once: put it in the MDM install profile."""
    tenant_id = get_tenant_from_request(request)
    _enabled()
    require_registry_write(request, tenant_id, "create a device enrollment token")
    actor = _actor(request, tenant_id)
    try:
        token, rec = dv.create_enrollment_token(
            tenant_id, body.get("fleet", ""), uses=body.get("uses", 50),
            expires_in_days=body.get("expires_in_days", 7), created_by=actor)
    except dv.DeviceError as e:
        raise _http(e)
    _audit(request, "tenant_create_device_enrollment_token", tenant_id, actor,
           {"fleet": rec["fleet"], "uses": rec["uses"], "token_id": rec["token_id"],
            "expires_at": rec["expires_at"]})
    return {"tenant_id": tenant_id, "enrollment_token": token, **rec,
            "note": "Shown once. Shield keeps only its hash."}


@tenant_router.get("/enrollment-tokens")
async def list_enrollment_tokens(request: Request):
    tenant_id = get_tenant_from_request(request)
    return {"tenant_id": tenant_id, "tokens": dv.list_enrollment_tokens(tenant_id)}


@tenant_router.delete("/enrollment-tokens/{token_id}")
async def revoke_enrollment_token(token_id: str, request: Request):
    """Stop a token enrolling more devices. Devices it already enrolled keep
    working; revoke them one by one."""
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "revoke a device enrollment token")
    if not dv.revoke_enrollment_token(tenant_id, token_id):
        raise HTTPException(status_code=404, detail="enrollment token not found")
    _audit(request, "tenant_revoke_device_enrollment_token", tenant_id,
           _actor(request, tenant_id), {"token_id": token_id})
    return {"tenant_id": tenant_id, "token_id": token_id, "revoked": True}


# ── moving devices between fleets (docs/specs/device-fleet-reassign.md) ──

MOVE_MAX = 500


def _move_one(request: Request, tenant_id: str, device_id: str, fleet: str, actor: str) -> dict:
    out = dv.move(tenant_id, device_id, fleet, actor)
    rec = out["record"]
    if out["changed"]:
        _audit(request, "tenant_move_device", tenant_id, actor,
               {"device_id": device_id, "hostname": rec.get("hostname", ""),
                "from": out["previous_fleet"], "to": fleet})
    return {"device_id": device_id, "fleet": rec.get("fleet"),
            "previous_fleet": out["previous_fleet"], "changed": out["changed"],
            "fleet_state": "moving" if out["changed"] else "applied"}


@tenant_router.post("/move")
async def move_devices(request: Request, body: dict = Body(...)):
    """Move up to MOVE_MAX devices to one fleet. Each is moved exactly as the
    PATCH would; a device that cannot be moved is listed with the reason."""
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "move devices to another fleet")
    ids, fleet = body.get("device_ids"), body.get("fleet")
    if not isinstance(ids, list) or not 1 <= len(ids) <= MOVE_MAX \
            or not all(isinstance(i, str) for i in ids):
        raise HTTPException(status_code=400, detail=f"device_ids: 1 to {MOVE_MAX} device ids")
    from core.dlp.device_policy import valid_fleet
    if not isinstance(fleet, str) or not valid_fleet(fleet):
        raise HTTPException(status_code=400,
                            detail="fleet: lowercase letters, digits, . _ - (1-64 characters)")
    actor = _actor(request, tenant_id)
    moved, skipped = [], []
    for did in dict.fromkeys(ids):
        try:
            moved.append(_move_one(request, tenant_id, did, fleet, actor))
        except dv.DeviceError as e:
            why = str(e).split(":", 1)[0] if str(e).startswith(("agent_too_old", "busy")) else str(e)
            skipped.append({"device_id": did, "why": why, "message": str(e), "status": e.status})
    return {"tenant_id": tenant_id, "fleet": fleet, "moved": moved, "skipped": skipped}


@tenant_router.patch("/{device_id}")
async def move_device(device_id: str, request: Request, body: dict = Body(...)):
    """{fleet}: put this device in another fleet. The laptop enforces the new
    fleet's signed bundle after its next heartbeat; nothing is reinstalled."""
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "move a device to another fleet")
    extra = set(body) - {"fleet"}
    if extra:
        raise HTTPException(status_code=400, detail=f"unknown field(s): {', '.join(sorted(extra))}")
    try:
        return {"tenant_id": tenant_id,
                **_move_one(request, tenant_id, device_id, body.get("fleet"),
                            _actor(request, tenant_id))}
    except dv.DeviceError as e:
        raise _http(e)


@tenant_router.delete("/{device_id}")
async def revoke_device(device_id: str, request: Request):
    """The device key stops working at once on every endpoint a device can reach."""
    tenant_id = get_tenant_from_request(request)
    require_registry_write(request, tenant_id, "revoke a device")
    removed = dv.revoke(tenant_id, device_id)
    if removed is None:
        raise HTTPException(status_code=404, detail="device not found")
    _audit(request, "tenant_revoke_device", tenant_id, _actor(request, tenant_id),
           {"device_id": device_id, "fleet": removed.get("fleet"),
            "hostname": removed.get("hostname")})
    return {"tenant_id": tenant_id, "device_id": device_id, "revoked": True}
