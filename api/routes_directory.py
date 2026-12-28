"""The tenant's directory (docs/specs/directory-ad-sync.md, section 4).

  GET    /v1/tenant/me/directory/status          sync state and counts
  GET    /v1/tenant/me/directory/users           search (q, department) or list
  GET    /v1/tenant/me/directory/users/{id}      one user, with groups
  GET    /v1/tenant/me/directory/departments     departments and their user counts
  GET    /v1/tenant/me/directory/unmatched       laptop users the directory does not know
  POST   /v1/tenant/me/directory/import          a CSV export of AD (registry write)
  GET    /v1/tenant/me/directory/source          the Entra connection, never its secret
  PUT    /v1/tenant/me/directory/source          save it (registry write)
  POST   /v1/tenant/me/directory/source/test     try it: a token and one page each
  DELETE /v1/tenant/me/directory/source          remove it and the whole copy
  POST   /v1/tenant/me/directory/sync            sync on the admin plane's next tick

Mounted on both planes, like the other /v1/tenant/me routers. Off the hot path:
nothing here runs on /guardrails/*, cap/mint or tools/call. Writes go through
the registry write gate.
"""

from __future__ import annotations

import re
import time

from fastapi import APIRouter, Body, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from core.auth import get_tenant_from_request, require_registry_write
from core.directory import store as st
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/directory", tags=["directory"])


def _on() -> None:
    if not st.enabled():
        raise HTTPException(status_code=503, detail="the directory is turned off on this Shield "
                                                    "(SHIELD_DIRECTORY)")


def _http(e: st.DirectoryError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=str(e))


def _actor(request: Request, tenant_id: str) -> str:
    try:
        from core.auth import portal_principal
        principal = portal_principal(request)
    except Exception:
        principal = None
    if principal:
        return f"user:{principal.get('email') or principal.get('sub') or '?'}"
    return f"tenant:{tenant_id}"


def _audit(request: Request, action: str, tenant_id: str, metadata: dict) -> None:
    try:
        log_admin_action(action=action, actor=_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata=metadata)
    except Exception:
        pass


@router.get("/status")
async def status(request: Request):
    tenant_id = get_tenant_from_request(request)
    _on()
    src = await run_in_threadpool(st.get_source, tenant_id)
    meta = await run_in_threadpool(st.get_meta, tenant_id)
    meta.pop("resume", None)
    return {"tenant_id": tenant_id, "source": (src or {}).get("kind"),
            "enabled": bool(src and src.get("enabled", True)), **meta}


# ── the Entra connection ─────────────────────────────────────────────

_GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SECRET_MAX = 1024


def _public_source(t: str, src: dict | None) -> dict | None:
    if not src:
        return None
    out = {k: src[k] for k in ("kind", "entra_tenant", "client_id", "enabled", "interval_min",
                               "created_by", "created_at", "updated_by", "updated_at") if k in src}
    if src.get("kind") == "entra":
        out["has_secret"] = st.has_secret(t)
        from core.directory import graph as gr
        out["permissions"] = list(gr.PERMISSIONS)
    return out


def _validate(body: dict, existing: dict | None) -> tuple[dict, str]:
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="send a JSON object")
    kind = body.get("kind", "entra")
    if kind != "entra":
        raise HTTPException(status_code=400, detail='kind must be "entra" (a CSV is imported, '
                                                    'not connected)')
    prev = existing if existing and existing.get("kind") == "entra" else {}
    tenant = str(body.get("entra_tenant", prev.get("entra_tenant", ""))).strip().lower()
    if not (_GUID.match(tenant) or _DOMAIN.match(tenant)):
        raise HTTPException(status_code=400, detail="entra_tenant is the directory (tenant) ID, "
                                                    "a GUID, or a domain such as contoso.onmicrosoft.com")
    client = str(body.get("client_id", prev.get("client_id", ""))).strip().lower()
    if not _GUID.match(client):
        raise HTTPException(status_code=400, detail="client_id is the app registration's "
                                                    "Application (client) ID, a GUID")
    secret = body.get("client_secret")
    if secret is not None and (not isinstance(secret, str) or not secret.strip()
                               or len(secret) > SECRET_MAX):
        raise HTTPException(status_code=400, detail="client_secret must be a non-empty string")
    interval = body.get("interval_min", prev.get("interval_min", 15))
    if not isinstance(interval, int) or isinstance(interval, bool) or not (5 <= interval <= 60):
        raise HTTPException(status_code=400, detail="interval_min is 5 to 60")
    on = body.get("enabled", prev.get("enabled", True))
    if not isinstance(on, bool):
        raise HTTPException(status_code=400, detail="enabled is true or false")
    return ({"kind": "entra", "entra_tenant": tenant, "client_id": client, "enabled": on,
             "interval_min": interval}, (secret or "").strip())


@router.get("/source")
async def get_source(request: Request):
    tenant_id = get_tenant_from_request(request)
    _on()
    src = await run_in_threadpool(lambda: _public_source(tenant_id, st.get_source(tenant_id)))
    if not src:
        raise HTTPException(status_code=404, detail="no directory source")
    return {"tenant_id": tenant_id, "source": src}


@router.put("/source")
async def put_source(request: Request, body: dict = Body(...)):
    """Save the Entra connection. The secret is write-only: send it to set or
    replace it, leave it out to keep the saved one. Saving starts a full sync.
    Users a CSV import added are marked removed (one source owns the
    directory); they keep resolving for 30 days."""
    from core.directory import sync
    tenant_id = get_tenant_from_request(request)
    _on()
    require_registry_write(request, tenant_id, "connect the directory")
    existing = await run_in_threadpool(st.get_source, tenant_id)
    rec, secret = _validate(body, existing)
    if not secret and not await run_in_threadpool(st.has_secret, tenant_id):
        raise HTTPException(status_code=400, detail="client_secret is required the first time")
    actor = _actor(request, tenant_id)
    now = int(time.time())
    changed_target = not existing or existing.get("kind") != "entra" or \
        existing.get("entra_tenant") != rec["entra_tenant"]

    def save():
        if secret:
            st.set_secret(tenant_id, secret)
        if existing and existing.get("kind") == "csv":
            csv_ids = [u["id"] for u in st.hgetall(st.k_users(tenant_id)).values()
                       if u.get("src") == "csv" and not u.get("removed_at")]
            st.mark_removed(tenant_id, csv_ids)
        if changed_target:
            st.delete(st.k_cursor(tenant_id))
        prev = existing if existing and existing.get("kind") == "entra" else {}
        st.put_source(tenant_id, {**rec, "created_by": prev.get("created_by", actor),
                                  "created_at": prev.get("created_at", now),
                                  "updated_by": actor, "updated_at": now})
        sync.note_source(tenant_id, rec["enabled"])
        if rec["enabled"]:
            sync.request(tenant_id, full=changed_target)
        return _public_source(tenant_id, st.get_source(tenant_id))
    try:
        out = await run_in_threadpool(save)
    except ValueError as e:                  # the vault refused the secret
        raise HTTPException(status_code=400, detail=str(e))
    _audit(request, "tenant_directory_source_save", tenant_id,
           {"entra_tenant": rec["entra_tenant"], "client_id": rec["client_id"],
            "enabled": rec["enabled"], "secret_changed": bool(secret)})
    return {"tenant_id": tenant_id, "source": out}


@router.post("/source/test")
async def test_source(request: Request, body: dict = Body(default={})):
    """Try the connection: the saved one, or the values in the body (to test
    before saving). Reads one page of users and of groups."""
    from core.directory import graph as gr
    tenant_id = get_tenant_from_request(request)
    _on()
    require_registry_write(request, tenant_id, "test the directory connection")
    existing = await run_in_threadpool(st.get_source, tenant_id)
    rec, secret = _validate(body or {}, existing)
    secret = secret or await run_in_threadpool(st.get_secret, tenant_id)
    if not secret:
        raise HTTPException(status_code=400, detail="client_secret is required")

    def run():
        http = gr.Http()
        try:
            return {"ok": True, **gr.EntraSync(tenant_id, rec, secret, http).test()}
        except gr.GraphError as e:
            return {"ok": False, "error_code": e.code, "error_detail": e.detail}
        finally:
            http.close()
    res = await run_in_threadpool(run)
    _audit(request, "tenant_directory_source_test", tenant_id,
           {"ok": res["ok"], "error_code": res.get("error_code", "")})
    return {"tenant_id": tenant_id, **res}


@router.delete("/source")
async def delete_source(request: Request):
    """Remove the connection, its secret and the whole copy of the directory."""
    from core.directory import sync
    tenant_id = get_tenant_from_request(request)
    _on()
    require_registry_write(request, tenant_id, "remove the directory")

    def drop():
        had = bool(st.get_source(tenant_id) or st.get_meta(tenant_id))
        sync.note_source(tenant_id, False)
        st.delete_all(tenant_id)
        return had
    had = await run_in_threadpool(drop)
    _audit(request, "tenant_directory_delete", tenant_id, {"had_directory": had})
    return {"tenant_id": tenant_id, "deleted": had}


@router.post("/sync")
async def sync_now(request: Request, body: dict = Body(default={})):
    from core.directory import sync
    tenant_id = get_tenant_from_request(request)
    _on()
    require_registry_write(request, tenant_id, "sync the directory")
    src = await run_in_threadpool(st.get_source, tenant_id)
    if not src or src.get("kind") != "entra" or not src.get("enabled", True):
        raise HTTPException(status_code=409, detail="no enabled Entra connection to sync")
    full = bool((body or {}).get("full"))
    await run_in_threadpool(sync.request, tenant_id, full)
    _audit(request, "tenant_directory_sync", tenant_id, {"full": full})
    return {"tenant_id": tenant_id, "requested": True, "full": full, "within_s": sync.TICK_S}


@router.get("/users")
async def users(request: Request, q: str = "", department: str = "", include_disabled: bool = True,
                limit: int = 50, cursor: str = ""):
    tenant_id = get_tenant_from_request(request)
    _on()
    if len(q) > 128 or len(department) > 128 or len(cursor) > 600:
        raise HTTPException(status_code=400, detail="q, department or cursor too long")
    if not (1 <= limit <= 100):
        raise HTTPException(status_code=400, detail="limit is 1 to 100")
    rows, nxt = await run_in_threadpool(st.search, tenant_id, q, department, include_disabled,
                                        limit, cursor)
    return {"tenant_id": tenant_id, "users": rows, "next_cursor": nxt or None}


@router.get("/groups")
async def groups(request: Request, q: str = "", limit: int = 50):
    """Groups whose name contains `q` (case ignored), by name; for pickers."""
    tenant_id = get_tenant_from_request(request)
    _on()
    if len(q) > 128 or not (1 <= limit <= 200):
        raise HTTPException(status_code=400, detail="q too long or limit not 1 to 200")
    graph = await run_in_threadpool(st.group_graph, tenant_id)
    needle = q.strip().lower()
    rows = sorted(({"id": gid, "name": g.get("name") or gid, "members_n": g.get("members_n"),
                    "security": g.get("security")}
                   for gid, g in graph.items() if needle in (g.get("name") or gid).lower()),
                  key=lambda g: str(g["name"]).lower())
    return {"tenant_id": tenant_id, "groups": rows[:limit], "total": len(rows)}


@router.get("/departments")
async def departments(request: Request):
    tenant_id = get_tenant_from_request(request)
    _on()
    return {"tenant_id": tenant_id, "departments": await run_in_threadpool(st.departments, tenant_id)}


@router.get("/unmatched")
async def unmatched(request: Request, limit: int = 200):
    """Users laptops reported in the last 30 days (Record the signed-in user)
    that the directory has no match for: local Mac accounts, accounts not
    synced to Entra, or a directory not connected yet."""
    from core.directory import enrich
    tenant_id = get_tenant_from_request(request)
    _on()
    if not (1 <= limit <= 500):
        raise HTTPException(status_code=400, detail="limit is 1 to 500")
    rows = await run_in_threadpool(enrich.unmatched, tenant_id, limit)
    return {"tenant_id": tenant_id, "users": rows}


@router.get("/users/{user_id}")
async def user(request: Request, user_id: str):
    tenant_id = get_tenant_from_request(request)
    _on()
    if len(user_id) > 80:
        raise HTTPException(status_code=404, detail="no such user")

    def load():
        u = st.get_user(tenant_id, user_id)
        if not u:
            return None
        direct = u.get("groups") or []
        member_of = st.transitive(tenant_id, direct)
        names = st.group_graph(tenant_id)
        out = st.public_user(u)
        out["groups"] = [{"id": g, "name": (names.get(g) or {}).get("name", g)} for g in direct]
        out["member_of"] = [{"id": g, "name": (names.get(g) or {}).get("name", g)} for g in member_of]
        out["devices"] = _devices_of(tenant_id, u)
        return out
    got = await run_in_threadpool(load)
    if not got:
        raise HTTPException(status_code=404, detail="no such user")
    return {"tenant_id": tenant_id, "user": got}


def _devices_of(tenant_id: str, u: dict) -> list[dict]:
    """Laptops whose users of the last 30 days include this person (by any of
    their join keys), newest first. Uses 2a's by-user index on the SID, then
    the UPN and account name, and checks each hit's key. The SID comes first:
    it is what policies join on, and a directory UPN need not be the one the
    laptop reports (or a CSV row may carry only a SID)."""
    try:
        from core.dlp import device_index
        keys = {k.split(":", 1)[1] for k in st.join_keys(u) if k.startswith("sid:")}
        terms = [f"sid:{k}".lower() for k in sorted(keys)] + \
            [t for t in (u.get("upn"), u.get("sam")) if t]
        seen, out = set(), []
        for term in terms:
            for row in device_index.by_user(tenant_id, term, 20):
                m = row.get("matched_user") or {}
                ok = (m.get("key", "").startswith("sid:") and m["key"][4:] in keys) or \
                    (u.get("upn") and (m.get("upn") or "").lower() == u["upn"])
                if ok and row["device_id"] not in seen:
                    seen.add(row["device_id"])
                    out.append({"device_id": row["device_id"], "hostname": row.get("hostname"),
                                "last": m.get("last"), "key": m.get("key")})
        return sorted(out, key=lambda d: -int(d.get("last") or 0))[:20]
    except Exception:       # noqa: BLE001 - devices are context, never required
        return []


@router.post("/import")
async def import_csv(request: Request):
    """Body: the CSV itself (text/csv), or a multipart upload with one file.
    Replaces the previous CSV import. Refused while an Entra connection owns
    the directory."""
    from core.directory import csv_import
    tenant_id = get_tenant_from_request(request)
    _on()
    require_registry_write(request, tenant_id, "import the directory")
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        files = [v for v in form.values() if hasattr(v, "read")]
        if len(files) != 1:
            raise HTTPException(status_code=400, detail="send one CSV file")
        raw = await files[0].read(csv_import.MAX_BYTES + 1)
    else:
        raw = await request.body()
    if len(raw) > csv_import.MAX_BYTES:
        raise HTTPException(status_code=413, detail="file over 20 MB")
    actor = _actor(request, tenant_id)
    try:
        res = await run_in_threadpool(csv_import.import_csv, tenant_id, raw, actor)
    except st.DirectoryError as e:
        raise _http(e)
    _audit(request, "tenant_directory_import", tenant_id,
           {k: res[k] for k in ("added", "updated", "removed", "groups")})
    return {"tenant_id": tenant_id, **res}
