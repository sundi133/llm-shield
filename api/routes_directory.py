"""The tenant's directory (docs/specs/directory-ad-sync.md, section 4).

  GET    /v1/tenant/me/directory/status          sync state and counts
  GET    /v1/tenant/me/directory/users           search (q, department) or list
  GET    /v1/tenant/me/directory/users/{id}      one user, with groups
  GET    /v1/tenant/me/directory/departments     departments and their user counts
  POST   /v1/tenant/me/directory/import          a CSV export of AD (registry write)

Mounted on both planes, like the other /v1/tenant/me routers. Off the hot path:
nothing here runs on /guardrails/*, cap/mint or tools/call. Writes go through
the registry write gate.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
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
    return {"tenant_id": tenant_id, "source": (src or {}).get("kind"), **meta}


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


@router.get("/departments")
async def departments(request: Request):
    tenant_id = get_tenant_from_request(request)
    _on()
    return {"tenant_id": tenant_id, "departments": await run_in_threadpool(st.departments, tenant_id)}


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
        return out
    got = await run_in_threadpool(load)
    if not got:
        raise HTTPException(status_code=404, detail="no such user")
    return {"tenant_id": tenant_id, "user": got}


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
