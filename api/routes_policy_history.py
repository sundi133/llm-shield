"""Policy version history: list, view, compare and restore (ADM-07).

Spec: docs/specs/policy-version-history.md. Off the hot path: nothing here runs
on /guardrails/*, cap/mint or tools/call.

  GET  /v1/tenant/me/policy-history                              documents with history
  GET  /v1/tenant/me/policy-history/{kind}/{name}                versions (no documents)
  GET  /v1/tenant/me/policy-history/{kind}/{name}/diff?from=&to= field differences
  GET  /v1/tenant/me/policy-history/{kind}/{name}/{v}            one version (secrets masked)
  POST /v1/tenant/me/policy-history/{kind}/{name}/{v}/restore    admin only, with a reason

Kinds: "guardrails" and "device_policy" (name "tenant", storage/policy_history.py)
and "runtime_profile" (name = profile name; its own history in
core/runtime_policy/store.py, adapted here). The tenant always comes from the
authenticated caller. A restore saves through the normal writer, so it is
validated, becomes a new version "restored from vN", is audited as
policy_restored and sends policy_changed.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Body, HTTPException, Query, Request

from core.auth import (audit_actor, get_tenant_from_request, require_config_write,
                       require_portal_admin, require_registry_write)
from storage import policy_history as ph
from storage.admin_audit import log_admin_action

router = APIRouter(prefix="/v1/tenant/me/policy-history", tags=["policy-history"])

KINDS = ("guardrails", "device_policy", "runtime_profile")
CURRENT = "current"


# ── documents: current value and versions, one shape for every kind ───────────

def _current(tenant_id: str, kind: str, name: str):
    if kind == "guardrails":
        from storage.tenant_store import get_tenant
        return ph.guardrail_doc(get_tenant(tenant_id))
    if kind == "device_policy":
        from core.dlp import device_store
        return device_store.get_policy(tenant_id)
    from core.runtime_policy import store as rt_store
    try:
        return rt_store.get_profile(tenant_id, name)
    except Exception:
        return None


def _runtime_entries(tenant_id: str, name: str) -> list[dict]:
    """Runtime profile history in this API's shape. Those entries carry no
    version number, so they are numbered oldest first as kept (the store keeps
    its newest 20, so a number can shift once older entries drop off; the
    restore's 409 check on the live hash still guards a stale view)."""
    from core.runtime_policy import store as rt_store
    hist = rt_store.history(tenant_id, name)
    n = len(hist)
    return [{"v": n - i, "at": e.get("at"), "actor": e.get("actor", ""),
             "reason": e.get("reason", ""), "restored_from": None,
             "sha256": ph.doc_hash(e.get("profile")), "doc": e.get("profile")}
            for i, e in enumerate(hist)]


def _entries(tenant_id: str, kind: str, name: str) -> list[dict]:
    if kind == "runtime_profile":
        return _runtime_entries(tenant_id, name)
    return ph.entries(tenant_id, kind, name)


def _check(kind: str, name: str) -> None:
    if kind not in KINDS:
        raise HTTPException(status_code=404, detail=f"unknown policy kind {kind!r}")
    if kind != "runtime_profile" and name != "tenant":
        raise HTTPException(status_code=404, detail=f"{kind} has one document, named 'tenant'")


def _version(tenant_id: str, kind: str, name: str, v: int) -> dict:
    for e in _entries(tenant_id, kind, name):
        if e.get("v") == v:
            return e
    raise HTTPException(status_code=404, detail=f"version {v} not found")


def _doc_at(tenant_id: str, kind: str, name: str, ref: str):
    if ref == CURRENT:
        return _current(tenant_id, kind, name)
    try:
        v = int(ref)
    except ValueError:
        raise HTTPException(status_code=422, detail="from and to are version numbers or 'current'")
    e = _version(tenant_id, kind, name, v)
    if "doc" not in e:
        raise HTTPException(status_code=409, detail=f"version {v} was too large to keep")
    return e["doc"]


# ── read ──────────────────────────────────────────────────────────────────────

@router.get("")
async def list_documents(request: Request):
    tenant_id = get_tenant_from_request(request)
    docs = []
    for kind in ph.KINDS:
        vs = ph.versions(tenant_id, kind, "tenant", 1)
        if vs:
            docs.append({"kind": kind, "name": "tenant", "latest": vs[0]})
    try:
        from core.runtime_policy import store as rt_store
        for name in sorted(rt_store.list_profiles(tenant_id)):
            es = _runtime_entries(tenant_id, name)
            if es:
                docs.append({"kind": "runtime_profile", "name": name,
                             "latest": {k: v for k, v in es[0].items() if k != "doc"}})
    except Exception:
        pass
    return {"tenant_id": tenant_id, "documents": docs, "recording": ph.enabled()}


@router.get("/{kind}/{name}")
async def list_versions(kind: str, name: str, request: Request,
                        limit: int = Query(50, ge=1, le=500)):
    tenant_id = get_tenant_from_request(request)
    _check(kind, name)
    out = []
    for e in _entries(tenant_id, kind, name)[:limit]:
        meta = {k: v for k, v in e.items() if k != "doc"}
        meta["restorable"] = "doc" in e and not e.get("too_large")
        out.append(meta)
    current = _current(tenant_id, kind, name)
    return {"kind": kind, "name": name, "versions": out,
            "current_sha256": ph.doc_hash(current) if current is not None else None}


@router.get("/{kind}/{name}/diff")
async def diff_versions(kind: str, name: str, request: Request,
                        from_: str = Query(..., alias="from"), to: str = Query(CURRENT)):
    tenant_id = get_tenant_from_request(request)
    _check(kind, name)
    a = ph.mask(_doc_at(tenant_id, kind, name, from_))
    b = ph.mask(_doc_at(tenant_id, kind, name, to))
    changes = ph.diff(a, b)
    return {"kind": kind, "name": name, "from": from_, "to": to, "changes": changes,
            "count": len(changes)}


@router.get("/{kind}/{name}/{v}")
async def get_version(kind: str, name: str, v: int, request: Request):
    tenant_id = get_tenant_from_request(request)
    _check(kind, name)
    e = dict(_version(tenant_id, kind, name, v))
    if "doc" in e:
        e["doc"] = ph.mask(e["doc"])
    return {"kind": kind, "name": name, **e}


# ── restore ───────────────────────────────────────────────────────────────────

def _restore(tenant_id: str, kind: str, name: str, v: int, doc, actor: str):
    if kind == "guardrails":
        from storage.tenant_store import set_tenant_policies, update_tenant
        fields = {f: doc.get(f) for f in ("policy_mode", "policy_scopes")}
        if set_tenant_policies(tenant_id, input_guardrails=doc.get("input_guardrails") or {},
                               output_guardrails=doc.get("output_guardrails") or {},
                               actor=actor, history_reason="restore", restored_from=v) is None:
            raise HTTPException(status_code=404, detail="Tenant not found")
        update_tenant(tenant_id, fields, actor=actor, history_reason="restore", restored_from=v)
        return
    if kind == "device_policy":
        from core.dlp import device_store
        from core.dlp.device_policy import PolicyError
        try:
            device_store.save_policy(tenant_id, doc, actor=actor, history_reason="restore",
                                     restored_from=v)
        except PolicyError as e:
            raise HTTPException(status_code=422, detail={
                "message": f"version {v} no longer validates; nothing was changed",
                "errors": e.errors})
        return
    from core.runtime_policy import check as runtime_check
    from core.runtime_policy import store as rt_store
    from core.runtime_policy.model import ProfileError
    try:
        rt_store.save_profile(tenant_id, name, doc, actor=actor, reason=f"restore v{v}")
    except ProfileError as e:
        raise HTTPException(status_code=422, detail={
            "message": f"version {v} no longer validates; nothing was changed",
            "errors": getattr(e, "errors", [str(e)])})
    runtime_check.invalidate(tenant_id)


@router.post("/{kind}/{name}/{v}/restore")
async def restore_version(kind: str, name: str, v: int, request: Request,
                          body: dict = Body(...)):
    tenant_id = get_tenant_from_request(request)
    _check(kind, name)
    require_portal_admin(request)
    if kind == "guardrails":
        require_config_write(request, tenant_id, "restore an earlier guardrail policy")
    else:
        require_registry_write(request, tenant_id, f"restore an earlier {kind.replace('_', ' ')}")
    reason = str((body or {}).get("reason") or "").strip()
    if len(reason) < 3:
        raise HTTPException(status_code=422, detail="a reason of at least 3 characters is required")
    entry = _version(tenant_id, kind, name, v)
    if "doc" not in entry or entry.get("too_large"):
        raise HTTPException(status_code=409, detail=f"version {v} was too large to keep, "
                                                    "so it cannot be restored")
    expected = (body or {}).get("expected_current_sha")
    current = _current(tenant_id, kind, name)
    if expected and current is not None and ph.doc_hash(current) != expected:
        raise HTTPException(status_code=409, detail={
            "message": "the policy changed since you loaded it; compare again before restoring",
            "current_sha256": ph.doc_hash(current)})
    changes = ph.diff(ph.mask(current), ph.mask(entry["doc"])) if current is not None else []
    actor = audit_actor(request, tenant_id)
    _restore(tenant_id, kind, name, v, entry["doc"], actor)
    log_admin_action(action="policy_restored", actor=actor, tenant_id=tenant_id,
                     source_ip=request.client.host if request.client else "",
                     metadata={"kind": kind, "name": name, "restored_from": v,
                               "reason": reason[:500], "changed_fields": len(changes)})
    newest = _entries(tenant_id, kind, name)[:1]
    return {"kind": kind, "name": name, "restored_from": v, "changed_fields": len(changes),
            "new_version": newest[0].get("v") if newest else None}
