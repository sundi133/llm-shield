"""Know Your Agent, admin plane (docs/specs/know-your-agent.md, 4.1, task 3).
Mounted by admin_app.py; nothing here is on the guard path.

  GET    /v1/kya/policy                 the tenant's agent policy ({} = none: the edge only labels)
  PUT    /v1/kya/policy                 set it; 400 with a reason when it doesn't validate
  DELETE /v1/kya/policy                 back to no policy
  GET    /v1/kya/operators              Votal's and the tenant's operators: keys, last fetch, error
  POST   /v1/kya/operators              add one ({origin, name}); its directory is fetched once first
  DELETE /v1/kya/operators/{origin}     remove the tenant's own, or opt out of one of Votal's
  GET    /v1/kya/agents?since=          the Agents tab (task 4): verified, unverified and forged
                                        sessions per operator in the last 24 hours (how long
                                        detection keeps sessions), from the latest 2000

Reads take a portal session or a tenant key; writes also pass the
configuration write gate and are audited. The edge gets the policy and keys
in the agent detection feed's `agents` block (routes_agent_detection).
SHIELD_KYA=off answers 404.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from api.routes_agent_detection import AgdRoute     # 503 when the AGD store is down (agd-separate-redis 4.3)
from core import kya

router = APIRouter(tags=["know-your-agent"], route_class=AgdRoute)


class OperatorIn(BaseModel):
    origin: str
    name: Optional[str] = ""


def _on() -> None:
    if not kya.enabled():
        raise HTTPException(status_code=404, detail="Not Found")


def _tenant(request: Request) -> str:
    from api.routes_tenant_self import _require_tenant
    return _require_tenant(request)


def _write(request: Request, tenant_id: str, action: str) -> None:
    from core.auth import require_config_write
    require_config_write(request, tenant_id, action)


def _actor(request: Request, tenant_id: str) -> str:
    try:
        from api.routes_tenant_self import _actor as actor
        return actor(request, tenant_id) or ""
    except Exception:       # noqa: BLE001 - attribution is best effort
        return ""


def _audit(request: Request, tenant_id: str, action: str, **meta) -> None:
    try:
        from storage.admin_audit import log_admin_action
        log_admin_action(action=action, actor=_actor(request, tenant_id), tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "", metadata=meta)
    except Exception:       # noqa: BLE001 - the action happened; the audit is best effort
        pass


def _view(rec: Optional[dict]) -> dict:
    from core.kya import policy
    return {"policy": (rec or {}).get("policy") or {}, "configured": rec is not None,
            "updated_by": (rec or {}).get("updated_by") or "", "updated_at": (rec or {}).get("updated_at"),
            "verified_actions": list(policy.VERIFIED_ACTIONS), "claim_actions": list(policy.CLAIM_ACTIONS)}


@router.get("/v1/kya/policy")
def get_policy(request: Request):
    _on()
    from core.kya import policy
    return _view(policy.load(_tenant(request)))


@router.put("/v1/kya/policy")
def put_policy(body: dict[str, Any], request: Request):
    _on()
    from core.kya import policy
    tid = _tenant(request)
    _write(request, tid, "change the agent policy")
    before = policy.get(tid)
    try:
        rec = policy.save(tid, body, who=_actor(request, tid))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    after = rec["policy"]
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    _audit(request, tid, "kya.policy.update", fields=changed)
    return _view(rec)


@router.delete("/v1/kya/policy")
def delete_policy(request: Request):
    _on()
    from core.kya import policy
    tid = _tenant(request)
    _write(request, tid, "remove the agent policy")
    removed = policy.clear(tid)
    _audit(request, tid, "kya.policy.clear", removed=removed)
    return _view(None)


@router.get("/v1/kya/operators")
def list_operators(request: Request):
    _on()
    from core.kya import registry
    return {"operators": registry.status(tenant=_tenant(request))}


@router.post("/v1/kya/operators", status_code=201)
def add_operator(body: OperatorIn, request: Request):
    _on()
    from core.kya import registry
    tid = _tenant(request)
    _write(request, tid, "add an agent operator")
    try:
        out = registry.add_tenant_operator(tid, body.origin, name=body.name or "", who=_actor(request, tid))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _audit(request, tid, "kya.operator.add", origin=out["origin"])
    return out


@router.delete("/v1/kya/operators/{origin:path}")
def delete_operator(origin: str, request: Request):
    """The origin may come with or without https:// (proxies often fold the
    double slash), e.g. /v1/kya/operators/chatgpt.com."""
    _on()
    from core.kya import registry
    tid = _tenant(request)
    _write(request, tid, "remove an agent operator")
    bare = origin.strip()
    for prefix in ("https://", "https:/", "https:"):
        if bare.lower().startswith(prefix):
            bare = bare[len(prefix):]
            break
    try:
        out = registry.remove_tenant_operator(tid, "https://" + bare.lstrip("/"), who=_actor(request, tid))
    except KeyError:
        raise HTTPException(status_code=404, detail="no such operator for this tenant") from None
    _audit(request, tid, "kya.operator.remove", origin=out["origin"])
    return out


# ── the Agents tab (task 4) ──────────────────────────────────────────


def worker_session_ttl() -> int:
    """Sessions live this long, so the tab can't look further back."""
    from core.agent_detection import worker
    return int(worker.SESSION_TTL_S)

SCAN = 2000
TOP_PAGES = 5
SAMPLES = 5


def _kind(sess: dict) -> Optional[tuple]:
    """(operator, kind, reasons, by) for a session that named an agent."""
    st = sess.get("sig_status") or {}
    if st.get("operator"):
        reasons = [r for r in (sess.get("sig_reasons") or []) if r]
        if st.get("verified"):
            kind = "verified"
        elif "bad_signature" in reasons:
            kind = "forged"
        else:
            kind = "unverified"
        return str(st["operator"])[:200], kind, reasons or [str(st.get("reason") or "")], "signature"
    d = ((sess.get("verdict") or {}).get("declared")) or {}
    if d.get("name"):
        return str(d["name"])[:80], "unverified", ["browser_name"], "ua"
    return None


@router.get("/v1/kya/agents")
def agents_traffic(request: Request, since: Optional[float] = None):
    """Per operator: sessions that verified, that only claimed, and whose
    signature didn't check out, with their top pages and what the policy
    tells the edge to do. Read from stored sessions, never on a request path."""
    import time

    from core import agent_detection as agd
    from core.kya import policy, registry
    _on()
    tid = _tenant(request)
    now = time.time()
    window = worker_session_ttl()
    cutoff = max(float(since), now - window) if since is not None else now - window
    pol = policy.get(tid)
    out = {"since": round(cutoff, 3), "window_s": window, "scanned": 0, "agents": [], "policy_set": bool(pol),
           "unverified_action": pol.get("unverified_claim") if pol else None,
           "forged_action": pol.get("forged") if pol else None}
    if not agd.enabled():
        return out
    from core.agent_detection import worker
    store = worker.store_for_env()
    ids = store.recent_ids(tid, SCAN)
    out["scanned"] = len(ids)
    names = {o: m["name"] for o, m in registry.operators_for(tid).items()}
    rows: dict = {}
    for i in range(0, len(ids), 500):
        got = store.get_sessions(tid, ids[i:i + 500])
        for shs in ids[i:i + 500]:
            s = got.get(shs)
            if not s or float(s.get("last") or 0) < cutoff:
                continue
            k = _kind(s)
            if k is None:
                continue
            op, kind, reasons, by = k
            row = rows.setdefault((by, op), {"operator": op, "by": by, "name": names.get(op) or op,
                                             "verified": 0, "unverified": 0, "forged": 0, "last": 0.0,
                                             "reasons": {}, "pages": {}, "sessions": []})
            row[kind] += 1
            row["last"] = max(row["last"], float(s.get("last") or 0))
            for r in reasons:
                row["reasons"][r] = row["reasons"].get(r, 0) + 1
            for pg in (s.get("pages") or [])[:10]:
                pg = str(pg)[:120]
                row["pages"][pg] = row["pages"].get(pg, 0) + 1
            if len(row["sessions"]) < SAMPLES:
                row["sessions"].append(shs)
    rules = (pol or {}).get("operators") or {}
    for row in sorted(rows.values(), key=lambda r: -(r["verified"] + r["unverified"] + r["forged"])):
        row["pages"] = sorted(row["pages"].items(), key=lambda kv: -kv[1])[:TOP_PAGES]
        if pol and row["by"] == "signature":
            rule = rules.get(row["operator"]) or {}
            row["policy_action"] = rule.get("action") or pol.get("default_verified") or "allow"
            if row["policy_action"] == "limit":
                row["per_minute"] = rule.get("per_minute")
        else:
            row["policy_action"] = None
        out["agents"].append(row)
    return out
