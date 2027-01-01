"""AI agent detection, admin plane (docs/specs/agent-impersonation-defense.md
section 9). Mounted by admin_app.py; nothing here is on the guard path.

Site keys for the tag (rev 8 step R1):

  GET    /v1/agent-detection/sitekeys              the tenant's site keys
  POST   /v1/agent-detection/sitekeys              create one
  PATCH  /v1/agent-detection/sitekeys/{site_key}   change decoys, decoys_via_app, trap_placement, summaries, label
  POST   /v1/agent-detection/sitekeys/{site_key}/forward-secret   draw a new forward secret
  DELETE /v1/agent-detection/sitekeys/{site_key}   delete one

Portal reads (R7, spec section 9):

  GET    /v1/agent-detection/detections?band=     flagged sessions with reasons (clear_agent, grey, all,
                                                   declared: sessions naming an agent, any band)
  GET    /v1/agent-detection/sessions/{shs}       one session's summary and verdict
  GET    /v1/agent-detection/export?format=csv|json|pdf&from=&to=&band=&kind=&limit=   detection log
                                                   download (agd-attribution-export 3.3 and 4), 6 a minute
  GET    /v1/agent-detection/history?from=&to=&band=&kind=&limit=   detections past 24 h from
                                                   ClickHouse (agd-attribution-export 3.2); enabled false when off
  GET    /v1/agent-detection/fleets               fleets seen in the last 24 h
  GET    /v1/agent-detection/stats?days=          daily counters
  GET    /v1/agent-detection/tag                  install snippets per site key, and whether beacons arrive

Decoys (rev 9 R9, spec 2.6 and 14):

  GET|PUT /v1/agent-detection/decoys               settings and this tenant's decoy paths
  POST   /v1/agent-detection/decoys/reroll         draw a new set
  GET    /v1/agent-detection/decoys/edge?site_key=&format=nginx|json   the edge rules

Enforcement handoff (R6, spec section 5):

  GET    /v1/agent-detection/indicators            THE FEED for the edge: JSON, ?format=csv|nginx;
                                                   X-Shield-Feed-Token only; ETag; empty in monitor.
                                                   JSON also carries `agents` (know-your-agent 3.6):
                                                   operator keys and the tenant's agent policy
  GET    /v1/agent-detection/indicators/preview    every indicator with its mode (portal)
  POST   /v1/agent-detection/indicators/{id}/revoke
  POST   /v1/agent-detection/indicators/clear      kill switch: remove all, pause publishing
  POST   /v1/agent-detection/indicators/resume
  GET|PUT /v1/agent-detection/enforcement          modes per type (ip: off/monitor/enforce), actions per verdict, lifetimes
  GET    /v1/agent-detection/enforcement/log
  GET|POST /v1/agent-detection/feed-tokens; DELETE /v1/agent-detection/feed-tokens/{id}

Notifications (docs/specs/agent-detection-notifications.md, task 3):
  GET|PUT /v1/agent-detection/notifications        what to tell and where (the Slack URL is never returned)
  POST   /v1/agent-detection/notifications/test    one sample message on one channel, now

Reads take a portal session or a tenant key. Writes also pass the
configuration write gate (a portal admin or an admin-scoped key, per
SHIELD_CONFIG_WRITE_SCOPE). The feed takes ONLY a feed token: it is not a
tenant API key, so it can read the feed and nothing else, and the shared key
middleware (the guard path's) is untouched. SHIELD_AGENT_DETECTION=off
answers 404.
"""

from __future__ import annotations

from typing import Any, Optional

import hashlib
import io
import json
import os
import re
import time

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field

from core import agent_detection as _agd
from core.agent_detection import hot_store
from core.agent_detection import indicators as ind
from core.agent_detection import sitekeys

STORE_DOWN = "agent_detection_store_unavailable"


class AgdRoute(APIRoute):
    """docs/specs/agd-separate-redis.md 4.3: the AGD store being down (or
    misconfigured, or breaker-open) answers 503 with a fixed detail, never an
    unhandled 500. Config routes never touch that store, so they keep working.
    The feed answers 503 too, never a 200 with an empty list: edges keep their
    last good copy on any non-200, an empty 200 would wipe their block list."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def guarded(request: Request):
            try:
                return await handler(request)
            except hot_store.AgdStoreUnavailable:
                return JSONResponse({"detail": STORE_DOWN}, status_code=503, headers={"Cache-Control": "no-store"})
        return guarded


router = APIRouter(tags=["agent-detection"], route_class=AgdRoute)


class SiteKeyIn(BaseModel):
    origins: list[Any] = Field(default_factory=list)
    platform: str = "web"
    consent: str = "none"
    xff_hops: int = 1
    traps: bool = True
    decoys: bool = False
    decoys_via_app: bool = False
    trap_placement: str = "hidden"
    summaries: bool = False
    label: Optional[str] = ""


class SiteKeyPatch(BaseModel):
    decoys: Optional[bool] = None
    decoys_via_app: Optional[bool] = None
    trap_placement: Optional[str] = None
    summaries: Optional[bool] = None
    label: Optional[str] = None


def _on() -> None:
    if not _agd.enabled():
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


@router.get("/v1/agent-detection/sitekeys")
def list_site_keys(request: Request):
    _on()
    tid = _tenant(request)
    return {"site_keys": sitekeys.list_for(tid), "max": sitekeys.MAX_PER_TENANT}


@router.post("/v1/agent-detection/sitekeys", status_code=201)
def create_site_key(body: SiteKeyIn, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "create an agent detection site key")
    try:
        rec = sitekeys.create(tid, origins=body.origins, platform=body.platform,
                              consent=body.consent, xff_hops=body.xff_hops, traps=body.traps, decoys=body.decoys,
                              label=body.label or "", created_by=_actor(request, tid),
                              decoys_via_app=body.decoys_via_app, trap_placement=body.trap_placement,
                              summaries=body.summaries)
    except sitekeys.SiteKeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except sitekeys.LimitReached as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    _audit(request, tid, "agent_detection.sitekey.create", site_key=rec["site_key"],
           origins=rec["origins"])
    out = sitekeys.public(rec)
    if rec.get("forward_secret"):
        out["forward_secret"] = rec["forward_secret"]          # shown once
    return out


@router.patch("/v1/agent-detection/sitekeys/{site_key}")
def update_site_key(site_key: str, body: SiteKeyPatch, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "change an agent detection site key")
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    before = sitekeys.get(site_key) or {}
    try:
        rec = sitekeys.update(tid, site_key, **changes)
    except sitekeys.SiteKeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if rec is None:
        raise HTTPException(status_code=404, detail="no such site key")
    _audit(request, tid, "agent_detection.sitekey.update", site_key=site_key, changes=changes)
    out = sitekeys.public(rec)
    if rec.get("forward_secret") and not before.get("forward_secret"):
        out["forward_secret"] = rec["forward_secret"]          # shown once
    return out


@router.post("/v1/agent-detection/sitekeys/{site_key}/forward-secret")
def rotate_forward_secret(site_key: str, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "draw a new agent detection forward secret")
    secret = sitekeys.rotate_forward_secret(tid, site_key)
    if secret is None:
        raise HTTPException(status_code=404, detail="no such site key")
    _audit(request, tid, "agent_detection.sitekey.forward_secret", site_key=site_key)
    return {"site_key": site_key, "forward_secret": secret}


@router.delete("/v1/agent-detection/sitekeys/{site_key}")
def delete_site_key(site_key: str, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "delete an agent detection site key")
    if not sitekeys.delete(tid, site_key):
        raise HTTPException(status_code=404, detail="no such site key")
    _audit(request, tid, "agent_detection.sitekey.delete", site_key=site_key)
    return {"deleted": site_key}


# ── enforcement handoff (R6) ─────────────────────────────────────────

_FORMATS = {"json": "application/json", "csv": "text/csv; charset=utf-8",
            "nginx": "text/plain; charset=utf-8"}


@router.get("/v1/agent-detection/indicators")
def indicator_feed(request: Request, format: str = "json"):
    """The pull feed. Polling every 60 s is cheap: the ETag is the body's
    hash, so an unchanged list answers 304 with no body."""
    _on()
    tenant = ind.resolve_token(request.headers.get("x-shield-feed-token") or "")
    if not tenant:
        raise HTTPException(status_code=401, detail="send a feed token in X-Shield-Feed-Token")
    if format not in _FORMATS:
        raise HTTPException(status_code=400, detail="format must be json, csv or nginx")
    items = ind.feed(tenant)
    agents = b""
    if format == "csv":
        body = ind.as_csv(items)
    elif format == "nginx":
        body = ind.as_nginx(items)
    else:
        block = agents_block(tenant)
        body = ind.as_json(items, agents=block)
        agents = json.dumps(block, sort_keys=True, separators=(",", ":")).encode()
    # the generated stamp changes every call; the ETag covers the indicators
    # and, in JSON, the agents block
    etag = '"' + hashlib.sha256(ind.as_csv(items).encode() + format.encode() + agents).hexdigest()[:32] + '"'
    headers = {"ETag": etag, "Cache-Control": "no-cache", "X-Indicator-Count": str(len(items))}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(body, media_type=_FORMATS[format], headers=headers)


def agents_block(tenant: str) -> dict:
    """What the edge needs to act on signed AI agents (know-your-agent 3.6):
    each operator's public keys, the tenant's policy, and (task 5) the keys
    that sign grant tokens. SHIELD_KYA=off, or the kill switch, leaves the
    policy empty; the edge then only labels verified agents."""
    from core import kya
    empty = {"operators": {}, "policy": {}, "grant_jwks": {"keys": []}}
    if not kya.enabled():
        return empty
    try:
        from core.kya import policy, registry
        snap = registry.tenant_snapshot(tenant)
        ops = {o: {"name": snap["names"].get(o) or o, "keys": snap["keys"][o]}
               for o in sorted(snap["keys"]) if snap["keys"][o]}
        pol = {} if ind.settings(tenant)["paused"] else policy.get(tenant)
    except Exception:       # noqa: BLE001 - the indicators still go out
        return empty
    return {"operators": ops, "policy": pol, "grant_jwks": {"keys": []}}


@router.get("/v1/agent-detection/indicators/preview")
def indicator_preview(request: Request):
    _on()
    tid = _tenant(request)
    st = ind.settings(tid)
    items = ind.active(tid)
    for i in items:
        i["mode"] = "paused" if st["paused"] else st["modes"].get(i["type"], "monitor")
    return {"settings": st, "indicators": items,
            "would_publish": sum(1 for i in items if i["mode"] == "monitor"),
            "published": sum(1 for i in items if i["mode"] == "enforce")}


@router.post("/v1/agent-detection/indicators/clear")
def indicator_clear(request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "clear all agent detection indicators")
    n = ind.clear(tid, who=_actor(request, tid))
    _audit(request, tid, "agent_detection.indicators.clear", removed=n)
    return {"removed": n, "paused": True}


@router.post("/v1/agent-detection/indicators/resume")
def indicator_resume(request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "resume agent detection indicators")
    st = ind.resume(tid, who=_actor(request, tid))
    _audit(request, tid, "agent_detection.indicators.resume")
    return {"settings": st}


@router.post("/v1/agent-detection/indicators/{indicator_id}/revoke")
def indicator_revoke(indicator_id: str, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "revoke an agent detection indicator")
    if not ind.revoke(tid, indicator_id, who=_actor(request, tid)):
        raise HTTPException(status_code=404, detail="no such indicator")
    _audit(request, tid, "agent_detection.indicator.revoke", indicator=indicator_id)
    return {"revoked": indicator_id, "held_for_s": ind.REVOKE_HOLD_S}


class EnforcementIn(BaseModel):
    modes: Optional[dict] = None
    action: Optional[str] = None
    actions: Optional[dict] = None          # {"clear_agent": action|null, "grey": action}
    publish_grey: Optional[bool] = None
    lifetime_s: Optional[int] = None
    ip_lifetime_s: Optional[int] = None
    events_include_ip: Optional[bool] = None   # webhooks/SIEM carry the address (off by default)


@router.get("/v1/agent-detection/enforcement")
def get_enforcement(request: Request):
    _on()
    return ind.settings(_tenant(request))


@router.put("/v1/agent-detection/enforcement")
def put_enforcement(body: EnforcementIn, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "change agent detection enforcement")
    change = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        st = ind.save_settings(tid, change, who=_actor(request, tid))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    ind.log_event(tid, "settings", by=_actor(request, tid), **change)
    # as one field: the change may carry "action", which is _audit's own parameter
    _audit(request, tid, "agent_detection.enforcement.change", change=change)
    return st


@router.get("/v1/agent-detection/enforcement/log")
def enforcement_log(request: Request, limit: int = 100):
    _on()
    return {"events": ind.read_log(_tenant(request), max(1, min(limit, 1000)))}


class FeedTokenIn(BaseModel):
    label: Optional[str] = ""


@router.get("/v1/agent-detection/feed-tokens")
def list_feed_tokens(request: Request):
    _on()
    return {"feed_tokens": ind.list_tokens(_tenant(request)), "max": ind.MAX_FEED_TOKENS}


@router.post("/v1/agent-detection/feed-tokens", status_code=201)
def create_feed_token(body: FeedTokenIn, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "create an agent detection feed token")
    try:
        rec, token = ind.mint_token(tid, body.label or "")
    except OverflowError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    _audit(request, tid, "agent_detection.feed_token.create", token_id=rec["id"])
    return {**rec, "token": token, "note": "Shown once. The edge sends it as X-Shield-Feed-Token."}


@router.delete("/v1/agent-detection/feed-tokens/{token_id}")
def delete_feed_token(token_id: str, request: Request):
    _on()
    tid = _tenant(request)
    _write(request, tid, "delete an agent detection feed token")
    if not ind.delete_token(tid, token_id):
        raise HTTPException(status_code=404, detail="no such feed token")
    _audit(request, tid, "agent_detection.feed_token.delete", token_id=token_id)
    return {"deleted": token_id}


# ── portal reads (R7) ────────────────────────────────────────────────

_BANDS = {"clear_agent": ("clear_agent",), "grey": ("grey",), "flagged": ("clear_agent", "grey"),
          "all": ("clear_agent", "grey", "human_like"), "declared": ("clear_agent", "grey", "human_like")}


def _store():
    from core.agent_detection import worker
    return worker.store_for_env()


def _summary(s: dict) -> dict:
    from core.agent_detection import scoring
    v = s.get("verdict") or {}
    dev = s.get("device") or {}
    return {"shs": s["shs"], "first": s.get("first"), "last": s.get("last"), "beacons": s.get("n"),
            "score": v.get("score"), "band": v.get("band"), "reasons": v.get("reasons", []),
            "signals": v.get("signals", {}), "pages": (s.get("pages") or [])[:10],
            "renderer": str(dev.get("renderer", ""))[:80], "renderer_class": dev.get("renderer_class"),
            "device": scoring.device_of(s), "clients": len(s.get("clients") or []),
            "networks": len(s.get("nets") or []), "traps": s.get("traps", {}),
            "links": (s.get("links") or [])[:20], "linked_by": (s.get("linked_by") or [])[:20],
            "pack": v.get("pack"),
            "decoys": (s.get("decoys") or [])[:20], "pseudo": bool(s.get("pseudo")),
            "decoy_total": s.get("decoy_total", len(s.get("decoys") or [])),
            "findings": scoring.findings_of(v), "browser": scoring.browser_label(s),
            "declared": v.get("declared"), "display": scoring.display_label(s, v),
            **_attribution_of(v)}


def _attribution_of(v: dict) -> dict:
    """Tool attribution (agd-attribution-export 3.1); None for verdicts stored
    before it existed. Left out when SHIELD_AGD_ATTRIBUTION=off."""
    from core.agent_detection import attribution
    return {"attribution": v.get("attribution")} if attribution.enabled() else {}


@router.get("/v1/agent-detection/detections")
def list_detections(request: Request, band: str = "flagged", limit: int = 100, decoys: bool = False):
    _on()
    tid = _tenant(request)
    if band not in _BANDS:
        raise HTTPException(status_code=400, detail=f"band must be one of {', '.join(_BANDS)}")
    limit = max(1, min(limit, 500))
    store = _store()
    ids = store.recent_ids(tid, 2000)
    out = []
    for i in range(0, len(ids), 500):
        got = store.get_sessions(tid, ids[i:i + 500])
        for shs in ids[i:i + 500]:
            s = got.get(shs)
            v = (s or {}).get("verdict") or {}
            if s and v.get("band") in _BANDS[band] and (band != "declared" or v.get("declared")) \
                    and (not decoys or s.get("decoys")):
                out.append(_summary(s))
        if len(out) >= limit:
            break
    fleet_of = {m: f["id"] for f in store.list_fleets(tid) for m in f.get("members", [])}
    for d in out[:limit]:
        d["fleet_id"] = fleet_of.get(d["shs"])
    return {"detections": out[:limit], "scanned": len(ids)}


@router.get("/v1/agent-detection/sessions/{shs}")
def get_session(shs: str, request: Request):
    _on()
    tid = _tenant(request)
    if not re.fullmatch(r"[0-9a-f]{24}", shs):
        raise HTTPException(status_code=404, detail="no such session")
    s = _store().get_sessions(tid, [shs]).get(shs)
    if not s:
        raise HTTPException(status_code=404, detail="no such session")
    from core.agent_detection import scoring
    return {**_summary(s), "interaction": scoring.interaction(s), "automation": s.get("automation", {})}


# ── detection log (agd-attribution-export spec 3.2 and 4) ───────────────

_LOG_BANDS = {"flagged": ("clear_agent", "grey", "needs_review", "proof"), "clear_agent": ("clear_agent",),
              "grey": ("grey",), "needs_review": ("needs_review",), "proof": ("proof",),
              "declared": (), "all": ()}
_LOG_KINDS = ("all", "tag_session", "raw_client")
LOG_UNAVAILABLE = "Detection history is unavailable; try again or export the last 24 hours"


def _when(v: Optional[str], default: float) -> float:
    """ISO 8601 or epoch seconds; 400 on anything else."""
    if v is None or str(v).strip() == "":
        return default
    v = str(v).strip()
    try:
        return float(v)
    except ValueError:
        pass
    from datetime import datetime, timezone
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=400, detail="from and to must be ISO 8601 or epoch seconds") from None
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def log_range(frm: Optional[str], to: Optional[str], max_days: int, now: Optional[float] = None) -> tuple[float, float]:
    now = time.time() if now is None else now
    until = _when(to, now)
    since = _when(frm, until - 86_400)
    if since > until:
        raise HTTPException(status_code=400, detail="from must be before to")
    if until - since > max_days * 86_400 + 1:
        raise HTTPException(status_code=400, detail=f"the range can be at most {max_days} days")
    return since, until


def _log_view(r: dict) -> dict:
    """One detection-log row in the shape the portal list reads (like _summary)."""
    from core.agent_detection import attribution
    ev = r.get("attr_evidence") or {}
    attr = None
    if r.get("attr_name"):
        attr = {"name": r["attr_name"], "category": r.get("attr_category") or "unknown",
                "confidence": r.get("attr_confidence") or "low", "evidence": ev.get("evidence") or [],
                "conflicts": ev.get("conflicts") or []}
        attr["display"] = attribution.display_for(attr)
    client = r.get("kind") == "raw_client"
    findings = r.get("findings")
    out = {"kind": r.get("kind"), "id": r.get("id"), "shs": None if client else r.get("id"),
           "site_key": r.get("site_key") or "", "first": r.get("first_seen"), "last": r.get("last_seen"),
           "updated": r.get("updated"), "band": r.get("band"), "band_before": r.get("band_before") or None,
           "score": None if client else r.get("score"), "reasons": r.get("reasons") or [],
           "findings": [] if client else (findings if isinstance(findings, list) else []),
           "signals": (findings or {}).get("signals") if client and isinstance(findings, dict) else None,
           "declared": ({"name": r["declared_name"], "by": r.get("declared_by") or None,
                         "verified": bool(r.get("declared_verified"))} if r.get("declared_name") else None),
           "ua": r.get("ua") or "", "browser": r.get("browser") or "", "ja4s": r.get("ja4s") or [],
           "networks": r.get("net_hashes") or [], "device": r.get("device_hash") or None,
           "renderer_class": r.get("renderer_class") or None, "pages": r.get("paths") or [],
           "requests": r.get("requests") or 0, "decoy_total": r.get("decoy_hits") or 0,
           "trap_hits": r.get("trap_hits") or 0, "links": r.get("links") or [],
           "fleet_id": r.get("fleet_id") or None, "pack": r.get("pack") or None}
    if attribution.enabled():
        out["attribution"] = attr
    return out


@router.get("/v1/agent-detection/history")
def list_detection_log(request: Request, band: str = "flagged", kind: str = "all", limit: int = 500,
                       frm: Optional[str] = Query(None, alias="from"), to: Optional[str] = None):
    """Detections from the ClickHouse log: the newest state of each one updated
    in the range, newest first. History off: enabled false and no rows (the
    portal then lists the 24-hour store). ClickHouse down: 503, never a silent
    fallback to 24 hours."""
    _on()
    tid = _tenant(request)
    from core.agent_detection import history as dlog
    if band not in _LOG_BANDS:
        raise HTTPException(status_code=400, detail=f"band must be one of {', '.join(_LOG_BANDS)}")
    if kind not in _LOG_KINDS:
        raise HTTPException(status_code=400, detail=f"kind must be one of {', '.join(_LOG_KINDS)}")
    since, until = log_range(frm, to, dlog.days())
    limit = max(1, min(int(limit), 500))
    if not dlog.enabled():
        return {"enabled": False, "detections": [], "from": since, "to": until, "days": dlog.days()}
    from storage.clickhouse_sink import TelemetryStoreUnavailable
    try:
        rows = dlog.read(tid, since=since, until=until, bands=_LOG_BANDS[band], kind=kind,
                         limit=limit if band != "declared" else 5000)
    except (TelemetryStoreUnavailable, RuntimeError):
        raise HTTPException(status_code=503, detail=LOG_UNAVAILABLE) from None
    if band == "declared":
        rows = [r for r in rows if r.get("declared_name")][:limit]
    return {"enabled": True, "detections": [_log_view(r) for r in rows], "from": since, "to": until,
            "days": dlog.days()}


_EXPORT_TYPES = {"csv": "text/csv; charset=utf-8", "json": "application/x-ndjson; charset=utf-8"}


def _export_name(tid: str, since: float, until: float, ext: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", tid)[:64] or "tenant"
    day = lambda t: time.strftime("%Y%m%d", time.gmtime(t))      # noqa: E731
    return f"agent-detections-{safe}-{day(since)}-{day(until)}.{ext}"


def _export_report(request: Request, tid: str, rows, *, since: float, until: float, band: str, kind: str,
                   limit: int, source: str) -> Response:
    """format=pdf (spec D1 A): a print-ready HTML report. The portal opens it
    and the browser's Save as PDF makes the file. Served as an attachment with
    a no-script CSP, so it never renders as a page on the admin origin."""
    from core.agent_detection import report
    from storage.clickhouse_sink import TelemetryStoreUnavailable
    try:
        page, n, truncated = report.build(rows, tenant=tid, since=since, until=until, source=source, limit=limit)
    except (TelemetryStoreUnavailable, RuntimeError):
        raise HTTPException(status_code=503, detail=LOG_UNAVAILABLE) from None
    _audit(request, tid, "agd_export", format="pdf", since=round(since), until=round(until), band=band,
           kind=kind, rows=n, truncated=truncated, source=source)
    headers = {"Content-Disposition": f'attachment; filename="{_export_name(tid, since, until, "html")}"',
               "Content-Security-Policy": report.CSP, "X-Content-Type-Options": "nosniff",
               "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
               "X-Shield-Export-Source": source, "X-Shield-Export-Rows": str(n),
               "X-Shield-Export-Note": "Print-ready HTML: open it and use the browser's Save as PDF",
               "Access-Control-Expose-Headers": "X-Shield-Export-Source, X-Shield-Export-Rows, X-Shield-Export-Truncated, Content-Disposition"}
    if truncated:
        headers["X-Shield-Export-Truncated"] = "1"
    return Response(page, media_type="text/html; charset=utf-8", headers=headers)


@router.get("/v1/agent-detection/export")
def export_detections(request: Request, format: str = "csv", band: str = "flagged", kind: str = "all",
                      limit: int = 50_000, frm: Optional[str] = Query(None, alias="from"),
                      to: Optional[str] = None, source: str = "auto"):
    """The detection log as a file. Reads the ClickHouse history when it is on,
    else the 24-hour stores (X-Shield-Export-Source says which); source=recent
    forces the 24-hour stores (the portal's fallback when ClickHouse is down). The file is
    built first in a spooled temporary file (memory capped, then disk), so the
    row count and truncation headers are exact and a store failure is a 503,
    never a file cut off half way."""
    _on()
    tid = _tenant(request)
    import tempfile
    from core.agent_detection import export as agx
    from core.agent_detection import history as dlog
    if format not in _EXPORT_TYPES and format != "pdf":
        raise HTTPException(status_code=400, detail="format must be csv, json or pdf")
    if band not in _LOG_BANDS:
        raise HTTPException(status_code=400, detail=f"band must be one of {', '.join(_LOG_BANDS)}")
    if kind not in _LOG_KINDS:
        raise HTTPException(status_code=400, detail=f"kind must be one of {', '.join(_LOG_KINDS)}")
    if source not in ("auto", "recent"):
        raise HTTPException(status_code=400, detail="source must be auto or recent")
    since, until = log_range(frm, to, dlog.days())
    limit = max(1, min(int(limit), agx.MAX_ROWS))
    if not agx.LIMITER.allow(tid):
        raise HTTPException(status_code=429, detail="At most 6 exports a minute; try again shortly",
                            headers={"Retry-After": "60"})
    declared_only = band == "declared"
    bands = _LOG_BANDS[band]
    if source == "auto" and dlog.enabled():
        source = "clickhouse"
        rows = agx.from_log(tid, since=since, until=until, bands=bands, declared_only=declared_only,
                            kind=kind, limit=limit + 1)
    else:
        source = "recent"
        rows = agx.from_recent(tid, _store(), since=max(since, time.time() - 86_400), until=until, bands=bands,
                               declared_only=declared_only, kind=kind, limit=limit + 1)
    from storage.clickhouse_sink import TelemetryStoreUnavailable
    if format == "pdf":
        return _export_report(request, tid, rows, since=since, until=until, band=band, kind=kind, limit=limit,
                              source=source)
    buf = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b")
    text = io.TextIOWrapper(buf, encoding="utf-8", newline="")
    try:
        n, truncated = agx.write(format, rows, text, limit)
        text.flush()
    except (TelemetryStoreUnavailable, RuntimeError):
        text.close()
        raise HTTPException(status_code=503, detail=LOG_UNAVAILABLE) from None
    except BaseException:
        text.close()
        raise
    text.detach()
    buf.seek(0)
    _audit(request, tid, "agd_export", format=format, since=round(since), until=round(until), band=band,
           kind=kind, rows=n, truncated=truncated, source=source)

    def chunks():
        try:
            while True:
                b = buf.read(64 * 1024)
                if not b:
                    break
                yield b
        finally:
            buf.close()
    headers = {"Content-Disposition": f'attachment; filename="{_export_name(tid, since, until, format if format == "csv" else "jsonl")}"',
               "X-Shield-Export-Source": source, "X-Shield-Export-Rows": str(n),
               "Cache-Control": "no-store",
               "Access-Control-Expose-Headers": "X-Shield-Export-Source, X-Shield-Export-Rows, X-Shield-Export-Truncated, Content-Disposition"}
    if truncated:
        headers["X-Shield-Export-Truncated"] = "1"
    from fastapi.responses import StreamingResponse
    return StreamingResponse(chunks(), media_type=_EXPORT_TYPES[format], headers=headers)


@router.get("/v1/agent-detection/clients")
def list_clients(request: Request, verdict: str = "flagged", since: float = 0.0, q: str = "", offset: int = 0):
    """Raw clients (no tag) scored from request summaries, newest first, 50 a
    page (docs/specs/tagless-agent-detection.md 4.2)."""
    _on()
    from core.agent_detection import tagless_score
    tid = _tenant(request)
    if verdict not in tagless_score.VERDICTS:
        raise HTTPException(status_code=400, detail=f"verdict must be one of {', '.join(tagless_score.VERDICTS)}")
    offset = max(0, min(int(offset), tagless_score.SCAN))
    return tagless_score.page(tid, verdict=verdict, since=since, q=q, offset=offset)


@router.get("/v1/agent-detection/clients/{cid}")
def get_client(cid: str, request: Request):
    """One raw client with its reasons, and the sessions it is linked to: its
    own id when it set off a decoy or trap, and any tag session it carried."""
    _on()
    from core.agent_detection import tagless_score
    tid = _tenant(request)
    if not re.fullmatch(r"[0-9a-f]{24}", cid):
        raise HTTPException(status_code=404, detail="no such client")
    c = tagless_score.get(tid, cid)
    if not c:
        raise HTTPException(status_code=404, detail="no such client")
    ids = [cid] + [x for x in c["sessions"] if x != cid and re.fullmatch(r"[0-9a-f]{24}", x)][:10]
    got = _store().get_sessions(tid, ids)
    linked = []
    for shs in ids:
        s = got.get(shs)
        if not s:
            continue
        v = s.get("verdict") or {}
        linked.append({"shs": shs, "self": shs == cid, "band": v.get("band"), "last": s.get("last"),
                       "decoys": s.get("decoy_total", len(s.get("decoys") or [])),
                       "links": (s.get("links") or [])[:20], "linked_by": (s.get("linked_by") or [])[:20]})
    return {**c, "linked": linked}


@router.get("/v1/agent-detection/fleets")
def list_fleets(request: Request):
    _on()
    tid = _tenant(request)
    fleets = _store().list_fleets(tid)
    for f in fleets:
        f["member_count"] = len(f.get("members", []))
        f["members"] = f.get("members", [])[:50]
    return {"fleets": fleets}


@router.get("/v1/agent-detection/stats")
def get_stats(request: Request, days: int = 7):
    _on()
    tid = _tenant(request)
    days = max(1, min(days, 35))
    now = time.time()
    keys = [time.strftime("%Y%m%d", time.gmtime(now - n * 86400)) for n in range(days)]
    store = _store()
    daily = store.daily_stats(tid, keys)
    return {"days": [{"day": d, **daily.get(d, {})} for d in keys],
            "fleets_active": len(store.list_fleets(tid)),
            "indicators_active": len(ind.active(tid)), "enforcement": ind.settings(tid)}


def _tag_urls() -> tuple[str, str]:
    """Where released tags live and where the collector answers, for the snippet."""
    collector = (os.environ.get("SHIELD_AGENT_DETECTION_COLLECTOR_URL", "") or "").strip().rstrip("/")
    tag_base = (os.environ.get("SHIELD_AGENT_DETECTION_TAG_URL", "") or "").strip().rstrip("/") or collector
    return tag_base, collector


@router.get("/v1/agent-detection/tag")
def tag_install(request: Request):
    """The install snippets, and whether each site key's beacons are arriving
    (from the newest 500 stream entries, so a quiet site shows no data)."""
    _on()
    tid = _tenant(request)
    from core.agent_detection import tag as tag_mod
    tag_base, collector = _tag_urls()
    seen: dict[str, dict] = {}
    try:
        for e in _store().last_entries(tid, 500):
            k = e.get("site_key")
            if not k:
                continue
            row = seen.setdefault(k, {"last_beacon": 0.0, "kinds": {}, "traps_shown": False})
            row["last_beacon"] = max(row["last_beacon"], float((e.get("req") or {}).get("ts") or 0))
            row["kinds"][e.get("kind")] = row["kinds"].get(e.get("kind"), 0) + 1
            row["traps_shown"] = row["traps_shown"] or bool((e.get("traps") or {}).get("shown"))
    except Exception:       # noqa: BLE001 - the install check is advice, never an error page
        pass
    keys = []
    for rec in sitekeys.list_for(tid):
        k, consent = rec["site_key"], rec.get("consent", "none")
        base = tag_base or "https://YOUR-TAG-HOST"
        keys.append({**rec, "reporting": seen.get(k),
                     "snippet_first_party": tag_mod.snippet(k, base, "", consent),
                     "snippet_direct": tag_mod.snippet(k, base, collector or "https://YOUR-COLLECTOR", consent)})
    return {"version": tag_mod.version(), "integrity": tag_mod.sri(), "file": tag_mod.filename(),
            "tag_base": tag_base, "collector": collector,
            "configured": bool(tag_base and collector), "site_keys": keys,
            "first_party_path": "/_shs/"}


# ── decoys (rev 9, R9) ───────────────────────────────────────────────


class DecoysIn(BaseModel):
    enabled: Optional[bool] = None
    key_prefix: Optional[str] = None
    stack: Optional[str] = None
    avoid: Optional[list] = None
    scanners: Optional[dict] = None


def _decoy_view(tid: str) -> dict:
    from core.agent_detection import decoys
    st = decoys.settings(tid)
    p = decoys.plan(tid, st)
    return {"enabled": st["enabled"], "key_prefix": st["key_prefix"], "stack": st["stack"],
            "stacks": sorted(decoys.STACKS), "avoid": st["avoid"], "scanners": st["scanners"],
            "updated": st["updated"],
            "decoys": {"D1 admin login": p["admin"], "D2 config files": p["configs"],
                       "D4 internal API": p["api"] + "/" if p["api"] else "",
                       "instruction header": p["header"]},
            "paths": decoys.paths(p), "robots_txt_line": decoys.robots_line(p)}


@router.get("/v1/agent-detection/decoys")
def get_decoys(request: Request):
    _on()
    return _decoy_view(_tenant(request))


@router.put("/v1/agent-detection/decoys")
def put_decoys(body: DecoysIn, request: Request):
    _on()
    from core.agent_detection import decoys
    tid = _tenant(request)
    _write(request, tid, "change agent detection decoys")
    change = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        decoys.save(tid, change)
    except decoys.DecoyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _audit(request, tid, "agent_detection.decoys.change", change=change)
    return _decoy_view(tid)


@router.post("/v1/agent-detection/decoys/reroll")
def reroll_decoys(request: Request):
    _on()
    from core.agent_detection import decoys
    tid = _tenant(request)
    _write(request, tid, "draw new agent detection decoys")
    decoys.reroll(tid)
    _audit(request, tid, "agent_detection.decoys.reroll")
    return _decoy_view(tid)


class TaglessIn(BaseModel):
    enabled: Optional[bool] = None
    routes: Optional[dict] = None
    allow: Optional[dict] = None
    breadcrumbs: Optional[dict] = None
    sample: Optional[dict] = None


@router.get("/v1/agent-detection/tagless")
def get_tagless(request: Request):
    """Tagless detection settings (docs/specs/tagless-agent-detection.md 4.2)."""
    _on()
    from core.agent_detection import tagless
    return tagless.load(_tenant(request))


@router.put("/v1/agent-detection/tagless")
def put_tagless(body: TaglessIn, request: Request):
    _on()
    from core.agent_detection import tagless
    tid = _tenant(request)
    _write(request, tid, "change agent detection tagless settings")
    change = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        out = tagless.save(tid, change, who=_actor(request, tid))
    except tagless.TaglessError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _audit(request, tid, "agent_detection.tagless.change", change=change)
    return out


@router.get("/v1/agent-detection/decoys/edge")
def decoy_edge_rules(request: Request, site_key: str, format: str = "nginx"):
    _on()
    from core.agent_detection import decoys
    tid = _tenant(request)
    rec = sitekeys.get(site_key)
    if not rec or rec.get("tenant") != tid:
        raise HTTPException(status_code=404, detail="no such site key")
    _, collector = _tag_urls()
    p = decoys.plan(tid)
    if format == "nginx":
        return Response(decoys.edge_nginx(p, site_key, collector), media_type="text/plain; charset=utf-8",
                        headers={"Cache-Control": "no-store"})
    if format == "json":            # the portal reads JSON only, so the Nginx text rides along
        return {**decoys.edge_json(p, site_key, collector), "nginx": decoys.edge_nginx(p, site_key, collector),
                "app": decoys.edge_app(p), "collector": collector}
    raise HTTPException(status_code=400, detail="format must be nginx or json")


# ── notifications (docs/specs/agent-detection-notifications.md) ──────


def _notify_on():
    _on()
    from core.agent_detection import notify
    if not notify.enabled_env():
        raise HTTPException(status_code=404, detail="Not Found")
    return notify


def _notify_view(notify, tid: str) -> dict:
    try:
        from storage.webhook_store import get_webhooks_for_event
        hooks = len(get_webhooks_for_event(tid, notify.EVENT) or [])
    except Exception:       # noqa: BLE001 - a count for the page only
        hooks = 0
    try:                    # delivery status and the queue are hot keys; the settings are config
        status, queued, live = notify.status(tid), notify.queue_len(tid), True
    except hot_store.AgdStoreUnavailable:
        status, queued, live = {}, None, False
    return {"settings": notify.public(notify.load(tid)), "status": status,
            "email_ready": notify.email_ready(), "webhooks_subscribed": hooks, "event": notify.EVENT,
            "queued": queued, "returns_on": notify.returns_env(), "live": live}


@router.get("/v1/agent-detection/notifications")
def get_notifications(request: Request):
    notify = _notify_on()
    return _notify_view(notify, _tenant(request))


def _changed_fields(before: dict, after: dict, prefix: str = "") -> list[str]:
    """Dotted names of what changed, for the audit: never the values (the
    Slack URL is a secret, addresses are personal data)."""
    out = []
    for k in sorted(set(before) | set(after)):
        if k in ("updated_by", "updated_at"):
            continue
        a, b = before.get(k), after.get(k)
        if isinstance(a, dict) and isinstance(b, dict):
            out += _changed_fields(a, b, f"{prefix}{k}.")
        elif a != b:
            out.append(prefix + k)
    return out


@router.put("/v1/agent-detection/notifications")
async def put_notifications(request: Request):
    notify = _notify_on()
    tid = _tenant(request)
    _write(request, tid, "change agent detection notifications")
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(status_code=400, detail="send a JSON object") from None
    before = notify.load(tid)
    try:
        after = notify.save(tid, body, who=_actor(request, tid))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _audit(request, tid, "agent_detection.notifications.update", fields=_changed_fields(before, after))
    return _notify_view(notify, tid)


class NotifyTestIn(BaseModel):
    channel: str


@router.post("/v1/agent-detection/notifications/test")
def test_notification(body: NotifyTestIn, request: Request):
    notify = _notify_on()
    tid = _tenant(request)
    _write(request, tid, "send a test agent detection notification")
    if body.channel not in notify.CHANNELS:
        raise HTTPException(status_code=400, detail=f"channel must be one of {', '.join(notify.CHANNELS)}")
    if not notify.test_allowed(tid):
        raise HTTPException(status_code=429, detail="Too many test messages. Try again in a minute.")
    res = notify.send_test(tid, body.channel)
    _audit(request, tid, "agent_detection.notifications.test", channel=body.channel, ok=res["ok"])
    return res


# ── operator: the AGD store (docs/specs/agd-separate-redis.md 4.3, D5) ───


@router.get("/v1/admin/storage/agd-redis")
def agd_store_status(request: Request) -> dict:
    """Super admin only. Shared or split, health, memory (redis-py only;
    Upstash fields are null) and whether services disagree on the store.
    Names no host and no token. Answers even with the AGD store down."""
    from core.auth import require_admin_scope
    require_admin_scope(request, "tenants:read", cross_tenant=True)
    from core.agent_detection import summaries
    out = {**hot_store.status(), "summary_maxlen": summaries.maxlen()}
    try:
        seen = summaries.modes()
    except Exception:                   # noqa: BLE001 - the AGD store down: status above says so
        seen = {"collector": None, "worker": None, "mismatch": False}
    out["summaries"] = {"store_here": summaries.store(), **seen}
    return out
