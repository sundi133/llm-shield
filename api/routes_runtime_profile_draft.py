"""Suggested changes to a coding agent's runtime profile (admin plane only).

Spec: docs/specs/coding-agent-policy-from-purpose.md, section 4.1. Off the guard
path: nothing here runs on /guardrails/*, cap/mint, tools/call or the hook
routes. Reads need the tenant; anything that stores or changes something goes
through the config write gate. Apply (task 4) will also go through the registry
write gate, like PUT /v1/tenant/me/runtime-profiles/{name}.

    GET  /v1/tenant/me/policy-learning/hooks                    {enabled}
    PUT  /v1/tenant/me/policy-learning/hooks                    {enabled}
    GET  /v1/tenant/me/runtime-profiles/{name}/learn/observations?days=14&fleet=
    POST /v1/tenant/me/runtime-profiles/{name}/learn/draft      {window_days, use_model, purpose}
    GET  /v1/tenant/me/runtime-profiles/{name}/learn/draft
    PUT  /v1/tenant/me/runtime-profiles/{name}/learn/draft/answers     {answers}
    PUT  /v1/tenant/me/runtime-profiles/{name}/learn/draft/items/{id}  {status}
    POST /v1/tenant/me/runtime-profiles/{name}/learn/draft/accept-low-risk
    POST /v1/tenant/me/runtime-profiles/{name}/learn/draft/simulate
    POST /v1/tenant/me/runtime-profiles/{name}/learn/draft/apply
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from core.auth import get_tenant_from_request, require_config_write, require_registry_write
from core.policy_learning import hook_draft, hook_observe
from core.runtime_policy.model import valid_name

router = APIRouter(prefix="/v1/tenant/me/runtime-profiles/{name}/learn",
                   tags=["runtime-profile-draft"])
settings_router = APIRouter(prefix="/v1/tenant/me/policy-learning", tags=["runtime-profile-draft"])


class Enabled(BaseModel):
    enabled: bool


class DraftRequest(BaseModel):
    window_days: int = Field(14, ge=1, le=30)
    use_model: bool = True
    purpose: Optional[str] = Field(None, max_length=2000)


class AnswersRequest(BaseModel):
    answers: dict[str, str] = Field(default_factory=dict)


class ItemDecision(BaseModel):
    status: str = Field(..., pattern="^(accepted|rejected)$")


def _actor(request: Request) -> str:
    try:
        from core.auth import acting_user_sub
        return acting_user_sub(request) or ""
    except Exception:
        return ""


def _name(name: str) -> str:
    if not valid_name(name):
        raise HTTPException(status_code=400, detail="profile name: lowercase letters, digits, "
                                                    ". _ - (1-64 characters)")
    return name


def _profile(tenant_id: str, name: str) -> dict:
    try:
        return hook_draft.profile_or_404(tenant_id, _name(name))
    except hook_draft.NotFound as e:
        raise HTTPException(status_code=404, detail=str(e))


def _draft(tenant_id: str, name: str) -> dict:
    d = hook_draft.load(tenant_id, _name(name))
    if d is None:
        raise HTTPException(status_code=404,
                            detail="no draft yet: POST .../learn/draft to build one")
    return d


def _fresh(tenant_id: str, name: str, d: dict) -> dict:
    hook_draft.mark_stale_if_changed(d, _profile(tenant_id, name))
    return d


# ── the setting ──────────────────────────────────────────────────────


@settings_router.get("/hooks")
async def get_hooks_learning(request: Request):
    tenant_id = get_tenant_from_request(request)
    return {"enabled": hook_observe.opted_in(tenant_id),
            "collects": "shapes only: program and subcommand, folder two levels deep, "
                        "host and method, MCP tool name; never arguments, file names or contents",
            "ttl_days": hook_observe.ttl_seconds() // 86400}


@settings_router.put("/hooks")
async def put_hooks_learning(body: Enabled, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "turn policy learning for coding agents on or off")
    out = hook_observe.set_enabled(tenant_id, body.enabled, actor=_actor(request))
    try:
        from storage.admin_audit import log_admin_action
        log_admin_action(action="tenant_set_policy_learning_hooks", actor=f"tenant:{tenant_id}",
                         tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata=out)
    except Exception:
        pass
    return out


# ── observations and the draft ───────────────────────────────────────


@router.get("/observations")
async def get_observations(name: str, request: Request, days: int = 14, fleet: str = ""):
    tenant_id = get_tenant_from_request(request)
    _profile(tenant_id, name)
    days = max(1, min(int(days), 30))
    obs = hook_observe.read(tenant_id, name, days=days, fleet=fleet[:64])
    return {"profile": name, "days": days, "fleet": fleet[:64],
            "enabled": hook_observe.opted_in(tenant_id), **obs}


@router.post("/draft")
async def build_draft(name: str, request: Request, body: Optional[DraftRequest] = None):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "build suggested runtime profile changes")
    body = body or DraftRequest()
    profile = _profile(tenant_id, name)
    previous = hook_draft.load(tenant_id, name)
    obs = hook_observe.read(tenant_id, name, days=body.window_days)
    purpose = body.purpose if body.purpose is not None else profile.get("description") or ""
    if body.use_model:
        from core.policy_learning import hook_purpose
        model = await hook_purpose.interpret(purpose, obs, profile)
    else:
        model = {"shapes": [], "asks": [], "questions": [],
                 "meta": {"used": False, "name": "", "error": "not asked (use_model: false)"}}
    d = hook_draft.build(tenant_id, name, window_days=body.window_days, actor=_actor(request),
                         previous=previous, purpose=purpose, profile=profile,
                         observations=obs, model=model)
    hook_draft.save(tenant_id, name, d)
    return d


@router.get("/draft")
async def get_draft(name: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    return _fresh(tenant_id, name, _draft(tenant_id, name))


@router.put("/draft/answers")
async def answer_questions(name: str, body: AnswersRequest, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "answer suggested runtime profile questions")
    previous = _draft(tenant_id, name)
    asked = {q["id"]: {o["id"] for o in q["options"]} for q in previous["questions"]}
    bad = {k: v for k, v in body.answers.items() if k not in asked or v not in asked[k]}
    if bad:
        raise HTTPException(status_code=422, detail={"message": "unknown question or option",
                                                     "answers": bad})
    answers = {**(previous.get("answers") or {}), **body.answers}
    d = hook_draft.build(tenant_id, name, window_days=previous["window_days"],
                         actor=_actor(request), answers=answers, previous=previous,
                         profile=_profile(tenant_id, name))
    hook_draft.save(tenant_id, name, d)
    return d


@router.put("/draft/items/{item_id}")
async def decide_item(name: str, item_id: str, body: ItemDecision, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "review suggested runtime profile changes")
    d = _fresh(tenant_id, name, _draft(tenant_id, name))
    try:
        item = hook_draft.decide(d, item_id, body.status)
    except hook_draft.NotFound as e:
        raise HTTPException(status_code=404, detail=str(e))
    except hook_draft.Stale as e:
        raise HTTPException(status_code=409, detail=str(e))
    hook_draft.save(tenant_id, name, d)
    return item


@router.post("/draft/accept-low-risk")
async def accept_low_risk(name: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "review suggested runtime profile changes")
    d = _fresh(tenant_id, name, _draft(tenant_id, name))
    n = hook_draft.accept_low_risk(d)
    hook_draft.save(tenant_id, name, d)
    return {"accepted": n}


@router.post("/draft/simulate")
async def simulate(name: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    d = _fresh(tenant_id, name, _draft(tenant_id, name))
    obs = hook_observe.read(tenant_id, name, days=d["window_days"])
    return hook_draft.simulate(d, obs)


@router.post("/draft/apply")
async def apply_draft(name: str, request: Request):
    """Write the accepted lines into the profile, through the same path as
    PUT /v1/tenant/me/runtime-profiles/{name}: registry write gate, profile
    lock, validation, profile history, cache invalidation, admin audit. 409
    when the profile changed since the draft was built (rebuild it)."""
    from api import routes_runtime_policy as rp
    from core.runtime_policy import advisor
    from core.runtime_policy import check as runtime_check
    from core.runtime_policy import store as rt_store
    from core.runtime_policy.compilers.openshell import live_change
    from core.runtime_policy.model import ProfileError, profile_hash

    tenant_id = get_tenant_from_request(request)
    _name(name)
    require_registry_write(request, tenant_id, "apply suggested runtime profile changes")
    actor = rp._actor(request, tenant_id)
    resolved: list[str] = []
    try:
        with advisor.profile_lock(tenant_id, name):
            d = _draft(tenant_id, name)
            previous = _profile(tenant_id, name)
            if hook_draft.mark_stale_if_changed(d, previous):
                hook_draft.save(tenant_id, name, d)
                raise HTTPException(status_code=409, detail="the profile changed since this "
                                    "draft was built: rebuild the draft and review it again")
            try:
                updated, used = hook_draft.apply_lines(previous, d["items"])
            except ProfileError as e:
                raise HTTPException(status_code=422, detail={
                    "message": "the accepted lines do not make a valid profile",
                    "errors": e.errors})
            if not used:
                raise HTTPException(status_code=422, detail="no accepted lines to apply")
            normalized = rt_store.save_profile(tenant_id, name, updated, actor=actor,
                                               reason=f"suggested changes:{d['id']}")
            new_hash = profile_hash(normalized)
            hook_draft.mark_applied(d, used, new_hash=new_hash, actor=actor)
            hook_draft.save(tenant_id, name, d)
            try:
                pending = advisor.list_advice(tenant_id, name, normalized)["advice"]
                for aid in hook_draft.advisor_covered(used, pending):
                    advisor.decide(tenant_id, name, aid, status="approved", actor=actor,
                                   reason="covered by suggested changes")
                    resolved.append(aid)
            except Exception:       # noqa: BLE001 - the profile is saved; the card catches up
                pass
    except advisor.Busy:
        raise HTTPException(status_code=409, detail="the profile is being changed; retry")
    runtime_check.invalidate(tenant_id)
    rp._audit(request, "tenant_runtime_profile_suggestions_apply", tenant_id,
              {"profile": name, "draft": d["id"], "lines": [i["id"] for i in used],
               "hash": new_hash, "advisor_resolved": resolved})
    return {"tenant_id": tenant_id, "name": name, "hash": new_hash, "profile": normalized,
            "applied": [{"id": i["id"], "op": i["op"], "target": i["target"], "value": i["value"]}
                        for i in used],
            "advisor_resolved": resolved, "live_change": live_change(previous, normalized)}
