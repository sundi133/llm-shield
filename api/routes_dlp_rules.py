"""Built-in DLP rules: the catalog, the customer's settings, and a test box
(docs/specs/builtin-dlp-rules.md, section 4).

  GET  /v1/tenant/me/dlp-rules        every rule with what it does for this customer
  PUT  /v1/tenant/me/dlp-rules        save the settings (configuration write, audited,
                                      in the policy version history)
  POST /v1/tenant/me/dlp-rules/test   which rules match a sample. Stores nothing

Both planes. Off the hot path: nothing here runs on /guardrails/*, cap/mint or
tools/call. The handlers are plain functions, so they run in the thread pool.
"""
from __future__ import annotations

import copy

from fastapi import APIRouter, Body, HTTPException, Query, Request

from core import dlp_rules
from core.auth import audit_actor, get_tenant_from_request, require_config_write
from storage.admin_audit import guardrail_audit, log_admin_action

router = APIRouter(prefix="/v1/tenant/me/dlp-rules", tags=["dlp-rules"])

NAME = "builtin_dlp"
MAX_SAMPLE = 20_000
TEST_LIMIT_S = 0.25
LABELS = {
    "api_keys": "API keys and access tokens", "credentials": "Credentials, passwords and secrets",
    "government_ids": "Government and national IDs", "personal": "Personal information",
    "banking": "Banking and financial", "health": "Health", "source_code": "Source code and IP",
    "confidential": "Confidential documents", "exfiltration": "Exfiltration and transfers",
    "ai_leakage": "AI and prompt data leakage",
}


def _tenant(request: Request) -> tuple[str, dict]:
    from storage.tenant_store import get_tenant
    tenant_id = get_tenant_from_request(request)
    config = get_tenant(tenant_id)
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return tenant_id, config


def _entry(config: dict, stage: str) -> dict:
    v = (config.get(f"{stage}_guardrails") or {}).get(NAME)
    return v if isinstance(v, dict) else {}


def _on(config: dict, stage: str) -> bool:
    entry = _entry(config, stage)
    return bool(entry) and entry.get("enabled", True) is not False


def _saved(config: dict) -> tuple[dict, bool]:
    """(settings, whether prompts and replies are set differently). The page
    keeps one set for both; a switched-on stage is the one to show."""
    entries = sorted((s for s in dlp_rules.STAGES if _entry(config, s)), key=lambda s: not _on(config, s))
    found = [dlp_rules.known_part(_entry(config, s).get("settings")) for s in entries]
    return (found[0] if found else dlp_rules.known_part({})), len(found) == 2 and found[0] != found[1]


def _view(tenant_id: str, config: dict, rules: list, total: int, offset: int, limit: int) -> dict:
    settings, differ = _saved(config)
    actions = {r.id: a for stage in dlp_rules.STAGES for r, a in dlp_rules.active(settings, stage)}
    catalog = dlp_rules.catalog()
    countries, industries = dlp_rules.choices()
    return {
        "tenant_id": tenant_id,
        "stages": {s: _on(config, s) for s in dlp_rules.STAGES},
        "stages_differ": differ,
        "settings": settings,
        "server_off": not dlp_rules.enabled(),
        "monitor_mode": config.get("policy_mode") == "monitor",
        "not_loaded": [{"name": c, "label": LABELS[c]} for c in catalog.broken if c in LABELS],
        "categories": [{"name": c, "label": LABELS[c],
                        "rules": sum(r.category == c for r in catalog.rules),
                        "on": sum(r.category == c and r.id in actions for r in catalog.rules)}
                       for c in dlp_rules.CATEGORIES],
        "countries": countries, "industries": industries,
        "total": total, "offset": offset, "limit": limit,
        "rules": [{"id": r.id, "title": r.title, "description": r.description, "category": r.category,
                   "countries": sorted(r.countries), "industries": sorted(r.industries),
                   "stages": sorted(r.stages), "suggested": r.suggested,
                   "setting": settings["rules"].get(r.id),
                   "action": actions.get(r.id, "off")} for r in rules],
    }


@router.get("")
def list_rules(request: Request, category: str = "", country: str = "", industry: str = "",
               q: str = Query("", max_length=200), limit: int = Query(1000, ge=1, le=1000),
               offset: int = Query(0, ge=0)):
    tenant_id, config = _tenant(request)
    words = q.lower().split()
    found = [r for r in dlp_rules.catalog().rules
             if (not category or r.category == category)
             and (not country or country.upper() in r.countries)
             and (not industry or industry in r.industries)
             and all(w in f"{r.id} {r.title} {r.description}".lower() for w in words)]
    return _view(tenant_id, config, found[offset:offset + limit], len(found), offset, limit)


@router.put("")
def save_rules(request: Request, body: dict = Body(...)):
    """``{"stages": {"input": true, "output": false}, "settings": {...}}``. The
    settings are saved for prompts and replies alike and replace the old ones."""
    from storage.tenant_store import set_tenant_policies
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change the built-in DLP rules")
    tenant_id, config = _tenant(request)
    before = copy.deepcopy(config)      # set_tenant_policies edits the cached copy
    settings, errors = dlp_rules.validate(body.get("settings"))
    stages = body.get("stages")
    if not isinstance(stages, dict) or set(stages) != set(dlp_rules.STAGES) \
            or not all(isinstance(v, bool) for v in stages.values()):
        errors.append('stages must be {"input": true or false, "output": true or false}')
    if errors:
        raise HTTPException(status_code=422, detail={"message": "invalid built-in DLP rule settings",
                                                     "errors": errors[:20]})
    sections = {}
    for stage, on in stages.items():
        section = copy.deepcopy(before.get(f"{stage}_guardrails") or {})
        if on or NAME in section:
            old = section.get(NAME) if isinstance(section.get(NAME), dict) else {}
            section[NAME] = {"action": "warn", **old, "enabled": on, "settings": copy.deepcopy(settings)}
            sections[f"{stage}_guardrails"] = section
    if sections:
        config = set_tenant_policies(tenant_id, **sections, actor=audit_actor(request, tenant_id))
        if config is None:
            raise HTTPException(status_code=404, detail="Tenant not found")
        try:
            log_admin_action(action="tenant_set_dlp_rules", actor=audit_actor(request, tenant_id),
                             tenant_id=tenant_id,
                             source_ip=request.client.host if request.client else "",
                             metadata={"stages": stages, "settings": settings,
                                       **guardrail_audit(before, config)})
        except Exception:
            pass
    rules = list(dlp_rules.catalog().rules)
    return _view(tenant_id, config, rules, len(rules), 0, len(rules))


@router.post("/test")
def test_rules(request: Request, body: dict = Body(...)):
    """``{"text", "stage"?, "settings"?}``. Every rule runs, also those that are
    off, so an admin sees what turning one on would do. ``settings`` tries
    unsaved ones. The sample is not stored, logged or returned."""
    _, config = _tenant(request)
    text, stage = body.get("text"), body.get("stage", "input")
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_SAMPLE:
        raise HTTPException(status_code=422, detail=f"text must be 1 to {MAX_SAMPLE} characters")
    if stage not in dlp_rules.STAGES:
        raise HTTPException(status_code=422, detail="stage must be input or output")
    settings = _saved(config)[0]
    if body.get("settings") is not None:
        settings, errors = dlp_rules.validate(body["settings"])
        if errors:
            raise HTTPException(status_code=422, detail={"message": "invalid settings", "errors": errors[:20]})
    actions = {r.id: a for r, a in dlp_rules.active(settings, stage)}
    every = [(r, "warn") for r in dlp_rules.catalog().rules if stage in r.stages]
    res = dlp_rules.scan(text, every, stage, limit_s=TEST_LIMIT_S)
    found = [{"id": r.id, "title": r.title, "category": r.category, "action": actions.get(r.id, "off")}
             for r, _ in res.matches]
    found.sort(key=lambda m: -dlp_rules.ACTIONS[m["action"]])
    return {"verdict": found[0]["action"] if found and found[0]["action"] != "off" else "pass",
            "matches": found, "not_finished": len(res.unjudged)}
