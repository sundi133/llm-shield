"""Built-in DLP rules: the catalog, the customer's settings, and a test box
(docs/specs/builtin-dlp-rules.md, section 4).

  GET  /v1/tenant/me/dlp-rules        every rule with what it does for this customer
  PUT  /v1/tenant/me/dlp-rules        save the settings (configuration write, audited,
                                      in the policy version history)
  POST /v1/tenant/me/dlp-rules/test   which rules match a sample. Stores nothing

A customer's own rules, made with a form (docs/specs/own-dlp-rules.md). Each is an
ordinary Sigma custom policy per stage:

  GET    /v1/tenant/me/dlp-rules/own        list them
  POST   /v1/tenant/me/dlp-rules/own        create one
  PUT    /v1/tenant/me/dlp-rules/own/{id}   replace one, in both stages at once
  DELETE /v1/tenant/me/dlp-rules/own/{id}   delete it from both stages
  POST   /v1/tenant/me/dlp-rules/own/test   build one and try a sample. Stores nothing

Both planes. Off the hot path: nothing here runs on /guardrails/*, cap/mint or
tools/call. The handlers are plain functions, so they run in the thread pool.
"""
from __future__ import annotations

import copy

from fastapi import APIRouter, Body, HTTPException, Query, Request

from core import dlp_rules
from core.auth import audit_actor, get_tenant_from_request, require_config_write
from core.dlp_rules import own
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
            "matches": found, "not_finished": len(res.unjudged),
            "own_matches": _own_matches(config, text, stage)}


# ── the customer's own rules (docs/specs/own-dlp-rules.md) ───────────

def _held(config: dict, stage: str) -> dict:
    """The custom policy check of one stage, which runs these rules."""
    return (config.get(f"{stage}_guardrails") or {}).get(f"custom_policy_{stage}") or {}


def _held_policies(config: dict, stage: str) -> list[dict]:
    policies = (_held(config, stage).get("settings") or {}).get("policies") or []
    return [p for p in policies if isinstance(p, dict) and p.get("format") == "sigma"]


def _enabled(policy: dict) -> bool:
    return policy.get("enabled", True) is not False


def _own_policies(config: dict, stage: str) -> list[tuple[dict, tuple]]:
    """[(policy, (form ID, form, changed by hand))] of one stage."""
    pairs = [(p, own.read(p.get("sigma_rule"))) for p in _held_policies(config, stage)]
    return [(p, r) for p, r in pairs if r]


def _own_entries(config: dict) -> list[dict]:
    """One entry per form ID, whichever stages it is stored in."""
    entries: dict[str, dict] = {}
    for stage in own.STAGES:
        for p, (form_id, form, edited) in _own_policies(config, stage):
            this = {"name": p.get("name", ""), "action": p.get("action"), "enabled": _enabled(p), **form}
            e = entries.get(form_id)
            if e is None:
                e = entries[form_id] = {
                    "id": form_id, **this, "summary": own.summary(form),
                    "stages": dict.fromkeys(own.STAGES, False), "edited": False,
                    "stages_differ": False, "policies": {}, "created_at": p.get("created_at", "")}
            e["edited"] = e["edited"] or edited or p.get("action") not in own.ACTIONS
            e["stages_differ"] = e["stages_differ"] or any(e.get(k) != v for k, v in this.items())
            e["stages"][stage] = True
            e["policies"].setdefault(stage, p.get("policy_id"))
    return sorted(entries.values(), key=lambda e: e["created_at"])


def _own_entry(config: dict, form_id: str) -> dict:
    for e in _own_entries(config):
        if e["id"] == form_id:
            return e
    raise HTTPException(status_code=404, detail="Rule not found")


def _own_matches(config: dict, text: str, stage: str) -> list[dict]:
    """The customer's own rules a sample matches, also those that are off."""
    from core.sigma import evaluate_rules, policy_event
    held = _own_policies(config, stage)
    if not held:
        return []
    outcomes = evaluate_rules([p["sigma_rule"] for p, _ in held], policy_event(text, None, stage))
    found = [{"id": r[0], "title": p.get("name", ""), "action": p.get("action") if _enabled(p) else "off"}
             for (p, r), o in zip(held, outcomes) if o.matched]
    return sorted(found, key=lambda m: -dlp_rules.ACTIONS.get(m["action"], 0))


def _refuse(errors: list[str]) -> None:
    if errors:
        raise HTTPException(status_code=422, detail={"message": "check the rule", "errors": errors[:20]})


def _own_store(request: Request, tenant_id: str, before: dict, form_id: str, rule: dict, done: str) -> dict:
    """Write one rule to its stages in one save, and audit it without its words."""
    from storage.custom_policies import replace_form_policies
    form, actor = rule["form"], audit_actor(request, tenant_id)
    rules = {s: own.build(rule["name"], form, s, rule["action"], form_id)
             for s in own.STAGES if rule["stages"][s]}
    try:
        config = replace_form_policies(tenant_id, form_id, rules, name=rule["name"], action=rule["action"],
                                       description=own.summary(form)[:500], enabled=rule["enabled"], actor=actor)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    if config is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        log_admin_action(action=f"tenant_{done}_own_dlp_rule", actor=actor, tenant_id=tenant_id,
                         source_ip=request.client.host if request.client else "",
                         metadata={"rule_id": form_id, "name": rule["name"], "kind": form["kind"],
                                   "words": len(form.get("words") or form.get("also") or []),
                                   "stages": rule["stages"], "action": rule["action"],
                                   "enabled": rule["enabled"], **guardrail_audit(before, config)})
    except Exception:
        pass
    return config


@router.get("/own")
def list_own_rules(request: Request):
    from storage.custom_policies import sigma_max_policies_per_stage
    tenant_id, config = _tenant(request)
    return {"tenant_id": tenant_id, "rules": _own_entries(config),
            "check_off": [s for s in own.STAGES if _held(config, s).get("enabled", True) is False],
            "used": {s: sum(map(_enabled, _held_policies(config, s))) for s in own.STAGES},
            "limit": sigma_max_policies_per_stage()}


@router.post("/own", status_code=201)
def create_own_rule(request: Request, body: dict = Body(...)):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "add a DLP rule")
    before = copy.deepcopy(_tenant(request)[1])
    rule, errors = own.validate(body)
    _refuse(errors)
    form_id = own.new_id()
    return _own_entry(_own_store(request, tenant_id, before, form_id, rule, "created"), form_id)


@router.post("/own/test")
def test_own_rule(request: Request, body: dict = Body(...)):
    """What to look for, as in a rule, and an optional ``text`` to try it on. Says
    the rule in words. The sample is not stored, logged or returned."""
    from core.sigma import evaluate_rules, policy_event
    _tenant(request)
    form, errors = own.validate_form(body)
    text = body.get("text")
    if text is not None and (not isinstance(text, str) or len(text) > MAX_SAMPLE):
        errors.append(f"The sample must be text of at most {MAX_SAMPLE} characters")
    _refuse(errors)
    out = {"summary": own.summary(form), "notes": own.notes(form), "matched": None}
    if form["kind"] == "code":
        real = [(r, "block") for r in dlp_rules.catalog().rules if r.suggested == "block"]
        if dlp_rules.scan(form["example"], real, limit_s=TEST_LIMIT_S).matches:
            out["notes"].append("The example looks like real sensitive data. "
                                "Use a made-up one with the same shape")
    if text and text.strip():
        rule = own.build("sample", form, "input", "warn", own.new_id())
        outcome = evaluate_rules([rule], policy_event(text, None, "input"))[0]
        if outcome.error:
            _refuse([outcome.error])
        out["matched"] = outcome.matched
    return out


@router.put("/own/{form_id}")
def change_own_rule(form_id: str, request: Request, body: dict = Body(...)):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "change a DLP rule")
    before = copy.deepcopy(_tenant(request)[1])
    if _own_entry(before, form_id)["edited"]:
        raise HTTPException(status_code=409, detail="This rule was edited as a Sigma rule. "
                                                    "Change it under Input & Output Guardrails")
    rule, errors = own.validate(body)
    _refuse(errors)
    return _own_entry(_own_store(request, tenant_id, before, form_id, rule, "changed"), form_id)


@router.delete("/own/{form_id}")
def delete_own_rule(form_id: str, request: Request):
    tenant_id = get_tenant_from_request(request)
    require_config_write(request, tenant_id, "delete a DLP rule")
    before = copy.deepcopy(_tenant(request)[1])
    e = _own_entry(before, form_id)
    form = {k: e[k] for k in ("kind", "words", "example", "letters", "also") if k in e}
    _own_store(request, tenant_id, before, form_id, {
        "name": e["name"], "form": form, "action": e["action"], "enabled": e["enabled"],
        "stages": dict.fromkeys(own.STAGES, False)}, "deleted")
    return {"status": "deleted", "id": form_id}
