"""AI app access and exception settings by user, group and department
(docs/specs/identity-ai-access-exceptions.md §3).

A team rule (``policy_scopes.rules[]``) may carry two optional sections:

    "ai_access":  {"mode": "inherit" | "open" | "allowlist",
                   "approved": [catalog id or host, <= 50],
                   "blocked":  [catalog id or host, <= 200]}
    "exceptions": {"requests": "inherit" | "on" | "off",
                   "non_appealable": [guardrail name],
                   "approvers": [member email, <= 20]}

A person's chain (core.identity_scopes) picks the rules that apply; the
layers run least to most specific (fleet, dept, group, user). The result for
AI apps has the fleet bundle's shape (core.dlp.ai_access.resolve) plus
``blocked`` and ``from``, so the agent enforces it with the code it already has.

Pure: no Redis, no request objects. Imports core.identity_scopes and
core.dlp.ai_access only, never the directory package.
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable, Optional, Sequence

from core import identity_scopes as ids
from core.dlp import ai_access as aa

FLAG_ENV = "SHIELD_IDENTITY_APP_ACCESS"

AI_MODES = ("inherit", "open", "allowlist")
REQUEST_MODES = ("inherit", "on", "off")
MAX_APPROVED = aa.MAX_APPROVED          # 50
MAX_BLOCKED = 200
MAX_APPROVERS = 20
MAX_NON_APPEALABLE = 50
MAX_RULES_ON_RECORD = 20
SECTIONS = ("ai_access", "exceptions")
_AI_KEYS = ("mode", "approved", "blocked")
_EXC_KEYS = ("requests", "non_appealable", "approvers")
_GUARDRAIL = re.compile(r"^[a-z0-9_]{1,64}$")
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,63}$")


def enabled() -> bool:
    """SHIELD_IDENTITY_APP_ACCESS=off is the kill switch (§5). On by default:
    nothing happens until a rule carries a section anyway."""
    return (os.environ.get(FLAG_ENV, "on") or "on").strip().lower() not in (
        "0", "off", "false", "no")


# ── validation ───────────────────────────────────────────────────────


def _entries(v: Any, where: str, limit: int, errors: list) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > limit:
        errors.append(f"{where}: a list of at most {limit} catalog ids or hostnames")
        return []
    out: list[str] = []
    for i, a in enumerate(v):
        a = a.strip().lower().rstrip(".") if isinstance(a, str) else ""
        if not (aa._ID.match(a) or aa._HOST.match(a)):
            errors.append(f"{where}[{i}]: a catalog id or a hostname")
            continue
        if any(aa._under(n, a) for n in aa.NEVER_DENY) and where.endswith(".blocked"):
            errors.append(f"{where}[{i}]: '{a}' would also block a shared service, block the AI app instead")
            continue
        if a not in out:
            out.append(a)
    return sorted(out)


def normalize_ai_access(raw: Any, where: str, errors: list) -> Optional[dict]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        errors.append(f"{where}: an object with mode, approved and blocked")
        return None
    for k in raw:
        if k not in _AI_KEYS:
            errors.append(f"{where}.{k}: unknown field")
    mode = raw.get("mode", "inherit")
    if mode not in AI_MODES:
        errors.append(f"{where}.mode: one of {', '.join(AI_MODES)}")
        mode = "inherit"
    approved = _entries(raw.get("approved"), f"{where}.approved", MAX_APPROVED, errors)
    blocked = _entries(raw.get("blocked"), f"{where}.blocked", MAX_BLOCKED, errors)
    both = sorted(set(approved) & set(blocked))
    if both:
        errors.append(f"{where}: {', '.join(both)} cannot be both approved and blocked")
    return {"mode": mode, "approved": approved, "blocked": blocked}


def normalize_exceptions(raw: Any, where: str, errors: list) -> Optional[dict]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        errors.append(f"{where}: an object with requests, non_appealable and approvers")
        return None
    for k in raw:
        if k not in _EXC_KEYS:
            errors.append(f"{where}.{k}: unknown field")
    requests = raw.get("requests", "inherit")
    if requests not in REQUEST_MODES:
        errors.append(f"{where}.requests: one of {', '.join(REQUEST_MODES)}")
        requests = "inherit"
    names = raw.get("non_appealable") or []
    if not isinstance(names, list) or len(names) > MAX_NON_APPEALABLE or not all(
            isinstance(n, str) and _GUARDRAIL.match(n) for n in names):
        errors.append(f"{where}.non_appealable: up to {MAX_NON_APPEALABLE} guardrail names "
                      "(lowercase, digits, _)")
        names = []
    approvers = raw.get("approvers") or []
    clean: list[str] = []
    if not isinstance(approvers, list) or len(approvers) > MAX_APPROVERS:
        errors.append(f"{where}.approvers: a list of at most {MAX_APPROVERS} emails")
        approvers = []
    for i, e in enumerate(approvers):
        e = e.strip().lower() if isinstance(e, str) else ""
        if not _EMAIL.match(e):
            errors.append(f"{where}.approvers[{i}]: an email address")
            continue
        if e not in clean:
            clean.append(e)
    return {"requests": requests, "non_appealable": sorted(set(names)), "approvers": sorted(clean)}


def section_errors(rule: dict, where: str) -> list[str]:
    """Shape errors of a rule's ai_access and exceptions (no store reads).
    Approver membership is checked by the write route (approver_errors)."""
    errors: list[str] = []
    normalize_ai_access(rule.get("ai_access"), f"{where}.ai_access", errors)
    normalize_exceptions(rule.get("exceptions"), f"{where}.exceptions", errors)
    return errors


def approver_errors(rule: dict, where: str, is_member) -> list[str]:
    """Each approver must be a member of the tenant. `is_member(email)`."""
    exc = rule.get("exceptions")
    out = []
    for e in (exc.get("approvers") if isinstance(exc, dict) else None) or []:
        try:
            ok = bool(is_member(e))
        except Exception:       # noqa: BLE001 - an unreadable store refuses the save
            ok = False
        if not ok:
            out.append(f"{where}.exceptions.approvers: {e} is not a member of this workspace")
    return out


# ── chains ───────────────────────────────────────────────────────────


def _rules(tenant_config: Optional[dict]) -> dict:
    scopes = (tenant_config or {}).get("policy_scopes") or {}
    return {r["id"]: r for r in (scopes.get("rules") or ())
            if isinstance(r, dict) and isinstance(r.get("id"), str)}


def _by_layer(chain: Sequence) -> list[tuple[str, list]]:
    chain = ids.canonical(chain)
    return [(layer, [l for l in chain if l[0] == layer]) for layer in ids.LAYERS
            if any(l[0] == layer for l in chain)]


def _top(links: list, rules: dict, section: str) -> list[tuple[tuple, dict]]:
    """The links of one layer whose rule carries `section`, at the highest
    priority among them."""
    have = [(l, rules[l[1]][section]) for l in links
            if isinstance((rules.get(l[1]) or {}).get(section), dict)]
    if not have:
        return []
    best = max(l[2] for l, _s in have)
    return [(l, s) for l, s in have if l[2] == best]


def touches(tenant_config: Optional[dict], chain: Sequence) -> bool:
    """Whether any rule on the chain carries a section."""
    rules = _rules(tenant_config)
    return any(isinstance((rules.get(l[1]) or {}).get(s), dict)
               for l in ids.canonical(chain) for s in SECTIONS)


def any_sections(tenant_config: Optional[dict]) -> bool:
    return any(isinstance(r.get(s), dict) for r in _rules(tenant_config).values() for s in SECTIONS)


def rule_ids(chain: Sequence) -> list[str]:
    """The rule ids on a chain, in order, at most MAX_RULES_ON_RECORD."""
    out: list[str] = []
    for l in ids.canonical(chain):
        if l[1] not in out:
            out.append(l[1])
    return out[:MAX_RULES_ON_RECORD]


def reported_users(seen: dict) -> list[str]:
    """The user keys a device's heartbeat reported (device_seen): console,
    sessions, recent users. Only these may name a person (§5)."""
    out: list[str] = []
    console = (seen.get("console_user") or {}).get("key") if isinstance(seen, dict) else None
    sessions = seen.get("sessions") if isinstance(seen, dict) else None
    recent = seen.get("recent_users") if isinstance(seen, dict) else None
    for k in [console] + [s.get("key") for s in sessions or () if isinstance(s, dict)] \
            + [u.get("key") for u in recent or () if isinstance(u, dict)]:
        if isinstance(k, str) and k and k not in out:
            out.append(k)
    return out


# ── §3.1 AI apps ─────────────────────────────────────────────────────


def _layer_ai(top: list) -> tuple[Optional[str], Optional[set], set, str]:
    """(mode or None for inherit, approved set or None, blocked, link tag)
    for one layer's highest-priority peers."""
    modes = [s.get("mode", "inherit") for _l, s in top]
    set_modes = [m for m in modes if m != "inherit"]
    mode = None
    if set_modes:
        mode = "allowlist" if "allowlist" in set_modes else "open"
    lists = [set(s.get("approved") or []) for _l, s in top
             if s.get("approved") or s.get("mode") == "allowlist"]
    approved = set.intersection(*lists) if lists else None
    blocked: set = set()
    for _l, s in top:
        blocked |= set(s.get("blocked") or [])
    tag = next((f"{l[0]}:{l[1]}" for (l, s) in top if s.get("mode", "inherit") == mode), "")
    return mode, approved, blocked, tag


def _expand(entries: Iterable[str], by_id: dict) -> list[str]:
    """Catalog ids and hosts as hosts the device suffix-matches. Unknown
    ids are skipped (a removed catalog entry)."""
    out: set = set()
    for a in entries:
        e = by_id.get(a)
        if e is not None:
            for d in e.get("domains") or []:
                b = aa._base(d)
                if b:
                    out.add(b)
        elif aa._HOST.match(a):
            out.add(a)
    return sorted(h for h in out if not any(aa._under(n, h) for n in aa.NEVER_DENY))


def resolve_ai_access(tenant_config: Optional[dict], policy: dict, fleet: str, chain: Sequence,
                      catalog_entries: list, *, requests_off: bool = False) -> dict:
    """This person's AI apps: the fleet bundle's shape plus ``blocked`` (their
    hosts to refuse on top of the tenant's inventory blocks) and ``from``."""
    rules = _rules(tenant_config)
    section = policy.get("ai_access") or {}
    base = aa.setting_for(section, fleet)
    mode = base.get("mode", "open")
    approved: set = set(base.get("approved") or [])
    blocked: set = set()
    src = "fleet" if fleet in (section.get("fleets") or {}) else "default"
    for _layer, links in _by_layer(chain):
        top = _top(links, rules, "ai_access")
        if not top:
            continue
        lmode, lapproved, lblocked, tag = _layer_ai(top)
        if lmode is not None:
            mode, approved, src = lmode, set(lapproved or ()), tag
        elif lapproved:
            approved |= lapproved
        blocked -= lapproved or set()
        blocked |= lblocked
    approved -= blocked
    synth = dict(policy)
    synth["ai_access"] = {k: v for k, v in section.items() if k not in ("default", "fleets")}
    synth["ai_access"]["default"] = {"mode": mode, "approved": sorted(approved)}
    synth["ai_access"]["fleets"] = {}
    out = aa.resolve(synth, fleet, catalog_entries, ai_hosts=policy.get("ai_hosts")) or {}
    by_id = {e["id"]: e for e in catalog_entries}
    for e in list(catalog_entries):
        for old in e.get("replaces") or []:
            by_id.setdefault(old, e)
    out["blocked"] = _expand(blocked, by_id)
    if requests_off:
        out["request_access"] = False
    out["from"] = src
    return out


# ── §3.2 exception settings ──────────────────────────────────────────


def resolve_exceptions(tenant_config: Optional[dict], chain: Sequence, tenant_settings: dict) -> dict:
    """{requests: bool, requests_from, non_appealable, approvers,
    approvers_from, rules}. With nothing set, the tenant's `enabled`."""
    rules = _rules(tenant_config)
    requests: Optional[str] = None
    req_from = "tenant"
    names = set(tenant_settings.get("non_appealable") or [])
    approvers: list[str] = []
    appr_from = ""
    for layer, links in _by_layer(chain):
        top = _top(links, rules, "exceptions")
        set_vals = [s.get("requests", "inherit") for _l, s in top
                    if s.get("requests", "inherit") != "inherit"]
        if set_vals:
            requests = "off" if "off" in set_vals else "on"
            req_from = next(f"{l[0]}:{l[1]}" for l, s in top if s.get("requests") == requests)
        for l in links:
            s = (rules.get(l[1]) or {}).get("exceptions")
            if isinstance(s, dict):
                names |= set(s.get("non_appealable") or [])
        here: list[str] = []
        for l in links:
            s = (rules.get(l[1]) or {}).get("exceptions")
            for e in (s.get("approvers") if isinstance(s, dict) else None) or []:
                if e not in here:
                    here.append(e)
        if here:
            approvers, appr_from = sorted(here), layer
    on = bool(tenant_settings.get("enabled")) if requests is None else requests == "on"
    return {"requests": on, "requests_from": req_from, "non_appealable": sorted(names),
            "approvers": approvers, "approvers_from": appr_from, "rules": rule_ids(chain)}


def approvers_for(tenant_config: Optional[dict], rule_list: Sequence[str]) -> dict[str, list[str]]:
    """{rule id: approvers} for the rules a request recorded, from current
    settings (§5: removing someone from a rule removes their rights at once)."""
    rules = _rules(tenant_config)
    out = {}
    for rid in rule_list or ():
        s = (rules.get(rid) or {}).get("exceptions")
        names = [e for e in (s.get("approvers") if isinstance(s, dict) else None) or []]
        if names:
            out[rid] = list(names)
    return out


def rules_approved_by(tenant_config: Optional[dict], email: str) -> list[str]:
    """The rule ids naming this email as an approver."""
    e = (email or "").strip().lower()
    if not e:
        return []
    return sorted(rid for rid, r in _rules(tenant_config).items()
                  if isinstance(r.get("exceptions"), dict)
                  and e in (r["exceptions"].get("approvers") or []))
