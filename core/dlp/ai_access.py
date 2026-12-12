"""Approved AI services only: the device policy's optional `ai_access` section.

Spec: docs/specs/ai-access-allowlist.md. Stored only when set, like
agent_hooks, so tenants that never use it keep their policy hash and bundles:

    "ai_access": {
      "default": {"mode": "open" | "allowlist", "approved": ["chatgpt", "example.ai"]},
      "fleets":  {"finance": {"mode": "allowlist", "approved": ["chatgpt"]}},
      "extra_denied": ["new-ai-site.example"],
      "block_embedded_ai": false,
      "request_access": true
    }

`approved` names catalog entries (core/discovery/catalog.py) or hostnames. The
bundle carries each fleet's resolved hosts, never the raw section:

    {"mode": "allowlist", "approved": [...], "approved_names": [...],
     "denied": [...], "request_access": true}

On the device an explicit block (discovery.blocked_hosts) wins, then an
approved host is allowed (and screened as before), then a denied host is
refused. Approved-before-denied is what keeps auth.openai.com working for
ChatGPT while openai.com is denied.

Off the guard path: resolved when a bundle is built.
"""

from __future__ import annotations

import os
import re
from typing import Any, Optional

MODES = ("open", "allowlist")
MAX_APPROVED = 50
MAX_EXTRA_DENIED = 200
MAX_DENIED = 2000
#: Catalog kinds whose domains are AI websites or AI APIs a person can use
#: directly. Frameworks (LangSmith, LlamaCloud) and local runtimes are not.
DENY_KINDS = ("app", "ai_service", "agent")
_KEYS = {"default", "fleets", "extra_denied", "block_embedded_ai", "request_access"}
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

#: Hosts a product needs that sit under another entry's (or ai_hosts')
#: domain. Approving the entry approves these too, so the approved service
#: still signs in, loads and uploads. ChatGPT signs in at auth.openai.com
#: (openai.com is a default AI host) and uploads to oaiusercontent.com (an AI
#: host when file screening is on). To be confirmed from a HAR (task 0).
COMPANION_DOMAINS = {
    "chatgpt": ("auth.openai.com", "auth0.openai.com", "help.openai.com",
                "oaiusercontent.com", "oaistatic.com"),
    "microsoft-copilot": ("copilot.com",),
}

#: Shared registrable domains that also carry non-AI services. Nothing equal
#: to one of these, or a parent of one, is ever denied: denying google.com to
#: stop Gemini would take the company offline. A test holds every built-in
#: catalog domain to this.
NEVER_DENY = (
    "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "microsoftonline.com",
    "cloud.microsoft", "office.com", "live.com", "bing.com", "azure.com", "windows.net",
    "amazonaws.com", "amazon.com", "cloudflare.com", "github.com", "githubusercontent.com",
    "apple.com", "icloud.com", "x.com", "meta.com", "facebook.com", "whatsapp.com",
    "instagram.com", "baidu.com", "aliyuncs.com", "volces.com", "ibm.com", "nvidia.com",
    "votal.ai",
    # Google Search itself: its AI Mode is the google_ai_mode switch, never a
    # host to deny (docs/specs/device-agent-google-ai-mode.md).
    "www.google.com",
)


def blocked_fail_open() -> bool:
    """SHIELD_BLOCKED_HOSTS_FAIL_OPEN=on: blocked and denied hosts keep the
    PAC's DIRECT fallback under fail_mode allow, as before this spec."""
    return (os.environ.get("SHIELD_BLOCKED_HOSTS_FAIL_OPEN", "") or "").strip().lower() in (
        "1", "on", "true", "yes")


# ── validation ───────────────────────────────────────────────────────


def _bool(raw: dict, key: str, default: bool, errors: list) -> bool:
    v = raw.get(key, default)
    if not isinstance(v, bool):
        errors.append(f"ai_access.{key}: true or false")
        return default
    return v


def _setting(v: Any, where: str, errors: list) -> dict:
    if not isinstance(v, dict):
        errors.append(f"{where}: an object with mode and approved")
        return {"mode": "open", "approved": []}
    for k in v:
        if k not in ("mode", "approved"):
            errors.append(f"{where}.{k}: unknown field")
    mode = v.get("mode", "open")
    if mode not in MODES:
        errors.append(f"{where}.mode: one of {', '.join(MODES)}")
        mode = "open"
    approved = v.get("approved", [])
    if not isinstance(approved, list) or len(approved) > MAX_APPROVED:
        errors.append(f"{where}.approved: a list of at most {MAX_APPROVED} catalog ids or hostnames")
        approved = []
    clean = []
    for i, a in enumerate(approved):
        a = str(a or "").strip().lower().rstrip(".") if isinstance(a, str) else ""
        if not (_ID.match(a) or _HOST.match(a)):
            errors.append(f"{where}.approved[{i}]: a catalog id or a hostname")
            continue
        if a not in clean:
            clean.append(a)
    return {"mode": mode, "approved": sorted(clean)}


def validate(raw: Any, errors: list, *, valid_fleet, max_fleets: int) -> dict:
    """The normalized section. Appends to errors (the device policy's list)."""
    if not isinstance(raw, dict):
        errors.append("ai_access: an object with default, fleets, extra_denied, "
                      "block_embedded_ai and request_access")
        return {"default": {"mode": "open", "approved": []}, "fleets": {}}
    for k in raw:
        if k not in _KEYS:
            errors.append(f"ai_access: unknown field '{k}' (allowed: {', '.join(sorted(_KEYS))})")
    out: dict = {"default": _setting(raw.get("default", {"mode": "open", "approved": []}),
                                     "ai_access.default", errors)}
    fleets = raw.get("fleets", {})
    if not isinstance(fleets, dict) or len(fleets) > max_fleets:
        errors.append(f"ai_access.fleets: an object of at most {max_fleets} fleets")
        fleets = {}
    out["fleets"] = {}
    for fleet, s in sorted(fleets.items()):
        if not isinstance(fleet, str) or not valid_fleet(fleet):
            errors.append(f"ai_access.fleets.{fleet}: fleet id is lowercase letters, digits, . _ -")
            continue
        out["fleets"][fleet] = _setting(s, f"ai_access.fleets.{fleet}", errors)
    extra = raw.get("extra_denied", [])
    if not isinstance(extra, list) or len(extra) > MAX_EXTRA_DENIED:
        errors.append(f"ai_access.extra_denied: a list of at most {MAX_EXTRA_DENIED} hostnames")
        extra = []
    hosts = set()
    for i, h in enumerate(extra):
        h = str(h or "").strip().lower().rstrip(".")
        if not _HOST.match(h):
            errors.append(f"ai_access.extra_denied[{i}]: a hostname")
            continue
        hosts.add(h)
    if hosts:
        out["extra_denied"] = sorted(hosts)
    # Optional flags, stored only when not the default.
    if _bool(raw, "block_embedded_ai", False, errors):
        out["block_embedded_ai"] = True
    if not _bool(raw, "request_access", True, errors):
        out["request_access"] = False
    return out


# ── resolution ───────────────────────────────────────────────────────


def _under(host: str, parent: str) -> bool:
    return host == parent or host.endswith("." + parent)


def _base(pattern: str) -> Optional[str]:
    """A catalog domain pattern as a plain host the device can suffix-match:
    `*.x` becomes `x`; a pattern with an inner wildcard or a path has none."""
    p = pattern.lower().split("/")[0]
    if p.startswith("*."):
        p = p[2:]
    if "*" in p or not _HOST.match(p):
        return None
    return p


def setting_for(section: Optional[dict], fleet: str) -> dict:
    if not section:
        return {"mode": "open", "approved": []}
    return (section.get("fleets") or {}).get(fleet) or section.get("default") or \
        {"mode": "open", "approved": []}


def resolve(policy: dict, fleet: str, catalog_entries: list,
            *, ai_hosts: Optional[list] = None) -> Optional[dict]:
    """One fleet's resolved block for its bundle, or None when the tenant has
    never set ai_access (the bundle then carries nothing)."""
    section = policy.get("ai_access")
    if not section:
        return None
    r = preview(policy, fleet, catalog_entries, ai_hosts=ai_hosts)
    out = {"mode": r["mode"], "approved": r["approved"], "approved_names": r["approved_names"],
           "denied": r["denied"], "request_access": section.get("request_access", True)}
    if section.get("block_embedded_ai"):
        out["block_embedded_ai"] = True
    return out


def preview(policy: dict, fleet: str, catalog_entries: list,
            *, ai_hosts: Optional[list] = None) -> dict:
    """Everything resolve() decides plus what it dropped and why, for the
    portal preview. In open mode both lists are empty."""
    section = policy.get("ai_access") or {}
    s = setting_for(section, fleet)
    by_id = {e["id"]: e for e in catalog_entries}
    for e in list(catalog_entries):
        for old in e.get("replaces") or []:
            by_id.setdefault(old, e)
    dropped: list[dict] = []
    approved: set[str] = set()
    names: list[str] = []
    for a in s.get("approved") or []:
        e = by_id.get(a)
        if e is not None:
            if e["name"] not in names:
                names.append(e["name"])
            for d in e.get("domains") or []:
                b = _base(d)
                if b:
                    approved.add(b)
            approved.update(COMPANION_DOMAINS.get(e["id"], ()))
        elif _HOST.match(a):
            approved.add(a)
            names.append(a)
        else:
            dropped.append({"host": a, "why": "not in the AI catalog"})
    from core.dlp.device_policy import HOST_ALIASES
    for old, new in HOST_ALIASES.items():
        if old in approved:
            approved.update(new)
    if s.get("mode") != "allowlist":
        return {"mode": "open", "approved": [], "approved_names": [], "denied": [],
                "dropped": dropped, "truncated": False}

    candidates: list[str] = []          # catalog first, then ai_hosts, then extra
    for e in catalog_entries:
        if e.get("kind") not in DENY_KINDS:
            continue
        for d in e.get("domains") or []:
            b = _base(d)
            if b is None:
                dropped.append({"host": d, "why": "pattern with an inner wildcard"})
            elif b not in candidates:
                candidates.append(b)
    for h in list(ai_hosts or []) + list(section.get("extra_denied") or []):
        h = h.lower()
        if h not in candidates:
            candidates.append(h)
    denied: list[str] = []
    for h in candidates:
        if any(_under(h, a) for a in approved):
            continue                     # the approved service itself, or part of it
        floor = next((n for n in NEVER_DENY if _under(n, h)), None)
        if floor:
            dropped.append({"host": h, "why": f"would also block {floor}"})
            continue
        denied.append(h)
    truncated = len(denied) > MAX_DENIED
    denied = sorted(denied[:MAX_DENIED])
    return {"mode": "allowlist", "approved": sorted(approved), "approved_names": names,
            "denied": denied, "dropped": dropped, "truncated": truncated}


# ── request access (task 6) ──────────────────────────────────────────

SITE_SCOPES = ("fleet", "company")


def site_target(policy: dict, fleet: str, catalog_entries: list, host: str,
                *, ai_hosts: Optional[list] = None) -> tuple[Optional[dict], str]:
    """(target, "") when a person on `fleet` may ask for `host`: the fleet is in
    allowlist mode, request access is on, and the host is denied (not
    approved, not an explicit inventory block). target = {host, entry_id,
    name, fleet}: entry_id is the catalog entry the host belongs to, so an
    approval approves the whole service, or "" for a host outside the catalog.
    (None, why) otherwise: request_access_off, not_denied, blocked."""
    section = policy.get("ai_access") or {}
    h = (host or "").strip().lower().rstrip(".").split(":")[0]
    if not _HOST.match(h):
        return None, "not_denied"
    if section.get("request_access") is False:
        return None, "request_access_off"
    blocked = (policy.get("discovery") or {}).get("blocked_hosts") or []
    if any(_under(h, b.lower()) for b in blocked):
        return None, "blocked"                # an admin's explicit block: not appealable
    r = preview(policy, fleet, catalog_entries, ai_hosts=ai_hosts)
    if r["mode"] != "allowlist":
        return None, "request_access_off"
    if any(_under(h, a) for a in r["approved"]) or not any(_under(h, d) for d in r["denied"]):
        return None, "not_denied"
    # The entry whose domain is the closest match (gemini.google.com is
    # Gemini's, even if another entry lists a broader Google domain).
    entry, best = None, 0
    for e in catalog_entries:
        if e.get("kind") not in DENY_KINDS:
            continue
        for d in e.get("domains") or []:
            b = _base(d)
            if b and _under(h, b) and len(b) > best:
                entry, best = e, len(b)
    if entry is None:
        return {"host": h, "entry_id": "", "name": h, "fleet": fleet}, ""
    return {"host": h, "entry_id": entry["id"], "name": entry["name"], "fleet": fleet}, ""


def site_sha(target: dict) -> str:
    """A site request's identity: one open request per person per service."""
    import hashlib
    return hashlib.sha256(("site:" + (target.get("entry_id") or target["host"])).encode()).hexdigest()


def grant_site(policy: dict, target: dict, scope: str) -> dict:
    """A copy of the policy with the requested service approved. "fleet": the
    requester's fleet only (it gets its own override, copied from the default,
    if it had none). "company": the default and every fleet override, so no
    fleet with its own list is left out. Validation is the caller's."""
    what = target.get("entry_id") or target["host"]
    fleet = target.get("fleet") or "default"
    section = policy.get("ai_access") or {}
    if scope == "fleet":
        if fleet == "default" and fleet not in (section.get("fleets") or {}):
            # The default fleet with no override of its own reads the default.
            return approve_entry(policy, what, approve=True)
        return approve_entry(policy, what, approve=True, fleet=fleet)
    out = approve_entry(policy, what, approve=True)
    for f in list((out["ai_access"].get("fleets") or {})):
        out = approve_entry(out, what, approve=True, fleet=f)
    return out


def approve_entry(policy: dict, entry_id: str, *, approve: bool, fleet: Optional[str] = None) -> dict:
    """A copy of the policy with a catalog entry added to (or removed from)
    the default's or one fleet's approved list. Validation is the caller's."""
    import copy
    p = copy.deepcopy(policy)
    section = p.setdefault("ai_access", {"default": {"mode": "open", "approved": []}, "fleets": {}})
    if fleet:
        target = section.setdefault("fleets", {}).setdefault(
            fleet, copy.deepcopy(section.get("default") or {"mode": "open", "approved": []}))
    else:
        target = section.setdefault("default", {"mode": "open", "approved": []})
    lst = [a for a in target.get("approved") or [] if a != entry_id]
    if approve:
        lst.append(entry_id)
    target["approved"] = sorted(lst)
    return p
