"""AI sites that are not in the catalog (docs/specs/unknown-ai-sites.md, task 1).

Laptops (device agent observe mode, the extension's collector) and imported
DNS or proxy logs report the domains they saw that are not catalog AI hosts
and not on the common-sites list. This module keeps them per tenant as
candidates, with the devices that visited them, until Shield classifies them
(task 2) and an admin decides (task 3).

Off unless the tenant turned it on (tenant config `discovery.unknown_ai`);
SHIELD_UNKNOWN_AI_DISCOVERY=off stops collection for every tenant.

Storage (per tenant, 30 days from the last sighting):
  discovery:unk:{tenant}:candidates     hash  domain -> {first, last, hits, sources}
  discovery:unk:{tenant}:dev:{domain}   set   device ids that visited (at most 200)
  discovery:unk:{tenant}:status         hash  domain -> {status, by, at}
  discovery:unk:{tenant}:meta           hash  dropped -> candidates refused at the cap

The spec names one status key per domain; a hash per tenant holds the same
thing and can be listed and pruned without a key scan.

Privacy: only domain names and counts are kept. A domain marked not AI loses
its device set (only the count stays), so the store never becomes a browsing
history; device ids are kept only for pending and AI domains.

Never on the guard path: called from the device heartbeat (in a worker
thread), the extension's report and log imports.
"""
from __future__ import annotations

import functools
import ipaddress
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Iterable, Optional

from core.discovery import catalog as cat

KILL_ENV = "SHIELD_UNKNOWN_AI_DISCOVERY"
SOURCES = ("device_agent", "extension", "log_imports")
STATUSES = ("pending", "ai", "not_ai", "added", "blocked")
TTL_S = 30 * 24 * 3600
MAX_PER_REPORT = 500
MAX_CANDIDATES = 50_000
MAX_DEVICES = 200
MAX_EXCLUDES = 200

#: Hosting where each subdomain is someone else's site: a candidate is the
#: full site name there (acme-chat.vercel.app), not the hosting domain.
SHARED_HOSTING = (
    "vercel.app", "pages.dev", "workers.dev", "hf.space", "huggingface.co", "netlify.app",
    "github.io", "gitlab.io", "onrender.com", "herokuapp.com", "streamlit.app", "replit.app",
    "repl.co", "glitch.me", "fly.dev", "web.app", "firebaseapp.com", "azurewebsites.net",
    "azurestaticapps.net", "gradio.live", "ngrok-free.app", "ngrok.io", "ngrok.app",
    "railway.app", "up.railway.app", "deno.dev", "surge.sh", "lovable.app", "bolt.host",
    "framer.website", "webflow.io", "wixsite.com", "carrd.co", "notion.site", "modal.run",
    "run.app", "appspot.com", "cloudfunctions.net", "amplifyapp.com", "elasticbeanstalk.com",
)

_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".arpa",
                   ".intranet", ".invalid")
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


# ── settings ────────────────────────────────────────────────────────────────

DEFAULTS = {"enabled": False,
            "sources": {"device_agent": True, "extension": False, "log_imports": True},
            "min_devices": 1, "exclude_domains": [], "auto_category_webhook": True}


def kill_switch_on() -> bool:
    return os.environ.get(KILL_ENV, "").strip().lower() in ("off", "0", "false", "no")


def _host_ok(h: str) -> bool:
    parts = h.split(".")
    return len(parts) >= 2 and len(h) <= 253 and all(_LABEL.match(p) for p in parts)


def normalize_settings(block: Any) -> dict:
    b = block if isinstance(block, dict) else {}
    src = b.get("sources") if isinstance(b.get("sources"), dict) else {}
    try:
        min_dev = int(b.get("min_devices") or 1)
    except (TypeError, ValueError):
        min_dev = 1
    excl = b.get("exclude_domains") if isinstance(b.get("exclude_domains"), list) else []
    excl = [h for h in dict.fromkeys(cat.normalize_host(str(x)).lstrip("*.") for x in excl) if _host_ok(h)]
    return {"enabled": b.get("enabled") is True,
            "sources": {s: (src.get(s) is True) if s in src else DEFAULTS["sources"][s] for s in SOURCES},
            "min_devices": max(1, min(50, min_dev)),
            "exclude_domains": excl[:MAX_EXCLUDES],
            "auto_category_webhook": b.get("auto_category_webhook") is not False}


def validate_settings(body: Any) -> tuple[dict, list[str]]:
    """Strict check for the portal: (normalized, errors)."""
    if not isinstance(body, dict):
        return normalize_settings({}), ["settings must be a JSON object"]
    errors: list[str] = []
    errors += [f"unknown field {k!r}" for k in body if k not in DEFAULTS]
    for k in ("enabled", "auto_category_webhook"):
        if k in body and not isinstance(body[k], bool):
            errors.append(f"{k} must be true or false")
    src = body.get("sources")
    if "sources" in body:
        if not isinstance(src, dict):
            errors.append("sources must be an object")
        else:
            errors += [f"unknown source {k!r}" for k in src if k not in SOURCES]
            errors += [f"sources.{k} must be true or false" for k, v in src.items()
                       if k in SOURCES and not isinstance(v, bool)]
    if "min_devices" in body and (not isinstance(body["min_devices"], int) or isinstance(body["min_devices"], bool)
                                  or not 1 <= body["min_devices"] <= 50):
        errors.append("min_devices must be a whole number from 1 to 50")
    ex = body.get("exclude_domains")
    if "exclude_domains" in body:
        if not isinstance(ex, list) or len(ex) > MAX_EXCLUDES:
            errors.append(f"exclude_domains must be a list of at most {MAX_EXCLUDES} domains")
        else:
            errors += [f"exclude_domains: {x!r} is not a domain" for x in ex
                       if not isinstance(x, str) or not _host_ok(cat.normalize_host(x).lstrip("*."))]
    return normalize_settings(body), errors


def tenant_settings(tenant_config: Optional[dict]) -> Optional[dict]:
    """The tenant's settings when unknown AI discovery is on, else None."""
    if kill_switch_on() or not isinstance(tenant_config, dict):
        return None
    disc = tenant_config.get("discovery") if isinstance(tenant_config.get("discovery"), dict) else {}
    s = normalize_settings(disc.get("unknown_ai"))
    return s if s["enabled"] else None


def settings_for(tenant_id: str) -> Optional[dict]:
    if kill_switch_on() or not tenant_id:
        return None
    try:
        from storage.tenant_store import get_tenant
        return tenant_settings(get_tenant(tenant_id))
    except Exception:
        return None


# ── which hosts are candidates ──────────────────────────────────────────────

@functools.lru_cache(maxsize=1)
def common_domains() -> frozenset:
    path = Path(__file__).with_name("common_domains.txt")
    return frozenset(line.strip().lower() for line in path.read_text().splitlines()
                     if line.strip() and not line.startswith("#"))


def site_of(host: str) -> str:
    """The name a candidate is kept under: the registrable domain, or the full
    site on shared hosting (acme-chat.vercel.app)."""
    h = cat.normalize_host(host)
    for suffix in sorted(SHARED_HOSTING, key=len, reverse=True):
        if h.endswith("." + suffix):
            label = h[: -len(suffix) - 1].split(".")[-1]
            return f"{label}.{suffix}"
    return cat.registrable_domain(h)


def _excluded(host: str, excludes: Iterable[str]) -> bool:
    return any(host == e or host.endswith("." + e) for e in excludes)


def candidate(host: str, catalog: Optional[list] = None, excludes: Iterable[str] = ()) -> Optional[str]:
    """The candidate name for a visited host, or None when it is not one: not
    a public host name, a catalog AI host, a Shield host, a common site, or
    excluded by the tenant."""
    h = cat.normalize_host(host)
    if not h or not _host_ok(h) or h.endswith(_LOCAL_SUFFIXES) or h in ("localhost",):
        return None
    try:
        ipaddress.ip_address(h)
        return None
    except ValueError:
        pass
    if cat.is_shield_host(h) or cat.match_domain(h, catalog) is not None:
        return None
    site = site_of(h)
    common = common_domains()
    if h in common or site in common:
        return None
    if _excluded(h, excludes):
        return None
    return site


# ── storage ─────────────────────────────────────────────────────────────────

def _r():
    from storage.tenant_store import _get_redis
    return _get_redis()


def _fb() -> dict:
    from storage.tenant_store import _fallback_store
    return _fallback_store


def _s(v):
    return v.decode() if isinstance(v, bytes) else v


def _cand_key(t: str) -> str:
    return f"discovery:unk:{t}:candidates"


def _dev_key(t: str, domain: str) -> str:
    return f"discovery:unk:{t}:dev:{domain}"


def _status_key(t: str) -> str:
    return f"discovery:unk:{t}:status"


def _meta_key(t: str) -> str:
    return f"discovery:unk:{t}:meta"


QUEUE_KEY = "discovery:unk:queue"      # tenants with domains waiting for the classifier


def enqueue(tenant_id: str) -> None:
    r = _r()
    if r:
        r.sadd(QUEUE_KEY, tenant_id)
    else:
        _fb().setdefault(QUEUE_KEY, set()).add(tenant_id)


def dequeue(tenant_id: str) -> None:
    r = _r()
    if r:
        r.srem(QUEUE_KEY, tenant_id)
    else:
        (_fb().get(QUEUE_KEY) or set()).discard(tenant_id)


def queued_tenants() -> list[str]:
    return _smembers(QUEUE_KEY)


def _hgetall(key: str) -> dict:
    r = _r()
    raw = r.hgetall(key) if r else dict(_fb().get(key) or {})
    return {_s(k): _s(v) for k, v in (raw or {}).items()}


def _hget(key: str, field: str):
    r = _r()
    return _s(r.hget(key, field) if r else (_fb().get(key) or {}).get(field))


def _hset(key: str, field: str, value: str) -> None:
    r = _r()
    if r:
        r.hset(key, field, value)
        r.expire(key, TTL_S)
    else:
        _fb().setdefault(key, {})[field] = value


def _hdel(key: str, field: str) -> None:
    r = _r()
    if r:
        r.hdel(key, field)
    else:
        (_fb().get(key) or {}).pop(field, None)


def _hlen(key: str) -> int:
    r = _r()
    return int(r.hlen(key)) if r else len(_fb().get(key) or {})


def _hincr(key: str, field: str, n: int = 1) -> None:
    r = _r()
    if r:
        r.hincrby(key, field, n)
        r.expire(key, TTL_S)
    else:
        d = _fb().setdefault(key, {})
        d[field] = str(int(d.get(field) or 0) + n)


def _sadd_capped(key: str, member: str, cap: int) -> None:
    r = _r()
    if r:
        if r.sismember(key, member) or int(r.scard(key)) < cap:
            r.sadd(key, member)
        r.expire(key, TTL_S)
    else:
        s = _fb().setdefault(key, set())
        if member in s or len(s) < cap:
            s.add(member)


def _smembers(key: str) -> list[str]:
    r = _r()
    raw = r.smembers(key) if r else set(_fb().get(key) or ())
    return sorted(_s(m) for m in raw or ())


def _scard(key: str) -> int:
    r = _r()
    return int(r.scard(key)) if r else len(_fb().get(key) or ())


def _delete(key: str) -> None:
    r = _r()
    if r:
        r.delete(key)
    else:
        _fb().pop(key, None)


def _loads(raw) -> dict:
    try:
        v = json.loads(raw) if raw else {}
        return v if isinstance(v, dict) else {}
    except (TypeError, ValueError):
        return {}


def status_of(tenant_id: str, domain: str) -> Optional[dict]:
    v = _loads(_hget(_status_key(tenant_id), domain))
    return v or None


def set_status(tenant_id: str, domain: str, status: str, *, actor: str = "", now: Optional[int] = None) -> dict:
    if status not in STATUSES:
        raise ValueError(f"status: one of {', '.join(STATUSES)}")
    v = {"status": status, "by": actor[:200], "at": int(now or time.time())}
    _hset(_status_key(tenant_id), domain, json.dumps(v))
    if status == "not_ai":
        _delete(_dev_key(tenant_id, domain))        # privacy: no devices for ordinary sites
    return v


def _evict_one(tenant_id: str) -> bool:
    """At the cap: drop the not-AI candidate seen longest ago. False if none."""
    statuses = _hgetall(_status_key(tenant_id))
    not_ai = [d for d, raw in statuses.items() if _loads(raw).get("status") == "not_ai"]
    if not not_ai:
        return False
    cands = _hgetall(_cand_key(tenant_id))
    oldest = min(not_ai, key=lambda d: _loads(cands.get(d)).get("last", 0))
    _hdel(_cand_key(tenant_id), oldest)
    _hdel(_status_key(tenant_id), oldest)
    return True


def record(tenant_id: str, source: str, seen: Any, *, device_id: str = "",
           settings: Optional[dict] = None, catalog: Optional[list] = None,
           now: Optional[int] = None) -> dict:
    """Record domains a source saw: [{"d": host, "n": count}, ...]. Hosts are
    filtered again here (clients filter too). Returns {"accepted", "dropped",
    "new": [domains seen for the first time]}. Nothing is kept when the tenant
    has not turned discovery on, or has turned this source off."""
    out = {"accepted": 0, "dropped": 0, "new": []}
    s = settings if settings is not None else settings_for(tenant_id)
    if not s or not s["enabled"] or not s["sources"].get(source) or not isinstance(seen, list):
        return out
    now = int(now or time.time())
    if catalog is None:
        catalog = cat.entries(tenant_id)
    # Aggregate first: one report may name several hosts of one site.
    agg: dict[str, int] = {}
    for item in seen[:MAX_PER_REPORT]:
        if not isinstance(item, dict):
            continue
        site = candidate(str(item.get("d") or ""), catalog, s["exclude_domains"])
        if not site:
            out["dropped"] += 1
            continue
        try:
            n = max(1, min(1_000_000, int(item.get("n") or 1)))
        except (TypeError, ValueError):
            n = 1
        agg[site] = agg.get(site, 0) + n
    out["dropped"] += max(0, len(seen) - MAX_PER_REPORT)
    ckey = _cand_key(tenant_id)
    for site, n in agg.items():
        prev = _loads(_hget(ckey, site))
        if not prev:
            if _hlen(ckey) >= MAX_CANDIDATES and not _evict_one(tenant_id):
                _hincr(_meta_key(tenant_id), "dropped", 1)
                out["dropped"] += 1
                continue
            prev = {"first": now, "last": now, "hits": 0, "sources": []}
            out["new"].append(site)
        prev["last"] = max(int(prev.get("last") or 0), now)
        prev["hits"] = int(prev.get("hits") or 0) + n
        if source not in prev.get("sources", []):
            prev["sources"] = sorted(set(prev.get("sources") or []) | {source})
        _hset(ckey, site, json.dumps(prev))
        st = status_of(tenant_id, site)
        if st is None:
            set_status(tenant_id, site, "pending", actor="discovery", now=now)
            st = {"status": "pending"}
        if device_id and st.get("status") != "not_ai":
            _sadd_capped(_dev_key(tenant_id, site), device_id[:120], MAX_DEVICES)
        out["accepted"] += 1
    if out["new"]:
        enqueue(tenant_id)
    return out


def _classification(domain: str) -> Optional[dict]:
    try:
        from core.discovery.classify import cached
        return cached(domain)
    except Exception:
        return None


def listing(tenant_id: str, *, status: str = "", limit: int = 500, with_class: bool = True) -> list[dict]:
    """Candidates, most recently seen first, with status and device count.
    The devices themselves only for pending and AI domains."""
    cands = _hgetall(_cand_key(tenant_id))
    statuses = _hgetall(_status_key(tenant_id))
    rows = []
    for domain, raw in cands.items():
        c = _loads(raw)
        st = _loads(statuses.get(domain)) or {"status": "pending"}
        if status and st.get("status") != status:
            continue
        keep_devices = st.get("status") in ("pending", "ai")
        cls = _classification(domain) if with_class else None
        rows.append({"domain": domain, "first_seen": c.get("first"), "last_seen": c.get("last"),
                     "hits": c.get("hits", 0), "sources": c.get("sources", []),
                     "status": st.get("status"), "decided_by": st.get("by") or "",
                     "decided_at": st.get("at"),
                     "device_count": _scard(_dev_key(tenant_id, domain)) if keep_devices else 0,
                     "devices": _smembers(_dev_key(tenant_id, domain))[:50] if keep_devices else [],
                     **({"category": cls.get("category"), "confidence": cls.get("confidence"),
                         "evidence": cls.get("evidence") or [], "classified_by": cls.get("source"),
                         "checked_at": cls.get("checked_at")} if cls else {})})
    rows.sort(key=lambda r: r["last_seen"] or 0, reverse=True)
    return rows[:limit]


def dropped_count(tenant_id: str) -> int:
    try:
        return int(_hget(_meta_key(tenant_id), "dropped") or 0)
    except (TypeError, ValueError):
        return 0


# ── decisions (task 3) ──────────────────────────────────────────────────────

DECISIONS = ("add", "block", "not_ai")


class DecisionError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def catalog_id_for(domain: str) -> str:
    return ("unk-" + re.sub(r"[^a-z0-9._-]+", "-", domain.lower()))[:64]


def _to_catalog(tenant_id: str, domain: str, category: str) -> str:
    """The tenant's own catalog entry for this site (kept if already there),
    and its AI Inventory entry. Returns the inventory entry id."""
    from core.discovery import inventory
    from storage.tenant_store import kv_set
    cid = catalog_id_for(domain)
    custom = [e for e in cat._custom(tenant_id) if isinstance(e, dict)]
    if not any(e.get("id") == cid for e in custom):
        shared = site_of(domain) != cat.registrable_domain(domain)
        domains = [domain] if shared else [domain, f"*.{domain}"]
        try:
            entries = cat.validate_custom(custom + [{"id": cid, "name": domain, "kind": "ai_service",
                                                     "vendor": category or "", "domains": domains}])
        except ValueError as e:
            raise DecisionError(f"the catalog cannot take this site: {e}", 409)
        kv_set(f"discovery_catalog:{tenant_id}", entries)
    inventory.record(tenant_id, "custom", [{"kind": "catalog", "catalog_id": cid}])
    return f"catalog:{cid}"


def decide(tenant_id: str, domain: str, decision: str, *, actor: str = "") -> dict:
    """An admin's decision on a candidate:
      add     a tenant catalog entry, and its hosts inspected by laptops
              (the device policy's ai_hosts, at the next bundle sync)
      block   a tenant catalog entry, and its hosts in discovery.blocked_hosts
      not_ai  marked not AI: its devices are forgotten
    Returns {domain, decision, status, entry_id?, hosts?, added?, removed?}."""
    if decision not in DECISIONS:
        raise DecisionError(f"decision: one of {', '.join(DECISIONS)}", 422)
    domain = cat.normalize_host(domain)
    if not _hget(_cand_key(tenant_id), domain):
        raise DecisionError(f"no unknown AI site '{domain}'", 404)
    if decision == "not_ai":
        st = set_status(tenant_id, domain, "not_ai", actor=actor)
        return {"domain": domain, "decision": decision, "status": st["status"]}
    from core.discovery import actions
    cls = _classification(domain) or {}
    entry_id = _to_catalog(tenant_id, domain, cls.get("category") or "")
    try:
        out = actions.apply(tenant_id, entry_id, "inspect" if decision == "add" else "block", actor=actor)
    except actions.ActionError as e:
        raise DecisionError(str(e), e.status)
    st = set_status(tenant_id, domain, "added" if decision == "add" else "blocked", actor=actor)
    return {"domain": domain, "decision": decision, "status": st["status"], "entry_id": entry_id,
            "hosts": out.get("hosts", []), "added": out.get("added", []), "removed": out.get("removed", [])}
