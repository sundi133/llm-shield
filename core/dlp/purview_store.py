"""Where a tenant's Purview config lives (Purview spec sections 3 and 7).

    purview_dlp:{tenant}                 the active config        no TTL
    purview_dlp:prev:{tenant}            the one it replaced      no TTL (one-step rollback)
    purview_dlp:draft:{tenant}:{id}      an import awaiting apply 24 h

Kept out of `data_policies:{tenant}`: the guard path reads that blob uncached
for tool calls, and imported rule packs are large.

`active_cached` is the guard path's read: in-process, TTL
SHIELD_PURVIEW_CACHE_TTL_S (30 s), with a negative cache so a tenant that never
imported pays no Redis read per request. Redis down: the last cached value is
used; with none, None (the guardrail passes, logged once). Writes are single
SETs, so a failed write leaves nothing half-written.

Every tenant id here is server-resolved by the caller, never taken from a body.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional

from core.dlp import purview_import as pi

log = logging.getLogger(__name__)

DRAFT_TTL_S = 24 * 3600
DEFAULT_CACHE_TTL_S = 30.0
MODES = ("monitor", "enforce")
LABEL_DEFAULT_KEYS = ("unknown_label", "foreign_tenant_label", "encrypted_unreadable")

_mem: dict[str, tuple[str, Optional[float]]] = {}      # no Redis (dev, tests): key -> (value, expires)
_cache: dict[str, tuple[float, Optional[dict]]] = {}   # tenant -> (fetched_at, config or None)
_cache_lock = threading.Lock()
_warned: set[str] = set()


class StoreError(RuntimeError):
    """Redis is configured but did not answer (503)."""


def _key(tenant_id: str) -> str:
    return f"purview_dlp:{tenant_id}"


def _prev_key(tenant_id: str) -> str:
    return f"purview_dlp:prev:{tenant_id}"


def _draft_key(tenant_id: str, draft_id: str) -> str:
    return f"purview_dlp:draft:{tenant_id}:{draft_id}"


def _redis():
    from storage.tenant_store import _get_redis
    return _get_redis()


def _get(key: str) -> Optional[dict]:
    r = _redis()
    if r is None:
        v = _mem.get(key)
        if not v or (v[1] is not None and v[1] < time.time()):
            return None
        raw = v[0]
    else:
        try:
            raw = r.get(key)
        except Exception as e:
            raise StoreError(f"Redis read failed: {type(e).__name__}") from e
    if not raw:
        return None
    try:
        return json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    except ValueError:
        return None


def _set(key: str, value: dict, ttl: Optional[int] = None) -> None:
    raw = json.dumps(value, separators=(",", ":"))
    r = _redis()
    if r is None:
        _mem[key] = (raw, time.time() + ttl if ttl else None)
        return
    try:
        if ttl:
            r.set(key, raw, ex=ttl)
        else:
            r.set(key, raw)
    except Exception as e:
        raise StoreError(f"Redis write failed: {type(e).__name__}") from e


def _delete(key: str) -> None:
    r = _redis()
    if r is None:
        _mem.pop(key, None)
        return
    try:
        r.delete(key)
    except Exception as e:
        raise StoreError(f"Redis write failed: {type(e).__name__}") from e


def cache_ttl_s() -> float:
    try:
        return max(0.0, float(os.environ.get("SHIELD_PURVIEW_CACHE_TTL_S", DEFAULT_CACHE_TTL_S)))
    except ValueError:
        return DEFAULT_CACHE_TTL_S


def invalidate(tenant_id: Optional[str] = None) -> None:
    with _cache_lock:
        if tenant_id is None:
            _cache.clear()
        else:
            _cache.pop(tenant_id, None)


def reset_for_tests() -> None:
    _mem.clear()
    invalidate()
    _warned.clear()


# ── the guard path's read ─────────────────────────────────────────────


def active_cached(tenant_id: str) -> Optional[dict]:
    """The tenant's active config, or None (never imported, disabled, or no
    store). Never raises."""
    if not tenant_id:
        return None
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(tenant_id)
    if hit and now - hit[0] < cache_ttl_s():
        return hit[1]
    try:
        cfg = _get(_key(tenant_id))
    except StoreError as e:
        if tenant_id not in _warned:
            _warned.add(tenant_id)
            log.warning("purview_dlp: %s for tenant %s; using the last cached config "
                        "(none: pass)", e, tenant_id)
        return hit[1] if hit else None
    if cfg is not None and not cfg.get("enabled", True):
        cfg = None
    with _cache_lock:
        _cache[tenant_id] = (now, cfg)
    return cfg


# ── admin plane ───────────────────────────────────────────────────────


def get_active(tenant_id: str) -> Optional[dict]:
    return _get(_key(tenant_id))


def save_draft(tenant_id: str, draft: dict) -> str:
    draft_id = "pvd_" + secrets.token_urlsafe(12)
    _set(_draft_key(tenant_id, draft_id),
         {**draft, "draft_id": draft_id, "created_at": _now()}, DRAFT_TTL_S)
    return draft_id


def get_draft(tenant_id: str, draft_id: str) -> Optional[dict]:
    if not draft_id or not draft_id.startswith("pvd_") or len(draft_id) > 64:
        return None
    return _get(_draft_key(tenant_id, draft_id))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_label_actions(cfg: dict, label_actions: Any, label_defaults: Any) -> None:
    if label_actions is not None:
        if not isinstance(label_actions, dict):
            raise ValueError("label_actions must be an object of label GUID to action")
        ids = {lab["id"] for lab in cfg.get("labels") or []}
        for lid, action in label_actions.items():
            lid_n = str(lid).lower().strip("{}")
            if lid_n not in ids:
                raise ValueError(f"label {lid} is not in this import")
            if action is not None and action not in pi.LABEL_ACTIONS:
                raise ValueError(f"label action must be one of {', '.join(pi.LABEL_ACTIONS)}")
        for lab in cfg.get("labels") or []:
            for lid, action in label_actions.items():
                if str(lid).lower().strip("{}") == lab["id"]:
                    lab["action"] = action
    if label_defaults is not None:
        if not isinstance(label_defaults, dict):
            raise ValueError("label_defaults must be an object")
        for k, v in label_defaults.items():
            if k not in LABEL_DEFAULT_KEYS:
                raise ValueError(f"unknown label default {k}")
            if v not in pi.LABEL_ACTIONS:
                raise ValueError(f"label default action must be one of "
                                 f"{', '.join(pi.LABEL_ACTIONS)}")
        cfg["label_defaults"] = {**cfg.get("label_defaults", {}), **label_defaults}


def _prune_patterns(cfg: dict) -> None:
    live = {pid for r in cfg.get("rules") or [] for part in ("any_of", "except_any_of")
            for c in r.get(part) or [] for cond in c.get("all_of") or []
            for pid in cond.get("pattern_ids") or []}
    cfg["patterns"] = [p for p in cfg.get("patterns") or [] if p["pattern_id"] in live]


def apply(tenant_id: str, draft: dict, *, mode: str = "monitor", label_actions=None,
          label_defaults=None, exclude=None, actor: str = "") -> dict:
    """Make a draft the active config; the old one becomes :prev."""
    if mode not in MODES:
        raise ValueError("mode must be monitor or enforce")
    cfg = copy.deepcopy({k: v for k, v in draft.items() if k not in ("draft_id", "created_at")})
    if exclude:
        if not isinstance(exclude, list):
            raise ValueError("exclude must be a list of rule or label ids")
        drop = {str(x) for x in exclude}
        cfg["rules"] = [r for r in cfg.get("rules") or [] if r["id"] not in drop]
        cfg["labels"] = [lab for lab in cfg.get("labels") or [] if lab["id"] not in drop]
        _prune_patterns(cfg)
    _check_label_actions(cfg, label_actions, label_defaults)
    old = get_active(tenant_id)
    cfg.update({"schema": pi.SCHEMA, "enabled": True, "mode": mode,
                "version": int((old or {}).get("version") or 0) + 1,
                "applied_at": _now(), "applied_by": actor or "",
                "draft_id": draft.get("draft_id", "")})
    if old:
        _set(_prev_key(tenant_id), old)
    _set(_key(tenant_id), cfg)
    invalidate(tenant_id)
    return cfg


def patch(tenant_id: str, changes: dict, *, actor: str = "") -> dict:
    cfg = get_active(tenant_id)
    if cfg is None:
        raise LookupError("no Purview import is active")
    allowed = {"enabled", "mode", "fail_closed", "label_actions", "label_defaults"}
    unknown = set(changes) - allowed
    if unknown:
        raise ValueError(f"cannot change {', '.join(sorted(unknown))}")
    if "mode" in changes and changes["mode"] not in MODES:
        raise ValueError("mode must be monitor or enforce")
    for k in ("enabled", "fail_closed"):
        if k in changes and not isinstance(changes[k], bool):
            raise ValueError(f"{k} must be true or false")
    _check_label_actions(cfg, changes.get("label_actions"), changes.get("label_defaults"))
    for k in ("enabled", "mode", "fail_closed"):
        if k in changes:
            cfg[k] = changes[k]
    cfg["version"] = int(cfg.get("version") or 0) + 1
    cfg["changed_at"], cfg["changed_by"] = _now(), actor or ""
    _set(_key(tenant_id), cfg)
    invalidate(tenant_id)
    return cfg


def rollback(tenant_id: str, *, actor: str = "") -> dict:
    prev = _get(_prev_key(tenant_id))
    if prev is None:
        raise LookupError("there is no earlier Purview import to go back to")
    cur = get_active(tenant_id)
    restored = {**prev, "version": int((cur or prev).get("version") or 0) + 1,
                "rolled_back_at": _now(), "rolled_back_by": actor or ""}
    if cur:
        _set(_prev_key(tenant_id), cur)
    _set(_key(tenant_id), restored)
    invalidate(tenant_id)
    return restored


def delete(tenant_id: str) -> bool:
    cur = get_active(tenant_id)
    if cur is None:
        return False
    _set(_prev_key(tenant_id), cur)          # keeps :prev, so delete can be rolled back
    _delete(_key(tenant_id))
    invalidate(tenant_id)
    return True


def summary(cfg: dict) -> dict:
    """What the portal lists: everything but the regexes."""
    return {k: v for k, v in cfg.items() if k != "patterns"} | {
        "patterns": [{k: p.get(k) for k in ("pattern_id", "description", "sit_id", "confidence",
                                            "validator")}
                     for p in cfg.get("patterns") or []]}
