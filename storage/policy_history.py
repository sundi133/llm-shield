"""Version history for tenant policies (ADM-07, docs/specs/policy-version-history.md).

Every save of a versioned policy document records a numbered version: who,
when, why, a content hash and the document itself. Admins can list versions,
compare two, and restore one (api/routes_policy_history.py).

Versioned documents:

    kind "guardrails",    name "tenant": input_guardrails, output_guardrails,
                                         policy_mode and policy_scopes from the
                                         tenant config (custom policies live in
                                         the guardrail sections)
    kind "device_policy", name "tenant": the device DLP policy

Runtime profiles keep their own history (core/runtime_policy/store.py); the
API adapts it.

Keys (tenant-scoped; no TTL):

    polhist:{tenant_id}:{kind}:{name}      list of JSON versions, newest first
    polhist_seq:{tenant_id}:{kind}:{name}  version counter

Off the guard path: only policy saves write here, and nothing on
/guardrails/*, cap/mint or tools/call reads it. Recording is best effort: a
failure is logged and counted, never raised into the save.
"""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import threading
import time
from typing import Any, Optional

logger = logging.getLogger("votal.policy_history")

KINDS = ("guardrails", "device_policy")
GUARDRAIL_FIELDS = ("input_guardrails", "output_guardrails", "policy_mode", "policy_scopes")

#: Set to "off" to stop recording versions (what was recorded stays readable).
ENABLED_ENV = "SHIELD_POLICY_HISTORY"
MAX_ENV = "SHIELD_POLICY_HISTORY_MAX"
DEFAULT_MAX = 50
#: Versions larger than this keep their metadata but not the document.
MAX_DOC_BYTES = 512 * 1024

SECRET_MARKERS = ("secret", "token", "password", "api_key", "apikey")
MASK = "***"

_mem: dict[str, list[str]] = {}
_mem_seq: dict[str, int] = {}
_lock = threading.Lock()
stats = {"recorded": 0, "unchanged": 0, "failed": 0}


def enabled() -> bool:
    return os.environ.get(ENABLED_ENV, "on").strip().lower() not in ("off", "0", "false", "no")


def max_versions() -> int:
    try:
        return max(10, min(500, int(os.environ.get(MAX_ENV, DEFAULT_MAX))))
    except ValueError:
        return DEFAULT_MAX


def _key(tenant_id: str, kind: str, name: str) -> str:
    return f"polhist:{tenant_id}:{kind}:{name}"


def _seq_key(tenant_id: str, kind: str, name: str) -> str:
    return f"polhist_seq:{tenant_id}:{kind}:{name}"


def _redis():
    from storage.tenant_store import _get_redis
    return _get_redis()


def _canonical(doc: Any) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str)


def doc_hash(doc: Any) -> str:
    return hashlib.sha256(_canonical(doc).encode()).hexdigest()


def guardrail_doc(config: Optional[dict]) -> dict:
    """The versioned part of a tenant config: a deep copy, absent fields as None."""
    config = config or {}
    return {f: copy.deepcopy(config.get(f)) for f in GUARDRAIL_FIELDS}


# ── reading ─────────────────────────────────────────────────────────────────

def _raw(tenant_id: str, kind: str, name: str, limit: int) -> list:
    r = _redis()
    if r is None:
        with _lock:
            return list(_mem.get(_key(tenant_id, kind, name), [])[:limit])
    return r.lrange(_key(tenant_id, kind, name), 0, limit - 1) or []


def _decode(v) -> Optional[dict]:
    try:
        if isinstance(v, bytes):
            v = v.decode()
        out = json.loads(v) if isinstance(v, str) else v
        return out if isinstance(out, dict) else None
    except (ValueError, TypeError):
        return None


def entries(tenant_id: str, kind: str, name: str, limit: Optional[int] = None) -> list[dict]:
    """Recorded versions, newest first, documents included. Unreadable entries
    are skipped; a Redis error reads as no history."""
    limit = max(1, min(limit or max_versions(), 500))
    try:
        raw = _raw(tenant_id, kind, name, limit)
    except Exception as e:
        logger.warning("policy history read failed for %s/%s: %s", tenant_id, kind, e)
        return []
    return [e for e in (_decode(v) for v in raw) if e]


def versions(tenant_id: str, kind: str, name: str, limit: Optional[int] = None) -> list[dict]:
    """Recorded versions without their documents (the list view)."""
    out = []
    for e in entries(tenant_id, kind, name, limit):
        meta = {k: v for k, v in e.items() if k != "doc"}
        meta["restorable"] = "doc" in e and not e.get("too_large")
        out.append(meta)
    return out


def get(tenant_id: str, kind: str, name: str, v: int) -> Optional[dict]:
    for e in entries(tenant_id, kind, name):
        if e.get("v") == v:
            return e
    return None


# ── recording ───────────────────────────────────────────────────────────────

def _next_version(r, tenant_id: str, kind: str, name: str) -> int:
    if r is None:
        with _lock:
            k = _seq_key(tenant_id, kind, name)
            _mem_seq[k] = _mem_seq.get(k, 0) + 1
            return _mem_seq[k]
    return int(r.incr(_seq_key(tenant_id, kind, name)))


def _push(r, tenant_id: str, kind: str, name: str, entry: dict) -> None:
    data = json.dumps(entry, separators=(",", ":"), default=str)
    key, keep = _key(tenant_id, kind, name), max_versions()
    if r is None:
        with _lock:
            lst = _mem.setdefault(key, [])
            lst.insert(0, data)
            del lst[keep:]
        return
    r.lpush(key, data)
    r.ltrim(key, 0, keep - 1)


def _entry(r, tenant_id, kind, name, doc, *, actor, reason, restored_from=None) -> dict:
    body = _canonical(doc)
    entry = {"v": _next_version(r, tenant_id, kind, name), "at": int(time.time()),
             "actor": (actor or "")[:200], "reason": reason, "restored_from": restored_from,
             "sha256": hashlib.sha256(body.encode()).hexdigest(), "size": len(body)}
    if len(body) > MAX_DOC_BYTES:
        entry["too_large"] = True
    else:
        entry["doc"] = doc
    return entry


def record(tenant_id: str, kind: str, name: str, doc: Any, *, actor: str = "",
           reason: str = "save", restored_from: Optional[int] = None,
           before: Any = None) -> Optional[int]:
    """Record `doc` as the newest version; returns its number, or None when
    nothing was recorded (off, unchanged, or a failure).

    `before` is the document as it was before this save. When the document has
    no history yet, it is recorded first as a "baseline" version, so the first
    change after this shipped can be undone. Never raises."""
    if not enabled() or not tenant_id or kind not in KINDS:
        return None
    try:
        r = _redis()
        head = entries(tenant_id, kind, name, 1)
        new_sha = doc_hash(doc)
        if head and head[0].get("sha256") == new_sha:
            stats["unchanged"] += 1
            return None
        if not head and before is not None and doc_hash(before) != new_sha:
            _push(r, tenant_id, kind, name,
                  _entry(r, tenant_id, kind, name, before, actor="", reason="baseline"))
        entry = _entry(r, tenant_id, kind, name, doc, actor=actor, reason=reason,
                       restored_from=restored_from)
        _push(r, tenant_id, kind, name, entry)
        stats["recorded"] += 1
        return entry["v"]
    except Exception as e:
        stats["failed"] += 1
        logger.warning("policy history not recorded for %s/%s/%s: %s", tenant_id, kind, name, e)
        return None


def note_tenant_change(tenant_id: str, before_config: Optional[dict], after_config: Optional[dict],
                       *, actor: str = "", reason: str = "save",
                       restored_from: Optional[int] = None) -> Optional[int]:
    """Hook for storage/tenant_store.py: record the guardrail document when a
    write changed it. Unrelated tenant fields never make a version."""
    before, after = guardrail_doc(before_config), guardrail_doc(after_config)
    if doc_hash(before) == doc_hash(after):
        return None
    return record(tenant_id, "guardrails", "tenant", after, actor=actor, reason=reason,
                  restored_from=restored_from, before=before)


def delete_all(tenant_id: str) -> None:
    """Remove a tenant's history (hard delete of the tenant)."""
    try:
        r = _redis()
        keys = [(_key(tenant_id, k, "tenant"), _seq_key(tenant_id, k, "tenant")) for k in KINDS]
        if r is None:
            with _lock:
                for a, b in keys:
                    _mem.pop(a, None)
                    _mem_seq.pop(b, None)
            return
        for a, b in keys:
            r.delete(a)
            r.delete(b)
    except Exception as e:
        logger.warning("policy history not deleted for %s: %s", tenant_id, e)


# ── presentation ────────────────────────────────────────────────────────────

def _is_secret(name: str) -> bool:
    n = str(name).lower()
    return any(m in n for m in SECRET_MARKERS)


def mask(doc: Any) -> Any:
    """A copy with secret-named fields shown as ***."""
    if isinstance(doc, dict):
        return {k: (MASK if _is_secret(k) and v not in (None, "") else mask(v))
                for k, v in doc.items()}
    if isinstance(doc, list):
        return [mask(v) for v in doc]
    return doc


_MISSING = object()


def diff(a: Any, b: Any, path: str = "") -> list[dict]:
    """Field-by-field differences from `a` to `b`: [{path, from, to}]. Lists are
    compared whole unless they hold dicts with an `id` or `policy_id`, which are
    matched by that field."""
    out: list[dict] = []

    def leaf(p, x, y):
        out.append({"path": p or "(root)",
                    "from": None if x is _MISSING else x,
                    "to": None if y is _MISSING else y,
                    **({"added": True} if x is _MISSING else {}),
                    **({"removed": True} if y is _MISSING else {})})

    def walk(p, x, y):
        if isinstance(x, dict) and isinstance(y, dict):
            for k in sorted(set(x) | set(y), key=str):
                walk(f"{p}.{k}" if p else str(k), x.get(k, _MISSING), y.get(k, _MISSING))
        elif _id_field(x) and _id_field(x) == _id_field(y):
            f = _id_field(x)
            xs, ys = {i[f]: i for i in x}, {i[f]: i for i in y}
            for k in list(dict.fromkeys([*xs, *ys])):
                walk(f"{p}[{f}={k}]", xs.get(k, _MISSING), ys.get(k, _MISSING))
        elif x is _MISSING or y is _MISSING or _canonical(x) != _canonical(y):
            leaf(p, x, y)

    walk(path, a, b)
    return out


_ID_FIELDS = ("id", "policy_id")


def _id_field(v) -> Optional[str]:
    """The field that identifies the items of a list of dicts (custom policies
    use policy_id), or None when the list is compared whole."""
    if not isinstance(v, list) or not v or not all(isinstance(i, dict) for i in v):
        return None
    for f in _ID_FIELDS:
        if all(f in i for i in v):
            return f
    return None


def reset_for_tests() -> None:
    with _lock:
        _mem.clear()
        _mem_seq.clear()
    for k in stats:
        stats[k] = 0
