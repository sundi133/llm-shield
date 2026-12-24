"""Evaluate imported Purview rules over text (Purview spec task 3).

The floor (`core/dlp/floor.py`) finds pattern matches with their validators
and `near` evidence; this module counts them per condition and applies each
rule's any_of / all_of / min and max counts / exceptions. Used by the
`purview_dlp` guardrail on the guard path and by the portal's dry run.

Counts are of distinct text spans: when a SIT's 85 and 75 confidence patterns
both match the same number, a condition naming both counts it once.

Details never carry matched values: rule and pattern ids, names and counts.
"""
from __future__ import annotations

import os
import time
from typing import Any, Optional

from core.dlp import floor

MAX_SCAN_CHARS = 256 * 1024
DEFAULT_DEADLINE_MS = 25
_RANK = {"allow": 0, "monitor": 1, "warn": 2, "block": 3}


def deadline_ms() -> float:
    try:
        v = float(os.environ.get("SHIELD_PURVIEW_SCAN_DEADLINE_MS", DEFAULT_DEADLINE_MS))
    except ValueError:
        v = DEFAULT_DEADLINE_MS
    return v if v > 0 else DEFAULT_DEADLINE_MS


def stronger(a: str, b: str) -> str:
    return a if _RANK.get(a, 0) >= _RANK.get(b, 0) else b


def _cond_ok(cond: dict, spans: dict[str, set]) -> tuple[bool, int]:
    hits: set = set()
    for pid in cond.get("pattern_ids") or ([cond["pattern_id"]] if cond.get("pattern_id") else []):
        hits |= spans.get(pid, set())
    n = len(hits)
    lo = cond.get("min_count") or 1
    hi = cond.get("max_count")
    return (n >= lo and (hi is None or n <= hi)), n


def _clause_ok(clause: dict, spans: dict[str, set]) -> tuple[bool, list[dict]]:
    found = []
    for c in clause.get("all_of") or []:
        ok, n = _cond_ok(c, spans)
        if not ok:
            return False, []
        found.append({"sit_id": c.get("sit_id"), "name": c.get("name", ""), "count": n})
    return bool(clause.get("all_of")), found


def evaluate(config: Optional[dict], text: str, *, deadline_s: Optional[float] = None) -> dict:
    """{"action", "fired": [...], "patterns": {pattern_id: count}, "timeout",
    "truncated", "skipped_patterns"}. action is the strongest fired rule's
    ("allow" when none fired)."""
    out: dict[str, Any] = {"action": "allow", "fired": [], "patterns": {}, "timeout": False,
                           "truncated": False, "skipped_patterns": []}
    if not config or not text or not (config.get("rules") and config.get("patterns")):
        return out
    if len(text) > MAX_SCAN_CHARS:
        text, out["truncated"] = text[:MAX_SCAN_CHARS], True
    budget = (deadline_s if deadline_s is not None else deadline_ms() / 1000.0)
    r = floor.evaluate(text, {"sanitization_rules": config["patterns"],
                              "allowlist": config.get("allowlist") or []},
                       default_action="detect", deadline=time.monotonic() + budget)
    spans: dict[str, set] = {}
    for s in r.spans:
        spans.setdefault(s.pattern_id, set()).add((s.start, s.end))
    out["patterns"] = {pid: len(v) for pid, v in spans.items()}
    out["timeout"] = r.timed_out
    out["skipped_patterns"] = list(r.skipped_patterns)
    for rule in config["rules"]:
        matched = None
        for clause in rule.get("any_of") or []:
            ok, found = _clause_ok(clause, spans)
            if ok:
                matched = found
                break
        if matched is None:
            continue
        if any(_clause_ok(c, spans)[0] for c in rule.get("except_any_of") or []):
            continue
        action = rule.get("action") if rule.get("action") in ("block", "warn", "monitor") \
            else "monitor"
        if str(rule.get("purview_mode", "")).lower().startswith("test"):
            action = "monitor"
        out["fired"].append({"rule_id": rule.get("id"), "rule_name": rule.get("name", ""),
                             "action": action, "patterns": matched})
        out["action"] = stronger(out["action"], action)
    return out


def label_action(config: Optional[dict], labels: list, encrypted: bool = False) -> Optional[dict]:
    """The decision a document's Purview labels lead to, or None for no label
    signal. `labels` are purview_labels.Label (or dicts with id, site_id,
    enabled, removed); pass `LabelReadResult.primary` alone so LabelInfo.xml
    wins over legacy properties (spec §7). With several, the strictest wins.
    Decided by GUID and issuing tenant, never by name."""
    if not config:
        return None
    defaults = config.get("label_defaults") or {}
    if encrypted:
        return {"source": "encrypted_unreadable",
                "action": defaults.get("encrypted_unreadable", "monitor")}
    known = {lab["id"]: lab for lab in config.get("labels") or []}
    tenants = {t.lower() for t in (config.get("source") or {}).get("entra_tenant_ids") or []}
    best: Optional[dict] = None
    for lab in labels or []:
        get = (lambda k: lab.get(k)) if isinstance(lab, dict) else (lambda k: getattr(lab, k, None))
        lid = str(get("id") or "").lower().strip("{}")
        if not lid or get("enabled") is False or get("removed") is True:
            continue
        site = str(get("site_id") or "").lower().strip("{}")
        if tenants and site and site not in tenants:
            d = {"source": "label", "label_id": lid, "label_name": "", "site_match": False,
                 "action": defaults.get("foreign_tenant_label", "monitor")}
        elif lid in known:
            entry = known[lid]
            parent = known.get(entry.get("parent_id") or "") or {}
            # Its own action first; a sublabel with none set takes its parent's.
            action = entry.get("action") or parent.get("action") or "monitor"
            d = {"source": "label", "label_id": lid, "label_name": entry.get("name", ""),
                 "site_match": bool(site) and (not tenants or site in tenants),
                 "action": action}
        else:
            d = {"source": "label", "label_id": lid, "label_name": "", "site_match": bool(site),
                 "action": defaults.get("unknown_label", "monitor")}
        if best is None or _RANK.get(d["action"], 0) > _RANK.get(best["action"], 0):
            best = d
    return best
