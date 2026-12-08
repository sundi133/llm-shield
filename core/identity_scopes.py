"""Policies by user, group, department and fleet (docs/specs/identity-policy-layers.md).

A laptop user's *chain* lists the team policies (``policy_scopes`` rules)
assigned to them, by layer. This module turns a chain into the config a guard
call runs:

1. The layers build an **overlay**, applied from least to most specific
   (fleet, department, group, user). A more specific layer's guardrail
   replaces the overlay's entry, so a user may relax what their group
   tightened. Custom policies are replaced one ``policy_id`` at a time.
2. Two entries at the same layer (two groups): the higher ``priority`` wins;
   equal priorities combine the tighten-only way (stricter action, denylists
   unioned, allowlists intersected).
3. The overlay goes on top of the global policy through
   :func:`core.policy_scopes.merge_config`, the existing tighten-only merge.
   That is the floor: nothing here can produce a config weaker than global.

Pure: no Redis, no request objects. Results are memoized per (cached tenant
config object, chain). Any error returns the global policy.
"""

from __future__ import annotations

import logging
import os
from typing import Iterable, Optional, Sequence

from core import policy_scopes as ps

logger = logging.getLogger("votal.identity_scopes")

FLAG_ENV = "SHIELD_IDENTITY_SCOPES"

#: Least to most specific.
LAYERS = ("fleet", "dept", "group", "user")
_RANK = {name: i for i, name in enumerate(LAYERS)}

RULE_IDENTITY = "identity"
HEADER = "X-Shield-User"
TAG_MAX = 128
MAX_ASSIGNMENTS = 2000
PRIORITY_MAX = 1000
MEMO_MAX = 5000
_PER_TENANT = 4

#: (layer, rule id, priority)
Link = tuple[str, str, int]


def flag_on() -> bool:
    """SHIELD_IDENTITY_SCOPES=on lets the guard path use identity layers. Off by
    default for the first release; read live."""
    return os.environ.get(FLAG_ENV, "off").strip().lower() in ("1", "on", "true", "yes")


def identity_config(tenant_config: Optional[dict]) -> Optional[dict]:
    """The tenant's ``policy_scopes.identity`` when it is turned on, else None."""
    scopes = (tenant_config or {}).get("policy_scopes")
    ident = scopes.get("identity") if isinstance(scopes, dict) else None
    if isinstance(ident, dict) and ident.get("enabled") and not ps.scopes_disabled():
        return ident
    return None


# ── chains ───────────────────────────────────────────────────────────


def canonical(chain: Iterable) -> tuple[Link, ...]:
    """A chain as a sorted tuple of (layer, rule, priority), duplicates and
    unknown layers dropped. Order inside a layer does not matter."""
    out = set()
    for link in chain or ():
        try:
            layer, rule = str(link[0]), str(link[1])
            prio = int(link[2]) if len(link) > 2 else 0
        except (TypeError, ValueError, IndexError):
            continue
        if layer in _RANK and rule:
            out.add((layer, rule, max(0, min(prio, PRIORITY_MAX))))
    return tuple(sorted(out, key=lambda l: (_RANK[l[0]], l[1], l[2])))


def chain_tag(chain: Sequence[Link]) -> str:
    """``fleet:branch>dept:finance>user:cfo-override``, at most 128 chars.
    Names layers and rules, never people."""
    tag = ">".join(f"{layer}:{rule}" for layer, rule, _p in chain)
    return tag[:TAG_MAX] if tag else "none"


def chain_for(assignments: Sequence[dict], *, fleet: str = "", dept: str = "",
              groups: Iterable[str] = (), user: str = "") -> tuple[Link, ...]:
    """The links that apply to a person with these attributes. ``groups`` is
    every group they are in, transitively. Fleet/user/group ids compare as
    given; departments lowercased."""
    groups = set(groups or ())
    want = {"fleet": {fleet} if fleet else set(), "dept": {dept.lower()} if dept else set(),
            "group": groups, "user": {user} if user else set()}
    out = []
    for a in assignments or ():
        if not isinstance(a, dict):
            continue
        target = a.get("target") or {}
        layer, tid = target.get("type"), target.get("id")
        if layer not in want or not isinstance(tid, str):
            continue
        key = tid.lower() if layer == "dept" else tid
        if key in want[layer] and isinstance(a.get("rule"), str):
            out.append((layer, a["rule"], a.get("priority") or 0))
    return canonical(out)


# ── the overlay ──────────────────────────────────────────────────────


def _combine_peers(name: str, a: dict, b: dict) -> dict:
    """Two same-layer, same-priority entries: tighten-only between them."""
    return ps._merge_guardrail(name, {**a, "enabled": True}, b)


def _over_custom(base: Optional[dict], top: dict) -> dict:
    """A more specific custom-policy guardrail over a less specific one: the
    guardrail's own fields from ``top``, its policies replaced by id."""
    if not isinstance(base, dict):
        return dict(top)
    policies: dict = {}
    order: list = []
    for src in (base, top):
        for p in (src.get("settings") or {}).get("policies") or ():
            if isinstance(p, dict) and p.get("policy_id"):
                if p["policy_id"] not in policies:
                    order.append(p["policy_id"])
                policies[p["policy_id"]] = dict(p)
    out = {**base, **top}
    out["settings"] = {**(base.get("settings") or {}), **(top.get("settings") or {}),
                       "policies": [policies[i] for i in order]}
    return out


def _layer_entries(rules: dict, links: Sequence[Link], stage: str) -> dict[str, dict]:
    """One layer's guardrails for a stage: per guardrail, the highest priority
    entry wins; equal priorities combine tighten-only."""
    best: dict[str, tuple[int, dict]] = {}
    for _layer, rid, prio in links:
        rule = rules.get(rid)
        if not isinstance(rule, dict):
            continue
        local = rule.get(stage)
        for name, g in (local.items() if isinstance(local, dict) else ()):
            if not isinstance(g, dict) or not g.get("enabled", True):
                continue
            cur = best.get(name)
            if cur is None or prio > cur[0]:
                best[name] = (prio, dict(g))
            elif prio == cur[0]:
                best[name] = (prio, _combine_peers(name, cur[1], g))
    return {name: g for name, (_p, g) in best.items()}


def build_overlay(rules: dict, chain: Sequence[Link]) -> dict:
    """``{stage: {guardrail: dict}}`` from the chain's rules, most specific
    layer winning per guardrail. ``rules`` maps rule id to rule."""
    overlay: dict = {}
    for stage in ps.STAGE_KEYS:
        acc: dict = {}
        for layer in LAYERS:
            links = [l for l in chain if l[0] == layer]
            if not links:
                continue
            for name, g in _layer_entries(rules, links, stage).items():
                if name in ps._CUSTOM_POLICY_GUARDRAILS:
                    acc[name] = _over_custom(acc.get(name), g)
                else:
                    acc[name] = g
        if acc:
            overlay[stage] = acc
    return overlay


def sources(rules: dict, chain: Sequence[Link]) -> dict:
    """``{stage: {guardrail: "layer:rule"}}``: which link set each guardrail in
    the overlay (the last, most specific one). For the effective-policy view."""
    out: dict = {}
    for stage in ps.STAGE_KEYS:
        for link in chain:
            local = (rules.get(link[1]) or {}).get(stage)
            for name, g in (local.items() if isinstance(local, dict) else ()):
                if isinstance(g, dict) and g.get("enabled", True):
                    prev = out.setdefault(stage, {}).get(name)
                    # Later links are as or more specific (canonical order);
                    # within a layer the higher priority keeps it.
                    if prev is None or _RANK[link[0]] > _RANK[prev[0]] or \
                            (link[0] == prev[0] and link[2] >= prev[2]):
                        out[stage][name] = link
    return {s: {n: f"{l[0]}:{l[1]}" for n, l in m.items()} for s, m in out.items()}


def _rules_by_id(tenant_config: dict) -> dict:
    scopes = tenant_config.get("policy_scopes") or {}
    return {r["id"]: r for r in (scopes.get("rules") or ())
            if isinstance(r, dict) and isinstance(r.get("id"), str)}


def merge(tenant_config: dict, chain: Sequence[Link]) -> dict:
    """The config for this chain: global with the overlay on top, tighten-only.
    Not memoized; :func:`effective` is the guard-path entry point."""
    chain = canonical(chain)
    decision = ps.Decision(RULE_IDENTITY, chain_tag(chain), HEADER)
    return ps.merge_config(tenant_config, build_overlay(_rules_by_id(tenant_config), chain), decision)


# ── memo ─────────────────────────────────────────────────────────────

# tenant id -> [(config object, {chain: effective})], newest last; the same
# shape as policy_scopes._compiled, for the same reason.
_memo: dict[str, list[tuple[dict, dict]]] = {}
_MAX_TENANTS = 2048


def _bucket(tenant_config: dict) -> dict:
    tid = str(tenant_config.get("tenant_id") or id(tenant_config))
    entries = _memo.get(tid)
    if entries:
        for cfg, memo in entries:
            if cfg is tenant_config:
                return memo
    else:
        if len(_memo) >= _MAX_TENANTS:
            _memo.clear()
        entries = _memo[tid] = []
    memo: dict = {}
    entries.append((tenant_config, memo))
    if len(entries) > _PER_TENANT:
        del entries[0]
    return memo


def effective(tenant_config: Optional[dict], chain: Iterable) -> tuple[Optional[dict], Optional[ps.Decision]]:
    """(config to run, decision) for a chain. An empty chain, or any error,
    returns the global config; the decision is None only for no config."""
    if not tenant_config:
        return tenant_config, None
    try:
        chain = canonical(chain)
        tag = chain_tag(chain)
        if not chain:
            return tenant_config, ps.Decision(RULE_IDENTITY, tag, HEADER)
        memo = _bucket(tenant_config)
        hit = memo.get(chain)
        if hit is None:
            hit = merge(tenant_config, chain)
            if len(memo) >= MEMO_MAX:
                memo.clear()
            memo[chain] = hit
        return hit, ps.Decision(RULE_IDENTITY, tag, HEADER)
    except Exception:       # noqa: BLE001 - the floor, never an error
        logger.warning("identity policy merge failed; applying the global policy", exc_info=True)
        return tenant_config, ps.Decision(RULE_IDENTITY, "none", HEADER, degraded=True)


def reset_memo() -> None:
    _memo.clear()
