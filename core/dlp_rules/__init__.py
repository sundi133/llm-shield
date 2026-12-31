"""Built-in DLP rules: tested Sigma rules that ship with Shield.

Spec: docs/specs/builtin-dlp-rules.md. The rules are files in this package
(loader.py). A tenant's record holds only which of them are on:

    {"countries": ["IN"], "industries": ["banking"],
     "categories": {"api_keys": "block"}, "rules": {"<rule id>": "off"}}

The guardrail `builtin_dlp` (guardrails/input/builtin_dlp.py) runs them.
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from core.dlp_rules.loader import CATEGORIES, STAGES, Rule, catalog  # noqa: F401
from core.sigma import _Deadline, _prefilter_fold, _present_literals, policy_event

log = logging.getLogger("votal.dlp_rules")

#: Higher is stricter.
ACTIONS = {"off": 0, "warn": 1, "block": 2}
#: Where a team's settings sit once merged under its tenant's
#: (core/policy_scopes.py). For each rule the stricter of the two applies.
TEAM_KEY = "team"


def enabled() -> bool:
    """SHIELD_DLP_RULES=off turns the check off for the whole install. Read live."""
    return os.environ.get("SHIELD_DLP_RULES", "").strip().lower() not in ("off", "0", "false", "no")


def budget_s() -> float:
    try:
        ms = float(os.environ.get("SHIELD_DLP_RULES_BUDGET_MS", "25"))
    except ValueError:
        ms = 25.0
    return max(1.0, min(ms, 1000.0)) / 1000.0


# ── settings ─────────────────────────────────────────────────────────

def _map(settings: dict, key: str) -> dict:
    v = settings.get(key)
    return v if isinstance(v, dict) else {}


def _names(settings: dict, key: str) -> frozenset:
    v = settings.get(key)
    return frozenset(x for x in v if isinstance(x, str)) if isinstance(v, (list, tuple)) else frozenset()


def _known(action: Any) -> Optional[str]:
    return action if isinstance(action, str) and action in ACTIONS else None


def active(settings: Any, stage: str) -> list[tuple[Rule, str]]:
    """The rules these settings turn on for a stage, each with warn or block.

    A rule's own setting wins and needs no country. Else its category's applies,
    if the tenant picked one of the rule's countries and industries (when it
    names any). Anything not set is off."""
    settings = settings if isinstance(settings, dict) else {}
    own, by_category = _map(settings, "rules"), _map(settings, "categories")
    countries, industries = _names(settings, "countries"), _names(settings, "industries")
    out = {}
    for r in catalog().rules:
        if stage not in r.stages:
            continue
        action = _known(own.get(r.id))
        if action is None and (not r.countries or r.countries & countries) \
                and (not r.industries or r.industries & industries):
            action = _known(by_category.get(r.category))
        if action in ("warn", "block"):
            out[r.id] = (r, action)
    team = _map(settings, TEAM_KEY)
    if team:
        for r, action in active({k: v for k, v in team.items() if k != TEAM_KEY}, stage):
            if r.id not in out or ACTIONS[action] > ACTIONS[out[r.id][1]]:
                out[r.id] = (r, action)
    return list(out.values())


# ── scanning ─────────────────────────────────────────────────────────

@dataclass
class Scan:
    #: (rule, action) for each match, blocks first.
    matches: list = field(default_factory=list)
    #: (rule, action) that could have matched but errored or ran out of time.
    unjudged: list = field(default_factory=list)


def scan(text: str, on: list[tuple[Rule, str]], stage: str = "input",
         limit_s: Optional[float] = None) -> Scan:
    """Which of these rules the text matches. CPU only, within one time budget."""
    out = Scan()
    if not on or not text:
        return out
    end = time.monotonic() + (budget_s() if limit_s is None else limit_s)
    event = policy_event(text, None, stage)
    present = _present_literals(catalog().literals, _prefilter_fold(event["message"]))
    cache: dict = {}
    for r, action in on:
        if not r.compiled.could_match(present):
            continue
        try:
            if r.compiled.evaluate(event, _Deadline(end - time.monotonic()), cache).matched:
                out.matches.append((r, action))
        except Exception as e:      # noqa: BLE001 - counted, never a silent pass
            log.warning("built-in DLP rule %s not judged: %s", r.id, type(e).__name__)
            out.unjudged.append((r, action))
    out.matches.sort(key=lambda m: -ACTIONS[m[1]])
    return out
