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
from functools import lru_cache
from typing import Any, Optional

from core.dlp_rules.loader import CATEGORIES, SPANS, STAGES, Rule, catalog  # noqa: F401
from core.sigma import _Deadline, _prefilter_fold, policy_event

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


#: A rule whose words appear more often than this reads the whole message.
MAX_HITS = 200


@lru_cache(maxsize=2)
def _automaton(literals: frozenset):
    """Finds every fixed word in one pass, or None without pyahocorasick."""
    try:
        import ahocorasick
    except ImportError:
        return None
    a = ahocorasick.Automaton()
    for word in literals:
        a.add_word(word, word)
    a.make_automaton()
    return a


def _positions(message: str) -> tuple[Optional[dict], bool]:
    """{fixed word: where it ends}, or None when unknown, and whether those
    places are the same in the message as in its folded form."""
    folded = _prefilter_fold(message)
    if not catalog().literals:
        return {}, True
    automaton = _automaton(catalog().literals)
    if automaton is None:
        return None, False
    found: dict[str, list[int]] = {}
    for end, word in automaton.iter(folded):
        found.setdefault(word, []).append(end)
    # Folding can only lengthen a character or drop a U+0307 dot.
    return found, len(folded) == len(message) and "\u0307" not in message


def _spans(rule: Rule, found: dict, message: str) -> Optional[list[tuple[int, int]]]:
    """The parts of the message near the rule's fixed words. None: all of it."""
    hits = [p for word in rule.compiled.literals for p in found.get(word, ())]
    if len(message) <= rule.window or len(hits) > MAX_HITS:
        return None
    out: list[tuple[int, int]] = []
    for p in sorted(hits):
        start, end = max(0, p - rule.window), min(len(message), p + rule.window)
        # End between words, so a number is never read as a shorter one.
        while end < len(message) and end < p + rule.window + 200 and message[end - 1].isalnum():
            end += 1
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(end, out[-1][1]))
        else:
            out.append((start, end))
    return out


def scan(text: str, on: list[tuple[Rule, str]], stage: str = "input",
         limit_s: Optional[float] = None) -> Scan:
    """Which of these rules the text matches. CPU only, within one time budget."""
    out = Scan()
    if not on or not text:
        return out
    end = time.monotonic() + (budget_s() if limit_s is None else limit_s)
    event = policy_event(text, None, stage)
    found, aligned = _positions(event["message"])
    present = None if found is None else set(found)
    cache: dict = {}
    for r, action in on:
        if not r.compiled.could_match(present):
            continue
        cache[SPANS] = _spans(r, found, event["message"]) if aligned else None
        try:
            if r.compiled.evaluate(event, _Deadline(end - time.monotonic()), cache).matched:
                out.matches.append((r, action))
        except Exception as e:      # noqa: BLE001 - counted, never a silent pass
            log.warning("built-in DLP rule %s not judged: %s", r.id, type(e).__name__)
            out.unjudged.append((r, action))
    out.matches.sort(key=lambda m: -ACTIONS[m[1]])
    return out
