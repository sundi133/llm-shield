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
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Optional

from core.dlp_rules.loader import CATEGORIES, LOWER, PRESENT, SPANS, STAGES, Rule, catalog  # noqa: F401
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


def starter() -> Optional[dict]:
    """What a new tenant gets: API keys and credentials as warn, so matches are
    recorded and nothing is blocked. None with SHIELD_DLP_RULES_DEFAULT=off."""
    if os.environ.get("SHIELD_DLP_RULES_DEFAULT", "").strip().lower() in ("off", "0", "false", "no"):
        return None
    return {"enabled": True, "action": "warn",
            "settings": {"countries": [], "industries": [],
                         "categories": {"api_keys": "warn", "credentials": "warn"}, "rules": {}}}


def with_starter(config: dict) -> dict:
    """A new tenant's config with the starter rules, for prompts and replies. A
    setting that whoever creates the tenant sent is kept. A stage without a
    guardrail list is left alone: it uses the server's defaults, and a list
    holding only these rules would replace them."""
    out = dict(config)
    for stage in STAGES:
        section = config.get(f"{stage}_guardrails")
        entry = starter()
        if entry and isinstance(section, dict) and "builtin_dlp" not in section:
            out[f"{stage}_guardrails"] = {**section, "builtin_dlp": entry}
    return out


def budget_s(length: int = 0) -> float:
    """The most time one message may take. SHIELD_DLP_RULES_BUDGET_MS (25) up to
    16K characters, then rising to four times that at 64K, so that a slow server
    still judges a long message in full. Never over one second."""
    try:
        ms = float(os.environ.get("SHIELD_DLP_RULES_BUDGET_MS", "25"))
    except ValueError:
        ms = 25.0
    longer = min(max(length - 16384, 0) / (65536 - 16384), 1.0)
    return max(1.0, min(ms * (1 + 3 * longer), 1000.0)) / 1000.0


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
    out = {}
    for r in catalog().rules:
        if stage not in r.stages:
            continue
        action = _known(own.get(r.id))
        if action is None and _picked(settings, r):
            action = _known(by_category.get(r.category))
        if action in ("warn", "block"):
            out[r.id] = (r, action)
    team = _map(settings, TEAM_KEY)
    if team:
        for r, action in active({k: v for k, v in team.items() if k != TEAM_KEY}, stage):
            if r.id not in out or ACTIONS[action] > ACTIONS[out[r.id][1]]:
                out[r.id] = (r, action)
    return list(out.values())


def _picked(settings: dict, r: Rule) -> bool:
    return (not r.countries or bool(r.countries & _names(settings, "countries"))) \
        and (not r.industries or bool(r.industries & _names(settings, "industries")))


def choices() -> tuple[dict, dict]:
    """How many rules name each country and each industry."""
    countries, industries = Counter(), Counter()
    for r in catalog().rules:
        countries.update(r.countries)
        industries.update(r.industries)
    return dict(sorted(countries.items())), dict(sorted(industries.items()))


def validate(settings: Any) -> tuple[dict, list[str]]:
    """(clean settings, problems). For settings a person saves; live traffic
    goes through active(), which ignores what it does not know."""
    if not isinstance(settings, dict):
        return {}, ["settings must be an object"]
    countries, industries = choices()
    known = {"categories": CATEGORIES, "rules": {r.id for r in catalog().rules}}
    errors = [f"unknown setting: {k}" for k in settings if k not in ("countries", "industries", *known)]
    out: dict = {}
    for key, allowed in (("countries", countries), ("industries", industries)):
        v = settings.get(key) or []
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            errors.append(f"{key} must be a list of names")
            continue
        errors += [f"{key}: no rules for {x!r}" for x in v if x not in allowed]
        out[key] = sorted(set(v))
    for key, allowed in known.items():
        v = settings.get(key) or {}
        if not isinstance(v, dict):
            errors.append(f"{key} must be an object")
            continue
        for name, action in v.items():
            if name not in allowed:
                errors.append(f"{key}: unknown name {name!r}")
            if _known(action) is None:
                errors.append(f"{key}.{name}: must be off, warn or block")
        out[key] = dict(v)
    return out, errors


def known_part(settings: Any) -> dict:
    """Saved settings without what this version has no rule for, such as the id
    of a rule that was removed, so that they can be shown and saved again."""
    settings = settings if isinstance(settings, dict) else {}
    countries, industries = choices()
    ids = {r.id for r in catalog().rules}
    return {"countries": sorted(_names(settings, "countries") & set(countries)),
            "industries": sorted(_names(settings, "industries") & set(industries)),
            "categories": {k: v for k, v in _map(settings, "categories").items() if k in CATEGORIES and _known(v)},
            "rules": {k: v for k, v in _map(settings, "rules").items() if k in ids and _known(v)}}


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


def _positions(message: str) -> tuple[Optional[dict], Optional[str]]:
    """{fixed word: where it ends}, or None when unknown, and the message in
    lower case when every place in it is the same as in the message."""
    # The same as _prefilter_fold for ASCII, which has no letters it treats apart.
    folded = message.lower() if message.isascii() else _prefilter_fold(message)
    # Folding can only lengthen a character or drop a U+0307 dot.
    lower = folded if len(folded) == len(message) and "\u0307" not in message else None
    if not catalog().literals:
        return {}, lower
    automaton = _automaton(catalog().literals)
    if automaton is None:
        return None, None
    found: dict[str, list[int]] = {}
    for end, word in automaton.iter(folded):
        found.setdefault(word, []).append(end)
    return found, lower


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
    """Which of these rules the text matches. CPU only, within one time budget.
    Blocking rules go first, so that running out of time costs warnings first."""
    out = Scan()
    if not on or not text:
        return out
    end = time.monotonic() + (budget_s(len(text)) if limit_s is None else limit_s)
    event = policy_event(text, None, stage)
    found, lower = _positions(event["message"])
    present = None if found is None else set(found)
    cache: dict = {PRESENT: present, LOWER: lower}
    for r, action in sorted(on, key=lambda x: -ACTIONS[x[1]]):
        if not r.compiled.could_match(present):
            continue
        cache[SPANS] = _spans(r, found, event["message"]) if lower is not None else None
        try:
            if r.compiled.evaluate(event, _Deadline(end - time.monotonic()), cache).matched:
                out.matches.append((r, action))
        except Exception as e:      # noqa: BLE001 - counted, never a silent pass
            log.warning("built-in DLP rule %s not judged: %s", r.id, type(e).__name__)
            out.unjudged.append((r, action))
    out.matches.sort(key=lambda m: -ACTIONS[m[1]])
    return out
