"""Loads the built-in DLP rules in `packs/`, one file per category.

A rule is a Shield Sigma rule (core/sigma.py) that reads only `message`, with
these fields under `votal`:

    countries   ISO codes; the rule runs for tenants that picked one of them.
                Empty or absent: everywhere
    industries  the same, for industries
    stages      input, output or both (default both)
    suggested   warn or block, what the portal proposes (default warn)
    checksum    {selection: name or list, validator: core/dlp/validators.py spec}.
                Those selections count only when a matched value passes. A group
                named `v` in the regex is the value; without one, the whole match
    tests       {match: [...], no_match: [...]}, run in CI

    window      how far from a fixed word its regexes look, in characters
                (default 400)

Every rule must need a fixed word or prefix, so a message without it costs only
the one scan all rules share. The loader refuses a rule that does not.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import regex

from core.dlp import validators
from core.sigma import (CompiledRule, SigmaEvalTimeout, SigmaRuleError, load_rule,
                        referenced_fields)

log = logging.getLogger("votal.dlp_rules")

PACKS = Path(__file__).with_name("packs")
#: Category id -> title. A pack is `packs/<id>.yml`.
CATEGORIES = {
    "api_keys": "API keys and access tokens",
    "credentials": "Credentials, passwords and secrets",
    "government_ids": "Government and national IDs",
    "personal": "Personal information",
    "banking": "Banking and financial",
    "health": "Health",
    "source_code": "Source code and IP",
    "confidential": "Confidential documents",
    "exfiltration": "Exfiltration and transfers",
    "ai_leakage": "AI and prompt data leakage",
}
STAGES = ("input", "output")

_ID = re.compile(r"^(?=.{1,64}$)[a-z0-9]+(?:-[a-z0-9]+)*$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
WINDOW, MAX_WINDOW = 400, 10_000
#: In the per-scan cache: the (start, end) parts of the message this rule reads.
SPANS = "spans"
#: In the per-scan cache: the fixed words the message holds. Absent: not known.
PRESENT = "present"
#: In the per-scan cache: the message in lower case, letter for letter.
LOWER = "lower"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    category: str
    countries: frozenset
    industries: frozenset
    stages: tuple
    suggested: str
    window: int
    compiled: CompiledRule = field(repr=False, compare=False)
    source: dict = field(repr=False, compare=False)


@dataclass(frozen=True)
class Catalog:
    rules: tuple
    #: Every rule's fixed words, for the one shared scan of a message.
    literals: frozenset
    #: Categories whose file could not be loaded. Their rules do not run.
    broken: tuple


#: What may stand before a letter in a pattern that _lower accepts.
_KNOWN = re.compile(r"\\[bBdDsSwWnrt]|\\[^A-Za-z0-9]|\(\?P<")


def _lower(pattern):
    """The same pattern without ignore-case, for a message in lower case, which
    is faster. None unless it is plainly the same: `(?i)` for all of it, and no
    capital letter, other flag or other escape in it."""
    text = pattern.pattern
    rest = _KNOWN.sub("", text[4:])
    if not text.startswith("(?i)") or "\\" in rest or "(?i" in rest or "(?-" in rest or rest != rest.lower():
        return None
    return regex.compile(text[4:], pattern.flags & ~regex.IGNORECASE)


class _Near:
    """A rule's regex value. It reads only the parts of the message near the
    rule's fixed words, and with a checksum it counts only a match that passes."""

    kind = "re"

    def __init__(self, pattern):
        self.pattern, self.spec = pattern, None
        self.group = "v" if "v" in pattern.groupindex else 0
        self.lower = _lower(pattern)

    def match(self, actual: Any, dl, cache: dict) -> bool:
        spans = cache.get(SPANS) or [(0, len(actual))]
        pattern, text = self.pattern, actual
        if self.lower is not None and cache.get(LOWER) is not None:
            pattern, text = self.lower, cache[LOWER]
        try:
            if self.spec is None:
                return any(pattern.search(text, a, b, timeout=dl.remaining()) for a, b in spans)
            return any(validators.validate(self.spec, actual[slice(*m.span(self.group))])
                       for a, b in spans
                       for m in pattern.finditer(text, a, b, timeout=dl.remaining()))
        except TimeoutError as e:
            raise SigmaEvalTimeout(str(e)) from e


class _Word:
    """A fixed word of a rule. The scan has already looked for every word once."""

    kind = "literal"

    def __init__(self, value):
        self.value, self.necessary = value, value.necessary

    def match(self, actual: Any, dl, cache: dict) -> bool:
        present = cache.get(PRESENT)
        return self.value.match(actual, dl, cache) if present is None else self.necessary in present


def _wrap(v):
    if v is None:
        return None
    if v.kind == "re":
        return _Near(v.pattern)
    return _Word(v) if v.kind == "literal" and v.mode == "contains" and not v.cased and v.necessary else v


def _regexes(search) -> list[_Near]:
    return [v for fields in (search.maps or ()) for f in fields for v in f.values
            if isinstance(v, _Near)]


def _read_near(compiled: CompiledRule) -> None:
    for search in compiled.searches.values():
        for fields in search.maps or ():
            for f in fields:
                f.values[:] = [_wrap(v) for v in f.values]


def _add_checksum(compiled: CompiledRule, checksum: dict) -> None:
    problem = validators.check_spec(checksum.get("validator"))
    if problem:
        raise SigmaRuleError(problem)
    names = checksum.get("selection")
    for name in names if isinstance(names, list) else [names]:
        search = compiled.searches.get(name)
        found = _regexes(search) if search else []
        if not found:
            raise SigmaRuleError(f"checksum selection {name!r} has no regex")
        for v in found:
            v.spec = checksum["validator"]


def build(source: dict, category: str) -> Rule:
    """One shipped rule, compiled. Raises SigmaRuleError when it is not usable."""
    votal = source.get("votal") or {}
    rid = str(source.get("id") or "")
    if not _ID.match(rid):
        raise SigmaRuleError(f"id {rid!r}: up to 64 lower case letters, digits and hyphens")
    if referenced_fields(source) - {"message"}:
        raise SigmaRuleError(f"{rid}: a built-in rule reads only `message`")
    countries, industries = votal.get("countries") or [], votal.get("industries") or []
    if not all(isinstance(c, str) and _COUNTRY.match(c) for c in countries):
        raise SigmaRuleError(f"{rid}: countries {countries!r} must be two-letter codes")
    stages = tuple(votal.get("stages") or STAGES)
    if not set(stages) <= set(STAGES):
        raise SigmaRuleError(f"{rid}: unknown stage in {stages!r}")
    suggested = votal.get("suggested", "warn")
    if suggested not in ("warn", "block"):
        raise SigmaRuleError(f"{rid}: suggested must be warn or block")
    compiled = CompiledRule(source)
    if compiled.could_match(set()):
        raise SigmaRuleError(f"{rid}: must need a fixed word or prefix (message|contains)")
    window = votal.get("window", WINDOW)
    if not isinstance(window, int) or isinstance(window, bool) or not 0 < window <= MAX_WINDOW:
        raise SigmaRuleError(f"{rid}: window must be 1 to {MAX_WINDOW}")
    _read_near(compiled)
    if votal.get("checksum"):
        _add_checksum(compiled, votal["checksum"])
    return Rule(id=rid, title=source["title"], description=str(source.get("description") or ""),
                category=category, countries=frozenset(countries), industries=frozenset(industries),
                stages=stages, suggested=suggested, window=window, compiled=compiled, source=source)


def load_pack(text: str, category: str) -> list[Rule]:
    """Every rule of one pack file; raises on the first bad one."""
    docs = [d for d in re.split(r"(?m)^---[ \t]*$", text)
            if any(ln.strip() and not ln.lstrip().startswith("#") for ln in d.splitlines())]
    return [build(load_rule(d), category) for d in docs]


@lru_cache(maxsize=1)
def catalog() -> Catalog:
    """All shipped rules, compiled once per process."""
    rules: dict[str, Rule] = {}
    broken = []
    for category in CATEGORIES:
        path = PACKS / f"{category}.yml"
        if not path.exists():
            continue
        try:
            pack = load_pack(path.read_text(encoding="utf-8"), category)
            ids = [r.id for r in pack]
            if len(set(ids)) != len(ids) or rules.keys() & set(ids):
                raise SigmaRuleError("a rule id is used twice")
        except Exception as e:      # noqa: BLE001 - one bad file must not stop the server
            log.error("built-in DLP rules: %s not loaded: %s", path.name, e)
            broken.append(category)
            continue
        rules.update((r.id, r) for r in pack)
    literals = frozenset().union(*(r.compiled.literals for r in rules.values()))
    return Catalog(tuple(rules.values()), literals, tuple(broken))
