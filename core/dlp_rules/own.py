"""A customer's own DLP rule, from words or one example of a number
(docs/specs/own-dlp-rules.md).

The admin never writes a pattern. This module checks what they typed, turns it
into an ordinary Sigma rule, and says the rule in words. The rule is stored as a
custom policy and runs with the others in core.sigma.evaluate_rules; nothing here
is called for a guarded message.

What was typed is kept in the rule under ``votal.form``, so the page can open it
again. The rule is built again on each read: when the stored one differs, someone
changed it by hand (``edited``).
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Optional

import regex

from core.sigma import normalize_text
from core.sigma_policy import logsource

KINDS = ("words", "code")
ACTIONS = ("warn", "block")
STAGES = ("input", "output")
MAX_NAME, MAX_WORDS, MAX_WORD, MAX_ALSO = 100, 50, 80, 10
MIN_CODE, MAX_CODE = 4, 64
_ID = re.compile(r"[0-9a-f]{12}")
_FIELDS = {"words": {"words"}, "code": {"example", "letters", "also"}}
#: Digits, letters, spaces, or one other character. The letters of a script take
#: their combining marks with them.
_PART = regex.compile(r"\d+|\p{L}[\p{L}\p{M}]*|\s+|.", regex.DOTALL)


def new_id() -> str:
    return uuid.uuid4().hex[:12]


# ── what the admin typed ─────────────────────────────────────────────

def _clean(value: Any) -> str:
    """As the message is before matching, with single spaces."""
    return " ".join(normalize_text(value).split())


def _word_list(value: Any, label: str, most: int, errors: list) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(w, str) for w in value):
        errors.append(f"{label} must be a list of text")
        return []
    out: dict[str, str] = {}
    for w in map(_clean, value):
        if w:
            out.setdefault(w.casefold(), w)
    words = list(out.values())
    if len(words) > most:
        errors.append(f"{label}: at most {most}, there are {len(words)}")
        return []
    for w in words:
        if not 2 <= len(w) <= MAX_WORD:
            errors.append(f'{label}: "{w[:40]}" must have 2 to {MAX_WORD} characters')
        elif not regex.search(r"[\p{L}\p{N}]", w):
            errors.append(f'{label}: "{w[:40]}" has no letter or digit')
    return words


def validate_form(body: Any) -> tuple[dict, list[str]]:
    """What to look for: ({"kind", ...}, every problem found)."""
    if not isinstance(body, dict):
        return {}, ["the rule must be an object"]
    kind, errors = body.get("kind"), []
    if kind not in KINDS:
        return {}, [f"kind must be one of {', '.join(KINDS)}"]
    if kind == "words":
        words = _word_list(body.get("words"), "Words", MAX_WORDS, errors)
        if not words and not errors:
            errors.append("Type at least one word or phrase")
        return {"kind": kind, "words": words}, errors

    letters = body.get("letters", "fixed")
    if letters not in ("fixed", "any"):
        errors.append("letters must be fixed or any")
    also = _word_list(body.get("also") or [], "Also mentions", MAX_ALSO, errors)
    example = body.get("example")
    example = _clean(example) if isinstance(example, str) else ""
    form = {"kind": kind, "example": example, "letters": letters, "also": also}
    if not MIN_CODE <= len(example) <= MAX_CODE:
        errors.append(f"The example must have {MIN_CODE} to {MAX_CODE} characters")
    elif not errors:
        fixed = letters == "fixed" and bool(regex.search(r"\p{L}", example))
        if not regex.search(r"\d", example) and (fixed or not regex.search(r"\p{L}", example)):
            errors.append("The example has no digits. Use Words to find fixed text")
        elif not fixed and not also:
            errors.append("Nothing in this number is fixed, so it would also match dates and phone numbers. "
                          "Add a word that the text must also mention, such as membership")
    return form, errors


def validate(body: Any) -> tuple[dict, list[str]]:
    """A whole rule: ({"name", "form", "stages", "action", "enabled"}, problems)."""
    form, errors = validate_form(body)
    if not isinstance(body, dict):
        return {}, errors
    known = {"name", "kind", "stages", "action", "enabled"} | _FIELDS.get(body.get("kind"), set())
    extra = sorted(map(str, set(body) - known)) if body.get("kind") in KINDS else []
    if extra:
        errors.append("unknown: " + ", ".join(extra)[:200])
    name = _clean(body["name"]) if isinstance(body.get("name"), str) else ""
    if not 1 <= len(name) <= MAX_NAME:
        errors.insert(0, f"The name must have 1 to {MAX_NAME} characters")
    stages = body.get("stages")
    if not isinstance(stages, dict) or set(stages) != set(STAGES) \
            or not all(isinstance(v, bool) for v in stages.values()):
        errors.append('stages must be {"input": true or false, "output": true or false}')
    elif not any(stages.values()):
        errors.append("Choose Prompts, AI replies or both")
    if body.get("action") not in ACTIONS:
        errors.append("action must be warn or block")
    if not isinstance(body.get("enabled", True), bool):
        errors.append("enabled must be true or false")
    return {"name": name, "form": form, "stages": stages, "action": body.get("action"),
            "enabled": body.get("enabled", True)}, errors


# ── the rule ─────────────────────────────────────────────────────────

def _literal(text: str) -> str:
    return regex.escape(text, special_only=True)


def _any_of(tree: dict) -> str:
    """The pattern for a tree of characters. "" as a key is the end of a phrase."""
    out = []
    for ch, rest in tree.items():
        text = r"\s{1,10}+" if ch == " " else _literal(ch)
        while len(rest) == 1 and "" not in rest:
            (ch, rest), = rest.items()
            text += r"\s{1,10}+" if ch == " " else _literal(ch)
        out.append(text if set(rest) == {""} else
                   text + _any_of({c: r for c, r in rest.items() if c}) + ("?" if "" in rest else ""))
    return "(?:" + "|".join(out) + ")"


def _words_pattern(words: list[str]) -> str:
    """Any of them as a whole word. A mark after a letter is part of the word.
    Phrases that begin alike share that part, so text full of near matches is
    read once and not once per phrase."""
    tree: dict = {}
    for w in words:
        at = tree
        for ch in w:
            low = ch.lower()
            at = at.setdefault(low if len(low) == 1 else ch, {})
        at[""] = {}
    return r"(?<![\w\p{M}])" + _any_of(tree) + r"(?![\w\p{M}])"


def _code_pattern(example: str, letters: str) -> str:
    out = []
    for part in _PART.findall(example):
        if part[0].isdigit():
            out.append(r"\d{%d}" % len(part))
        elif part.isspace():
            out.append(r"\s{1,10}")
        elif letters == "any" and part[0].isalpha():
            out.append(r"[\p{L}\p{M}]{%d}" % len(part))
        else:
            out.append(_literal(part))
    return r"(?<![\p{L}\p{M}\p{N}])" + "".join(out) + r"(?![\p{L}\p{M}\p{N}])"


def build(name: str, form: dict, stage: str, action: str, form_id: str) -> dict:
    """The Sigma rule for a form that validate_form accepted."""
    if form["kind"] == "words":
        detection: dict[str, Any] = {"words": {"message|re|i": _words_pattern(form["words"])},
                                     "condition": "words"}
    else:
        detection = {"code": {"message|re|i": _code_pattern(form["example"], form["letters"])}}
        if form["also"]:
            detection["also"] = {"message|re|i": _words_pattern(form["also"])}
        detection["condition"] = "code and also" if form["also"] else "code"
    return {"title": name, "description": summary(form)[:500], "logsource": logsource(stage),
            "detection": detection, "level": "high" if action == "block" else "medium",
            "votal": {"form": {"id": form_id, **form}}}


def read(rule: Any) -> Optional[tuple[str, dict, bool]]:
    """(form ID, form, whether the rule was changed by hand) of a stored rule, or
    None when the form did not make it."""
    votal = rule.get("votal") if isinstance(rule, dict) else None
    kept = votal.get("form") if isinstance(votal, dict) else None
    if not isinstance(kept, dict) or not _ID.fullmatch(str(kept.get("id"))):
        return None
    form, errors = validate_form(kept)
    if errors:
        return None
    same = build("x", form, "input", "warn", kept["id"])["detection"] == rule.get("detection")
    return kept["id"], form, not same


# ── the rule in words ────────────────────────────────────────────────

def _count(n: int, what: str) -> str:
    return f"{n} {what}" + ("" if n == 1 else "s")


def _either(words: list[str]) -> str:
    return " or ".join(filter(None, [", ".join(words[:-1]), words[-1]]))


def summary(form: dict) -> str:
    if form["kind"] == "words":
        return _either(form["words"])
    said, fixed = [], ""
    for part in _PART.findall(form["example"]):
        if part[0].isdigit() or (form["letters"] == "any" and part[0].isalpha()):
            if fixed.strip():
                said.append(fixed.strip())
            fixed = ""
            said.append(_count(len(part), "digit" if part[0].isdigit() else "letter"))
        else:
            fixed += part
    if fixed.strip():
        said.append(fixed.strip())
    text = ", then ".join(said)
    if form["also"]:
        text += ", when the text also mentions " + _either(form["also"])
    return text


def notes(form: dict) -> list[str]:
    """Advice that does not stop a save."""
    short = [w for w in form.get("words", []) if len(w) <= 3]
    return [f'Short words can match often: {", ".join(short[:5])}'] if short else []
