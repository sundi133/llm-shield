"""Named checksum validators for floor rules (Purview spec section 3, task 2).

A floor rule may say `"validator": "luhn"` (or a dict for parameterised ones),
and a regex match then counts only when the validator passes on the match's
digits or characters. This is how Purview's sensitive information types tell a
card number from any 16 digits.

The checks reuse `core/dlp/detectors.py`, which stays byte-identical with
`icap/detectors.py`; this module only adds names, `verhoeff` (Aadhaar) and
`weighted_mod` (Purview custom `Checksum` validators).

    validate(spec, value) -> bool         spec: "luhn" or {"name": "weighted_mod", ...}
    check_spec(spec)      -> Optional[str] a problem a write must reject, or None
"""
from __future__ import annotations

from typing import Any, Callable, Optional

from core.dlp import detectors

MAX_WEIGHTS = 64


def _digits(v: str) -> str:
    return "".join(ch for ch in v if ch.isdigit())


def _alnum(v: str) -> str:
    return "".join(ch for ch in v if ch.isalnum())


# Verhoeff tables (dihedral group D5), as used by Aadhaar.
_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
      [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
      [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
      [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
      [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
      [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def weighted_mod_ok(digits: str, weights: list[int], modulus: int,
                    check_digit: str = "last", subtract: bool = False,
                    remainder_map: Optional[dict] = None) -> bool:
    """Purview `Checksum`: sum(digit_i * weight_i) over the non-check digits,
    mod `modulus` (optionally `modulus - r`), must equal the check digit.
    `remainder_map` maps a computed value to the expected one (e.g. 10 -> 0)."""
    if not digits.isdigit() or len(digits) != len(weights) + 1:
        return False
    if check_digit == "first":
        check, body = int(digits[0]), digits[1:]
    else:
        check, body = int(digits[-1]), digits[:-1]
    r = sum(int(d) * w for d, w in zip(body, weights)) % modulus
    if subtract:
        r = (modulus - r) % modulus
    if remainder_map:
        r = int(remainder_map.get(str(r), remainder_map.get(r, r)))
    return r == check


_SIMPLE: dict[str, Callable[[str], bool]] = {
    "luhn": lambda v: detectors.luhn_ok(_digits(v)),
    "credit_card": lambda v: detectors.card_ok(_digits(v)),
    "iban_mod97": lambda v: detectors.iban_ok(_alnum(v)),
    "aba": lambda v: detectors.aba_ok(_digits(v)),
    "us_ssn": lambda v: detectors.ssn_ok(_digits(v)),
    "verhoeff": lambda v: verhoeff_ok(_digits(v)),
}
NAMES = frozenset(_SIMPLE) | {"weighted_mod"}


def _name(spec: Any) -> Optional[str]:
    if isinstance(spec, str):
        return spec
    if isinstance(spec, dict) and isinstance(spec.get("name"), str):
        return spec["name"]
    return None


def check_spec(spec: Any) -> Optional[str]:
    """A problem with a rule's validator, or None when it is usable."""
    name = _name(spec)
    if name not in NAMES:
        return f"unknown validator {spec!r}; known: {', '.join(sorted(NAMES))}"
    if name != "weighted_mod":
        return None
    w, m = spec.get("weights") if isinstance(spec, dict) else None, \
        spec.get("modulus") if isinstance(spec, dict) else None
    if not (isinstance(w, list) and 0 < len(w) <= MAX_WEIGHTS
            and all(isinstance(x, int) and not isinstance(x, bool) for x in w)):
        return f"weighted_mod needs 1 to {MAX_WEIGHTS} integer weights"
    if not (isinstance(m, int) and not isinstance(m, bool) and 2 <= m <= 1000):
        return "weighted_mod needs an integer modulus from 2 to 1000"
    if spec.get("check_digit", "last") not in ("first", "last"):
        return "weighted_mod check_digit must be first or last"
    rm = spec.get("remainder_map")
    if rm is not None and not isinstance(rm, dict):
        return "weighted_mod remainder_map must be an object"
    return None


def validate(spec: Any, value: str) -> bool:
    """Whether `value` passes the validator. An unusable spec fails the match:
    a write rejects it anyway, and a rule that cannot check must not count."""
    name = _name(spec)
    fn = _SIMPLE.get(name or "")
    try:
        if fn is not None:
            return bool(fn(value))
        if name == "weighted_mod" and check_spec(spec) is None:
            return weighted_mod_ok(_digits(value), spec["weights"], spec["modulus"],
                                   spec.get("check_digit", "last"),
                                   bool(spec.get("subtract")), spec.get("remainder_map"))
    except (ValueError, TypeError, KeyError, IndexError):
        return False
    return False
