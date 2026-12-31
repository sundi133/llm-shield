"""Which policies a message broke, for its Telemetry row
(docs/specs/telemetry-policy-tags.md).

One guardrail checks many policies, and its message names only the most serious
one. Every Telemetry writer builds its guardrail entries here, so each row also
lists the others. Only a policy's id, name and action are kept: never the reason
or the matched text, which can quote the prompt. Standard library only.
"""
from __future__ import annotations

import os
from typing import Any, Iterable, Optional

MAX_POLICIES = 20
_RANK = {"block": 4, "redact": 3, "warn": 2, "log": 1}


def enabled() -> bool:
    """SHIELD_TELEMETRY_POLICY_NAMES=off stops storing the list. Read per call."""
    return os.environ.get("SHIELD_TELEMETRY_POLICY_NAMES", "").strip().lower() not in ("off", "0", "false", "no")


def violated(details: Any, action: str, *, at_most: bool = False) -> tuple[list[dict], int]:
    """([{id, name, action}], how many there were), most serious first.

    ``action`` is the guardrail's own, used for a policy that has none. With
    ``at_most`` no policy shows a stricter action than that, for checks whose
    own setting decides what happens.
    """
    if not enabled() or not isinstance(details, dict):
        return [], 0
    listed = details.get("violation_details")
    if not isinstance(listed, (list, tuple)) or not listed:
        listed = [details.get("primary_violation")]
    out, seen = [], set()
    for item in listed:
        if not isinstance(item, dict):
            continue
        pid, name = (str(item.get(k) or "") for k in ("policy_id", "policy_name"))
        if not (pid or name) or (pid, name) in seen:
            continue
        seen.add((pid, name))
        own = str(item.get("action") or action)
        if at_most and _RANK.get(own, 0) > _RANK.get(action, 0):
            own = action
        out.append({"id": pid[:100], "name": (name or pid)[:200], "action": own[:20]})
    out.sort(key=lambda p: -_RANK.get(p["action"], 0))
    return out[:MAX_POLICIES], len(out)


def policy_fields(details: Any, action: str, *, at_most: bool = False) -> dict:
    """{"policies": [...]}, plus "policies_total" when some were left out, or {}."""
    try:
        found, total = violated(details, action, at_most=at_most)
    except Exception:       # noqa: BLE001 - logging never affects the verdict
        return {}
    if not found:
        return {}
    return {"policies": found, **({"policies_total": total} if total > len(found) else {})}


def names(metadata: Any) -> list[str]:
    """Every policy name in a stored row's metadata, for the Telemetry search."""
    out = []
    for stage in ("input_guardrails", "output_guardrails"):
        listed = metadata.get(stage) if isinstance(metadata, dict) else None
        for entry in listed if isinstance(listed, list) else ():
            found = entry.get("policies") if isinstance(entry, dict) else None
            out += [str(p.get("name") or "") for p in found if isinstance(p, dict)] if isinstance(found, list) else []
    return out


def entries(results: Optional[Iterable], *, keep_messages: bool = True) -> list[dict]:
    """The input_guardrails / output_guardrails list of a Telemetry row, from
    GuardrailResult objects or their dicts. ``keep_messages=False`` leaves the
    messages out, for laptops that don't store the prompt; names stay."""
    out = []
    for r in results or ():
        if isinstance(r, dict):
            name, passed, action = r["guardrail"], r["passed"], r["action"]
            message, details = r.get("message", ""), r.get("details")
        else:
            name, passed, action, message, details = r.guardrail_name, r.passed, r.action, r.message, r.details
        out.append({"guardrail": name, "passed": passed, "action": action,
                    "message": message if keep_messages else "",
                    **({} if passed else policy_fields(details, action))})
    return out
