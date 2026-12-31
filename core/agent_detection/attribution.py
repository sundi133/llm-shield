"""Tool attribution (docs/specs/agd-attribution-export.md 3.1, task 1).

Names the tool behind a tag session or a raw client, with a confidence level
and the evidence for it. A label only: it never changes a score, a band, an
indicator or enforcement, and nothing here is read by scoring.

Evidence kinds and what one of them alone is worth:

  signature   verified Signature-Agent (know-your-agent)    verified
              unverified Signature-Agent                     medium
  ja4         TLS fingerprint in the catalog                 medium
  automation  tag automation flags (webdriver, cdp)          medium
  ua          User-Agent token (trivial to fake)             low

Two different kinds naming the same tool raise it one level (low -> medium,
medium -> high). Names come only from the catalog (attribution.json, or
SHIELD_AGD_ATTRIBUTION_CATALOG) or a signature; a User-Agent never sets a
name by itself, so a UA-only match reads "Says it is X". Kinds that disagree
are listed as conflicts, never resolved silently.

SHIELD_AGD_ATTRIBUTION=off: attribute() is not called and the read routes
leave the key out.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import pathlib
from typing import Iterable, Optional

log = logging.getLogger("shield.agent_detection.attribution")

CATALOG_PATH = pathlib.Path(__file__).with_name("attribution.json")
CATALOG_ENV = "SHIELD_AGD_ATTRIBUTION_CATALOG"
CATEGORIES = ("ai_agent", "automation_framework", "http_library", "scanner", "unknown")
LEVELS = ("low", "medium", "high", "verified")
_RANK = {lv: i for i, lv in enumerate(LEVELS)}
_BASE = {"signature": "medium", "ja4": "medium", "automation": "medium", "ua": "low"}
_AUTOMATION_TEXT = {"webdriver": "navigator.webdriver is set",
                    "cdp": "a browser-control (CDP) client is attached"}
_BROWSERS = (("edg/", "Edge"), ("opr/", "Opera"), ("firefox/", "Firefox"),
             ("chrome/", "Chrome"), ("safari/", "Safari"))


def enabled() -> bool:
    return (os.environ.get("SHIELD_AGD_ATTRIBUTION", "") or "").strip().lower() != "off"


def _valid(cat: dict) -> bool:
    if not isinstance(cat, dict) or not isinstance(cat.get("tools"), list):
        return False
    for t in cat["tools"]:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"]:
            return False
        if t.get("category") not in CATEGORIES:
            return False
        for k in ("ua", "automation", "ja4"):
            if not isinstance(t.get(k, []), list):
                return False
    return True


@functools.lru_cache(maxsize=1)
def catalog() -> dict:
    """The catalog, plus the detector pack's declared AI agent UA tokens
    (scoring pack `declared_ua`) as ai_agent entries. A custom catalog that is
    missing or invalid logs one error and the built-in one is used."""
    builtin = json.loads(CATALOG_PATH.read_text())
    cat = builtin
    custom = (os.environ.get(CATALOG_ENV) or "").strip()
    if custom:
        try:
            got = json.loads(pathlib.Path(custom).read_text())
            if not _valid(got):
                raise ValueError("bad shape")
            cat = got
        except Exception as exc:     # noqa: BLE001 - attribution never raises into scoring
            log.error("%s=%s is unusable (%s); using the built-in catalog", CATALOG_ENV, custom,
                      type(exc).__name__)
    tools = [dict(t) for t in cat["tools"]]
    try:
        from core.agent_detection import scoring
        for d in scoring.pack().get("declared_ua") or []:
            if d.get("token"):
                tools.append({"name": d.get("name") or d["token"], "category": "ai_agent",
                              "ua": [str(d["token"]).lower()], "automation": [], "ja4": []})
    except Exception:                # noqa: BLE001 - the pack is optional here
        pass
    for t in tools:
        t["ua"] = [str(x).lower() for x in t.get("ua") or [] if x]
        t["ja4"] = [str(x) for x in t.get("ja4") or [] if x]
        t["automation"] = [str(x) for x in t.get("automation") or [] if x]
    return {"version": str(cat.get("version") or "1"), "tools": tools}


def _browser_claim(ua: str) -> str:
    """'Chrome' when the User-Agent claims an ordinary browser, else ''."""
    low = ua.lower()
    if "mozilla/" not in low or "headless" in low:
        return ""
    return next((label for tok, label in _BROWSERS if tok in low), "")


def attribute(*, uas: Iterable[str] = (), ja4s: Iterable[str] = (), automation: Optional[dict] = None,
              signature: Optional[dict] = None) -> Optional[dict]:
    """The attribution for this evidence, or None when nothing matches.

    `signature`: {"name", "verified"} from scoring.declared() when it came from
    a Signature-Agent header (by == "signature")."""
    cat = catalog()
    if signature and signature.get("name"):
        name = str(signature["name"])[:80]
        if signature.get("verified") is True:
            return {"name": name, "category": "ai_agent", "confidence": "verified", "display": name,
                    "evidence": [{"kind": "signature", "value": f"verified signature from {name}", "supports": name}],
                    "conflicts": [], "catalog": cat["version"]}
    uas = [str(u)[:300] for u in uas if u][:5]
    ja4s = [str(j)[:40] for j in ja4s if j][:5]
    flags = sorted(k for k, v in (automation or {}).items() if v is True and k in _AUTOMATION_TEXT)

    found: dict[str, dict] = {}          # tool name -> {"tool", "kinds", "evidence"}

    def support(tool: dict, kind: str, value: str) -> None:
        f = found.setdefault(tool["name"], {"tool": tool, "kinds": set(), "evidence": []})
        if kind not in f["kinds"]:
            f["evidence"].append({"kind": kind, "value": value, "supports": tool["name"]})
        f["kinds"].add(kind)

    for tool in cat["tools"]:
        for u in uas:
            low = u.lower()
            tok = next((t for t in tool["ua"] if t in low), None)
            if tok:
                support(tool, "ua", u[:120])
                break
        for j in ja4s:
            if j in tool["ja4"]:
                support(tool, "ja4", j)
                break
        for fl in flags:
            if fl in tool["automation"]:
                support(tool, "automation", _AUTOMATION_TEXT[fl])
                break
    if signature and signature.get("name"):          # unverified: a claim, worth medium
        name = str(signature["name"])[:80]
        f = found.setdefault(name, {"tool": {"name": name, "category": "ai_agent"}, "kinds": set(), "evidence": []})
        f["kinds"].add("signature")
        f["evidence"].append({"kind": "signature", "value": f"unverified signature naming {name}", "supports": name})
    if not found:
        return None

    def level(f: dict) -> str:
        rank = max(_RANK[_BASE[k]] for k in f["kinds"])
        if len(f["kinds"]) >= 2:
            rank = min(rank + 1, _RANK["high"])
        return LEVELS[rank]

    def key(f: dict):
        return (_RANK[level(f)], len(f["kinds"]), bool(f["tool"].get("generic")))

    ranked = sorted(found.values(), key=key, reverse=True)      # stable: catalog order breaks ties
    best = ranked[0]
    conf = level(best)
    name = best["tool"]["name"]
    display = _display(name, conf, best["kinds"])

    conflicts = []
    by_kind = {}
    for f in ranked:
        if f["tool"].get("generic"):
            continue
        for k in f["kinds"]:
            by_kind.setdefault(k, f["tool"]["name"])
    if by_kind.get("ua") and by_kind.get("ja4") and by_kind["ua"] != by_kind["ja4"]:
        conflicts.append(f"User-Agent names {by_kind['ua']}; the TLS fingerprint matches {by_kind['ja4']}")
    if "ja4" in best["kinds"] and "ua" not in best["kinds"] \
            and best["tool"].get("category") in ("http_library", "scanner"):
        claim = next((c for c in (_browser_claim(u) for u in uas) if c), "")
        if claim:
            conflicts.append(f"User-Agent says {claim}; the TLS fingerprint matches {name}")

    evidence = [e for f in ranked for e in f["evidence"]][:10]
    return {"name": name, "category": best["tool"].get("category", "unknown"), "confidence": conf,
            "display": display, "evidence": evidence, "conflicts": conflicts, "catalog": cat["version"]}


def _display(name: str, confidence: str, kinds) -> str:
    if confidence == "low":
        return f"Says it is {name}"
    if set(kinds) == {"signature"} and confidence != "verified":
        return f"{name} (unverified)"
    return name


def display_for(a: dict) -> str:
    """The display words for a stored attribution (history rows keep name,
    confidence and evidence, not the words)."""
    kinds = {e.get("kind") for e in a.get("evidence") or [] if e.get("supports") == a.get("name")}
    return _display(str(a.get("name") or ""), str(a.get("confidence") or "low"), kinds)


def for_session(sess: dict, declared: Optional[dict] = None) -> Optional[dict]:
    """Attribution of a tag session (scoring summary shape)."""
    uas = [cs.split("|", 1)[0] for cs in (sess.get("client_strings") or {}).values()]
    sig = declared if declared and declared.get("by") == "signature" else None
    return attribute(uas=uas, ja4s=sess.get("ja4s") or [], automation=sess.get("automation") or {},
                     signature=sig)


def for_client(cli: dict) -> Optional[dict]:
    """Attribution of a raw client (tagless_score client summary shape)."""
    return attribute(uas=[cli.get("ua") or ""], ja4s=cli.get("ja4s") or [])
