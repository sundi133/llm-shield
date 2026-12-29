"""Tagless proof, task 4 (docs/specs/tagless-agent-detection.md, H6 and H7).

Decided in the collector while the visitor address is still known, so a
proven client's address can go through the existing opt-in `ip` indicator
flow (`indicators.record_proof_ip`) with all of its guards.

A proof becomes a decoy hit on the client's session, so sessions, verdicts,
indicators, the Detections table and notifications need nothing new:

  T6  the tenant's decoy key presented on a real route (spec H6): key_match
  T7  a breadcrumb code brought back (spec H7): followed

The session is the visitor's `_shs` when the tag runs, otherwise the same
pseudo session the decoy route uses (network, client, day), so a raw
client's summaries and its decoy hits land on one session. A code shown to
one session and brought back by another links the two (`code_from`), like
trap codes.

Breadcrumb codes shown are remembered for 24 h in the trap code store
(`agd:{t}:trapcode:bc<code>` -> session), first writer wins.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Optional

from core.agent_detection import decoys, summaries, traps

log = logging.getLogger(__name__)

T6, T7 = "T6", "T7"
CRUMB_PREFIX = "bc"


def pseudo_session(tenant: str, net: str, ua: str, hints: dict, day: Optional[str] = None) -> str:
    """The decoy route's session id for a visitor without the tag."""
    from core.agent_detection import scoring
    seed = f"pseudo|{net}|{scoring.client_hash({'ua': ua, 'hints': hints})}|{day or traps.day()}"
    return hashlib.sha256(traps.tenant_key(tenant) + seed.encode()).hexdigest()[:24]


def _hints(rec: dict) -> dict:
    ch = rec.get("ch") or {}
    return {"ua": ch.get("ua", ""), "platform": ch.get("pf", ""), "mobile": ch.get("mo", "")}


def session_of(tenant: str, rec: dict) -> str:
    if rec.get("shs"):
        return rec["shs"]
    return pseudo_session(tenant, rec.get("net", ""), rec.get("ua", ""), _hints(rec), traps.day(rec["ts"] / 1000))


def req_block(rec: dict) -> dict:
    """What the session pipeline reads as the request that carried an event."""
    return {"ts": round(rec["ts"] / 1000, 3), "net_hash": rec.get("net", ""), "ua": rec.get("ua", ""),
            "hints": _hints(rec), "origin": ""}


def remember_crumb(tenant: str, code: str, who: str) -> None:
    traps.record(tenant, [CRUMB_PREFIX + code], who)


def crumb_owner(tenant: str, code: str) -> Optional[str]:
    return traps.owner_of_key(tenant, CRUMB_PREFIX + code)


def shown_code(forward_secret: str, rec: dict, ip: str) -> str:
    """The breadcrumb code the recipe showed with this response."""
    return summaries.breadcrumb_code(forward_secret, ip, rec.get("ua", ""), (rec.get("ch") or {}).get("ua", ""),
                                     hour=int(rec["ts"] // 3_600_000))


def breadcrumb_hit(tenant: str, forward_secret: str, code: str, who: str, method: str, pseudo: bool) -> Optional[dict]:
    """A decoy hit for a returned breadcrumb code, or None if it isn't one Shield issued."""
    if not forward_secret or not summaries.breadcrumb_valid(forward_secret, code):
        return None
    hit = {"decoy": T7, "followed": True, "key_presented": False, "key_match": False, "pseudo": pseudo,
           "method": method}
    try:
        owner = crumb_owner(tenant, code)
    except Exception as exc:            # noqa: BLE001 - the code is valid by HMAC; only the link is lost
        log.warning("breadcrumb owner lookup failed: %s", type(exc).__name__)
        owner = None
    if owner and owner != who:
        hit["code_from"] = owner
    return hit


def key_hit(tenant: str, plan: Optional[dict], presented: str, who: str, method: str, pseudo: bool,
            now: Optional[float] = None) -> Optional[dict]:
    """A decoy hit for the decoy key on a real route, when its code was issued
    (to this session or another); None otherwise."""
    if not plan or not presented:
        return None
    kc = decoys.key_code(plan, presented)
    if not kc:
        return None
    tkey = traps.tenant_key(tenant)
    own = {traps.code(tkey, who, "D3", d) for d in traps.days(now)}
    owner = None if kc in own else traps.owner_of(tenant, kc)
    if kc not in own and not owner:
        return None
    hit = {"decoy": T6, "followed": False, "key_presented": True, "key_match": True, "pseudo": pseudo,
           "method": method}
    if owner and owner != who:
        hit["code_from"] = owner
    return hit


def why(hit: dict) -> str:
    """The proof reason `indicators.record_proof_ip` accepts."""
    if hit.get("key_match"):
        return "decoy_key"
    return "decoy_code_from" if hit.get("code_from") else "decoy_code"


def evaluate(tenant: str, rec: dict, ip: str, forward_secret: str, plan: Optional[dict],
             now: Optional[float] = None) -> tuple[str, Optional[dict], Optional[str]]:
    """(session, proof hit or None, breadcrumb code shown or None) for one record."""
    who = session_of(tenant, rec)
    pseudo = not rec.get("shs")
    shown = shown_code(forward_secret, rec, ip) if rec.get("bs") and forward_secret and ip else None
    hit = key_hit(tenant, plan, rec.get("dk", ""), who, rec.get("m", ""), pseudo, now)
    if hit is None and rec.get("bc"):
        hit = breadcrumb_hit(tenant, forward_secret, rec["bc"], who, rec.get("m", ""), pseudo)
    return who, hit, shown

