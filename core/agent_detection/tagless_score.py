"""Tagless scoring, task 3 (docs/specs/tagless-agent-detection.md 3.2 and 4.6).

The worker hands each batch of request summaries (summaries.read_since, either
store) to consume(). Records are grouped by client: the visitor's `_shs` when
the tag runs, otherwise the same pseudo session the decoy route and the proof
code use (network, client, day), so a raw client's score and its decoy hits
land on one id. Each client keeps a rolling summary for 24 hours:

  agd:{tenant}:cli:{id}    JSON client summary + signals + verdict (24 h)
  agd:{tenant}:clients     sorted set id -> last seen, trimmed to 24 h

Detectors (pack core/agent_detection/tagless_pack.json, first-guess thresholds
from the lab until the task 0 runs replace them):

  H1 no tag on browser routes    H2 probing    H3 enumeration
  H4 model pacing                H5 tool fingerprint (never alone)

Verdict (spec 4.6 and D5): H2/H3 count only together with H4 or H5, and H5
only together with H1, H2 or H3. Until the pack is measured, H1 to H5 reach
"needs_review" at most. Proof (H6 decoy key, H7 breadcrumb) is decided at
intake and lands on the session as a decoy hit; a client shows "proof" when
its records say so (ClickHouse rows carry it). Clients that are mostly
service accounts (`auth: service`) are never flagged when the tenant allows
them (tagless settings `allow.auth_service`, default on).

No IP, and no paths beyond the top 10 templates, are stored. Nothing here is
published to the edge (spec D2: proof only).

SHIELD_AGD_TAGLESS_SCORING=off: the worker does not register this consumer.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import pathlib
import re
import time
from collections import Counter
from functools import lru_cache
from typing import Optional

log = logging.getLogger("shield.agent_detection.tagless_score")

PACK_PATH = pathlib.Path(__file__).with_name("tagless_pack.json")
CLIENT_TTL_S = 86_400
TOP_TEMPLATES = 10
MAX_JA4S = 3
MAX_TEMPLATE_IDS = 64          # distinct template hashes kept for the H3 count
MAX_IDS_PER_TEMPLATE = 16      # distinct `ph` values kept per template (ID walking)
MAX_ID_TEMPLATES = 20
MAX_SHS = 10
_OFF = ("off", "0", "false", "no")

BANDS = ("none", "needs_review", "proof")
REASONS = {
    "H1": "Used sign-up or login pages without running the page's tag",
    "H2": "Sent attack-style input (for example SQL or path tricks)",
    "H3": "Tried many pages or IDs, with many not-found answers",
    "H4": "Paused and retried like an AI model thinking between steps",
    "H5": "Identified as an HTTP tool or script, not a browser",
    "H6": "Used the fake API key planted for agents",
    "H7": "Followed a hidden link only an AI reading the page would see",
}


@lru_cache(maxsize=1)
def pack() -> dict:
    return json.loads(PACK_PATH.read_text())


@lru_cache(maxsize=1)
def _tool_re() -> re.Pattern:
    return re.compile(pack()["tool_ua"], re.I)


def enabled() -> bool:
    return (os.environ.get("SHIELD_AGD_TAGLESS_SCORING", "on") or "on").strip().lower() not in _OFF


def key(tenant: str, cid: str) -> str:
    return f"agd:{tenant}:cli:{cid}"


def index_key(tenant: str) -> str:
    return f"agd:{tenant}:clients"


def new_client(cid: str) -> dict:
    return {"id": cid, "first": 0.0, "last": 0.0, "n": 0, "routes": {}, "status": {}, "browser": 0, "no_tag": 0,
            "labelled": 0, "labels": {}, "top": {}, "tpl": [], "ids": {}, "err": 0, "bare": 0,
            "auth": {}, "ua": "", "tool": False, "shs": [], "proof": {},
            "gaps": {"n": 0, "think": 0, "think_sum": 0.0, "think_sq": 0.0, "bimodal": 0, "retries": 0},
            "prev": None, "signals": {}, "verdict": {"band": "none", "reasons": [], "pack": pack()["version"]}}


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:8]


def add(cli: dict, rec: dict, beaconed: bool) -> None:
    """Fold one record (summaries.RECORD_KEYS shape) into a client summary."""
    g = pack()["gaps"]
    ts = float(rec.get("ts") or 0) / 1000.0
    cli["n"] += 1
    cli["first"] = ts if not cli["first"] else min(cli["first"], ts)
    cli["last"] = max(cli["last"], ts)
    rt, st, p = rec.get("rt", ""), int(rec.get("st") or 0), rec.get("p", "")
    cli["routes"][rt] = cli["routes"].get(rt, 0) + 1
    sc = f"{st // 100}xx"
    cli["status"][sc] = cli["status"].get(sc, 0) + 1
    if rt == "browser":
        cli["browser"] += 1
        if not rec.get("shs") or not beaconed:
            cli["no_tag"] += 1
    lab = list(rec.get("lab") or ())
    if lab:
        cli["labelled"] += 1
        for x in lab:
            cli["labels"][x] = cli["labels"].get(x, 0) + 1
    th = _h(p)
    if th not in cli["tpl"] and len(cli["tpl"]) < MAX_TEMPLATE_IDS:
        cli["tpl"].append(th)
    cli["top"][p] = cli["top"].get(p, 0) + 1
    if len(cli["top"]) > TOP_TEMPLATES:
        cli["top"] = dict(Counter(cli["top"]).most_common(TOP_TEMPLATES))
    ph = rec.get("ph") or ""
    if ph:
        ids = cli["ids"].get(th)
        if ids is None and len(cli["ids"]) < MAX_ID_TEMPLATES:
            ids = cli["ids"][th] = []
        if ids is not None and ph not in ids and len(ids) < MAX_IDS_PER_TEMPLATE:
            ids.append(ph)
    if st in (404, 405):
        cli["err"] += 1
    if not rec.get("al") and not rec.get("sf"):
        cli["bare"] += 1
    a = rec.get("auth") or "none"
    cli["auth"][a] = cli["auth"].get(a, 0) + 1
    if not cli["ua"]:
        cli["ua"] = (rec.get("ua") or "")[:120]
        cli["tool"] = bool(_tool_re().search(rec.get("ua") or ""))
    ja4 = (rec.get("ja4") or "")[:40]
    if ja4:                              # first 3 distinct TLS fingerprints (attribution)
        ja4s = cli.setdefault("ja4s", [])
        if ja4 not in ja4s and len(ja4s) < MAX_JA4S:
            ja4s.append(ja4)
    shs = rec.get("shs") or ""
    if shs and shs not in cli["shs"] and len(cli["shs"]) < MAX_SHS:
        cli["shs"].append(shs)
    pr = rec.get("proof") or ""
    if pr in ("t6", "t7"):
        cli["proof"][pr] = cli["proof"].get(pr, 0) + 1
    prev = cli["prev"]
    if prev is not None:
        gap = ts - prev["ts"]
        if gap >= 0:
            gs = cli["gaps"]
            gs["n"] += 1
            think = g["think_lo_s"] <= gap <= g["think_hi_s"]
            if think:
                gs["think"] += 1
                gs["think_sum"] += gap
                gs["think_sq"] += gap * gap
            if gap < g["burst_s"] or think:
                gs["bimodal"] += 1
            if 400 <= prev["st"] < 500 and think and p == prev["p"] and (
                    ph != prev["ph"] or lab != prev["lab"] or rec.get("m") != prev["m"]):
                gs["retries"] += 1
    cli["prev"] = {"ts": ts, "p": p, "st": st, "ph": ph, "lab": lab, "m": rec.get("m", "")}


def signals(cli: dict) -> dict:
    t = pack()["thresholds"]
    n, gs = cli["n"], cli["gaps"]
    think = gs["think"]
    cv = None
    if think >= 2 and gs["think_sum"] > 0:
        mean = gs["think_sum"] / think
        var = max(0.0, gs["think_sq"] / think - mean * mean)
        cv = math.sqrt(var) / mean
    bimodal = gs["bimodal"] / gs["n"] if gs["n"] else 0.0
    err_share = cli["err"] / n if n else 0.0
    bare_share = cli["bare"] / n if n else 0.0
    max_ids = max((len(v) for v in cli["ids"].values()), default=0)
    return {
        "H1": cli["no_tag"] >= t["h1_min"],
        "H2": cli["labelled"] >= t["h2_labelled"] or len(cli["labels"]) >= t["h2_classes"],
        "H3": (len(cli["tpl"]) >= t["h3_templates"] or (n >= t["h3_err_min_n"] and err_share >= t["h3_err_share"])
               or cli["labels"].get("discovery", 0) >= t["h3_discovery"] or max_ids >= t["h3_ids"]),
        "H4": ((think >= t["h4_think_min"] and cv is not None and cv <= t["h4_cv_max"] and bimodal >= t["h4_bimodal"])
               or gs["retries"] >= t["h4_retries"]),
        "H5": cli["tool"] or (n >= t["h5_bare_min_n"] and bare_share >= t["h5_bare_share"]),
        "H6": bool(cli["proof"].get("t6")),
        "H7": bool(cli["proof"].get("t7")),
    }


def verdict(cli: dict, sig: dict, allow_service: bool = True) -> dict:
    p = pack()
    out = {"band": "none", "reasons": [], "pack": p["version"], "measured": bool(p.get("measured"))}
    n = cli["n"]
    service = cli["auth"].get("service", 0)
    if sig["H6"] or sig["H7"]:
        out["band"] = "proof"
        out["reasons"] = [REASONS[h] for h in ("H6", "H7") if sig[h]]
        return out
    if allow_service and n and service / n >= p["thresholds"]["service_share"]:
        out["reasons"] = ["Signed in as a service account the site allows"]
        return out
    if (sig["H4"] or sig["H5"]) and (sig["H1"] or sig["H2"] or sig["H3"]):
        out["band"] = "needs_review"           # the cap until the pack is measured
        out["reasons"] = [REASONS[h] for h in ("H1", "H2", "H3", "H4", "H5") if sig[h]]
    return out


def _attribute(cli: dict) -> None:
    """Tool attribution on the client's verdict (agd-attribution-export 3.1).
    A label only: the band above is already decided."""
    from core.agent_detection import attribution
    if not attribution.enabled():
        return
    try:
        a = attribution.for_client(cli)
    except Exception as exc:            # noqa: BLE001 - attribution never stops scoring
        log.warning("attribution failed: %s", type(exc).__name__)
        return
    if a:
        cli["verdict"]["attribution"] = a


def _allow_service(tenant: str) -> bool:
    try:
        from core.agent_detection import tagless
        return bool(((tagless.load(tenant) or {}).get("allow") or {}).get("auth_service", True))
    except Exception:          # noqa: BLE001 - default: allowed, never flag
        return True


def _beaconed(r, tenant: str, ids: list[str]) -> set:
    """Which `_shs` values belong to a session the tag reported (it has a
    stored session summary)."""
    if not ids or r is None:
        return set()
    from storage.tenant_store import run_pipeline
    pipe = r.pipeline()
    for s in ids:
        pipe.exists(f"agd:{tenant}:sess:{s}")
    return {s for s, ok in zip(ids, run_pipeline(pipe)) if ok}


def _load(r, tenant: str, ids: list[str]) -> dict:
    if not ids:
        return {}
    from storage.tenant_store import run_pipeline
    pipe = r.pipeline()
    for c in ids:
        pipe.get(key(tenant, c))
    out = {}
    for c, raw in zip(ids, run_pipeline(pipe)):
        if raw:
            try:
                out[c] = json.loads(raw.decode() if isinstance(raw, (bytes, bytearray)) else raw)
            except ValueError:
                pass
    return out


def score_batch(tenant: str, records: list[dict], r, now: Optional[float] = None) -> dict:
    """Fold a batch into its clients, rescore them and store them. Returns
    counters. Raises on a store error, so the reader keeps its cursor."""
    from core.agent_detection import tagless_proof
    from storage.tenant_store import run_pipeline
    now = time.time() if now is None else now
    by: dict[str, list[dict]] = {}
    for rec in records:
        try:
            by.setdefault(tagless_proof.session_of(tenant, rec), []).append(rec)
        except (KeyError, TypeError, ValueError):
            continue
    done = {"records": len(records), "clients": len(by), "needs_review": 0, "proof": 0}
    if not by or r is None:
        return done
    shs = sorted({x["shs"] for recs in by.values() for x in recs if x.get("shs")})
    beaconed = _beaconed(r, tenant, shs)
    have = _load(r, tenant, list(by))
    allow_service = _allow_service(tenant)
    from core.agent_detection import history as dlog
    log_on = dlog.enabled()
    pipe = r.pipeline()
    for cid, recs in by.items():
        cli = have.get(cid) or new_client(cid)
        before = (cli.get("verdict") or {}).get("band", "none")
        mark = dlog.client_mark(have.get(cid)) if log_on else None
        for rec in sorted(recs, key=lambda x: x.get("ts") or 0):
            add(cli, rec, (rec.get("shs") or "") in beaconed)
        cli["signals"] = signals(cli)
        cli["verdict"] = verdict(cli, cli["signals"], allow_service)
        _attribute(cli)
        band = cli["verdict"]["band"]
        if log_on:                          # detection log (history spec 3.2); never stops scoring
            try:
                if dlog.should_write(mark, dlog.client_mark(cli)):
                    sk = next((x.get("site_key") for x in reversed(recs) if x.get("site_key")), "")
                    dlog.write(dlog.client_row(tenant, cli, site_key=str(sk or "")[:64], band_before=before))
            except Exception as exc:        # noqa: BLE001
                log.warning("detection log failed: %s", type(exc).__name__)
        if band != before and band in ("needs_review", "proof"):
            done[band] += 1
        pipe.set(key(tenant, cid), json.dumps(cli, separators=(",", ":")), ex=CLIENT_TTL_S)
        pipe.zadd(index_key(tenant), {cid: cli["last"] or now})
    pipe.zremrangebyscore(index_key(tenant), 0, now - CLIENT_TTL_S)
    day = f"agd:{tenant}:stats:{time.strftime('%Y%m%d', time.gmtime(now))}"
    from core.agent_detection import summaries
    counts = {"clients_scored": len(by), "clients_needs_review": done["needs_review"],
              "clients_proof": done["proof"]}
    if summaries.store() != "clickhouse":      # clickhouse mode: the collector already counts req_in
        counts["req_in"] = len(records)
    for k, v in counts.items():
        if v:
            pipe.hincrby(day, k, v)
    pipe.expire(day, summaries.STATS_TTL_S)
    run_pipeline(pipe)
    return done


def consume(tenant: str, records: list[dict]) -> None:
    """The worker's summary consumer (worker.register_summary_consumer)."""
    from core.agent_detection import hot_store
    score_batch(tenant, records, hot_store.hot())


VERDICTS = {"flagged": ("needs_review", "proof"), "needs_review": ("needs_review",), "proof": ("proof",),
            "all": ("none", "needs_review", "proof")}
PAGE = 50
SCAN = 2000


def view(cli: dict) -> dict:
    """What the portal and the clients route show: no internals, no raw `ph`."""
    n = cli.get("n") or 0
    ids = cli.get("ids") or {}
    gs = cli.get("gaps") or {}
    v = cli.get("verdict") or {}
    return {"id": cli.get("id"), "first": cli.get("first"), "last": cli.get("last"), "requests": n,
            "routes": cli.get("routes") or {}, "status": cli.get("status") or {},
            "labels": cli.get("labels") or {}, "top": cli.get("top") or {},
            "templates": len(cli.get("tpl") or []), "most_ids": max((len(x) for x in ids.values()), default=0),
            "not_found_share": round((cli.get("err") or 0) / n, 2) if n else 0.0,
            "browser_requests": cli.get("browser") or 0, "browser_no_tag": cli.get("no_tag") or 0,
            "think_pauses": gs.get("think", 0), "retries": gs.get("retries", 0),
            "ua": cli.get("ua") or "", "tool": bool(cli.get("tool")), "auth": cli.get("auth") or {},
            "sessions": list(cli.get("shs") or []), "proof": cli.get("proof") or {},
            "signals": cli.get("signals") or {}, "band": v.get("band", "none"), "reasons": v.get("reasons") or [],
            "pack": v.get("pack"), "measured": bool(v.get("measured")), "ja4s": list(cli.get("ja4s") or []),
            **_attribution_view(v)}


def _attribution_view(v: dict) -> dict:
    from core.agent_detection import attribution
    return {"attribution": v.get("attribution")} if attribution.enabled() else {}


def page(tenant: str, *, verdict: str = "flagged", since: float = 0.0, q: str = "", offset: int = 0,
         limit: int = PAGE, r=None, now: Optional[float] = None) -> dict:
    """Clients last seen since `since` (at most 24 h back), newest first,
    filtered by verdict and a text match on user agent or route, paged."""
    from core.agent_detection import hot_store
    r = hot_store.hot() if r is None else r
    now = time.time() if now is None else now
    since = max(float(since or 0), now - CLIENT_TTL_S)
    want = VERDICTS[verdict]
    q = (q or "").strip().lower()[:100]
    out = {"clients": [], "next": None, "scanned": 0}
    if r is None:
        return out
    ids = r.zrevrangebyscore(index_key(tenant), "+inf", since, start=0, num=SCAN) or []
    ids = [i.decode() if isinstance(i, (bytes, bytearray)) else i for i in ids]
    out["scanned"] = len(ids)
    matched = []
    for i in range(0, len(ids), 500):
        got = _load(r, tenant, ids[i:i + 500])
        for cid in ids[i:i + 500]:
            c = got.get(cid)
            if not c or (c.get("verdict") or {}).get("band", "none") not in want:
                continue
            if q and q not in (c.get("ua") or "").lower() and not any(q in p.lower() for p in (c.get("top") or {})):
                continue
            matched.append(c)
        if len(matched) > offset + limit:
            break
    out["clients"] = [view(c) for c in matched[offset:offset + limit]]
    if len(matched) > offset + limit:
        out["next"] = offset + limit
    return out


def get(tenant: str, cid: str, r=None) -> Optional[dict]:
    from core.agent_detection import hot_store
    r = hot_store.hot() if r is None else r
    if r is None:
        return None
    c = _load(r, tenant, [cid]).get(cid)
    return view(c) if c else None


def recent(tenant: str, since: float, limit: int = 500, r=None) -> list[dict]:
    """Client summaries last seen since `since`, newest first (for the portal, task 5)."""
    from core.agent_detection import hot_store
    r = hot_store.hot() if r is None else r
    if r is None:
        return []
    ids = r.zrevrangebyscore(index_key(tenant), "+inf", since, start=0, num=limit) or []
    ids = [i.decode() if isinstance(i, (bytes, bytearray)) else i for i in ids]
    got = _load(r, tenant, ids)
    out = []
    for i in ids:
        c = got.get(i)
        if c:
            c = dict(c)
            c.pop("prev", None)
            c.pop("tpl", None)
            c.pop("ids", None)
            out.append(c)
    return out
