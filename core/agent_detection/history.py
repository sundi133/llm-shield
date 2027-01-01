"""Detection history in ClickHouse (docs/specs/agd-attribution-export.md 3.2, task 2).

The 24-hour stores (agd:{tenant}:sess:*, agd:{tenant}:cli:*) forget a
detection after a day. With SHIELD_AGD_HISTORY=clickhouse and ClickHouse
configured, agd-worker also appends one row to `agd_detections` when a
detection changes in a way an investigator cares about:

  - its band changed this cycle (a first score of "nothing unusual" is not a change);
  - it is in a flagged band and gained a new attribution, decoy hit or link;
  - it names a declared agent for the first time.

A human-like session that stays human-like writes nothing. Rows are
append-only; the newest row per (kind, id) is the current state, so readers use
argMax(..., inserted). Writes go through clickhouse_sink.enqueue, which never
blocks or raises: ClickHouse down means rows are spooled or dropped and counted,
and the beacon cycle carries on (fail-open for history only).

No raw IP is ever written: networks are the salted per-tenant hashes the
sessions already keep. Retention is SHIELD_AGD_HISTORY_DAYS (default 90),
applied by the table TTL.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Optional

log = logging.getLogger("shield.agent_detection.history")

ENV = "SHIELD_AGD_HISTORY"
DAYS_ENV = "SHIELD_AGD_HISTORY_DAYS"
TABLE = "agd_detections"
DEFAULT_DAYS = 90
FLAGGED = frozenset({"clear_agent", "grey", "needs_review", "proof"})
_QUIET = (None, "", "none", "human_like")      # "nothing found" in either scorer
_warned = False


def enabled() -> bool:
    """True when SHIELD_AGD_HISTORY=clickhouse and ClickHouse is configured.
    Set without ClickHouse: one error log, and history stays off."""
    global _warned
    if (os.environ.get(ENV) or "").strip().lower() != "clickhouse":
        return False
    from storage import clickhouse_sink
    if clickhouse_sink.write_enabled():
        return True
    if not _warned:
        _warned = True
        log.error("%s=clickhouse but ClickHouse is not configured (SHIELD_CLICKHOUSE_URL); "
                  "detection history is off", ENV)
    return False


def days() -> int:
    """How far back reads may go: the table TTL (SHIELD_AGD_HISTORY_DAYS, default 90)."""
    from storage import clickhouse_sink
    return clickhouse_sink._agd_detections_days()


# ── when to write ───────────────────────────────────────────────────────

def _attr_key(v: dict) -> tuple:
    a = v.get("attribution") or {}
    return (a.get("name") or "", a.get("confidence") or "")


def session_mark(sess: Optional[dict]) -> tuple:
    """What a session looked like, for deciding whether a cycle changed it."""
    if not sess:
        return (None, ("", ""), 0, 0, "")
    v = sess.get("verdict") or {}
    return (v.get("band"), _attr_key(v), int(sess.get("decoy_total", len(sess.get("decoys") or [])) or 0),
            len(sess.get("links") or []), (v.get("declared") or {}).get("name") or "")


def client_mark(cli: Optional[dict]) -> tuple:
    if not cli:
        return (None, ("", ""), 0, 0, "")
    v = cli.get("verdict") or {}
    return (v.get("band"), _attr_key(v), sum((cli.get("proof") or {}).values()), 0, "")


def should_write(before: tuple, after: tuple) -> bool:
    b_band, a_band = before[0], after[0]
    if b_band != a_band and not (b_band in _QUIET and a_band in _QUIET):
        return True
    if a_band in FLAGGED and before[1:4] != after[1:4]:
        return True
    return bool(after[4]) and not before[4]


# ── rows ────────────────────────────────────────────────────────────────

def _first_client(sess: dict) -> list[str]:
    cs = next(iter((sess.get("client_strings") or {}).values()), "")
    parts = (cs.split("|") + ["", "", "", ""])[:4]
    return [parts[0][:300], parts[1][:300], parts[2][:40], parts[3][:40]]


def _attr_cols(v: dict) -> dict:
    a = v.get("attribution") or {}
    return {"attr_name": (a.get("name") or "")[:80], "attr_category": a.get("category") or "",
            "attr_confidence": a.get("confidence") or "",
            "attr_evidence": json.dumps({"evidence": a.get("evidence") or [], "conflicts": a.get("conflicts") or []},
                                        separators=(",", ":")) if a else ""}


def session_row(tenant: str, sess: dict, *, site_key: str = "", band_before: Optional[str] = None,
                fleet_id: str = "") -> dict:
    from core.agent_detection import scoring
    v = sess.get("verdict") or {}
    d = v.get("declared") or {}
    ua, ch_ua, ch_pf, ch_mo = _first_client(sess)
    traps = sess.get("traps") or {}
    return {"tenant_id": tenant, "kind": "tag_session", "id": sess.get("shs") or "",
            "site_key": site_key or sess.get("site_key") or "",
            "first_seen": sess.get("first") or 0, "last_seen": sess.get("last") or 0,
            "band": v.get("band") or "", "band_before": band_before or "",
            "score": float(v.get("score") or 0.0), "reasons": [str(r)[:300] for r in v.get("reasons") or []][:20],
            "findings": json.dumps(scoring.findings_of(v), separators=(",", ":"), default=str),
            "declared_name": (d.get("name") or "")[:80], "declared_by": d.get("by") or "",
            "declared_verified": 1 if d.get("verified") is True else 0,
            **_attr_cols(v),
            "ua": ua, "ch_ua": ch_ua, "ch_pf": ch_pf, "ch_mo": ch_mo,
            "browser": scoring.browser_label(sess), "ja4s": list(sess.get("ja4s") or [])[:5],
            "net_hashes": list(sess.get("nets") or [])[:5],
            "device_hash": scoring.device_of(sess) or "",
            "renderer_class": (sess.get("device") or {}).get("renderer_class") or "",
            "paths": [str(p)[:200] for p in (sess.get("pages") or [])][:10],
            "requests": int(sess.get("n") or 0),
            "decoy_hits": min(int(sess.get("decoy_total", len(sess.get("decoys") or [])) or 0), 65535),
            "trap_hits": min(len(traps.get("hits") or []), 65535),
            "links": list(sess.get("links") or [])[:20], "fleet_id": fleet_id or "",
            "pack": str(v.get("pack") or "")}


def client_row(tenant: str, cli: dict, *, site_key: str = "", band_before: Optional[str] = None) -> dict:
    v = cli.get("verdict") or {}
    top = sorted((cli.get("top") or {}).items(), key=lambda kv: -kv[1])
    reasons = [str(r)[:300] for r in v.get("reasons") or []][:20]
    return {"tenant_id": tenant, "kind": "raw_client", "id": cli.get("id") or "", "site_key": site_key or "",
            "first_seen": cli.get("first") or 0, "last_seen": cli.get("last") or 0,
            "band": v.get("band") or "", "band_before": band_before or "", "score": 0.0,
            "reasons": reasons,
            "findings": json.dumps({"signals": cli.get("signals") or {}}, separators=(",", ":")),
            "declared_name": "", "declared_by": "", "declared_verified": 0,
            **_attr_cols(v),
            "ua": (cli.get("ua") or "")[:300], "ch_ua": "", "ch_pf": "", "ch_mo": "",
            "browser": "", "ja4s": list(cli.get("ja4s") or [])[:5],
            "net_hashes": [], "device_hash": "", "renderer_class": "",
            "paths": [str(p)[:200] for p, _ in top][:10],
            "requests": int(cli.get("n") or 0),
            "decoy_hits": min(sum((cli.get("proof") or {}).values()), 65535), "trap_hits": 0,
            "links": list(cli.get("shs") or [])[:20], "fleet_id": "",
            "pack": str(v.get("pack") or "")}


def write(row: dict) -> bool:
    """Queue one row. Never blocks, never raises."""
    try:
        from storage import clickhouse_sink
        return clickhouse_sink.enqueue(TABLE, row)
    except Exception as exc:          # noqa: BLE001 - history never stops a worker cycle
        log.warning("history write failed: %s", type(exc).__name__)
        return False


# ── reads (admin plane) ─────────────────────────────────────────────────

# The newest row per (kind, id) inside the range: its current state.
COLUMNS = ("kind", "id", "site_key", "first_seen", "last_seen", "band", "band_before", "score", "reasons",
           "findings", "declared_name", "declared_by", "declared_verified", "attr_name", "attr_category",
           "attr_confidence", "attr_evidence", "ua", "ch_ua", "ch_pf", "ch_mo", "browser", "ja4s",
           "net_hashes", "device_hash", "renderer_class", "paths", "requests", "decoy_hits", "trap_hits",
           "links", "fleet_id", "pack")


def _select_sql(bands: tuple, kind: str) -> str:
    """Newest row per (kind, id) in the range (LIMIT 1 BY, no aliases that
    shadow columns), then the band filter on that current state."""
    cols = ", ".join("toUnixTimestamp64Milli(" + c + ") AS " + c + "_ms" if c in ("first_seen", "last_seen") else c
                     for c in COLUMNS)
    where = ["tenant_id = {tenant_id:String}", "inserted >= fromUnixTimestamp64Milli({since:Int64})",
             "inserted <= fromUnixTimestamp64Milli({until:Int64})"]
    if kind != "all":
        where.append("kind = {kind:String}")
    inner = (f"SELECT {cols}, toUnixTimestamp64Milli(inserted) AS updated_ms FROM {TABLE} "
             f"WHERE {' AND '.join(where)} ORDER BY kind, id, inserted DESC LIMIT 1 BY kind, id")
    sql = f"SELECT * FROM ({inner})"
    if bands:
        sql += " WHERE band IN (" + ", ".join(f"{{b{i}:String}}" for i in range(len(bands))) + ")"
    return sql + " ORDER BY last_seen_ms DESC, id LIMIT {lim:UInt32} OFFSET {off:UInt32}"


def read(tenant: str, *, since: float, until: float, bands: tuple = (), kind: str = "all",
         limit: int = 500, offset: int = 0) -> list[dict]:
    """Current state of each detection updated in [since, until], newest first.
    Pages are stable for a fixed `until` (rows inserted later fall outside it).
    Raises clickhouse_sink.TelemetryStoreUnavailable when ClickHouse cannot answer."""
    from storage import clickhouse_sink
    params: dict = {"since": int(since * 1000), "until": int(until * 1000), "lim": int(limit),
                    "off": max(0, int(offset))}
    if kind != "all":
        params["kind"] = kind
    for i, b in enumerate(bands):
        params[f"b{i}"] = b
    rows = clickhouse_sink.query(_select_sql(tuple(bands), kind), params, tenant_id=tenant)
    return [_decode(r) for r in rows]


def _decode(r: dict) -> dict:
    out = dict(r)
    for k in ("first_seen", "last_seen", "updated"):
        try:
            out[k] = int(out.pop(f"{k}_ms", 0) or 0) / 1000.0
        except (TypeError, ValueError):
            out[k] = 0.0
    for k in ("findings", "attr_evidence"):
        try:
            out[k] = json.loads(r.get(k) or "null")
        except (TypeError, ValueError):
            out[k] = None
    for k in ("score",):
        try:
            out[k] = float(r.get(k) or 0.0)
        except (TypeError, ValueError):
            out[k] = 0.0
    for k in ("requests", "decoy_hits", "trap_hits", "declared_verified"):
        try:
            out[k] = int(r.get(k) or 0)
        except (TypeError, ValueError):
            out[k] = 0
    return out
