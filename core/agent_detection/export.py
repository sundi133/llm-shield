"""Detection log export (docs/specs/agd-attribution-export.md 3.3 and 4, task 3).

Rows come from one of two stores, chosen per request:

  clickhouse  the detection log (history.py) when SHIELD_AGD_HISTORY is on:
              the newest state of every detection updated in the range
  recent      the 24-hour stores (tag sessions and raw clients in agd-redis)
              when history is off; a longer range is clipped to what they hold

Both are turned into the same fixed columns (COLUMNS). No raw IP exists in
either store, so none can be exported; networks are salted per-tenant hashes.
CSV cells that a spreadsheet would run as a formula get a leading quote
(user agents and paths are attacker-controlled).
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional

COLUMNS = ("kind", "id", "site_key", "first_seen", "last_seen", "band", "score", "confidence_level",
           "attr_name", "attr_category", "attr_confidence", "attr_evidence", "attr_conflicts",
           "declared_name", "declared_verified", "reasons", "findings",
           "ua", "client_hints", "browser", "ja4s", "net_hashes", "device_hash",
           "paths", "requests", "decoy_hits", "trap_hits", "links", "fleet_id", "pack")
MAX_ROWS = 50_000
PAGE = 5_000
LEVEL = {"clear_agent": "Likely AI agent", "grey": "Needs review", "human_like": "Likely human",
         "needs_review": "Needs review", "proof": "Caught by proof", "none": "Nothing unusual"}
SIGNALS = {"H1": "No tag on sign-in pages", "H2": "Attack-style input", "H3": "Many pages or IDs tried",
           "H4": "AI-like pauses and retries", "H5": "HTTP tool or script", "H6": "Used the decoy key",
           "H7": "Followed a breadcrumb"}
_FORMULA = ("=", "+", "-", "@", "\t", "\r")
PER_MINUTE = 6


class RateWindow:
    """Exports per tenant per minute, per admin process. Fixed one-minute
    window, cleared when the minute turns, so it stays small."""

    def __init__(self, limit: int = PER_MINUTE):
        import threading
        self.limit, self.minute, self.counts, self.lock = limit, -1, {}, threading.Lock()

    def allow(self, key: str, now: Optional[float] = None) -> bool:
        import time
        minute = int((time.time() if now is None else now) // 60)
        with self.lock:
            if minute != self.minute:
                self.minute, self.counts = minute, {}
            if self.counts.get(key, 0) >= self.limit:
                return False
            self.counts[key] = self.counts.get(key, 0) + 1
            return True


LIMITER = RateWindow()


def _iso(t) -> str:
    try:
        t = float(t or 0)
    except (TypeError, ValueError):
        return ""
    if t <= 0:
        return ""
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _json(v):
    if isinstance(v, str):
        try:
            return json.loads(v) if v else None
        except ValueError:
            return None
    return v


def to_export(r: dict) -> dict:
    """One detection (history row shape: history.session_row / client_row, or a
    decoded history.read row) as an export record with JSON types."""
    client = r.get("kind") == "raw_client"
    ev = _json(r.get("attr_evidence")) or {}
    findings = _json(r.get("findings"))
    if client:
        sig = (findings or {}).get("signals") if isinstance(findings, dict) else None
        found = [SIGNALS.get(k, k) for k, v in (sig or {}).items() if v is True]
    else:
        found = [f.get("text") or f.get("detector") or "" for f in findings or [] if isinstance(f, dict)]
    first = r.get("first_seen")
    last = r.get("last_seen")
    hints = [h for h in (r.get("ch_ua"), r.get("ch_pf"), r.get("ch_mo")) if h]
    return {"kind": r.get("kind") or "", "id": r.get("id") or "", "site_key": r.get("site_key") or "",
            "first_seen": _iso(first), "last_seen": _iso(last), "band": r.get("band") or "",
            "score": None if client else round(float(r.get("score") or 0.0), 3),
            "confidence_level": LEVEL.get(r.get("band") or "", r.get("band") or ""),
            "attr_name": r.get("attr_name") or "", "attr_category": r.get("attr_category") or "",
            "attr_confidence": r.get("attr_confidence") or "",
            "attr_evidence": [e for e in ev.get("evidence") or [] if isinstance(e, dict)],
            "attr_conflicts": [str(c) for c in ev.get("conflicts") or []],
            "declared_name": r.get("declared_name") or "",
            "declared_verified": bool(r.get("declared_verified")),
            "reasons": [str(x) for x in r.get("reasons") or []], "findings": [str(x) for x in found if x],
            "ua": r.get("ua") or "", "client_hints": hints, "browser": r.get("browser") or "",
            "ja4s": list(r.get("ja4s") or []), "net_hashes": list(r.get("net_hashes") or []),
            "device_hash": r.get("device_hash") or "", "paths": list(r.get("paths") or []),
            "requests": int(r.get("requests") or 0), "decoy_hits": int(r.get("decoy_hits") or 0),
            "trap_hits": int(r.get("trap_hits") or 0), "links": list(r.get("links") or []),
            "fleet_id": r.get("fleet_id") or "", "pack": r.get("pack") or ""}


# ── sources ─────────────────────────────────────────────────────────────

def from_log(tenant: str, *, since: float, until: float, bands: tuple, declared_only: bool, kind: str,
             limit: int) -> Iterator[dict]:
    """The detection log, paged (stable: `until` is fixed). Raises
    TelemetryStoreUnavailable / RuntimeError when ClickHouse cannot answer
    (the caller turns that into a 503)."""
    from core.agent_detection import history as dlog
    offset = n = 0
    while n < limit:
        page = dlog.read(tenant, since=since, until=until, bands=bands, kind=kind, limit=PAGE, offset=offset)
        for r in page:
            if declared_only and not r.get("declared_name"):
                continue
            yield r
            n += 1
            if n >= limit:
                return
        if len(page) < PAGE:
            return
        offset += PAGE


def from_recent(tenant: str, store, *, since: float, until: float, bands: tuple, declared_only: bool,
                kind: str, limit: int) -> Iterator[dict]:
    """The 24-hour stores: tag sessions, then raw clients, each newest first.
    `bands` empty means every band. Raises AgdStoreUnavailable when agd-redis is down."""
    from core.agent_detection import history as dlog
    n = 0
    if kind in ("all", "tag_session"):
        try:
            fleet_of = {m: f["id"] for f in store.list_fleets(tenant) for m in f.get("members", [])}
        except Exception:               # noqa: BLE001 - rows without a fleet are still evidence
            fleet_of = {}
        ids = store.recent_ids(tenant, MAX_ROWS * 2)
        for i in range(0, len(ids), 500):
            got = store.get_sessions(tenant, ids[i:i + 500])
            for shs in ids[i:i + 500]:
                s = got.get(shs)
                if not s or not since <= float(s.get("last") or 0) <= until:
                    continue
                v = s.get("verdict") or {}
                if bands and v.get("band") not in bands:
                    continue
                if declared_only and not v.get("declared"):
                    continue
                yield dlog.session_row(tenant, s, fleet_id=fleet_of.get(shs, ""))
                n += 1
                if n >= limit:
                    return
    if kind in ("all", "raw_client") and not declared_only:
        from core.agent_detection import hot_store, tagless_score
        for c in tagless_score.recent(tenant, since, limit=MAX_ROWS + 1, r=hot_store.hot()):
            if float(c.get("last") or 0) > until:
                continue
            if bands and (c.get("verdict") or {}).get("band", "none") not in bands:
                continue
            yield dlog.client_row(tenant, c)
            n += 1
            if n >= limit:
                return


# ── formats ─────────────────────────────────────────────────────────────

def _cell(v) -> str:
    if v is None:
        s = ""
    elif isinstance(v, bool):
        s = "true" if v else "false"
    elif isinstance(v, list):
        s = "; ".join(_item(x) for x in v)
    else:
        s = str(v)
    return "'" + s if s.startswith(_FORMULA) else s


def _item(x) -> str:
    if isinstance(x, dict):                      # attribution evidence
        sup = x.get("supports")
        return f"{x.get('kind', '')}: {x.get('value', '')}" + (f" (points to {sup})" if sup else "")
    return str(x)


def csv_header() -> str:
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerow(COLUMNS)
    return buf.getvalue()


def csv_line(rec: dict) -> str:
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerow([_cell(rec.get(c)) for c in COLUMNS])
    return buf.getvalue()


def json_line(rec: dict) -> str:
    return json.dumps({c: rec.get(c) for c in COLUMNS}, separators=(",", ":"), ensure_ascii=False) + "\n"


def write(fmt: str, rows: Iterable[dict], out, limit: int) -> tuple[int, bool]:
    """Write up to `limit` records to the text stream `out`. Returns (rows,
    truncated); `rows` yields at most limit + 1 so truncation is known."""
    n = 0
    truncated = False
    if fmt == "csv":
        out.write(csv_header())
    for r in rows:
        if n >= limit:
            truncated = True
            break
        rec = to_export(r)
        out.write(csv_line(rec) if fmt == "csv" else json_line(rec))
        n += 1
    return n, truncated
