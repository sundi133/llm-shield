"""Detection report, print-ready HTML (docs/specs/agd-attribution-export.md 4, D1 A, task 4).

The "PDF" export is an HTML page laid out for printing: the portal opens it in
a new tab and the browser's Save as PDF makes the file. No PDF library, so no
new dependency.

Contents: a cover (tenant, range, generated time, source), counts by verdict
and by tool category, the top 10 tools, and the top 50 flagged detections with
their evidence. Arial, no em dashes. Every value is HTML-escaped (user agents
and paths come from attackers), and the page carries a Content-Security-Policy
that allows no script, so a missed escape still cannot run anything.

Memory: one pass over the rows (at most the export cap), keeping only counts
and the 50 detections to show.
"""

from __future__ import annotations

import heapq
import html
import time
from collections import Counter
from typing import Iterable

from core.agent_detection import export as agx

TOP_TOOLS = 10
TOP_DETECTIONS = 50
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
FLAGGED = ("proof", "clear_agent", "needs_review", "grey")
_SEVERITY = {"proof": 4, "clear_agent": 3, "needs_review": 2, "grey": 2, "human_like": 0, "none": 0}
CATEGORY = {"ai_agent": "AI agent", "automation_framework": "Automation framework",
            "http_library": "HTTP library or script", "scanner": "Scanner", "unknown": "Unknown", "": "Not identified"}
CONFIDENCE = {"verified": "Verified", "high": "High", "medium": "Medium", "low": "Low", "": ""}
KIND = {"tag_session": "Tag visit", "raw_client": "Raw client"}
EVIDENCE = {"signature": "Signature", "ja4": "TLS fingerprint", "automation": "Automation trace", "ua": "User agent"}
SOURCE = {"clickhouse": "Detection history (ClickHouse)", "recent": "Last 24 hours (history is off or unavailable)"}


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _when(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""


def _at(iso: str) -> str:
    """'2025-12-30T00:10:00.000Z' -> '2025-12-30 00:10 UTC' (export times are ISO UTC)."""
    return f"{iso[:16].replace('T', ' ')} UTC" if iso else ""


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _rank(rec: dict) -> tuple:
    return (_SEVERITY.get(rec["band"], 0), rec["score"] or 0.0, rec["last_seen"])


def build(rows: Iterable[dict], *, tenant: str, since: float, until: float, source: str, limit: int,
          generated: float | None = None) -> tuple[str, int, bool]:
    """(html, rows read, truncated). `rows` in history-row shape, as export.write takes."""
    generated = time.time() if generated is None else generated
    by_band: Counter = Counter()
    by_cat: Counter = Counter()
    by_kind: Counter = Counter()
    tools: dict[str, dict] = {}
    top: list = []
    n = 0
    truncated = False
    for r in rows:
        if n >= limit:
            truncated = True
            break
        n += 1
        rec = agx.to_export(r)
        by_band[rec["band"] or "none"] += 1
        by_kind[rec["kind"]] += 1
        by_cat[rec["attr_category"] or ""] += 1
        if rec["attr_name"]:
            t = tools.setdefault(rec["attr_name"], {"n": 0, "flagged": 0, "category": rec["attr_category"],
                                                     "best": "", "last": ""})
            t["n"] += 1
            t["flagged"] += rec["band"] in FLAGGED
            if agx_rank(rec["attr_confidence"]) > agx_rank(t["best"]):
                t["best"] = rec["attr_confidence"]
            t["last"] = max(t["last"], rec["last_seen"])
        if rec["band"] in FLAGGED:
            item = (_rank(rec), n, rec)
            if len(top) < TOP_DETECTIONS:
                heapq.heappush(top, item)
            elif item[:2] > top[0][:2]:
                heapq.heapreplace(top, item)
    shown = [x[2] for x in sorted(top, key=lambda x: x[:2], reverse=True)]
    ranked_tools = sorted(tools.items(), key=lambda kv: (-kv[1]["flagged"], -kv[1]["n"], kv[0]))[:TOP_TOOLS]
    page = _page(tenant=tenant, since=since, until=until, source=source, generated=generated, n=n,
                 truncated=truncated, limit=limit, by_band=by_band, by_cat=by_cat, by_kind=by_kind,
                 tools=ranked_tools, shown=shown)
    return page, n, truncated


def agx_rank(level: str) -> int:
    return {"verified": 4, "high": 3, "medium": 2, "low": 1}.get(level or "", 0)


# ── HTML ────────────────────────────────────────────────────────────────

STYLE = """
@page { size: A4; margin: 16mm 14mm; }
* { box-sizing: border-box; }
body { font-family: Arial, Helvetica, sans-serif; color: #111; font-size: 11pt; line-height: 1.4; margin: 0; padding: 24px; }
h1 { font-size: 20pt; margin: 0 0 4px; }
h2 { font-size: 14pt; margin: 24px 0 8px; border-bottom: 1px solid #ccc; padding-bottom: 4px; }
h3 { font-size: 11.5pt; margin: 0 0 4px; }
.muted { color: #555; }
.note { background: #f3f4f6; border: 1px solid #d1d5db; border-radius: 6px; padding: 8px 12px; margin: 12px 0; font-size: 10pt; }
.warn { background: #fff7ed; border-color: #fdba74; }
table { border-collapse: collapse; width: 100%; font-size: 10pt; }
th, td { text-align: left; padding: 4px 6px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
th { background: #f9fafb; }
.cover td:first-child { width: 30%; color: #555; }
.cards { display: flex; gap: 12px; flex-wrap: wrap; }
.card { flex: 1 1 200px; }
.det { border: 1px solid #d1d5db; border-radius: 6px; padding: 8px 10px; margin: 0 0 10px; page-break-inside: avoid; break-inside: avoid; }
.det dl { display: grid; grid-template-columns: 150px 1fr; gap: 2px 8px; margin: 6px 0 0; font-size: 9.5pt; }
.det dt { color: #555; }
.det dd { margin: 0; overflow-wrap: anywhere; }
code { font-family: "Courier New", monospace; font-size: 9pt; overflow-wrap: anywhere; }
.badge { display: inline-block; border: 1px solid #999; border-radius: 4px; padding: 0 5px; font-size: 9pt; }
@media print { .screen-only { display: none; } body { padding: 0; } a { color: inherit; text-decoration: none; } }
"""


def _table(head: list[str], rows: list[list[str]]) -> str:
    return ("<table><thead><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")


def _list(items, empty="none") -> str:
    items = [e(x) for x in items if x not in (None, "")]
    return ", ".join(items) if items else f'<span class="muted">{empty}</span>'


def _codes(items, empty="none") -> str:
    items = [f"<code>{e(x)}</code>" for x in items if x not in (None, "")]
    return " ".join(items) if items else f'<span class="muted">{empty}</span>'


def _detection(i: int, r: dict) -> str:
    tool = "Not identified"
    if r["attr_name"]:
        tool = (f'{e(r["attr_name"])} <span class="badge">{e(CONFIDENCE.get(r["attr_confidence"], r["attr_confidence"]))}'
                f' confidence</span> <span class="muted">{e(CATEGORY.get(r["attr_category"], r["attr_category"]))}</span>')
    ev = "".join(f'<div>{e(EVIDENCE.get(x.get("kind"), x.get("kind")))}: <code>{e(x.get("value"))}</code>'
                 + (f' <span class="muted">(points to {e(x.get("supports"))})</span>'
                    if x.get("supports") and x.get("supports") != r["attr_name"] else "") + "</div>"
                 for x in r["attr_evidence"])
    conflicts = "".join(f"<div>Conflict: {e(c)}</div>" for c in r["attr_conflicts"])
    declared = ""
    if r["declared_name"]:
        declared = f'{e(r["declared_name"])} ({"verified signature" if r["declared_verified"] else "unverified claim"})'
    score = "" if r["score"] is None else f' · score {round(r["score"] * 100)}'
    fields = [
        ("Seen", f'{e(_at(r["first_seen"]))} to {e(_at(r["last_seen"]))}'),
        ("Why", "<br>".join(e(x) for x in (r["findings"] or r["reasons"])) or '<span class="muted">none</span>'),
        ("Tool", tool + (f'<div style="margin-top:2px;">{ev}{conflicts}</div>' if ev or conflicts else "")),
        ("Declared agent", declared or '<span class="muted">none</span>'),
        ("User agent", _codes([r["ua"]])),
        ("Client hints", _codes(r["client_hints"])),
        ("TLS fingerprints", _codes(r["ja4s"])),
        ("Networks (salted)", _codes(r["net_hashes"])),
        ("Device", _codes([r["device_hash"]])),
        ("Pages requested", _list(r["paths"])),
        ("Activity", f'{e(r["requests"])} {"requests" if r["kind"] == "raw_client" else "reports"}, '
                     f'{e(r["decoy_hits"])} decoy hits, {e(r["trap_hits"])} trap hits'),
        ("Linked", _codes(r["links"])),
        ("Site key", _codes([r["site_key"]])),
        ("Detector pack", e(r["pack"]) or '<span class="muted">none</span>'),
    ]
    if r["fleet_id"]:
        fields.append(("Fleet", _codes([r["fleet_id"]])))
    body = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in fields)
    return (f'<div class="det"><h3>{i}. {e(r["confidence_level"])}{score} · {e(KIND.get(r["kind"], r["kind"]))} '
            f'<code>{e(r["id"])}</code></h3><dl>{body}</dl></div>')


def _page(*, tenant, since, until, source, generated, n, truncated, limit, by_band, by_cat, by_kind, tools,
          shown) -> str:
    flagged = sum(by_band[b] for b in FLAGGED)
    cover = _table(["", ""], [
        ["Tenant", e(tenant)], ["Range", f"{e(_when(since))} to {e(_when(until))}"],
        ["Generated", e(_when(generated))], ["Source", e(SOURCE.get(source, source))],
        ["Detections in this report", f"{e(n)} ({e(flagged)} flagged; "
                                      f"{e(_n(by_kind['tag_session'], 'tag visit', 'tag visits'))}, "
                                      f"{e(_n(by_kind['raw_client'], 'raw client', 'raw clients'))})"],
    ]).replace("<thead><tr><th></th><th></th></tr></thead>", "")
    notes = []
    if source == "recent" and until - since > 86_400 + 60:
        notes.append("Detection history is off or was unavailable, so this report covers only the last 24 hours "
                     "of the range asked for.")
    if truncated:
        notes.append(f"This report stopped at {limit:,} detections. Narrow the range to see the rest.")
    words: Counter = Counter()                  # both scorers say "Needs review": one row
    for b, c in by_band.items():
        words[agx.LEVEL.get(b, b)] += c
    band_rows = [[e(w), e(c)] for w, c in words.most_common()]
    cat_rows = [[e(CATEGORY.get(c, c)), e(k)] for c, k in by_cat.most_common()]
    tool_rows = [[e(name), e(CATEGORY.get(t["category"], t["category"])), e(t["n"]), e(t["flagged"]),
                  e(CONFIDENCE.get(t["best"], t["best"])), e(_at(t["last"]))] for name, t in tools]
    parts = [
        "<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{e(CSP)}">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>AI agent detection report, {e(tenant)}</title><style>{STYLE}</style></head><body>",
        '<div class="note screen-only">To save this report as a PDF, use your browser\'s Print command '
        "and choose Save as PDF. This note is not printed.</div>",
        "<h1>AI agent detection report</h1>",
        '<div class="muted">Votal Shield agent detection: which automated visitors and AI agents reached your sites, '
        "and the evidence for each.</div>",
        "<h2>Summary</h2>", cover,
        "".join(f'<div class="note warn">{e(x)}</div>' for x in notes),
        '<div class="cards"><div class="card"><h2>By verdict</h2>',
        _table(["Verdict", "Detections"], band_rows) if band_rows else '<p class="muted">No detections.</p>',
        '</div><div class="card"><h2>By tool category</h2>',
        _table(["Category", "Detections"], cat_rows) if cat_rows else '<p class="muted">No detections.</p>',
        "</div></div>",
        f"<h2>Top {TOP_TOOLS} tools</h2>",
        (_table(["Tool", "Category", "Detections", "Flagged", "Best confidence", "Last seen"], tool_rows)
         if tool_rows else '<p class="muted">No tool was identified in this range.</p>'),
        '<p class="muted">Tool names come from a catalog, never copied from a visitor. Low confidence means the '
        "user agent alone named it, which anyone can set; High means two kinds of evidence agree; Verified means "
        "a checked signature.</p>",
        f"<h2>Flagged detections (top {TOP_DETECTIONS}, most serious first)</h2>",
        ("".join(_detection(i, r) for i, r in enumerate(shown, 1)) if shown
         else '<p class="muted">No detections in this range.</p>' if not n
         else '<p class="muted">Nothing flagged in this range.</p>'),
        '<h2>About this report</h2><p class="muted">No IP addresses are kept by agent detection, so none appear '
        "here. Networks are salted hashes that are stable within your tenant and mean nothing outside it. Pages "
        "are route templates with query strings removed. Every row, with the same evidence, is in the CSV and "
        "JSON exports.</p>",
        "</body></html>",
    ]
    return "\n".join(parts)
