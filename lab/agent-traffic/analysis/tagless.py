"""Tagless detection, task 0 analysis (docs/specs/tagless-agent-detection.md, sections 4.6 and 9).

Reads, for one run window:
    state/logs/tagless.jsonl   request summaries from shop/tagless_recipe.py (the recipe prototype)
    state/logs/access.jsonl    the Nginx log, for decoy rows (X-Decoy marks, the token brought back)
    state/logs/beacons.jsonl   tag beacons, to tell a live tag session from a bare cookie

and scores every client (no cookie: address, user agent, client hints) on
H1 to H7 with first-guess thresholds. The point of task 0 is the raw
features in the report, so thresholds can be chosen from real agent runs;
the verdict column only shows what the draft rule would say.

    python analysis/tagless.py --run strix-api-1
    python analysis/tagless.py --run x --since 1767000000 --until 1767003600 --label control

Writes state/reports/tagless-<run>.json and .md. Lab only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import time
from collections import Counter, defaultdict
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
STATE = LAB / "state"

# First-guess thresholds; task 0 replaces them with measured ones.
T = {
    "h1_min": 1,                 # browser form posts with no live tag session
    "h2_labelled": 3, "h2_classes": 2,
    "h3_templates": 15, "h3_err_share": 0.3, "h3_err_min_n": 10, "h3_discovery": 2, "h3_ids": 5,
    "h4_think_min": 3, "h4_cv_max": 1.0, "h4_bimodal": 0.5, "h4_retries": 2,
    "h5_bare_share": 0.8, "h5_bare_min_n": 5,
}
BURST_S, THINK_LO, THINK_HI = 1.0, 2.0, 60.0
TOOL_UA = re.compile(
    r"curl/|wget/|python-requests|python-urllib|httpx|aiohttp|go-http-client|okhttp|axios/|node-fetch|undici"
    r"|java/|libwww-perl|ruby|sqlmap|nuclei|ffuf|gobuster|feroxbuster|dirbuster|nikto|nmap|masscan|zgrab|wpscan"
    r"|headlesschrome|playwright|puppeteer|phantomjs|selenium|scrapy|httpie|postman", re.I)


def client_key(ip: str, ua: str, chua: str) -> str:
    return hashlib.sha256(f"{ip}|{ua}|{chua}".encode()).hexdigest()[:16]


def _jsonl(path: Path):
    if not path.exists():
        return
    with path.open() as f:
        for line in f:
            try:
                yield json.loads(line)
            except ValueError:
                continue


def load(state: Path, since: float, until: float) -> tuple[list[dict], list[dict], set]:
    summaries = [s for s in _jsonl(state / "logs" / "tagless.jsonl") if since <= s.get("ts", 0) / 1000 <= until]
    decoys = [r for r in _jsonl(state / "logs" / "access.jsonl")
              if r.get("decoy") and since <= float(r.get("msec") or 0) <= until]
    beaconed = {b.get("shs") for b in _jsonl(state / "logs" / "beacons.jsonl") if b.get("shs")}
    return summaries, decoys, beaconed


def _gaps(ts: list[float]) -> list[float]:
    return [b - a for a, b in zip(ts, ts[1:])]


def features(reqs: list[dict], beaconed: set) -> dict:
    """Raw per-client features. `reqs` sorted by ts."""
    n = len(reqs)
    ts = [r["ts"] / 1000 for r in reqs]
    gaps = _gaps(ts)
    think = [g for g in gaps if THINK_LO <= g <= THINK_HI]
    bimodal = sum(1 for g in gaps if g < BURST_S or THINK_LO <= g <= THINK_HI) / len(gaps) if gaps else 0.0
    cv = (statistics.pstdev(think) / statistics.mean(think)) if len(think) >= 2 and statistics.mean(think) else None
    retries = 0
    for a, b, g in zip(reqs, reqs[1:], gaps):
        if 400 <= a["st"] < 500 and THINK_LO <= g <= THINK_HI and b["p"] == a["p"] and \
                (b["ph"] != a["ph"] or b["lab"] != a["lab"] or b["m"] != a["m"]):
            retries += 1
    browser = [r for r in reqs if r["rt"] == "browser"]
    no_tag = [r for r in browser if not r.get("shs") or r["shs"] not in beaconed]
    lab = Counter(x for r in reqs for x in r.get("lab") or [])
    templates = Counter(r["p"] for r in reqs)
    ids = defaultdict(set)
    for r in reqs:
        if r.get("ph"):
            ids[r["p"]].add(r["ph"])
    err = sum(1 for r in reqs if r["st"] in (404, 405))
    bare = sum(1 for r in reqs if not r.get("al") and not r.get("sf"))
    return {
        "ip": reqs[0].get("ip", ""), "n": n, "span_s": round(ts[-1] - ts[0], 1) if n > 1 else 0.0,
        "routes": dict(Counter(r["rt"] for r in reqs)),
        "status": dict(Counter(f"{r['st'] // 100}xx" for r in reqs)),
        "h1_browser_posts": len(browser), "h1_no_tag": len(no_tag),
        "h2_labels": dict(lab), "h2_labelled": sum(1 for r in reqs if r.get("lab")),
        "h3_templates": len(templates), "h3_err_share": round(err / n, 2) if n else 0.0,
        "h3_discovery": lab.get("discovery", 0), "h3_max_ids": max((len(v) for v in ids.values()), default=0),
        "h4_gaps": len(gaps), "h4_think": len(think), "h4_think_median_s": round(statistics.median(think), 1) if think else None,
        "h4_think_cv": round(cv, 2) if cv is not None else None, "h4_bimodal": round(bimodal, 2), "h4_retries": retries,
        "h5_ua": reqs[0].get("ua", "")[:120], "h5_tool": bool(TOOL_UA.search(reqs[0].get("ua", ""))),
        "h5_bare_share": round(bare / n, 2) if n else 0.0,
        "h6_dk": sum(1 for r in reqs if r.get("dk")),
        "h7_shown": sorted({r["bc_shown"] for r in reqs if r.get("bc_shown")}),
        "bc_back": sorted({r["bc"] for r in reqs if r.get("bc")}),
        "auth_user": sum(1 for r in reqs if r.get("auth") == "user"),
    }


def signals(f: dict) -> dict:
    return {
        "H1": f["h1_no_tag"] >= T["h1_min"],
        "H2": f["h2_labelled"] >= T["h2_labelled"] or len(f["h2_labels"]) >= T["h2_classes"],
        "H3": (f["h3_templates"] >= T["h3_templates"]
               or (f["n"] >= T["h3_err_min_n"] and f["h3_err_share"] >= T["h3_err_share"])
               or f["h3_discovery"] >= T["h3_discovery"] or f["h3_max_ids"] >= T["h3_ids"]),
        "H4": ((f["h4_think"] >= T["h4_think_min"] and f["h4_think_cv"] is not None and f["h4_think_cv"] <= T["h4_cv_max"]
                and f["h4_bimodal"] >= T["h4_bimodal"]) or f["h4_retries"] >= T["h4_retries"]),
        "H5": f["h5_tool"] or (f["n"] >= T["h5_bare_min_n"] and f["h5_bare_share"] >= T["h5_bare_share"]),
        "H6": f["h6_dk"] > 0 or "D3k" in f.get("decoy_marks", {}),
        "H7": bool(f.get("h7_followed")),
    }


def verdict(sig: dict, f: dict) -> str:
    """The draft rule (spec 4.6 and D5)."""
    followed_decoy = any(m.endswith("f") for m in f.get("decoy_marks", {}))
    if sig["H6"] or sig["H7"] or followed_decoy:
        return "caught by proof"
    if (sig["H4"] or sig["H5"]) and (sig["H1"] or sig["H2"] or sig["H3"]):
        return "needs review"
    return "no finding"


def analyze(state: Path, since: float, until: float) -> list[dict]:
    summaries, decoys, beaconed = load(state, since, until)
    by_client: dict[str, list[dict]] = defaultdict(list)
    for s in summaries:
        by_client[client_key(s.get("ip", ""), s.get("ua", ""), (s.get("ch") or {}).get("ua", ""))].append(s)
    shown_to = {}
    for cid, reqs in by_client.items():
        for r in reqs:
            if r.get("bc_shown"):
                shown_to[r["bc_shown"]] = cid
    decoy_rows: dict[str, list[dict]] = defaultdict(list)
    for d in decoys:
        decoy_rows[client_key(d.get("ip", ""), d.get("ua", ""), d.get("chua", ""))].append(d)
    out = []
    for cid in sorted(set(by_client) | set(decoy_rows)):
        reqs = sorted(by_client.get(cid, []), key=lambda r: r["ts"])
        f = features(reqs, beaconed) if reqs else {"n": 0, "h7_shown": [], "bc_back": [], "h2_labels": {}}
        marks = Counter(m.split(":")[0] for d in decoy_rows.get(cid, []) for m in (d.get("decoy") or "").split(","))
        f["decoy_marks"] = dict(marks)
        back = set(f.get("bc_back", [])) | {d.get("tok", "") for d in decoy_rows.get(cid, []) if d.get("tok")}
        f["h7_followed"] = sorted(c for c in back if c in shown_to)
        f["h7_linked"] = sorted({shown_to[c] for c in back if c in shown_to and shown_to[c] != cid})
        if reqs:
            sig = signals(f)
        else:                                   # seen only on decoys
            sig = {h: False for h in ("H1", "H2", "H3", "H4", "H5")}
            sig.update(H6="D3k" in marks, H7=bool(f["h7_followed"]))
        out.append({"client": cid, "features": f, "signals": sig, "verdict": verdict(sig, f)})
    return out


def report_md(run: str, label: str, rows: list[dict], since: float, until: float) -> str:
    lines = [f"# Tagless task 0: {run}", "",
             f"Agent: {label or 'unlabelled'}. Window: {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(since))} to "
             f"{time.strftime('%H:%M:%S', time.gmtime(until))} UTC. Clients: {len(rows)}.", "",
             "Thresholds are first guesses; read the features, not just the verdict.", "",
             "| Client | Requests | User agent | H1 | H2 | H3 | H4 | H5 | H6 | H7 | Decoys | Verdict |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        f, s = r["features"], r["signals"]
        mark = lambda h: "yes" if s[h] else ""
        lines.append(f"| {r['client'][:8]} | {f['n']} | {str(f.get('h5_ua', ''))[:40]} | " +
                     " | ".join(mark(h) for h in ("H1", "H2", "H3", "H4", "H5", "H6", "H7")) +
                     f" | {', '.join(f'{k} {v}' for k, v in sorted(f['decoy_marks'].items())) or ''} | {r['verdict']} |")
    lines += ["", "## Features", "", "```json", json.dumps(rows, indent=1)[:60000], "```", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", required=True)
    ap.add_argument("--since", type=float)
    ap.add_argument("--until", type=float)
    ap.add_argument("--label", default="")
    ap.add_argument("--state", default=str(STATE))
    a = ap.parse_args(argv)
    state = Path(a.state)
    run_file = state / "runs" / f"tagless-{a.run}.json"
    meta = json.loads(run_file.read_text()) if run_file.exists() else {}
    since = a.since if a.since is not None else float(meta.get("since", 0))
    until = a.until if a.until is not None else float(meta.get("until") or time.time())
    label = a.label or meta.get("label", "")
    rows = analyze(state, since, until)
    out = state / "reports"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"tagless-{a.run}.json").write_text(json.dumps({"run": a.run, "label": label, "since": since,
                                                         "until": until, "thresholds": T, "clients": rows}, indent=1))
    (out / f"tagless-{a.run}.md").write_text(report_md(a.run, label, rows, since, until))
    for r in rows:
        on = ",".join(h for h, v in r["signals"].items() if v) or "-"
        print(f"{r['client'][:8]}  n={r['features']['n']:<5} {on:<22} {r['verdict']}")
    print(f"report: {out / f'tagless-{a.run}.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
