"""Read-only report of agent detection sessions, for the lab run sheet.

Reads the same Redis the worker uses and prints one JSON line per session:
stored verdict, a fresh score from the current pack, reasons, automation
flags, traps and interaction counts. Writes nothing.

Run it with the worker's environment so no credential passes through you:

  railway run --service agd-worker -- python -I scripts/agd_lab/report.py \\
      --repo . --tenant <tenant> [--last 20 | SHS_PREFIX ...]

  --replay PREFIX   replay one session's beacons from the stream in order and
                    show how each report changed the views and the score.
"""

from __future__ import annotations

import argparse
import json
import sys


def _brief(s: dict, scoring) -> dict:
    sc = scoring.score(s)
    stored = s.get("verdict") or {}
    ua = next(iter((s.get("client_strings") or {}).values()), "").split("|")[0]
    return {
        "shs": s["shs"][:10], "pages": s.get("pages"), "beacons": s.get("n"),
        "stored": [stored.get("band"), stored.get("score")], "now": [sc["band"], sc["score"]],
        "reasons": sc["reasons"],
        "automation": {k: v for k, v in (s.get("automation") or {}).items() if v},
        "renderer_class": (s.get("device") or {}).get("renderer_class"),
        "traps": {"shown": s["traps"]["shown"], "hits": len(s["traps"]["hits"]),
                  "canaries": s["traps"].get("canaries", 0)},
        "interaction": {k: v for k, v in scoring.interaction(s).items() if v},
        "ua": ua[:160],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".", help="repo root, for the core package")
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--last", type=int, default=20)
    ap.add_argument("--replay", metavar="PREFIX")
    ap.add_argument("ids", nargs="*", help="session id prefixes")
    a = ap.parse_args()
    sys.path.insert(0, a.repo)
    from core.agent_detection import scoring, stream, worker

    st = worker.store_for_env()
    if not isinstance(st, worker.RedisStore):
        sys.exit("no Redis configured (run it through `railway run --service agd-worker`)")

    if a.replay:
        entries = worker._entry_pairs(st.r.xrange(stream.key(a.tenant), "-", "+", count=200_000))
        mine = [e for _, e in entries if str(e.get("shs", "")).startswith(a.replay)]
        if not mine:
            sys.exit("no beacons for that session in the stream")
        sess = scoring.new_session(mine[0]["shs"])
        for e in mine:
            req = e.get("req") or {}
            view = round(float(req.get("ts") or 0) - float(e.get("t") or 0) / 1000.0)
            known = any(k.endswith(f"|{view}") for k in sess["views"])
            scoring.add(sess, e)
            it = e.get("interaction") or {}
            print(json.dumps({"kind": e.get("kind"), "page": e.get("page"), "t": e.get("t"), "view": view,
                              "replaces": known, "keys": it.get("keys"), "corrections": it.get("corrections"),
                              "score": scoring.score(sess)["score"]}))
        return

    ids = st.recent_ids(a.tenant, max(a.last, 200))
    if a.ids:
        ids = [i for i in ids if any(i.startswith(p) for p in a.ids)]
    else:
        ids = ids[: a.last]
    sessions = st.get_sessions(a.tenant, ids)
    for shs in ids:
        if shs in sessions:
            print(json.dumps(_brief(sessions[shs], scoring), default=str))


if __name__ == "__main__":
    main()
