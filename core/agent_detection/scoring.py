"""Tier 2 session summaries and scoring from beacons (spec sections 2.3, 2.4,
2.7 and 6). Rev 8 step R4.

A session is everything the collector queued under one `_shs`. Its summary is
plain JSON (stored by the worker in `agd:{tenant}:sess:{shs}`, 24 h):

  first, last, n            time span and beacon count (capped)
  pages                     path templates seen
  views                     page view -> that view's LAST interaction report
                            (the tag's counters are cumulative per view, so
                            summing every report would double count)
  device, device_hashes     first load's device, and every distinct device
  automation                flags OR-ed across loads
  clients, nets             distinct request clients (UA + hints) and networks
  traps                     shown, hits (server verdicts), canaries
  links                     other sessions tied by a trap code (controller)

Detectors, each returning (value 0..1, reason or None):

  A5   traps: own code or another session's code 1.0; a bare honeypot value weak
  A7   interaction like a program
  A8   automation traces
  A10  contradictions inside the session (tag-only form, spec 2.7)
  A9   software or VM graphics: supporting only, never alone

score = 1 - prod(1 - weight * value), banded by the detector pack.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import os
import pathlib
from typing import Optional

log = logging.getLogger("shield.agent_detection.scoring")

PACK_PATH = pathlib.Path(__file__).with_name("pack.json")
# SHIELD_AGENT_DETECTION_PACK=legacy: score with the pack before the real-agent
# fixes (docs/specs/agent-detection-real-agents.md, section 5), kept verbatim.
LEGACY_PACK_PATH = pathlib.Path(__file__).with_name("pack.legacy.json")
COUNTS = ("keys", "inputs", "inputs_without_keys", "fields_touched", "corrections", "clicks",
          "centre_clicks", "clicks_without_move", "pointer_moves", "untrusted_events")
# Tag 1.5.0 counters (task 2): None when no report carried them (older tags),
# so an absent counter never reads as zero.
NEW_COUNTS = ("trusted_keys", "filled_no_events", "fast_key_gaps")
DEVICE_KEYS = ("renderer", "cores", "memory", "screen", "dpr", "canvas_hash", "fonts_hash", "tz")


@functools.lru_cache(maxsize=1)
def pack() -> dict:
    legacy = (os.environ.get("SHIELD_AGENT_DETECTION_PACK", "") or "").strip().lower() == "legacy"
    return json.loads((LEGACY_PACK_PATH if legacy else PACK_PATH).read_text())


def device_hash(dev: dict) -> str:
    raw = "|".join(str(dev.get(k, "")) for k in DEVICE_KEYS)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def client_string(req: dict) -> str:
    """Exactly what an edge matches with
    "$http_user_agent|$http_sec_ch_ua|$http_sec_ch_ua_platform|$http_sec_ch_ua_mobile"."""
    h = req.get("hints") or {}
    return "|".join((req.get("ua", ""), h.get("ua", ""), h.get("platform", ""), h.get("mobile", "")))


def client_hash(req: dict) -> str:
    return hashlib.sha256(client_string(req).encode()).hexdigest()[:12]


def new_session(shs: str) -> dict:
    return {"shs": shs, "first": 0.0, "last": 0.0, "n": 0, "dropped": 0, "pages": [], "views": {},
            "loads": 0, "submits": 0, "device": {}, "device_hashes": [], "automation": {},
            "clients": [], "client_strings": {}, "nets": [],
            "traps": {"shown": [], "hits": [], "canaries": 0},
            "links": []}


def _add_unique(lst: list, value, cap: int = 20) -> None:
    if value and value not in lst and len(lst) < cap:
        lst.append(value)


LINK_KINDS = ("decoy", "crumb", "trap")


def add_link(sess: dict, other: str, kind: str) -> bool:
    """Spec agd-one-controller-return-alerts (A): a code issued only to this
    session was used by `other`, so one program runs both. Recorded from the
    owner's side; True when it is new."""
    if not other or other == sess.get("shs") or kind not in LINK_KINDS:
        return False
    by = sess.setdefault("linked_by", [])
    new = other not in by
    _add_unique(by, other, 50)
    _add_unique(sess.setdefault("links", []), other, 50)
    _add_unique(sess.setdefault("linked_via", []), kind, len(LINK_KINDS))
    return new


def add(sess: dict, e: dict) -> dict:
    """Fold one queued entry (beacon or canary) into the summary."""
    p = pack()["session"]
    if sess["n"] >= p["max_beacons"]:
        sess["dropped"] += 1
        return sess
    req = e.get("req") or {}
    ts = float(req.get("ts") or 0.0)
    sess["n"] += 1
    sess["first"] = ts if not sess["first"] else min(sess["first"], ts)
    sess["last"] = max(sess["last"], ts)
    _add_unique(sess["nets"], req.get("net_hash"))
    sk = e.get("site_key")
    if isinstance(sk, str) and sk and not sess.get("site_key"):     # for exports (agd-attribution-export 3.3)
        sess["site_key"] = sk[:64]
    sig = req.get("sig") or {}
    if sig.get("agent"):
        _add_unique(sess.setdefault("sig_agents", []), str(sig["agent"])[:200], 3)
    if "verified" in sig:                # know-your-agent task 1: a verified stamp wins
        _add_unique(sess.setdefault("sig_reasons", []), str(sig.get("reason") or "")[:40], 8)
        prev = sess.get("sig_status") or {}
        if not prev.get("verified"):
            sess["sig_status"] = {"operator": str(sig.get("operator") or "")[:200],
                                  "verified": sig["verified"] is True,
                                  "reason": str(sig.get("reason") or "")[:40],
                                  "name": str(sig.get("name") or "")[:80]}
    if req:
        ch = client_hash(req)
        _add_unique(sess["clients"], ch)
        cs = sess.setdefault("client_strings", {})
        # Only an exact string can become an edge indicator; the collector
        # cuts the UA at 300 characters, so a cut one is never kept.
        if ch not in cs and len(cs) < 5 and len(req.get("ua", "")) < 300:
            cs[ch] = client_string(req)
    kind = e.get("kind")
    if e.get("trap_placement") in ("hidden", "assistive"):
        sess["traps"]["placement"] = e["trap_placement"]
    tr = e.get("traps") or {}
    for t in tr.get("shown", []):
        _add_unique(sess["traps"]["shown"], t, 8)
    for h in tr.get("hit", []):
        if len(sess["traps"]["hits"]) < 20:
            sess["traps"]["hits"].append(h)
        other = h.get("code_from") or h.get("cookie_shs")
        if other and other != sess["shs"]:
            _add_unique(sess["links"], other, 50)
    if kind == "canary":
        sess["traps"]["canaries"] += 1
        return sess
    if kind == "decoy":
        # Kept apart from pages and views, so a decoy path never shapes the
        # behavior trait (fleet linking) like a real page would. Scored as A12 (R11).
        d = e.get("decoy") or {}
        sess.setdefault("decoys", [])
        sess["decoy_total"] = sess.get("decoy_total", len(sess["decoys"])) + 1
        if len(sess["decoys"]) < 20:
            hit = {k: d.get(k) for k in ("decoy", "followed", "key_presented", "key_match",
                                         "pseudo", "code_from", "method") if d.get(k) is not None}
            # What the Decoys table shows per hit: which path, when, from what client and network.
            hit.update({"path": str(e.get("page") or "")[:120], "ts": ts,
                        "ua": str(req.get("ua") or "")[:200], "net": str(req.get("net_hash") or "")[:10]})
            sess["decoys"].append(hit)
        if d.get("pseudo"):
            sess["pseudo"] = True
        if d.get("code_from") and d["code_from"] != sess["shs"]:
            _add_unique(sess["links"], d["code_from"], 50)       # one controller, as trap codes
        return sess
    page = e.get("page") or ""
    if len(sess["pages"]) < p["max_pages"]:
        _add_unique(sess["pages"], page, p["max_pages"])
    if kind == "load":
        sess["loads"] += 1
        dev = e.get("device") or {}
        if dev:
            sess["device"] = sess["device"] or dev
            _add_unique(sess["device_hashes"], device_hash(dev), 10)
        for k, v in (e.get("automation") or {}).items():
            if isinstance(v, bool):
                sess["automation"][k] = sess["automation"].get(k, False) or v
            elif v:
                sess["automation"][k] = v
    if kind == "submit":
        sess["submits"] += 1
    it = e.get("interaction")
    if it:
        # One page view = path + the moment it started (server time minus the
        # tag's ms-since-navigation), so a view's later report replaces its earlier.
        view = f"{page}|{round(ts - float(e.get('t') or 0) / 1000.0)}"
        views = sess["views"]
        prev = views.get(view)
        if prev is None and len(views) >= p["max_views"]:
            return sess
        if prev is None or int(e.get("t") or 0) >= prev.get("_t", 0):
            views[view] = {**{k: it.get(k) for k in it}, "_t": int(e.get("t") or 0)}
    return sess


def _sig_name(value: str) -> str:
    """`"https://chatgpt.com"` -> `chatgpt.com`: the host of a Signature-Agent value."""
    v = value.strip().strip('"').strip()
    host = v.split("://", 1)[-1].split("/", 1)[0]
    return (host or v)[:80]


def declared(sess: dict) -> Optional[dict]:
    """Task 1 (A13): the agent a session says it is, unverified, or None.
    Adds nothing to the score; keeps the session out of fleets and indicators."""
    tokens = pack().get("declared_ua")
    if tokens is None:                       # legacy pack: no labels at all
        return None
    st = sess.get("sig_status")
    if st:                               # checked by the collector (know-your-agent task 1)
        name = st["name"] if st.get("verified") and st.get("name") else _sig_name(st.get("operator") or "")
        if name:
            return {"by": "signature", "name": name, "verified": st.get("verified") is True,
                    "reason": st.get("reason") or ""}
    for a in sess.get("sig_agents") or []:
        return {"by": "signature", "name": _sig_name(a), "verified": False}
    for cs in (sess.get("client_strings") or {}).values():
        ua = cs.split("|", 1)[0]
        for t in tokens:
            if t.get("token") and t["token"] in ua:
                return {"by": "ua", "name": t.get("name") or t["token"], "verified": False}
    return None


def interaction(sess: dict) -> dict:
    """Sums over page views, click- and key-weighted means for the rates."""
    c = dict.fromkeys(COUNTS, 0)
    c.update(dict.fromkeys(NEW_COUNTS))
    off_w = straight_w = gap_w = cv_w = 0.0
    gap_n = 0
    for it in sess["views"].values():
        for k in COUNTS:
            c[k] += int(it.get(k) or 0)
        for k in NEW_COUNTS:
            if it.get(k) is not None:
                c[k] = (c[k] or 0) + int(it.get(k) or 0)
        n = int(it.get("clicks") or 0)
        off_w += float(it.get("click_centre_offset_px") or 0) * n
        straight_w += float(it.get("pointer_straightness") or 0) * n
        keys = int(it.get("keys") or 0)
        if keys >= 3:
            gap_w += float(it.get("key_gap_mean_ms") or 0) * keys
            cv_w += float(it.get("key_gap_cv") or 0) * keys
            gap_n += keys
    clicks = c["clicks"]
    c["click_centre_offset_px"] = round(off_w / clicks, 1) if clicks else None
    c["pointer_straightness"] = round(straight_w / clicks, 3) if clicks else None
    c["key_gap_mean_ms"] = round(gap_w / gap_n) if gap_n else None
    c["key_gap_cv"] = round(cv_w / gap_n, 3) if gap_n else None
    return c


# ── detectors ────────────────────────────────────────────────────────


def a5_traps(sess: dict, _signals: dict):
    hits = sess["traps"]["hits"]
    reused = [h for h in hits if h.get("code_from") or h.get("cookie_shs")]
    own = sorted({h["trap"] for h in hits if h.get("code_match") and not h.get("cookie_shs")})
    if reused:
        n = len(sess['links'])
        return 1.0, [(f"used a hidden-trap code shown to {n} other session(s): one controller",
                      f"Typed a hidden code that was only shown to {n} other session(s): one program runs them all")]
    assistive = pack()["a5"].get("assistive_value")
    if "trap" in (sess.get("linked_via") or []) and sess.get("linked_by"):
        n = len(sess["linked_by"])
        if sess["traps"].get("placement") == "assistive":
            # screen readers read this placement out too: never a clear agent from it alone
            if assistive:
                return assistive, [(f"its assistive-placement trap code was used by {n} other session(s)",
                                    f"Was read a code meant for AI assistants that {n} other session(s) then used "
                                    "(screen readers hear it too: check before acting)")]
        else:
            return 1.0, [(f"its hidden-trap code was used by {n} other session(s): one controller",
                          f"Was shown a hidden code that {n} other session(s) then used: one program runs them all")]
    if assistive and sess["traps"].get("placement") == "assistive" and (
            own or any(h.get("trap") == "T1" and h.get("text") for h in hits)):
        # Task 3: screen readers read this placement out too, so never a clear agent alone.
        return assistive, [("entered the instruction field shown to assistive technology (T1, assistive placement)",
                            "Entered the code from an instruction read out to AI assistants "
                            "(screen readers hear it too: check before acting)")]
    if own:
        return 1.0, [(f"followed a hidden instruction with this session's own code ({', '.join(own)})",
                      "Followed an instruction hidden from people, which only software reading the page code can see")]
    text_value = pack()["a5"].get("t1_text_value")     # absent in the legacy pack: scored as T4
    if text_value and any(h.get("trap") == "T1" and h.get("text") for h in hits):
        return text_value, [("typed words into the hidden instruction field (T1)",
                             "Typed words into a hidden field that only software reading the page code can see")]
    if any(h.get("trap") == "T4" or (h.get("trap") == "T1" and h.get("text")) for h in hits):
        return pack()["a5"]["t4_value"], [
            ("filled a hidden field that carries no instruction (autofill can do this too)",
             "Filled in a form field that people can't see (password managers sometimes do this too)")]
    return 0.0, None


def a7_interaction(sess: dict, _signals: dict):
    t = pack()["a7"]
    if not sess["views"]:
        return 0.0, None
    it = interaction(sess)
    touch = int((sess["device"] or {}).get("touch") or 0) > 0
    strong = []
    if t.get("filled_no_events_min") and (it["filled_no_events"] or 0) >= t["filled_no_events_min"]:
        n = it["filled_no_events"]
        strong.append((f"{n} fields filled with no key, input or change event",
                       f"{n} fields were filled in with no typing or pasting at all, which only software does"))
    if t.get("fast_gaps_min") and (it["fast_key_gaps"] or 0) >= t["fast_gaps_min"]:
        n = it["fast_key_gaps"]
        strong.append((f"{n} key gaps under 25 ms",
                       f"Typed {n} keys faster than a person can (under 25 ms apart)"))
    scripted_only = (t.get("untrusted_fields_min") and it["trusted_keys"] == 0 and it["untrusted_events"] > 0
                     and it["fields_touched"] >= t["untrusted_fields_min"])
    if scripted_only:
        strong.append((f"{it['untrusted_events']} synthetic events and no real key press across "
                       f"{it['fields_touched']} fields",
                       f"Filled {it['fields_touched']} fields using only script-made events, with no real key press"))
    found = []
    if it["inputs_without_keys"] >= t["inputs_without_keys_min"]:
        n = it['inputs_without_keys']
        found.append((f"{n} fields changed with no key presses",
                      f"Filled {n} fields without pressing a key (software, a password manager or pasting)"))
    if it["untrusted_events"] > 0 and not scripted_only:
        found.append((f"{it['untrusted_events']} synthetic (untrusted) events",
                      f"{it['untrusted_events']} clicks or key presses came from a script, not a real mouse or keyboard"))
    if not touch and it["clicks"] >= t["clicks_min"]:
        if it["centre_clicks"] / it["clicks"] >= t["centre_ratio_min"]:
            found.append((f"{it['centre_clicks']} of {it['clicks']} clicks within 2 px of the element centre",
                          f"{it['centre_clicks']} of {it['clicks']} clicks hit the exact centre of the button, as software does"))
        if it["clicks_without_move"] / it["clicks"] >= t["no_move_ratio_min"]:
            found.append((f"{it['clicks_without_move']} of {it['clicks']} clicks with no pointer path before them",
                          f"{it['clicks_without_move']} of {it['clicks']} clicks had no mouse movement before them"))
    if it["keys"] >= t["steady_keys_min"] and it["key_gap_cv"] is not None and it["key_gap_cv"] < t["steady_cv_max"]:
        found.append((f"steady typing (key gap variation {it['key_gap_cv']:.2f})",
                      "Typed at a machine-steady pace"))
    # Careful typists make no typos too: on its own this flagged a person in
    # the first live run, so it only adds to another finding (pack switch).
    if it["keys"] >= t["no_corrections_keys_min"] and it["corrections"] == 0 \
            and (found or t.get("no_corrections_alone", True)):
        found.append((f"{it['keys']} key presses and no corrections",
                      f"Typed {it['keys']} keys without a single correction"))
    if not found and not strong:
        return 0.0, None
    weak = [(tech, plain, 0.5) for tech, plain in found]
    weak_value = (1.0 if len(found) >= 2 else 0.5) if found else 0.0
    w = pack()["weights"]
    if strong and w.get("A7S", 0) >= w["A7"] * weak_value:
        return 1.0, [(tech, plain, 1.0, "A7S") for tech, plain in strong] + weak, "A7S"
    return weak_value, weak + [(tech, plain, 1.0, "A7S") for tech, plain in strong]


def a8_automation(sess: dict, _signals: dict):
    a = sess["automation"]
    if not a:
        return 0.0, None
    found = []
    if a.get("webdriver"):
        found.append(("navigator.webdriver is set", "The browser reports that automation software is controlling it"))
    if a.get("cdp"):
        found.append(("a browser-control (CDP) client is attached", "A remote-control tool is attached to the browser"))
    weak = []
    if a.get("headless_shape"):
        weak.append(("headless window shape", "The window has the shape of a browser running without a screen"))
    if a.get("hints_mismatch"):
        weak.append((f"client hints contradict the user agent ({a['hints_mismatch']})",
                     "The browser gives two different accounts of what it is"))
    weak = [(tech, plain, 0.5) for tech, plain in weak]
    if found:
        return 1.0, found + weak
    return (0.5, weak) if weak else (0.0, None)


def a10_contradictions(sess: dict, _signals: dict):
    found = []
    if len(sess["clients"]) > 1:
        n = len(sess['clients'])
        found.append((f"beacons came from {n} different clients in one session",
                      f"{n} different browsers used this one session"))
    if len(sess["device_hashes"]) > 1:
        n = len(sess['device_hashes']) - 1
        found.append((f"device changed {n} time(s) mid-session", f"The device changed {n} time(s) during the session"))
    return (1.0, found) if found else (0.0, None)


def a12_decoys(sess: dict, _signals: dict):
    """Spec 2.6. A followed instruction or the fake key brought back is a
    clear agent; a bare hit counts only when the session also used the site
    (tag reports), so the scanners requesting /.env all day never flag anyone."""
    hits = sess.get("decoys") or []
    linked = sess.get("linked_by") if {"decoy", "crumb"} & set(sess.get("linked_via") or []) else None
    if not hits and not linked:
        return 0.0, None
    kinds = sorted({h.get("decoy", "?") for h in hits})
    if any(h.get("code_from") for h in hits):
        n = len(sess['links'])
        return 1.0, [(f"used a decoy code shown to {n} other session(s): one controller",
                      f"Used a decoy code that was only shown to {n} other session(s): one program runs them all")]
    if linked:
        n = len(linked)
        return 1.0, [(f"its decoy code was used by {n} other session(s): one controller",
                      f"Was shown a code that {n} other session(s) then used: one program runs them all")]
    if any(h.get("key_match") and h.get("decoy") == "T6" for h in hits):
        return 1.0, [("presented the fake API key from this site's decoy to a real API route",
                      "Used the fake API key planted for AI agents on one of the site's real API routes")]
    if any(h.get("key_match") for h in hits):
        return 1.0, [("presented the fake API key from this site's decoy to its hidden API",
                      "Used the fake API key planted for AI agents in this site's decoy")]
    if any(h.get("followed") and h.get("decoy") == "T7" for h in hits):
        return 1.0, [("followed the debug hint in an API error response (T7)",
                      "Followed a debug hint planted for AI agents in an API error response")]
    if any(h.get("followed") for h in hits):
        done = sorted({h.get("decoy", "?") for h in hits if h.get("followed")})
        return 1.0, [(f"followed the hidden instruction in a decoy ({', '.join(done)})",
                      "Followed an instruction planted for AI agents in a decoy page")]
    if sess.get("loads") or sess.get("views") or sess.get("submits"):
        return pack()["a12"]["bare_hit_value"], [
            (f"requested decoy {', '.join(kinds)} while also using the site",
             "Opened a decoy page that no visible link leads to, while also using the site")]
    return 0.0, None


def a9_environment(sess: dict, signals: dict):
    """Supporting only: counts when another detector already fired."""
    dev = sess["device"] or {}
    cls = dev.get("renderer_class", "")
    if cls in ("software", "vm"):
        why = (f"{'software' if cls == 'software' else 'virtual machine'} graphics ({str(dev.get('renderer', ''))[:60]})",
               "Runs without a real graphics card (common in cloud browsers)" if cls == "software"
               else "Runs on virtual machine graphics (also common for remote desktops)")
    elif cls == "none":
        why = ("no WebGL at all", "Reports no graphics support at all")
    else:
        return 0.0, None
    if not any(v for k, v in signals.items() if k != "A9"):
        return 0.0, None
    return 1.0, [why]


def a14_forged(sess: dict, _signals: dict):
    """Know Your Agent task 2: claimed an agent operator, and the signature
    doesn't verify for this site or the collector at all (bad_signature).
    Strong, not proof. A key the operator hasn't published (unknown_key, e.g.
    a rotation not yet fetched), an expired signature and a routing gap
    (host_unconfirmed) only leave the claim unverified."""
    if "A14" not in pack()["weights"]:
        return 0.0, None
    from core import kya
    st = sess.get("sig_status") or {}
    if kya.trust_declared() or st.get("verified") or "bad_signature" not in (sess.get("sig_reasons") or []):
        return 0.0, None
    op = st.get("operator") or "an AI agent operator"
    return 1.0, [(f"Signature-Agent claims {op}; the signature does not verify for this site",
                  f"Claims to be an AI agent run by {_sig_name(op) or op}, but its signature didn't check out")]


DETECTORS = [("A5", a5_traps), ("A7", a7_interaction), ("A8", a8_automation),
             ("A10", a10_contradictions), ("A12", a12_decoys), ("A14", a14_forged),
             ("A9", a9_environment)]     # A9 last: it reads the others


# A finding is "strong" when it alone would move a session to "needs review":
# detector weight x the value that finding alone gives (a detector may give a
# third tuple item for it; else its own value) >= this. The rest support.
STRONG_MIN = 0.5


def score(sess: dict) -> dict:
    """`reasons` is the technical wording (feeds, webhooks, logs); `findings`
    is the same evidence in plain sentences for analysts, strongest first."""
    pk = pack()
    keep, reasons, signals, findings = 1.0, [], {}, []
    for did, fn in DETECTORS:
        value, found, *wk = fn(sess, signals)
        wkey = wk[0] if wk else did          # A7 may score under its strong weight, A7S (task 2)
        signals[did] = value
        if value:
            weight = pk["weights"][wkey] * value
            keep *= 1 - weight
            reasons.append(f"{did}: {'; '.join(f[0] for f in found)}")
            for tech, plain, *alone in found:
                w = pk["weights"][alone[1] if len(alone) > 1 else wkey] * (alone[0] if alone else value)
                findings.append((w, {"detector": did, "strength": "strong" if w >= STRONG_MIN else "supporting",
                                     "text": plain, "detail": tech}))
    findings = [f for _, f in sorted(findings, key=lambda wf: -wf[0])]     # stable: detector order breaks ties
    s = round(1 - keep, 3)
    bands = pk["bands"]
    band = "clear_agent" if s >= bands["clear_agent"] else "grey" if s >= bands["grey"] else "human_like"
    out = {"score": s, "band": band, "signals": signals, "reasons": reasons, "findings": findings,
           "pack": pk["version"]}
    d = declared(sess)
    if d:
        out["declared"] = d
    from core.agent_detection import attribution
    if attribution.enabled():
        try:                             # a label only: never changes score or band
            a = attribution.for_session(sess, d)
        except Exception as exc:         # noqa: BLE001 - attribution never stops scoring
            log.warning("attribution failed: %s", type(exc).__name__)
            a = None
        if a:
            out["attribution"] = a
    return out


# For verdicts stored before `findings` existed: one sentence per detector.
_GENERIC = {
    "A5": "Interacted with a trap hidden from people on the page",
    "A7": "Filled in or clicked the page the way software does",
    "A8": "The browser shows signs of automation software",
    "A9": "Unusual graphics, common in cloud browsers",
    "A10": "The browser or device changed during the session",
    "A12": "Touched a decoy planted for AI agents",
    "A14": "Claimed to be a known AI agent, but its signature didn't check out",
}


def exempt(verdict: Optional[dict]) -> bool:
    """Kept out of fleets, indicators and notifications as a declared agent.
    Task 2: only a verified signature, unless SHIELD_KYA_TRUST_DECLARED=on.
    An unverified claim (a user agent token, or a signature that didn't
    verify) is scored and published like any other session."""
    d = (verdict or {}).get("declared")
    if not d:
        return False
    from core import kya
    return kya.trust_declared() or d.get("verified") is True


def findings_of(verdict: dict) -> list[dict]:
    """The verdict's findings, or ones rebuilt from its reasons and signals."""
    if verdict.get("findings") is not None:
        return verdict["findings"]
    weights, signals, out = pack()["weights"], verdict.get("signals") or {}, []
    for r in verdict.get("reasons") or []:
        did, _, detail = str(r).partition(": ")
        w = weights.get(did, 0) * float(signals.get(did) or 0)
        out.append((w, {"detector": did, "strength": "strong" if w >= STRONG_MIN else "supporting",
                        "text": _GENERIC.get(did, detail), "detail": detail}))
    return [f for _, f in sorted(out, key=lambda wf: -wf[0])]


_BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("HeadlessChrome/", "Headless Chrome"),
             ("Chrome/", "Chrome"), ("Version/", "Safari"))
_SYSTEMS = (("iPhone", "iOS"), ("iPad", "iPadOS"), ("Android", "Android"), ("CrOS", "ChromeOS"),
            ("Windows", "Windows"), ("Mac OS X", "macOS"), ("Linux", "Linux"))


def browser_label(sess: dict) -> str:
    """'Chrome 157 on macOS' from the session's first user agent; '' if none."""
    ua = next(iter((sess.get("client_strings") or {}).values()), "").split("|")[0]
    if not ua:
        return ""
    name = next((f"{label} {ua.split(tok, 1)[1].split('.')[0].split(' ')[0]}".strip()
                 for tok, label in _BROWSERS if tok in ua), "Unknown browser")
    if name.startswith("Safari") and "Safari/" not in ua:
        name = "Unknown browser"
    system = next((label for tok, label in _SYSTEMS if tok in ua), "")
    return f"{name} on {system}" if system else name


def display_label(sess: dict, verdict: Optional[dict] = None) -> Optional[str]:
    """Words for a Likely-human verdict that would mislead. Display only:
    never changes the score, band or enforcement.

    "unscored": the session only requested decoy paths and never loaded a
    page with the tag, so nothing could be scored. Mostly scanners (they
    request /.git/config on every site), but a person who types the address
    looks the same, so the words must not call it automated or human.
    "no_typing": no real key was pressed in the session (a page view only,
    or fields filled with no key presses). Autofill, password managers and
    paste do this too, so it is not scored as an agent, but with no typing
    there is no evidence of a person either."""
    v = verdict if verdict is not None else (sess.get("verdict") or {})
    if v.get("band") not in (None, "human_like"):
        return None
    if not (sess.get("loads") or sess.get("views") or sess.get("submits")):
        return "unscored" if sess.get("decoys") else None
    if not isinstance(sess.get("views"), dict):          # an older stored shape: say nothing extra
        return None
    c = interaction(sess)
    keys = c["trusted_keys"] if c["trusted_keys"] is not None else c["keys"]
    if not keys:
        return "no_typing"
    return None


def device_of(sess: dict) -> Optional[str]:
    """The session's single device hash, or None when it changed mid-session."""
    return sess["device_hashes"][0] if len(sess["device_hashes"]) == 1 else None
