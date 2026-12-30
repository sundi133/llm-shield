"""Tell people when an AI agent is detected: webhook (and SIEM), Slack, email.

Spec: docs/specs/agent-detection-notifications.md (task 1: this module, inert;
the worker calls it from task 2, the admin routes from task 3).

What it does:
  * decides whether a session or a new fleet is worth telling (consider,
    consider_fleet), at most once per session per day unless the news gets
    stronger (Likely AI agent, then caught by proof),
  * queues it per tenant, and
  * flush() sends ONE digest per channel per digest window: the first after a
    quiet spell straight away, the rest folded into the next one.

Runs in agd-worker, never on the guard path or the collector's beacon path.
Messages never carry an IP address, a cookie, a signature or a user agent.
Off by default (settings `enabled: false`); SHIELD_AGD_NOTIFY=off stops all
delivery.

Keys (tenant-scoped):
  agd:{t}:notify            JSON settings (via indicators.get_json/set_json)
  agd:{t}:notify_state      JSON {"last_sent", "channels": {...}, "pending": {...}}
  agd:{t}:notify_queue      LIST of item JSON, newest last, capped at 200, 1 day
  agd:{t}:notify_count      detections in the window, exact past the cap, 1 day
  agd:{t}:ntf:{shs}         JSON {"r": rank of the strongest trigger sent, "last": when,
                            "n": returns alerted}, 24 h (a bare rank from before is read too)
  agd:{t}:ntf:fleet:{id}    "1", 24 h
  agd:{t}:notify_tests:{m}  test sends in minute m, 120 s
"""

from __future__ import annotations

import asyncio
import copy
import html
import json
import logging
import os
import re
import threading
import time
from typing import Optional

from core.agent_detection import indicators as ind

log = logging.getLogger("votal.agent_detection.notify")

EVENT = "agent_detection.detected"
KILL_ENV = "SHIELD_AGD_NOTIFY"
RETURN_ENV = "SHIELD_AGD_NOTIFY_RETURN"
DEFAULT_RETURN_S = 3600
RETURN_RANGE = (600, 86_400)            # 0 turns returns off
MAX_RETURNS = 6                         # per session per day
CHANNELS = ("webhook", "slack", "email")
TRIGGERS = ("proven", "clear_agent", "fleet", "grey")
RANK = {"grey": 1, "clear_agent": 2, "proven": 3}
LABELS = {"proven": "Caught by proof", "clear_agent": "Likely AI agent", "grey": "Needs review",
          "fleet": "New fleet"}
ORDER = {"proven": 0, "clear_agent": 1, "fleet": 2, "grey": 3}

DIGEST_RANGE = (60, 3600)
DEFAULT_DIGEST_S = 300
SEEN_TTL_S = 86_400
QUEUE_CAP = 200
QUEUE_TTL_S = 86_400
SHOWN = 10
MAX_EMAILS = 10
MAX_ATTEMPTS = 3
CHANNEL_TIMEOUT_S = 10
TESTS_PER_MINUTE = 5
MAX_WHY, WHY_CHARS = 3, 200
MAX_PAGES, PAGE_CHARS = 3, 120

SLACK_URL_RE = re.compile(r"^https://hooks\.slack\.com/services/[A-Za-z0-9_\-/]{8,256}$")
EMAIL_RE = re.compile(r"^[^@\s,;<>\"'()]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}\.)+[A-Za-z]{2,63}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")

_lock = threading.Lock()
_mem: dict = {}          # memory stand-in when there is no Redis: key -> (value, expires_at)


class NotifyError(Exception):
    """A channel could not deliver; the message is shown in the portal as is."""


class NotConfigured(NotifyError):
    """The server can't send on this channel at all (not retried)."""


def enabled_env() -> bool:
    return (os.environ.get(KILL_ENV, "on") or "on").strip().lower() not in ("off", "0", "false", "no")


def returns_env() -> bool:
    """Spec agd-one-controller-return-alerts (B): SHIELD_AGD_NOTIFY_RETURN=off
    stops "came back" alerts for every tenant."""
    return (os.environ.get(RETURN_ENV, "on") or "on").strip().lower() not in ("off", "0", "false", "no")


def _reset_memory_for_tests() -> None:
    with _lock:
        _mem.clear()


# ── settings ─────────────────────────────────────────────────────────


def default_settings() -> dict:
    return {"enabled": False,
            "triggers": {"proven": True, "clear_agent": True, "fleet": True, "grey": False},
            "include_declared": False, "digest_s": DEFAULT_DIGEST_S, "return_after_s": DEFAULT_RETURN_S,
            "channels": {"webhook": True, "slack": {"url": "", "enabled": True},
                         "email": {"to": [], "enabled": True}},
            "updated_by": "", "updated_at": 0}


def load(tenant: str) -> dict:
    """Stored settings over the defaults; anything malformed falls back."""
    out = default_settings()
    st = ind.get_json(tenant, "notify", {})
    if not isinstance(st, dict):
        return out
    out["enabled"] = st.get("enabled") is True
    for k, v in (st.get("triggers") or {}).items():
        if k in TRIGGERS and isinstance(v, bool):
            out["triggers"][k] = v
    out["include_declared"] = st.get("include_declared") is True
    d = st.get("digest_s")
    if isinstance(d, int) and DIGEST_RANGE[0] <= d <= DIGEST_RANGE[1]:
        out["digest_s"] = d
    r = st.get("return_after_s")
    if isinstance(r, int) and not isinstance(r, bool) and (r == 0 or RETURN_RANGE[0] <= r <= RETURN_RANGE[1]):
        out["return_after_s"] = r
    ch = st.get("channels") or {}
    if isinstance(ch.get("webhook"), bool):
        out["channels"]["webhook"] = ch["webhook"]
    sl = ch.get("slack") or {}
    if isinstance(sl.get("url"), str) and SLACK_URL_RE.match(sl["url"]):
        out["channels"]["slack"]["url"] = sl["url"]
    if isinstance(sl.get("enabled"), bool):
        out["channels"]["slack"]["enabled"] = sl["enabled"]
    em = ch.get("email") or {}
    if isinstance(em.get("to"), list):
        out["channels"]["email"]["to"] = [a for a in em["to"] if isinstance(a, str) and EMAIL_RE.match(a)][:MAX_EMAILS]
    if isinstance(em.get("enabled"), bool):
        out["channels"]["email"]["enabled"] = em["enabled"]
    out["updated_by"] = str(st.get("updated_by") or "")[:200]
    out["updated_at"] = st.get("updated_at") or 0
    return out


def _bool(v, name: str) -> bool:
    if not isinstance(v, bool):
        raise ValueError(f"{name} must be true or false")
    return v


def _unknown(d: dict, allowed, where: str) -> None:
    extra = sorted(set(d) - set(allowed))
    if extra:
        raise ValueError(f"{where}: unknown field {extra[0]!r}")


def apply_update(cur: dict, new: dict) -> dict:
    """The settings after a partial update, or ValueError with a plain message.
    A missing slack url keeps the stored one; "" removes it."""
    if not isinstance(new, dict):
        raise ValueError("send a JSON object")
    out = copy.deepcopy(cur)
    _unknown(new, ("enabled", "triggers", "include_declared", "digest_s", "return_after_s", "channels"), "settings")
    if "enabled" in new:
        out["enabled"] = _bool(new["enabled"], "enabled")
    if "triggers" in new:
        t = new["triggers"]
        if not isinstance(t, dict):
            raise ValueError("triggers must be an object")
        _unknown(t, TRIGGERS, "triggers")
        for k, v in t.items():
            out["triggers"][k] = _bool(v, f"triggers.{k}")
    if "include_declared" in new:
        out["include_declared"] = _bool(new["include_declared"], "include_declared")
    if "digest_s" in new:
        d = new["digest_s"]
        if isinstance(d, bool) or not isinstance(d, int) or not DIGEST_RANGE[0] <= d <= DIGEST_RANGE[1]:
            raise ValueError(f"digest_s must be a whole number of seconds from {DIGEST_RANGE[0]} to {DIGEST_RANGE[1]}")
        out["digest_s"] = d
    if "return_after_s" in new:
        r = new["return_after_s"]
        if isinstance(r, bool) or not isinstance(r, int) or not (r == 0 or RETURN_RANGE[0] <= r <= RETURN_RANGE[1]):
            raise ValueError(f"return_after_s must be 0 (off) or a whole number of seconds from "
                             f"{RETURN_RANGE[0]} to {RETURN_RANGE[1]}")
        out["return_after_s"] = r
    ch = new.get("channels")
    if ch is not None:
        if not isinstance(ch, dict):
            raise ValueError("channels must be an object")
        _unknown(ch, CHANNELS, "channels")
        if "webhook" in ch:
            out["channels"]["webhook"] = _bool(ch["webhook"], "channels.webhook")
        if "slack" in ch:
            sl = ch["slack"]
            if not isinstance(sl, dict):
                raise ValueError("channels.slack must be an object")
            _unknown(sl, ("url", "enabled"), "channels.slack")
            if "url" in sl:
                url = sl["url"].strip() if isinstance(sl["url"], str) else None
                if url is None or (url and not SLACK_URL_RE.match(url)):
                    raise ValueError("Slack needs an incoming webhook URL that starts with "
                                     "https://hooks.slack.com/services/")
                out["channels"]["slack"]["url"] = url
            if "enabled" in sl:
                out["channels"]["slack"]["enabled"] = _bool(sl["enabled"], "channels.slack.enabled")
        if "email" in ch:
            em = ch["email"]
            if not isinstance(em, dict):
                raise ValueError("channels.email must be an object")
            _unknown(em, ("to", "enabled"), "channels.email")
            if "to" in em:
                if not isinstance(em["to"], list):
                    raise ValueError("channels.email.to must be a list of addresses")
                seen: list[str] = []
                for a in em["to"]:
                    a = a.strip().lower() if isinstance(a, str) else ""
                    if not EMAIL_RE.match(a) or len(a) > 254:
                        raise ValueError("one of the email addresses isn't valid")
                    if a not in seen:
                        seen.append(a)
                if len(seen) > MAX_EMAILS:
                    raise ValueError(f"at most {MAX_EMAILS} email addresses")
                out["channels"]["email"]["to"] = seen
            if "enabled" in em:
                out["channels"]["email"]["enabled"] = _bool(em["enabled"], "channels.email.enabled")
    return out


def save(tenant: str, new: dict, who: str = "", now: Optional[float] = None) -> dict:
    """Validate, store and return the settings. Turning notifications off
    drops what is waiting, so turning them back on never sends old news."""
    cur = load(tenant)
    out = apply_update(cur, new)
    out["updated_by"] = str(who or "")[:200]
    out["updated_at"] = round(time.time() if now is None else now)
    ind.set_json(tenant, "notify", out)
    if cur["enabled"] and not out["enabled"]:
        clear_queue(tenant)
        state = _state(tenant)
        state["pending"] = {}
        _save_state(tenant, state)
    return out


def public(st: dict) -> dict:
    """Settings as the API returns them: the Slack URL is a secret."""
    out = copy.deepcopy(st)
    url = out["channels"]["slack"].pop("url", "")
    out["channels"]["slack"]["set"] = bool(url)
    out["channels"]["slack"]["hint"] = ("..." + url[-4:]) if url else ""
    return out


def channel_on(st: dict, name: str) -> bool:
    ch = st["channels"]
    if name == "webhook":
        return bool(ch["webhook"])
    if name == "slack":
        return bool(ch["slack"]["enabled"] and ch["slack"]["url"])
    if name == "email":
        return bool(ch["email"]["enabled"] and ch["email"]["to"])
    return False


# ── storage helpers (Redis, or memory with expiry) ───────────────────


def _key(tenant: str, name: str) -> str:
    return f"agd:{tenant}:{name}"


def _mem_get(k: str, now: float):
    v = _mem.get(k)
    if v is None or (v[1] and v[1] <= now):
        _mem.pop(k, None)
        return None
    return v[0]


def _seen(tenant: str, name: str, now: float) -> dict:
    """The once-a-day mark: {"r": rank sent, "last": when, "n": returns
    alerted}. A bare rank written before returns existed reads as r."""
    r, k = ind._rh(), _key(tenant, name)
    if r is None:
        with _lock:
            v = _mem_get(k, now)
    else:
        v = ind._d(r.get(k))
    try:
        d = json.loads(v) if isinstance(v, str) and v.startswith("{") else {"r": int(v or 0)}
        return {"r": int(d.get("r") or 0), "last": float(d.get("last") or 0), "n": int(d.get("n") or 0)}
    except (TypeError, ValueError, AttributeError):
        return {"r": 0, "last": 0.0, "n": 0}


def _seen_rank(tenant: str, name: str, now: float) -> int:
    return _seen(tenant, name, now)["r"]


def _set_seen(tenant: str, name: str, mark: dict, now: float) -> None:
    r, k = ind._rh(), _key(tenant, name)
    raw = json.dumps({"r": mark["r"], "last": round(mark["last"]), "n": mark["n"]}, separators=(",", ":"))
    if r is None:
        with _lock:
            _mem[k] = (raw, now + SEEN_TTL_S)
    else:
        r.set(k, raw, ex=SEEN_TTL_S)


def _set_rank(tenant: str, name: str, rank: int, now: float) -> None:
    _set_seen(tenant, name, {"r": rank, "last": now, "n": 0}, now)


def _enqueue(tenant: str, item: dict, now: float) -> None:
    r, qk, ck = ind._rh(), _key(tenant, "notify_queue"), _key(tenant, "notify_count")
    raw = json.dumps(item, separators=(",", ":"))
    if r is None:
        with _lock:
            q = _mem_get(qk, now) or []
            q.append(raw)
            del q[:-QUEUE_CAP]
            _mem[qk] = (q, now + QUEUE_TTL_S)
            _mem[ck] = ((_mem_get(ck, now) or 0) + 1, now + QUEUE_TTL_S)
        return
    r.rpush(qk, raw)
    r.ltrim(qk, -QUEUE_CAP, -1)
    r.expire(qk, QUEUE_TTL_S)
    r.incr(ck)
    r.expire(ck, QUEUE_TTL_S)


def _take_queue(tenant: str, now: float) -> tuple[list[dict], int]:
    """Everything waiting, and how many detections it stands for."""
    r, qk, ck = ind._rh(), _key(tenant, "notify_queue"), _key(tenant, "notify_count")
    if r is None:
        with _lock:
            raw, count = _mem_get(qk, now) or [], _mem_get(ck, now) or 0
            _mem.pop(qk, None)
            _mem.pop(ck, None)
    else:
        from storage.tenant_store import run_pipeline     # upstash runs a pipeline with exec(), redis-py execute()
        pipe = r.pipeline()
        pipe.lrange(qk, 0, -1)
        pipe.get(ck)
        pipe.delete(qk, ck)
        raw, count, _ = run_pipeline(pipe)
        raw = [ind._d(x) for x in raw or []]
        count = int(ind._d(count) or 0)
    items = []
    for x in raw:
        try:
            items.append(json.loads(x))
        except ValueError:
            continue
    return items, max(int(count), len(items))


def queue_len(tenant: str, now: Optional[float] = None) -> int:
    now = time.time() if now is None else now
    r, qk = ind._rh(), _key(tenant, "notify_queue")
    if r is None:
        with _lock:
            return len(_mem_get(qk, now) or [])
    return int(r.llen(qk) or 0)


def clear_queue(tenant: str) -> None:
    r = ind._rh()
    keys = (_key(tenant, "notify_queue"), _key(tenant, "notify_count"))
    if r is None:
        with _lock:
            for k in keys:
                _mem.pop(k, None)
    else:
        r.delete(*keys)


def _state(tenant: str) -> dict:
    st = ind.get_json(tenant, "notify_state", {})
    if not isinstance(st, dict):
        st = {}
    st.setdefault("last_sent", 0)
    st.setdefault("channels", {})
    st.setdefault("pending", {})
    return st


def _save_state(tenant: str, st: dict) -> None:
    ind.set_json(tenant, "notify_state", st)


def status(tenant: str) -> dict:
    """Per channel: when it last delivered, and the last error if any."""
    return _state(tenant)["channels"]


# ── what to tell ─────────────────────────────────────────────────────


def _clean(s, n: int) -> str:
    return _CTRL.sub(" ", str(s or "")).strip()[:n]


def _path(p) -> str:
    """A page as a path only: no query string or fragment (they can carry
    tokens or personal data), no scheme or host."""
    p = str(p or "").split("?", 1)[0].split("#", 1)[0]
    if "://" in p:
        p = "/" + p.split("://", 1)[1].partition("/")[2]
    return _clean(p, PAGE_CHARS)


def _proven(verdict: dict) -> bool:
    from core.agent_detection.worker import proven     # lazy: the worker imports this module
    return proven(verdict)


def _quiet_words(s: float) -> str:
    h = s / 3600
    return f"{round(h)} h" if h >= 1 else f"{max(1, round(s / 60))} min"


def session_item(sess: dict, trigger: str, quiet_s: Optional[float] = None) -> dict:
    """What any channel may say about a session. Built from an allowlist of
    fields: never the address, network, client strings, cookies or decoy UA."""
    from core.agent_detection import scoring
    v = sess.get("verdict") or {}
    try:
        why = [_clean(f.get("text"), WHY_CHARS) for f in scoring.findings_of(v)]
    except Exception:                   # noqa: BLE001 - an older stored shape: say less
        why = []
    pages = [_path(p) for p in sess.get("pages") or []]
    if not any(pages):
        pages = [_path(d.get("path")) for d in sess.get("decoys") or [] if isinstance(d, dict)]
    pages = list(dict.fromkeys(p for p in pages if p))[:MAX_PAGES]
    score = v.get("score")
    shs = str(sess.get("shs") or "")
    item = {"kind": "session", "id": shs, "short": shs[:10], "trigger": trigger, "label": LABELS[trigger],
            "score": round(float(score), 2) if isinstance(score, (int, float)) else None,
            "why": [w for w in why if w][:MAX_WHY], "pages": pages,
            "first": sess.get("first"), "last": sess.get("last"), "declared": bool(v.get("declared"))}
    if quiet_s is not None:
        item.update({"returned": True, "quiet_s": round(quiet_s),
                     "label": f"Came back after {_quiet_words(quiet_s)}: {LABELS[trigger]}"})
    return item


def fleet_item(f: dict) -> dict:
    size = int(f.get("size") or 0)
    pages = list(dict.fromkeys(_path(p) for p in (f.get("pages") or {}) if _path(p)))[:MAX_PAGES]
    fid = str(f.get("id") or "")
    return {"kind": "fleet", "id": fid, "short": fid[:10], "trigger": "fleet", "label": LABELS["fleet"],
            "score": None, "why": [f"{size} sessions run by one controller"], "pages": pages,
            "first": f.get("first_seen"), "last": f.get("last_seen"), "size": size, "declared": False}


def trigger_for(st: dict, sess: dict, before_band: Optional[str]) -> Optional[str]:
    """The strongest trigger this session meets now, or None. Likely AI agent
    and Needs review count when the session entered that band; proof counts
    whenever it is there (the once-a-day mark stops repeats)."""
    from core.agent_detection import scoring
    v = sess.get("verdict") or {}
    if scoring.exempt(v) and not st["include_declared"]:
        return None
    t = st["triggers"]
    if t["proven"] and _proven(v):
        return "proven"
    band = v.get("band")
    if band == before_band:
        return None
    if band == "clear_agent" and t["clear_agent"]:
        return "clear_agent"
    if band == "grey" and t["grey"]:
        return "grey"
    return None


def _standing(st: dict, sess: dict) -> Optional[str]:
    """What a caught session is now, whatever it was before: proof or Likely
    AI agent (Needs review never comes back as news)."""
    from core.agent_detection import scoring
    v = sess.get("verdict") or {}
    if scoring.exempt(v) and not st["include_declared"]:
        return None
    if st["triggers"]["proven"] and _proven(v):
        return "proven"
    if st["triggers"]["clear_agent"] and v.get("band") == "clear_agent":
        return "clear_agent"
    return None


def consider(tenant: str, st: dict, sess: dict, before_band: Optional[str],
             now: Optional[float] = None, before_last: float = 0.0,
             first_new: float = 0.0) -> Optional[str]:
    """Queue the session if it is news. Returns the trigger queued, or None.

    News is a stronger verdict than already sent today, or (spec
    agd-one-controller-return-alerts, B) a caught session active again after
    `return_after_s` of quiet: `before_last` is its last activity before this
    batch, `first_new` the earliest new activity."""
    if not st.get("enabled"):
        return None
    now = time.time() if now is None else now
    shs = sess.get("shs")
    if not isinstance(shs, str) or not shs:
        return None
    name = f"ntf:{shs}"
    mark = _seen(tenant, name, now)
    trig = trigger_for(st, sess, before_band)
    if trig and mark["r"] < RANK[trig]:
        _set_seen(tenant, name, {"r": RANK[trig], "last": now, "n": mark["n"]}, now)
        _enqueue(tenant, session_item(sess, trig), now)
        return trig
    gap = st.get("return_after_s", DEFAULT_RETURN_S)
    quiet = float(first_new or 0) - float(before_last or 0)
    if not (gap and returns_env() and before_last and first_new and quiet >= gap and mark["n"] < MAX_RETURNS):
        return None
    trig = _standing(st, sess)
    if not trig:
        return None
    _set_seen(tenant, name, {"r": max(mark["r"], RANK[trig]), "last": now, "n": mark["n"] + 1}, now)
    _enqueue(tenant, session_item(sess, trig, quiet_s=quiet), now)
    return trig


def consider_fleet(tenant: str, st: dict, fleet: dict, now: Optional[float] = None) -> bool:
    if not st.get("enabled") or not st["triggers"]["fleet"] or not fleet.get("id"):
        return False
    now = time.time() if now is None else now
    name = f"ntf:fleet:{fleet['id']}"
    if _seen_rank(tenant, name, now):
        return False
    _set_rank(tenant, name, 1, now)
    _enqueue(tenant, fleet_item(fleet), now)
    return True


# ── the digest and its three shapes ──────────────────────────────────


def portal_url() -> str:
    base = (os.environ.get("SHIELD_PORTAL_BASE_URL", "").strip()
            or os.environ.get("SHIELD_PUBLIC_URL", "").strip()).rstrip("/")
    return f"{base}/tenant#page/agent-detection" if base.startswith(("https://", "http://")) else ""


def digest(items: list[dict], count: int, window_s: int, test: bool = False) -> dict:
    """One message's content: the same entry twice (a session that became
    proven after Likely AI agent) is kept once, at its strongest."""
    best: dict[tuple, dict] = {}
    dupes = 0
    for it in items:
        k = (it.get("kind"), it.get("id"))
        if k in best:
            dupes += 1
            if RANK.get(it.get("trigger"), 0) <= RANK.get(best[k].get("trigger"), 0):
                continue
        best[k] = it
    uniq = sorted(best.values(), key=lambda i: (ORDER.get(i.get("trigger"), 9), -(i.get("last") or 0)))
    total = max(len(uniq), int(count) - dupes)
    return {"count": total, "shown": min(SHOWN, len(uniq)), "window_s": int(window_s),
            "proven": sum(1 for i in uniq if i.get("trigger") == "proven"),
            "fleets": sum(1 for i in uniq if i.get("kind") == "fleet"),
            "items": uniq[:SHOWN], "portal": portal_url(), "test": bool(test)}


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def headline(d: dict) -> str:
    sessions = d["count"] - d["fleets"]
    parts = []
    if sessions > 0:
        parts.append(_plural(sessions, "AI agent", "AI agents") + " detected")
    if d["fleets"]:
        parts.append(_plural(d["fleets"], "new fleet", "new fleets") + " found")
    text = " and ".join(parts) or "AI agent detection"
    if d["proven"]:
        text += f", {d['proven']} caught by proof"
    return ("Test: " if d["test"] else "") + text


def _window_words(s: int) -> str:
    return _plural(s // 60, "minute", "minutes") if s >= 60 and s % 60 == 0 else _plural(s, "second", "seconds")


def _line(it: dict) -> str:
    head = f"{it['label']}: {'fleet' if it['kind'] == 'fleet' else 'session'} {it['short']}"
    if it.get("score") is not None:
        head += f", score {it['score']}"
    return head


def webhook_payload(d: dict) -> dict:
    return {k: d[k] for k in ("count", "shown", "window_s", "proven", "fleets", "items", "portal", "test")}


def _slack_esc(s: str) -> str:
    """Slack mrkdwn: a page path from a visitor must not become a link or mention."""
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_body(d: dict) -> dict:
    title = headline(d)
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": f"*{_slack_esc(title)}*"}}]
    for it in d["items"]:
        lines = [f"*{_slack_esc(it['label'])}*  {'Fleet' if it['kind'] == 'fleet' else 'Session'} "
                 f"`{_slack_esc(it['short'])}`" + (f", score {it['score']}" if it.get("score") is not None else "")]
        if it.get("why"):
            lines.append(_slack_esc(". ".join(w.rstrip(".") for w in it["why"]) + "."))
        if it.get("pages"):
            lines.append("Pages: " + _slack_esc(", ".join(it["pages"])))
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)[:2900]}})
    more = d["count"] - d["shown"]
    if more > 0:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text":
                       f"and {more} more in the last {_window_words(d['window_s'])}"}]})
    if d["portal"]:
        blocks.append({"type": "actions", "elements": [{"type": "button", "url": d["portal"],
                       "text": {"type": "plain_text", "text": "Open Detections"}}]})
    return {"text": title, "blocks": blocks}


def email_parts(d: dict) -> tuple[str, str, str]:
    """Subject, plain text, HTML. No tracking pixels, no tracked links."""
    title = headline(d)
    sessions, parts = d["count"] - d["fleets"], []
    if sessions > 0:
        parts.append(_plural(sessions, "session", "sessions"))
    if d["fleets"]:
        parts.append(_plural(d["fleets"], "new fleet", "new fleets"))
    subject = (("Test: " if d["test"] else "") + "AI agent detected: " + (", ".join(parts) or "details inside")
               + (f" ({d['proven']} caught by proof)" if d["proven"] else ""))
    text = [title, ""]
    rows = []
    for it in d["items"]:
        why = "; ".join(it.get("why") or [])
        pages = ", ".join(it.get("pages") or [])
        text.append("- " + _line(it))
        if why:
            text.append("  Why: " + why)
        if pages:
            text.append("  Pages: " + pages)
        rows.append("<tr><td style=\"padding:6px 8px 6px 0;font-family:monospace\">" + html.escape(it["short"])
                    + "</td><td style=\"padding:6px 8px 6px 0\">" + html.escape(it["label"])
                    + "</td><td style=\"padding:6px 0\">" + html.escape(why)
                    + ("<br><span style=\"color:#666\">Pages: " + html.escape(pages) + "</span>" if pages else "")
                    + "</td></tr>")
    more = d["count"] - d["shown"]
    if more > 0:
        text.append(f"and {more} more in the last {_window_words(d['window_s'])}")
    footer = "No addresses or cookies are included. Change these alerts on the Agent detection page."
    if d["portal"]:
        text += ["", "Open Detections: " + d["portal"]]
    text += ["", footer]
    body = ("<div style=\"font-family:Arial,sans-serif;font-size:14px;color:#111\">"
            f"<p style=\"font-size:16px\"><b>{html.escape(title)}</b></p>"
            "<table style=\"border-collapse:collapse;font-size:13px\">"
            "<tr style=\"color:#666\"><td>Session</td><td>Verdict</td><td>Why</td></tr>" + "".join(rows) + "</table>"
            + (f"<p>and {more} more in the last {html.escape(_window_words(d['window_s']))}</p>" if more > 0 else "")
            + (f"<p><a href=\"{html.escape(d['portal'], quote=True)}\">Open Detections</a></p>" if d["portal"] else "")
            + f"<p style=\"color:#888;font-size:12px\">{html.escape(footer)}</p></div>")
    return subject, "\n".join(text), body


# ── senders (replaceable in tests) ───────────────────────────────────


async def _send_webhook(tenant: str, st: dict, d: dict) -> None:
    """Handed to the existing dispatcher (signed, SIEM fan-out, its own
    retries) on a background thread, so a failing endpoint never holds the
    worker's cycle."""
    payload = webhook_payload(d)

    def run():
        try:
            from core.webhook_dispatcher import dispatch_event
            asyncio.run(dispatch_event(tenant, EVENT, payload))
        except Exception as exc:        # noqa: BLE001 - best effort, logged
            log.warning("webhook %s not sent: %s", EVENT, type(exc).__name__)

    threading.Thread(target=run, name="agd-notify-webhook", daemon=True).start()


async def _send_slack(tenant: str, st: dict, d: dict) -> None:
    import httpx
    url = st["channels"]["slack"]["url"]
    if not SLACK_URL_RE.match(url or ""):
        raise NotConfigured("Slack URL isn't set")
    from core.url_safety import UnsafeURLError, validate_outbound_url
    try:
        validate_outbound_url(url, purpose="slack", check_env_allowlist=False)
    except UnsafeURLError as e:
        raise NotifyError("Slack URL isn't allowed") from e
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            resp = await client.post(url, json=slack_body(d))
    except httpx.HTTPError as e:
        raise NotifyError("Slack couldn't be reached") from e
    if resp.status_code >= 300:
        raise NotifyError(f"Slack answered HTTP {resp.status_code}")


def email_sender() -> str:
    return (os.environ.get("SHIELD_ALERTS_FROM", "").strip()
            or os.environ.get("SHIELD_SIGNUP_FROM", "").strip())


def email_ready() -> bool:
    return bool(os.environ.get("RESEND_API_KEY", "").strip() and email_sender())


async def _send_email(tenant: str, st: dict, d: dict) -> None:
    if not email_ready():
        raise NotConfigured("Email isn't set up on this server")
    from core import email_resend
    subject, text, body = email_parts(d)
    results = await asyncio.gather(*(email_resend.send(to, subject, text, body, sender=email_sender())
                                     for to in st["channels"]["email"]["to"]), return_exceptions=True)
    failed = [r for r in results if isinstance(r, Exception)]
    if failed:
        raise NotifyError(f"{len(failed)} of {len(results)} emails not sent: {failed[0]}"[:200])


SENDERS = {"webhook": _send_webhook, "slack": _send_slack, "email": _send_email}


async def _deliver(tenant: str, st: dict, jobs: dict[str, dict]) -> dict[str, Optional[Exception]]:
    async def one(name: str, d: dict):
        try:
            await asyncio.wait_for(SENDERS[name](tenant, st, d), CHANNEL_TIMEOUT_S)
            return None
        except asyncio.TimeoutError:
            return NotifyError(f"{name} timed out")
        except NotifyError as e:
            return e
        except Exception as e:          # noqa: BLE001 - never let one channel stop the others
            log.warning("%s not sent: %s", name, type(e).__name__)
            return NotifyError(f"{name} failed ({type(e).__name__})")
    names = list(jobs)
    res = await asyncio.gather(*(one(n, jobs[n]) for n in names))
    return dict(zip(names, res))


def _run(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    out: dict = {}
    t = threading.Thread(target=lambda: out.setdefault("r", asyncio.run(coro)))
    t.start()
    t.join()
    return out["r"]


def _record(state: dict, name: str, err: Optional[Exception], now: float, attempts: int) -> None:
    ch = state["channels"].setdefault(name, {})
    if err is None:
        ch.update({"ok_at": round(now), "error": "", "error_at": 0, "attempts": 0})
    else:
        ch.update({"error": str(err)[:200], "error_at": round(now), "attempts": attempts})


# ── flush ────────────────────────────────────────────────────────────


def flush(tenant: str, now: Optional[float] = None, st: Optional[dict] = None) -> dict:
    """Retry what failed last time, then send the waiting detections if the
    digest window has passed. Call once per tenant per worker cycle, inside
    the tenant lock. Returns {"sent": {channel: ok}, "count": n} for logs."""
    now = time.time() if now is None else now
    out: dict = {"sent": {}, "count": 0}
    if not enabled_env():
        return out
    st = load(tenant) if st is None else st
    if not st["enabled"]:
        if queue_len(tenant, now):
            clear_queue(tenant)
        return out
    state = _state(tenant)
    jobs: dict[str, dict] = {}
    tries: dict[str, int] = {}
    dirty = False
    for name, p in list(state["pending"].items()):
        if name in CHANNELS and channel_on(st, name) and isinstance(p, dict) and p.get("digest"):
            jobs[name], tries[name] = p["digest"], int(p.get("attempts") or 0) + 1
        else:
            state["pending"].pop(name, None)
            dirty = True
    fresh = None
    if queue_len(tenant, now) and now - float(state["last_sent"] or 0) >= st["digest_s"]:
        items, count = _take_queue(tenant, now)
        if items:
            fresh = digest(items, count, st["digest_s"])
            state["last_sent"] = round(now, 3)
            out["count"] = fresh["count"]
            for name in CHANNELS:
                if channel_on(st, name):
                    jobs[name], tries[name] = fresh, 1      # the newest news replaces a stale retry
    if not jobs:
        if dirty or fresh is not None:
            _save_state(tenant, state)      # a quiet cycle writes nothing
        return out
    results = _run(_deliver(tenant, st, jobs))
    for name, err in results.items():
        out["sent"][name] = err is None
        _record(state, name, err, now, tries[name])
        if err is None or isinstance(err, NotConfigured) or tries[name] >= MAX_ATTEMPTS:
            state["pending"].pop(name, None)
        else:
            state["pending"][name] = {"digest": jobs[name], "attempts": tries[name]}
    _save_state(tenant, state)
    return out


# ── test sends (admin plane, task 3) ─────────────────────────────────


def test_allowed(tenant: str, now: Optional[float] = None) -> bool:
    """At most TESTS_PER_MINUTE test sends per tenant per minute."""
    now = time.time() if now is None else now
    r, k = ind._rh(), _key(tenant, f"notify_tests:{int(now // 60)}")
    if r is None:
        with _lock:
            n = (_mem_get(k, now) or 0) + 1
            _mem[k] = (n, now + 120)
    else:
        n = int(r.incr(k))
        r.expire(k, 120)
    return n <= TESTS_PER_MINUTE


def sample_digest() -> dict:
    now = time.time()
    items = [{"kind": "session", "id": "0" * 24, "short": "0000000000", "trigger": "proven",
              "label": LABELS["proven"], "score": 0.9, "why": ["Used the code planted for AI agents in a decoy"],
              "pages": ["/login"], "first": now - 60, "last": now, "declared": False}]
    return digest(items, 1, DEFAULT_DIGEST_S, test=True)


def send_test(tenant: str, channel: str, st: Optional[dict] = None) -> dict:
    """Send one sample message marked Test on one channel, now."""
    if channel not in CHANNELS:
        return {"ok": False, "error": f"channel must be one of {', '.join(CHANNELS)}"}
    st = load(tenant) if st is None else st
    if channel != "webhook" and not channel_on(st, channel):
        return {"ok": False, "error": f"{channel} isn't set up or is turned off"}
    err = _run(_deliver(tenant, st, {channel: sample_digest()}))[channel]
    try:                                # the channel's row shows the test's outcome too
        state = _state(tenant)
        _record(state, channel, err, time.time(), 1)
        _save_state(tenant, state)
    except Exception as exc:            # noqa: BLE001 - the answer below is what matters
        log.warning("test status not saved: %s", type(exc).__name__)
    return {"ok": err is None, "error": str(err) if err else ""}
