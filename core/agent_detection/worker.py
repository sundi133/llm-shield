"""The agent detection worker (spec section 7; rev 8 step R4).

    python -m core.agent_detection.worker          (admin image, CPU, its own process)

Every cycle (SHIELD_AGENT_DETECTION_CYCLE_S, default 30 s), for each tenant
with a site key: take the tenant's lock, read new entries from its beacon
stream after the cursor, fold them into session summaries, rescore the
sessions they touched, and store the results. Off the guard path: it reads
and writes only `agd:` keys.

Keys it writes (spec section 8; rev 8 adds the index and the stream cursor):

  agd:{tenant}:cursor:beacons   last stream id processed
  agd:{tenant}:worker_lock      one worker per tenant per cycle (SET NX, 120 s)
  agd:{tenant}:sess:{shs}       session summary + verdict (JSON, 24 h)
  agd:{tenant}:sessions         sorted set shs -> last seen, trimmed to 24 h
  agd:{tenant}:stats:{yyyymmdd} hash of counters (35 days)
  agd:{tenant}:fleet:{id}       fleet JSON (24 h after it was last seen)
  agd:{tenant}:fleets           sorted set fleet id -> last seen, trimmed to 24 h

Fleets are recomputed every SHIELD_AGENT_DETECTION_FLEET_S (default 120 s)
per tenant over the sessions last seen in the window
(SHIELD_AGENT_DETECTION_FLEET_WINDOW_S, default 6 h, at most 50,000).

Rev 8 reads the stream with a cursor and a per-tenant lock instead of a
consumer group: both Redis clients support XRANGE the same way, and one
tenant's stream is read by one worker at a time either way.

Request summaries (agd-separate-redis spec 10.4, phase 2 task 9) are read by
process_summaries() for tenants with a summaries-on site key, and only once a
consumer is registered (register_summary_consumer; the tagless scorer, tagless
task 3). Until then the worker reads nothing, so it never queries ClickHouse
just to throw the rows away.

  agd:{tenant}:cursor:requests     last summaries stream id handed on
  agd:{tenant}:cursor:requests_ch  "<inserted ms>|<event_id>" of the last ClickHouse row handed on
"""

from __future__ import annotations

import json
import logging
import os
import socket
import time
from typing import Iterable, Optional

from core import agent_detection as _agd
from core.agent_detection import fleets as fleets_mod
from core.agent_detection import history as dlog
from core.agent_detection import indicators as ind
from core.agent_detection import notify
from core.agent_detection import scoring, sitekeys, stream

log = logging.getLogger("shield.agent_detection.worker")

SESSION_TTL_S = 86_400
LOCK_TTL_S = 120
BATCH = 2000
MAX_BATCHES = 10            # per tenant per cycle; the rest waits for the next cycle
STATS_TTL_S = 35 * 86_400
FLEET_TTL_S = 86_400
MAX_WINDOW_SESSIONS = 50_000


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _d(v):
    return v.decode() if isinstance(v, (bytes, bytearray)) else v


def _entry_pairs(raw) -> list[tuple[str, dict]]:
    """XRANGE replies, normalized: redis-py gives [(id, {field: value})],
    Upstash gives [[id, [field, value, ...]]]."""
    out = []
    for item in raw or []:
        sid, fields = _d(item[0]), item[1]
        if isinstance(fields, dict):
            data = {_d(k): _d(v) for k, v in fields.items()}
        else:
            flat = [_d(x) for x in fields]
            data = dict(zip(flat[0::2], flat[1::2]))
        try:
            out.append((sid, json.loads(data.get("b") or "{}")))
        except ValueError:
            out.append((sid, {}))
    return out


class RedisStore:
    def __init__(self, r):
        self.r = r

    def lock(self, tenant: str, owner: str) -> bool:
        return bool(self.r.set(f"agd:{tenant}:worker_lock", owner, nx=True, ex=LOCK_TTL_S))

    def unlock(self, tenant: str, owner: str) -> None:
        if _d(self.r.get(f"agd:{tenant}:worker_lock")) == owner:
            self.r.delete(f"agd:{tenant}:worker_lock")

    def cursor(self, tenant: str) -> Optional[str]:
        return _d(self.r.get(f"agd:{tenant}:cursor:beacons"))

    def set_cursor(self, tenant: str, sid: str) -> None:
        self.r.set(f"agd:{tenant}:cursor:beacons", sid)

    def read(self, tenant: str, after: Optional[str], count: int) -> list[tuple[str, dict]]:
        start = f"({after}" if after else "-"
        return _entry_pairs(self.r.xrange(stream.key(tenant), start, "+", count=count))

    def get_sessions(self, tenant: str, ids: list[str]) -> dict[str, dict]:
        if not ids:
            return {}
        from storage.tenant_store import run_pipeline
        pipe = self.r.pipeline()
        for shs in ids:
            pipe.get(f"agd:{tenant}:sess:{shs}")
        out = {}
        for shs, raw in zip(ids, run_pipeline(pipe)):
            try:
                if raw:
                    out[shs] = json.loads(_d(raw))
            except ValueError:
                pass
        return out

    def put_sessions(self, tenant: str, sessions: dict[str, dict], now: float, stats: dict) -> None:
        from storage.tenant_store import run_pipeline
        pipe = self.r.pipeline()
        for shs, sess in sessions.items():
            pipe.set(f"agd:{tenant}:sess:{shs}", json.dumps(sess, separators=(",", ":")), ex=SESSION_TTL_S)
        if sessions:
            pipe.zadd(f"agd:{tenant}:sessions", {shs: s["last"] or now for shs, s in sessions.items()})
        pipe.zremrangebyscore(f"agd:{tenant}:sessions", 0, now - SESSION_TTL_S)
        day_key = f"agd:{tenant}:stats:{time.strftime('%Y%m%d', time.gmtime(now))}"
        for k, v in stats.items():
            if v:
                pipe.hincrby(day_key, k, v)
        pipe.expire(day_key, STATS_TTL_S)
        run_pipeline(pipe)


    def recent_sessions(self, tenant: str, since: float, limit: int) -> list[dict]:
        ids = self.r.zrangebyscore(f"agd:{tenant}:sessions", since, "+inf")
        ids = [_d(i) for i in (ids or [])][-limit:]
        out = []
        for i in range(0, len(ids), 1000):
            chunk = ids[i:i + 1000]
            out.extend(self.get_sessions(tenant, chunk).values())
        return out

    def save_fleets(self, tenant: str, fleets: list[dict], now: float) -> None:
        from storage.tenant_store import run_pipeline
        pipe = self.r.pipeline()
        for f in fleets:
            pipe.set(f"agd:{tenant}:fleet:{f['id']}", json.dumps(f, separators=(",", ":")), ex=FLEET_TTL_S)
        if fleets:
            pipe.zadd(f"agd:{tenant}:fleets", {f["id"]: f["last_seen"] or now for f in fleets})
        pipe.zremrangebyscore(f"agd:{tenant}:fleets", 0, now - FLEET_TTL_S)
        run_pipeline(pipe)

    def list_fleets(self, tenant: str) -> list[dict]:
        ids = [_d(i) for i in (self.r.zrevrange(f"agd:{tenant}:fleets", 0, 199) or [])]
        if not ids:
            return []
        from storage.tenant_store import run_pipeline
        pipe = self.r.pipeline()
        for i in ids:
            pipe.get(f"agd:{tenant}:fleet:{i}")
        out = []
        for raw in run_pipeline(pipe):
            try:
                if raw:
                    out.append(json.loads(_d(raw)))
            except ValueError:
                pass
        return out


    def recent_ids(self, tenant: str, limit: int) -> list[str]:
        return [_d(i) for i in (self.r.zrevrange(f"agd:{tenant}:sessions", 0, max(0, limit - 1)) or [])]

    def daily_stats(self, tenant: str, days: list[str]) -> dict[str, dict]:
        from storage.tenant_store import run_pipeline
        pipe = self.r.pipeline()
        for d in days:
            pipe.hgetall(f"agd:{tenant}:stats:{d}")
        out = {}
        for d, raw in zip(days, run_pipeline(pipe)):
            if isinstance(raw, list):           # some clients answer HGETALL as a flat list
                raw = dict(zip(raw[0::2], raw[1::2]))
            out[d] = {_d(k): int(_d(v)) for k, v in (raw or {}).items()}
        return out

    def last_entries(self, tenant: str, count: int) -> list[dict]:
        raw = self.r.xrevrange(stream.key(tenant), "+", "-", count=count)
        return [e for _sid, e in _entry_pairs(raw)]


class MemoryStore:
    """No Redis (tests, a laptop): reads the in-memory stream stand-in."""

    def __init__(self):
        self.cursors: dict[str, int] = {}
        self.sessions: dict[str, dict[str, dict]] = {}
        self.index: dict[str, dict[str, float]] = {}
        self.stats: dict[str, dict[str, int]] = {}
        self.fleets: dict[str, dict[str, dict]] = {}

    def lock(self, tenant, owner):
        return True

    def unlock(self, tenant, owner):
        pass

    def cursor(self, tenant):
        c = self.cursors.get(tenant)
        return None if c is None else str(c)

    def set_cursor(self, tenant, sid):
        self.cursors[tenant] = int(sid)

    def read(self, tenant, after, count):
        entries = stream.memory_entries(tenant)
        start = 0 if after is None else int(after) + 1
        return [(str(i), e) for i, e in enumerate(entries[start:start + count], start)]

    def get_sessions(self, tenant, ids):
        have = self.sessions.get(tenant, {})
        return {i: json.loads(json.dumps(have[i])) for i in ids if i in have}

    def put_sessions(self, tenant, sessions, now, stats):
        self.sessions.setdefault(tenant, {}).update(json.loads(json.dumps(sessions)))
        idx = self.index.setdefault(tenant, {})
        idx.update({shs: s["last"] or now for shs, s in sessions.items()})
        for shs in [k for k, v in idx.items() if v < now - SESSION_TTL_S]:
            idx.pop(shs)
        st = self.stats.setdefault(tenant, {})
        for k, v in stats.items():
            st[k] = st.get(k, 0) + v


    def recent_sessions(self, tenant, since, limit):
        idx = self.index.get(tenant, {})
        ids = sorted((k for k, v in idx.items() if v >= since), key=lambda k: idx[k])[-limit:]
        return list(self.get_sessions(tenant, ids).values())

    def save_fleets(self, tenant, fleets, now):
        have = self.fleets.setdefault(tenant, {})
        have.update({f["id"]: json.loads(json.dumps(f)) for f in fleets})
        for fid in [k for k, f in have.items() if f["last_seen"] < now - FLEET_TTL_S]:
            have.pop(fid)

    def list_fleets(self, tenant):
        return sorted(self.fleets.get(tenant, {}).values(), key=lambda f: -f["last_seen"])

    def recent_ids(self, tenant, limit):
        idx = self.index.get(tenant, {})
        return sorted(idx, key=lambda k: -idx[k])[:limit]

    def daily_stats(self, tenant, days):
        """The memory store keeps one running total; it is reported as today's."""
        today = time.strftime("%Y%m%d", time.gmtime())
        return {d: (dict(self.stats.get(tenant, {})) if d == today else {}) for d in days}

    def last_entries(self, tenant, count):
        return list(reversed(stream.memory_entries(tenant)[-count:]))


_last_fleet_run: dict[str, float] = {}


def _webhook(tenant: str, event: str, payload: dict) -> None:
    """Fires only when some indicator type is enforced and nothing is paused
    (spec 5.5: monitor mode sends nothing out)."""
    st = ind.settings(tenant)
    if st["paused"] or "enforce" not in st["modes"].values():
        return
    try:
        import asyncio
        from core.webhook_dispatcher import dispatch_event
        asyncio.run(dispatch_event(tenant, event, payload))
    except Exception as exc:            # noqa: BLE001 - delivery is best effort; the feed is the source of truth
        log.warning("webhook %s not sent: %s", event, type(exc).__name__)


def proven(verdict: Optional[dict]) -> bool:
    """Proof (spec agent-detection-proof-enforcement): a planted decoy code or
    key (A12 at 1.0) or a hidden trap code (A5 at 1.0; the assistive placement
    never reaches 1.0). A high score from behaviour alone is not proof."""
    sig = (verdict or {}).get("signals") or {}
    return sig.get("A12", 0) >= 1.0 or sig.get("A5", 0) >= 1.0


def _typed(s: dict) -> bool:
    """A person who really typed: human-like with trusted key presses."""
    if (s.get("verdict") or {}).get("band") != "human_like" or not isinstance(s.get("views"), dict):
        return False
    try:
        c = scoring.interaction(s)
    except Exception:                   # noqa: BLE001 - an older stored shape: not evidence of a person
        return False
    keys = c["trusted_keys"] if c.get("trusted_keys") is not None else c.get("keys")
    return bool(keys)


def publish_proof_ips(tenant: str, changed: dict[str, dict], st: dict, now: float) -> int:
    """ip indicators for proven sessions whose address the collector kept.
    An address is skipped when a person who really typed was seen on its
    network within the ip lifetime (shared NAT, an office, a carrier)."""
    if st["modes"]["ip"] == "off":
        return 0
    mark = [n for s in changed.values() if _typed(s) for n in s.get("nets") or []]
    ind.mark_human_nets(tenant, mark, now)          # before the check: same batch counts
    candidates = ind.proven_sessions(tenant, now) & set(changed)
    new_total, since = 0, now - st["ip_lifetime_s"]
    for shs in sorted(candidates):
        s = changed[shs]
        if scoring.exempt(s.get("verdict")):
            continue
        proof = ind.proof_ips(tenant, shs, now)
        if not proof:
            continue
        nets = proof.get("nets") or {}
        items, skipped = [], 0
        for ip in proof.get("ips") or []:
            if ind.human_on_net(tenant, nets.get(ip, ""), since):
                skipped += 1
                continue
            items.append({"type": "ip", "value": ip, "reason": f"proof: {proof.get('why')} (session {shs[:10]})"})
        if skipped:
            ind.log_event(tenant, "ip_skipped_shared", session=shs, skipped=skipped)
        new = ind.publish(tenant, items, now) if items else 0
        if not new:
            continue
        new_total += new
        ind.log_event(tenant, "ip_published", session=shs, why=proof.get("why"), source=proof.get("src"),
                      count=new, action=ind.action_for(st, "clear_agent"))
        _announce(tenant, shs, s, proof, [i["value"] for i in items], st, now)
    if new_total:
        ind.trim_ip(tenant, now=now)
    return new_total


def _announce(tenant: str, shs: str, s: dict, proof: dict, ips: list, st: dict, now: float) -> None:
    """`agent_detection.indicator`: a proven agent's address was published.
    Sent (webhooks and SIEM) only when ip is enforced. The addresses are in it
    only with the tenant's events_include_ip setting (off by default): a SIEM
    keeps them for its own retention, not Shield's ip lifetime."""
    if st["modes"]["ip"] != "enforce":
        return
    v = s.get("verdict") or {}
    payload = {"session": shs, "verdict": "clear_agent", "score": v.get("score"),
               "action": ind.action_for(st, "clear_agent"), "why": proof.get("why"),
               "address_source": proof.get("src"), "indicator_types": ["ip"], "ip_count": len(ips),
               "expires": round(now + st["ip_lifetime_s"]), "reasons": (v.get("reasons") or [])[:5],
               "feed": "/v1/agent-detection/indicators"}
    if st.get("events_include_ip"):
        payload["ips"] = list(ips)
    _webhook(tenant, "agent_detection.indicator", payload)


def publish_sessions(tenant: str, changed: dict[str, dict], sigs: dict, now: float) -> int:
    """Clear agents, and any session on an active fleet's rare device or client
    (a fresh sandbox from the same image, matched on its first beacon); Needs
    review sessions with the grey action when the tenant publishes them; and
    the addresses of proven sessions (publish_proof_ips)."""
    st = ind.settings(tenant)
    publish_proof_ips(tenant, changed, st, now)
    items = []
    for shs, s in changed.items():
        if s.get("pseudo") and not s.get("loads"):
            continue                    # no tag cookie behind it: nothing an edge could match
        v = s.get("verdict") or {}
        if scoring.exempt(v):
            continue                    # verified agents are the edge's call (know-your-agent task 2)
        if v.get("band") == "clear_agent":
            items.append({"type": "shs", "value": shs, "reason": f"clear agent (score {v.get('score')})"})
            continue
        fid = sigs.get("devices", {}).get(scoring.device_of(s) or "")
        how = "device"
        if not fid:
            fid = next((sigs.get("clients", {}).get(c) for c in s.get("clients") or []
                        if sigs.get("clients", {}).get(c)), None)
            how = "browser signature"
        if fid:
            items.append({"type": "shs", "value": shs, "fleet_id": fid,
                          "reason": f"new session on the {how} of fleet {fid}"})
        elif v.get("band") == "grey" and st["publish_grey"]:
            items.append({"type": "shs", "value": shs, "verdict": "grey",
                          "reason": f"needs review (score {v.get('score')})"})
    return ind.publish(tenant, items, now)


def recompute_fleets(store, tenant: str, now: Optional[float] = None,
                     notify_st: Optional[dict] = None) -> list[dict]:
    now = time.time() if now is None else now
    window = _env_float("SHIELD_AGENT_DETECTION_FLEET_WINDOW_S", 6 * 3600)
    sessions = store.recent_sessions(tenant, now - window, MAX_WINDOW_SESSIONS)
    # Declared agents: every user of one agent product would look like one controller.
    sessions = [s for s in sessions if not scoring.exempt(s.get("verdict"))]
    found = fleets_mod.find_fleets(sessions)
    store.save_fleets(tenant, found, now)

    # Indicators for active fleets, renewed every recompute while the fleet
    # keeps going; they lapse on their own once it stops (spec 5.2).
    lifetime = ind.settings(tenant)["lifetime_s"]
    live = [f for f in found if f["last_seen"] >= now - lifetime]
    items, sigs = [], {"devices": {}, "clients": {}}
    # Proven sessions (any ip mode): their exact browser signature, only when
    # it is rare among this tenant's people, renewed while the session is active.
    prev = fleets_mod.Prevalence(sessions)
    for s in sessions:
        v = s.get("verdict") or {}
        if scoring.exempt(v) or not proven(v) or (s.get("last") or 0) < now - lifetime:
            continue
        for c in s.get("clients") or []:
            value = (s.get("client_strings") or {}).get(c)
            if value and prev.rare_client(c):
                items.append({"type": "client", "value": value, "prevalence": round(prev.share("client", c), 5),
                              "reason": f"browser signature of proven session {s['shs'][:10]}"})
    for f in live:
        items += [{"type": "shs", "value": m, "fleet_id": f["id"], "reason": f"member of fleet {f['id']}"}
                  for m in f["members"]]
        for c in f["clients"]:
            if c["rare"]:
                sigs["clients"][c["hash"]] = f["id"]
                if c.get("value"):
                    items.append({"type": "client", "value": c["value"], "fleet_id": f["id"],
                                  "prevalence": c["share"], "reason": f"browser signature of fleet {f['id']}"})
        for d in f["devices"]:
            if d["rare"]:
                sigs["devices"][d["hash"]] = f["id"]
    ind.publish(tenant, items, now)
    ind.set_json(tenant, "fleet_sigs", sigs)

    before = set(ind.get_json(tenant, "fleets_published", []))
    now_ids = {f["id"] for f in live}
    ind.set_json(tenant, "fleets_published", sorted(now_ids))
    for f in live:
        if f["id"] in before:
            continue
        ind.log_event(tenant, "fleet_published", fleet_id=f["id"], size=f["size"])
        values = [{"type": "shs", "value": m} for m in f["members"][:500]] + \
                 [{"type": "client", "value": c["value"]} for c in f["clients"] if c["rare"] and c.get("value")]
        _webhook(tenant, "agent_fleet.indicators", {
            "fleet_id": f["id"], "size": f["size"], "networks": f["networks"], "traits": f["traits"],
            "first_seen": f["first_seen"], "last_seen": f["last_seen"], "pages": f.get("pages", {}),
            "indicators": values, "feed": "/v1/agent-detection/indicators"})
    for fid in sorted(before - now_ids):
        ind.log_event(tenant, "fleet_ended", fleet_id=fid)
        _webhook(tenant, "agent_fleet.ended", {"fleet_id": fid})
    if notify_st:
        for f in live:                  # active fleets only; once per fleet per day
            _notify(lambda: notify.consider_fleet(tenant, notify_st, f, now))
    return found


def _notify_settings(tenant: str) -> Optional[dict]:
    """The tenant's notification settings when it has them on, else None, so
    a tenant without notifications costs one read per cycle and nothing more."""
    if not notify.enabled_env():
        return None
    try:
        st = notify.load(tenant)
    except Exception as exc:            # noqa: BLE001 - notifications never stop scoring
        log.warning("notify settings for %s not read: %s", tenant, type(exc).__name__)
        return None
    return st if st["enabled"] else None


def _notify(fn):
    """Run one notifier step; a failure is logged and never stops the cycle."""
    try:
        return fn()
    except Exception as exc:            # noqa: BLE001 - notifications are best effort
        log.warning("notify step failed: %s", type(exc).__name__)
        return None


def owner_links(shs: str, entries: list[dict]) -> list[tuple[str, str]]:
    """(owner shs, kind) for each code in these entries that was issued only to
    another session (spec agd-one-controller-return-alerts, A): a decoy code or
    key, a breadcrumb (T7) or a hidden-trap code. Cookie reuse is not a code."""
    out = []
    for e in entries:
        if e.get("kind") == "decoy":
            d = e.get("decoy") or {}
            o = d.get("code_from")
            if isinstance(o, str) and len(o) == 24 and o != shs:
                out.append((o, "crumb" if d.get("decoy") == "T7" else "decoy"))
        for h in (e.get("traps") or {}).get("hit") or []:
            o = h.get("code_from") if isinstance(h, dict) else None
            if isinstance(o, str) and len(o) == 24 and o != shs:
                out.append((o, "trap"))
    return out


def _apply_owner_links(store, tenant: str, by_shs: dict, sessions: dict, changed: dict,
                       befores: dict, newly: dict, marks: Optional[dict] = None) -> None:
    """Give the session a code was issued to the same verdict as the one that
    used it. The owner is read from the store (it may be in an older batch);
    a missing or expired owner is skipped."""
    links = [(o, user, kind) for user, entries in by_shs.items() for o, kind in owner_links(user, entries)]
    if not links:
        return
    missing = sorted({o for o, _, _ in links if o not in changed})
    stored = store.get_sessions(tenant, missing) if missing else {}
    for o, user, kind in links:
        sess = changed.get(o) or stored.get(o)
        if not sess:
            continue
        befores.setdefault(o, (sess.get("verdict") or {}).get("band"))
        if marks is not None:            # detection log: what the owner looked like before
            marks.setdefault(o, dlog.session_mark(sess))
        if not scoring.add_link(sess, user, kind):
            continue                     # already linked: its stored verdict already counts it
        had = (sess.get("verdict") or {}).get("band") if o in changed else befores[o]
        sess["verdict"] = scoring.score(sess)
        changed[o] = sessions[o] = sess
        band, before = sess["verdict"]["band"], befores[o]
        if had != band:                  # keep "entered a band this batch" counts right
            if had != before and had in newly:
                newly[had] -= 1
            if band != before and band in newly:
                newly[band] += 1


def log_sessions(store, tenant: str, changed: dict, marks: dict, befores: dict, by_shs: dict) -> int:
    """Append a detection-log row (history spec 3.2) for each session this batch
    changed in a way worth keeping. Never raises: the beacon cycle carries on."""
    try:
        due = [shs for shs, sess in changed.items() if dlog.should_write(marks.get(shs, dlog.session_mark(None)),
                                                                          dlog.session_mark(sess))]
        if not due:
            return 0
        try:
            fleet_of = {m: f["id"] for f in store.list_fleets(tenant) for m in f.get("members", [])}
        except Exception:               # noqa: BLE001 - a row without its fleet is still worth writing
            fleet_of = {}
        n = 0
        for shs in due:
            site_key = next((e.get("site_key") for e in by_shs.get(shs, ()) if e.get("site_key")), "")
            row = dlog.session_row(tenant, changed[shs], site_key=str(site_key or "")[:64],
                                   band_before=befores.get(shs), fleet_id=fleet_of.get(shs, ""))
            n += 1 if dlog.write(row) else 0
        return n
    except Exception as exc:            # noqa: BLE001
        log.warning("detection log failed for %s: %s", tenant, type(exc).__name__)
        return 0


def process_tenant(store, tenant: str, now: Optional[float] = None, owner: str = "") -> dict:
    """One cycle for one tenant. Returns counters (for logs and tests)."""
    now = time.time() if now is None else now
    owner = owner or f"{socket.gethostname()}:{os.getpid()}"
    done = {"entries": 0, "sessions": 0, "clear_agent": 0, "grey": 0, "skipped": 0, "fleets": None,
            "notified": 0, "logged": 0}
    log_on = dlog.enabled()
    if not store.lock(tenant, owner):
        done["skipped"] = 1
        return done
    try:
        sigs = ind.get_json(tenant, "fleet_sigs", {})
        nst = _notify_settings(tenant)
        for _ in range(MAX_BATCHES):
            batch = store.read(tenant, store.cursor(tenant), BATCH)
            if not batch:
                break
            by_shs: dict[str, list[dict]] = {}
            for _sid, e in batch:
                shs = e.get("shs")
                if isinstance(shs, str) and len(shs) == 24:
                    by_shs.setdefault(shs, []).append(e)
            sessions = store.get_sessions(tenant, list(by_shs))
            changed: dict[str, dict] = {}
            newly = {"clear_agent": 0, "grey": 0}       # sessions that entered a band this batch
            befores: dict[str, Optional[str]] = {}
            marks: Optional[dict] = {} if log_on else None     # detection log: state before this batch
            quiet: dict[str, tuple[float, float]] = {}     # shs -> (last before the batch, first new)
            for shs, entries in by_shs.items():
                if marks is not None:
                    marks[shs] = dlog.session_mark(sessions.get(shs))
                sess = sessions.get(shs) or scoring.new_session(shs)
                stamps = [float((e.get("req") or {}).get("ts") or 0) for e in entries]
                quiet[shs] = (float(sess.get("last") or 0), min((t for t in stamps if t), default=0.0))
                for e in entries:
                    scoring.add(sess, e)
                before = (sess.get("verdict") or {}).get("band")
                befores[shs] = before
                sess["verdict"] = scoring.score(sess)
                changed[shs] = sess
                band = sess["verdict"]["band"]
                if band != before and band in newly:
                    newly[band] += 1
            _apply_owner_links(store, tenant, by_shs, sessions, changed, befores, newly, marks)
            stats = {"beacons": len(batch), "sessions_scored": len(changed), **newly}
            store.put_sessions(tenant, changed, now, stats)
            if marks is not None:
                done["logged"] += log_sessions(store, tenant, changed, marks, befores, by_shs)
            publish_sessions(tenant, changed, sigs, now)
            if nst:
                for shs, sess in changed.items():
                    bl, fn = quiet.get(shs, (0.0, 0.0))
                    if _notify(lambda: notify.consider(tenant, nst, sess, befores.get(shs), now, bl, fn)):
                        done["notified"] += 1
            store.set_cursor(tenant, batch[-1][0])     # only after the sessions are saved
            done["entries"] += len(batch)
            done["sessions"] += len(changed)
            for band, n in newly.items():
                done[band] += n
            if len(batch) < BATCH:
                break
        if _summary_consumers and _summaries_on(tenant) and _tagless_on(tenant):
            try:
                done["summaries"] = process_summaries(tenant, now, getattr(store, "r", None))
            except Exception as exc:    # noqa: BLE001 - summaries never stop the beacon cycle
                log.warning("summaries cycle failed for %s: %s", tenant, type(exc).__name__)
                done["summaries"] = {"error": type(exc).__name__}
        every = _env_float("SHIELD_AGENT_DETECTION_FLEET_S", 120)
        if now - _last_fleet_run.get(tenant, 0.0) >= every:
            _last_fleet_run[tenant] = now
            done["fleets"] = len(recompute_fleets(store, tenant, now, nst))
        if nst:
            _notify(lambda: notify.flush(tenant, now, nst))
    finally:
        store.unlock(tenant, owner)
    return done


# ── request summaries (agd-separate-redis spec 10.4) ─────────────────────

_summary_consumers: list = []
# tenant -> [req_in value, monotonic-free wall time it was first seen, settled]
_req_in_seen: dict[str, list] = {}


def register_summary_consumer(fn) -> None:
    """fn(tenant, records) folds a batch of request summaries (common shape,
    summaries.RECORD_KEYS). Raising keeps the cursor where it was."""
    if fn not in _summary_consumers:
        _summary_consumers.append(fn)


def _hand_on(tenant: str, records: list[dict]) -> None:
    for fn in list(_summary_consumers):
        fn(tenant, records)


def _cursor_get(r, name: str) -> Optional[str]:
    return _d(r.get(name)) if r is not None else _MEM_CURSORS.get(name)


def _cursor_set(r, name: str, value: Optional[str]) -> None:
    if value is None:
        return
    if r is None:
        _MEM_CURSORS[name] = value
    else:
        r.set(name, value)


_MEM_CURSORS: dict[str, str] = {}


def _req_in(r, tenant: str, now: float) -> Optional[str]:
    if r is None:
        return None
    return _d(r.hget(f"agd:{tenant}:stats:{time.strftime('%Y%m%d', time.gmtime(now))}", "req_in"))


def _idle(r, tenant: str, now: float) -> tuple[bool, Optional[str]]:
    """True when today's req_in has not moved and a full read that began more
    than the read lag after it last moved already ran. Rows inserted just
    before a read are held back by the lag, so 'unchanged since the last
    cycle' alone would leave them unread until the tenant's next traffic."""
    try:
        v = _req_in(r, tenant, now)
    except Exception as exc:            # noqa: BLE001 - unknown: read, never skip
        log.warning("summary counter not read for %s: %s", tenant, type(exc).__name__)
        return False, None
    seen = _req_in_seen.get(tenant)
    if seen is None or seen[0] != v:
        _req_in_seen[tenant] = [v, now, False]
        return False, v
    return bool(seen[2]), v


def _settle(tenant: str, v: Optional[str], read_started: float, capped: bool) -> None:
    from core.agent_detection import summaries
    seen = _req_in_seen.get(tenant)
    if seen is None or seen[0] != v or capped:
        return
    if read_started - seen[1] > summaries.read_lag_s() + 1:     # + the sink's flush
        seen[2] = True


def process_summaries(tenant: str, now: Optional[float] = None, r=None) -> dict:
    """One cycle of request summaries for one tenant (spec 10.4):
    1. drain the Redis stream after cursor:requests (entries from before a
       switch to ClickHouse, or from a collector whose ClickHouse config is
       broken and fell back to Redis);
    2. in clickhouse mode, unless the tenant is idle, read ClickHouse after
       cursor:requests_ch;
    3. move each cursor only after its records were handed on.
    A ClickHouse error leaves its cursor where it was; the tenant retries next
    cycle. Called under the tenant's worker lock."""
    from core.agent_detection import hot_store, summaries
    from storage.clickhouse_sink import TelemetryStoreUnavailable
    now = time.time() if now is None else now
    r = hot_store.hot() if r is None else r
    done = {"stream": 0, "clickhouse": 0, "idle": 0, "error": ""}
    cap = summaries.read_max()
    key_s, key_c = f"agd:{tenant}:cursor:requests", f"agd:{tenant}:cursor:requests_ch"

    cur = _cursor_get(r, key_s)
    recs, nxt = summaries.read_since(tenant, cur, source="redis", r=r, limit=cap, now=now)
    if recs:
        _hand_on(tenant, recs)
        done["stream"] = len(recs)
    if nxt != cur:
        _cursor_set(r, key_s, nxt)

    if summaries.store() != "clickhouse":
        return done
    idle, v = _idle(r, tenant, now)
    if idle:
        done["idle"] = 1
        return done
    left = max(1, cap - done["stream"])
    started = time.time()
    try:
        cur = _cursor_get(r, key_c)
        recs, nxt = summaries.read_since(tenant, cur, source="clickhouse", limit=left, now=now)
    except TelemetryStoreUnavailable as exc:
        log.warning("summaries not read for %s: ClickHouse unavailable (%s)", tenant, str(exc)[:120])
        done["error"] = "clickhouse_unavailable"
        return done
    if recs:
        _hand_on(tenant, recs)
        done["clickhouse"] = len(recs)
    if nxt != cur:
        _cursor_set(r, key_c, nxt)
    _settle(tenant, v, started, capped=len(recs) >= left)
    return done


def register_tagless_scoring() -> bool:
    """Tagless task 3: score raw clients from request summaries. Off with
    SHIELD_AGD_TAGLESS=off or SHIELD_AGD_TAGLESS_SCORING=off."""
    from core.agent_detection import summaries, tagless_score
    if not (summaries.enabled() and tagless_score.enabled()):
        log.info("tagless scoring off")
        return False
    register_summary_consumer(tagless_score.consume)
    return True


def _summaries_on(tenant: str) -> bool:
    return any(k.get("summaries") for k in sitekeys.list_for(tenant))


def _tagless_on(tenant: str) -> bool:
    """The tenant turned tagless detection on (the collector keeps nothing otherwise)."""
    from core.agent_detection import tagless
    try:
        return bool((tagless.load(tenant) or {}).get("enabled"))
    except Exception:                   # noqa: BLE001 - unknown: skip this cycle
        return False


_MEMORY = None


def store_for_env():
    """Redis when configured; otherwise ONE in-memory store per process, so a
    single-process setup (a laptop, tests) reads what its worker wrote."""
    global _MEMORY
    from core.agent_detection import hot_store
    r = hot_store.hot()                 # sessions, fleets, stats, streams: hot (spec 3.1)
    if r is not None:
        return RedisStore(r)
    if _MEMORY is None:
        _MEMORY = MemoryStore()
    return _MEMORY


def _reset_memory_for_tests() -> None:
    global _MEMORY
    _MEMORY = None
    _last_fleet_run.clear()
    _summary_consumers.clear()
    _req_in_seen.clear()
    _MEM_CURSORS.clear()


def run_cycle(store, tenants: Optional[Iterable[str]] = None, now: Optional[float] = None) -> dict:
    from core.agent_detection import summaries
    summaries.report_mode("worker", getattr(store, "r", None), now)
    out = {}
    for tenant in (sitekeys.tag_tenants() if tenants is None else tenants):
        try:
            out[tenant] = process_tenant(store, tenant, now)
        except Exception as exc:        # noqa: BLE001 - one tenant's failure never stops the others
            log.warning("tenant %s cycle failed: %s", tenant, type(exc).__name__)
            out[tenant] = {"error": type(exc).__name__}
    return out


def _refresh_operators() -> None:
    """Know Your Agent task 1: fetch operator key directories, one replica
    per interval, in the background. Never delays or fails a cycle."""
    from core import kya
    if not kya.enabled():
        return
    try:
        from core.kya import registry
        registry.maybe_refresh()
    except Exception as exc:            # noqa: BLE001 - keys stay as they were
        log.warning("operator refresh not started: %s", type(exc).__name__)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    cycle = float(os.environ.get("SHIELD_AGENT_DETECTION_CYCLE_S", "30") or 30)
    store = store_for_env()
    if isinstance(store, MemoryStore):
        log.warning("no Redis configured: the worker sees only this process's memory")
    register_tagless_scoring()
    while True:
        if _agd.enabled():
            _refresh_operators()
            started = time.time()
            res = run_cycle(store)
            busy = {t: r for t, r in res.items() if r.get("entries") or r.get("error")}
            if busy:
                log.info("cycle %.1fs %s", time.time() - started, busy)
        time.sleep(cycle)


if __name__ == "__main__":
    main()
