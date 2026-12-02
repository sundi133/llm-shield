"""The AI inventory: one entry per AI app, agent, MCP server or AI service.

Spec: docs/specs/ai-discovery.md, sections 3.2 and 4. Sources add sightings;
nothing here decides governance from what a source says (governed.py does,
from Shield's own evidence).

  discovery:{tenant}                    HASH entry_id -> JSON entry (at most 5,000)
  discovery_seen:{tenant}:{entry_id}    HASH "{type}:{id}" -> last seen (1,000 subjects; 90 days)
  discovery_pending:{tenant}            HASH domain -> {subjects, sources}: uncatalogued
                                        domains waiting for a second sighting
  discovery_events:{tenant}             LIST newest first (500)
  discovery_running:{tenant}:{entry_id} HASH "{type}:{id}" -> last seen running
  discovery_pairs:{tenant}:{entry_id}   HASH "{user}@{device}" -> last seen running (1,000; 90 days)
  discovery_device:{tenant}:{sha16(device)}
                                        HASH entry_id -> last seen or running on that device
  discovery_device_index:{tenant}       "1" once the device index backfill ran

The pairs and the device index: docs/specs/discovery-user-on-device.md.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import Any, Optional

from core.discovery import catalog as cat
from core.discovery import governed as gov
from core.discovery import graph

ENTRIES_MAX = 5_000
SUBJECTS_MAX = 1_000
EVENTS_MAX = 500
SEEN_TTL_S = 90 * 86400
OBS_MAX = 1_000
SOURCES = ("shield", "device_agent", "proxy", "dns_log", "repo_scan", "idp", "custom")
SUBJECT_TYPES = ("device", "user", "service", "repo")
STATUSES = ("unreviewed", "sanctioned", "unsanctioned", "ignored")
OBS_KINDS = ("domain", "app", "extension", "binary", "port", "package", "mcp_server", "agent", "catalog",
             "process")
#: A `process` observation: a catalog tool seen running today
#: (docs/specs/discovery-running-mcp-graph-posture.md, task 1).
RUNNING_WINDOW_S = 86400
RUNNING_USERS_MAX = 10
_FIELD = {"app": "app_ids", "extension": "ide_extensions", "binary": "binaries",
          "port": "listen_ports", "package": "packages"}
_OBS_KEY = {"app": "app_id", "extension": "extension", "binary": "binary", "port": "port",
            "package": "package"}

#: Shield agent keys (what the kits' hooks send as X-Agent-Key) that are a
#: catalog coding agent. Their hook traffic and the laptop's find are one tool:
#: one entry, governed by the hook traffic (docs/specs/device-agent-053-windows.md, fix 12).
AGENT_LINKS = {"claude-code": "claude-code", "codex": "codex"}

_shield_sync: dict[str, float] = {}
_sync_lock = threading.Lock()


class InventoryError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── storage ───────────────────────────────────────────────────────────


def _r():
    from storage.tenant_store import _get_redis
    return _get_redis()


def _fb():
    from storage.tenant_store import _fallback_store
    return _fallback_store


def _hgetall(key: str) -> dict:
    r = _r()
    raw = r.hgetall(key) if r else dict(_fb().get(key) or {})
    out = {}
    for k, v in (raw or {}).items():
        k = k.decode() if isinstance(k, bytes) else k
        v = v.decode() if isinstance(v, bytes) else v
        out[k] = v
    return out


def _hget(key: str, field: str):
    r = _r()
    v = r.hget(key, field) if r else (_fb().get(key) or {}).get(field)
    return v.decode() if isinstance(v, bytes) else v


def _hset(key: str, field: str, value, ttl: Optional[int] = None) -> None:
    r = _r()
    if r:
        r.hset(key, field, value)
        if ttl:
            r.expire(key, ttl)
    else:
        _fb().setdefault(key, {})[field] = value


def _hdel(key: str, field: str) -> None:
    r = _r()
    if r:
        r.hdel(key, field)
    else:
        (_fb().get(key) or {}).pop(field, None)


def _hlen(key: str) -> int:
    r = _r()
    return int(r.hlen(key)) if r else len(_fb().get(key) or {})


def _key(t: str) -> str:
    return f"discovery:{t}"


def _seen_key(t: str, eid: str) -> str:
    return f"discovery_seen:{t}:{eid}"


def _running_key(t: str, eid: str) -> str:
    return f"discovery_running:{t}:{eid}"


def _pairs_key(t: str, eid: str) -> str:
    return f"discovery_pairs:{t}:{eid}"


def _device_key(t: str, device: str) -> str:
    # Hashed so an odd hostname cannot shape the key.
    return f"discovery_device:{t}:{hashlib.sha256(device.encode()).hexdigest()[:16]}"


def _device_marker(t: str) -> str:
    return f"discovery_device_index:{t}"


def _set_newer(key: str, field: str, at: int, cap: int) -> None:
    """Keep the newest timestamp for a field; refuse new fields past the cap."""
    prev = _hget(key, field)
    if prev is None and _hlen(key) >= cap:
        return
    try:
        newer = prev is None or int(prev) < at
    except (TypeError, ValueError):
        newer = True
    if newer:
        _hset(key, field, at, ttl=SEEN_TTL_S)


def get(tenant_id: str, entry_id: str) -> Optional[dict]:
    raw = _hget(_key(tenant_id), entry_id)
    return json.loads(raw) if raw else None


def _put(tenant_id: str, entry: dict) -> None:
    _hset(_key(tenant_id), entry["id"], json.dumps(entry))


def all_entries(tenant_id: str) -> list[dict]:
    out = []
    for v in _hgetall(_key(tenant_id)).values():
        try:
            out.append(json.loads(v))
        except ValueError:
            continue
    return out


def _event(tenant_id: str, ev: dict) -> None:
    key = f"discovery_events:{tenant_id}"
    r = _r()
    if r:
        r.lpush(key, json.dumps(ev))
        r.ltrim(key, 0, EVENTS_MAX - 1)
    else:
        lst = _fb().setdefault(key, [])
        lst.insert(0, json.dumps(ev))
        del lst[EVENTS_MAX:]


def events(tenant_id: str, limit: int = 50) -> list[dict]:
    key = f"discovery_events:{tenant_id}"
    r = _r()
    raw = r.lrange(key, 0, limit - 1) if r else list(_fb().get(key) or [])[:limit]
    return [json.loads(x.decode() if isinstance(x, bytes) else x) for x in raw]


def subjects(tenant_id: str, entry_id: str) -> dict:
    """{"{type}:{id}": last_seen} within 90 days."""
    since = int(time.time()) - SEEN_TTL_S
    out = {}
    for k, v in _hgetall(_seen_key(tenant_id, entry_id)).items():
        try:
            if int(v) >= since:
                out[k] = int(v)
        except (TypeError, ValueError):
            continue
    return out


def running_subjects(tenant_id: str, entry_id: str) -> dict:
    """{"{type}:{id}": last seen running} within 90 days."""
    since = int(time.time()) - SEEN_TTL_S
    out = {}
    for k, v in _hgetall(_running_key(tenant_id, entry_id)).items():
        try:
            if int(v) >= since:
                out[k] = int(v)
        except (TypeError, ValueError):
            continue
    return out


def pairs(tenant_id: str, entry_id: str) -> list[dict]:
    """[{user, device, last_running}] within 90 days, newest first: which user
    ran this on which device."""
    since = int(time.time()) - SEEN_TTL_S
    out = []
    for k, v in _hgetall(_pairs_key(tenant_id, entry_id)).items():
        user, sep, device = k.rpartition("@")
        try:
            at = int(v)
        except (TypeError, ValueError):
            continue
        if sep and user and device and at >= since:
            out.append({"user": user, "device": device, "last_running": at})
    out.sort(key=lambda p: (-p["last_running"], p["device"], p["user"]))
    return out


def device_entries(tenant_id: str, device: str) -> dict:
    """{entry_id: last seen or running on this device} within 90 days."""
    _backfill_device_index(tenant_id)
    since = int(time.time()) - SEEN_TTL_S
    out = {}
    for k, v in _hgetall(_device_key(tenant_id, device)).items():
        try:
            if int(v) >= since:
                out[k] = int(v)
        except (TypeError, ValueError):
            continue
    return out


_BACKFILL_CHUNK = 200


def _as_dict(raw) -> dict:
    """An HGETALL result from either Redis client: a dict, or a flat list."""
    if isinstance(raw, dict):
        items = raw.items()
    elif isinstance(raw, (list, tuple)):
        items = zip(raw[0::2], raw[1::2])
    else:
        return {}
    return {(k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
            for k, v in items}


def _backfill_device_index(tenant_id: str) -> None:
    """Once per tenant: build every device's index from the per-entry seen and
    running hashes written before the index existed. Pipelined in chunks so it
    costs a few round trips on either Redis client. The marker is set only
    after it finishes, so an interrupted run repeats (the writes are idempotent)."""
    marker = _device_marker(tenant_id)
    r = _r()
    if (r.get(marker) if r else _fb().get(marker)) is not None:
        return
    since = int(time.time()) - SEEN_TTL_S
    eids = list(_hgetall(_key(tenant_id)).keys())
    found: dict[str, dict[str, int]] = {}

    def take(eid: str, hashed: dict) -> None:
        for k, v in hashed.items():
            if not k.startswith("device:"):
                continue
            try:
                at = int(v)
            except (TypeError, ValueError):
                continue
            if at >= since:
                dev = found.setdefault(k[len("device:"):], {})
                dev[eid] = max(dev.get(eid, 0), at)

    if r:
        from storage.tenant_store import run_pipeline
        for i in range(0, len(eids), _BACKFILL_CHUNK):
            chunk = eids[i:i + _BACKFILL_CHUNK]
            pipe = r.pipeline()
            for eid in chunk:
                pipe.hgetall(_seen_key(tenant_id, eid))
                pipe.hgetall(_running_key(tenant_id, eid))
            res = run_pipeline(pipe)
            for j, eid in enumerate(chunk):
                take(eid, _as_dict(res[2 * j]))
                take(eid, _as_dict(res[2 * j + 1]))
        writes = [(_device_key(tenant_id, d), eid, at) for d, m in found.items() for eid, at in m.items()]
        for i in range(0, len(writes), 500):
            pipe = r.pipeline()
            keys = set()
            for key, eid, at in writes[i:i + 500]:
                pipe.hset(key, eid, at)
                keys.add(key)
            for key in keys:
                pipe.expire(key, SEEN_TTL_S)
            run_pipeline(pipe)
        r.set(marker, "1")
    else:
        for eid in eids:
            take(eid, _hgetall(_seen_key(tenant_id, eid)))
            take(eid, _hgetall(_running_key(tenant_id, eid)))
        for d, m in found.items():
            for eid, at in m.items():
                _set_newer(_device_key(tenant_id, d), eid, at, ENTRIES_MAX)
        _fb()[marker] = "1"


#: How many device names an entry carries for the list's Where column.
DEVICES_SHOWN = 3


def _recent_devices(seen: dict) -> list[str]:
    """The most recently seen device names among an entry's subjects."""
    devs = sorted(((at, s[len("device:"):]) for s, at in seen.items() if s.startswith("device:")),
                  key=lambda x: (-x[0], x[1]))
    return [d for _, d in devs[:DEVICES_SHOWN]]


def _running_counts(tenant_id: str, entry_id: str, now: int) -> dict:
    counts = {"device": 0, "user": 0}
    for s, at in running_subjects(tenant_id, entry_id).items():
        t = s.split(":", 1)[0]
        if at >= now - RUNNING_WINDOW_S and t in counts:
            counts[t] += 1
    return counts


# ── observations ──────────────────────────────────────────────────────


def _subject(raw: Any, hash_users: bool, tenant_id: str) -> Optional[str]:
    if not isinstance(raw, dict):
        return None
    t, i = raw.get("type"), str(raw.get("id") or "").strip()[:200]
    if t not in SUBJECT_TYPES or not i:
        return None
    if t == "user" and hash_users:
        i = "h:" + hashlib.sha256(f"{tenant_id}|{i}".encode()).hexdigest()[:16]
    return f"{t}:{i}"


def _mcp_id(mcp: dict) -> str:
    basis = mcp.get("host") or f"{mcp.get('command', '')}|{mcp.get('package', '')}"
    return "mcp:" + hashlib.sha256(basis.encode()).hexdigest()[:16]


def _clean_mcp(raw: Any) -> Optional[dict]:
    """Only the fields the spec allows: server name, command base name, package
    and host. Never env values, never arguments beyond the package."""
    if not isinstance(raw, dict):
        return None
    out = {
        "server_name": str(raw.get("server_name") or "")[:100],
        "command": str(raw.get("command") or "").replace("\\", "/").rsplit("/", 1)[-1][:64],
        "package": str(raw.get("package") or "")[:200],
        "host": cat.normalize_host(str(raw.get("host") or raw.get("url") or "")),
        "client": str(raw.get("client") or "")[:40],
    }
    if not (out["host"] or out["command"] or out["package"]):
        return None
    return out


def resolve(o: dict, catalog: list, by_id: dict) -> tuple:
    """(entry_id, kind, name, catalog_entry, signals) for one observation, or
    (None, ...) when it names nothing the catalog recognizes."""
    kind = o.get("kind")
    if kind == "catalog" or o.get("catalog_id"):
        e = by_id.get(str(o.get("catalog_id") or ""))
        if e:
            return f"catalog:{e['id']}", e["kind"], e["name"], e, {}
        return None, None, None, None, None
    if kind == "domain":
        host = cat.normalize_host(str(o.get("domain") or ""))
        if not host or cat.is_shield_host(host):
            return None, None, None, None, None
        e = cat.match_domain(host, catalog)
        if e:
            return f"catalog:{e['id']}", e["kind"], e["name"], e, {"domains": [host]}
        reg = cat.registrable_domain(host)
        return f"domain:{reg}", "ai_service", reg, None, {"domains": [host]}
    if kind in _FIELD:
        value = o.get(_OBS_KEY[kind])
        if value is None or value == "":
            return None, None, None, None, None
        if kind == "port":
            try:
                value = int(value)
            except (TypeError, ValueError):
                return None, None, None, None, None
        e = cat.match_field(_FIELD[kind], value, catalog)
        if e:
            return f"catalog:{e['id']}", e["kind"], e["name"], e, {}
        return None, None, None, None, None
    if kind == "mcp_server":
        mcp = _clean_mcp(o.get("mcp"))
        if not mcp:
            return None, None, None, None, None
        name = mcp["server_name"] or mcp["package"] or mcp["host"] or mcp["command"]
        return _mcp_id(mcp), "mcp_server", name, None, {"mcp": mcp}
    if kind == "process":
        e = cat.match_process(str(o.get("process") or "")[:64], catalog)
        if e:
            return f"catalog:{e['id']}", e["kind"], e["name"], e, {}
        return None, None, None, None, None
    if kind == "agent":
        agent = str(o.get("name") or "").strip()[:128]
        if not agent:
            return None, None, None, None, None
        linked = by_id.get(AGENT_LINKS.get(agent, ""))
        if linked:
            return f"catalog:{linked['id']}", linked["kind"], linked["name"], linked, {"agents": [agent]}
        return f"agent:{agent}", "agent", agent, None, {}
    return None, None, None, None, None


def record(tenant_id: str, source: str, observations: list, *, now: Optional[int] = None,
           ev: Optional[dict] = None) -> dict:
    """Merge a batch of observations. Returns counts and the events raised."""
    import os
    if source not in SOURCES:
        raise InventoryError(f"source: one of {', '.join(SOURCES)}")
    if not isinstance(observations, list) or len(observations) > OBS_MAX:
        raise InventoryError(f"observations: a list of at most {OBS_MAX}")
    now = int(now or time.time())
    hash_users = os.environ.get("SHIELD_DISCOVERY_HASH_USERS", "").strip().lower() in ("1", "true", "yes", "on")
    catalog = cat.entries(tenant_id)
    by_id = cat.by_id(tenant_id)
    ev = ev if ev is not None else gov.evidence(tenant_id)
    accepted = dropped = pending = 0
    raised: list[dict] = []
    touched: dict[str, dict] = {}
    on_device: dict[tuple, int] = {}        # (device, entry_id) -> newest seen_at in this batch
    for o in observations:
        if not isinstance(o, dict) or o.get("kind") not in OBS_KINDS:
            dropped += 1
            continue
        eid, kind, name, centry, signals = resolve(o, catalog, by_id)
        if not eid:
            dropped += 1
            continue
        subj = _subject(o.get("subject"), hash_users, tenant_id)
        seen_at = o.get("seen_at")
        seen_at = int(seen_at) if isinstance(seen_at, (int, float)) and 0 < seen_at <= now + 300 else now
        if eid.startswith("domain:") and not _second_sighting(tenant_id, eid, subj, source):
            pending += 1
            continue
        entry = touched.get(eid) or get(tenant_id, eid)
        new = entry is None
        if new:
            new_in_batch = sum(1 for t in touched.values() if t.get("_new"))
            if _hlen(_key(tenant_id)) + new_in_batch >= ENTRIES_MAX:
                dropped += 1
                continue
            entry = {"id": eid, "kind": kind, "name": name,
                     "vendor": (centry or {}).get("vendor", ""),
                     "catalog_id": (centry or {}).get("id"), "signals": {}, "sources": [],
                     "subjects": {t: 0 for t in SUBJECT_TYPES}, "first_seen": seen_at,
                     "last_seen": seen_at, "governed": False, "governed_by": [],
                     "status": "unreviewed", "owner": "", "note": "", "_new": True}
        entry["last_seen"] = max(int(entry.get("last_seen") or 0), seen_at)
        entry["first_seen"] = min(int(entry.get("first_seen") or seen_at), seen_at)
        if source not in entry["sources"]:
            entry["sources"].append(source)
        sig = entry.setdefault("signals", {})
        for d in signals.get("domains") or []:
            doms = sig.setdefault("domains", [])
            if d not in doms and len(doms) < 10:
                doms.append(d)
        for ag in signals.get("agents") or []:
            ags = sig.setdefault("agents", [])
            if ag not in ags and len(ags) < 10:
                ags.append(ag)
        if signals.get("mcp"):
            sig["mcp"] = {**(sig.get("mcp") or {}), **{k: v for k, v in signals["mcp"].items() if v}}
            # Every client seen using this server, and what it reaches
            # (docs/specs/discovery-running-mcp-graph-posture.md, task 2).
            clients = sig["mcp"].setdefault("clients", [])
            c = signals["mcp"].get("client")
            if c and c not in clients and len(clients) < 10:
                clients.append(c)
            sig["mcp"]["resource_hints"] = graph.resource_hints(sig["mcp"])
        if subj:
            sk = _seen_key(tenant_id, eid)
            if _hget(sk, subj) is not None or _hlen(sk) < SUBJECTS_MAX:
                _hset(sk, subj, seen_at, ttl=SEEN_TTL_S)
            if subj.startswith("device:"):
                dk = (subj[len("device:"):], eid)
                on_device[dk] = max(on_device.get(dk, 0), seen_at)
        if o.get("kind") == "process":
            _record_running(tenant_id, eid, subj, o.get("users"), seen_at, hash_users)
            entry["last_running"] = max(int(entry.get("last_running") or 0), seen_at)
            entry["_running"] = True
        if entry.get("status") == "unsanctioned" and not entry.get("_new"):
            entry["_unsanctioned_seen"] = True
        touched[eid] = entry
        accepted += 1
    for eid, entry in touched.items():
        counts = {t: 0 for t in SUBJECT_TYPES}
        seen = subjects(tenant_id, eid)
        for s in seen:
            counts[s.split(":", 1)[0]] = counts.get(s.split(":", 1)[0], 0) + 1
        entry["subjects"] = counts
        entry["devices"] = _recent_devices(seen)
        if entry.pop("_running", False):
            entry["running"] = _running_counts(tenant_id, eid, now)
        governed, by = gov.compute(entry, ev, by_id.get(entry.get("catalog_id") or ""))
        entry["governed"], entry["governed_by"] = governed, by
        if entry.pop("_new", False):
            e = {"type": "new", "entry_id": eid, "name": entry["name"], "kind": entry["kind"],
                 "governed": governed, "source": source, "at": now}
            _event(tenant_id, e)
            raised.append(e)
        if entry.pop("_unsanctioned_seen", False):
            e = {"type": "unsanctioned_seen", "entry_id": eid, "name": entry["name"],
                 "source": source, "at": now}
            _event(tenant_id, e)
            raised.append(e)
        _put(tenant_id, entry)
    # "Everything seen or running on this laptop" (discovery-user-on-device.md).
    for (device, eid), at in on_device.items():
        _set_newer(_device_key(tenant_id, device), eid, at, ENTRIES_MAX)
    return {"accepted": accepted, "dropped": dropped, "pending": pending, "events": raised}


def _record_running(tenant_id: str, eid: str, device_subj: Optional[str], users: Any,
                    seen_at: int, hash_users: bool) -> None:
    """The device and the OS users that ran a catalog tool, and each user paired
    with that device ("{user}@{device}"), so a login is tied to the laptop it
    ran on. Users follow the same hashing rule as every other user identifier;
    the device part is never hashed."""
    subs = [device_subj] if device_subj else []
    user_subs = []
    if isinstance(users, list):
        for u in users[:RUNNING_USERS_MAX]:
            if isinstance(u, str) and u.strip():
                s = _subject({"type": "user", "id": u.strip()[:64]}, hash_users, tenant_id)
                if s:
                    user_subs.append(s)
    key = _running_key(tenant_id, eid)
    for sub in subs + user_subs:
        _set_newer(key, sub, seen_at, SUBJECTS_MAX)
    if device_subj and device_subj.startswith("device:"):
        device = device_subj[len("device:"):]
        pk = _pairs_key(tenant_id, eid)
        for s in user_subs:
            _set_newer(pk, f"{s[len('user:'):]}@{device}", seen_at, SUBJECTS_MAX)


def _second_sighting(tenant_id: str, eid: str, subj: Optional[str], source: str) -> bool:
    """An uncatalogued domain becomes an entry after two independent sightings:
    two subjects, or two sources."""
    if get(tenant_id, eid) is not None:
        return True
    key, field = f"discovery_pending:{tenant_id}", eid
    raw = _hget(key, field)
    p = json.loads(raw) if raw else {"subjects": [], "sources": []}
    if subj and subj not in p["subjects"]:
        p["subjects"] = (p["subjects"] + [subj])[-5:]
    if source not in p["sources"]:
        p["sources"].append(source)
    if len(p["subjects"]) >= 2 or len(p["sources"]) >= 2:
        _hdel(key, field)
        return True
    _hset(key, field, json.dumps(p), ttl=30 * 86400)
    return False


# ── Shield's own evidence ─────────────────────────────────────────────


def sync_shield(tenant_id: str, *, force: bool = False) -> int:
    """Entries Shield already knows: registered and shadow agents, MCP gateway
    routes, guarded destinations. At most once a minute per tenant per process."""
    now = time.time()
    with _sync_lock:
        if not force and now - _shield_sync.get(tenant_id, 0) < 60:
            return 0
        _shield_sync[tenant_id] = now
    obs: list[dict] = []
    ev = gov.evidence(tenant_id)
    for agent in sorted(ev["registered"]):
        obs.append({"kind": "agent", "name": agent})
    try:
        from storage.tenant_store import kv_get
        shadow = (kv_get(f"unregistered:{tenant_id}") or {}).get("agents") or {}
        for agent, info in shadow.items():
            obs.append({"kind": "agent", "name": agent,
                        "seen_at": int((info or {}).get("last_seen") or now)})
    except Exception:
        pass
    for r in ev["routes"]:
        obs.append({"kind": "mcp_server", "mcp": {
            "server_name": r.get("route"), "host": r.get("url") or "",
            "command": r.get("command") or "",
            "package": next((a for a in (r.get("args") or []) if isinstance(a, str)
                             and (a.startswith("@") or "mcp" in a.lower())), "")}})
    for (kind, name), at in ev["guarded"].items():
        if kind == "destination":
            obs.append({"kind": "domain", "domain": name, "seen_at": at})
    done = 0
    for i in range(0, len(obs), OBS_MAX):
        done += record(tenant_id, "shield", obs[i:i + OBS_MAX], ev=ev)["accepted"]
    fold_linked_agents(tenant_id)
    return done


def fold_linked_agents(tenant_id: str) -> int:
    """Rows recorded before AGENT_LINKS (agent:claude-code, agent:codex) are
    merged into their catalog entry: dates, sources and agent keys, and the
    review (status, owner, note) when the catalog entry has none yet. Then
    the old row goes. Returns how many were folded."""
    folded = 0
    for agent, cid in AGENT_LINKS.items():
        old = get(tenant_id, f"agent:{agent}")
        target = get(tenant_id, f"catalog:{cid}")
        if old is None or target is None:
            continue
        target["first_seen"] = min(int(target.get("first_seen") or 0) or int(old.get("first_seen") or 0),
                                   int(old.get("first_seen") or 0) or int(target.get("first_seen") or 0))
        target["last_seen"] = max(int(target.get("last_seen") or 0), int(old.get("last_seen") or 0))
        for src in old.get("sources") or []:
            if src not in target.setdefault("sources", []):
                target["sources"].append(src)
        ags = target.setdefault("signals", {}).setdefault("agents", [])
        if agent not in ags:
            ags.append(agent)
        if target.get("status", "unreviewed") == "unreviewed" and old.get("status") not in (None, "unreviewed"):
            for k in ("status", "owner", "note", "reviewed_by", "reviewed_at"):
                if old.get(k) is not None:
                    target[k] = old[k]
        elif not target.get("owner") and old.get("owner"):
            target["owner"] = old["owner"]
        _put(tenant_id, target)
        _hdel(_key(tenant_id), f"agent:{agent}")
        _event(tenant_id, {"type": "merged", "entry_id": target["id"], "from": f"agent:{agent}",
                           "name": target["name"], "at": int(time.time())})
        folded += 1
    return folded


# ── reads and review ──────────────────────────────────────────────────


def listing(tenant_id: str, *, kind: str = "", governed: str = "", status: str = "",
            source: str = "", q: str = "", cursor: int = 0, limit: int = 50,
            running: str = "", device: str = "") -> dict:
    rows = all_entries(tenant_id)
    organization_entries = len(rows)
    device = (device or "").strip()[:200]
    on_device = device_entries(tenant_id, device) if device else None
    week = int(time.time()) - 7 * 86400
    ran_since = int(time.time()) - RUNNING_WINDOW_S
    needle = (q or "").strip().lower()

    def keep(r: dict) -> bool:
        if kind and r["kind"] != kind:
            return False
        if governed:
            g = r.get("governed")
            if governed == "yes" and g is not True or governed == "no" and g is not False \
                    or governed == "partial" and g != "partial":
                return False
        if status and r.get("status") != status:
            return False
        if source and source not in (r.get("sources") or []):
            return False
        if running in ("true", "yes", "1") and int(r.get("last_running") or 0) < ran_since:
            return False
        if on_device is not None and r["id"] not in on_device:
            return False
        return not needle or needle in f"{r['name']} {r.get('vendor', '')} {r['id']}".lower()
    rows = [r for r in rows if keep(r)]
    # The cards describe what the filters show (fix 15: with one laptop
    # selected they said "In use 50" over 11 rows); the organization total
    # stays alongside for the small print.
    filtered = any((kind, governed, status, source, needle, device,
                    running in ("true", "yes", "1")))
    summary = {"entries": len(rows),
               "by_kind": {k: sum(r["kind"] == k for r in rows) for k in cat.KINDS},
               "governed": sum(r.get("governed") is True for r in rows),
               "partial": sum(r.get("governed") == "partial" for r in rows),
               "ungoverned": sum(r.get("governed") is False for r in rows),
               "by_status": {s: sum(r.get("status") == s for r in rows) for s in STATUSES},
               "new_this_week": sum(int(r.get("first_seen") or 0) >= week for r in rows),
               "running_today": sum(int(r.get("last_running") or 0) >= ran_since for r in rows),
               "filtered": filtered, "organization_entries": organization_entries}
    rows.sort(key=lambda r: (r.get("governed") is True, r.get("status") != "unreviewed",
                             -int(r.get("last_seen") or 0), r["name"].lower()))
    limit = max(1, min(int(limit), 200))
    page = rows[cursor:cursor + limit]
    for r in page:
        # Entries recorded before device names were stored: read them for this
        # page only (never written back from a read).
        if "devices" not in r and (r.get("subjects") or {}).get("device"):
            r["devices"] = _recent_devices(subjects(tenant_id, r["id"]))
    if on_device is not None:
        page = [{**r, "device_seen": on_device[r["id"]]} for r in page]
    nxt = cursor + limit if cursor + limit < len(rows) else None
    return {"summary": summary, "entries": page, "total": len(rows), "next_cursor": nxt}


def review(tenant_id: str, entry_id: str, *, status: Optional[str] = None,
           owner: Optional[str] = None, note: Optional[str] = None, actor: str = "") -> dict:
    entry = get(tenant_id, entry_id)
    if entry is None:
        raise InventoryError(f"no entry '{entry_id}'", 404)
    before = entry.get("status")
    if status is not None:
        if status not in STATUSES:
            raise InventoryError(f"status: one of {', '.join(STATUSES)}")
        entry["status"] = status
    if owner is not None:
        entry["owner"] = str(owner)[:200]
    if note is not None:
        entry["note"] = str(note)[:1000]
    entry["reviewed_by"], entry["reviewed_at"] = actor, int(time.time())
    _put(tenant_id, entry)
    if status is not None and status != before:
        _event(tenant_id, {"type": "status", "entry_id": entry_id, "name": entry["name"],
                           "from": before, "to": status, "by": actor, "at": int(time.time())})
    return entry
