"""Microsoft Entra ID through Microsoft Graph, read only
(docs/specs/directory-ad-sync.md, section 4).

One run walks users/delta, then groups/delta, saving where it is after every
page (dir_cursor), so a run that hits its time budget resumes on the next tick.

- **Full sync** (first connection, every 24 h, or when Graph says the delta
  state expired): every user and group is listed. Each user written carries
  the run's id (`sync`). Memberships go to two scratch hashes first
  (`dir_full_members`, `dir_full_parents`) and replace the live ones only after
  the last group page, so readers never see half a membership. Users and
  groups the run did not see are then marked removed / deleted.
- **Delta sync** (every interval): only changes, applied as they arrive;
  `members@delta` adds and removes memberships of users and nested groups.

Only login.microsoftonline.com and graph.microsoft.com are called, with no
redirects; a nextLink or deltaLink pointing anywhere else is refused. Errors
keep Graph's error code, never its body. Endpoint names and shapes follow
Microsoft's Graph v1.0 reference; task 0 of the spec checks them live.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Callable, Optional
from urllib.parse import quote, urlsplit

import httpx

from core.directory import store as st

log = logging.getLogger("votal.directory.graph")

GRAPH_HOST = "graph.microsoft.com"
LOGIN_HOST = "login.microsoftonline.com"
GRAPH = f"https://{GRAPH_HOST}"
LOGIN = f"https://{LOGIN_HOST}"
TIMEOUT_S = 20.0
RETRY_WAIT_MAX_S = 60
PERMISSIONS = ("User.Read.All", "GroupMember.Read.All")
USER_SELECT = ("id,displayName,userPrincipalName,mail,department,jobTitle,accountEnabled,"
               "onPremisesSecurityIdentifier,onPremisesSamAccountName,onPremisesDomainName")
GROUP_SELECT = "id,displayName,securityEnabled,onPremisesSecurityIdentifier,members"
USERS_START = f"{GRAPH}/v1.0/users/delta?$select={USER_SELECT}"
GROUPS_START = f"{GRAPH}/v1.0/groups/delta?$select={GROUP_SELECT}"
ERROR_CODES = ("token", "permission", "unreachable", "rate_limited", "config")

#: Graph property -> user record field.
_USER_MAP = {"displayName": "display", "userPrincipalName": "upn", "mail": "mail",
             "department": "department", "jobTitle": "title", "accountEnabled": "enabled",
             "onPremisesSecurityIdentifier": "sid", "onPremisesSamAccountName": "sam",
             "onPremisesDomainName": "domain"}


def k_full_members(t: str) -> str: return f"dir_full_members:{t}"
def k_full_parents(t: str) -> str: return f"dir_full_parents:{t}"


class GraphError(Exception):
    """A run or a test that could not finish. `code` is one of ERROR_CODES;
    `detail` never holds a secret, a token or a response body."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail[:300]


class Resync(Exception):
    """Graph no longer has the delta state: start a full sync."""


class OutOfTime(Exception):
    """The run's budget ran out; the cursor is saved."""


def _err(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return ""
    e = body.get("error") if isinstance(body, dict) else None
    if isinstance(e, dict):
        return str(e.get("code") or "")[:80]
    if isinstance(e, str):
        return e[:80]
    return ""


class Http:
    def __init__(self, *, transport: Optional[httpx.BaseTransport] = None,
                 sleep: Callable[[float], None] = time.sleep, deadline: Optional[float] = None,
                 clock: Callable[[], float] = time.time):
        self.sleep, self.deadline, self.clock = sleep, deadline, clock
        self.client = httpx.Client(timeout=TIMEOUT_S, follow_redirects=False, transport=transport)

    def close(self) -> None:
        self.client.close()

    def request(self, method: str, url: str, **kw) -> httpx.Response:
        parts = urlsplit(url)
        if parts.scheme != "https" or (parts.hostname or "").lower() not in (GRAPH_HOST, LOGIN_HOST):
            raise GraphError("config", f"refused a call to {parts.hostname or 'an unknown host'}")
        if self.deadline and self.clock() > self.deadline:
            raise OutOfTime()
        for attempt in (0, 1):
            try:
                resp = self.client.request(method, url, **kw)
            except httpx.HTTPError as e:
                raise GraphError("unreachable", type(e).__name__)
            if resp.status_code == 429 and attempt == 0:
                self.sleep(self._retry_after(resp))
                continue
            break
        code = resp.status_code
        if code == 429:
            raise GraphError("rate_limited", "Microsoft Graph asked us to slow down")
        if code == 410 or _err(resp) in ("syncStateNotFound", "resyncRequired", "syncStateInvalid"):
            raise Resync()
        if code in (400, 401) and parts.hostname == LOGIN_HOST:
            raise GraphError("token", _err(resp) or f"HTTP {code}")
        if code == 401:
            raise GraphError("token", _err(resp))
        if code == 403:
            raise GraphError("permission", _err(resp) or "grant " + " and ".join(PERMISSIONS))
        if 300 <= code < 400:
            raise GraphError("unreachable", f"unexpected redirect ({code})")
        if code >= 400:
            raise GraphError("unreachable" if code >= 500 else "config", f"HTTP {code} {_err(resp)}".strip())
        return resp

    @staticmethod
    def _retry_after(resp: httpx.Response) -> float:
        try:
            wait = float(resp.headers.get("Retry-After", "5"))
        except ValueError:
            wait = 5.0
        return max(1.0, min(float(RETRY_WAIT_MAX_S), wait))

    def json(self, method: str, url: str, **kw) -> dict:
        resp = self.request(method, url, **kw)
        try:
            body = resp.json()
        except ValueError:
            raise GraphError("unreachable", "Microsoft Graph sent something that is not JSON")
        if not isinstance(body, dict):
            raise GraphError("unreachable", "Microsoft Graph sent an unexpected reply")
        return body


def _link(v) -> str:
    """A nextLink or deltaLink, only if it stays on Graph."""
    return v if isinstance(v, str) and v.startswith(GRAPH + "/") else ""


class EntraSync:
    def __init__(self, tenant_id: str, source: dict, secret: str, http: Http):
        self.t, self.s, self.secret, self.http = tenant_id, source, secret, http
        self.token = ""
        self.stats = {"users_written": 0, "users_removed": 0, "groups_written": 0,
                      "groups_removed": 0, "memberships": 0, "dup_keys": 0, "users_capped": 0}

    # ── auth ─────────────────────────────────────────────────────────

    def get_token(self) -> None:
        body = self.http.json(
            "POST", f"{LOGIN}/{quote(self.s['entra_tenant'], safe='')}/oauth2/v2.0/token",
            data={"client_id": self.s["client_id"], "client_secret": self.secret,
                  "scope": f"{GRAPH}/.default", "grant_type": "client_credentials"})
        tok = body.get("access_token")
        if not isinstance(tok, str) or not tok:
            raise GraphError("token", "no access token in the reply")
        self.token = tok

    def _get(self, url: str) -> dict:
        return self.http.json("GET", url, headers={"Authorization": f"Bearer {self.token}"})

    def test(self) -> dict:
        """One page of users and of groups: proves the token and both permissions."""
        self.get_token()
        users = self._get(f"{GRAPH}/v1.0/users?$top=5&$select=id")
        groups = self._get(f"{GRAPH}/v1.0/groups?$top=5&$select=id")
        return {"users_seen": len(users.get("value") or []), "groups_seen": len(groups.get("value") or [])}

    # ── a run ────────────────────────────────────────────────────────

    def run(self, full: bool = False, now: Optional[int] = None) -> dict:
        """Sync until done or out of time. Returns {done, phase, stats}."""
        now = int(now or time.time())
        cur = st.get_json(st.k_cursor(self.t)) or {}
        if full or not cur:
            cur = self._start_full(now)
        self.get_token()
        try:
            try:
                self._users(cur)
                self._groups(cur)
            except Resync:
                log.info("directory %s: Graph asked for a full sync", self.t)
                cur = self._start_full(now)
                self._users(cur)
                self._groups(cur)
        except OutOfTime:
            return {"done": False, "phase": cur.get("phase"), "stats": self.stats}
        phase = cur.get("phase")
        if phase == "full":
            self._finish_full(cur)
        cur.update(phase="delta", users_done=False, groups_done=False)
        st.set_json(st.k_cursor(self.t), cur)
        return {"done": True, "phase": phase, "stats": self.stats}

    def _start_full(self, now: int) -> dict:
        st.delete(k_full_members(self.t), k_full_parents(self.t))
        # A run id, unique even for two full syncs in one second.
        cur = {"phase": "full", "run": f"{now}-{uuid.uuid4().hex[:8]}", "users": USERS_START, "groups": GROUPS_START,
               "users_done": False, "groups_done": False, "started": now}
        st.set_json(st.k_cursor(self.t), cur)
        return cur

    def _save(self, cur: dict) -> None:
        st.set_json(st.k_cursor(self.t), cur)

    # users

    def _users(self, cur: dict) -> None:
        if cur.get("users_done"):
            return
        url = _link(cur.get("users")) or USERS_START
        while url:
            body = self._get(url)
            self._apply_users(body.get("value") or [], cur)
            nxt, delta = _link(body.get("@odata.nextLink")), _link(body.get("@odata.deltaLink"))
            if nxt:
                cur["users"] = url = nxt
            else:
                cur["users"], cur["users_done"], url = delta or USERS_START, True, ""
            self._save(cur)

    def _apply_users(self, rows: list, cur: dict) -> None:
        rows = [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)]
        gone = [r["id"] for r in rows if "@removed" in r]
        live = [r for r in rows if "@removed" not in r]
        if gone:
            self.stats["users_removed"] += st.mark_removed(self.t, gone)
        if not live:
            return
        old = st.get_users(self.t, [r["id"] for r in live])
        if len(old) < len(live):
            have = int(st.get_meta(self.t).get("users") or 0) + self.stats["users_written"]
            room = max(0, st.USERS_MAX - have)
            new = [r for r in live if r["id"] not in old]
            if len(new) > room:
                keep = {r["id"] for r in new[:room]}
                self.stats["users_capped"] += len(new) - room
                live = [r for r in live if r["id"] in old or r["id"] in keep]
        recs = []
        for r in live:
            u = dict(old.get(r["id"]) or {})
            u.pop("removed_at", None)
            u["id"] = r["id"]
            for prop, field in _USER_MAP.items():
                if prop in r:                  # absent: unchanged; null: cleared
                    u[field] = r[prop] if r[prop] is not None else ("" if field != "enabled" else True)
            if cur.get("phase") == "full":
                u["sync"] = cur["run"]
            recs.append(u)
        res = st.put_users(self.t, recs, "entra")
        self.stats["users_written"] += res["written"]
        self.stats["dup_keys"] += res["dup_keys"]

    # groups

    def _groups(self, cur: dict) -> None:
        if cur.get("groups_done"):
            return
        url = _link(cur.get("groups")) or GROUPS_START
        while url:
            body = self._get(url)
            self._apply_groups(body.get("value") or [], cur)
            nxt, delta = _link(body.get("@odata.nextLink")), _link(body.get("@odata.deltaLink"))
            if nxt:
                cur["groups"] = url = nxt
            else:
                cur["groups"], cur["groups_done"], url = delta or GROUPS_START, True, ""
            self._save(cur)

    def _apply_groups(self, rows: list, cur: dict) -> None:
        full = cur.get("phase") == "full"
        rows = [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)]
        gone = [r["id"] for r in rows if "@removed" in r]
        if gone:
            st.delete_groups(self.t, gone)
            self.stats["groups_removed"] += len(gone)
        live = [r for r in rows if "@removed" not in r]
        if not live:
            return
        existing = st.get_groups(self.t, [r["id"] for r in live])
        recs = []
        # member id -> (adds, removes), for users and for nested groups
        user_add: dict[str, set] = {}
        user_rem: dict[str, set] = {}
        grp_add: dict[str, set] = {}
        grp_rem: dict[str, set] = {}
        for r in live:
            g = dict(existing.get(r["id"]) or {"id": r["id"], "parents": []})
            if "displayName" in r:
                g["name"] = r.get("displayName") or r["id"]
            if "onPremisesSecurityIdentifier" in r:
                g["sid"] = r.get("onPremisesSecurityIdentifier") or ""
            prev_sync = (existing.get(r["id"]) or {}).get("sync")
            if full:
                g["sync"] = cur["run"]
            n_add = n_rem = 0
            for m in r.get("members@delta") or []:
                if not isinstance(m, dict) or not isinstance(m.get("id"), str):
                    continue
                kind = str(m.get("@odata.type") or "").lower()
                removed = "@removed" in m
                if kind.endswith(".group"):
                    (grp_rem if removed else grp_add).setdefault(m["id"], set()).add(r["id"])
                elif kind.endswith(".user"):
                    (user_rem if removed else user_add).setdefault(m["id"], set()).add(r["id"])
                else:
                    continue                    # devices, service principals, contacts
                if removed:
                    n_rem += 1
                else:
                    n_add += 1
            had = int(g.get("members_n") or 0)
            if full:
                # A big group's members span pages: count from zero on its first page of this run.
                g["members_n"] = (had if prev_sync == cur["run"] else 0) + n_add
            else:
                g["members_n"] = max(0, had + n_add - n_rem)
            recs.append(g)
        st.put_groups(self.t, recs, "entra")
        self.stats["groups_written"] += len(recs)
        self.stats["memberships"] += sum(len(v) for v in user_add.values()) + sum(len(v) for v in grp_add.values())
        if full:
            # Every group seen gets a parents entry, so unseen groups can be found later.
            _merge_sets(k_full_parents(self.t), {r["id"]: set() for r in live})
            _merge_sets(k_full_parents(self.t), grp_add)
            _merge_sets(k_full_members(self.t), user_add)
            return
        if user_add or user_rem:
            ids = list(set(user_add) | set(user_rem))
            users = st.get_users(self.t, ids)
            recs_u = []
            for uid, u in users.items():
                gs = [g for g in (u.get("groups") or []) if g not in user_rem.get(uid, set())]
                gs += [g for g in sorted(user_add.get(uid, set())) if g not in gs]
                if gs != (u.get("groups") or []):
                    u["groups"] = gs
                    recs_u.append(u)
            st.put_users(self.t, recs_u, "entra")
        if grp_add or grp_rem:
            ids = list(set(grp_add) | set(grp_rem))
            kids = st.get_groups(self.t, ids)
            recs_g = []
            for gid in ids:
                k = dict(kids.get(gid) or {"id": gid, "name": gid, "parents": []})
                ps = [p for p in (k.get("parents") or []) if p not in grp_rem.get(gid, set())]
                ps += [p for p in sorted(grp_add.get(gid, set())) if p not in ps]
                k["parents"] = ps
                recs_g.append(k)
            st.put_groups(self.t, recs_g, "entra")

    # the end of a full sync

    def _finish_full(self, cur: dict) -> None:
        run = cur["run"]
        members = _read_sets(k_full_members(self.t))
        parents = _read_sets(k_full_parents(self.t))
        # Users: memberships swapped in; entra users the run did not see, removed.
        cursor, unseen, changed = 0, [], []
        while True:
            cursor, page = st.hscan(st.k_users(self.t), cursor, 1000)
            for uid, u in page.items():
                if u.get("src") != "entra" or u.get("removed_at"):
                    continue
                if u.get("sync") != run:
                    unseen.append(uid)
                    continue
                gs = sorted(members.get(uid, set()))
                if gs != sorted(u.get("groups") or []):
                    u["groups"] = gs
                    changed.append(u)
            if not cursor:
                break
        st.put_users(self.t, changed, "entra")
        self.stats["users_removed"] += st.mark_removed(self.t, unseen)
        # Groups: parents swapped in; entra groups the run did not see, deleted.
        groups = st.hgetall(st.k_groups(self.t))
        stale, recs = [], []
        for gid, g in groups.items():
            if g.get("src") != "entra":
                continue
            if gid not in parents:
                stale.append(gid)
                continue
            ps = sorted(parents[gid])
            if ps != sorted(g.get("parents") or []):
                g["parents"] = ps
                recs.append(g)
        st.put_groups(self.t, recs, "entra")
        st.delete_groups(self.t, stale)
        self.stats["groups_removed"] += len(stale)
        st.delete(k_full_members(self.t), k_full_parents(self.t))


def _merge_sets(key: str, add: dict[str, set]) -> None:
    """Union `add` into a hash of JSON lists (a scratch hash of a full sync)."""
    if not add:
        return
    ids = list(add)
    cur = st.hmget_str(key, ids)
    out = {}
    for i, raw in zip(ids, cur):
        have = set()
        if raw:
            try:
                have = set(json.loads(raw))
            except ValueError:
                have = set()
        merged = have | set(add[i])
        if raw is None or merged != have:
            out[i] = sorted(merged)[:st.DIRECT_GROUPS_MAX]
    st.hset_many(key, out)


def _read_sets(key: str) -> dict[str, set]:
    out = {}
    for k, v in st.hgetall_str(key).items():
        try:
            out[k] = set(json.loads(v))
        except ValueError:
            out[k] = set()
    return out
