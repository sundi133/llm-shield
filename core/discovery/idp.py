"""Identity-provider connectors for the AI inventory: read-only pollers for
Microsoft Entra ID and Okta. Spec: docs/specs/discovery-idp-source.md.

Each connector lists the apps the directory knows, keeps only those the AI
catalog matches (or the IdP calls agents), and reports for each one the access
it was granted and who uses it, as `idp_app` observations for
`inventory.record(tenant, "idp", ...)`.

Only matched apps are read in detail, so a directory of 20,000 apps costs one
listing plus a few calls per AI app. Nothing here writes to the IdP.

Endpoint and permission names are written from the vendors' public API
references; task 0 of the spec (checking them against live tenants) has not
run yet, so a source's first poll is the real test. Every IdP-specific
detail is in this file.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional
from urllib.parse import quote, urlsplit

import httpx

from core.discovery import idp_sources as src

log = logging.getLogger("votal.discovery.idp")

TIMEOUT_S = 20.0
RETRY_WAIT_MAX_S = 60
SOURCE_BUDGET_S = 600
APPS_MAX = 20_000
GRANTS_MAX = 50_000
SIGNINS_PER_APP_MAX = 20_000
USERS_PER_APP_MAX = 1_000
SIGNIN_LOOKBACK_S = 30 * 86400
ERROR_CODES = ("token", "permission", "unreachable", "rate_limited", "credential", "config")


class IdpError(Exception):
    """A poll or a connection test that could not finish. `code` is one of
    ERROR_CODES; `detail` never holds a secret or a token."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail[:300]


class Skipped(Exception):
    """One optional read the credential is not allowed (403) or the IdP does
    not offer (400/404); the poll goes on without it."""


def _iso(at: int) -> str:
    return datetime.fromtimestamp(int(at), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(s) -> int:
    try:
        return int(datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp())
    except (TypeError, ValueError):
        return 0


class Http:
    """httpx with the rules every connector call follows: only the hosts the
    source allows, no redirects, one wait on a rate limit, and errors reduced
    to a code a portal can show."""

    def __init__(self, allowed_hosts: Iterable[str], *, transport: Optional[httpx.BaseTransport] = None,
                 sleep: Callable[[float], None] = time.sleep, deadline: Optional[float] = None,
                 check_host: Optional[Callable[[str], None]] = None):
        self.allowed = {h.lower() for h in allowed_hosts}
        self.sleep = sleep
        self.deadline = deadline
        self.check_host = check_host
        self._checked: set = set()
        self.client = httpx.Client(timeout=TIMEOUT_S, follow_redirects=False, transport=transport)

    def close(self) -> None:
        self.client.close()

    def _host_ok(self, url: str) -> None:
        host = (urlsplit(url).hostname or "").lower()
        if urlsplit(url).scheme != "https" or host not in self.allowed:
            raise IdpError("config", f"refused a call to {host or 'an unknown host'}")
        if self.check_host and host not in self._checked:
            self.check_host(host)
            self._checked.add(host)

    def request(self, method: str, url: str, *, optional: bool = False, **kw) -> httpx.Response:
        self._host_ok(url)
        if self.deadline and time.time() > self.deadline:
            raise IdpError("unreachable", "the poll ran out of time; it resumes next time")
        for attempt in (0, 1):
            try:
                resp = self.client.request(method, url, **kw)
            except httpx.HTTPError as e:
                raise IdpError("unreachable", type(e).__name__)
            if self._limited(resp) and attempt == 0:
                self.sleep(self._retry_after(resp))
                continue
            break
        code = resp.status_code
        if self._limited(resp):
            raise IdpError("rate_limited", "the identity provider asked us to slow down")
        if code == 401:
            raise IdpError("token", _err(resp))
        if code == 403:
            if optional:
                raise Skipped(_err(resp))
            raise IdpError("permission", _err(resp))
        if code in (400, 404) and optional:
            raise Skipped(_err(resp))
        if 300 <= code < 400:
            raise IdpError("unreachable", f"unexpected redirect ({code})")
        if code >= 400:
            raise IdpError("unreachable" if code >= 500 else "config", f"HTTP {code} {_err(resp)}".strip())
        return resp

    @staticmethod
    def _limited(resp: httpx.Response) -> bool:
        """429, or GitHub's rate limits, which answer 403 with Retry-After
        (secondary limit) or x-ratelimit-remaining: 0 (primary limit)."""
        if resp.status_code == 429:
            return True
        return resp.status_code == 403 and (resp.headers.get("Retry-After") is not None
                                            or resp.headers.get("x-ratelimit-remaining") == "0")

    @staticmethod
    def _retry_after(resp: httpx.Response) -> float:
        ra = resp.headers.get("Retry-After")
        reset = resp.headers.get("X-Rate-Limit-Reset") or resp.headers.get("x-ratelimit-reset")
        wait = 5.0
        try:
            if ra is not None:
                wait = float(ra)
            elif reset is not None:
                wait = float(reset) - time.time()
        except ValueError:
            pass
        return max(1.0, min(float(RETRY_WAIT_MAX_S), wait))

    def json(self, method: str, url: str, **kw):
        resp = self.request(method, url, **kw)
        try:
            return resp.json(), resp
        except ValueError:
            raise IdpError("unreachable", "the identity provider sent something that is not JSON")


def _err(resp: httpx.Response) -> str:
    """The IdP's own error code, never its whole body (which can echo input)."""
    try:
        body = resp.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    e = body.get("error")
    if isinstance(e, dict):
        return str(e.get("code") or "")[:80]
    if isinstance(e, str):
        return e[:80]
    return str(body.get("errorCode") or "")[:80]


def _probe(idp: str, app_id: str, name: str, hosts: list, **kw) -> dict:
    return {"kind": "idp_app", "idp": idp, "app_id": str(app_id or "")[:100], "name": str(name or "")[:100],
            "hosts": [str(h)[:200] for h in hosts if isinstance(h, str) and h][:20], **kw}


class Matcher:
    """Which directory apps the tenant's AI catalog recognizes."""

    def __init__(self, tenant_id: str):
        from core.discovery import catalog as cat
        from core.discovery import inventory as inv
        self.inv = inv
        self.catalog = cat.entries(tenant_id)
        self.by_id = cat.by_id(tenant_id)

    def match(self, o: dict) -> Optional[str]:
        eid = self.inv.resolve(o, self.catalog, self.by_id)[0]
        return eid


# ── Microsoft Entra ID ────────────────────────────────────────────────

GRAPH = f"https://{src.GRAPH_HOST}"
LOGIN = f"https://{src.ENTRA_TOKEN_HOST}"
#: Microsoft Graph's own application id, to name the app permissions it grants.
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
_SP_SELECT = ("id,appId,displayName,publisherName,verifiedPublisher,homepage,replyUrls,"
              "servicePrincipalType,preferredSingleSignOnMode")


class Entra:
    idp = "entra"

    def __init__(self, source: dict, secret: str, http: Http, matcher: Matcher, now: int):
        self.s, self.secret, self.http, self.m, self.now = source, secret, http, matcher, now
        self.token = ""
        self.notes: list[str] = []

    def _auth(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    def get_token(self) -> None:
        body, _ = self.http.json("POST", f"{LOGIN}/{quote(self.s['entra_tenant'], safe='')}/oauth2/v2.0/token",
                                 data={"client_id": self.s["client_id"], "client_secret": self.secret,
                                       "scope": f"{GRAPH}/.default", "grant_type": "client_credentials"})
        tok = body.get("access_token") if isinstance(body, dict) else None
        if not tok:
            raise IdpError("token", "no access token in the reply")
        self.token = tok

    def pages(self, url: str, cap: int, *, optional: bool = False):
        n = 0
        while url and n < cap:
            body, _ = self.http.json("GET", url, headers=self._auth(), optional=optional)
            rows = body.get("value") if isinstance(body, dict) else None
            for row in rows if isinstance(rows, list) else []:
                if isinstance(row, dict):
                    n += 1
                    yield row
                    if n >= cap:
                        return
            nxt = body.get("@odata.nextLink") if isinstance(body, dict) else None
            url = nxt if isinstance(nxt, str) and nxt.startswith(GRAPH + "/") else None

    def test(self) -> dict:
        self.get_token()
        list(self.pages(f"{GRAPH}/v1.0/servicePrincipals?$top=1&$select=id", 1))
        return {"scopes": []}

    def collect(self, cursor: int) -> tuple[list[dict], int, dict]:
        self.get_token()
        matched: dict[str, dict] = {}              # service principal object id -> obs
        apps = 0
        for sp in self.pages(f"{GRAPH}/v1.0/servicePrincipals?$top=999&$select={_SP_SELECT}", APPS_MAX):
            apps += 1
            vp = sp.get("verifiedPublisher") if isinstance(sp.get("verifiedPublisher"), dict) else {}
            o = _probe("entra", sp.get("appId"), sp.get("displayName"),
                       [sp.get("homepage")] + list(sp.get("replyUrls") or []),
                       publisher=str(sp.get("publisherName") or vp.get("displayName") or "")[:100],
                       verified_publisher=bool(vp.get("verifiedPublisherId")),
                       source_id=self.s["source_id"])
            if self.m.match(o) and sp.get("id"):
                o["_sso"] = str(sp.get("preferredSingleSignOnMode") or "") not in ("", "notSupported")
                matched[str(sp["id"])] = o
        agents = self._agents(matched)
        self._delegated(matched)
        self._app_permissions(matched)
        self._assigned(matched)
        self._names(matched)
        new_cursor = cursor
        if self.s.get("signins", True):
            new_cursor = self._signins(matched, cursor)
        obs = []
        for o in matched.values():
            o["grant"] = {"consent": o.pop("_consent", "none"), "scopes": sorted(o.pop("_scopes", set())),
                          "users_consented": len(o.pop("_consented", set())),
                          "users_assigned": len(o.pop("_assigned", set())),
                          "sso": o.pop("_sso", False)}
            o.pop("_principals", None)
            obs.append(o)
        return obs, new_cursor, {"apps": apps, "matched": len(matched) - agents, "agents": agents,
                                 "grants": sum(1 for o in obs if o["grant"]["consent"] != "none"),
                                 "users": len({u for o in obs for u in (o.get("users") or [])})}

    def _agents(self, matched: dict) -> int:
        """Agent identities (Microsoft Entra Agent ID). A preview API: when the
        tenant or the credential does not have it, the poll goes on without it."""
        if not self.s.get("agents", True):
            return 0
        n = 0
        try:
            for a in self.pages(f"{GRAPH}/beta/servicePrincipals/microsoft.graph.agentIdentity"
                                f"?$select=id,appId,displayName", APPS_MAX, optional=True):
                if not a.get("id") or str(a["id"]) in matched:
                    continue
                o = _probe("entra", a.get("appId") or a.get("id"), a.get("displayName"), [],
                           agent=True, source_id=self.s["source_id"])
                if self.m.match(o):
                    matched[str(a["id"])] = o
                    n += 1
        except Skipped:
            self.notes.append("agent identities: not available to this credential or tenant")
        return n

    def _delegated(self, matched: dict) -> None:
        """Delegated consents: an admin for everyone (AllPrincipals) or one
        user at a time (Principal)."""
        if not matched:
            return
        try:
            for g in self.pages(f"{GRAPH}/v1.0/oauth2PermissionGrants", GRANTS_MAX, optional=True):
                o = matched.get(str(g.get("clientId") or ""))
                if o is None:
                    continue
                o.setdefault("_scopes", set()).update(str(g.get("scope") or "").split())
                if g.get("consentType") == "AllPrincipals":
                    o["_consent"] = "admin"
                elif g.get("consentType") == "Principal" and g.get("principalId"):
                    o.setdefault("_consented", set()).add(str(g["principalId"]))
                    if o.get("_consent") != "admin":
                        o["_consent"] = "user"
        except Skipped:
            self.notes.append("consents: grant DelegatedPermissionGrant.Read.All to read them")

    def _graph_roles(self) -> dict:
        try:
            body, _ = self.http.json(
                "GET", f"{GRAPH}/v1.0/servicePrincipals(appId='{GRAPH_APP_ID}')?$select=id,appRoles",
                headers=self._auth(), optional=True)
        except Skipped:
            return {}
        roles = body.get("appRoles") if isinstance(body, dict) else None
        return {str(r.get("id")): str(r.get("value") or "") for r in roles or [] if isinstance(r, dict)}

    def _app_permissions(self, matched: dict) -> None:
        """App permissions the AI app holds on its own (always admin-consented)."""
        roles = None
        for sp_id, o in matched.items():
            try:
                for a in self.pages(f"{GRAPH}/v1.0/servicePrincipals/{quote(sp_id, safe='')}/appRoleAssignments",
                                    200, optional=True):
                    if roles is None:
                        roles = self._graph_roles()
                    name = roles.get(str(a.get("appRoleId") or ""))
                    o.setdefault("_scopes", set()).add(
                        name or f"{str(a.get('resourceDisplayName') or 'app')[:60]}: app role")
                    o["_consent"] = "admin"
            except Skipped:
                self.notes.append("app permissions: grant Application.Read.All to read them")
                return

    def _assigned(self, matched: dict) -> None:
        for sp_id, o in matched.items():
            try:
                for a in self.pages(f"{GRAPH}/v1.0/servicePrincipals/{quote(sp_id, safe='')}/appRoleAssignedTo",
                                    USERS_PER_APP_MAX, optional=True):
                    if a.get("principalType") == "User" and a.get("principalId"):
                        o.setdefault("_assigned", set()).add(str(a["principalId"]))
            except Skipped:
                self.notes.append("assignments: grant Application.Read.All to read them")
                return

    def _names(self, matched: dict) -> None:
        """User object ids to sign-in names, for the users who consented or are
        assigned. Without User.Read.All the counts stay and the names do not."""
        ids = sorted({i for o in matched.values() for i in o.get("_consented", set()) | o.get("_assigned", set())})
        names: dict = {}
        try:
            for i in range(0, len(ids), 1000):
                body, _ = self.http.json("POST", f"{GRAPH}/v1.0/directoryObjects/getByIds",
                                         headers=self._auth(), optional=True,
                                         json={"ids": ids[i:i + 1000], "types": ["user"]})
                for u in (body.get("value") if isinstance(body, dict) else None) or []:
                    if isinstance(u, dict) and u.get("id") and u.get("userPrincipalName"):
                        names[str(u["id"])] = str(u["userPrincipalName"]).lower()
        except Skipped:
            if ids:
                self.notes.append("user names: grant User.Read.All to see who consented or is assigned")
        for o in matched.values():
            who = o.get("_consented", set()) | o.get("_assigned", set())
            o["users"] = sorted({names[i] for i in who if i in names})[:USERS_PER_APP_MAX]

    def _signins(self, matched: dict, cursor: int) -> int:
        """Who signed in to each matched app since the last poll (at most 30
        days back). Filtered by app on the server, so a busy tenant's other
        sign-ins are never read. Needs AuditLog.Read.All and Entra ID P1."""
        since = max(int(cursor or 0), self.now - SIGNIN_LOOKBACK_S)
        app_ids = {o["app_id"] for o in matched.values() if o.get("app_id") and not o.get("agent")}
        for app_id in sorted(app_ids):
            q = f"createdDateTime ge {_iso(since)} and appId eq '{app_id}'"
            url = f"{GRAPH}/v1.0/auditLogs/signIns?$top=1000&$filter={quote(q, safe='')}"
            seen: dict = {}
            try:
                for ev in self.pages(url, SIGNINS_PER_APP_MAX, optional=True):
                    upn = str(ev.get("userPrincipalName") or "").strip().lower()
                    at = _epoch(ev.get("createdDateTime"))
                    if upn and at and at > seen.get(upn, 0):
                        seen[upn] = at
            except Skipped:
                self.notes.append("sign-ins: grant AuditLog.Read.All (needs Entra ID P1 or P2)")
                return cursor
            for o in matched.values():
                if o.get("app_id") == app_id:
                    o["signins"] = dict(sorted(seen.items(), key=lambda kv: -kv[1])[:USERS_PER_APP_MAX])
        return self.now


# ── Okta ──────────────────────────────────────────────────────────────

OKTA_SCOPES = ("okta.apps.read", "okta.users.read", "okta.logs.read")
SSO_EVENTS = 200_000
_NOT_SSO = ("", "BOOKMARK")


def _okta_key(secret: str):
    """The service app's private key: PEM, or the JWK JSON Okta can download."""
    s = (secret or "").strip()
    if s.startswith("{"):
        from jwt.algorithms import RSAAlgorithm
        try:
            return RSAAlgorithm.from_jwk(s)
        except Exception:
            raise IdpError("credential", "the private key is not a valid RSA JWK")
    return s


def _okta_hosts(app: dict) -> list:
    """Every URL an Okta app integration names: OIDC redirect and login URIs,
    SAML endpoints, and URL-looking app settings."""
    st = app.get("settings") if isinstance(app.get("settings"), dict) else {}
    out = []
    oc = st.get("oauthClient") if isinstance(st.get("oauthClient"), dict) else {}
    out += [u for u in oc.get("redirect_uris") or [] if isinstance(u, str)]
    out += [oc.get(k) for k in ("initiate_login_uri", "client_uri") if isinstance(oc.get(k), str)]
    so = st.get("signOn") if isinstance(st.get("signOn"), dict) else {}
    out += [so.get(k) for k in ("ssoAcsUrl", "recipient", "destination", "audience", "defaultRelayState")
            if isinstance(so.get(k), str)]
    sa = st.get("app") if isinstance(st.get("app"), dict) else {}
    out += [v for v in sa.values() if isinstance(v, str) and v.startswith(("https://", "http://"))]
    return [u for u in out if u][:20]


class Okta:
    idp = "okta"

    def __init__(self, source: dict, secret: str, http: Http, matcher: Matcher, now: int):
        self.s, self.secret, self.http, self.m, self.now = source, secret, http, matcher, now
        self.origin = source["org_url"].rstrip("/")
        self.token = ""
        self.granted: list[str] = []
        self.notes: list[str] = []

    def _auth(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}

    def get_token(self) -> None:
        import jwt
        token_url = f"{self.origin}/oauth2/v1/token"
        cid = self.s["client_id"]
        now = int(time.time())
        try:
            assertion = jwt.encode({"iss": cid, "sub": cid, "aud": token_url, "iat": now, "exp": now + 300,
                                    "jti": uuid.uuid4().hex}, _okta_key(self.secret), algorithm="RS256",
                                   headers={"kid": self.s["key_id"]} if self.s.get("key_id") else None)
        except IdpError:
            raise
        except Exception:
            raise IdpError("credential", "the private key could not sign: paste the service app's RSA private key")
        try:
            body, _ = self.http.json("POST", token_url, data={
                "grant_type": "client_credentials", "scope": " ".join(OKTA_SCOPES),
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion})
        except IdpError as e:
            if "dpop" in e.detail.lower():
                raise IdpError("token", "this service app requires DPoP: turn off 'Require Demonstrating "
                                        "Proof of Possession' in its Okta settings")
            if e.code == "config" and e.detail.startswith("HTTP 4"):     # the token endpoint said no
                raise IdpError("token", e.detail)
            raise
        tok = body.get("access_token") if isinstance(body, dict) else None
        if not tok:
            raise IdpError("token", "no access token in the reply")
        self.token = tok
        self.granted = sorted(str(body.get("scope") or "").split())

    def pages(self, path: str, cap: int, *, params: Optional[dict] = None, optional: bool = False):
        """Rows from an Okta list, following `Link: rel="next"` on the same org."""
        url, n = f"{self.origin}{path}", 0
        while url and n < cap:
            body, resp = self.http.json("GET", url, headers=self._auth(), params=params, optional=optional)
            params = None                       # the next link carries them
            rows = body if isinstance(body, list) else []
            if not rows:
                return
            for row in rows:
                if isinstance(row, dict):
                    n += 1
                    yield row
                    if n >= cap:
                        return
            nxt = (resp.links.get("next") or {}).get("url")
            url = nxt if isinstance(nxt, str) and nxt.startswith(self.origin + "/") else None

    def test(self) -> dict:
        self.get_token()
        list(self.pages("/api/v1/apps", 1, params={"limit": 1}))
        return {"scopes": self.granted}

    def collect(self, cursor: int) -> tuple[list[dict], int, dict]:
        self.get_token()
        matched: dict[str, dict] = {}
        apps = 0
        for a in self.pages("/api/v1/apps", APPS_MAX, params={"limit": 200}):
            apps += 1
            if a.get("status") not in (None, "ACTIVE"):
                continue
            o = _probe("okta", a.get("id"), a.get("label") or a.get("name"), _okta_hosts(a),
                       oin_name=str(a.get("name") or "")[:100], source_id=self.s["source_id"])
            if a.get("id") and self.m.match(o):
                o["_sso"] = str(a.get("signOnMode") or "") not in _NOT_SSO
                matched[str(a["id"])] = o
        self._assigned(matched)
        self._app_grants(matched)
        new_cursor = cursor
        if self.s.get("signins", True) and matched:
            new_cursor = self._sso_events(matched, cursor)
        obs = []
        for o in matched.values():
            scopes = sorted(o.pop("_scopes", set()))
            users = sorted(o.pop("_users", set()))[:USERS_PER_APP_MAX]
            o["users"] = users
            o["grant"] = {"consent": "admin" if scopes else "none", "scopes": scopes,
                          "users_assigned": o.pop("_assigned_n", 0), "sso": o.pop("_sso", False)}
            obs.append(o)
        return obs, new_cursor, {"apps": apps, "matched": len(matched), "agents": 0,
                                 "grants": sum(1 for o in obs if o["grant"]["consent"] != "none"),
                                 "users": len({u for o in obs for u in o["users"]})}

    def _assigned(self, matched: dict) -> None:
        for app_id, o in matched.items():
            try:
                n = 0
                for u in self.pages(f"/api/v1/apps/{quote(app_id, safe='')}/users", USERS_PER_APP_MAX,
                                    params={"limit": 500}, optional=True):
                    n += 1
                    cred = u.get("credentials") if isinstance(u.get("credentials"), dict) else {}
                    prof = u.get("profile") if isinstance(u.get("profile"), dict) else {}
                    login = cred.get("userName") or prof.get("email")
                    if isinstance(login, str) and login.strip():
                        o.setdefault("_users", set()).add(login.strip().lower()[:200])
                o["_assigned_n"] = n
            except Skipped:
                self.notes.append("assignments: grant okta.apps.read and okta.users.read to read them")
                return

    def _app_grants(self, matched: dict) -> None:
        """Okta API scopes an AI app was granted on this org (an agent that can
        read the directory, for example). Needs okta.appGrants.read."""
        for app_id, o in matched.items():
            try:
                for g in self.pages(f"/api/v1/apps/{quote(app_id, safe='')}/grants", 200, optional=True):
                    if g.get("status", "ACTIVE") == "ACTIVE" and g.get("scopeId"):
                        o.setdefault("_scopes", set()).add(str(g["scopeId"])[:100])
            except Skipped:
                self.notes.append("Okta API grants: add okta.appGrants.read to see them")
                return

    def _sso_events(self, matched: dict, cursor: int) -> int:
        """Who signed in to each matched app, from the System Log, oldest first,
        so the watermark can stop exactly where a capped poll stopped."""
        since = max(int(cursor or 0), self.now - SIGNIN_LOOKBACK_S)
        params = {"since": _iso(since), "until": _iso(self.now), "limit": 1000, "sortOrder": "ASCENDING",
                  "filter": 'eventType eq "user.authentication.sso"'}
        last, n = since, 0
        try:
            for ev in self.pages("/api/v1/logs", SSO_EVENTS, params=params, optional=True):
                n += 1
                at = _epoch(ev.get("published"))
                last = max(last, at)
                actor = ev.get("actor") if isinstance(ev.get("actor"), dict) else {}
                login = str(actor.get("alternateId") or "").strip().lower()
                for t in ev.get("target") or []:
                    if not isinstance(t, dict) or t.get("type") != "AppInstance":
                        continue
                    o = matched.get(str(t.get("id") or ""))
                    if o is not None and login and at:
                        si = o.setdefault("signins", {})
                        si[login] = max(si.get(login, 0), at)
        except Skipped:
            self.notes.append("sign-ins: grant okta.logs.read to read them")
            return cursor
        for o in matched.values():
            if o.get("signins"):
                o["signins"] = dict(sorted(o["signins"].items(), key=lambda kv: -kv[1])[:USERS_PER_APP_MAX])
        return last if n >= SSO_EVENTS else self.now


# ── running a source ─────────────────────────────────────────────────

# ── GitHub (docs/specs/github-account-restriction-and-code-uploads.md, part C) ──

INSTALLATIONS_MAX = 1_000
GITHUB_API_VERSION = "2022-11-28"


def _github_hosts(profile: dict) -> list:
    """The app's own site (its `external_url`), never github.com itself: every
    app's GitHub page is on github.com, which says nothing about the app."""
    url = profile.get("external_url")
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        return []
    host = (urlsplit(url).hostname or "").lower()
    if not host or host == "github.com" or host.endswith((".github.com", ".github.io")):
        return []
    return [url]


def _github_scopes(perms) -> list:
    """`{"contents": "read"}` -> `["contents:read"]`."""
    if not isinstance(perms, dict):
        return []
    return sorted(f"{str(k)[:60]}:{str(v)[:10]}" for k, v in perms.items()
                  if isinstance(k, str) and v in ("read", "write", "admin"))[:50]


class GitHub:
    """A GitHub App the customer created and installed on its organisation,
    with organisation permission Administration: read. Reads which GitHub Apps
    are installed on the organisation, and what they may do."""
    idp = "github"

    def __init__(self, source: dict, secret: str, http: Http, matcher: Matcher, now: int):
        self.s, self.secret, self.http, self.m, self.now = source, secret, http, matcher, now
        self.api = (source.get("api_url") or f"https://{src.GITHUB_API_HOST}").rstrip("/")
        self.org = source["github_org"]
        self.token = ""
        self.granted: list[str] = []
        self.notes: list[str] = []

    def _headers(self, bearer: str) -> dict:
        return {"Authorization": f"Bearer {bearer}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": GITHUB_API_VERSION, "User-Agent": "votal-shield-discovery"}

    def _app_jwt(self) -> str:
        import jwt
        now = int(time.time())
        try:
            # iat 60 s back for clock drift; GitHub refuses an exp over 10 minutes.
            return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.s["client_id"]},
                              _okta_key(self.secret), algorithm="RS256")
        except IdpError:
            raise
        except Exception:
            raise IdpError("credential", "the private key could not sign: paste the GitHub App's "
                                         "private key (.pem)")

    def get_token(self) -> None:
        app_jwt = self._app_jwt()
        org = quote(self.org, safe="")
        try:
            inst, _ = self.http.json("GET", f"{self.api}/orgs/{org}/installation",
                                     headers=self._headers(app_jwt))
        except IdpError as e:
            if e.code == "config" and "404" in e.detail:
                raise IdpError("config", f"the GitHub App is not installed on {self.org}: "
                                         "install it on the organisation")
            if e.code == "token":
                raise IdpError("token", "GitHub refused the App: check the client ID and the private key")
            raise
        inst_id = inst.get("id") if isinstance(inst, dict) else None
        if not isinstance(inst_id, int):
            raise IdpError("unreachable", "no installation id in GitHub's reply")
        if inst.get("suspended_at"):
            raise IdpError("token", f"the GitHub App is suspended on {self.org}")
        try:
            body, _ = self.http.json("POST", f"{self.api}/app/installations/{inst_id}/access_tokens",
                                     headers=self._headers(app_jwt))
        except IdpError as e:
            if e.code == "permission":
                raise IdpError("token", "GitHub refused an installation token: the App may be suspended")
            raise
        tok = body.get("token") if isinstance(body, dict) else None
        if not isinstance(tok, str) or not tok:
            raise IdpError("token", "no installation token in GitHub's reply")
        self.token = tok
        self.granted = _github_scopes(body.get("permissions"))

    def installations(self, cap: int):
        """The organisation's app installations, following `Link: rel="next"`."""
        url = f"{self.api}/orgs/{quote(self.org, safe='')}/installations"
        params: Optional[dict] = {"per_page": 100}
        n = 0
        while url and n < cap:
            try:
                body, resp = self.http.json("GET", url, headers=self._headers(self.token), params=params)
            except IdpError as e:
                if e.code == "permission":
                    raise IdpError("permission", f"grant the GitHub App the organisation permission "
                                                 f"\"Administration: read\" on {self.org}")
                raise
            params = None
            rows = body.get("installations") if isinstance(body, dict) else None
            if not isinstance(rows, list) or not rows:
                return
            for row in rows:
                if isinstance(row, dict):
                    n += 1
                    yield row
                    if n >= cap:
                        return
            nxt = (resp.links.get("next") or {}).get("url")
            url = nxt if isinstance(nxt, str) and nxt.startswith(self.api + "/") else None

    def profile(self, slug: str, cache: dict) -> dict:
        """One app's public profile (name, owner, external_url), once a poll."""
        if slug not in cache:
            try:
                body, _ = self.http.json("GET", f"{self.api}/apps/{quote(slug, safe='')}",
                                         headers=self._headers(self.token), optional=True)
                cache[slug] = body if isinstance(body, dict) else {}
            except Skipped:
                cache[slug] = {}
        return cache[slug]

    def test(self) -> dict:
        self.get_token()
        list(self.installations(1))
        return {"scopes": self.granted}

    def collect(self, cursor: int) -> tuple[list[dict], int, dict]:
        self.get_token()
        cache: dict = {}
        obs: list[dict] = []
        apps = 0
        for inst in self.installations(INSTALLATIONS_MAX):
            apps += 1
            slug = str(inst.get("app_slug") or "").strip().lower()
            if not slug or inst.get("suspended_at"):
                continue
            prof = self.profile(slug, cache)
            owner = prof.get("owner") if isinstance(prof.get("owner"), dict) else {}
            o = _probe("github", slug, prof.get("name") or slug, _github_hosts(prof),
                       publisher=str(owner.get("login") or "")[:100], source_id=self.s["source_id"])
            if self.m.match(o):
                o["users"] = []
                o["grant"] = {"consent": "admin", "scopes": _github_scopes(inst.get("permissions")),
                              "repositories": inst.get("repository_selection")}
                obs.append(o)
        return obs, cursor, {"apps": apps, "matched": len(obs), "agents": 0, "grants": len(obs), "users": 0}


CONNECTORS = {"entra": Entra, "okta": Okta, "github": GitHub}


def _connector(source: dict, secret: str, http: Http, tenant_id: str, now: int):
    cls = CONNECTORS.get(source.get("idp"))
    if cls is None:
        raise IdpError("config", "this identity provider is not supported yet")
    return cls(source, secret, http, Matcher(tenant_id), now)


def _http(source: dict, *, transport=None, sleep=time.sleep, deadline=None) -> Http:
    if source.get("idp") == "okta":
        host = urlsplit(source.get("org_url") or "").hostname or ""

        def check(h: str) -> None:
            try:
                src.okta_origin(f"https://{h}", resolve_dns=transport is None)
            except src.SourceError as e:
                raise IdpError("config", str(e))
        return Http([host], transport=transport, sleep=sleep, deadline=deadline, check_host=check)
    if source.get("idp") == "github":
        host = urlsplit(source.get("api_url") or f"https://{src.GITHUB_API_HOST}").hostname or ""
        return Http([host], transport=transport, sleep=sleep, deadline=deadline)
    return Http([src.ENTRA_TOKEN_HOST, src.GRAPH_HOST], transport=transport, sleep=sleep, deadline=deadline)


def test_connection(tenant_id: str, source: dict, secret: str, *, transport=None) -> dict:
    """Fetch a token and make one read with a credential before it is saved.
    Returns {"scopes": [...]} (what Okta granted) or raises IdpError."""
    http = _http(source, transport=transport, sleep=lambda s: None)
    try:
        return _connector(source, secret, http, tenant_id, int(time.time())).test()
    finally:
        http.close()


def _secret(tenant_id: str, source: dict) -> str:
    from storage import vault_store
    try:
        value = vault_store.resolve_secret_value(tenant_id, source.get("secret_ref") or "")
    except Exception:
        raise IdpError("credential", "the secret vault could not open the credential")
    if not value:
        raise IdpError("credential", "credential missing: connect the source again")
    return value


def _error_event(tenant_id: str, source: dict, err: IdpError, now: int) -> None:
    """At most one `discovery_source_error` event per source per day."""
    from core.discovery import inventory as inv
    if src.take_lock(f"{tenant_id}:{source['source_id']}:error:{now // 86400}", 86400 * 2):
        inv._event(tenant_id, {"type": "discovery_source_error", "source_id": source["source_id"],
                               "idp": source.get("idp"), "error": err.code, "detail": err.detail, "at": now})


def poll_source(tenant_id: str, source_id: str, *, now: Optional[int] = None, transport=None,
                sleep: Callable[[float], None] = time.sleep) -> dict:
    """One poll of one source: read the IdP, record what matched, and store
    the source's status. Never raises; a failure leaves the inventory as it was."""
    from core.discovery import inventory as inv
    now = int(now or time.time())
    source = src.get_source(tenant_id, source_id)
    if source is None:
        return {"error": "gone"}
    http = None
    try:
        secret = _secret(tenant_id, source)
        http = _http(source, transport=transport, sleep=sleep, deadline=time.time() + SOURCE_BUDGET_S)
        conn = _connector(source, secret, http, tenant_id, now)
        obs, cursor, counts = conn.collect(src.get_cursor(tenant_id, source_id))
        for i in range(0, max(len(obs), 1), inv.OBS_MAX):
            if src.get_source(tenant_id, source_id) is None:          # removed mid-poll
                return {"error": "gone"}
            if obs[i:i + inv.OBS_MAX]:
                inv.record(tenant_id, "idp", obs[i:i + inv.OBS_MAX], now=now)
        if cursor and cursor != src.get_cursor(tenant_id, source_id):
            src.set_cursor(tenant_id, source_id, cursor)
        notes = sorted(set(conn.notes))[:10]
        src.update_status(tenant_id, source_id, last_poll_at=now, last_ok_at=now, last_error="",
                          last_counts=counts, notes=notes)
        return {"ok": True, "counts": counts, "notes": notes}
    except IdpError as e:
        msg = f"{e.code}: {e.detail}" if e.detail else e.code
        src.update_status(tenant_id, source_id, last_poll_at=now, last_error=msg)
        _error_event(tenant_id, source, e, now)
        return {"error": e.code, "detail": e.detail}
    except Exception:
        log.warning("idp discovery: %s/%s poll failed", tenant_id, source_id, exc_info=True)
        src.update_status(tenant_id, source_id, last_poll_at=now, last_error="unreachable: internal error")
        return {"error": "unreachable"}
    finally:
        if http is not None:
            http.close()
