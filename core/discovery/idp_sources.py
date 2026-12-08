"""Identity-provider discovery sources: the records, the poll bookkeeping and
the checks on what a source may point at. Spec: docs/specs/discovery-idp-source.md.

  discovery_idp_sources:{tenant}              HASH source_id -> JSON source record (at most 5)
  discovery_idp_tenants                       SET tenants with at least one source
  discovery_idp_cursor:{tenant}:{source_id}   the sign-in watermark, epoch seconds (40 days)
  discovery_idp_lock:{tenant}:{source_id}:{w} INCR: one poll per source per window

The credential is never in a record: it is sealed in the secret vault under
`secret_ref` (storage/vault_store.py) and read only by the poller.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Optional
from urllib.parse import urlsplit

IDPS = ("entra", "okta", "github")
SOURCES_MAX = 5
INTERVAL_DEFAULT_S = 21600
INTERVAL_MIN_S = 3600
INTERVAL_MAX_S = 86400
CURSOR_TTL_S = 40 * 86400
TENANTS_KEY = "discovery_idp_tenants"
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
#: An Entra tenant: a GUID or a verified domain such as contoso.onmicrosoft.com.
ENTRA_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
CLIENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
OKTA_SUFFIXES = (".okta.com", ".oktapreview.com", ".okta-emea.com", ".okta-gov.com", ".okta.mil")
ENTRA_TOKEN_HOST = "login.microsoftonline.com"
GRAPH_HOST = "graph.microsoft.com"
#: GitHub's API, or GitHub Enterprise Cloud with data residency
#: (api.<subdomain>.ghe.com). Nothing else: a source never points the poller
#: at a host the customer typed. docs/specs/github-account-restriction-and-code-uploads.md
GITHUB_API_HOST = "api.github.com"
GHE_API_HOST = re.compile(r"^api\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com$")
GITHUB_ORG = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
#: Fields a caller may see. The vault ref is a name, not a secret, but it is
#: an internal detail with nothing for the portal to do.
_PUBLIC = ("source_id", "idp", "enabled", "entra_tenant", "org_url", "client_id", "key_id",
           "github_org", "api_url",
           "poll_interval_s", "signins", "agents", "created_at", "updated_at", "created_by",
           "last_poll_at", "last_ok_at", "last_error", "last_counts", "notes", "warning")


class SourceError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def enabled() -> bool:
    """`SHIELD_DISCOVERY_IDP=off` stops the poller and refuses new sources."""
    return os.environ.get("SHIELD_DISCOVERY_IDP", "").strip().lower() not in ("off", "0", "false", "no")


# ── storage ───────────────────────────────────────────────────────────


def _r():
    from storage.tenant_store import _get_redis
    return _get_redis()


def _fb() -> dict:
    from storage.tenant_store import _fallback_store
    return _fallback_store


def _dec(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)


def _key(t: str) -> str:
    return f"discovery_idp_sources:{t}"


def _cursor_key(t: str, sid: str) -> str:
    return f"discovery_idp_cursor:{t}:{sid}"


def list_sources(tenant_id: str) -> list[dict]:
    r = _r()
    raw = (r.hgetall(_key(tenant_id)) or {}) if r else dict(_fb().get(_key(tenant_id)) or {})
    out = []
    for v in raw.values():
        try:
            rec = json.loads(_dec(v))
        except (TypeError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("source_id"):
            out.append(rec)
    return sorted(out, key=lambda s: (s.get("created_at") or 0, s["source_id"]))


def get_source(tenant_id: str, source_id: str) -> Optional[dict]:
    r = _r()
    raw = r.hget(_key(tenant_id), source_id) if r else (_fb().get(_key(tenant_id)) or {}).get(source_id)
    if raw is None:
        return None
    try:
        rec = json.loads(_dec(raw))
    except (TypeError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def put_source(tenant_id: str, rec: dict) -> None:
    payload = json.dumps(rec)
    r = _r()
    if r:
        r.hset(_key(tenant_id), rec["source_id"], payload)
        r.sadd(TENANTS_KEY, tenant_id)
    else:
        _fb().setdefault(_key(tenant_id), {})[rec["source_id"]] = payload
        _fb().setdefault(TENANTS_KEY, {})[tenant_id] = "1"


def update_status(tenant_id: str, source_id: str, **fields) -> Optional[dict]:
    """Merge poll status into a record that still exists; never re-create one."""
    rec = get_source(tenant_id, source_id)
    if rec is None:
        return None
    rec.update(fields)
    put_source(tenant_id, rec)
    return rec


def delete_source(tenant_id: str, source_id: str) -> bool:
    r = _r()
    if r:
        gone = bool(r.hdel(_key(tenant_id), source_id))
        r.delete(_cursor_key(tenant_id, source_id))
        if not r.hlen(_key(tenant_id)):
            r.srem(TENANTS_KEY, tenant_id)
        return gone
    h = _fb().get(_key(tenant_id)) or {}
    gone = h.pop(source_id, None) is not None
    _fb().pop(_cursor_key(tenant_id, source_id), None)
    if not h:
        (_fb().get(TENANTS_KEY) or {}).pop(tenant_id, None)
    return gone


def tenants() -> list[str]:
    r = _r()
    raw = (r.smembers(TENANTS_KEY) or []) if r else list(_fb().get(TENANTS_KEY) or [])
    return sorted(_dec(t) for t in raw)


def get_cursor(tenant_id: str, source_id: str) -> int:
    r = _r()
    raw = r.get(_cursor_key(tenant_id, source_id)) if r else _fb().get(_cursor_key(tenant_id, source_id))
    try:
        return int(_dec(raw)) if raw is not None else 0
    except ValueError:
        return 0


def set_cursor(tenant_id: str, source_id: str, at: int) -> None:
    r = _r()
    if r:
        r.setex(_cursor_key(tenant_id, source_id), CURSOR_TTL_S, str(int(at)))
    else:
        _fb()[_cursor_key(tenant_id, source_id)] = str(int(at))


def take_lock(name: str, ttl: int) -> bool:
    """True for the first caller of `name` until it expires (INCR, as the
    device watch does), so two admin replicas never run the same poll."""
    key = f"discovery_idp_lock:{name}"
    r = _r()
    if r:
        n = int(r.incr(key))
        if n == 1:
            r.expire(key, max(1, int(ttl)))
        return n == 1
    locks = _fb().setdefault("_discovery_idp_locks", {})
    now = time.time()
    exp = locks.get(key)
    if exp and exp > now:
        return False
    locks[key] = now + ttl
    return True


def public(rec: dict) -> dict:
    return {k: rec.get(k) for k in _PUBLIC if k in rec}


# ── what a source may point at ────────────────────────────────────────


def _extra_okta_hosts() -> set:
    raw = os.environ.get("SHIELD_DISCOVERY_IDP_OKTA_HOSTS", "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def okta_origin(url: str, *, resolve_dns: bool = False) -> str:
    """`https://<org host>` for an Okta org URL, or SourceError. Only Okta's
    own domains, or hosts the operator lists in SHIELD_DISCOVERY_IDP_OKTA_HOSTS
    (custom domains). `resolve_dns` also checks every address is public, which
    the poller does before it calls the host."""
    raw = str(url or "").strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        raise SourceError("org_url: not a URL")
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host or parts.username or parts.password or parts.port not in (None, 443):
        raise SourceError("org_url: an https:// Okta org URL, such as https://acme.okta.com")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise SourceError("org_url: the org URL only, with no path")
    if not (host.endswith(OKTA_SUFFIXES) or host in _extra_okta_hosts()):
        raise SourceError("org_url: an Okta domain (*.okta.com, *.oktapreview.com, *.okta-emea.com); "
                          "list a custom domain in SHIELD_DISCOVERY_IDP_OKTA_HOSTS")
    origin = f"https://{host}"
    from core.url_safety import UnsafeURLError, validate_outbound_url
    try:
        validate_outbound_url(origin + "/", purpose="idp-discovery", check_env_allowlist=False,
                              resolve_dns=resolve_dns)
    except UnsafeURLError:
        raise SourceError("org_url: not a public address")
    return origin


def validate_new(body: dict, existing: list[dict]) -> dict:
    """The record for a new source (without the credential), or SourceError."""
    idp = str(body.get("idp") or "").strip().lower()
    if idp not in IDPS:
        raise SourceError("idp: entra, okta or github")
    sid = str(body.get("source_id") or "").strip()
    if not SOURCE_ID.match(sid):
        raise SourceError("source_id: lowercase letters, digits and -, at most 40")
    if any(s["source_id"] == sid for s in existing):
        raise SourceError("source_id: already in use", 409)
    if len(existing) >= SOURCES_MAX:
        raise SourceError(f"at most {SOURCES_MAX} identity-provider sources per tenant")
    client_id = str(body.get("client_id") or "").strip()
    if not CLIENT_ID.match(client_id):
        raise SourceError("client_id: the app's client id")
    rec = {"source_id": sid, "idp": idp, "enabled": True, "client_id": client_id,
           "entra_tenant": "", "org_url": "", "key_id": "", "secret_ref": f"idp:{sid}",
           "poll_interval_s": interval(body.get("poll_interval_s")),
           "signins": body.get("signins") is not False, "agents": body.get("agents") is not False,
           "last_poll_at": 0, "last_ok_at": 0, "last_error": "", "last_counts": {}, "notes": []}
    if idp == "github":
        org = str(body.get("github_org") or "").strip()
        if not GITHUB_ORG.match(org):
            raise SourceError("github_org: the organisation's login, such as acme-corp")
        rec.update(github_org=org, api_url=github_api(body.get("api_url")), signins=False, agents=False)
    elif idp == "entra":
        tenant = str(body.get("entra_tenant") or "").strip()
        if not ENTRA_TENANT.match(tenant):
            raise SourceError("entra_tenant: the directory (tenant) id or a verified domain")
        rec["entra_tenant"] = tenant
    else:
        rec["org_url"] = okta_origin(body.get("org_url"))
        kid = str(body.get("key_id") or "").strip()
        if kid and not CLIENT_ID.match(kid):
            raise SourceError("key_id: the key id (kid) Okta shows for the public key")
        rec["key_id"] = kid
    return rec


def interval(v) -> int:
    if v is None or v == "":
        return INTERVAL_DEFAULT_S
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise SourceError(f"poll_interval_s: {INTERVAL_MIN_S} to {INTERVAL_MAX_S}")
    if not INTERVAL_MIN_S <= n <= INTERVAL_MAX_S:
        raise SourceError(f"poll_interval_s: {INTERVAL_MIN_S} to {INTERVAL_MAX_S}")
    return n


def github_api(url) -> str:
    """`https://api.github.com` (the default), or `https://api.<sub>.ghe.com`."""
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        return f"https://{GITHUB_API_HOST}"
    try:
        parts = urlsplit(raw)
    except ValueError:
        raise SourceError("api_url: not a URL")
    host = (parts.hostname or "").lower()
    if (parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443)
            or parts.path not in ("", "/") or parts.query or parts.fragment
            or not (host == GITHUB_API_HOST or GHE_API_HOST.match(host))):
        raise SourceError("api_url: https://api.github.com, or https://api.<subdomain>.ghe.com "
                          "for GitHub Enterprise Cloud with data residency")
    return f"https://{host}"


def credential_binding(rec: dict) -> str:
    """The one host the vault lets this source's credential be used for."""
    if rec["idp"] == "github":
        return urlsplit(rec.get("api_url") or f"https://{GITHUB_API_HOST}").hostname
    return ENTRA_TOKEN_HOST if rec["idp"] == "entra" else urlsplit(rec["org_url"]).hostname
