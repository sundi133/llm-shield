"""Agent operators and their public keys (spec know-your-agent, 3.1).

An operator is a directory origin, e.g. `https://chatgpt.com`. Its keys come
from `{origin}/.well-known/http-message-signatures-directory`, a JWKS of
Ed25519 keys indexed by their RFC 7638 thumbprint.

- Only operators in the registry are ever fetched: the URL never comes from
  a request. Fetches are https only, to public addresses only
  (core/url_safety.py), no redirects, 64 KB, 5 s.
- The scoring worker refreshes every SHIELD_KYA_OPERATOR_REFRESH_S (one
  replica at a time, through a Redis lock). The last good keys stay usable
  for 48 h when a fetch fails.
- The collector reads a process-local snapshot, refreshed from Redis once a
  minute, so verifying a request never waits on Redis or the network.

Redis keys (configuration, main Redis):
    kya:operators             hash, origin -> {"name", "added_by"} (Votal additions)
    kya:opkeys:{origin}       JSON {"keys": {kid: jwk}, "fetched", "expires", "error"}, TTL 48 h
    kya:refresh_lock          SET NX, TTL = the refresh interval
    kya:{t}:operators         hash, origin -> {"name", "added_by", "status"} (task 3): a tenant's
                              own operators (status "active"), or Votal's it removed ("removed")
    kya:extra_origins         hash, origin -> JSON list of tenants that added it, so the
                              worker refreshes tenant operators too
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import threading
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

log = logging.getLogger("shield.kya.registry")

DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
KEEP_S = 48 * 3600
MAX_BYTES = 64 * 1024
MAX_KEYS = 50
TIMEOUT_S = 5.0
SNAPSHOT_S = 60.0

# Operators known to sign with Web Bot Auth. A seeded origin verifies nothing
# until its directory has been fetched and holds Ed25519 keys.
SEED_OPERATORS = {
    "https://chatgpt.com": "ChatGPT agent (OpenAI)",
}

MAX_TENANT_OPERATORS = 200
TENANT_SNAPSHOT_MAX = 5000

_mem: dict = {}
_snap: dict = {"at": 0.0, "keys": {}, "names": {}}
_tsnap: dict[str, dict] = {}         # tenant -> {"at", "keys", "names"}
_snap_lock = threading.Lock()


def _r():
    from storage import tenant_store
    return tenant_store._get_redis()


def _decode(v):
    return v.decode() if isinstance(v, bytes) else v


def refresh_interval_s() -> int:
    try:
        v = int(os.environ.get("SHIELD_KYA_OPERATOR_REFRESH_S", "3600") or 3600)
    except ValueError:
        return 3600
    return v if v >= 60 else 3600


def normalize_origin(value: str) -> str:
    """`https://host[:port]`, lower case, or '' when it isn't an https origin.
    A Signature-Agent naming the directory itself maps to its origin."""
    v = (value or "").strip().strip('"').strip()
    try:
        u = urlsplit(v)
    except ValueError:
        return ""
    if u.scheme.lower() != "https" or not u.hostname or u.username or u.password:
        return ""
    if u.path not in ("", "/", DIRECTORY_PATH) or u.query or u.fragment:
        return ""
    try:
        port = u.port
    except ValueError:
        return ""
    host = u.hostname.lower()
    return f"https://{host}" if port in (None, 443) else f"https://{host}:{port}"


def operators() -> dict[str, dict]:
    """origin -> {"name", "added_by"}: the seed list, SHIELD_KYA_OPERATORS
    (comma-separated origins) and Votal's additions in Redis."""
    out = {o: {"name": n, "added_by": "votal"} for o, n in SEED_OPERATORS.items()}
    for raw in (os.environ.get("SHIELD_KYA_OPERATORS", "") or "").split(","):
        o = normalize_origin(raw)
        if o and o not in out:
            out[o] = {"name": urlsplit(o).hostname, "added_by": "env"}
    r = _r()
    try:
        extra = r.hgetall("kya:operators") if r is not None else {}
    except Exception as e:          # noqa: BLE001 - the seed list still works
        log.warning("kya operators read failed: %s", type(e).__name__)
        extra = {}
    for k, v in (extra or {}).items():
        o = normalize_origin(_decode(k))
        if not o or o in out:
            continue
        try:
            rec = json.loads(_decode(v))
        except (TypeError, ValueError):
            rec = {}
        out[o] = {"name": str((rec or {}).get("name") or urlsplit(o).hostname)[:80], "added_by": "votal"}
    return out


# ── keys ─────────────────────────────────────────────────────────────────

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def thumbprint(jwk: dict) -> str:
    """RFC 7638 for an OKP key: SHA-256 over crv, kty, x, sorted, no spaces."""
    canon = json.dumps({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}, separators=(",", ":"), sort_keys=True)
    return _b64u(hashlib.sha256(canon.encode()).digest())


def _x_bytes(x) -> Optional[bytes]:
    if not isinstance(x, str) or len(x) > 64:
        return None
    try:
        raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    except (ValueError, TypeError):
        return None
    return raw if len(raw) == 32 else None


def parse_directory(body: bytes) -> dict[str, dict]:
    """kid (thumbprint) -> {"kty", "crv", "x"} for every Ed25519 key in a
    JWKS body. Other key types are skipped; a malformed body raises."""
    if len(body) > MAX_BYTES:
        raise ValueError("directory too large")
    doc = json.loads(body)
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        raise ValueError("no keys array")
    out: dict[str, dict] = {}
    for k in keys[:MAX_KEYS]:
        if not isinstance(k, dict) or k.get("kty") != "OKP" or k.get("crv") != "Ed25519":
            continue
        if _x_bytes(k.get("x")) is None:
            continue
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": k["x"]}
        out[thumbprint(jwk)] = jwk
    return out


def _http_get(url: str) -> bytes:
    """GET with the SSRF guard, no redirects, a size cap and a timeout."""
    import httpx

    from core.url_safety import validate_outbound_url

    validate_outbound_url(url, purpose="kya-directory", check_env_allowlist=False)
    headers = {"accept": "application/http-message-signatures-directory+json, application/json"}
    with httpx.Client(timeout=TIMEOUT_S, follow_redirects=False) as c:
        with c.stream("GET", url, headers=headers) as resp:
            if resp.status_code != 200:
                raise ValueError(f"status {resp.status_code}")
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > MAX_BYTES:
                    raise ValueError("directory too large")
            return bytes(buf)


def _load(origin: str) -> Optional[dict]:
    r = _r()
    k = f"kya:opkeys:{origin}"
    raw = _decode(_mem.get(k) if r is None else r.get(k))
    try:
        rec = json.loads(raw) if raw else None
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def _save(origin: str, rec: dict, now: float) -> None:
    ttl = int(max(60, float(rec.get("expires") or 0) - now))
    r = _r()
    k = f"kya:opkeys:{origin}"
    if r is None:
        _mem[k] = json.dumps(rec)
    else:
        r.set(k, json.dumps(rec), ex=ttl)


def refresh_one(origin: str, now: Optional[float] = None,
                fetch: Callable[[str], bytes] = None) -> dict:
    """Fetch one operator's directory. On failure the last good keys are kept
    until their own expiry and the error is recorded for the portal."""
    now = time.time() if now is None else now
    fetch = fetch or _http_get
    try:
        keys = parse_directory(fetch(origin + DIRECTORY_PATH))
        if not keys:
            raise ValueError("no Ed25519 keys")
        rec = {"keys": keys, "fetched": now, "expires": now + KEEP_S, "error": ""}
    except Exception as e:          # noqa: BLE001 - recorded, the old keys stay
        prev = _load(origin) or {}
        msg = str(e)[:120] if isinstance(e, ValueError) else type(e).__name__
        rec = {"keys": prev.get("keys") or {}, "fetched": prev.get("fetched") or 0,
               "expires": prev.get("expires") or now, "error": msg}
        log.warning("kya directory %s: %s", origin, msg)
    _save(origin, rec, now)
    return rec


def refresh_all(now: Optional[float] = None, fetch: Callable[[str], bytes] = None) -> dict:
    origins = list(operators()) + [o for o in _extra_origins() if o not in operators()]
    return {o: refresh_one(o, now, fetch) for o in origins}


def maybe_refresh(now: Optional[float] = None, fetch: Callable[[str], bytes] = None,
                  background: bool = True) -> bool:
    """Refresh when this replica wins the interval's lock. Background by
    default, so a slow directory never delays a scoring cycle."""
    r = _r()
    ttl = refresh_interval_s()
    if r is None:
        now_ = time.time() if now is None else now
        if float(_mem.get("kya:refresh_lock") or 0) > now_:
            return False
        _mem["kya:refresh_lock"] = str(now_ + ttl)
    elif not r.set("kya:refresh_lock", str(os.getpid()), nx=True, ex=ttl):
        return False
    if background:
        threading.Thread(target=refresh_all, args=(now, fetch), daemon=True, name="kya-refresh").start()
    else:
        refresh_all(now, fetch)
    return True


def snapshot(now: Optional[float] = None) -> dict:
    """{"keys": {origin: {kid: jwk}}, "names": {origin: name}}, unexpired
    keys only, re-read from Redis at most once a minute per process."""
    now = time.time() if now is None else now
    with _snap_lock:
        if now - _snap["at"] < SNAPSHOT_S:
            return {"keys": _snap["keys"], "names": _snap["names"]}
    keys, names = {}, {}
    try:
        for origin, meta in operators().items():
            names[origin] = meta["name"]
            rec = _load(origin) or {}
            if float(rec.get("expires") or 0) > now and isinstance(rec.get("keys"), dict):
                keys[origin] = rec["keys"]
    except Exception as e:          # noqa: BLE001 - keep the previous snapshot
        log.warning("kya snapshot failed: %s", type(e).__name__)
        with _snap_lock:
            _snap["at"] = now
            return {"keys": _snap["keys"], "names": _snap["names"]}
    with _snap_lock:
        _snap.update(at=now, keys=keys, names=names)
    return {"keys": keys, "names": names}


def status(now: Optional[float] = None, tenant: Optional[str] = None) -> list[dict]:
    """Per operator: key count, last fetch, error. With a tenant: that
    tenant's operators, including Votal's it removed (marked)."""
    now = time.time() if now is None else now
    out = []
    ops = operators() if tenant is None else operators_for(tenant, include_removed=True)
    for origin, meta in ops.items():
        rec = _load(origin) or {}
        live = float(rec.get("expires") or 0) > now
        row = {"origin": origin, "name": meta["name"], "added_by": meta["added_by"],
               "keys": len(rec.get("keys") or {}) if live else 0,
               "fetched": rec.get("fetched") or None, "error": rec.get("error") or ""}
        if tenant is not None:
            row["removed"] = meta.get("status") == "removed"
        out.append(row)
    return out


# ── a tenant's own operators (task 3) ────────────────────────────────────

def _hgetall(key: str) -> dict:
    r = _r()
    if r is None:
        return dict(_mem.get(key) or {})
    return {_decode(k): _decode(v) for k, v in (r.hgetall(key) or {}).items()}


def _hset(key: str, field: str, value: str) -> None:
    r = _r()
    if r is None:
        _mem.setdefault(key, {})[field] = value
    else:
        r.hset(key, field, value)


def _hdel(key: str, field: str) -> None:
    r = _r()
    if r is None:
        (_mem.get(key) or {}).pop(field, None)
    else:
        r.hdel(key, field)


def _tenant_rows(tenant: str) -> dict[str, dict]:
    out = {}
    for k, v in _hgetall(f"kya:{tenant}:operators").items():
        o = normalize_origin(k)
        try:
            rec = json.loads(v)
        except (TypeError, ValueError):
            continue
        if o and isinstance(rec, dict):
            out[o] = rec
    return out


def _extra_origins() -> dict[str, list]:
    out = {}
    try:
        rows = _hgetall("kya:extra_origins")
    except Exception as e:          # noqa: BLE001 - Votal's operators still refresh
        log.warning("kya extra origins read failed: %s", type(e).__name__)
        return out
    for k, v in rows.items():
        o = normalize_origin(k)
        try:
            tenants = json.loads(v)
        except (TypeError, ValueError):
            tenants = []
        if o and isinstance(tenants, list) and tenants:
            out[o] = tenants
    return out


def operators_for(tenant: str, include_removed: bool = False) -> dict[str, dict]:
    """Votal's operators, minus the ones this tenant removed, plus its own."""
    out = operators()
    for o, rec in _tenant_rows(tenant).items():
        if rec.get("status") == "removed":
            if o in out:
                if include_removed:
                    out[o] = {**out[o], "status": "removed"}
                else:
                    del out[o]
        elif o not in out:
            out[o] = {"name": str(rec.get("name") or urlsplit(o).hostname)[:80], "added_by": "tenant"}
    return out


def add_tenant_operator(tenant: str, origin_raw: str, name: str = "", who: str = "",
                        now: Optional[float] = None, fetch: Callable[[str], bytes] = None) -> dict:
    """Add an operator for one tenant (or restore a Votal one it removed).
    Its directory is fetched once first: an origin with no Ed25519 keys is
    refused, so a typo never sits in the list verifying nothing."""
    origin = normalize_origin(origin_raw)
    if not origin:
        raise ValueError("the operator must be an https origin, like https://chatgpt.com")
    rows = _tenant_rows(tenant)
    if origin in operators():
        if rows.get(origin, {}).get("status") == "removed":
            _hdel(f"kya:{tenant}:operators", origin)
        _forget_tenant_snapshot(tenant)
        return {"origin": origin, "added_by": "votal", "restored": True}
    if origin not in rows and len(rows) >= MAX_TENANT_OPERATORS:
        raise ValueError(f"at most {MAX_TENANT_OPERATORS} operators per tenant")
    rec = refresh_one(origin, now, fetch)
    if not rec.get("keys"):
        raise ValueError(f"couldn't read Ed25519 keys from {origin}{DIRECTORY_PATH}: "
                         f"{rec.get('error') or 'none found'}")
    label = (name or "").strip()[:80] or urlsplit(origin).hostname
    _hset(f"kya:{tenant}:operators", origin,
          json.dumps({"name": label, "added_by": (who or "")[:120], "status": "active"}))
    extra = _extra_origins()
    tenants = sorted(set(extra.get(origin, [])) | {tenant})
    _hset("kya:extra_origins", origin, json.dumps(tenants))
    _forget_tenant_snapshot(tenant)
    return {"origin": origin, "name": label, "added_by": "tenant", "keys": len(rec["keys"])}


def remove_tenant_operator(tenant: str, origin_raw: str, who: str = "") -> dict:
    """Remove a tenant's own operator, or opt this tenant out of one of
    Votal's (its agents are then unverified for this tenant). KeyError when
    the tenant has no such operator."""
    origin = normalize_origin(origin_raw)
    rows = _tenant_rows(tenant)
    if origin and origin in operators():
        _hset(f"kya:{tenant}:operators", origin,
              json.dumps({"name": operators()[origin]["name"], "added_by": (who or "")[:120], "status": "removed"}))
        _forget_tenant_snapshot(tenant)
        return {"origin": origin, "removed": True, "added_by": "votal"}
    if not origin or origin not in rows:
        raise KeyError(origin_raw)
    _hdel(f"kya:{tenant}:operators", origin)
    extra = _extra_origins()
    rest = sorted(set(extra.get(origin, [])) - {tenant})
    if rest:
        _hset("kya:extra_origins", origin, json.dumps(rest))
    else:
        _hdel("kya:extra_origins", origin)
    _forget_tenant_snapshot(tenant)
    return {"origin": origin, "removed": True, "added_by": "tenant"}


def _forget_tenant_snapshot(tenant: str) -> None:
    with _snap_lock:
        _tsnap.pop(tenant, None)


def tenant_snapshot(tenant: str, now: Optional[float] = None) -> dict:
    """snapshot() for one tenant: Votal's operators minus the ones it
    removed, plus its own. Re-read at most once a minute per process."""
    now = time.time() if now is None else now
    with _snap_lock:
        hit = _tsnap.get(tenant)
        if hit and now - hit["at"] < SNAPSHOT_S:
            return {"keys": hit["keys"], "names": hit["names"]}
    base = snapshot(now)
    try:
        rows = _tenant_rows(tenant)
    except Exception as e:          # noqa: BLE001 - Votal's operators still verify
        log.warning("kya tenant operators read failed: %s", type(e).__name__)
        return base
    keys, names = dict(base["keys"]), dict(base["names"])
    for o, rec in rows.items():
        if rec.get("status") == "removed":
            keys.pop(o, None)
            names.pop(o, None)
        elif o not in names:
            names[o] = str(rec.get("name") or urlsplit(o).hostname)[:80]
            k = _load(o) or {}
            if float(k.get("expires") or 0) > now and isinstance(k.get("keys"), dict):
                keys[o] = k["keys"]
    with _snap_lock:
        if len(_tsnap) >= TENANT_SNAPSHOT_MAX:
            _tsnap.clear()
        _tsnap[tenant] = {"at": now, "keys": keys, "names": names}
    return {"keys": keys, "names": names}


def _reset_memory_for_tests() -> None:
    _mem.clear()
    with _snap_lock:
        _snap.update(at=0.0, keys={}, names={})
        _tsnap.clear()
