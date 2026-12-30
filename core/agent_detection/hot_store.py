"""Where agent detection keeps its keys (docs/specs/agd-separate-redis.md, phase 1).

Two classes of `agd:` key:

  hot     derived from traffic and rebuilt from new traffic within its TTL:
          streams, cursors, sessions, fleets, stats, trap codes, indicators,
          proof addresses, notification state (section 3.1)
  config  what the customer set up and must not lose: site keys, settings,
          the decoy seed, feed tokens, the enforcement log (section 3.2)

`config()` is always the shared Redis (`tenant_store._get_redis()`).
`hot()` is the same object unless an AGD store is configured:

  SHIELD_AGD_REDIS_URL                       redis:// or rediss:// (redis-py)
  SHIELD_AGD_UPSTASH_REDIS_REST_URL/_TOKEN   Upstash REST; both set wins
  SHIELD_AGD_REDIS=shared                    force the shared Redis (rollback)
  SHIELD_AGD_REDIS_TIMEOUT_S                 socket timeout, default 2 (connect: min(1, this))
  SHIELD_AGD_REDIS_BREAKER_S                 breaker open time, default 5

With an AGD store, `hot()` hands back a guarded client: a lost connection or a
timeout opens a short breaker and raises `AgdStoreUnavailable`; while it is
open every call fails at once, with no network wait. A misconfigured AGD store
never falls back to the shared Redis or to memory: a process writing hot keys
where the others don't read them is a silent split brain.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from typing import Optional

log = logging.getLogger("shield.agent_detection.hot_store")

DEFAULT_TIMEOUT_S = 2.0
DEFAULT_BREAKER_S = 5.0

# Section 3 routing table. Templates use {t} for the tenant; anything after the
# fixed prefix (a session, a code, a date) is a wildcard. The drift test checks
# every key template in core/agent_detection against these.
HOT_FAMILIES = (
    "agd:{t}:requests", "agd:{t}:beacons", "agd:{t}:cursor:", "agd:{t}:worker_lock",
    "agd:{t}:sess:", "agd:{t}:sessions", "agd:{t}:stats:", "agd:{t}:fleet:", "agd:{t}:fleets",
    "agd:{t}:trapcode:", "agd:{t}:ind", "agd:{t}:indicators", "agd:{t}:revoked",
    "agd:{t}:proofip:", "agd:{t}:proofips", "agd:{t}:humannets",
    "agd:{t}:fleet_sigs", "agd:{t}:fleets_published",
    "agd:{t}:notify_state", "agd:{t}:notify_queue", "agd:{t}:notify_count", "agd:{t}:notify_tests:",
    "agd:{t}:ntf:",
    # planned by tagless task 3 (tagless spec section 3)
    "agd:{t}:cli:", "agd:{t}:clients",
    "agd:store_id",             # the AGD store's own random id (on the AGD store)
    "agd:summaries_store",      # hash: role -> "<redis|clickhouse>|<unix s>" (phase 2, spec 10.7)
)
CONFIG_FAMILIES = (
    "agd:sitekey:", "agd:{t}:sitekeys", "agd:tag_tenants",
    "agd:{t}:tagless", "agd:{t}:decoys", "agd:{t}:enforcement", "agd:{t}:enforcement_log",
    "agd:{t}:notify", "agd:feedtoken:", "agd:{t}:feedtokens",
    "agd:hot_store",            # split-mode marker, so a shared-mode process can tell (section 7)
)
# `indicators.get_json/set_json(tenant, name)` names, by class.
HOT_JSON = frozenset({"fleet_sigs", "fleets_published", "notify_state"})
CONFIG_JSON = frozenset({"enforcement", "notify"})


_GLOBAL_PREFIXES = ("agd:sitekey:", "agd:feedtoken:", "agd:tag_tenants", "agd:hot_store", "agd:store_id",
                    "agd:summaries_store")


def _matches(template: str, key: str) -> bool:
    return key.startswith(template) if template.endswith(":") else key == template


def key_class(key: str) -> Optional[str]:
    """"hot", "config", or None (not an agd key, or unclassified) for a
    concrete key such as `agd:acme:sess:0123...`."""
    if not key.startswith("agd:"):
        return None
    if key.startswith(_GLOBAL_PREFIXES):
        norm = key
    else:
        parts = key.split(":", 2)                # agd, tenant, rest
        if len(parts) < 3:
            return None
        norm = "agd:{t}:" + parts[2]
    hot_ = any(_matches(f, norm) for f in HOT_FAMILIES)
    cfg_ = any(_matches(f, norm) for f in CONFIG_FAMILIES)
    if hot_ == cfg_:
        return None
    return "hot" if hot_ else "config"


class AgdStoreUnavailable(ConnectionError):
    """The AGD store is down, slow, open-breakered or misconfigured. A
    ConnectionError, so every existing `except Exception` site catches it."""


def json_class(name: str) -> str:
    """"hot" or "config" for an `indicators.get_json/set_json` name. An
    unlisted name is a bug: a new key must be classified (section 3.3)."""
    if name in HOT_JSON:
        return "hot"
    if name in CONFIG_JSON:
        return "config"
    raise KeyError(f"agd json key {name!r} is not classified in hot_store")


# ── configuration ────────────────────────────────────────────────────────


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def _float(name: str, default: float) -> float:
    try:
        v = float(_env(name) or default)
    except ValueError:
        return default
    return v if v > 0 else default


def _wanted() -> bool:
    return bool(_env("SHIELD_AGD_REDIS_URL") or _env("SHIELD_AGD_UPSTASH_REDIS_REST_URL")
                or _env("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN"))


def split() -> bool:
    """True when an AGD store var is set and SHIELD_AGD_REDIS is not `shared`."""
    return _wanted() and _env("SHIELD_AGD_REDIS").lower() != "shared"


def _config_error() -> Optional[str]:
    """Why the AGD store settings are unusable, or None. Names no host or token."""
    up_url, up_tok = _env("SHIELD_AGD_UPSTASH_REDIS_REST_URL"), _env("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN")
    if up_url or up_tok:
        if not (up_url and up_tok):
            return "set both SHIELD_AGD_UPSTASH_REDIS_REST_URL and SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN"
        if not up_url.startswith(("http://", "https://")):
            return "SHIELD_AGD_UPSTASH_REDIS_REST_URL must start with https://"
        return None
    url = _env("SHIELD_AGD_REDIS_URL")
    if not url.startswith(("redis://", "rediss://", "unix://")):
        return "SHIELD_AGD_REDIS_URL must start with redis:// or rediss://"
    return None


def _backend() -> str:
    if _env("SHIELD_AGD_UPSTASH_REDIS_REST_URL") or _env("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN"):
        return "upstash"
    return "redis"


def _host(url: str) -> str:
    """The host part only, for logs: never credentials."""
    rest = url.split("://", 1)[-1]
    return rest.rsplit("@", 1)[-1].split("/", 1)[0]


# ── the breaker and the guarded client ───────────────────────────────────


class _Breaker:
    def __init__(self):
        self._lock = threading.Lock()
        self.open_until = 0.0

    def is_open(self, now: Optional[float] = None) -> bool:
        return (time.monotonic() if now is None else now) < self.open_until

    def trip(self, now: Optional[float] = None) -> None:
        with self._lock:
            self.open_until = (time.monotonic() if now is None else now) + _float(
                "SHIELD_AGD_REDIS_BREAKER_S", DEFAULT_BREAKER_S)

    def reset(self) -> None:
        with self._lock:
            self.open_until = 0.0


_breaker = _Breaker()


def _outage_types() -> tuple:
    """Errors that mean "the store is not there", as opposed to a bad command
    (WRONGTYPE, OOM, bad arguments), which pass through and leave the breaker
    closed."""
    types: list = [ConnectionError, TimeoutError]        # builtins, incl. socket timeouts
    try:
        import redis.exceptions as rx
        types += [rx.ConnectionError, rx.TimeoutError]
    except ImportError:         # pragma: no cover - redis is a declared dependency
        pass
    try:
        import httpx
        types.append(httpx.TransportError)
    except ImportError:         # pragma: no cover - httpx is a declared dependency
        pass
    return tuple(types)


def _guard(fn):
    def call(*a, **k):
        if _breaker.is_open():
            raise AgdStoreUnavailable("agent detection store unavailable (breaker open)")
        try:
            return fn(*a, **k)
        except AgdStoreUnavailable:
            raise
        except _outage_types() as exc:
            _breaker.trip()
            log.warning("agent detection store unavailable: %s", type(exc).__name__)
            raise AgdStoreUnavailable(f"agent detection store unavailable ({type(exc).__name__})") from exc
    return call


class _Guarded:
    """Forwards every command to the real client through the breaker. The
    real client is `__wrapped__` (stream._is_upstash looks through it)."""

    def __init__(self, client):
        object.__setattr__(self, "__wrapped__", client)

    def __getattr__(self, name):
        attr = getattr(self.__wrapped__, name)
        if name == "pipeline":
            return _guard(lambda *a, **k: _pipe(attr(*a, **k)))
        return _guard(attr) if callable(attr) else attr


class _PipeBase:
    def __init__(self, pipe):
        object.__setattr__(self, "__wrapped__", pipe)

    def __getattr__(self, name):        # queuing commands: no I/O, no guard
        return getattr(self.__wrapped__, name)


class _UpstashPipe(_PipeBase):
    """Upstash pipelines run with exec() (their execute() only queues), and
    tenant_store.run_pipeline() picks exec() by looking at the class."""

    def exec(self, *a, **k):
        return _guard(self.__wrapped__.exec)(*a, **k)


class _RedisPipe(_PipeBase):
    def execute(self, *a, **k):
        return _guard(self.__wrapped__.execute)(*a, **k)


def _pipe(p):
    return _UpstashPipe(p) if callable(getattr(type(p), "exec", None)) else _RedisPipe(p)


# ── building the client ──────────────────────────────────────────────────

_lock = threading.Lock()
_client = None
_client_sig: Optional[tuple] = None
_logged_error = ""


def _sig() -> tuple:
    return (_env("SHIELD_AGD_REDIS_URL"), _env("SHIELD_AGD_UPSTASH_REDIS_REST_URL"),
            _env("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN"), _env("SHIELD_AGD_REDIS_TIMEOUT_S"))


def _build():
    timeout = _float("SHIELD_AGD_REDIS_TIMEOUT_S", DEFAULT_TIMEOUT_S)
    connect = min(1.0, timeout)
    if _backend() == "upstash":
        from upstash_redis import Redis as UpstashRedis
        url = _env("SHIELD_AGD_UPSTASH_REDIS_REST_URL")
        client = UpstashRedis(url=url, token=_env("SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN"),
                              rest_retries=0)       # no 3 s sleep-and-retry on a failure
        try:                                         # it builds httpx.Client(timeout=None)
            import httpx
            client._http._client.timeout = httpx.Timeout(timeout, connect=connect)
        except Exception as exc:                     # noqa: BLE001 - the breaker still bounds it
            log.warning("agent detection store: could not set the Upstash timeout (%s)", type(exc).__name__)
        log.info("agent detection store: Upstash REST at %s", _host(url))
        return client
    import redis as redis_lib
    url = _env("SHIELD_AGD_REDIS_URL")
    client = redis_lib.Redis.from_url(url, decode_responses=True, socket_connect_timeout=connect,
                                      socket_timeout=timeout, health_check_interval=30)
    log.info("agent detection store: Redis at %s", _host(url))
    return client


def _agd_client():
    global _client, _client_sig, _logged_error
    err = _config_error()
    if err:
        if err != _logged_error:
            log.error("agent detection store misconfigured: %s", err)
            _logged_error = err
        raise AgdStoreUnavailable(f"agent detection store misconfigured: {err}")
    sig = _sig()
    with _lock:
        if _client is None or _client_sig != sig:
            _client, _client_sig = _Guarded(_build()), sig
        return _client


# ── the accessors ────────────────────────────────────────────────────────


def config():
    """The client for config families: always the shared Redis (None in memory mode)."""
    from storage import tenant_store
    return tenant_store._get_redis()


def hot():
    """The client for hot families: the shared Redis unless split (None in
    memory mode, as today); else the guarded AGD client. Raises
    AgdStoreUnavailable when split and misconfigured or breaker-open."""
    if not split():
        _check_marker()
        return config()
    if _breaker.is_open():
        raise AgdStoreUnavailable("agent detection store unavailable (breaker open)")
    client = _agd_client()
    _refresh_marker(client)
    return client


# ── split brain: services that disagree (section 7) ──────────────────────
# A split process writes MARKER_KEY on the SHARED Redis (the AGD store's id,
# expiring after MARKER_TTL_S) at most every MARKER_EVERY_S. A shared-mode
# process that sees it warns: some service writes hot keys elsewhere, so the
# portal or worker reading the shared copy sees stale or no data. One GET or
# SET per process per 10 minutes. The marker expires 30 minutes after the
# last split process stops, so a rollback silences the warning on its own.

MARKER_KEY = "agd:hot_store"
STORE_ID_KEY = "agd:store_id"
MARKER_EVERY_S = 600
MARKER_TTL_S = 1800
_marker_at = 0.0
_store_id = ""
_mismatch = False


def _due() -> bool:
    global _marker_at
    now = time.monotonic()
    with _lock:
        if _marker_at and now - _marker_at < MARKER_EVERY_S:
            return False
        _marker_at = now
    return True


def _refresh_marker(client) -> None:
    global _store_id
    if not _due():
        return
    try:
        if not _store_id:
            client.set(STORE_ID_KEY, os.urandom(8).hex(), nx=True)
            sid = client.get(STORE_ID_KEY)
            _store_id = sid.decode() if isinstance(sid, (bytes, bytearray)) else (sid or "")
        main = config()
        if main is not None and _store_id:
            main.set(MARKER_KEY, json.dumps({"id": _store_id}), ex=MARKER_TTL_S)
    except Exception as exc:        # noqa: BLE001 - the marker is advisory, never fails a request
        log.warning("agent detection store marker not written: %s", type(exc).__name__)


def _check_marker() -> None:
    global _mismatch
    if not _due():
        return
    try:
        main = config()
        seen = main is not None and main.get(MARKER_KEY) is not None
    except Exception:               # noqa: BLE001
        return
    _mismatch = bool(seen)
    if seen:
        log.warning("agent detection store: another service runs with SHIELD_AGD_REDIS_URL set but this one "
                    "does not; set the same AGD store variables on agd-collector, agd-worker and the portal")


def _marker_id() -> Optional[str]:
    main = config()
    if main is None:
        return None
    raw = main.get(MARKER_KEY)
    raw = raw.decode() if isinstance(raw, (bytes, bytearray)) else raw
    try:
        return json.loads(raw).get("id") if raw else None
    except (ValueError, AttributeError):
        return None


def status() -> dict:
    """For GET /v1/admin/storage/agd-redis: mode, health, memory and whether
    services disagree. Names no host and no token. Never raises."""
    out = {**mode(), "used_memory": None, "maxmemory": None, "maxmemory_policy": None,
           "used_ratio": None, "status": "shared", "mismatch": False}
    try:
        marker = _marker_id()
    except Exception:               # noqa: BLE001 - the shared Redis is the guard path's problem, not ours
        marker = None
    if not split():
        out["mismatch"] = marker is not None
        return out
    if out.get("error"):
        out["status"] = "misconfigured"
        return out
    try:
        client = hot()
        _refresh_marker(client)
        out["mismatch"] = bool(marker and _store_id and marker != _store_id)
        if out["backend"] == "redis":
            info = client.info("memory") or {}
            used, cap = int(info.get("used_memory") or 0), int(info.get("maxmemory") or 0)
            ratio = round(used / cap, 4) if cap else None
            out.update(used_memory=used, maxmemory=cap or None,
                       maxmemory_policy=info.get("maxmemory_policy"), used_ratio=ratio,
                       status="unknown" if ratio is None else
                       "critical" if ratio >= 0.95 else "warn" if ratio >= 0.8 else "ok")
        else:
            out["status"] = "ok" if client.ping() else "unavailable"
    except AgdStoreUnavailable:
        out["status"] = "unavailable"
    out["breaker_open"] = _breaker.is_open()
    return out


def unwrap(client):
    """The real client behind a guarded one (for type checks)."""
    return getattr(client, "__wrapped__", client)


def mode() -> dict:
    """For logs and the status route: names no host and no token."""
    if not split():
        return {"mode": "shared", "backend": "memory" if config() is None else "shared", "breaker_open": False}
    return {"mode": "split", "backend": _backend(), "breaker_open": _breaker.is_open(),
            "error": _config_error()}


def _reset_for_tests() -> None:
    global _client, _client_sig, _logged_error, _marker_at, _store_id, _mismatch
    with _lock:
        _client, _client_sig, _logged_error = None, None, ""
        _marker_at, _store_id, _mismatch = 0.0, "", False
    _breaker.reset()
