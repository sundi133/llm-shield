"""Admin workers (docs/specs/admin-event-loop.md, task 1).

WEB_CONCURRENCY starts several uvicorn workers. Three things must hold once
there is more than one: a portal write is visible to the next read whichever
worker serves it (storage/process_cache.py), the per-IP auth lockout is not
multiplied by the worker count, and the boot loops still run once per interval.
With one worker, and on the data plane, none of it is active.
"""
import asyncio
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FakeRedis:
    """Shared between simulated workers: stands in for one Redis."""

    def __init__(self):
        self.kv = {}
        self.fail = False

    def _chk(self):
        if self.fail:
            raise ConnectionError("redis down")

    def get(self, k):
        self._chk()
        return self.kv.get(k)

    def incr(self, k):
        self._chk()
        self.kv[k] = int(self.kv.get(k, 0)) + 1
        return self.kv[k]

    def expire(self, k, s):
        return True

    def delete(self, k):
        self.kv.pop(k, None)

    def set(self, k, v, nx=False, ex=None):
        self._chk()
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True


@pytest.fixture
def redis(monkeypatch):
    from storage import tenant_store
    r = FakeRedis()
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: r)
    return r


@pytest.fixture
def pc(monkeypatch):
    from storage import process_cache
    monkeypatch.setattr(process_cache, "_seen", None)
    return process_cache


# ── entry point ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("value,want", [(None, 1), ("", 1), ("1", 1), ("4", 4), ("0", 1), ("-2", 1), ("x", 1)])
def test_workers_from_web_concurrency(monkeypatch, value, want):
    import admin_app
    if value is None:
        monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    else:
        monkeypatch.setenv("WEB_CONCURRENCY", value)
    assert admin_app.admin_workers() == want


def test_uvicorn_options_add_workers_only_above_one():
    import admin_app
    assert "workers" not in admin_app.uvicorn_options(1)
    assert admin_app.uvicorn_options(4)["workers"] == 4
    assert admin_app.uvicorn_options(4)["proxy_headers"] is True


def test_main_uses_import_string_and_sets_flag_before_workers():
    src = (ROOT / "admin_app.py").read_text()
    main = src[src.index('if __name__ == "__main__":'):]
    assert 'uvicorn.run("admin_app:app", **opts)' in main     # workers need an import string
    assert main.index('os.environ["SHIELD_ADMIN_MULTIWORKER"] = "1"') < main.index('uvicorn.run("admin_app:app"')
    assert "uvicorn.run(app, **opts)" in main                 # one worker: unchanged


def test_multiworker_still_refuses_without_redis(monkeypatch):
    from core import agent_auth_safety
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    monkeypatch.setenv("WEB_CONCURRENCY", "4")
    monkeypatch.delenv("SHIELD_ALLOW_INMEMORY_MULTIWORKER", raising=False)
    with pytest.raises(Exception):
        agent_auth_safety.verify_storage_is_multiworker_safe()


def _middleware_names(app):
    return [m.cls.__name__ for m in app.user_middleware]


def test_cache_sync_middleware_only_with_several_workers(monkeypatch):
    import admin_app
    monkeypatch.delenv("SHIELD_ADMIN_MULTIWORKER", raising=False)
    assert "ProcessCacheMiddleware" not in _middleware_names(admin_app.create_admin_app())
    monkeypatch.setenv("SHIELD_ADMIN_MULTIWORKER", "1")
    names = _middleware_names(admin_app.create_admin_app())
    # user_middleware[0] is outermost: sync must run before auth resolves a key
    assert names.index("ProcessCacheMiddleware") < names.index("AuthMiddleware")


def test_data_plane_untouched():
    src = (ROOT / "core" / "app.py").read_text()
    assert "process_cache" not in src and "SHIELD_ADMIN_MULTIWORKER" not in src


# ── cache coherence ──────────────────────────────────────────────────────

def test_every_clearer_resolves(pc):
    assert pc.assert_clearers_resolve() == []


# Module-level caches deliberately not cleared: keyed by content or key id,
# so a write can never make an entry wrong.
EXEMPT = {
    ("core.agent_tokens", "_signer_cache"), ("core.approvals", "_signer_cache"),
    ("core.caep", "_set_signer_cache"), ("core.capabilities", "_cap_signer_cache"),
    ("core.secret_vault.keyprovider", "_dek_cache"),      # wrapped key -> key
    ("core.dlp.floor", "_cache"),                         # pattern -> compiled regex
    ("core.runtime_policy.bundle", "_cache"),             # kid -> signer
    ("core.oauth.jwks_cache", "_cache"),                  # remote JWKS, TTL'd, no local write
    ("core.oauth.tls_trust", "_context_cache"),           # CA bundle -> SSL context
    ("core.oauth.wag", "_key_cache"),                     # remote keys, no local write
    ("core.workload_identity.providers", "_DISCOVERY_CACHE"),  # remote OIDC metadata
}


# What each function clearer in CLEARERS empties.
CLEARED_BY_FN = {
    "core.mcp.principal": {"_cache", "_policy_cache"},
    "core.mcp.policy_runtime": {"_ver_cache", "_snap_cache"},
    "storage.tool_catalog": {"_cache"},
    "storage.role_binding_config": {"_CACHE"},
    "core.llm_gateway.config": {"_cache"},
    "core.prompt_exception_rules": {"_rules_cache", "_settings_cache"},
    "core.runtime_policy.check": {"_cache"},
    "core.xflow.runtime": {"_cache"},
    "core.dlp.agent_hooks": {"_cache"},
    "core.dlp.purview_store": {"_cache"},
    "core.dlp.agent_os_events": {"_cache"},
    "core.cert_identity": {"_cache", "_agents_cache"},
    "core.dlp.devices": {"_caller_cache"},
    "core.embodied.cache": {"_cache"},
}


def test_audit_lists_every_module_cache(pc):
    """A new module-level cache must be added to CLEARERS or EXEMPT."""
    covered = set(EXEMPT)
    for mod, how, _t, _w in pc.CLEARERS:
        if how.startswith("@"):
            covered.add((mod, how[1:]))
        else:
            covered |= {(mod, n) for n in CLEARED_BY_FN[mod]}
    found = set()
    pat = re.compile(r"^(_\w*cache\w*|_CACHE)\s*(:[^=]+)?=\s*(\{\}|dict\(\))", re.M | re.I)
    for f in list((ROOT / "core").rglob("*.py")) + list((ROOT / "storage").glob("*.py")):
        mod = ".".join(f.relative_to(ROOT).with_suffix("").parts)
        for m in pat.finditer(f.read_text()):
            found.add((mod, m.group(1)))
    assert len(found) > 20                  # the scan itself works
    assert found - covered == set()


def test_sync_clears_when_another_worker_wrote(redis, pc):
    from storage import tenant_store
    assert pc.sync() is True            # first sight
    assert pc.sync() is False           # nothing new
    tenant_store._cache_set("tenant:acme", {"guardrails": "old"})
    pc.bump()                           # the other worker saved
    assert pc.sync() is True
    assert tenant_store._cache_get("tenant:acme") is None
    assert pc.sync() is False


def test_sync_clears_when_redis_unreadable(redis, pc):
    from storage import tenant_store
    tenant_store._cache_set("tenant:acme", {"x": 1})
    redis.fail = True
    assert pc.sync() is True
    assert tenant_store._cache_get("tenant:acme") is None
    pc.bump()                           # never raises


@pytest.mark.parametrize("method,path,want", [
    ("GET", "/v1/tenant/me/policies", False),
    ("PUT", "/v1/tenant/me/policies", True),
    ("POST", "/v1/admin/tenants", True),
    ("DELETE", "/v1/tenant/me/api-keys/abc", True),
    ("POST", "/v1/devices/heartbeat", False),
    ("POST", "/connect/acme/github", False),
    ("POST", "/v1/tenant/auth/password/login", False),
    ("POST", "/v1/tenant/me/siem/ingest", False),
])
def test_portal_write_classification(pc, method, path, want):
    assert pc.is_portal_write(method, path) is want


def _run(mw, method, path, status, events, redis):
    async def app(scope, receive, send):
        events.append(("handler", redis.kv.get(pc_gen_key())))
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def send(msg):
        if msg["type"] == "http.response.start":
            events.append(("sent", redis.kv.get(pc_gen_key())))

    async def receive():
        return {"type": "http.request"}

    asyncio.run(mw(app)({"type": "http", "method": method, "path": path}, receive, send))


def pc_gen_key():
    from storage import process_cache
    return process_cache.GEN_KEY


@pytest.mark.parametrize("status,bumped", [(200, True), (204, True), (500, True), (400, False), (403, False), (422, False)])
def test_write_bumps_before_response_unless_4xx(redis, pc, status, bumped):
    events = []
    _run(pc.ProcessCacheMiddleware, "PUT", "/v1/tenant/me/policies", status, events, redis)
    before, sent = events[0][1], events[1][1]
    assert (sent != before) is bumped   # bumped before the client sees the response


def test_reads_and_machine_writes_do_not_bump(redis, pc):
    for method, path in (("GET", "/v1/tenant/me"), ("POST", "/v1/devices/heartbeat")):
        events = []
        _run(pc.ProcessCacheMiddleware, method, path, 200, events, redis)
    assert redis.kv.get(pc.GEN_KEY) is None


def test_read_after_write_across_workers(redis, pc, monkeypatch):
    """Worker B holds a cached config; worker A saves; B's next request reads
    fresh. Two workers are simulated by swapping the per-process 'seen' value
    and cache, sharing one Redis."""
    from storage import tenant_store
    # worker B: has served a request and cached the old config
    pc.sync()
    seen_b = pc._seen
    tenant_store._cache_set("tenant:acme", {"guardrails": "old"})
    cache_b = dict(tenant_store._cache)
    # worker A: a save goes through its middleware
    monkeypatch.setattr(pc, "_seen", None)
    tenant_store._cache.clear()
    _run(pc.ProcessCacheMiddleware, "PUT", "/v1/tenant/me/policies", 200, [], redis)
    # back to worker B, next request (a GET)
    monkeypatch.setattr(pc, "_seen", seen_b)
    tenant_store._cache.clear()
    tenant_store._cache.update(cache_b)
    seen_in_handler = []

    async def app(scope, receive, send):
        seen_in_handler.append(tenant_store._cache_get("tenant:acme"))
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def noop(*a):
        return {"type": "http.request"}

    asyncio.run(pc.ProcessCacheMiddleware(app)({"type": "http", "method": "GET", "path": "/v1/tenant/me"}, noop, noop))
    assert seen_in_handler == [None]    # stale entry gone: the handler reads Redis


# ── shared auth lockout ──────────────────────────────────────────────────

@pytest.fixture
def auth(monkeypatch):
    from core import auth
    monkeypatch.setattr(auth, "_MAX_FAILED_ATTEMPTS", 10)
    auth._failed_attempts.clear()
    yield auth
    auth._failed_attempts.clear()


def _other_worker(auth):
    auth._failed_attempts.clear()       # a fresh process has no local count


def test_lockout_is_shared_across_workers(redis, auth, monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_MULTIWORKER", "1")
    for _ in range(9):
        auth._record_auth_failure("203.0.113.9")
    assert not auth._is_ip_locked_out("203.0.113.9")
    _other_worker(auth)
    auth._record_auth_failure("203.0.113.9")        # 10th overall, 1st here
    assert auth._is_ip_locked_out("203.0.113.9")
    assert not any("203.0.113.9" in k for k in redis.kv)   # the IP is hashed


def test_lockout_stays_local_with_one_worker(redis, auth, monkeypatch):
    monkeypatch.delenv("SHIELD_ADMIN_MULTIWORKER", raising=False)
    for _ in range(9):
        auth._record_auth_failure("203.0.113.9")
    _other_worker(auth)
    auth._record_auth_failure("203.0.113.9")
    assert not auth._is_ip_locked_out("203.0.113.9")
    assert redis.kv == {}                            # no Redis call at all


def test_success_clears_shared_count_only_after_local_failures(redis, auth, monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_MULTIWORKER", "1")
    calls = []
    real_delete = redis.delete
    monkeypatch.setattr(redis, "delete", lambda k: (calls.append(k), real_delete(k)))
    auth._clear_auth_failures("198.51.100.1")        # no failures here: no Redis call
    assert calls == []
    auth._record_auth_failure("198.51.100.1")
    auth._clear_auth_failures("198.51.100.1")
    assert len(calls) == 1 and not any(k.startswith("auth_fail:") for k in redis.kv)


def test_lockout_falls_back_to_local_when_redis_down(redis, auth, monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_MULTIWORKER", "1")
    redis.fail = True
    for _ in range(10):
        auth._record_auth_failure("192.0.2.7")
    assert auth._is_ip_locked_out("192.0.2.7")        # local count still applies


# ── boot loops run once per interval ─────────────────────────────────────

def test_device_watch_sweeps_once_per_minute(redis, monkeypatch):
    from core.dlp import device_index, device_watch
    listed = []
    monkeypatch.setattr(device_index, "_smembers", lambda k: listed.append(k) or set())
    device_watch.sweep(now=1_800_000_000)               # worker 1
    device_watch.sweep(now=1_800_000_010)               # worker 2, same minute
    assert len(listed) == 1


def test_idp_poll_claimed_once_per_window(redis):
    from core.discovery import idp_poller
    assert idp_poller.claim("acme", "okta1", 900, 1_800_000_000) is True
    assert idp_poller.claim("acme", "okta1", 900, 1_800_000_030) is False


def test_directory_sync_locked_once(redis):
    from core.directory import store, sync
    assert store.take_lock(sync.lock_key("acme"), 720) is True
    assert store.take_lock(sync.lock_key("acme"), 720) is False
