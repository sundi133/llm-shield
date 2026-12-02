"""AI inventory: which user on which device (docs/specs/discovery-user-on-device.md).

Running users paired with the device they ran on, the hashing rule, the
device filter, tenant isolation, older agents, and the one-time backfill of
the device index on both Redis clients."""

import hashlib
import time
from unittest.mock import patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from core.discovery import inventory as inv

T, OTHER = "pair-acme", "pair-other"


@pytest.fixture
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv("SHIELD_DISCOVERY_HASH_USERS", raising=False)
    ts._fallback_store.clear()
    inv._shield_sync.clear()
    yield ts
    ts._fallback_store.clear()


def dev(host):
    return {"type": "device", "id": host}


def ran(tool, host, users, **kw):
    return {"kind": "process", "process": tool, "users": users, "subject": dev(host), **kw}


def installed(binary, host):
    return {"kind": "binary", "binary": binary, "subject": dev(host)}


def client(tenant=T):
    from api.routes_discovery import router
    app = FastAPI()

    @app.middleware("http")
    async def _tenant(request: Request, call_next):
        request.state.tenant_id = tenant
        return await call_next(request)
    app.include_router(router)
    return TestClient(app)


def ids(listing):
    return sorted(e["id"] for e in listing["entries"])


# ── 1. pairing ───────────────────────────────────────────────────────


def test_running_users_are_paired_with_their_device(store):
    inv.record(T, "device_agent", [ran("claude", "mbp-17", ["jdoe", "admin"])])
    inv.record(T, "device_agent", [ran("claude", "win-04", ["admin"])])
    pairs = {(p["user"], p["device"]) for p in inv.pairs(T, "catalog:claude-code")}
    assert pairs == {("jdoe", "mbp-17"), ("admin", "mbp-17"), ("admin", "win-04")}
    # the existing subjects are still written, and the counts are unchanged
    assert set(inv.running_subjects(T, "catalog:claude-code")) == {
        "device:mbp-17", "device:win-04", "user:jdoe", "user:admin"}
    assert inv.get(T, "catalog:claude-code")["running"] == {"device": 2, "user": 2}


def test_a_pair_keeps_its_newest_time(store):
    now = int(time.time())
    inv.record(T, "device_agent", [ran("claude", "mbp-17", ["jdoe"], seen_at=now - 100)], now=now)
    inv.record(T, "device_agent", [ran("claude", "mbp-17", ["jdoe"], seen_at=now - 500)], now=now)
    assert inv.pairs(T, "catalog:claude-code") == [
        {"user": "jdoe", "device": "mbp-17", "last_running": now - 100}]


def test_the_heartbeat_pairs_users_with_the_reported_hostname(store):
    import api.routes_devices as rd
    app = FastAPI()
    app.include_router(rd.router)
    with patch.object(rd.dv, "caller_device", return_value=(T, "dev-1", {"hostname": "ana-mbp"})), \
            patch.object(rd.dv, "heartbeat", return_value={}):
        r = TestClient(app).post("/v1/devices/heartbeat", json={
            "state": "ok", "ai_inventory": [{"kind": "process", "process": "Cursor", "users": ["ana"]}]})
    assert r.status_code == 204
    assert [(p["user"], p["device"]) for p in inv.pairs(T, "catalog:cursor")] == [("ana", "ana-mbp")]
    assert ids(inv.listing(T, device="ana-mbp")) == ["catalog:cursor"]


def test_running_without_a_device_records_no_pair(store):
    inv.record(T, "device_agent", [{"kind": "process", "process": "claude", "users": ["jdoe"]}])
    assert inv.pairs(T, "catalog:claude-code") == []
    assert set(inv.running_subjects(T, "catalog:claude-code")) == {"user:jdoe"}


# ── 2. hashing ───────────────────────────────────────────────────────


def test_hashed_users_are_hashed_in_the_pair_and_the_device_is_not(store, monkeypatch):
    monkeypatch.setenv("SHIELD_DISCOVERY_HASH_USERS", "1")
    inv.record(T, "device_agent", [ran("claude", "mbp-17", ["jdoe"])])
    want = "h:" + hashlib.sha256(f"{T}|jdoe".encode()).hexdigest()[:16]
    assert f"user:{want}" in inv.running_subjects(T, "catalog:claude-code")
    assert [(p["user"], p["device"]) for p in inv.pairs(T, "catalog:claude-code")] == [(want, "mbp-17")]
    raw = store._fallback_store[inv._pairs_key(T, "catalog:claude-code")]
    assert not any("jdoe" in k for k in raw)


def test_pairs_follow_the_running_users_cap(store):
    inv.record(T, "device_agent", [ran("claude", "m1", [f"u{i}" for i in range(25)] + [7, "", "  "])])
    assert len(inv.pairs(T, "catalog:claude-code")) == inv.RUNNING_USERS_MAX


# ── 3. the device filter ─────────────────────────────────────────────


def seed_two_laptops():
    inv.record(T, "device_agent", [installed("codex", "mbp-17"), ran("claude", "mbp-17", ["jdoe"])])
    inv.record(T, "device_agent", [installed("codex", "win-04"), ran("Cursor", "win-04", ["admin"])])


def test_the_device_filter_lists_what_was_seen_or_ran_on_that_laptop(store):
    seed_two_laptops()
    out = inv.listing(T, device="mbp-17")
    assert ids(out) == ["catalog:claude-code", "catalog:codex"]
    assert out["total"] == 2 and all(e["device_seen"] > 0 for e in out["entries"])
    assert ids(inv.listing(T, device="win-04")) == ["catalog:codex", "catalog:cursor"]
    # the cards follow the filter; the organization total rides along
    # (docs/specs/device-agent-053-windows.md, fix 15)
    assert out["summary"]["entries"] == 2 and out["summary"]["filtered"] is True
    assert out["summary"]["organization_entries"] == 3
    # combines with the other filters
    assert ids(inv.listing(T, device="mbp-17", running="true")) == ["catalog:claude-code"]
    assert ids(inv.listing(T, device="mbp-17", q="codex")) == ["catalog:codex"]
    # unfiltered rows carry no device_seen
    assert all("device_seen" not in e for e in inv.listing(T)["entries"])


def test_the_device_filter_pages(store):
    seed_two_laptops()
    first = inv.listing(T, device="mbp-17", limit=1)
    assert len(first["entries"]) == 1 and first["next_cursor"] == 1 and first["total"] == 2
    second = inv.listing(T, device="mbp-17", limit=1, cursor=1)
    assert second["next_cursor"] is None
    assert sorted([first["entries"][0]["id"], second["entries"][0]["id"]]) == [
        "catalog:claude-code", "catalog:codex"]


def test_an_unknown_or_blank_device(store):
    seed_two_laptops()
    out = inv.listing(T, device="nope")
    assert out["entries"] == [] and out["total"] == 0 and out["next_cursor"] is None
    assert inv.listing(T, device="   ")["total"] == 3


def test_old_sightings_drop_out_of_the_device_filter(store):
    now = int(time.time())
    inv.record(T, "device_agent", [installed("codex", "mbp-17")], now=now)
    store._fallback_store[inv._device_marker(T)] = "1"          # backfill already ran
    inv._hset(inv._device_key(T, "mbp-17"), "catalog:codex", now - inv.SEEN_TTL_S - 10)
    assert inv.listing(T, device="mbp-17")["total"] == 0


def test_the_route_filters_by_device_and_shows_pairs(store):
    seed_two_laptops()
    c = client()
    lst = c.get("/v1/tenant/me/discovery/inventory", params={"device": "win-04"}).json()
    assert ids(lst) == ["catalog:codex", "catalog:cursor"]
    d = c.get("/v1/tenant/me/discovery/inventory/catalog:claude-code").json()
    assert d["pair_total"] == 1
    assert d["pair_list"][0]["user"] == "jdoe" and d["pair_list"][0]["device"] == "mbp-17"
    assert d["pair_list"][0]["last_running"] > 0


def test_pair_list_is_newest_first(store):
    now = int(time.time())
    inv.record(T, "device_agent", [ran("claude", "a", ["u1"], seen_at=now - 300),
                                   ran("claude", "b", ["u2"], seen_at=now - 10),
                                   ran("claude", "c", ["u3"], seen_at=now - 100)], now=now)
    d = client().get("/v1/tenant/me/discovery/inventory/catalog:claude-code").json()
    assert [p["device"] for p in d["pair_list"]] == ["b", "c", "a"]


# ── 4. tenant isolation ──────────────────────────────────────────────


def test_another_tenant_cannot_see_a_device_or_its_pairs(store):
    seed_two_laptops()
    c = client(OTHER)
    lst = c.get("/v1/tenant/me/discovery/inventory", params={"device": "mbp-17"}).json()
    assert lst["entries"] == [] and lst["total"] == 0
    assert c.get("/v1/tenant/me/discovery/inventory/catalog:claude-code").status_code == 404
    assert inv.pairs(OTHER, "catalog:claude-code") == []
    # the same hostname in the other tenant is its own laptop
    inv.record(OTHER, "device_agent", [installed("codex", "mbp-17")])
    assert ids(inv.listing(OTHER, device="mbp-17")) == ["catalog:codex"]
    assert ids(inv.listing(T, device="mbp-17")) == ["catalog:claude-code", "catalog:codex"]


# ── 5. older agents ──────────────────────────────────────────────────


def test_an_older_agent_without_running_users_still_works(store):
    inv.record(T, "device_agent", [installed("codex", "mbp-17"),
                                   {"kind": "process", "process": "claude", "subject": dev("mbp-17")}])
    assert inv.pairs(T, "catalog:codex") == [] and inv.pairs(T, "catalog:claude-code") == []
    assert ids(inv.listing(T, device="mbp-17")) == ["catalog:claude-code", "catalog:codex"]
    d = client().get("/v1/tenant/me/discovery/inventory/catalog:codex").json()
    assert d["pair_total"] == 0 and d["pair_list"] == []
    assert d["subject_total"] == 1 and d["subject_list"][0]["subject"] == "device:mbp-17"
    assert d["running_total"] == 0 and d["running_list"] == []


def test_non_device_sources_write_no_device_index(store):
    inv.record(T, "custom", [{"kind": "agent", "name": "helper", "subject": {"type": "user", "id": "x"}}])
    assert inv.listing(T)["total"] == 1
    assert not any(k.startswith(f"discovery_device:{T}:") for k in store._fallback_store)


# ── 6. backfill of data recorded before the index ─────────────────────


def drop_index(fb):
    for k in [k for k in fb if k.startswith("discovery_device")]:
        del fb[k]


def test_the_first_device_read_backfills_older_data_once(store):
    seed_two_laptops()
    drop_index(store._fallback_store)
    assert ids(inv.listing(T, device="mbp-17")) == ["catalog:claude-code", "catalog:codex"]
    assert store._fallback_store[inv._device_marker(T)] == "1"
    # once only: an index removed after the backfill is not rebuilt
    del store._fallback_store[inv._device_key(T, "win-04")]
    assert inv.listing(T, device="win-04")["total"] == 0


class _Pipe:
    def __init__(self, r):
        self.r, self.ops = r, []

    def __getattr__(self, name):
        return lambda *a: self.ops.append((name, a))

    def _run(self):
        return [getattr(self.r, n)(*a) for n, a in self.ops]


class _RedisPyPipe(_Pipe):
    def execute(self):
        return self._run()


class _UpstashPipe(_Pipe):
    # The REST client: exec() runs; execute() only queues one command.
    def exec(self):
        return self._run()

    def execute(self, *a):
        raise TypeError("execute() queues a command on upstash")


class _FakeRedis:
    """The few commands the backfill and reads use, over the fallback dicts."""

    def __init__(self, data, flat_hgetall_in_pipeline=False, upstash=False):
        self.data = {k: (dict(v) if isinstance(v, dict) else v) for k, v in data.items()}
        self.flat, self.upstash, self.pipelines = flat_hgetall_in_pipeline, upstash, 0

    def pipeline(self):
        self.pipelines += 1
        p = (_UpstashPipe if self.upstash else _RedisPyPipe)(self)
        if self.flat:
            p.r = _Flat(self)
        return p

    def hgetall(self, k):
        return {f.encode(): str(v).encode() for f, v in (self.data.get(k) or {}).items()}

    def hget(self, k, f):
        v = (self.data.get(k) or {}).get(f)
        return None if v is None else str(v).encode()

    def hset(self, k, f, v):
        self.data.setdefault(k, {})[f] = str(v)

    def hlen(self, k):
        return len(self.data.get(k) or {})

    def expire(self, k, ttl):
        return True

    def get(self, k):
        return self.data.get(k)

    def set(self, k, v):
        self.data[k] = v


class _Flat:
    """HGETALL as a flat [field, value, ...] list, as some REST pipelines return it."""

    def __init__(self, r):
        self.r = r

    def __getattr__(self, name):
        return getattr(self.r, name)

    def hgetall(self, k):
        out = []
        for f, v in (self.r.data.get(k) or {}).items():
            out += [f, str(v)]
        return out


@pytest.mark.parametrize("upstash,flat", [(False, False), (True, False), (True, True)])
def test_the_backfill_runs_pipelined_on_either_redis_client(store, monkeypatch, upstash, flat):
    seed_two_laptops()
    drop_index(store._fallback_store)
    fake = _FakeRedis(store._fallback_store, flat_hgetall_in_pipeline=flat, upstash=upstash)
    monkeypatch.setattr(inv, "_r", lambda: fake)
    monkeypatch.setattr(inv, "_BACKFILL_CHUNK", 2)        # more than one read pipeline
    out = inv.listing(T, device="mbp-17")
    assert ids(out) == ["catalog:claude-code", "catalog:codex"]
    assert ids(inv.listing(T, device="win-04")) == ["catalog:codex", "catalog:cursor"]
    assert fake.data[inv._device_marker(T)] == "1"
    built = fake.pipelines
    inv.listing(T, device="mbp-17")
    assert fake.pipelines == built                         # never again for this tenant


# ── 7. the portal ────────────────────────────────────────────────────


def test_the_portal_shows_pairs_escaped_and_links_devices_to_the_inventory():
    import os
    import re
    html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "static", "tenant.html")).read()
    start = html.index("// ── AI Inventory (docs/specs/ai-discovery.md)")
    block = html[start:html.index("// ── Suggested policy (docs/specs/policy-from-purpose.md)")]
    for raw in ("${p.user}", "${p.device}", "${e.device_seen}", "${e.pair_total}"):
        assert raw not in block, f"unescaped {raw} in the AI Inventory tab"
    # the filter box feeds the device= query parameter
    assert 'id="ai-inv-device"' in html
    assert re.search(r"device: \(\(document\.getElementById\('ai-inv-device'\)", block)
    # Details: "<user> on <device>", the device opening the filtered inventory
    assert "e.pair_list" in block and "aiInvByDevice(this.dataset.device)" in block
    assert "function aiInvByDevice(" in block
    # Endpoint DLP > Devices: one "AI tools" link per row, by hostname (or device id)
    assert re.search(r'data-device="\$\{xfEsc\(r\.hostname \|\| r\.device_id\)\}" '
                     r'onclick="aiInvByDevice\(this\.dataset\.device\)"[^>]*>AI tools</button>', html)


# ── 8. device names in the list (Where column) ───────────────────────


def test_entries_carry_their_most_recent_device_names(store):
    now = int(time.time())
    for i, host in enumerate(["a", "b", "c", "d"]):
        inv.record(T, "device_agent", [{**installed("codex", host), "seen_at": now - 100 + i}], now=now)
    e = inv.get(T, "catalog:codex")
    assert e["devices"] == ["d", "c", "b"] and e["subjects"]["device"] == 4
    row = inv.listing(T)["entries"][0]
    assert row["devices"] == ["d", "c", "b"]


def test_entries_without_devices_have_an_empty_list(store):
    inv.record(T, "custom", [{"kind": "agent", "name": "helper", "subject": {"type": "user", "id": "x"}}])
    assert inv.get(T, "agent:helper")["devices"] == []


def test_older_entries_get_device_names_on_the_page_without_a_write(store):
    seed_two_laptops()
    e = inv.get(T, "catalog:codex")
    del e["devices"]
    inv._put(T, e)
    row = next(r for r in inv.listing(T)["entries"] if r["id"] == "catalog:codex")
    assert sorted(row["devices"]) == ["mbp-17", "win-04"]
    assert "devices" not in inv.get(T, "catalog:codex")          # a read never writes


def test_the_where_column_links_device_names_escaped():
    import os
    html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "static", "tenant.html")).read()
    start = html.index("// ── AI Inventory (docs/specs/ai-discovery.md)")
    block = html[start:html.index("// ── Suggested policy (docs/specs/policy-from-purpose.md)")]
    assert "${aiInvWhereCell(e)}" in block
    for raw in ("${name}", "${ids[0]}", "${h}", "${more}", "${rest}"):
        assert raw not in block, f"unescaped {raw} in the AI Inventory tab"
    assert 'list="ai-inv-device-list"' in html and '<datalist id="ai-inv-device-list">' in html
    assert "apiCall('/v1/tenant/me/devices?limit=500')" in block
