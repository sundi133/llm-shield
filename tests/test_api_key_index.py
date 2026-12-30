"""docs/specs/admin-event-loop.md, task 4: a tenant's API keys are listed from
its own index, not by scanning every tenant's keys on the event loop.
"""
import asyncio
import fnmatch
import threading
import types

import pytest

from storage import tenant_store as ts

KEYS = [f"sk-made-up-key-{i:04d}" for i in range(6)]


class FakeRedis:
    """Counts round trips. Pages SCAN and answers strings, as the Upstash client does."""

    def __init__(self):
        self.kv, self.sets, self.calls, self.down = {}, {}, [], False

    def _hit(self, name):
        self.calls.append(name)
        if self.down:
            raise ConnectionError("down")

    def get(self, k):
        self._hit("get")
        return self.kv.get(k)

    def set(self, k, v, nx=False, ex=None):
        self._hit("set")
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True

    def setex(self, k, ttl, v):
        self.set(k, v)

    def expire(self, k, ttl):
        self._hit("expire")

    def delete(self, *ks):
        self._hit("delete")
        for k in ks:
            self.kv.pop(k, None)
            self.sets.pop(k, None)

    def mget(self, *ks):
        self._hit("mget")
        assert ks, "MGET needs a key"
        return [self.kv.get(k) for k in ks]

    def sadd(self, k, *m):
        self._hit("sadd")
        self.sets.setdefault(k, set()).update(m)

    def srem(self, k, *m):
        self._hit("srem")
        self.sets.get(k, set()).difference_update(m)

    def smembers(self, k):
        self._hit("smembers")
        return set(self.sets.get(k, ()))

    def scan(self, cursor, match="*", count=10):
        self._hit("scan")
        names, i = sorted(self.kv), int(cursor)
        page = names[i:i + count]
        done = i + count >= len(names)
        return (0 if done else i + count), [n for n in page if fnmatch.fnmatch(n, match)]


@pytest.fixture
def r(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(ts, "_get_redis", lambda: fake)
    monkeypatch.setattr(ts, "_cache", {})
    return fake


def _prints(rows):
    return {row["fingerprint"] for row in rows}


def _fp(key):
    return ts._hash_key(key)[:8]


def _legacy(r, tenant, key):
    """A key minted before metadata and before the index."""
    r.kv[f"apikey:{ts._hash_key(key)}"] = tenant


def test_the_first_listing_finds_old_keys_and_later_ones_do_not_scan(r):
    _legacy(r, "acme", KEYS[0])
    _legacy(r, "globex", KEYS[1])
    ts.add_api_key("acme", KEYS[2], label="ci", scope="runtime")
    first = ts.list_working_api_keys("acme")
    assert _prints(first) == {_fp(KEYS[0]), _fp(KEYS[2])} and "scan" in r.calls
    old = next(k for k in first if k["fingerprint"] == _fp(KEYS[0]))
    new = next(k for k in first if k["fingerprint"] == _fp(KEYS[2]))
    assert old["legacy"] is True and old["created_at"] is None
    assert (new["label"], new["scope"], new["prefix"]) == ("ci", "runtime", KEYS[2][:12])

    r.calls.clear()
    assert ts.list_working_api_keys("acme") == first
    assert r.calls == ["get", "smembers", "mget", "mget", "mget"]


def test_the_cost_does_not_grow_with_other_tenants_keys(r):
    for i in range(3000):
        r.kv[f"apikey:{i:064x}"] = f"other-{i % 50}"
    ts.add_api_key("acme", KEYS[0])
    r.calls.clear()
    assert len(ts.list_working_api_keys("acme")) == 1
    assert len(r.calls) < 40                    # was 3,000 GETs and 30 SCANs
    r.calls.clear()
    ts.list_working_api_keys("acme")
    assert len(r.calls) == 5


def test_minted_and_revoked_keys_show_at_once(r):
    ts.list_working_api_keys("acme")
    ts.add_api_key("acme", KEYS[0])
    ts.create_tenant("acme", {"name": "A"}, api_keys=[KEYS[1]])
    assert _prints(ts.list_working_api_keys("acme")) == {_fp(KEYS[0]), _fp(KEYS[1])}
    ts.remove_api_key(KEYS[0])
    assert _prints(ts.list_working_api_keys("acme")) == {_fp(KEYS[1])}


def test_the_set_is_never_believed_over_the_key(r):
    """Moved to another tenant by a server that does not know the index."""
    ts.add_api_key("acme", KEYS[0])
    ts.list_working_api_keys("acme")
    ts.remove_api_key(KEYS[0])
    ts.add_api_key("globex", KEYS[0], label="theirs")
    assert ts._hash_key(KEYS[0]) in r.sets["tenant_apikeys:acme"]        # stale
    assert ts.list_working_api_keys("acme") == [] == ts.list_tenant_api_keys("acme")
    assert _prints(ts.list_working_api_keys("globex")) == {_fp(KEYS[0])}


def test_a_key_minted_by_an_older_server_appears_at_the_next_rebuild(r):
    ts.list_working_api_keys("acme")
    _legacy(r, "acme", KEYS[0])
    assert ts.list_working_api_keys("acme") == []
    r.delete("tenant_apikeys_backfilled:acme")                           # a day later
    r.sadd("tenant_apikeys:acme", "f" * 64)                              # long revoked
    assert _prints(ts.list_working_api_keys("acme")) == {_fp(KEYS[0])}
    assert r.sets["tenant_apikeys:acme"] == {ts._hash_key(KEYS[0])}


def test_an_expired_key_is_described_but_not_listed_as_working(r):
    ts.add_api_key("acme", KEYS[0], label="gone", expires_in_days=1)
    del r.kv[f"apikey:{ts._hash_key(KEYS[0])}"]                          # its TTL ran out
    assert ts.list_working_api_keys("acme") == []
    assert [k["label"] for k in ts.list_tenant_api_keys("acme")] == ["gone"]


def test_a_mint_survives_a_failed_index_write_and_asks_for_a_rebuild(r, monkeypatch):
    ts.list_working_api_keys("acme")

    def broken(*a):
        raise ConnectionError("no")
    with monkeypatch.context() as m:
        m.setattr(r, "sadd", broken)
        ts.add_api_key("acme", KEYS[0])
    assert _prints(ts.list_working_api_keys("acme")) == {_fp(KEYS[0])}


def test_a_hard_deleted_tenant_leaves_no_index(r):
    ts.create_tenant("acme", {"name": "A"}, api_keys=[KEYS[0]])
    ts.list_working_api_keys("acme")
    ts.delete_tenant("acme", soft=False)
    assert not [k for k in [*r.kv, *r.sets] if k.startswith("tenant_apikeys")]


# ── the route ────────────────────────────────────────────────────────────

REQUEST = types.SimpleNamespace(state=types.SimpleNamespace(tenant_id="acme"), headers={})


def test_a_slow_listing_does_not_hold_up_other_requests(monkeypatch):
    """The bug: 15 to 34 s during which this worker answered nobody."""
    from api import routes_tenant_self as rts
    release = threading.Event()
    monkeypatch.setattr(ts, "list_working_api_keys", lambda t: release.wait(20) and [])

    async def go():
        listing = asyncio.create_task(rts.list_my_api_keys(REQUEST))
        await asyncio.sleep(0.05)
        assert not listing.done()               # the loop still runs meanwhile
        release.set()
        return await listing
    assert asyncio.run(go())["count"] == 0


def test_an_unreadable_store_is_an_error_not_an_empty_list(r, monkeypatch):
    from fastapi import HTTPException
    from api import routes_tenant_self as rts
    monkeypatch.setattr(rts, "_require_tenant", lambda request: "acme")
    r.down = True
    with pytest.raises(HTTPException) as e:
        asyncio.run(rts.list_my_api_keys(REQUEST))
    assert e.value.status_code == 503
