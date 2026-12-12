"""Identity policy layers, task 3: the latency gate (docs/specs/identity-policy-
layers.md section 2). Warm: at most 0.5 ms added at p99 per guard call."""
from __future__ import annotations

import asyncio
import gc
import statistics
import time

from core import identity_guard
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_user_identity import _beat, _enroll
from tests.test_identity_guard_path import JDOE, _clean, org  # noqa: F401  (fixtures)


class _Req:
    def __init__(self, user):
        self.headers = {"x-shield-user": user}


def _pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


def test_warm_selection_adds_under_half_a_millisecond_at_p99(org):
    from storage import tenant_store as ts
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    cfg = ts.get_tenant(org.tenant_id)
    req = _Req(JDOE["key"])

    async def run():
        first = await identity_guard.resolve(req, org.tenant_id, cfg, dev["api_key"])
        assert first is not None and first[1].value == "fleet:fleet>dept:finance"
        out = []
        for _ in range(5000):
            t0 = time.perf_counter()
            await identity_guard.resolve(req, org.tenant_id, cfg, dev["api_key"])
            out.append((time.perf_counter() - t0) * 1000)
        return out
    gc.collect()
    times = asyncio.run(run())
    p50, p99 = _pct(times, 0.5), _pct(times, 0.99)
    print(f"identity selection warm: p50 {p50:.3f} ms, p99 {p99:.3f} ms")
    assert p99 < 0.5, (p50, p99)
    assert statistics.median(times) < 0.2


def test_a_whole_guard_call_with_the_flag_on_and_off(org, monkeypatch):
    """Reported, not gated (the classifier dominates and varies): the full
    /guardrails/input round trip in-process, flag off vs on, warm."""
    import json
    from core import identity_scopes as ids
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    h = {"X-API-Key": dev["api_key"], "Content-Type": "application/json", "X-Shield-User": JDOE["key"]}
    body = json.dumps({"message": "hello there"}).encode()

    def run(n=300):
        out = []
        for _ in range(n):
            t0 = time.perf_counter()
            status, _h, _b = org.http("POST", "https://s/guardrails/input", h, body)
            out.append((time.perf_counter() - t0) * 1000)
            assert status == 200
        return out
    results = {}
    for flag in ("off", "on", "off", "on"):
        monkeypatch.setenv(ids.FLAG_ENV, flag)
        run(30)                                       # warm caches
        t = run()
        results.setdefault(flag, []).extend(t)
    for flag, t in results.items():
        print(f"guard call flag {flag}: p50 {_pct(t, 0.5):.2f} ms, p99 {_pct(t, 0.99):.2f} ms")


def test_cold_selection_reads(org, monkeypatch):
    """Cold: each cache empty, so the key, device and chain reads all run
    (in-memory store here; one Redis HGET each in production)."""
    from storage import tenant_store as ts
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    cfg = ts.get_tenant(org.tenant_id)
    req = _Req(JDOE["key"])

    async def run():
        out = []
        for _ in range(500):
            identity_guard.reset()
            t0 = time.perf_counter()
            await identity_guard.resolve(req, org.tenant_id, cfg, dev["api_key"])
            out.append((time.perf_counter() - t0) * 1000)
        return out
    t = asyncio.run(run())
    print(f"identity selection cold (3 reads off the loop, in memory): p50 {_pct(t, 0.5):.3f} ms, "
          f"p99 {_pct(t, 0.99):.3f} ms")
