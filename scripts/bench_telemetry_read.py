#!/usr/bin/env python3
"""Telemetry tab load, full read vs hour counts, on a real Redis
(docs/specs/telemetry-read-cost.md, task 7).

Seeds one tenant through the real audit writer, then times
GET /v1/tenant/me/telemetry (7 days, limit 200) with SHIELD_TELEMETRY_COUNTERS
off and on, and checks both answers are identical.

    docker run -d --name bench-redis -p 127.0.0.1:56379:6379 redis:7-alpine
    python scripts/bench_telemetry_read.py redis://127.0.0.1:56379/0 10000

It refuses a database that already has keys: it writes test data. redis-py
only; there is no Upstash test database to time.
"""
import json
import os
import random
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _record(tid, ts, rnd):
    tool_calls = [{"tool_name": rnd.choice(["search", "email", "db"]),
                   "rbac": {"allowed": rnd.random() > 0.2}} for _ in range(rnd.randint(0, 3))]
    meta = {"kind": "agent_chat_telemetry", "tenant_id": tid, "stage": "input",
            "tool_calls": tool_calls}
    text = "x" * rnd.choice([20, 200, 2000])
    if rnd.random() < 0.05:                       # device rows with full prompts
        text = "p" * 8000
        meta["device_prompt"] = {"capture": "full"}
    return {"agent_key": rnd.choice(["a1", "a2", "a3"]), "endpoint": "/guardrails/input",
            "input_text": text, "latency_ms": 12.0, "guardrails_triggered": [],
            "action_taken": rnd.choice(["pass"] * 6 + ["block", "warn", "monitor"]),
            "metadata": meta}


class _Meter:
    """Counts round trips and reply size through a real redis-py client."""

    def __init__(self, r):
        self.r, self.trips, self.bytes = r, 0, 0

    def _count(self, out):
        self.trips += 1
        self.bytes += len(json.dumps(out, default=str))
        return out

    def __getattr__(self, name):
        fn = getattr(self.r, name)
        if name == "pipeline":
            def pipe(*a, **k):
                p = fn(*a, **k)
                real = p.execute
                p.execute = lambda: self._count(real())
                return p
            return pipe
        return lambda *a, **k: self._count(fn(*a, **k))


def main(url: str, n: int) -> None:
    import redis
    r = redis.Redis.from_url(url, decode_responses=True)
    if r.dbsize():
        sys.exit(f"{url} is not empty; use a throwaway Redis")

    from storage import audit_log, tenant_store
    audit_log._HourCounts._ensure_thread = lambda self: None     # flush by hand below
    os.environ["SHIELD_TELEMETRY_COUNTERS"] = "on"
    tid = "bench" + uuid.uuid4().hex[:6]
    rnd = random.Random(1)
    now = time.time()
    lg = audit_log.AuditLogger()
    with patch.object(audit_log, "_get_redis", return_value=r), \
            patch.object(audit_log.clickhouse_sink, "mode", return_value="off"):
        for ts in sorted(now - 60 - rnd.random() * 7 * 86400 for _ in range(n)):
            with patch.object(audit_log.time, "time", return_value=ts):
                lg._write_sync(_record(tid, ts, rnd))
        assert audit_log.hour_counts.flush()
    print(f"seeded {r.zcard(f'audit:{tid}'):,} entries over 7 days")

    import admin_app
    from starlette.testclient import TestClient
    key = "sk-bench-" + uuid.uuid4().hex
    with patch("storage.tenant_store._get_redis", return_value=None):
        tenant_store.create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    client = TestClient(admin_app.app, headers={"X-API-Key": key})
    since = datetime.fromtimestamp(now - 7 * 86400 - 1234, tz=timezone.utc).isoformat()

    answers = {}
    for mode in ("off", "on"):
        os.environ["SHIELD_TELEMETRY_COUNTERS"] = mode
        times = []
        for _ in range(5):
            m = _Meter(r)
            with patch.object(audit_log, "_get_redis", return_value=m), \
                    patch.object(audit_log.clickhouse_sink, "read_enabled", return_value=False):
                t0 = time.perf_counter()
                body = client.get("/v1/tenant/me/telemetry",
                                  params={"since": since, "limit": 200, "source": "chat"}).json()
                times.append(time.perf_counter() - t0)
        answers[mode] = body
        print(f"counting {mode:3}: {body['summary']['method']:6} median "
              f"{sorted(times)[len(times) // 2] * 1000:7.1f} ms, {m.trips} round trips, "
              f"{m.bytes:,} bytes from Redis")
    for b in answers.values():
        b["summary"].pop("method")
    print("answers identical:", answers["off"] == answers["on"])
    r.flushdb()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], int(sys.argv[2]))
