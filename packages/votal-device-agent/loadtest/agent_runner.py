"""The agent under test, in its own process (docs/specs/device-agent-load-test.md).

Starts the agent's real Engine and LocalProxy with a test policy (AI host
`localhost`, enforce), a per-run device CA, a real audit log in a temp
directory, and a scripted fake Shield /guardrails/input (with a latency knob):
from agent 0.5.3 Shield is the only model. Prints one JSON line when ready
({"ready": true, "port", "pid"}), then one stats line a second, until stdin
closes or it is terminated.

    python agent_runner.py --state DIR --upstream-ca FILE [--model fake]
                           [--model-latency-ms 50]
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
for p in (REPO, HERE.parent, REPO / "packages" / "shield-mavlink"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

RULES = [
    {"id": "ssn", "regex": r"\b\d{3}-\d{2}-\d{4}\b", "action": "block", "severity": "critical"},
    {"id": "aws-key", "regex": r"AKIA[0-9A-Z]{16}", "action": "redact", "severity": "critical",
     "replacement": "[AWS_KEY]"},
]


class FakeShield:
    """A scripted /guardrails/input: every prompt passes after `latency_ms`,
    the way the test suite's FakeShield answers. No network."""

    def __init__(self, latency_ms: float):
        self.latency_s = max(0.0, latency_ms) / 1000.0

    def __call__(self, method, url, headers, body, timeout):
        time.sleep(self.latency_s)
        return 200, json.dumps({"safe": True, "action": "pass", "guardrail_results": []}).encode()


def build(args):
    from core.dlp.device_policy import for_fleet, validate_policy
    from votal_device_agent import ca as vca
    from votal_device_agent.audit import AuditLog
    from votal_device_agent.engine import Engine
    from votal_device_agent.model import ShieldModel
    from votal_device_agent.proxy import LocalProxy
    from votal_device_agent.trust import Trust

    state = Path(args.state)
    policy = for_fleet(validate_policy({"mode": "enforce"}), "loadtest")
    policy.update(rules=RULES, blocklists=["project-atlas"], ai_hosts=["localhost"],
                  pinned_host_action={"default": "allow_and_log", "hosts": {}})
    # A high per-minute cap would hide the agent's own overhead behind skips:
    # the harness measures the agent, not Shield's rate limit.
    import votal_device_agent.model as vmodel
    vmodel.SHIELD_PER_MINUTE = 10 ** 9
    # VOTAL_LOADTEST_USER=1: a signed-in user on every call and record, as with
    # privacy.capture_user on (docs/specs/device-user-identity.md).
    user = (lambda: {"key": "sid:S-1-5-21-1-2-3-1104", "name": "LOADTEST\\jdoe"}) \
        if os.environ.get("VOTAL_LOADTEST_USER") == "1" else (lambda: None)
    model = ShieldModel("https://shield.loadtest.invalid", key=lambda: "vdk_loadtest",
                        device_id=lambda: "loadtest", http=FakeShield(args.model_latency_ms),
                        user=user)
    audit = AuditLog(state / "audit", device_id="loadtest")
    audit.user = user
    records = {"n": 0}
    original = audit.record

    def counting_record(d):
        records["n"] += 1
        return original(d)
    audit.record = counting_record
    engine = Engine(Trust("verified", policy, "", {"bundle_version": 1}), shield=model, audit=audit)
    confdir = state / "ca"
    vca.ensure_ca(confdir, ["localhost"], device_name="loadtest")
    proxy = LocalProxy(engine, port=0, confdir=confdir, upstream_ca=args.upstream_ca,
                       justify_base="http://127.0.0.1:47823")
    return engine, model, proxy, records, confdir / vca.CERT_FILE


def stats(engine, model, records) -> dict:
    ex = getattr(engine, "_executor", None)
    queue = ex._work_queue.qsize() if ex is not None else 0
    return {"t": round(time.time(), 3), "queue": queue, "counters": dict(engine.counters),
            "shield_p95_ms": model.p95(),
            "audit_records": records["n"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--upstream-ca", required=True)
    ap.add_argument("--model", choices=("fake",), default="fake")
    ap.add_argument("--model-latency-ms", type=float, default=50.0)
    args = ap.parse_args(argv)
    engine, model, proxy, records, device_ca = build(args)
    port = proxy.start()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    threading.Thread(target=lambda: (sys.stdin.read(), stop.set()), daemon=True).start()
    print(json.dumps({"ready": True, "port": port, "pid": os.getpid(),
                      "device_ca": str(device_ca), "model_state": model.state}), flush=True)
    while not stop.wait(1.0):
        print(json.dumps(stats(engine, model, records)), flush=True)
    print(json.dumps({"final": True, **stats(engine, model, records)}), flush=True)
    proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
