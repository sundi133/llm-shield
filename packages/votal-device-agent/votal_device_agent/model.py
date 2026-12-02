"""Shield's model: the tenant's own /guardrails/input, asked with the device key.

From agent 0.5.3 this is the only model (docs/specs/device-agent-no-local-model.md):
the agent ships no local model, and every prompt the laptop rules do not settle
is checked by the tenant's Shield guardrails, custom policies included.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Callable, Optional

Http = Callable[[str, str, dict, Optional[bytes], float], tuple]


class ModelUnavailable(Exception):
    """state is one of the shield_* states ShieldModel.judge names."""

    def __init__(self, state: str, detail: str = ""):
        super().__init__(f"{state}: {detail}" if detail else state)
        self.state = state


SHIELD_PATH = "/guardrails/input"
SHIELD_MAX_CHARS = 8000          # the head of the user's turn (spec §4)
SHIELD_PER_MINUTE = 60           # per device; above it the call is skipped
SHIELD_CACHE_S = 600.0           # the same turn from proxy and extension: one call
SHIELD_REFUSED_BACKOFF_S = 600.0  # 401/403: a revoked key, or a Shield without the path


def _shield_http(method: str, url: str, headers: dict, body: Optional[bytes],
                 timeout: float) -> tuple:
    """POST to Shield with the agent's TLS context. Timeouts raise TimeoutError,
    so the caller can tell slow from unreachable."""
    import socket
    from votal_device_agent import tls
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=tls.context()) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read()
        except OSError:
            return e.code, b""
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise TimeoutError(str(e.reason)) from e
        raise


class ShieldModel:
    """The tenant's own /guardrails/input, asked with the laptop's device key.

    judge() returns {"action": block|warn|pass, "guardrails": [names that did
    not pass], "reason": str, "ms": float} or raises ModelUnavailable with one
    of: shield_timeout (slower than the wait), shield_unreachable (network,
    5xx, 429), shield_refused (401/403; not retried for 10 minutes),
    shield_skipped_rate (over 60 calls this minute), shield_not_enrolled.
    """

    def __init__(self, shield_url: str, key: Callable[[], Optional[str]], *,
                 device_id: Callable[[], str] = lambda: "", http: Http = _shield_http,
                 clock: Callable[[], float] = time.time):
        self.url = shield_url.rstrip("/") + SHIELD_PATH
        self.key, self.device_id, self.http, self.clock = key, device_id, http, clock
        self.state = "unknown"
        self.samples: deque = deque(maxlen=50)
        self._calls: deque = deque()
        self._cache: dict[str, tuple] = {}
        self._refused_until = 0.0
        self._lock = threading.Lock()

    def p95(self) -> Optional[float]:
        with self._lock:
            s = sorted(self.samples)
        return s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))] if s else None

    def _fail(self, state: str, detail: str = "") -> ModelUnavailable:
        if state in ("shield_timeout", "shield_unreachable", "shield_refused"):
            self.state = state
        return ModelUnavailable(state, detail)

    def judge(self, text: str, *, destination: str, capture: str, timeout_s: float,
              use_cache: bool = True) -> dict:
        import hashlib
        key = self.key()
        if not key:
            raise self._fail("shield_not_enrolled")
        ckey = hashlib.sha256(f"{destination}|{' '.join(text.split()).lower()}".encode()).hexdigest()
        now = self.clock()
        with self._lock:
            if use_cache:
                hit = self._cache.get(ckey)
                if hit and hit[0] > now:
                    return {**hit[1], "cached": True}
            if now < self._refused_until:
                raise ModelUnavailable("shield_refused", "refused recently; not asking yet")
            while self._calls and now - self._calls[0] >= 60.0:
                self._calls.popleft()
            if len(self._calls) >= SHIELD_PER_MINUTE:
                raise ModelUnavailable("shield_skipped_rate", f"over {SHIELD_PER_MINUTE} a minute")
            self._calls.append(now)
        headers = {"Content-Type": "application/json", "X-API-Key": key,
                   "X-Shield-Source": "device-agent", "X-Shield-Destination": destination,
                   "X-Shield-Capture": capture if capture in ("excerpt", "full") else "hash"}
        dev = self.device_id()
        if dev:
            headers["X-Device-Id"] = dev
        body = json.dumps({"message": text[:SHIELD_MAX_CHARS], "session_id": dev}).encode()
        t0 = time.perf_counter()
        try:
            status, raw = self.http("POST", self.url, headers, body, timeout_s)
        except TimeoutError as e:
            raise self._fail("shield_timeout", str(e)[:200])
        except OSError as e:
            raise self._fail("shield_unreachable", str(e)[:200])
        ms = (time.perf_counter() - t0) * 1000.0
        if status in (401, 403):
            with self._lock:
                self._refused_until = self.clock() + SHIELD_REFUSED_BACKOFF_S
            raise self._fail("shield_refused", f"HTTP {status}")
        if status != 200:
            raise self._fail("shield_unreachable", f"HTTP {status}")
        try:
            j = json.loads(raw)
            results = [g for g in (j.get("guardrail_results") or []) if isinstance(g, dict)]
            action = str(j.get("action") or ("block" if j.get("safe") is False else "pass"))
        except (ValueError, TypeError, AttributeError) as e:
            raise self._fail("shield_unreachable", f"unreadable answer: {e}")
        if action not in ("block", "warn", "pass"):
            action = "block" if j.get("safe") is False else "pass"   # log, redact, unknown
        failed = [g for g in results if not g.get("passed", True)]
        ans = {"action": action, "guardrails": [str(g.get("guardrail", "")) for g in failed],
               "reason": "; ".join(str(g.get("message", "")) for g in failed if g.get("message"))[:300],
               "ms": round(ms, 1)}
        with self._lock:
            self.samples.append(ms)
            if len(self._cache) >= 512:
                self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
                if len(self._cache) >= 512:
                    self._cache.clear()
            self._cache[ckey] = (self.clock() + SHIELD_CACHE_S, ans)
        self.state = "ok"
        return ans
