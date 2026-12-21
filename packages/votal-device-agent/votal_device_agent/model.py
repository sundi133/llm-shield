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
#: The same turn from the extension and the proxy, seconds apart: one call.
#: Kept short so a policy change (a new keyword, a turned-on guardrail) reaches
#: a prompt typed again within a minute; it was 600 s before 0.8.2.
SHIELD_CACHE_S = 60.0
SHIELD_REFUSED_BACKOFF_S = 600.0  # 401/403: a revoked key, or a Shield without the path
#: Files and images (docs/specs/device-agent-file-screening.md, task 3): their
#: own route, budget, cache and back-off, so an upload never uses up the
#: prompt budget and a Shield without the file route never stops prompt checks.
FILE_PATH = "/guardrails/file"
FILE_MAX_BYTES = 10 * 1024 * 1024    # Shield's SHIELD_FILE_MAX_BYTES default
FILE_PER_MINUTE = 20
FILE_CACHE_S = 600.0
FILE_CACHE_MAX = 256
#: Copies out of AI desktop apps (docs/specs/clipboard-copy-controls.md, task 5):
#: Shield's /guardrails/output with source ai_copy. A tenant without copy
#: controls answers "off": not asked again for this long.
OUTPUT_PATH = "/guardrails/output"
COPY_MAX_CHARS = 32000
COPY_PER_MINUTE = 30
COPY_OFF_S = 600.0
#: AI replies in desktop apps (docs/specs/ai-reply-inspection.md, task 5):
#: /guardrails/output with source ai_reply, after the reply has been shown.
REPLY_PER_MINUTE = 30
REPLY_OFF_S = 600.0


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
                 clock: Callable[[], float] = time.time,
                 user: Callable[[], Optional[dict]] = lambda: None,
                 per_minute: Callable[[], int] = lambda: SHIELD_PER_MINUTE):
        self.url = shield_url.rstrip("/") + SHIELD_PATH
        # Calls a minute (docs/specs/vdi-multi-session.md §4): 60 on a laptop;
        # on a multi-session host, scaled with the signed-in sessions.
        self.per_minute = per_minute
        # The console user, only when the tenant turned on privacy.capture_user
        # (docs/specs/device-user-identity.md): read from memory, never looked up here.
        self.user = user
        self.file_url = shield_url.rstrip("/") + FILE_PATH
        self.file_state = "unknown"
        self._file_calls: deque = deque()
        self._file_cache: dict[str, tuple] = {}
        self._file_refused_until = 0.0
        self.key, self.device_id, self.http, self.clock = key, device_id, http, clock
        self.output_url = shield_url.rstrip("/") + OUTPUT_PATH
        self._copy_calls: deque = deque()
        self._copy_off_until = 0.0
        self._reply_calls: deque = deque()
        self._reply_off_until = 0.0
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

    def _user_headers(self, headers: dict) -> None:
        """X-Shield-User (the key) and X-Shield-User-Name. A name that is not
        plain ASCII (an accented or Devanagari account name) goes
        percent-encoded after "utf-8''": not every HTTP client sends other
        bytes in a header."""
        try:
            u = self.user()
        except Exception:
            u = None
        if not u or not u.get("key"):
            return
        headers["X-Shield-User"] = u["key"]
        name = str(u.get("name") or "")
        if not name.isascii() or not name.isprintable():
            from urllib.parse import quote
            name = "utf-8''" + quote(name, safe="\\@.-_ ")
        if name:
            headers["X-Shield-User-Name"] = name

    def clear_caches(self) -> None:
        """Forget cached verdicts: an approved exception applies at the next send
        (docs/specs/prompt-exception-always.md, task 4)."""
        with self._lock:
            self._cache.clear()
            self._file_cache.clear()

    def judge(self, text: str, *, destination: str, capture: str, timeout_s: float,
              use_cache: bool = True, grant: Optional[str] = None,
              conversation_key: str = "") -> dict:
        """`grant`: an approved exception's one-time grant, sent as
        X-Shield-Exception-Grant. Its answer is neither read from nor written to
        the cache: a once-only release must not pass the prompt again.

        `conversation_key`: the chat this turn belongs to, sent as
        context.conversation_key (docs/specs/conversation-memory.md) and part of
        the cache key, so the same text in another chat is asked again."""
        import hashlib
        if grant:
            use_cache = False
        key = self.key()
        if not key:
            raise self._fail("shield_not_enrolled")
        conv = (conversation_key or "")[:200]
        ckey = hashlib.sha256((f"{destination}|{' '.join(text.split()).lower()}"
                               + (f"|{conv}" if conv else "")).encode()).hexdigest()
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
            try:
                cap = max(1, int(self.per_minute()))
            except Exception:
                cap = SHIELD_PER_MINUTE
            if len(self._calls) >= cap:
                raise ModelUnavailable("shield_skipped_rate", f"over {cap} a minute")
            self._calls.append(now)
        headers = {"Content-Type": "application/json", "X-API-Key": key,
                   "X-Shield-Source": "device-agent", "X-Shield-Destination": destination,
                   "X-Shield-Capture": capture if capture in ("excerpt", "full") else "hash"}
        dev = self.device_id()
        if dev:
            headers["X-Device-Id"] = dev
        if grant:
            headers["X-Shield-Exception-Grant"] = grant
        self._user_headers(headers)
        payload = {"message": text[:SHIELD_MAX_CHARS], "session_id": dev}
        if conv:
            payload["context"] = {"conversation_key": conv}
        body = json.dumps(payload).encode()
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
            if not grant:
                self._cache[ckey] = (self.clock() + SHIELD_CACHE_S, ans)
        self.state = "ok"
        return ans

    # ── AI replies in desktop apps (docs/specs/ai-reply-inspection.md, task 5) ──

    def judge_reply(self, text: str, *, destination: str, session_id: str = "",
                    truncated: bool = False, timeout_s: float = 10.0) -> dict:
        """Shield's answer on a reply the person has already seen:
        {"inspection": on|off, "reply_action": pass|flag|mask|hide, "reason",
        "ms"}, or raises ModelUnavailable. Never cached, and never changes the
        prompt model's state. A tenant without reply inspection answers "off":
        not asked again for 10 minutes."""
        key = self.key()
        if not key:
            raise ModelUnavailable("shield_not_enrolled")
        now = self.clock()
        with self._lock:
            if now < self._reply_off_until:
                return {"inspection": "off", "reply_action": "pass", "reason": "", "ms": 0.0,
                        "cached": True}
            while self._reply_calls and now - self._reply_calls[0] >= 60.0:
                self._reply_calls.popleft()
            if len(self._reply_calls) >= REPLY_PER_MINUTE:
                raise ModelUnavailable("shield_skipped_rate", f"over {REPLY_PER_MINUTE} replies a minute")
            self._reply_calls.append(now)
        headers = {"Content-Type": "application/json", "X-API-Key": key,
                   "X-Shield-Source": "device-agent", "X-Shield-Destination": destination}
        dev = self.device_id()
        if dev:
            headers["X-Device-Id"] = dev
        body = json.dumps({"output": text or "", "context": {
            "source": "ai_reply", "destination": destination, "session_id": (session_id or "")[:200],
            "truncated": bool(truncated)}}).encode()
        t0 = time.perf_counter()
        try:
            status, raw = self.http("POST", self.output_url, headers, body, timeout_s)
        except TimeoutError as e:
            raise ModelUnavailable("shield_timeout", str(e)[:200])
        except OSError as e:
            raise ModelUnavailable("shield_unreachable", str(e)[:200])
        if status in (401, 403):
            raise ModelUnavailable("shield_refused", f"HTTP {status}")
        if status != 200:
            raise ModelUnavailable("shield_unreachable", f"HTTP {status}")
        try:
            j = json.loads(raw)
            inspection = str(j.get("inspection") or "on")
            action = str(j.get("reply_action") or "pass")
        except (ValueError, TypeError, AttributeError) as e:
            raise ModelUnavailable("shield_unreachable", f"unreadable answer: {e}")
        if inspection == "off":
            with self._lock:
                self._reply_off_until = self.clock() + REPLY_OFF_S
        if action not in ("pass", "flag", "mask", "hide"):
            action = "pass"
        return {"inspection": inspection, "reply_action": action,
                "reason": str(j.get("reason") or "")[:300],
                "ms": round((time.perf_counter() - t0) * 1000.0, 1)}

    # ── copies out of AI desktop apps (docs/specs/clipboard-copy-controls.md) ──

    def judge_copy(self, text: str, *, destination: str, timeout_s: float) -> dict:
        """Shield's answer on text copied out of an AI app: {"inspection": on|off,
        "copy_action": pass|log|warn|block, "copy_kind", "reason", "ms"}, or
        raises ModelUnavailable (shield_timeout, shield_unreachable,
        shield_refused, shield_skipped_rate, shield_not_enrolled). Never cached:
        the same text copied twice is two copies. Never changes the prompt
        model's state."""
        key = self.key()
        if not key:
            raise ModelUnavailable("shield_not_enrolled")
        now = self.clock()
        with self._lock:
            if now < self._copy_off_until:
                return {"inspection": "off", "copy_action": "pass", "copy_kind": "text",
                        "reason": "", "ms": 0.0, "cached": True}
            while self._copy_calls and now - self._copy_calls[0] >= 60.0:
                self._copy_calls.popleft()
            if len(self._copy_calls) >= COPY_PER_MINUTE:
                raise ModelUnavailable("shield_skipped_rate", f"over {COPY_PER_MINUTE} copies a minute")
            self._copy_calls.append(now)
        text = text or ""
        truncated = len(text) > COPY_MAX_CHARS
        if truncated:
            text = text[:24000] + "\n…\n" + text[-8000:]
        headers = {"Content-Type": "application/json", "X-API-Key": key,
                   "X-Shield-Source": "device-agent", "X-Shield-Destination": destination}
        dev = self.device_id()
        if dev:
            headers["X-Device-Id"] = dev
        body = json.dumps({"output": text, "context": {"source": "ai_copy", "destination": destination,
                                                        "truncated": truncated}}).encode()
        t0 = time.perf_counter()
        try:
            status, raw = self.http("POST", self.output_url, headers, body, timeout_s)
        except TimeoutError as e:
            raise ModelUnavailable("shield_timeout", str(e)[:200])
        except OSError as e:
            raise ModelUnavailable("shield_unreachable", str(e)[:200])
        if status in (401, 403):
            raise ModelUnavailable("shield_refused", f"HTTP {status}")
        if status != 200:
            raise ModelUnavailable("shield_unreachable", f"HTTP {status}")
        try:
            j = json.loads(raw)
            inspection = str(j.get("inspection") or "on")
            action = str(j.get("copy_action") or "pass")
        except (ValueError, TypeError, AttributeError) as e:
            raise ModelUnavailable("shield_unreachable", f"unreadable answer: {e}")
        if inspection == "off":
            with self._lock:
                self._copy_off_until = self.clock() + COPY_OFF_S
        if action not in ("pass", "log", "warn", "block"):
            action = "pass"
        return {"inspection": inspection, "copy_action": action,
                "copy_kind": str(j.get("copy_kind") or "text"),
                "reason": str(j.get("reason") or "")[:300],
                "ms": round((time.perf_counter() - t0) * 1000.0, 1)}

    def post_download(self, context: dict, *, timeout_s: float = 10.0) -> int:
        """The Telemetry row for a download from an AI site, after the hash and
        the Defender scan (downloads.py). Returns Shield's HTTP status; raises
        ModelUnavailable when not enrolled. No text is sent."""
        key = self.key()
        if not key:
            raise ModelUnavailable("shield_not_enrolled")
        dest = str(context.get("destination") or "")[:255]
        headers = {"Content-Type": "application/json", "X-API-Key": key,
                   "X-Shield-Source": "device-agent", "X-Shield-Destination": dest}
        dev = self.device_id()
        if dev:
            headers["X-Device-Id"] = dev
        body = json.dumps({"output": "", "context": {**context, "source": "ai_download"}}).encode()
        status, _raw = self.http("POST", self.output_url, headers, body, timeout_s)
        return status

    # ── files and images (docs/specs/device-agent-file-screening.md) ──

    def _file_fail(self, state: str, detail: str = "") -> ModelUnavailable:
        self.file_state = state
        return ModelUnavailable(state, detail)

    def judge_file(self, name: str, mime: str, data: bytes, *, destination: str,
                   capture: str, timeout_s: float, use_cache: bool = True,
                   grant: Optional[str] = None, declared_size: int = 0) -> dict:
        """The tenant's /guardrails/file on one uploaded file. `grant`: as for
        judge(), sent with the upload and never cached.

        `declared_size`: an archive too large to send. Its name goes with an
        empty body and `X-Shield-Upload-Size: <bytes>`, so the tenant's
        source_code_protection can still refuse it as not screenable; Shield
        answers 413 (shield_file_too_large) when that guardrail is off. Never
        cached: every such probe has the same empty body.

        Returns judge()'s answer plus "kind" and "note" from Shield's `file`
        block, or raises ModelUnavailable with one of: shield_timeout,
        shield_unreachable (network, 5xx), shield_refused (401/403, file
        calls only, not retried for 10 minutes), shield_rate_limited (429),
        shield_file_too_large (over 10 MB here, or 413 from Shield),
        shield_skipped_rate (over FILE_PER_MINUTE this minute),
        shield_not_enrolled. Never changes the prompt model's state."""
        import hashlib
        import secrets
        if grant or declared_size:
            use_cache = False
        key = self.key()
        if not key:
            raise self._file_fail("shield_not_enrolled")
        if declared_size:
            data = b""
        if len(data) > FILE_MAX_BYTES:
            raise ModelUnavailable("shield_file_too_large", f"{len(data)} bytes")
        digest = hashlib.sha256(data).hexdigest()
        ckey = hashlib.sha256(f"{destination}|{digest}".encode()).hexdigest()
        now = self.clock()
        with self._lock:
            if use_cache:
                hit = self._file_cache.get(ckey)
                if hit and hit[0] > now:
                    return {**hit[1], "cached": True}
            if now < self._file_refused_until:
                raise ModelUnavailable("shield_refused", "refused recently; not asking yet")
            while self._file_calls and now - self._file_calls[0] >= 60.0:
                self._file_calls.popleft()
            if len(self._file_calls) >= FILE_PER_MINUTE:
                raise ModelUnavailable("shield_skipped_rate", f"over {FILE_PER_MINUTE} files a minute")
            self._file_calls.append(now)
        boundary = "votal-" + secrets.token_hex(16)
        safe_name = (name or "attachment").replace('"', "'").replace("\r", " ").replace("\n", " ")
        dev = self.device_id()
        parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
                 f"Content-Type: {mime or 'application/octet-stream'}\r\n\r\n".encode("utf-8"),
                 data, b"\r\n"]
        if dev:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="device_id"\r\n\r\n'
                         f"{dev}\r\n".encode("utf-8"))
        parts.append(f"--{boundary}--\r\n".encode())
        body = b"".join(parts)
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}", "X-API-Key": key,
                   "X-Shield-Source": "device-agent", "X-Shield-Destination": destination,
                   "X-Shield-Capture": capture if capture in ("excerpt", "full") else "hash"}
        if dev:
            headers["X-Device-Id"] = dev
        if grant:
            headers["X-Shield-Exception-Grant"] = grant
        self._user_headers(headers)
        if declared_size:
            headers["X-Shield-Upload-Size"] = str(int(declared_size))
        t0 = time.perf_counter()
        try:
            status, raw = self.http("POST", self.file_url, headers, body, timeout_s)
        except TimeoutError as e:
            raise self._file_fail("shield_timeout", str(e)[:200])
        except OSError as e:
            raise self._file_fail("shield_unreachable", str(e)[:200])
        ms = (time.perf_counter() - t0) * 1000.0
        if status in (401, 403):
            with self._lock:
                self._file_refused_until = self.clock() + SHIELD_REFUSED_BACKOFF_S
            raise self._file_fail("shield_refused", f"HTTP {status}")
        if status == 413:
            raise ModelUnavailable("shield_file_too_large", "HTTP 413")
        if status == 429:
            raise self._file_fail("shield_rate_limited", "HTTP 429")
        if status != 200:
            raise self._file_fail("shield_unreachable", f"HTTP {status}")
        try:
            j = json.loads(raw)
            results = [g for g in (j.get("guardrail_results") or []) if isinstance(g, dict)]
            action = str(j.get("action") or ("block" if j.get("safe") is False else "pass"))
            f = j.get("file") if isinstance(j.get("file"), dict) else {}
        except (ValueError, TypeError, AttributeError) as e:
            raise self._file_fail("shield_unreachable", f"unreadable answer: {e}")
        if action not in ("block", "warn", "pass"):
            action = "block" if j.get("safe") is False else "pass"
        failed = [g for g in results if not g.get("passed", True)]
        ans = {"action": action, "guardrails": [str(g.get("guardrail", "")) for g in failed],
               "reason": "; ".join(str(g.get("message", "")) for g in failed if g.get("message"))[:300],
               "ms": round(ms, 1), "sha256": digest,
               "kind": str(f.get("kind") or ""), "note": str(f.get("note") or "")[:200]}
        with self._lock:
            if len(self._file_cache) >= FILE_CACHE_MAX:
                self._file_cache = {k: v for k, v in self._file_cache.items() if v[0] > now}
                while len(self._file_cache) >= FILE_CACHE_MAX:
                    self._file_cache.pop(next(iter(self._file_cache)))
            if not grant:
                self._file_cache[ckey] = (self.clock() + FILE_CACHE_S, ans)
        self.file_state = "ok"
        return ans
