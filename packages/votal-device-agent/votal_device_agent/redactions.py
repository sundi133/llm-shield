"""Asking to keep values the agent masked (docs/specs/redaction-exception-requests.md, task 2).

The agent redacts on the laptop with its bundle's rules, so Shield never sees
the values and nothing can be asked of it after the fact. This module:

- remembers the last hour's redactions (memory only, at most MAX_KEPT, each
  with at most VALUES_MAX masked values) for the loopback page /redacted, where
  the person ticks the values they need and gives a reason;
- sends the request to Shield with the device key, and polls it while pending;
- keeps what was approved: "these values" and "this rule" every time (fetched
  from Shield as salted hashes, every REFRESH_S or right after an approval),
  and "once" (in memory, used by the next send to that AI app, then held for
  RELEASED_TTL_S so the extension's check and the proxy's both see it).

`keep(rule_id, value, destination)` is what the redaction calls: a lookup,
no network. With the bundle's `redaction_requests` absent, nothing is kept,
offered or fetched, exactly as before.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Callable, Optional

KEEP_S = 3600.0
MAX_KEPT = 20
VALUES_MAX = 20
VALUE_MAX = 512
MASKED_MAX = 2000
REFRESH_S = 900.0                 # Shield may send another (refresh_s)
RETRY_S = 60.0                    # after a failed fetch
NOTIFY_EVERY_S = 600.0            # one notification per rule and AI app
RELEASED_TTL_S = 60.0             # a once-approval, after its first use
HTTP_TIMEOUT_S = 15.0
REQUEST_PATH = "/v1/shield/exceptions/redaction"
ALLOWS_PATH = "/v1/shield/exceptions/redaction-allows"
STATUS_PATH = "/v1/shield/exceptions"


def normalize(value: str) -> str:
    return unicodedata.normalize("NFC", value or "").strip()


def value_hash(salt_hex: str, rule_id: str, value: str) -> str:
    """Shield's hash (core/redaction_exceptions.value_hash)."""
    h = hashlib.sha256(bytes.fromhex(salt_hex))
    h.update(rule_id.encode())
    h.update(b"\x00")
    h.update(normalize(value).encode())
    return h.hexdigest()


def _host(h: str) -> str:
    return (h or "").strip().lower().split(":", 1)[0].rstrip(".")


@dataclass
class Redacted:
    token: str
    destination: str
    at: float
    masked: str                                   # the text as sent, values masked
    values: list = field(default_factory=list)    # [(rule_id, value)], unique, in order
    request_id: Optional[str] = None
    status: str = "redacted"     # redacted | pending | approved | denied | expired | error
    scope: str = ""
    answer: str = ""             # the reviewer's note, or why the request failed
    user_key: str = ""           # whom it was masked for (identity-ai-access-exceptions §4.2)

    def rules(self) -> list[str]:
        return list(dict.fromkeys(r for r, _v in self.values))


@dataclass
class _Once:
    destination: str
    rule_ids: frozenset
    hashes: frozenset
    expires: float
    used_at: Optional[float] = None


class Redactions:
    def __init__(self, shield, policy: Callable[[], dict], *, clock: Callable[[], float] = time.time,
                 base_url: Optional[str] = None):
        self.shield, self.policy, self.clock = shield, policy, clock
        self.base = (base_url or "").rstrip("/")
        if not self.base and shield is not None:
            from votal_device_agent.model import SHIELD_PATH
            self.base = shield.url[: -len(SHIELD_PATH)].rstrip("/")
        self._lock = threading.Lock()
        self._kept: dict[str, Redacted] = {}
        self._once: list[_Once] = []
        self._salt: Optional[str] = None
        self._allows: list[dict] = []
        self._version: Optional[str] = None
        self._next_fetch = 0.0
        self._refresh_s = REFRESH_S
        self._notified: dict[tuple, float] = {}
        # Per-user request settings: set by the agent (people set, current user).
        self.people = None
        self.user_key_fn = None

    # ── settings ─────────────────────────────────────────────────────

    def settings(self) -> Optional[dict]:
        try:
            s = (self.policy() or {}).get("redaction_requests")
        except Exception:
            return None
        return s if isinstance(s, dict) and s.get("enabled") is True else None

    def enabled(self) -> bool:
        return self.settings() is not None

    # ── keeping (on the request path: no network, never raises) ──────

    def keeper(self, destination: str) -> Optional[Callable[[str, str], bool]]:
        """The keep function for one send, or None when nothing could be kept
        (feature off, nothing approved): the redaction then runs as before."""
        if not self.enabled():
            return None
        host = _host(destination)
        now = self.clock()
        with self._lock:
            self._once = [o for o in self._once if o.expires > now
                          and (o.used_at is None or now - o.used_at < RELEASED_TTL_S)]
            allows = [a for a in self._allows if _host(a.get("destination", "")) == host
                      and (a.get("expires_at") is None or now < a["expires_at"])]
            once = [o for o in self._once if o.destination == host]
            salt = self._salt
        if not allows and not once:
            return None
        rules = {r for a in allows if a.get("scope") == "rule" for r in a.get("rule_ids") or ()}
        hashes = {(r, h) for a in allows if a.get("scope") == "value"
                  for r in a.get("rule_ids") or () for h in a.get("hashes") or ()}

        def keep(rule_id: str, value: str) -> bool:
            try:
                if rule_id in rules:
                    return True
                if not salt:
                    return False
                h = value_hash(salt, rule_id, value)
                if (rule_id, h) in hashes:
                    return True
                for o in once:
                    if rule_id in o.rule_ids and h in o.hashes:
                        with self._lock:
                            if o.used_at is None:
                                o.used_at = self.clock()
                        return True
            except Exception:
                return False
            return False

        return keep

    # ── what was masked ──────────────────────────────────────────────

    def note(self, destination: str, masked: str, found: list) -> tuple[Optional[str], bool]:
        """Remember a redaction for the person to ask about. (page token,
        whether to notify), or (None, False) when requests are off. Never
        raises."""
        try:
            s = self.settings()
            if s is None or not found:
                return None, False
            from votal_device_agent.exceptions import current_key, user_allows_requests
            if user_allows_requests(self.people, self.user_key_fn) is False:
                # Requests off for this person (docs/specs/identity-ai-access-
                # exceptions.md §3): masked as before, nothing offered.
                return None, False
            who = current_key(self.user_key_fn)
            host = _host(destination)
            values: list = []
            for rid, v in found:
                v = normalize(v)
                if v and len(v) <= VALUE_MAX and (rid, v) not in values \
                        and rid not in (s.get("non_appealable_rules") or ()):
                    values.append((rid, v))
                if len(values) >= VALUES_MAX:
                    break
            if not values:
                return None, False
            now = self.clock()
            with self._lock:
                self._prune(now)
                for r in self._kept.values():
                    if r.destination == host and r.values == values and r.status == "redacted" \
                            and r.user_key == who:
                        r.at, r.masked = now, masked[:MASKED_MAX]
                        token = r.token
                        break
                else:
                    token = secrets.token_urlsafe(18)
                    self._kept[token] = Redacted(token=token, destination=host, at=now,
                                                 masked=(masked or "")[:MASKED_MAX], values=values,
                                                 user_key=who[:200])
                    self._prune(now)
                notify = False
                if s.get("notify", True):
                    for rid in dict.fromkeys(r for r, _v in values):
                        if now - self._notified.get((rid, host), -1e18) >= NOTIFY_EVERY_S:
                            notify = True
                            self._notified[(rid, host)] = now
                    if len(self._notified) > 500:
                        self._notified = {k: t for k, t in self._notified.items()
                                          if now - t < NOTIFY_EVERY_S}
            return (token if token in self._kept else None), notify
        except Exception:
            return None, False

    def _prune(self, now: float) -> None:
        for t, r in list(self._kept.items()):
            if now - r.at > KEEP_S and r.status != "pending":
                del self._kept[t]
        while len(self._kept) > MAX_KEPT:
            oldest = min(self._kept.values(), key=lambda r: r.at)
            del self._kept[oldest.token]

    def get(self, token: str) -> Optional[Redacted]:
        with self._lock:
            return self._kept.get(token or "")

    def recent(self) -> list[Redacted]:
        with self._lock:
            self._prune(self.clock())
            return sorted(self._kept.values(), key=lambda r: -r.at)

    # ── Shield ───────────────────────────────────────────────────────

    def _headers(self, key: str, extra: Optional[dict] = None, user_key: str = "") -> dict:
        h = {"X-API-Key": key, "X-Shield-Source": "device-agent"}
        dev = self.shield.device_id()
        if dev:
            h["X-Device-Id"] = dev
        if user_key:
            h["X-Shield-User"] = user_key
        h.update(extra or {})
        return h

    def submit(self, token: str, picked: list[int], reason: str) -> tuple[bool, str]:
        """(sent, what to tell the person). `picked`: indexes into the values."""
        r = self.get(token)
        if r is None:
            return False, "This is no longer kept. Send the message again to get a new link."
        if r.request_id and r.status in ("pending", "approved"):
            return True, ""
        reason = (reason or "").strip()
        if len(reason) < 3:
            return False, "Say why you need these values kept (at least 3 characters)."
        chosen = [r.values[i] for i in dict.fromkeys(picked) if isinstance(i, int)
                  and 0 <= i < len(r.values)]
        if not chosen:
            return False, "Tick at least one value to keep."
        key = self.shield.key()
        if not key:
            return False, "This laptop is not enrolled with your company's Shield."
        body = json.dumps({"destination": r.destination, "masked_prompt": r.masked,
                           "values": [{"rule_id": rid, "value": v} for rid, v in chosen],
                           "reason": reason[:500]}).encode()
        try:
            status, raw = self.shield.http(
                "POST", self.base + REQUEST_PATH,
                self._headers(key, {"Content-Type": "application/json"}, user_key=r.user_key),
                body, HTTP_TIMEOUT_S)
        except (OSError, TimeoutError):
            return False, "Shield could not be reached. Try again in a minute."
        j = _json(raw)
        if status in (200, 201) and isinstance(j.get("request_id"), str):
            with self._lock:
                r.request_id, r.status, r.answer = j["request_id"], str(j.get("status") or "pending"), ""
            self._apply(r, j)
            return True, ""
        detail = j.get("detail") if isinstance(j.get("detail"), dict) else {}
        msg = str(detail.get("message") or "")[:300]
        if status == 404:
            return False, "Your company does not accept these requests right now."
        if status in (401, 403, 422, 429) and msg:
            return False, msg
        return False, f"Shield could not take the request (HTTP {status})."

    def has_pending(self) -> bool:
        with self._lock:
            return any(r.status == "pending" for r in self._kept.values())

    def poll_once(self) -> int:
        """Ask Shield about pending requests, then refresh the kept values
        when due. Returns how many requests changed."""
        if not self.enabled():
            with self._lock:
                self._allows, self._once, self._version = [], [], None
            return 0
        with self._lock:
            pending = [r for r in self._kept.values() if r.status == "pending" and r.request_id]
        changed = 0
        key = self.shield.key() if pending else None
        for r in pending if key else ():
            try:
                status, raw = self.shield.http("GET", f"{self.base}{STATUS_PATH}/{r.request_id}",
                                               self._headers(key), None, HTTP_TIMEOUT_S)
            except (OSError, TimeoutError):
                continue
            if status == 200 and self._apply(r, _json(raw)):
                changed += 1
        self.refresh()
        return changed

    def _apply(self, r: Redacted, j: dict) -> bool:
        status = str(j.get("status") or r.status)
        decision = j.get("decision") if isinstance(j.get("decision"), dict) else {}
        with self._lock:
            before = r.status
            r.status = status
            r.scope = str(j.get("scope") or r.scope or "")
            r.answer = str(decision.get("reason") or "")[:300]
            if status == "approved" and before != "approved":
                if r.scope == "once" and j.get("hashes"):
                    self._once.append(_Once(destination=r.destination,
                                            rule_ids=frozenset(j.get("rule_ids") or r.rules()),
                                            hashes=frozenset(j.get("hashes") or ()),
                                            expires=self.clock() + KEEP_S))
                self._next_fetch = 0.0               # fetch the new allow now
        if status == "approved" and before != "approved":
            try:
                self.shield.clear_caches()
            except Exception:
                pass
        return status != before

    def refresh(self, force: bool = False) -> bool:
        """Fetch this person's kept values when due. True when they changed.
        A failure keeps the last list (each allow still ends at expires_at)."""
        now = self.clock()
        if not self.enabled() or (not force and now < self._next_fetch):
            return False
        key = self.shield.key()
        if not key:
            return False
        extra = {"If-None-Match": self._version} if self._version else {}
        try:
            status, raw = self.shield.http("GET", self.base + ALLOWS_PATH,
                                           self._headers(key, extra), None, HTTP_TIMEOUT_S)
        except (OSError, TimeoutError):
            self._next_fetch = now + RETRY_S
            return False
        if status == 304:
            self._next_fetch = now + self._refresh_s
            return False
        if status == 404:                         # turned off on Shield
            with self._lock:
                self._allows, self._version = [], None
            self._next_fetch = now + self._refresh_s
            return True
        j = _json(raw)
        if status != 200 or not isinstance(j.get("allows"), list) or not isinstance(j.get("salt"), str):
            self._next_fetch = now + RETRY_S
            return False
        try:
            bytes.fromhex(j["salt"])
        except ValueError:
            self._next_fetch = now + RETRY_S
            return False
        try:
            refresh = float(j.get("refresh_s") or REFRESH_S)
        except (TypeError, ValueError):
            refresh = REFRESH_S
        with self._lock:
            self._salt = j["salt"]
            self._allows = [a for a in j["allows"] if isinstance(a, dict)]
            self._version = f'"{j.get("version")}"'
            self._refresh_s = min(max(refresh, 60.0), 3600.0)
            self._next_fetch = now + self._refresh_s
        return True

    def status(self) -> dict:
        """For the agent's status: counts only, never values or hashes."""
        with self._lock:
            return {"enabled": self.enabled(), "kept_rules": len(self._allows),
                    "once": len(self._once), "recent": len(self._kept),
                    "pending": sum(1 for r in self._kept.values() if r.status == "pending")}


def _json(raw) -> dict:
    try:
        j = json.loads(raw or b"{}")
        return j if isinstance(j, dict) else {}
    except (ValueError, TypeError):
        return {}
