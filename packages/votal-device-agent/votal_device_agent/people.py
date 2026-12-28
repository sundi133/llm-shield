"""AI apps and exception settings per signed-in user
(docs/specs/identity-ai-access-exceptions.md §4.2).

Shield's GET /v1/edge/ai-access/people answers, for the users this laptop
reported, a set signed by the pinned key and bound to this tenant, fleet and
device. Kept as people.json beside bundle.json. A user with no entry gets
the fleet bundle's settings, as before.

  fetch    after each sync and after a user change; 204 drops the file
  entry    the verified entry for a user key, or None
  union    every cached user's hosts, for the PAC (per machine)

When the set cannot be had (offline, a bad signature, a file edited by hand)
the last good copy is used until it expires, then the fleet set (D3). Never
raises into a decision.
"""

from __future__ import annotations

import json
import os
import threading
import urllib.parse
from pathlib import Path
from typing import Optional

from votal_device_agent._deps import BundleError, verify_bundle

PATH = "/v1/edge/ai-access/people"
MAX_USERS = 20


class People:
    def __init__(self, store):
        self.store = store                      # the TrustStore: pinned key, tenant, fleet, clock
        self.dir = Path(store.dir)
        self.path = self.dir / "people.json"
        self.etag_path = self.dir / "people.etag"
        self._lock = threading.Lock()
        self._users: dict = {}
        self._expires = 0
        self._loaded = False
        self.last = ""

    # ── verify and store ───────────────────────────────────────────────

    def check(self, signed: dict, device_id: str) -> tuple[dict, int]:
        """(users, expires_at) of a set signed for this tenant, fleet and
        device, unexpired. Raises BundleError."""
        if not isinstance(signed, dict) or not isinstance(signed.get("header"), dict):
            raise BundleError("not a signed people set")
        policy = verify_bundle(signed, public_key_hex=self.store.pinned,
                               expect_tenant=self.store.tenant_id, expect_fleet=self.store.fleet,
                               now=self.store.now(), allow_expired=False)
        if "kind" in policy:
            raise BundleError("not a people set")
        if not device_id or policy.get("device_id") != device_id:
            raise BundleError("the people set is for another device")
        users = policy.get("users")
        if not isinstance(users, dict):
            raise BundleError("the people set has no users")
        return ({k: v for k, v in users.items() if isinstance(k, str) and isinstance(v, dict)},
                int(signed["header"].get("expires_at", 0)))

    def _write(self, signed: dict, etag: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(signed))
        os.replace(tmp, self.path)
        if etag:
            self.etag_path.write_text(etag)

    def clear(self) -> None:
        for p in (self.path, self.etag_path):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        with self._lock:
            self._users, self._expires, self._loaded = {}, 0, True

    def load(self, device_id: str) -> None:
        """Read people.json. One that does not verify keeps the last good copy
        in memory (until it expires)."""
        try:
            users, expires = self.check(json.loads(self.path.read_text()), device_id)
        except FileNotFoundError:
            with self._lock:
                self._users, self._expires, self._loaded = {}, 0, True
            return
        except (OSError, ValueError, KeyError, TypeError, BundleError) as e:
            self.last = f"people set refused: {str(e)[:160]}"
            with self._lock:
                self._loaded = True
            return
        with self._lock:
            self._users, self._expires, self._loaded = users, expires, True

    def fetch(self, cfg, creds, users: list, *, http) -> str:
        """updated, unchanged, off, revoked, skipped or refused: <why>."""
        keys = [k for k in dict.fromkeys(users or ()) if isinstance(k, str) and k][:MAX_USERS]
        if creds is None or not keys:
            return "skipped"
        headers = {"X-API-Key": creds.api_key}
        if self.etag_path.exists() and self.path.exists():
            try:
                headers["If-None-Match"] = self.etag_path.read_text().strip()
            except OSError:
                pass
        q = urllib.parse.urlencode({"users": ",".join(keys)})
        try:
            status, resp_headers, body = http("GET", f"{cfg.shield_url.rstrip('/')}{PATH}?{q}",
                                              headers, None)
        except OSError as e:
            return self._done(f"refused: shield unreachable ({type(e).__name__})")
        if status == 204:
            self.clear()
            return self._done("off")
        if status == 304:
            return self._done("unchanged")
        if status == 401:
            return self._done("revoked")
        if status != 200:
            return self._done(f"refused: HTTP {status}")
        try:
            signed = json.loads(body)
            users_ok, expires = self.check(signed, creds.device_id)
        except (ValueError, KeyError, TypeError, BundleError) as e:
            return self._done(f"refused: {str(e)[:160]}")
        etag = {k.lower(): v for k, v in (resp_headers or {}).items()}.get("etag") or ""
        try:
            self._write(signed, etag)
        except OSError:
            pass
        with self._lock:
            self._users, self._expires, self._loaded = users_ok, expires, True
        return self._done("updated")

    def _done(self, what: str) -> str:
        self.last = what
        return what

    # ── reading ────────────────────────────────────────────────────────

    def _current(self) -> dict:
        with self._lock:
            if self._expires and self.store.now() >= self._expires:
                return {}                       # expired: the fleet set (D3)
            return self._users

    def entry(self, user_key: Optional[str]) -> Optional[dict]:
        if not user_key:
            return None
        try:
            e = self._current().get(user_key)
        except Exception:       # noqa: BLE001
            return None
        return e if isinstance(e, dict) else None

    def users(self) -> dict:
        try:
            return dict(self._current())
        except Exception:       # noqa: BLE001
            return {}

    def union(self) -> tuple[tuple, tuple, Optional[tuple]]:
        """(blocked, denied, approved) over every cached user, for the PAC.
        approved is the hosts every allow-list user approves (None: no user
        is in allow-list mode), so a host routed DIRECT is approved for all."""
        blocked: set = set()
        denied: set = set()
        approved: Optional[set] = None
        for e in self.users().values():
            ai = e.get("ai_access") if isinstance(e.get("ai_access"), dict) else {}
            blocked |= {str(h).lower() for h in ai.get("blocked") or ()}
            if ai.get("mode") == "allowlist":
                denied |= {str(h).lower() for h in ai.get("denied") or ()}
                mine = {str(h).lower() for h in ai.get("approved") or ()}
                approved = mine if approved is None else approved & mine
        return tuple(sorted(blocked)), tuple(sorted(denied)), \
            (tuple(sorted(approved)) if approved is not None else None)
