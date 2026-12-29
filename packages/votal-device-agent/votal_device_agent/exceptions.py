"""Asking for an exception to a block Shield decided (docs/specs/prompt-exception-always.md, task 4).

Desktop apps show a block message or nothing; the person cannot ask anyone.
The agent keeps the prompts and uploads Shield blocked on this laptop in the
last hour (memory only), serves a page per block on the loopback API where the
person gives a reason, and sends the request to Shield with the device key.
While a request is pending the agent asks Shield for its status every 30 s;
once approved it keeps the one-time grant and sends it with the next check of
that prompt or file. An "every time" approval needs nothing here: Shield
passes it. Either way the agent's verdict caches are cleared, so the approval
applies at the next send rather than after a cached block expires.

Only when the signed bundle says `exception_requests: true` (the tenant's
setting). Nothing is kept or offered otherwise.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass
from typing import Callable, Optional

KEEP_S = 3600.0
MAX_BLOCKS = 20
MAX_FILES = 5
MAX_FILE_BYTES = 20 * 1024 * 1024        # all kept uploads together
POLL_S = 30.0
PREVIEW_CHARS = 300
PROMPT_MAX = 200_000                     # what Shield accepts in a request
HTTP_TIMEOUT_S = 15.0
REQUEST_PATH = "/v1/shield/exceptions"


def prompt_sha(text: str) -> str:
    """Shield's identity for a prompt (core/prompt_exceptions.prompt_sha256)."""
    return hashlib.sha256(unicodedata.normalize("NFC", text).strip().encode()).hexdigest()


@dataclass
class Blocked:
    token: str
    kind: str                     # prompt | file
    destination: str
    sha: str
    at: float
    reason: str                   # why Shield blocked it, as the person was told
    text: Optional[str] = None    # the prompt (kind prompt)
    data: Optional[bytes] = None  # the bytes (kind file)
    name: str = ""
    mime: str = ""
    request_id: Optional[str] = None
    status: str = "blocked"       # blocked | pending | approved | denied | expired | used | error
    always: bool = False
    answer: str = ""              # the reviewer's note, or why the request failed
    # Whom the block was decided for (docs/specs/identity-ai-access-exceptions.md
    # §4.2), sent with the request so a request made after a user switch still
    # names them. "" when nobody was signed in.
    user_key: str = ""

    def preview(self) -> str:
        if self.kind == "file":
            return ""
        t = " ".join((self.text or "").split())
        return t if len(t) <= PREVIEW_CHARS else t[:PREVIEW_CHARS] + "..."



def user_allows_requests(people, user_key_fn) -> "bool | None":
    """The per-user exception_requests flag from the people set
    (docs/specs/identity-ai-access-exceptions.md §4.2), or None when it has no
    entry for the user (the fleet bundle's flag applies)."""
    if people is None or user_key_fn is None:
        return None
    try:
        e = people.entry(user_key_fn())
    except Exception:       # noqa: BLE001
        return None
    v = e.get("exception_requests") if isinstance(e, dict) else None
    return v if isinstance(v, bool) else None


def current_key(user_key_fn) -> str:
    try:
        k = user_key_fn() if user_key_fn is not None else ""
    except Exception:       # noqa: BLE001
        k = ""
    return k if isinstance(k, str) else ""

class Exceptions:
    def __init__(self, shield, policy: Callable[[], dict], *, clock: Callable[[], float] = time.time,
                 base_url: Optional[str] = None):
        self.shield, self.policy, self.clock = shield, policy, clock
        from votal_device_agent.model import SHIELD_PATH
        self.base = (base_url or shield.url[: -len(SHIELD_PATH)]).rstrip("/")
        self._lock = threading.Lock()
        self._blocks: dict[str, Blocked] = {}
        self._grants: dict[tuple, tuple] = {}       # (sha, destination) -> (grant, expires_at)
        # Per-user request settings: set by the agent (people set, current user).
        self.people = None
        self.user_key_fn = None

    # ── what is kept ─────────────────────────────────────────────────

    def enabled(self) -> bool:
        """Whether a block offers "Ask for an exception": the signed-in user's
        setting when the people set has one, else the fleet bundle's."""
        mine = user_allows_requests(self.people, self.user_key_fn)
        if mine is not None:
            return mine
        try:
            return (self.policy() or {}).get("exception_requests") is True
        except Exception:
            return False

    def _prune(self, now: float) -> None:
        for t, b in list(self._blocks.items()):
            if now - b.at > KEEP_S and b.status not in ("pending",):
                del self._blocks[t]
        while len(self._blocks) > MAX_BLOCKS:
            self._drop_oldest(lambda b: True)
        files = [b for b in self._blocks.values() if b.kind == "file" and b.data is not None]
        while len(files) > MAX_FILES or sum(len(b.data) for b in files) > MAX_FILE_BYTES:
            oldest = min(files, key=lambda b: b.at)
            oldest.data = None                       # keep the entry, drop the bytes
            files.remove(oldest)
        for k, (_g, exp) in list(self._grants.items()):
            if exp <= now:
                del self._grants[k]

    def _drop_oldest(self, which) -> None:
        cands = [b for b in self._blocks.values() if which(b)]
        if cands:
            del self._blocks[min(cands, key=lambda b: b.at).token]

    def note_block(self, kind: str, destination: str, reason: str, *, text: Optional[str] = None,
                   data: Optional[bytes] = None, name: str = "", mime: str = "") -> Optional[str]:
        """Keep a block Shield decided, for the person to ask about. Returns
        the page token, or None when requests are off. Never raises."""
        try:
            if not self.enabled():
                return None
            sha = prompt_sha(text or "") if kind == "prompt" else hashlib.sha256(data or b"").hexdigest()
            now = self.clock()
            who = current_key(self.user_key_fn)
            with self._lock:
                for b in self._blocks.values():
                    if b.sha == sha and b.destination == destination and b.kind == kind \
                            and b.user_key == who:
                        b.at, b.reason = now, reason or b.reason
                        if b.kind == "file" and b.data is None:
                            b.data = data
                        self._prune(now)
                        return b.token
                token = secrets.token_urlsafe(18)
                self._blocks[token] = Blocked(token=token, kind=kind, destination=destination,
                                              sha=sha, at=now, reason=(reason or "")[:300],
                                              text=text if kind == "prompt" else None,
                                              data=data if kind == "file" else None,
                                              name=(name or "attachment")[:255], mime=mime[:100],
                                              user_key=who[:200])
                self._prune(now)
                return token if token in self._blocks else None
        except Exception:
            return None

    def get(self, token: str) -> Optional[Blocked]:
        with self._lock:
            return self._blocks.get(token or "")

    def recent(self) -> list[Blocked]:
        with self._lock:
            self._prune(self.clock())
            return sorted(self._blocks.values(), key=lambda b: -b.at)

    def has_pending(self) -> bool:
        with self._lock:
            return any(b.status == "pending" for b in self._blocks.values())

    # ── grants ───────────────────────────────────────────────────────

    def grant_for(self, sha: str, destination: str) -> Optional[str]:
        """The grant for this prompt or file to this destination, once."""
        with self._lock:
            g = self._grants.pop((sha, destination), None)
        if g and g[1] > self.clock():
            return g[0]
        return None

    def approved_inside(self, turn: str, destination: str) -> Optional[tuple[str, str]]:
        """(approved prompt, the rest of the turn) when `turn` is a prompt
        approved here plus more typed text, else None.

        A desktop app that resends after a block puts the retry in the same user
        turn as the blocked prompt (Claude's desktop app and Claude Code send
        "<blocked prompt>\\n<try now>" as one turn), so the turn no longer has the
        approved prompt's identity and the approval never applied. The approved
        prompt is then checked on its own, where its approval applies, and the
        rest is checked as usual. Whole lines only: an approved prompt is never
        found inside a longer line. Only approvals still usable here: an "every
        time" approval, or a once-grant not yet spent or expired."""
        norm = unicodedata.normalize("NFC", turn or "")
        now = self.clock()
        with self._lock:
            cands = []
            for b in self._blocks.values():
                if b.kind != "prompt" or b.destination != destination or not b.text \
                        or b.status != "approved":
                    continue
                g = self._grants.get((b.sha, destination))
                if b.always or (g and g[1] > now):
                    cands.append(b.text)
        for text in sorted(cands, key=len, reverse=True):
            approved = unicodedata.normalize("NFC", text).strip()
            i = norm.find(approved) if approved else -1
            end = i + len(approved)
            if i < 0 or (i > 0 and norm[i - 1] != "\n") or (end < len(norm) and norm[end] != "\n"):
                continue
            rest = (norm[:i] + norm[end:]).strip()
            if rest:
                return approved, rest
        return None

    # ── Shield ───────────────────────────────────────────────────────

    def _headers(self, key: str, extra: Optional[dict] = None, user_key: str = "") -> dict:
        h = {"X-API-Key": key, "X-Shield-Source": "device-agent"}
        dev = self.shield.device_id()
        if dev:
            h["X-Device-Id"] = dev
        if user_key:
            # Whom the block was for; Shield takes it only when this laptop
            # reported that user (docs/specs/identity-ai-access-exceptions.md §4.3).
            h["X-Shield-User"] = user_key
        h.update(extra or {})
        return h

    def submit(self, token: str, reason: str) -> tuple[bool, str]:
        """(sent, what to tell the person)."""
        b = self.get(token)
        if b is None:
            return False, "This block is no longer kept. Send it again to get a new link."
        reason = (reason or "").strip()
        if len(reason) < 3:
            return False, "Say why you need to send it (at least 3 characters)."
        if b.request_id and b.status in ("pending", "approved"):
            return True, ""
        key = self.shield.key()
        if not key:
            return False, "This laptop is not enrolled with your company's Shield."
        try:
            if b.kind == "prompt":
                if len(b.text or "") > PROMPT_MAX:
                    return False, "This prompt is too long to send for review."
                body = json.dumps({"prompt": b.text, "reason": reason[:500],
                                   "destination": b.destination}).encode()
                status, raw = self.shield.http(
                    "POST", self.base + REQUEST_PATH,
                    self._headers(key, {"Content-Type": "application/json",
                                        "X-Shield-Destination": b.destination}, user_key=b.user_key),
                    body, HTTP_TIMEOUT_S)
            else:
                if b.data is None:
                    return False, "The file is no longer kept. Upload it again to get a new link."
                boundary = "votal-" + secrets.token_hex(16)
                safe = b.name.replace('"', "'").replace("\r", " ").replace("\n", " ")
                parts = [
                    f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe}"\r\n'
                    f"Content-Type: {b.mime or 'application/octet-stream'}\r\n\r\n".encode(), b.data, b"\r\n",
                    f'--{boundary}\r\nContent-Disposition: form-data; name="reason"\r\n\r\n'
                    f"{reason[:500]}\r\n".encode(),
                    f'--{boundary}\r\nContent-Disposition: form-data; name="destination"\r\n\r\n'
                    f"{b.destination}\r\n".encode(),
                    f"--{boundary}--\r\n".encode()]
                status, raw = self.shield.http(
                    "POST", self.base + REQUEST_PATH + "/file",
                    self._headers(key, user_key=b.user_key, extra={"Content-Type": f"multipart/form-data; boundary={boundary}",
                                        "X-Shield-Destination": b.destination}),
                    b"".join(parts), HTTP_TIMEOUT_S)
        except (OSError, TimeoutError):
            return False, "Shield could not be reached. Try again in a minute."
        j = _json(raw)
        if status in (200, 201) and isinstance(j.get("request_id"), str):
            with self._lock:
                b.request_id, b.status, b.answer = j["request_id"], str(j.get("status") or "pending"), ""
            self._apply(b, j)
            return True, ""
        detail = j.get("detail") if isinstance(j.get("detail"), dict) else {}
        msg = str(detail.get("message") or "")[:300]
        if status == 404:
            return False, "Your company does not accept exception requests right now."
        if status == 409:
            return False, msg or "This is no longer blocked. Send it again."
        if status in (401, 403, 429) and msg:
            return False, msg
        return False, f"Shield could not take the request (HTTP {status})."

    def request_site(self, host: str, reason: str) -> tuple[int, dict]:
        """Ask for an AI service that is not approved
        (docs/specs/ai-access-allowlist.md, task 6). (HTTP-like status, body
        for the caller): Shield decides from the tenant's policy and this
        laptop's fleet whether the host may be asked for. Approval arrives as
        a new bundle, so nothing is polled here."""
        reason = (reason or "").strip()
        host = (host or "").strip().lower()[:253]
        if not host:
            return 400, {"message": "Which AI site?"}
        if len(reason) < 3:
            return 400, {"message": "Say why you need it (at least 3 characters)."}
        key = self.shield.key()
        if not key:
            return 409, {"message": "This laptop is not enrolled with your company's Shield."}
        try:
            status, raw = self.shield.http(
                "POST", self.base + REQUEST_PATH + "/site",
                self._headers(key, {"Content-Type": "application/json"},
                              user_key=current_key(self.user_key_fn)),
                json.dumps({"host": host, "reason": reason[:500]}).encode(), HTTP_TIMEOUT_S)
        except (OSError, TimeoutError):
            return 503, {"message": "Shield could not be reached. Try again in a minute."}
        j = _json(raw)
        if status in (200, 201) and isinstance(j.get("request_id"), str):
            return 200, {"status": str(j.get("status") or "pending"), "request_id": j["request_id"]}
        detail = j.get("detail") if isinstance(j.get("detail"), dict) else {}
        msg = str(detail.get("message") or "")[:300]
        return (status if status in (403, 404, 409, 429) else 502), {
            "message": msg or f"Shield could not take the request (HTTP {status})."}

    def poll_once(self) -> int:
        """Ask Shield about each pending request. Returns how many changed."""
        with self._lock:
            pending = [b for b in self._blocks.values() if b.status == "pending" and b.request_id]
        if not pending:
            return 0
        key = self.shield.key()
        if not key:
            return 0
        changed = 0
        for b in pending:
            try:
                status, raw = self.shield.http("GET", f"{self.base}{REQUEST_PATH}/{b.request_id}",
                                               self._headers(key), None, HTTP_TIMEOUT_S)
            except (OSError, TimeoutError):
                continue
            if status != 200:
                continue
            if self._apply(b, _json(raw)):
                changed += 1
        return changed

    def _apply(self, b: Blocked, j: dict) -> bool:
        status = str(j.get("status") or b.status)
        decision = j.get("decision") if isinstance(j.get("decision"), dict) else {}
        with self._lock:
            before = b.status
            b.status = status
            b.always = bool(decision.get("always"))
            b.answer = str(decision.get("reason") or "")[:300]
            if status == "approved" and isinstance(j.get("grant"), str):
                exp = float(j.get("grant_expires_at") or self.clock() + 600)
                self._grants[(b.sha, b.destination)] = (j["grant"], exp)
        if status == "approved" and before != "approved":
            try:
                self.shield.clear_caches()
            except Exception:
                pass
        return status != before


def _json(raw) -> dict:
    try:
        j = json.loads(raw or b"{}")
        return j if isinstance(j, dict) else {}
    except (ValueError, TypeError):
        return {}
