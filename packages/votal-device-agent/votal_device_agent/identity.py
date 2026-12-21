"""Who is signed in at this laptop (docs/specs/device-user-identity.md).

Only when the tenant turns on privacy.capture_user: otherwise the agent never
calls anything here. The person at the **console** is the one events are
attributed to; other signed-in sessions (RDP, a second fast-switched user) are
listed, never attributed.

A user is {"key", "name", "upn"?, "since"}:
  key   sid:S-1-5-21-...  the Windows (or AD-bound Mac) SID: survives a rename,
                          and is what the directory (2b) joins on
        local:<name>      a local Mac account, meaningful with the device id
  name  NDML\\jdoe, AzureAD\\JohnDoe, or the Mac short name
  upn   a display hint Windows keeps locally (an Entra sign-in); never policy

Everything is read off the decision path: `IdentityReader.refresh()` runs in
the agent's identity loop, and `current()` only returns what the last refresh
found. Any error means "no user", never a delay or a failure.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from typing import Callable, Optional

#: The shapes Shield stores (held equal to core.dlp.devices.USER_KEY by a test).
USER_KEY = re.compile(r"^(sid:S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}|local:[A-Za-z0-9._-]{1,64})$")
_SID = re.compile(r"^S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}$")
_UPN = re.compile(r"^[^@\s\\/]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}$")
_MAC_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
NAME_MAX = 128
SESSIONS_MAX = 10
REFRESH_S = 10.0                 # the identity loop's period
LOOKUP_TTL_S = 3600.0            # SID, UPN and directory answers per account


def clean_name(v) -> str:
    """Printable, at most NAME_MAX characters."""
    s = "".join(c for c in str(v or "") if c.isprintable()).strip()
    return s[:NAME_MAX]


def valid_key(k) -> bool:
    return isinstance(k, str) and bool(USER_KEY.match(k))


class _Ttl:
    """A small cache of slow answers (directory, registry), per account."""

    def __init__(self, ttl: float, clock: Callable[[], float]):
        self.ttl, self.clock, self.d = ttl, clock, {}

    def get(self, k, fn):
        hit = self.d.get(k)
        now = self.clock()
        if hit and now - hit[0] < self.ttl:
            return hit[1]
        v = fn()
        if len(self.d) > 256:
            self.d.clear()
        self.d[k] = (now, v)
        return v


# ── Windows ─────────────────────────────────────────────────────────────

NO_SESSION = 0xFFFFFFFF          # WTSGetActiveConsoleSessionId: no one attached
WTS_USER_NAME = 5                # WTS_INFO_CLASS WTSUserName
WTS_DOMAIN_NAME = 7              # WTSDomainName
WTS_CLIENT_PROTOCOL = 16         # WTSClientProtocolType: 0 console, 2 RDP
WTS_ACTIVE, WTS_DISCONNECTED = 0, 4
TOKEN_USER = 1                   # TOKEN_INFORMATION_CLASS TokenUser
HKLM, HKU = 0x80000002, 0x80000003


class WindowsIdentity:
    """The agent is LocalSystem in session 0. WTS names the console session's
    user and domain without a domain controller; the session's token gives
    the SID locally (WTSQueryUserToken needs LocalSystem). Off the network
    only the UPN can be missing."""

    def __init__(self, ts=None, sec=None, reg=None, clock: Callable[[], float] = time.time):
        self._ts, self._sec, self._reg = ts, sec, reg
        self._sids = _Ttl(LOOKUP_TTL_S, clock)
        self._upns = _Ttl(LOOKUP_TTL_S, clock)

    @property
    def ts(self):
        if self._ts is None:
            import win32ts  # type: ignore  (pywin32, bundled: --hidden-import win32ts)
            self._ts = win32ts
        return self._ts

    @property
    def sec(self):
        if self._sec is None:
            import win32security  # type: ignore
            self._sec = win32security
        return self._sec

    @property
    def reg(self):
        if self._reg is None:
            import winreg  # standard library on Windows
            self._reg = winreg
        return self._reg

    def _info(self, session: int, cls_name: str, cls_id: int) -> str:
        ts = self.ts
        server = getattr(ts, "WTS_CURRENT_SERVER_HANDLE", 0)
        return str(ts.WTSQuerySessionInformation(server, session,
                                                 getattr(ts, cls_name, cls_id)) or "").strip()

    def _user(self, session: int) -> Optional[dict]:
        user = self._info(session, "WTSUserName", WTS_USER_NAME)
        if not user:
            return None                          # the sign-in screen
        domain = self._info(session, "WTSDomainName", WTS_DOMAIN_NAME)
        name = clean_name(f"{domain}\\{user}" if domain else user)
        sid = self._sids.get((session, name), lambda: self._sid(session, name))
        out = {"key": f"sid:{sid}" if sid else "", "name": name}
        upn = self._upns.get(sid, lambda: self._upn(sid)) if sid else ""
        if upn:
            out["upn"] = upn
        return out

    def _sid(self, session: int, name: str) -> str:
        sec = self.sec
        try:
            token = self.ts.WTSQueryUserToken(session)
            sid = sec.GetTokenInformation(token, getattr(sec, "TokenUser", TOKEN_USER))[0]
            s = str(sec.ConvertSidToStringSid(sid))
            if _SID.match(s):
                return s
        except Exception:
            pass                                  # not LocalSystem (a dev run), or refused
        try:
            sid = sec.LookupAccountName(None, name)[0]
            s = str(sec.ConvertSidToStringSid(sid))
            return s if _SID.match(s) else ""
        except Exception:
            return ""

    def _read(self, root: int, path: str, value: str) -> str:
        reg = self.reg
        try:
            with reg.OpenKey(root, path) as k:
                v, _t = reg.QueryValueEx(k, value)
            return str(v or "").strip()
        except Exception:
            return ""

    def _upn(self, sid: str) -> str:
        """A UPN Windows keeps locally, or "". Entra sign-ins: the identity
        store's cache. AD: Office's record of the signed-in account."""
        for root, path, value in (
                (HKLM, rf"SOFTWARE\Microsoft\IdentityStore\Cache\{sid}\IdentityCache\{sid}", "UserName"),
                (HKU, rf"{sid}\Software\Microsoft\Office\16.0\Common\Identity", "ADUserName")):
            v = self._read(root, path, value)
            if _UPN.match(v):
                return v.lower()
        return ""

    def console(self) -> Optional[dict]:
        session = self.ts.WTSGetActiveConsoleSessionId()
        user = None
        if session is not None and session not in (NO_SESSION, 0):
            user = self._user(session)
        return user or self._sole_active(session)

    def _sole_active(self, console_session) -> Optional[dict]:
        """Over Remote Desktop to a Windows client (an Azure VM, a desk PC from
        home) the person is in a remote session while the physical console sits
        at the sign-in screen. When exactly one session is active, that person
        is the laptop's user. Two or more (an RDS host) name no one: per-session
        attribution is not decided yet."""
        ts = self.ts
        server = getattr(ts, "WTS_CURRENT_SERVER_HANDLE", 0)
        active = [s.get("SessionId") for s in ts.WTSEnumerateSessions(server) or []
                  if s.get("State") == WTS_ACTIVE and s.get("SessionId") not in (None, 0, console_session)]
        users = []
        for sid in active:
            u = self._user(sid)
            if u:
                users.append(u)
            if len(users) > 1:
                return None
        return users[0] if users else None

    def sessions(self, console_session: Optional[int] = None) -> list:
        ts = self.ts
        server = getattr(ts, "WTS_CURRENT_SERVER_HANDLE", 0)
        if console_session is None:
            console_session = ts.WTSGetActiveConsoleSessionId()
        out = []
        for s in ts.WTSEnumerateSessions(server) or []:
            sid = s.get("SessionId")
            state = s.get("State")
            if sid in (None, 0, console_session) or state not in (WTS_ACTIVE, WTS_DISCONNECTED):
                continue
            try:
                u = self._user(sid)
            except Exception:
                continue
            if not u or not u["key"]:
                continue
            proto = ts.WTSQuerySessionInformation(server, sid, getattr(ts, "WTSClientProtocolType",
                                                                       WTS_CLIENT_PROTOCOL))
            out.append({"key": u["key"], "name": u["name"],
                        "type": "remote" if proto else "local",
                        "state": "active" if state == WTS_ACTIVE else "disconnected"})
            if len(out) >= SESSIONS_MAX:
                break
        return out


# ── macOS ───────────────────────────────────────────────────────────────


class MacIdentity:
    """The console user owns /dev/console. An AD-bound Mac's mobile account
    says so in its OriginalNodeName and has the AD SID; anything else is a
    local account."""

    def __init__(self, run=subprocess.run, clock: Callable[[], float] = time.time,
                 timeout: float = 5.0):
        self.run, self.timeout = run, timeout
        self._accounts = _Ttl(LOOKUP_TTL_S, clock)

    def _out(self, argv: list) -> Optional[str]:
        try:
            r = self.run(argv, capture_output=True, text=True, timeout=self.timeout)
        except Exception:
            return None
        return (r.stdout or "").strip() if r.returncode == 0 else None

    def _account(self, user: str) -> dict:
        node = self._out(["/usr/bin/dscl", ".", "-read", f"/Users/{user}", "OriginalNodeName"]) or ""
        m = re.search(r"/Active Directory/([^/\s]+)", node)
        if m:
            sid = (self._out(["/usr/bin/dsmemberutil", "getsid", "-U", user]) or "").strip()
            if _SID.match(sid):
                return {"key": f"sid:{sid}", "name": clean_name(f"{m.group(1)}\\{user}")}
        return {"key": f"local:{user}", "name": user}

    def console(self) -> Optional[dict]:
        user = self._out(["/usr/bin/stat", "-f", "%Su", "/dev/console"])
        if not user or user in ("root", "loginwindow", "_mbsetupuser") or not _MAC_USER.match(user):
            return None
        return dict(self._accounts.get(user, lambda: self._account(user)))

    def sessions(self, console_session=None) -> list:
        return []                 # fast-switched Mac users are not listed in v1


# ── Linux ───────────────────────────────────────────────────────────────


class LinuxIdentity:
    """systemd-logind's user sessions (docs/specs/linux-vdi-agent.md §4). The
    console user is the active session on seat0, else the only active
    session; the others are the session list."""

    def __init__(self, list_sessions: Optional[Callable] = None):
        from votal_device_agent.platform import sessions as sessions_mod
        self.list_sessions = list_sessions or sessions_mod.logind_sessions
        self._key = sessions_mod.linux_key

    def _console_session(self, sessions: list) -> Optional[dict]:
        active = [s for s in sessions if s.get("state") == "active"]
        seat = [s for s in active if s.get("seat") == "seat0"]
        if seat:
            return seat[0]
        return active[0] if len(active) == 1 else None

    def _who(self, s: dict) -> Optional[dict]:
        name = clean_name(s.get("name"))
        if not name or name in ("root", "gdm", "lightdm", "sddm"):
            return None
        return {"key": self._key(name), "name": name}

    def console(self) -> Optional[dict]:
        s = self._console_session(self.list_sessions())
        return self._who(s) if s else None

    def sessions(self, console_session=None) -> list:
        all_ = self.list_sessions()
        con = self._console_session(all_)
        out = []
        for s in all_:
            if con is not None and s.get("id") == con.get("id"):
                continue
            who = self._who(s)
            if who is None:
                continue
            out.append({**who, "type": "remote" if s.get("remote") else "local",
                        "state": "active" if s.get("state") == "active" else "disconnected"})
            if len(out) >= SESSIONS_MAX:
                break
        return out


# ── the reader the agent holds ──────────────────────────────────────────


class IdentityReader:
    """The console user as of the last refresh, and since when."""

    def __init__(self, impl, clock: Callable[[], float] = time.time):
        self.impl, self.clock = impl, clock
        self._lock = threading.Lock()
        self._console: Optional[dict] = None
        self._sessions: list = []
        self.error = ""

    def refresh(self) -> Optional[dict]:
        try:
            who = self.impl.console()
            sessions = self.impl.sessions()
            self.error = ""
        except Exception as e:      # pywintypes.error, ImportError, a hung binary
            who, sessions, self.error = None, [], str(e)[:200]
        with self._lock:
            prev = self._console
            if who is not None:
                same = prev is not None and prev.get("key") == who.get("key") \
                    and prev.get("name") == who.get("name")
                who = {**who, "since": prev["since"] if same else int(self.clock())}
            self._console, self._sessions = who, sessions
        return who

    def current(self) -> Optional[dict]:
        """The console user with a key Shield accepts, or None."""
        with self._lock:
            c = self._console
        return dict(c) if c and valid_key(c.get("key")) else None

    def report(self) -> dict:
        """The heartbeat's `users` field."""
        with self._lock:
            sessions = [s for s in self._sessions if valid_key(s.get("key"))][:SESSIONS_MAX]
        return {"console": self.current(), "sessions": sessions}

    def clear(self) -> None:
        with self._lock:
            self._console, self._sessions = None, []


def default_reader(os_name: str) -> Optional[IdentityReader]:
    if os_name == "windows":
        return IdentityReader(WindowsIdentity())
    if os_name == "macos":
        return IdentityReader(MacIdentity())
    if os_name == "linux":
        return IdentityReader(LinuxIdentity())
    return None
