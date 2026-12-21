"""Which Windows session made a request (docs/specs/vdi-multi-session.md §4).

On a multi-session host (Azure Virtual Desktop, Windows Server RDS, Citrix or
Horizon session hosts) one agent serves every signed-in person. Every
browser's traffic reaches the one local proxy, so the console user names the
wrong person. The owner of a proxy connection is found from the client's
socket instead:

  GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)  the client's local port -> pid
  ProcessIdToSessionId                          pid -> session id
  WTSQuerySessionInformation                    session id -> DOMAIN\\name

Everything here is best effort: a lookup that fails gives UNKNOWN ("record
os_user unknown, notify the console"), never an error and never a block.
Session 0 (services) is SYSTEM, and its notices are dropped.

The owner of the decision being made travels in a context variable: the
proxy sets it around each screen_* call it runs in a worker thread, and the
audit log and the Shield headers read it (`current()`).
"""

from __future__ import annotations

import contextvars
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

AF_INET, AF_INET6 = 2, 23
TCP_TABLE_OWNER_PID_ALL = 5
ERROR_INSUFFICIENT_BUFFER = 122
MODES = ("auto", "off", "on")
SESSIONS_EVERY_S = 60.0           # session count and SKU: re-read at most this often
CACHE_MAX = 4096                  # connection owners kept (one per live client connection)


@dataclass(frozen=True)
class Owner:
    """pid and session of the client socket, and the person signed in there.
    user: {"key", "name", "upn"?} as identity.WindowsIdentity reads it, or
    None for session 0 and for a session no one could be found in."""
    pid: int = 0
    session_id: Optional[int] = None
    user: Optional[dict] = field(default=None, compare=False)

    @property
    def os_user(self) -> str:
        if self.session_id == 0:
            return "SYSTEM"
        return (self.user or {}).get("name") or "unknown"

    @property
    def known(self) -> bool:
        return self.session_id is not None

    def record(self) -> dict:
        """The audit record's fields."""
        out = {"os_user": self.os_user}
        if self.session_id is not None:
            out["session_id"] = self.session_id
        return out


UNKNOWN = Owner()

_current: contextvars.ContextVar[Optional[Owner]] = contextvars.ContextVar(
    "votal_connection_owner", default=None)


def current() -> Optional[Owner]:
    """The owner of the decision being made, or None (not a multi-session
    host, or a decision that did not come through the proxy)."""
    return _current.get()


def run_as(owner: Optional[Owner], fn: Callable, *args, **kwargs):
    """fn(*args, **kwargs) with `owner` as current(); for asyncio.to_thread."""
    token = _current.set(owner)
    try:
        return fn(*args, **kwargs)
    finally:
        _current.reset(token)


def wanted(mode: str, interactive: int, multi_sku: bool) -> bool:
    """§3: `auto` turns on with more than one interactive session or on a
    multi-session SKU; `on` always; `off` (or anything unknown) never."""
    mode = mode if mode in MODES else "auto"
    if mode == "off":
        return False
    return mode == "on" or interactive > 1 or multi_sku


# ── Windows lookups (ctypes and win32ts; faked in tests) ────────────────


def parse_tcp_table(buf: bytes, family: int) -> list[tuple]:
    """MIB_TCPTABLE_OWNER_PID / MIB_TCP6TABLE_OWNER_PID rows as
    (local_port, remote_port, pid). Ports are in network byte order in the
    low 16 bits of their DWORD."""
    if len(buf) < 4:
        return []
    (n,) = struct.unpack_from("<I", buf, 0)
    out = []
    if family == AF_INET:
        size, off = 24, 4
        for i in range(n):
            o = off + i * size
            if o + size > len(buf):
                break
            _state, _la, lp, _ra, rp, pid = struct.unpack_from("<6I", buf, o)
            out.append((socket.ntohs(lp & 0xFFFF), socket.ntohs(rp & 0xFFFF), pid))
    else:
        size, off = 56, 4
        for i in range(n):
            o = off + i * size
            if o + size > len(buf):
                break
            lp, = struct.unpack_from("<I", buf, o + 20)
            rp, = struct.unpack_from("<I", buf, o + 44)
            pid, = struct.unpack_from("<I", buf, o + 52)
            out.append((socket.ntohs(lp & 0xFFFF), socket.ntohs(rp & 0xFFFF), pid))
    return out


def _win_tcp_rows() -> list[tuple]:
    import ctypes
    from ctypes import wintypes
    fn = ctypes.windll.iphlpapi.GetExtendedTcpTable
    fn.restype = wintypes.DWORD
    rows = []
    for family in (AF_INET, AF_INET6):
        size = wintypes.DWORD(0)
        fn(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
        for _ in range(3):                           # the table can grow in between
            buf = ctypes.create_string_buffer(size.value or 4096)
            rc = fn(buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
            if rc == 0:
                rows.extend(parse_tcp_table(buf.raw[:size.value], family))
                break
            if rc != ERROR_INSUFFICIENT_BUFFER:
                break
    return rows


def _win_pid_session(pid: int) -> Optional[int]:
    import ctypes
    from ctypes import wintypes
    sid = wintypes.DWORD(0)
    ok = ctypes.windll.kernel32.ProcessIdToSessionId(wintypes.DWORD(pid), ctypes.byref(sid))
    return int(sid.value) if ok else None


class SessionResolver:
    """owner_of(local_port) for a client connected to the proxy's port.

    tcp_rows:      () -> [(local_port, remote_port, pid)]
    pid_session:   pid -> session id, or None
    session_user:  session id -> {"key", "name", "upn"?} or None (no one)
    sessions:      () -> number of interactive (active or disconnected) sessions
    multi_sku:     () -> True on a multi-session edition or an RD Session Host
    """

    def __init__(self, *, tcp_rows: Optional[Callable] = None,
                 pid_session: Optional[Callable] = None,
                 session_user: Optional[Callable] = None,
                 sessions: Optional[Callable] = None,
                 multi_sku: Optional[Callable] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.tcp_rows = tcp_rows or _win_tcp_rows
        self.pid_session = pid_session or _win_pid_session
        self.session_user = session_user or (lambda sid: None)
        self._sessions = sessions or (lambda: 1)
        self._multi_sku = multi_sku or (lambda: False)
        self.clock = clock
        self._lock = threading.Lock()
        self._count: tuple[float, int] = (float("-inf"), 1)
        self._sku: Optional[bool] = None
        self.lookups = 0
        self.unknown = 0

    def owner_of(self, local_port: int, server_port: Optional[int] = None) -> Owner:
        """The owner of the client socket whose local port is `local_port`
        (and, when given, whose remote port is the proxy's). UNKNOWN when the
        socket is gone or any call fails."""
        self.lookups += 1
        try:
            pid = None
            for lp, rp, p in self.tcp_rows():
                if lp == local_port and (server_port is None or rp == server_port):
                    pid = p
                    break
            if pid is None:
                self.unknown += 1
                return UNKNOWN
            sid = self.pid_session(pid)
            if sid is None:
                self.unknown += 1
                return Owner(pid=pid)
            if sid == 0:
                return Owner(pid=pid, session_id=0)
            try:
                user = self.session_user(sid)
            except Exception:
                user = None
            return Owner(pid=pid, session_id=sid, user=user or None)
        except Exception:
            self.unknown += 1
            return UNKNOWN

    def interactive_sessions(self) -> int:
        """Re-read at most every SESSIONS_EVERY_S; at least 1."""
        now = self.clock()
        with self._lock:
            at, n = self._count
            if now - at < SESSIONS_EVERY_S:
                return n
        try:
            n = max(1, int(self._sessions()))
        except Exception:
            n = 1
        with self._lock:
            self._count = (now, n)
        return n

    def multi_session_sku(self) -> bool:
        if self._sku is None:
            try:
                self._sku = bool(self._multi_sku())
            except Exception:
                self._sku = False
        return self._sku


def _win_interactive_sessions(ts) -> int:
    from votal_device_agent.identity import WTS_ACTIVE, WTS_DISCONNECTED
    server = getattr(ts, "WTS_CURRENT_SERVER_HANDLE", 0)
    return sum(1 for s in ts.WTSEnumerateSessions(server) or []
               if s.get("SessionId") not in (None, 0)
               and s.get("State") in (WTS_ACTIVE, WTS_DISCONNECTED))


def _win_multi_sku() -> bool:
    """Windows 10/11 Enterprise multi-session reports EditionID ServerRdsh;
    a Windows Server with the RD Session Host role sets TSAppCompat = 1."""
    import winreg
    def read(path, name):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                return winreg.QueryValueEx(k, name)[0]
        except OSError:
            return None
    if str(read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID") or "") == "ServerRdsh":
        return True
    server = str(read(r"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType") or "") \
        in ("ServerNT", "LanmanNT")
    return server and read(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "TSAppCompat") == 1


def default_resolver(os_name: str, identity_impl=None) -> Optional[SessionResolver]:
    """The Windows resolver, or None elsewhere. identity_impl: the agent's
    identity.WindowsIdentity, whose per-session reads (and SID cache) name
    the session's user."""
    if os_name != "windows" or sys.platform != "win32":
        return None
    try:
        import win32ts  # type: ignore  (pywin32, bundled)
    except ImportError:
        return None
    user = getattr(identity_impl, "_user", None) or (lambda sid: None)
    return SessionResolver(session_user=user,
                           sessions=lambda: _win_interactive_sessions(win32ts),
                           multi_sku=_win_multi_sku)
