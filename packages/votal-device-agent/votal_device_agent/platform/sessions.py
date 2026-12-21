"""Which Windows session made a request (docs/specs/vdi-multi-session.md §4).

On a multi-session host (Azure Virtual Desktop, Windows Server RDS, Citrix or
Horizon session hosts) one agent serves every signed-in person. Every
browser's traffic reaches the one local proxy, so the console user names the
wrong person. The owner of a proxy connection is found from the client's
socket instead:

  GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)  the client's local port -> pid
  ProcessIdToSessionId                          pid -> session id
  WTSQuerySessionInformation                    session id -> DOMAIN\\name

On Linux (docs/specs/linux-vdi-agent.md §4) the same answer comes from /proc
and systemd-logind:

  /proc/net/tcp{,6}             the client's local port -> uid and socket inode
  /proc/<pid>/fd                the inode -> pid (only the uid's processes)
  /proc/<pid>/cgroup            pid -> session-<id>.scope, or a system slice
  loginctl show-session         session id -> user, seat, state

Everything here is best effort: a lookup that fails gives UNKNOWN ("record
os_user unknown, notify the console"), never an error and never a block.
Session 0 (services) is SYSTEM, and its notices are dropped.

The owner of the decision being made travels in a context variable: the
proxy sets it around each screen_* call it runs in a worker thread, and the
audit log and the Shield headers read it (`current()`).
"""

from __future__ import annotations

import contextvars
import os
import re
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
            return (self.user or {}).get("name") or "SYSTEM"   # Linux names the account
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
    """The Windows or Linux resolver, or None elsewhere. identity_impl: the
    agent's identity.WindowsIdentity, whose per-session reads (and SID cache)
    name the session's user."""
    if os_name == "linux":
        if not os.path.exists(os.path.join(PROC, "net", "tcp")):
            return None
        return LinuxSessionResolver()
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


# ── Linux (docs/specs/linux-vdi-agent.md §4) ────────────────────────────

PROC = "/proc"
#: Where a Citrix Linux VDA or xrdp lives: either means a multi-session host.
LINUX_MULTI_MARKERS = ("/opt/Citrix/VDA", "/etc/xrdp", "/usr/sbin/xrdp")
_SESSION_SCOPE = re.compile(r"/session-([A-Za-z0-9]+)\.scope")
_LINUX_NAME = re.compile(r"[^A-Za-z0-9._-]")
USER_STATES = ("active", "online")


def parse_proc_net_tcp(text: str) -> list[tuple]:
    """/proc/net/tcp or tcp6 rows as (local_port, remote_port, uid, inode)."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        try:
            lp = int(f[1].rsplit(":", 1)[1], 16)
            rp = int(f[2].rsplit(":", 1)[1], 16)
            out.append((lp, rp, int(f[7]), int(f[9])))
        except (ValueError, IndexError):
            continue
    return out


def session_of_cgroup(text: str) -> Optional[str]:
    """The logind session of a process from its /proc/<pid>/cgroup: the id,
    "0" for a system slice (services), None when it says neither."""
    m = _SESSION_SCOPE.search(text)
    if m:
        return m.group(1)
    if "/system.slice/" in text or "init.scope" in text:
        return "0"
    return None


def linux_key(name: str) -> str:
    """Shield's user key for a Linux account: local:<name>, a directory
    name (alice@corp.example, CORP\\alice) with its separators as dots."""
    return "local:" + _LINUX_NAME.sub(".", name)[:64]


def _session_id(sid: str):
    return int(sid) if sid.isdigit() else sid


def parse_show_session(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def logind_sessions(run=None) -> list[dict]:
    """User sessions from loginctl: [{"id", "uid", "name", "seat", "state",
    "remote"}], closing and greeter sessions left out. [] when loginctl is
    missing or fails."""
    from votal_device_agent.platform import run as _run
    run = run or _run
    rc, out, _e = run(["loginctl", "list-sessions", "--no-legend"])
    if rc != 0:
        return []
    sessions = []
    for line in (out or b"").decode("utf-8", "replace").splitlines():
        f = line.split()
        if not f:
            continue
        rc, info, _e = run(["loginctl", "show-session", f[0], "-p", "Name", "-p", "User",
                            "-p", "Seat", "-p", "State", "-p", "Remote", "-p", "Class"])
        if rc != 0:
            continue
        d = parse_show_session((info or b"").decode("utf-8", "replace"))
        if d.get("Class", "user") != "user" or d.get("State") not in USER_STATES:
            continue
        try:
            uid = int(d.get("User", ""))
        except ValueError:
            continue
        sessions.append({"id": f[0], "uid": uid, "name": d.get("Name", ""),
                         "seat": d.get("Seat", ""), "state": d.get("State", ""),
                         "remote": d.get("Remote") == "yes"})
    return sessions


def _uid_name(uid: int) -> str:
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)


class LinuxSessionResolver(SessionResolver):
    """owner_of from /proc; the session count from logind.

    proc:      the /proc root (a temporary folder in tests)
    sessions:  () -> logind_sessions() shaped list
    uid_name:  uid -> account name
    markers:   paths whose presence means a multi-session host
    """

    def __init__(self, *, proc: str = PROC, sessions: Optional[Callable] = None,
                 uid_name: Callable[[int], str] = _uid_name,
                 markers=LINUX_MULTI_MARKERS, clock: Callable[[], float] = time.monotonic):
        self.proc = proc
        self._list = sessions or logind_sessions
        self.uid_name = uid_name
        self.markers = markers
        super().__init__(tcp_rows=lambda: [], pid_session=lambda pid: None,
                         sessions=lambda: len(self._list()),
                         multi_sku=lambda: any(os.path.exists(m) for m in self.markers),
                         clock=clock)

    def _rows(self) -> list[tuple]:
        rows = []
        for name in ("tcp", "tcp6"):
            try:
                with open(os.path.join(self.proc, "net", name)) as f:
                    rows += parse_proc_net_tcp(f.read())
            except OSError:
                continue
        return rows

    def _pid_of(self, inode: int, uid: int) -> Optional[int]:
        """The process holding socket `inode`: only the uid's processes are
        searched (a user's browser, not every process on the host)."""
        want = f"socket:[{inode}]"
        try:
            pids = [p for p in os.listdir(self.proc) if p.isdigit()]
        except OSError:
            return None
        for p in pids:
            base = os.path.join(self.proc, p)
            try:
                if os.stat(base).st_uid != uid:
                    continue
                fds = os.listdir(os.path.join(base, "fd"))
            except OSError:
                continue
            for fd in fds:
                try:
                    if os.readlink(os.path.join(base, "fd", fd)) == want:
                        return int(p)
                except OSError:
                    continue
        return None

    def _cgroup_session(self, pid: int) -> Optional[str]:
        try:
            with open(os.path.join(self.proc, str(pid), "cgroup")) as f:
                return session_of_cgroup(f.read())
        except OSError:
            return None

    def owner_of(self, local_port: int, server_port: Optional[int] = None) -> Owner:
        self.lookups += 1
        try:
            row = next(((uid, inode) for lp, rp, uid, inode in self._rows()
                        if lp == local_port and (server_port is None or rp == server_port)), None)
            if row is None:
                self.unknown += 1
                return UNKNOWN
            uid, inode = row
            name = self.uid_name(uid)
            user = {"key": linux_key(name), "name": name}
            if uid == 0:
                return Owner(session_id=0, user=user)
            pid = self._pid_of(inode, uid)
            sid = self._cgroup_session(pid) if pid else None
            if sid is None:
                # The process is gone or hidden: the uid still names the person.
                mine = [s for s in self._list() if s.get("uid") == uid]
                sid = mine[0]["id"] if len(mine) == 1 else None
            if sid is None:
                return Owner(pid=pid or 0, session_id=None, user=user)
            return Owner(pid=pid or 0, session_id=_session_id(sid), user=user)
        except Exception:
            self.unknown += 1
            return UNKNOWN
