"""Desktop notifications when the agent blocks (docs/specs/device-agent-block-notifications.md).

Apps such as ChatGPT ignore the body of a failed upload and show "Upload failed
because of a network issue", so the agent tells the person itself.

Off the request path: `Notifier.blocked()` only filters and queues; one worker
thread runs the OS call. Notifying never blocks, delays or allows anything,
and never raises into the caller.

What is shown: a title naming the service and the decision's `notice` (the
sentence the app shows inline for a blocked prompt). Never the file name and
never prompt text.
"""
from __future__ import annotations

import os
import queue
import re
import subprocess
import sys
import threading
import time
from typing import Callable, Optional

from votal_device_agent.engine import shorten

SETTINGS = ("uploads", "all", "off")
DEFAULT_SETTING = "uploads"
ENV_SWITCH = "VOTAL_BLOCK_NOTIFICATIONS"

BODY_LIMIT = 200          # characters shown, cut at a word boundary
RATE_SECONDS = 10.0       # at most one notification per this many seconds
DEDUPE_SECONDS = 120.0    # the same file or message to the same service, once
QUEUE_SIZE = 5
SEND_TIMEOUT = 5.0        # seconds an OS call may take before it is killed

# Exact host or any subdomain of it -> the name people know.
SERVICES = (
    ("chatgpt.com", "ChatGPT"),
    ("oaiusercontent.com", "ChatGPT"),
    ("claude.ai", "Claude"),
    ("anthropic.com", "Claude"),
    ("gemini.google.com", "Gemini"),
    ("copilot.microsoft.com", "Copilot"),
    ("copilot.com", "Copilot"),
    ("copilot.cloud.microsoft", "Copilot"),
    ("www.google.com", "Google AI Mode"),
)

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")


def service_name(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    for suffix, name in SERVICES:
        if host == suffix or host.endswith("." + suffix):
            return name
    return _clean(host) or "an AI app"


def _clean(text: str) -> str:
    """One line, no control characters (a notification is not a terminal)."""
    return " ".join(_CONTROL.sub(" ", str(text or "")).split())


def wants(setting: Optional[str], d) -> bool:
    """Whether this decision is notified under the policy setting.

    Only blocks the agent made in its own proxy: the extension shows its own
    banner, hooks and the CLI print the reason, and monitor mode blocks
    nothing (its action is "allow")."""
    if setting not in SETTINGS:
        setting = DEFAULT_SETTING
    if setting == "off":
        return False
    # A guardrail set to warn (AG-40): the prompt or upload was sent and the
    # person is told, under every setting but off. Not when the extension's
    # banner already showed it (_warn_shown), and not in monitor mode.
    if getattr(d, "action", None) == "allow" and getattr(d, "warned", False):
        return (getattr(d, "source", "") in ("proxy", "proxy-file", "proxy-reply")
                and getattr(d, "enforced", False) and not getattr(d, "_warn_shown", False))
    # Values masked in a desktop app's message, which the person may ask to
    # keep (docs/specs/redaction-exception-requests.md): only when the tenant
    # offers requests and notifications for them, at most once per rule and
    # AI app every 10 minutes (decided by Redactions.note). Not on the
    # extension's path: its banner says it.
    if getattr(d, "action", None) == "redact":
        return (getattr(d, "source", "") == "proxy" and bool(getattr(d, "redaction_token", None))
                and bool(getattr(d, "_notify_redaction", False)))
    if getattr(d, "action", None) != "block":
        return False
    source = getattr(d, "source", "")
    if source == "proxy-file":
        return True
    # A block the person can ask about is notified whatever the setting
    # (except off): the notification is where desktop apps' users learn the
    # address (docs/specs/prompt-exception-always.md, task 4).
    if source == "proxy" and getattr(d, "exception_token", None):
        return True
    return source == "proxy" and setting == "all"


_ASK = re.compile(r" Ask for an exception at http://([^/\s]+)/exception/\S+")
_KEEP = re.compile(r" To keep some of them, ask at http://([^/\s]+)/redacted/\S+")


def text(d, coalesced: int = 0) -> tuple:
    """(title, body) for a blocked decision. A block the person may ask about
    names the short address of the list of blocks instead of its long link,
    which a notification cannot open and would cut."""
    kind = "upload" if d.source == "proxy-file" else "message"
    if getattr(d, "action", None) == "redact":
        notice = _clean(d.notice)
        m = _KEEP.search(notice)
        ask = f" To keep some of them, open {m.group(1)}/redacted" if m else ""
        notice = _KEEP.sub("", notice) or "Sensitive values were replaced before sending."
        return (f"Votal: values masked in your message to {service_name(d.destination)}",
                shorten(notice, max(40, BODY_LIMIT - len(ask.encode()))) + ask)
    warned = getattr(d, "action", None) == "allow" and getattr(d, "warned", False)
    title = f"Votal: {kind} to {service_name(d.destination)} {'flagged' if warned else 'blocked'}"
    if d.source == "proxy-reply":
        title = f"Votal: reply from {service_name(d.destination)} flagged"
    notice = _clean(d.notice) or ("Flagged by your company's AI data policy." if warned
                                  else "Blocked by your company's AI data policy.")
    ask = ""
    m = _ASK.search(notice)
    if m:
        notice = _ASK.sub("", notice)
        ask = f" To ask for an exception, open {m.group(1)}/blocked"
    more = f" ...and {coalesced} more blocked in the last minute." if coalesced > 0 else ""
    body = shorten(notice, max(40, BODY_LIMIT - len(more.encode()) - len(ask.encode()))) + ask + more
    return title, body


# ── senders: one OS call each, returning "shown" | "no_user" | "failed" ─────


Runner = Callable[..., "subprocess.CompletedProcess"]
_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")   # never a leading "-" (a flag)

APPLESCRIPT = ("-e", "on run argv",
               "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
               "-e", "end run")


class MacSender:
    """macOS: the agent is a root LaunchDaemon, outside the person's session.

    `launchctl asuser` enters the console user's session and `sudo -u` drops to
    that user before osascript runs. Title and body go in as arguments to
    `on run argv`, never into the script, so text from Shield cannot run as
    AppleScript. macOS lists these under Script Editor."""

    def __init__(self, run: Runner = subprocess.run, timeout: float = SEND_TIMEOUT):
        self.run = run
        self.timeout = timeout

    def _out(self, argv: list) -> Optional[str]:
        r = self.run(argv, capture_output=True, text=True, timeout=self.timeout)
        if r.returncode != 0:
            return None
        return (r.stdout or "").strip()

    def console_user(self) -> Optional[tuple]:
        """(user, uid) of the person at the console, or None for no one."""
        user = self._out(["/usr/bin/stat", "-f", "%Su", "/dev/console"])
        if not user or user in ("root", "loginwindow") or not _USER.match(user):
            return None
        uid = self._out(["/usr/bin/id", "-u", user])
        if not uid or not uid.isdigit() or uid == "0":
            return None
        return user, uid

    def argv(self, user: str, uid: str, title: str, body: str) -> list:
        return ["/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-u", user,
                "/usr/bin/osascript", *APPLESCRIPT, title, body]

    def send(self, title: str, body: str) -> str:
        try:
            who = self.console_user()
            if who is None:
                return "no_user"
            r = self.run(self.argv(*who, title, body), capture_output=True, text=True,
                         timeout=self.timeout)
            return "shown" if r.returncode == 0 else "failed"
        except Exception:  # timeout (killed by subprocess.run), missing binary, anything
            return "failed"


# MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST
WINDOWS_STYLE = 0x0 | 0x30 | 0x10000 | 0x40000
WINDOWS_TIMEOUT = 20           # seconds the dialog stays before it closes itself
NO_SESSION = 0xFFFFFFFF        # WTSGetActiveConsoleSessionId: no one attached
WTS_USER_NAME = 5              # WTS_INFO_CLASS WTSUserName


class WindowsSender:
    """Windows: the agent is a LocalSystem service in session 0, outside the
    person's session. WTSSendMessage asks Windows to draw a small message box
    in the console session: a dialog with OK, not a toast (a toast needs a
    process in the person's session). It does not wait for the click, and the
    box closes itself after 20 seconds. Title and body go to the API as
    strings; nothing is run."""

    def __init__(self, ts=None):
        self._ts = ts

    @property
    def ts(self):
        if self._ts is None:
            import win32ts  # type: ignore  (pywin32; bundled with --hidden-import win32ts)
            self._ts = win32ts
        return self._ts

    def _signed_in(self, sid: int) -> bool:
        ts = self.ts
        server = getattr(ts, "WTS_CURRENT_SERVER_HANDLE", 0)
        user = ts.WTSQuerySessionInformation(server, sid, getattr(ts, "WTSUserName",
                                                                    WTS_USER_NAME))
        return bool(str(user or "").strip())

    def console_session(self) -> Optional[int]:
        """The console session with someone signed in, or None."""
        ts = self.ts
        sid = ts.WTSGetActiveConsoleSessionId()
        if sid is None or sid == NO_SESSION or sid == 0:
            return None
        server = getattr(ts, "WTS_CURRENT_SERVER_HANDLE", 0)
        user = ts.WTSQuerySessionInformation(server, sid, getattr(ts, "WTSUserName",
                                                                    WTS_USER_NAME))
        return sid if str(user or "").strip() else None     # empty: the sign-in screen

    def send(self, title: str, body: str, session_id: Optional[int] = None) -> str:
        """session_id: the session that was blocked, on a multi-session host
        (docs/specs/vdi-multi-session.md); the console when it is None or no
        one is signed in there any more."""
        try:
            sid = None
            if session_id and session_id != NO_SESSION:
                try:
                    sid = session_id if self._signed_in(session_id) else None
                except Exception:
                    sid = None
            if sid is None:
                sid = self.console_session()
            if sid is None:
                return "no_user"
            server = getattr(self.ts, "WTS_CURRENT_SERVER_HANDLE", 0)
            self.ts.WTSSendMessage(server, sid, title, body, WINDOWS_STYLE, WINDOWS_TIMEOUT,
                                   False)
            return "shown"
        except Exception:  # pywintypes.error, ImportError, anything
            return "failed"


class LinuxSender:
    """notify-send in the person's desktop session, run as them through
    runuser with their session bus (docs/specs/linux-vdi-agent.md §4). Title
    and body are argv items: no shell. To the blocked session's user on a
    multi-session host, else the console user."""

    def __init__(self, run=None, list_sessions: Optional[Callable] = None,
                 bus_exists: Callable[[str], bool] = os.path.exists):
        from votal_device_agent.platform import run as _run
        from votal_device_agent.platform import sessions as sessions_mod
        self.run = run or _run
        self.list_sessions = list_sessions or sessions_mod.logind_sessions
        self.bus_exists = bus_exists

    def _target(self, session_id) -> Optional[dict]:
        sessions = [s for s in self.list_sessions() if s.get("name") not in ("", "root")]
        if session_id not in (None, 0, NO_SESSION):
            for s in sessions:
                if str(s.get("id")) == str(session_id):
                    return s
        active = [s for s in sessions if s.get("state") == "active"]
        seat = [s for s in active if s.get("seat") == "seat0"]
        if seat:
            return seat[0]
        return active[0] if len(active) == 1 else None

    def send(self, title: str, body: str, session_id=None) -> str:
        try:
            s = self._target(session_id)
            if s is None:
                return "no_user"
            bus = f"/run/user/{int(s['uid'])}/bus"
            if not self.bus_exists(bus):
                return "no_user"              # signed in without a desktop (ssh)
            rc, _o, _e = self.run(["runuser", "-u", str(s["name"]), "--", "env",
                                   f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
                                   "notify-send", "--app-name=Votal", "--expire-time=20000",
                                   "--", str(title), str(body)])
            return "shown" if rc == 0 else "failed"
        except Exception:
            return "failed"


def default_sender():
    """The sender for this OS, or None.

    Only the installed agent shows notifications: root on macOS (`launchctl
    asuser` needs it), LocalSystem on Windows. A developer or test run as a
    normal user shows nothing."""
    if sys.platform == "darwin" and _euid() == 0:
        return MacSender()
    if sys.platform == "win32" and _windows_system():
        return WindowsSender()
    if sys.platform.startswith("linux") and _euid() == 0:
        return LinuxSender()
    return None


def _euid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else -1


LOCAL_SYSTEM_SID = "S-1-5-18"   # the same on every Windows, whatever the language


def _windows_system() -> bool:
    """Whether this process runs as LocalSystem (the installed service)."""
    try:
        import win32api  # type: ignore
        import win32con  # type: ignore
        import win32security  # type: ignore
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                               win32con.TOKEN_QUERY)
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        return win32security.ConvertSidToStringSid(sid) == LOCAL_SYSTEM_SID
    except Exception:
        return False


def check() -> dict:
    """What this build can do here, for the installer smoke test and the
    runbook: whether the OS API is present, and whether this process would
    show notifications (only as root or LocalSystem)."""
    if sys.platform == "win32":
        try:
            import win32ts  # type: ignore  # noqa: F401
            api_ok = True
        except Exception:
            api_ok = False
        sender = "windows"
    elif sys.platform == "darwin":
        api_ok = os.path.exists("/usr/bin/osascript")
        sender = "macos"
    elif sys.platform.startswith("linux"):
        import shutil
        api_ok = bool(shutil.which("notify-send") and shutil.which("runuser"))
        sender = "linux"
    else:
        api_ok, sender = False, None
    return {"sender": sender, "api_ok": api_ok, "active": default_sender() is not None}


# ── the notifier ─────────────────────────────────────────────────────


class Notifier:
    """Filters, rate-limits and queues block notifications; one worker shows them.

    policy:  returns the current agent policy (the signed bundle's), read on
             every block so a new bundle applies at once.
    count:   the engine's counter function (heartbeat counters).
    sender:  an object with send(title, body) -> "shown" | "no_user" | "failed",
             or None where this OS has no sender (counted as notify_unsupported).
    """

    def __init__(self, policy: Callable[[], dict], count: Callable[[str], None],
                 sender=None, clock: Callable[[], float] = time.monotonic,
                 env=None, start_thread: bool = True):
        self.policy = policy
        self.count = count
        self.sender = sender
        self.clock = clock
        self.env = os.environ if env is None else env
        self._lock = threading.Lock()
        self._last_shown: Optional[float] = None   # when the last one was queued
        self._held = 0                              # blocks not shown since
        self._held_since: Optional[float] = None
        self._recent: dict = {}                     # (sha256, destination) -> time
        self._queue: "queue.Queue" = queue.Queue(maxsize=QUEUE_SIZE)
        self._stopped = threading.Event()
        self._thread = None
        if start_thread:
            self._thread = threading.Thread(target=self._work, name="block-notify", daemon=True)
            self._thread.start()

    # Called on the request path, after the block response is set: fast, never raises.
    def blocked(self, d, session_id: Optional[int] = None) -> None:
        """session_id: the Windows session that made the request, on a
        multi-session host. 0 is a service (SYSTEM): nothing is shown."""
        try:
            if session_id == 0:
                self.count("notify_no_user")
                return
            self._blocked(d, session_id)
        except Exception:
            pass

    def _setting(self) -> str:
        if str(self.env.get(ENV_SWITCH, "")).strip().lower() == "off":
            return "off"                            # the laptop switch only turns it off
        try:
            return (self.policy() or {}).get("block_notifications") or DEFAULT_SETTING
        except Exception:
            return DEFAULT_SETTING

    def _blocked(self, d, session_id: Optional[int] = None) -> None:
        if self._stopped.is_set() or not wants(self._setting(), d):
            return
        now = self.clock()
        key = (d.prompt_sha256, d.destination)
        with self._lock:
            self._recent = {k: t for k, t in self._recent.items() if now - t < DEDUPE_SECONDS}
            if key in self._recent:
                return                              # ChatGPT retrying the same upload
            self._recent[key] = now
            if self._last_shown is not None and now - self._last_shown < RATE_SECONDS:
                if self._held == 0:
                    self._held_since = now
                self._held += 1
                self.count("notify_coalesced")
                return
            held = self._held if (self._held_since is not None
                                  and now - self._held_since < 60) else 0
            self._held, self._held_since = 0, None
            self._last_shown = now
        item = (*text(d, held), session_id)
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            try:
                self._queue.get_nowait()            # drop the oldest
                self.count("notify_coalesced")
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(item)
            except queue.Full:
                self.count("notify_coalesced")

    def _show(self, title: str, body: str, session_id: Optional[int] = None) -> None:
        if self.sender is None:
            self.count("notify_unsupported")
            return
        try:
            result = (self.sender.send(title, body) if session_id is None
                      else self.sender.send(title, body, session_id=session_id))
        except Exception:
            result = "failed"
        self.count({"shown": "notify_shown", "no_user": "notify_no_user"}.get(result,
                                                                             "notify_failed"))

    def _work(self) -> None:
        while not self._stopped.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None or self._stopped.is_set():
                break
            self._show(*item)

    def drain(self) -> None:
        """Show everything queued, in this thread (tests without the worker)."""
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                return
            if item is not None:
                self._show(*item)

    def stop(self) -> None:
        """Agent shutting down: pending notifications are dropped."""
        self._stopped.set()
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
