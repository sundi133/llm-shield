"""Copies out of AI desktop apps (docs/specs/clipboard-copy-controls.md, task 5).

The agent's service runs as root (macOS) or SYSTEM (Windows) and cannot see a
signed-in user's clipboard. This helper runs in the user's session instead:
a LaunchAgent on macOS, a logon Run entry on Windows
(`votal-device-agent clipboard-helper`).

It polls the clipboard's change counter (macOS NSPasteboard changeCount,
Windows GetClipboardSequenceNumber). When it changes it looks at which app is
in front, and only if that is an AI desktop app (APPS) does it read the text.
Nothing is read while any other app is in front. The text goes to the agent
over the loopback API (POST /v1/local/copy, with the per-install secret), and
the agent asks Shield (/guardrails/output, source ai_copy). On the answer:
  block  the clipboard is cleared (only if it still holds that copy) and the
         user is told why
  warn   the user is told; the copy stays
  log / pass / off   nothing on screen

Everything OS-specific is behind ClipboardOS, so the logic is tested with a
fake. Standard library only (ctypes): no new dependency.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
from pathlib import Path
from typing import Callable, Optional

POLL_S = 0.4
HEARTBEAT_S = 60.0
MIN_CHARS = 12
MAX_READ_CHARS = 200_000
OFF_BACKOFF_S = 600.0

#: macOS bundle id or Windows executable name -> (app name, the AI host it talks to)
APPS = {
    "com.openai.chat": ("ChatGPT", "chatgpt.com"),
    "com.anthropic.claudefordesktop": ("Claude", "claude.ai"),
    "chatgpt.exe": ("ChatGPT", "chatgpt.com"),
    "claude.exe": ("Claude", "claude.ai"),
}


def app_for(front: Optional[str]) -> Optional[tuple[str, str]]:
    """(name, host) when `front` (bundle id or exe name) is an AI app, else None."""
    if not front:
        return None
    return APPS.get(front.strip().lower()) or APPS.get(front.strip())


class ClipboardOS:
    """What the helper needs from the OS. Every method may raise; the watcher
    treats a failure as "nothing to do"."""

    def sequence(self) -> int: ...
    def frontmost(self) -> Optional[str]: ...
    def read_text(self) -> Optional[str]: ...
    def clear(self) -> None: ...
    def notify(self, title: str, body: str) -> None: ...


class Watcher:
    """One poll at a time: tick() is called every POLL_S by run()."""

    def __init__(self, os_: ClipboardOS, ask: Callable[[str, str, str], dict],
                 clock: Callable[[], float] = time.monotonic):
        self.os, self.ask, self.clock = os_, ask, clock
        self.last_seq: Optional[int] = None
        self.off_until = 0.0
        self.stats = {"changes": 0, "read": 0, "blocked": 0, "warned": 0, "skipped_app": 0}

    def tick(self) -> Optional[str]:
        """What happened on this poll: None (no change) or a short word."""
        try:
            seq = self.os.sequence()
        except Exception:
            return None
        if self.last_seq is None:
            self.last_seq = seq            # what was on the clipboard before we started
            return None
        if seq == self.last_seq:
            return None
        self.last_seq = seq
        self.stats["changes"] += 1
        try:
            app = app_for(self.os.frontmost())
        except Exception:
            app = None
        if app is None:
            self.stats["skipped_app"] += 1
            return "not_ai_app"            # never read while another app is in front
        if self.clock() < self.off_until:
            return "off"
        try:
            text = self.os.read_text()
        except Exception:
            return "unreadable"
        if not text or len(text.strip()) < MIN_CHARS:
            return "short"
        self.stats["read"] += 1
        name, host = app
        try:
            ans = self.ask(text[:MAX_READ_CHARS], name, host) or {}
        except Exception:
            return "unchecked"             # the agent or Shield gave no answer: leave it
        if ans.get("inspection") == "off":
            self.off_until = self.clock() + OFF_BACKOFF_S
            return "off"
        action = ans.get("copy_action")
        reason = str(ans.get("reason") or "")
        if action == "block":
            cleared = False
            try:
                if self.os.sequence() == seq:      # still this copy: nothing newer overwritten
                    self.os.clear()
                    self.last_seq = self.os.sequence()
                    cleared = True
            except Exception:
                pass
            self.stats["blocked"] += 1
            self._tell(f"Copy from {name} blocked",
                       (reason or "Your organisation's AI policy does not allow this copy.")
                       + ("" if cleared else " It could not be removed from the clipboard."))
            return "blocked" if cleared else "blocked_not_cleared"
        if action == "warn":
            self.stats["warned"] += 1
            self._tell(f"Check this copy from {name}", reason or "It matched your organisation's AI policy.")
            return "warned"
        return "allowed"

    def _tell(self, title: str, body: str) -> None:
        try:
            self.os.notify(title, body[:200])
        except Exception:
            pass


# ── macOS ────────────────────────────────────────────────────────────────────

class MacClipboard(ClipboardOS):
    """NSPasteboard and NSWorkspace through the Objective-C runtime (ctypes)."""

    def __init__(self):
        import ctypes
        import ctypes.util
        self.c = ctypes
        self.objc = ctypes.cdll.LoadLibrary(ctypes.util.find_library("objc"))
        ctypes.cdll.LoadLibrary("/System/Library/Frameworks/AppKit.framework/AppKit")
        self.objc.objc_getClass.restype = ctypes.c_void_p
        self.objc.objc_getClass.argtypes = [ctypes.c_char_p]
        self.objc.sel_registerName.restype = ctypes.c_void_p
        self.objc.sel_registerName.argtypes = [ctypes.c_char_p]

    def _send(self, restype, obj, sel, *args, argtypes=()):
        c = self.c
        f = c.CFUNCTYPE(restype, c.c_void_p, c.c_void_p, *argtypes)(
            c.cast(self.objc.objc_msgSend, c.c_void_p).value)
        return f(obj, self.objc.sel_registerName(sel), *args)

    def _cls(self, name: bytes):
        return self.objc.objc_getClass(name)

    def _str(self, nsstring) -> Optional[str]:
        if not nsstring:
            return None
        raw = self._send(self.c.c_char_p, nsstring, b"UTF8String")
        return raw.decode("utf-8", "replace") if raw else None

    def _nsstring(self, s: str):
        return self._send(self.c.c_void_p, self._cls(b"NSString"), b"stringWithUTF8String:",
                          s.encode(), argtypes=(self.c.c_char_p,))

    def _board(self):
        return self._send(self.c.c_void_p, self._cls(b"NSPasteboard"), b"generalPasteboard")

    def sequence(self) -> int:
        return int(self._send(self.c.c_long, self._board(), b"changeCount"))

    def _pump(self) -> None:
        # NSWorkspace learns about app switches from notifications delivered on
        # the run loop; this process runs none, so let it deliver them now.
        date = self._send(self.c.c_void_p, self._cls(b"NSDate"), b"dateWithTimeIntervalSinceNow:",
                          0.01, argtypes=(self.c.c_double,))
        loop = self._send(self.c.c_void_p, self._cls(b"NSRunLoop"), b"currentRunLoop")
        self._send(None, loop, b"runUntilDate:", date, argtypes=(self.c.c_void_p,))

    def frontmost(self) -> Optional[str]:
        self._pump()
        ws = self._send(self.c.c_void_p, self._cls(b"NSWorkspace"), b"sharedWorkspace")
        app = self._send(self.c.c_void_p, ws, b"frontmostApplication")
        return self._str(self._send(self.c.c_void_p, app, b"bundleIdentifier")) if app else None

    def read_text(self) -> Optional[str]:
        t = self._nsstring("public.utf8-plain-text")
        return self._str(self._send(self.c.c_void_p, self._board(), b"stringForType:", t,
                                    argtypes=(self.c.c_void_p,)))

    def clear(self) -> None:
        self._send(self.c.c_long, self._board(), b"clearContents")

    def notify(self, title: str, body: str) -> None:
        import subprocess
        def q(s: str) -> str:
            return s.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.run(["/usr/bin/osascript", "-e",
                        f'display notification "{q(body)}" with title "{q(title)}"'],
                       timeout=5, check=False, capture_output=True)


# ── Windows ──────────────────────────────────────────────────────────────────

class WinClipboard(ClipboardOS):
    """user32 and kernel32 through ctypes."""
    CF_UNICODETEXT = 13
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.c, self.w = ctypes, wintypes
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
        self.user32.GetForegroundWindow.restype = wintypes.HWND
        self.user32.GetClipboardData.restype = wintypes.HANDLE
        self.user32.GetClipboardData.argtypes = [wintypes.UINT]
        self.user32.OpenClipboard.argtypes = [wintypes.HWND]
        self.kernel32.GlobalLock.restype = ctypes.c_void_p
        self.kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        self.kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        self.kernel32.OpenProcess.restype = wintypes.HANDLE
        self.kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]

    def sequence(self) -> int:
        return int(self.user32.GetClipboardSequenceNumber())

    def frontmost(self) -> Optional[str]:
        hwnd = self.user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = self.w.DWORD()
        self.user32.GetWindowThreadProcessId(hwnd, self.c.byref(pid))
        h = self.kernel32.OpenProcess(self.PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if not h:
            return None
        try:
            buf = self.c.create_unicode_buffer(1024)
            n = self.w.DWORD(1024)
            if not self.kernel32.QueryFullProcessImageNameW(h, 0, buf, self.c.byref(n)):
                return None
            return buf.value.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        finally:
            self.kernel32.CloseHandle(h)

    def _open(self) -> bool:
        for _ in range(5):                   # another app may hold it for a moment
            if self.user32.OpenClipboard(None):
                return True
            time.sleep(0.05)
        return False

    def read_text(self) -> Optional[str]:
        if not self._open():
            return None
        try:
            h = self.user32.GetClipboardData(self.CF_UNICODETEXT)
            if not h:
                return None
            p = self.kernel32.GlobalLock(h)
            if not p:
                return None
            try:
                return self.c.wstring_at(p)
            finally:
                self.kernel32.GlobalUnlock(h)
        finally:
            self.user32.CloseClipboard()

    def clear(self) -> None:
        if self._open():
            try:
                self.user32.EmptyClipboard()
            finally:
                self.user32.CloseClipboard()

    def notify(self, title: str, body: str) -> None:
        import threading
        MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST = 0x30, 0x10000, 0x40000
        threading.Thread(target=self.user32.MessageBoxW, daemon=True,
                         args=(None, body, title, MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST)).start()


def os_clipboard() -> Optional[ClipboardOS]:
    try:
        if sys.platform == "darwin":
            return MacClipboard()
        if sys.platform == "win32":
            return WinClipboard()
    except (OSError, AttributeError):
        return None
    return None


# ── talking to the agent ─────────────────────────────────────────────────────

class LocalAgent:
    """The service's loopback API, found the way the native host finds it."""

    def __init__(self, config_path: str, timeout_s: float = 4.0):
        self.config_path, self.timeout_s = config_path, timeout_s

    def _endpoint(self) -> tuple[str, str]:
        cfg = json.loads(Path(self.config_path).read_text())
        secret = (Path(cfg["state_dir"]) / "local_secret").read_text().strip()
        return f"http://127.0.0.1:{int(cfg.get('local_port', 47823))}", secret

    def post(self, path: str, body: dict) -> dict:
        base, secret = self._endpoint()
        req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "X-Votal-Local-Secret": secret})
        with urllib.request.urlopen(req, timeout=self.timeout_s) as r:   # noqa: S310 (loopback only)
            return json.loads(r.read() or b"{}")

    def ask(self, text: str, app: str, host: str) -> dict:
        return self.post("/v1/local/copy", {"text": text, "app": app, "destination": host})

    def heartbeat(self, platform: str) -> None:
        try:
            self.post("/v1/local/clipboard-helper", {"platform": platform})
        except Exception:
            pass


def run(config_path: str, *, os_: Optional[ClipboardOS] = None, stop: Callable[[], bool] = lambda: False) -> int:
    os_ = os_ or os_clipboard()
    if os_ is None:
        print("clipboard-helper: this platform's clipboard is not supported", file=sys.stderr)
        return 2
    agent = LocalAgent(config_path)
    w = Watcher(os_, agent.ask)
    beat = 0.0
    while not stop():
        if time.monotonic() - beat >= HEARTBEAT_S:
            agent.heartbeat(sys.platform)
            beat = time.monotonic()
        w.tick()
        time.sleep(POLL_S)
    return 0
