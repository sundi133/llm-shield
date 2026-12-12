"""Files downloaded from AI sites: hash, Defender scan, the Telemetry row
(docs/specs/ai-download-controls.md, task 3; NDML RFP AG-26).

The browser extension (1.9.0) asks, when a download from an AI site has
finished and the tenant's EDR hand-off is on:

    POST /v1/local/downloads/inspect
    {"path": "<where the browser saved it>", "destination": "chatgpt.com",
     "file_name": "fix.ps1", "kind": "script", "download_action": "warn",
     "script_verdict": "risky", "user_choice": "keep", ...}

The agent runs as root or LocalSystem, so this must not become a way to
learn about other people's files. The path is accepted only when, checked at
once before answering:
  1. it resolves (links followed) inside the console user's home folder,
  2. the file was changed in the last 10 minutes,
  3. it is a file, not a folder,
  4. it is under 4 GB.
(5. the caller holds the local secret, as for every local route.) A refusal
is an HTTP error, and the extension then writes the row itself.

Accepted: the answer is {"accepted": true} at once, and one worker thread
then hashes the file (streamed SHA-256), on Windows asks Microsoft Defender
for an on-demand scan of that file without remediation (Defender's own
real-time policy still decides quarantine; 120 s at most), and posts the
download's one Telemetry row to Shield (/guardrails/output, source
"ai_download", reported_by "device-agent"). macOS has no supported
on-demand scan: the hash is the hand-off there. Nothing of the file's
content leaves the laptop; the row carries the file's name, not its path.
"""
from __future__ import annotations

import hashlib
import logging
import os
import queue
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger("votal.downloads")

RECENT_S = 600
MAX_SIZE = 4 << 30
SCAN_TIMEOUT_S = 120
CHUNK = 1 << 20
QUEUE_MAX = 20
HOME_CACHE_S = 60
#: Defender's "service not running" (third-party antivirus or Defender off).
DEFENDER_OFF = ("0x800106ba", "0x80070422")
#: Record fields the extension's decision supplies; the agent adds the rest.
FORWARD = ("destination", "file_name", "mime", "kind", "download_action", "script_verdict",
           "user_choice", "removed_after_completion")
_USER = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")


class Refused(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


# ── whose home ──────────────────────────────────────────────────────────────

def _users_root(os_name: str) -> Path:
    if os_name == "windows":
        return Path(os.environ.get("SystemDrive", "C:") + "\\Users")
    return Path("/Users") if os_name == "macos" else Path("/home")


def console_user(os_name: str, run: Callable = subprocess.run) -> Optional[str]:
    """The user signed in at the screen, or None."""
    try:
        if os_name == "macos":
            r = run(["/usr/bin/stat", "-f", "%Su", "/dev/console"], capture_output=True,
                    text=True, timeout=5)
            user = (r.stdout or "").strip()
        elif os_name == "windows":
            r = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                     "(Get-CimInstance Win32_ComputerSystem).UserName"],
                    capture_output=True, text=True, timeout=15)
            user = (r.stdout or "").strip().split("\\")[-1]
        else:
            return None
    except Exception:
        return None
    if not user or user in ("root", "loginwindow", "SYSTEM") or not _USER.match(user):
        return None
    return user


def console_home(os_name: str, run: Callable = subprocess.run) -> Optional[Path]:
    user = console_user(os_name, run)
    if not user:
        return None
    home = _users_root(os_name) / user
    return home if home.is_dir() else None


# ── the path guard ──────────────────────────────────────────────────────────

def _inside(path: Path, home: Path) -> bool:
    p, h = os.path.normcase(str(path)), os.path.normcase(str(home))
    return p.startswith(h.rstrip("\\/") + os.sep)


def check_path(raw: object, home: Optional[Path], now: Optional[float] = None) -> Path:
    """The real file behind `raw`, or Refused."""
    if not isinstance(raw, str) or not raw or "\x00" in raw or len(raw) > 4096:
        raise Refused(400, "path is required")
    if home is None:
        raise Refused(403, "no one is signed in at this computer")
    try:
        p = Path(raw).resolve(strict=True)
        real_home = home.resolve(strict=True)
        st = p.stat()
    except (OSError, RuntimeError):
        raise Refused(404, "no such file")
    if not _inside(p, real_home):
        raise Refused(403, "only files in the signed-in user's home folder")
    if not p.is_file():
        raise Refused(403, "not a file")
    now = time.time() if now is None else now
    if now - st.st_mtime > RECENT_S:
        raise Refused(403, "only files downloaded in the last 10 minutes")
    if st.st_size >= MAX_SIZE:
        raise Refused(413, "file is 4 GB or larger")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


# ── Microsoft Defender ──────────────────────────────────────────────────────

def defender_exe(env: Optional[dict] = None) -> Optional[Path]:
    """MpCmdRun.exe: the newest platform folder, else Program Files."""
    env = os.environ if env is None else env
    plat = Path(env.get("ProgramData", "C:\\ProgramData")) / "Microsoft" / "Windows Defender" / "Platform"
    try:
        for d in sorted((x for x in plat.iterdir() if x.is_dir()), key=lambda x: x.name, reverse=True):
            if (d / "MpCmdRun.exe").is_file():
                return d / "MpCmdRun.exe"
    except OSError:
        pass
    p = Path(env.get("ProgramFiles", "C:\\Program Files")) / "Windows Defender" / "MpCmdRun.exe"
    return p if p.is_file() else None


def defender_argv(exe: Path, path: Path) -> list:
    # ScanType 3 is a custom scan of one file. No remediation: Defender's own
    # real-time protection still decides what is quarantined.
    return [str(exe), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"]


def parse_defender(returncode: int, out: str) -> dict:
    text = out or ""
    low = text.lower()
    if any(code in low for code in DEFENDER_OFF):
        return {"engine": "none", "result": "not_run", "threat": ""}
    m = re.search(r"^\s*Threat\s*:\s*(.+?)\s*$", text, re.M)
    if returncode == 2 or "list of detected threats" in low or m:
        return {"engine": "defender", "result": "threat", "threat": (m.group(1) if m else "")[:200]}
    if returncode == 0:
        return {"engine": "defender", "result": "clean", "threat": ""}
    return {"engine": "defender", "result": "error", "threat": ""}


def defender_scan(path: Path, os_name: str, run: Callable = subprocess.run,
                  exe_finder: Callable = defender_exe, timeout_s: int = SCAN_TIMEOUT_S) -> dict:
    if os_name != "windows":
        return {"engine": "none", "result": "not_run", "threat": ""}
    exe = exe_finder()
    if exe is None:
        return {"engine": "none", "result": "not_run", "threat": ""}
    try:
        r = run(defender_argv(exe, path), capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return {"engine": "defender", "result": "timeout", "threat": ""}
    except OSError:
        return {"engine": "none", "result": "not_run", "threat": ""}
    return parse_defender(r.returncode, (r.stdout or "") + "\n" + (r.stderr or ""))


# ── the worker ──────────────────────────────────────────────────────────────

class DownloadInspector:
    """Accepts a finished download, then hashes, scans and reports it on one
    background thread. `post(context)` sends the Telemetry row."""

    def __init__(self, post: Callable[[dict], object], os_name: str, *,
                 run: Callable = subprocess.run, home: Optional[Callable[[], Optional[Path]]] = None,
                 scan: Optional[Callable] = None, count: Callable[[str], None] = lambda n: None,
                 clock: Callable[[], float] = time.time, start: bool = True):
        self.post, self.os_name, self.run, self.count, self.clock = post, os_name, run, count, clock
        self._home_fn = home or (lambda: console_home(os_name, run))
        self._home: tuple = (0.0, None)
        self.scan = scan or (lambda p: defender_scan(p, os_name, run))
        self.jobs: "queue.Queue[dict]" = queue.Queue(maxsize=QUEUE_MAX)
        if start:
            threading.Thread(target=self._loop, daemon=True, name="votal-downloads").start()

    def home(self) -> Optional[Path]:
        at, h = self._home
        if self.clock() - at > HOME_CACHE_S or h is None:
            h = self._home_fn()
            self._home = (self.clock(), h)
        return h

    def accept(self, body: dict) -> tuple[int, dict]:
        if not isinstance(body, dict):
            return 400, {"error": "a JSON object is required"}
        try:
            path = check_path(body.get("path"), self.home(), now=self.clock())
        except Refused as e:
            self.count("download_refused")
            return e.status, {"accepted": False, "error": e.reason}
        job = {k: body.get(k) for k in FORWARD if k in body}
        job["path"] = path
        try:
            self.jobs.put_nowait(job)
        except queue.Full:
            self.count("download_busy")
            return 429, {"accepted": False, "error": "busy"}
        self.count("download_accepted")
        return 202, {"accepted": True}

    def handle(self, job: dict) -> dict:
        """Hash, scan and report one download: the context sent to Shield."""
        path: Path = job["path"]
        ctx = {k: job[k] for k in FORWARD if k in job}
        ctx["source"] = "ai_download"
        ctx["file_name"] = str(ctx.get("file_name") or path.name)
        ctx["reported_by"] = "device-agent"
        try:
            ctx["size"] = path.stat().st_size
            ctx["sha256"] = sha256_file(path)
        except OSError:
            ctx["size"], ctx["sha256"] = 0, ""          # removed meanwhile: still reported
        edr = self.scan(path) if ctx["sha256"] else {"engine": "none", "result": "not_run", "threat": ""}
        ctx["edr"] = edr
        self.count(f"download_edr_{edr.get('result', 'error')}")
        try:
            self.post(ctx)
        except Exception:
            self.count("download_report_failed")
            log.warning("download report not sent", exc_info=True)
        return ctx

    def _loop(self) -> None:
        while True:
            job = self.jobs.get()
            try:
                self.handle(job)
            except Exception:
                log.warning("download inspection failed", exc_info=True)
