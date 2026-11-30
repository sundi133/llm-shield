"""The laptop's security posture: five checks, each pass, fail or unknown.

Spec: docs/specs/discovery-running-mcp-graph-posture.md, task 3. Off unless the
device policy sets `discovery.posture`. Only the status of each check is
reported, never the tools' output (it can name volumes and users). Output the
parsers do not recognise (another language, a tool error, a missing tool, no
privilege) is `unknown`, never `fail`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Callable, Optional

CHECKS = ("disk_encryption", "firewall", "os_protection", "app_control", "antivirus")
PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"

XPROTECT = Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle")
_UAC_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
# Defender's own state, and every antivirus Windows Security Center knows
# about (a third-party product turns Defender off; that is not a failure).
_AV_PS = ("$d = Get-MpComputerStatus -ErrorAction SilentlyContinue | "
          "Select-Object AntivirusEnabled,RealTimeProtectionEnabled; "
          "$p = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct "
          "-ErrorAction SilentlyContinue | ForEach-Object { $_.productState }); "
          "@{defender=$d; products=$p} | ConvertTo-Json -Compress")


def _out(run: Callable, cmd: list, timeout: float = 30) -> Optional[str]:
    rc, out, _ = run(cmd, timeout=timeout)
    if rc != 0 and not out:
        return None
    return out.decode("utf-8", "replace")


def _on_off(text: Optional[str], on: str, off: str) -> str:
    if text is None:
        return UNKNOWN
    t = text.lower()
    if on in t:
        return PASS
    if off in t:
        return FAIL
    return UNKNOWN


# ── macOS ────────────────────────────────────────────────────────────


def filevault(text: Optional[str]) -> str:
    return _on_off(text, "filevault is on", "filevault is off")


def mac_firewall(text: Optional[str]) -> str:
    return _on_off(text, "firewall is enabled", "firewall is disabled")


def sip(text: Optional[str]) -> str:
    return _on_off(text, "status: enabled", "status: disabled")


def gatekeeper(text: Optional[str]) -> str:
    return _on_off(text, "assessments enabled", "assessments disabled")


def _macos(run: Callable, exists: Callable) -> dict:
    return {
        "disk_encryption": filevault(_out(run, ["fdesetup", "status"])),
        "firewall": mac_firewall(_out(run, ["/usr/libexec/ApplicationFirewall/socketfilterfw",
                                            "--getglobalstate"])),
        "os_protection": sip(_out(run, ["csrutil", "status"])),
        "app_control": gatekeeper(_out(run, ["spctl", "--status"])),
        # XProtect ships with every supported macOS; its absence is unusual,
        # but not proof that nothing protects the Mac.
        "antivirus": PASS if exists(XPROTECT) else UNKNOWN,
    }


# ── Windows ──────────────────────────────────────────────────────────


def bitlocker(text: Optional[str]) -> str:
    return _on_off(text, "protection on", "protection off")


def win_firewall(text: Optional[str]) -> str:
    """`netsh advfirewall show allprofiles state`: pass when every profile is ON."""
    if text is None:
        return UNKNOWN
    states = []
    for line in text.splitlines():
        f = line.split()
        if len(f) == 2 and f[0].lower() == "state":
            states.append(f[1].upper())
    if not states or any(s not in ("ON", "OFF") for s in states):
        return UNKNOWN
    return PASS if all(s == "ON" for s in states) else FAIL


def uac(text: Optional[str]) -> str:
    """`reg query ... /v EnableLUA`: REG_DWORD 0x1 is on."""
    if text is None:
        return UNKNOWN
    for line in text.splitlines():
        f = line.split()
        if len(f) == 3 and f[0].lower() == "enablelua" and f[1] == "REG_DWORD":
            try:
                return PASS if int(f[2], 16) == 1 else FAIL
            except ValueError:
                return UNKNOWN
    return UNKNOWN


def win_antivirus(text: Optional[str]) -> str:
    """Pass when Defender's antivirus and real-time protection are on, or
    Security Center lists another product whose state says it is on."""
    if text is None:
        return UNKNOWN
    try:
        d = json.loads(text)
    except ValueError:
        return UNKNOWN
    if not isinstance(d, dict):
        return UNKNOWN
    defender = d.get("defender") or {}
    if isinstance(defender, dict) and defender.get("AntivirusEnabled") is True \
            and defender.get("RealTimeProtectionEnabled") is True:
        return PASS
    products = d.get("products")
    products = products if isinstance(products, list) else ([products] if products else [])
    # productState: bits 12-15 are the scanner state; 1 means on.
    if any(isinstance(p, int) and (p >> 12) & 0xF == 1 for p in products):
        return PASS
    if isinstance(defender, dict) and defender:
        return FAIL
    return UNKNOWN


def _windows(run: Callable) -> dict:
    drive = os.environ.get("SystemDrive", "C:")
    return {
        "disk_encryption": bitlocker(_out(run, ["manage-bde", "-status", drive])),
        "firewall": win_firewall(_out(run, ["netsh", "advfirewall", "show", "allprofiles", "state"])),
        "os_protection": uac(_out(run, ["reg", "query", _UAC_KEY, "/v", "EnableLUA"])),
        "app_control": UNKNOWN,          # no reliable check in v1 (spec 3.5)
        "antivirus": win_antivirus(_out(run, ["powershell.exe", "-NoProfile", "-NonInteractive",
                                              "-Command", _AV_PS], timeout=60)),
    }


def collect(os_name: str, *, run: Optional[Callable] = None,
            exists: Callable = Path.exists) -> Optional[list]:
    """[{id, status}] for the five checks, or None on systems the agent does
    not support. Never raises: a check that fails to run is unknown."""
    if os_name not in ("macos", "windows"):
        return None
    if run is None:
        from votal_device_agent.platform import run as _run
        run = _run
    try:
        got = _macos(run, exists) if os_name == "macos" else _windows(run)
    except Exception:
        got = {}
    return [{"id": c, "status": got.get(c, UNKNOWN)} for c in CHECKS]
