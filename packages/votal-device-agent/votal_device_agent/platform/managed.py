"""Settings pushed by MDM, turned into agent.json (spec §8).

  macOS    configuration profile, custom settings for the preference domain
           ai.votal.device-agent -> /Library/Managed Preferences/ai.votal.device-agent.plist
  Windows  registry policy HKLM\\SOFTWARE\\Policies\\Votal\\DeviceAgent (Intune: a
           custom OMA-URI or the MSI's properties, see packaging/)

Keys (the same names on both):

  ShieldURL         required  https URL of Shield's data plane
  TenantID          required
  Fleet             required  lowercase letters, digits, . _ -
  PinnedPublicKey   required  64 hex: the bundle signing key, from the portal
  EnrollmentToken   first run only: vde.<tenant>.<secret>
  ExtensionIDs      optional  browser extension ids allowed to reach the agent
  Capture           optional  proxy (default) or off
  ModelInline       ignored from 0.5.3 (there is no local model); accepted so old profiles still apply
  FallbackRulesPath optional  path to a secrets-only rules file
  TerminalCoverage  optional  true: CLIs and SDKs through the agent (terminal.py)
  UpstreamTrust     optional  unset or system: the proxy trusts the bundled roots plus the OS
                              store upstream (unset = system on Windows and macOS); bundled:
                              the bundled roots only (upstream_trust.py)
  UpstreamCA        optional  path to a PEM added to the proxy's upstream roots
  IncludeProxy      optional  Windows installer: set the machine PAC (machine_policies.py)
  IncludeFirefox    optional  Windows installer: set the Firefox policy
  ExtensionUpdateURL optional Windows installer: force ExtensionIDs in Chrome and Edge from it
  ExtensionForceInstall optional Windows installer: managed (default), always or never
  VdiPool           optional  pooled VDI image: the pool's name (vdi.py)
  VdiPersistent     optional  true: persistent desktops (default false with VdiPool)
  EnrollAtBoot      optional  true: never enrol the golden image, only its clones

The pinned key arrives here and nowhere else: never from the network.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
from pathlib import Path
from typing import Callable, Optional

from votal_device_agent.platform import Paths, Run, run as _run

#: BUILTIN\Users: the native host runs as the signed-in user and reads agent.json.
USERS_SID = "*S-1-5-32-545"

MAC_PLIST = Path("/Library/Managed Preferences/ai.votal.device-agent.plist")
WIN_KEY = r"SOFTWARE\Policies\Votal\DeviceAgent"
KEYS = ("ShieldURL", "TenantID", "Fleet", "PinnedPublicKey", "EnrollmentToken", "ExtensionIDs",
        "Capture", "ModelInline", "FallbackRulesPath", "CAMode", "TerminalCoverage",
        "UpstreamTrust", "UpstreamCA", "IncludeProxy", "IncludeFirefox", "ExtensionUpdateURL",
        "ExtensionForceInstall", "VdiPool", "VdiPersistent", "EnrollAtBoot")
#: macOS trusts a certificate silently only through MDM, so Macs use the tenant
#: root (in the MDM profile) with a 7-day intermediate per laptop; Windows
#: trusts the laptop's own CA silently.
DEFAULT_CA_MODE = {"macos": "tenant", "windows": "device", "linux": "device"}
_EXT_ID = re.compile(r"^[a-p]{32}$")
_FLEET = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
#: Characters an enrollment token never contains. A token pasted from chat or
#: email can carry invisible ones (U+0013, a no-break or zero-width space, a
#: line break); Shield's edge answers those with an empty HTTP 400.
_NOT_TOKEN = re.compile(r"[^A-Za-z0-9._-]")


def clean_token(token) -> str:
    """The token without spaces, line breaks and control or invisible
    characters (docs/specs/device-agent-053-windows.md, fix 4)."""
    return _NOT_TOKEN.sub("", str(token or ""))


class ManagedError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def read_mac(path: Path = MAC_PLIST) -> dict:
    try:
        with open(path, "rb") as f:
            data = plistlib.load(f)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return {}
    return {k: data[k] for k in KEYS if k in data}


def read_windows(reader: Optional[Callable[[str], dict]] = None) -> dict:
    """reader(key_path) -> {name: value}; defaults to winreg on HKLM."""
    if reader is None:
        try:
            import winreg  # type: ignore
        except ImportError:
            return {}

        def reader(key_path):
            out = {}
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        out[name] = value
                        i += 1
            except OSError:
                pass
            return out
    # The MSI writes every property, set or not: an empty value means unset.
    data = {k: v for k, v in (reader(WIN_KEY) or {}).items() if v not in ("", None)}
    ids = data.get("ExtensionIDs")
    if isinstance(ids, str):                    # REG_SZ, comma separated
        data["ExtensionIDs"] = [i.strip() for i in ids.split(",") if i.strip()]
    return {k: data[k] for k in KEYS if k in data}


def validate(m: dict) -> dict:
    errors = []
    for k in ("ShieldURL", "TenantID", "Fleet", "PinnedPublicKey"):
        if not isinstance(m.get(k), str) or not m[k].strip():
            errors.append(f"{k}: required")
    url = str(m.get("ShieldURL") or "")
    if url and not (url.startswith("https://") or url.startswith("http://127.0.0.1")
                    or url.startswith("http://localhost")):
        errors.append("ShieldURL: must be https")
    if m.get("Fleet") and not _FLEET.match(str(m["Fleet"])):
        errors.append("Fleet: lowercase letters, digits, . _ -")
    key = str(m.get("PinnedPublicKey") or "").strip().lower()
    if key and not re.match(r"^[0-9a-f]{64}$", key):
        errors.append("PinnedPublicKey: 64 hex characters")
    token = m.get("EnrollmentToken")
    if token and not clean_token(token):
        errors.append("EnrollmentToken: is empty after removing spaces and control characters")
    elif token and not clean_token(token).startswith("vde."):
        errors.append("EnrollmentToken: starts with vde.")
    ids = m.get("ExtensionIDs") or []
    if not isinstance(ids, list) or not all(isinstance(i, str) and _EXT_ID.match(i) for i in ids):
        errors.append("ExtensionIDs: a list of 32-letter extension ids")
    if m.get("Capture", "proxy") not in ("proxy", "off"):
        errors.append("Capture: proxy or off")
    if m.get("CAMode", "device") not in ("device", "tenant"):
        errors.append("CAMode: device or tenant")
    tc = terminal_coverage(m)
    if tc is None:
        errors.append("TerminalCoverage: true or false")
    for k in ("IncludeProxy", "IncludeFirefox"):
        if flag(m, k) is None:
            errors.append(f"{k}: true or false")
    upd = str(m.get("ExtensionUpdateURL") or "")
    if upd and not upd.startswith("https://"):
        errors.append("ExtensionUpdateURL: must be https")
    if str(m.get("ExtensionForceInstall") or "").strip().lower() not in ("", "managed", "always", "never"):
        errors.append("ExtensionForceInstall: managed, always or never")
    if m.get("VdiPool") and not _FLEET.match(str(m["VdiPool"])):
        errors.append("VdiPool: lowercase letters, digits, . _ -")
    for k in ("VdiPersistent", "EnrollAtBoot"):
        if flag(m, k) is None:
            errors.append(f"{k}: true or false")
    if m.get("UpstreamTrust", "") not in ("", "system", "bundled"):
        errors.append("UpstreamTrust: system, bundled or empty")
    if m.get("UpstreamCA") and not os.path.isabs(str(m["UpstreamCA"])):
        errors.append("UpstreamCA: an absolute path to a PEM file")
    if errors:
        raise ManagedError(errors)
    out = {**m, "PinnedPublicKey": key, "ShieldURL": url.rstrip("/")}
    if "TerminalCoverage" in m:
        out["TerminalCoverage"] = tc
    return out


def terminal_coverage(m: dict) -> Optional[bool]:
    """The TerminalCoverage setting as a bool (absent is False): a plist boolean
    on macOS, the MSI property's string on Windows. None when unreadable."""
    return flag(m, "TerminalCoverage")


def flag(m: dict, key: str) -> Optional[bool]:
    """A boolean setting (absent is False); None when unreadable."""
    v = m.get(key, False)
    if isinstance(v, bool):
        return v
    if isinstance(v, int) and v in (0, 1):
        return bool(v)
    if isinstance(v, str) and v.strip().lower() in ("1", "true", "yes", "0", "false", "no"):
        return v.strip().lower() in ("1", "true", "yes")
    return None


def agent_json(m: dict, p: Paths, os_name: str = "") -> dict:
    """The agent.json the agent runs from (see sync.AgentConfig)."""
    m = validate(m)
    ca_mode = m.get("CAMode") or DEFAULT_CA_MODE.get(os_name, "device")
    out = {"shield_url": m["ShieldURL"], "tenant_id": m["TenantID"], "fleet": m["Fleet"],
           "pinned_public_key": m["PinnedPublicKey"], "state_dir": str(p.state_dir),
           "capture": m.get("Capture", "proxy"),
           "fallback_path": m.get("FallbackRulesPath", ""), "ca_mode": ca_mode}
    # Only when set, so an existing install's agent.json is unchanged.
    if m.get("UpstreamTrust"):
        out["upstream_trust"] = m["UpstreamTrust"]
    if m.get("UpstreamCA"):
        out["upstream_ca"] = m["UpstreamCA"]
    if m.get("VdiPool"):
        out["vdi_pool"] = str(m["VdiPool"])
        out["vdi_persistent"] = bool(flag(m, "VdiPersistent"))
    if flag(m, "EnrollAtBoot"):
        out["enroll_at_boot"] = True
    return out


def write_agent_json(m: dict, p: Paths, os_name: str = "", run: Optional[Run] = None) -> Path:
    """Write agent.json atomically, readable by local users (the native host reads
    the port from it); it holds no secret: the enrollment token is not copied.

    On Windows chmod changes nothing: the new file gets only the state folder's
    inherited SYSTEM and Administrators entries, and the native host (run by the
    browser as the signed-in user) fails with PermissionError. The service
    rewrites this file on every start, so Users read is granted on every write,
    not only at install (docs/specs/device-agent-json-user-read.md)."""
    cfg = agent_json(m, p, os_name)
    p.state_dir.mkdir(parents=True, exist_ok=True)
    tmp = p.config.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2))
    os.chmod(tmp, 0o644)
    os.replace(tmp, p.config)
    if os_name == "windows":
        (run or _run)(["icacls", str(p.config), "/grant", f"{USERS_SID}:R"])
    return p.config


def read(os_name: str, **kw) -> dict:
    m = _read(os_name, **kw)
    if isinstance(m, dict) and m.get("EnrollmentToken"):
        m["EnrollmentToken"] = clean_token(m["EnrollmentToken"])
    return m


def _read(os_name: str, **kw) -> dict:
    if os_name == "macos":
        return read_mac(kw.get("plist_path", MAC_PLIST))
    if os_name == "windows":
        return read_windows(kw.get("reader"))
    if os_name == "linux" and "json_path" not in kw:
        # /etc/votal/device-agent/managed.json, root-only (docs/specs/linux-vdi-agent.md)
        from votal_device_agent.platform import linux
        m = linux.read_managed(kw.get("root"), KEYS)
        ids = m.get("ExtensionIDs")
        if isinstance(ids, str):
            m["ExtensionIDs"] = [i.strip() for i in ids.split(",") if i.strip()]
        return m
    path = kw.get("json_path")
    try:
        return json.loads(Path(path).read_text()) if path else {}
    except (OSError, ValueError):
        return {}
