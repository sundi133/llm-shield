"""Registering the native-messaging host with Chrome, Edge and Firefox, machine-wide.

  macOS    /Library/Google/Chrome/NativeMessagingHosts/ai.votal.device_agent.json
           /Library/Microsoft/Edge/NativeMessagingHosts/ai.votal.device_agent.json
           /Library/Application Support/Mozilla/NativeMessagingHosts/ai.votal.device_agent.json
  Windows  the manifests in the install directory, pointed at by
           HKLM\\SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\ai.votal.device_agent
           HKLM\\SOFTWARE\\Microsoft\\Edge\\NativeMessagingHosts\\ai.votal.device_agent
           HKLM\\SOFTWARE\\Mozilla\\NativeMessagingHosts\\ai.votal.device_agent

Who may start the host: Votal's own extension (always, so a kit made without
extension ids still connects; docs/specs/browser-exception-agent-identity.md)
plus the ids MDM lists (allowed_origins); in Firefox, Votal's add-on
(allowed_extensions).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from votal_device_agent.native_host import NAME, firefox_manifest, host_manifest
from votal_device_agent.platform import Run, run as _run, system

MAC_DIRS = (Path("/Library/Google/Chrome/NativeMessagingHosts"),
            Path("/Library/Microsoft/Edge/NativeMessagingHosts"))
WIN_KEYS = (rf"HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\{NAME}",
            rf"HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\{NAME}")
FIREFOX_MAC_DIR = Path("/Library/Application Support/Mozilla/NativeMessagingHosts")
FIREFOX_WIN_KEY = rf"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\{NAME}"
FIREFOX_FILE = f"{NAME}.firefox.json"       # Windows: next to the Chrome/Edge one

#: Votal's published extension: the Chrome and Edge id (the self-hosted .crx
#: keeps its key, so both browsers give it this id) and the Firefox add-on id.
#: Must equal core/dlp/rollout_kit.VOTAL_EXTENSION_ID and
#: scripts/pack_extension.GECKO_ID (tests/test_native_host_registration.py).
VOTAL_EXTENSION_IDS = ("gcbcablddjeicimnfipalnckffoiihnb",)
VOTAL_GECKO_ID = "{6080efd5-81dd-480f-af95-2d1b30ea020b}"


def extension_ids(mdm_ids) -> list[str]:
    """Votal's own ids first, then those MDM lists, each once."""
    return list(dict.fromkeys([*VOTAL_EXTENSION_IDS, *(mdm_ids or [])]))


def install(host_executable: str, extension_ids_from_mdm: list[str], *,
            os_name: Optional[str] = None, manifest_dir: Optional[Path] = None,
            mac_dirs=MAC_DIRS, firefox_mac_dir: Optional[Path] = FIREFOX_MAC_DIR,
            run: Run = _run, linux_root: Optional[Path] = None) -> list[str]:
    """Write the manifests; returns where. Votal's extension is always
    registered. Firefox is best effort: a failure there is listed as
    "firefox: <error>" and never stops Chrome and Edge."""
    os_name = os_name or system()
    manifest = json.dumps(host_manifest(host_executable, extension_ids(extension_ids_from_mdm)),
                          indent=2)
    ff = json.dumps(firefox_manifest(host_executable, [VOTAL_GECKO_ID]), indent=2)
    written = []
    if os_name == "macos":
        for d in mac_dirs:
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{NAME}.json").write_text(manifest)
            written.append(str(d / f"{NAME}.json"))
        if firefox_mac_dir is not None:
            try:
                firefox_mac_dir.mkdir(parents=True, exist_ok=True)
                (firefox_mac_dir / f"{NAME}.json").write_text(ff)
                written.append(str(firefox_mac_dir / f"{NAME}.json"))
            except OSError as e:
                written.append(f"firefox: {type(e).__name__}")
    elif os_name == "linux":
        from votal_device_agent.platform import linux
        written += linux.install_hosts(manifest, ff, NAME, root=linux_root)
    elif os_name == "windows":
        Path(manifest_dir).mkdir(parents=True, exist_ok=True)
        path = Path(manifest_dir) / f"{NAME}.json"
        path.write_text(manifest)
        for key in WIN_KEYS:
            run(["reg", "add", key, "/ve", "/t", "REG_SZ", "/d", str(path), "/f"])
            written.append(key)
        try:
            ff_path = Path(manifest_dir) / FIREFOX_FILE
            ff_path.write_text(ff)
            run(["reg", "add", FIREFOX_WIN_KEY, "/ve", "/t", "REG_SZ", "/d", str(ff_path), "/f"])
            written.append(FIREFOX_WIN_KEY)
        except OSError as e:
            written.append(f"firefox: {type(e).__name__}")
    return written


def registered(*, os_name: Optional[str] = None, manifest_dir: Optional[Path] = None,
               mac_dirs=MAC_DIRS, firefox_mac_dir: Optional[Path] = FIREFOX_MAC_DIR,
               linux_root: Optional[Path] = None) -> list[str]:
    """The browsers whose host manifest is in place: chrome, edge, firefox.
    Files only (the registry keys point at these files on Windows)."""
    os_name = os_name or system()
    if os_name == "linux":
        from votal_device_agent.platform import linux
        return linux.registered_hosts(NAME, root=linux_root)
    out = []
    try:
        if os_name == "macos":
            for name, d in zip(("chrome", "edge"), mac_dirs):
                if (Path(d) / f"{NAME}.json").exists():
                    out.append(name)
            if firefox_mac_dir is not None and (firefox_mac_dir / f"{NAME}.json").exists():
                out.append("firefox")
        elif os_name == "windows" and manifest_dir:
            if (Path(manifest_dir) / f"{NAME}.json").exists():
                out += ["chrome", "edge"]
            if (Path(manifest_dir) / FIREFOX_FILE).exists():
                out.append("firefox")
    except OSError:
        pass
    return out


def uninstall(*, os_name: Optional[str] = None, manifest_dir: Optional[Path] = None,
              mac_dirs=MAC_DIRS, firefox_mac_dir: Optional[Path] = FIREFOX_MAC_DIR,
              run: Run = _run, linux_root: Optional[Path] = None) -> None:
    os_name = os_name or system()
    if os_name == "linux":
        from votal_device_agent.platform import linux
        linux.uninstall_hosts(NAME, root=linux_root)
        return
    if os_name == "macos":
        for d in mac_dirs:
            (d / f"{NAME}.json").unlink(missing_ok=True)
        if firefox_mac_dir is not None:
            try:
                (firefox_mac_dir / f"{NAME}.json").unlink(missing_ok=True)
            except OSError:
                pass
    elif os_name == "windows":
        for key in (*WIN_KEYS, FIREFOX_WIN_KEY):
            run(["reg", "delete", key, "/f"])
        if manifest_dir:
            (Path(manifest_dir) / f"{NAME}.json").unlink(missing_ok=True)
            (Path(manifest_dir) / FIREFOX_FILE).unlink(missing_ok=True)
