"""Linux desktops and VDI images (docs/specs/linux-vdi-agent.md §4).

Everything the agent writes outside its own folders on Linux, in one place:

  managed.json        /etc/votal/device-agent/managed.json (root, 0600): the
                      MSI properties' and macOS profile's keys
  browser policies    Chrome, Chromium and Edge managed policy files (proxy
                      PAC, extension forcelist, the device CA), and Firefox's
                      policies.json (proxy, the device CA, HTTP/3 off)
  native messaging    the browsers' system host folders
  device CA           the system store (update-ca-certificates on Debian and
                      Ubuntu, update-ca-trust on RHEL), Chrome's CACertificates
                      policy, and each user's NSS database at sign-in through
                      an XDG autostart entry (older Chrome reads only that)
  terminals           /etc/profile.d (opt-in TerminalCoverage)

Every function takes `root` (the filesystem root, "/" in production) and a
`run` callable, so the tests write into a temporary folder and record the
commands. What we write over is kept in state/linux_policies.json and put
back on uninstall, as machine_policies.py does with the Windows registry.
"""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from typing import Optional

from votal_device_agent.platform import Run, run as _run

ROOT = Path("/")
MANAGED_FILE = "etc/votal/device-agent/managed.json"
INSTALL_DIR = "opt/votal/device-agent"
STATE_DIR = "var/lib/votal/device-agent/state"
LOG_DIR = "var/log/votal"
POLICY_NAME = "votal-device-agent.json"          # proxy and forcelist (install-hooks)
CA_POLICY_NAME = "votal-device-agent-ca.json"    # CACertificates (the running agent, at each CA)
CHROMIUM_POLICY_DIRS = (
    ("chrome", "etc/opt/chrome/policies/managed"),
    ("chromium", "etc/chromium/policies/managed"),
    ("chromium", "etc/chromium-browser/policies/managed"),    # the Ubuntu Chromium snap
    ("edge", "etc/opt/edge/policies/managed"),
)
#: Firefox reads /etc/firefox/policies/policies.json (the Ubuntu snap and most
#: distro builds) or distribution/policies.json beside the binary.
FIREFOX_POLICY = "etc/firefox/policies/policies.json"
FIREFOX_DISTRIBUTION = ("usr/lib/firefox/distribution", "usr/lib64/firefox/distribution",
                        "usr/lib/firefox-esr/distribution")
FIREFOX_BINARIES = ("usr/bin/firefox", "usr/bin/firefox-esr", "snap/bin/firefox",
                    "usr/lib/firefox/firefox", "usr/lib64/firefox/firefox")
NATIVE_HOST_DIRS = (
    ("chrome", "etc/opt/chrome/native-messaging-hosts"),
    ("chromium", "etc/chromium/native-messaging-hosts"),
    ("edge", "etc/opt/edge/native-messaging-hosts"),
)
FIREFOX_HOST_DIRS = ("usr/lib/mozilla/native-messaging-hosts",
                     "usr/lib64/mozilla/native-messaging-hosts")
#: The device CA in the system store; also the copy users' NSS databases and
#: Firefox import, since it is world-readable (the CA key never leaves state/).
DEBIAN_CA = "usr/local/share/ca-certificates/votal-device-agent.crt"
RHEL_CA = "etc/pki/ca-trust/source/anchors/votal-device-agent.pem"
SYSTEM_BUNDLES = ("etc/ssl/certs/ca-certificates.crt", "etc/pki/tls/certs/ca-bundle.crt")
AUTOSTART = "etc/xdg/autostart/votal-device-agent-trust.desktop"
PROFILE_D = "etc/profile.d/votal-device-agent.sh"
STATE_FILE = "linux_policies.json"
NSS_NICKNAME = "Votal Device Agent CA"
FIREFOX_HTTP3_PREF = "network.http.http3.enable"
_EXT_ID = re.compile(r"^[a-p]{32}$")


def _p(root: Optional[Path], rel: str) -> Path:
    """`rel` under the filesystem root (ROOT, read at call time: tests move it)."""
    return Path(ROOT if root is None else root) / rel


# ── managed settings ─────────────────────────────────────────────────


def managed_problem(root: Optional[Path] = None) -> Optional[str]:
    """Why managed.json cannot be used, or None (fine, or absent)."""
    path = _p(root, MANAGED_FILE)
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    except OSError as e:
        return f"{path}: {type(e).__name__}"
    if st.st_mode & 0o077:
        return f"{path} is readable by other users (it holds the enrollment token): chmod 600 it"
    if hasattr(os, "geteuid") and os.geteuid() == 0 and st.st_uid != 0:
        return f"{path} is not owned by root"
    return None


def read_managed(root: Optional[Path] = None, keys=()) -> dict:
    """The settings, or {} when absent, unreadable, or readable by others (a
    token anyone on the machine could copy is refused, not used)."""
    if managed_problem(root):
        return {}
    try:
        data = json.loads(_p(root, MANAGED_FILE).read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: data[k] for k in keys if k in data} if keys else data


# ── what we write over, and putting it back ──────────────────────────


def _load_state(state_dir: Path) -> dict:
    try:
        d = json.loads((Path(state_dir) / STATE_FILE).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(state_dir: Path, d: dict) -> None:
    Path(state_dir).mkdir(parents=True, exist_ok=True)
    tmp = Path(state_dir) / (STATE_FILE + ".tmp")
    tmp.write_text(json.dumps(d, indent=2, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, Path(state_dir) / STATE_FILE)


def _write(path: Path, text: str, state: dict, mode: int = 0o644) -> None:
    """Write `text`, remembering what was there the first time (None: nothing)."""
    key = str(path)
    if key not in state:
        try:
            state[key] = path.read_text()
        except FileNotFoundError:
            state[key] = None
        except OSError:
            state[key] = None
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".votal-tmp")
    tmp.write_text(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    state.setdefault("_ours", {})[key] = text


def _restore(path: Path, state: dict) -> str:
    """Put back what was there, unless someone changed the file since."""
    key = str(path)
    if key not in state:
        return "untouched"
    ours = (state.get("_ours") or {}).get(key)
    try:
        cur = path.read_text()
    except FileNotFoundError:
        cur = None
    except OSError:
        return "unreadable"
    if ours is not None and cur is not None and cur != ours:
        return "changed since: left"
    prior = state[key]
    if prior is None:
        path.unlink(missing_ok=True)
        out = "removed"
    else:
        path.write_text(prior)
        out = "restored"
    del state[key]
    (state.get("_ours") or {}).pop(key, None)
    return out


# ── browser policies ─────────────────────────────────────────────────


def _flag(settings: dict, key: str) -> bool:
    v = settings.get(key, False)
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes")


def forcelist(settings: dict) -> list[str]:
    """`id;update URL` entries: only with ExtensionUpdateURL, as on Windows.
    Linux browsers honour the forcelist without domain join, so there is no
    managed-PC check; ExtensionForceInstall=never still turns it off."""
    url = str(settings.get("ExtensionUpdateURL") or "")
    mode = str(settings.get("ExtensionForceInstall") or "managed").strip().lower()
    if not url.startswith("https://") or mode == "never":
        return []
    ids = settings.get("ExtensionIDs") or []
    if isinstance(ids, str):
        ids = [i.strip() for i in ids.split(",")]
    return [f"{i};{url}" for i in ids if isinstance(i, str) and _EXT_ID.match(i)]


def chromium_policy(settings: dict, pac_url: str) -> dict:
    out: dict = {}
    if _flag(settings, "IncludeProxy"):
        out["ProxyMode"] = "pac_script"
        out["ProxyPacUrl"] = pac_url
    fl = forcelist(settings)
    if fl:
        out["ExtensionInstallForcelist"] = fl
    return out


def firefox_policy(settings: dict, pac_url: str, ca_path: str, existing: Optional[dict]) -> dict:
    """Our keys merged into whatever policies.json already holds."""
    doc = existing if isinstance(existing, dict) else {}
    pol = dict(doc.get("policies") or {})
    certs = dict(pol.get("Certificates") or {})
    install = [c for c in (certs.get("Install") or []) if c != ca_path]
    certs["Install"] = install + [ca_path]
    pol["Certificates"] = certs
    prefs = dict(pol.get("Preferences") or {})
    prefs[FIREFOX_HTTP3_PREF] = {"Value": False, "Status": "locked"}
    pol["Preferences"] = prefs
    if _flag(settings, "IncludeProxy"):
        pol["Proxy"] = {"Mode": "autoConfig", "AutoConfigURL": pac_url, "Locked": True}
    return {**doc, "policies": pol}


def firefox_installed(root: Optional[Path] = None) -> bool:
    return any(_p(root, b).exists() for b in FIREFOX_BINARIES) or any(
        _p(root, d).parent.exists() for d in FIREFOX_DISTRIBUTION)


def system_ca_path(root: Optional[Path] = None) -> str:
    """Where the device CA goes in the system store: Debian-style when the
    distro has update-ca-certificates' folder, else RHEL's anchors."""
    if _p(root, "usr/local/share/ca-certificates").exists() or not _p(root, "etc/pki/ca-trust").exists():
        return DEBIAN_CA
    return RHEL_CA


def apply(settings: dict, state_dir: Path, *, pac_url: str, root: Optional[Path] = None) -> dict:
    """Browser policies from the settings: Chromium-family proxy and forcelist,
    Firefox proxy, CA and HTTP/3 off. Safe to run again."""
    state = _load_state(state_dir)
    out: dict = {}
    pol = chromium_policy(settings, pac_url)
    for name, d in CHROMIUM_POLICY_DIRS:
        path = _p(root, d) / POLICY_NAME
        if pol:
            _write(path, json.dumps(pol, indent=2) + "\n", state)
            out.setdefault("chromium", []).append(str(path))
        else:
            _restore(path, state)
    if _flag(settings, "IncludeFirefox"):
        ca = "/" + system_ca_path(root)
        targets = [_p(root, FIREFOX_POLICY)] + [
            _p(root, d) / "policies.json" for d in FIREFOX_DISTRIBUTION if _p(root, d).parent.exists()]
        for path in targets:
            try:
                existing = json.loads(path.read_text())
            except (OSError, ValueError):
                existing = None
            if existing is not None and str(path) in state and state[str(path)] is not None:
                # Ours from an earlier run: start again from what was there.
                try:
                    existing = json.loads(state[str(path)])
                except ValueError:
                    existing = None
            doc = firefox_policy(settings, pac_url, ca, existing)
            _write(path, json.dumps(doc, indent=2) + "\n", state)
            out.setdefault("firefox", []).append(str(path))
    else:
        for path in [_p(root, FIREFOX_POLICY)] + [_p(root, d) / "policies.json" for d in FIREFOX_DISTRIBUTION]:
            _restore(path, state)
    _save_state(state_dir, state)
    return out


def remove(state_dir: Path, *, root: Optional[Path] = None, run: Run = _run) -> dict:
    """Uninstall: put back every file we wrote, refresh the system store."""
    state = _load_state(state_dir)
    out = {}
    for key in [k for k in state if not k.startswith("_")]:
        out[key] = _restore(Path(key), state)
    _save_state(state_dir, state)
    if any(k.endswith((DEBIAN_CA, RHEL_CA)) for k in out):
        _refresh_store(root, run)
    return out


def policy_status(settings: dict, *, pac_url: str, root: Optional[Path] = None) -> list[tuple]:
    """verify's lines: (check, ok, detail)."""
    lines = []
    want = chromium_policy(settings, pac_url)
    for name, d in CHROMIUM_POLICY_DIRS[:1] + CHROMIUM_POLICY_DIRS[3:]:     # chrome, edge
        path = _p(root, d) / POLICY_NAME
        try:
            have = json.loads(path.read_text())
        except (OSError, ValueError):
            have = None
        ok = not want or have == want
        lines.append((f"{name} policy", ok, str(path) if ok else
                      f"{path} missing or out of date: run install-hooks"))
    return lines


def read_effective(root: Optional[Path] = None) -> Optional[dict]:
    """The proxy setting browsers get: our Chrome policy's PAC (what the
    capture self-check classifies). None when unreadable."""
    path = _p(root, CHROMIUM_POLICY_DIRS[0][1]) / POLICY_NAME
    try:
        pol = json.loads(path.read_text())
    except FileNotFoundError:
        return {"pac_enabled": False, "pac_url": None, "manual_proxy": None, "per_user": False}
    except (OSError, ValueError):
        return None
    pac = pol.get("ProxyPacUrl") if pol.get("ProxyMode") == "pac_script" else None
    return {"pac_enabled": bool(pac), "pac_url": pac, "manual_proxy": None, "per_user": False}


# ── native messaging ─────────────────────────────────────────────────


def install_hosts(manifest: str, firefox_manifest: str, name: str, *, root: Optional[Path] = None) -> list[str]:
    written = []
    for _browser, d in NATIVE_HOST_DIRS:
        path = _p(root, d) / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(manifest)
        os.chmod(path, 0o644)
        written.append(str(path))
    for d in FIREFOX_HOST_DIRS:
        if d.startswith("usr/lib64") and not _p(root, "usr/lib64").exists():
            continue
        try:
            path = _p(root, d) / f"{name}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(firefox_manifest)
            os.chmod(path, 0o644)
            written.append(str(path))
        except OSError as e:
            written.append(f"firefox: {type(e).__name__}")
    return written


def uninstall_hosts(name: str, *, root: Optional[Path] = None) -> None:
    for _b, d in NATIVE_HOST_DIRS:
        (_p(root, d) / f"{name}.json").unlink(missing_ok=True)
    for d in FIREFOX_HOST_DIRS:
        (_p(root, d) / f"{name}.json").unlink(missing_ok=True)


def registered_hosts(name: str, *, root: Optional[Path] = None) -> list[str]:
    out = []
    for browser, d in NATIVE_HOST_DIRS:
        if (_p(root, d) / f"{name}.json").exists() and browser not in out:
            out.append(browser)
    if any((_p(root, d) / f"{name}.json").exists() for d in FIREFOX_HOST_DIRS):
        out.append("firefox")
    return out


# ── the device CA ────────────────────────────────────────────────────


def _refresh_store(root: Path, run: Run) -> tuple:
    if system_ca_path(root) == DEBIAN_CA:
        return run(["update-ca-certificates"])
    return run(["update-ca-trust", "extract"])


def _der_b64(pem: str) -> Optional[str]:
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        return None
    return "".join(m.group(1).split())          # the base64 body is the DER, encoded


def trust(cert_path: Path, state_dir: Path, *, install_dir: Optional[Path] = None,
          root: Optional[Path] = None, run: Run = _run) -> str:
    """The device CA into the system store, Chrome's CACertificates policy,
    and the sign-in entry that adds it to users' NSS databases. "trusted" or
    "failed: <why>"."""
    try:
        pem = Path(cert_path).read_text()
    except OSError as e:
        return f"failed: {type(e).__name__}"
    der = _der_b64(pem)
    if der is None:
        return "failed: not a PEM certificate"
    state = _load_state(state_dir)
    dest = _p(root, system_ca_path(root))
    _write(dest, pem, state)
    for _name, d in CHROMIUM_POLICY_DIRS:
        _write(_p(root, d) / CA_POLICY_NAME, json.dumps({"CACertificates": [der]}, indent=2) + "\n",
               state)
    exe = str((install_dir or _p(root, INSTALL_DIR)) / "bin" / "votal-device-agent")
    _write(_p(root, AUTOSTART), autostart_entry(exe), state)
    _save_state(state_dir, state)
    rc, _o, err = _refresh_store(root, run)
    if rc != 0:
        return f"failed: refreshing the system store: {(err or b'')[:200]!r}"
    return "trusted"


def untrust(state_dir: Path, *, root: Optional[Path] = None, run: Run = _run) -> None:
    state = _load_state(state_dir)
    paths = [_p(root, DEBIAN_CA), _p(root, RHEL_CA), _p(root, AUTOSTART)] + [
        _p(root, d) / CA_POLICY_NAME for _n, d in CHROMIUM_POLICY_DIRS]
    for p in paths:
        _restore(p, state)
    _save_state(state_dir, state)
    _refresh_store(root, run)


def is_trusted(cert_path: Path, *, root: Optional[Path] = None) -> bool:
    try:
        return _p(root, system_ca_path(root)).read_text() == Path(cert_path).read_text()
    except OSError:
        return False


def autostart_entry(exe: str) -> str:
    """Runs at each desktop sign-in, as the user: adds the CA to their NSS
    database (Chrome before the CACertificates policy, and other NSS apps)."""
    return ("[Desktop Entry]\nType=Application\nName=Votal device CA\n"
            f"Exec={exe} nss-trust\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n")


def nss_trust(home: Path, *, root: Optional[Path] = None, run: Run = _run) -> str:
    """As the signed-in user: the device CA into ~/.pki/nssdb. Needs certutil
    (libnss3-tools or nss-tools); without it says so and does nothing."""
    ca = _p(root, system_ca_path(root))
    if not ca.exists():
        return "no device CA yet"
    db = Path(home) / ".pki" / "nssdb"
    if not (db / "cert9.db").exists():
        db.mkdir(parents=True, exist_ok=True)
        rc, _o, err = run(["certutil", "-N", "-d", f"sql:{db}", "--empty-password"])
        if rc == 127:
            return "certutil not installed (libnss3-tools or nss-tools): skipped"
        if rc != 0:
            return f"failed: creating the NSS database: {(err or b'')[:120]!r}"
    run(["certutil", "-D", "-d", f"sql:{db}", "-n", NSS_NICKNAME])        # an older CA, if any
    rc, _o, err = run(["certutil", "-A", "-d", f"sql:{db}", "-n", NSS_NICKNAME, "-t", "C,,",
                       "-i", str(ca)])
    if rc == 127:
        return "certutil not installed (libnss3-tools or nss-tools): skipped"
    return "trusted" if rc == 0 else f"failed: {(err or b'')[:120]!r}"


def system_roots(root: Optional[Path] = None) -> bytes:
    """The distro's CA bundle (for the proxy's upstream trust)."""
    for b in SYSTEM_BUNDLES:
        try:
            return _p(root, b).read_bytes()
        except OSError:
            continue
    return b""


# ── terminals (opt-in) ───────────────────────────────────────────────


def apply_terminal(block: str, state_dir: Path, *, root: Optional[Path] = None) -> str:
    state = _load_state(state_dir)
    path = _p(root, PROFILE_D)
    _write(path, block, state)
    _save_state(state_dir, state)
    return str(path)


def remove_terminal(state_dir: Path, *, root: Optional[Path] = None) -> str:
    state = _load_state(state_dir)
    out = _restore(_p(root, PROFILE_D), state)
    _save_state(state_dir, state)
    return out


def terminal_present(root: Optional[Path] = None) -> bool:
    return _p(root, PROFILE_D).exists()


# ── the hardware serial ──────────────────────────────────────────────


def serial(root: Optional[Path] = None) -> str:
    """The DMI product serial (root-readable), else the machine id."""
    for rel in ("sys/class/dmi/id/product_serial", "etc/machine-id"):
        try:
            v = _p(root, rel).read_text().strip()
        except OSError:
            continue
        if v and v.lower() not in ("none", "to be filled by o.e.m.", "default string", "0"):
            return v
    return ""


def os_version(root: Optional[Path] = None) -> str:
    try:
        for line in _p(root, "etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')[:64]
    except OSError:
        pass
    return ""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
