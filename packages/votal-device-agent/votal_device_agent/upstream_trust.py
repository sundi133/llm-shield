"""What the local proxy trusts on its own connections to AI services.

Specs: docs/specs/device-agent-vpn-validation.md (R5) and
docs/specs/device-agent-upstream-trust-default.md. A firewall, VPN or DLP
product that inspects TLS (FortiGate, Zscaler, Netskope, Forcepoint) re-signs
the agent's upstream connection with its own root. mitmproxy's bundled roots
(certifi) do not hold that root, so without the OS store every AI site fails
with a 502 ("self-signed certificate in certificate chain"), while the
browser, which trusts the OS store, is fine.

  UpstreamTrust unset     Windows and macOS: the bundled roots PLUS the OS
                          machine store (what the browsers already trust)
  UpstreamTrust: system   the same union, on any OS (no minimum root count)
  UpstreamTrust: bundled  the bundled roots only (the 0.7.1 default; the
                          escape hatch)
  UpstreamCA: <path>      a PEM file added to whichever set is in use

Roots are only ever added, never removed: a laptop off the inspecting network
still verifies against the public roots. The result is written to
state/upstream-ca.pem and handed to mitmproxy (and to tls.py for the agent's
own calls to Shield).
"""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Optional

from votal_device_agent.platform import Run, run as _run

FILE = "upstream-ca.pem"
MODES = ("", "system", "bundled")
#: OSes whose machine store is merged in when UpstreamTrust is unset.
DEFAULT_SYSTEM = ("windows", "macos", "linux")
MAC_KEYCHAINS = ("/System/Library/Keychains/SystemRootCertificates.keychain",
                 "/Library/Keychains/System.keychain")
_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
_WIN_EXPORT = ("Get-ChildItem Cert:\\LocalMachine\\Root | ForEach-Object { "
               "'-----BEGIN CERTIFICATE-----'; "
               "[Convert]::ToBase64String($_.RawData, 'InsertLineBreaks'); "
               "'-----END CERTIFICATE-----' }")


def _pems(data: bytes) -> list[bytes]:
    seen, out = set(), []
    for m in _PEM.finditer(data or b""):
        block = b"\n".join(line.strip() for line in m.group(0).splitlines() if line.strip()) + b"\n"
        if block not in seen:
            seen.add(block)
            out.append(block)
    return out


def os_roots(os_name: str, run: Run = _run) -> list[bytes]:
    if os_name == "macos":
        code, out, _ = run(["/usr/bin/security", "find-certificate", "-a", "-p", *MAC_KEYCHAINS])
    elif os_name == "windows":
        code, out, _ = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _WIN_EXPORT])
    elif os_name == "linux":
        from votal_device_agent.platform import linux
        return _pems(linux.system_roots())
    else:
        return []
    return _pems(out) if code == 0 else []


def _certifi() -> bytes:
    try:
        import certifi
        return Path(certifi.where()).read_bytes()
    except Exception:
        return b""


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def effective(trust: str, os_name: str) -> str:
    """The mode in force: an unset UpstreamTrust means system on Windows and
    macOS, bundled elsewhere."""
    if trust:
        return trust
    return "system" if os_name in DEFAULT_SYSTEM else "bundled"


def build(state_dir: str | Path, os_name: str, *, trust: str = "", ca_path: str = "",
          run: Run = _run) -> tuple[Optional[str], str]:
    """(path for mitmproxy or None for its default, a note for the log)."""
    mode = effective(trust, os_name)
    notes: list[str] = []
    base = _certifi()
    have = set(_pems(base))
    added: list[bytes] = []

    def add(blocks: list[bytes]) -> int:
        n = 0
        for b in blocks:
            if b not in have:
                have.add(b)
                added.append(b)
                n += 1
        return n

    if mode == "system":
        roots = os_roots(os_name, run)
        if roots:
            notes.append(f"{add(roots)} OS roots" + (" with the bundled roots" if base else ""))
        else:
            notes.append(f"the {os_name} root store export returned nothing; bundled roots only")
    if ca_path:
        try:
            extra = _pems(Path(ca_path).read_bytes())
        except OSError as e:
            extra = []
            notes.append(f"UpstreamCA {ca_path}: {e}")
        else:
            if extra:
                notes.append(f"{add(extra)} from {ca_path}")
            else:
                notes.append(f"UpstreamCA {ca_path}: no certificate in the file")
    note = f"upstream trust ({mode}): " + "; ".join(notes) if notes else ""
    if not added:
        return None, note                    # nothing beyond mitmproxy's default
    data = (base.rstrip(b"\n") + b"\n" if base else b"") + b"".join(added)
    out = Path(state_dir) / FILE
    _write(out, data)
    return str(out), note
