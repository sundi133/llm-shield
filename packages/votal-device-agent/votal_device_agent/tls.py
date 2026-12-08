"""TLS for the agent's own calls to Shield (enrollment, bundle, heartbeat, CA,
events, the coding-agent hook route).

The installed agent is a frozen Python whose OpenSSL looks for its CA bundle
at the build machine's paths. On a Mac those paths do not exist, so every
HTTPS call failed with CERTIFICATE_VERIFY_FAILED and the agent never enrolled
(found on a MacBook with agent 0.4.0). Windows was unaffected: Python loads the
Windows root store itself.

`context()` therefore starts from Python's default context (the OS store on
Windows, OpenSSL's paths elsewhere, SSL_CERT_FILE when set) and adds:

  1. certifi's bundle, which the agent ships (mitmproxy depends on it);
  2. /etc/ssl/cert.pem on macOS, Apple's own bundle;
  3. the upstream trust file the agent writes (upstream_trust.py: the OS
     store by default on Windows and macOS, plus UpstreamCA), so Shield is
     reachable behind the same inspecting firewall or VPN as the AI hosts.

Adding roots never removes any: a laptop with the VPN off still verifies
Shield against the public roots.
"""
from __future__ import annotations

import os
import platform
import ssl
import threading
from typing import Optional

MAC_BUNDLE = "/etc/ssl/cert.pem"

_lock = threading.Lock()
_ctx: Optional[ssl.SSLContext] = None
_extra: list[str] = []


def _certifi() -> Optional[str]:
    try:
        import certifi
        return certifi.where()
    except Exception:
        return None


def cafiles(system: Optional[str] = None) -> list[str]:
    """The bundles added to the default context, in order, existing ones only."""
    system = system or platform.system()
    out = [p for p in (_certifi(), MAC_BUNDLE if system == "Darwin" else None) if p]
    out += _extra
    seen, keep = set(), []
    for p in out:
        if p not in seen and os.path.isfile(p):
            seen.add(p)
            keep.append(p)
    return keep


def add_cafile(path: Optional[str]) -> None:
    """Also trust the roots in `path` (the VPN's upstream trust file)."""
    global _ctx
    if not path:
        return
    with _lock:
        if path not in _extra:
            _extra.append(path)
            _ctx = None


def context() -> ssl.SSLContext:
    global _ctx
    with _lock:
        if _ctx is None:
            ctx = ssl.create_default_context()
            for path in cafiles():
                try:
                    ctx.load_verify_locations(cafile=path)
                except (OSError, ssl.SSLError):
                    pass            # a bad extra bundle must not break the good ones
            _ctx = ctx
        return _ctx


def reset() -> None:
    """Tests only."""
    global _ctx
    with _lock:
        _ctx = None
        _extra.clear()
