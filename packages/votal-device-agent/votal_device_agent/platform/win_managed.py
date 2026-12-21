r"""Whether Chrome and Edge treat this Windows PC as managed
(docs/specs/windows-extension-forcelist-managed.md, task 1).

Both browsers install a force-listed extension from outside their store (our
update.xml) only on a PC they treat as managed. Elsewhere the forcelist entry
shows as [BLOCKED] and also removes a copy the user loaded by hand, so the
agent writes it only where it works (machine_policies.decide).

Signals, each read without a new dependency (ctypes, winreg):

  domain  AD domain-joined     NetGetJoinInformation = NetSetupDomainName
  entra   Entra (Azure AD) device-joined   NetGetAadJoinInformation joinType
  mdm     MDM-enrolled          IsDeviceRegisteredWithManagement
  cbcm    Chrome Browser Cloud Management: an enrollment token in Chrome's
          policy key, or a DM token Chrome stored after enrolling

Fail direction: a probe that errors (API missing, access denied) counts as
unknown. When nothing positive was seen and anything was unknown, detect()
returns None, and None means "force as before". A wrong "unmanaged" verdict
would silently drop the extension on a real fleet; a wrong "managed" verdict
costs only what earlier agents already cost.

This module imports nothing from the agent package, so the Windows CI job can
load it by path.
"""

from __future__ import annotations

import sys
from typing import Callable, Optional

SIGNALS = ("domain", "entra", "mdm", "cbcm")

#: NETSETUP_JOIN_STATUS.NetSetupDomainName
_NET_SETUP_DOMAIN_NAME = 3
#: DSREG_JOIN_TYPE.DSREG_DEVICE_JOIN (Entra joined, not just a registered work account)
_DSREG_DEVICE_JOIN = 1

CHROME_POLICY = r"SOFTWARE\Policies\Google\Chrome"
CHROME_ENROLLMENT = (r"SOFTWARE\Google\Chrome\Enrollment",
                     r"SOFTWARE\WOW6432Node\Google\Chrome\Enrollment")


def hresult_ok(hr: int) -> bool:
    """An HRESULT succeeded: S_OK (0) and S_FALSE (1) both do. A GitHub
    Windows runner that is not Entra-joined answers NetGetAadJoinInformation
    with S_FALSE; treating that as an error made every PC 'unknown'."""
    return int(hr) >= 0


def _netapi():
    import ctypes
    return ctypes.WinDLL("netapi32.dll")


def probe_domain() -> bool:
    import ctypes
    from ctypes import wintypes
    api = _netapi()
    name = wintypes.LPWSTR()
    status = ctypes.c_int()
    rc = api.NetGetJoinInformation(None, ctypes.byref(name), ctypes.byref(status))
    if rc != 0:
        raise OSError(f"NetGetJoinInformation returned {rc}")
    try:
        return status.value == _NET_SETUP_DOMAIN_NAME
    finally:
        if name:
            api.NetApiBufferFree(name)


def probe_entra() -> bool:
    import ctypes
    api = _netapi()
    info = ctypes.c_void_p()
    get = api.NetGetAadJoinInformation
    get.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
    get.restype = ctypes.c_long           # HRESULT
    rc = get(None, ctypes.byref(info))
    if not hresult_ok(rc):
        raise OSError(f"NetGetAadJoinInformation returned {rc & 0xFFFFFFFF:#010x}")
    if not info.value:
        return False                      # not joined, not registered
    try:
        # DSREG_JOIN_INFO begins with its DSREG_JOIN_TYPE (a C enum, 4 bytes).
        return ctypes.c_int.from_address(info.value).value == _DSREG_DEVICE_JOIN
    finally:
        free = api.NetFreeAadJoinInformation
        free.argtypes = [ctypes.c_void_p]
        free(info)


def probe_mdm() -> bool:
    import ctypes
    from ctypes import wintypes
    dll = ctypes.WinDLL("mdmregistration.dll")
    registered = wintypes.BOOL()
    upn = ctypes.create_unicode_buffer(512)
    fn = dll.IsDeviceRegisteredWithManagement
    fn.restype = ctypes.c_long            # HRESULT
    hr = fn(ctypes.byref(registered), 512, upn)
    if not hresult_ok(hr):
        raise OSError(f"IsDeviceRegisteredWithManagement returned {hr & 0xFFFFFFFF:#010x}")
    return bool(registered.value)


def _reg_value(path: str, name: Optional[str]):
    """The value (or, with name None, whether the key has any value); None
    when the key or value is absent. Raises on anything but 'not found'."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            if name is not None:
                return winreg.QueryValueEx(k, name)[0]
            return True if winreg.QueryInfoKey(k)[1] else None
    except FileNotFoundError:
        return None


def probe_cbcm() -> bool:
    token = _reg_value(CHROME_POLICY, "CloudManagementEnrollmentToken")
    if isinstance(token, str) and token.strip():
        return True
    return any(_reg_value(p, None) for p in CHROME_ENROLLMENT)


PROBES: dict[str, Callable[[], bool]] = {
    "domain": probe_domain, "entra": probe_entra, "mdm": probe_mdm, "cbcm": probe_cbcm}


def detect(probes: Optional[dict] = None, os_name: Optional[str] = None) -> Optional[dict]:
    """{"domain", "entra", "mdm", "cbcm": bool}, or None when it cannot tell
    (not Windows, or nothing positive and a probe failed). Never raises."""
    if probes is None:
        if (os_name or ("windows" if sys.platform == "win32" else sys.platform)) != "windows":
            return None
        probes = PROBES
    out: dict = {}
    unknown = []
    for name in SIGNALS:
        fn = probes.get(name)
        try:
            out[name] = bool(fn()) if fn else False
        except Exception as e:
            out[name] = False
            unknown.append(f"{name}: {type(e).__name__}")
    if unknown and not any(out.values()):
        return None
    if unknown:
        out["unknown"] = unknown
    return out


__all__ = ["PROBES", "SIGNALS", "detect"]
