"""machine_policies.py against the real Windows registry (CI: the
`hook script (windows)` job). It runs under HKCU in a throwaway key, so it
needs no administrator and touches no real policy. The module is loaded by
path: that job installs pytest only, and the agent package imports more."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows registry only")

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "packages" / "votal-device-agent" / "votal_device_agent" / "platform" / "machine_policies.py"
EXT = "gcbcablddjeicimnfipalnckffoiihnb"
URL = "https://storage.googleapis.com/votal-public/extension/update.xml"


def _module():
    name = "machine_policies_under_test"
    spec = importlib.util.spec_from_file_location(name, SRC)
    mod = importlib.util.module_from_spec(spec)
    # @dataclass looks its module up in sys.modules while the class is made.
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def reg():
    import winreg
    mp = _module()
    prefix = f"Software\\VotalTest\\{uuid.uuid4().hex}\\"
    r = mp.WinRegistry(hive=winreg.HKEY_CURRENT_USER, prefix=prefix)
    yield mp, r
    import subprocess
    subprocess.run(["reg", "delete", "HKCU\\" + prefix.rstrip("\\"), "/f"], capture_output=True)


def test_real_registry_round_trip(reg, tmp_path):
    mp, r = reg
    r.set(mp.INTERNET_MACHINE, "AutoConfigURL", mp.SZ, "http://corp/pac")
    r.set(mp.FORCELISTS[0], "1", mp.SZ, "abcdefghijklmnopabcdefghijklmnop;https://corp/u.xml")
    settings = {"IncludeProxy": "1", "IncludeFirefox": "1", "ExtensionIDs": [EXT],
                "ExtensionUpdateURL": URL}
    assert mp.apply(settings, tmp_path, r)["set"] == 10
    assert r.get(mp.INTERNET_MACHINE, "AutoConfigURL") == (mp.SZ, mp.PAC_URL)
    assert r.get(mp.INTERNET_POLICY, "ProxySettingsPerUser") == (mp.DWORD, 0)
    assert r.get(mp.FIREFOX, "Preferences") == (mp.MULTI_SZ, [mp.FIREFOX_PREFERENCES])
    assert r.values(mp.FORCELISTS[0])["2"] == (mp.SZ, f"{EXT};{URL}")
    assert all(ok for _, ok, _ in mp.status(settings, r))
    assert mp.apply(settings, tmp_path, r) == {"set": 0, "kept": 10, "removed": 0}
    mp.remove(tmp_path, r)
    assert r.get(mp.INTERNET_MACHINE, "AutoConfigURL") == (mp.SZ, "http://corp/pac")
    assert set(r.values(mp.FORCELISTS[0])) == {"1"}
    assert r.get(mp.FIREFOX, "Preferences") is None
