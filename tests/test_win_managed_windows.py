"""win_managed.py against the real Windows APIs (CI: the `hook script
(windows)` job, a GitHub-hosted runner). Loaded by path: that job installs
pytest only. Whatever the runner's join state, every probe must answer
without raising, so a real PC gets a verdict and not the 'unknown' fallback."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows APIs only")

SRC = (Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"
       / "votal_device_agent" / "platform" / "win_managed.py")


def _module():
    spec = importlib.util.spec_from_file_location("win_managed_under_test", SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_probe_answers_on_a_real_pc():
    wm = _module()
    for name, fn in wm.PROBES.items():
        if name == "mdm":
            # mdmregistration.dll can be absent on a Server runner; a PC
            # without it gets None from detect() and forces, as before.
            try:
                assert isinstance(fn(), bool)
            except OSError as e:
                print("mdm probe unavailable here:", e)
            continue
        assert isinstance(fn(), bool), name
    got = wm.detect()
    print("runner join state:", got)
    # A verdict, not None: None would force the extension on every PC and the
    # feature would do nothing (what S_FALSE read as an error did).
    assert got is not None
