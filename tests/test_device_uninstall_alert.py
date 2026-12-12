"""NDML RFP AG-31: an agent that is uninstalled says so first (agent 0.9.3),
and Shield sends a device_agent_alert "uninstalled" at once, with no
silence timeout set."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from core.dlp import device_alerts as da
from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import installed


def hb(at, reason=None):
    s = {"at": at, "agent_started_at": at - 3600, "booted_at": at - 7200, "agent_version": "0.9.3"}
    if reason:
        s["last_stop"] = {"at": at, "reason": reason}
    return s


def test_an_uninstall_alerts_at_once_and_a_plain_stop_does_not():
    prev = hb(1000)
    seen = hb(1300, reason="uninstall")
    out = da.classify_heartbeat("d1", {"hostname": "lap-7", "fleet": "sales"}, prev, seen)
    assert [p["reason"] for p in out] == ["uninstalled"]
    assert out[0]["hostname"] == "lap-7" and seen["health"]["reason"] == "uninstalled"
    plain = hb(1300, reason="signal")
    assert da.classify_heartbeat("d1", {}, prev, plain) == []        # a shutdown or restart: decided on return
    assert da.classify_heartbeat("d1", {}, prev, hb(1300, reason="uninstall"), {"tamper": False}) == []


def test_a_reinstalled_agent_reports_returned():
    prev = hb(1300, reason="uninstall")
    prev["health"] = {"reason": "uninstalled", "since": 1300}
    seen = {**hb(9000), "capture": {"state": "ok"}}
    out = da.classify_heartbeat("d1", {}, prev, seen)
    assert [p["reason"] for p in out] == ["returned"] and seen["health"] is None


def test_uninstall_hooks_announce_before_anything_is_removed(tmp_path, monkeypatch):
    import dataclasses
    p = dataclasses.replace(installed.os_paths("macos"), state_dir=tmp_path / "state",
                            install_dir=tmp_path / "inst")
    order = []
    monkeypatch.setattr(installed.native_messaging, "uninstall", lambda **k: order.append("native"))
    monkeypatch.setattr(installed.terminal, "remove", lambda *a: order.append("terminal"), raising=False)
    monkeypatch.setattr(installed.credentials, "default_store",
                        lambda *a: type("S", (), {"clear": lambda self: order.append("key")})())
    installed.uninstall_hooks(os_name="macos", p=p, run=lambda *a, **k: None,
                              announce=lambda os_name, paths: order.append("announce"))
    assert order[0] == "announce" and "key" in order and order.index("announce") < order.index("key")
    order.clear()
    installed.uninstall_hooks(os_name="macos", p=p, run=lambda *a, **k: None,
                              announce=lambda *a: 1 / 0)        # a failure never stops the uninstall
    assert "key" in order


def test_announce_is_bounded_and_quiet(monkeypatch, tmp_path):
    hang = threading.Event()

    def slow_build(os_name, p):
        hang.wait(30)
        raise RuntimeError("never")
    monkeypatch.setattr(installed, "build_agent", slow_build)
    t0 = time.monotonic()
    assert installed.announce_uninstall("macos", None, timeout_s=0.2) is False
    assert time.monotonic() - t0 < 3.0
    hang.set()

    class _A:
        def send_stop(self, reason, timeout_s):
            assert reason == "uninstall"
            return True
    monkeypatch.setattr(installed, "build_agent", lambda os_name, p: (_A(), None))
    assert installed.announce_uninstall("macos", None) is True
    monkeypatch.setattr(installed, "build_agent", lambda os_name, p: (_ for _ in ()).throw(OSError("x")))
    assert installed.announce_uninstall("macos", None) is False


def test_the_macos_uninstaller_still_runs_uninstall_hooks_before_removing_files():
    sh = (Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent" / "packaging"
          / "macos" / "uninstall.sh").read_text()
    assert sh.index("uninstall-hooks") < sh.index('rm -rf "$BASE"')
