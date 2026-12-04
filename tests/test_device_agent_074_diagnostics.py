"""Agent 0.7.4: a log that explains outages (docs/specs/device-agent-074-diagnostics.md).

Found at a customer site (Windows, FortiGate + Forcepoint DLP, agent 0.7.3):
a 502 "[WinError 121] The semaphore timeout period has expired" for 30
minutes, and Event 7024 crashes, with an agent.log that had no timestamps, no
line for a failed upstream connection and no traceback.
"""
from __future__ import annotations

import io
import importlib
import sys
import types

import pytest

from tests.test_device_capture_check import _agent  # noqa: F401  (sets sys.path)
from votal_device_agent import logstamp  # noqa: E402


# ── task 1: timestamps, and the crash in agent.log ────────────────────

def _ts(buf):
    return logstamp.Timestamped(buf, clock=lambda: "T")


def test_every_line_gets_one_timestamp():
    buf = io.StringIO()
    out = _ts(buf)
    out.write("one\ntwo\n")
    out.write("par")
    out.write("tial\n")
    out.write("")
    print("printed", file=out, flush=True)
    assert buf.getvalue() == "T one\nT two\nT partial\nT printed\n"


def test_the_wrapper_passes_everything_else_through():
    buf = io.StringIO()
    out = _ts(buf)
    out.flush()
    assert out.getvalue() == ""             # a StringIO method, delegated
    assert out.wrapped is buf
    out.writelines(["a\n", "b\n"])
    assert buf.getvalue() == "T a\nT b\n"


def test_the_real_clock_is_local_time_with_an_offset():
    stamp = logstamp._now()
    assert len(stamp) == 25 and stamp[10] == "T" and stamp[19] in "+-"


def test_install_wraps_stdout_and_stderr_once(monkeypatch):
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    logstamp.install()
    first = sys.stdout
    logstamp.install()
    assert isinstance(sys.stdout, logstamp.Timestamped) and sys.stdout is first
    assert isinstance(sys.stderr, logstamp.Timestamped)
    assert not isinstance(sys.stdout.wrapped, logstamp.Timestamped)


def test_log_crash_writes_the_traceback(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(sys, "stderr", _ts(buf))
    try:
        raise OSError(10048, "address already in use")
    except OSError as e:
        logstamp.log_crash(e)
    text = buf.getvalue()
    assert text.startswith("T votal-device-agent: service crashed: OSError(10048")
    assert "Traceback (most recent call last)" in text and "address already in use" in text


def _fake_pywin32(monkeypatch):
    class Framework:
        def __init__(self, args):
            self.reported = []

        def ReportServiceStatus(self, status):
            self.reported.append(status)

    mods = {
        "servicemanager": types.SimpleNamespace(),
        "win32event": types.SimpleNamespace(CreateEvent=lambda *a: object(), SetEvent=lambda h: None),
        "win32service": types.SimpleNamespace(SERVICE_RUNNING=4, SERVICE_STOP_PENDING=3),
        "win32serviceutil": types.SimpleNamespace(ServiceFramework=Framework),
    }
    for name, mod in mods.items():
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.delitem(sys.modules, "votal_device_agent.platform.winservice", raising=False)
    return importlib.import_module("votal_device_agent.platform.winservice")


def test_the_windows_service_logs_a_crash_with_timestamps_and_reraises(monkeypatch, tmp_path):
    winservice = _fake_pywin32(monkeypatch)
    from votal_device_agent import installed
    log = io.StringIO()
    monkeypatch.setattr(installed, "open_service_log", lambda d: log)

    def boom(os_name, stop):
        print("votal-device-agent: starting", flush=True)
        raise RuntimeError("the loopback port is taken")

    monkeypatch.setattr(installed, "run_installed", boom)
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    svc = winservice.VotalDeviceAgentService(["VotalDeviceAgent"])
    with pytest.raises(RuntimeError):
        svc.SvcDoRun()
    lines = log.getvalue().splitlines()
    assert lines[0].endswith(" votal-device-agent: starting") and lines[0][10] == "T"
    assert "service crashed: RuntimeError('the loopback port is taken')" in lines[1]
    assert any("Traceback" in line for line in lines)


def test_the_mac_service_entry_timestamps_and_logs_a_crash(monkeypatch):
    from votal_device_agent import __main__ as entry, installed
    from votal_device_agent import platform as vplatform
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", out)
    monkeypatch.setattr(vplatform, "system", lambda: "macos")

    def boom():
        raise ValueError("bad settings")

    monkeypatch.setattr(installed, "run_installed", boom)
    with pytest.raises(ValueError):
        entry.main(["service"])
    text = out.getvalue()
    assert "votal-device-agent: service crashed: ValueError('bad settings')" in text
    assert text[10] == "T"
