"""Device agent 0.18.2: a Windows agent that crashes never takes the laptop's
tools with it.
Spec: docs/specs/device-agent-windows-crash-resilience.md

The incident (2026-12-24): a torn line in the audit log made the first sync at
service start raise, the service stopped, and the machine proxy variables it had
set sent git and coding agents to a port nothing listened on.
"""
import importlib
import json
import socket
import sys
import threading
import types
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from tests.test_device_terminal import ROOT, FakeWin, _paths, _run_roots
from votal_device_agent import installed, logstamp, terminal
from votal_device_agent import sync as vsync
from votal_device_agent.audit import AuditLog
from votal_device_agent.platform import managed

BASE = {"ShieldURL": "https://s.example", "TenantID": "t", "Fleet": "f", "PinnedPublicKey": "a" * 64}
WXS = ROOT / "packages" / "votal-device-agent" / "packaging" / "windows" / "votal-device-agent.wxs"


def _listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    return s, s.getsockname()[1]


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ── 1. the first sync never stops the service ────────────────────────


class FakeAgent:
    def __init__(self, tmp_path, error=None, proxy_port=None):
        self.cfg = SimpleNamespace(state_dir=str(tmp_path), vdi_pool="", vdi_persistent=False,
                                   proxy_port=47824)
        self.creds = None
        self.error = error
        self.proxy_port = proxy_port
        self.calls = []

    def sync_once(self):
        self.calls.append("sync_once")
        if self.error:
            raise self.error
        return {}

    def start(self):
        self.calls.append("start")
        return 51234

    def state(self):
        return "ok"

    def stop(self):
        self.calls.append("stop")


def _service(monkeypatch, tmp_path, agent, coverage=False):
    monkeypatch.setattr(installed, "os_paths", lambda os_name=None: _paths(tmp_path))
    monkeypatch.setattr(installed, "wait_for_settings", lambda *a, **k: True)
    monkeypatch.setattr(installed, "remove_local_model", lambda *a, **k: [])
    monkeypatch.setattr(installed, "build_agent", lambda os_name, p: (agent, None))
    monkeypatch.setattr(installed, "_terminal_coverage", lambda *a, **k: coverage)


@pytest.mark.parametrize("error", [ValueError("bundle"),
                                   json.JSONDecodeError("Extra data", '13158f{"x":1}', 5),
                                   OSError("disk")])
def test_a_failing_first_sync_is_logged_and_the_service_runs(tmp_path, monkeypatch, capsys, error):
    agent = FakeAgent(tmp_path, error=error)
    _service(monkeypatch, tmp_path, agent)
    stop = threading.Event()
    stop.set()
    assert installed.run_installed("macos", stop=stop) == 0
    assert agent.calls == ["sync_once", "start", "stop"]
    out = capsys.readouterr().out
    assert f"first sync failed: {type(error).__name__}" in out and "continuing" in out


def test_a_stop_request_during_the_first_sync_is_not_swallowed(tmp_path, monkeypatch):
    agent = FakeAgent(tmp_path, error=KeyboardInterrupt())
    _service(monkeypatch, tmp_path, agent)
    with pytest.raises(KeyboardInterrupt):
        installed.run_installed("macos", stop=threading.Event())
    assert "start" not in agent.calls


def test_a_long_error_message_is_trimmed(tmp_path, monkeypatch, capsys):
    agent = FakeAgent(tmp_path, error=ValueError("x" * 5000))
    _service(monkeypatch, tmp_path, agent)
    stop = threading.Event()
    stop.set()
    installed.run_installed("macos", stop=stop)
    line = [ln for ln in capsys.readouterr().out.splitlines() if "first sync failed" in ln][0]
    assert len(line) < 400


# The fragments from the laptop's pending.jsonl, as they were on disk (CRLF).
TORN = [b'13158f4f983da3df4053b85d","probabilities":{},"prompt_len":21,"verdict":"redact"}\r\n',
        b':"allow"}\r\n', b'613,"source":"proxy","trust":"verified","verdict":"allow"}\r\n',
        b'low"}\r\n', b'ow"}\r\n']


def test_the_incidents_torn_lines_do_not_stop_the_audit_upload(tmp_path):
    log = AuditLog(tmp_path, device_id="dev_x")
    for i in range(3):
        log.chain.append({"at": 1.0 + i, "device_id": "dev_x", "verdict": "allow"})
    with open(log.chain.records_path, "ab") as f:
        for t in TORN:
            f.write(t)
    log.chain.append({"at": 9.0, "device_id": "dev_x", "verdict": "block"})
    sent = []

    def http(method, url, headers, body):
        sent.extend(e["detail"].get("seq") for e in json.loads(body)["events"])
        return 202, {}, b""
    cfg = vsync.AgentConfig(shield_url="https://s.invalid", tenant_id="t", fleet="f",
                            pinned_public_key="00" * 32, state_dir=str(tmp_path))
    creds = vsync.Credentials("dev_x", "vdk_" + "x" * 43, "t", "f")
    assert vsync.push_audit(cfg, creds, log, http=http) == 4      # the readable records
    assert sent == [1, 2, 3, 4]


# ── 2. terminal coverage follows the live proxy (Windows) ─────────────


def test_port_answers():
    s, port = _listener()
    try:
        assert terminal.port_answers(port) is True
    finally:
        s.close()
    assert terminal.port_answers(_closed_port(), timeout=0.5) is False
    for junk in (0, -1, 70000, None, "x"):
        assert terminal.port_answers(junk, timeout=0.2) is False             # never raises


def _spy(monkeypatch):
    calls = []
    monkeypatch.setattr(terminal, "apply", lambda p_, os_, port, run=None: calls.append(("apply", port))
                        or {"trust": {"reason": ""}})
    monkeypatch.setattr(terminal, "remove", lambda p_, os_: calls.append(("remove",)) or {})
    monkeypatch.setattr(managed, "read", lambda os_name: {**BASE, "TerminalCoverage": True})
    return calls


def test_a_proxy_that_never_started_gets_no_variables(tmp_path, monkeypatch, capsys):
    calls = _spy(monkeypatch)
    agent = FakeAgent(tmp_path, proxy_port=None)                    # cfg.proxy_port is 47824
    state = {}
    assert installed._terminal_coverage("windows", _paths(tmp_path), agent, state=state) is True
    assert calls == [("remove",)] and state["applied"] == 0
    assert "held back: the proxy is not listening" in capsys.readouterr().out


def test_a_proxy_port_that_does_not_answer_gets_no_variables(tmp_path, monkeypatch):
    calls = _spy(monkeypatch)
    agent = FakeAgent(tmp_path, proxy_port=_closed_port())
    installed._terminal_coverage("windows", _paths(tmp_path), agent)
    assert calls == [("remove",)]


def test_a_listening_proxy_gets_its_variables(tmp_path, monkeypatch):
    calls = _spy(monkeypatch)
    s, port = _listener()
    try:
        state = {}
        installed._terminal_coverage("windows", _paths(tmp_path), FakeAgent(tmp_path, proxy_port=port),
                                     state=state)
    finally:
        s.close()
    assert calls == [("apply", port)] and state["applied"] == port


def test_macos_keeps_its_own_probe(tmp_path, monkeypatch):
    # The shell block probes the port itself: unchanged, still falls back to the configured port.
    calls = _spy(monkeypatch)
    installed._terminal_coverage("macos", _paths(tmp_path), FakeAgent(tmp_path, proxy_port=None))
    assert calls == [("apply", 47824)]


def test_the_recheck_follows_the_proxy_and_writes_only_on_a_change(tmp_path, monkeypatch, capsys):
    p = _paths(tmp_path)
    win = FakeWin({"PATH": "x", "CURL_CA_BUNDLE": "C:\\corp\\bundle.pem"})
    monkeypatch.setattr(terminal, "WinEnv", lambda: win)
    run = _run_roots(100)
    s, port = _listener()
    agent = FakeAgent(tmp_path, proxy_port=port)
    try:
        applied = installed._recheck_terminal(p, agent, None, run=run)
        assert applied == port and win.env["HTTPS_PROXY"] == f"http://127.0.0.1:{port}"
        exports, broadcasts = len(run.calls), win.broadcasts
        applied = installed._recheck_terminal(p, agent, applied, run=run)    # still up: nothing
        assert applied == port and len(run.calls) == exports and win.broadcasts == broadcasts
    finally:
        s.close()
    applied = installed._recheck_terminal(p, agent, applied, run=run)        # proxy gone
    assert applied == 0 and "HTTPS_PROXY" not in win.env and "NODE_USE_ENV_PROXY" not in win.env
    assert win.env["CURL_CA_BUNDLE"] == "C:\\corp\\bundle.pem"               # never ours
    broadcasts = win.broadcasts
    assert installed._recheck_terminal(p, agent, applied, run=run) == 0      # still down: nothing
    assert win.broadcasts == broadcasts
    s, port2 = _listener()                                                   # back, on a new port
    agent.proxy_port = port2
    try:
        assert installed._recheck_terminal(p, agent, applied, run=run) == port2
    finally:
        s.close()
    assert win.env["HTTPS_PROXY"] == f"http://127.0.0.1:{port2}"
    assert "answers again" in capsys.readouterr().out


def test_an_admins_proxy_is_never_removed(tmp_path, monkeypatch):
    p = _paths(tmp_path)
    win = FakeWin({"HTTPS_PROXY": "http://corp-proxy:8080"})
    monkeypatch.setattr(terminal, "WinEnv", lambda: win)
    agent = FakeAgent(tmp_path, proxy_port=_closed_port())
    assert installed._recheck_terminal(p, agent, None, run=_run_roots(100)) == 0
    assert win.env["HTTPS_PROXY"] == "http://corp-proxy:8080"


def test_a_recheck_that_fails_keeps_the_last_state(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise OSError("registry")
    monkeypatch.setattr(terminal, "remove", boom)
    agent = FakeAgent(tmp_path, proxy_port=None)
    assert installed._recheck_terminal(_paths(tmp_path), agent, 47824) == 47824
    assert "terminal coverage check failed" in capsys.readouterr().out


def test_windows_broadcasts_only_when_a_value_changed(tmp_path):
    p = _paths(tmp_path)
    win = FakeWin()
    terminal.apply(p, "windows", 47824, run=_run_roots(100), win=win)
    assert win.broadcasts == 1
    terminal.apply(p, "windows", 47824, run=_run_roots(100), win=win)
    assert win.broadcasts == 1
    terminal.apply(p, "windows", 47825, run=_run_roots(100), win=win)
    assert win.broadcasts == 2


def test_the_windows_service_rechecks_until_stopped_then_removes(tmp_path, monkeypatch):
    agent = FakeAgent(tmp_path)
    _service(monkeypatch, tmp_path, agent)
    stop = threading.Event()

    def coverage(os_name, p, agent_, run=None, state=None):
        state["applied"] = 47824
        return True
    seen, removed = [], []

    def recheck(p, agent_, applied, run=None):
        seen.append(applied)
        if len(seen) == 2:
            stop.set()
        return applied
    monkeypatch.setattr(installed, "_terminal_coverage", coverage)
    monkeypatch.setattr(installed, "_recheck_terminal", recheck)
    monkeypatch.setattr(installed, "TERMINAL_RECHECK_S", 0.01)
    monkeypatch.setattr(terminal, "remove", lambda p_, os_: removed.append(os_) or {})
    assert installed.run_installed("windows", stop=stop) == 0
    assert seen == [47824, 47824] and removed == ["windows"] and agent.calls[-1] == "stop"


# ── 3. a crashing service removes its variables ───────────────────────


@pytest.fixture
def winservice(monkeypatch):
    """The service module with pywin32 faked (it only exists on Windows)."""
    class Framework:
        def __init__(self, args):
            pass

        def ReportServiceStatus(self, status):
            pass
    fakes = {"servicemanager": types.ModuleType("servicemanager"),
             "win32event": types.ModuleType("win32event"),
             "win32service": types.ModuleType("win32service"),
             "win32serviceutil": types.ModuleType("win32serviceutil")}
    fakes["win32event"].CreateEvent = lambda *a: None
    fakes["win32service"].SERVICE_RUNNING = 4
    fakes["win32service"].SERVICE_STOP_PENDING = 3
    fakes["win32serviceutil"].ServiceFramework = Framework
    for name, mod in fakes.items():
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.delitem(sys.modules, "votal_device_agent.platform.winservice", raising=False)
    mod = importlib.import_module("votal_device_agent.platform.winservice")
    yield mod
    sys.modules.pop("votal_device_agent.platform.winservice", None)


def _crash(monkeypatch, tmp_path, error):
    def boom(os_name=None, stop=None):
        raise error
    monkeypatch.setattr(installed, "run_installed", boom)
    monkeypatch.setattr(installed, "open_service_log", lambda d: (_ for _ in ()).throw(OSError("no log")))
    paths = _paths(tmp_path)
    monkeypatch.setattr(installed, "os_paths", lambda os_name=None: paths)
    crashes = []
    monkeypatch.setattr(logstamp, "log_crash", lambda e: crashes.append(e))
    crashes_paths = SimpleNamespace(crashes=crashes, paths=paths)
    return crashes_paths


def test_a_crashing_service_removes_its_variables(winservice, monkeypatch, tmp_path):
    err = json.JSONDecodeError("Extra data", "13158{}", 5)
    c = _crash(monkeypatch, tmp_path, err)
    removed = []
    monkeypatch.setattr(terminal, "remove", lambda p_, os_: removed.append((str(p_.state_dir), os_)) or {})
    svc = winservice.VotalDeviceAgentService(["VotalDeviceAgent"])
    with pytest.raises(json.JSONDecodeError):
        svc.SvcDoRun()
    assert c.crashes == [err] and removed == [(str(c.paths.state_dir), "windows")]


def test_a_failing_cleanup_does_not_hide_the_crash(winservice, monkeypatch, tmp_path):
    err = RuntimeError("the real problem")
    c = _crash(monkeypatch, tmp_path, err)

    def boom(*a, **k):
        raise OSError("registry locked")
    monkeypatch.setattr(terminal, "remove", boom)
    svc = winservice.VotalDeviceAgentService(["VotalDeviceAgent"])
    with pytest.raises(RuntimeError, match="the real problem"):
        svc.SvcDoRun()
    assert c.crashes == [err]


# ── 4. Windows restarts a service that failed ─────────────────────────


def test_the_msi_restarts_a_failed_service():
    ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
    root = ET.parse(WXS).getroot()
    assert root.find(".//w:ServiceInstall[@Id='AgentSvc']", ns).get("Name") == "VotalDeviceAgent"
    cas = {c.get("Id"): c for c in root.iter("{%s}CustomAction" % ns["w"])}
    rec, flag = cas["ServiceRecovery"], cas["ServiceRecoveryFlag"]
    for ca in (rec, flag):
        # Deferred and as SYSTEM: sc.exe needs rights to change a service.
        assert ca.get("Execute") == "deferred" and ca.get("Impersonate") == "no"
        assert ca.get("ExeCommand").startswith('"[System64Folder]sc.exe" ')
    assert rec.get("ExeCommand").endswith(
        "failure VotalDeviceAgent reset= 86400 actions= restart/5000/restart/30000/restart/60000")
    # An exception in SvcDoRun is a stop with an error (Event 7024), not a crash.
    assert flag.get("ExeCommand").endswith("failureflag VotalDeviceAgent 1")
    seq = {c.get("Action"): c for c in root.find(".//w:InstallExecuteSequence", ns)}
    assert seq["ServiceRecovery"].get("After") == "InstallServices"
    assert seq["ServiceRecoveryFlag"].get("After") == "ServiceRecovery"
    assert seq["ServiceRecovery"].get("Condition") == "NOT REMOVE"
