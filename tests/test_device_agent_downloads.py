"""Agent 0.9.4: files downloaded from AI sites are hashed, scanned by
Microsoft Defender on Windows and reported (docs/specs/ai-download-controls.md,
task 3; NDML RFP AG-26). The loopback route must not become a way to learn
about files outside the signed-in user's recent downloads."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from tests.test_device_agent import _req  # noqa: F401  (sets sys.path)
from votal_device_agent import downloads as dl
from votal_device_agent import model as vmodel
from votal_device_agent.local_api import LocalApi


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "Users" / "ana"
    (h / "Downloads").mkdir(parents=True)
    return h


def _file(home, name="fix.ps1", data=b"Write-Host hi\n"):
    p = home / "Downloads" / name
    p.write_bytes(data)
    return p


# ── the path guard ──────────────────────────────────────────────────────────

def test_a_recent_file_in_the_home_folder_is_accepted(home):
    p = _file(home)
    assert dl.check_path(str(p), home) == p.resolve()


@pytest.mark.parametrize("case,status", [
    ("outside", 403), ("symlink_escape", 403), ("old", 403), ("directory", 403),
    ("missing", 404), ("empty", 400), ("nul", 400), ("no_user", 403)])
def test_the_guard_refuses(home, tmp_path, case, status):
    other = tmp_path / "Users" / "bob" / "secret.txt"
    other.parent.mkdir(parents=True)
    other.write_text("not yours")
    raw, h = None, home
    if case == "outside":
        raw = str(other)
    elif case == "symlink_escape":
        link = home / "Downloads" / "innocent.txt"
        link.symlink_to(other)
        raw = str(link)
    elif case == "old":
        p = _file(home)
        os.utime(p, (time.time() - 3600, time.time() - 3600))
        raw = str(p)
    elif case == "directory":
        raw = str(home / "Downloads")
    elif case == "missing":
        raw = str(home / "Downloads" / "gone.exe")
    elif case == "empty":
        raw = ""
    elif case == "nul":
        raw = str(home) + "/a\x00b"
    elif case == "no_user":
        raw, h = str(_file(home)), None
    with pytest.raises(dl.Refused) as e:
        dl.check_path(raw, h)
    assert e.value.status == status


def test_a_dot_dot_path_is_judged_where_it_lands(home, tmp_path):
    (tmp_path / "Users" / "bob").mkdir(parents=True)
    (tmp_path / "Users" / "bob" / "x.txt").write_text("x")
    with pytest.raises(dl.Refused):
        dl.check_path(str(home / "Downloads" / ".." / ".." / "bob" / "x.txt"), home)


def test_the_hash_is_streamed_and_correct(home):
    data = os.urandom(3 * dl.CHUNK + 17)
    assert dl.sha256_file(_file(home, "big.bin", data)) == hashlib.sha256(data).hexdigest()


def test_console_user_is_read_and_root_is_no_one():
    class R:
        def __init__(self, out):
            self.stdout = out
    assert dl.console_user("macos", lambda *a, **k: R("ana\n")) == "ana"
    assert dl.console_user("macos", lambda *a, **k: R("root\n")) is None
    assert dl.console_user("windows", lambda *a, **k: R("CORP\\ana\r\n")) == "ana"
    assert dl.console_user("windows", lambda *a, **k: R("../../etc\n")) is None
    assert dl.console_user("linux", lambda *a, **k: R("ana")) is None


# ── Defender ────────────────────────────────────────────────────────────────

THREAT_OUT = """Scan starting...
Scan finished.
Scanning C:\\Users\\ana\\Downloads\\fix.ps1 found 1 threats.

<===========================LIST OF DETECTED THREATS==========================>
----------------------------- Threat information ------------------------------
Threat                  : Trojan:PowerShell/Example.A
Resources               : 1 total
"""


def test_the_defender_command_never_remediates(tmp_path):
    argv = dl.defender_argv(Path("C:/x/MpCmdRun.exe"), Path("C:/Users/ana/Downloads/a.exe"))
    assert argv[1:5] == ["-Scan", "-ScanType", "3", "-File"] and argv[-1] == "-DisableRemediation"


@pytest.mark.parametrize("code,out,expect", [
    (0, "Scan starting...\nScan finished.\nScanning x found no threats.", ("defender", "clean", "")),
    (2, THREAT_OUT, ("defender", "threat", "Trojan:PowerShell/Example.A")),
    (2, "CmdTool: Failed with hr = 0x800106BA. Check MpCmdRun.log", ("none", "not_run", "")),
    (5, "something else", ("defender", "error", "")),
])
def test_defender_output(code, out, expect):
    r = dl.parse_defender(code, out)
    assert (r["engine"], r["result"], r["threat"]) == expect


def test_defender_scan_paths():
    calls = []

    def run(argv, **k):
        calls.append((argv, k["timeout"]))
        return subprocess.CompletedProcess(argv, 0, "found no threats", "")
    exe = lambda: Path("C:/p/MpCmdRun.exe")  # noqa: E731
    assert dl.defender_scan(Path("C:/a.exe"), "windows", run, exe)["result"] == "clean"
    assert calls[0][1] == dl.SCAN_TIMEOUT_S
    assert dl.defender_scan(Path("/a"), "macos", run, exe) == {"engine": "none", "result": "not_run", "threat": ""}
    assert dl.defender_scan(Path("C:/a"), "windows", run, lambda: None)["engine"] == "none"

    def slow(argv, **k):
        raise subprocess.TimeoutExpired(argv, k["timeout"])
    assert dl.defender_scan(Path("C:/a"), "windows", slow, exe)["result"] == "timeout"


def test_defender_exe_prefers_the_newest_platform(tmp_path):
    plat = tmp_path / "PD" / "Microsoft" / "Windows Defender" / "Platform"
    for v in ("4.18.24080.9-0", "4.18.25010.11-0"):
        (plat / v).mkdir(parents=True)
        (plat / v / "MpCmdRun.exe").write_text("")
    got = dl.defender_exe({"ProgramData": str(tmp_path / "PD"), "ProgramFiles": str(tmp_path / "PF")})
    assert got.parent.name == "4.18.25010.11-0"
    assert dl.defender_exe({"ProgramData": str(tmp_path / "none"), "ProgramFiles": str(tmp_path / "PF")}) is None


# ── the worker ──────────────────────────────────────────────────────────────

def _inspector(home, scan=None, posted=None):
    posted = [] if posted is None else posted
    counts = []
    insp = dl.DownloadInspector(posted.append, "windows", home=lambda: home, start=False,
                                scan=scan or (lambda p: {"engine": "defender", "result": "clean", "threat": ""}),
                                count=counts.append)
    return insp, posted, counts


def test_accept_then_report_one_row_without_the_path(home):
    p = _file(home, data=b"Get-Date\n")
    insp, posted, counts = _inspector(home, scan=lambda path: {"engine": "defender", "result": "threat",
                                                               "threat": "Trojan:Test/Example"})
    status, ans = insp.accept({"path": str(p), "destination": "chatgpt.com", "file_name": "fix.ps1",
                               "kind": "script", "download_action": "warn", "script_verdict": "risky",
                               "user_choice": "keep", "unexpected": "dropped"})
    assert (status, ans) == (202, {"accepted": True})
    ctx = insp.handle(insp.jobs.get_nowait())
    assert posted == [ctx]
    assert ctx["sha256"] == hashlib.sha256(b"Get-Date\n").hexdigest() and ctx["size"] == 9
    assert ctx["edr"]["result"] == "threat" and ctx["reported_by"] == "device-agent"
    assert ctx["user_choice"] == "keep" and "unexpected" not in ctx
    assert str(home) not in json.dumps(ctx)
    assert "download_accepted" in counts and "download_edr_threat" in counts


def test_refusals_answer_at_once_and_queue_nothing(home, tmp_path):
    insp, posted, counts = _inspector(home)
    status, ans = insp.accept({"path": str(tmp_path / "elsewhere.txt")})
    assert status in (403, 404) and ans["accepted"] is False
    assert insp.jobs.empty() and counts == ["download_refused"]
    assert insp.accept("nope")[0] == 400


def test_a_full_queue_says_busy(home):
    insp, _, _ = _inspector(home)
    p = _file(home)
    for _ in range(dl.QUEUE_MAX):
        assert insp.accept({"path": str(p)})[0] == 202
    assert insp.accept({"path": str(p)}) == (429, {"accepted": False, "error": "busy"})


def test_a_file_removed_before_hashing_is_still_reported(home):
    p = _file(home)
    insp, posted, _ = _inspector(home)
    insp.accept({"path": str(p), "destination": "claude.ai"})
    p.unlink()
    ctx = insp.handle(insp.jobs.get_nowait())
    assert ctx["sha256"] == "" and ctx["edr"]["result"] == "not_run" and posted


def test_a_failed_report_does_not_stop_the_worker(home):
    def boom(ctx):
        raise OSError("down")
    counts = []
    insp = dl.DownloadInspector(boom, "macos", home=lambda: home, start=False, count=counts.append,
                                scan=lambda p: {"engine": "none", "result": "not_run", "threat": ""})
    insp.accept({"path": str(_file(home))})
    insp.handle(insp.jobs.get_nowait())
    assert "download_report_failed" in counts


def test_the_background_thread_reports(home):
    posted = []
    insp = dl.DownloadInspector(posted.append, "macos", home=lambda: home,
                                scan=lambda p: {"engine": "none", "result": "not_run", "threat": ""})
    insp.accept({"path": str(_file(home)), "destination": "chatgpt.com"})
    for _ in range(100):
        if posted:
            break
        time.sleep(0.02)
    assert posted and posted[0]["source"] == "ai_download"


# ── Shield and the loopback route ───────────────────────────────────────────

class _Shield:
    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, body, timeout_s):
        self.calls.append((url, headers, json.loads(body)))
        return 200, b'{"logged": true}'


def test_post_download_sends_the_record_with_the_device_key():
    http = _Shield()
    m = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                           device_id=lambda: "dev_1", http=http, clock=lambda: 1000.0)
    assert m.post_download({"destination": "chatgpt.com", "file_name": "a.exe", "sha256": "ab" * 32}) == 200
    url, headers, body = http.calls[0]
    assert url == "https://shield.test/guardrails/output"
    assert body["output"] == "" and body["context"]["source"] == "ai_download"
    assert headers["X-Shield-Source"] == "device-agent" and headers["X-Device-Id"] == "dev_1"
    with pytest.raises(vmodel.ModelUnavailable):
        vmodel.ShieldModel("https://shield.test", key=lambda: "", device_id=lambda: "",
                           http=http).post_download({})


class _LocalAgent:
    def __init__(self, insp):
        self.insp = insp

    def inspect_download(self, body):
        return self.insp.accept(body)


def test_the_loopback_route(home, tmp_path):
    insp, _, _ = _inspector(home)
    api = LocalApi(_LocalAgent(insp), secret="s" * 43, port=0)
    port = api.start()
    try:
        st, body = _req(port, "POST", "/v1/local/downloads/inspect",
                        {"path": str(_file(home)), "destination": "chatgpt.com"})
        assert (st, body) == (202, {"accepted": True})
        assert _req(port, "POST", "/v1/local/downloads/inspect", {"path": str(tmp_path)})[0] == 403
        assert _req(port, "POST", "/v1/local/downloads/inspect", {"path": "x"},
                    headers={"X-Votal-Local-Secret": "wrong"})[0] == 401
        assert _req(port, "POST", "/v1/local/downloads/inspect", {"path": "x"},
                    headers={"Origin": "https://evil.test"})[0] == 403
    finally:
        api.stop()


def test_version():
    from votal_device_agent._version import __version__
    assert tuple(map(int, __version__.split("."))) >= (0, 9, 4)       # downloads arrived in 0.9.4


def test_the_agent_builds_one_inspector_and_reports_through_shield(home, monkeypatch):
    from tests.test_device_agent import engine_for, make_policy
    from votal_device_agent.agent import Agent
    http = _Shield()
    a = Agent.__new__(Agent)
    a.shield = vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                                  device_id=lambda: "dev_1", http=http, clock=lambda: 1000.0)
    a.engine = engine_for(make_policy(), lambda *x: (200, b"{}"))
    monkeypatch.setattr(dl, "console_home", lambda os_name, run=None: home)
    monkeypatch.setattr(dl, "defender_scan", lambda p, os_name, run=None: {
        "engine": "none", "result": "not_run", "threat": ""})
    assert a.inspect_download({"path": str(_file(home)), "destination": "grok.com"}) == (202, {"accepted": True})
    first = a._downloads
    a.inspect_download({"path": "/nope"})
    assert a._downloads is first and a.engine.counters["download_refused"] == 1
    for _ in range(100):
        if http.calls:
            break
        time.sleep(0.02)
    assert http.calls and http.calls[0][2]["context"]["destination"] == "grok.com"
