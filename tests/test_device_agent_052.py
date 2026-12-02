"""Agent 0.5.2: the Windows service writes a log, like the macOS one.

launchd sends the macOS agent's output to /Library/Logs/Votal/agent.log; the
Windows Service Control Manager keeps none, so the Windows agent's state lines
and its Shield decision lines went nowhere."""
from __future__ import annotations

from pathlib import Path

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import installed

REPO = Path(__file__).resolve().parent.parent


def test_the_service_log_is_created_and_appended(tmp_path):
    log_dir = tmp_path / "logs"
    with installed.open_service_log(log_dir) as f:
        print("votal-device-agent: running, state ok", file=f)
    with installed.open_service_log(log_dir) as f:
        print("votal-device-agent: shield: chatgpt.com shield_ok block", file=f)
    lines = (log_dir / "agent.log").read_text().splitlines()
    assert lines == ["votal-device-agent: running, state ok",
                     "votal-device-agent: shield: chatgpt.com shield_ok block"]


def test_it_is_line_buffered(tmp_path):
    f = installed.open_service_log(tmp_path)
    print("one line", file=f)
    assert (tmp_path / "agent.log").read_text() == "one line\n"   # visible before close
    f.close()


def test_it_rolls_over_when_big(tmp_path, monkeypatch):
    monkeypatch.setattr(installed, "SERVICE_LOG_ROTATE_BYTES", 10)
    (tmp_path / "agent.log").write_text("x" * 50)
    with installed.open_service_log(tmp_path) as f:
        print("fresh", file=f)
    assert (tmp_path / "agent.log.1").read_text() == "x" * 50
    assert (tmp_path / "agent.log").read_text() == "fresh\n"


def test_the_windows_service_sends_its_output_there():
    # winservice imports pywin32 (Windows only), so check its source.
    src = (REPO / "packages/votal-device-agent/votal_device_agent/platform/winservice.py").read_text()
    run = src[src.index("def SvcDoRun"):]
    assert "open_service_log(os_paths(\"windows\").log_dir)" in run
    assert run.index("sys.stdout = sys.stderr") < run.index("run_installed(")


def test_the_windows_log_lives_in_the_agents_log_folder():
    p = installed.os_paths("windows")
    assert str(p.log_dir).replace("\\", "/").endswith("Votal/DeviceAgent/logs")
