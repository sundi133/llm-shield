"""The Windows service host. The Service Control Manager expects a service to
report that it started and to answer stop requests; a plain executable is
killed after 30 seconds. pywin32 provides that protocol (Windows only)."""

from __future__ import annotations

import threading

import servicemanager  # type: ignore
import win32event  # type: ignore
import win32service  # type: ignore
import win32serviceutil  # type: ignore

NAME = "VotalDeviceAgent"


class VotalDeviceAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = NAME
    _svc_display_name_ = "Votal Device Agent"
    _svc_description_ = "Checks prompts to AI tools on this computer against your company's policy."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = threading.Event()
        self.wait_handle = win32event.CreateEvent(None, 0, 0, None)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_event.set()
        win32event.SetEvent(self.wait_handle)

    def SvcDoRun(self):
        import sys
        from votal_device_agent import logstamp
        from votal_device_agent.installed import open_service_log, os_paths, run_installed
        # The SCM keeps no output: send it to logs\agent.log, as launchd does on macOS.
        try:
            sys.stdout = sys.stderr = logstamp.Timestamped(
                open_service_log(os_paths("windows").log_dir))
        except OSError:
            pass                            # no log is better than no service
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        try:
            run_installed("windows", stop=self.stop_event)
        except BaseException as e:
            # First the variables, so nothing slow (a full disk under the log)
            # keeps new processes pointed at a proxy that is gone.
            release_terminals()
            # pywin32 reports it only to the Application event log (Event 7024,
            # 0x20000001): put it in agent.log too (device-agent-074-diagnostics).
            logstamp.log_crash(e)
            raise


def release_terminals() -> None:
    """The service is ending abnormally: remove the machine proxy variables it
    set, so new terminals and coding agents go direct instead of to a proxy
    that is gone (docs/specs/device-agent-windows-crash-resilience.md). Only
    values still holding what the agent wrote are removed. Never raises."""
    try:
        from votal_device_agent import terminal
        from votal_device_agent.installed import os_paths
        terminal.remove(os_paths("windows"), "windows")
    except Exception:
        pass


def dispatch() -> int:
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(VotalDeviceAgentService)
    servicemanager.StartServiceCtrlDispatcher()
    return 0
