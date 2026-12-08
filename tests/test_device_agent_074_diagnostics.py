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


# ── task 2: a failed connection to an AI site is logged ───────────────

class _Engine:
    policy: dict = {}

    def is_ai_host(self, host):
        return host in ("chatgpt.com", "claude.ai")

    def is_blocked_host(self, host):
        return False


def _addon():
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    now = [1000.0]
    return proxy.DeviceProxyAddon(_Engine(), clock=lambda: now[0]), now


def _failed(host, error="[WinError 121] The semaphore timeout period has expired", *,
            sni=None, peer=None, took=21.0):
    import time as _time
    server = types.SimpleNamespace(address=(host, 443), sni=sni, peername=peer, error=error,
                                   timestamp_start=_time.time() - took)
    return types.SimpleNamespace(server=server, client=None)


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_a_failed_connection_is_logged_with_host_ip_time_and_error(capsys):
    a, _ = _addon()
    _run(a.server_connect_error(_failed("chatgpt.com", peer=("104.18.32.47", 443))))
    line = capsys.readouterr().out.strip()
    assert line.startswith("votal-device-agent: upstream connect failed: chatgpt.com:443 "
                           "(104.18.32.47) after 21.")
    assert line.endswith("s: [WinError 121] The semaphore timeout period has expired")


def test_without_a_peer_the_line_names_the_resolved_addresses(capsys, monkeypatch):
    a, _ = _addon()
    import asyncio
    import socket

    async def fake(self, host, port, **kw):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::6812:2030", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.18.32.47", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.18.32.47", port))]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fake)
    _run(a.server_connect_error(_failed("chatgpt.com")))
    assert "(2606:4700::6812:2030, 104.18.32.47) after" in capsys.readouterr().out


def test_an_unresolvable_host_says_so(capsys, monkeypatch):
    a, _ = _addon()
    import asyncio
    import socket

    async def fail(self, *a, **k):
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fail)
    _run(a.server_connect_error(_failed("chatgpt.com", error="[Errno 11001] getaddrinfo failed")))
    assert "chatgpt.com:443 (unresolved)" in capsys.readouterr().out


def test_one_line_per_host_per_minute_then_the_count(capsys):
    a, now = _addon()
    peer = ("104.18.32.47", 443)
    for _ in range(4):
        _run(a.server_connect_error(_failed("chatgpt.com", peer=peer)))
    _run(a.server_connect_error(_failed("claude.ai", peer=("160.79.104.10", 443))))
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2 and "chatgpt.com" in lines[0] and "claude.ai" in lines[1]
    now[0] += 61
    _run(a.server_connect_error(_failed("chatgpt.com", peer=peer)))
    line = capsys.readouterr().out.strip()
    assert "; 3 more since " in line
    now[0] += 61
    _run(a.server_connect_error(_failed("chatgpt.com", peer=peer)))
    assert "more since" not in capsys.readouterr().out


def test_only_ai_hosts_are_logged_and_sni_names_the_host(capsys):
    a, _ = _addon()
    _run(a.server_connect_error(_failed("example.com", peer=("1.2.3.4", 443))))
    _run(a.server_connect_error(_failed("", peer=("1.2.3.4", 443))))
    assert capsys.readouterr().out == ""
    _run(a.server_connect_error(_failed("104.18.32.47", sni="chatgpt.com", peer=("104.18.32.47", 443))))
    assert "upstream connect failed: chatgpt.com:443" in capsys.readouterr().out


def test_the_host_table_is_bounded():
    a, _ = _addon()
    from votal_device_agent import proxy
    for i in range(proxy.CONNECT_FAIL_HOSTS + 10):
        a._connect_failure_line(f"h{i}.chatgpt.com", 1000.0)
    assert len(a._connect_failures) == proxy.CONNECT_FAIL_HOSTS
    assert "h0.chatgpt.com" not in a._connect_failures


def test_the_addon_answers_mitmproxys_hook_name():
    pytest.importorskip("mitmproxy")
    from mitmproxy.proxy import server_hooks
    from votal_device_agent import proxy
    assert hasattr(proxy.DeviceProxyAddon, server_hooks.ServerConnectErrorHook.name)


# ── task 3: Happy Eyeballs for the agent's upstream connections ───────

DEAD = "192.0.2.1"        # TEST-NET-1: never answers (or is unreachable at once)


async def _connect_with_a_dead_address_first(open_connection, monkeypatch):
    import asyncio
    import socket
    import time as _time

    async def handle(reader, writer):
        writer.write(b"hello")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def resolve(self, host, p, **kw):
        assert host == "chatgpt.test"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (DEAD, p)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", resolve)
    t0 = _time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(open_connection("chatgpt.test", port), 10)
        data = await reader.read(5)
        writer.close()
    finally:
        server.close()
    return data, _time.monotonic() - t0


def test_a_dead_first_address_costs_a_quarter_second_not_the_timeout(monkeypatch):
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    data, took = _run(_connect_with_a_dead_address_first(
        proxy._AsyncioWithHappyEyeballs().open_connection, monkeypatch))
    assert data == b"hello" and took < 2.0


def test_the_shim_is_installed_into_mitmproxys_server_module(monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from mitmproxy.proxy import server as mitm_server
    from votal_device_agent import proxy
    monkeypatch.setattr(mitm_server, "asyncio", asyncio)      # restored after the test
    assert proxy.install_happy_eyeballs() is True
    assert isinstance(mitm_server.asyncio, proxy._AsyncioWithHappyEyeballs)
    assert proxy.install_happy_eyeballs() is True             # idempotent
    # everything else is asyncio's own
    assert mitm_server.asyncio.CancelledError is asyncio.CancelledError
    assert mitm_server.asyncio.create_task is asyncio.create_task


def test_mitmproxy_still_connects_through_its_modules_asyncio():
    """Guard: the shim works only while mitmproxy's server module calls
    asyncio.open_connection. A mitmproxy upgrade that changes it fails here."""
    pytest.importorskip("mitmproxy")
    import inspect
    from mitmproxy.proxy import server as mitm_server
    src = inspect.getsource(mitm_server)
    assert "await asyncio.open_connection(" in src
    assert "import asyncio" in src


def test_a_changed_mitmproxy_turns_it_off_with_one_line(monkeypatch, capsys):
    pytest.importorskip("mitmproxy")
    from mitmproxy.proxy import server as mitm_server
    from votal_device_agent import proxy
    monkeypatch.setattr(mitm_server, "asyncio", types.SimpleNamespace())
    monkeypatch.setattr(proxy, "_happy_eyeballs_noted", False)
    assert proxy.install_happy_eyeballs() is False
    assert proxy.install_happy_eyeballs() is False
    assert capsys.readouterr().out.count("Happy Eyeballs off") == 1


def test_the_real_proxy_installs_it_when_it_starts(tmp_path, monkeypatch):
    pytest.importorskip("mitmproxy")
    import asyncio
    from mitmproxy.proxy import server as mitm_server
    from votal_device_agent.proxy import LocalProxy, _AsyncioWithHappyEyeballs
    monkeypatch.setattr(mitm_server, "asyncio", asyncio)
    from tests.test_device_agent_proxy_restart import _Engine as RestartEngine, _free_port
    p = LocalProxy(RestartEngine(), port=_free_port(), confdir=tmp_path)
    try:
        p.start()
        assert isinstance(mitm_server.asyncio, _AsyncioWithHappyEyeballs)
    finally:
        p.stop()


# ── task 4: terminal coverage with few OS roots ───────────────────────

def _term_paths(tmp_path):
    from tests.test_device_terminal import _paths
    return _paths(tmp_path)


def _roots_run(n, code=0):
    from tests.test_device_terminal import _run_roots
    return _run_roots(n, code)


def _certifi_blocks(n=3):
    return [f"-----BEGIN CERTIFICATE-----\nMIIBcertifi{i:03d}A\n-----END CERTIFICATE-----\n".encode()
            for i in range(n)]


def test_49_os_roots_plus_the_bundled_roots_make_a_bundle(tmp_path, monkeypatch):
    from votal_device_agent import terminal
    from tests.test_device_terminal import CA_PEM, _pem
    monkeypatch.setattr(terminal, "bundled_roots", lambda: _certifi_blocks())
    out = terminal.write_trust(_term_paths(tmp_path), "windows", _roots_run(49))
    assert out["reason"] == "" and out["roots"] == 49 and out["bundle"]
    bundle = open(out["bundle"], "rb").read()
    assert bundle.startswith(_pem(0)) and bundle.endswith(CA_PEM)      # OS first, the CA last
    assert all(b in bundle for b in _certifi_blocks())
    assert bundle.count(b"BEGIN CERTIFICATE") == 49 + 3 + 1
    env = terminal.variables(47824, out)
    assert all(env[k] == out["bundle"] for k in terminal.REPLACING)


def test_a_failed_export_still_gets_the_bundled_roots(tmp_path, monkeypatch):
    from votal_device_agent import terminal
    monkeypatch.setattr(terminal, "bundled_roots", lambda: _certifi_blocks())
    out = terminal.write_trust(_term_paths(tmp_path), "windows", _roots_run(200, code=1))
    assert out["roots"] == 0 and out["bundle"]
    assert open(out["bundle"], "rb").read().count(b"BEGIN CERTIFICATE") == 3 + 1


def test_no_bundled_roots_and_an_empty_export_set_nothing(tmp_path, monkeypatch):
    from votal_device_agent import terminal
    monkeypatch.setattr(terminal, "bundled_roots", lambda: [])
    out = terminal.write_trust(_term_paths(tmp_path), "windows", _roots_run(0))
    assert out["bundle"] is None and "no bundled roots" in out["reason"]
    assert not set(terminal.REPLACING) & set(terminal.variables(47824, out))


def test_a_root_in_both_sets_is_written_once(tmp_path, monkeypatch):
    from votal_device_agent import terminal
    from tests.test_device_terminal import _pem
    monkeypatch.setattr(terminal, "bundled_roots", lambda: [_pem(1), *_certifi_blocks(1)])
    out = terminal.write_trust(_term_paths(tmp_path), "macos", _roots_run(5))
    assert open(out["bundle"], "rb").read().count(_pem(1)) == 1


def test_the_real_bundled_roots_are_certifis():
    pytest.importorskip("certifi")
    from votal_device_agent import terminal
    assert len(terminal.bundled_roots()) > 100
