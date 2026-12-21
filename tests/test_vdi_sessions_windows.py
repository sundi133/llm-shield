"""platform/sessions.py against the real Windows APIs (CI: the `hook script
(windows)` job). Loaded by path: that job installs pytest only. The test's
own socket must be found in the TCP table, owned by this process, in this
process's session; that is the whole multi-session lookup minus WTS names."""

from __future__ import annotations

import importlib.util
import os
import socket
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows APIs only")

SRC = (Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"
       / "votal_device_agent" / "platform" / "sessions.py")


def _module():
    spec = importlib.util.spec_from_file_location("sessions_under_test", SRC)
    mod = importlib.util.module_from_spec(spec)
    # @dataclass with postponed annotations looks its module up in sys.modules.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("family,host", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_a_local_connection_is_found_with_its_pid_and_session(family, host):
    ss = _module()
    try:
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.bind((host, 0))
    except OSError:
        pytest.skip(f"no {host} on this runner")
    srv.listen(1)
    cli = socket.create_connection((host, srv.getsockname()[1]))
    acc, _ = srv.accept()
    try:
        local = cli.getsockname()[1]
        r = ss.SessionResolver()                    # the real iphlpapi and kernel32
        o = r.owner_of(local, srv.getsockname()[1])
        assert o.pid == os.getpid(), (o, r.unknown)
        assert o.session_id is not None and o.session_id == ss._win_pid_session(os.getpid())
        assert r.owner_of(1, 2) is ss.UNKNOWN
    finally:
        for s in (cli, acc, srv):
            s.close()


def test_the_sku_probe_answers():
    assert _module()._win_multi_sku() in (True, False)
