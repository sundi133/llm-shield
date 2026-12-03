"""Reproduce the "502 behind a TLS-inspecting firewall" case on a Mac, no sudo.

docs/specs/device-agent-upstream-trust-default.md, manual check. Two proxies:

  curl -> agent proxy (DeviceProxyAddon, this checkout) -> "firewall" -> internet

The firewall is a plain mitmdump that re-signs every site with its own root,
as FortiGate SSL deep inspection does. The agent proxy is the agent's own
addon and upstream-trust code, chained to the firewall (mitmproxy upstream
mode stands in for the laptop's network path). Scenarios:

  bundled   UpstreamTrust=bundled (the 0.7.1 default): expect 502 and the note
  default   0.7.2 default, firewall root in the OS store: expect no 502
  ca        UpstreamCA=<firewall root>: expect no 502

Run with a Python that has mitmproxy (requirements-ws.txt):
    python scripts/device_agent_inspecting_firewall_check.py
"""
from __future__ import annotations

import asyncio
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "votal-device-agent"))

from mitmproxy import options  # noqa: E402
from mitmproxy.tools.dump import DumpMaster  # noqa: E402

from votal_device_agent import upstream_trust  # noqa: E402
from votal_device_agent.platform import run as os_run  # noqa: E402
from votal_device_agent.proxy import DeviceProxyAddon  # noqa: E402

HOST = "chatgpt.com"


class Engine:
    policy: dict = {}

    def __init__(self):
        self.notes = []

    def is_ai_host(self, host):
        return host.endswith(HOST)

    def is_blocked_host(self, host):
        return False

    def reads_urls(self, host):
        return False

    def pinned_action(self, host):
        return "block"

    def note(self, host, verdict, reason):
        self.notes.append(reason)

    def _count(self, name):
        pass


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_firewall(confdir: Path) -> tuple[subprocess.Popen, int]:
    port = free_port()
    mitmdump = shutil.which("mitmdump", path=os.path.dirname(sys.executable)) or "mitmdump"
    proc = subprocess.Popen([mitmdump, "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
                             "--set", f"confdir={confdir}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if (confdir / "mitmproxy-ca-cert.pem").exists():
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return proc, port
            except OSError:
                pass
        time.sleep(0.1)
    proc.kill()
    raise SystemExit("the firewall mitmdump did not start")


def start_agent_proxy(confdir: Path, firewall_port: int, upstream_ca, engine) -> int:
    ready, out = threading.Event(), {}

    async def main():
        opts = options.Options(listen_host="127.0.0.1", listen_port=0, confdir=str(confdir),
                               mode=[f"upstream:http://127.0.0.1:{firewall_port}"])
        m = DumpMaster(opts, with_termlog=False, with_dumper=False)
        m.addons.add(DeviceProxyAddon(engine))
        m.options.update(connection_strategy="lazy")       # as LocalProxy
        if upstream_ca:
            m.options.update(ssl_verify_upstream_trusted_ca=upstream_ca)
        task = asyncio.create_task(m.run())
        for _ in range(200):
            addrs = m.addons.get("proxyserver").listen_addrs()
            if addrs:
                out["port"] = addrs[0][1]
                break
            await asyncio.sleep(0.05)
        ready.set()
        await task

    threading.Thread(target=lambda: asyncio.run(main()), daemon=True).start()
    ready.wait(15)
    return out["port"]


def curl(port: int, cacert: Path) -> tuple[str, str]:
    r = subprocess.run(["curl", "-s", "-o", "-", "-w", "\n%{http_code}", "--max-time", "30",
                        "-x", f"http://127.0.0.1:{port}", "--cacert", str(cacert), f"https://{HOST}/"],
                       capture_output=True, text=True)
    body, _, code = r.stdout.rpartition("\n")
    return code, body[:200]


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="votal-fw-"))
    fw_conf = work / "firewall"
    fw_conf.mkdir()
    fw, fw_port = start_firewall(fw_conf)
    fw_root = fw_conf / "mitmproxy-ca-cert.pem"
    print(f"firewall (re-signs everything) on 127.0.0.1:{fw_port}, root {fw_root}")

    def with_fw_root(cmd, input=None, timeout=60):
        # The machine store as the agent exports it, plus the firewall's root:
        # what group policy or MDM does at a customer site.
        code, out, err = os_run(cmd, input=input, timeout=timeout)
        return 0, (out if code == 0 else b"") + fw_root.read_bytes(), err

    scenarios = [
        ("bundled", dict(trust="bundled"), True),
        ("default", dict(trust=""), False),
        ("ca", dict(trust="bundled", ca_path=str(fw_root)), False),
    ]
    ok = True
    try:
        for name, kw, want_502 in scenarios:
            state = work / name
            state.mkdir()
            upstream, note = upstream_trust.build(state, "macos", run=with_fw_root, **kw)
            engine = Engine()
            port = start_agent_proxy(state, fw_port, upstream, engine)
            code, body = curl(port, state / "mitmproxy-ca-cert.pem")
            passed = (code == "502") == want_502 and code not in ("", "000")
            if want_502:
                passed = passed and any("not trusted" in n for n in engine.notes)
            ok = ok and passed
            print(f"\n[{'PASS' if passed else 'FAIL'}] {name}: HTTP {code} "
                  f"(want {'502' if want_502 else 'not 502'})")
            print(f"  trust: {note or 'mitmproxy default'}")
            if code == "502":
                print(f"  page: {body.strip()}")
            for n in engine.notes:
                print(f"  note: {n}")
    finally:
        fw.terminate()
    print("\nALL PASS" if ok else "\nSOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
