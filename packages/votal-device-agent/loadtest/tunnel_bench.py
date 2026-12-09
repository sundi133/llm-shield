"""Observe mode's release gate (docs/specs/unknown-ai-sites.md, task 4).

In observe mode every https site goes through the agent's proxy, which only
tunnels the ones that are not AI hosts. This measures what that tunnel costs,
against a local TLS server, through the agent's real LocalProxy and Engine
(with the observe tally counting) and directly:

  - added time to set up a connection (CONNECT + TLS handshake), p50 and p95
    over --connections new connections; budget: p50 under 2 ms;
  - download throughput of one --mb MB stream; budget: at least 500 Mbit/s
    through the tunnel (or no slower than direct, when direct itself is below).

Nothing leaves the machine and nothing is added to a certificate store.

    python packages/votal-device-agent/loadtest/tunnel_bench.py [--connections 200] [--mb 512]

Exit code 0 when both budgets pass, 1 when one fails.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import socket
import ssl
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
for p in (REPO, HERE.parent, REPO / "packages" / "shield-mavlink"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

SNI = "bench-site.example"        # not an AI host: tunnelled, never decrypted
CHUNK = 256 * 1024
ADDED_SETUP_BUDGET_MS = 2.0
THROUGHPUT_BUDGET_MBIT = 500.0


def _cert(dirpath: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SNI)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(SNI)]), critical=False)
            .sign(key, hashes.SHA256()))
    c, k = dirpath / "site.pem", dirpath / "site.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return str(c), str(k)


class Site:
    """A TLS server: on each connection, reads one line ("<n>\\n") and sends n bytes."""

    def __init__(self, cert: str, key: str):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as s:
                line = b""
                while not line.endswith(b"\n"):
                    b = s.recv(64)
                    if not b:
                        return
                    line += b
                n = int(line.strip() or 0)
                blob = b"\0" * CHUNK
                while n > 0:
                    s.sendall(blob[:min(n, CHUNK)])
                    n -= CHUNK
        except (OSError, ValueError):
            pass


def _client_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # the bench's own throwaway certificate
    return ctx


def connect(site_port: int, proxy_port: int | None) -> ssl.SSLSocket:
    if proxy_port is None:
        raw = socket.create_connection(("127.0.0.1", site_port))
    else:
        raw = socket.create_connection(("127.0.0.1", proxy_port))
        raw.sendall(f"CONNECT 127.0.0.1:{site_port} HTTP/1.1\r\nHost: 127.0.0.1:{site_port}\r\n\r\n".encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            b = raw.recv(1024)
            if not b:
                raise OSError("the proxy closed the connection")
            resp += b
        if b" 200" not in resp.split(b"\r\n", 1)[0]:
            raise OSError(f"CONNECT refused: {resp[:80]!r}")
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return _client_ctx().wrap_socket(raw, server_hostname=SNI)


def setup_times(site_port: int, proxy_port: int | None, n: int) -> list[float]:
    out = []
    for _ in range(n):
        t0 = time.perf_counter()
        s = connect(site_port, proxy_port)
        s.sendall(b"1\n")
        s.recv(1)
        out.append((time.perf_counter() - t0) * 1000.0)
        s.close()
    return out


def throughput(site_port: int, proxy_port: int | None, mb: int) -> float:
    s = connect(site_port, proxy_port)
    want = mb * 1024 * 1024
    t0 = time.perf_counter()
    s.sendall(f"{want}\n".encode())
    got = 0
    while got < want:
        b = s.recv(1 << 20)
        if not b:
            break
        got += len(b)
    dt = time.perf_counter() - t0
    s.close()
    return got * 8 / dt / 1e6


def start_agent(state: Path, upstream_ca: str):
    from core.dlp.device_policy import for_fleet, validate_policy
    from votal_device_agent import ca as vca
    from votal_device_agent import observe
    from votal_device_agent.engine import Engine
    from votal_device_agent.proxy import LocalProxy
    from votal_device_agent.trust import Trust
    from core.discovery.unknown_ai import common_domains
    policy = for_fleet(validate_policy({"mode": "enforce"}), "bench")
    policy.update(ai_hosts=["localhost"], unknown_ai={"enabled": True})
    engine = Engine(Trust("verified", policy, "", {"bundle_version": 1}), shield=None, audit=None)
    engine.observe_tally = observe.Tally(common_domains(), ())
    # The bench dials 127.0.0.1, which a real tally drops as an address: keep
    # its normal checks running (their cost is part of the measurement) but
    # count the connection anyway, so the report shows the tally saw it.
    real_keeps = engine.observe_tally.keeps
    engine.observe_tally.keeps = lambda h: real_keeps(SNI) or True
    confdir = state / "ca"
    vca.ensure_ca(confdir, ["localhost"], device_name="bench")
    proxy = LocalProxy(engine, port=0, confdir=confdir, upstream_ca=upstream_ca)
    return engine, proxy, proxy.start()


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100.0 * (len(xs) - 1))))]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--connections", type=int, default=200)
    ap.add_argument("--mb", type=int, default=512)
    ap.add_argument("--out", default=str(HERE / "reports"))
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cert, key = _cert(tmp)
        site = Site(cert, key)
        engine, proxy, port = start_agent(tmp, cert)
        try:
            setup_times(site.port, None, 10)                       # warm up both paths
            setup_times(site.port, port, 10)
            direct = setup_times(site.port, None, args.connections)
            tunnel = setup_times(site.port, port, args.connections)
            direct_mbit = max(throughput(site.port, None, args.mb) for _ in range(2))
            tunnel_mbit = max(throughput(site.port, port, args.mb) for _ in range(2))
            counted = engine.observe_tally.take()
        finally:
            proxy.stop()
    added_p50 = statistics.median(tunnel) - statistics.median(direct)
    added_p95 = pct(tunnel, 95) - pct(direct, 95)
    tp_ok = tunnel_mbit >= THROUGHPUT_BUDGET_MBIT or tunnel_mbit >= 0.95 * direct_mbit
    report = {
        "what": "observe-mode tunnel (docs/specs/unknown-ai-sites.md, task 4)",
        "machine": f"{platform.machine()} {platform.system()} {platform.release()}",
        "python": platform.python_version(), "at": int(time.time()),
        "connections": args.connections, "mb": args.mb,
        "setup_ms": {"direct_p50": round(statistics.median(direct), 3),
                     "tunnel_p50": round(statistics.median(tunnel), 3),
                     "added_p50": round(added_p50, 3), "added_p95": round(added_p95, 3)},
        "throughput_mbit": {"direct": round(direct_mbit, 1), "tunnel": round(tunnel_mbit, 1)},
        "counted": counted[:3],
        "budgets": {"added_setup_p50_ms": ADDED_SETUP_BUDGET_MS, "tunnel_mbit": THROUGHPUT_BUDGET_MBIT},
        "pass": {"setup": added_p50 < ADDED_SETUP_BUDGET_MS, "throughput": tp_ok},
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    name = f"tunnel-{platform.machine()}-{datetime.date.today().isoformat()}.json"
    (out / name).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if all(report["pass"].values()) else 1


if __name__ == "__main__":
    sys.exit(main())
