"""The device agent trusts the OS root store upstream by default (0.7.2).

docs/specs/device-agent-upstream-trust-default.md. Found at a customer site:
a FortiGate began inspecting TLS, the Fortinet root was in the Windows machine
store (the browsers were fine), and every AI site behind the agent answered
502 "self-signed certificate in certificate chain", because the local proxy
verified upstream against its bundled roots only.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import sync as vsync, upstream_trust  # noqa: E402
from votal_device_agent.platform import Paths, managed  # noqa: E402


def _pem(i: int) -> bytes:
    return f"-----BEGIN CERTIFICATE-----\nMIIBOS{i:04d}\n-----END CERTIFICATE-----\n".encode()


def _export(blocks: list[bytes], code: int = 0):
    calls = []

    def run(cmd, input=None, timeout=60):
        calls.append(cmd)
        return code, b"".join(blocks), b""
    run.calls = calls
    return run


def _count(path) -> int:
    return Path(path).read_bytes().count(b"BEGIN CERTIFICATE")


BUNDLED = upstream_trust._pems(upstream_trust._certifi())


# ── the default ──────────────────────────────────────────────────────

@pytest.mark.parametrize("os_name", ["windows", "macos"])
def test_default_is_bundled_plus_os_roots(tmp_path, os_name):
    fortinet = _pem(1)
    run = _export([fortinet, _pem(2), BUNDLED[0]])          # one root is already bundled
    path, note = upstream_trust.build(tmp_path, os_name, run=run)
    assert path and path.endswith("upstream-ca.pem") and run.calls
    data = Path(path).read_bytes()
    assert fortinet in data and _count(path) == len(BUNDLED) + 2       # de-duplicated
    assert "(system)" in note and "2 OS roots" in note


def test_linux_default_is_the_distro_bundle(tmp_path, monkeypatch):
    """Linux is a supported platform from 0.18.0 (docs/specs/linux-vdi-agent.md):
    the system store is the distro's CA bundle, read from disk, no command run."""
    from votal_device_agent.platform import linux
    monkeypatch.setattr(linux, "system_roots", lambda root=linux.ROOT: _pem(1) + _pem(2))
    run = _export([_pem(9)])
    path, note = upstream_trust.build(tmp_path, "linux", run=run)
    assert run.calls == [] and "(system)" in note
    assert _count(path) == len(BUNDLED) + 2


def test_other_systems_keep_mitmproxy_default(tmp_path):
    run = _export([_pem(1)])
    assert upstream_trust.build(tmp_path, "other", run=run) == (None, "")
    assert run.calls == []


def test_system_has_no_minimum_root_count(tmp_path):
    # Windows fetches roots on demand: a real machine store can hold a handful.
    path, _ = upstream_trust.build(tmp_path, "windows", trust="system",
                                   run=_export([_pem(i) for i in range(5)]))
    assert _count(path) == len(BUNDLED) + 5


def test_bundled_is_the_old_default_and_never_exports(tmp_path):
    run = _export([_pem(1)])
    assert upstream_trust.build(tmp_path, "windows", trust="bundled", run=run) == (None, "")
    assert run.calls == []


def test_bundled_plus_upstream_ca(tmp_path):
    ca = tmp_path / "fortigate-ca.pem"
    ca.write_bytes(_pem(7))
    path, note = upstream_trust.build(tmp_path, "windows", trust="bundled", ca_path=str(ca),
                                      run=_export([_pem(1)]))
    assert _count(path) == len(BUNDLED) + 1 and Path(path).read_bytes().endswith(_pem(7))
    assert "1 from" in note


def test_default_plus_upstream_ca(tmp_path):
    ca = tmp_path / "fortigate-ca.pem"
    ca.write_bytes(_pem(7) + _pem(1))                     # one also in the OS store
    path, _ = upstream_trust.build(tmp_path, "windows", ca_path=str(ca), run=_export([_pem(1)]))
    assert _count(path) == len(BUNDLED) + 2


def test_failed_export_falls_back_to_the_bundled_roots(tmp_path):
    path, note = upstream_trust.build(tmp_path, "windows", run=_export([], code=1))
    assert path is None and "returned nothing" in note


def test_bad_upstream_ca_does_not_drop_the_os_roots(tmp_path):
    path, note = upstream_trust.build(tmp_path, "macos", ca_path=str(tmp_path / "nope.pem"),
                                      run=_export([_pem(1)]))
    assert path and _count(path) == len(BUNDLED) + 1 and "nope.pem" in note


def _ca_and_leaf(host: str):
    """A firewall's inspection root and the certificate it shows for `host`."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    span = dict(not_valid_before=now - datetime.timedelta(days=1),
                not_valid_after=now + datetime.timedelta(days=30))
    root_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FG200FT-test"),
                           x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fortinet")])
    root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
            .public_key(root_key.public_key()).serial_number(1)
            .not_valid_before(span["not_valid_before"]).not_valid_after(span["not_valid_after"])
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()),
                           critical=False)
            .sign(root_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(root_name).public_key(leaf_key.public_key()).serial_number(2)
            .not_valid_before(span["not_valid_before"]).not_valid_after(span["not_valid_after"])
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
                           critical=False)
            .sign(root_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    key_pem = leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
    return root.public_bytes(pem), leaf.public_bytes(pem) + root.public_bytes(pem), key_pem


def _handshake(tmp_path, cafile, chain_pem, key_pem, host) -> str:
    """A real TLS handshake against a server showing the re-signed chain:
    "ok" or the verification error."""
    import socket
    import ssl
    import threading
    (tmp_path / "chain.pem").write_bytes(chain_pem)
    (tmp_path / "key.pem").write_bytes(key_pem)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(tmp_path / "chain.pem", tmp_path / "key.pem")
    client_ctx = ssl.create_default_context(cafile=cafile)
    a, b = socket.socketpair()

    def serve():
        try:
            with server_ctx.wrap_socket(b, server_side=True):
                pass
        except (ssl.SSLError, OSError):
            pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        with client_ctx.wrap_socket(a, server_hostname=host):
            return "ok"
    except ssl.SSLCertVerificationError as e:
        return e.verify_message
    finally:
        a.close()
        t.join(5)


def test_the_union_verifies_a_reinspected_site(tmp_path):
    """Real certificates: chatgpt.com re-signed by an inspecting firewall's
    root fails against the bundled roots (the customer's 502) and verifies once
    the OS store, which holds that root, is merged in."""
    import certifi
    root_pem, chain_pem, key_pem = _ca_and_leaf("chatgpt.com")
    assert _handshake(tmp_path, certifi.where(), chain_pem, key_pem, "chatgpt.com") != "ok"
    path, _ = upstream_trust.build(tmp_path, "windows", run=_export([root_pem]))
    assert _handshake(tmp_path, path, chain_pem, key_pem, "chatgpt.com") == "ok"
    bundled, _ = upstream_trust.build(tmp_path, "windows", trust="bundled", run=_export([root_pem]))
    assert bundled is None


# ── settings ─────────────────────────────────────────────────────────

BASE = {"ShieldURL": "https://s.example", "TenantID": "t", "Fleet": "f", "PinnedPublicKey": "a" * 64}
P = Paths(Path("/x"), Path("/x/state"), Path("/x/state/agent.json"), Path("/x/logs"), Path("/x/m"))


def test_managed_accepts_bundled():
    assert managed.agent_json({**BASE, "UpstreamTrust": "bundled"}, P)["upstream_trust"] == "bundled"
    assert "upstream_trust" not in managed.agent_json(BASE, P)        # unset stays unset
    with pytest.raises(managed.ManagedError, match="UpstreamTrust"):
        managed.validate({**BASE, "UpstreamTrust": "off"})


@pytest.mark.parametrize("value,ok", [("", True), ("system", True), ("bundled", True), ("all", False)])
def test_agent_config_upstream_values(tmp_path, value, ok):
    raw = {"shield_url": "https://s", "tenant_id": "t", "fleet": "f", "pinned_public_key": "a" * 64,
           "state_dir": str(tmp_path / "x"), "upstream_trust": value}
    (tmp_path / "agent.json").write_text(json.dumps(raw))
    if ok:
        assert vsync.AgentConfig.load(tmp_path / "agent.json").upstream_trust == value
    else:
        with pytest.raises(ValueError, match="upstream_trust"):
            vsync.AgentConfig.load(tmp_path / "agent.json")


# ── the note on an upstream failure ──────────────────────────────────

class _Name:
    CN, O = "FG200FT923908558", "Fortinet"


class _Cert:
    def get_issuer(self):
        return _Name()


class _Ssl:
    def get_peer_cert_chain(self):
        return [_Cert()]


class _Conn:
    def __init__(self, sni, error):
        self.sni, self.error = sni, error


class _Data:
    def __init__(self, sni, error, ssl_conn=None):
        self.conn, self.ssl_conn = _Conn(sni, error), ssl_conn


class _Engine:
    def __init__(self):
        self.notes, self.policy = [], {}

    def is_ai_host(self, host):
        return host.endswith("chatgpt.com")

    def note(self, host, verdict, reason):
        self.notes.append((host, verdict, reason))


VERIFY = "Certificate verify failed: self-signed certificate in certificate chain"


def _addon():
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    now = [1000.0]
    return proxy.DeviceProxyAddon(_Engine(), clock=lambda: now[0]), now


def test_upstream_failure_is_noted_once_an_hour_with_the_issuer(capsys):
    a, now = _addon()
    a.tls_failed_server(_Data("chatgpt.com", VERIFY, _Ssl()))
    a.tls_failed_server(_Data("chatgpt.com", VERIFY, _Ssl()))
    assert len(a.engine.notes) == 1
    host, verdict, reason = a.engine.notes[0]
    assert host == "chatgpt.com" and verdict == "monitor"
    assert "FG200FT923908558, Fortinet" in reason and "UpstreamCA" in reason
    assert "not trusted" in capsys.readouterr().out
    now[0] += 3601
    a.tls_failed_server(_Data("chatgpt.com", VERIFY))           # chain unreadable
    assert len(a.engine.notes) == 2 and "issuer: unknown" in a.engine.notes[1][2]


def test_upstream_note_only_for_ai_hosts_and_verify_errors():
    a, _ = _addon()
    a.tls_failed_server(_Data("example.com", VERIFY))
    a.tls_failed_server(_Data("chatgpt.com", "connection reset by peer"))
    a.tls_failed_server(_Data("", VERIFY))
    assert a.engine.notes == []
