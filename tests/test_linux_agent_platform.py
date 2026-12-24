"""Linux VDI task 2, the agent's platform layer (docs/specs/linux-vdi-agent.md
sections 3, 4 and 8): paths, managed.json, browser policies, native
messaging, the device CA, terminals, the serial. Every test writes under a
temporary filesystem root, never the real one."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"))

from votal_device_agent import installed, upstream_trust  # noqa: E402
from votal_device_agent.platform import linux, managed, native_messaging, paths as os_paths  # noqa: E402
from votal_device_agent.platform.machine_policies import PAC_URL  # noqa: E402

CERT = ("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQUJD\nREVGR0g=\n"
        "-----END CERTIFICATE-----\n")
EXT = "a" * 32
SETTINGS = {"ShieldURL": "https://shield.example", "TenantID": "acme", "Fleet": "sales",
            "PinnedPublicKey": "ab" * 32, "EnrollmentToken": "vde.x", "IncludeProxy": True,
            "IncludeFirefox": True, "ExtensionIDs": [EXT],
            "ExtensionUpdateURL": "https://shield.example/ext/updates.xml"}


class Rec:
    def __init__(self, rc=0):
        self.calls, self.rc = [], rc

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        return (self.rc, b"", b"")


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "root"
    r.mkdir()
    monkeypatch.setattr(linux, "ROOT", r)
    return r


@pytest.fixture
def state(tmp_path):
    s = tmp_path / "state"
    s.mkdir()
    return s


# ── paths and settings ───────────────────────────────────────────────


def test_linux_paths(monkeypatch):
    monkeypatch.delenv("VOTAL_AGENT_HOME", raising=False)
    p = os_paths("linux")
    assert str(p.install_dir) == "/opt/votal/device-agent"
    assert str(p.state_dir) == "/var/lib/votal/device-agent/state"
    assert str(p.log_dir) == "/var/log/votal"
    monkeypatch.setenv("VOTAL_AGENT_HOME", "/tmp/dev-agent")
    assert str(os_paths("linux").state_dir).startswith("/tmp/dev-agent")


def test_the_platform_says_linux(monkeypatch):
    import platform as _platform
    from votal_device_agent import platform as plat
    monkeypatch.setattr(_platform, "system", lambda: "Linux")
    assert plat.system() == "linux"


def _managed(root, data, mode=0o600):
    path = root / linux.MANAGED_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    os.chmod(path, mode)
    return path


def test_managed_json_is_read(root):
    _managed(root, {**SETTINGS, "ExtensionIDs": f"{EXT}, {'b' * 32}", "Junk": 1})
    m = managed.read("linux")
    assert m["TenantID"] == "acme" and m["ExtensionIDs"] == [EXT, "b" * 32]
    assert "Junk" not in m
    assert managed.DEFAULT_CA_MODE["linux"] == "device"


def test_a_world_readable_managed_json_is_refused(root):
    _managed(root, SETTINGS, mode=0o644)
    assert managed.read("linux") == {}
    assert "chmod 600" in linux.managed_problem()


def test_no_managed_json_is_no_settings(root):
    assert managed.read("linux") == {} and linux.managed_problem() is None


# ── browser policies ─────────────────────────────────────────────────


def _chrome(root):
    return root / "etc/opt/chrome/policies/managed" / linux.POLICY_NAME


def test_chromium_family_gets_the_pac_and_the_forcelist(root, state):
    out = linux.apply(SETTINGS, state, pac_url=PAC_URL)
    assert len(out["chromium"]) == len(linux.CHROMIUM_POLICY_DIRS)
    for _name, d in linux.CHROMIUM_POLICY_DIRS:
        pol = json.loads((root / d / linux.POLICY_NAME).read_text())
        assert pol == {"ProxyMode": "pac_script", "ProxyPacUrl": PAC_URL,
                       "ExtensionInstallForcelist": [f"{EXT};{SETTINGS['ExtensionUpdateURL']}"]}
    assert linux.policy_status(SETTINGS, pac_url=PAC_URL) and all(
        ok for _n, ok, _d in linux.policy_status(SETTINGS, pac_url=PAC_URL))
    assert linux.read_effective()["pac_url"] == PAC_URL


def test_the_forcelist_needs_an_update_url_and_honours_never():
    assert linux.forcelist({"ExtensionIDs": [EXT]}) == []
    assert linux.forcelist({**SETTINGS, "ExtensionUpdateURL": "http://x"}) == []
    assert linux.forcelist({**SETTINGS, "ExtensionForceInstall": "never"}) == []
    assert linux.forcelist({**SETTINGS, "ExtensionIDs": ["nope", EXT]}) == [
        f"{EXT};{SETTINGS['ExtensionUpdateURL']}"]


def test_no_proxy_no_extension_writes_no_chrome_policy(root, state):
    linux.apply({**SETTINGS, "IncludeProxy": False, "ExtensionIDs": []}, state, pac_url=PAC_URL)
    assert not _chrome(root).exists()
    assert linux.read_effective()["pac_enabled"] is False


def test_firefox_policy_merges_and_uninstall_puts_it_back(root, state):
    ff = root / linux.FIREFOX_POLICY
    ff.parent.mkdir(parents=True)
    prior = {"policies": {"DisableTelemetry": True, "Certificates": {"Install": ["/x.pem"]}}}
    ff.write_text(json.dumps(prior))
    linux.apply(SETTINGS, state, pac_url=PAC_URL)
    linux.apply(SETTINGS, state, pac_url=PAC_URL)          # twice: same result
    pol = json.loads(ff.read_text())["policies"]
    assert pol["DisableTelemetry"] is True
    assert pol["Certificates"]["Install"] == ["/x.pem", "/" + linux.DEBIAN_CA]
    assert pol["Proxy"]["AutoConfigURL"] == PAC_URL and pol["Proxy"]["Locked"] is True
    assert pol["Preferences"][linux.FIREFOX_HTTP3_PREF]["Value"] is False
    linux.remove(state, run=Rec())
    assert json.loads(ff.read_text()) == prior
    assert not _chrome(root).exists()


def test_uninstall_leaves_a_file_changed_since(root, state):
    linux.apply(SETTINGS, state, pac_url=PAC_URL)
    _chrome(root).write_text('{"someone": "else"}')
    out = linux.remove(state, run=Rec())
    assert out[str(_chrome(root))] == "changed since: left" and _chrome(root).exists()


def test_firefox_off_takes_our_policy_away(root, state):
    linux.apply(SETTINGS, state, pac_url=PAC_URL)
    assert (root / linux.FIREFOX_POLICY).exists()
    linux.apply({**SETTINGS, "IncludeFirefox": False}, state, pac_url=PAC_URL)
    assert not (root / linux.FIREFOX_POLICY).exists()


def test_firefox_policy_check_reads_policies_json(root, state):
    ok, detail = installed.firefox_policy_check("linux", apps=[root])    # "installed"
    assert not ok and "without the Votal policy" in detail
    linux.apply(SETTINGS, state, pac_url=PAC_URL)
    assert installed.firefox_policy_check("linux", apps=[root])[0]


# ── native messaging ─────────────────────────────────────────────────


def test_native_hosts_for_every_browser(root):
    written = native_messaging.install("/opt/votal/device-agent/bin/votal-native-host", [],
                                       os_name="linux")
    assert any("chrome/native-messaging-hosts" in w for w in written)
    host = json.loads((root / "etc/opt/chrome/native-messaging-hosts"
                       / f"{native_messaging.NAME}.json").read_text())
    assert host["path"].endswith("votal-native-host") and host["allowed_origins"]
    assert set(native_messaging.registered(os_name="linux")) >= {"chrome", "chromium", "edge",
                                                                  "firefox"}
    native_messaging.uninstall(os_name="linux")
    assert native_messaging.registered(os_name="linux") == []


# ── the device CA ────────────────────────────────────────────────────


def _cert(tmp_path):
    p = tmp_path / "ca.pem"
    p.write_text(CERT)
    return p


def test_the_ca_on_debian(root, state, tmp_path):
    (root / "usr/local/share/ca-certificates").mkdir(parents=True)
    run = Rec()
    assert linux.trust(_cert(tmp_path), state, run=run) == "trusted"
    assert (root / linux.DEBIAN_CA).read_text() == CERT
    assert run.calls == [["update-ca-certificates"]]
    pol = json.loads((root / "etc/opt/chrome/policies/managed" / linux.CA_POLICY_NAME).read_text())
    assert pol["CACertificates"] == ["MIIBszCCAVmgAwIBAgIUQUJDREVGR0g="]
    assert "nss-trust" in (root / linux.AUTOSTART).read_text()
    assert linux.is_trusted(_cert(tmp_path))
    linux.untrust(state, run=run)
    assert not (root / linux.DEBIAN_CA).exists() and not (root / linux.AUTOSTART).exists()
    assert run.calls[-1] == ["update-ca-certificates"]


def test_the_ca_on_rhel(root, state, tmp_path):
    (root / "etc/pki/ca-trust/source/anchors").mkdir(parents=True)
    run = Rec()
    assert linux.trust(_cert(tmp_path), state, run=run) == "trusted"
    assert (root / linux.RHEL_CA).exists() and run.calls == [["update-ca-trust", "extract"]]


def test_a_failed_store_refresh_is_reported(root, state, tmp_path):
    assert linux.trust(_cert(tmp_path), state, run=Rec(rc=1)).startswith("failed")


def test_trust_store_dispatches_linux(root, tmp_path):
    from votal_device_agent.platform import trust_store
    ca_dir = tmp_path / "st" / "ca"
    ca_dir.mkdir(parents=True)
    cert = ca_dir / "mitmproxy-ca-cert.pem"
    cert.write_text(CERT)
    assert trust_store.trust(cert, os_name="linux", run=Rec()) == "trusted"
    assert trust_store.is_trusted(cert, os_name="linux")


def test_nss_trust_adds_the_ca_for_the_user(root, state, tmp_path):
    linux.trust(_cert(tmp_path), state, run=Rec())
    home = tmp_path / "home"
    run = Rec()
    assert linux.nss_trust(home, run=run) == "trusted"
    assert run.calls[0][:2] == ["certutil", "-N"] and run.calls[-1][:2] == ["certutil", "-A"]
    assert linux.nss_trust(home, run=Rec(rc=127)).startswith("certutil not installed")


def test_upstream_trust_uses_the_distro_bundle(root, tmp_path):
    bundle = root / linux.SYSTEM_BUNDLES[0]
    bundle.parent.mkdir(parents=True)
    bundle.write_text(CERT)
    assert linux.system_roots() == CERT.encode()
    assert upstream_trust.effective("", "linux") == "system"


# ── terminals, serial ────────────────────────────────────────────────


def test_terminal_coverage_in_profile_d(root, state):
    linux.apply_terminal("export HTTPS_PROXY=http://127.0.0.1:1\n", state)
    assert linux.terminal_present()
    assert linux.remove_terminal(state) == "removed" and not linux.terminal_present()


def test_serial_and_os_version(root):
    (root / "etc").mkdir()
    (root / "etc/os-release").write_text('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n')
    (root / "etc/machine-id").write_text("abc123\n")
    assert linux.os_version() == "Ubuntu 24.04.1 LTS"
    assert linux.serial() == "abc123"
    dmi = root / "sys/class/dmi/id"
    dmi.mkdir(parents=True)
    (dmi / "product_serial").write_text("To Be Filled By O.E.M.\n")
    assert linux.serial() == "abc123"            # a placeholder is not a serial
    (dmi / "product_serial").write_text("VMware-56 4d\n")
    assert linux.serial() == "VMware-56 4d"


# ── install-hooks and verify ─────────────────────────────────────────


def test_install_hooks_on_linux(root, tmp_path, monkeypatch):
    from votal_device_agent.platform import Paths
    st = tmp_path / "agent-state"
    p = Paths(tmp_path / "opt", st, st / "agent.json", tmp_path / "log", tmp_path / "models")
    monkeypatch.setattr(linux, "ROOT", root)
    out = installed.install_hooks(os_name="linux", p=p, settings=SETTINGS, run=Rec())
    assert out["os"] == "linux" and "chromium" in out["browser_policies"]
    assert any("native-messaging-hosts" in w for w in out["native_messaging"])
    assert _chrome(root).exists()
    installed.uninstall_hooks(os_name="linux", p=p, run=Rec(), announce=lambda *a: None)
    assert not _chrome(root).exists()
    assert native_messaging.registered(os_name="linux") == []
