"""Linux VDI task 4, packaging (docs/specs/linux-vdi-agent.md sections 6 and 8):
the paths the .deb/.rpm lay down, the service unit, the scripts and the names
on the release are held equal to what the agent and the rollout kit expect."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "votal-device-agent"))

from core.dlp import kits  # noqa: E402
from core.dlp import rollout_kit as rk  # noqa: E402
from votal_device_agent import installed  # noqa: E402
from votal_device_agent._version import __version__  # noqa: E402
from votal_device_agent.platform import linux  # noqa: E402

PKG = ROOT / "packages" / "votal-device-agent" / "packaging" / "linux"
AGENT = "/" + linux.INSTALL_DIR + "/bin/votal-device-agent"


def _text(name: str) -> str:
    return (PKG / name).read_text()


def test_version_is_at_least_0_18_and_the_kits_default_to_it():
    assert tuple(int(x) for x in __version__.split(".")) >= (0, 18, 0)
    assert __version__ == kits.DEFAULT_AGENT_VERSION
    assert rk.LINUX_SINCE == (0, 18, 0)


def test_release_file_names_equal_the_kits():
    build = _text("build_linux.sh")
    deb = re.search(r'^DEB="(.+)"$', build, re.M).group(1).replace("${VERSION}", "9.9.9")
    rpm = re.search(r'^RPM="(.+)"$', build, re.M).group(1).replace("${VERSION}", "9.9.9")
    assert (deb, rpm) == rk.linux_packages("9.9.9")


def test_install_paths_agree_everywhere():
    assert "/" + linux.INSTALL_DIR == rk.LINUX_INSTALL_DIR
    assert "/" + str(Path(linux.MANAGED_FILE).parent) == rk.LINUX_MANAGED_DIR
    nfpm = yaml.safe_load(_text("nfpm.yaml"))
    dst = {c["dst"]: c for c in nfpm["contents"]}
    assert dst["/opt/votal/device-agent/bin"]["type"] == "tree"
    host = "/" + linux.INSTALL_DIR + "/" + installed.NATIVE_HOST["linux"]
    assert host in dst and dst[host]["file_info"]["mode"] == 0o755
    assert dst["/usr/bin/votal-device-agent"] == {"src": AGENT, "dst": "/usr/bin/votal-device-agent",
                                                   "type": "symlink"}
    assert "/usr/lib/systemd/system/votal-device-agent.service" in dst
    for d in (rk.LINUX_MANAGED_DIR, "/var/lib/votal/device-agent/state", "/var/log/votal"):
        assert dst[d]["type"] == "dir"
    assert f"exec {AGENT} native-host" in _text("votal-native-host")
    assert f"ExecStart={AGENT} service" in _text("votal-device-agent.service")
    assert f"AGENT={AGENT}" in _text("scripts/postinstall.sh")
    assert f"{AGENT} uninstall-hooks" in _text("scripts/preremove.sh")
    assert f"Exec={AGENT} nss-trust" in linux.autostart_entry(AGENT)


def test_the_kit_installs_and_verifies_with_the_same_binary():
    sh = (ROOT / "core/dlp/kit_templates/linux/install.sh.tmpl").read_text()
    assert "{{linux_install_dir}}/bin/votal-device-agent verify" in sh
    readme = (ROOT / "core/dlp/kit_templates/linux/README-linux.md.tmpl").read_text()
    assert "{{linux_install_dir}}/bin/votal-device-agent verify" in readme


def test_the_unit_runs_without_newer_systemd_features():
    unit = _text("votal-device-agent.service")
    assert "append:" not in unit            # systemd 240+; RHEL 8 has 239
    assert "WantedBy=multi-user.target" in unit and "Restart=always" in unit


def test_upgrades_do_not_uninstall():
    pre = _text("scripts/preremove.sh")
    assert re.search(r"upgrade\|failed-upgrade\|1\|2\|3\) exit 0", pre)
    post = _text("scripts/postinstall.sh")
    assert "[ -d /run/systemd/system ]" in post     # containers: files only


def test_scripts_are_executable():
    for name in ("build_linux.sh", "ci_check.sh", "votal-native-host", "scripts/postinstall.sh",
                 "scripts/preremove.sh"):
        assert os.access(PKG / name, os.X_OK), name


def test_ci_builds_and_installs_linux_and_the_release_publishes_it():
    inst = yaml.safe_load((ROOT / ".github/workflows/device-agent-installers.yml").read_text())
    assert inst["jobs"]["linux"]["container"] == "rockylinux:8"
    assert set(inst["jobs"]["linux-install"]["strategy"]["matrix"]["image"]) >= {
        "ubuntu:24.04", "rockylinux:9"}
    rel_text = (ROOT / ".github/workflows/device-agent-release.yml").read_text()
    rel = yaml.safe_load(rel_text)
    assert "linux" in rel["jobs"]["release"]["needs"]
    assert "*.deb *.rpm > SHA256SUMS" in rel_text
