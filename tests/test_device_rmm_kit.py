"""Rollout kit for Kaseya and other RMM tools, and installer policy properties
in Windows kits (docs/specs/rmm-kit-codex-hooks.md task 2)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_rollout import kit_req
from core.dlp import devices as dv
from core.dlp import rollout_kit as rk

NO_ROOT = {"pem": "", "fingerprint_sha256": ""}
EXT = "gcbcablddjeicimnfipalnckffoiihnb"


def _files(**over) -> dict[str, str]:
    base = {"mdm": "rmm", "agent_version": "0.4.0", "extension_ids": [EXT]}
    return {k: v.decode() for k, v in rk.files(kit_req(NO_ROOT, **{**base, **over})).items()}


def _cmd(files: dict) -> str:
    return [l for l in files["windows/install-command.txt"].splitlines() if l.startswith("msiexec")][0]


def test_rmm_is_windows_only():
    assert rk.DEFAULT_PLATFORMS["rmm"] == ("windows",)
    with pytest.raises(rk.KitError) as e:
        rk.validate(kit_req(NO_ROOT, mdm="rmm", platforms=("windows", "macos")))
    assert "rmm manages windows" in str(e.value)


def test_kit_tokens_accept_every_kit_mdm():
    assert tuple(dv.KIT_MDMS) == tuple(rk.MDMS)


def test_an_rmm_kit_is_one_installer_line_a_monitor_and_the_readme():
    files = _files()
    prefix = "votal-rollout-kit-"
    assert set(files) == {"windows/install-command.txt", "windows/get-installer.ps1",
                          "windows/detect.ps1", "README.md", "SECURITY.txt", "kit.json"}
    cmd = _cmd(files)
    assert cmd.startswith("msiexec /i votal-device-agent-0.4.0.msi /qn /norestart ")
    for prop in ("INCLUDEPROXY=1", "INCLUDEFIREFOX=1",
                 f"EXTENSIONUPDATEURL={rk.VOTAL_EXTENSION_UPDATE_URL}", f"EXTENSIONIDS={EXT}"):
        assert prop in cmd
    readme = files["README.md"]
    assert "Kaseya" in readme and "None needed" in readme and "Intune" not in readme
    assert "3010" in readme and "detect.ps1" in readme
    assert "—" not in readme                                 # no em dashes for customers
    assert prefix  # (zip folder name is checked below)
    import io
    import zipfile
    names = zipfile.ZipFile(io.BytesIO(rk.build(kit_req(NO_ROOT, mdm="rmm", agent_version="0.4.0")))).namelist()
    assert all(n.startswith("votal-rollout-kit-") and "-rmm/" in n for n in names)


@pytest.mark.parametrize("proxy, firefox, ext", [(True, True, True), (False, True, True),
                                                  (True, False, False), (False, False, False)])
def test_the_command_line_carries_only_the_chosen_policies(proxy, firefox, ext):
    cmd = _cmd(_files(include_proxy=proxy, include_firefox=firefox,
                      extension_ids=[EXT] if ext else []))
    assert ("INCLUDEPROXY=1" in cmd) == proxy
    assert ("INCLUDEFIREFOX=1" in cmd) == firefox
    assert ("EXTENSIONUPDATEURL=" in cmd) == ext


def test_the_token_is_only_in_the_command_file():
    files = _files()
    token = re.search(r"ENROLLMENTTOKEN=(\S+)", files["windows/install-command.txt"]).group(1)
    carrying = {name for name, text in files.items() if token in text}
    assert carrying == {"windows/install-command.txt"} and carrying <= set(rk.TOKEN_FILES)
    assert "windows/install-command.txt" in files["SECURITY.txt"]


def test_an_older_agent_keeps_the_scripts():
    # Agents before 0.4.0 ignore the new properties: the kit carries the
    # scripts instead, with RMM wording.
    files = _files(agent_version="0.3.0")
    assert {"windows/set-pac.ps1", "windows/browser-extensions.ps1"} <= set(files)
    assert "INCLUDEPROXY" not in files["windows/install-command.txt"]
    assert "as System in 64-bit PowerShell" in files["README.md"]
    assert "Platform scripts" not in files["README.md"]


def test_intune_kits_drop_the_scripts_from_04():
    new = _files(mdm="intune", platforms=("windows",))
    assert not {"windows/set-pac.ps1", "windows/browser-extensions.ps1",
                "windows/firefox-policy.ps1"} & set(new)
    assert "INCLUDEPROXY=1" in new["windows/install-command.txt"]
    assert "None needed" in new["README.md"] and "Line-of-business app" in new["README.md"]
    old = _files(mdm="intune", platforms=("windows",), agent_version="0.3.0")
    assert "windows/set-pac.ps1" in old and "Platform scripts" in old["README.md"]


def test_the_version_gate():
    assert rk.msi_policies(kit_req(NO_ROOT, agent_version="0.4.0"))
    assert rk.msi_policies(kit_req(NO_ROOT, agent_version="1.0.0-rc1"))
    assert not rk.msi_policies(kit_req(NO_ROOT, agent_version="0.3.9"))
    assert not rk.msi_policies(kit_req(NO_ROOT, agent_version="garbage"))


def test_the_portal_offers_the_rmm_kit():
    html = (Path(ROOT) / "static" / "tenant.html").read_text()
    assert '<option value="rmm">Kaseya / other RMM (Windows)</option>' in html


def test_the_portal_asks_for_windows_for_an_rmm_kit():
    """The kit button sent ['macos'] for every MDM but Intune, so an RMM kit was
    refused ("rmm manages windows here, not macos") and the portal showed only
    "invalid rollout kit request"."""
    html = (Path(ROOT) / "static" / "tenant.html").read_text()
    start = html.index("async function dkCreate()")
    body = html[start:html.index("\n}\n", start)]
    platforms = body[body.index("const platforms"):body.index("const body")]
    assert "mdm === 'rmm' ? ['windows']" in platforms
    # Every MDM the kit builder accepts gets platforms it manages.
    assert set(rk.PLATFORMS) == {"jamf", "kandji", "intune", "rmm", "linux"}
    assert rk.PLATFORMS["rmm"] == ("windows",)
    assert set(rk.PLATFORMS["jamf"]) == set(rk.PLATFORMS["kandji"]) == {"macos"}


@pytest.mark.parametrize("mdm", ["rmm", "intune"])
@pytest.mark.parametrize("ext", [[], [EXT]])
@pytest.mark.parametrize("version", ["0.3.0", "0.4.1"])
@pytest.mark.parametrize("proxy,firefox", [(True, True), (False, True), (True, False), (False, False)])
def test_every_msiexec_property_has_a_value(mdm, ext, version, proxy, firefox):
    """msiexec reads "EXTENSIONIDS= INCLUDEPROXY=1" as EXTENSIONIDS="INCLUDEPROXY=1":
    a kit without the extension swallowed the next property, the agent refused
    its settings and stopped (found installing a win-test kit for bankco)."""
    files = rk.files(kit_req(NO_ROOT, mdm=mdm, platforms=["windows"], extension_ids=ext,
                             agent_version=version, include_proxy=proxy,
                             include_firefox=firefox))
    text = files["windows/install-command.txt"].decode()
    lines = [l for l in text.splitlines() if l.startswith("msiexec ") or l.startswith("SHIELDURL=")]
    assert len(lines) == 2
    for line in lines:
        for word in line.split():
            if "=" in word:
                name, value = word.split("=", 1)
                assert value, f"{name} has no value in: {line}"
        assert ("EXTENSIONIDS=" in line) == bool(ext)
        if ext:
            assert f"EXTENSIONIDS={EXT}" in line


def test_get_installer_reads_the_checksums_as_text():
    """Windows PowerShell 5.1 returns GitHub's application/octet-stream
    SHA256SUMS as bytes; splitting bytes found no line and the script refused."""
    script = rk.files(kit_req(NO_ROOT, mdm="rmm", platforms=["windows"],
                              agent_version="0.4.1"))["windows/get-installer.ps1"].decode()
    assert "-is [byte[]]" in script and "UTF8.GetString" in script
