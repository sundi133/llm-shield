"""The extension-only Windows installer (docs/specs/extension-windows-msi.md).

It is built and run (install, upgrade, uninstall) on a Windows runner by
.github/workflows/extension-installer.yml. These checks run everywhere and
guard what fails silently: a policy keyed by an id no extension has, a
settings name the extension never reads, or a tenant key that reaches a log.
"""

import importlib.util
import json
import pathlib
import re
import xml.etree.ElementTree as ET

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT = ROOT / "examples" / "browser-extension"
DIR = EXT / "policy" / "windows" / "installer"
WXS = DIR / "votalai-guardrails.wxs"
PS1 = DIR / "extension-policy.ps1"
WORKFLOW = ROOT / ".github" / "workflows" / "extension-installer.yml"
NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}

_spec = importlib.util.spec_from_file_location("build_extension_mdm",
                                               ROOT / "scripts" / "build_extension_mdm.py")
mdm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mdm)


def _wxs():
    return ET.parse(WXS).getroot().find("w:Package", NS)


def _ps1_const(name):
    return re.search(rf'^\${name} = "([^"]+)"', PS1.read_text(), re.M).group(1)


def test_the_extension_id_and_update_url_are_the_released_ones():
    from core.dlp import rollout_kit as rk
    assert _ps1_const("ExtId") == rk.VOTAL_EXTENSION_ID
    assert _ps1_const("DefaultUpdateUrl") == rk.VOTAL_EXTENSION_UPDATE_URL
    assert _ps1_const("DefaultShieldUrl") == mdm.SHIELD_URL
    assert rk.VOTAL_EXTENSION_ID in WXS.read_text()


def test_settings_names_are_what_the_extension_reads():
    """Every value written under 3rdparty is a managed_schema.json key, and the
    set is the one the MDM files push."""
    schema = json.loads((EXT / "managed_schema.json").read_text())["properties"]
    text = PS1.read_text()
    strings = set(re.findall(r'Set-String \$cfg "([A-Za-z]+)"', text))
    dwords = set(re.findall(r'Set-DWord \$cfg "([A-Za-z]+)"', text))
    assert strings | dwords == set(mdm.settings()), strings | dwords
    assert all(schema[k]["type"] == "string" for k in strings)
    # Chrome and Edge read boolean and integer policy values from REG_DWORD.
    assert all(schema[k]["type"] in ("boolean", "integer") for k in dwords)


def test_fail_open_and_timeout_are_always_locked():
    """Written on every install (default fail closed, 45 s), so the user cannot
    turn on fail open or shorten the timeout in the Settings page."""
    text = PS1.read_text()
    assert {"failOpen", "timeoutMs"} <= set(re.findall(r'Set-DWord \$cfg "(\w+)"', text))
    assert '$fail = Pick $FailOpen "failOpen" "0"' in text
    assert "$DefaultTimeoutMs = 45000" in text
    assert mdm.settings()["failOpen"] is False and mdm.settings()["timeoutMs"] == 45000
    pkg = _wxs()
    conds = [c.get("Condition") for c in pkg.findall("w:Launch", NS)]
    assert any('FAILOPEN="0"' in c and 'FAILOPEN="1"' in c for c in conds)


def test_the_tenant_key_stays_out_of_logs():
    pkg = _wxs()
    props = {p.get("Id"): p for p in pkg.findall("w:Property", NS)}
    assert props["TENANTKEY"].get("Hidden") == "yes"
    assert props["PREVTENANTKEY"].get("Hidden") == "yes"
    apply = next(c for c in pkg.findall("w:CustomAction", NS) if c.get("Id") == "ApplyPolicy")
    assert apply.get("HideTarget") == "yes"
    assert "[TENANTKEY]" in apply.get("ExeCommand")
    # The script prints what it did, never the key.
    for line in re.findall(r"Write-Output (.+)", PS1.read_text()):
        assert "$key" not in line and "TenantKey" not in line


def test_every_property_reaches_the_script():
    """Each public property is passed, with the leading "=" that survives
    Windows PowerShell dropping an empty -File argument, to a parameter that
    exists."""
    pkg = _wxs()
    apply = next(c for c in pkg.findall("w:CustomAction", NS) if c.get("Id") == "ApplyPolicy")
    cmd = apply.get("ExeCommand")
    passed = dict(re.findall(r'-(\w+) "=\[([A-Z]+)\]"', cmd))
    public = {p.get("Id") for p in pkg.findall("w:Property", NS)} - {"PREVTENANTKEY"}
    assert set(passed.values()) == public
    params = set(re.findall(r"\[string\]\$(\w+)", PS1.read_text().split(")\n$ErrorActionPreference")[0]))
    assert set(passed) <= params
    assert all(p.get("Secure") == "yes" for p in pkg.findall("w:Property", NS))


def test_failures_roll_back_and_upgrades_keep_the_extension():
    pkg = _wxs()
    acts = {c.get("Id"): c for c in pkg.findall("w:CustomAction", NS)}
    assert acts["ApplyPolicy"].get("Return") == "check"
    assert acts["ApplyPolicy"].get("Impersonate") == "no"
    seq = {c.get("Action"): c.get("Condition") for c in pkg.find("w:InstallExecuteSequence", NS)}
    assert "NOT UPGRADINGPRODUCTCODE" in seq["RemovePolicy"]
    assert pkg.find("w:MajorUpgrade", NS).get("Schedule") == "afterInstallInitialize"
    # 64-bit PowerShell: the registry view Chrome and Edge read.
    assert "[System64Folder]WindowsPowerShell" in acts["ApplyPolicy"].get("ExeCommand")


def test_a_tenant_key_is_required_unless_one_is_installed():
    conds = [c.get("Condition") for c in _wxs().findall("w:Launch", NS)]
    assert "Installed OR TENANTKEY OR PREVTENANTKEY" in conds
    search = _wxs().find("w:Property[@Id='PREVTENANTKEY']/w:RegistrySearch", NS)
    assert search.get("Bitness") == "always64" and search.get("Name") == "tenantKey"
    assert _ps1_const("ExtId") in search.get("Key")


def test_the_packer_leaves_the_installer_out_of_the_crx():
    spec = importlib.util.spec_from_file_location("pack_extension", ROOT / "scripts" / "pack_extension.py")
    pe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pe)
    assert "policy" in pe.EXCLUDE_DIRS and DIR.is_relative_to(EXT / "policy")


def test_ci_builds_and_installs_it():
    wf = WORKFLOW.read_text()
    assert "build_msi.ps1" in wf and "msiexec" in wf and "/x" in wf
    assert "examples/browser-extension/policy/**" in wf and "scripts/build_extension_mdm.py" in wf
    assert re.fullmatch(r"\d+\.\d+\.\d+", (DIR / "VERSION").read_text().strip())


def test_no_script_recreates_an_existing_registry_key():
    """New-Item -Force on a key that exists recreates it and drops its values
    (another company's forced extension, the settings an MDM wrote). Every
    New-Item in the extension's Windows scripts must be guarded."""
    for f in [PS1, EXT / "policy" / "windows" / "set-extension-policy.ps1"]:
        text = f.read_text()
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"\bNew-Item\b(?!Property)", line) and not line.lstrip().startswith("#"):
                assert "Test-Path" in line, f"{f.name}:{i}: {line.strip()}"


def test_detection_script_checks_both_browsers_without_printing_the_key():
    det = (DIR / "detect.ps1").read_text()
    assert _ps1_const("ExtId") in det
    assert "Google\\Chrome" in det and "Microsoft\\Edge" in det
    assert "exit 1" in det and "exit 0" in det
    for line in re.findall(r"Write-Output (.+)", det):
        assert "$key" not in line


@pytest.mark.skipif(not pathlib.Path("/usr/bin/defaults").exists(), reason="macOS only")
def test_mac_detection_script(tmp_path):
    import subprocess
    sh = EXT / "policy" / "macos" / "detect-macos.sh"
    run = lambda: subprocess.run(["sh", str(sh)], env={"VOTAL_MANAGED_PREFS": str(tmp_path)},
                                 capture_output=True, text=True)
    r = run()
    assert r.returncode == 1 and "Chrome:not-forced" in r.stdout
    ext = _ps1_const("ExtId")
    for d in ("com.google.Chrome", "com.microsoft.Edge"):
        subprocess.run(["defaults", "write", str(tmp_path / d), "ExtensionInstallForcelist",
                        "-array", "other;https://x", f"{ext};https://u"], check=True)
        subprocess.run(["defaults", "write", str(tmp_path / f"{d}.extensions.{ext}"),
                        "tenantKey", "k-secret"], check=True)
    r = run()
    assert r.returncode == 0 and r.stdout.strip() == "<result>installed</result>"
    assert "k-secret" not in r.stdout
