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
    written = set(re.findall(r'Set-String \$cfg "([A-Za-z]+)"', PS1.read_text()))
    assert written == set(mdm.settings()), written
    assert written <= set(schema)
    assert all(schema[k]["type"] == "string" for k in written)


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
    assert "examples/browser-extension/policy/windows/installer/**" in wf
    assert re.fullmatch(r"\d+\.\d+\.\d+", (DIR / "VERSION").read_text().strip())
