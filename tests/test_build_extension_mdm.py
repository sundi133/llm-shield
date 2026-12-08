"""scripts/build_extension_mdm.py: the files customers upload to their MDM.

A wrong payload domain or policy path fails silently on every laptop: Chrome
just never installs the extension. These pin the shapes Chrome and Edge read.
"""

import importlib.util
import json
import pathlib
import plistlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("build_extension_mdm",
                                               ROOT / "scripts" / "build_extension_mdm.py")
mdm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mdm)

EXT = "gcbcablddjeicimnfipalnckffoiihnb"
URL = "https://storage.googleapis.com/votal-public/extension/update.xml"
FORCE = f"{EXT};{URL}"


@pytest.fixture
def out(tmp_path):
    mdm.main(["--id", EXT, "--update-url", URL, "--out", str(tmp_path)])
    return tmp_path


def test_macos_profile_installs_and_configures_both_browsers(out):
    p = plistlib.loads((out / "votalai-guardrails.mobileconfig").read_bytes())
    assert p["PayloadType"] == "Configuration" and p["PayloadScope"] == "System"
    by_type = {x["PayloadType"]: x for x in p["PayloadContent"]}
    assert set(by_type) == {"com.google.Chrome", f"com.google.Chrome.extensions.{EXT}",
                            "com.microsoft.Edge", f"com.microsoft.Edge.extensions.{EXT}"}
    for browser in ("com.google.Chrome", "com.microsoft.Edge"):
        assert by_type[browser]["ExtensionInstallForcelist"] == [FORCE]
        cfg = by_type[f"{browser}.extensions.{EXT}"]
        assert cfg["tenantKey"] == "REPLACE_WITH_TENANT_KEY"
        assert cfg["mode"] == "enforce" and cfg["shieldUrl"] == "https://api.guardrails.votal.ai"
        # Typed (<false/>, <integer>), so policy locks them in the Settings page.
        assert cfg["failOpen"] is False and cfg["timeoutMs"] == 45000
    uuids = [x["PayloadUUID"] for x in p["PayloadContent"]] + [p["PayloadUUID"]]
    assert len(set(uuids)) == 5


def test_settings_are_the_ones_the_extension_reads(out):
    schema = json.loads((ROOT / "examples/browser-extension/managed_schema.json").read_text())
    assert set(mdm.settings()) <= set(schema["properties"])


def test_profile_uuids_are_stable_across_builds(out, tmp_path_factory):
    again = tmp_path_factory.mktemp("again")
    mdm.main(["--id", EXT, "--update-url", URL, "--out", str(again)])
    assert (out / "votalai-guardrails.mobileconfig").read_bytes() == \
        (again / "votalai-guardrails.mobileconfig").read_bytes()


def test_windows_files_use_the_chrome_and_edge_policy_keys(out):
    ps1 = (out / "install-votalai-guardrails.ps1").read_text()
    # read_bytes: read_text would turn the CRLF line endings regedit needs into \n.
    reg = (out / "votalai-guardrails.reg").read_bytes().decode()
    for browser in ("Google\\Chrome", "Microsoft\\Edge"):
        assert f"Policies\\{browser}\\ExtensionInstallForcelist" in reg
        assert f"Policies\\{browser}\\3rdparty\\extensions\\{EXT}\\policy" in reg
    assert 'foreach ($Browser in @("Google\\Chrome", "Microsoft\\Edge"))' in ps1
    assert "\\3rdparty\\extensions\\$Id\\policy" in ps1
    assert f'$Force = "{FORCE}"' in ps1
    assert 'throw "Set `$TenantKey' in ps1          # refuses to run with the placeholder
    assert reg.startswith("Windows Registry Editor Version 5.00\r\n")
    assert f'"1"="{FORCE}"' in reg
    # Boolean and integer settings are REG_DWORD, as Chrome and Edge read them.
    assert reg.count('"failOpen"=dword:00000000') == 2
    assert reg.count('"timeoutMs"=dword:0000afc8') == 2
    assert "-Name failOpen -Value 0 -PropertyType DWord" in ps1
    assert "-Name timeoutMs -Value 45000 -PropertyType DWord" in ps1


def test_linux_and_google_admin_files(out):
    linux = json.loads((out / "votalai-guardrails-linux.json").read_text())
    assert linux["ExtensionInstallForcelist"] == [FORCE]
    assert linux["3rdparty"]["extensions"][EXT]["tenantKey"] == "REPLACE_WITH_TENANT_KEY"
    assert linux["3rdparty"]["extensions"][EXT]["failOpen"] is False
    admin = json.loads((out / "google-admin-policy.json").read_text())
    assert admin["mode"] == {"Value": "enforce"}
    assert admin["failOpen"] == {"Value": False} and admin["timeoutMs"] == {"Value": 45000}


def test_readme_names_the_id_url_and_placeholders(out):
    text = (out / "README.txt").read_text()
    assert FORCE in text and "REPLACE_WITH_TENANT_KEY" in text
    assert "—" not in text


def test_no_real_key_and_bad_input_is_refused(out, tmp_path):
    for f in out.iterdir():
        assert "bank-co" not in f.read_text(errors="replace")
    with pytest.raises(SystemExit, match="32 letters"):
        mdm.main(["--id", "nope", "--update-url", URL, "--out", str(tmp_path / "x")])
    with pytest.raises(SystemExit, match="https"):
        mdm.main(["--id", EXT, "--update-url", "http://x/update.xml", "--out", str(tmp_path / "y")])


def test_ready_made_mac_profiles_leave_only_the_tenant_key(out):
    """One file per MDM, its own user and device variables filled in: the
    tenant key is the only thing left to replace. Same identifier and UUIDs as
    the generic profile, so uploading one over the other replaces it."""
    generic = plistlib.loads((out / "votalai-guardrails.mobileconfig").read_bytes())
    want = {"intune": ("{{userprincipalname}}", "{{serialnumber}}"),
            "jamf": ("$EMAIL", "$SERIALNUMBER"),
            "kandji": ("$EMAIL", "$SERIAL_NUMBER")}
    assert set(mdm.MAC_MDM_VARIABLES) == set(want)
    for name, (user, device) in want.items():
        raw = (out / f"votalai-guardrails-{name}.mobileconfig").read_bytes()
        p = plistlib.loads(raw)
        assert b"REPLACE_WITH_USER_ID" not in raw and b"REPLACE_WITH_DEVICE_ID" not in raw
        assert raw.count(b"REPLACE_WITH_TENANT_KEY") == 2           # Chrome and Edge
        cfgs = [x for x in p["PayloadContent"] if ".extensions." in x["PayloadType"]]
        assert len(cfgs) == 2
        for c in cfgs:
            assert (c["userId"], c["deviceId"]) == (user, device)
        assert p["PayloadIdentifier"] == generic["PayloadIdentifier"]
        assert [x["PayloadUUID"] for x in p["PayloadContent"]] == \
               [x["PayloadUUID"] for x in generic["PayloadContent"]]


def test_detection_scripts_ship_with_the_mdm_files(out):
    win = (out / "detect.ps1").read_text()
    mac = (out / "detect-macos.sh").read_text()
    assert EXT in win and EXT in mac
    assert win == (ROOT / "examples/browser-extension/policy/windows/installer/detect.ps1").read_text()
    readme = (out / "README.txt").read_text()
    for f in ("detect.ps1", "detect-macos.sh", "votalai-guardrails-intune.mobileconfig",
              "votalai-guardrails-jamf.mobileconfig", "votalai-guardrails-kandji.mobileconfig",
              mdm.MSI_NAME, "TENANTKEY=<your key>"):
        assert f in readme, f


def test_the_windows_script_never_recreates_an_existing_key(out):
    """New-Item -Force on a registry key that exists recreates it and drops
    every value in it: other companies' forced extensions, or the settings an
    MDM wrote. Found by the MSI's CI test; this script had it too."""
    ps1 = (out / "install-votalai-guardrails.ps1").read_text()
    for line in ps1.splitlines():
        if re.search(r"\bNew-Item\b(?!Property)", line) and not line.lstrip().startswith("#"):
            assert "if (-not (Test-Path" in line, line


# ── Firefox on Mac (docs/specs/extension-mdm-firefox-mac.md) ─────────────────

FIREFOX_FILES = ["votalai-guardrails-firefox.mobileconfig",
                 *[f"votalai-guardrails-firefox-{m}.mobileconfig" for m in ("intune", "jamf", "kandji")]]


def _packer():
    spec = importlib.util.spec_from_file_location("pack_extension", ROOT / "scripts" / "pack_extension.py")
    pe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pe)
    return pe


def test_firefox_profiles_install_and_configure_the_add_on(out):
    assert mdm.GECKO_ID == _packer().GECKO_ID
    want = {"votalai-guardrails-firefox.mobileconfig": ("REPLACE_WITH_USER_ID", "REPLACE_WITH_DEVICE_ID"),
            **{f"votalai-guardrails-firefox-{m}.mobileconfig": (v["user_id"], v["device_id"])
               for m, v in mdm.MAC_MDM_VARIABLES.items()}}
    assert sorted(want) == sorted(FIREFOX_FILES)
    for name, (user, device) in want.items():
        raw = (out / name).read_bytes()
        p = plistlib.loads(raw)
        assert p["PayloadType"] == "Configuration" and p["PayloadScope"] == "System"
        assert p["PayloadRemovalDisallowed"] is True
        (ff,) = p["PayloadContent"]
        assert ff["PayloadType"] == "org.mozilla.firefox"
        # Without it Firefox on macOS ignores the whole domain.
        assert ff["EnterprisePoliciesEnabled"] is True
        assert ff["ExtensionSettings"] == {mdm.GECKO_ID: {
            "installation_mode": "force_installed",
            "install_url": "https://storage.googleapis.com/votal-public/extension/firefox/votalai-guardrails.xpi"}}
        cfg = ff["3rdparty"]["Extensions"][mdm.GECKO_ID]
        assert cfg == mdm.settings(user, device)
        # Real plist types: policy locks them, and Firefox reads true as true.
        assert cfg["failOpen"] is False and cfg["timeoutMs"] == 45000
        assert raw.count(b"REPLACE_WITH_TENANT_KEY") == 1


def test_firefox_profiles_share_ids_and_never_touch_the_chrome_profile(out, tmp_path_factory):
    """Uploading one Firefox file over another replaces it; it never replaces
    the Chrome and Edge profile, which stays exactly as customers deployed it."""
    profiles = [plistlib.loads((out / f).read_bytes()) for f in FIREFOX_FILES]
    assert len({p["PayloadIdentifier"] for p in profiles}) == 1
    assert len({p["PayloadUUID"] for p in profiles}) == 1
    assert len({p["PayloadContent"][0]["PayloadUUID"] for p in profiles}) == 1
    chrome = plistlib.loads((out / "votalai-guardrails.mobileconfig").read_bytes())
    chrome_ids = {chrome["PayloadUUID"], *(x["PayloadUUID"] for x in chrome["PayloadContent"])}
    assert profiles[0]["PayloadUUID"] not in chrome_ids
    assert profiles[0]["PayloadIdentifier"] != chrome["PayloadIdentifier"]
    assert all(x["PayloadType"] != "org.mozilla.firefox" for x in chrome["PayloadContent"])
    again = tmp_path_factory.mktemp("again-ff")
    mdm.main(["--id", EXT, "--update-url", URL, "--out", str(again)])
    for f in FIREFOX_FILES:
        assert (out / f).read_bytes() == (again / f).read_bytes()


def test_a_self_hosted_location_gets_its_own_xpi_url():
    p = plistlib.loads(mdm.firefox_mobileconfig(EXT, "https://dl.example.com/ext/update.xml"))
    url = p["PayloadContent"][0]["ExtensionSettings"][mdm.GECKO_ID]["install_url"]
    assert url == "https://dl.example.com/ext/firefox/votalai-guardrails.xpi"


def test_readme_names_the_firefox_profiles(out):
    text = (out / "README.txt").read_text()
    for f in FIREFOX_FILES + ["detect-macos.sh firefox", "/firefox/votalai-guardrails.xpi"]:
        assert f in text, f


@pytest.mark.skipif(not pathlib.Path("/usr/bin/plutil").exists(), reason="macOS only")
def test_plutil_accepts_every_profile(out):
    import subprocess
    for f in sorted(out.glob("*.mobileconfig")):
        subprocess.run(["plutil", "-lint", str(f)], check=True, capture_output=True)
