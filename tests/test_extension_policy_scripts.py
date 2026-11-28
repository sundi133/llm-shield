"""Browser policy for the extension: the admin scripts and the Firefox install
guide (docs/specs/firefox-extension.md, task 3).

The Firefox add-on id is fixed in three places besides the packager: both
scripts and the guide. A drift means a policy keyed by an id no extension
has, which fails silently, so they are checked against pack_extension.
"""

import importlib.util
import json
import pathlib
import plistlib
import re
import shutil
import subprocess
import zipfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY = ROOT / "examples" / "browser-extension" / "policy"
MAC = POLICY / "macos" / "make-extension-profile.sh"
WIN = POLICY / "windows" / "set-extension-policy.ps1"
GUIDE = ROOT / "docs" / "firefox-extension-install.md"
_spec = importlib.util.spec_from_file_location("pack_extension", ROOT / "scripts" / "pack_extension.py")
pe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pe)


def test_the_firefox_id_is_the_packagers_everywhere():
    assert re.search(r'^FIREFOX_ID="([^"]+)"', MAC.read_text(), re.M).group(1) == pe.GECKO_ID
    assert re.search(r'^\$FirefoxId = "([^"]+)"', WIN.read_text(), re.M).group(1) == pe.GECKO_ID
    guide = GUIDE.read_text()
    ids = set(re.findall(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", guide))
    assert ids == {pe.GECKO_ID}
    assert f"Firefox {pe.FIREFOX_MIN_VERSION.split('.')[0]} or later" in guide


def test_the_guide_is_customer_ready():
    guide = GUIDE.read_text()
    assert "—" not in guide  # no em dashes in customer-facing docs
    assert f"web-ext@" in guide and "--channel=unlisted" in guide
    # Its policies.json example is valid JSON with both policies.
    block = re.search(r"```json\n(.*?)```", guide, re.S).group(1)
    policies = json.loads(block)["policies"]
    assert pe.GECKO_ID in policies["ExtensionSettings"]
    assert policies["ExtensionSettings"][pe.GECKO_ID]["installation_mode"] == "force_installed"
    assert set(policies["3rdparty"]["Extensions"][pe.GECKO_ID]) >= {"shieldUrl", "tenantKey", "mode"}
    readme = (ROOT / "examples" / "browser-extension" / "README.md").read_text()
    assert "docs/firefox-extension-install.md" in readme


def test_windows_script_writes_each_browsers_policy_key():
    ps = WIN.read_text()
    assert r"HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\$ExtensionId\policy" in ps
    assert r"HKLM:\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\$ExtensionId\policy" in ps
    assert r"HKLM:\SOFTWARE\Policies\Mozilla\Firefox\3rdparty\Extensions\$FirefoxId" in ps
    assert '"Chrome", "Edge", "Firefox", "All"' in ps
    assert "tenantKey" not in ps  # names only, never the key


needs_sh = pytest.mark.skipif(not (shutil.which("sh") and shutil.which("uuidgen")),
                              reason="needs sh and uuidgen")


def _profile(tmp_path, *args):
    out = tmp_path / "p.mobileconfig"
    r = subprocess.run(["sh", str(MAC), *args, "-o", str(out)], capture_output=True, text=True)
    return r, (plistlib.loads(out.read_bytes()) if out.exists() and r.returncode == 0 else None)


@needs_sh
def test_macos_profile_covers_firefox_and_escapes_values(tmp_path):
    r, p = _profile(tmp_path, "-u", "R&D <arao>", "-d", "LT-042")
    assert r.returncode == 0, r.stderr
    types = [c["PayloadType"] for c in p["PayloadContent"]]
    assert types == ["org.mozilla.firefox"]
    ff = p["PayloadContent"][0]
    assert ff["EnterprisePoliciesEnabled"] is True
    assert ff["3rdparty"]["Extensions"][pe.GECKO_ID] == {"userId": "R&D <arao>", "deviceId": "LT-042"}
    assert len({c["PayloadUUID"] for c in p["PayloadContent"]} | {p["PayloadUUID"]}) == 2
    assert "tenantKey" not in MAC.read_text()


@needs_sh
def test_macos_profile_adds_chrome_and_edge_with_their_id(tmp_path):
    cid = "abcdefghijklmnopabcdefghijklmnop"
    r, p = _profile(tmp_path, "-c", cid, "-u", "arao", "-d", "LT-042")
    assert r.returncode == 0, r.stderr
    by_type = {c["PayloadType"]: c for c in p["PayloadContent"]}
    assert set(by_type) == {f"com.google.Chrome.extensions.{cid}", f"com.microsoft.Edge.extensions.{cid}",
                            "org.mozilla.firefox"}
    assert by_type[f"com.google.Chrome.extensions.{cid}"]["userId"] == "arao"
    bad, _ = _profile(tmp_path, "-c", "NOTANID", "-u", "a", "-d", "b")
    assert bad.returncode == 1 and "32 letters" in bad.stderr


def test_policy_scripts_are_not_shipped_in_the_packages(tmp_path):
    names = zipfile.ZipFile(pe.build_firefox(pe.DEFAULT_SRC, tmp_path, None)["xpi"]).namelist()
    assert not [n for n in names if n.startswith("policy/")]
    assert not [n for n in zipfile.ZipFile(__import__("io").BytesIO(pe.build_zip(pe.DEFAULT_SRC))).namelist()
                if n.startswith("policy/")]
