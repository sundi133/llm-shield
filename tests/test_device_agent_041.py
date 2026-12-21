"""Agent 0.4.1: the fixes found installing 0.4.0 on a MacBook by hand.

1. The frozen agent could not verify Shield's certificate (no CA bundle at the
   build machine's OpenSSL paths), so it never enrolled.
2. Ollama would not start under launchd ("$HOME is not defined"). Its tests
   went with Ollama in 0.5.3 (docs/specs/device-agent-no-local-model.md).
3. A Mac kit's profile cannot be installed by hand: macOS accepts the managed
   login item only from an MDM server. Kits now carry a test profile without it.
"""
from __future__ import annotations

import os
import plistlib
import ssl
import urllib.request

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_rollout import TOKEN, kit_req, root_pem  # noqa: F401  (fixture)
from core.dlp import rollout_kit as rk
from votal_device_agent import tls
from votal_device_agent import agent as agent_mod
from votal_device_agent import sync


@pytest.fixture(autouse=True)
def _fresh_tls():
    tls.reset()
    yield
    tls.reset()


# ── 1. TLS for the agent's own calls ─────────────────────────────────


def test_certifi_bundle_is_added_when_present():
    import certifi
    assert certifi.where() in tls.cafiles("Linux")


def test_mac_adds_apples_bundle_when_it_exists(tmp_path, monkeypatch):
    bundle = tmp_path / "cert.pem"
    bundle.write_text("x")
    monkeypatch.setattr(tls, "MAC_BUNDLE", str(bundle))
    assert str(bundle) in tls.cafiles("Darwin")
    assert str(bundle) not in tls.cafiles("Windows")


def test_missing_files_are_skipped(monkeypatch):
    monkeypatch.setattr(tls, "MAC_BUNDLE", "/nonexistent/cert.pem")
    tls.add_cafile("/nonexistent/vpn.pem")
    assert all(os.path.isfile(p) for p in tls.cafiles("Darwin"))


def test_vpn_roots_are_added_and_rebuild_the_context(tmp_path):
    first = tls.context()
    import certifi
    vpn = tmp_path / "upstream-ca.pem"
    vpn.write_bytes(open(certifi.where(), "rb").read())
    tls.add_cafile(str(vpn))
    assert str(vpn) in tls.cafiles()
    assert tls.context() is not first
    tls.add_cafile(None)                   # no upstream file: nothing changes
    assert str(vpn) in tls.cafiles()


def test_context_verifies_and_holds_roots():
    ctx = tls.context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.cert_store_stats()["x509_ca"] > 0
    assert tls.context() is ctx            # built once


def test_a_bad_extra_bundle_does_not_break_the_context(tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    tls.add_cafile(str(bad))
    assert tls.context().cert_store_stats()["x509_ca"] > 0


class _Resp:
    status = 200
    headers = {}

    def read(self):
        return b"{}"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("call", [
    lambda: sync._urllib("GET", "https://shield.example/v1/edge/dlp-bundle", {}, None),
    lambda: agent_mod._hook_urllib("POST", "https://shield.example/v1/shield/hooks/claude-code",
                                   {}, b"{}"),
])
def test_shield_calls_use_the_agent_tls_context(monkeypatch, call):
    seen = {}

    def fake_urlopen(req, timeout=None, context=None):
        seen["context"] = context
        return _Resp()
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    call()
    assert seen["context"] is tls.context()


# ── 3. The Mac kit's test profile ────────────────────────────────────


def _types(profile: bytes) -> list[str]:
    return [p["PayloadType"] for p in plistlib.loads(profile)["PayloadContent"]]


def test_test_profile_is_the_mdm_profile_without_the_login_item(root_pem):
    req = kit_req(root_pem)
    files = rk.files(req)
    mdm = files[f"macos/{rk.PROFILE_NAME}"]
    test = files[f"macos/{rk.TEST_PROFILE_NAME}"]
    mdm_only = ("com.apple.servicemanagement", "com.apple.notificationsettings",
                "com.google.Chrome", "com.microsoft.Edge")
    assert all(x in _types(mdm) and x not in _types(test) for x in mdm_only)
    assert [t for t in _types(mdm) if t not in mdm_only] == _types(test)
    m, t = plistlib.loads(mdm), plistlib.loads(test)
    # Same identifier: the MDM profile replaces the test one later.
    assert m["PayloadIdentifier"] == t["PayloadIdentifier"]
    assert m["PayloadUUID"] != t["PayloadUUID"]
    assert "without MDM" in t["PayloadDisplayName"]


def test_test_profile_carries_the_token_and_is_listed(root_pem):
    files = rk.files(kit_req(root_pem))
    assert TOKEN.encode() in files[f"macos/{rk.TEST_PROFILE_NAME}"]
    assert f"macos/{rk.TEST_PROFILE_NAME}" in rk.TOKEN_FILES
    assert rk.TEST_PROFILE_NAME in files["SECURITY.txt"].decode()


def test_mac_readme_explains_the_test_profile(root_pem):
    readme = rk.files(kit_req(root_pem))["README.md"].decode()
    assert "Try it on one Mac first (no MDM)" in readme and rk.TEST_PROFILE_NAME in readme


def test_windows_only_kits_have_no_test_profile(root_pem):
    files = rk.files(kit_req(root_pem, mdm="rmm", agent_version="0.4.1"))
    assert not any(n.startswith("macos/") for n in files)
    assert "Try it on one Mac first" not in files["README.md"].decode()


def _payload(profile: bytes, ptype: str) -> dict:
    return next(p for p in plistlib.loads(profile)["PayloadContent"]
                if p["PayloadType"] == ptype)


def test_test_profile_does_not_force_install_the_extension(root_pem):
    """Chrome and Edge honour an off-store forcelist only on an MDM-enrolled
    Mac. From a hand-installed profile the entry is [BLOCKED] and still claims
    the extension's id, so Chrome stops loading the unpacked copy (same id from
    extension 1.6.8) and the test Mac ends up with no extension at all."""
    files = rk.files(kit_req(root_pem))
    mdm = files[f"macos/{rk.PROFILE_NAME}"]
    test = files[f"macos/{rk.TEST_PROFILE_NAME}"]
    assert b"ExtensionInstallForcelist" not in test
    assert b"update.xml" not in test
    # The MDM profile still force-installs it.
    for browser in ("com.google.Chrome", "com.microsoft.Edge"):
        force = _payload(mdm, browser)["ExtensionInstallForcelist"]
        assert force and all(x.endswith(";" + rk.VOTAL_EXTENSION_UPDATE_URL) for x in force)
    # The agent still knows the extension's id, so the unpacked copy, which
    # has the same id, can reach it.
    assert _payload(test, "ai.votal.device-agent")["ExtensionIDs"] == \
        _payload(mdm, "ai.votal.device-agent")["ExtensionIDs"]
    assert "browser extension" not in plistlib.loads(test)["PayloadDescription"]


def test_mac_readme_says_to_load_the_extension_unpacked_on_the_test_mac(root_pem):
    readme = rk.files(kit_req(root_pem))["README.md"].decode()
    assert "Load unpacked" in readme and "BLOCKED" in readme


def test_mac_readme_test_steps_link_the_zip_and_list_checks(root_pem):
    req = kit_req(root_pem)
    readme = rk.files(req)["README.md"].decode()
    page = rk._values(req)["release_page"]
    assert page.startswith("https://") and page in readme
    assert "votalai-guardrails-<version>.zip" in readme
    assert "edge://extensions" in readme and "### Check it" in readme
    assert rk.VOTAL_EXTENSION_ID in readme


def test_rmm_readme_says_how_to_test_on_an_unmanaged_pc(root_pem):
    """On a workgroup PC the MSI's forcelist is [BLOCKED] and removes an
    unpacked copy. machine_policies forces only with ExtensionUpdateURL, so
    the test drops EXTENSIONUPDATEURL and keeps EXTENSIONIDS (the native host
    allowlist) for the unpacked copy to reach the agent."""
    files = rk.files(kit_req(root_pem, mdm="rmm", agent_version="0.8.4"))
    readme = files["README.md"].decode()
    assert "dsregcmd /status" in readme
    assert "remove ` EXTENSIONUPDATEURL=...`" in readme and "keep `EXTENSIONIDS=`" in readme
    assert "Load unpacked" in readme and "[BLOCKED]" in readme
    # The words the README tells you to edit are the ones the command has.
    cmd = files["windows/install-command.txt"].decode()
    assert " EXTENSIONUPDATEURL=" in cmd and " EXTENSIONIDS=" in cmd


def test_rmm_readme_from_0_16_3_says_the_installer_checks(root_pem):
    """docs/specs/windows-extension-forcelist-managed.md: from 0.16.3 the
    installer skips the forcelist on a PC the browser would block it on, so
    the line runs as it is and the README no longer says to edit it."""
    readme = rk.files(kit_req(root_pem, mdm="rmm", agent_version="0.16.3"))["README.md"].decode()
    assert "Run the line as it is either way" in readme and "skipped (PC not domain-joined" in readme
    assert "remove ` EXTENSIONUPDATEURL=...`" not in readme and "dsregcmd" not in readme
    assert "Load unpacked" in readme
