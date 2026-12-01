"""Agent 0.4.1: the fixes found installing 0.4.0 on a MacBook by hand.

1. The frozen agent could not verify Shield's certificate (no CA bundle at the
   build machine's OpenSSL paths), so it never enrolled.
2. Ollama would not start under launchd ("$HOME is not defined").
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
from votal_device_agent.platform.ollama import OllamaSupervisor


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


# ── 2. Ollama under launchd ──────────────────────────────────────────


def test_ollama_gets_a_home_when_the_service_has_none(tmp_path, monkeypatch):
    monkeypatch.delenv("HOME", raising=False)
    sup = OllamaSupervisor("ollama", tmp_path / "models")
    assert sup.env()["HOME"] == str(tmp_path)


def test_ollama_keeps_an_existing_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", "/var/root")
    assert OllamaSupervisor("ollama", tmp_path / "models").env()["HOME"] == "/var/root"


# ── 3. The Mac kit's test profile ────────────────────────────────────


def _types(profile: bytes) -> list[str]:
    return [p["PayloadType"] for p in plistlib.loads(profile)["PayloadContent"]]


def test_test_profile_is_the_mdm_profile_without_the_login_item(root_pem):
    req = kit_req(root_pem)
    files = rk.files(req)
    mdm = files[f"macos/{rk.PROFILE_NAME}"]
    test = files[f"macos/{rk.TEST_PROFILE_NAME}"]
    assert "com.apple.servicemanagement" in _types(mdm)
    assert "com.apple.servicemanagement" not in _types(test)
    assert [t for t in _types(mdm) if t != "com.apple.servicemanagement"] == _types(test)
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
