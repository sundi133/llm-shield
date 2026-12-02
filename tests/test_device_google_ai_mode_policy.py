"""Task 2 of docs/specs/device-agent-google-ai-mode.md: the google_ai_mode
policy switch.

The switch is optional and stored only when on, so a policy that never uses it
keeps its hash and its bundles. When on, www.google.com joins the hosts the
tenant root and each laptop's CA cover, and the hosts kits route, but never the
stored `ai_hosts`: agents before 0.5.7 read `ai_hosts` and would otherwise sweep
every Google request with the DLP rules."""
from __future__ import annotations

import pytest
from cryptography import x509

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, shield)
    shield, shield_app, shield_model)
from tests.test_device_ca import ROOT_URL, _csr, _device, master  # noqa: F401

from core.dlp.device_policy import (
    GOOGLE_AI_MODE_HOST, PolicyError, default_policy, effective_ai_hosts, for_fleet,
    policy_hash, validate_policy)

POLICY_URL = "/v1/tenant/me/dlp-policy"


# ── validation ───────────────────────────────────────────────────────


def test_off_by_default_and_absent_from_the_policy():
    p = validate_policy({})
    assert "google_ai_mode" not in p
    assert GOOGLE_AI_MODE_HOST not in effective_ai_hosts(p)
    assert effective_ai_hosts(p) == p["ai_hosts"]


def test_an_untouched_policy_keeps_its_hash():
    # No new key appears on a policy that never set it, so a stored policy
    # read back (validated again) hashes as it did.
    p = validate_policy({})
    assert set(p) == set(default_policy())
    assert policy_hash(validate_policy(p)) == policy_hash(p)
    on = validate_policy({"google_ai_mode": True})
    assert policy_hash(validate_policy(on)) == policy_hash(on)


def test_switching_it_off_brings_back_the_original_hash():
    base = validate_policy({})
    off = validate_policy({"google_ai_mode": False})
    assert "google_ai_mode" not in off and policy_hash(off) == policy_hash(base)


def test_on_adds_the_host_to_the_effective_hosts_only():
    p = validate_policy({"google_ai_mode": True})
    assert p["google_ai_mode"] is True
    assert GOOGLE_AI_MODE_HOST not in p["ai_hosts"]
    assert GOOGLE_AI_MODE_HOST in effective_ai_hosts(p)
    assert effective_ai_hosts(p) == sorted(effective_ai_hosts(p))


@pytest.mark.parametrize("bad", ["yes", 1, 0, None, [], {}])
def test_only_a_bool(bad):
    with pytest.raises(PolicyError) as e:
        validate_policy({"google_ai_mode": bad})
    assert any("google_ai_mode" in x for x in e.value.errors)


def test_a_hand_added_www_google_com_becomes_the_switch():
    hosts = ["chatgpt.com", "WWW.Google.com"]
    p = validate_policy({"ai_hosts": hosts})
    assert p["ai_hosts"] == ["chatgpt.com"] and p["google_ai_mode"] is True
    assert effective_ai_hosts(p) == ["chatgpt.com", GOOGLE_AI_MODE_HOST]


def test_a_policy_whose_only_host_is_www_google_com_is_left_as_stored():
    # Stored policies are validated on every read: refusing would break the tenant.
    p = validate_policy({"ai_hosts": [GOOGLE_AI_MODE_HOST]})
    assert p["ai_hosts"] == [GOOGLE_AI_MODE_HOST] and "google_ai_mode" not in p


def test_other_google_hosts_are_ordinary_ai_hosts():
    p = validate_policy({"ai_hosts": ["gemini.google.com", "google.com"]})
    assert p["ai_hosts"] == ["gemini.google.com", "google.com"] and "google_ai_mode" not in p


def test_the_fleet_bundle_carries_the_switch_and_keeps_ai_hosts():
    p = validate_policy({"google_ai_mode": True})
    b = for_fleet(p, "sales")
    assert b["google_ai_mode"] is True and b["ai_hosts"] == p["ai_hosts"]
    assert "google_ai_mode" not in for_fleet(validate_policy({}), "sales")


# ── the tenant root and each laptop's CA ─────────────────────────────


def _nc(cert):
    return {n.value for n in cert.extensions.get_extension_for_class(
        x509.NameConstraints).value.permitted_subtrees}


def test_switching_it_on_makes_the_root_stale_until_reissued(shield):
    first = shield.get(ROOT_URL).json()
    assert first["covers_policy"] and GOOGLE_AI_MODE_HOST not in first["hosts"]
    r = shield.put(POLICY_URL, json={"google_ai_mode": True})
    assert r.status_code == 200, r.text
    stale = shield.get(ROOT_URL).json()
    assert not stale["covers_policy"] and stale["missing_hosts"] == [GOOGLE_AI_MODE_HOST]
    again = shield.post(ROOT_URL + "/reissue").json()
    assert GOOGLE_AI_MODE_HOST in again["hosts"]
    assert shield.get(ROOT_URL).json()["covers_policy"]


def test_a_laptop_intermediate_covers_www_google_com_when_on(shield):
    shield.put(POLICY_URL, json={"google_ai_mode": True})
    shield.post(ROOT_URL + "/reissue")
    device = _device(shield)
    body = device.post("/v1/devices/ca", json={"csr_pem": _csr()[1]}).json()
    inter = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
    assert GOOGLE_AI_MODE_HOST in _nc(inter)


def test_the_stored_policy_never_lists_it(shield):
    shield.put(POLICY_URL, json={"google_ai_mode": True})
    got = shield.get(POLICY_URL).json()
    policy = got.get("policy", got)
    assert policy["google_ai_mode"] is True
    assert GOOGLE_AI_MODE_HOST not in policy["ai_hosts"]


# ── rollout kits ─────────────────────────────────────────────────────

from tests.test_device_rollout import KITS, _kit, api  # noqa: E402,F401


def test_a_mac_kit_made_after_switching_on_carries_a_root_that_covers_it(api):
    import plistlib
    _kit(api, mdm="jamf", platforms=["macos"])            # the first root, without it
    assert api.put(POLICY_URL, json={"google_ai_mode": True}).status_code == 200
    r, files = _kit(api, mdm="jamf", platforms=["macos"])
    assert r.headers["X-Votal-Root-Reissued"] == "1"
    prof = plistlib.loads(files["macos/Votal-Device-Agent.mobileconfig"])
    der = next(p for p in prof["PayloadContent"]
               if p["PayloadType"] == "com.apple.security.root")["PayloadContent"]
    assert GOOGLE_AI_MODE_HOST in _nc(x509.load_der_x509_certificate(der))
    kit = api.get(KITS).json()
    assert "www.google.com" not in str(kit.get("stale", ""))
