"""The Windows installer's machine policies (docs/specs/rmm-kit-codex-hooks.md
task 1): proxy, Firefox and extension policies from MSI properties, written by
install-hooks and taken away by uninstall-hooks, the same values as the
rollout kit's Intune scripts."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_packaging import PACKAGING, SETTINGS, Recorder, tmp_paths
from tests.test_device_rollout import kit_req
from core.dlp import rollout_kit as rk
from votal_device_agent import installed
from votal_device_agent.platform import machine_policies as mp
from votal_device_agent.platform import managed

EXT = "gcbcablddjeicimnfipalnckffoiihnb"
URL = "https://storage.googleapis.com/votal-public/extension/update.xml"
ALL = {"IncludeProxy": "1", "IncludeFirefox": "1", "ExtensionIDs": [EXT], "ExtensionUpdateURL": URL}


def _dump(reg) -> str:
    return json.dumps(reg.data, sort_keys=True, default=lambda b: bytes(b).hex())


class NoRegistry:
    """Any registry access fails the test: nothing asked must touch nothing."""

    def __getattr__(self, name):
        raise AssertionError(f"registry used: {name}")


def test_nothing_asked_writes_nothing_and_needs_no_registry(tmp_path):
    for settings in ({}, {"ExtensionIDs": [EXT]}, {"IncludeProxy": "0", "IncludeFirefox": ""}):
        assert mp.apply(settings, tmp_path, NoRegistry()) == {"set": 0, "kept": 0, "removed": 0}
        assert mp.status(settings, NoRegistry()) == []
    assert mp.remove(tmp_path, NoRegistry()) == 0


def test_older_kits_extension_ids_alone_do_not_force_the_extension():
    # Old kits pass EXTENSIONIDS for the native host only, and may install the
    # extension from a store at another URL: forcing ours would replace it.
    assert mp.wanted({"ExtensionIDs": [EXT]}) == []


def test_each_property_writes_its_own_policies(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply({"IncludeProxy": "1"}, tmp_path, reg)
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == ("sz", mp.PAC_URL)
    assert reg.get(mp.INTERNET_POLICY, "ProxySettingsPerUser") == ("dword", 0)
    assert not reg.values(mp.FIREFOX) and not reg.values(mp.FORCELISTS[0])

    reg = mp.FakeRegistry()
    mp.apply({"IncludeFirefox": "1"}, tmp_path / "b", reg)
    assert reg.get(mp.FIREFOX + r"\Certificates", "ImportEnterpriseRoots") == ("dword", 1)
    assert reg.get(mp.FIREFOX, "Preferences") == ("multi_sz", [mp.FIREFOX_PREFERENCES])
    assert not reg.values(mp.FIREFOX + r"\Proxy")              # no proxy asked: none for Firefox
    assert not reg.values(mp.INTERNET_MACHINE)

    reg = mp.FakeRegistry()
    mp.apply({"ExtensionIDs": [EXT], "ExtensionUpdateURL": URL}, tmp_path / "c", reg)
    for key in mp.FORCELISTS:
        assert reg.values(key) == {"1": ("sz", f"{EXT};{URL}")}


def test_firefox_follows_the_proxy_when_both_are_asked(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply(ALL, tmp_path, reg)
    fp = reg.values(mp.FIREFOX + r"\Proxy")
    assert fp == {"Mode": ("sz", "autoConfig"), "AutoConfigURL": ("sz", mp.PAC_URL),
                  "Locked": ("dword", 1)}


def test_forcelists_keep_other_entries_and_replace_ours_from_elsewhere(tmp_path):
    other = "abcdefghijklmnopabcdefghijklmnop;https://corp.example/u.xml"
    store = f"{EXT};https://clients2.google.com/service/update2/crx"
    reg = mp.FakeRegistry({mp.FORCELISTS[0]: {"1": ("sz", other), "2": ("sz", store)},
                           mp.FORCELISTS[1]: {"1": ("sz", other), "3": ("sz", "x;y")}})
    mp.apply(ALL, tmp_path, reg)
    assert reg.values(mp.FORCELISTS[0]) == {"1": ("sz", other), "2": ("sz", f"{EXT};{URL}")}
    assert reg.values(mp.FORCELISTS[1]) == {"1": ("sz", other), "3": ("sz", "x;y"),
                                            "2": ("sz", f"{EXT};{URL}")}
    mp.remove(tmp_path, reg)
    # Uninstall gives back the store entry it replaced and removes the one it added.
    assert reg.values(mp.FORCELISTS[0]) == {"1": ("sz", other), "2": ("sz", store)}
    assert reg.values(mp.FORCELISTS[1]) == {"1": ("sz", other), "3": ("sz", "x;y")}


def test_a_company_pac_is_restored_on_uninstall(tmp_path):
    reg = mp.FakeRegistry({mp.INTERNET_MACHINE: {"AutoConfigURL": ("sz", "http://corp/pac")}})
    mp.apply({"IncludeProxy": "1"}, tmp_path, reg)
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == ("sz", mp.PAC_URL)
    assert mp.remove(tmp_path, reg) == 3
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == ("sz", "http://corp/pac")
    assert reg.get(mp.INTERNET_POLICY, "ProxySettingsPerUser") is None
    assert not (tmp_path / mp.STATE_FILE).exists()


def test_values_that_already_held_ours_are_not_ours(tmp_path):
    # An Intune script set them first: uninstalling the MSI must leave them.
    reg = mp.FakeRegistry()
    mp.apply({"IncludeProxy": "1"}, tmp_path / "script", reg)       # stands in for set-pac.ps1
    (tmp_path / "script" / mp.STATE_FILE).unlink()
    counts = mp.apply({"IncludeProxy": "1"}, tmp_path, reg)
    assert counts == {"set": 0, "kept": 3, "removed": 0}
    assert mp.remove(tmp_path, reg) == 0
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == ("sz", mp.PAC_URL)


def test_a_value_changed_since_is_left_alone(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply({"IncludeProxy": "1"}, tmp_path, reg)
    reg.set(mp.INTERNET_MACHINE, "AutoConfigURL", "sz", "http://changed/pac")
    mp.remove(tmp_path, reg)
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == ("sz", "http://changed/pac")


def test_rerun_is_idempotent_and_upgrade_drops_what_is_no_longer_asked(tmp_path):
    reg = mp.FakeRegistry()
    first = mp.apply(ALL, tmp_path, reg)
    snapshot = _dump(reg)
    assert first["set"] == 10
    assert mp.apply(ALL, tmp_path, reg) == {"set": 0, "kept": 10, "removed": 0}
    assert _dump(reg) == snapshot
    # Upgrade without Firefox: its policy goes; the rest stays and stays ours.
    counts = mp.apply({**ALL, "IncludeFirefox": "0"}, tmp_path, reg)
    assert counts["removed"] == 5 and not reg.values(mp.FIREFOX)
    assert mp.remove(tmp_path, reg) == 5
    assert all(not v for v in reg.data.values())


def test_a_new_update_url_at_upgrade_replaces_ours_and_keeps_the_first_prior(tmp_path):
    store = f"{EXT};https://clients2.google.com/service/update2/crx"
    reg = mp.FakeRegistry({mp.FORCELISTS[0]: {"1": ("sz", store)}})
    mp.apply({"ExtensionIDs": [EXT], "ExtensionUpdateURL": URL}, tmp_path, reg)
    mp.apply({"ExtensionIDs": [EXT], "ExtensionUpdateURL": "https://new.example/u.xml"}, tmp_path, reg)
    assert reg.values(mp.FORCELISTS[0]) == {"1": ("sz", f"{EXT};https://new.example/u.xml")}
    mp.remove(tmp_path, reg)
    assert reg.values(mp.FORCELISTS[0]) == {"1": ("sz", store)}


def test_status_names_what_is_missing():
    reg = mp.FakeRegistry()
    assert {name for name, ok, _ in mp.status(ALL, reg)} == {
        "proxy set by install", "Firefox policy set by install", "extension forced"}
    assert not any(ok for _, ok, _ in mp.status(ALL, reg))
    mp.apply(ALL, __import__("pathlib").Path(__import__("tempfile").mkdtemp()), reg)
    assert all(ok for _, ok, _ in mp.status(ALL, reg))
    reg.delete(mp.INTERNET_MACHINE, "AutoConfigURL")
    line = [l for l in mp.status(ALL, reg) if l[0] == "proxy set by install"][0]
    assert not line[1] and "AutoConfigURL" in line[2]


# ── the same values as the Intune scripts ────────────────────────────


def _script_text(**over) -> str:
    files = rk.files(kit_req({"pem": "", "fingerprint_sha256": ""}, mdm="intune", platforms=("windows",), **over))
    return "\n".join(v.decode() for k, v in files.items() if k.endswith(".ps1"))


def test_the_same_values_as_the_kit_scripts():
    assert mp.PAC_URL == rk.PAC_URL and mp.LOCAL_PORT == rk.LOCAL_PORT
    assert mp.FIREFOX_HTTP3_PREF == rk.FIREFOX_HTTP3_PREF
    text = _script_text(extension_ids=[EXT], include_proxy=True, include_firefox=True)
    text = text.replace("$Firefox\\", "HKLM:\\" + mp.FIREFOX + "\\").replace(
        "-Path $Firefox ", f"-Path HKLM:\\{mp.FIREFOX} ")
    for e in mp.wanted(ALL):
        if e.kind == mp.BINARY_PAC:      # the connection record: same flag, same URL
            assert '$Conn = "$Machine\Connections"' in text
            assert f'-Name "{e.name}"' in text and "-bor 4" in text
            assert f'$PacUrl = "{e.value}"' in text
        elif e.name:
            assert f"HKLM:\\{e.key}" in text, e.key
            assert f'-Name "{e.name}"' in text, e.name
            if e.kind == "sz" and e.key != mp.FIREFOX:
                assert str(e.value) in text, e.value
        else:
            assert f"HKLM:\\{e.key}" in text
    assert mp.FIREFOX_PREFERENCES in text
    assert f"$Id;{rk.VOTAL_EXTENSION_UPDATE_URL}" in text and rk.VOTAL_EXTENSION_UPDATE_URL == URL


# ── settings, installer, install and verify ──────────────────────────


@pytest.mark.parametrize("change, needle", [
    ({"IncludeProxy": "maybe"}, "IncludeProxy"),
    ({"IncludeFirefox": "2"}, "IncludeFirefox"),
    ({"ExtensionUpdateURL": "http://example.com/u.xml"}, "ExtensionUpdateURL"),
])
def test_installer_settings_are_validated(change, needle):
    with pytest.raises(managed.ManagedError) as e:
        managed.validate({**SETTINGS, **change})
    assert needle in str(e.value)
    managed.validate({**SETTINGS, "IncludeProxy": "1", "IncludeFirefox": "0",
                      "ExtensionUpdateURL": URL})


def test_windows_reads_the_new_values_from_the_policy_key():
    m = managed.read_windows(lambda key: {"ShieldURL": "https://x", "IncludeProxy": "1",
                                          "IncludeFirefox": "", "ExtensionUpdateURL": URL})
    assert m == {"ShieldURL": "https://x", "IncludeProxy": "1", "ExtensionUpdateURL": URL}


def test_msi_properties_map_to_the_policy_key():
    ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
    root = ET.parse(PACKAGING / "windows" / "votal-device-agent.wxs").getroot()
    props = {p.get("Id"): p for p in root.findall(".//w:Property", ns)}
    values = {v.get("Name"): v.get("Value") for v in root.findall(".//w:RegistryValue", ns)}
    for prop, name in (("INCLUDEPROXY", "IncludeProxy"), ("INCLUDEFIREFOX", "IncludeFirefox"),
                       ("EXTENSIONUPDATEURL", "ExtensionUpdateURL")):
        assert props[prop].get("Secure") == "yes"
        assert values[name] == f"[{prop}]" and name in managed.KEYS
    assert props["ENROLLMENTTOKEN"].get("Hidden") == "yes"
    actions = {a.get("Id"): a for a in root.findall(".//w:CustomAction", ns)}
    for a in actions.values():          # SYSTEM, after the files: unchanged
        assert a.get("Execute") == "deferred" and a.get("Impersonate") == "no"


def test_install_and_uninstall_hooks_set_and_take_away_the_policies(tmp_path):
    p = tmp_paths(tmp_path)
    reg = mp.FakeRegistry()
    out = installed.install_hooks(os_name="windows", p=p, settings={**SETTINGS, **ALL},
                                  run=Recorder(), registry=reg)
    assert out["machine_policies"]["set"] == 10
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == ("sz", mp.PAC_URL)
    installed.uninstall_hooks(os_name="windows", p=p, run=Recorder(), registry=reg)
    assert all(not v for v in reg.data.values())


def test_a_registry_failure_never_fails_the_install(tmp_path):
    class Broken(mp.FakeRegistry):
        def set(self, *a):
            raise PermissionError("denied")
    out = installed.install_hooks(os_name="windows", p=tmp_paths(tmp_path),
                                  settings={**SETTINGS, **ALL}, run=Recorder(), registry=Broken())
    assert out["machine_policies"].startswith("failed: PermissionError")


def test_verify_reports_the_installer_policies(tmp_path, monkeypatch):
    p = tmp_paths(tmp_path)
    monkeypatch.setattr(managed, "read", lambda os_name, **kw: {**SETTINGS, **ALL})
    reg = mp.FakeRegistry()
    _ok, checks = installed.verify(os_name="windows", p=p, run=Recorder([(1, b"", b"")] * 10),
                                   local=lambda *a: (_ for _ in ()).throw(OSError()), registry=reg)
    names = {c[0]: c[1] for c in checks}
    assert names["proxy set by install"] is False and names["extension forced"] is False
    mp.apply({**SETTINGS, **ALL}, p.state_dir, reg)
    _ok, checks = installed.verify(os_name="windows", p=p, run=Recorder([(1, b"", b"")] * 10),
                                   local=lambda *a: (_ for _ in ()).throw(OSError()), registry=reg)
    names = {c[0]: c[1] for c in checks}
    assert names["proxy set by install"] and names["Firefox policy set by install"]
    assert names["extension forced"]


def test_the_windows_ci_job_runs_the_real_registry_test():
    wf = (PACKAGING.parents[2] / ".github" / "workflows" / "test.yml").read_text()
    job = wf[wf.index("hook-windows:"):wf.index("hook-kit-linux:")]
    assert "tests/test_machine_policies_windows.py" in job
    assert "tests/test_win_managed_windows.py" in job
