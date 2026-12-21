"""The Windows agent forces the extension only where the browser honours it
(docs/specs/windows-extension-forcelist-managed.md, task 2)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_machine_policies import ALL, EXT, URL
from tests.test_device_packaging import PACKAGING, SETTINGS, Recorder, tmp_paths
from votal_device_agent import installed
from votal_device_agent.platform import machine_policies as mp
from votal_device_agent.platform import managed

WORKGROUP = {"domain": False, "entra": False, "mdm": False, "cbcm": False}
EXT_ONLY = {"ExtensionIDs": [EXT], "ExtensionUpdateURL": URL}
CHROME, EDGE = mp.FORCELISTS


def _m(**on):
    return {**WORKGROUP, **on}


@pytest.mark.parametrize("found, chrome, edge", [
    (None, "forced", "forced"),                          # could not tell: as before
    (_m(), "skipped:unmanaged", "skipped:unmanaged"),    # workgroup / RMM-only PC
    (_m(domain=True), "forced", "forced"),
    (_m(entra=True), "forced", "forced"),
    (_m(mdm=True), "forced", "forced"),
    (_m(cbcm=True), "forced", "skipped:unmanaged"),      # Chrome's own cloud management
    (_m(domain=True, entra=True), "forced", "forced"),   # hybrid join
])
def test_managed_mode_decides_per_browser(found, chrome, edge):
    assert mp.decide(EXT_ONLY, found) == {"chrome": chrome, "edge": edge}


@pytest.mark.parametrize("found", [None, _m(), _m(domain=True), _m(cbcm=True)])
def test_always_and_never_ignore_detection(found):
    assert mp.decide({**EXT_ONLY, "ExtensionForceInstall": "always"}, found) == {
        "chrome": "forced", "edge": "forced"}
    assert mp.decide({**EXT_ONLY, "ExtensionForceInstall": "NEVER"}, found) == {
        "chrome": "skipped:never", "edge": "skipped:never"}


def test_unknown_mode_values_mean_managed():
    assert mp.force_mode({}) == "managed"
    assert mp.force_mode({"ExtensionForceInstall": ""}) == "managed"
    assert mp.force_mode({"ExtensionForceInstall": "bogus"}) == "managed"


def test_wanted_writes_only_the_honoured_browser():
    entries = mp.wanted(EXT_ONLY, _m(cbcm=True))
    assert {e.key for e in entries} == {CHROME}
    assert mp.wanted(EXT_ONLY, _m()) == []
    assert {e.key for e in mp.wanted(EXT_ONLY, None)} == {CHROME, EDGE}
    # the other policies do not depend on it
    proxy = [e for e in mp.wanted(ALL, _m()) if e.group != "extension"]
    assert proxy == [e for e in mp.wanted(ALL, None) if e.group != "extension"]


def test_a_workgroup_pc_gets_no_forcelist(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply(EXT_ONLY, tmp_path, reg, managed=_m())
    assert not reg.values(CHROME) and not reg.values(EDGE)
    assert mp.last_decision(tmp_path)["decision"] == {"chrome": "skipped:unmanaged",
                                                      "edge": "skipped:unmanaged"}


def test_upgrade_on_an_unmanaged_pc_removes_the_blocked_entries_we_wrote(tmp_path):
    reg = mp.FakeRegistry()
    reg.set(CHROME, "1", mp.SZ, "abcdefghijklmnopabcdefghijklmnop;https://corp/u.xml")
    mp.apply(ALL, tmp_path, reg)                         # 0.16.2: forced everywhere
    assert len(reg.values(CHROME)) == 2 and len(reg.values(EDGE)) == 1
    counts = mp.apply(ALL, tmp_path, reg, managed=_m())  # 0.16.3 on a workgroup PC
    assert counts["removed"] == 2
    assert reg.values(CHROME) == {"1": (mp.SZ, "abcdefghijklmnopabcdefghijklmnop;https://corp/u.xml")}
    assert not reg.values(EDGE)
    assert reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") == (mp.SZ, mp.PAC_URL)   # untouched


def test_upgrade_on_a_managed_pc_changes_nothing(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply(ALL, tmp_path, reg)
    before = dict(reg.data)
    assert mp.apply(ALL, tmp_path, reg, managed=_m(domain=True)) == {
        "set": 0, "kept": 10, "removed": 0}
    assert reg.data == before


def test_a_pc_joined_later_gets_the_forcelist(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply(EXT_ONLY, tmp_path, reg, managed=_m())
    assert mp.apply(EXT_ONLY, tmp_path, reg, managed=_m(mdm=True))["set"] == 2
    assert reg.values(CHROME) and reg.values(EDGE)
    # and leaving the domain later takes it away again
    assert mp.apply(EXT_ONLY, tmp_path, reg, managed=_m())["removed"] == 2


def test_status_says_which_browser_and_why():
    reg = mp.FakeRegistry()
    name, ok, text = [l for l in mp.status(EXT_ONLY, reg, _m(cbcm=True)) if l[0] == "extension forced"][0]
    assert not ok and text.startswith("Chrome forced; Edge skipped (PC not domain-joined")
    assert "missing" in text
    name, ok, text = mp.status(EXT_ONLY, reg, _m())[0]
    assert ok and "Chrome skipped" in text and "Edge skipped" in text
    assert "loaded by hand still reaches the agent" in text
    _n, _ok, text = mp.status({**EXT_ONLY, "ExtensionForceInstall": "never"}, reg, None)[0]
    assert "EXTENSIONFORCEINSTALL=never" in text


def test_older_kits_without_an_update_url_still_write_nothing(tmp_path):
    assert mp.status({"ExtensionIDs": [EXT]}, None, _m()) == []
    assert mp.decide({"ExtensionIDs": [EXT]}, _m())          # computed, but nothing asked
    mp.apply({"ExtensionIDs": [EXT]}, tmp_path, mp.FakeRegistry(), managed=_m())
    assert mp.last_decision(tmp_path) is None


@pytest.mark.parametrize("v, ok", [("", True), ("managed", True), ("Always", True),
                                   ("never", True), ("sometimes", False)])
def test_the_setting_is_validated(v, ok):
    s = {**SETTINGS, "ExtensionForceInstall": v}
    if ok:
        managed.validate(s)
    else:
        with pytest.raises(managed.ManagedError) as e:
            managed.validate(s)
        assert "ExtensionForceInstall" in str(e.value)


def test_the_msi_property_maps_to_the_policy_key():
    ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
    root = ET.parse(PACKAGING / "windows" / "votal-device-agent.wxs").getroot()
    props = {p.get("Id"): p for p in root.findall(".//w:Property", ns)}
    values = {v.get("Name"): v.get("Value") for v in root.findall(".//w:RegistryValue", ns)}
    assert props["EXTENSIONFORCEINSTALL"].get("Secure") == "yes"
    assert props["EXTENSIONFORCEINSTALL"].get("Value") is None     # default lives in the agent
    assert values["ExtensionForceInstall"] == "[EXTENSIONFORCEINSTALL]"
    assert "ExtensionForceInstall" in managed.KEYS


def test_install_hooks_uses_detection_and_reports_it(tmp_path):
    p = tmp_paths(tmp_path)
    reg = mp.FakeRegistry()
    out = installed.install_hooks(os_name="windows", p=p, settings={**SETTINGS, **ALL},
                                  run=Recorder(), registry=reg, detect=lambda os_name: _m())
    assert out["machine_policies"]["set"] == 8                   # proxy + Firefox, no forcelist
    assert "Chrome skipped" in out["extension_forcelist"]
    assert not reg.values(CHROME)


def test_install_hooks_without_a_verdict_forces_as_before(tmp_path):
    out = installed.install_hooks(os_name="windows", p=tmp_paths(tmp_path),
                                  settings={**SETTINGS, **ALL}, run=Recorder(),
                                  registry=mp.FakeRegistry(), detect=lambda os_name: None)
    assert out["machine_policies"]["set"] == 10
    assert out["extension_forcelist"] == "Chrome forced; Edge forced"


def test_verify_shows_the_decision(tmp_path, monkeypatch):
    p = tmp_paths(tmp_path)
    monkeypatch.setattr(managed, "read", lambda os_name, **kw: {**SETTINGS, **ALL})
    _ok, checks = installed.verify(os_name="windows", p=p, run=Recorder([(1, b"", b"")] * 10),
                                   local=lambda *a: (_ for _ in ()).throw(OSError()),
                                   registry=mp.FakeRegistry(), detect=lambda os_name: _m())
    line = {c[0]: c for c in checks}["extension forced"]
    assert line[1] is True and "Edge skipped" in line[2]


def test_the_installer_smoke_test_checks_the_probes_in_the_frozen_build():
    wf = (PACKAGING.parents[2] / ".github" / "workflows" / "device-agent-installers.yml").read_text()
    assert "forcelist-check" in wf and '"domain", "entra", "cbcm"' in wf


def test_forcelist_check_prints_each_probe(capsys):
    import json
    from votal_device_agent.__main__ import main
    assert main(["forcelist-check"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out["probes"]) == {"domain", "entra", "mdm", "cbcm"} and "managed" in out


# ── task 3: the service re-checks, the heartbeat reports, the portal shows ──


def _service(tmp_path):
    from votal_device_agent.agent import Agent
    a = Agent.__new__(Agent)
    a.cfg = type("C", (), {"state_dir": tmp_path})()
    a._os_name = "windows"
    return a


def test_the_service_applies_only_when_the_decision_changes(tmp_path):
    from votal_device_agent.agent import Agent
    a, reg = _service(tmp_path), mp.FakeRegistry()
    read = lambda os_name: {**SETTINGS, **EXT_ONLY}
    mp.apply(EXT_ONLY, tmp_path, reg, managed=_m())            # install on a workgroup PC
    calls = []
    real = mp.apply
    try:
        mp.apply = lambda *a_, **k: (calls.append(k.get("managed")), real(*a_, **k))[1]
        assert Agent.recheck_forcelist(a, "windows", reg, lambda: _m(), read) == {
            "chrome": "skipped:unmanaged", "edge": "skipped:unmanaged"}
        assert calls == []                                       # steady: not touched
        Agent.recheck_forcelist(a, "windows", reg, lambda: _m(mdm=True), read)   # enrolled later
        assert len(calls) == 1 and reg.values(CHROME) and reg.values(EDGE)
        Agent.recheck_forcelist(a, "windows", reg, lambda: _m(mdm=True), read)
        assert len(calls) == 1
    finally:
        mp.apply = real
    assert a.forcelist_report() == {"chrome": "forced", "edge": "forced"}


def test_the_service_does_nothing_off_windows_or_when_not_asked(tmp_path):
    from votal_device_agent.agent import Agent
    a = _service(tmp_path)
    assert Agent.recheck_forcelist(a, "macos") is None
    assert Agent.recheck_forcelist(a, "windows", mp.FakeRegistry(), lambda: _m(),
                                   lambda os_name: {**SETTINGS, "ExtensionIDs": [EXT]}) is None
    assert a.forcelist_report() is None


def test_the_service_loop_runs_the_recheck_hourly():
    import inspect
    from votal_device_agent.agent import Agent
    src = inspect.getsource(Agent.start)
    assert "(self.FORCELIST_EVERY_S, self.recheck_forcelist)" in src
    assert Agent.FORCELIST_EVERY_S == 3600


def test_the_heartbeat_falls_back_to_what_install_hooks_decided(tmp_path):
    a = _service(tmp_path)
    mp.apply(EXT_ONLY, tmp_path, mp.FakeRegistry(), managed=_m(cbcm=True))
    assert a.forcelist_report() == {"chrome": "forced", "edge": "skipped:unmanaged"}


def test_shield_keeps_only_known_forcelist_values():
    from core.dlp import devices as dv
    now = 1_800_000_000
    got = dv._extension_state({"hosts": ["chrome"], "forcelist": {
        "chrome": "forced", "edge": "skipped:unmanaged", "safari": "forced"}}, now)
    assert got["forcelist"] == {"chrome": "forced", "edge": "skipped:unmanaged"}
    got = dv._extension_state({"hosts": ["chrome"], "forcelist": {"edge": "<img src=x>"}}, now)
    assert "forcelist" not in got
    assert "forcelist" not in dv._extension_state({"hosts": []}, now)        # older agents


def test_the_portal_says_where_it_was_not_forced():
    html = (PACKAGING.parents[2] / "static" / "tenant.html").read_text()
    fn = html[html.index("function ddForcelist"):html.index("function ddExtension")]
    assert "xfEsc(" in fn and "skipped:unmanaged" in html
    ext = html[html.index("function ddExtension"):html.index("function ddWhen")]
    assert ext.count("ddForcelist(e.forcelist)") == 2
