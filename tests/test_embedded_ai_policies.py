"""Turn off the AI built into Chrome and Edge (docs/specs/ai-access-allowlist.md,
task 5): the Windows agent applies the portal switch to HKLM policies from a
trusted bundle, in its own state, never undoing the installer's; a macOS
kit's profile carries the same keys."""
from __future__ import annotations

import plistlib

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_machine_policies import ALL, NoRegistry, _dump
from tests.test_device_rollout import kit_req, root_pem  # noqa: F401  (fixture)
from core.dlp import rollout_kit as rk
from votal_device_agent.platform import machine_policies as mp

GEMINI = (mp.CHROME, "GeminiSettings")
COPILOT = (mp.EDGE, "Microsoft365CopilotChatIconEnabled")


def test_off_and_never_on_touches_nothing(tmp_path):
    assert mp.apply_embedded_ai(False, tmp_path, NoRegistry()) == {"set": 0, "kept": 0, "removed": 0}


def test_on_writes_the_two_policies_and_off_takes_them_away(tmp_path):
    reg = mp.FakeRegistry()
    assert mp.apply_embedded_ai(True, tmp_path, reg)["set"] == 2
    assert reg.get(*GEMINI) == ("dword", 1) and reg.get(*COPILOT) == ("dword", 0)
    assert mp.apply_embedded_ai(True, tmp_path, reg) == {"set": 0, "kept": 2, "removed": 0}
    assert mp.apply_embedded_ai(False, tmp_path, reg)["removed"] == 2
    assert reg.get(*GEMINI) is None and reg.get(*COPILOT) is None


def test_a_company_value_is_restored_and_a_later_change_left_alone(tmp_path):
    reg = mp.FakeRegistry()
    reg.set(*GEMINI, "dword", 0)                       # the company's own GPO allowed it
    mp.apply_embedded_ai(True, tmp_path, reg)
    reg.set(*COPILOT, "dword", 1)                      # someone changed ours since
    mp.apply_embedded_ai(False, tmp_path, reg)
    assert reg.get(*GEMINI) == ("dword", 0) and reg.get(*COPILOT) == ("dword", 1)


def test_the_installer_and_the_switch_never_undo_each_other(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply(ALL, tmp_path, reg)
    installed = _values(reg)
    mp.apply_embedded_ai(True, tmp_path, reg)
    mp.apply(ALL, tmp_path, reg)                       # an upgrade re-runs install-hooks
    assert reg.get(*GEMINI) == ("dword", 1)
    mp.apply_embedded_ai(False, tmp_path, reg)
    assert _values(reg) == installed                   # proxy, Firefox, forcelists untouched
    mp.apply_embedded_ai(True, tmp_path, reg)
    assert mp.remove(tmp_path, reg) > 2                # uninstall takes both away
    assert reg.get(*GEMINI) is None and reg.get(mp.INTERNET_MACHINE, "AutoConfigURL") is None


def _values(reg) -> str:
    """The registry's values; a key left empty is not a value."""
    return _dump(type("R", (), {"data": {k: v for k, v in reg.data.items() if v}})())


def _agent(tmp_path, ai_access, status="verified"):
    from votal_device_agent.agent import Agent
    from votal_device_agent.engine import Engine
    from votal_device_agent.trust import DEFAULT_AI_HOSTS, Trust
    policy = {"mode": "enforce", "ai_hosts": list(DEFAULT_AI_HOSTS), "rules": [], "blocklists": [],
              "thresholds": {}, "enforcement": {}, "fail_mode": "allow", "ai_access": ai_access}
    engine = Engine(Trust(status, policy, "", {"bundle_version": 1}))
    cfg = type("C", (), {"state_dir": str(tmp_path)})()
    return type("A", (), {"engine": engine, "cfg": cfg})(), engine


def test_the_agent_follows_a_trusted_bundle_on_windows_only(tmp_path):
    from votal_device_agent.agent import Agent
    on = {"mode": "open", "approved": [], "denied": [], "block_embedded_ai": True}
    fake, engine = _agent(tmp_path, on)
    assert engine.block_embedded_ai is True
    reg = mp.FakeRegistry()
    assert Agent.apply_embedded_ai(fake, "macos", reg) is None and reg.get(*GEMINI) is None
    assert Agent.apply_embedded_ai(fake, "windows", reg)["set"] == 2
    # A fallback trust (no bundle, tampered, expired) leaves the last state.
    fb, _ = _agent(tmp_path, {}, status="fallback")
    assert Agent.apply_embedded_ai(fb, "windows", reg) is None and reg.get(*GEMINI) == ("dword", 1)
    off, _ = _agent(tmp_path, {"mode": "open"})
    assert Agent.apply_embedded_ai(off, "windows", reg)["removed"] == 2


def test_the_bundle_carries_the_switch_in_open_mode_too():
    from core.discovery import catalog
    from core.dlp import ai_access as aa
    pol = {"ai_access": {"default": {"mode": "open", "approved": []}, "block_embedded_ai": True}}
    assert aa.resolve(pol, "default", catalog.entries("t"))["block_embedded_ai"] is True


def _payloads(files):
    prof = next(v for k, v in files.items() if k.endswith(".mobileconfig"))
    return {p["PayloadType"]: p for p in plistlib.loads(prof)["PayloadContent"]}


def test_the_mac_profile_carries_the_keys_only_when_asked(root_pem):
    on = _payloads(rk.files(kit_req(root_pem, block_embedded_ai=True)))
    assert on["com.google.Chrome"]["GeminiSettings"] == 1
    assert on["com.microsoft.Edge"]["Microsoft365CopilotChatIconEnabled"] is False
    assert on["com.google.Chrome"]["ExtensionInstallForcelist"]            # still forced
    off = _payloads(rk.files(kit_req(root_pem)))
    assert "GeminiSettings" not in off["com.google.Chrome"]
    bare = _payloads(rk.files(kit_req(root_pem, extension_ids=[], block_embedded_ai=True)))
    assert bare["com.google.Chrome"] == {**bare["com.google.Chrome"], "GeminiSettings": 1}
    assert "ExtensionInstallForcelist" not in bare["com.google.Chrome"]


def test_kits_take_the_switch_from_the_policy():
    from core.dlp.kits import _embedded_ai
    assert _embedded_ai({"ai_access": {"block_embedded_ai": True}}) is True
    assert _embedded_ai({}) is False
