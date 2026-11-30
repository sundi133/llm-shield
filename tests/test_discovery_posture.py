"""Device security posture (docs/specs/discovery-running-mcp-graph-posture.md,
task 3): the agent's five checks on macOS and Windows, the heartbeat field,
the device record and list, and the policy switch."""

import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "packages", "votal-device-agent"))

from votal_device_agent import posture as ps  # noqa: E402


def fake_run(outputs, calls=None):
    def run(cmd, input=None, timeout=60.0):
        if calls is not None:
            calls.append(list(cmd))
        key = " ".join(cmd)
        for k, v in outputs.items():
            if k in key:
                return v if isinstance(v, tuple) else (0, v.encode(), b"")
        return 127, b"", b"not found"
    return run


def as_dict(checks):
    return {c["id"]: c["status"] for c in checks}


# ── parsers ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("fn,text,want", [
    (ps.filevault, "FileVault is On.\n", "pass"),
    (ps.filevault, "FileVault is Off.\n", "fail"),
    (ps.filevault, "FileVault est activé.\n", "unknown"),
    (ps.mac_firewall, "Firewall is enabled. (State = 1)\n", "pass"),
    (ps.mac_firewall, "Firewall is disabled. (State = 0)\n", "fail"),
    (ps.sip, "System Integrity Protection status: enabled.\n", "pass"),
    (ps.sip, "System Integrity Protection status: disabled.\n", "fail"),
    (ps.sip, "System Integrity Protection status: unknown (Custom Configuration).\n", "unknown"),
    (ps.gatekeeper, "assessments enabled\n", "pass"),
    (ps.gatekeeper, "assessments disabled\n", "fail"),
    (ps.bitlocker, "Volume C: [OS]\n    Protection Status:    Protection On\n", "pass"),
    (ps.bitlocker, "Volume C: [OS]\n    Protection Status:    Protection Off\n", "fail"),
    (ps.bitlocker, "ERROR: An attempt to access a required resource was denied.\n", "unknown"),
    (ps.uac, "\r\nHKEY_LOCAL_MACHINE\\...\\System\r\n    EnableLUA    REG_DWORD    0x1\r\n", "pass"),
    (ps.uac, "    EnableLUA    REG_DWORD    0x0\r\n", "fail"),
    (ps.uac, "ERROR: The system was unable to find the specified registry key or value.\r\n", "unknown"),
])
def test_parsers(fn, text, want):
    assert fn(text) == want
    assert fn(None) == "unknown"


NETSH = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 {d}

Private Profile Settings:
----------------------------------------------------------------------
State                                 {p}

Public Profile Settings:
----------------------------------------------------------------------
State                                 {u}
Ok.
"""


def test_windows_firewall_needs_every_profile_on():
    assert ps.win_firewall(NETSH.format(d="ON", p="ON", u="ON")) == "pass"
    assert ps.win_firewall(NETSH.format(d="ON", p="ON", u="OFF")) == "fail"
    assert ps.win_firewall(NETSH.format(d="EIN", p="EIN", u="EIN")) == "unknown"   # German
    assert ps.win_firewall("Ok.\n") == "unknown"


@pytest.mark.parametrize("payload,want", [
    ({"defender": {"AntivirusEnabled": True, "RealTimeProtectionEnabled": True}, "products": []}, "pass"),
    ({"defender": {"AntivirusEnabled": True, "RealTimeProtectionEnabled": False}, "products": []}, "fail"),
    # Defender off because a third-party product is on (scanner state 1)
    ({"defender": {"AntivirusEnabled": False, "RealTimeProtectionEnabled": False}, "products": [266240]}, "pass"),
    ({"defender": {"AntivirusEnabled": False, "RealTimeProtectionEnabled": False}, "products": 266240}, "pass"),
    ({"defender": {"AntivirusEnabled": False, "RealTimeProtectionEnabled": False}, "products": [262144]}, "fail"),
    ({"defender": None, "products": []}, "unknown"),                   # Server: no Security Center
])
def test_windows_antivirus(payload, want):
    assert ps.win_antivirus(json.dumps(payload)) == want


def test_windows_antivirus_garbage_is_unknown():
    assert ps.win_antivirus("not json") == "unknown" and ps.win_antivirus("[1]") == "unknown"


# ── collect ──────────────────────────────────────────────────────────


def test_macos_collects_all_five():
    calls = []
    run = fake_run({"fdesetup": "FileVault is On.\n", "socketfilterfw": "Firewall is disabled. (State = 0)\n",
                    "csrutil": "System Integrity Protection status: enabled.\n",
                    "spctl": "assessments enabled\n"}, calls)
    out = ps.collect("macos", run=run, exists=lambda p: True)
    assert [c["id"] for c in out] == list(ps.CHECKS)
    assert as_dict(out) == {"disk_encryption": "pass", "firewall": "fail", "os_protection": "pass",
                            "app_control": "pass", "antivirus": "pass"}
    assert all(isinstance(c, list) and c[0] != "sh" for c in calls)


def test_windows_collects_all_five():
    run = fake_run({"manage-bde": "    Protection Status:    Protection On\n",
                    "netsh": NETSH.format(d="ON", p="ON", u="ON"),
                    "reg query": "    EnableLUA    REG_DWORD    0x1\n",
                    "powershell": json.dumps({"defender": {"AntivirusEnabled": True,
                                                           "RealTimeProtectionEnabled": True}})})
    assert as_dict(ps.collect("windows", run=run)) == {
        "disk_encryption": "pass", "firewall": "pass", "os_protection": "pass",
        "app_control": "unknown", "antivirus": "pass"}


def test_missing_tools_are_unknown_and_nothing_raises():
    out = ps.collect("macos", run=fake_run({}), exists=lambda p: False)
    assert set(as_dict(out).values()) == {"unknown"}

    def boom(*a, **k):
        raise RuntimeError("x")
    assert set(as_dict(ps.collect("windows", run=boom)).values()) == {"unknown"}
    assert ps.collect("other", run=fake_run({})) is None


def test_only_ids_and_statuses_leave_the_laptop():
    run = fake_run({"manage-bde": "Volume C: [Ana's disk]\n    Protection Status:    Protection On\n"})
    out = ps.collect("windows", run=run)
    assert all(set(c) == {"id", "status"} for c in out)
    assert "Ana" not in json.dumps(out)


# ── the agent ────────────────────────────────────────────────────────


def fake_agent(posture=True, status="verified"):
    from votal_device_agent.agent import Agent
    section = {"enabled": False, **({"posture": True} if posture else {})}
    a = SimpleNamespace(engine=SimpleNamespace(policy={"discovery": section},
                                               trust=SimpleNamespace(status=status)),
                        POSTURE_EVERY_S=Agent.POSTURE_EVERY_S)
    a.device_posture = lambda: Agent.device_posture(a)
    return a


def test_the_agent_reports_posture_only_when_asked(monkeypatch):
    checks = [{"id": "firewall", "status": "pass"}]
    monkeypatch.setattr(ps, "collect", lambda *a, **k: checks)
    assert fake_agent(posture=False).device_posture() is None
    assert fake_agent(status="tampered").device_posture() is None
    out = fake_agent().device_posture()
    assert out == {"collected_at_s_ago": 0, "checks": checks}


def test_the_agent_collects_at_most_daily(monkeypatch):
    calls = []
    monkeypatch.setattr(ps, "collect", lambda *a, **k: calls.append(1) or [{"id": "firewall", "status": "pass"}])
    a = fake_agent()
    a.device_posture()
    a._posture_at -= 3600
    out = a.device_posture()
    assert calls == [1] and 3599 <= out["collected_at_s_ago"] <= 3601
    a._posture_at -= 86400
    a.device_posture()
    assert calls == [1, 1]


def test_unsupported_systems_send_nothing(monkeypatch):
    monkeypatch.setattr(ps, "collect", lambda *a, **k: None)
    assert fake_agent().device_posture() is None


# ── the server ───────────────────────────────────────────────────────


@pytest.fixture
def store():
    from core.dlp import devices as dv
    dv.reset_memory()
    with patch("storage.tenant_store._get_redis", return_value=None):
        yield dv
    dv.reset_memory()


def test_valid_checks_are_kept_and_the_rest_dropped():
    from core.dlp.devices import _posture_state
    now = 1_800_000_000
    out = _posture_state({"collected_at_s_ago": 600, "checks": [
        {"id": "firewall", "status": "fail"}, {"id": "disk_encryption", "status": "pass"},
        {"id": "firewall", "status": "pass"},                     # a duplicate: the first wins
        {"id": "made_up", "status": "pass"}, {"id": "antivirus", "status": "maybe"}, "junk"]}, now)
    assert out == {"at": now - 600, "checks": [{"id": "disk_encryption", "status": "pass"},
                                               {"id": "firewall", "status": "fail"}]}


@pytest.mark.parametrize("bad", [None, "x", {}, {"checks": "x"}, {"checks": [{"id": "x", "status": "pass"}]}])
def test_nothing_usable_is_none(bad):
    from core.dlp.devices import _posture_state
    assert _posture_state(bad, 1) is None


@pytest.mark.parametrize("ago", [-5, 10**9, True, "60", None])
def test_a_bad_age_means_now(ago):
    from core.dlp.devices import _posture_state
    assert _posture_state({"collected_at_s_ago": ago, "checks": [{"id": "firewall", "status": "pass"}]}, 100)["at"] == 100


def test_the_heartbeat_stores_posture_and_the_device_list_shows_it(store):
    dv = store
    tid = "pst-acme"
    dv._hset(dv._devices_key(tid), "dev_1", {"hostname": "ana-mbp", "fleet": "eng", "os": "macos",
                                             "enrolled_at": int(time.time())})
    seen = dv.heartbeat(tid, "dev_1", {"state": "ok", "posture": {"collected_at_s_ago": 60, "checks": [
        {"id": "disk_encryption", "status": "pass"}, {"id": "firewall", "status": "fail"}]}})
    assert seen["posture"]["checks"] == [{"id": "disk_encryption", "status": "pass"},
                                         {"id": "firewall", "status": "fail"}]
    assert seen["posture"]["at"] == seen["at"] - 60
    (row,) = dv.list_devices(tid)["devices"]
    assert row["posture"]["checks"][1] == {"id": "firewall", "status": "fail"}


def test_a_bad_posture_never_refuses_the_heartbeat(store):
    dv = store
    tid = "pst-acme2"
    dv._hset(dv._devices_key(tid), "dev_1", {"hostname": "h", "fleet": "eng", "enrolled_at": 1})
    for bad in ("x", {"checks": 5}, {"checks": [{"id": "x"}]}, []):
        seen = dv.heartbeat(tid, "dev_1", {"state": "ok", "posture": bad})
        assert "posture" not in seen
    (row,) = dv.list_devices(tid)["devices"]
    assert "posture" not in row


# ── the policy switch ────────────────────────────────────────────────


def test_the_posture_switch_is_opt_in_independent_and_stored_only_when_on():
    from core.dlp.device_policy import PolicyError, policy_hash, validate_policy
    before = validate_policy({"discovery": {"enabled": False, "blocked_hosts": []}})
    off = validate_policy({"discovery": {"enabled": False, "posture": False}})
    assert "posture" not in off["discovery"] and policy_hash(off) == policy_hash(before)
    on = validate_policy({"discovery": {"enabled": False, "posture": True}})
    assert on["discovery"]["posture"] is True and on["discovery"]["enabled"] is False
    with pytest.raises(PolicyError):
        validate_policy({"discovery": {"posture": "yes"}})


def test_the_bundle_carries_the_switch_without_the_catalog(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    ts._fallback_store.clear()
    from api.routes_device_dlp import bundle_policy
    from core.dlp import device_store
    pol = device_store.get_policy("pst-b")
    pol["discovery"] = {"enabled": False, "posture": True, "blocked_hosts": []}
    device_store.save_policy("pst-b", pol)
    b = bundle_policy("pst-b", "default")
    assert b["discovery"]["posture"] is True and "discovery_catalog" not in b
    ts._fallback_store.clear()
