"""Agent 0.5.3: what the first real Windows install of 0.5.2 needed fixing by
hand (docs/specs/device-agent-053-windows.md, fixes 1 to 4 and 6).

1. The proxy: the "use setup script" flag in the machine's connection record,
   which is what WinINET, WinHTTP and Chromium read.
2. The self-check reads that flag, so it no longer says ok while every app
   goes direct; verify shows when AI traffic was last seen.
3. An upgrade keeps the device key (the laptop stays enrolled).
4. An enrollment token pasted with invisible characters still works, and an
   empty HTTP 400 from Shield's edge says what to check.
6. verify and status without admin rights: a message, not a traceback.
"""
from __future__ import annotations

import base64
import struct
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_packaging import PACKAGING, SETTINGS, Recorder, tmp_paths
from votal_device_agent import __main__ as cli
from votal_device_agent import capture_check as cc
from votal_device_agent import installed, sync
from votal_device_agent._version import __version__
from votal_device_agent.platform import machine_policies as mp
from votal_device_agent.platform import managed
from votal_device_agent.platform import proxy_settings as ps

PAC = mp.PAC_URL
REPO = Path(__file__).resolve().parent.parent
PROXY = {"IncludeProxy": "1"}


def record(flags, proxy="", bypass="", url="", version=0x46, counter=7, tail=b"\x00" * 32):
    return mp.build_connection({"version": version, "counter": counter, "flags": flags,
                                "proxy": proxy, "bypass": bypass, "pac_url": url, "tail": tail})


def conn(reg):
    cur = reg.get(mp.CONNECTIONS, mp.CONNECTION_VALUE)
    return cur[1] if cur else None


def test_version():
    # 0.5.4 cuts Shield's block reason cleanly (tests/test_device_block_notice.py).
    assert tuple(int(x) for x in __version__.split(".")) >= (0, 5, 3)
    from core.dlp import kits
    assert kits.DEFAULT_AGENT_VERSION == __version__


# ── 1. the connection record ─────────────────────────────────────────


def test_the_record_round_trips():
    b = record(0x0B, "10.0.0.5:3128", "<local>;*.corp", "", tail=b"\x01\x02rest")
    rec = mp.parse_connection(b)
    assert (rec["flags"], rec["proxy"], rec["bypass"], rec["pac_url"], rec["tail"]) == (
        0x0B, "10.0.0.5:3128", "<local>;*.corp", "", b"\x01\x02rest")
    assert mp.build_connection(rec) == b


def test_turning_the_setup_script_on_keeps_the_manual_proxy_and_bypass():
    old = record(0x03, "10.0.0.5:3128", "<local>", counter=7)
    rec = mp.parse_connection(mp.connection_with_pac(old, PAC))
    assert rec["flags"] == 0x07 and rec["pac_url"] == PAC
    assert rec["proxy"] == "10.0.0.5:3128" and rec["bypass"] == "<local>"
    assert rec["counter"] == 8 and rec["tail"] == b"\x00" * 32


def test_the_record_0_5_2_left_behind_gets_the_flag():
    # What the test laptop had: direct + auto-detect (0x09), no setup script.
    rec = mp.parse_connection(mp.connection_with_pac(record(0x09), PAC))
    assert rec["flags"] == 0x0D and rec["pac_url"] == PAC


def test_no_record_yet_gets_a_fresh_one():
    rec = mp.parse_connection(mp.connection_with_pac(None, PAC))
    assert rec["version"] == 0x46 and rec["flags"] == 0x05 and rec["pac_url"] == PAC


@pytest.mark.parametrize("bad", [b"", b"\x46\x00\x00\x00" * 3, record(0x01, version=0x99),
                                 record(0x01, "x" * 40)[:20], struct.pack("<IIII", 0x46, 1, 1, 9999)])
def test_a_record_we_cannot_read_is_never_rewritten(bad):
    assert mp.parse_connection(bad) is None
    assert mp.connection_with_pac(bad, PAC) is None


def test_apply_writes_the_record_and_remove_puts_the_flag_back(tmp_path):
    old = record(0x03, "10.0.0.5:3128", "<local>")
    reg = mp.FakeRegistry({mp.CONNECTIONS: {mp.CONNECTION_VALUE: ("binary", old)}})
    assert mp.apply(PROXY, tmp_path, reg)["set"] == 3
    assert mp.connection_has_pac(conn(reg), PAC)
    assert all(ok for _, ok, _ in mp.status(PROXY, reg))
    assert mp.apply(PROXY, tmp_path, reg) == {"set": 0, "kept": 3, "removed": 0}
    assert mp.remove(tmp_path, reg) == 3
    rec = mp.parse_connection(conn(reg))
    assert rec["flags"] == 0x03 and rec["pac_url"] == "" and rec["proxy"] == "10.0.0.5:3128"


def test_a_record_we_created_is_removed_on_uninstall(tmp_path):
    reg = mp.FakeRegistry()
    mp.apply(PROXY, tmp_path, reg)
    assert mp.connection_has_pac(conn(reg), PAC)
    mp.remove(tmp_path, reg)
    assert conn(reg) is None


def test_a_vpn_that_set_its_own_pac_since_keeps_it(tmp_path):
    reg = mp.FakeRegistry({mp.CONNECTIONS: {mp.CONNECTION_VALUE: ("binary", record(0x09))}})
    mp.apply(PROXY, tmp_path, reg)
    theirs = record(0x05, url="http://vpn.corp/pac")
    reg.set(mp.CONNECTIONS, mp.CONNECTION_VALUE, "binary", theirs)
    mp.remove(tmp_path, reg)
    assert conn(reg) == theirs


def test_the_prior_record_is_kept_in_the_state_file(tmp_path):
    old = record(0x09)
    reg = mp.FakeRegistry({mp.CONNECTIONS: {mp.CONNECTION_VALUE: ("binary", old)}})
    mp.apply(PROXY, tmp_path, reg)
    import json
    rows = json.loads((tmp_path / mp.STATE_FILE).read_text())["written"]
    row = next(r for r in rows if r["kind"] == mp.BINARY_PAC)
    assert base64.b64decode(row["prior"]) == old


def test_verify_fails_when_only_the_url_is_set_as_0_5_2_did(tmp_path):
    reg = mp.FakeRegistry({
        mp.INTERNET_POLICY: {"ProxySettingsPerUser": ("dword", 0)},
        mp.INTERNET_MACHINE: {"AutoConfigURL": ("sz", PAC)},
        mp.CONNECTIONS: {mp.CONNECTION_VALUE: ("binary", record(0x09))}})
    (_name, ok, detail), = mp.status(PROXY, reg)
    assert not ok and "setup script flag" in detail


def test_an_unreadable_record_does_not_fail_the_install(tmp_path):
    reg = mp.FakeRegistry({mp.CONNECTIONS: {mp.CONNECTION_VALUE: ("binary", b"junk")}})
    counts = mp.apply(PROXY, tmp_path, reg)
    assert counts["set"] == 2 and conn(reg) == b"junk"


def test_the_kit_script_writes_the_same_record():
    for path in (PACKAGING / "windows" / "intune" / "set-pac.ps1",
                 REPO / "core" / "dlp" / "kit_templates" / "windows" / "set-pac.ps1.tmpl"):
        text = path.read_text()
        assert '"DefaultConnectionSettings"' in text and "($Flags -bor 4)" in text, path
        assert "0x3C" in text and "0x46" in text, path      # unknown versions left alone
        assert "New-Item -Path $Conn -Force" not in text, path   # -Force would wipe the key


# ── 2. the self-check ────────────────────────────────────────────────


def _reader(conn_value, auto=PAC, per_user=0):
    def read(key):
        if key == ps.WIN_INTERNET:
            return {"AutoConfigURL": auto} if auto else {}
        if key == ps.WIN_INTERNET + r"\Connections":
            return {"DefaultConnectionSettings": conn_value} if conn_value is not None else {}
        return {"ProxySettingsPerUser": per_user}
    return read


def test_the_url_without_the_flag_is_missing_not_ok():
    s = ps.read_windows(_reader(record(0x09)))
    assert s["pac_enabled"] is False
    assert cc.classify(s, PAC)["state"] == "missing"


def test_the_flag_with_our_url_is_ok():
    s = ps.read_windows(_reader(record(0x0D, url=PAC)))
    assert cc.classify(s, PAC)["state"] == "ok"


def test_the_flag_with_another_pac_is_overridden():
    s = ps.read_windows(_reader(record(0x05, url="http://vpn.corp/pac")))
    assert cc.classify(s, PAC) == {"state": "overridden", "kind": "pac",
                                   "effective": "http://vpn.corp/pac"}


def test_no_record_or_an_unreadable_one_falls_back_to_the_url():
    assert cc.classify(ps.read_windows(_reader(None)), PAC)["state"] == "ok"
    s = ps.read_windows(_reader(b"junk"))
    assert s["record"] == "unreadable" and cc.classify(s, PAC)["state"] == "ok"


def test_verify_says_when_ai_traffic_was_last_seen(tmp_path, monkeypatch):
    import json
    import time
    p = tmp_paths(tmp_path)
    p.state_dir.mkdir(parents=True)
    p.config.write_text(json.dumps({"local_port": 47823}))
    (p.state_dir / "local_secret").write_text("s")
    monkeypatch.setattr(managed, "read", lambda os_name, **kw: dict(SETTINGS))

    def local(seen):
        body = {"state": "ok", "capture": {"proxy_port": 47824, "last_intercept_at": seen,
                                           "self_check": {"state": "ok"}}}
        return lambda *a: (200, json.dumps(body).encode())
    for seen, ok, words in ((None, False, "restart browsers"), (time.time() - 600, True, "10 min ago")):
        _all, checks = installed.verify(os_name="linux", p=p, run=Recorder([(1, b"", b"")] * 10),
                                        local=local(seen))
        line = next(c for c in checks if c[0] == "AI traffic seen")
        assert line[1] is ok and words in line[2]


# ── 3. upgrades keep the device key ──────────────────────────────────


WXS = PACKAGING / "windows" / "votal-device-agent.wxs"
NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}


def _wxs():
    root = ET.parse(WXS).getroot()
    actions = {a.get("Id"): a for a in root.findall(".//w:CustomAction", NS)}
    seq = {c.get("Action"): c for c in root.findall(".//w:InstallExecuteSequence/w:Custom", NS)}
    return root, actions, seq


def test_the_installer_removes_the_old_version_inside_its_transaction():
    root, _a, _s = _wxs()
    assert root.find(".//w:MajorUpgrade", NS).get("Schedule") == "afterInstallInitialize"


def test_an_upgrade_does_not_run_uninstall_hooks():
    _r, _a, seq = _wxs()
    cond = seq["UninstallHooks"].get("Condition")
    assert 'REMOVE="ALL"' in cond and "NOT UPGRADINGPRODUCTCODE" in cond


def test_the_key_is_copied_aside_before_the_old_version_goes_and_restored_after():
    _r, actions, seq = _wxs()
    assert seq["BackupState"].get("Before") == "RemoveExistingProducts"
    assert "WIX_UPGRADE_DETECTED" in seq["BackupState"].get("Condition")
    assert 'UPGRADEKEEPSTATE<>"0"' in seq["BackupState"].get("Condition")
    assert seq["RestoreState"].get("Before") == "InstallHooks"
    assert actions["RestoreState"].get("ExeCommand") == "upgrade-restore"
    for a in ("BackupState", "RestoreState"):
        assert actions[a].get("Execute") == "deferred" and actions[a].get("Impersonate") == "no"
        assert actions[a].get("Return") == "ignore"          # never fails the install
    # The path the installer copies is the agent's own state folder and file.
    cmd = actions["BackupState"].get("ExeCommand")
    state = r"%ProgramData%\Votal\DeviceAgent\state"
    assert f"{state}\\{installed.CREDENTIALS_FILE}" in cmd
    assert f"{state}\\{installed.UPGRADE_BACKUP}\\{installed.CREDENTIALS_FILE}" in cmd
    from votal_device_agent.platform import credentials
    assert credentials.DpapiStore("state").path.name == installed.CREDENTIALS_FILE


def test_restore_puts_the_key_back_and_removes_the_backup(tmp_path):
    p = tmp_paths(tmp_path)
    b = p.state_dir / installed.UPGRADE_BACKUP
    b.mkdir(parents=True)
    (b / installed.CREDENTIALS_FILE).write_bytes(b"key")
    # The old version's uninstall-hooks deleted the key.
    assert installed.upgrade_restore(p=p) == "restored the device key"
    assert (p.state_dir / installed.CREDENTIALS_FILE).read_bytes() == b"key"
    assert not b.exists()
    assert installed.upgrade_restore(p=p) == "no backup"


def test_a_key_already_in_place_wins(tmp_path):
    p = tmp_paths(tmp_path)
    b = p.state_dir / installed.UPGRADE_BACKUP
    b.mkdir(parents=True)
    (b / installed.CREDENTIALS_FILE).write_bytes(b"old")
    (p.state_dir / installed.CREDENTIALS_FILE).write_bytes(b"current")
    assert installed.upgrade_restore(p=p) == "kept the current device key"
    assert (p.state_dir / installed.CREDENTIALS_FILE).read_bytes() == b"current"
    assert not b.exists()


def test_the_cli_has_the_command(monkeypatch, capsys):
    monkeypatch.setattr(installed, "upgrade_restore", lambda: "no backup")
    assert cli.main(["upgrade-restore"]) == 0
    assert capsys.readouterr().out.strip() == "no backup"


# ── 4. the enrollment token ──────────────────────────────────────────


#: Not a real token: the shape only (vde.<tenant>.<secret>).
TOKEN = "vde.acme." + "fake-token_" + "0" * 8


@pytest.mark.parametrize("pasted", [TOKEN + "\x13", " " + TOKEN + "\r\n", TOKEN + "\u00a0",
                                    TOKEN[:9] + "\u200b" + TOKEN[9:], "\t" + TOKEN])
def test_invisible_characters_are_removed(pasted):
    assert managed.clean_token(pasted) == TOKEN


def test_the_settings_reader_cleans_the_token(monkeypatch):
    monkeypatch.setattr(managed, "read_windows", lambda reader=None: {"EnrollmentToken": TOKEN + "\x13"})
    assert managed.read("windows")["EnrollmentToken"] == TOKEN


def test_a_token_of_only_invisible_characters_is_refused_locally():
    errors = []
    try:
        managed.validate({**SETTINGS, "EnrollmentToken": "\x13\u200b "})
    except managed.ManagedError as e:
        errors = e.errors
    assert any("empty after removing" in e for e in errors)


def _cfg():
    return sync.AgentConfig(shield_url="https://shield.example", tenant_id="acme",
                            fleet="pilot", pinned_public_key="0" * 64, state_dir="/tmp/x")


def test_enroll_sends_the_clean_token_and_explains_an_empty_400():
    sent = {}

    def http(method, url, headers, body):
        sent["token"] = headers["X-Enrollment-Token"]
        return 400, {}, b""
    with pytest.raises(sync.SyncError) as e:
        sync.enroll(_cfg(), TOKEN + "\x13", {}, http=http)
    assert sent["token"] == TOKEN
    assert "stray characters" in str(e.value)


def test_a_malformed_token_never_reaches_shield():
    def http(*a):
        raise AssertionError("called Shield")
    with pytest.raises(sync.SyncError, match="malformed"):
        sync.enroll(_cfg(), "\x13\u200b", {}, http=http)


# ── 6. verify and status without admin ───────────────────────────────


@pytest.mark.parametrize("cmd", ["verify", "status"])
def test_without_admin_a_message_not_a_traceback(cmd, monkeypatch, capsys):
    def denied(*a, **kw):
        raise PermissionError(13, "Access is denied", r"C:\ProgramData\Votal\DeviceAgent\state")
    monkeypatch.setattr(installed, "verify", denied)
    monkeypatch.setattr(installed, "build_agent", denied)
    monkeypatch.setattr(installed, "running_status", denied)   # status asks the running agent
    assert cli.main([cmd]) == 3
    assert "Run this as Administrator" in capsys.readouterr().err
