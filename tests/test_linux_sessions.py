"""Linux VDI task 3, sessions (docs/specs/linux-vdi-agent.md sections 4 and 8):
the owner of a proxy connection from a synthetic /proc, who is signed in from
loginctl, auto mode, and notices through runuser + notify-send."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"))

from votal_device_agent import identity, notify  # noqa: E402
from votal_device_agent.platform import sessions as S  # noqa: E402

PROXY = 47900
ME = os.getuid()
HEADER = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
          "   uid  timeout inode\n")


def _row(i, lport, rport, uid, inode):
    return (f"   {i}: 0100007F:{lport:04X} 0100007F:{rport:04X} 01 00000000:00000000 "
            f"00:00000000 00000000 {uid:5d}        0 {inode} 1 0000000000000000 20 4 30 10 -1\n")


def _proc(tmp_path, rows, procs, rows6=()):
    """rows: [(lport, rport, uid, inode)]; procs: {pid: (inodes, cgroup text)}."""
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "tcp").write_text(HEADER + "".join(_row(i, *r) for i, r in enumerate(rows)))
    (proc / "net" / "tcp6").write_text(HEADER + "".join(_row(i, *r) for i, r in enumerate(rows6)))
    for pid, (inodes, cgroup) in procs.items():
        fd = proc / str(pid) / "fd"
        fd.mkdir(parents=True)
        for n, inode in enumerate(inodes):
            os.symlink(f"socket:[{inode}]", fd / str(n + 3))
        (proc / str(pid) / "cgroup").write_text(cgroup)
    return str(proc)


SESSIONS = [{"id": "3", "uid": ME, "name": "alice", "seat": "", "state": "active", "remote": True},
            {"id": "7", "uid": 1002, "name": "bob", "seat": "", "state": "active", "remote": True}]


def _resolver(proc, sessions=SESSIONS, **kw):
    names = {ME: "alice", 1002: "bob", 0: "root"}
    return S.LinuxSessionResolver(proc=proc, sessions=lambda: sessions,
                                  uid_name=lambda u: names.get(u, str(u)), **kw)


def test_proc_net_tcp_rows():
    text = HEADER + _row(0, 51000, PROXY, 1000, 777)
    assert S.parse_proc_net_tcp(text) == [(51000, PROXY, 1000, 777)]
    assert S.parse_proc_net_tcp(HEADER + "garbage\n") == []


def test_cgroup_sessions():
    assert S.session_of_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n") == "3"
    assert S.session_of_cgroup("0::/user.slice/user-1000.slice/session-c2.scope\n") == "c2"
    assert S.session_of_cgroup("0::/system.slice/cron.service\n") == "0"
    assert S.session_of_cgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice\n") is None


def test_the_owner_is_the_session_of_the_process_holding_the_socket(tmp_path):
    proc = _proc(tmp_path, [(51000, PROXY, ME, 4242), (PROXY, 51000, ME, 4243)],
                 {1234: ([99, 4242], "0::/user.slice/user-1000.slice/session-3.scope\n")})
    o = _resolver(proc).owner_of(51000, PROXY)
    assert (o.pid, o.session_id, o.os_user) == (1234, 3, "alice")
    assert o.user["key"] == "local:alice" and o.record() == {"os_user": "alice", "session_id": 3}


def test_ipv6_rows_count_too(tmp_path):
    proc = _proc(tmp_path, [], {55: ([9], "0::/user.slice/session-7.scope\n")},
                 rows6=[(52000, PROXY, ME, 9)])
    assert _resolver(proc).owner_of(52000, PROXY).session_id == 7


def test_root_and_services_are_system(tmp_path):
    proc = _proc(tmp_path, [(51000, PROXY, 0, 1)], {})
    o = _resolver(proc).owner_of(51000, PROXY)
    assert o.session_id == 0 and o.os_user == "root"
    proc2 = _proc(tmp_path / "b", [(51001, PROXY, ME, 5)],
                  {77: ([5], "0::/system.slice/some-daemon.service\n")})
    assert _resolver(proc2).owner_of(51001, PROXY).session_id == 0


def test_a_gone_process_falls_back_to_the_uids_only_session(tmp_path):
    proc = _proc(tmp_path, [(51000, PROXY, ME, 4242)], {})
    o = _resolver(proc).owner_of(51000, PROXY)
    assert (o.session_id, o.os_user) == (3, "alice")
    two = SESSIONS + [{**SESSIONS[0], "id": "9"}]
    o2 = _resolver(proc, sessions=two).owner_of(51000, PROXY)
    assert o2.session_id is None and o2.os_user == "alice"     # named, session unknown


def test_no_row_is_unknown_and_never_raises(tmp_path):
    proc = _proc(tmp_path, [(51000, PROXY, ME, 1)], {})
    r = _resolver(proc)
    assert r.owner_of(60000, PROXY) is S.UNKNOWN and r.unknown == 1
    assert _resolver(str(tmp_path / "nothing")).owner_of(1, 2) is S.UNKNOWN


def test_directory_names_become_valid_keys():
    assert S.linux_key("alice@corp.example") == "local:alice.corp.example"
    assert S.linux_key("CORP\\alice") == "local:CORP.alice"
    assert identity.valid_key(S.linux_key("alice@corp.example"))


# ── auto mode ────────────────────────────────────────────────────────


def test_auto_turns_on_with_two_sessions_or_a_vda(tmp_path):
    r = _resolver(str(tmp_path), markers=())
    assert r.interactive_sessions() == 2 and S.wanted("auto", r.interactive_sessions(), False)
    one = _resolver(str(tmp_path), sessions=SESSIONS[:1], markers=())
    assert not S.wanted("auto", one.interactive_sessions(), one.multi_session_sku())
    vda = tmp_path / "opt-Citrix-VDA"
    vda.mkdir()
    r3 = _resolver(str(tmp_path), sessions=SESSIONS[:1], markers=(str(vda),))
    assert r3.multi_session_sku() and S.wanted("auto", 1, r3.multi_session_sku())


def test_default_resolver_on_linux(monkeypatch, tmp_path):
    proc = _proc(tmp_path, [], {})
    monkeypatch.setattr(S, "PROC", proc)
    assert isinstance(S.default_resolver("linux"), S.LinuxSessionResolver)
    monkeypatch.setattr(S, "PROC", str(tmp_path / "none"))
    assert S.default_resolver("linux") is None


# ── loginctl ─────────────────────────────────────────────────────────


def _loginctl(sessions):
    def run(cmd, **kw):
        if cmd[1] == "list-sessions":
            return (0, "".join(f"{s['Id']} {s['User']} x seat0\n" for s in sessions).encode(), b"")
        s = next(s for s in sessions if s["Id"] == cmd[2])
        return (0, "".join(f"{k}={v}\n" for k, v in s.items() if k != "Id").encode(), b"")
    return run


LOGIND = [
    {"Id": "2", "Name": "alice", "User": "1000", "Seat": "seat0", "State": "active", "Remote": "no", "Class": "user"},
    {"Id": "5", "Name": "bob", "User": "1002", "Seat": "", "State": "online", "Remote": "yes", "Class": "user"},
    {"Id": "c1", "Name": "gdm", "User": "120", "Seat": "seat0", "State": "online", "Remote": "no", "Class": "greeter"},
    {"Id": "6", "Name": "carol", "User": "1003", "Seat": "", "State": "closing", "Remote": "yes", "Class": "user"},
]


def test_logind_sessions_leave_out_greeters_and_closing():
    got = S.logind_sessions(_loginctl(LOGIND))
    assert [(s["id"], s["name"], s["uid"], s["remote"]) for s in got] == [
        ("2", "alice", 1000, False), ("5", "bob", 1002, True)]
    assert S.logind_sessions(lambda cmd, **kw: (127, b"", b"")) == []


def test_linux_identity_console_and_sessions():
    li = identity.LinuxIdentity(lambda: S.logind_sessions(_loginctl(LOGIND)))
    assert li.console() == {"key": "local:alice", "name": "alice"}
    assert li.sessions() == [{"key": "local:bob", "name": "bob", "type": "remote",
                              "state": "disconnected"}]
    assert isinstance(identity.default_reader("linux").impl, identity.LinuxIdentity)


def test_no_seat_one_active_session_is_the_console():
    one = [{"id": "4", "uid": 1000, "name": "alice", "seat": "", "state": "active", "remote": True}]
    assert identity.LinuxIdentity(lambda: one).console()["name"] == "alice"
    assert identity.LinuxIdentity(lambda: SESSIONS).console() is None    # two remote: no console


# ── notices ──────────────────────────────────────────────────────────


class Rec:
    def __init__(self, rc=0):
        self.calls, self.rc = [], rc

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        return (self.rc, b"", b"")


def test_the_notice_goes_to_the_blocked_sessions_user():
    run = Rec()
    snd = notify.LinuxSender(run=run, list_sessions=lambda: SESSIONS, bus_exists=lambda p: True)
    assert snd.send("Blocked", "a; rm -rf / $(x)", session_id=7) == "shown"
    cmd = run.calls[0]
    assert cmd[:5] == ["runuser", "-u", "bob", "--", "env"]
    assert "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1002/bus" in cmd
    assert cmd[-2:] == ["Blocked", "a; rm -rf / $(x)"]          # argv, not a shell


def test_the_notice_falls_back_to_the_console_and_reports_trouble():
    seat = [{**SESSIONS[0], "seat": "seat0"}, SESSIONS[1]]
    run = Rec()
    snd = notify.LinuxSender(run=run, list_sessions=lambda: seat, bus_exists=lambda p: True)
    assert snd.send("t", "b", session_id="99") == "shown" and run.calls[0][2] == "alice"
    assert notify.LinuxSender(run=Rec(), list_sessions=lambda: SESSIONS,
                              bus_exists=lambda p: True).send("t", "b") == "no_user"
    assert notify.LinuxSender(run=Rec(), list_sessions=lambda: seat,
                              bus_exists=lambda p: False).send("t", "b") == "no_user"
    assert notify.LinuxSender(run=Rec(rc=127), list_sessions=lambda: seat,
                              bus_exists=lambda p: True).send("t", "b") == "failed"


def test_a_system_connection_shows_nothing():
    counts = []
    n = notify.Notifier(lambda: {}, counts.append, sender=None, start_thread=False)
    n.blocked(object(), session_id=0)
    assert counts == ["notify_no_user"]
