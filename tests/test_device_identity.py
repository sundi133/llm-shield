"""Who is signed in at the laptop (docs/specs/device-user-identity.md, task 1),
with pywin32, winreg and the macOS tools faked."""
from __future__ import annotations

import subprocess

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import identity as idn

SID_A = "S-1-5-21-1004336348-1177238915-682003330-1104"
SID_B = "S-1-5-21-1004336348-1177238915-682003330-1201"


# ── Windows fakes ────────────────────────────────────────────────────


class FakeTS:
    """win32ts: sessions {id: {"user", "domain", "state", "proto", "sid"}}."""
    WTS_CURRENT_SERVER_HANDLE = 0
    WTSUserName, WTSDomainName, WTSClientProtocolType = 5, 7, 16

    def __init__(self, console=2, sessions=None, token_ok=True):
        self.console = console
        self.sessions = sessions if sessions is not None else {
            2: {"user": "jdoe", "domain": "NDML", "state": 0, "proto": 0, "sid": SID_A}}
        self.token_ok = token_ok
        self.calls: list = []

    def WTSGetActiveConsoleSessionId(self):
        return self.console

    def WTSQuerySessionInformation(self, server, sid, cls):
        s = self.sessions.get(sid, {})
        return {5: s.get("user", ""), 7: s.get("domain", ""), 16: s.get("proto", 0)}[cls]

    def WTSQueryUserToken(self, sid):
        self.calls.append(("token", sid))
        if not self.token_ok:
            raise OSError(1314, "WTSQueryUserToken", "A required privilege is not held")
        return ("token", self.sessions[sid]["sid"])

    def WTSEnumerateSessions(self, server):
        return [{"SessionId": 0, "WinStationName": "Services", "State": 4}] + [
            {"SessionId": k, "WinStationName": f"s{k}", "State": v["state"]}
            for k, v in self.sessions.items()]


class FakeSec:
    TokenUser = 1

    def __init__(self, names=None):
        self.names = names or {}           # account name -> SID string, for LookupAccountName
        self.lookups = 0

    def GetTokenInformation(self, token, cls):
        assert cls == 1
        return (("sid", token[1]), 0)

    def ConvertSidToStringSid(self, sid):
        return sid[1]

    def LookupAccountName(self, system, name):
        self.lookups += 1
        if name not in self.names:
            raise OSError(1332, "LookupAccountName", "No mapping between account names")
        return (("sid", self.names[name]), "NDML", 1)


class FakeReg:
    def __init__(self, values=None):
        self.values = values or {}         # (root, path, value) -> data
        self.reads = 0

    def OpenKey(self, root, path):
        self.reads += 1
        if not any(k[0] == root and k[1] == path for k in self.values):
            raise FileNotFoundError(path)
        reg = self

        class K:
            def __enter__(self):
                return (root, path)

            def __exit__(self, *a):
                return False
        K.reg = reg
        return K()

    def QueryValueEx(self, key, value):
        return self.values[(key[0], key[1], value)], 1


def _entra_upn(sid, upn):
    return {(idn.HKLM, rf"SOFTWARE\Microsoft\IdentityStore\Cache\{sid}\IdentityCache\{sid}",
             "UserName"): upn}


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def _win(ts=None, sec=None, reg=None, clock=None):
    return idn.WindowsIdentity(ts=ts or FakeTS(), sec=sec or FakeSec(), reg=reg or FakeReg(),
                               clock=clock or Clock())


# ── Windows ──────────────────────────────────────────────────────────


def test_the_console_user_from_the_session_token():
    w = _win(reg=FakeReg(_entra_upn(SID_A, "JDoe@NDML.in")))
    assert w.console() == {"key": f"sid:{SID_A}", "name": "NDML\\jdoe", "upn": "jdoe@ndml.in"}


def test_an_entra_user_keeps_azuread_as_its_domain():
    ts = FakeTS(sessions={2: {"user": "JohnDoe", "domain": "AzureAD", "state": 0, "sid": SID_A}})
    assert _win(ts=ts).console() == {"key": f"sid:{SID_A}", "name": "AzureAD\\JohnDoe"}


@pytest.mark.parametrize("console,user", [
    (0xFFFFFFFF, "jdoe"),        # no session attached to the console
    (0, "jdoe"),                 # session 0 is services, never a person
    (None, "jdoe"),
    (2, ""),                     # the sign-in screen
    (2, "   "),
])
def test_no_one_at_the_console(console, user):
    # Session 2 is disconnected, so it is not the laptop's sole active user either.
    ts = FakeTS(console=console, sessions={2: {"user": user, "domain": "NDML", "state": 4,
                                               "sid": SID_A}})
    assert _win(ts=ts).console() is None


def test_not_localsystem_falls_back_to_the_account_name():
    ts = FakeTS(token_ok=False)
    assert _win(ts=ts, sec=FakeSec({"NDML\\jdoe": SID_A})).console()["key"] == f"sid:{SID_A}"
    # Nothing to go on: a name with no key, which the reader never reports.
    assert _win(ts=FakeTS(token_ok=False)).console() == {"key": "", "name": "NDML\\jdoe"}


def test_upn_sources_in_order_and_only_upn_shaped():
    office = {(idn.HKU, rf"{SID_A}\Software\Microsoft\Office\16.0\Common\Identity",
               "ADUserName"): "jdoe@ndml.in"}
    assert _win(reg=FakeReg(office)).console()["upn"] == "jdoe@ndml.in"
    both = {**office, **_entra_upn(SID_A, "john@contoso.onmicrosoft.com")}
    assert _win(reg=FakeReg(both)).console()["upn"] == "john@contoso.onmicrosoft.com"
    for junk in ("NDML\\jdoe", "not an email", "a@b", "x" * 300 + "@ndml.in"):
        assert "upn" not in _win(reg=FakeReg(_entra_upn(SID_A, junk))).console(), junk


def test_slow_answers_are_cached_for_an_hour():
    clock, ts, reg = Clock(), FakeTS(), FakeReg()
    w = _win(ts=ts, reg=reg, clock=clock)
    for _ in range(5):
        w.console()
    assert ts.calls.count(("token", 2)) == 1 and reg.reads == 2
    clock.t += idn.LOOKUP_TTL_S + 1
    w.console()
    assert ts.calls.count(("token", 2)) == 2


def test_other_sessions_are_listed_never_the_console():
    ts = FakeTS(sessions={
        2: {"user": "jdoe", "domain": "NDML", "state": 0, "proto": 0, "sid": SID_A},
        3: {"user": "asmith", "domain": "NDML", "state": 4, "proto": 2, "sid": SID_B},
        4: {"user": "", "domain": "", "state": 0, "proto": 2, "sid": SID_B},          # sign-in screen
        5: {"user": "bob", "domain": "NDML", "state": 1, "proto": 2, "sid": SID_B}})  # connecting
    assert _win(ts=ts).sessions() == [{"key": f"sid:{SID_B}", "name": "NDML\\asmith",
                                       "type": "remote", "state": "disconnected"}]


def test_over_remote_desktop_the_only_active_user_is_the_laptops_user():
    """An Azure VM or a desk PC reached from home: the person is in an RDP
    session and the physical console is at the sign-in screen."""
    for console in (0xFFFFFFFF, 1):
        ts = FakeTS(console=console, sessions={
            1: {"user": "", "domain": "", "state": 0, "proto": 0, "sid": SID_A},       # sign-in screen
            3: {"user": "asmith", "domain": "AzureAD", "state": 0, "proto": 2, "sid": SID_B}})
        r = idn.IdentityReader(_win(ts=ts))
        r.refresh()
        assert r.current()["key"] == f"sid:{SID_B}", console
        assert r.report()["console"]["name"] == "AzureAD\\asmith"


def test_a_disconnected_rdp_session_is_not_the_laptops_user():
    ts = FakeTS(console=0xFFFFFFFF, sessions={
        3: {"user": "asmith", "domain": "NDML", "state": 4, "proto": 2, "sid": SID_B}})
    r = idn.IdentityReader(_win(ts=ts))
    r.refresh()
    assert r.report() == {"console": None, "sessions": [
        {"key": f"sid:{SID_B}", "name": "NDML\\asmith", "type": "remote", "state": "disconnected"}]}


def test_two_active_sessions_name_no_one():
    """An RDS host: which person sent a prompt is not known per session yet."""
    ts = FakeTS(console=0xFFFFFFFF, sessions={
        3: {"user": "asmith", "domain": "NDML", "state": 0, "proto": 2, "sid": SID_B},
        4: {"user": "jdoe", "domain": "NDML", "state": 0, "proto": 2, "sid": SID_A}})
    r = idn.IdentityReader(_win(ts=ts))
    r.refresh()
    assert r.current() is None and len(r.report()["sessions"]) == 2


def test_a_signed_in_console_wins_over_remote_sessions():
    ts = FakeTS(console=2, sessions={
        2: {"user": "jdoe", "domain": "NDML", "state": 0, "proto": 0, "sid": SID_A},
        3: {"user": "asmith", "domain": "NDML", "state": 0, "proto": 2, "sid": SID_B}})
    assert _win(ts=ts).console()["key"] == f"sid:{SID_A}"


# ── macOS ────────────────────────────────────────────────────────────


def _mac_run(answers: dict, calls: list):
    def run(argv, **kw):
        calls.append(argv)
        out = answers.get(tuple(argv))
        if out is None:
            return subprocess.CompletedProcess(argv, 1, "", "")
        return subprocess.CompletedProcess(argv, 0, out + "\n", "")
    return run


CONSOLE = ("/usr/bin/stat", "-f", "%Su", "/dev/console")


def test_a_local_mac_account():
    calls = []
    m = idn.MacIdentity(run=_mac_run({CONSOLE: "ana",
                                      ("/usr/bin/dscl", ".", "-read", "/Users/ana", "OriginalNodeName"): ""},
                                     calls))
    assert m.console() == {"key": "local:ana", "name": "ana"}
    m.console()
    assert sum(1 for c in calls if c[0] == "/usr/bin/dscl") == 1        # cached


def test_an_ad_bound_mac_account_has_the_ad_sid():
    m = idn.MacIdentity(run=_mac_run({
        CONSOLE: "jdoe",
        ("/usr/bin/dscl", ".", "-read", "/Users/jdoe", "OriginalNodeName"):
            "OriginalNodeName:\n /Active Directory/NDML/All Domains",
        ("/usr/bin/dsmemberutil", "getsid", "-U", "jdoe"): SID_A}, []))
    assert m.console() == {"key": f"sid:{SID_A}", "name": "NDML\\jdoe"}


@pytest.mark.parametrize("who", ["root", "loginwindow", "_mbsetupuser", "-rf", "", None])
def test_no_one_at_the_mac_console(who):
    answers = {} if who is None else {CONSOLE: who}
    assert idn.MacIdentity(run=_mac_run(answers, [])).console() is None


# ── the reader ───────────────────────────────────────────────────────


def test_the_reader_keeps_since_until_the_user_changes():
    clock = Clock()
    ts = FakeTS()
    r = idn.IdentityReader(_win(ts=ts, clock=clock), clock=clock)
    assert r.current() is None                       # nothing before the first refresh
    r.refresh()
    first = r.current()
    assert first["since"] == int(clock.t)
    clock.t += 30
    r.refresh()
    assert r.current()["since"] == first["since"]
    ts.sessions[2] = {"user": "asmith", "domain": "NDML", "state": 0, "sid": SID_B}
    r.impl = _win(ts=ts, clock=clock)                # a fresh SID cache, as after a switch
    r.refresh()
    assert r.current()["name"] == "NDML\\asmith" and r.current()["since"] == int(clock.t)


def test_any_error_means_no_user_never_an_exception():
    class Broken:
        def console(self):
            raise OSError("pywintypes.error")

        def sessions(self):
            return []
    r = idn.IdentityReader(Broken())
    assert r.refresh() is None and r.current() is None and "pywintypes" in r.error
    assert r.report() == {"console": None, "sessions": []}


def test_a_name_without_a_key_is_never_reported():
    r = idn.IdentityReader(_win(ts=FakeTS(token_ok=False)))
    r.refresh()
    assert r.current() is None and r.report()["console"] is None


def test_names_are_printable_and_bounded():
    ts = FakeTS(sessions={2: {"user": "j\x00doe\n" + "x" * 300, "domain": "NDML", "state": 0,
                              "sid": SID_A}})
    name = _win(ts=ts).console()["name"]
    assert len(name) == idn.NAME_MAX and name.isprintable()


def test_keys_have_the_shape_shield_stores():
    for good in (f"sid:{SID_A}", "sid:S-1-12-1-1-2-3-4", "local:ana", "local:first.last"):
        assert idn.valid_key(good), good
    for bad in ("", "sid:", "sid:S-1-5-21-x", "local:", "local:a b", "local:../x",
                "jdoe", f"sid:{SID_A}|dev", "local:" + "a" * 65, None, 5):
        assert not idn.valid_key(bad), bad


def test_the_reader_for_each_os():
    assert isinstance(idn.default_reader("windows").impl, idn.WindowsIdentity)
    assert isinstance(idn.default_reader("macos").impl, idn.MacIdentity)
    assert idn.default_reader("other") is None
