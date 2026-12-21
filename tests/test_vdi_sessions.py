"""VDI task 2, agent: the owner of each proxy connection on a multi-session
host, on decisions, in the Shield user header, and as the target of block
notices. Spec: docs/specs/vdi-multi-session.md sections 3, 4, 7 and 8."""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from tests.test_device_agent import LAPTOP, SK, pub, shield, shield_app  # noqa: F401
from tests.test_device_agent_exceptions import scripted  # noqa: F401  (fixture)
from tests.test_device_agent_notify import FakeEngine, FakeTS, _d, _notifier, _outcome, _proxy_flow
from tests.test_device_user_telemetry import ASMITH, JDOE, FakeImpl, rows  # noqa: F401
from votal_device_agent import identity as idn
from votal_device_agent import notify
from votal_device_agent.audit import AuditLog, to_event
from votal_device_agent.platform import sessions as ss

PROXY_PORT = 18080


def _v4(rows):
    buf = struct.pack("<I", len(rows))
    for lp, rp, pid in rows:
        buf += struct.pack("<6I", 5, 0x0100007F, socket.htons(lp), 0x0100007F, socket.htons(rp), pid)
    return buf


def _v6(rows):
    buf = struct.pack("<I", len(rows))
    for lp, rp, pid in rows:
        buf += (b"\0" * 16 + struct.pack("<II", 0, socket.htons(lp)) + b"\0" * 16
                + struct.pack("<II", 0, socket.htons(rp)) + struct.pack("<II", 5, pid))
    return buf


def test_tcp_tables_parse_for_both_families():
    rows = [(51000, PROXY_PORT, 4242), (PROXY_PORT, 51000, 900)]
    assert ss.parse_tcp_table(_v4(rows), ss.AF_INET) == rows
    assert ss.parse_tcp_table(_v6(rows), ss.AF_INET6) == rows
    assert ss.parse_tcp_table(b"", ss.AF_INET) == []
    assert ss.parse_tcp_table(_v4(rows)[:30], ss.AF_INET) == rows[:1]      # truncated: no crash


def _resolver(**kw):
    table = kw.pop("table", [(PROXY_PORT, 51000, 900), (51000, PROXY_PORT, 4242),
                             (51001, PROXY_PORT, 77), (51002, PROXY_PORT, 5)])
    sessions = {4242: 3, 77: 4, 5: 0, 900: 0}
    users = {3: ASMITH, 4: JDOE}
    return ss.SessionResolver(tcp_rows=lambda: table, pid_session=sessions.get,
                              session_user=users.get, **kw)


def test_owner_of_names_the_session_and_its_user():
    r = _resolver()
    o = r.owner_of(51000, PROXY_PORT)
    assert (o.pid, o.session_id, o.user) == (4242, 3, ASMITH)
    assert o.record() == {"os_user": ASMITH["name"], "session_id": 3}
    assert r.owner_of(51001, PROXY_PORT).user == JDOE


def test_the_proxys_own_end_of_the_socket_is_not_the_owner():
    # local port PROXY_PORT belongs to the agent; only a row whose remote
    # port is the proxy's is a client.
    r = _resolver(table=[(51000, 443, 1), (51000, PROXY_PORT, 4242)])
    assert r.owner_of(51000, PROXY_PORT).pid == 4242


def test_a_service_is_system_and_unknowns_never_raise():
    r = _resolver()
    sys_owner = r.owner_of(51002, PROXY_PORT)
    assert sys_owner.session_id == 0 and sys_owner.record() == {"os_user": "SYSTEM", "session_id": 0}
    assert r.owner_of(59999, PROXY_PORT) is ss.UNKNOWN                    # socket gone
    assert ss.UNKNOWN.record() == {"os_user": "unknown"}
    no_session = ss.SessionResolver(tcp_rows=lambda: [(1, PROXY_PORT, 9)], pid_session=lambda p: None)
    assert no_session.owner_of(1, PROXY_PORT).record() == {"os_user": "unknown"}

    def boom():
        raise OSError("iphlpapi")
    assert ss.SessionResolver(tcp_rows=boom).owner_of(1) is ss.UNKNOWN
    unnamed = ss.SessionResolver(tcp_rows=lambda: [(1, 2, 9)], pid_session=lambda p: 6,
                                 session_user=lambda s: (_ for _ in ()).throw(OSError()))
    assert unnamed.owner_of(1).record() == {"os_user": "unknown", "session_id": 6}


@pytest.mark.parametrize("mode,count,sku,want", [
    ("auto", 1, False, False),         # a laptop: nothing changes
    ("auto", 2, False, True),
    ("auto", 1, True, True),           # multi-session SKU, one person so far
    ("off", 30, True, False),
    ("on", 1, False, True),
    ("bogus", 1, False, False),
])
def test_when_the_lookup_runs(mode, count, sku, want):
    assert ss.wanted(mode, count, sku) is want


def test_the_session_count_is_reread_once_a_minute():
    t = [0.0]
    n = [2]
    r = ss.SessionResolver(sessions=lambda: n[0], clock=lambda: t[0])
    assert r.interactive_sessions() == 2
    n[0] = 5
    t[0] = 30
    assert r.interactive_sessions() == 2
    t[0] = 61
    assert r.interactive_sessions() == 5
    assert ss.SessionResolver(sessions=lambda: 1 / 0).interactive_sessions() == 1


def test_run_as_sets_and_restores_the_owner():
    o = ss.Owner(1, 3, ASMITH)
    assert ss.current() is None
    assert ss.run_as(o, ss.current) is o
    assert ss.current() is None


# ── the proxy ────────────────────────────────────────────────────────


class Rec:
    def __init__(self):
        self.got = []

    def blocked(self, d, session_id="absent"):
        self.got.append((d, session_id))


def _flow():
    f = _proxy_flow()
    f.client_conn.peername = ("127.0.0.1", 51000)
    f.client_conn.sockname = ("127.0.0.1", PROXY_PORT)
    return f


def test_the_proxy_screens_with_the_owner_and_notifies_its_session(monkeypatch):
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    d = _d(source="proxy")
    seen = []

    def screen(*a, **k):
        seen.append(ss.current())
        return _outcome("block", d)
    monkeypatch.setattr(proxy, "screen_upload", lambda *a, **k: None)
    monkeypatch.setattr(proxy, "screen_http", screen)
    calls = []
    owner = ss.Owner(4242, 3, ASMITH)

    def owners(lp, sp):
        calls.append((lp, sp))
        return owner
    rec = Rec()
    addon = proxy.DeviceProxyAddon(FakeEngine(), notifier=rec, owners=owners)
    f = _flow()
    asyncio.run(addon.request(f))
    asyncio.run(addon.request(f))                 # same connection: looked up once
    assert seen == [owner, owner] and calls == [(51000, PROXY_PORT)]
    assert rec.got == [(d, 3), (d, 3)]
    addon.client_disconnected(f.client_conn)
    asyncio.run(addon.request(f))
    assert len(calls) == 2


def test_an_unknown_owner_notifies_the_console_and_still_screens(monkeypatch):
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    d = _d(source="proxy")
    monkeypatch.setattr(proxy, "screen_upload", lambda *a, **k: None)
    monkeypatch.setattr(proxy, "screen_http", lambda *a, **k: _outcome("block", d))
    rec = Rec()
    f = _flow()
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=rec,
                                       owners=lambda lp, sp: ss.UNKNOWN).request(f))
    assert f.response.status_code == 403 and rec.got == [(d, None)]

    def broken(lp, sp):
        raise OSError("lookup")
    rec2 = Rec()
    f2 = _flow()
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=rec2, owners=broken).request(f2))
    assert f2.response.status_code == 403 and rec2.got == [(d, "absent")]


def test_a_laptop_never_looks_anything_up(monkeypatch):
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    d = _d(source="proxy")
    seen = []
    monkeypatch.setattr(proxy, "screen_upload", lambda *a, **k: None)
    monkeypatch.setattr(proxy, "screen_http", lambda *a, **k: seen.append(ss.current()) or _outcome("block", d))
    rec = Rec()
    asyncio.run(proxy.DeviceProxyAddon(FakeEngine(), notifier=rec).request(_flow()))
    assert seen == [None] and rec.got == [(d, "absent")]


# ── notices ──────────────────────────────────────────────────────────


class SessionSender:
    def __init__(self):
        self.sent = []

    def send(self, title, body, session_id=None):
        self.sent.append(session_id)
        return "shown"


def test_the_notifier_passes_the_session_and_drops_services():
    sender = SessionSender()
    n, counters = _notifier(policy={"block_notifications": "all"}, sender=sender)
    n.blocked(_d(sha="1" * 64), session_id=3)
    n.drain()
    n.blocked(_d(sha="2" * 64), session_id=0)
    n.drain()
    assert sender.sent == [3] and counters.get("notify_no_user") == 1


class SessionTS(FakeTS):
    def __init__(self, users, console=1):
        super().__init__(session=console, user="")
        self.users = users

    def WTSQuerySessionInformation(self, server, sid, cls):
        self.calls.append(("query", server, sid, cls))
        return self.users.get(sid, "")


def _sent_to(ts):
    return [c[2] for c in ts.calls if c[0] == "send"]


def test_windows_sends_to_the_blocked_session_else_the_console():
    ts = SessionTS({1: "console-user", 3: "asmith"})
    assert notify.WindowsSender(ts=ts).send("t", "b", session_id=3) == "shown"
    assert _sent_to(ts) == [3]
    ts = SessionTS({1: "console-user"})                       # session 3 signed out
    assert notify.WindowsSender(ts=ts).send("t", "b", session_id=3) == "shown"
    assert _sent_to(ts) == [1]
    ts = SessionTS({}, console=0xFFFFFFFF)
    assert notify.WindowsSender(ts=ts).send("t", "b", session_id=3) == "no_user"


# ── audit, header and Telemetry ──────────────────────────────────────


def test_the_audit_record_and_its_event_carry_the_owner(tmp_path):
    log = AuditLog(tmp_path / "audit", device_id="dev_1")
    log.owner = lambda: ss.Owner(4242, 3, ASMITH).record()
    rec = log.record(_d(source="proxy"))
    assert rec["os_user"] == ASMITH["name"] and rec["session_id"] == 3
    ev = to_event(rec)
    assert ev["detail"]["os_user"] == ASMITH["name"] and ev["detail"]["session_id"] == 3
    plain = AuditLog(tmp_path / "audit2", device_id="dev_1").record(_d(source="proxy"))
    assert "os_user" not in plain and "session_id" not in plain


def _vdi_agent(tmp_path, shield, sessions):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    pol = shield.get("/v1/tenant/me/dlp-policy").json()["policy"]
    pol["fleet_modes"] = {"sales": "enforce"}
    assert shield.put("/v1/tenant/me/dlp-policy", json=pol).status_code == 200
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / "agent"))

    def shield_http(method, url, headers, body, timeout):
        status, _h, raw = shield.http(method, url, headers, body)
        return status, raw
    agent = Agent(cfg, http=shield.http, shield_http=shield_http,
                  identity=idn.IdentityReader(FakeImpl(JDOE)), sessions=sessions)
    agent.enroll_if_needed(token, LAPTOP)
    agent.sync_once()
    agent.refresh_identity()
    agent.sync_once()
    return agent


def test_a_session_hosts_rows_name_the_person_in_the_session(tmp_path, shield, scripted, rows):
    # capture_user is off: the console user (JDOE) is never named, but on a
    # multi-session host the person whose browser made the request is.
    r = _resolver(sessions=lambda: 2)
    agent = _vdi_agent(tmp_path, shield, r)
    assert agent.vdi_active
    owner = agent.connection_owner(51000, PROXY_PORT)
    d = ss.run_as(owner, agent.engine.check, "summarise these CREDS", "chatgpt.com", source="extension")
    assert d.action == "block"
    assert rows[-1]["metadata"]["device_user"]["key"] == ASMITH["key"]
    last = list(agent.audit.records())[-1]
    assert last["os_user"] == ASMITH["name"] and last["session_id"] == 3
    # A service's request names no one; the record says SYSTEM.
    sys_owner = agent.connection_owner(51002, PROXY_PORT)
    ss.run_as(sys_owner, agent.engine.check, "another CREDS", "chatgpt.com", source="extension")
    assert "device_user" not in rows[-1]["metadata"]
    assert list(agent.audit.records())[-1]["os_user"] == "SYSTEM"


def test_a_single_session_laptop_is_unchanged(tmp_path, shield, scripted, rows):
    agent = _vdi_agent(tmp_path, shield, _resolver(sessions=lambda: 1))
    assert not agent.vdi_active and agent.connection_owner(51000, PROXY_PORT) is None
    agent.engine.check("summarise these CREDS", "chatgpt.com", source="extension")
    assert "device_user" not in rows[-1]["metadata"]
    assert "os_user" not in list(agent.audit.records())[-1]


def test_vdi_mode_off_in_the_policy_turns_the_lookup_off(tmp_path, shield, scripted):
    agent = _vdi_agent(tmp_path, shield, _resolver(sessions=lambda: 5))
    assert agent.vdi_active
    agent.engine.policy = {**agent.engine.policy, "vdi": {"mode": "off"}}
    agent.refresh_identity()
    assert not agent.vdi_active and agent.connection_owner(51000, PROXY_PORT) is None


# ── the Devices list carries pools (task 1, through the route) ───────


def test_the_first_devices_page_carries_the_pools(shield):
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    seat = {**LAPTOP, "agent_version": "0.17.0", "hostname": "avd-pool-01", "vdi": {"pool": "avd-pool", "persistent": False}}
    r = shield.post("/v1/devices/enroll", json=seat, headers={"X-Enrollment-Token": token})
    assert r.status_code == 200, r.text
    page = shield.get("/v1/tenant/me/devices", params={"limit": "50"}).json()
    assert [p["pool"] for p in page["pools"]] == ["avd-pool"]
    pool = shield.get("/v1/tenant/me/devices", params={"limit": "50", "pool": "avd-pool"}).json()
    assert [r["hostname"] for r in pool["devices"]] == ["avd-pool-01"]
    assert shield.get("/v1/tenant/me/devices/pools").json()["pools"][0]["devices"] == 1
