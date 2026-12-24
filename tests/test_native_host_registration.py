"""The extension always reaches the agent (docs/specs/browser-exception-agent-identity.md,
option A).

When the extension cannot reach the agent it screens on its own, as the
person, and an exception approved there does not cover the agent's check of
the same send (the laptop's identity). Agent 0.16.0 registers the native host
for Votal's own extension whether or not MDM lists extension ids, and for
Firefox, and reports which browsers can reach it.
"""
import json
import time

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent import _req, engine_for, make_policy, shield_model  # noqa: F401
from tests.test_device_packaging import SETTINGS, Recorder, tmp_paths
from votal_device_agent import installed
from votal_device_agent.local_api import LocalApi
from votal_device_agent.platform import managed, native_messaging

VOTAL = "gcbcablddjeicimnfipalnckffoiihnb"
OTHER = "abcdefghijklmnopabcdefghijklmnop"
HOST = "ai.votal.device_agent.json"


def _mac(tmp_path):
    return {"mac_dirs": (tmp_path / "chrome", tmp_path / "edge"),
            "firefox_mac_dir": tmp_path / "firefox"}


def test_votal_ids_match_the_kit_and_the_firefox_build():
    from core.dlp.rollout_kit import VOTAL_EXTENSION_ID
    from scripts.pack_extension import GECKO_ID
    assert native_messaging.VOTAL_EXTENSION_IDS == (VOTAL_EXTENSION_ID,)
    assert native_messaging.VOTAL_GECKO_ID == GECKO_ID


def test_no_mdm_ids_still_registers_votals_extension(tmp_path):
    kw = _mac(tmp_path)
    written = native_messaging.install("/opt/votal/host", [], os_name="macos", **kw)
    assert len(written) == 3
    for d in kw["mac_dirs"]:
        m = json.loads((d / HOST).read_text())
        assert m["allowed_origins"] == [f"chrome-extension://{VOTAL}/"]
    ff = json.loads((kw["firefox_mac_dir"] / HOST).read_text())
    assert ff == {"name": "ai.votal.device_agent", "description": "Votal device agent",
                  "path": "/opt/votal/host", "type": "stdio",
                  "allowed_extensions": [native_messaging.VOTAL_GECKO_ID]}
    assert "allowed_origins" not in ff
    assert native_messaging.registered(os_name="macos", **kw) == ["chrome", "edge", "firefox"]


def test_mdm_ids_are_added_once_after_votals():
    assert native_messaging.extension_ids([OTHER, VOTAL, OTHER]) == [VOTAL, OTHER]
    assert native_messaging.extension_ids(None) == [VOTAL]


def test_a_firefox_failure_never_stops_chrome_and_edge(tmp_path):
    blocker = tmp_path / "firefox"
    blocker.write_text("a file where the folder should be")
    kw = {**_mac(tmp_path), "firefox_mac_dir": blocker / "sub"}
    written = native_messaging.install("/opt/votal/host", [], os_name="macos", **kw)
    assert written[:2] == [str(d / HOST) for d in kw["mac_dirs"]]
    assert written[2].startswith("firefox: ")
    assert native_messaging.registered(os_name="macos", **kw) == ["chrome", "edge"]


def test_windows_registers_firefox_next_to_chrome_and_edge(tmp_path):
    rec = Recorder()
    native_messaging.install(r"C:\Votal\votal-native-host.cmd", [], os_name="windows",
                             manifest_dir=tmp_path, run=rec)
    adds = [c[0] for c in rec.calls]
    ff_key = r"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\ai.votal.device_agent"
    assert adds[-1] == ["reg", "add", ff_key, "/ve", "/t", "REG_SZ", "/d",
                        str(tmp_path / "ai.votal.device_agent.firefox.json"), "/f"]
    ff = json.loads((tmp_path / "ai.votal.device_agent.firefox.json").read_text())
    assert ff["allowed_extensions"] == [native_messaging.VOTAL_GECKO_ID]
    assert ff["path"] == r"C:\Votal\votal-native-host.cmd"
    assert native_messaging.registered(os_name="windows", manifest_dir=tmp_path) == \
        ["chrome", "edge", "firefox"]
    rec = Recorder()
    native_messaging.uninstall(os_name="windows", manifest_dir=tmp_path, run=rec)
    assert ["reg", "delete", ff_key, "/f"] in [c[0] for c in rec.calls]
    assert native_messaging.registered(os_name="windows", manifest_dir=tmp_path) == []


def test_uninstall_removes_firefox_on_macos(tmp_path):
    kw = _mac(tmp_path)
    native_messaging.install("/opt/votal/host", [], os_name="macos", **kw)
    native_messaging.uninstall(os_name="macos", **kw)
    assert native_messaging.registered(os_name="macos", **kw) == []


def test_install_hooks_registers_without_extension_ids(tmp_path):
    p = tmp_paths(tmp_path)
    settings = {k: v for k, v in SETTINGS.items() if k != "ExtensionIDs"}
    out = installed.install_hooks(os_name="macos", p=p, settings=settings, **_mac(tmp_path))
    assert len(out["native_messaging"]) == 3


def _verify(tmp_path, monkeypatch, browsers, status_extra=None):
    p = tmp_paths(tmp_path)
    managed.write_agent_json(SETTINGS, p)
    (p.state_dir / "local_secret").write_text("s" * 43)
    monkeypatch.setattr(managed, "read", lambda os_name, **kw: SETTINGS)
    monkeypatch.setattr(native_messaging, "registered", lambda **kw: browsers)
    monkeypatch.setattr(installed, "firefox_policy_check", lambda os_name, run: (True, "n/a"))
    status = {"state": "ok", "audit": "1 records, chain intact", **(status_extra or {})}
    _, checks = installed.verify(os_name="macos", p=p, run=Recorder(),
                                 local=lambda *a: (200, json.dumps(status).encode()))
    return {n: (ok, d) for n, ok, d in checks}["browser extension host"]


def test_verify_always_reports_the_extension_host(tmp_path, monkeypatch):
    ok, detail = _verify(tmp_path, monkeypatch, ["chrome", "edge", "firefox"],
                         {"extension": {"last_hello_at": int(time.time()) - 120}})
    assert ok and detail.startswith("chrome, edge, firefox") and VOTAL in detail
    assert "last hello 2 min ago" in detail
    ok, detail = _verify(tmp_path, monkeypatch, [])
    assert not ok and "none registered" in detail and "no extension has said hello" in detail


# ── the agent reports it; Shield stores it and flags a laptop with none ──


class _Agent:
    def __init__(self, engine):
        self.engine, self.seen = engine, 0

    def status(self):
        return {"state": "ok"}

    def note_extension(self):
        self.seen += 1


def test_only_an_extension_call_counts_as_a_hello(shield_model):
    agent = _Agent(engine_for(make_policy(), shield_model))
    api = LocalApi(agent, secret="s" * 43, port=0)
    port = api.start()
    try:
        body = {"text": "hello", "destination": "chatgpt.com"}
        _req(port, "POST", "/v1/local/check", body)                       # a hook script
        assert agent.seen == 0
        _req(port, "POST", "/v1/local/check", body, headers={"Origin": f"chrome-extension://{VOTAL}"})
        _req(port, "POST", "/v1/local/check", body, headers={"Origin": "moz-extension://5d1c-uuid"})
        assert agent.seen == 2
        _req(port, "POST", "/v1/local/check", body,                        # wrong secret
             headers={"Origin": f"chrome-extension://{VOTAL}", "X-Votal-Local-Secret": "x"})
        assert agent.seen == 2
    finally:
        api.stop()


def test_the_heartbeat_sends_a_duration_not_a_time(monkeypatch):
    from votal_device_agent.agent import Agent
    a = Agent.__new__(Agent)
    a._os_name, a._install_dir, a.extension_seen_at = "macos", None, time.time() - 30
    monkeypatch.setattr(native_messaging, "registered", lambda **kw: ["chrome", "edge"])
    rep = a.extension_report()
    assert rep["hosts"] == ["chrome", "edge"] and abs(rep["last_hello_at"] - (time.time() - 30)) < 2
    a.note_extension()
    assert time.time() - a.extension_seen_at < 2


def test_shield_stores_the_report_and_flags_no_browser():
    from core.dlp import devices as dv
    now = 1_800_000_000
    assert dv._extension_state({"hosts": ["chrome", "safari", "edge"], "last_hello_s_ago": 60}, now) \
        == {"hosts": ["chrome", "edge"], "last_hello_at": now - 60}
    assert dv._extension_state({"hosts": [], "last_hello_s_ago": None}, now) == \
        {"hosts": [], "last_hello_at": None}
    assert dv._extension_state({"hosts": "chrome"}, now) is None
    assert dv._extension_state(None, now) is None
    assert dv._extension_state({"hosts": ["edge"], "last_hello_s_ago": -5}, now)["last_hello_at"] is None


def test_the_devices_row_flags_a_laptop_with_no_browser_registered():
    from core.dlp import devices as dv
    d = {"hostname": "LAPTOP-9", "fleet": "sales", "enrolled_at": 1}
    row = dv._row("dev_1", d, {"at": 100, "extension": {"hosts": [], "last_hello_at": None}}, 100, 900)
    assert row["extension"] == {"hosts": [], "last_hello_at": None, "unreachable": True}
    row = dv._row("dev_1", d, {"at": 100, "extension": {"hosts": ["chrome", "edge"],
                                                        "last_hello_at": 90}}, 100, 900)
    assert row["extension"]["unreachable"] is False
    assert "extension" not in dv._row("dev_1", d, {"at": 100}, 100, 900)     # older agents: as before
