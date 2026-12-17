"""Agent 0.5.3 follow-ups (docs/specs/device-agent-053-windows.md):

2. The capture self-check's `idle` state: the proxy setting is right, but no
   AI traffic reached the agent for `capture.idle_after_h` hours (default 24).
   Shield accepts `idle` and `last_intercept_at`, the portal labels it, alerts
   treat it as a working setting, and an agent facing an older Shield falls
   back to the shape that Shield accepts.
6. `status` asks the running agent over loopback (`--offline` builds it here).
3. A macOS PKG upgrade keeps the enrollment: the PKG scripts never run the
   uninstall cleanup, and install-hooks never touches the device key.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_packaging import PACKAGING, SETTINGS, Recorder, tmp_paths
from votal_device_agent import __main__ as cli
from votal_device_agent import capture_check as cc
from votal_device_agent import installed
from votal_device_agent import sync as vsync
from votal_device_agent.agent import Agent
from votal_device_agent.platform import Paths, managed

from core.dlp import device_alerts, device_policy
from core.dlp import devices as dv

OWN = "http://127.0.0.1:47823/proxy.pac"
H = 3600
OK = {"state": "ok", "kind": "pac", "effective": OWN}


# ── 2. idle: the rule ────────────────────────────────────────────────


def test_a_recent_intercept_is_ok_an_old_one_is_idle():
    now = 1_000_000.0
    assert cc.with_traffic(OK, now - 2 * H, now - 100 * H, now, 24 * H)["state"] == "ok"
    assert cc.with_traffic(OK, now - 25 * H, now - 100 * H, now, 24 * H)["state"] == "idle"


def test_before_any_intercept_the_window_counts_from_the_agent_start():
    now = 1_000_000.0
    # A restart does not report idle at once ...
    assert cc.with_traffic(OK, None, now - H, now, 24 * H)["state"] == "ok"
    # ... a day with nothing inspected since the start does.
    assert cc.with_traffic(OK, None, now - 24 * H, now, 24 * H)["state"] == "idle"


def test_idle_only_replaces_ok_and_zero_turns_it_off():
    now = 1_000_000.0
    over = {"state": "overridden", "kind": "pac", "effective": "http://pac.corp/vpn.pac"}
    assert cc.with_traffic(over, None, 0, now, 24 * H) == over
    assert cc.with_traffic(OK, None, 0, now, 0)["state"] == "ok"


@pytest.mark.parametrize("policy, want", [
    (None, 24 * H), ({}, 24 * H), ({"idle_after_h": 2}, 2 * H), ({"idle_after_h": 0}, 0),
    ({"idle_after_h": -1}, 24 * H), ({"idle_after_h": "6"}, 24 * H), ({"idle_after_h": True}, 24 * H)])
def test_idle_window_from_the_policy(policy, want):
    assert cc.idle_after_s(policy) == want


def test_legacy_shape_for_an_older_shield():
    cur = {**OK, "state": "idle", "since": 5, "last_intercept_at": 7}
    assert cc.legacy(cur) == {**OK, "since": 5}
    assert cc.legacy({**OK, "since": 5}) == {**OK, "since": 5}


# ── 2. idle: the agent ───────────────────────────────────────────────


def _agent(tmp_path, http=None):
    c = vsync.AgentConfig(shield_url="https://s.invalid", tenant_id="acme", fleet="sales",
                          pinned_public_key="a" * 64, state_dir=str(tmp_path / "a"))
    offline = lambda *a, **k: (_ for _ in ()).throw(OSError("offline"))  # noqa: E731
    agent = Agent(c, http=http or offline, shield_http=offline)
    agent.proxy_reader = lambda: {"pac_enabled": True, "pac_url": OWN}
    return agent


class _Addon:
    def __init__(self, seen):
        self._last_ok = seen


class _Proxy:
    def __init__(self, seen):
        self.addon = _Addon(seen)


def test_agent_reports_idle_then_ok_once_traffic_arrives(tmp_path):
    agent = _agent(tmp_path)
    agent._t0_wall -= 25 * H                    # up for a day, nothing inspected
    assert agent.check_capture()["state"] == "idle"
    hb = agent.heartbeat_payload()
    assert hb["capture"]["state"] == "idle" and "last_intercept_at" not in hb["capture"]
    import time
    seen = int(time.time()) - 60
    agent.proxy = _Proxy({"chatgpt.com": seen})
    assert agent.check_capture()["state"] == "ok"
    assert agent.heartbeat_payload()["capture"]["last_intercept_at"] == seen
    assert agent.status()["capture"]["last_intercept_at"] == seen


def test_policy_window_is_used(tmp_path):
    agent = _agent(tmp_path)
    agent._t0_wall -= 3 * H
    assert agent.check_capture()["state"] == "ok"
    agent.engine.policy = {**agent.engine.policy, "capture": {"idle_after_h": 2}}
    assert agent.check_capture()["state"] == "idle"


def test_an_older_shield_gets_the_shape_it_accepts(tmp_path):
    sent = []

    def http(method, url, headers, body=None):
        if url.endswith("/v1/devices/heartbeat"):
            cap = json.loads(body)["capture"]
            sent.append(cap)
            # A Shield before this change: `idle` and last_intercept_at refused.
            if cap["state"] not in ("ok", "overridden", "missing", "unknown") \
                    or set(cap) - {"state", "kind", "effective", "since"}:
                return 400, {}, b'{"detail": "capture.state: one of ok, overridden, missing, unknown"}'
            return 204, {}, b""
        raise OSError("offline")

    agent = _agent(tmp_path, http=http)
    agent.creds = vsync.Credentials("dev_0123456789abcdef", "vdk_" + "k" * 43, "acme", "sales")
    agent._t0_wall -= 25 * H
    out = agent.sync_once()
    assert out["heartbeat"] == 204
    assert [c["state"] for c in sent] == ["idle", "ok"]
    sent.clear()
    agent.sync_once()
    assert [c["state"] for c in sent] == ["ok"]          # no second try once it knows


def test_a_current_shield_keeps_idle(tmp_path):
    sent = []

    def http(method, url, headers, body=None):
        if url.endswith("/v1/devices/heartbeat"):
            sent.append(json.loads(body)["capture"])
            return 204, {}, b""
        raise OSError("offline")

    agent = _agent(tmp_path, http=http)
    agent.creds = vsync.Credentials("dev_0123456789abcdef", "vdk_" + "k" * 43, "acme", "sales")
    agent._t0_wall -= 25 * H
    agent.sync_once()
    agent.sync_once()
    assert [c["state"] for c in sent] == ["idle", "idle"]


# ── 2. idle: Shield ──────────────────────────────────────────────────


def test_shield_accepts_idle_and_last_intercept_at():
    got = dv._capture_state({**OK, "state": "idle", "since": 3, "last_intercept_at": 1796189319})
    assert got == {**OK, "state": "idle", "since": 3, "last_intercept_at": 1796189319}
    assert "idle" in dv.CAPTURE_FILTERS


@pytest.mark.parametrize("bad", [0, -5, "1796189319", True, 1.5, None])
def test_a_bad_last_intercept_at_is_dropped_not_refused(bad):
    got = dv._capture_state({**OK, "last_intercept_at": bad})
    assert "last_intercept_at" not in got and got["state"] == "ok"


def test_other_unknown_capture_fields_are_still_refused():
    with pytest.raises(dv.DeviceError):
        dv._capture_state({**OK, "pinned": []})


def _hb(at, state):
    return {"at": at, "capture": {**OK, "state": state}}


def test_idle_is_not_an_alert_and_counts_as_working():
    prev = _hb(100, "ok")
    seen = _hb(200, "idle")
    assert device_alerts.classify_heartbeat("dev_1", {}, prev, seen) == []
    assert seen["health"] is None
    # idle -> missing is a lost setting, like ok -> missing.
    lost = _hb(300, "missing")
    out = device_alerts.classify_heartbeat("dev_1", {}, seen, lost)
    assert [a["reason"] for a in out] == ["capture_disabled"]
    # missing -> idle: the setting is back.
    back = _hb(400, "idle")
    out = device_alerts.classify_heartbeat("dev_1", {}, lost, back)
    assert back["health"] is None and out


def test_policy_idle_after_h():
    p = device_policy.validate_policy({"capture": {"idle_after_h": 48}})
    assert p["capture"]["idle_after_h"] == 48
    p = device_policy.validate_policy({"capture": {"allowed_pac_urls": []}})
    assert "idle_after_h" not in p["capture"]            # stored only when set
    for bad in (-1, 721, "24", 1.5, True):
        with pytest.raises(Exception) as e:
            device_policy.validate_policy({"capture": {"idle_after_h": bad}})
        assert "idle_after_h" in str(e.value)


def test_portal_labels_idle():
    html = (Path(ROOT) / "static" / "tenant.html").read_text()
    assert '<option value="idle">' in html
    assert "Proxy set, no AI traffic seen in 24 h" in html


# ── 2. verify ────────────────────────────────────────────────────────


def _installed(tmp_path, monkeypatch):
    base = {"ShieldURL": "https://s.example", "TenantID": "t", "Fleet": "f", "PinnedPublicKey": "a" * 64}
    root = tmp_path / "DeviceAgent"
    p = Paths(root, root / "state", root / "state" / "agent.json", root / "logs", root / "models")
    managed.write_agent_json(base, p)
    (p.state_dir / "local_secret").write_text("s" * 43)
    monkeypatch.setattr(managed, "read", lambda os_name, **kw: base)
    return p


def test_verify_passes_capture_when_idle(tmp_path, monkeypatch):
    p = _installed(tmp_path, monkeypatch)
    status = {"capture": {"proxy_port": 47824, "self_check": {"state": "idle", "kind": "pac",
                                                              "effective": OWN}}}
    rec = lambda cmd, input=None, timeout=60: (1, b"", b"")  # noqa: E731
    _ok, checks = installed.verify(os_name="other", p=p, run=rec,
                                   local=lambda *a: (200, json.dumps(status).encode()))
    by = {n: (passed, d) for n, passed, d in checks}
    assert by["capture"] == (True, f"idle ({OWN})")
    assert by["AI traffic seen"][0] is False


# ── 6. status asks the running agent ─────────────────────────────────


def test_status_reads_the_running_agent(tmp_path, monkeypatch):
    p = _installed(tmp_path, monkeypatch)
    before = p.config.read_text()
    asked = []

    def local(port, secret, path):
        asked.append((port, secret, path))
        return 200, json.dumps({"state": "ok", "device_id": "dev_1"}).encode()

    assert installed.running_status(p=p, local=local) == {"state": "ok", "device_id": "dev_1"}
    assert asked == [(47823, "s" * 43, "/v1/local/status")]
    assert p.config.read_text() == before                # nothing rewritten


@pytest.mark.parametrize("local", [
    lambda *a: (_ for _ in ()).throw(ConnectionRefusedError()),
    lambda *a: (401, b""),
])
def test_status_says_when_the_agent_is_not_running(tmp_path, monkeypatch, local):
    p = _installed(tmp_path, monkeypatch)
    with pytest.raises(installed.NotRunning):
        installed.running_status(p=p, local=local)


def test_status_without_agent_json_is_not_running(tmp_path):
    with pytest.raises(installed.NotRunning):
        installed.running_status(p=tmp_paths(tmp_path), local=lambda *a: (200, b"{}"))


def test_status_cli_uses_loopback_and_offline_builds_the_agent(monkeypatch, capsys):
    built = []
    monkeypatch.setattr(installed, "running_status", lambda **kw: {"state": "ok", "from": "loopback"})

    class Fake:
        def status(self):
            return {"from": "offline"}

    def build_agent(*a, **kw):
        built.append(1)
        return Fake(), None

    monkeypatch.setattr(installed, "build_agent", build_agent)
    assert cli.main(["status"]) == 0
    assert json.loads(capsys.readouterr().out)["from"] == "loopback" and not built
    assert cli.main(["status", "--offline"]) == 0
    assert json.loads(capsys.readouterr().out)["from"] == "offline" and built


def test_status_cli_not_running(monkeypatch, capsys):
    def down(**kw):
        raise installed.NotRunning("no agent answering on 127.0.0.1:47823")

    monkeypatch.setattr(installed, "running_status", down)
    assert cli.main(["status"]) == 1
    err = capsys.readouterr().err
    assert "not running" in err and "--offline" in err


# ── 3. a macOS PKG upgrade keeps the enrollment ──────────────────────


def test_pkg_scripts_never_run_the_uninstall_cleanup():
    """A PKG upgrade runs preinstall and postinstall again (there is no
    uninstall step), so nothing in them may delete the device key: the
    keychain item, the state folder, or the uninstall cleanup that does both.
    The one removal allowed is the local model an install before 0.5.3 left
    (docs/specs/device-agent-no-local-model.md), which is not the state folder."""
    legacy = 'rm -rf "$BASE/ollama" "$BASE/models"'
    for name in ("preinstall", "postinstall"):
        text = (PACKAGING / "macos" / "scripts" / name).read_text()
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#") and line.strip() != legacy)
        for forbidden in ("uninstall-hooks", "uninstall.sh", "delete-generic-password", "rm "):
            assert forbidden not in code, (name, forbidden)


def test_install_hooks_on_macos_leaves_the_device_key(tmp_path):
    p = tmp_paths(tmp_path)
    p.state_dir.mkdir(parents=True)
    keep = {"local_secret": "s" * 43, "audit.jsonl": "{}\n"}
    for f, body in keep.items():
        (p.state_dir / f).write_text(body)
    rec = Recorder()
    installed.install_hooks(os_name="macos", p=p, settings=SETTINGS, run=rec,
                            mac_dirs=(tmp_path / "chrome", tmp_path / "edge"),
                            firefox_mac_dir=tmp_path / "firefox")
    assert not [c for c, _ in rec.calls if c[:1] == ["security"] and "delete-generic-password" in c]
    for f, body in keep.items():
        assert (p.state_dir / f).read_text() == body


def test_ci_installs_the_pkg_twice_and_checks_the_keychain_item():
    wf = (Path(ROOT) / ".github" / "workflows" / "device-agent-installers.yml").read_text()
    step = wf.split("Upgrade keeps the enrollment", 1)[1].split("- uses:", 1)[0]
    assert step.count("installer -pkg") == 2
    assert "add-generic-password" in step and "find-generic-password" in step
    assert "-a device -s ai.votal.device-agent" in step
