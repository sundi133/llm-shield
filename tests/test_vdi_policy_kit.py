"""VDI task 3: the vdi policy block, the session-scaled Shield cap, pooled
image enrolment (VDIPOOL, VDIPERSISTENT, ENROLLATBOOT) and the kit.
Spec: docs/specs/vdi-multi-session.md sections 3, 4, 6, 7 and 8."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from tests.test_device_agent import LAPTOP, SK, pub, shield, shield_app  # noqa: F401
from tests.test_device_agent_exceptions import scripted  # noqa: F401  (fixture)
from tests.test_device_packaging import PACKAGING, SETTINGS, tmp_paths
from tests.test_device_rollout import kit_req, root_pem  # noqa: F401
from tests.test_vdi_sessions import PROXY_PORT, _resolver, _vdi_agent
from core.dlp import device_policy as dp
from core.dlp import rollout_kit as rk
from votal_device_agent import model as model_mod
from votal_device_agent import vdi
from votal_device_agent.platform import managed


# ── the policy block (server) ────────────────────────────────────────


def test_the_default_vdi_block_is_not_stored():
    base = dp.default_policy()
    assert "vdi" not in dp.validate_policy({**base, "vdi": dict(dp.DEFAULT_VDI)})
    assert "vdi" not in dp.validate_policy({**base, "vdi": {}})
    assert dp.policy_hash(dp.validate_policy(base)) == dp.policy_hash(
        dp.validate_policy({**base, "vdi": {"mode": "auto"}}))


def test_a_custom_vdi_block_is_stored_whole():
    p = dp.validate_policy({**dp.default_policy(), "vdi": {"mode": "off"}})
    assert p["vdi"] == {**dp.DEFAULT_VDI, "mode": "off"}


@pytest.mark.parametrize("vdi, msg", [
    ("on", "vdi: an object"),
    ({"mode": "always"}, "vdi.mode"),
    ({"shield_per_minute_per_session": 0}, "vdi.shield_per_minute_per_session"),
    ({"shield_per_minute_max": 20000}, "vdi.shield_per_minute_max"),
    ({"shield_per_minute_per_session": 300, "shield_per_minute_max": 100}, "at least"),
    ({"sessions": 3}, "vdi.sessions: unknown field"),
])
def test_bad_vdi_blocks_are_refused(vdi, msg):
    with pytest.raises(dp.PolicyError) as e:
        dp.validate_policy({**dp.default_policy(), "vdi": vdi})
    assert msg in str(e.value)


# ── the cap ──────────────────────────────────────────────────────────


def test_the_model_honours_its_cap():
    def http(method, url, headers, body, timeout):
        return 200, json.dumps({"action": "pass", "guardrail_results": []}).encode()
    cap = [3]
    m = model_mod.ShieldModel("https://shield.test", key=lambda: "k", http=http,
                              clock=lambda: 1000.0, per_minute=lambda: cap[0])
    for i in range(3):
        m.judge(f"t{i}", destination="chatgpt.com", capture="hash", timeout_s=1, use_cache=False)
    with pytest.raises(model_mod.ModelUnavailable) as e:
        m.judge("t9", destination="chatgpt.com", capture="hash", timeout_s=1, use_cache=False)
    assert e.value.state == "shield_skipped_rate" and "over 3" in str(e.value)
    cap[0] = 4
    m.judge("t10", destination="chatgpt.com", capture="hash", timeout_s=1, use_cache=False)


def test_the_cap_scales_with_sessions_and_is_bounded(tmp_path, shield, scripted):
    n = [3]
    agent = _vdi_agent(tmp_path, shield, _resolver(sessions=lambda: n[0]))
    assert agent.shield_per_minute() == 180                     # 60 x 3
    agent.engine.policy = {**agent.engine.policy,
                           "vdi": {"mode": "auto", "shield_per_minute_per_session": 60,
                                   "shield_per_minute_max": 100}}
    assert agent.shield_per_minute() == 100                     # bounded
    assert agent.shield.per_minute() == 100                     # what the model asks


def test_auto_mode_on_one_session_keeps_the_laptop_cap(tmp_path, shield, scripted):
    agent = _vdi_agent(tmp_path, shield, _resolver(sessions=lambda: 1))
    assert not agent.vdi_active and agent.shield_per_minute() == model_mod.SHIELD_PER_MINUTE


# ── enrolment from a pooled image ────────────────────────────────────


def _cfg(tmp_path, **kw):
    return SimpleNamespace(state_dir=str(tmp_path), vdi_pool=kw.get("pool", "avd-pool"),
                           vdi_persistent=kw.get("persistent", False),
                           enroll_at_boot=kw.get("at_boot", True))


def test_enroll_at_boot_never_enrols_the_image_and_enrols_each_clone(tmp_path):
    cfg = _cfg(tmp_path)
    assert vdi.deferred(cfg, "GOLD-IMG") is True                # first boot: the image
    assert vdi.deferred(cfg, "gold-img") is True                # still the image
    assert vdi.deferred(cfg, "avd-pool-07") is False            # a clone
    assert vdi.deferred(_cfg(tmp_path / "b", at_boot=False), "gold-img") is False


def test_a_key_baked_into_the_image_is_dropped_on_each_clone(tmp_path):
    cfg = _cfg(tmp_path)
    assert vdi.baked_key(cfg, has_creds=True, host="avd-pool-01")      # no seat file
    vdi.note_seat(cfg, "avd-pool-01")
    assert not vdi.baked_key(cfg, has_creds=True, host="AVD-POOL-01")
    assert vdi.baked_key(cfg, has_creds=True, host="avd-pool-02")      # cloned state
    assert not vdi.baked_key(cfg, has_creds=False, host="avd-pool-02")
    persistent = _cfg(tmp_path / "p", persistent=True)
    assert not vdi.baked_key(persistent, has_creds=True, host="x")     # serial rule applies there
    assert not vdi.baked_key(_cfg(tmp_path / "l", pool=""), has_creds=True, host="x")


def test_the_service_checks_both_before_enrolling():
    import inspect
    from votal_device_agent import installed
    src = inspect.getsource(installed.run_installed)
    assert src.index("vdi.baked_key") < src.index("vdi.deferred") < src.index("enroll_if_needed")


def test_a_pooled_agent_enrols_as_a_seat(tmp_path, shield, scripted):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / "agent"), vdi_pool="avd-pool")
    agent = Agent(cfg, http=shield.http, sessions=_resolver(sessions=lambda: 1))
    agent.enroll_if_needed(token, {**LAPTOP, "hostname": "avd-pool-01"})
    page = shield.get("/v1/tenant/me/devices", params={"limit": "50", "pool": "avd-pool"}).json()
    assert [(r["hostname"], r["pool"], r["persistent"]) for r in page["devices"]] == [
        ("avd-pool-01", "avd-pool", False)]
    assert json.loads((tmp_path / "agent" / vdi.SEAT_FILE).read_text())["hostname"] == vdi.hostname()


def test_agent_config_reads_the_vdi_settings(tmp_path):
    from votal_device_agent import sync as vsync
    base = {"shield_url": "https://s", "tenant_id": "t", "fleet": "f",
            "pinned_public_key": "a" * 64, "state_dir": str(tmp_path)}
    p = tmp_path / "agent.json"
    p.write_text(json.dumps({**base, "vdi_pool": "avd-pool", "enroll_at_boot": True}))
    cfg = vsync.AgentConfig.load(p)
    assert (cfg.vdi_pool, cfg.vdi_persistent, cfg.enroll_at_boot) == ("avd-pool", False, True)
    p.write_text(json.dumps({**base, "vdi_pool": "Bad Pool"}))
    with pytest.raises(ValueError):
        vsync.AgentConfig.load(p)


# ── MSI properties and managed settings ──────────────────────────────


def test_managed_settings_map_to_agent_json(tmp_path):
    p = tmp_paths(tmp_path)
    out = managed.agent_json({**SETTINGS, "VdiPool": "avd-pool", "EnrollAtBoot": "1"}, p, "windows")
    assert (out["vdi_pool"], out["vdi_persistent"], out["enroll_at_boot"]) == ("avd-pool", False, True)
    out = managed.agent_json({**SETTINGS, "VdiPool": "avd-pool", "VdiPersistent": "1"}, p, "windows")
    assert out["vdi_persistent"] is True and "enroll_at_boot" not in out
    plain = managed.agent_json(dict(SETTINGS), p, "windows")
    assert not {"vdi_pool", "vdi_persistent", "enroll_at_boot"} & set(plain)


@pytest.mark.parametrize("bad, key", [({"VdiPool": "Avd Pool"}, "VdiPool"),
                                      ({"VdiPersistent": "maybe"}, "VdiPersistent"),
                                      ({"EnrollAtBoot": "sometimes"}, "EnrollAtBoot")])
def test_bad_managed_vdi_settings_are_refused(bad, key):
    with pytest.raises(managed.ManagedError) as e:
        managed.validate({**SETTINGS, **bad})
    assert key in str(e.value)


def test_the_msi_properties_map_to_the_policy_keys():
    ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
    root = ET.parse(PACKAGING / "windows" / "votal-device-agent.wxs").getroot()
    props = {p.get("Id"): p for p in root.findall(".//w:Property", ns)}
    values = {v.get("Name"): v.get("Value") for v in root.findall(".//w:RegistryValue", ns)}
    for prop, key in (("VDIPOOL", "VdiPool"), ("VDIPERSISTENT", "VdiPersistent"),
                      ("ENROLLATBOOT", "EnrollAtBoot")):
        assert props[prop].get("Secure") == "yes" and props[prop].get("Value") is None
        assert values[key] == f"[{prop}]" and key in managed.KEYS


# ── the kit ──────────────────────────────────────────────────────────


def _install_command(root, **over):
    req = kit_req(root, mdm="rmm", agent_version="0.17.0", **over)
    return rk.files(req)["windows/install-command.txt"].decode()


def test_the_kit_bakes_the_pool_into_the_install_command(root_pem):
    text = _install_command(root_pem, vdi_pool="avd-pool")
    assert text.count(" VDIPOOL=avd-pool ENROLLATBOOT=1") == 2 and "VDIPERSISTENT" not in text
    assert "VDIPERSISTENT=1" in _install_command(root_pem, vdi_pool="avd-pool", vdi_persistent=True)
    assert "VDIPOOL" not in _install_command(root_pem)
    assert rk.manifest(kit_req(root_pem, mdm="rmm", agent_version="0.17.0",
                               vdi_pool="avd-pool"))["vdi_pool"] == "avd-pool"
    assert "vdi_pool" not in rk.manifest(kit_req(root_pem, mdm="rmm", agent_version="0.17.0"))


@pytest.mark.parametrize("over, msg", [
    ({"mdm": "rmm", "agent_version": "0.16.3", "vdi_pool": "avd-pool"}, "0.17.0"),
    ({"mdm": "jamf", "agent_version": "0.17.0", "vdi_pool": "avd-pool"}, "Windows"),
    ({"mdm": "rmm", "agent_version": "0.17.0", "vdi_pool": "Avd Pool"}, "vdi_pool"),
])
def test_kits_refuse_a_pool_they_cannot_honour(root_pem, over, msg):
    with pytest.raises(rk.KitError) as e:
        rk.validate(kit_req(root_pem, **over))
    assert msg in str(e.value)


def test_the_kit_request_validates_the_pool():
    from core.dlp import kits
    with pytest.raises(kits.KitAPIError) as e:
        kits.parse_body({"fleet": "sales", "mdm": "rmm", "vdi_pool": "Avd Pool"})
    assert "vdi_pool" in str(e.value.errors)
    assert kits.parse_body({"fleet": "sales", "mdm": "rmm", "vdi_pool": "avd-pool"})["vdi_pool"] == "avd-pool"


def test_the_portal_kit_form_sends_the_pool():
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "static" / "tenant.html").read_text()
    assert 'id="dk-vdi-pool"' in html and "body.vdi_pool = vdiPool" in html
