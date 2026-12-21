"""Linux VDI task 1, server: Linux enrolment, the kill switch and Linux
rollout kits. Spec: docs/specs/linux-vdi-agent.md sections 3, 4, 5 and 8."""

from __future__ import annotations

import json

import pytest

from tests.test_device_fleet_scale import _clean, _memory_redis, _serial, _tenant, _token  # noqa: F401
from tests.test_device_rollout import kit_req, root_pem  # noqa: F401
from core.dlp import devices as dv
from core.dlp import kits
from core.dlp import rollout_kit as rk


def _desktop(host="ubuntu-01", **kw):
    return {"hostname": host, "os": "linux", "os_version": "Ubuntu 24.04.1 LTS",
            "agent_version": "0.18.0", "serial_hash": _serial(host), **kw}


def test_a_linux_desktop_enrols():
    tid = _tenant()
    d = dv.enroll(_token(tid), _desktop())
    rec = dv._hget(dv._devices_key(tid), d["device_id"])
    assert rec["os"] == "linux" and rec["os_version"] == "Ubuntu 24.04.1 LTS"


def test_a_linux_pool_seat_reenrols_as_the_same_device():
    tid = _tenant()
    tok = _token(tid)
    seat = _desktop("rhel-pool-01", vdi={"pool": "rhel-pool", "persistent": False})
    a = dv.enroll(tok, seat)
    assert dv.enroll(tok, seat)["device_id"] == a["device_id"]
    assert dv.pool_members(tid, "rhel-pool") == {a["device_id"]}


def test_the_kill_switch_refuses_linux_only(monkeypatch):
    monkeypatch.setenv("SHIELD_DEVICE_LINUX", "off")
    tid = _tenant()
    tok = _token(tid)
    with pytest.raises(dv.DeviceError) as e:
        dv.enroll(tok, _desktop())
    assert e.value.status == 403 and "SHIELD_DEVICE_LINUX" in str(e.value)
    win = {**_desktop("win-01"), "os": "windows", "os_version": "10"}
    assert dv.enroll(tok, win)["device_id"]
    with pytest.raises(kits.KitAPIError) as e:
        kits.parse_body({"fleet": "sales", "mdm": "linux"})
    assert "SHIELD_DEVICE_LINUX" in str(e.value.errors)


def test_unknown_operating_systems_are_still_refused():
    tid = _tenant()
    with pytest.raises(dv.DeviceError):
        dv.enroll(_token(tid), {**_desktop(), "os": "freebsd"})


# ── kits ─────────────────────────────────────────────────────────────


def _linux_kit(root, **over):
    return kit_req(root, mdm="linux", agent_version="0.18.0", root_pem="", root_fingerprint="",
                   **over)


def test_a_linux_kit_has_managed_json_install_sh_and_readme(root_pem):
    out = rk.files(_linux_kit(root_pem))
    assert {"linux/managed.json", "linux/install.sh", "README.md", "SECURITY.txt", "kit.json"} <= set(out)
    assert not any(n.startswith(("macos/", "windows/")) for n in out)
    m = json.loads(out["linux/managed.json"])
    assert m["EnrollmentToken"].startswith("vde.") and m["Fleet"] == "sales"
    assert m["ExtensionIDs"] and m["ExtensionUpdateURL"].startswith("https://")
    assert "VdiPool" not in m and "EnrollAtBoot" not in m
    sh = out["linux/install.sh"].decode()
    deb, rpm = rk.linux_packages("0.18.0")
    assert deb in sh and rpm in sh and "SHA256SUMS" in sh and "install -m 0600" in sh
    assert "{{" not in sh
    readme = out["README.md"].decode()
    assert "Linux desktops and VDI images" in readme and "sudo ./install.sh" in readme
    sec = out["SECURITY.txt"].decode()
    assert "linux/managed.json" in sec
    # The token is only in the token files.
    for name, data in out.items():
        if name not in rk.TOKEN_FILES:
            assert m["EnrollmentToken"].encode() not in data, name


def test_a_linux_pool_kit_sets_the_pool_and_enroll_at_boot(root_pem):
    out = rk.files(_linux_kit(root_pem, vdi_pool="rhel-pool"))
    m = json.loads(out["linux/managed.json"])
    assert (m["VdiPool"], m["EnrollAtBoot"]) == ("rhel-pool", True) and "VdiPersistent" not in m
    assert "pool `rhel-pool`" in out["README.md"].decode()
    m2 = json.loads(rk.files(_linux_kit(root_pem, vdi_pool="p", vdi_persistent=True))["linux/managed.json"])
    assert m2["VdiPersistent"] is True


def test_install_sh_is_executable_in_the_zip(root_pem):
    import io
    import zipfile
    z = zipfile.ZipFile(io.BytesIO(rk.build(_linux_kit(root_pem))))
    assert (z.getinfo("votal-rollout-kit-sales-linux/linux/install.sh").external_attr >> 16) & 0o111


def test_linux_kits_need_agent_0_18(root_pem):
    with pytest.raises(rk.KitError) as e:
        rk.validate(kit_req(root_pem, mdm="linux", agent_version="0.17.0"))
    assert "0.18.0" in str(e.value)


def test_the_kit_request_takes_linux():
    body = kits.parse_body({"fleet": "sales", "mdm": "linux"})
    assert body["platforms"] == ("linux",)
    with pytest.raises(kits.KitAPIError):
        kits.parse_body({"fleet": "sales", "mdm": "linux", "platforms": ["beos"]})


def test_the_portal_offers_linux_kits():
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "static" / "tenant.html").read_text()
    assert '<option value="linux">' in html and "mdm === 'linux' ? ['linux']" in html


def test_a_linux_kit_mints_its_token(monkeypatch):
    """The kit's token is minted with mdm=linux: kit tokens list their MDMs."""
    tid = _tenant()
    token, rec = dv.create_enrollment_token(tid, "sales", uses=5, kind="kit",
                                            kit_id="kit_" + "a" * 16, mdm="linux")
    assert rec["mdm"] == "linux"
    assert dv.enroll(token, _desktop())["device_id"]
