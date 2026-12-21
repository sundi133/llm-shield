"""VDI task 1, server: pool enrolment, the pool index and filter, the kill
switch. Spec: docs/specs/vdi-multi-session.md sections 3, 4, 5 and 8."""

import time

import pytest

from core.dlp import device_index as dix
from core.dlp import devices as dv
from tests.test_device_fleet_scale import _clean, _laptop, _memory_redis, _serial, _tenant, _token  # noqa: F401


def _seat(host: str, serial: str = "VMWARE-56 4d 00 00", pool: str = "avd-pool", persistent=False):
    b = {**_laptop(serial, host), "os": "windows", "os_version": "10.0.22631"}
    b["vdi"] = {"pool": pool, "persistent": persistent}
    return b


def test_a_reset_seat_reenrols_as_the_same_device():
    tid = _tenant()
    tok = _token(tid)
    first = dv.enroll(tok, _seat("avd-pool-01"))
    # The VM resets at logoff, loses its key, and enrols again at next boot.
    again = dv.enroll(tok, _seat("avd-pool-01"))
    assert again["device_id"] == first["device_id"] and again["api_key"] != first["api_key"]
    assert len(dv.list_devices(tid)["devices"]) == 1
    rec = dv._hget(dv._devices_key(tid), first["device_id"])
    assert rec["pool"] == "avd-pool" and rec["persistent"] is False and rec["reenrolled"] == 1
    assert rec["serial_hash"] == ""                       # never indexed by serial


def test_five_reboot_cycles_leave_one_row_per_seat():
    tid = _tenant()
    tok = _token(tid)
    for _ in range(5):
        for host in ("avd-pool-01", "avd-pool-02"):
            dv.enroll(tok, _seat(host))
    assert sorted(r["hostname"] for r in dv.list_devices(tid)["devices"]) == ["avd-pool-01", "avd-pool-02"]


def test_clones_with_one_serial_are_separate_seats():
    tid = _tenant()
    tok = _token(tid)
    a = dv.enroll(tok, _seat("avd-pool-01"))
    b = dv.enroll(tok, _seat("avd-pool-02"))           # same hypervisor serial
    assert a["device_id"] != b["device_id"]


def test_the_key_includes_the_pool():
    tid = _tenant()
    tok = _token(tid)
    a = dv.enroll(tok, _seat("seat-01", pool="pool-a"))
    b = dv.enroll(tok, _seat("seat-01", pool="pool-b"))
    assert a["device_id"] != b["device_id"]


def test_a_pool_member_cannot_take_over_a_laptop():
    tid = _tenant()
    tok = _token(tid)
    laptop = dv.enroll(tok, {**_laptop("C02XYZ", "ana-pc"), "os": "windows", "os_version": "10"})
    dv._hset(dv._seen_key(tid), laptop["device_id"], {"at": int(time.time())})
    seat = dv.enroll(tok, _seat("ana-pc", serial="C02XYZ"))   # same hostname and serial
    assert seat["device_id"] != laptop["device_id"]
    assert dv._hget(dv._devices_key(tid), laptop["device_id"])["key_hash"]     # untouched


def test_laptops_keep_the_24_hour_rule():
    tid = _tenant()
    tok = _token(tid)
    d = dv.enroll(tok, _laptop("SER1"))
    dv._hset(dv._seen_key(tid), d["device_id"], {"at": int(time.time())})
    with pytest.raises(dv.DeviceError) as e:
        dv.enroll(tok, _laptop("SER1"))
    assert e.value.status == 409 and "still reporting" in str(e.value)


def test_a_persistent_pool_member_keeps_the_serial_rule():
    tid = _tenant()
    tok = _token(tid)
    d = dv.enroll(tok, _seat("vdi-ana", serial="S-PERSIST", persistent=True))
    dv._hset(dv._seen_key(tid), d["device_id"], {"at": int(time.time())})
    with pytest.raises(dv.DeviceError):
        dv.enroll(tok, _seat("vdi-ana", serial="S-PERSIST", persistent=True))
    assert dv._hget(dv._devices_key(tid), d["device_id"])["pool"] == "avd-pool"


def test_the_kill_switch_treats_a_pool_member_like_a_laptop(monkeypatch):
    monkeypatch.setenv("SHIELD_DEVICE_VDI_ENROLL", "off")
    tid = _tenant()
    tok = _token(tid)
    d = dv.enroll(tok, _seat("avd-pool-01"))
    dv._hset(dv._seen_key(tid), d["device_id"], {"at": int(time.time())})
    with pytest.raises(dv.DeviceError) as e:
        dv.enroll(tok, _seat("avd-pool-01"))
    assert e.value.status == 409
    assert "pool" not in dv._hget(dv._devices_key(tid), d["device_id"])


@pytest.mark.parametrize("vdi, msg", [
    ("avd", "vdi.pool"), ({"pool": "Bad Pool!"}, "vdi.pool"), ({"pool": "p", "persistent": "no"}, "vdi.persistent"),
])
def test_bad_vdi_objects_are_refused_before_a_use_is_taken(vdi, msg):
    tid = _tenant()
    tok = _token(tid)
    with pytest.raises(dv.DeviceError) as e:
        dv.enroll(tok, {**_laptop("S"), "vdi": vdi})
    assert msg in str(e.value)


def test_the_pool_index_filter_and_summary():
    tid = _tenant()
    tok = _token(tid)
    seats = [dv.enroll(tok, _seat(f"avd-pool-{i:02d}"))["device_id"] for i in range(3)]
    dv.enroll(tok, _seat("cx-01", pool="citrix"))
    dv.enroll(tok, _laptop("L1", "ana-mbp"))
    dv._hset(dv._seen_key(tid), seats[0], {"at": int(time.time())})
    assert dv.pool_members(tid, "avd-pool") == set(seats)
    page = dix.page(tid, **dix.parse_page_params({"limit": "2", "pool": "avd-pool"}))
    assert [r["hostname"] for r in page["devices"]] == ["avd-pool-00", "avd-pool-01"]
    nxt = dix.page(tid, **dix.parse_page_params({"limit": "2", "pool": "avd-pool",
                                                 "cursor": page["next_cursor"]}))
    assert [r["hostname"] for r in nxt["devices"]] == ["avd-pool-02"] and nxt["next_cursor"] is None
    pools = {p["pool"]: p for p in dv.pools_summary(tid)}
    assert pools["avd-pool"]["devices"] == 3 and pools["citrix"]["devices"] == 1
    with pytest.raises(dv.DeviceError):
        dix.parse_page_params({"limit": "5", "pool": "Bad Pool"})


def test_revoke_leaves_the_pool_and_a_reenrol_is_new():
    tid = _tenant()
    tok = _token(tid)
    d = dv.enroll(tok, _seat("avd-pool-01"))
    dv.revoke(tid, d["device_id"])
    assert dv.pool_members(tid, "avd-pool") == set()
    assert dv.enroll(tok, _seat("avd-pool-01"))["device_id"] != d["device_id"]


def test_a_rebuild_restores_pool_sets_from_the_records():
    tid = _tenant()
    tok = _token(tid)
    d = dv.enroll(tok, _seat("avd-pool-01"))
    dv._mem_sets.pop(dv._pool_key(tid, "avd-pool"), None)       # lost
    dix.rebuild(tid)
    assert dv.pool_members(tid, "avd-pool") == {d["device_id"]}


def test_tenants_without_vdi_are_unchanged():
    tid = _tenant()
    tok = _token(tid)
    d = dv.enroll(tok, _laptop("S9"))
    rec = dv._hget(dv._devices_key(tid), d["device_id"])
    assert "pool" not in rec and rec["serial_hash"] == _serial("S9")
    assert dv.pools_summary(tid) == []


# ── routes and portal ─────────────────────────────────────────────────


def test_the_pools_route_and_pool_filter_are_mounted():
    import inspect
    import api.routes_devices as rd
    assert "pool" in rd._PAGE_PARAMS
    paths = {r.path for r in rd.tenant_router.routes}
    assert any(p.endswith("/pools") for p in paths)
    assert "pools_summary" in inspect.getsource(rd.list_device_pools)


def test_the_portal_shows_pools_escaped():
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "static" / "tenant.html").read_text()
    assert "ddPools = d.pools || [];" in html
    assert "if (ddView.pool) p.set('pool', ddView.pool);" in html
    assert "pool ${xfEsc(r.pool)}" in html and "Pool: ${p.pool} (${Number(p.live)} live)" in html


def test_a_reset_seat_does_not_spend_a_token_use():
    tid = _tenant()
    tok = dv.create_enrollment_token(tid, "sales", uses=1)[0]
    first = dv.enroll(tok, _seat("avd-pool-01"))
    for _ in range(5):                                   # five resets, one use
        assert dv.enroll(tok, _seat("avd-pool-01"))["device_id"] == first["device_id"]
    with pytest.raises(dv.DeviceError) as e:             # a new seat needs a new use
        dv.enroll(tok, _seat("avd-pool-02"))
    assert "no uses left" in str(e.value)
