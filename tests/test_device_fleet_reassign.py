"""Move a device to another fleet from the portal, server side
(docs/specs/device-fleet-reassign.md, task 1)."""
from __future__ import annotations

import hashlib

import pytest

from tests.test_device_agent import SK, pub, shield, shield_app  # noqa: F401  (fixtures)

DEV = "/v1/tenant/me/devices"
NEW = "0.10.0"
OLD = "0.8.2"


def _laptop(n=1, version=NEW):
    return {"hostname": f"lap-{n}", "os": "windows", "os_version": "11", "agent_version": version,
            "serial_hash": hashlib.sha256(f"serial-{n}".encode()).hexdigest()}


def _token(shield, fleet="sales", uses=50):
    r = shield.post(f"{DEV}/enrollment-tokens", json={"fleet": fleet, "uses": uses})
    assert r.status_code == 200, r.text
    return r.json()["enrollment_token"]


def _enroll(shield, token, laptop, **extra):
    import json
    status, _h, body = shield.http("POST", "https://s/v1/devices/enroll",
                                   {"X-Enrollment-Token": token, "Content-Type": "application/json"},
                                   json.dumps({**laptop, **extra}).encode())
    return status, json.loads(body or b"{}")


def _beat(shield, key, **body):
    import json
    return shield.http("POST", "https://s/v1/devices/heartbeat",
                       {"X-API-Key": key, "Content-Type": "application/json"},
                       json.dumps({"state": "ok", **body}).encode())


def _bundle(shield, key, fleet):
    return shield.http("GET", f"https://s/v1/edge/dlp-bundle?fleet={fleet}", {"X-API-Key": key}, None)[0]


def _assignment(shield, key):
    import json
    status, _h, body = shield.http("GET", "https://s/v1/devices/fleet-assignment",
                                   {"X-API-Key": key}, None)
    return status, json.loads(body or b"{}")


@pytest.fixture
def laptop(shield):
    status, out = _enroll(shield, _token(shield), _laptop())
    assert status == 200, out
    _beat(shield, out["api_key"], agent_version=NEW, fleet="sales")
    return out


def _row(shield, device_id):
    return next(d for d in shield.get(DEV).json()["devices"] if d["device_id"] == device_id)


def test_a_move_switches_the_bundle_and_is_audited(shield, laptop, monkeypatch):
    import api.routes_devices as rd
    audit = []
    monkeypatch.setattr(rd, "log_admin_action", lambda **kw: audit.append(kw))
    key, did = laptop["api_key"], laptop["device_id"]
    assert _bundle(shield, key, "sales") == 200
    r = shield.patch(f"{DEV}/{did}", json={"fleet": "finance"})
    assert r.status_code == 200, r.text
    assert r.json() == {"tenant_id": shield.tenant_id, "device_id": did, "fleet": "finance",
                        "previous_fleet": "sales", "changed": True, "fleet_state": "moving"}
    assert _bundle(shield, key, "sales") == 403 and _bundle(shield, key, "finance") == 200
    row = _row(shield, did)
    assert row["fleet"] == "finance" and row["previous_fleet"] == "sales"
    assert row["enrolled_fleet"] == "sales" and row["fleet_state"] == "moving"
    # The laptop reports the new fleet: the move is applied.
    status, headers, _b = _beat(shield, key, agent_version=NEW, fleet="finance")
    assert status == 204 and headers.get("x-votal-fleet") == "finance"
    assert _row(shield, did)["fleet_state"] == "applied"
    moves = [a for a in audit if a["action"] == "tenant_move_device"]
    assert len(moves) == 1 and moves[0]["tenant_id"] == shield.tenant_id
    assert moves[0]["metadata"] == {"device_id": did, "hostname": "lap-1", "from": "sales", "to": "finance"}


def test_moving_to_the_same_fleet_writes_nothing(shield, laptop):
    r = shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "sales"})
    assert r.status_code == 200 and r.json()["changed"] is False
    assert "fleet_assigned_at" not in _row(shield, laptop["device_id"])


@pytest.mark.parametrize("body, status", [
    ({"fleet": "Bad Fleet"}, 400), ({"fleet": None}, 400), ({"fleet": "a", "x": 1}, 400)])
def test_bad_requests(shield, laptop, body, status):
    assert shield.patch(f"{DEV}/{laptop['device_id']}", json=body).status_code == status
    assert shield.patch(f"{DEV}/dev_{'0' * 16}", json={"fleet": "x"}).status_code == 404


def test_an_old_agent_cannot_be_moved(shield):
    _s, old = _enroll(shield, _token(shield), _laptop(2, version=OLD))
    _beat(shield, old["api_key"], agent_version=OLD)
    r = shield.patch(f"{DEV}/{old['device_id']}", json={"fleet": "finance"})
    assert r.status_code == 409 and "agent_too_old" in r.text and NEW in r.text
    assert _row(shield, old["device_id"])["fleet"] == "sales"
    # A version nobody reported (an enroll without one, no heartbeat yet) is not enough.
    from core.dlp import devices as dv
    _s, quiet = _enroll(shield, _token(shield), _laptop(3))
    rec = dv._hget(dv._devices_key(shield.tenant_id), quiet["device_id"])
    rec.pop("agent_version", None)
    dv._hset(dv._devices_key(shield.tenant_id), quiet["device_id"], rec)
    r = shield.patch(f"{DEV}/{quiet['device_id']}", json={"fleet": "finance"})
    assert r.status_code == 409 and "agent_too_old" in r.text


def test_a_just_enrolled_new_agent_can_be_moved_before_its_first_heartbeat(shield):
    _s, fresh = _enroll(shield, _token(shield), _laptop(4))
    assert shield.patch(f"{DEV}/{fresh['device_id']}", json={"fleet": "finance"}).status_code == 200


def test_bulk_move_moves_the_rest_and_lists_the_skipped(shield, laptop):
    _s, old = _enroll(shield, _token(shield), _laptop(2, version=OLD))
    _beat(shield, old["api_key"], agent_version=OLD)
    ghost = f"dev_{'0' * 16}"
    r = shield.post(f"{DEV}/move", json={"device_ids": [laptop["device_id"], old["device_id"], ghost,
                                                        laptop["device_id"]], "fleet": "finance"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert [m["device_id"] for m in body["moved"]] == [laptop["device_id"]]
    why = {s["device_id"]: s["why"] for s in body["skipped"]}
    assert why[old["device_id"]] == "agent_too_old" and "not found" in why[ghost]
    assert shield.post(f"{DEV}/move", json={"device_ids": [], "fleet": "x"}).status_code == 400
    assert shield.post(f"{DEV}/move", json={"device_ids": ["a"] * 501, "fleet": "x"}).status_code == 400


def test_the_serial_index_follows_the_move(shield, laptop):
    from core.dlp import device_index
    from core.dlp import devices as dv
    shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"})
    serial = _laptop()["serial_hash"]
    assert device_index.lookup(shield.tenant_id, "finance", serial) == laptop["device_id"]
    assert device_index.lookup(shield.tenant_id, "sales", serial) is None
    # The live laptop is still protected in its new fleet.
    status, out = _enroll(shield, _token(shield, "finance"), _laptop())
    assert status == 409 and "fleet 'finance'" in out["detail"], out
    # A full rebuild agrees with the incremental update.
    device_index.force_rebuild(shield.tenant_id)
    assert device_index.lookup(shield.tenant_id, "finance", serial) == laptop["device_id"]
    assert dv._hget(dv._devices_key(shield.tenant_id), laptop["device_id"])["fleet"] == "finance"


def test_a_reinstall_with_the_old_kit_keeps_the_move(shield, laptop, monkeypatch):
    from core.dlp import devices as dv
    shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"})
    shield.delete(f"{DEV}/{laptop['device_id']}")                 # IT revokes, then reinstalls
    token = _token(shield, "sales", uses=5)
    status, out = _enroll(shield, token, _laptop(), expected_fleet="sales")
    assert status == 200, out
    assert out["fleet"] == "finance" and out["assignment"]["policy"] == {
        "kind": "fleet_assignment", "device_id": out["device_id"], "fleet": "finance",
        "from_fleet": "sales"}
    from shield_mavlink.bundle import verify_bundle
    verify_bundle(out["assignment"], public_key_hex=pub(SK), expect_tenant=shield.tenant_id,
                  expect_fleet="finance")
    rec = dv._hget(dv._devices_key(shield.tenant_id), out["device_id"])
    assert rec["fleet"] == "finance" and rec["enrolled_fleet"] == "sales"


def test_an_old_agent_reinstall_is_refused_before_a_use_is_taken(shield, laptop):
    shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"})
    shield.delete(f"{DEV}/{laptop['device_id']}")
    token = _token(shield, "sales", uses=1)
    status, out = _enroll(shield, token, _laptop(version=OLD))
    assert status == 409 and "moved to fleet 'finance'" in out["detail"]
    assert shield.get(DEV).json()["devices"] == []                        # no ghost
    assert _enroll(shield, token, _laptop(version=NEW))[0] == 200         # the one use is left


def test_the_signed_assignment_names_only_the_caller(shield, laptop):
    from shield_mavlink.bundle import verify_bundle
    shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"})
    status, a = _assignment(shield, laptop["api_key"])
    assert status == 200
    policy = verify_bundle(a, public_key_hex=pub(SK), expect_tenant=shield.tenant_id,
                           expect_fleet="finance")
    assert policy["device_id"] == laptop["device_id"] and policy["from_fleet"] == "sales"
    assert a["header"]["expires_at"] - a["header"]["issued_at"] == 600
    first = a["header"]["bundle_version"]
    assert _assignment(shield, laptop["api_key"])[1]["header"]["bundle_version"] == first
    shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "eng"})
    assert _assignment(shield, laptop["api_key"])[1]["header"]["bundle_version"] > first
    assert shield.get("/v1/devices/fleet-assignment").status_code in (401, 403)   # tenant key


def test_a_move_waits_for_the_device_lock(shield, laptop):
    from core.dlp import devices as dv
    token = dv._lock(shield.tenant_id, laptop["device_id"])
    r = shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"})
    assert r.status_code == 409 and "busy" in r.text
    dv._unlock(shield.tenant_id, laptop["device_id"], token)
    assert shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"}).status_code == 200
    dv.note_ca(shield.tenant_id, laptop["device_id"], 1900000000)    # a CA renewal after the move
    rec = dv._hget(dv._devices_key(shield.tenant_id), laptop["device_id"])
    assert rec["fleet"] == "finance" and rec["ca_not_after"] == 1900000000


def test_no_signing_key_no_move(shield, laptop, monkeypatch):
    from core.runtime_policy import bundle as rt_bundle
    monkeypatch.delenv("SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY")
    rt_bundle.reset_signer_cache_for_tests()
    assert shield.patch(f"{DEV}/{laptop['device_id']}", json={"fleet": "finance"}).status_code == 503


def test_version_gate():
    from core.dlp import devices as dv
    assert dv.can_follow_moves("0.10.0") and dv.can_follow_moves("1.0.0") and dv.can_follow_moves("0.10.3-rc1")
    for v in ("0.9.9", "0.8.2", "", None, "dev", "0.10"):
        assert not dv.can_follow_moves(v), v
