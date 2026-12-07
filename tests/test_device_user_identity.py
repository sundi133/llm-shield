"""Who is signed in at each laptop, server side (docs/specs/device-user-identity.md,
task 2): the heartbeat's users, the device_users store, the search index."""
from __future__ import annotations

import hashlib
import json

import pytest

from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)

DEV = "/v1/tenant/me/devices"
SID_A = "S-1-5-21-1004336348-1177238915-682003330-1104"
SID_B = "S-1-5-21-1004336348-1177238915-682003330-1201"
JDOE = {"key": f"sid:{SID_A}", "name": "NDML\\jdoe", "upn": "jdoe@ndml.in", "since": 1796000000}
ASMITH = {"key": f"sid:{SID_B}", "name": "NDML\\asmith"}


def _on(shield, on=True):
    pol = shield.get("/v1/tenant/me/dlp-policy").json()["policy"]
    pol["privacy"] = {**pol.get("privacy", {}), "capture_user": on}
    r = shield.put("/v1/tenant/me/dlp-policy", json=pol)
    assert r.status_code == 200, r.text


def _enroll(shield, n=1):
    tok = shield.post(f"{DEV}/enrollment-tokens", json={"fleet": "sales"}).json()["enrollment_token"]
    body = {"hostname": f"lap-{n}", "os": "windows", "os_version": "11", "agent_version": "0.11.0",
            "serial_hash": hashlib.sha256(f"s{n}".encode()).hexdigest()}
    status, _h, raw = shield.http("POST", "https://s/v1/devices/enroll",
                                  {"X-Enrollment-Token": tok, "Content-Type": "application/json"},
                                  json.dumps(body).encode())
    assert status == 200, raw
    return json.loads(raw)


def _beat(shield, dev, users=None, **extra):
    body = {"state": "ok", **extra}
    if users is not None:
        body["users"] = users
    status, _h, _b = shield.http("POST", "https://s/v1/devices/heartbeat",
                                 {"X-API-Key": dev["api_key"], "Content-Type": "application/json"},
                                 json.dumps(body).encode())
    return status


def _row(shield, dev):
    return next(d for d in shield.get(DEV).json()["devices"] if d["device_id"] == dev["device_id"])


@pytest.fixture
def lap(shield):
    _on(shield)
    return _enroll(shield)


def _clock(monkeypatch, t):
    import core.dlp.devices as dv
    monkeypatch.setattr(dv.time, "time", lambda: t)


# ── the heartbeat ────────────────────────────────────────────────────


def test_the_console_user_recent_users_and_sessions_are_listed(shield, lap):
    sess = [{**ASMITH, "type": "remote", "state": "disconnected"}]
    assert _beat(shield, lap, {"console": JDOE, "sessions": sess}) == 204
    row = _row(shield, lap)
    assert row["user"] == JDOE
    assert [(u["key"], u["name"], u["upn"]) for u in row["recent_users"]] == \
        [(JDOE["key"], "NDML\\jdoe", "jdoe@ndml.in")]
    assert "w" not in row["recent_users"][0]                     # internal, never shown
    assert row["sessions"] == sess


def test_rows_of_laptops_that_never_sent_users_are_unchanged(shield, lap):
    _beat(shield, lap)
    assert not {"user", "recent_users", "sessions"} & set(_row(shield, lap))


def test_nothing_is_recorded_with_the_switch_off(shield):
    _on(shield, False)
    dev = _enroll(shield)
    assert _beat(shield, dev, {"console": JDOE, "sessions": []}) == 204
    assert "user" not in _row(shield, dev)
    from core.dlp import devices as dv
    assert dv.users_for(shield.tenant_id, [(dev["device_id"], JDOE["key"])]) == {}


@pytest.mark.parametrize("users", [
    "jdoe", [], 5,
    {"console": {"key": "jdoe", "name": "x"}},                    # not a key
    {"console": {"key": f"sid:{SID_A}", "name": ""}},             # no name
    {"console": {"key": f"sid:{SID_A}|dev_x", "name": "x"}},
    {"console": JDOE, "sessions": [{**ASMITH, "type": "telnet", "state": "active"}] * 50},
    {"console": {**JDOE, "upn": "not an email", "name": "N\x00DML\\jdoe" + "x" * 500}},
])
# The last case keeps the user, without the junk UPN; the one before keeps JDOE.
def test_bad_users_are_dropped_never_a_refused_heartbeat(shield, lap, users):
    assert _beat(shield, lap, users) == 204
    row = _row(shield, lap)
    if row.get("user"):
        assert row["user"]["name"].isprintable() and len(row["user"]["name"]) <= 128
        assert row["user"].get("upn") in (None, "jdoe@ndml.in")
        if "x" * 100 in row["user"]["name"]:
            assert "upn" not in row["user"]                       # the junk UPN was dropped
    assert row.get("sessions", []) == []


def test_no_one_signed_in_keeps_the_recent_users(shield, lap):
    _beat(shield, lap, {"console": JDOE, "sessions": []})
    _beat(shield, lap, {"console": None, "sessions": []})
    row = _row(shield, lap)
    assert row["user"] is None and row["recent_users"][0]["key"] == JDOE["key"]


def test_recent_users_newest_first_capped_and_aged_out(shield, lap, monkeypatch):
    from core.dlp import devices as dv
    t = 1_800_000_000
    for i in range(12):
        _clock(monkeypatch, t + i)
        _beat(shield, lap, {"console": {"key": f"local:user{i}", "name": f"user{i}"}})
    row = _row(shield, lap)
    assert [u["name"] for u in row["recent_users"]] == [f"user{i}" for i in range(11, 1, -1)]
    pairs = [(lap["device_id"], f"local:user{i}") for i in range(12)]
    assert set(k[1] for k in dv.users_for(shield.tenant_id, pairs)) == \
        {f"local:user{i}" for i in range(2, 12)}                 # the two dropped are deleted
    _clock(monkeypatch, t + 31 * 86400)
    _beat(shield, lap, {"console": JDOE})
    assert [u["key"] for u in _row(shield, lap)["recent_users"]] == [JDOE["key"]]
    assert set(dv.users_for(shield.tenant_id, pairs)) == set()


def test_device_users_is_written_at_most_hourly_per_pair(shield, lap, monkeypatch):
    from core.dlp import devices as dv
    writes = []
    real = dv._hset
    monkeypatch.setattr(dv, "_hset", lambda k, f, v: (writes.append(k) if k.startswith("device_users:")
                                                       else None) or real(k, f, v))
    t = 1_800_000_000
    for i in range(12):                                       # an hour of 5-minute heartbeats
        _clock(monkeypatch, t + i * 300)
        _beat(shield, lap, {"console": JDOE})
    assert len(writes) == 1
    _clock(monkeypatch, t + 3600)
    _beat(shield, lap, {"console": JDOE})
    assert len(writes) == 2
    _beat(shield, lap, {"console": {**JDOE, "name": "NDML\\john.doe"}})   # renamed in AD
    assert len(writes) == 3
    got = dv.users_for(shield.tenant_id, [(lap["device_id"], JDOE["key"])])
    assert got[(lap["device_id"], JDOE["key"])]["name"] == "NDML\\john.doe"


def test_revoke_forgets_the_users(shield, lap):
    from core.dlp import device_index as dix
    from core.dlp import devices as dv
    _beat(shield, lap, {"console": JDOE})
    assert shield.delete(f"{DEV}/{lap['device_id']}").status_code == 200
    assert dv.users_for(shield.tenant_id, [(lap["device_id"], JDOE["key"])]) == {}
    assert dix._zall(dix._users_index_key(shield.tenant_id)) == []


# ── search by user ───────────────────────────────────────────────────


def _search(shield, q):
    r = shield.get(f"{DEV}/by-user", params={"q": q})
    assert r.status_code == 200, r.text
    return [(d["hostname"], d["matched_user"]["name"]) for d in r.json()["devices"]]


def test_search_by_account_full_name_or_upn(shield, lap):
    other = _enroll(shield, 2)
    _beat(shield, lap, {"console": JDOE})
    _beat(shield, other, {"console": ASMITH})
    for q in ("jd", "JDOE", "ndml\\jd", "jdoe@ndml"):
        assert _search(shield, q) == [("lap-1", "NDML\\jdoe")], q
    assert sorted(_search(shield, "ndml\\")) == [("lap-1", "NDML\\jdoe"), ("lap-2", "NDML\\asmith")]
    assert _search(shield, "nobody") == []
    assert shield.get(f"{DEV}/by-user", params={"q": " "}).status_code == 400


def test_a_laptop_is_found_by_a_recent_user_most_recent_first(shield, lap, monkeypatch):
    other = _enroll(shield, 2)
    _clock(monkeypatch, 1_800_000_000)
    _beat(shield, lap, {"console": JDOE})
    _clock(monkeypatch, 1_800_000_100)
    _beat(shield, other, {"console": JDOE})
    _beat(shield, lap, {"console": ASMITH})                   # jdoe signed out of lap-1
    assert _search(shield, "jdoe") == [("lap-2", "NDML\\jdoe"), ("lap-1", "NDML\\jdoe")]


def test_a_stale_index_member_is_filtered_and_removed(shield, lap):
    from core.dlp import device_index as dix
    _beat(shield, lap, {"console": JDOE})
    key = dix._users_index_key(shield.tenant_id)
    dix._zadd(key, {f"ghost {lap['device_id']}": 0, f"ghostly dev_{'0' * 16}": 0})
    assert _search(shield, "ghost") == []
    assert not any(m.startswith("ghost") for m in dix._zall(key))


def test_the_rebuild_agrees_with_the_incremental_index(shield, lap):
    from core.dlp import device_index as dix
    other = _enroll(shield, 2)
    _beat(shield, lap, {"console": JDOE})
    _beat(shield, other, {"console": ASMITH})
    _beat(shield, lap, {"console": ASMITH})
    key = dix._users_index_key(shield.tenant_id)
    incremental = dix._zall(key)
    dix._delete(key)
    dix.force_rebuild(shield.tenant_id)
    assert dix._zall(key) == incremental


def test_search_works_with_the_indexes_off(shield, lap, monkeypatch):
    _beat(shield, lap, {"console": JDOE})
    monkeypatch.setenv("SHIELD_DEVICE_INDEX", "off")
    assert _search(shield, "jdoe") == [("lap-1", "NDML\\jdoe")]


# ── the policy switch ────────────────────────────────────────────────


def test_capture_user_is_validated_and_never_a_default():
    from core.dlp.device_policy import PolicyError, default_policy, validate_policy
    assert "capture_user" not in validate_policy({})["privacy"]
    assert "capture_user" not in default_policy()["privacy"]
    assert validate_policy({"privacy": {"capture_user": True}})["privacy"]["capture_user"] is True
    with pytest.raises(PolicyError):
        validate_policy({"privacy": {"capture_user": "yes"}})


def test_the_bundle_carries_the_switch(shield, lap):
    status, _h, raw = shield.http("GET", "https://s/v1/edge/dlp-bundle?fleet=sales",
                                  {"X-API-Key": lap["api_key"]}, None)
    assert status == 200 and json.loads(raw)["policy"]["privacy"]["capture_user"] is True


def test_the_keys_match_the_agents():
    from core.dlp import devices as dv
    from tests.test_device_agent import ROOT  # noqa: F401
    from votal_device_agent import identity
    assert dv.USER_KEY.pattern == identity.USER_KEY.pattern
    assert dv._UPN.pattern == identity._UPN.pattern
