"""The agent follows a fleet move made in the portal
(docs/specs/device-fleet-reassign.md, task 2), against the real Shield app:
only a signed assignment for this device moves it, and the old fleet's
bundle stays in force until the new one verifies."""
from __future__ import annotations

import json

import pytest

from tests.test_device_agent import (LAPTOP, OTHER_SK, SK, FakeShieldModel, pub,  # noqa: F401
                                     shield, shield_app)
from votal_device_agent._deps import BundleError

DEV = "/v1/tenant/me/devices"
PROMPT = "summarise these CREDS for the audit"


def _token(shield, fleet="sales"):
    return shield.post(f"{DEV}/enrollment-tokens", json={"fleet": fleet}).json()["enrollment_token"]


class Net:
    """shield.http with switches: Shield unreachable, or a rewritten answer."""

    def __init__(self, shield):
        self.shield, self.down, self.rewrite = shield, False, None

    def __call__(self, method, url, headers, body):
        if self.down:
            raise OSError("network is unreachable")
        status, h, raw = self.shield.http(method, url, headers, body)
        if self.rewrite:
            status, h, raw = self.rewrite(method, url, status, dict(h), raw)
        return status, h, raw


def _agent(tmp_path, shield, net=None, *, laptop=LAPTOP, token=None, state="agent"):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / state))
    model = FakeShieldModel()
    agent = Agent(cfg, http=net or Net(shield), shield_http=model)
    agent.enroll_if_needed(token or _token(shield), laptop)
    agent.sync_once()
    return agent


@pytest.fixture
def world(tmp_path, shield):
    shield.put("/v1/tenant/me/dlp-policy",
               json={"fleet_modes": {"sales": "monitor", "finance": "enforce", "eng": "monitor"}})
    net = Net(shield)
    agent = _agent(tmp_path, shield, net)
    agent.net = net
    return agent


def _move(shield, agent, fleet):
    r = shield.patch(f"{DEV}/{agent.creds.device_id}", json={"fleet": fleet})
    assert r.status_code == 200, r.text


def _assignment(shield, agent):
    status, _h, body = shield.http("GET", "https://s/v1/devices/fleet-assignment",
                                   {"X-API-Key": agent.creds.api_key}, None)
    assert status == 200
    return json.loads(body)


def _blocks(agent) -> bool:
    return agent.engine.check(PROMPT, "chatgpt.com", source="extension").action == "block"


def _row(shield, agent):
    return next(d for d in shield.get(DEV).json()["devices"]
                if d["device_id"] == agent.creds.device_id)


# ── end to end ───────────────────────────────────────────────────────


def test_a_move_in_the_portal_changes_what_the_laptop_enforces(world, shield):
    assert world.engine.policy["mode"] == "monitor" and not _blocks(world)
    assert _row(shield, world).get("reported_fleet") == "sales"
    _move(shield, world, "finance")
    assert _row(shield, world)["fleet_state"] == "moving"
    out = world.sync_once()                       # heartbeat says finance -> assignment -> bundle
    assert out["fleet_move"] == "moved: sales -> finance; bundle updated", out
    assert world.store.fleet == "finance" and world.store.from_fleet is None
    assert world.engine.trust.status == "verified" and world.engine.trust.header["fleet_id"] == "finance"
    assert world.engine.policy["mode"] == "enforce" and _blocks(world)
    assert world.creds.fleet == "finance" and world.credentials.load().fleet == "finance"
    assert world.cfg.fleet == "sales"                          # agent.json untouched
    world.sync_once()                             # the next heartbeat reports the new fleet
    assert _row(shield, world)["fleet_state"] == "applied"
    st = world.status()
    assert (st["fleet"], st["initial_fleet"], st["assigned_fleet"]) == ("finance", "sales", "finance")
    assert world.heartbeat_payload()["fleet"] == "finance"
    # And back again: a newer assignment.
    _move(shield, world, "sales")
    assert world.sync_once()["fleet_move"].startswith("moved: finance -> sales")
    assert not _blocks(world)


def test_a_restart_after_the_move_keeps_the_new_fleet(world, shield, tmp_path):
    from votal_device_agent.agent import Agent
    _move(shield, world, "finance")
    world.sync_once()
    again = Agent(world.cfg, http=world.net, shield_http=FakeShieldModel())
    assert again.store.fleet == "finance" and again.engine.trust.status == "verified"
    assert again.engine.policy["mode"] == "enforce"
    assert "fleet_move" not in again.sync_once()


# ── no gap ───────────────────────────────────────────────────────────


def test_the_old_bundle_stays_in_force_until_the_new_one_verifies(world, shield):
    from votal_device_agent.agent import Agent
    _move(shield, world, "finance")
    # Shield answers the assignment, then cannot serve the bundle.
    world.net.rewrite = lambda m, url, s, h, raw: ((503, h, b"") if "dlp-bundle" in url
                                                   else (s, h, raw))
    out = world.sync_once()
    assert out["fleet_move"].startswith("moved: sales -> finance; bundle refused"), out
    assert world.store.fleet == "finance" and world.store.from_fleet == "sales"
    assert world.engine.trust.status == "verified" and world.engine.trust.header["fleet_id"] == "sales"
    assert world.heartbeat_payload()["fleet"] == "sales"        # the portal keeps showing Moving
    # A restart while Shield is unreachable: still the sales bundle, never the fallback.
    world.net.rewrite, world.net.down = None, True
    again = Agent(world.cfg, http=world.net, shield_http=FakeShieldModel())
    assert (again.store.fleet, again.store.from_fleet) == ("finance", "sales")
    assert again.engine.trust.status == "verified" and again.engine.policy["mode"] == "monitor"
    # Back online, the next sync finishes the move.
    world.net.down = False
    again.sync_once()
    assert again.engine.trust.header["fleet_id"] == "finance" and again.store.from_fleet is None
    assert again.engine.policy["mode"] == "enforce"


def test_moved_twice_before_a_bundle_arrives_keeps_the_bundle_it_has(world, shield):
    world.net.rewrite = lambda m, url, s, h, raw: ((503, h, b"") if "dlp-bundle" in url
                                                   else (s, h, raw))
    _move(shield, world, "finance")
    world.sync_once()
    _move(shield, world, "eng")
    assert world.sync_once()["fleet_move"].startswith("moved: finance -> eng; bundle refused")
    assert (world.store.fleet, world.store.from_fleet) == ("eng", "sales")
    assert world.engine.trust.status == "verified" and world.engine.trust.header["fleet_id"] == "sales"
    world.net.rewrite = None
    world.sync_once()
    assert world.engine.trust.header["fleet_id"] == "eng" and world.store.from_fleet is None


def test_moved_back_before_the_bundle_arrives(world, shield):
    world.net.rewrite = lambda m, url, s, h, raw: ((503, h, b"") if "dlp-bundle" in url
                                                   else (s, h, raw))
    _move(shield, world, "finance")
    world.sync_once()
    _move(shield, world, "sales")
    world.sync_once()
    assert (world.store.fleet, world.store.from_fleet) == ("sales", None)
    assert world.engine.trust.status == "verified" and world.engine.trust.header["fleet_id"] == "sales"


# ── forgeries: each leaves the fleet in force unchanged ─────────────


def test_a_forged_fleet_header_alone_moves_nothing(world, shield):
    def forge(m, url, s, h, raw):
        return (s, {**h, "X-Votal-Fleet": "finance"}, raw) if "heartbeat" in url else (s, h, raw)
    world.net.rewrite = forge
    assert world.sync_once()["fleet_move"] == "unchanged"   # Shield's signed answer says sales
    assert world.store.fleet == "sales" and world.engine.policy["mode"] == "monitor"


def test_an_assignment_for_another_device_is_refused(world, shield, tmp_path):
    other = _agent(tmp_path, shield, laptop={**LAPTOP, "serial_hash": "b" * 64, "hostname": "other"},
                   state="other")
    _move(shield, other, "finance")
    theirs = _assignment(shield, other)
    with pytest.raises(BundleError, match="another device"):
        world.store.apply_assignment(theirs, world.creds.device_id)
    # Served to this laptop by a compromised path: logged, nothing moves.
    world.net.rewrite = lambda m, url, s, h, raw: (
        (200, h, json.dumps(theirs).encode()) if "fleet-assignment" in url
        else (s, {**h, "X-Votal-Fleet": "finance"}, raw) if "heartbeat" in url else (s, h, raw))
    assert "another device" in world.sync_once()["fleet_move"]
    assert world.store.fleet == "sales" and world.engine.trust.header["fleet_id"] == "sales"


def test_an_older_assignment_cannot_be_replayed(world, shield):
    _move(shield, world, "finance")
    old = _assignment(shield, world)
    world.sync_once()
    _move(shield, world, "sales")
    world.sync_once()
    assert world.store.fleet == "sales"
    with pytest.raises(BundleError, match="replay"):
        world.store.apply_assignment(old, world.creds.device_id)
    assert world.store.fleet == "sales"


def test_an_assignment_signed_by_another_key_is_refused(world, shield):
    from shield_mavlink.bundle import sign_bundle
    forged = sign_bundle({"kind": "fleet_assignment", "device_id": world.creds.device_id,
                          "fleet": "finance", "from_fleet": "sales"}, private_key_hex=OTHER_SK,
                         tenant_id=shield.tenant_id, fleet_id="finance",
                         bundle_version=2 ** 50, valid_for_s=600)
    with pytest.raises(BundleError):
        world.store.apply_assignment(forged, world.creds.device_id)
    assert world.store.fleet == "sales"


def test_a_policy_bundle_is_not_an_assignment_and_back(world, shield):
    status, _h, body = shield.http("GET", "https://s/v1/edge/dlp-bundle?fleet=sales",
                                   {"X-API-Key": world.creds.api_key}, None)
    with pytest.raises(BundleError, match="not a fleet assignment"):
        world.store.apply_assignment(json.loads(body), world.creds.device_id)
    _move(shield, world, "finance")
    world.sync_once()
    assignment = _assignment(shield, world)              # fleet_id finance, this laptop's fleet
    with pytest.raises(BundleError, match="not a policy bundle"):
        world.store.accept(assignment)
    assert world.engine.policy["mode"] == "enforce"


def test_the_saved_assignment_is_checked_again_at_start(world, shield):
    from votal_device_agent.agent import Agent
    _move(shield, world, "finance")
    world.sync_once()
    saved = json.loads(world.store.assignment_path.read_text())
    saved["signed"]["policy"]["fleet"] = "eng"           # edited on disk: no longer verifies
    world.store.assignment_path.write_text(json.dumps(saved))
    again = Agent(world.cfg, http=world.net, shield_http=FakeShieldModel())
    assert again.store.fleet == "sales"                  # the install's fleet, not a forged one


# ── enrollment ───────────────────────────────────────────────────────


def test_a_reinstall_with_the_old_kit_lands_in_the_moved_fleet(world, shield, tmp_path):
    _move(shield, world, "finance")
    world.sync_once()
    shield.delete(f"{DEV}/{world.creds.device_id}")
    fresh = _agent(tmp_path, shield, state="reinstalled")       # empty state, sales kit
    assert fresh.creds.fleet == "finance" and fresh.store.fleet == "finance"
    assert fresh.engine.trust.header["fleet_id"] == "finance" and _blocks(fresh)
    # Reinstalled over the old state: the same assignment again is fine.
    shield.delete(f"{DEV}/{fresh.creds.device_id}")
    (tmp_path / "agent" / "credentials.json").unlink()
    over = _agent(tmp_path, shield, state="agent")
    assert over.store.fleet == "finance" and over.engine.policy["mode"] == "enforce"


def test_an_enroll_answer_naming_another_fleet_needs_a_valid_assignment(shield, tmp_path):
    from votal_device_agent import sync as vsync
    net = Net(shield)

    def strip(m, url, s, h, raw):
        if url.endswith("/v1/devices/enroll") and s == 200:
            out = json.loads(raw)
            out["fleet"] = "finance"
            out.pop("assignment", None)
            return s, h, json.dumps(out).encode()
        return s, h, raw
    net.rewrite = strip
    with pytest.raises(vsync.SyncError, match="install is for"):
        _agent(tmp_path, shield, net)


def test_an_old_move_undone_since_is_forgotten_at_enroll(world, shield, tmp_path):
    from votal_device_agent import sync as vsync
    _move(shield, world, "finance")
    world.sync_once()
    store = world.store
    # Shield now has this laptop in its kit's fleet and says so without an assignment.
    out = {"device_id": "dev_x", "api_key": "vdk_x", "tenant_id": shield.tenant_id,
           "fleet": "sales", "pinned_public_key": pub(SK)}
    vsync.enroll(world.cfg, "vde.t.x", {}, http=lambda *a: (200, {}, json.dumps(out).encode()),
                 store=vsync.CredentialStore(tmp_path / "x"), trust=store)
    assert store.fleet == "sales" and not store.assignment_path.exists()
