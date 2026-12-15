"""The signed-in user on prompts, uploads and events
(docs/specs/device-user-identity.md, task 3): the agent names the console user
on its Shield calls, the guard path stores it with no I/O, and Telemetry says
whether the laptop's own heartbeat reported that user."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_device_agent import LAPTOP, SK, pub, shield, shield_app  # noqa: F401
from tests.test_device_agent_exceptions import scripted  # noqa: F401  (fixture)
from votal_device_agent import identity as idn

SID_A = "S-1-5-21-1004336348-1177238915-682003330-1104"
SID_B = "S-1-5-21-1004336348-1177238915-682003330-1201"
JDOE = {"key": f"sid:{SID_A}", "name": "NDML\\jdoe", "upn": "jdoe@ndml.in"}
ASMITH = {"key": f"sid:{SID_B}", "name": "NDML\\asmith"}
DEST = "chatgpt.com"


class FakeImpl:
    def __init__(self, who=None):
        self.who, self.calls = who, 0

    def console(self):
        self.calls += 1
        return dict(self.who) if self.who else None

    def sessions(self):
        return []


@pytest.fixture
def rows(monkeypatch):
    """Every audit row the guard path writes."""
    import api.routes_classify as rc
    got: list = []

    async def log(entry):
        got.append(entry)
    monkeypatch.setattr(rc.audit_logger, "log", log)
    return got


def _agent(tmp_path, shield, impl, *, capture_user=True):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    pol = shield.get("/v1/tenant/me/dlp-policy").json()["policy"]
    pol["fleet_modes"] = {"sales": "enforce"}
    pol["privacy"] = {**pol.get("privacy", {}), "capture_user": capture_user}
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
                  identity=idn.IdentityReader(impl))
    agent.enroll_if_needed(token, LAPTOP)
    agent.sync_once()                  # bundle (with the switch), then the heartbeat
    agent.refresh_identity()
    agent.sync_once()                  # the heartbeat now carries the user
    return agent


def _check(agent, text="summarise these CREDS"):
    return agent.engine.check(text, DEST, source="extension")


def _telemetry(shield, monkeypatch, entries, **params):
    import api.routes_tenant_self as rts

    async def q(filters=None, limit=100, offset=0, tenant_id=None, **_):
        return list(entries)
    monkeypatch.setattr(rts.audit_logger, "query", q)
    monkeypatch.setenv("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "off")
    return shield.get("/v1/tenant/me/telemetry", params=params).json()["entries"]


# ── end to end ───────────────────────────────────────────────────────


def test_a_screened_prompt_names_the_console_user_and_telemetry_verifies_it(
        tmp_path, shield, scripted, rows, monkeypatch):
    agent = _agent(tmp_path, shield, FakeImpl(JDOE))
    assert _check(agent).action == "block"
    row = rows[-1]
    assert row["metadata"]["device_user"] == {"key": JDOE["key"], "name": "NDML\\jdoe"}
    got = _telemetry(shield, monkeypatch, rows)[0]
    assert got["device_user"] == {"key": JDOE["key"], "name": "NDML\\jdoe",
                                  "upn": "jdoe@ndml.in", "verified": True}
    assert got["device_hostname"] == LAPTOP["hostname"]
    # Searching Telemetry by the user finds the row.
    assert len(_telemetry(shield, monkeypatch, rows, q="jdoe")) == 1


def test_a_user_switch_shows_on_the_next_rows(tmp_path, shield, scripted, rows):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    _check(agent, "first CREDS")
    impl.who = ASMITH
    agent.refresh_identity()
    _check(agent, "second CREDS")
    assert [r["metadata"]["device_user"]["name"] for r in rows[-2:]] == ["NDML\\jdoe", "NDML\\asmith"]


def test_signed_out_means_no_user_on_the_row(tmp_path, shield, scripted, rows):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    impl.who = None
    agent.refresh_identity()
    _check(agent)
    assert "device_user" not in rows[-1]["metadata"]


def test_switched_off_nothing_is_read_sent_or_stored(tmp_path, shield, scripted, rows):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl, capture_user=False)
    _check(agent)
    assert impl.calls == 0                                       # never even looked
    assert "device_user" not in rows[-1]["metadata"]
    assert "users" not in agent.heartbeat_payload()
    assert agent.status()["capture_user"] is False and agent.status()["user"] is None


def test_turning_it_off_clears_what_the_agent_holds(tmp_path, shield, scripted, rows):
    agent = _agent(tmp_path, shield, FakeImpl(JDOE))
    pol = shield.get("/v1/tenant/me/dlp-policy").json()["policy"]
    pol["privacy"]["capture_user"] = False
    shield.put("/v1/tenant/me/dlp-policy", json=pol)
    agent.sync_once()
    assert agent.current_user() is None and agent.identity.current() is None
    _check(agent)
    assert "device_user" not in rows[-1]["metadata"]


def test_the_agents_own_decisions_carry_the_user(tmp_path, shield, scripted):
    from votal_device_agent.audit import to_event
    agent = _agent(tmp_path, shield, FakeImpl(JDOE))
    _check(agent)
    rec = list(agent.audit.records())[-1]
    assert (rec["user_key"], rec["user_name"]) == (JDOE["key"], "NDML\\jdoe")
    ev = to_event(rec)
    assert ev["detail"]["user_key"] == JDOE["key"] and ev["detail"]["user"] == JDOE["key"]
    assert agent.audit.verify().intact                           # still a valid chain


def test_a_user_the_heartbeat_never_reported_is_not_verified(tmp_path, shield, scripted, rows,
                                                             monkeypatch):
    agent = _agent(tmp_path, shield, FakeImpl(JDOE))
    agent.identity._console = {**ASMITH, "since": 1}              # named on calls only
    _check(agent)
    got = _telemetry(shield, monkeypatch, rows[-1:])[0]
    assert got["device_user"] == {"key": ASMITH["key"], "name": "NDML\\asmith", "verified": False}


def test_a_renamed_account_shows_its_new_name_on_old_rows(tmp_path, shield, scripted, rows,
                                                          monkeypatch):
    impl = FakeImpl(JDOE)
    agent = _agent(tmp_path, shield, impl)
    _check(agent)
    impl.who = {**JDOE, "name": "NDML\\john.doe"}
    agent.refresh_identity()
    agent.sync_once()
    got = _telemetry(shield, monkeypatch, rows[-1:])[0]
    assert got["device_user"]["name"] == "NDML\\john.doe" and got["device_user"]["verified"]


def test_an_upload_names_the_user_too(tmp_path, shield, scripted, rows):
    agent = _agent(tmp_path, shield, FakeImpl(JDOE))
    agent.engine.check_file("notes.txt", "text/plain", b"these CREDS", DEST)
    file_rows = [r for r in rows if r["endpoint"] == "/guardrails/file"]
    assert file_rows and file_rows[-1]["metadata"]["device_user"]["key"] == JDOE["key"]


def test_a_non_latin1_name_travels_encoded_and_is_stored_readable(tmp_path, shield, scripted, rows):
    agent = _agent(tmp_path, shield, FakeImpl({"key": f"sid:{SID_A}", "name": "NDML\\Ãnanya"}))
    _check(agent)
    agent2_name = "NDML\\अनन्या"                # Devanagari
    agent.identity._console = {"key": f"sid:{SID_A}", "name": agent2_name, "since": 1}
    _check(agent, "again CREDS")
    assert [r["metadata"]["device_user"]["name"] for r in rows[-2:]] == ["NDML\\Ãnanya", agent2_name]


# ── the guard path ───────────────────────────────────────────────────


def _guard(shield, key, headers):
    return shield.http("POST", "https://s/guardrails/input",
                       {"X-API-Key": key, "Content-Type": "application/json",
                        "X-Shield-Source": "device-agent", "X-Shield-Destination": DEST, **headers},
                       json.dumps({"message": "summarise these CREDS"}).encode())


def test_the_headers_add_no_redis_call_and_change_no_verdict(tmp_path, shield, scripted, rows,
                                                             monkeypatch):
    import core.dlp.devices as dv
    import storage.tenant_store as ts
    agent = _agent(tmp_path, shield, FakeImpl(None))
    key = agent.creds.api_key
    _guard(shield, key, {})                                      # warm the tenant caches
    counts = []
    for headers in ({}, {"X-Shield-User": JDOE["key"], "X-Shield-User-Name": JDOE["name"]}):
        n = {"c": 0}
        real_dv, real_ts = dv._redis, ts._get_redis
        monkeypatch.setattr(dv, "_redis", lambda: (n.__setitem__("c", n["c"] + 1), real_dv())[1])
        monkeypatch.setattr(ts, "_get_redis", lambda: (n.__setitem__("c", n["c"] + 1), real_ts())[1])
        status, _h, raw = _guard(shield, key, headers)
        monkeypatch.setattr(dv, "_redis", real_dv)
        monkeypatch.setattr(ts, "_get_redis", real_ts)
        counts.append((status, n["c"], json.loads(raw)["action"]))
    assert counts[0] == counts[1], counts
    assert rows[-1]["metadata"]["device_user"]["key"] == JDOE["key"]
    assert "device_user" not in rows[-2]["metadata"]


@pytest.mark.parametrize("value", ["jdoe", "sid:S-1-5-21-x", f"sid:{SID_A}|x", "local:a b", ""])
def test_a_malformed_user_header_is_ignored(tmp_path, shield, scripted, rows, value):
    agent = _agent(tmp_path, shield, FakeImpl(None))
    _guard(shield, agent.creds.api_key, {"X-Shield-User": value, "X-Shield-User-Name": "x"})
    assert "device_user" not in rows[-1]["metadata"]


def test_only_device_keys_have_a_user_stored(shield, scripted, rows):
    r = shield.post("/guardrails/input", json={"message": "hello"},
                    headers={"X-Shield-User": JDOE["key"], "X-Shield-User-Name": JDOE["name"]})
    assert r.status_code == 200 and "device_user" not in rows[-1]["metadata"]


def test_nothing_that_decides_reads_the_user():
    """Identity is recorded, never a policy input, until workstream 3b."""
    root = Path(__file__).resolve().parent.parent
    readers = []
    for base in ("core", "guardrails"):
        for f in (root / base).rglob("*.py"):
            text = f.read_text(errors="ignore")
            if "device_user" in text or "x-shield-user-name" in text.lower():
                readers.append(str(f.relative_to(root)))
    # core/directory/enrich.py adds directory facts on read routes (2b); the
    # guard path never imports it (tests/test_directory_enrich.py).
    assert set(readers) <= {"core/dlp/devices.py", "core/dlp/device_index.py",
                            "core/directory/enrich.py"}, readers


def test_the_guard_path_key_shape_matches_the_store():
    import api.routes_classify as rc
    from core.dlp import devices as dv
    assert rc._DEVICE_USER_KEY.pattern == dv.USER_KEY.pattern
