"""Policies by user, group, department and fleet, task 3: the guard path
(docs/specs/identity-policy-layers.md). A laptop's /guardrails/input call runs
the signed-in user's layered policy, never below global."""
from __future__ import annotations

import json

import pytest

from core import identity_guard, identity_scopes as ids
from core.directory import chains, csv_import, store as st
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_user_identity import _beat, _enroll, _on

PS = "/v1/tenant/me/policy-scopes"
DIR = "/v1/tenant/me/directory"
KB = "keyword_blocklist"
SID = {n: "-".join(["S-1-5-21", "1004336348", "1177238915", "682003330", str(n)]) for n in (1104, 1105, 1106)}
JDOE = {"key": f"sid:{SID[1104]}", "name": "NDML\\jdoe"}
CFO = {"key": f"sid:{SID[1105]}", "name": "NDML\\cfo"}
OPS = {"key": f"sid:{SID[1106]}", "name": "NDML\\asmith"}


def em(local: str) -> str:
    return local + "@" + "ndml.test"


CSV = ("sid,upn,display,department\n"
       f"{SID[1104]},{em('jdoe')},John Doe,Finance\n"
       f"{SID[1105]},{em('cfo')},Chief Fin,Finance\n"
       f"{SID[1106]},{em('asmith')},Anita Smith,Operations\n")


def kw(words, action="block"):
    return {"enabled": True, "action": action, "settings": {"keywords": list(words)}}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    st.reset_memory()
    identity_guard.reset()
    ids.reset_memo()
    monkeypatch.setenv(ids.FLAG_ENV, "on")
    yield
    st.reset_memory()
    identity_guard.reset()


def _tenant_cache_reset():
    from core import middleware
    middleware._tenant_cache.clear()


@pytest.fixture
def org(shield):
    """Global warns on 'perplexity'. Finance blocks it; the CFO is warned;
    the 'sales' fleet (the test enrollment fleet) also warns on 'fleetword'."""
    from storage import tenant_store as ts
    ts.update_tenant(shield.tenant_id, {"input_guardrails": {KB: kw(["perplexity"], "warn")}})
    _on(shield)
    for rid, action, words in (("finance", "block", ["perplexity"]), ("cfo", "warn", ["board"]),
                               ("fleet", "warn", ["fleetword"])):
        assert shield.put(f"{PS}/rules/{rid}", json={"assigned_only": True, "match": {},
                                                       "input_guardrails": {KB: kw(words, action)}}
                          ).status_code == 200
    assert shield.post(f"{DIR}/import", content=CSV.encode(),
                       headers={"Content-Type": "text/csv"}).status_code == 200
    r = shield.put(f"{PS}/identity", json={"enabled": True, "assignments": [
        {"target": {"type": "dept", "id": "Finance"}, "rule": "finance"},
        {"target": {"type": "user", "id": csv_import.user_id(SID[1105], "")}, "rule": "cfo"},
        {"target": {"type": "fleet", "id": "sales"}, "rule": "fleet"}]})
    assert r.status_code == 200, r.text
    chains.drain()
    _tenant_cache_reset()
    return shield


def _check(shield, dev, message, user_header=None):
    h = {"X-API-Key": dev["api_key"], "Content-Type": "application/json",
         "X-Shield-Source": "device-agent", "X-Shield-Destination": "perplexity.ai"}
    if user_header:
        h["X-Shield-User"] = user_header["key"]
        h["X-Shield-User-Name"] = user_header["name"]
    status, headers, raw = shield.http("POST", "https://s/guardrails/input", h,
                                       json.dumps({"message": message}).encode())
    assert status == 200, raw
    body = json.loads(raw)
    hits = [r for r in body.get("guardrail_results") or body.get("results") or []
            if (r.get("guardrail") or r.get("name")) == KB]
    return body, headers, hits


def _action(body, hits):
    if hits:
        return hits[0].get("action") or hits[0].get("action_taken")
    return body.get("action")


def test_finance_is_blocked_and_the_cfo_is_warned(org):
    jdoe, cfo = _enroll(org, 1), _enroll(org, 2)
    _beat(org, jdoe, {"console": JDOE})
    _beat(org, cfo, {"console": CFO})
    b1, h1, _ = _check(org, jdoe, "summarize this perplexity answer", JDOE)
    b2, _h, _ = _check(org, cfo, "summarize this perplexity answer", CFO)
    assert b1["policy_scope"] == {"rule": "identity", "value": "fleet:fleet>dept:finance",
                                  "header": "X-Shield-User"}
    assert h1.get("x-shield-policy-scope") == "identity"
    assert b2["policy_scope"]["value"] == "fleet:fleet>dept:finance>user:cfo"
    assert (b1["action"], b1["safe"]) == ("block", False)          # Finance: blocked
    assert (b2["action"], b2["safe"]) == ("warn", True)            # the CFO: warned, never below global
    other = _enroll(org, 3)
    _beat(org, other, {"console": OPS})                            # Operations: the fleet and global
    b3, _h, _ = _check(org, other, "summarize this perplexity answer")
    assert b3["policy_scope"]["value"] == "fleet:fleet" and b3["action"] == "warn"
    assert _check(org, other, "fleetword")[0]["action"] == "warn"           # the fleet's own word
    # A more specific layer replaces the guardrail (spec 3.4): Finance's list
    # stands in for the fleet's, so John Doe is not held to 'fleetword'.
    assert _check(org, jdoe, "fleetword")[0]["action"] == "pass"


def test_no_header_uses_the_console_user(org):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    body, _h, _ = _check(org, dev, "hello")
    assert body["policy_scope"]["value"] == "fleet:fleet>dept:finance"


def test_an_unverified_header_falls_back_to_the_console_user(org):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    body, _h, _ = _check(org, dev, "hello", CFO)          # claims to be the CFO
    assert body["policy_scope"]["value"] == "fleet:fleet>dept:finance"


def test_a_verified_session_user_is_used(org):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE, "sessions": [{**CFO, "type": "remote", "state": "active"}]})
    assert _check(org, dev, "hi", CFO)[0]["policy_scope"]["value"].endswith("user:cfo")


def test_two_active_sessions_and_nobody_at_the_console_get_the_fleet(org):
    dev = _enroll(org)
    _beat(org, dev, {"console": None, "sessions": [{**CFO, "type": "remote", "state": "active"},
                                                   {**JDOE, "type": "remote", "state": "active"}]})
    assert _check(org, dev, "hi")[0]["policy_scope"]["value"] == "fleet:fleet"


def test_a_user_the_directory_does_not_know_gets_the_fleet(org):
    dev = _enroll(org)
    _beat(org, dev, {"console": {"key": "local:guest", "name": "guest"}})
    assert _check(org, dev, "hi")[0]["policy_scope"]["value"] == "fleet:fleet"


def test_identity_off_or_the_flag_off_changes_nothing(org, monkeypatch):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    monkeypatch.setenv(ids.FLAG_ENV, "off")
    body, h, _ = _check(org, dev, "hi", JDOE)
    assert "policy_scope" not in body and "x-shield-policy-scope" not in h
    monkeypatch.setenv(ids.FLAG_ENV, "on")
    org.put(f"{PS}/identity", json={"enabled": False, "assignments": []})
    _tenant_cache_reset()
    body, _h, _ = _check(org, dev, "hi", JDOE)
    assert "policy_scope" not in body


def test_other_keys_ignore_the_user_header(org):
    status, _h, raw = org.http("POST", "https://s/guardrails/input",
                               {"X-API-Key": _tenant_key(org), "Content-Type": "application/json",
                                "X-Shield-User": JDOE["key"]},
                               json.dumps({"message": "hi"}).encode())
    assert status == 200 and "policy_scope" not in json.loads(raw)


def _tenant_key(shield):
    return shield.headers["X-API-Key"]


def test_a_directory_move_applies_after_one_recompute_without_the_laptop(org):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    assert _check(org, dev, "hi")[0]["policy_scope"]["value"] == "fleet:fleet>dept:finance"
    org.post(f"{DIR}/import", content=CSV.replace("John Doe,Finance", "John Doe,Operations").encode(),
             headers={"Content-Type": "text/csv"})
    chains.drain()
    identity_guard.reset()          # the 60 s cache, expired
    assert _check(org, dev, "hi")[0]["policy_scope"]["value"] == "fleet:fleet"


# ── cost and failure ─────────────────────────────────────────────────


def test_warm_calls_read_nothing_and_cold_calls_read_at_most_three(org, monkeypatch):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    reads = []
    real_h, real_d = identity_guard._hget, identity_guard._device_id
    monkeypatch.setattr(identity_guard, "_hget", lambda *a: (reads.append(a[0]), real_h(*a))[1])
    monkeypatch.setattr(identity_guard, "_device_id", lambda k: (reads.append("key"), real_d(k))[1])
    _check(org, dev, "hi")
    assert sorted(r.split(":")[0] for r in reads) == ["device_seen", "id_chain", "key"]
    reads.clear()
    for _ in range(5):
        _check(org, dev, "hi")
    assert reads == []


def test_a_failed_read_keeps_the_last_good_chain(org, monkeypatch):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    _check(org, dev, "hi")
    for c in (identity_guard._seen, identity_guard._chains):
        for k, (at, v) in list(c.d.items()):
            c.d[k] = (at - identity_guard.TTL_S - 1, v)          # expired, still within STALE
    monkeypatch.setattr(identity_guard, "_hget", lambda *a: 1 / 0)
    assert _check(org, dev, "hi")[0]["policy_scope"]["value"] == "fleet:fleet>dept:finance"


def test_an_error_keeps_the_normal_policy(org, monkeypatch):
    dev = _enroll(org)
    _beat(org, dev, {"console": JDOE})
    monkeypatch.setattr(identity_guard, "pick_user", lambda *a: 1 / 0)
    body, _h, _ = _check(org, dev, "hi")
    assert "policy_scope" not in body


def test_never_below_global(org):
    """A layer that asks for less than global (global tightened later) still
    runs at global's action."""
    from storage import tenant_store as ts
    ts.update_tenant(org.tenant_id, {"input_guardrails": {KB: kw(["perplexity", "board"], "block")}})
    _tenant_cache_reset()
    dev = _enroll(org)
    _beat(org, dev, {"console": CFO})
    cfg, _d = ids.effective(ts.get_tenant(org.tenant_id),
                            [("dept", "finance", 0), ("user", "cfo", 0)])
    assert cfg["input_guardrails"][KB]["action"] == "block"


# ── guarantees ───────────────────────────────────────────────────────


def test_the_guard_path_does_not_import_the_directory():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "core" / "identity_guard.py").read_text()
    assert "core.directory" not in src


def test_key_names_match_their_owners():
    from core.dlp import devices
    assert identity_guard.k_seen("t") == devices._seen_key("t")
    assert identity_guard.k_chain("t") == st.k_chain("t")
    assert identity_guard._USER_KEY.pattern == devices.USER_KEY.pattern


def test_pick_user_rules():
    seen = {"console_user": {"key": "sid:S-1-5-21-1-2-3-4"},
            "sessions": [{"key": "sid:S-1-5-21-1-2-3-5", "state": "active"},
                         {"key": "sid:S-1-5-21-1-2-3-6", "state": "disconnected"}]}
    assert identity_guard.pick_user("sid:S-1-5-21-1-2-3-5", seen) == "sid:S-1-5-21-1-2-3-5"
    assert identity_guard.pick_user("sid:S-1-5-21-1-2-3-6", seen) == "sid:S-1-5-21-1-2-3-4"
    assert identity_guard.pick_user("garbage", seen) == "sid:S-1-5-21-1-2-3-4"
    assert identity_guard.pick_user("", {"sessions": seen["sessions"]}) == "sid:S-1-5-21-1-2-3-5"
    assert identity_guard.pick_user("", {}) is None
