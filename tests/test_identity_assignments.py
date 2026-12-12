"""Policies by user, group, department and fleet, task 2: assignments, the
per-user chains and the effective-policy view
(docs/specs/identity-policy-layers.md). The guard path is task 3."""
from __future__ import annotations

import json
import time

import pytest

from core.directory import chains, csv_import, store as st, sync
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_user_identity import _on

PS = "/v1/tenant/me/policy-scopes"
DIR = "/v1/tenant/me/directory"
KB = "keyword_blocklist"
SID = {n: "-".join(["S-1-5-21", "1004336348", "1177238915", "682003330", str(n)])
       for n in (1104, 1105, 1106, 1107)}


def em(local: str) -> str:
    return local + "@" + "ndml.test"


CSV = ("sid,upn,display,department,enabled,groups\n"
       f"{SID[1104]},{em('jdoe')},John Doe,Finance,True,Staff\n"
       f"{SID[1105]},{em('cfo')},Chief Fin,Finance,True,Staff;Board\n"
       f"{SID[1106]},{em('asmith')},Anita Smith,Operations,False,Traders\n"
       f",{em('priya')},Priya Rao,Finance,True,Staff\n")


def kw(words, action="block"):
    return {"enabled": True, "action": action, "settings": {"keywords": list(words)}}


def uid(sid, upn=""):
    return csv_import.user_id(sid, upn)


@pytest.fixture(autouse=True)
def _clean():
    st.reset_memory()
    yield
    st.reset_memory()


@pytest.fixture
def org(shield):
    from storage import tenant_store as ts
    ts.update_tenant(shield.tenant_id, {"input_guardrails": {KB: kw(["ssn"], "warn")}})
    _on(shield)
    for rid, action, words in (("finance", "block", ["payroll"]), ("cfo", "warn", ["board"]),
                               ("traders", "block", ["insider"]),
                               ("branch", "redact", ["branchcode"])):
        r = shield.put(f"{PS}/rules/{rid}", json={"assigned_only": True, "match": {},
                                                    "input_guardrails": {KB: kw(words, action)}})
        assert r.status_code == 200, r.text
    r = shield.post(f"{DIR}/import", content=CSV.encode(), headers={"Content-Type": "text/csv"})
    assert r.status_code == 200, r.text
    return shield


ASSIGN = [
    {"target": {"type": "dept", "id": "Finance"}, "rule": "finance"},
    {"target": {"type": "group", "id": csv_import.group_id("Traders")}, "rule": "traders"},
    {"target": {"type": "user", "id": uid(SID[1105])}, "rule": "cfo"},
    {"target": {"type": "fleet", "id": "branch-mumbai"}, "rule": "branch"},
]


def _assign(shield, assignments=ASSIGN, enabled=True, **kw_):
    return shield.put(f"{PS}/identity", json={"enabled": enabled, "assignments": assignments, **kw_})


# ── assignments ──────────────────────────────────────────────────────


def test_save_and_read_assignments(org):
    r = _assign(org)
    assert r.status_code == 200, r.text
    got = org.get(f"{PS}/identity").json()
    assert got["identity"]["enabled"] is True
    assert got["identity"]["assignments"][0]["target"] == {"type": "dept", "id": "finance"}
    assert got["names"][f"user:{uid(SID[1105])}"] == "Chief Fin"
    assert got["names"][f"group:{csv_import.group_id('Traders')}"] == "Traders"
    assert got["names"]["dept:finance"] == "Finance"          # the directory's spelling
    assert got["capture_user"] is True and got["directory"] is True
    assert {r["id"] for r in got["rules"]} >= {"finance", "cfo"}
    # Only the flag warning (off by default on this server).
    assert len(got["warnings"]) == 1 and "SHIELD_IDENTITY_SCOPES" in got["warnings"][0]


@pytest.mark.parametrize("assignments, why", [
    ([{"target": {"type": "dept", "id": "finance"}, "rule": "nope"}], "no rule 'nope'"),
    ([{"target": {"type": "org", "id": "x"}, "rule": "finance"}], "target.type"),
    ([{"target": {"type": "dept", "id": ""}, "rule": "finance"}], "target.id"),
    ([{"target": {"type": "dept", "id": "Finance"}, "rule": "finance"},
      {"target": {"type": "dept", "id": "finance"}, "rule": "cfo"}], "already has an assignment"),
    ([{"target": {"type": "user", "id": "u"}, "rule": "finance", "priority": 1001}], "priority"),
    ([{"target": {"type": "user", "id": "u"}, "rule": "finance", "priority": True}], "priority"),
    (["junk"], "needs a target"),
    ([{"target": {"type": "user", "id": f"u{i}"}, "rule": "finance"} for i in range(2001)], "at most 2000"),
])
def test_bad_assignments_are_refused(org, assignments, why):
    r = _assign(org, assignments)
    assert r.status_code == 422 and why in json.dumps(r.json()), r.text


def test_enabling_needs_the_signed_in_user_recorded(org):
    _on(org, False)
    r = _assign(org)
    assert r.status_code == 422 and "Record the signed-in user" in r.text
    assert _assign(org, enabled=False).status_code == 200


def test_concurrent_edits_conflict(org):
    v = org.get(f"{PS}/identity").json()["version"]
    assert _assign(org, expected_version=v).status_code == 200
    assert _assign(org, expected_version=v).status_code == 409


def test_deleting_a_rule_is_not_blocked_and_is_warned(org):
    _assign(org)
    assert org.delete(f"{PS}/rules/cfo").status_code == 204
    warns = org.get(f"{PS}/identity").json()["warnings"]
    assert any("rule 'cfo' no longer exists" in w for w in warns)


def test_warnings_for_targets_the_directory_does_not_have(org):
    _assign(org, [{"target": {"type": "user", "id": "csv:gone"}, "rule": "finance"},
                  {"target": {"type": "group", "id": "csvg:gone"}, "rule": "finance"},
                  {"target": {"type": "dept", "id": "Legal"}, "rule": "finance"},
                  {"target": {"type": "user", "id": uid("", em("priya"))}, "rule": "cfo"}])
    warns = " | ".join(org.get(f"{PS}/identity").json()["warnings"])
    assert "user csv:gone: not in the directory" in warns
    assert "group csvg:gone: not in the directory" in warns
    assert "department legal: no directory user has it" in warns
    assert "Priya Rao: has no Windows SID" in warns


def test_without_a_directory_only_fleet_assignments_do_anything(shield):
    from storage import tenant_store as ts
    ts.update_tenant(shield.tenant_id, {"input_guardrails": {KB: kw(["ssn"], "warn")}})
    _on(shield)
    shield.put(f"{PS}/rules/branch", json={"assigned_only": True, "match": {},
                                           "input_guardrails": {KB: kw(["b"])}})
    assert _assign(shield, [{"target": {"type": "fleet", "id": "x"}, "rule": "branch"}]).status_code == 200
    assert _assign(shield, [{"target": {"type": "dept", "id": "x"}, "rule": "branch"}]).status_code == 200
    assert any("No directory is connected" in w for w in shield.get(f"{PS}/identity").json()["warnings"])


def test_writes_need_config_write(org, monkeypatch):
    from storage import tenant_store as ts
    runtime = "sk-rt-" + "0" * 20
    ts.add_api_key(org.tenant_id, runtime, scope="runtime")
    monkeypatch.setenv("SHIELD_CONFIG_WRITE_SCOPE", "enforce")
    h = {"X-API-Key": runtime}
    assert org.put(f"{PS}/identity", headers=h, json={"enabled": False}).status_code == 403
    assert org.post(f"{PS}/identity/recompute", headers=h).status_code == 403
    assert org.get(f"{PS}/identity", headers=h).status_code == 200


def test_writes_are_audited(org, monkeypatch):
    import api.routes_policy_scopes as rps
    got = []
    monkeypatch.setattr(rps, "log_admin_action", lambda **kw: got.append(kw))
    _assign(org)
    org.post(f"{PS}/identity/recompute")
    assert [g["action"] for g in got] == ["policy_scopes_identity", "policy_scopes_identity_recompute"]
    assert got[0]["metadata"]["assignments"] == {"dept": 1, "group": 1, "user": 1, "fleet": 1}


def test_another_tenant_sees_nothing(org, shield_app):
    import uuid
    from starlette.testclient import TestClient
    from storage import tenant_store as ts
    _assign(org)
    tid, key = "iz" + uuid.uuid4().hex[:10], "sk-iz-" + uuid.uuid4().hex
    ts.create_tenant(tid, {"name": tid}, api_keys=[key])
    other = TestClient(shield_app, headers={"X-API-Key": key})
    assert other.get(f"{PS}/identity").json()["identity"]["assignments"] == []
    assert other.get(f"{PS}/effective", params={"user": uid(SID[1104])}).status_code == 404


# ── chains ───────────────────────────────────────────────────────────


def test_a_save_queues_a_recompute_and_the_sync_thread_drains_it(org):
    _assign(org)
    assert org.tenant_id in st.smembers(chains.QUEUE_KEY)
    sync.tick()
    assert org.tenant_id not in st.smembers(chains.QUEUE_KEY)
    t = org.tenant_id
    assert chains.get(t, f"sid:{SID[1104]}") == [["dept", "finance", 0]]
    assert chains.get(t, f"sid:{SID[1105]}") == [["dept", "finance", 0], ["user", "cfo", 0]]
    assert chains.get(t, f"sid:{SID[1106]}") == [["group", "traders", 0]]     # disabled still has one
    meta = chains.meta(t)
    assert (meta["users"], meta["stored"]) == (4, 3)


def test_upn_only_users_never_get_a_chain(org):
    _assign(org)
    chains.drain()
    stored = st.hgetall_str(st.k_chain(org.tenant_id))
    assert set(stored) == {f"sid:{SID[n]}" for n in (1104, 1105, 1106)}
    assert not any(k.startswith(("upn:", "mail:")) for k in stored)


def test_nested_groups_count(org):
    t = org.tenant_id
    board = csv_import.group_id("Board")
    st.put_groups(t, [{"id": "g-execs", "name": "Execs"}], "csv")
    g = st.group_graph(t)[board]
    st.put_groups(t, [{**g, "id": board, "parents": ["g-execs"]}], "csv")
    st._graph_cache.clear()
    _assign(org, [{"target": {"type": "group", "id": "g-execs"}, "rule": "traders"}])
    chains.drain()
    assert chains.get(t, f"sid:{SID[1105]}") == [["group", "traders", 0]]
    assert chains.get(t, f"sid:{SID[1104]}") is None


def test_a_directory_change_is_picked_up(org):
    _assign(org)
    chains.drain()
    moved = CSV.replace("John Doe,Finance", "John Doe,Operations")
    org.post(f"{DIR}/import", content=moved.encode(), headers={"Content-Type": "text/csv"})
    assert org.tenant_id in st.smembers(chains.QUEUE_KEY)
    chains.drain()
    assert chains.get(org.tenant_id, f"sid:{SID[1104]}") is None


def test_the_rebuild_is_atomic(org, monkeypatch):
    t = org.tenant_id
    _assign(org)
    chains.drain()
    before = st.hgetall_str(st.k_chain(t))
    seen = []
    real = st.hset_many

    def spy(key, mapping):
        seen.append(st.hgetall_str(st.k_chain(t)))       # what a reader sees mid-build
        return real(key, mapping)
    monkeypatch.setattr(st, "hset_many", spy)
    _assign(org, ASSIGN[:1])
    chains.drain()
    assert seen and all(s == before for s in seen)
    assert set(st.hgetall_str(st.k_chain(t))) == {f"sid:{SID[1104]}", f"sid:{SID[1105]}"}


def test_turning_identity_off_or_deleting_the_directory_clears_chains(org):
    t = org.tenant_id
    _assign(org)
    chains.drain()
    _assign(org, enabled=False)
    chains.drain()
    assert st.hgetall_str(st.k_chain(t)) == {}
    _assign(org)
    chains.drain()
    assert org.delete(f"{DIR}/source").json()["deleted"] is True
    assert st.hgetall_str(st.k_chain(t)) == {} and chains.meta(t) == {}


def test_one_replica_recomputes_a_tenant_at_a_time(org):
    _assign(org)
    assert st.take_lock(chains.lock_key(org.tenant_id), 60)
    assert chains.drain() == 0 and org.tenant_id in st.smembers(chains.QUEUE_KEY)
    st.release_lock(chains.lock_key(org.tenant_id))
    assert chains.drain() == 1


def test_a_failed_recompute_is_retried(org, monkeypatch):
    _assign(org)
    monkeypatch.setattr(chains, "recompute", lambda *a, **k: 1 / 0)
    assert chains.drain() == 0
    assert org.tenant_id in st.smembers(chains.QUEUE_KEY)


def test_a_sid_two_users_claim_keeps_its_first_owner(org):
    t = org.tenant_id
    dup = {"id": "csv:dup", "sid": SID[1104], "upn": em("dup"), "department": "Operations",
           "groups": [csv_import.group_id("Traders")]}
    st.put_users(t, [dup], "csv")
    owner = st.hmget_str(st.k_keys(t), [f"sid:{SID[1104]}"])[0]
    _assign(org)
    chains.drain()
    # The chain is the one of the user the directory's join key names, never a mix.
    want = [["dept", "finance", 0]] if owner == uid(SID[1104]) else [["group", "traders", 0]]
    assert chains.get(t, f"sid:{SID[1104]}") == want


def test_a_hundred_thousand_users_recompute_in_under_a_minute(shield):
    from storage import tenant_store as ts
    ts.update_tenant(shield.tenant_id, {"input_guardrails": {KB: kw(["ssn"], "warn")}})
    _on(shield)
    t = shield.tenant_id
    shield.put(f"{PS}/rules/finance", json={"assigned_only": True, "match": {},
                                            "input_guardrails": {KB: kw(["payroll"])}})
    st.put_groups(t, [{"id": f"g{i}", "name": f"G{i}"} for i in range(50)], "csv")
    users = [{"id": f"csv:{i}", "sid": f"S-1-5-21-1-2-3-{i + 1000}", "department": f"D{i % 40}",
              "groups": [f"g{i % 50}"]} for i in range(100_000)]
    st.put_users(t, users, "csv")
    st.update_meta(t, source="csv", status="ok", users=100_000)
    st.put_source(t, {"kind": "csv", "enabled": True})
    st._has_cache.clear()
    assert _assign(shield, [{"target": {"type": "dept", "id": "D1"}, "rule": "finance"},
                            {"target": {"type": "group", "id": "g7"}, "rule": "finance"}]).status_code == 200
    started = time.time()
    meta = chains.recompute(t)
    took = time.time() - started
    assert meta["users"] == 100_000 and meta["stored"] == 4500
    assert took < 60, took


# ── the effective-policy view ────────────────────────────────────────


def _eff(shield, **params):
    r = shield.get(f"{PS}/effective", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_effective_policy_for_a_department_member_and_their_cfo(org):
    _assign(org)
    jdoe = _eff(org, user=uid(SID[1104]))
    assert jdoe["applies"] and jdoe["match"] == "sid"
    assert jdoe["stages"]["input_guardrails"][KB] == {"enabled": True, "action": "block",
                                                      "from": "dept:finance"}
    assert jdoe["user"]["display"] == "John Doe" and jdoe["tag"] == "dept:finance"
    cfo = _eff(org, user=f"sid:{SID[1105]}", fleet="branch-mumbai")
    assert cfo["stages"]["input_guardrails"][KB]["action"] == "warn"
    assert cfo["stages"]["input_guardrails"][KB]["from"] == "user:cfo"
    assert [c["layer"] for c in cfo["chain"]] == ["fleet", "dept", "user"]


def test_effective_shows_where_global_held_the_floor(org):
    from storage import tenant_store as ts
    _assign(org, [{"target": {"type": "user", "id": uid(SID[1104])}, "rule": "cfo"}])
    # Global tightened after the rule was saved: the rule now asks for less.
    ts.update_tenant(org.tenant_id, {"input_guardrails": {KB: kw(["ssn"], "block")}})
    got = _eff(org, user=uid(SID[1104]))
    assert got["stages"]["input_guardrails"][KB]["action"] == "block"
    assert got["floor_raised"] == [{"stage": "input_guardrails", "guardrail": KB, "asked": "warn",
                                    "kept": "block", "by": "user:cfo"}]


def test_effective_for_a_upn_only_user_says_it_does_not_apply(org):
    _assign(org)
    got = _eff(org, user=uid("", em("priya")), fleet="branch-mumbai")
    assert got["applies"] is False and "UPN" in got["reason"]
    assert [c["layer"] for c in got["chain"]] == ["fleet"]


def test_effective_for_a_laptop_user_not_in_the_directory(org):
    _assign(org)
    got = _eff(org, user="local:guest", fleet="branch-mumbai")
    assert got["applies"] is False and got["user"] == {"key": "local:guest"}
    assert got["stages"]["input_guardrails"][KB]["from"] == "fleet:branch"
    assert org.get(f"{PS}/effective", params={"user": "csv:nobody"}).status_code == 404


def test_effective_says_when_the_stored_chain_is_behind(org):
    _assign(org)
    assert _eff(org, user=uid(SID[1104]))["pending_recompute"] is True
    chains.drain()
    assert _eff(org, user=uid(SID[1104]))["pending_recompute"] is False


def test_no_user_is_the_fleet_and_global_view(org):
    _assign(org)
    got = _eff(org, fleet="branch-mumbai")
    assert got["user"] is None and got["tag"] == "fleet:branch"
    assert _eff(org)["stages"]["input_guardrails"][KB]["from"] == "global"


def test_the_group_picker_route(org):
    rows = org.get(f"{DIR}/groups", params={"q": "trad"}).json()
    assert [g["name"] for g in rows["groups"]] == ["Traders"] and rows["total"] == 1
    assert org.get(f"{DIR}/groups", params={"limit": 0}).status_code == 400
    assert len(org.get(f"{DIR}/groups").json()["groups"]) == 3
