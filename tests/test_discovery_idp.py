"""AI inventory, identity-provider source (docs/specs/discovery-idp-source.md).

Task 1: the `idp_app` observation, catalog matching, grants, users and the
graph. Connectors, poller, routes and portal tests follow in this file."""

import hashlib
import json
import time

import pytest

from core.discovery import catalog as cat
from core.discovery import graph
from core.discovery import inventory as inv

T, OTHER = "idp-acme", "idp-other"
NOW = int(time.time())


@pytest.fixture(autouse=True)
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv("SHIELD_DISCOVERY_HASH_USERS", raising=False)
    ts._fallback_store.clear()
    inv._shield_sync.clear()
    yield ts
    ts._fallback_store.clear()


def app(app_id="11111111-aaaa", name="ChatGPT", hosts=("https://chatgpt.com/aip/callback",), **kw):
    o = {"kind": "idp_app", "idp": "entra", "source_id": "entra-main", "app_id": app_id,
         "name": name, "hosts": list(hosts)}
    o.update(kw)
    return o


# ── matching ──────────────────────────────────────────────────────────


def test_matches_a_catalog_app_by_its_redirect_host():
    r = inv.record(T, "idp", [app()])
    assert r["accepted"] == 1
    e = inv.get(T, "catalog:chatgpt")
    assert e["sources"] == ["idp"] and e["kind"] == "app"


def test_an_unmatched_app_is_dropped_and_never_becomes_a_domain_entry():
    r = inv.record(T, "idp", [app(app_id="22", name="Payroll", hosts=["https://payroll.example.com/sso"])])
    assert r == {"accepted": 0, "dropped": 1, "pending": 0, "events": []}
    assert inv.all_entries(T) == []
    assert not inv._hgetall(f"discovery_pending:{T}")


def test_idp_app_ids_in_a_custom_entry_win_over_hosts(store):
    store.kv_set(f"discovery_catalog:{T}", cat.validate_custom([
        {"id": "inhouse-agent", "name": "Claims agent", "kind": "agent",
         "idp_app_ids": ["entra:33333333-cccc"]}]))
    inv.record(T, "idp", [app(app_id="33333333-cccc", name="whatever", hosts=["https://chatgpt.com"])])
    assert inv.get(T, "catalog:inhouse-agent")["name"] == "Claims agent"
    assert inv.get(T, "catalog:chatgpt") is None


def test_okta_oin_name_matches_idp_app_ids(store):
    store.kv_set(f"discovery_catalog:{T}", cat.validate_custom([
        {"id": "glean-okta", "name": "Glean", "kind": "app", "idp_app_ids": ["okta:glean_sso"]}]))
    inv.record(T, "idp", [app(idp="okta", app_id="0oa1abc", oin_name="glean_sso", hosts=[])])
    assert inv.get(T, "catalog:glean-okta")


def test_the_most_specific_host_wins():
    inv.record(T, "idp", [app(hosts=["https://example.org", "https://acme.glean.com/oauth"])])
    assert inv.get(T, "catalog:glean")


def test_an_idp_labelled_agent_becomes_an_agent_entry():
    inv.record(T, "idp", [app(app_id="ag-1", name="HR helper", hosts=[], agent=True)])
    e = inv.get(T, "idp_agent:entra:ag-1")
    assert e["kind"] == "agent" and e["name"] == "HR helper"


@pytest.mark.parametrize("bad", [
    {"idp": "google"}, {"app_id": ""}, {"app_id": "../../x"}, {"app_id": "a" * 101},
    {"idp": None}])
def test_bad_idp_or_app_id_is_dropped(bad):
    r = inv.record(T, "idp", [app(**bad)])
    assert r["accepted"] == 0 and r["dropped"] == 1


def test_custom_catalog_rejects_a_bad_idp_app_id():
    with pytest.raises(ValueError, match="idp_app_ids"):
        cat.validate_custom([{"id": "x", "name": "X", "kind": "app", "idp_app_ids": ["slack:abc"]}])


def test_builtin_entries_carry_an_idp_app_ids_list():
    assert all(isinstance(e["idp_app_ids"], list) for e in cat.BUILTIN)


# ── users ─────────────────────────────────────────────────────────────


def test_consented_assigned_and_signed_in_users_become_subjects():
    inv.record(T, "idp", [app(users=["JDoe@Contoso.com", "amy@contoso.com"],
                              signins={"bob@contoso.com": NOW - 3600})])
    subs = inv.subjects(T, "catalog:chatgpt")
    assert set(subs) == {"user:jdoe@contoso.com", "user:amy@contoso.com", "user:bob@contoso.com"}
    assert subs["user:bob@contoso.com"] == NOW - 3600
    assert inv.get(T, "catalog:chatgpt")["subjects"]["user"] == 3


def test_users_follow_the_hashing_rule(monkeypatch):
    monkeypatch.setenv("SHIELD_DISCOVERY_HASH_USERS", "true")
    inv.record(T, "idp", [app(users=["jdoe@contoso.com"])])
    want = "user:h:" + hashlib.sha256(f"{T}|jdoe@contoso.com".encode()).hexdigest()[:16]
    assert list(inv.subjects(T, "catalog:chatgpt")) == [want]
    assert "jdoe" not in json.dumps(inv._hgetall(inv._grants_key(T, "catalog:chatgpt")))


def test_users_stop_at_the_subject_cap(monkeypatch):
    monkeypatch.setattr(inv, "SUBJECTS_MAX", 5)
    inv.record(T, "idp", [app(users=[f"u{i}@x.com" for i in range(20)])])
    assert len(inv.subjects(T, "catalog:chatgpt")) == 5


def test_a_sign_in_in_the_future_is_read_as_now():
    inv.record(T, "idp", [app(signins={"a@x.com": NOW + 10 ** 6})])
    assert inv.subjects(T, "catalog:chatgpt")["user:a@x.com"] <= int(time.time())


# ── grants ────────────────────────────────────────────────────────────


def test_a_grant_records_consent_scopes_hints_and_counts():
    inv.record(T, "idp", [app(publisher="OpenAI", verified_publisher=True,
                              grant={"consent": "user", "users_consented": 37, "sso": True,
                                     "scopes": ["Mail.Read", "Files.Read.All", "offline_access", "openid"]},
                              signins={"a@x.com": NOW - 60, "b@x.com": NOW - 40 * 86400})])
    [g] = inv.grants(T, "catalog:chatgpt")
    assert g["consent"] == "user" and g["users_consented"] == 37 and g["sso"] is True
    assert g["resource_hints"] == ["files", "mail", "offline_access"] and g["writes"] is False
    assert g["users_signed_in_30d"] == 1 and g["last_sign_in"] == NOW - 60
    assert g["verified_publisher"] is True and g["publisher"] == "OpenAI"
    assert "signin_users" not in g
    assert inv.get(T, "catalog:chatgpt")["signals"]["idp"] == {
        "idps": ["entra"], "grants": 1, "admin_consent": False, "writes": False,
        "resource_hints": ["files", "mail", "offline_access"]}


def test_a_later_poll_keeps_first_seen_and_merges_sign_ins():
    inv.record(T, "idp", [app(signins={"a@x.com": NOW - 100})], now=NOW - 50)
    inv.record(T, "idp", [app(signins={"b@x.com": NOW - 10}, grant={"consent": "admin"})], now=NOW)
    [g] = inv.grants(T, "catalog:chatgpt", now=NOW)
    assert g["first_seen"] == NOW - 50 and g["last_seen"] == NOW
    assert g["users_signed_in_30d"] == 2 and g["consent"] == "admin"


def test_write_scopes_are_flagged():
    inv.record(T, "idp", [app(grant={"consent": "admin", "scopes": ["Mail.Send", "Files.ReadWrite.All"]})])
    [g] = inv.grants(T, "catalog:chatgpt")
    assert g["writes"] is True and inv.get(T, "catalog:chatgpt")["signals"]["idp"]["writes"] is True


def test_the_same_app_in_two_sources_is_one_entry_with_two_grants():
    inv.record(T, "idp", [app(), app(idp="okta", source_id="okta-prod", app_id="0oa9")])
    gs = inv.grants(T, "catalog:chatgpt")
    assert sorted(g["idp"] for g in gs) == ["entra", "okta"]
    assert len(inv.all_entries(T)) == 1


def test_admin_consent_sorts_first():
    inv.record(T, "idp", [app(app_id="a1", grant={"consent": "user", "users_consented": 500}),
                          app(app_id="a2", grant={"consent": "admin"})])
    assert [g["app_id"] for g in inv.grants(T, "catalog:chatgpt")] == ["a2", "a1"]


def test_grants_stop_at_the_cap(monkeypatch):
    monkeypatch.setattr(inv, "GRANTS_MAX", 2)
    inv.record(T, "idp", [app(app_id=f"a{i}") for i in range(5)])
    assert len(inv.grants(T, "catalog:chatgpt")) == 2


def test_a_grant_older_than_90_days_is_not_listed():
    inv.record(T, "idp", [app()], now=NOW - 91 * 86400)
    assert inv.grants(T, "catalog:chatgpt", now=NOW) == []


def test_bad_grant_fields_are_cleaned():
    inv.record(T, "idp", [app(name="<b>x</b>" * 50, grant={
        "consent": "everyone", "users_consented": "lots", "scopes": ["  ", "Mail.Read", 7] + ["s"] * 80})])
    [g] = inv.grants(T, "catalog:chatgpt")
    assert g["consent"] == "none" and g["users_consented"] == 0
    assert len(g["app_name"]) == 100 and "" not in g["scopes"] and len(g["scopes"]) <= inv.SCOPES_MAX


def test_another_tenant_sees_nothing():
    inv.record(T, "idp", [app(users=["a@x.com"])])
    assert inv.get(OTHER, "catalog:chatgpt") is None
    assert inv.grants(OTHER, "catalog:chatgpt") == []


def test_entries_from_other_sources_are_unchanged():
    inv.record(T, "proxy", [{"kind": "domain", "domain": "chatgpt.com", "subject": {"type": "user", "id": "x"}}])
    before = inv.get(T, "catalog:chatgpt")
    assert "idp" not in before["signals"]
    assert inv.grants(T, "catalog:chatgpt") == []


# ── graph ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("scope,hint", [
    ("Mail.Read", "mail"), ("Calendars.Read.Shared", "calendar"), ("Files.Read.All", "files"),
    ("Sites.Read.All", "sites"), ("Chat.Read", "chat"), ("ChannelMessage.Read.All", "chat"),
    ("OnlineMeetingTranscript.Read.All", "meetings"), ("Directory.Read.All", "directory"),
    ("okta.users.read", "directory"), ("okta.logs.read", "audit_logs"), ("offline_access", "offline_access")])
def test_scope_hints(scope, hint):
    assert graph.scope_hints([scope]) == [hint]


def test_sign_in_scopes_reach_nothing():
    assert graph.scope_hints(["openid", "profile", "email", "User.Read"]) == []


def test_granted_access_is_a_graph_edge():
    inv.record(T, "idp", [app(grant={"scopes": ["Mail.Read", "Files.Read.All"]})])
    g = graph.edges(inv.all_entries(T))
    assert {(x["from"], x["to"], x["relation"]) for x in g["edges"]} == {
        ("catalog:chatgpt", "resource:mail", "granted"), ("catalog:chatgpt", "resource:files", "granted")}
    assert graph.edges(inv.all_entries(T), resource="mail")["edges"] == [
        {"from": "catalog:chatgpt", "to": "resource:mail", "relation": "granted"}]
    assert graph.edges(inv.all_entries(T), client="cursor")["edges"] == []
