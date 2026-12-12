"""The directory store and its CSV source (docs/specs/directory-ad-sync.md, task 1)."""
from __future__ import annotations

import struct
import uuid

import pytest

from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)

DIR = "/v1/tenant/me/directory"
SID_A = "S-1-5-21-1004336348-1177238915-682003330-1104"
SID_B = "S-1-5-21-1004336348-1177238915-682003330-1201"
SID_C = "S-1-5-21-1004336348-1177238915-682003330-1302"

CSV = (
    "sid,upn,mail,display,department,title,enabled,groups\n"
    f"{SID_A},jdoe@ndml.in,john.doe@ndml.in,John Doe,Finance,Analyst,True,Finance;All-Staff\n"
    f"{SID_B},asmith@ndml.in,,Anita Smith,Operations,,True,All-Staff\n"
    f"{SID_C},old@ndml.in,,Old Account,Finance,,False,\n"
)


@pytest.fixture(autouse=True)
def _clean():
    from core.directory import store as st
    st.reset_memory()
    yield
    st.reset_memory()


def _import(shield, body: str, ctype: str = "text/csv"):
    return shield.post(f"{DIR}/import", content=body.encode("utf-8"), headers={"Content-Type": ctype})


def _names(shield, **params):
    r = shield.get(f"{DIR}/users", params=params)
    assert r.status_code == 200, r.text
    return [u["display"] for u in r.json()["users"]]


# ── CSV import ───────────────────────────────────────────────────────


def test_an_import_lists_users_departments_and_groups(shield):
    r = _import(shield, CSV)
    assert r.status_code == 200, r.text
    got = r.json()
    assert (got["added"], got["updated"], got["unchanged"], got["disabled"], got["groups"]) == (3, 0, 0, 1, 2)
    assert got["errors"] == []
    assert sorted(_names(shield)) == ["Anita Smith", "John Doe", "Old Account"]
    assert _names(shield, include_disabled="false", department="finance") == ["John Doe"]
    assert {d["name"]: d["users"] for d in shield.get(f"{DIR}/departments").json()["departments"]} \
        == {"Finance": 2, "Operations": 1}
    st_ = shield.get(f"{DIR}/status").json()
    assert (st_["source"], st_["status"], st_["users"], st_["disabled"], st_["groups"]) == ("csv", "ok", 3, 1, 2)


@pytest.mark.parametrize("q", ["john", "JOHN D", "jdoe@", "john.doe@ndml", "j"])
def test_search_by_name_upn_or_mail_prefix(shield, q):
    _import(shield, CSV)
    assert "John Doe" in _names(shield, q=q)


def test_search_pages_with_a_cursor(shield):
    rows = "".join(f"S-1-5-21-1-2-3-{1000 + i},u{i:03d}@ndml.in,,User {i:03d},Sales,,True,\n"
                   for i in range(25))
    _import(shield, "sid,upn,mail,display,department,title,enabled,groups\n" + rows)
    seen, cursor = [], ""
    while True:
        r = shield.get(f"{DIR}/users", params={"q": "user", "limit": 10, "cursor": cursor}).json()
        seen += [u["display"] for u in r["users"]]
        if not r["next_cursor"]:
            break
        cursor = r["next_cursor"]
    assert sorted(seen) == [f"User {i:03d}" for i in range(25)]


def test_a_user_with_direct_and_nested_groups(shield):
    from core.directory import csv_import, store as st
    _import(shield, CSV)
    tid = shield.tenant_id
    fin, staff = csv_import.group_id("Finance"), csv_import.group_id("All-Staff")
    # Nesting (Entra gives it; CSV does not): Finance sits inside a Company group.
    st.put_groups(tid, [{"id": fin, "name": "Finance", "parents": ["g-company"]},
                        {"id": "g-company", "name": "Company", "parents": [fin]}], "entra")  # a cycle
    uid = csv_import.user_id(SID_A, "jdoe@ndml.in")
    u = shield.get(f"{DIR}/users/{uid}").json()["user"]
    assert u["mail"] == "john.doe@ndml.in" and u["department"] == "Finance" and u["enabled"]
    assert {g["name"] for g in u["groups"]} == {"Finance", "All-Staff"}
    assert {g["name"] for g in u["member_of"]} == {"Finance", "All-Staff", "Company"}
    assert shield.get(f"{DIR}/users/nope").status_code == 404
    assert staff in {g["id"] for g in u["groups"]}


def test_bad_rows_are_reported_by_line_and_good_rows_import(shield):
    body = ("upn,sid,display\n"
            "good@ndml.in,,Good\n"
            "not-an-email,,Bad UPN\n"
            ",S-1-x,Bad SID\n"
            ",,Nothing\n"
            "\n"
            "=cmd|' /C calc'!A0@ndml.in,,Formula\n"
            "fine@ndml.in,,=HYPERLINK(\"http://x\")\n")
    got = _import(shield, body).json()
    assert got["added"] == 2
    assert [e["line"] for e in got["errors"]] == [3, 4, 5, 7]
    assert got["errors"][0]["reason"] == "upn is not name@domain"
    assert "=HYPERLINK(\"http://x\")" in _names(shield)          # stored as text, never evaluated


@pytest.mark.parametrize("body, status", [
    ("display,department\nA,B\n", 400),                          # no sid or upn column
    ("", 400),
    ("upn\nnot-an-email\n", 400),                                  # no valid rows
])
def test_unreadable_files_are_refused(shield, body, status):
    assert _import(shield, body).status_code == status


def test_size_cap(shield, monkeypatch):
    from core.directory import csv_import
    monkeypatch.setattr(csv_import, "MAX_BYTES", 100)
    assert _import(shield, CSV).status_code == 413


def test_a_utf16_export_and_a_multipart_upload(shield):
    r = shield.post(f"{DIR}/import", content=CSV.encode("utf-16"), headers={"Content-Type": "text/csv"})
    assert r.status_code == 200 and r.json()["added"] == 3
    r = shield.post(f"{DIR}/import", files={"file": ("users.csv", CSV.encode(), "text/csv")})
    assert r.status_code == 200 and r.json()["unchanged"] == 3


def test_a_reimport_updates_marks_missing_users_removed_and_keeps_counts(shield):
    _import(shield, CSV)
    second = ("sid,upn,display,department,enabled\n"
              f"{SID_A},jdoe@ndml.in,John Doe,Treasury,True\n"
              f"{SID_C},old@ndml.in,Old Account,Finance,False\n")
    got = _import(shield, second).json()
    assert (got["added"], got["updated"], got["unchanged"], got["removed"]) == (0, 1, 1, 1)
    assert sorted(_names(shield)) == ["John Doe", "Old Account"]   # Anita is removed
    assert {d["name"]: d["users"] for d in shield.get(f"{DIR}/departments").json()["departments"]} \
        == {"Finance": 1, "Treasury": 1}
    assert _names(shield, department="finance") == ["Old Account"]
    assert _names(shield, q="anita") == []
    assert shield.get(f"{DIR}/status").json()["removed"] == 1


def test_refused_while_an_entra_connection_owns_the_directory(shield):
    from core.directory import store as st
    st.put_source(shield.tenant_id, {"kind": "entra", "enabled": True})
    assert _import(shield, CSV).status_code == 409


def test_a_key_without_registry_write_cannot_import(shield, monkeypatch):
    monkeypatch.setenv("SHIELD_REGISTRY_WRITE_SCOPE", "enforce")
    assert _import(shield, CSV).status_code == 403
    assert shield.get(f"{DIR}/users").status_code == 200        # reads stay open


def test_tenants_never_see_each_other(shield, shield_app):
    from starlette.testclient import TestClient
    from storage import tenant_store as ts
    _import(shield, CSV)
    tid = "dx" + uuid.uuid4().hex[:10]
    key = "sk-dx-" + uuid.uuid4().hex
    ts.create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    other = TestClient(shield_app, headers={"X-API-Key": key})
    assert other.get(f"{DIR}/users").json()["users"] == []
    assert other.get(f"{DIR}/users", params={"q": "john"}).json()["users"] == []
    from core.directory import csv_import
    assert other.get(f"{DIR}/users/{csv_import.user_id(SID_A, 'jdoe@ndml.in')}").status_code == 404
    assert other.get(f"{DIR}/departments").json()["departments"] == []


def test_the_kill_switch(shield, monkeypatch):
    monkeypatch.setenv("SHIELD_DIRECTORY", "off")
    assert shield.get(f"{DIR}/users").status_code == 503
    assert _import(shield, CSV).status_code == 503


# ── joining laptop users ─────────────────────────────────────────────


def test_laptop_users_join_by_sid_then_upn_then_mail(shield):
    from core.directory import store as st
    _import(shield, CSV)
    tid = shield.tenant_id
    got = st.resolve(tid, [
        {"key": f"sid:{SID_A}"},                                              # AD SID
        {"key": "local:jdoe", "upn": "asmith@ndml.in"},                        # the laptop's UPN hint
        {"key": "sid:S-1-5-21-9-9-9-9", "upn": "John.Doe@ndml.in"},            # mail
        {"key": f"sid:{SID_C}"},                                               # disabled
        {"key": "local:nobody", "upn": "nobody@ndml.in"}])
    assert got[f"sid:{SID_A}"] == {"id": got[f"sid:{SID_A}"]["id"], "match": "sid",
                                   "email": "john.doe@ndml.in", "display": "John Doe",
                                   "department": "Finance", "enabled": True}
    assert got["local:jdoe"]["display"] == "Anita Smith" and got["local:jdoe"]["match"] == "upn"
    assert got["local:jdoe"]["email"] == "asmith@ndml.in"                      # no mail: the UPN
    assert got["sid:S-1-5-21-9-9-9-9"]["display"] == "John Doe"
    assert got[f"sid:{SID_C}"]["enabled"] is False
    assert "local:nobody" not in got


def test_a_removed_user_still_resolves_for_30_days_then_is_purged(shield):
    from core.directory import store as st
    _import(shield, CSV)
    tid = shield.tenant_id
    _import(shield, "sid,upn\n" + f"{SID_B},asmith@ndml.in\n")
    assert st.resolve(tid, [{"key": f"sid:{SID_A}"}])[f"sid:{SID_A}"]["removed"] is True
    import time
    assert st.purge_removed(tid, now=int(time.time()) + st.REMOVED_KEEP_S + 1) == 2
    assert st.resolve(tid, [{"key": f"sid:{SID_A}"}]) == {}
    assert st.resolve(tid, [{"key": f"sid:{SID_B}"}])                          # kept


def test_a_duplicate_upn_keeps_its_first_owner_and_sids_always_win(shield):
    from core.directory import store as st
    tid = shield.tenant_id
    st.put_users(tid, [{"id": "u1", "upn": "same@ndml.in", "sid": SID_A, "display": "One"}], "entra")
    res = st.put_users(tid, [{"id": "u2", "upn": "same@ndml.in", "sid": SID_B, "display": "Two"}], "entra")
    assert res["dup_keys"] == 1
    got = st.resolve(tid, [{"key": "local:x", "upn": "same@ndml.in"}, {"key": f"sid:{SID_B}"}])
    assert got["local:x"]["display"] == "One" and got[f"sid:{SID_B}"]["display"] == "Two"


def test_a_changed_upn_drops_the_old_key(shield):
    from core.directory import store as st
    tid = shield.tenant_id
    st.put_users(tid, [{"id": "u1", "upn": "old@ndml.in", "display": "One"}], "entra")
    st.put_users(tid, [{"id": "u1", "upn": "new@ndml.in", "display": "One"}], "entra")
    assert st.resolve(tid, [{"key": "local:x", "upn": "old@ndml.in"}]) == {}
    assert st.resolve(tid, [{"key": "local:x", "upn": "new@ndml.in"}])["local:x"]["id"] == "u1"
    assert st.search(tid, "old")[0] == []


def test_an_entra_user_joins_by_the_sid_windows_derives_from_its_object_id(shield):
    from core.directory import store as st
    oid = str(uuid.UUID(bytes_le=struct.pack("<IIII", 1, 2, 3, 4294967295)))
    assert st.entra_sid(oid) == "S-1-12-1-1-2-3-4294967295"
    tid = shield.tenant_id
    st.put_users(tid, [{"id": oid, "upn": "cloud@contoso.com", "display": "Cloud"}], "entra")
    assert st.resolve(tid, [{"key": "sid:S-1-12-1-1-2-3-4294967295"}])[
        "sid:S-1-12-1-1-2-3-4294967295"]["match"] == "sid"
    # A CSV row's id is not an object id, so it gets no derived SID.
    assert all(not k.startswith("sid:S-1-12-1") for k in st.join_keys(
        {"id": oid, "src": "csv"}))


def test_a_group_cycle_terminates_and_the_closure_is_capped(shield, monkeypatch):
    from core.directory import store as st
    tid = shield.tenant_id
    st.put_groups(tid, [{"id": f"g{i}", "name": f"G{i}", "parents": [f"g{i + 1}"]} for i in range(50)]
                  + [{"id": "g50", "name": "G50", "parents": ["g0"]}], "entra")
    assert len(st.transitive(tid, ["g0"])) == 51
    monkeypatch.setattr(st, "TRANSITIVE_MAX", 10)
    assert len(st.transitive(tid, ["g0"])) == 10


def test_values_are_printable_and_capped(shield):
    from core.directory import store as st
    tid = shield.tenant_id
    st.put_users(tid, [{"id": "u1", "display": "A\x00B\nC" + "x" * 500, "upn": "NOT AN EMAIL",
                        "sid": "S-1-x", "groups": [f"g{i}" for i in range(2000)], "extra": "dropped"}],
                 "entra")
    u = st.get_user(tid, "u1")
    assert u["display"].startswith("ABC") and len(u["display"]) == 128
    assert "upn" not in u and "sid" not in u and "extra" not in u
    assert len(u["groups"]) == st.DIRECT_GROUPS_MAX


def test_delete_all_removes_every_directory_key(shield):
    from core.directory import store as st
    _import(shield, CSV)
    tid = shield.tenant_id
    st.delete_all(tid)
    for k in st.all_keys(tid):
        assert st.get_str(k) is None and st.hgetall_str(k) == {} and st.zlex(k, "-", "+", 5) == []
