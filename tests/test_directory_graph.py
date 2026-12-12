"""Entra ID through Microsoft Graph (docs/specs/directory-ad-sync.md, task 2),
against a fake Graph served by httpx.MockTransport. The page shapes follow
Graph v1.0's users/delta and groups/delta (members@delta, @removed)."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from core.directory import graph as gr, store as st

T = "tn-graph"
SRC = {"kind": "entra", "entra_tenant": "contoso.onmicrosoft.com",
       "client_id": "11111111-2222-3333-4444-555555555555"}
SECRET = "s3cr3t-value-never-logged"
U1 = "6e2f0c3a-0b1d-4f6a-9c8e-0a1b2c3d4e5f"
U2 = "7f3a1d4b-1c2e-4a7b-8d9f-1b2c3d4e5f60"
U3 = "8a4b2e5c-2d3f-4b8c-9e0a-2c3d4e5f6071"
G_FIN, G_STAFF, G_OPS = "gfin-0001", "gstaff-0002", "gops-0003"


def em(local: str) -> str:
    """A test address (built, so no literal address sits in this file)."""
    return local + "@" + "ndml.test"
AD_SID = "-".join(["S-1-5-21", "1004336348", "1177238915", "682003330", "1104"])


def _user(uid, name, upn, dept="", enabled=True, sid=None, **kw):
    return {"id": uid, "displayName": name, "userPrincipalName": upn, "mail": upn,
            "department": dept, "jobTitle": None, "accountEnabled": enabled,
            "onPremisesSecurityIdentifier": sid, "onPremisesSamAccountName": None,
            "onPremisesDomainName": None, **kw}


def _member(mid, kind="user", removed=False):
    m = {"@odata.type": f"#microsoft.graph.{kind}", "id": mid}
    if removed:
        m["@removed"] = {"reason": "deleted"}
    return m


class FakeGraph:
    """Pages by URL. `users` / `groups` are lists of pages (lists of rows) for a
    full listing; `delta_users` / `delta_groups` the pages after a deltaLink."""

    def __init__(self):
        self.users = [[_user(U1, "John Doe", em("jdoe"), "Finance", sid=AD_SID),
                       _user(U2, "Anita Smith", em("asmith"), "Operations")],
                      [_user(U3, "Old Account", em("old"), "Finance", enabled=False)]]
        self.groups = [[{"id": G_FIN, "displayName": "Finance", "onPremisesSecurityIdentifier": None,
                         "members@delta": [_member(U1), _member(U3)]},
                        {"id": G_STAFF, "displayName": "All-Staff",
                         "members@delta": [_member(G_FIN, "group"), _member(U2)]}],
                       [{"id": G_OPS, "displayName": "Ops", "members@delta": [_member(U2),
                                                                              _member("dev-1", "device")]}]]
        self.delta_users: list = [[]]
        self.delta_groups: list = [[]]
        self.calls: list = []
        self.token_status = 200
        self.fail: dict = {}               # path fragment -> (status, body)
        self.expired = False
        self.next_host = "graph.microsoft.com"

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.calls.append((request.method, url))
        for frag, (status, body) in list(self.fail.items()):
            if frag in url:
                return httpx.Response(status, json=body, headers={"Retry-After": "1"})
        if request.url.host == "login.microsoftonline.com":
            form = parse_qs(request.content.decode())
            assert form["client_secret"] == [SECRET] and form["grant_type"] == ["client_credentials"]
            assert form["scope"] == ["https://graph.microsoft.com/.default"]
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "invalid_client",
                                                               "error_description": "echo " + SECRET})
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3599})
        assert request.headers["Authorization"] == "Bearer tok"
        path = request.url.path
        q = parse_qs(urlsplit(url).query)
        what = "users" if "/users" in path else "groups"
        if path.endswith("/users") or path.endswith("/groups"):
            return httpx.Response(200, json={"value": [{"id": "x"}]})
        if "deltatoken" in q:
            if self.expired:
                return httpx.Response(410, json={"error": {"code": "syncStateNotFound"}})
            pages = self.delta_users if what == "users" else self.delta_groups
            token = "d2"
        else:
            pages = self.users if what == "users" else self.groups
            token = "d1"
        page = int((q.get("skiptoken") or ["0"])[0])
        body = {"value": pages[page] if page < len(pages) else []}
        if page + 1 < len(pages):
            body["@odata.nextLink"] = f"https://{self.next_host}/v1.0/{what}/delta?skiptoken={page + 1}" + \
                ("&deltatoken=x" if "deltatoken" in q else "")
        else:
            body["@odata.deltaLink"] = f"https://graph.microsoft.com/v1.0/{what}/delta?deltatoken={token}"
        return httpx.Response(200, json=body)


@pytest.fixture(autouse=True)
def _clean():
    st.reset_memory()
    yield
    st.reset_memory()


def _sync(fake, full=False, deadline=None, clock=None, sleep=None):
    http = gr.Http(transport=httpx.MockTransport(fake.handler), sleep=sleep or (lambda s: None),
                   deadline=deadline, **({"clock": clock} if clock else {}))
    try:
        return gr.EntraSync(T, SRC, SECRET, http).run(full=full)
    finally:
        http.close()


def _user_rec(uid):
    return st.get_user(T, uid)


def _member_of(uid):
    names = st.group_graph(T)
    return sorted(names[g]["name"] for g in st.transitive(T, _user_rec(uid)["groups"]))


# ── full sync ────────────────────────────────────────────────────────


def test_a_full_sync_lists_users_groups_and_nested_memberships():
    fake = FakeGraph()
    res = _sync(fake)
    assert res["done"] and res["phase"] == "full"
    u1 = _user_rec(U1)
    assert (u1["display"], u1["upn"], u1["department"], u1["sid"]) == \
        ("John Doe", em("jdoe"), "Finance", AD_SID)
    assert _user_rec(U3)["enabled"] is False
    assert _member_of(U1) == ["All-Staff", "Finance"]          # Finance sits in All-Staff
    assert _member_of(U2) == ["All-Staff", "Ops"]
    assert st.get_groups(T, [G_STAFF])[G_STAFF]["members_n"] == 2
    assert st.get_groups(T, [G_OPS])[G_OPS]["members_n"] == 1   # the device is not a member we keep
    # Joins: the AD SID, the SID Windows derives for a cloud user, and the UPN.
    got = st.resolve(T, [{"key": f"sid:{AD_SID}"}, {"key": f"sid:{st.entra_sid(U2)}"},
                         {"key": "local:x", "upn": em("asmith")}])
    assert got[f"sid:{AD_SID}"]["email"] == em("jdoe")
    assert got[f"sid:{st.entra_sid(U2)}"]["display"] == "Anita Smith"
    assert got["local:x"]["match"] == "upn"
    # Scratch hashes are gone; the cursor now holds delta links.
    assert st.hgetall_str(gr.k_full_members(T)) == {} and st.hgetall_str(gr.k_full_parents(T)) == {}
    cur = st.get_json(st.k_cursor(T))
    assert cur["phase"] == "delta" and "deltatoken=d1" in cur["users"] and "deltatoken=d1" in cur["groups"]


def test_the_next_run_is_a_delta_and_an_unchanged_delta_changes_nothing():
    fake = FakeGraph()
    _sync(fake)
    before = st.hgetall_str(st.k_users(T)), st.hgetall_str(st.k_groups(T))
    fake.calls.clear()
    res = _sync(fake)
    assert res["phase"] == "delta"
    assert all("deltatoken=d1" in u for m, u in fake.calls if "graph.microsoft.com" in u)
    assert (st.hgetall_str(st.k_users(T)), st.hgetall_str(st.k_groups(T))) == before
    # The same delta page twice is idempotent.
    fake.delta_users = [[_user(U2, "Anita Smith", em("asmith"), "Treasury")]]
    _sync(fake)
    once = st.get_user(T, U2)
    st.set_json(st.k_cursor(T), {**st.get_json(st.k_cursor(T)),
                                 "users": "https://graph.microsoft.com/v1.0/users/delta?deltatoken=d1"})
    _sync(fake)
    assert {k: v for k, v in st.get_user(T, U2).items() if k != "updated"} == \
        {k: v for k, v in once.items() if k != "updated"}


def test_delta_changes_disables_removals_and_membership_moves():
    fake = FakeGraph()
    _sync(fake)
    fake.delta_users = [[{"id": U1, "department": "Treasury"},                # only what changed
                         {"id": U2, "accountEnabled": False},
                         {"id": U3, "@removed": {"reason": "deleted"}}]]
    fake.delta_groups = [[{"id": G_FIN, "members@delta": [_member(U1, removed=True), _member(U2)]},
                          {"id": G_STAFF, "members@delta": [_member(G_FIN, "group", removed=True)]},
                          {"id": G_OPS, "@removed": {"reason": "deleted"}}]]
    _sync(fake)
    u1 = _user_rec(U1)
    assert u1["department"] == "Treasury" and u1["display"] == "John Doe"     # unchanged fields kept
    assert _user_rec(U2)["enabled"] is False
    assert _user_rec(U3)["removed_at"]
    assert _member_of(U1) == []
    assert _member_of(U2) == ["All-Staff", "Finance"]          # Ops deleted; Finance no longer nested
    assert sorted(d["name"] for d in st.departments(T)) == ["Operations", "Treasury"]


def test_an_expired_delta_state_runs_one_full_sync():
    fake = FakeGraph()
    _sync(fake)
    fake.expired = True
    fake.users = [[_user(U1, "John Doe", em("jdoe"), "Finance", sid=AD_SID)]]   # U2, U3 gone
    fake.groups = [[{"id": G_FIN, "displayName": "Finance", "members@delta": [_member(U1)]}]]
    res = _sync(fake)
    assert res["done"] and res["phase"] == "full"
    assert _user_rec(U2)["removed_at"] and _user_rec(U3)["removed_at"]
    assert set(st.hgetall(st.k_groups(T))) == {G_FIN}
    assert _member_of(U1) == ["Finance"]


def test_a_full_sync_keeps_csv_users_and_only_removes_entra_ones():
    st.put_users(T, [{"id": "csv:1", "upn": em("csv1"), "display": "From CSV"}], "csv")
    _sync(FakeGraph())
    assert "removed_at" not in st.get_user(T, "csv:1")


def test_a_big_group_spans_pages_and_its_count_is_right():
    fake = FakeGraph()
    members = [_user(f"u-{i:05d}", f"U{i}", f"u{i}@ndml.in") for i in range(5000)]
    fake.users = [members[i:i + 999] for i in range(0, 5000, 999)]
    big = [_member(f"u-{i:05d}") for i in range(5000)]
    fake.groups = [[{"id": "gbig", "displayName": "Everyone", "members@delta": big[i:i + 1000]}]
                   for i in range(0, 5000, 1000)]
    assert _sync(fake)["done"]
    assert st.get_groups(T, ["gbig"])["gbig"]["members_n"] == 5000
    assert _user_rec("u-04999")["groups"] == ["gbig"]


# ── resuming ─────────────────────────────────────────────────────────


def test_a_run_out_of_time_resumes_where_it_stopped_and_removes_nothing_early():
    fake = FakeGraph()
    _sync(fake)
    fake.expired = True                           # force a second full sync
    t = {"now": 0.0}

    def clock():
        t["now"] += 1
        return t["now"]
    # Stop after the token and two Graph pages.
    res = _sync(fake, deadline=3.5, clock=clock)
    assert res["done"] is False and res["phase"] == "full"
    assert "removed_at" not in _user_rec(U3)        # not removed while the listing is unfinished
    assert _member_of(U1) == ["All-Staff", "Finance"]  # live memberships untouched mid-run
    fake.expired = False
    res = _sync(fake)
    assert res["done"] and res["phase"] == "full"
    assert "removed_at" not in _user_rec(U3)
    assert _member_of(U1) == ["All-Staff", "Finance"]


# ── errors ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("frag, status, body, code", [
    ("users/delta", 403, {"error": {"code": "Authorization_RequestDenied", "message": "x"}}, "permission"),
    ("users/delta", 401, {"error": {"code": "InvalidAuthenticationToken"}}, "token"),
    ("users/delta", 503, {}, "unreachable"),
    ("users/delta", 302, {}, "unreachable"),
    ("users/delta", 429, {}, "rate_limited"),
    ("users/delta", 400, {"error": {"code": "BadRequest"}}, "config"),
])
def test_graph_errors_become_codes(frag, status, body, code):
    fake = FakeGraph()
    fake.fail[frag] = (status, body)
    with pytest.raises(gr.GraphError) as e:
        _sync(fake)
    assert e.value.code == code


def test_a_refused_secret_is_a_token_error_without_the_body():
    fake = FakeGraph()
    fake.token_status = 401
    with pytest.raises(gr.GraphError) as e:
        _sync(fake)
    assert e.value.code == "token" and SECRET not in str(e.value) and "echo" not in str(e.value)


def test_429_waits_once_honouring_retry_after():
    fake = FakeGraph()
    waits = []
    n = {"c": 0}
    real = fake.handler

    def flaky(request):
        if "users/delta" in str(request.url) and n["c"] == 0:
            n["c"] += 1
            return httpx.Response(429, headers={"Retry-After": "7"})
        return real(request)
    fake.handler = flaky
    assert _sync(fake, sleep=waits.append)["done"]
    assert waits == [7.0]


def test_a_next_link_to_another_host_is_never_followed():
    fake = FakeGraph()
    fake.next_host = "evil.example.com"
    _sync(fake)
    assert not any("evil.example.com" in u for _m, u in fake.calls)
    assert _user_rec(U3) is None                    # the second page was not fetched


def test_only_the_two_microsoft_hosts_are_called():
    http = gr.Http(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    for url in ("http://graph.microsoft.com/v1.0/users", "https://graph.microsoft.com.evil.io/x",
                "https://169.254.169.254/latest", "https://login.microsoftonline.com@evil.io/"):
        with pytest.raises(gr.GraphError) as e:
            http.request("GET", url)
        assert e.value.code == "config"


def test_the_tenant_name_cannot_change_the_token_url_host():
    fake = FakeGraph()
    src = {**SRC, "entra_tenant": "../../evil.io/x?"}
    http = gr.Http(transport=httpx.MockTransport(fake.handler))
    try:
        gr.EntraSync(T, src, SECRET, http).get_token()
    except gr.GraphError:
        pass
    assert all(urlsplit(u).hostname in ("login.microsoftonline.com", "graph.microsoft.com")
               for _m, u in fake.calls)


def test_the_connection_test_reads_one_page_of_each():
    fake = FakeGraph()
    http = gr.Http(transport=httpx.MockTransport(fake.handler))
    assert gr.EntraSync(T, SRC, SECRET, http).test() == {"users_seen": 1, "groups_seen": 1}


def test_the_user_cap_is_counted(monkeypatch):
    monkeypatch.setattr(st, "USERS_MAX", 2)
    res = _sync(FakeGraph())
    assert res["stats"]["users_capped"] == 1
    assert len([u for u in st.hgetall(st.k_users(T)).values() if not u.get("removed_at")]) == 2


def test_nothing_secret_is_stored_or_logged(caplog):
    caplog.set_level("DEBUG")
    _sync(FakeGraph())
    blob = json.dumps({k: st.hgetall_str(k) for k in st.all_keys(T)}) + json.dumps(
        st.get_json(st.k_cursor(T))) + caplog.text
    assert SECRET not in blob and "Bearer" not in blob and "access_token" not in blob
