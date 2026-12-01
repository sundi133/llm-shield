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


# ── task 2: Entra connector, poll, poller ─────────────────────────────

import base64  # noqa: E402
from urllib.parse import parse_qs, unquote, urlsplit  # noqa: E402

import httpx  # noqa: E402

from core.discovery import idp, idp_poller  # noqa: E402
from core.discovery import idp_sources as src  # noqa: E402

SECRET = "entra-client-secret-value-123"
CHATGPT_SP, GLEAN_SP, PAYROLL_SP, AGENT_SP = "sp-chatgpt", "sp-glean", "sp-payroll", "sp-agent"
FILES_ROLE = "01d4889c-1287-42c6-ac1f-5d1e02578ef6"


class FakeGraph:
    """Just enough of Microsoft Graph and the Entra token endpoint."""

    def __init__(self):
        self.sps = [
            {"id": CHATGPT_SP, "appId": "app-chatgpt", "displayName": "ChatGPT", "publisherName": "OpenAI",
             "verifiedPublisher": {"displayName": "OpenAI", "verifiedPublisherId": "123"},
             "homepage": None, "replyUrls": ["https://chatgpt.com/aip/callback"],
             "preferredSingleSignOnMode": None},
            {"id": PAYROLL_SP, "appId": "app-payroll", "displayName": "Payroll",
             "replyUrls": ["https://payroll.example.com/cb"]},
            {"id": GLEAN_SP, "appId": "app-glean", "displayName": "Glean", "homepage": "https://acme.glean.com",
             "replyUrls": [], "preferredSingleSignOnMode": "saml"},
        ]
        self.grants = [
            {"clientId": CHATGPT_SP, "consentType": "Principal", "principalId": "u1",
             "scope": "Mail.Read offline_access"},
            {"clientId": CHATGPT_SP, "consentType": "Principal", "principalId": "u2", "scope": "Files.Read.All"},
            {"clientId": PAYROLL_SP, "consentType": "AllPrincipals", "scope": "User.Read"},
            {"clientId": GLEAN_SP, "consentType": "AllPrincipals", "scope": "Sites.Read.All"},
        ]
        self.app_perms = {GLEAN_SP: [{"appRoleId": FILES_ROLE, "resourceDisplayName": "Microsoft Graph"}]}
        self.assigned = {GLEAN_SP: [{"principalType": "User", "principalId": "u3"},
                                    {"principalType": "Group", "principalId": "g1"}]}
        self.users = {"u1": "JDoe@Contoso.com", "u2": "amy@contoso.com", "u3": "bob@contoso.com"}
        self.signins = {"app-chatgpt": [{"userPrincipalName": "carl@contoso.com",
                                         "createdDateTime": "2026-11-29T10:00:00Z"}]}
        self.agents = [{"id": AGENT_SP, "appId": "app-hr-agent", "displayName": "HR helper"}]
        self.status: dict = {}           # path suffix -> status code, always
        self.once: dict = {}             # path suffix -> [status, ...] served first
        self.calls: list = []
        self.page = 2

    def _fail(self, path):
        for k, codes in self.once.items():
            if path.endswith(k) and codes:
                return codes.pop(0)
        for k, code in self.status.items():
            if path.endswith(k):
                return code
        return None

    def __call__(self, req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        path = unquote(req.url.path)
        self.calls.append((req.method, url))
        code = self._fail(path)
        if code:
            return httpx.Response(code, json={"error": {"code": f"E{code}", "message": "secret " + SECRET}},
                                  headers={"Retry-After": "2"} if code == 429 else {})
        if path.endswith("/oauth2/v2.0/token"):
            assert parse_qs(req.content.decode())["client_secret"] == [SECRET]
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        assert req.headers.get("authorization") == "Bearer tok"
        q = parse_qs(urlsplit(url).query)
        if path == "/v1.0/servicePrincipals":
            skip = int(q.get("skip", ["0"])[0])
            body = {"value": self.sps[skip:skip + self.page]}
            if skip + self.page < len(self.sps):
                body["@odata.nextLink"] = f"https://graph.microsoft.com/v1.0/servicePrincipals?skip={skip + self.page}"
            return httpx.Response(200, json=body)
        if path == "/beta/servicePrincipals/microsoft.graph.agentIdentity":
            if self.agents is None:
                return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound"}})
            return httpx.Response(200, json={"value": self.agents})
        if path == "/v1.0/oauth2PermissionGrants":
            return httpx.Response(200, json={"value": self.grants})
        if path.startswith("/v1.0/servicePrincipals(appId="):
            return httpx.Response(200, json={"id": "sp-graph",
                                             "appRoles": [{"id": FILES_ROLE, "value": "Files.Read.All"}]})
        if path.endswith("/appRoleAssignments"):
            return httpx.Response(200, json={"value": self.app_perms.get(path.split("/")[3], [])})
        if path.endswith("/appRoleAssignedTo"):
            return httpx.Response(200, json={"value": self.assigned.get(path.split("/")[3], [])})
        if path == "/v1.0/directoryObjects/getByIds":
            ids = json.loads(req.content)["ids"]
            return httpx.Response(200, json={"value": [{"id": i, "userPrincipalName": self.users[i]}
                                                       for i in ids if i in self.users]})
        if path == "/v1.0/auditLogs/signIns":
            app_id = q["$filter"][0].split("appId eq '")[1].rstrip("'")
            return httpx.Response(200, json={"value": self.signins.get(app_id, [])})
        return httpx.Response(404, json={"error": {"code": "NotFound"}})


@pytest.fixture
def vault(monkeypatch):
    from core.secret_vault.keyprovider import _reset_provider_for_tests
    monkeypatch.setenv("SECRET_VAULT_ENABLED", "true")
    monkeypatch.setenv("SECRET_VAULT_KEY_PROVIDER", "software")
    monkeypatch.setenv("SECRET_VAULT_KEK", base64.b64encode(b"k" * 32).decode())
    _reset_provider_for_tests()
    yield
    _reset_provider_for_tests()


def entra_source(tenant=T, sid="entra-main", **kw):
    from storage import vault_store
    rec = src.validate_new({"idp": "entra", "source_id": sid, "client_id": "client-1",
                            "entra_tenant": "contoso.onmicrosoft.com", **kw}, src.list_sources(tenant))
    rec["created_at"] = NOW
    src.put_source(tenant, rec)
    vault_store.create_vault_entry(tenant, rec["secret_ref"], SECRET, [src.credential_binding(rec)])
    return rec


def poll(fake, tenant=T, sid="entra-main", sleeps=None, now=NOW):
    return idp.poll_source(tenant, sid, transport=httpx.MockTransport(fake), now=now,
                           sleep=(sleeps.append if sleeps is not None else (lambda s: None)))


def test_entra_poll_records_matched_apps_grants_users_and_agents(vault):
    entra_source()
    r = poll(FakeGraph())
    assert r["ok"] and r["counts"] == {"apps": 3, "matched": 2, "agents": 1, "grants": 2, "users": 3}
    assert {e["id"] for e in inv.all_entries(T)} == {
        "catalog:chatgpt", "catalog:glean", "idp_agent:entra:app-hr-agent"}
    [chat] = inv.grants(T, "catalog:chatgpt", now=NOW)
    assert chat["consent"] == "user" and chat["users_consented"] == 2
    assert chat["scopes"] == ["Files.Read.All", "Mail.Read", "offline_access"]
    assert chat["verified_publisher"] is True and chat["publisher"] == "OpenAI"
    assert set(inv.subjects(T, "catalog:chatgpt")) == {
        "user:jdoe@contoso.com", "user:amy@contoso.com", "user:carl@contoso.com"}
    [glean] = inv.grants(T, "catalog:glean", now=NOW)
    assert glean["consent"] == "admin" and glean["sso"] is True and glean["users_assigned"] == 1
    assert glean["scopes"] == ["Files.Read.All", "Sites.Read.All"]
    assert inv.get(T, "idp_agent:entra:app-hr-agent")["kind"] == "agent"
    s = src.get_source(T, "entra-main")
    assert s["last_ok_at"] == NOW and s["last_error"] == "" and s["notes"] == []
    assert src.get_cursor(T, "entra-main") == NOW


def test_only_matched_apps_are_read_in_detail(vault):
    entra_source()
    fake = FakeGraph()
    poll(fake)
    assert [u for _, u in fake.calls if PAYROLL_SP in u or "app-payroll" in u] == []


def test_sign_ins_are_filtered_by_app_on_the_server_and_start_at_the_cursor(vault):
    entra_source()
    src.set_cursor(T, "entra-main", NOW - 3600)
    fake = FakeGraph()
    poll(fake)
    q = sorted(unquote(u) for _, u in fake.calls if "auditLogs/signIns" in u)
    assert len(q) == 2                                    # one query per matched app
    assert "appId eq 'app-chatgpt'" in q[0] and "appId eq 'app-glean'" in q[1]
    assert all(idp._iso(NOW - 3600) in x for x in q)


def test_first_poll_looks_back_30_days_at_most(vault):
    entra_source()
    fake = FakeGraph()
    poll(fake)
    q = [unquote(u) for _, u in fake.calls if "auditLogs/signIns" in u][0]
    assert idp._iso(NOW - 30 * 86400) in q


def test_signins_off_skips_the_audit_log(vault):
    entra_source(signins=False)
    fake = FakeGraph()
    poll(fake)
    assert not [u for _, u in fake.calls if "auditLogs" in u]
    assert src.get_cursor(T, "entra-main") == 0


@pytest.mark.parametrize("path,note", [
    ("/oauth2PermissionGrants", "DelegatedPermissionGrant.Read.All"),
    ("/auditLogs/signIns", "AuditLog.Read.All"),
    ("/directoryObjects/getByIds", "User.Read.All"),
    ("/appRoleAssignedTo", "Application.Read.All")])
def test_a_missing_permission_skips_one_read_and_says_which(vault, path, note):
    entra_source()
    fake = FakeGraph()
    fake.status[path] = 403
    r = poll(fake)
    assert r["ok"] and any(note in n for n in r["notes"])
    assert inv.get(T, "catalog:chatgpt") is not None
    if path == "/auditLogs/signIns":
        assert src.get_cursor(T, "entra-main") == 0


def test_agent_identities_missing_is_a_note_not_an_error(vault):
    entra_source()
    fake = FakeGraph()
    fake.agents = None
    r = poll(fake)
    assert r["ok"] and any("agent identities" in n for n in r["notes"])


def test_service_principal_listing_forbidden_is_an_error(vault):
    entra_source()
    inv.record(T, "proxy", [{"kind": "domain", "domain": "chatgpt.com"}])
    before = inv.all_entries(T)
    fake = FakeGraph()
    fake.status["/v1.0/servicePrincipals"] = 403
    assert poll(fake)["error"] == "permission"
    assert inv.all_entries(T) == before
    assert src.get_source(T, "entra-main")["last_error"].startswith("permission")


def test_a_bad_secret_is_a_token_error_and_one_event_a_day(vault):
    entra_source()
    fake = FakeGraph()
    fake.status["/oauth2/v2.0/token"] = 401
    assert poll(fake)["error"] == "token"
    assert poll(fake, now=NOW + 3600)["error"] == "token"
    evs = [e for e in inv.events(T) if e["type"] == "discovery_source_error"]
    assert len(evs) == 1 and evs[0]["error"] == "token"
    assert inv.all_entries(T) == []


def test_rate_limit_waits_once_then_gives_up(vault):
    entra_source()
    fake = FakeGraph()
    fake.once["/oauth2PermissionGrants"] = [429]
    sleeps = []
    assert poll(fake, sleeps=sleeps)["ok"]
    assert sleeps == [2.0]
    fake.status["/v1.0/servicePrincipals"] = 429
    assert poll(fake, sleeps=[])["error"] == "rate_limited"


def test_a_next_link_to_another_host_is_not_followed(vault):
    entra_source()
    fake = FakeGraph()

    def evil(req):
        resp = fake(req)
        if unquote(req.url.path) == "/v1.0/servicePrincipals":
            body = resp.json()
            body["@odata.nextLink"] = "https://evil.example/steal"
            return httpx.Response(200, json=body)
        return resp
    poll(evil)
    assert not [u for _, u in fake.calls if "evil.example" in u]


def test_http_refuses_hosts_outside_the_source_and_redirects():
    h = idp.Http(["graph.microsoft.com"], transport=httpx.MockTransport(
        lambda r: httpx.Response(302, headers={"Location": "https://evil.example/"})))
    with pytest.raises(idp.IdpError) as e:
        h.request("GET", "https://evil.example/x")
    assert e.value.code == "config"
    with pytest.raises(idp.IdpError) as e:
        h.request("GET", "https://graph.microsoft.com/v1.0/x")
    assert e.value.code == "unreachable"
    with pytest.raises(idp.IdpError):
        h.request("GET", "http://graph.microsoft.com/v1.0/x")


def test_the_secret_never_reaches_status_events_or_logs(vault, caplog):
    entra_source()
    fake = FakeGraph()
    fake.status["/oauth2/v2.0/token"] = 400
    with caplog.at_level("DEBUG"):
        poll(fake)
    blob = json.dumps(src.list_sources(T)) + json.dumps(inv.events(T)) + caplog.text
    assert SECRET not in blob


def test_a_missing_vault_entry_stops_the_poll(vault):
    from storage import vault_store
    entra_source()
    vault_store.delete_vault_entry(T, "idp:entra-main")
    assert poll(FakeGraph())["error"] == "credential"
    assert "connect the source again" in src.get_source(T, "entra-main")["last_error"]


def test_a_source_removed_mid_poll_writes_nothing(vault, monkeypatch):
    entra_source()
    real = idp.Entra.collect

    def collect_then_remove(self, cursor):
        out = real(self, cursor)
        src.delete_source(T, "entra-main")
        return out
    monkeypatch.setattr(idp.Entra, "collect", collect_then_remove)
    assert poll(FakeGraph())["error"] == "gone"
    assert inv.all_entries(T) == []
    assert src.get_source(T, "entra-main") is None


def test_poll_is_tenant_scoped(vault):
    entra_source()
    poll(FakeGraph())
    assert inv.all_entries(OTHER) == []
    assert src.list_sources(OTHER) == []
    assert idp.poll_source(OTHER, "entra-main")["error"] == "gone"


def test_poller_polls_due_sources_once_per_window(vault):
    entra_source()
    entra_source(tenant=OTHER, sid="other-src")
    fake = FakeGraph()
    assert idp_poller.tick(NOW, transport=httpx.MockTransport(fake)) == 2
    assert idp_poller.tick(NOW + 60, transport=httpx.MockTransport(fake)) == 0       # not due
    src.update_status(T, "entra-main", last_poll_at=0)
    assert idp_poller.tick(NOW + 120, transport=httpx.MockTransport(fake)) == 0      # same window
    assert inv.get(OTHER, "catalog:chatgpt") is not None


def test_poller_skips_disabled_sources_and_the_kill_switch(vault, monkeypatch):
    entra_source()
    src.update_status(T, "entra-main", enabled=False)
    assert idp_poller.due(T, NOW) == []
    src.update_status(T, "entra-main", enabled=True)
    monkeypatch.setenv("SHIELD_DISCOVERY_IDP", "off")
    assert idp_poller.tick(NOW, transport=httpx.MockTransport(FakeGraph())) == 0
    assert idp_poller.start() is False


def test_deleting_the_last_source_drops_the_tenant_from_the_poll_set(vault):
    entra_source()
    assert src.tenants() == [T]
    assert src.delete_source(T, "entra-main") is True
    assert src.tenants() == []
