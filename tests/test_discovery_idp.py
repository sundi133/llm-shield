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
    day = NOW - NOW % 86400          # both polls in one UTC day, whatever the hour
    assert poll(fake, now=day + 60)["error"] == "token"
    assert poll(fake, now=day + 3600)["error"] == "token"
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


def _inside_one_window(t: int, span: int, every: int = src.INTERVAL_DEFAULT_S) -> int:
    """`t`, moved back just enough that t..t+span stays inside one lock window
    (claim() keys the lock on now // every). With NOW from the wall clock, a
    run in the last `span` seconds before 00:00/06:00/12:00/18:00 UTC would
    otherwise cross into the next window and poll again."""
    room = every - (t % every)
    return t if room > span else t - (span - room + 1)


def test_poller_polls_due_sources_once_per_window(vault):
    entra_source()
    entra_source(tenant=OTHER, sid="other-src")
    fake = FakeGraph()
    t0 = _inside_one_window(NOW, 120)
    assert idp_poller.tick(t0, transport=httpx.MockTransport(fake)) == 2
    assert idp_poller.tick(t0 + 60, transport=httpx.MockTransport(fake)) == 0        # not due
    src.update_status(T, "entra-main", last_poll_at=0)
    assert idp_poller.tick(t0 + 120, transport=httpx.MockTransport(fake)) == 0       # same window
    assert inv.get(OTHER, "catalog:chatgpt") is not None


@pytest.mark.parametrize("offset", [0, 1, 60, 21_480, 21_481, 21_540, 21_599])
def test_poller_window_holds_at_any_time_of_day(vault, offset):
    """The flake above, pinned: NOW anywhere in a window, including the last
    two minutes before it rolls over."""
    every = src.INTERVAL_DEFAULT_S
    start = (NOW // every) * every
    t0 = _inside_one_window(start + offset, 120)
    assert t0 // every == (t0 + 120) // every
    assert abs(t0 - (start + offset)) <= 121                                       # stays near the clock
    entra_source()
    fake = FakeGraph()
    assert idp_poller.tick(t0, transport=httpx.MockTransport(fake)) == 1
    src.update_status(T, "entra-main", last_poll_at=0)
    assert idp_poller.tick(t0 + 120, transport=httpx.MockTransport(fake)) == 0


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


# ── task 3: Okta connector ────────────────────────────────────────────

ORG = "https://acme.okta.com"


@pytest.fixture(scope="module")
def rsa_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return pem, key.public_key()


class FakeOkta:
    def __init__(self, public_key):
        self.pub = public_key
        self.apps = [
            {"id": "0oa-chat", "name": "openai_chatgpt", "label": "ChatGPT Enterprise", "status": "ACTIVE",
             "signOnMode": "SAML_2_0", "settings": {"signOn": {"ssoAcsUrl": "https://auth0.openai.com/login/callback",
                                                               "audience": "https://chatgpt.com"}}},
            {"id": "0oa-hr", "name": "workday", "label": "Workday", "status": "ACTIVE", "signOnMode": "SAML_2_0",
             "settings": {"signOn": {"ssoAcsUrl": "https://wd5.myworkday.com/acme/login-saml.htmld"}}},
            {"id": "0oa-agent", "name": "oidc_client", "label": "Claims agent", "status": "ACTIVE",
             "signOnMode": "OPENID_CONNECT",
             "settings": {"oauthClient": {"redirect_uris": ["https://claims.glean.com/cb"]}}},
            {"id": "0oa-old", "name": "x", "label": "Old Glean", "status": "INACTIVE",
             "settings": {"oauthClient": {"redirect_uris": ["https://old.glean.com/cb"]}}},
        ]
        self.users = {"0oa-chat": [{"credentials": {"userName": "JDoe@acme.com"}},
                                   {"profile": {"email": "amy@acme.com"}}]}
        self.grants = {"0oa-agent": [{"scopeId": "okta.users.read", "status": "ACTIVE"},
                                     {"scopeId": "okta.groups.manage", "status": "REVOKED"}]}
        self.logs = [
            {"published": "2026-11-29T09:00:00.000Z", "actor": {"alternateId": "carl@acme.com"},
             "target": [{"type": "AppInstance", "id": "0oa-chat"}]},
            {"published": "2026-11-29T10:00:00.000Z", "actor": {"alternateId": "dan@acme.com"},
             "target": [{"type": "AppInstance", "id": "0oa-hr"}]},
        ]
        self.status: dict = {}
        self.token_error = None
        self.granted = " ".join(idp.OKTA_SCOPES)
        self.assertions: list = []
        self.calls: list = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        import jwt
        path = req.url.path
        self.calls.append(str(req.url))
        for k, code in self.status.items():
            if path.endswith(k):
                return httpx.Response(code, json={"errorCode": f"E{code}"})
        if path == "/oauth2/v1/token":
            form = parse_qs(req.content.decode())
            if self.token_error:
                return httpx.Response(400, json={"error": self.token_error})
            claims = jwt.decode(form["client_assertion"][0], self.pub, algorithms=["RS256"],
                                audience=f"{ORG}/oauth2/v1/token")
            self.assertions.append((claims, jwt.get_unverified_header(form["client_assertion"][0])))
            assert form["client_assertion_type"] == ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"]
            assert form["grant_type"] == ["client_credentials"]
            return httpx.Response(200, json={"access_token": "otok", "scope": self.granted})
        assert req.headers["authorization"] == "Bearer otok"
        q = parse_qs(req.url.query.decode())
        if path == "/api/v1/apps":
            after = q.get("after", ["0"])[0]
            i = int(after)
            body = self.apps[i:i + 2]
            headers = {}
            if i + 2 < len(self.apps):
                headers["Link"] = f'<{ORG}/api/v1/apps?after={i + 2}&limit=2>; rel="next"'
            return httpx.Response(200, json=body, headers=headers)
        if path.endswith("/users"):
            return httpx.Response(200, json=self.users.get(path.split("/")[4], []))
        if path.endswith("/grants"):
            return httpx.Response(200, json=self.grants.get(path.split("/")[4], []))
        if path == "/api/v1/logs":
            assert q["filter"] == ['eventType eq "user.authentication.sso"'] and q["sortOrder"] == ["ASCENDING"]
            return httpx.Response(200, json=self.logs if "after" not in q else [])
        return httpx.Response(404, json={"errorCode": "E0000007"})


def okta_source(pem, tenant=T, sid="okta-prod", **kw):
    from storage import vault_store
    rec = src.validate_new({"idp": "okta", "source_id": sid, "client_id": "0oa-svc", "org_url": ORG,
                            "key_id": "kid-1", **kw}, src.list_sources(tenant))
    rec["created_at"] = NOW
    src.put_source(tenant, rec)
    vault_store.create_vault_entry(tenant, rec["secret_ref"], pem, [src.credential_binding(rec)])
    return rec


@pytest.fixture
def okta(vault, rsa_pem, store):
    pem, pub = rsa_pem
    okta_source(pem)
    return FakeOkta(pub)


def opoll(fake, now=NOW):
    return idp.poll_source(T, "okta-prod", transport=httpx.MockTransport(fake), now=now, sleep=lambda s: None)


def test_okta_poll_records_sso_apps_users_grants_and_sign_ins(okta):
    r = opoll(okta)
    assert r["ok"], r
    assert r["counts"] == {"apps": 4, "matched": 2, "agents": 0, "grants": 1, "users": 2}
    assert {e["id"] for e in inv.all_entries(T)} == {"catalog:chatgpt", "catalog:glean"}
    [g] = inv.grants(T, "catalog:chatgpt", now=NOW)
    assert g["idp"] == "okta" and g["sso"] is True and g["users_assigned"] == 2 and g["consent"] == "none"
    assert g["app_name"] == "ChatGPT Enterprise"
    assert set(inv.subjects(T, "catalog:chatgpt")) == {
        "user:jdoe@acme.com", "user:amy@acme.com", "user:carl@acme.com"}
    [a] = inv.grants(T, "catalog:glean", now=NOW)
    assert a["consent"] == "admin" and a["scopes"] == ["okta.users.read"]
    assert a["resource_hints"] == ["directory"]
    assert not [u for u in okta.calls if "0oa-hr/" in u or "0oa-old" in u]
    assert src.get_cursor(T, "okta-prod") == NOW


def test_okta_client_assertion_is_short_lived_and_bound_to_the_token_endpoint(okta):
    opoll(okta)
    claims, header = okta.assertions[0]
    assert claims["iss"] == claims["sub"] == "0oa-svc"
    assert claims["aud"] == f"{ORG}/oauth2/v1/token"
    assert 0 < claims["exp"] - claims["iat"] <= 300 and claims["jti"]
    assert header["kid"] == "kid-1" and header["alg"] == "RS256"


def test_okta_accepts_a_jwk_private_key(vault, rsa_pem, store):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from jwt.algorithms import RSAAlgorithm
    pem, pub = rsa_pem
    jwk = RSAAlgorithm.to_jwk(load_pem_private_key(pem.encode(), None))
    okta_source(jwk)
    assert opoll(FakeOkta(pub))["ok"]


def test_okta_bad_key_is_a_credential_error(vault, rsa_pem, store):
    okta_source("not a key")
    r = opoll(FakeOkta(rsa_pem[1]))
    assert r["error"] == "credential" and "private key" in r["detail"]


def test_okta_dpop_required_says_how_to_fix_it(okta):
    okta.token_error = "invalid_dpop_proof"
    r = opoll(okta)
    assert r["error"] == "token" and "DPoP" in r["detail"]


@pytest.mark.parametrize("path,note", [
    ("/users", "okta.users.read"), ("/grants", "okta.appGrants.read"), ("/api/v1/logs", "okta.logs.read")])
def test_okta_missing_scope_skips_one_read(okta, path, note):
    okta.status[path] = 403
    r = opoll(okta)
    assert r["ok"] and any(note in n for n in r["notes"])


def test_okta_sign_ins_start_at_the_cursor(okta):
    src.set_cursor(T, "okta-prod", NOW - 600)
    opoll(okta)
    q = [u for u in okta.calls if "/api/v1/logs" in u][0]
    assert parse_qs(urlsplit(q).query)["since"] == [idp._iso(NOW - 600)]


def test_okta_test_connection_reports_granted_scopes(rsa_pem):
    pem, pub = rsa_pem
    fake = FakeOkta(pub)
    fake.granted = "okta.apps.read okta.users.manage"
    rec = src.validate_new({"idp": "okta", "source_id": "o", "client_id": "0oa-svc", "org_url": ORG}, [])
    out = idp.test_connection(T, rec, pem, transport=httpx.MockTransport(fake))
    assert out["scopes"] == ["okta.apps.read", "okta.users.manage"]


def test_okta_next_link_to_another_org_is_not_followed(okta):
    real = okta.__call__

    def evil(req):
        resp = real(req)
        if req.url.path == "/api/v1/apps":
            return httpx.Response(200, json=resp.json(), headers={"Link": '<https://evil.okta.com/api/v1/apps>; rel="next"'})
        return resp
    opoll(evil)
    assert not [u for u in okta.calls if "evil" in u]


@pytest.mark.parametrize("url", [
    "http://acme.okta.com", "https://acme.okta.com/oauth2", "https://evil.example.com",
    "https://169.254.169.254", "https://user:pw@acme.okta.com", "https://acme.okta.com:8443",
    "https://acme.okta.com.evil.example", ""])
def test_okta_org_url_must_be_an_okta_origin(url):
    with pytest.raises(src.SourceError):
        src.okta_origin(url)


def test_okta_custom_domain_needs_the_operator_list(monkeypatch):
    with pytest.raises(src.SourceError):
        src.okta_origin("https://login.acme.com")
    monkeypatch.setenv("SHIELD_DISCOVERY_IDP_OKTA_HOSTS", "login.acme.com")
    assert src.okta_origin("https://login.acme.com/") == "https://login.acme.com"


def test_okta_host_is_checked_for_a_public_address_before_the_first_call(vault, rsa_pem, store, monkeypatch):
    from core.url_safety import UnsafeURLError
    okta_source(rsa_pem[0])
    seen = []

    def fake_validate(url, **kw):
        seen.append((url, kw.get("resolve_dns")))
        if kw.get("resolve_dns"):
            raise UnsafeURLError("private")
        return url
    monkeypatch.setattr("core.url_safety.validate_outbound_url", fake_validate)
    r = idp.poll_source(T, "okta-prod", now=NOW, sleep=lambda s: None)      # no transport: real DNS rule
    assert r["error"] == "config" and seen[-1] == ("https://acme.okta.com/", True)


# ── task 4: routes ────────────────────────────────────────────────────

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import api.routes_discovery_sources as routes  # noqa: E402

BASE = "/v1/tenant/me/discovery"


@pytest.fixture
def api(vault, monkeypatch):
    """A client per tenant, the real test_connection against a fake Graph or
    Okta, and a record of every config-write check."""
    fakes = {"entra": FakeGraph(), "okta": None}
    real_test = idp.test_connection

    def test_conn(tenant_id, rec, cred, transport=None):
        fake = fakes[rec["idp"]]
        return real_test(tenant_id, rec, cred, transport=httpx.MockTransport(fake))
    monkeypatch.setattr(idp, "test_connection", test_conn)
    writes = []
    monkeypatch.setattr(routes, "require_config_write", lambda req, t, action: writes.append((t, action)))
    polls = []
    monkeypatch.setattr(idp, "poll_source", lambda t, s: polls.append((t, s)))

    def client(tenant=T):
        app = FastAPI()

        @app.middleware("http")
        async def tenant_mw(request: Request, call_next):
            request.state.tenant_id = tenant
            return await call_next(request)
        app.include_router(routes.router)
        return TestClient(app)
    client.fakes, client.writes, client.polls = fakes, writes, polls
    return client


ENTRA_BODY = {"idp": "entra", "source_id": "entra-main", "client_id": "client-1",
              "entra_tenant": "contoso.onmicrosoft.com", "secret": SECRET}


def test_connect_entra_tests_the_credential_seals_it_and_lists_the_source(api):
    from storage import vault_store
    c = api()
    r = c.post(f"{BASE}/sources", json=ENTRA_BODY)
    assert r.status_code == 201, r.text
    assert SECRET not in r.text and "secret_ref" not in r.json()
    [v] = vault_store.list_vault_entries(T)
    assert v["ref"] == "idp:entra-main" and v["bindings"] == ["login.microsoftonline.com"]
    assert vault_store.resolve_secret_value(T, "idp:entra-main") == SECRET
    body = c.get(f"{BASE}/sources").json()
    assert body["enabled"] and body["vault_ready"] and [s["source_id"] for s in body["sources"]] == ["entra-main"]
    assert SECRET not in json.dumps(body)
    assert api.writes == [(T, "connect an identity provider to the AI inventory")]
    assert src.tenants() == [T]


def test_a_credential_that_fails_its_test_stores_nothing(api):
    from storage import vault_store
    api.fakes["entra"].status["/oauth2/v2.0/token"] = 401
    r = api().post(f"{BASE}/sources", json=ENTRA_BODY)
    assert r.status_code == 400 and r.json()["detail"]["error"] == "token"
    assert SECRET not in r.text
    assert src.list_sources(T) == [] and vault_store.list_vault_entries(T) == []


@pytest.mark.parametrize("change,status", [
    ({"idp": "google"}, 400), ({"source_id": "Bad Id"}, 400), ({"client_id": ""}, 400),
    ({"entra_tenant": "bad tenant/x"}, 400), ({"secret": ""}, 400), ({"secret": "x" * 9000}, 400),
    ({"poll_interval_s": 60}, 400)])
def test_bad_input_is_refused(api, change, status):
    r = api().post(f"{BASE}/sources", json={**ENTRA_BODY, **change})
    assert r.status_code == status
    assert src.list_sources(T) == []


def test_a_duplicate_id_and_a_sixth_source_are_refused(api):
    c = api()
    assert c.post(f"{BASE}/sources", json=ENTRA_BODY).status_code == 201
    assert c.post(f"{BASE}/sources", json=ENTRA_BODY).status_code == 409
    for i in range(4):
        assert c.post(f"{BASE}/sources", json={**ENTRA_BODY, "source_id": f"s{i}"}).status_code == 201
    r = c.post(f"{BASE}/sources", json={**ENTRA_BODY, "source_id": "s9"})
    assert r.status_code == 400 and "at most 5" in r.text


def test_connect_okta_refuses_a_non_okta_host_and_warns_on_write_scopes(api, rsa_pem):
    pem, pub = rsa_pem
    api.fakes["okta"] = FakeOkta(pub)
    api.fakes["okta"].granted = "okta.apps.read okta.users.manage"
    c = api()
    body = {"idp": "okta", "source_id": "okta-prod", "client_id": "0oa-svc", "private_key": pem}
    assert c.post(f"{BASE}/sources", json={**body, "org_url": "https://evil.example.com"}).status_code == 400
    r = c.post(f"{BASE}/sources", json={**body, "org_url": ORG})
    assert r.status_code == 201, r.text
    assert "okta.users.manage" in r.json()["warning"] and "PRIVATE KEY" not in r.text


def test_vault_not_configured_is_503(api, monkeypatch):
    monkeypatch.setenv("SECRET_VAULT_ENABLED", "false")
    r = api().post(f"{BASE}/sources", json=ENTRA_BODY)
    assert r.status_code == 503 and "secret vault" in r.text
    assert api().get(f"{BASE}/sources").json()["vault_ready"] is False


def test_kill_switch_refuses_connect_and_poll(api, monkeypatch):
    c = api()
    assert c.post(f"{BASE}/sources", json=ENTRA_BODY).status_code == 201
    monkeypatch.setenv("SHIELD_DISCOVERY_IDP", "off")
    assert c.post(f"{BASE}/sources", json={**ENTRA_BODY, "source_id": "two"}).status_code == 503
    assert c.post(f"{BASE}/sources/entra-main/poll").status_code == 503
    assert c.get(f"{BASE}/sources").json()["enabled"] is False
    assert [s["source_id"] for s in src.list_sources(T)] == ["entra-main"]     # kept


def test_patch_changes_settings_and_retests_a_new_credential(api):
    from storage import vault_store
    c = api()
    c.post(f"{BASE}/sources", json=ENTRA_BODY)
    r = c.patch(f"{BASE}/sources/entra-main", json={"enabled": False, "poll_interval_s": 7200, "signins": False})
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["poll_interval_s"] == 7200
    assert c.patch(f"{BASE}/sources/entra-main", json={"poll_interval_s": 10}).status_code == 400
    api.fakes["entra"].status["/oauth2/v2.0/token"] = 401
    assert c.patch(f"{BASE}/sources/entra-main", json={"secret": "new-one"}).status_code == 400
    assert vault_store.resolve_secret_value(T, "idp:entra-main") == SECRET
    api.fakes["entra"].status.clear()
    fake_secret = SECRET  # the fake token endpoint only accepts SECRET
    assert c.patch(f"{BASE}/sources/entra-main", json={"secret": fake_secret}).status_code == 200


def test_delete_removes_the_source_and_its_credential(api):
    from storage import vault_store
    c = api()
    c.post(f"{BASE}/sources", json=ENTRA_BODY)
    assert c.delete(f"{BASE}/sources/entra-main").status_code == 204
    assert src.list_sources(T) == [] and vault_store.list_vault_entries(T) == []
    assert c.delete(f"{BASE}/sources/entra-main").status_code == 404


def test_poll_now_runs_once_a_minute(api):
    c = api()
    c.post(f"{BASE}/sources", json=ENTRA_BODY)
    assert c.post(f"{BASE}/sources/entra-main/poll").status_code == 202
    assert c.post(f"{BASE}/sources/entra-main/poll").status_code == 429
    assert c.post(f"{BASE}/sources/nope/poll").status_code == 404
    for _ in range(50):
        if api.polls:
            break
        time.sleep(0.01)
    assert api.polls == [(T, "entra-main")]


def test_another_tenant_cannot_see_change_delete_or_poll_a_source(api):
    api().post(f"{BASE}/sources", json=ENTRA_BODY)
    b = api(OTHER)
    assert b.get(f"{BASE}/sources").json()["sources"] == []
    assert b.patch(f"{BASE}/sources/entra-main", json={"enabled": False}).status_code == 404
    assert b.delete(f"{BASE}/sources/entra-main").status_code == 404
    assert b.post(f"{BASE}/sources/entra-main/poll").status_code == 404
    assert src.get_source(T, "entra-main")["enabled"] is True


def test_every_write_checks_config_write_rights(api):
    c = api()
    c.post(f"{BASE}/sources", json=ENTRA_BODY)
    c.patch(f"{BASE}/sources/entra-main", json={"enabled": True})
    c.post(f"{BASE}/sources/entra-main/poll")
    c.delete(f"{BASE}/sources/entra-main")
    assert [t for t, _ in api.writes] == [T] * 4


def test_a_refused_write_stores_nothing(api, monkeypatch):
    from fastapi import HTTPException

    def refuse(req, t, action):
        raise HTTPException(403, "read-only key")
    monkeypatch.setattr(routes, "require_config_write", refuse)
    assert api().post(f"{BASE}/sources", json=ENTRA_BODY).status_code == 403
    assert src.list_sources(T) == []


def test_grants_route_is_tenant_scoped(api):
    inv.record(T, "idp", [app(grant={"consent": "admin", "scopes": ["Mail.Read"]})])
    r = api().get(f"{BASE}/grants", params={"entry_id": "catalog:chatgpt"})
    assert r.status_code == 200 and r.json()["total"] == 1
    assert r.json()["grants"][0]["scopes"] == ["Mail.Read"]
    assert api(OTHER).get(f"{BASE}/grants", params={"entry_id": "catalog:chatgpt"}).status_code == 404
    assert api().get(f"{BASE}/grants", params={"entry_id": "catalog:nope"}).status_code == 404


def test_admin_app_mounts_the_routes_and_the_data_plane_does_not_import_them():
    import pathlib
    admin = pathlib.Path("admin_app.py").read_text()
    assert "from api.routes_discovery_sources import router" in admin
    assert "COPY api/routes_discovery_sources.py api/" in pathlib.Path("Dockerfile.admin").read_text()
    data_plane = pathlib.Path("core/app.py").read_text()
    assert "routes_discovery_sources" not in data_plane and "discovery import idp" not in data_plane


# ── task 5: portal ────────────────────────────────────────────────────

import re  # noqa: E402


def _tenant_html() -> str:
    import pathlib
    return pathlib.Path("static/tenant.html").read_text()


def _portal_idp_js() -> str:
    html = _tenant_html()
    start = html.index("// ── Identity providers (docs/specs/discovery-idp-source.md)")
    return html[start:html.index("function aiInvRunning(e)", start)]


def test_portal_never_interpolates_idp_values_unescaped():
    js = _portal_idp_js()
    assert "pfpEsc(" in js
    raw = re.findall(r"\$\{(?:s|g|d|c)\.[A-Za-z_]+\}", js)
    assert raw == [], raw


def test_portal_sends_the_credential_once_and_clears_it():
    js = _portal_idp_js()
    assert "document.getElementById('ai-idp-secret').value = ''" in js
    assert "private_key: v('ai-idp-secret')" in js and "secret: v('ai-idp-secret')" in js
    after = _tenant_html().split('id="ai-idp-secret"')[1][:120]
    assert 'autocomplete="off"' in after


def test_portal_shows_grants_in_details_and_sources_on_load():
    html = _tenant_html()
    assert "/v1/tenant/me/discovery/grants?entry_id=${encodeURIComponent(entryId)}" in html
    assert "(sig.idp && sig.idp.grants) ? await aiIdpGrants(entryId)" in html
    assert "if (!more) aiIdpLoad();" in html
    assert 'id="ai-inv-idp"' in html
