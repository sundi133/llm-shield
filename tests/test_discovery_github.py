"""AI inventory, GitHub source (docs/specs/github-account-restriction-and-code-uploads.md,
part C, amendment 1): a GitHub App with Administration: read lists the apps
installed on the organisation; AI ones land in the inventory with their
permissions. Built on the identity-provider source (docs/specs/discovery-idp-source.md)."""

import json
from urllib.parse import parse_qs

import httpx
import pytest

from core.discovery import catalog as cat
from core.discovery import graph
from core.discovery import idp
from core.discovery import idp_sources as src
from core.discovery import inventory as inv
from tests.test_discovery_idp import (  # noqa: F401  (fixtures)
    BASE, NOW, OTHER, T, api, rsa_pem, store, vault)

API = "https://api.github.com"
ORG = "acme-corp"
APP_CLIENT_ID = "Iv23liAbCdEf123456"


class FakeGitHub:
    """GitHub's REST API for one App installed on one organisation."""

    def __init__(self, public_key):
        self.pub = public_key
        self.installations = [
            {"id": 1, "app_slug": "chatgpt-codex-connector", "app_id": 101,
             "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read"},
             "repository_selection": "all", "suspended_at": None},
            {"id": 2, "app_slug": "dependabot-like", "app_id": 102,
             "permissions": {"contents": "read"}, "repository_selection": "selected", "suspended_at": None},
            {"id": 3, "app_slug": "glean-github", "app_id": 103,
             "permissions": {"contents": "read", "issues": "read"},
             "repository_selection": "selected", "suspended_at": None},
            {"id": 4, "app_slug": "old-ai", "app_id": 104, "permissions": {"contents": "read"},
             "repository_selection": "all", "suspended_at": "2026-11-01T00:00:00Z"},
        ]
        self.apps = {
            "chatgpt-codex-connector": {"name": "ChatGPT Codex Connector", "owner": {"login": "openai"},
                                        "external_url": "https://chatgpt.com/codex"},
            "dependabot-like": {"name": "Deps bot", "owner": {"login": "someone"},
                                "external_url": "https://github.com/someone/deps"},
            "glean-github": {"name": "Glean", "owner": {"login": "glean"},
                             "external_url": "https://app.glean.com"},
            "old-ai": {"name": "Old AI", "owner": {"login": "x"}, "external_url": "https://chatgpt.com"},
        }
        self.installation = {"id": 777, "suspended_at": None}
        self.granted = {"administration": "read", "metadata": "read"}
        self.status: dict = {}
        self.headers: dict = {}
        self.jwts: list = []
        self.calls: list = []
        self.page_size = 2

    def __call__(self, req: httpx.Request) -> httpx.Response:
        import jwt
        path = req.url.path
        self.calls.append((req.method, str(req.url)))
        assert req.headers["accept"] == "application/vnd.github+json"
        assert req.headers["x-github-api-version"] == idp.GITHUB_API_VERSION
        for k, code in self.status.items():
            if path.endswith(k):
                return httpx.Response(code, json={"message": "nope"}, headers=self.headers)
        auth = req.headers["authorization"]
        if path == f"/orgs/{ORG}/installation" or path.startswith("/app/installations/"):
            claims = jwt.decode(auth.split(" ", 1)[1], self.pub, algorithms=["RS256"])
            self.jwts.append(claims)
            if path.endswith("/installation"):
                return httpx.Response(200, json=self.installation)
            assert req.method == "POST" and path == "/app/installations/777/access_tokens"
            return httpx.Response(201, json={"token": "ghs_inst", "expires_at": "2026-12-08T12:00:00Z",
                                             "permissions": self.granted})
        assert auth == "Bearer ghs_inst"
        if path == f"/orgs/{ORG}/installations":
            q = parse_qs(req.url.query.decode())
            page = int(q.get("page", ["1"])[0])
            i = (page - 1) * self.page_size
            rows = self.installations[i:i + self.page_size]
            headers = {}
            if i + self.page_size < len(self.installations):
                headers["Link"] = f'<{API}/orgs/{ORG}/installations?per_page=2&page={page + 1}>; rel="next"'
            return httpx.Response(200, json={"total_count": len(self.installations), "installations": rows},
                                  headers=headers)
        if path.startswith("/apps/"):
            slug = path.split("/")[2]
            if slug in self.apps:
                return httpx.Response(200, json={"slug": slug, **self.apps[slug]})
        return httpx.Response(404, json={"message": "Not Found"})


def gh_source(pem, tenant=T, sid="github-acme", **kw):
    from storage import vault_store
    rec = src.validate_new({"idp": "github", "source_id": sid, "client_id": APP_CLIENT_ID,
                            "github_org": ORG, **kw}, src.list_sources(tenant))
    rec["created_at"] = NOW
    src.put_source(tenant, rec)
    vault_store.create_vault_entry(tenant, rec["secret_ref"], pem, [src.credential_binding(rec)])
    return rec


@pytest.fixture
def gh(vault, rsa_pem, store):
    pem, pub = rsa_pem
    store.kv_set(f"discovery_catalog:{T}", cat.validate_custom([
        {"id": "glean-gh", "name": "Glean (GitHub App)", "kind": "app", "idp_app_ids": ["github:glean-github"]}]))
    gh_source(pem)
    return FakeGitHub(pub)


def gpoll(fake, now=NOW, sleeps=None):
    return idp.poll_source(T, "github-acme", transport=httpx.MockTransport(fake), now=now,
                           sleep=(sleeps.append if sleeps is not None else (lambda s: None)))


# ── the source record ─────────────────────────────────────────────────


def test_a_github_source_record():
    rec = src.validate_new({"idp": "github", "source_id": "gh", "client_id": APP_CLIENT_ID,
                            "github_org": ORG}, [])
    assert rec["api_url"] == API and rec["github_org"] == ORG and rec["secret_ref"] == "idp:gh"
    assert rec["signins"] is False and rec["agents"] is False
    assert src.credential_binding(rec) == "api.github.com"
    assert src.public(rec)["github_org"] == ORG and "secret_ref" not in src.public(rec)


def test_ghe_data_residency_api_host_is_accepted():
    rec = src.validate_new({"idp": "github", "source_id": "gh", "client_id": APP_CLIENT_ID,
                            "github_org": ORG, "api_url": "https://api.octocorp.ghe.com/"}, [])
    assert rec["api_url"] == "https://api.octocorp.ghe.com"
    assert src.credential_binding(rec) == "api.octocorp.ghe.com"


@pytest.mark.parametrize("url", [
    "http://api.github.com", "https://github.com", "https://api.github.com.evil.com",
    "https://evil.com", "https://api.x.ghe.com.evil.com", "https://api.github.com/v3",
    "https://api.github.com:8443", "https://user:pw@api.github.com", "https://ghe.com",
    "https://api..ghe.com", "https://169.254.169.254"])
def test_any_other_api_host_is_refused(url):
    with pytest.raises(src.SourceError):
        src.validate_new({"idp": "github", "source_id": "gh", "client_id": APP_CLIENT_ID,
                          "github_org": ORG, "api_url": url}, [])


@pytest.mark.parametrize("org", ["", "-acme", "acme corp", "a" * 40, "acme/corp", "acme.corp"])
def test_a_bad_org_is_refused(org):
    with pytest.raises(src.SourceError):
        src.validate_new({"idp": "github", "source_id": "gh", "client_id": APP_CLIENT_ID,
                          "github_org": org}, [])


def test_catalog_accepts_github_slugs_and_refuses_other_prefixes():
    assert cat.validate_custom([{"id": "x", "name": "X", "kind": "app",
                                 "idp_app_ids": ["github:my-ai-app"]}])[0]["idp_app_ids"] == ["github:my-ai-app"]
    with pytest.raises(ValueError):
        cat.validate_custom([{"id": "x", "name": "X", "kind": "app", "idp_app_ids": ["gitlab:my-app"]}])


@pytest.mark.parametrize("scope,hint", [
    ("contents:read", "code"), ("pull_requests:write", "code"), ("workflows:write", "ci"),
    ("actions:read", "ci"), ("secrets:read", "secrets"), ("organization_secrets:read", "secrets")])
def test_github_permission_hints(scope, hint):
    assert graph.scope_hints([scope]) == [hint]


def test_github_write_and_admin_are_writes():
    assert graph.scopes_write(["contents:write"]) and graph.scopes_write(["administration:admin"])
    assert not graph.scopes_write(["contents:read", "metadata:read"])


# ── polling ──────────────────────────────────────────────────────────


def test_poll_records_installed_ai_apps_with_their_permissions(gh):
    r = gpoll(gh)
    assert r["ok"], r
    assert r["counts"] == {"apps": 4, "matched": 2, "agents": 0, "grants": 2, "users": 0}
    e = inv.get(T, "catalog:chatgpt")
    assert e and e["sources"] == ["idp"]
    [g] = inv.grants(T, "catalog:chatgpt")
    assert g["idp"] == "github" and g["app_id"] == "chatgpt-codex-connector"
    assert g["app_name"] == "ChatGPT Codex Connector" and g["publisher"] == "openai"
    assert g["consent"] == "admin" and g["repositories"] == "all"
    assert g["scopes"] == ["contents:write", "metadata:read", "pull_requests:write"]
    assert g["resource_hints"] == ["code"] and g["writes"] is True
    [g2] = inv.grants(T, "catalog:glean-gh")          # by idp_app_ids, not host
    assert g2["repositories"] == "selected" and g2["writes"] is False


def test_unmatched_and_suspended_installations_are_dropped(gh):
    gpoll(gh)
    ids = {e["entry_id"] if "entry_id" in e else e.get("id") for e in inv.all_entries(T)}
    assert not any("dependabot" in str(i) or "old-ai" in str(i) for i in ids)
    assert len(inv.all_entries(T)) == 2
    # the suspended app's profile is never fetched
    assert not any("/apps/old-ai" in u for _, u in gh.calls)


def test_builtin_catalog_knows_ai_github_apps_by_slug(vault, rsa_pem, store):
    """No custom catalog. Anthropic's `claude` app links to anthropic.com, which
    is no catalog domain: only its slug can match it (seen on a real org)."""
    pem, pub = rsa_pem
    gh_source(pem)
    fake = FakeGitHub(pub)
    fake.installations = [
        {"id": 1, "app_slug": "claude", "app_id": 1, "repository_selection": "all", "suspended_at": None,
         "permissions": {"contents": "write", "workflows": "write", "metadata": "read"}},
        {"id": 2, "app_slug": "railway-app", "app_id": 2, "repository_selection": "all",
         "suspended_at": None, "permissions": {"contents": "write"}}]
    fake.apps = {"claude": {"name": "Claude", "owner": {"login": "anthropics"},
                            "external_url": "https://anthropic.com/claude-code"},
                 "railway-app": {"name": "Railway App", "owner": {"login": "railwayapp"},
                                 "external_url": "https://railway.app"}}
    r = gpoll(fake)
    assert r["counts"]["apps"] == 2 and r["counts"]["matched"] == 1
    [g] = inv.grants(T, "catalog:claude-code")
    assert g["publisher"] == "anthropics" and g["repositories"] == "all" and g["writes"] is True
    assert set(g["resource_hints"]) == {"code", "ci"}


def test_builtin_github_slugs_are_valid_and_unique():
    ids = [x for e in cat.BUILTIN for x in e["idp_app_ids"] if x.startswith("github:")]
    assert {"github:claude", "github:chatgpt-codex-connector", "github:copilot-swe-agent",
            "github:cursor", "github:devin-ai-integration"} <= set(ids)
    assert len(ids) == len(set(ids))
    assert cat.validate_custom([{"id": "x", "name": "X", "kind": "app", "idp_app_ids": ids[:20]}])


def test_github_com_is_never_used_to_match():
    assert idp._github_hosts({"external_url": "https://github.com/someone/deps"}) == []
    assert idp._github_hosts({"external_url": "https://someone.github.io/x"}) == []
    assert idp._github_hosts({"external_url": "javascript:alert(1)"}) == []
    assert idp._github_hosts({}) == []
    assert idp._github_hosts({"external_url": "https://chatgpt.com/codex"}) == ["https://chatgpt.com/codex"]


def test_the_app_jwt_is_short_and_backdated(gh):
    import time
    before = int(time.time())
    gpoll(gh)
    claims = gh.jwts[0]
    assert claims["iss"] == APP_CLIENT_ID
    assert claims["exp"] - claims["iat"] <= 600          # GitHub refuses over 10 minutes
    assert before - 65 <= claims["iat"] <= before - 55   # 60 s back for clock drift


def test_installations_are_paged_and_each_profile_read_once(gh):
    gh.installations.append({"id": 5, "app_slug": "chatgpt-codex-connector", "app_id": 101,
                             "permissions": {}, "repository_selection": "all"})
    gpoll(gh)
    pages = [u for _, u in gh.calls if "/installations" in u and "/app/" not in u]
    assert len(pages) == 3
    assert sum(1 for _, u in gh.calls if u.endswith("/apps/chatgpt-codex-connector")) == 1


def test_a_next_link_to_another_host_is_not_followed(gh):
    real = gh.__call__

    def evil(req):
        resp = real(req)
        if req.url.path.endswith("/installations"):
            resp.headers["Link"] = '<https://evil.example/orgs/acme-corp/installations?page=2>; rel="next"'
        return resp
    assert gpoll(evil)["ok"]
    assert not any("evil.example" in u for _, u in gh.calls)


def test_app_not_installed_on_the_org_says_so(gh):
    gh.status = {f"/orgs/{ORG}/installation": 404}
    r = gpoll(gh)
    assert r["error"] == "config" and "not installed on acme-corp" in r["detail"]
    assert "not installed" in src.get_source(T, "github-acme")["last_error"]


def test_a_wrong_key_or_client_id_is_a_token_error(gh):
    gh.status = {f"/orgs/{ORG}/installation": 401}
    r = gpoll(gh)
    assert r["error"] == "token" and "client ID" in r["detail"]


def test_a_suspended_app_is_a_token_error(gh):
    gh.installation = {"id": 777, "suspended_at": "2026-12-01T00:00:00Z"}
    r = gpoll(gh)
    assert r["error"] == "token" and "suspended" in r["detail"]


def test_missing_administration_read_says_which_permission(gh):
    gh.status = {f"/orgs/{ORG}/installations": 403}
    r = gpoll(gh)
    assert r["error"] == "permission" and "Administration: read" in r["detail"]


def test_a_missing_profile_still_matches_by_idp_app_id(gh):
    gh.status = {"/apps/glean-github": 404}
    gpoll(gh)
    [g] = inv.grants(T, "catalog:glean-gh")
    assert g["app_name"] == "glean-github"


def test_github_secondary_rate_limit_waits_once(gh):
    sleeps = []
    gh.status = {f"/orgs/{ORG}/installations": 403}
    gh.headers = {"Retry-After": "7"}
    r = gpoll(gh, sleeps=sleeps)
    assert r["error"] == "rate_limited" and sleeps == [7.0]


def test_github_primary_rate_limit_is_not_a_permission_error(gh):
    gh.status = {f"/orgs/{ORG}/installations": 403}
    gh.headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(__import__("time").time()) + 30)}
    r = gpoll(gh)
    assert r["error"] == "rate_limited"


def test_the_key_and_token_never_reach_status_or_events(gh, rsa_pem, store):
    pem, _ = rsa_pem
    gpoll(gh)
    gh.status = {f"/orgs/{ORG}/installations": 403}
    gpoll(gh)
    blob = json.dumps(src.get_source(T, "github-acme")) + json.dumps(store._fallback_store.get(f"discovery_events:{T}"), default=str)
    assert "ghs_inst" not in blob and "PRIVATE KEY" not in blob and pem[40:80] not in blob


def test_calls_only_go_to_the_configured_api_host(vault, rsa_pem, store):
    pem, pub = rsa_pem
    gh_source(pem, sid="github-ghe", api_url="https://api.octocorp.ghe.com")
    seen = []

    def fake(req):
        seen.append(req.url.host)
        return httpx.Response(404, json={"message": "Not Found"})
    idp.poll_source(T, "github-ghe", transport=httpx.MockTransport(fake), now=NOW, sleep=lambda s: None)
    assert seen and set(seen) == {"api.octocorp.ghe.com"}


def test_poll_is_tenant_scoped(gh):
    gpoll(gh)
    assert inv.all_entries(OTHER) == []
    assert idp.poll_source(OTHER, "github-acme")["error"] == "gone"


def test_test_connection_reports_the_apps_permissions(rsa_pem, store):
    pem, pub = rsa_pem
    fake = FakeGitHub(pub)
    rec = src.validate_new({"idp": "github", "source_id": "gh", "client_id": APP_CLIENT_ID,
                            "github_org": ORG}, [])
    out = idp.test_connection(T, rec, pem, transport=httpx.MockTransport(fake))
    assert out == {"scopes": ["administration:read", "metadata:read"]}


# ── routes ───────────────────────────────────────────────────────────


def test_connect_github_seals_the_key_for_the_api_host(api, rsa_pem):
    from storage import vault_store
    pem, pub = rsa_pem
    api.fakes["github"] = FakeGitHub(pub)
    c = api()
    r = c.post(f"{BASE}/sources", json={"idp": "github", "source_id": "github-acme",
                                         "client_id": APP_CLIENT_ID, "github_org": ORG, "private_key": pem})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["github_org"] == ORG and body["api_url"] == API and not body.get("warning")
    assert "PRIVATE KEY" not in r.text
    [v] = vault_store.list_vault_entries(T)
    assert v["ref"] == "idp:github-acme" and v["bindings"] == ["api.github.com"]


def test_connect_github_warns_when_the_app_can_write(api, rsa_pem):
    pem, pub = rsa_pem
    fake = FakeGitHub(pub)
    fake.granted = {"administration": "read", "contents": "write"}
    api.fakes["github"] = fake
    r = api().post(f"{BASE}/sources", json={"idp": "github", "source_id": "github-acme",
                                             "client_id": APP_CLIENT_ID, "github_org": ORG,
                                             "private_key": pem})
    assert r.status_code == 201 and "contents:write" in r.json()["warning"]


def test_connect_github_without_a_key_or_permission_stores_nothing(api, rsa_pem):
    from storage import vault_store
    pem, pub = rsa_pem
    fake = FakeGitHub(pub)
    fake.status = {f"/orgs/{ORG}/installations": 403}
    api.fakes["github"] = fake
    c = api()
    body = {"idp": "github", "source_id": "github-acme", "client_id": APP_CLIENT_ID, "github_org": ORG}
    assert c.post(f"{BASE}/sources", json=body).status_code == 400
    r = c.post(f"{BASE}/sources", json={**body, "private_key": pem})
    assert r.status_code == 400 and r.json()["detail"]["error"] == "permission"
    assert vault_store.list_vault_entries(T) == [] and src.list_sources(T) == []


# ── portal ───────────────────────────────────────────────────────────


def _portal_js() -> str:
    from tests.test_discovery_idp import _portal_idp_js
    return _portal_idp_js()


def test_portal_offers_github_with_its_own_fields():
    from tests.test_discovery_idp import _tenant_html
    html = _tenant_html()
    assert '<option value="github">GitHub</option>' in html
    assert 'id="ai-idp-gh-org"' in html and 'id="ai-idp-gh-api"' in html
    js = _portal_js()
    assert "Administration: Read-only" in js
    assert "github_org: v('ai-idp-gh-org'), api_url: v('ai-idp-gh-api'), private_key: v('ai-idp-secret')" in js


def test_portal_shows_github_sources_and_grants_escaped():
    js = _portal_js()
    assert "pfpEsc(aiIdpWhere(s))" in js
    assert "pfpEsc(AI_IDP_NAMES[g.idp] || g.idp)" in js
    assert "pfpEsc(g.repositories === 'all'" in js
