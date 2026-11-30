"""AI discovery: MCP resource hints and the client -> MCP server -> resource
graph (docs/specs/discovery-running-mcp-graph-posture.md, task 2)."""

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from core.discovery import graph
from core.discovery import inventory as inv

T = "graph-acme"
OTHER = "graph-other"


@pytest.fixture
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv("SHIELD_DISCOVERY_HASH_USERS", raising=False)
    ts._fallback_store.clear()
    inv._shield_sync.clear()
    yield ts
    ts._fallback_store.clear()


def mcp(name="", command="", package="", host="", client=""):
    return {"server_name": name, "command": command, "package": package, "host": host, "client": client}


# ── resource hints ───────────────────────────────────────────────────


@pytest.mark.parametrize("server,expected", [
    (mcp("github", "npx", "@modelcontextprotocol/server-github"), ["github"]),
    (mcp("gh", host="api.githubcopilot.com"), ["github"]),
    (mcp("prod-db", "npx", "@modelcontextprotocol/server-postgres"), ["database:postgres"]),
    (mcp("mongo", "npx", "mongodb-mcp-server"), ["database:mongodb"]),
    (mcp("supabase", "npx", "@supabase/mcp-server-supabase"), ["database:postgres"]),
    (mcp("fs", "npx", "@modelcontextprotocol/server-filesystem"), ["filesystem"]),
    (mcp("linear", host="mcp.linear.app"), ["linear"]),
    (mcp("atl", host="mcp.atlassian.com"), ["atlassian"]),
    (mcp("k8s", "kubectl-mcp"), ["kubernetes"]),
    (mcp("pw", "npx", "@playwright/mcp"), ["browser"]),
    (mcp("cloud", "uvx", "awslabs.aws-api-mcp-server"), ["cloud:aws"]),
    (mcp("everything", "npx", "@modelcontextprotocol/server-github", host="mcp.slack.com"), ["github", "slack"]),
])
def test_hints_from_reported_fields(server, expected):
    assert graph.resource_hints(server) == expected


@pytest.mark.parametrize("server", [
    mcp("laws", "npx", "laws-mcp"),                 # not "aws"
    mcp("pg", "npx", "pg-mcp"),                     # "pg" alone is no hint
    mcp("time", "uvx", "mcp-server-time"),
    mcp("", "node", ""),
])
def test_no_hint_without_a_whole_token(server):
    assert graph.resource_hints(server) == []


def test_hints_are_capped_and_garbage_is_safe():
    many = mcp(" ".join(["github", "gitlab", "slack", "jira", "linear", "notion", "stripe", "sentry",
                         "redis", "docker", "shell", "aws"]))
    assert len(graph.resource_hints(many)) == graph.HINTS_MAX
    assert graph.resource_hints(None) == [] and graph.resource_hints("x") == []


# ── recorded on the inventory ────────────────────────────────────────


def record(tenant, server, device="m1"):
    return inv.record(tenant, "device_agent", [{"kind": "mcp_server", "mcp": server,
                                                "subject": {"type": "device", "id": device}}])


def test_hints_and_every_client_are_stored_on_the_entry(store):
    s = mcp("prod-db", "npx", "@modelcontextprotocol/server-postgres", client="cursor")
    record(T, s, "m1")
    record(T, {**s, "client": "claude-code"}, "m2")
    record(T, {**s, "client": "cursor"}, "m3")
    (e,) = inv.all_entries(T)
    assert e["signals"]["mcp"]["resource_hints"] == ["database:postgres"]
    assert e["signals"]["mcp"]["clients"] == ["cursor", "claude-code"]


def test_repo_scan_servers_get_hints_too(store):
    inv.record(T, "repo_scan", [{"kind": "mcp_server", "mcp": mcp("gh", "npx", "@modelcontextprotocol/server-github"),
                                 "subject": {"type": "repo", "id": "acme/api"}}])
    (e,) = inv.all_entries(T)
    assert e["signals"]["mcp"]["resource_hints"] == ["github"] and e["signals"]["mcp"]["clients"] == []


# ── the graph ────────────────────────────────────────────────────────


def test_edges_from_clients_through_servers_to_resources(store):
    record(T, mcp("prod-db", "npx", "@modelcontextprotocol/server-postgres", client="cursor"), "m1")
    record(T, mcp("prod-db", "npx", "@modelcontextprotocol/server-postgres", client="cursor"), "m2")
    record(T, mcp("gh", "npx", "@modelcontextprotocol/server-github", client="vscode"), "m1")
    record(T, mcp("time", "uvx", "mcp-server-time", client="my-custom-ide"), "m1")
    g = graph.edges(inv.all_entries(T))
    db = next(e["id"] for e in inv.all_entries(T) if e["name"] == "prod-db")
    gh = next(e["id"] for e in inv.all_entries(T) if e["name"] == "gh")
    tm = next(e["id"] for e in inv.all_entries(T) if e["name"] == "time")
    assert g["edges"][:2] == [
        {"from": "catalog:cursor", "to": db, "relation": "uses_mcp", "devices": 2},
        {"from": db, "to": "resource:database:postgres", "relation": "accesses"}]
    assert {"from": "catalog:github-copilot", "to": gh, "relation": "uses_mcp", "devices": 1} in g["edges"]
    assert {"from": "client:my-custom-ide", "to": tm, "relation": "uses_mcp", "devices": 1} in g["edges"]
    assert not any(e["from"] == tm and e["relation"] == "accesses" for e in g["edges"])   # no hint, still listed
    assert g["nodes"]["catalog:cursor"]["name"] == "Cursor" and g["nodes"][db]["kind"] == "mcp_server"
    assert g["nodes"]["resource:database:postgres"] == {"name": "database:postgres", "kind": "resource"}
    assert g["truncated"] is False


def test_filters_by_resource_family_and_client(store):
    record(T, mcp("prod-db", "npx", "@modelcontextprotocol/server-postgres", client="cursor"))
    record(T, mcp("cache", "npx", "redis-mcp", client="claude-code"))
    record(T, mcp("gh", "npx", "@modelcontextprotocol/server-github", client="cursor"))
    entries = inv.all_entries(T)
    by_db = graph.edges(entries, resource="database")
    assert {e["to"] for e in by_db["edges"] if e["relation"] == "accesses"} == \
        {"resource:database:postgres", "resource:database:redis"}
    assert {e["to"] for e in graph.edges(entries, resource="database:redis")["edges"]
            if e["relation"] == "accesses"} == {"resource:database:redis"}
    cursor = graph.edges(entries, client="cursor")
    assert {e["from"] for e in cursor["edges"] if e["relation"] == "uses_mcp"} == {"catalog:cursor"}
    assert graph.edges(entries, client="catalog:claude-code")["edges"][0]["from"] == "catalog:claude-code"
    assert graph.edges(entries, client="nobody")["edges"] == []


def test_entries_recorded_before_hints_existed_get_them_on_read(store):
    old = {"id": "mcp:abc", "kind": "mcp_server", "name": "gh", "subjects": {"device": 3},
           "signals": {"mcp": mcp("gh", "npx", "@modelcontextprotocol/server-github", client="cursor")}}
    g = graph.edges([old])
    assert {"from": "mcp:abc", "to": "resource:github", "relation": "accesses"} in g["edges"]
    assert {"from": "catalog:cursor", "to": "mcp:abc", "relation": "uses_mcp", "devices": 3} in g["edges"]


def test_the_graph_is_capped(monkeypatch):
    monkeypatch.setattr(graph, "EDGES_MAX", 5)
    entries = [{"id": f"mcp:{i}", "kind": "mcp_server", "name": f"s{i}", "subjects": {"device": i},
                "signals": {"mcp": {**mcp(f"github-{i}"), "clients": ["cursor"]}}} for i in range(10)]
    g = graph.edges(entries)
    assert g["truncated"] is True and len(g["edges"]) <= 5
    assert g["edges"][0]["to"] == "mcp:9"                    # most devices first


# ── the admin route ──────────────────────────────────────────────────


def client_for(tenant):
    from api.routes_discovery import router
    app = FastAPI()

    @app.middleware("http")
    async def _tenant(request: Request, call_next):
        request.state.tenant_id = tenant
        return await call_next(request)
    app.include_router(router)
    return TestClient(app)


def test_the_graph_route_is_tenant_scoped(store):
    record(T, mcp("prod-db", "npx", "@modelcontextprotocol/server-postgres", client="cursor"))
    r = client_for(T).get("/v1/tenant/me/discovery/graph?resource=database")
    assert r.status_code == 200
    assert any(e["to"] == "resource:database:postgres" for e in r.json()["edges"])
    assert client_for(OTHER).get("/v1/tenant/me/discovery/graph").json() == \
        {"edges": [], "nodes": {}, "truncated": False}


def test_the_entry_route_still_resolves_ids_with_slashes(store):
    record(T, mcp("gh", "npx", "@modelcontextprotocol/server-github", client="cursor"))
    (e,) = inv.all_entries(T)
    d = client_for(T).get(f"/v1/tenant/me/discovery/inventory/{e['id']}").json()
    assert d["signals"]["mcp"]["resource_hints"] == ["github"]
