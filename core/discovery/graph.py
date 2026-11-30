"""What discovered MCP servers give access to, and the graph
client -> MCP server -> resource. Spec:
docs/specs/discovery-running-mcp-graph-posture.md, task 2.

Resource hints are worked out from the fields a source already reports for an
MCP server (server name, command base name, package, host), never from its
arguments or env, which no source sends. They are a fixed vocabulary, matched
on whole tokens so `laws` is not `aws`.

The graph is derived on read from the inventory; nothing new is stored but the
hints and the clients on each MCP server entry.
"""

from __future__ import annotations

import re
from typing import Optional

HINTS_MAX = 10
EDGES_MAX = 2_000

#: Whole-token keyword -> resource hint.
_KEYWORDS: dict[str, str] = {
    "github": "github", "githubcopilot": "github", "gitlab": "gitlab", "bitbucket": "bitbucket",
    "postgres": "database:postgres", "postgresql": "database:postgres", "supabase": "database:postgres",
    "neon": "database:postgres",
    "mysql": "database:mysql", "mariadb": "database:mysql",
    "sqlite": "database:sqlite", "mongo": "database:mongodb", "mongodb": "database:mongodb",
    "redis": "database:redis", "snowflake": "database:snowflake", "bigquery": "database:bigquery",
    "clickhouse": "database:clickhouse",
    "filesystem": "filesystem",
    "slack": "slack", "jira": "jira", "confluence": "atlassian", "atlassian": "atlassian",
    "linear": "linear", "notion": "notion", "gdrive": "google_drive", "gmail": "gmail",
    "salesforce": "salesforce", "stripe": "stripe", "sentry": "sentry",
    "aws": "cloud:aws", "gcp": "cloud:gcp", "azure": "cloud:azure",
    "kubernetes": "kubernetes", "k8s": "kubernetes", "kubectl": "kubernetes", "docker": "docker",
    "puppeteer": "browser", "playwright": "browser", "browser": "browser",
    "shell": "shell", "terminal": "shell",
}
_SPLIT = re.compile(r"[/@\-_.:\s]+")

#: The MCP client names the device collector reports (catalog.MCP_CONFIG_PATHS)
#: -> catalog ids. VS Code's mcp.json is read by GitHub Copilot's agent mode.
CLIENT_TO_CATALOG = {
    "claude-desktop": "claude", "claude-code": "claude-code", "cursor": "cursor",
    "windsurf": "windsurf", "vscode": "github-copilot", "gemini-cli": "gemini-cli",
    "codex": "codex", "cline": "cline",
}


def _tokens(*values: str) -> set:
    out = set()
    for v in values:
        out.update(t for t in _SPLIT.split(str(v or "").lower()) if t)
    return out


def resource_hints(mcp: Optional[dict]) -> list[str]:
    """What an MCP server most likely reaches, from its reported fields."""
    if not isinstance(mcp, dict):
        return []
    toks = _tokens(mcp.get("server_name"), mcp.get("command"), mcp.get("package"), mcp.get("host"))
    return sorted({_KEYWORDS[t] for t in toks if t in _KEYWORDS})[:HINTS_MAX]


def client_node(client: str) -> str:
    c = str(client or "").strip().lower()
    return f"catalog:{CLIENT_TO_CATALOG[c]}" if c in CLIENT_TO_CATALOG else f"client:{c}"


def _resource_matches(hint: str, wanted: str) -> bool:
    return not wanted or hint == wanted or hint.startswith(wanted + ":")


def edges(entries: list[dict], *, resource: str = "", client: str = "") -> dict:
    """{edges, nodes, truncated} for the tenant's MCP server entries.

    `resource` keeps servers with that hint (`database` matches every
    `database:*`); `client` keeps servers that client uses (a client name such
    as `cursor` or a node id such as `catalog:cursor`)."""
    resource = (resource or "").strip().lower()
    client = (client or "").strip().lower()
    want_client = client if ":" in client else (client_node(client) if client else "")
    names = {e["id"]: e for e in entries}
    rows = []
    for e in entries:
        if e.get("kind") != "mcp_server":
            continue
        mcp = (e.get("signals") or {}).get("mcp") or {}
        hints = mcp.get("resource_hints")
        if hints is None:                      # recorded before hints existed
            hints = resource_hints(mcp)
        if resource and not any(_resource_matches(h, resource) for h in hints):
            continue
        clients = [client_node(c) for c in (mcp.get("clients") or ([mcp["client"]] if mcp.get("client") else []))]
        if want_client and want_client not in clients:
            continue
        devices = int((e.get("subjects") or {}).get("device") or 0)
        rows.append((devices, e, clients, hints))
    rows.sort(key=lambda r: (-r[0], r[1].get("name") or r[1]["id"]))

    out, nodes, truncated = [], {}, False

    def node(nid: str) -> None:
        if nid in nodes:
            return
        e = names.get(nid)
        if e:
            nodes[nid] = {"name": e.get("name") or nid, "kind": e.get("kind")}
        elif nid.startswith("resource:"):
            nodes[nid] = {"name": nid.split(":", 1)[1], "kind": "resource"}
        elif nid.startswith("catalog:"):
            from core.discovery import catalog as cat
            c = cat.by_id().get(nid.split(":", 1)[1])
            nodes[nid] = {"name": c["name"] if c else nid, "kind": c["kind"] if c else "client"}
        else:
            nodes[nid] = {"name": nid.split(":", 1)[-1], "kind": "client"}

    for devices, e, clients, hints in rows:
        add = [{"from": c, "to": e["id"], "relation": "uses_mcp", "devices": devices} for c in clients] + \
              [{"from": e["id"], "to": f"resource:{h}", "relation": "accesses"} for h in hints]
        if len(out) + len(add) > EDGES_MAX:
            truncated = True
            break
        out.extend(add)
        node(e["id"])
        for x in add:
            node(x["from"])
            node(x["to"])
    return {"edges": out, "nodes": nodes, "truncated": truncated}
