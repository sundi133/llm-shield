"""Request access to an AI service that is not approved
(docs/specs/ai-access-allowlist.md, task 6).

The resolver (which host may be asked for, what an approval changes), the
routes (the extension's path: tenant key, managed fleet), and the device
agent end to end against the real Shield app: the local page, the review
queue, approval for the laptop's fleet, and the next bundle letting it through.
"""
from __future__ import annotations

import http.client
import json
from urllib.parse import urlencode

import pytest

from tests.test_ai_access import BASE, app, client  # noqa: F401  (fixtures)
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_agent_exceptions import _agent, _local

from core.discovery import catalog
from core.dlp import ai_access as aa

SITE = "/v1/shield/exceptions/site"
REVIEW = "/v1/tenant/me/exceptions"
ENTRIES = catalog.entries("t")


def _pol(**ai):
    return {"ai_access": {"default": {"mode": "allowlist", "approved": ["chatgpt"]}, **ai}}


# ── the resolver ─────────────────────────────────────────────────────


@pytest.mark.parametrize("host, entry", [
    ("claude.ai", "claude"), ("www.claude.ai", "claude"),
    ("gemini.google.com", "gemini"),                      # the closest entry, not a Google one
    ("aistudio.google.com", "ai-studio"),
])
def test_a_denied_host_names_its_catalog_entry(host, entry):
    t, why = aa.site_target(_pol(), "default", ENTRIES, host)
    assert why == "" and t["entry_id"] == entry and t["fleet"] == "default"
    assert t["host"] == host


def test_one_request_per_service_whatever_host_was_hit():
    a, _ = aa.site_target(_pol(), "default", ENTRIES, "claude.ai")
    b, _ = aa.site_target(_pol(), "default", ENTRIES, "www.claude.ai")
    assert aa.site_sha(a) == aa.site_sha(b)


@pytest.mark.parametrize("policy, host, why", [
    ({}, "claude.ai", "request_access_off"),                                  # never set
    ({"ai_access": {"default": {"mode": "open", "approved": []}}}, "claude.ai", "request_access_off"),
    (_pol(request_access=False), "claude.ai", "request_access_off"),
    (_pol(), "chatgpt.com", "not_denied"),                                    # approved
    (_pol(), "auth.openai.com", "not_denied"),                                # approved companion
    (_pol(), "example.org", "not_denied"),                                    # not an AI host
    (_pol(), "not a host", "not_denied"),
    ({**_pol(), "discovery": {"enabled": False, "blocked_hosts": ["claude.ai"]}},
     "claude.ai", "blocked"),                                                 # an admin's block
])
def test_what_cannot_be_asked_for(policy, host, why):
    assert aa.site_target(policy, "default", ENTRIES, host) == (None, why)


def test_a_host_outside_the_catalog_is_asked_for_by_name():
    t, _ = aa.site_target(_pol(extra_denied=["new-ai.example"]), "default", ENTRIES, "new-ai.example")
    assert t == {"host": "new-ai.example", "entry_id": "", "name": "new-ai.example", "fleet": "default"}


def test_fleet_scope_touches_only_that_fleet():
    p = _pol(fleets={"eng": {"mode": "allowlist", "approved": ["chatgpt", "github-copilot"]}})
    t = {"host": "claude.ai", "entry_id": "claude", "name": "Claude", "fleet": "sales"}
    out = aa.grant_site(p, t, "fleet")["ai_access"]
    assert out["fleets"]["sales"] == {"mode": "allowlist", "approved": ["chatgpt", "claude"]}
    assert out["default"]["approved"] == ["chatgpt"] and "claude" not in out["fleets"]["eng"]["approved"]
    # The default fleet with no override of its own reads the default.
    out = aa.grant_site(p, {**t, "fleet": "default"}, "fleet")["ai_access"]
    assert out["default"]["approved"] == ["chatgpt", "claude"]
    assert "claude" not in out["fleets"]["eng"]["approved"] and "default" not in out["fleets"]


def test_company_scope_reaches_every_fleet_with_its_own_list():
    p = _pol(fleets={"eng": {"mode": "allowlist", "approved": ["chatgpt"]}})
    t = {"host": "claude.ai", "entry_id": "claude", "name": "Claude", "fleet": "sales"}
    out = aa.grant_site(p, t, "company")["ai_access"]
    assert out["default"]["approved"] == ["chatgpt", "claude"]
    assert out["fleets"] == {"eng": {"mode": "allowlist", "approved": ["chatgpt", "claude"]}}
    assert aa.grant_site(p, t, "company") == aa.grant_site(aa.grant_site(p, t, "company"), t, "company")


# ── the routes (an extension: tenant key, managed fleet) ─────────────


def _ask(client, host="claude.ai", user="ana@corp", **body):
    return client.post(SITE, json={"host": host, "reason": "vendor shares specs there", **body},
                       headers={"X-Agent-Key": user})


def test_ask_review_and_approve_for_the_fleet(client):
    raw = {"ai_access": {"default": {"mode": "allowlist", "approved": ["chatgpt"]},
                         "fleets": {"sales": {"mode": "allowlist", "approved": ["chatgpt"]}}}}
    assert client.put(BASE, json=raw).status_code == 200
    r = _ask(client, fleet="sales")
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["kind"] == "site" and rec["status"] == "pending"
    assert rec["site"] == {"host": "claude.ai", "entry_id": "claude", "name": "Claude", "fleet": "sales"}
    assert _ask(client, host="www.claude.ai", fleet="sales").json()["request_id"] == rec["request_id"]

    # The person polls it; no prompt-exception switch, no grant.
    mine = client.get(f"/v1/shield/exceptions/{rec['request_id']}", headers={"X-Agent-Key": "ana@corp"})
    assert mine.status_code == 200 and mine.json()["kind"] == "site"
    assert client.get(f"/v1/shield/exceptions/{rec['request_id']}",
                      headers={"X-Agent-Key": "bob@corp"}).status_code == 404

    queue = client.get(REVIEW).json()["requests"]
    assert [q["request_id"] for q in queue] == [rec["request_id"]] and queue[0]["kind"] == "site"
    rid = rec["request_id"]
    assert client.post(f"{REVIEW}/{rid}/approve", json={"always": {"scope": "prompt"}}).status_code == 400
    assert client.post(f"{REVIEW}/{rid}/approve", json={"site_scope": "everyone"}).status_code == 400
    assert client.get(REVIEW).json()["requests"][0]["status"] == "pending"   # refusals left it

    r = client.post(f"{REVIEW}/{rid}/approve", json={"reason": "ok for sales", "site_scope": "fleet"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved"
    a = client.get(BASE).json()["policy"]["ai_access"]
    assert a["fleets"]["sales"]["approved"] == ["chatgpt", "claude"]
    assert a["default"]["approved"] == ["chatgpt"]
    assert client.post(f"{REVIEW}/{rid}/approve", json={}).status_code == 409   # first decision stands
    # Approved: sales may use it, so there is nothing left to ask for; others still may.
    assert _ask(client, fleet="sales").status_code == 409
    assert _ask(client, user="cy@corp").status_code == 201


def test_company_approval_and_denial(client):
    assert client.put(BASE, json={"ai_access": {
        "default": {"mode": "allowlist", "approved": ["chatgpt"]},
        "fleets": {"eng": {"mode": "allowlist", "approved": ["chatgpt"]}}}}).status_code == 200
    rid = _ask(client, host="perplexity.ai").json()["request_id"]
    assert client.post(f"{REVIEW}/{rid}/approve", json={"site_scope": "company"}).status_code == 200
    a = client.get(BASE).json()["policy"]["ai_access"]
    assert "perplexity" in a["default"]["approved"] and "perplexity" in a["fleets"]["eng"]["approved"]
    rid = _ask(client, host="claude.ai").json()["request_id"]
    assert client.post(f"{REVIEW}/{rid}/deny", json={"reason": "use ChatGPT"}).status_code == 200
    assert "claude" not in client.get(BASE).json()["policy"]["ai_access"]["default"]["approved"]


def test_what_the_route_refuses(client):
    assert _ask(client).status_code == 404                                    # never set
    assert client.put(BASE, json={**_pol(), "discovery": {"enabled": False,
                                                          "blocked_hosts": ["grok.com"]}}).status_code == 200
    assert _ask(client, host="grok.com").status_code == 403                  # explicit block
    assert _ask(client, host="chatgpt.com").status_code == 409               # approved
    assert _ask(client, fleet="Bad Fleet").status_code == 400
    assert client.post(SITE, json={"host": "claude.ai", "reason": "x"},
                       headers={"X-Agent-Key": "ana"}).status_code == 400    # no real reason
    assert client.post(SITE, json={"host": "claude.ai", "reason": "for work"}).status_code == 400  # who?


def test_the_portal_shows_and_decides_site_requests():
    import os
    html = open(os.path.join(os.path.dirname(__file__), "..", "static", "tenant.html")).read()
    body = html[html.index("function exSiteDetail(rec)"):html.index("function exDetail(rec)")]
    assert "site_scope: scope" in body and "xfEsc(s.name || s.host)" in body
    assert "${s.name" not in body and "${s.host" not in body                  # escaped
    assert "if (rec.kind === 'site') return exSiteDetail(rec);" in html


# ── the device agent, end to end ─────────────────────────────────────


@pytest.fixture
def laptop(tmp_path, shield):
    from votal_device_agent.local_api import LocalApi
    agent = _agent(tmp_path, shield, requests_on=False)        # fleet "sales"
    assert shield.put("/v1/tenant/me/dlp-policy", json={
        "fleet_modes": {"sales": "enforce"},
        "ai_access": {"default": {"mode": "allowlist", "approved": ["chatgpt"]}}}).status_code == 200
    agent.sync_once()
    api = LocalApi(agent, secret="s" * 43, port=0)
    agent.port = api.start()
    agent.engine.access_base = f"http://127.0.0.1:{agent.port}"
    yield agent
    api.stop()


def _page(port, method, path, form=None, origin=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": f"127.0.0.1:{port}"}
    if origin:
        h["Origin"] = origin
    body = None
    if form is not None:
        body = urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    out = (r.status, r.read().decode())
    c.close()
    return out


def test_the_agent_asks_for_its_fleet_and_the_approval_reaches_it(laptop, shield):
    e = laptop.engine
    assert e.block_reason("claude.ai") == "not_approved"
    link = e.access_link("claude.ai")
    assert link == f"http://127.0.0.1:{laptop.port}/access?h=claude.ai"
    assert e.access_link("chatgpt.com") == ""

    status, page = _page(laptop.port, "GET", "/access?h=claude.ai")
    assert status == 200 and "Request access" in page and "Use ChatGPT instead" in page
    assert _page(laptop.port, "GET", "/access?h=chatgpt.com")[0] == 404          # nothing to ask
    assert _page(laptop.port, "POST", "/access?h=claude.ai", {"reason": "vendor specs"},
                 origin="https://evil.example")[0] == 403                         # not from a web page
    status, page = _page(laptop.port, "POST", "/access?h=claude.ai", {"reason": "vendor specs"},
                         origin=f"http://127.0.0.1:{laptop.port}")
    assert status == 200 and "Request sent" in page, page

    queue = shield.get(REVIEW).json()["requests"]
    assert len(queue) == 1
    rec = queue[0]
    assert rec["kind"] == "site" and rec["site"]["fleet"] == "sales"
    assert rec["user_id"].startswith("device:")                                 # the key, not a header
    # The extension, through the agent: the same open request.
    assert _local(laptop.port, "/v1/local/access-request",
                  {"host": "www.claude.ai", "reason": "vendor specs"})[0] == 200
    assert len(shield.get(REVIEW).json()["requests"]) == 1

    r = shield.post(f"{REVIEW}/{rec['request_id']}/approve", json={"site_scope": "fleet"})
    assert r.status_code == 200, r.text
    laptop.sync_once()
    assert e.block_reason("claude.ai") is None and e.is_approved_host("claude.ai")
    assert e.block_reason("perplexity.ai") == "not_approved"
    assert _local(laptop.port, "/v1/local/access-request",
                  {"host": "claude.ai", "reason": "vendor specs"})[0] == 409


def test_without_request_access_the_agent_offers_nothing(laptop, shield):
    assert shield.put("/v1/tenant/me/dlp-policy", json={
        "fleet_modes": {"sales": "enforce"},
        "ai_access": {"default": {"mode": "allowlist", "approved": ["chatgpt"]},
                      "request_access": False}}).status_code == 200
    laptop.sync_once()
    assert laptop.engine.access_link("claude.ai") == ""
    assert _page(laptop.port, "GET", "/access?h=claude.ai")[0] == 404
    assert _local(laptop.port, "/v1/local/access-request",
                  {"host": "claude.ai", "reason": "vendor specs"})[0] == 409


def test_the_proxy_block_names_the_page():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tflow
    from tests.test_device_agent_ai_access import ALLOW, _engine
    from votal_device_agent.proxy import DeviceProxyAddon
    e = _engine(ALLOW)
    e.access_base = "http://127.0.0.1:47823"
    f = tflow.tflow()
    f.request.method, f.request.host, f.request.port = "CONNECT", "claude.ai", 443
    DeviceProxyAddon(e).http_connect(f)
    assert b"To ask for it, open http://127.0.0.1:47823/access?h=claude.ai" in f.response.content


# ── the extension ────────────────────────────────────────────────────


def test_the_extension_asks_through_the_agent_then_shield():
    import os
    ext = os.path.join(os.path.dirname(__file__), "..", "examples", "browser-extension")
    bg = open(os.path.join(ext, "background.js")).read()
    body = bg[bg.index("async function requestAccess("):bg.index("async function refreshAccessPolicy(")]
    assert body.index('agentCall("/v1/local/access-request"') < body.index('"/v1/shield/exceptions/site"')
    assert 'accessReason(await accessPolicy(), host) !== "not_approved"' in body
    assert '"shield-access-request"' in bg and '"shield-open-access"' in bg
    content = open(os.path.join(ext, "content.js")).read()
    assert 'excSend({ type: "shield-open-access"' in content and "v.request_access ?" in content
    page = open(os.path.join(ext, "blocked.js")).read()
    assert "textContent" in page and "innerHTML" not in page
    assert 'reason !== "not_approved" || !policy.request_access' in page
