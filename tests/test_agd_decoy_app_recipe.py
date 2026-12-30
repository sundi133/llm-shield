"""examples/agd-decoys/forward-decoys.mjs, the recipe /agent-detection-decoys/
gives an app that forwards decoys itself.

The recipe runs in Node and records what it would send; the real collector
then answers that request. Pins: each visitor keeps their own identity, only
decoy paths leave the app, no body and no cookie but `_shs`, and a slow or
broken Shield is a 404. Also pins what the page says about which site key a
CDN or Nginx needs.
"""
import json
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, sitekeys, stream, traps
from storage import tenant_store as ts

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / "examples" / "agd-decoys" / "forward-decoys.mjs"
ACME, SHOP, SHS = "acme", "https://shop.acme.example", "ab" * 12
APP = "10.9.8.7"                                  # what the collector sees when nothing names the visitor

RUNNER = """
import { readFileSync } from "node:fs";
const { decoyConfig, forwardDecoy, visitorAddress } = await import(process.argv[2]);
const c = JSON.parse(readFileSync(process.argv[3], "utf8"));
const out = [];
for (const r of c.requests) {
  let sent = null;
  const fetchImpl = async (url, init) => {
    sent = { url, method: init.method, headers: Object.fromEntries(init.headers), body: init.body ?? null };
    if (r.answer === "throw") throw new Error("down");
    return new Response("fake", { status: r.answer || 200, headers: { "content-type": "text/plain", "set-cookie": "x=1" } });
  };
  const req = new Request(r.url, { method: r.method || "GET", headers: r.headers, body: r.body });
  const res = await forwardDecoy(decoyConfig(c.env), req, visitorAddress(req, r.hops || 1), { fetchImpl });
  out.push({ sent, status: res && res.status, headers: res && Object.fromEntries(res.headers) });
}
console.log(JSON.stringify(out));
"""


def _node():
    node = shutil.which("node")
    m = node and re.match(r"v(\d+)", subprocess.run([node, "--version"], capture_output=True, text=True).stdout)
    return node if m and int(m.group(1)) >= 20 else None


NODE = _node()
needs_node = pytest.mark.skipif(NODE is None, reason="Node 20+ not installed")


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "s")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "t")
    monkeypatch.setenv("SHIELD_TRUST_PROXY_HEADERS", "1")
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGENT_DETECTION_COLLECTOR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    mods = (decoys, sitekeys, stream, traps)
    for m in mods:
        m._reset_memory_for_tests()
    ts.create_tenant(ACME, {"name": ACME, "plan": "pro"})
    decoys.save(ACME, {"enabled": True, "key_prefix": "acme_pk_"})
    yield decoys.plan(ACME)
    for m in mods:
        m._reset_memory_for_tests()


def _env(key, plan):
    return {"SHIELD_AGD_COLLECTOR_URL": "https://collect.example/", "SHIELD_AGD_SITE_KEY": key,
            "SHIELD_AGD_FORWARD_SECRET": sitekeys.get(key)["forward_secret"],
            "SHIELD_AGD_DECOY_PATHS": ",".join(decoys.paths(plan)), "SHIELD_AGD_DECOY_HEADER": plan["header"]}


def _run(tmp_path, env, requests):
    (tmp_path / "run.mjs").write_text(RUNNER)
    (tmp_path / "case.json").write_text(json.dumps({"env": env, "requests": requests}))
    r = subprocess.run([NODE, str(tmp_path / "run.mjs"), RECIPE.as_uri(), str(tmp_path / "case.json")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _deliver(client, sent):
    """Give the collector the request the recipe made, as if from the app's address."""
    u = urllib.parse.urlsplit(sent["url"])
    client.cookies.clear()
    return client.request(sent["method"], u.path + (f"?{u.query}" if u.query else ""),
                          headers={**sent["headers"], "X-Forwarded-For": APP})


def _hits():
    return [e for e in stream.memory_entries(ACME) if e["kind"] == "decoy"]


def _app_key():
    return sitekeys.create(ACME, origins=[SHOP], decoys_via_app=True)["site_key"]


@needs_node
def test_each_visitor_keeps_their_own_identity(site, tmp_path):
    key, client = _app_key(), TestClient(collector.create_app(), base_url="https://collect.example")
    path = site["configs"][0]
    reqs = [{"url": SHOP + path, "headers": {"user-agent": "UA", "x-forwarded-for": xff}}
            for xff in ("203.0.113.7", "192.0.2.44", "198.18.0.9, 203.0.113.7")]      # the last one made up an entry
    for o in _run(tmp_path, _env(key, site), reqs):
        assert _deliver(client, o["sent"]).status_code == 200
    a, b, c = [h["shs"] for h in _hits()]
    assert a == c != b


@needs_node
def test_paths_below_the_decoy_api_are_signed_as_shield_reads_them(site, tmp_path):
    """A percent-encoded path must not lose the visitor: Shield checks the decoded one."""
    key, client = _app_key(), TestClient(collector.create_app(), base_url="https://collect.example")
    h = {"user-agent": "UA", "x-forwarded-for": "203.0.113.7"}
    out = _run(tmp_path, _env(key, site), [{"url": SHOP + site["api"] + p, "headers": h} for p in ("/users", "/a%20b?x=1")])
    for o in out:
        _deliver(client, o["sent"])
    a, b = [x["shs"] for x in _hits()]
    assert a == b and "?x=1" in out[1]["sent"]["url"]


@needs_node
def test_following_the_instruction_through_the_app_is_proof(site, tmp_path):
    key, client = _app_key(), TestClient(collector.create_app(), base_url="https://collect.example")
    code = traps.code(traps.tenant_key(ACME), SHS, "D", traps.day())
    (o,) = _run(tmp_path, _env(key, site), [{"url": SHOP + site["api"] + "/x", "headers": {
        "user-agent": "UA", "x-forwarded-for": "203.0.113.7", "cookie": f"login=secret; _shs={SHS}", site["header"]: code}}])
    _deliver(client, o["sent"])
    (hit,) = _hits()
    assert hit["shs"] == SHS and hit["decoy"]["followed"] is True


@needs_node
def test_only_decoy_paths_leave_the_app_and_only_what_the_page_says(site, tmp_path):
    key, h = _app_key(), {"user-agent": "UA", "x-forwarded-for": "203.0.113.7", "cookie": f"login=secret; _shs={SHS}",
                          "x-internal": "private"}
    mine, admin = _run(tmp_path, _env(key, site), [
        {"url": SHOP + "/account", "headers": h},
        {"url": SHOP + site["admin"], "method": "POST", "body": "u=a&p=b", "headers": h}])
    assert mine == {"sent": None, "status": None, "headers": None}
    sent = admin["sent"]
    assert sent["body"] is None and sent["headers"]["cookie"] == f"_shs={SHS}"
    assert "x-internal" not in sent["headers"] and "x-forwarded-for" not in sent["headers"]
    secret = sitekeys.get(key)["forward_secret"]
    assert secret not in json.dumps(sent)                                   # it signs, it is never sent
    assert "set-cookie" not in admin["headers"] and admin["headers"]["x-robots-tag"].startswith("noindex")


@needs_node
@pytest.mark.parametrize("answer", ["throw", 500, 503])
def test_shield_down_is_a_404(site, tmp_path, answer):
    (o,) = _run(tmp_path, _env(_app_key(), site),
                [{"url": SHOP + site["admin"], "headers": {"x-forwarded-for": "203.0.113.7"}, "answer": answer}])
    assert o["status"] == 404


@needs_node
@pytest.mark.parametrize("missing", ["SHIELD_AGD_COLLECTOR_URL", "SHIELD_AGD_SITE_KEY", "SHIELD_AGD_FORWARD_SECRET",
                                     "SHIELD_AGD_DECOY_PATHS"])
def test_without_its_settings_every_path_stays_yours(site, tmp_path, missing):
    env = {k: v for k, v in _env(_app_key(), site).items() if k != missing}
    (o,) = _run(tmp_path, env, [{"url": SHOP + site["admin"], "headers": {}}])
    assert o == {"sent": None, "status": None, "headers": None}


@pytest.mark.parametrize("cdn_key,separate", [(True, True), (False, False)])
def test_a_cdn_needs_a_key_made_for_it(site, cdn_key, separate):
    """The page: with a key made without "Our CDN forwards /_shs/", every
    visitor behind Nginx or a CDN looks like your server."""
    rec = sitekeys.create(ACME, origins=[SHOP], xff_hops=2 if cdn_key else 1)
    client = TestClient(collector.create_app(), base_url="https://collect.example")
    secret = sitekeys.get(rec["site_key"]).get("forward_secret") or "none"
    for ip in ("203.0.113.7", "192.0.2.44"):
        r = client.get("/decoy" + site["configs"][0], headers={
            "X-Shield-Site": rec["site_key"], "X-Shield-Visitor": ip, "X-Shield-Edge": secret,
            "X-Forwarded-For": APP, "User-Agent": "UA"})
        assert r.status_code == 200
    a, b = [h["shs"] for h in _hits()]
    assert (a != b) is separate
