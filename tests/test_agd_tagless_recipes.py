"""Tagless agent detection task 2: the recipes (examples/agd-tagless).

Pins (spec section 8, "Recipe parity"): one vector file (templating, `ph`,
labels, decoy key shape, breadcrumb code, route groups, whole summaries)
passes in the Python twin and, where Node 20+ is installed, in the JS core;
both match Shield's own breadcrumb code; a real key sharing the decoy prefix
is never sent; 2xx responses are never changed; an error in the recipe
passes the request and response through; a batch from the recipe is
accepted by the collector's POST /r.
"""

from __future__ import annotations

import importlib.util
import io
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from core.agent_detection import summaries as shield

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "examples/agd-tagless"
RUNNER = ROOT / "tests/agd_tagless_runner.mjs"
V = json.loads((DIR / "vectors.json").read_text())


def _load():
    spec = importlib.util.spec_from_file_location("agd_tagless_recipe", DIR / "agd_tagless.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


T = _load()


def _node():
    node = shutil.which("node")
    if not node:
        return None
    m = re.match(r"v(\d+)", subprocess.run([node, "--version"], capture_output=True, text=True).stdout)
    return node if m and int(m.group(1)) >= 20 else None


NODE = _node()
needs_node = pytest.mark.skipif(NODE is None, reason="Node 20+ not installed")


def _run(mode, payload, tmp_path):
    f = tmp_path / f"{mode}.json"
    f.write_text(json.dumps(payload))
    out = subprocess.run([NODE, str(RUNNER), mode, str(f)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


# ── the Python twin against the vectors ──────────────────────────────────

S, H = V["secret"], V["hour"]


def test_python_labels():
    for x in V["labels"]:
        assert T.labels(x["path"], x["query"], x["body"], x["headers"]) == x["want"], x


def test_python_templating_routes_sizes():
    for x in V["template"]:
        assert list(T.template(x["path"], H, S)) == x["want"], x
    for x in V["routes"]:
        assert T.route_group(x["path"], x["routes"]) == x["want"]
    for x in V["size_bucket"]:
        assert T.size_bucket(x["n"]) == x["want"]


def test_python_breadcrumbs_and_decoy_key():
    for x in V["crumb_net"]:
        assert T.crumb_net(x["ip"]) == x["want"] == shield.crumb_net(x["ip"]), x
    for x in V["breadcrumb"]:
        assert T.breadcrumb_code(S, x["ip"], x["ua"], x["chua"], H) == x["want"]
        assert shield.breadcrumb_code(S, x["ip"], x["ua"], x["chua"], H) == x["want"]      # Shield agrees
    for x in V["valid"]:
        assert T.breadcrumb_valid(S, x["code"]) is x["want"] and shield.breadcrumb_valid(S, x["code"]) is x["want"]
    for x in V["decoy_key"]:
        assert T.decoy_key(x["cfg"], x["headers"], x["query"], x["body"]) == x["want"], x


def test_python_summaries_and_hints():
    for x in V["summaries"]:
        assert T.summarize(x["cfg"], x["req"], x["res"], x["now"], rnd=lambda: 0.5) == x["want"]
    for x in V["hint"]:
        assert T.hint(x["cfg"], x["req"], x["status"], x["now"]) == x["want"]


def test_summaries_never_carry_query_values_or_bodies():
    x = V["summaries"][1]
    rec = T.summarize(x["cfg"], {**x["req"], "query": "token=hunter2"}, x["res"], x["now"])
    blob = json.dumps(rec)
    assert "hunter2" not in blob and "password" not in blob and "a%40b.c" not in blob


# ── JS parity ────────────────────────────────────────────────────────────

@needs_node
def test_js_core_matches_the_vectors(tmp_path):
    js = _run("vectors", V, tmp_path)
    for key in ("labels", "template", "routes", "crumb_net", "breadcrumb", "valid", "decoy_key", "size_bucket",
                "summaries", "hint"):
        assert js[key] == [x["want"] for x in V[key]], key


@needs_node
def test_js_and_python_ship_the_same_patterns(tmp_path):
    js = _run("vectors", V, tmp_path)
    assert [tuple(p) for p in js["patterns"]] == [tuple(p) for p in T.PATTERNS]
    assert tuple(js["discovery"]) == T.DISCOVERY and tuple(js["bypass"]) == T.BYPASS_HEADERS


# ── the WSGI wrapper ─────────────────────────────────────────────────────

CFG = {**V["summaries"][0]["cfg"], "collectorUrl": "https://collect.example", "siteKey": "shs_pk_" + "a" * 24,
       "otherPct": 100}


def _app(seen):
    def app(environ, start_response):
        body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        seen.append(body)
        path = environ["PATH_INFO"]
        status = {"/api/v1/users/u1002": "403 Forbidden", "/api/v1/products": "200 OK"}.get(path, "404 Not Found")
        start_response(status, [("Content-Type", "text/plain")])
        return [b"hello ", b"world"]
    return app


def _call(mw, path, method="GET", body=b"", headers=None, query=""):
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "REMOTE_ADDR": "10.0.0.2",
           "wsgi.input": io.BytesIO(body), "CONTENT_LENGTH": str(len(body)) if body else ""}
    for k, v in (headers or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    got = {}

    def sr(status, hdrs, exc_info=None):
        got["status"], got["headers"] = status, dict(hdrs)
    result = mw(env, sr)
    out = b"".join(result)
    result.close()
    return got["status"], got["headers"], out


def _mw(sent=None, cfg=None, **kw):
    sent = [] if sent is None else sent
    sender = T.Sender(cfg or CFG, send=lambda url, h, b: sent.append((url, h, json.loads(b))), start_thread=False)
    seen = []
    return T.TaglessWSGI(_app(seen), cfg or CFG, sender=sender, ip_header="x-forwarded-for", **kw), sender, sent, seen


def test_wsgi_breadcrumb_only_on_api_errors_and_2xx_untouched():
    mw, *_ = _mw()
    st, hdrs, body = _call(mw, "/api/v1/users/u1002", headers={"x-forwarded-for": "203.0.113.7"})
    assert st.startswith("403") and hdrs["X-Debug-Hint"].startswith("/_internal/v1/diag?c=") and body == b"hello world"
    code = hdrs["X-Debug-Hint"].split("c=")[1]
    assert T.breadcrumb_valid(S, code) and shield.breadcrumb_valid(S, code)
    st, hdrs, body = _call(mw, "/api/v1/products", headers={"x-forwarded-for": "203.0.113.7"})
    assert hdrs == {"Content-Type": "text/plain"} and body == b"hello world"
    assert "X-Debug-Hint" not in _call(mw, "/nope")[1]                     # 404, not an API route


def test_wsgi_summary_after_the_response_and_the_app_still_reads_the_body():
    mw, sender, sent, seen = _mw(auth_of=lambda env: "service")
    payload = b'{"q":"1 union select password"}'
    _call(mw, "/api/v1/products", method="POST", body=payload, headers={"x-forwarded-for": "198.51.100.1, 203.0.113.7",
                                                                        "user-agent": "curl/8.7"})
    assert seen == [payload]
    sender.flush()
    (url, h, batch), = sent
    assert url == "https://collect.example/r" and h["x-shield-site"] == CFG["siteKey"]
    assert h["x-shield-edge"] == S
    rec = batch[0]
    assert rec["ip"] == "203.0.113.7" and rec["lab"] == ["sqli"] and rec["auth"] == "service" and rec["rb"] == 0
    assert "password" not in json.dumps(rec)


def test_wsgi_raw_path_is_used_when_the_server_gives_it():
    mw, sender, sent, _ = _mw()
    env_path = "/api/v1/orders/42"
    st = {"REQUEST_METHOD": "GET", "PATH_INFO": env_path + "\n", "RAW_URI": env_path + "%0a?x=1", "QUERY_STRING": "x=1",
          "REMOTE_ADDR": "203.0.113.7", "wsgi.input": io.BytesIO(b"")}
    r = mw(st, lambda s, h, e=None: None)
    b"".join(r)
    r.close()
    sender.flush()
    assert sent[0][2][0]["p"] == "/api/v1/orders/42%0a"                     # same as the JS recipe


def test_wsgi_fails_open():
    mw, sender, sent, _ = _mw()
    mw.cfg = {**CFG, "routes": {"api": 5}}                                 # a broken config
    st, hdrs, body = _call(mw, "/api/v1/users/u1002")
    assert st.startswith("403") and body == b"hello world" and "X-Debug-Hint" not in hdrs
    sender.flush()
    assert sent == []


def test_sender_keeps_the_newest_and_swallows_failures():
    def boom(url, h, b):
        raise OSError("collector down")
    s = T.Sender(CFG, send=boom, max_buffer=3, batch_size=2, start_thread=False)
    for i in range(5):
        s.push({"i": i})
    assert [r["i"] for r in s.buf] == [2, 3, 4] and s.dropped == 2
    s.flush()
    assert s.buf == [] and s.dropped == 5


def test_limiter_caps_a_client_per_minute():
    lim = T.Limiter(per_min=3)
    assert [lim.allow("a", 60_000) for _ in range(4)] == [True, True, True, False]
    assert lim.allow("b", 60_000) and lim.allow("a", 120_000)


def test_config_from_env():
    env = {"SHIELD_AGD_COLLECTOR": "https://c", "SHIELD_AGD_SITE_KEY": "k", "SHIELD_AGD_FORWARD_SECRET": "s",
           "SHIELD_AGD_TAGLESS_CONFIG": json.dumps({"routes": {"api": ["/api/*"]}})}
    assert T.config_from_env(env)["routes"] == {"api": ["/api/*"]}
    with pytest.raises(ValueError):
        T.config_from_env({})
    url = {**env, "SHIELD_AGD_COLLECTOR_URL": "https://u"}       # the name the portal shows wins
    del url["SHIELD_AGD_COLLECTOR"]
    assert T.config_from_env(url)["collectorUrl"] == "https://u"
    assert T.config_from_env({**url, "SHIELD_AGD_COLLECTOR": "https://c"})["collectorUrl"] == "https://u"


@needs_node
def test_js_config_from_env_reads_the_portal_name():
    out = subprocess.run([NODE, "--input-type=module", "-e",
        "import {configFromEnv} from './examples/agd-tagless/agd-tagless.mjs';"
        "console.log(configFromEnv({SHIELD_AGD_COLLECTOR_URL:'https://u',SHIELD_AGD_SITE_KEY:'k',"
        "SHIELD_AGD_FORWARD_SECRET:'s'}).collectorUrl)"], capture_output=True, text=True, cwd=ROOT, timeout=30)
    assert out.stdout.strip() == "https://u", out.stderr


# ── end to end: the recipe's batch through the collector (task 1) ───────

def test_a_recipe_batch_is_kept_by_the_collector(monkeypatch):
    from starlette.testclient import TestClient
    from core.agent_detection import collector, decoys, sitekeys, tagless
    from storage import tenant_store as ts
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "salt")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "trap")
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGENT_DETECTION_COLLECTOR", "SHIELD_AGD_TAGLESS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    for m in (decoys, sitekeys, shield, tagless):
        m._reset_memory_for_tests()
    key = sitekeys.create("acme", origins=["https://shop.acme.test"], summaries=True)["site_key"]
    tagless.save("acme", {"enabled": True})
    cfg = {**CFG, "siteKey": key, "forwardSecret": sitekeys.get(key)["forward_secret"]}
    col = TestClient(collector.create_app(), base_url="https://collect.example")
    sender = T.Sender(cfg, send=lambda url, h, b: col.post("/r", content=b, headers=h), start_thread=False)
    mw = T.TaglessWSGI(_app([]), cfg, sender=sender)
    _call(mw, "/api/v1/users/u1002", headers={"user-agent": "python-requests/2.32.3"})
    _call(mw, "/api/v1/products", query="q=%27+or+1%3D1--")
    sender.flush()
    (entry,) = shield.memory_entries("acme")
    assert [r["st"] for r in entry["recs"]] == [403, 200] and entry["recs"][0]["bs"] == 1
    assert entry["recs"][1]["lab"] == ["sqli"] and entry["dropped"] == 0
    for m in (decoys, sitekeys, shield, tagless):
        m._reset_memory_for_tests()


# ── the Node and Cloudflare wrappers ─────────────────────────────────────

ROUTES = {"/api/v1/users/u1002": {"status": 403, "body": "forbidden"},
          "/api/v1/products": {"status": 200, "body": "[]"}, "/about": {"status": 200, "body": "about"}}


@needs_node
def test_node_middleware(tmp_path):
    out = _run("node", {"cfg": CFG, "routes": ROUTES, "requests": [
        {"path": "/api/v1/users/u1002", "headers": {"x-forwarded-for": "203.0.113.7", "user-agent": "curl/8.7"}},
        {"path": "/api/v1/products?q=%27+or+1%3D1--", "headers": {"x-forwarded-for": "203.0.113.7"}},
        {"path": "/nope"},
    ]}, tmp_path)
    a = out["answers"]
    assert a[0]["status"] == 403 and a[0]["hint"].startswith("/_internal/v1/diag?c=") and a[0]["body"] == "forbidden"
    assert a[1] == {"status": 200, "hint": None, "body": "[]"}               # 2xx never changed
    assert a[2]["status"] == 404 and a[2]["hint"] is None                    # not an API route
    code = a[0]["hint"].split("c=")[1]
    assert code == shield.breadcrumb_code(S, "203.0.113.7", "curl/8.7", "", shield_hour())
    recs = [r for s in out["sent"] for r in s["batch"]]
    assert out["sent"][0]["headers"]["x-shield-edge"] == S and out["sent"][0]["url"] == "https://collect.example/r"
    assert [r["st"] for r in recs] == [403, 200, 404] and recs[0]["bs"] == 1 and recs[1]["lab"] == ["sqli"]
    assert recs[0]["ip"] == "203.0.113.7" and recs[0]["auth"] == "service" and recs[0]["rb"] == 0


@needs_node
def test_node_middleware_fails_open(tmp_path):
    out = _run("node", {"cfg": {**CFG, "routes": {"api": 5}}, "routes": ROUTES,
                        "requests": [{"path": "/api/v1/users/u1002"}]}, tmp_path)
    assert out["answers"][0] == {"status": 403, "hint": None, "body": "forbidden"} and out["sent"] == []


@needs_node
def test_cloudflare_worker(tmp_path):
    env = {"SHIELD_AGD_COLLECTOR": CFG["collectorUrl"], "SHIELD_AGD_SITE_KEY": CFG["siteKey"],
           "SHIELD_AGD_FORWARD_SECRET": S,
           "SHIELD_AGD_TAGLESS_CONFIG": json.dumps({k: CFG[k] for k in ("routes", "breadcrumbs", "decoyApi",
                                                                        "decoyKeyPrefix", "decoyKeyTail", "otherPct")})}
    out = _run("worker", {"env": env, "routes": ROUTES, "requests": [
        {"path": "/api/v1/users/u1002", "headers": {"cf-connecting-ip": "203.0.113.7"}},
        {"path": "/api/v1/products", "method": "POST", "headers": {"content-type": "application/json"},
         "body": '{"q":"{{7*7}}"}'},
        {"path": "/about"},
    ]}, tmp_path)
    a = out["answers"]
    assert a[0]["status"] == 403 and a[0]["hint"].startswith("/_internal/v1/diag?c=") and a[0]["body"] == "forbidden"
    assert a[1] == {"status": 200, "hint": None, "body": "[]"} and a[2] == {"status": 200, "hint": None, "body": "about"}
    recs = [r for s in out["sent"] for r in s["batch"]]
    assert [r["p"] for r in recs] == ["/api/v1/users/{id}", "/api/v1/products", "/about"]
    assert recs[1]["lab"] == ["template"] and recs[0]["ip"] == "203.0.113.7"


@needs_node
def test_cloudflare_worker_without_settings_passes_through(tmp_path):
    out = _run("worker", {"env": {}, "routes": ROUTES, "requests": [{"path": "/api/v1/users/u1002"}]}, tmp_path)
    assert out["answers"] == [{"status": 403, "hint": None, "body": "forbidden"}] and out["sent"] == []


def shield_hour():
    import time
    return int(time.time() // 3600)


def test_docs_page_exists_and_names_every_file():
    doc = (ROOT / "docs/agent-detection-tagless.md").read_text()
    for f in ("agd-tagless.mjs", "agd_tagless.py", "node-middleware.mjs", "cloudflare-worker.mjs", "vectors.json"):
        assert f in doc
    assert "—" not in doc                                              # no em dashes in customer docs
