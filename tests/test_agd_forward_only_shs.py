"""Forwarding rules send Shield its own cookie and no other
(docs/specs/agd-forward-only-shs.md).

The rules we generate for decoys, and the `/_shs/` recipes in the quickstart,
run in front of a customer's site. A visitor's login cookie must not reach
Shield through them. Where the web server is installed the rules run in it for
real; the Worker and Express recipes are taken from the page and run in Node.
"""
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, sitekeys, stream, traps
from storage import tenant_store as ts

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "docs" / "agent-detection-quickstart.md").read_text(encoding="utf-8")
ACME, SHS = "acme", "ab" * 12
ONLY = f"_shs={SHS}"
# (what the browser sends, what may arrive)
COOKIES = [(f"login=secret; {ONLY}; cart=9", ONLY), (ONLY, ONLY), ("login=secret", ""), ("", ""),
           (f"x_shs={SHS}; login=secret", "")]


def _find(*names):
    for n in names:
        p = shutil.which(n) or (n if os.path.isfile(n) else None)
        if p:
            return p
    return None


NGINX = _find("nginx", "/usr/sbin/nginx")
HTTPD = _find("httpd", "apache2", "/usr/sbin/httpd", "/usr/sbin/apache2")
MODULES = next((d for d in ("/usr/libexec/apache2", "/usr/lib/apache2/modules") if os.path.isdir(d)), None)
NODE = _find("node")


@pytest.fixture
def env(monkeypatch):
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


# ── what we generate ─────────────────────────────────────────────────


def test_every_generated_location_sends_only_shields_cookie_and_no_body(env):
    out = decoys.edge_nginx(env, "shs_pk_" + "a" * 24, "https://collect.example")
    blocks = re.findall(r"^location (?:=|\^~) .*?^        error_page[^\n]*\n}", out, re.S | re.M)
    assert len(blocks) == len(decoys.paths(env))
    for b in blocks:
        assert 'proxy_set_header Cookie "_shs=$cookie__shs";' in b and b.count("Cookie") == 1
        assert "proxy_pass_request_body off;" in b and 'proxy_set_header Content-Length "";' in b


def test_the_json_form_says_the_same(env):
    j = decoys.edge_json(env, "shs_pk_x", "")
    assert "Cookie" not in j["keep_headers"] and j["keep_cookies"] == ["_shs"] and j["forward_body"] is False
    assert "Authorization" in j["keep_headers"]          # where an agent presents the fake key


# ── nothing is lost ──────────────────────────────────────────────────


def _who(client, path, key, **headers):
    r = client.get("/decoy" + path, headers={"X-Shield-Site": key, "X-Forwarded-For": "203.0.113.7",
                                             "User-Agent": "UA", **headers})
    assert r.status_code == 200
    return [e for e in stream.memory_entries(ACME) if e["kind"] == "decoy"][-1]["shs"]


def test_shield_sees_the_same_visitor_with_only_its_own_cookie(env):
    key = sitekeys.create(ACME, origins=["https://shop.acme.example"])["site_key"]
    c = TestClient(collector.create_app(), base_url="https://collect.example")
    path = env["configs"][0]
    assert _who(c, path, key, Cookie=f"login=secret; {ONLY}") == _who(c, path, key, Cookie=ONLY) == SHS
    assert _who(c, path, key) == _who(c, path, key, Cookie="_shs=")      # Nginx sends this when there is none
    assert "secret" not in json.dumps(stream.memory_entries(ACME))


def test_the_fake_login_answers_the_same_without_its_form(env):
    key = sitekeys.create(ACME, origins=["https://shop.acme.example"])["site_key"]
    c = TestClient(collector.create_app(), base_url="https://collect.example")
    h = {"X-Shield-Site": key, "X-Forwarded-For": "203.0.113.7", "User-Agent": "UA"}
    a = c.post("/decoy" + env["admin"], headers=h, data={"u": "a", "p": "hunter2"})
    b = c.post("/decoy" + env["admin"], headers=h)
    assert (a.status_code, a.text) == (b.status_code, b.text) and a.status_code == 401


# ── in the real web servers ──────────────────────────────────────────


@pytest.fixture
def shield():
    """A stand-in for the collector that records what arrives."""
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def _any(self):
            n = int(self.headers.get("Content-Length") or 0)
            seen.append({"path": self.path, "headers": dict(self.headers.items()),
                         "cookies": self.headers.get_all("Cookie") or [], "body": self.rfile.read(n).decode()})
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        do_GET = do_POST = _any

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", seen
    srv.shutdown()
    srv.server_close()


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ask(port, path, cookie="", body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, headers={"Cookie": cookie} if cookie else {})
    try:
        return urllib.request.urlopen(req, timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code


class _Server:
    def __init__(self, cmd, port, log):
        self.cmd, self.port, self.log = cmd, port, log

    def __enter__(self):
        # Its own session: a stopping Apache signals its whole process group, pytest included.
        self.p = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                  stdin=subprocess.DEVNULL, start_new_session=True)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                return self
            except OSError:
                if self.p.poll() is not None:
                    break
                time.sleep(0.05)
        self.p.kill()
        pytest.fail(f"server did not start: {self.p.communicate()[0]} {self.log.read_text() if self.log.exists() else ''}")

    def __exit__(self, *a):
        self.p.terminate()
        self.p.wait(10)


def _nginx(tmp_path, locations):
    port, log = _port(), tmp_path / "error.log"
    temps = "".join(f"  {k}_temp_path {tmp_path}/{k};\n" for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    conf = tmp_path / "nginx.conf"
    conf.write_text(f"daemon off;\nmaster_process off;\npid {tmp_path}/pid;\nerror_log {log};\nevents {{}}\n"
                    f"http {{\n  access_log off;\n{temps}  server {{\n    listen 127.0.0.1:{port};\n{locations}\n  }}\n}}\n")
    return _Server([NGINX, "-p", str(tmp_path), "-e", str(log), "-c", str(conf)], port, log)


def _recipe(heading, lang):
    part = PAGE.split(f"### {heading}", 1)[1].split("\n### ", 1)[0]
    return re.search(rf"```{lang}\n(.+?)```", part, re.S).group(1)


def _check(seen, want):
    got = [c for c in seen.pop()["cookies"] if c not in ("", "_shs=")]     # Nginx sends an empty one for "none"
    assert got == ([want] if want else [])


def test_ci_has_the_web_servers():
    """Skipping quietly there would hide a broken recipe."""
    if os.environ.get("SHIELD_REQUIRE_WEB_SERVERS"):
        assert NGINX and HTTPD and MODULES and NODE


@pytest.mark.skipif(not NGINX, reason="nginx not installed")
def test_generated_decoy_rules_in_real_nginx(env, shield, tmp_path):
    url, seen = shield
    with _nginx(tmp_path, decoys.edge_nginx(env, "shs_pk_" + "a" * 24, url)) as s:
        for sent, want in COOKIES:
            assert _ask(s.port, env["configs"][0], sent) == 200
            _check(seen, want)
        assert _ask(s.port, env["admin"], f"login=secret; {ONLY}", body=b"u=a&p=hunter2") == 200
        got = seen.pop()
        assert got["body"] == "" and got["path"] == "/decoy" + env["admin"]
        assert _ask(s.port, env["api"] + "/users?token=x", ONLY) == 200
        assert seen.pop()["path"] == "/decoy" + env["api"] + "/users?token=x"


@pytest.mark.skipif(not NGINX, reason="nginx not installed")
def test_the_quickstart_recipe_in_real_nginx(shield, tmp_path):
    url, seen = shield
    conf = _recipe("Nginx", "nginx").replace("https://<collector>", url).replace("<collector>", "collect.example")
    with _nginx(tmp_path, conf) as s:
        for sent, want in COOKIES:
            assert _ask(s.port, "/_shs/b", sent, body=b"report") == 200
            assert seen[-1]["body"] == "report"                    # the script's report must still arrive
            _check(seen, want)


@pytest.mark.skipif(not (HTTPD and MODULES), reason="Apache not installed")
def test_the_quickstart_recipe_in_real_apache(shield, tmp_path):
    url, seen = shield
    port, log = _port(), tmp_path / "error.log"
    mods = ["mpm_event", "mpm_prefork", "unixd", "authz_core", "headers", "setenvif", "proxy", "proxy_http"]
    have = [m for m in mods if (Path(MODULES) / f"mod_{m}.so").exists()]
    if "mpm_event" in have and "mpm_prefork" in have:
        have.remove("mpm_event")
    conf = tmp_path / "httpd.conf"
    conf.write_text(f'ServerRoot "{tmp_path}"\nServerName localhost\nListen 127.0.0.1:{port}\nPidFile "{tmp_path}/pid"\n'
                    f'ErrorLog "{log}"\nDefaultRuntimeDir "{tmp_path}"\n'
                    + "".join(f'LoadModule {m if m.startswith("mpm") else m}_module "{MODULES}/mod_{m}.so"\n' for m in have)
                    + _recipe("Apache (mod_proxy)", "apache").replace("SSLProxyEngine on\n", "")
                    .replace("https://<collector>", url))
    with _Server([HTTPD, "-f", str(conf), "-DFOREGROUND"], port, log) as s:
        for sent, want in COOKIES:
            assert _ask(s.port, "/_shs/b", sent, body=b"report") == 200
            assert seen[-1]["body"] == "report" and seen[-1]["headers"]["X-Shield-Edge"] == "YOUR_FORWARD_SECRET"
            _check(seen, want)


# ── the JavaScript recipes, taken from the page ──────────────────────

_JS = """
const cookies = JSON.parse(process.argv[2]), out = [];
const worker = (await import(process.argv[3])).default;
globalThis.fetch = async (url, init) => { out.push(new Headers(init.headers).get("cookie") || ""); return new Response(""); };
for (const c of cookies) await worker.fetch(new Request("https://app.example.com/_shs/b", { headers: c ? { Cookie: c } : {} }), {});
const express = await import(process.argv[4]);
for (const c of cookies) {
  const h = new Map(c ? [["cookie", c]] : []);
  const proxyReq = { setHeader: (k, v) => h.set(k.toLowerCase(), v), removeHeader: (k) => h.delete(k.toLowerCase()) };
  express.options.on.proxyReq(proxyReq, { ip: "203.0.113.7", headers: { host: "app.example.com", ...(c ? { cookie: c } : {}) } });
  out.push(h.get("cookie") || "");
}
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_the_worker_and_express_recipes_send_only_shields_cookie(tmp_path):
    (tmp_path / "worker.mjs").write_text(_recipe("Cloudflare", "js"))
    (tmp_path / "express.mjs").write_text(
        "export let options; const createProxyMiddleware = (o) => { options = o; }; const app = { use() {} };\n"
        + _recipe("Node (Express)", "js").split("\n", 1)[1])
    (tmp_path / "run.mjs").write_text(_JS)
    r = subprocess.run([NODE, str(tmp_path / "run.mjs"), json.dumps([c for c, _ in COOKIES]),
                        (tmp_path / "worker.mjs").as_uri(), (tmp_path / "express.mjs").as_uri()],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [want for _, want in COOKIES] * 2


# ── recipes we cannot run, and the notes ─────────────────────────────


def test_no_recipe_is_added_without_a_word_about_cookies():
    part = PAGE.split("## Forwarding recipes", 1)[1].split("\n## ", 1)[0]
    recipes = part.split("\n### ")[1:]
    assert len(recipes) == 6
    for r in recipes:
        assert re.search("cookie", r, re.I), r.splitlines()[0]
    assert "includes only `_shs`" in " ".join(part.split())                                  # CloudFront
    assert "**Use option A here.**" in part                                                  # platform rewrites


def test_customers_with_older_rules_are_told_to_copy_them_again():
    decoy_page = (ROOT / "docs" / "agent-detection-decoys.md").read_text(encoding="utf-8")
    assert "Copy yours again" in PAGE and "paste the new Nginx rules" in decoy_page
    assert "Send only `_shs`" in decoy_page
