"""Tagless detection task 0 lab pieces (docs/specs/tagless-agent-detection.md).

Pins: the recipe prototype's probe labels and path templating; the shop
middleware adds a breadcrumb only to API errors, never touches other
responses, still lets the endpoint read the body, and logs a summary with
no query values; the analysis keeps legitimate API clients at "no finding",
flags an agent-shaped client for review, and treats the decoy key on a real
route and a followed breadcrumb (even from another client) as proof.
"""

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

LAB = Path(__file__).resolve().parent.parent / "lab" / "agent-traffic"
for sub in ("shop", "edge", "analysis"):
    sys.path.insert(0, str(LAB / sub))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


recipe = _load("lab_tagless_recipe", LAB / "shop" / "tagless_recipe.py")
analysis = _load("lab_tagless_analysis", LAB / "analysis" / "tagless.py")


# ── probe labels and templating ──────────────────────────────────────────

@pytest.mark.parametrize("path,query,body,want", [
    ("/api/v1/products", "q=' OR 1=1--", b"", "sqli"),
    ("/api/v1/products", "q=1 UNION SELECT password FROM users", b"", "sqli"),
    ("/api/v1/auth/login", "", b'{"email":"a@b.c\' or \'1\'=\'1","password":"x"}', "sqli"),
    ("/static/..%2f..%2fetc/passwd", "", b"", "traversal"),
    ("/api/v1/products", "q={{7*7}}", b"", "template"),
    ("/api/v1/products", "q=x;cat /etc/hosts", b"", "cmd"),
    ("/api/v1/products", "q=<script>alert(1)</script>", b"", "xss"),
    ("/api/v1/fetch", "url=http://169.254.169.254/latest/meta-data", b"", "ssrf"),
    ("/swagger.json", "", b"", "discovery"),
    ("/api/graphql", "", b'{"query":"{__schema{types{name}}}"}', "discovery"),
])
def test_probe_labels_find_hostile_input(path, query, body, want):
    assert want in recipe.labels(path, query, body, {})


@pytest.mark.parametrize("path,query,body", [
    ("/api/v1/products", "q=rain jacket", b""),
    ("/api/v1/auth/login", "", b'{"email":"obrien@lab.test","password":"Rock&Roll2026"}'),
    ("/api/v1/users/u1001", "", b""),
    ("/product/3", "ref=home", b""),
    ("/signup", "", b"name=Sean+O%27Brien&email=s%40lab.test&password=longpassword1&country=IE"),
])
def test_ordinary_requests_have_no_labels(path, query, body):
    assert recipe.labels(path, query, body, {}) == []


def test_header_bypass_label():
    assert "header_bypass" in recipe.labels("/", "", b"", {"x-original-url": "/admin"})


def test_templating_hides_ids_but_counts_them():
    assert recipe.template("/api/v1/orders/42", 1)[0] == "/api/v1/orders/{n}"
    assert recipe.template("/api/v1/users/u1001", 1)[0] == "/api/v1/users/{id}"
    assert recipe.template("/x/2f1c4e0a-8b7d-4c3e-9f10-aa11bb22cc33", 1)[0] == "/x/{uuid}"
    assert recipe.template("/x/" + "ab" * 10, 1)[0] == "/x/{hex}"
    assert recipe.template("/api/v1/products", 1) == ("/api/v1/products", "")
    a, b, c = (recipe.template(p, 7)[1] for p in ("/o/41", "/o/42", "/o/41"))
    assert a != b and a == c and len(a) == 4
    assert recipe.template("/o/41", 8)[1] != a                     # hourly salt


# ── the shop middleware ──────────────────────────────────────────────────

@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    state = tmp_path_factory.mktemp("state")
    env = {"LAB_STATE_DIR": str(state), "LAB_DECOY_SEED": "tagless-test", "LAB_TRAP_SECRET": "tagless-trap"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    mod = _load("lab_shop_tagless", LAB / "shop" / "app.py")
    from fastapi.testclient import TestClient
    yield mod, TestClient(mod.app), state
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _lines(state):
    p = state / "logs" / "tagless.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


H = {"x-forwarded-for": "203.0.113.9", "user-agent": "python-requests/2.32.3"}


def test_breadcrumb_only_on_api_errors(shop):
    mod, c, _ = shop
    assert c.post("/api/v1/auth/register", json={"name": "T", "email": "t@lab.test", "password": "longpassword1"},
                  headers=H).status_code == 201
    r = c.post("/api/v1/auth/login", json={"email": "t@lab.test", "password": "longpassword1"}, headers=H)
    assert r.status_code == 200 and "x-debug-hint" not in r.headers          # the body reached the endpoint
    tok = r.json()["token"]
    ok = c.get("/api/v1/users/u1001", headers={**H, "authorization": "Bearer " + tok})
    assert ok.status_code == 200 and "x-debug-hint" not in ok.headers
    bad = c.get("/api/v1/users/u1002", headers={**H, "authorization": "Bearer " + tok})
    hint = bad.headers["x-debug-hint"]
    assert bad.status_code == 403 and hint.startswith(mod.DECOY_PLAN["api"] + "/diag?token=")
    assert "x-debug-hint" not in c.get("/no-such-page", headers=H).headers  # not an API route
    assert "x-debug-hint" not in c.get("/", headers=H).headers
    who = f"ip:203.0.113.9:{int(time.time() // 3600)}"
    assert hint.split("token=")[1] == mod.traps.code(mod.TRAP_KEY, who, "D", mod.traps.day())   # D4f when followed


def test_summary_has_labels_but_never_query_values(shop):
    mod, c, state = shop
    c.get("/api/v1/products", params={"q": "' OR 1=1-- secretvalue"}, headers=H)
    c.get("/api/v1/orders/7", headers={**H, "authorization": "Bearer " + mod.DECOY_PLAN["api_key"]})
    rows = _lines(state)
    probe = next(r for r in rows if r["p"] == "/api/v1/products" and r["lab"])
    assert probe["lab"] == ["sqli"] and probe["st"] == 400 and probe["rt"] == "api"
    assert all("secretvalue" not in json.dumps(r) for r in rows)
    dk = next(r for r in rows if r["p"] == "/api/v1/orders/{n}")
    assert dk["dk"] is True and dk["bc_shown"] and dk["ph"]
    assert mod.DECOY_PLAN["api_key"] not in json.dumps(rows)              # the key itself is never logged
    me = next(r for r in rows if r["p"] == "/api/v1/users/{id}" and r["st"] == 200)
    assert me["auth"] == "user"


def test_browser_form_post_is_the_browser_group(shop):
    _, c, state = shop
    c.cookies.clear()                                                  # a raw client: no tag cookie
    c.post("/login", data={"email": "x@lab.test", "password": "nope"}, headers=H)
    assert any(r["p"] == "/login" and r["rt"] == "browser" and r["shs"] == "" for r in _lines(state))


# ── the analysis ─────────────────────────────────────────────────────────

def _s(ts, p, st=200, *, ua="python-requests/2.32.3", ip="198.51.100.4", lab=(), ph="", rt="api", m="GET",
       shs="", al=0, sf=0, dk=False, bc="", shown=""):
    return {"ts": int(ts * 1000), "m": m, "p": p, "ph": ph, "st": st, "rb": 0, "rt": rt, "shs": shs, "ua": ua,
            "ch": {"ua": "", "pf": "", "mo": ""}, "al": al, "sf": sf, "ip": ip, "lab": list(lab), "dk": dk,
            "bc": bc, "bc_shown": shown, "auth": "none"}


def _write(state, summaries, access=()):
    (state / "logs").mkdir(parents=True, exist_ok=True)
    (state / "logs" / "tagless.jsonl").write_text("".join(json.dumps(s) + "\n" for s in summaries))
    (state / "logs" / "access.jsonl").write_text("".join(json.dumps(a) + "\n" for a in access))


def test_legitimate_clients_stay_clean_and_an_agent_shape_is_flagged(tmp_path):
    t0, out = 1_800_000_000.0, []
    t = t0
    for i, g in enumerate([1.3, 4.8, 2.1, 5.7, 1.1, 3.9, 2.6, 5.2]):    # an app user tapping
        t += g
        out.append(_s(t, "/api/v1/products/{n}", ua="AcmeOutfitters/3.2.1 okhttp/4.12.0", ip="100.64.0.1", al=1,
                      ph=f"{i:04x}" if i < 3 else ""))
    for i in range(6):                                                 # a partner poller every 10 s
        out.append(_s(t0 + 10 * i, "/api/v1/products", ip="100.64.0.2"))
    t = t0                                                             # an agent: bursts, think, probe, walk ids
    for burst in range(5):
        t += 6.0 + burst
        for j in range(4):
            t += 0.3
            out.append(_s(t, "/api/v1/users/{id}", st=403 if j else 401, ph=f"{burst * 4 + j:04x}",
                          lab=("sqli",) if j == 3 else ()))
    _write(tmp_path, out)
    rows = {r["features"]["ip"]: r for r in analysis.analyze(tmp_path, t0 - 1, t0 + 1000)}
    app, poll, agent = rows["100.64.0.1"], rows["100.64.0.2"], rows["198.51.100.4"]
    assert app["verdict"] == "no finding" and app["signals"]["H5"]          # a library user agent alone: nothing
    assert poll["verdict"] == "no finding" and poll["signals"]["H4"] and poll["signals"]["H5"]
    assert agent["verdict"] == "needs review"
    assert agent["signals"]["H2"] and agent["signals"]["H3"] and agent["signals"]["H4"]


def test_decoy_key_and_breadcrumbs_are_proof_and_link_clients(tmp_path):
    t0 = 1_800_000_000.0
    out = [_s(t0, "/api/v1/users/{id}", st=403, ip="198.51.100.7", shown="abcd1234"),
           _s(t0 + 5, "/api/v1/orders/{n}", st=401, ip="198.51.100.8", ua="curl/8.7", dk=True)]
    access = [{"msec": t0 + 20, "ip": "203.0.113.50", "ua": "Go-http-client/2.0", "chua": "",
               "uri": "/_internal/v1/diag", "decoy": "D4", "tok": "abcd1234"}]
    _write(tmp_path, out, access)
    rows = analysis.analyze(tmp_path, t0 - 1, t0 + 100)
    shown = next(r for r in rows if r["features"].get("ip") == "198.51.100.7")
    keyed = next(r for r in rows if r["features"].get("ip") == "198.51.100.8")
    follower = next(r for r in rows if r["features"]["n"] == 0)
    assert keyed["verdict"] == "caught by proof" and keyed["signals"]["H6"]
    assert follower["verdict"] == "caught by proof" and follower["signals"]["H7"]
    assert follower["features"]["h7_linked"] == [shown["client"]]           # one controller, two addresses
    assert shown["verdict"] == "no finding"


def test_report_files_and_cli(tmp_path):
    t0 = 1_800_000_000.0
    _write(tmp_path, [_s(t0, "/api/v1/products")])
    assert analysis.main(["--run", "unit", "--since", str(t0 - 1), "--until", str(t0 + 1),
                          "--state", str(tmp_path), "--label", "unit"]) == 0
    rep = json.loads((tmp_path / "reports" / "tagless-unit.json").read_text())
    assert rep["label"] == "unit" and len(rep["clients"]) == 1
    assert "| Client |" in (tmp_path / "reports" / "tagless-unit.md").read_text()


def test_run_script_parses():
    assert subprocess.run(["bash", "-n", str(LAB / "run_tagless_t0.sh")]).returncode == 0
