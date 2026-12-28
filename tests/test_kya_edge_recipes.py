"""Know Your Agent task 3: the edge recipes (examples/kya-edge).

The same signed requests (made with the lab signer) go through the Python
twin (kya_edge.py) and, where Node 20+ is installed, the JS core and its
Cloudflare Worker, Lambda@Edge and Node wrappers. Both must decide the same
way (spec 8: "its Python twin, with a parity test"), and every recipe must
drop inbound X-KYA-* headers."""

from __future__ import annotations

import importlib.util
import io
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.test_kya_verify import LAB

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tests/kya_edge_runner.mjs"
OP = "https://operator-a.agents.example"
OTHER = "https://operator-b.agents.example"
HOST = "shop.example"
NOW = 1_800_000_000
KEY, KEY2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
JWK = LAB.public_jwk(KEY.public_key())
KID = LAB.thumbprint(JWK)
OPERATORS = {OP: {"name": "Operator A", "keys": {KID: JWK}}}


def _load():
    spec = importlib.util.spec_from_file_location("kya_edge_recipe", ROOT / "examples/kya-edge/kya_edge.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EDGE = _load()


def _node():
    node = shutil.which("node")
    if not node:
        return None
    m = re.match(r"v(\d+)", subprocess.run([node, "--version"], capture_output=True, text=True).stdout)
    return node if m and int(m.group(1)) >= 20 else None


NODE = _node()
needs_node = pytest.mark.skipif(NODE is None, reason="Node 20+ not installed")


def _req(headers=None, path="/", host=HOST, query=""):
    return {"method": "GET", "path": path, "query": query, "host": host, "scheme": "https",
            "headers": {k.lower(): v for k, v in (headers or {}).items()}}


def _signed(key=KEY, op=OP, authority=HOST, created=NOW, **kw):
    return LAB.sign_headers(key, op, authority, created=created, **kw)


def _live(**kw):
    """Signed now: the wrappers read the real clock."""
    return _signed(created=None, **kw)


def _agents(policy=None, operators=OPERATORS):
    return {"operators": operators, "policy": policy or {}, "grant_jwks": {"keys": []}}


VERIFIED_HEADERS = {"X-KYA-Agent": f'verified; operator="{OP}"; kid="{KID}"', "X-KYA-Action": "allow"}
STEP_UP = {"challenge_url": "/verify", "forged": "challenge"}

VECTORS = [
    dict(name="no signature", req=_req({"user-agent": "Mozilla/5.0"}), agents=_agents(),
         expect=[{"status": 0, "headers": {}, "kind": None}]),
    dict(name="verified, no policy: label only", req=_req(_signed()), agents=_agents(),
         expect=[{"status": 0, "headers": VERIFIED_HEADERS, "kind": "verified", "reason": "ok"}]),
    dict(name="verified, dictionary form", req=_req(_signed(form="dict")), agents=_agents(),
         expect=[{"status": 0, "headers": VERIFIED_HEADERS, "kind": "verified"}]),
    dict(name="forged, no policy: passes for the tag to score", req=_req(_signed(authority="elsewhere.example")),
         agents=_agents(), expect=[{"status": 0, "headers": {}, "kind": "forged", "reason": "bad_signature"}]),
    dict(name="forged, challenge", req=_req(_signed(authority="elsewhere.example")), agents=_agents(STEP_UP),
         expect=[{"status": 302, "location": "/verify", "kind": "forged"}]),
    dict(name="forged, block", req=_req(_signed(authority="elsewhere.example")), agents=_agents({"forged": "block"}),
         expect=[{"status": 403, "kind": "forged"}]),
    dict(name="unknown key is unverified, not forged", req=_req(_signed(key=KEY2)),
         agents=_agents({"unverified_claim": "block", "forged": "detect"}),
         expect=[{"status": 403, "kind": "unverified", "reason": "unknown_key"}]),
    dict(name="unknown operator", req=_req(_signed(op=OTHER)), agents=_agents(STEP_UP),
         expect=[{"status": 0, "headers": {}, "kind": "unverified", "reason": "unknown_operator"}]),
    dict(name="expired", req=_req(LAB.sign_headers(KEY, OP, HOST, created=NOW - 7200, lifetime_s=600)),
         agents=_agents(), expect=[{"status": 0, "headers": {}, "kind": "unverified", "reason": "expired"}]),
    dict(name="claim with no signature", req=_req({"Signature-Agent": f'"{OP}"'}),
         agents=_agents({"unverified_claim": "challenge", "challenge_url": "https://shop.example/verify"}),
         expect=[{"status": 302, "location": "https://shop.example/verify", "reason": "no_signature_input"}]),
    dict(name="another kind of HTTP signature is not a claim",
         req=_req({"Signature-Input": 'sig1=("@method");created=1;keyid="k"', "Signature": "sig1=:AAAA:"}),
         agents=_agents({"unverified_claim": "block"}), expect=[{"status": 0, "headers": {}, "kind": None}]),
    dict(name="operator blocked", req=_req(_signed()), agents=_agents({"operators": {OP: {"action": "block"}}}),
         expect=[{"status": 403, "kind": "verified"}]),
    dict(name="operator challenged", req=_req(_signed()),
         agents=_agents({"operators": {OP: {"action": "challenge"}}, "challenge_url": "/verify"}),
         expect=[{"status": 302, "location": "/verify"}]),
    dict(name="agent lane by default", req=_req(_signed()), agents=_agents({"default_verified": "agent_lane"}),
         expect=[{"status": 0, "headers": {**VERIFIED_HEADERS, "X-KYA-Action": "agent_lane"}}]),
    dict(name="limit: the third request in a minute waits", req=_req(_signed()), repeat=3,
         agents=_agents({"operators": {OP: {"action": "limit", "per_minute": 2}}}),
         expect=[{"status": 0, "headers": {**VERIFIED_HEADERS, "X-KYA-Action": "limit"}},
                 {"status": 0}, {"status": 429, "retry_after": 60}]),
    # task 5 turns grants on; the decision is already in the recipes
    dict(name="a grant-only group answers 401 with the consent pointer", req=_req(_signed(), path="/checkout/pay"),
         agents=_agents({"operators": {OP: {"action": "allow", "require_grant_for": ["checkout"]}},
                         "action_paths": {"checkout": ["/checkout*"]}, "consent_url": "/agents/consent"}),
         expect=[{"status": 401, "www_authenticate":
                  f'KYA consent="/agents/consent?operator=https%3A%2F%2Foperator-a.agents.example&jkt={KID}&scope=checkout"'}]),
    dict(name="outside the group it passes", req=_req(_signed(), path="/browse"),
         agents=_agents({"operators": {OP: {"action": "allow", "require_grant_for": ["checkout"]}},
                         "action_paths": {"checkout": ["/checkout*"]}, "consent_url": "/agents/consent"}),
         expect=[{"status": 0, "headers": VERIFIED_HEADERS}]),
]
for v in VECTORS:
    v["now"] = NOW


def _py(v):
    budget = EDGE.Budget()
    out = []
    for _ in range(v.get("repeat", 1)):
        d = EDGE.decide(v["req"], v["agents"], now=v["now"], budget=budget)
        c = d.get("claim")
        out.append({"status": d["status"], "headers": d["headers"], "kind": c["kind"] if c else None,
                    "reason": c["reason"] if c else None, "location": d.get("location"),
                    "www_authenticate": d.get("www_authenticate"), "retry_after": d.get("retry_after")})
    return out


def _matches(got, expect):
    assert len(got) == len(expect)
    for g, e in zip(got, expect):
        for k, val in e.items():
            assert g[k] == val, (k, g)


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_the_python_twin_decides(v):
    _matches(_py(v), v["expect"])


def _run(mode, payload, tmp_path):
    f = tmp_path / "input.json"
    f.write_text(json.dumps(payload))
    p = subprocess.run([NODE, str(RUNNER), mode, str(f)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


@needs_node
def test_the_js_core_decides_like_the_python_twin(tmp_path):
    js = _run("decide", VECTORS, tmp_path)
    for v, got in zip(VECTORS, js):
        _matches(got, v["expect"])
        assert got == _py(v), v["name"]


@needs_node
@pytest.mark.parametrize("platform", ["worker", "lambda", "node"])
def test_each_wrapper_strips_inbound_kya_headers_and_forwards_the_verdict(tmp_path, platform):
    headers = {**_live(), "X-KYA-Agent": "verified; operator=\"https://evil.example\"", "X-KYA-Grant": "user=\"x\""}
    out = _run("wrappers", {"req": _req(headers), "agents": _agents({"default_verified": "agent_lane"})}, tmp_path)[platform]
    fwd = {k.lower(): v for k, v in out["forwarded"].items()}
    assert out["status"] == 200
    assert fwd["x-kya-agent"] == f'verified; operator="{OP}"; kid="{KID}"' and fwd["x-kya-action"] == "agent_lane"
    assert "x-kya-grant" not in fwd


@needs_node
@pytest.mark.parametrize("platform", ["worker", "lambda", "node"])
def test_each_wrapper_strips_a_visitors_own_kya_headers(tmp_path, platform):
    headers = {"User-Agent": "Mozilla/5.0", "X-KYA-Agent": "verified; operator=\"https://chatgpt.com\"",
               "X-KYA-Action": "allow"}
    fwd = _run("wrappers", {"req": _req(headers), "agents": _agents()}, tmp_path)[platform]["forwarded"]
    assert not [k for k in fwd if k.lower().startswith("x-kya-")]


@needs_node
@pytest.mark.parametrize("platform", ["worker", "lambda", "node"])
def test_each_wrapper_answers_a_challenge(tmp_path, platform):
    out = _run("wrappers", {"req": _req(_live(authority="elsewhere.example")), "agents": _agents(STEP_UP)},
               tmp_path)[platform]
    assert out["status"] == 302 and out["location"] == "/verify" and out["forwarded"] is None


# ── the Python app recipe (WSGI) and its feed cache ──────────────────


def _wsgi(headers, agents, path="/"):
    seen = {}

    def app(environ, start_response):
        seen.update({k: v for k, v in environ.items() if k.startswith("HTTP_")})
        start_response("200 OK", [])
        return [b"ok"]

    class Feed:
        def get(self):
            return agents

    status = []
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": "", "HTTP_HOST": HOST,
           "wsgi.input": io.BytesIO()}
    env.update({"HTTP_" + k.upper().replace("-", "_"): v for k, v in headers.items()})
    body = EDGE.KYAMiddleware(app, feed=Feed())(env, lambda s, h: status.append((s, dict(h))))
    return status[0], seen, b"".join(body)


def test_the_wsgi_middleware_strips_and_labels():
    (st, _), seen, _ = _wsgi({**_live(), "X-KYA-Grant": "forged"}, _agents())
    assert st == "200 OK"
    assert seen["HTTP_X_KYA_AGENT"] == VERIFIED_HEADERS["X-KYA-Agent"] and seen["HTTP_X_KYA_ACTION"] == "allow"
    assert "HTTP_X_KYA_GRANT" not in seen


def test_the_wsgi_middleware_answers_and_fails_open():
    (st, hdrs), seen, _ = _wsgi(_live(authority="elsewhere.example"), _agents(STEP_UP))
    assert st.startswith("302") and hdrs["Location"] == "/verify" and not seen
    (st, _), seen, _ = _wsgi({"X-KYA-Agent": "x", **_live()}, {"operators": "not a dict"})
    assert st == "200 OK" and "HTTP_X_KYA_AGENT" not in seen


def test_the_feed_cache_polls_once_a_minute_and_keeps_the_last_feed():
    calls = []

    class Resp(io.BytesIO):
        headers = {"ETag": '"v1"'}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(req, timeout):
        calls.append(dict(req.header_items()))
        if len(calls) == 2:
            raise OSError("shield unreachable")
        return Resp(json.dumps({"agents": {"policy": {"forged": "block"}}}).encode())

    feed = EDGE.FeedCache("https://shield.example/feed", "tok", opener=opener)
    assert feed.get(now=1000)["policy"]["forged"] == "block"
    assert feed.get(now=1030)["policy"]["forged"] == "block" and len(calls) == 1
    assert feed.get(now=1061)["policy"]["forged"] == "block" and len(calls) == 2    # kept on failure
    assert calls[1].get("If-none-match") == '"v1"' and calls[0]["X-shield-feed-token"] == "tok"
