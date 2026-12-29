"""Tagless agent detection task 4: proof (docs/specs/tagless-agent-detection.md, H6 and H7).

Pins: a breadcrumb code brought back on a real route, or followed to the
decoy API, is proof (T7); the decoy key presented on a real route is proof
(T6); a code or key issued to another session links the two; forged codes,
unissued keys and keys without the tenant tail prove nothing; the proof
address goes through the existing ip indicator flow (and only when IP mode
is on); the worker turns a proof into a clear agent with a plain reason; a
raw client's summaries and its decoy hits share one pseudo session.
"""
import json
import time

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, indicators as ind, sitekeys, stream, summaries, tagless
from core.agent_detection import tagless_proof, traps, worker
from storage import tenant_store as ts

ACME = "acme"
SHOP = "https://shop.acme.test"
A_IP, A_UA = "8.8.8.8", "python-requests/2.32.3"          # public: the proof ip guard refuses test ranges
B_IP, B_UA = "1.1.1.1", "curl/8.7.1"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "salt-for-tests")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "trap-for-tests")
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGENT_DETECTION_COLLECTOR", "SHIELD_AGD_TAGLESS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    mods = (decoys, sitekeys, summaries, tagless, traps, stream, ind, worker)
    for m in mods:
        m._reset_memory_for_tests()
    ts.create_tenant(ACME, {"name": ACME, "plan": "pro"})
    yield monkeypatch
    for m in mods:
        m._reset_memory_for_tests()


@pytest.fixture
def site(env):
    decoys.save(ACME, {"enabled": True, "key_prefix": "acme_pk_"})
    key = sitekeys.create(ACME, origins=[SHOP], summaries=True, decoys_via_app=True)["site_key"]
    tagless.save(ACME, {"enabled": True})
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}})
    col = TestClient(collector.create_app(), base_url="https://collect.example")
    return col, key, sitekeys.get(key)["forward_secret"], decoys.plan(ACME)


def _rec(ip=A_IP, ua=A_UA, **kw):
    r = {"ts": int(time.time() * 1000), "m": "GET", "p": "/api/v1/users/{id}", "ph": "9f2c", "st": 200, "rb": 0,
         "rt": "api", "shs": "", "ua": ua, "ch": {"ua": "", "pf": "", "mo": ""}, "al": 0, "sf": 0, "ip": ip,
         "ja4": "", "lab": [], "dk": "", "bc": "", "bs": 0, "auth": "none"}
    r.update(kw)
    return r


def _send(col, key, secret, recs):
    r = col.post("/r", content=json.dumps(recs), headers={"X-Shield-Site": key, "X-Shield-Edge": secret})
    assert r.status_code == 204


def _code(secret, ip=A_IP, ua=A_UA):
    return summaries.breadcrumb_code(secret, ip, ua, "", hour=int(time.time() // 3600))


def _visitor(key, ip, ua, path):
    """What pepper adds when it forwards a decoy: the visitor, signed with the forward secret."""
    secret, now = sitekeys.get(key)["forward_secret"], int(time.time())
    return {"X-Shield-Site": key, "User-Agent": ua, "X-Shield-Visitor": ip,
            "X-Shield-Visitor-Sig": f"{now}.{decoys.visitor_sig(secret, now, key, ip, path)}"}


def _hits():
    return [e for e in stream.memory_entries(ACME) if e.get("kind") == "decoy"]


def _who(ip, ua):
    return tagless_proof.session_of(ACME, summaries.clean(_rec(ip=ip, ua=ua), time.time(), "salt-for-tests"))


# ── H7: breadcrumbs ──────────────────────────────────────────────────────

def test_a_breadcrumb_brought_back_by_the_same_client_is_proof(site):
    col, key, secret, _ = site
    code = _code(secret)
    _send(col, key, secret, [_rec(st=403, bs=1), _rec(p="/api/v1/orders", bc=code)])
    (e,) = _hits()
    assert e["decoy"]["decoy"] == "T7" and e["decoy"]["followed"] is True and "code_from" not in e["decoy"]
    assert e["shs"] == _who(A_IP, A_UA) and e["page"] == "/api/v1/orders" and A_IP not in json.dumps(e)
    assert ind.proof_ips(ACME, e["shs"])["ips"] == [A_IP + "/32"]


def test_a_breadcrumb_from_another_address_links_the_two_clients(site):
    col, key, secret, _ = site
    _send(col, key, secret, [_rec(st=404, bs=1)])
    _send(col, key, secret, [_rec(ip=B_IP, ua=B_UA, bc=_code(secret))])
    (e,) = _hits()
    assert e["shs"] == _who(B_IP, B_UA) and e["decoy"]["code_from"] == _who(A_IP, A_UA)


def test_a_breadcrumb_followed_to_the_decoy_api_is_proof_and_links(site):
    col, key, secret, plan = site
    _send(col, key, secret, [_rec(st=401, bs=1)])
    path = plan["api"] + "/diag"
    r = col.get(f"/decoy{path}", params={"c": _code(secret)}, headers=_visitor(key, B_IP, B_UA, path))
    assert r.status_code == 200 and json.loads(r.text)["ok"] is True
    (e,) = _hits()
    assert e["decoy"]["decoy"] == "T7" and e["decoy"]["followed"] is True
    assert e["decoy"]["code_from"] == _who(A_IP, A_UA)


@pytest.mark.parametrize("bad", ["categories", "abcdefghij", "aaaaaaaaaa"])
def test_forged_or_ordinary_codes_prove_nothing(site, bad):
    col, key, secret, plan = site
    _send(col, key, secret, [_rec(bc=bad)])
    col.get(f"/decoy{plan['api']}/diag", params={"c": bad}, headers={"X-Shield-Site": key})
    assert all(not h["decoy"]["followed"] for h in _hits())
    assert not any(h["decoy"]["decoy"] == "T7" for h in _hits())


def test_a_code_from_another_sites_secret_proves_nothing(site):
    col, key, secret, _ = site
    _send(col, key, secret, [_rec(bc=_code("shs_fw_some_other_secret"))])
    assert _hits() == []


# ── H6: the decoy key on a real route ────────────────────────────────────

def test_the_decoy_key_issued_to_another_session_is_proof(site):
    col, key, secret, plan = site
    owner = "ab" * 12
    d3 = traps.code(traps.tenant_key(ACME), owner, "D3", traps.day())
    traps.record(ACME, [d3], owner)
    _send(col, key, secret, [_rec(ip=B_IP, ua=B_UA, dk=decoys.session_key(plan, d3), st=401)])
    (e,) = _hits()
    assert e["decoy"]["decoy"] == "T6" and e["decoy"]["key_match"] is True and e["decoy"]["code_from"] == owner
    assert ind.proof_ips(ACME, e["shs"])["ips"] == [B_IP + "/32"]


def _hands_out_key(path):
    """Config decoys whose body carries the fake API key (decoys.config_body)."""
    return path.startswith("/.env") or (path.endswith((".bak", ".old")) and not path.endswith(".sql"))


def test_the_decoy_key_from_the_config_decoy_then_a_real_route(site):
    col, key, secret, _ = site
    decoys.save(ACME, {"avoid": [x for x in decoys.CONFIG_PATHS if not _hands_out_key(x)]})
    plan = decoys.plan(ACME)
    path = plan["configs"][0]
    assert _hands_out_key(path)
    body = col.get(f"/decoy{path}", headers=_visitor(key, A_IP, A_UA, path)).text            # D2 hands out this visitor's key
    d3 = traps.code(traps.tenant_key(ACME), _who(A_IP, A_UA), "D3", traps.day())
    presented = decoys.session_key(plan, d3)
    assert presented in body
    _send(col, key, secret, [_rec(dk=presented)])
    t6 = [e for e in _hits() if e["decoy"]["decoy"] == "T6"]
    assert len(t6) == 1 and t6[0]["shs"] == _who(A_IP, A_UA) and "code_from" not in t6[0]["decoy"]


def test_unissued_or_tailless_keys_prove_nothing(site):
    col, key, secret, plan = site
    _send(col, key, secret, [_rec(dk=decoys.session_key(plan, "0badc0de")),
                             _rec(dk="acme_pk_0a1b2c3d4e5f60718293a4b5")])
    assert _hits() == []


# ── gates, privacy, the worker ───────────────────────────────────────────

def test_no_proof_when_tagless_is_off_for_the_tenant(site):
    col, key, secret, _ = site
    tagless.save(ACME, {"enabled": False})
    fresh = TestClient(collector.create_app(), base_url="https://collect.example")
    _send(fresh, key, secret, [_rec(st=403, bs=1), _rec(bc=_code(secret))])
    assert _hits() == [] and summaries.memory_entries(ACME) == []


def test_ip_mode_off_still_detects_but_keeps_no_address(site):
    col, key, secret, _ = site
    ind.save_settings(ACME, {"modes": {"ip": "off"}})
    _send(col, key, secret, [_rec(st=403, bs=1), _rec(bc=_code(secret))])
    (e,) = _hits()
    assert ind.proof_ips(ACME, e["shs"]) is None


def test_the_address_is_never_stored_with_the_summaries(site):
    col, key, secret, _ = site
    _send(col, key, secret, [_rec(st=403, bs=1), _rec(bc=_code(secret))])
    blob = json.dumps(summaries.memory_entries(ACME))
    assert A_IP not in blob and "_ip" not in blob


def test_the_worker_calls_it_a_clear_agent_in_plain_words(site):
    col, key, secret, _ = site
    _send(col, key, secret, [_rec(st=403, bs=1), _rec(bc=_code(secret))])
    mem = worker.MemoryStore()
    worker.process_tenant(mem, ACME)
    sess = mem.sessions[ACME][_who(A_IP, A_UA)]
    assert sess["verdict"]["band"] == "clear_agent"
    assert "debug hint" in json.dumps(sess["verdict"]).lower()


def test_one_pseudo_session_for_summaries_and_decoy_hits(site):
    col, key, secret, plan = site
    path = plan["configs"][0]
    col.get(f"/decoy{path}", headers=_visitor(key, A_IP, A_UA, path))
    assert _hits()[0]["shs"] == _who(A_IP, A_UA)


def test_edge_app_variables_include_the_tagless_config(site):
    _, _, _, plan = site
    cfg = decoys.edge_app(plan)["SHIELD_AGD_TAGLESS_CONFIG"]
    assert cfg == {"decoyApi": plan["api"], "decoyKeyPrefix": plan["key_prefix"], "decoyKeyTail": plan["key_tail"]}


def test_portal_names_the_new_kinds_in_plain_words():
    js = open("static/agent-detection-ui.js").read()
    assert "T6: 'fake API key tried on a real API route'" in js and "T7: 'debug hint in an API error, followed'" in js
