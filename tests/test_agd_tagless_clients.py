"""Tagless task 5: the raw clients routes (docs/specs/tagless-agent-detection.md 4.2 and 4.5).

Pins: GET /v1/agent-detection/clients lists scored clients newest first, 50
a page, filtered by verdict and a text match, only the caller's tenant, never
internals or raw id hashes; a bad verdict is a 400; GET /clients/{id} shows
reasons and the sessions it is linked to (its own decoy and trap hits, tag
sessions it carried), 404 for a bad or unknown id; both answer 503 with the
AGD store down and 404 with agent detection off; reads add nothing to the
store.
"""
from __future__ import annotations

import json
import time

import pytest

from core.agent_detection import scoring, tagless_score as ts_, worker
from tests.test_agd_hot_store_portal import ACME, ADMIN, _store_down, portal  # noqa: F401
from tests.test_agd_tagless_score import _agent_trace, _trace

H = {"X-API-Key": ADMIN}


def _shift(recs, start):
    first = recs[0]["ts"]
    for r in recs:
        r["ts"] = int(start * 1000) + (r["ts"] - first)


def _seed(main, tenant=ACME, now=None):
    """Three clients: an agent (needs review), a browser (none), a proven one."""
    now = time.time() if now is None else now
    base = now - 600
    agent = _agent_trace(ua="python-requests/2.32.3")
    browser = _trace([(i * 9.0, {"p": "/api/v1/products", "al": 1, "sf": 1}) for i in range(4)],
                     ip="198.51.100.20", ua="Mozilla/5.0 (Macintosh) Chrome/131")
    proven = _trace([(0, {"p": "/api/v1/keys"})], ip="198.51.100.30", ua="curl/8.7.1")
    proven[0]["proof"] = "t6"
    for i, recs in enumerate((agent, browser, proven)):
        _shift(recs, base + i * 60)               # into the last 24 h, newest last
    ts_.score_batch(tenant, agent + browser + proven, main, now=now)
    ids = {}
    for name, recs in (("agent", agent), ("browser", browser), ("proven", proven)):
        from core.agent_detection import tagless_proof
        ids[name] = tagless_proof.session_of(tenant, recs[0])
    return ids


def test_the_list_filters_pages_and_shows_no_internals(portal):
    mp, main, admin = portal
    ids = _seed(main)
    r = admin.get("/v1/agent-detection/clients", headers=H)
    assert r.status_code == 200
    got = r.json()
    assert [c["id"] for c in got["clients"]] == [ids["proven"], ids["agent"]]       # newest first, flagged only
    assert got["clients"][1]["band"] == "needs_review" and got["clients"][0]["band"] == "proof"
    body = json.dumps(got)
    for gone in ('"prev"', '"tpl"', '"ids"', "198.51.100", "0aa", "9bb"):          # no internals, no IP, no ph
        assert gone not in body, gone
    allc = admin.get("/v1/agent-detection/clients?verdict=all", headers=H).json()["clients"]
    assert len(allc) == 3 and {c["band"] for c in allc} == {"none", "needs_review", "proof"}
    assert [c["id"] for c in admin.get("/v1/agent-detection/clients?verdict=needs_review",
                                        headers=H).json()["clients"]] == [ids["agent"]]
    assert [c["id"] for c in admin.get("/v1/agent-detection/clients?verdict=all&q=chrome",
                                        headers=H).json()["clients"]] == [ids["browser"]]
    assert [c["id"] for c in admin.get("/v1/agent-detection/clients?verdict=all&q=CURL/",
                                        headers=H).json()["clients"]] == [ids["proven"]]
    assert admin.get("/v1/agent-detection/clients?verdict=bogus", headers=H).status_code == 400


def test_paging_is_fifty_and_next_points_at_the_rest(portal):
    mp, main, admin = portal
    now = time.time()
    recs = []
    for k in range(55):
        recs += _trace([(k, {"p": "/api/v1/products"})], ip=f"203.0.{k}.9", ua=f"curl/8.{k}")
    _shift(recs, now - 300)
    ts_.score_batch(ACME, recs, main, now=now)
    p1 = admin.get("/v1/agent-detection/clients?verdict=all", headers=H).json()
    assert len(p1["clients"]) == 50 and p1["next"] == 50
    p2 = admin.get("/v1/agent-detection/clients?verdict=all&offset=50", headers=H).json()
    assert len(p2["clients"]) == 5 and p2["next"] is None
    assert not {c["id"] for c in p1["clients"]} & {c["id"] for c in p2["clients"]}


def test_other_tenants_never_see_these_clients(portal):
    from storage import tenant_store as ts
    mp, main, admin = portal
    _seed(main)
    ts.create_tenant("other", {"name": "other", "plan": "pro"})
    ts.add_api_key("other", "sk-other-admin-key-aaaaaaaaaaa", scope=ts.SCOPE_ADMIN)
    r = admin.get("/v1/agent-detection/clients?verdict=all", headers={"X-API-Key": "sk-other-admin-key-aaaaaaaaaaa"})
    assert r.status_code == 200 and r.json()["clients"] == []


def test_one_client_shows_reasons_and_its_linked_sessions(portal):
    mp, main, admin = portal
    ids = _seed(main)
    store = worker.RedisStore(main)
    s = scoring.new_session(ids["proven"])
    s.update(last=time.time(), decoys=[{"decoy": "T6", "key_match": True}], decoy_total=1, pseudo=True,
             verdict={"band": "clear_agent"})
    store.put_sessions(ACME, {ids["proven"]: s}, time.time(), {})
    r = admin.get(f"/v1/agent-detection/clients/{ids['proven']}", headers=H)
    assert r.status_code == 200
    c = r.json()
    assert c["band"] == "proof" and c["reasons"] == [ts_.REASONS["H6"]]
    assert c["linked"] == [{"shs": ids["proven"], "self": True, "band": "clear_agent", "last": s["last"],
                            "decoys": 1, "links": [], "linked_by": []}]
    a = admin.get(f"/v1/agent-detection/clients/{ids['agent']}", headers=H).json()
    assert a["linked"] == [] and a["templates"] >= 6 and a["think_pauses"] >= 3 and a["tool"] is True
    assert admin.get("/v1/agent-detection/clients/" + "f" * 24, headers=H).status_code == 404
    assert admin.get("/v1/agent-detection/clients/not-an-id", headers=H).status_code == 404


def test_reads_write_nothing(portal):
    mp, main, admin = portal
    ids = _seed(main)
    before = sorted(main.keys("agd:*"))
    admin.get("/v1/agent-detection/clients?verdict=all", headers=H)
    admin.get(f"/v1/agent-detection/clients/{ids['agent']}", headers=H)
    assert sorted(main.keys("agd:*")) == before


def test_store_down_is_503_and_detection_off_is_404(portal):
    mp, main, admin = portal
    mp.setenv("SHIELD_AGENT_DETECTION", "off")
    assert admin.get("/v1/agent-detection/clients", headers=H).status_code == 404
    mp.delenv("SHIELD_AGENT_DETECTION")
    _store_down(mp)
    for path in ("/v1/agent-detection/clients", f"/v1/agent-detection/clients/{'0' * 24}"):
        r = admin.get(path, headers=H)
        assert r.status_code == 503 and r.json()["detail"] == "agent_detection_store_unavailable", path


def test_needs_a_tenant_key(portal):
    mp, main, admin = portal
    assert admin.get("/v1/agent-detection/clients").status_code in (401, 403)
