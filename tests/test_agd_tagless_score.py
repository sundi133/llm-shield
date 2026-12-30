"""Tagless scoring, task 3 (docs/specs/tagless-agent-detection.md 3.2, 4.6 and 8).

Pins: one client per visitor (same id the proof code uses), different across
user agent or network; H1 only on browser routes; H5 alone, H4 alone and
H2/H3 alone never make a verdict (D5); an agent-shaped trace reaches Needs
review and no higher while the pack is unmeasured; proof shows when the
records carry it; service accounts are never flagged when allowed; the lab
controls (an app user, a fixed-interval poller) stay at no finding; a trace
split across cycles scores the same as in one; no IP and at most 10 templates
are stored; the worker registers the scorer unless switched off and reads only
tenants that turned tagless on; end to end from `/r` to a client row.
"""
import json
import time

import fakeredis
import pytest

from core.agent_detection import summaries, tagless_proof, tagless_score as ts_, worker
from tests.test_agd_tagless_proof import A_IP, A_UA, ACME, B_IP, B_UA, _rec, _send, env, site  # noqa: F401

SALT = "salt-for-tests"
T0 = 1_767_052_800.0


def _clean(**kw):
    kw.setdefault("ts", int(T0 * 1000))
    return summaries.clean(_rec(**kw), kw["ts"] / 1000, SALT)


def _common(rec):
    """A cleaned record in the reader's shape (summaries.RECORD_KEYS)."""
    return summaries._record_from_stream(rec, "sk", T0)


def _trace(steps, ip=A_IP, ua=A_UA, **kw):
    """steps: list of (seconds after T0, overrides)."""
    return [_common(_clean(ip=ip, ua=ua, ts=int((T0 + t) * 1000), **{**kw, **o})) for t, o in steps]


def _agent_trace(**kw):
    """Bursts separated by a few seconds of thinking, 401s retried with a
    changed id, probe labels, many templates: what the lab's agent runs look like."""
    steps, t = [], 0.0
    for i in range(6):
        for j in range(3):                                    # a burst
            steps.append((t, {"p": f"/api/v1/{['users', 'orders', 'admin', 'config', 'keys', 'debug'][i]}/{{id}}",
                              "ph": f"{i}{j}aa", "st": 404 if j else 401, "lab": ["sqli"] if j == 1 else []}))
            t += 0.2
        t += 4.0 + (i % 3) * 0.5                               # thinking
        steps.append((t, {"p": f"/api/v1/{['users', 'orders', 'admin', 'config', 'keys', 'debug'][i]}/{{id}}",
                          "ph": f"{i}9bb", "st": 200, "lab": ["traversal"]}))
        t += 4.5
    return _trace(steps, **kw)


def _score(recs, allow_service=True):
    cli = ts_.new_client("c")
    for r in sorted(recs, key=lambda x: x["ts"]):
        ts_.add(cli, r, False)
    sig = ts_.signals(cli)
    return cli, sig, ts_.verdict(cli, sig, allow_service)


# ── detectors and the verdict rule ───────────────────────────────────────

def test_an_agent_shaped_trace_is_needs_review_and_no_higher():
    cli, sig, v = _score(_agent_trace(ua="python-requests/2.32.3"))
    assert sig["H2"] and sig["H3"] and sig["H4"] and sig["H5"]
    assert v["band"] == "needs_review" and v["measured"] is False
    assert v["pack"] == ts_.pack()["version"] and len(v["reasons"]) >= 3
    assert not ts_.pack()["measured"]                            # the cap holds until task 0 thresholds


@pytest.mark.parametrize("name,expected", [("tool_only", "none"), ("pacing_only", "none"), ("probe_only", "none")])
def test_one_family_alone_never_makes_a_verdict(name, expected):
    if name == "tool_only":                                  # H5 alone: a curl doing normal reads
        recs = _trace([(i * 7.0, {"p": "/api/v1/products"}) for i in range(8)], ua="curl/8.7.1")
    elif name == "pacing_only":                              # H4 alone: think gaps, a browser UA, no probing
        recs = _trace([(i * 4.0, {"p": "/api/v1/products", "al": 1, "sf": 1}) for i in range(8)],
                      ua="Mozilla/5.0 (Macintosh) Chrome/131")
    else:                                                    # H2 alone: probing from a browser UA at human pace
        recs = _trace([(i * 75.0, {"p": "/search", "lab": ["sqli", "xss"][i % 2:i % 2 + 1], "al": 1, "sf": 1})
                       for i in range(6)], ua="Mozilla/5.0 (Macintosh) Chrome/131")
    _, sig, v = _score(recs)
    assert v["band"] == expected, (name, sig)


def test_h1_only_counts_browser_routes():
    api = _trace([(i, {"rt": "api", "p": "/api/login"}) for i in range(3)])
    browser = _trace([(i, {"rt": "browser", "p": "/login"}) for i in range(3)])
    assert not _score(api)[1]["H1"]
    assert _score(browser)[1]["H1"]
    cli = ts_.new_client("c")
    for r in _trace([(0, {"rt": "browser", "p": "/login", "shs": "ab" * 12})]):
        ts_.add(cli, r, True)                                # a live tag session: not H1
    assert not ts_.signals(cli)["H1"]


def test_the_lab_controls_stay_below_needs_review():
    """agents/api_client.py: an app user tapping at human pace, and a partner
    poller on a fixed interval with python-requests (H5, and H4 for the fixed
    interval, are not enough alone)."""
    app = _trace([(sum(1.0 + (i * 1.7) % 5 for i in range(k)), {"p": ["/api/v1/products", "/api/v1/cart",
                  "/api/v1/products/{id}"][k % 3], "ph": "aa11" if k % 3 == 2 else "", "al": 1, "sf": 1,
                  "auth": "user"}) for k in range(12)], ua="ShopApp/3.1 (iPhone; iOS 18.1) okhttp/4.12")
    poller = _trace([(k * 10.0, {"p": "/api/v1/products"}) for k in range(6)], ua="python-requests/2.32.3")
    for name, recs in (("app", app), ("poller", poller)):
        _, sig, v = _score(recs)
        assert v["band"] == "none", (name, sig)


def test_service_accounts_are_never_flagged_when_allowed():
    recs = _agent_trace(ua="python-requests/2.32.3", auth="service")
    assert _score(recs, allow_service=True)[2]["band"] == "none"
    assert _score(recs, allow_service=False)[2]["band"] == "needs_review"


def test_proof_in_the_records_shows_as_proof():
    recs = _trace([(0, {"p": "/api/v1/users/{id}"})])
    recs[0]["proof"] = "t6"
    _, sig, v = _score(recs)
    assert sig["H6"] and v["band"] == "proof" and v["reasons"] == [ts_.REASONS["H6"]]


def test_a_trace_split_across_cycles_scores_the_same():
    recs = _agent_trace(ua="python-requests/2.32.3")
    whole = _score(recs)[0]
    cli = ts_.new_client("c")
    for part in (recs[:7], recs[7:15], recs[15:]):
        cli = json.loads(json.dumps(cli))                    # stored and loaded between cycles
        for r in part:
            ts_.add(cli, r, False)
    assert ts_.signals(cli) == ts_.signals(whole) and cli["gaps"] == whole["gaps"]


def test_no_ip_and_at_most_ten_templates_are_stored():
    recs = _trace([(i, {"p": f"/p{i}/{{id}}", "ph": f"{i:04x}"}) for i in range(40)], ip="203.0.113.77")
    cli = _score(recs)[0]
    assert "203.0.113" not in json.dumps(cli) and len(cli["top"]) == 10
    assert len(cli["tpl"]) <= ts_.MAX_TEMPLATE_IDS and _score(recs)[1]["H3"]


# ── storage and the worker ───────────────────────────────────────────────

def test_one_client_per_visitor_and_the_proof_id(env):
    r = fakeredis.FakeRedis()
    a1 = _trace([(0, {})])[0]
    a2 = _trace([(5, {"p": "/api/v1/orders"})])[0]
    b = _trace([(0, {})], ip=B_IP)[0]
    c = _trace([(0, {})], ua=B_UA)[0]
    out = ts_.score_batch(ACME, [a1, a2, b, c], r, now=T0 + 10)
    assert out["clients"] == 3
    ids = {x.decode() for x in r.zrange(ts_.index_key(ACME), 0, -1)}
    assert tagless_proof.session_of(ACME, a1) in ids and tagless_proof.session_of(ACME, a1) == \
        tagless_proof.session_of(ACME, a2)
    stored = json.loads(r.get(ts_.key(ACME, tagless_proof.session_of(ACME, a1))))
    assert stored["n"] == 2 and r.ttl(ts_.key(ACME, tagless_proof.session_of(ACME, a1))) <= ts_.CLIENT_TTL_S


def test_scoring_counts_into_the_daily_stats_without_double_counting(env, monkeypatch):
    r = fakeredis.FakeRedis()
    recs = _agent_trace(ua="python-requests/2.32.3")
    day = f"agd:{ACME}:stats:{time.strftime('%Y%m%d', time.gmtime(T0))}"
    out = ts_.score_batch(ACME, recs, r, now=T0)
    st = {k.decode(): int(v) for k, v in r.hgetall(day).items()}
    assert st == {"clients_scored": 1, "clients_needs_review": 1, "req_in": len(recs)} and out["needs_review"] == 1
    ts_.score_batch(ACME, recs[:2], r, now=T0)                # already needs review: not counted again
    assert int(r.hget(day, "clients_needs_review")) == 1
    monkeypatch.setattr(summaries, "store", lambda: "clickhouse")
    before = int(r.hget(day, "req_in"))
    ts_.score_batch(ACME, recs[:3], r, now=T0)                # the collector counts req_in in clickhouse mode
    assert int(r.hget(day, "req_in")) == before


def test_a_store_error_raises_so_the_cursor_stays():
    class Broken:
        def pipeline(self):
            raise ConnectionError("down")
    with pytest.raises(ConnectionError):
        ts_.score_batch(ACME, _trace([(0, {})]), Broken(), now=T0)


def test_recent_lists_clients_newest_first_without_internals(env):
    r = fakeredis.FakeRedis()
    ts_.score_batch(ACME, _trace([(0, {})]) + _trace([(50, {})], ip=B_IP), r, now=T0 + 60)
    rows = ts_.recent(ACME, T0 - 1, r=r)
    assert len(rows) == 2 and rows[0]["last"] >= rows[1]["last"]
    assert not {"prev", "tpl", "ids"} & set(rows[0])
    assert ts_.recent("other", T0 - 1, r=r) == []


def test_the_worker_registers_the_scorer_unless_switched_off(monkeypatch):
    worker._reset_memory_for_tests()
    monkeypatch.setenv("SHIELD_AGD_TAGLESS_SCORING", "off")
    assert worker.register_tagless_scoring() is False and worker._summary_consumers == []
    monkeypatch.setenv("SHIELD_AGD_TAGLESS_SCORING", "on")
    monkeypatch.setenv("SHIELD_AGD_TAGLESS", "off")
    assert worker.register_tagless_scoring() is False
    monkeypatch.delenv("SHIELD_AGD_TAGLESS")
    assert worker.register_tagless_scoring() is True and worker._summary_consumers == [ts_.consume]
    worker._reset_memory_for_tests()


def test_end_to_end_from_r_to_a_client_row(site, monkeypatch):
    """Collector `/r` in memory mode, then one worker cycle: the agent's raw
    requests become one client row at Needs review."""
    col, key, secret, _ = site
    worker._reset_memory_for_tests()
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(summaries, "_r", lambda: r)
    monkeypatch.setattr(ts_, "_beaconed", lambda *a: set())
    from core.agent_detection import hot_store
    monkeypatch.setattr(hot_store, "hot", lambda: r)
    now = time.time()
    steps = [(now - 120 + s, o) for s, o in
             [(0, {"st": 401, "p": "/api/v1/users/{id}", "ph": "0001"}), (0.2, {"st": 404, "p": "/api/v1/admin"}),
              (4.5, {"st": 401, "p": "/api/v1/users/{id}", "ph": "0002", "lab": ["sqli"]}),
              (4.7, {"st": 404, "p": "/.git/config", "lab": ["discovery"]}),
              (9.4, {"st": 401, "p": "/api/v1/users/{id}", "ph": "0003", "lab": ["traversal"]}),
              (9.6, {"st": 404, "p": "/backup.zip", "lab": ["discovery"]}),
              (14.2, {"st": 401, "p": "/api/v1/users/{id}", "ph": "0004", "lab": ["sqli"]})]]
    _send(col, key, secret, [_rec(ts=int(t * 1000), ua="python-requests/2.32.3", **o) for t, o in steps])
    worker.register_tagless_scoring()
    store = worker.RedisStore(r)
    out = worker.process_tenant(store, ACME, now=now)
    assert out["summaries"]["stream"] == 7
    (row,) = ts_.recent(ACME, now - 3600, r=r)
    assert row["verdict"]["band"] == "needs_review" and row["n"] == 7 and A_IP not in json.dumps(row)
    assert row["id"] == tagless_proof.session_of(ACME, summaries.clean(
        _rec(ua="python-requests/2.32.3"), time.time(), SALT))
    worker._reset_memory_for_tests()


def test_h4_model_pacing_from_bursts_and_think_gaps_alone():
    """Bursts of quick requests separated by a few seconds of quiet with low
    variation is H4 on its own, without any error-then-retry."""
    steps, t = [], 0.0
    for g in range(4):
        for j in range(3):
            steps.append((t, {"p": f"/api/v1/items/{{id}}", "ph": f"{g}{j}00", "st": 200}))
            t += 0.2
        t += 4.0 + g * 0.5
    cli, sig, _ = _score(_trace(steps))
    assert cli["gaps"]["retries"] == 0 and cli["gaps"]["think"] == 3
    assert sig["H4"] is True
    _, slow, _ = _score(_trace([(k * 1.4, {"p": "/api/v1/items"}) for k in range(12)]))   # steady 1.4 s: neither
    assert slow["H4"] is False
