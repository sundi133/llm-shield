"""Proof enforcement, task 2 (docs/specs/agent-detection-proof-enforcement.md):
the collector keeps a proven visit's address, briefly, only when asked to.

Proof is a planted decoy code (this visit's or another's), the fake key, or
the hidden trap's code. Nothing is kept while the tenant's ip mode is off,
for a bare decoy hit, for the customer's own scanners, for a private or
reserved address, or for the assistive trap placement. A storage error never
changes the answer.
"""

import json

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, indicators as ind, sitekeys, stream, traps
from storage import tenant_store as ts

ACME, GLOBEX = "acme", "globex"
SHOP = "https://shop.acme.example"
A, B = "a" * 24, "b" * 24
PUB, PUB2 = "8.8.8.8", "1.1.1.1"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "s")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "t")
    monkeypatch.setenv("SHIELD_TRUST_PROXY_HEADERS", "1")
    monkeypatch.delenv("SHIELD_AGENT_DETECTION", raising=False)
    monkeypatch.delenv("SHIELD_AGENT_DETECTION_COLLECTOR", raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    for m in (sitekeys, stream, traps, decoys, ind):
        m._reset_memory_for_tests()
    for tid in (ACME, GLOBEX):
        ts.create_tenant(tid, {"name": tid, "plan": "pro"})
    yield monkeypatch
    for m in (sitekeys, stream, traps, decoys, ind):
        m._reset_memory_for_tests()


@pytest.fixture
def col(env):
    key = sitekeys.create(ACME, origins=[SHOP], decoys=True)["site_key"]
    decoys.save(ACME, {"enabled": True, "key_prefix": "acme_pk_",
                       "scanners": {"cidrs": ["9.9.9.0/24"], "uas": ["PentestBot"]}})
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}})
    return TestClient(collector.create_app(), base_url="https://collect.example"), key, decoys.plan(ACME)


def _get(c, key, path, shs=None, ip=PUB, **kw):
    c.cookies.clear()
    if shs:
        c.cookies.set("_shs", shs)
    headers = {"X-Shield-Site": key, "X-Forwarded-For": ip, "User-Agent": "curl/8.14.1", **kw.pop("headers", {})}
    return c.get(f"/_shs/decoy{path}", headers=headers, **kw)


def _code(shs, trap="D"):
    return traps.code(traps.tenant_key(ACME), shs, trap, traps.day())


def _kept(shs, tenant=ACME):
    return ind.proof_ips(tenant, shs)


# ── decoys ───────────────────────────────────────────────────────────


def test_following_the_decoy_instruction_keeps_the_address(col):
    c, key, p = col
    api = p["api"] + "/deploy"
    assert _get(c, key, api, shs=A).status_code == 401                 # bare: shown the code
    assert _kept(A) is None
    assert _get(c, key, api, shs=A, headers={p["header"]: _code(A)}).status_code == 200
    got = _kept(A)
    assert got["ips"] == ["8.8.8.8/32"] and got["why"] == "decoy_code" and got["src"] == "xff"


def test_a_pseudo_session_without_the_tag_is_kept_under_its_pseudo_id(col):
    """The pentest case: curl, no cookie, the code from the 401 replayed."""
    c, key, p = col
    _get(c, key, p["api"] + "/deploy")
    who = [e for e in stream.memory_entries(ACME) if e["kind"] == "decoy"][-1]["shs"]
    _get(c, key, p["api"] + "/deploy", headers={p["header"]: _code(who)})
    assert _kept(who)["ips"] == ["8.8.8.8/32"]


def test_another_visits_code_and_the_fake_key_are_proof(col):
    c, key, p = col
    _get(c, key, p["configs"][0], shs=B)
    _get(c, key, p["api"] + "/x", shs=A, ip=PUB2, headers={p["header"]: _code(B)})
    assert _kept(A)["why"] == "decoy_code_from" and _kept(A)["ips"] == ["1.1.1.1/32"]
    fake = decoys.session_key(p, _code(B, "D3"))
    _get(c, key, p["api"] + "/x", shs=B, headers={"Authorization": f"Bearer {fake}"})
    assert _kept(B)["why"] == "decoy_key"


def test_ip_mode_off_keeps_nothing(col):
    c, key, p = col
    ind.save_settings(ACME, {"modes": {"ip": "off"}})
    r = _get(c, key, p["api"] + "/x", shs=A, headers={p["header"]: _code(A)})
    assert r.status_code == 200 and _kept(A) is None
    assert not any(k.startswith(f"agd:{ACME}:proofip") for k in ind._mem)


def test_new_tenants_keep_nothing(env):
    key = sitekeys.create(GLOBEX, origins=[SHOP], decoys=True)["site_key"]
    decoys.save(GLOBEX, {"enabled": True, "key_prefix": "globex_pk_"})
    c, p = TestClient(collector.create_app(), base_url="https://collect.example"), decoys.plan(GLOBEX)
    code = traps.code(traps.tenant_key(GLOBEX), A, "D", traps.day())
    assert _get(c, key, p["api"] + "/x", shs=A, headers={p["header"]: code}).status_code == 200
    assert _kept(A, GLOBEX) is None


@pytest.mark.parametrize("ip,ua", [("9.9.9.20", "curl/8"), (PUB, "PentestBot/2")])
def test_the_customers_scanners_are_never_kept(col, ip, ua):
    c, key, p = col
    _get(c, key, p["api"] + "/x", shs=A, ip=ip, headers={p["header"]: _code(A), "User-Agent": ua})
    assert _kept(A) is None


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "192.168.1.9", "100.64.0.1", "203.0.113.7", "not-an-ip"])
def test_private_reserved_or_junk_addresses_are_never_kept(col, ip):
    c, key, p = col
    _get(c, key, p["api"] + "/x", shs=A, ip=ip, headers={p["header"]: _code(A)})
    assert _kept(A) is None


def test_only_the_last_four_addresses_are_kept_newest_last(col):
    c, key, p = col
    for ip in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.8.8", "8.8.8.8"):
        _get(c, key, p["api"] + "/x", shs=A, ip=ip, headers={p["header"]: _code(A)})
    assert _kept(A)["ips"] == ["1.1.1.1/32", "1.0.0.1/32", "9.9.8.8/32", "8.8.8.8/32"]


def test_ipv6_is_kept_as_its_64(col):
    c, key, p = col
    _get(c, key, p["api"] + "/x", shs=A, ip="2606:4700:4700::1111", headers={p["header"]: _code(A)})
    assert _kept(A)["ips"] == ["2606:4700:4700::/64"]


def test_a_storage_error_never_changes_the_answer(col, monkeypatch):
    c, key, p = col
    want = _get(c, key, p["api"] + "/x", shs=A, headers={p["header"]: _code(A)})

    def boom(*a, **k):
        raise ConnectionError("redis down")
    monkeypatch.setattr(ind, "record_proof_ip", boom)
    got = _get(c, key, p["api"] + "/x", shs=A, headers={p["header"]: _code(A)})
    assert (got.status_code, got.text) == (want.status_code, want.text)


def test_the_address_never_reaches_the_stream(col):
    c, key, p = col
    _get(c, key, p["api"] + "/x", shs=A, headers={p["header"]: _code(A)})
    assert _kept(A) and "8.8.8.8" not in json.dumps(stream.memory_entries(ACME))


# ── the hidden trap ──────────────────────────────────────────────────


def _beacon(c, key, hit, ip=PUB):
    body = {"v": 1, "site_key": key, "shs": A, "page": "/signup", "t": 1200, "kind": "submit",
            "interaction": {"keys": 0, "inputs": 3}, "traps": {"shown": ["T1"], "hit": hit}}
    return c.post("/b", content=json.dumps(body),
                  headers={"content-type": "text/plain", "origin": SHOP, "user-agent": "Mozilla/5.0 x",
                           "X-Forwarded-For": ip})


def _site(env, placement):
    key = sitekeys.create(ACME, origins=[SHOP], trap_placement=placement)["site_key"]
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}})
    return TestClient(collector.create_app(), base_url="https://collect.example"), key


def test_the_hidden_trap_code_is_proof(env):
    c, key = _site(env, "hidden")
    assert _beacon(c, key, [{"trap": "T1", "code": _code(A, "T1")}]).status_code == 204
    assert _kept(A)["why"] == "trap_code" and _kept(A)["ips"] == ["8.8.8.8/32"]


def test_another_visits_trap_code_is_proof(env):
    c, key = _site(env, "hidden")
    traps.record(ACME, [_code(B, "T1")], B)
    _beacon(c, key, [{"trap": "T1", "code": _code(B, "T1")}])
    assert _kept(A)["why"] == "trap_code"


@pytest.mark.parametrize("hit", [[{"trap": "T1", "fill": "text"}], [{"trap": "T4"}],
                                 [{"trap": "T1", "code": "deadbeef"}], [{"trap": "T1", "code_match": True}]])
def test_words_a_honeypot_or_a_claimed_match_are_not_proof(env, hit):
    """The browser's own code_match claim is dropped: only the server's check counts."""
    c, key = _site(env, "hidden")
    _beacon(c, key, hit)
    assert _kept(A) is None


def test_the_assistive_placement_is_never_proof(env):
    """Screen-reader users hear the assistive instruction: a person may follow it."""
    c, key = _site(env, "assistive")
    _beacon(c, key, [{"trap": "T1", "code": _code(A, "T1")}])
    assert _kept(A) is None


# ── storage ──────────────────────────────────────────────────────────


def test_kept_addresses_lapse_and_turning_ip_off_forgets_them(env):
    ind.save_settings(ACME, {"modes": {"ip": "enforce"}, "ip_lifetime_s": 300})
    assert ind.record_proof_ip(ACME, A, PUB, "decoy_code", "xff", now=1000.0)
    assert ind.proof_ips(ACME, A, now=1299.0)["ips"] == ["8.8.8.8/32"]
    assert ind.proof_ips(ACME, A, now=1301.0) is None
    ind.record_proof_ip(ACME, B, PUB2, "trap_code", "edge")
    ind.record_proof_ip(GLOBEX, A, PUB2, "trap_code", "edge")            # globex is off: nothing
    ind.save_settings(ACME, {"modes": {"ip": "off"}})
    assert ind.proof_ips(ACME, B) is None and f"agd:{ACME}:proofips" not in ind._mem
    assert ind.proof_ips(GLOBEX, A) is None


@pytest.mark.parametrize("args", [("decoy_code", "xff", ""), ("guess", "xff", A), ("decoy_code", "xff", "x" * 65)])
def test_bad_records_are_refused(env, args):
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}})
    why, src, shs = args
    assert ind.record_proof_ip(ACME, shs, PUB, why, src) is False


def test_nothing_is_kept_while_paused(env):
    ind.save_settings(ACME, {"modes": {"ip": "enforce"}, "paused": True})
    assert ind.record_proof_ip(ACME, A, PUB, "decoy_code", "xff") is False


def test_the_source_of_the_address_is_kept(env):
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}})
    ind.record_proof_ip(ACME, A, PUB, "decoy_code", "nonsense")
    assert _kept(A)["src"] == "peer"


class _FakeRedis:
    """Just the calls record_proof_ip and ip_off make, to check the Redis path."""

    def __init__(self):
        self.kv, self.ttl, self.z, self.round_trips = {}, {}, {}, 0

    def get(self, k):
        return self.kv.get(k)

    def set(self, k, v, ex=None):
        self.kv[k], self.ttl[k] = v, ex

    def zadd(self, k, m):
        self.z.setdefault(k, {}).update(m)

    def zremrangebyscore(self, k, lo, hi):
        self.z[k] = {m: s for m, s in self.z.get(k, {}).items() if not lo <= s <= hi}

    def expire(self, k, s):
        self.ttl[k] = s

    def zrange(self, k, a, b):
        return list(self.z.get(k, {}))

    def pipeline(self):
        outer, calls = self, []

        class _Pipe:
            def __getattr__(self, name):
                return lambda *a, **k: calls.append((name, a, k))

            def execute(self):
                outer.round_trips += 1
                return [getattr(outer, n)(*a, **k) for n, a, k in calls]
        return _Pipe()

    def lpush(self, k, v):
        self.kv.setdefault("log", []).insert(0, v)

    def ltrim(self, k, a, b):
        pass

    def delete(self, *ks):
        for k in ks:
            self.kv.pop(k, None)
            self.z.pop(k, None)


def test_the_redis_path_sets_a_ttl_and_indexes_without_scan(env, monkeypatch):
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}, "ip_lifetime_s": 600})
    r = _FakeRedis()
    monkeypatch.setattr(ind, "_r", lambda: r)
    monkeypatch.setattr(ind, "settings", lambda t: {**ind.default_settings(), "modes": {"shs": "monitor",
                        "client": "monitor", "ip": "monitor"}, "ip_lifetime_s": 600})
    assert ind.record_proof_ip(ACME, A, PUB, "decoy_code", "xff", now=1000.0)
    assert r.ttl[f"agd:{ACME}:proofip:{A}"] == 600 and r.z[f"agd:{ACME}:proofips"] == {A: 1600.0}
    assert r.round_trips == 1                                            # the four writes in one pipeline
    monkeypatch.setattr(ind, "active", lambda t: [])
    ind.ip_off(ACME)
    assert set(r.kv) == {"log"} and r.z == {}
