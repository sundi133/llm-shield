"""Know Your Agent task 1: operator registry, Web Bot Auth verification, and
the collector's verified stamp (docs/specs/know-your-agent.md).

Signatures are made two ways: by the lab's agent operator signer
(lab/agent-traffic/edge/webbotauth.py, so the verifier interoperates with
it) and by a small signer here that covers any components.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from core import kya
from core.agent_detection import collector, scoring, stream, worker
from core.kya import registry, verify
from core.url_safety import UnsafeURLError
from tests.test_agent_detection_collector import (  # noqa: F401 - fixtures
    ACME, CDN, SHOP, VISITOR, _beacon, _cdn_key, _send, _site_key, admin, col, env)

ROOT = Path(__file__).resolve().parents[1]
OP = "https://operator-a.agents.example"
OTHER = "https://operator-b.agents.example"
NOW = 1_800_000_000


def _lab():
    spec = importlib.util.spec_from_file_location("lab_wba", ROOT / "lab/agent-traffic/edge/webbotauth.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LAB = _lab()
KEY = Ed25519PrivateKey.generate()
KEY2 = Ed25519PrivateKey.generate()
JWK = LAB.public_jwk(KEY.public_key())
KID = LAB.thumbprint(JWK)


def _keys(*pairs):
    return {o: {LAB.thumbprint(j): j for j in js} for o, js in pairs}


KEYS = _keys((OP, [JWK]))
NAMES = {OP: "Operator A", OTHER: "Operator B"}


def _check(headers, authority="shop.acme.example", now=NOW, keys=KEYS, names=NAMES, **kw):
    h = {k.lower(): v for k, v in headers.items()}
    return verify.check(h, authorities=[authority], keys=keys, names=names, now=now, **kw)


def _sign(key, components: dict, *, agent=OP, created=NOW, expires=NOW + 300, alg="ed25519",
          tag="web-bot-auth", keyid=None, label="sig1"):
    """components: ordered {component id: value as signed}."""
    keyid = keyid or LAB.thumbprint(LAB.public_jwk(key.public_key()))
    ids = " ".join(components)
    params = f'({ids});created={created};expires={expires};keyid="{keyid}";alg="{alg}";tag="{tag}"'
    base = "\n".join([f"{c}: {v}" for c, v in components.items()] + [f'"@signature-params": {params}'])
    sig = base64.b64encode(key.sign(base.encode())).decode()
    return {"Signature-Agent": f'"{agent}"', "Signature-Input": f"{label}={params}",
            "Signature": f"{label}=:{sig}:"}


# ── verify ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("form", ["string", "dict"])
def test_the_lab_operators_signature_verifies_in_both_forms(form):
    h = LAB.sign_headers(KEY, OP, "shop.acme.example", form=form, created=NOW)
    assert _check(h) == {"agent": OP, "verified": True, "reason": "ok", "name": "Operator A"}


def test_a_signature_for_another_host_does_not_verify():
    h = LAB.sign_headers(KEY, OP, "attacker.example", created=NOW)
    assert _check(h)["reason"] == "bad_signature"


def test_any_accepted_authority_may_match():
    h = LAB.sign_headers(KEY, OP, "shop.acme.example", created=NOW)
    st = verify.check({k.lower(): v for k, v in h.items()}, authorities=["collect.example", "shop.acme.example"],
                      keys=KEYS, names=NAMES, now=NOW)
    assert st["verified"] is True


def test_claiming_another_operator_with_your_own_signature_fails():
    h = LAB.sign_headers(KEY, OP, "shop.acme.example", created=NOW)
    h["Signature-Agent"] = f'"{OTHER}"'
    # The covered signature-agent value changed, and OTHER has no keys.
    assert _check(h, keys=_keys((OP, [JWK]), (OTHER, [JWK])))["reason"] == "bad_signature"
    assert _check(h)["reason"] == "unknown_key"


def test_an_operator_outside_the_registry_is_unknown():
    h = LAB.sign_headers(KEY, "https://chatgpt-agent.example", "shop.acme.example", created=NOW)
    st = _check(h)
    assert st == {"agent": "https://chatgpt-agent.example", "verified": False, "reason": "unknown_operator"}


def test_a_registered_operator_without_fetched_keys_is_unknown_key():
    h = LAB.sign_headers(KEY, OTHER, "shop.acme.example", created=NOW)
    assert _check(h)["reason"] == "unknown_key"


def test_a_key_the_operator_never_published_is_unknown_key():
    h = LAB.sign_headers(KEY2, OP, "shop.acme.example", created=NOW)
    assert _check(h)["reason"] == "unknown_key"


def test_a_published_keyid_with_someone_elses_key_is_a_bad_signature():
    h = _sign(KEY2, {'"@authority"': "shop.acme.example", '"signature-agent"': f'"{OP}"'}, keyid=KID)
    assert _check(h)["reason"] == "bad_signature"


@pytest.mark.parametrize("created,expires", [(NOW - 7200, NOW - 3600), (NOW + 600, NOW + 900), (NOW, NOW - 10)])
def test_stale_or_future_signatures_are_expired(created, expires):
    h = _sign(KEY, {'"@authority"': "shop.acme.example", '"signature-agent"': f'"{OP}"'},
              created=created, expires=expires)
    assert _check(h)["reason"] == "expired"


def test_clock_skew_within_60_seconds_is_accepted():
    h = _sign(KEY, {'"@authority"': "shop.acme.example", '"signature-agent"': f'"{OP}"'}, created=NOW + 50)
    assert _check(h)["verified"] is True


def test_a_claim_without_a_signature_is_reported_as_such():
    assert _check({"Signature-Agent": f'"{OP}"'}) == {"agent": OP, "verified": False,
                                                       "reason": "no_signature_input", "name": "Operator A"}


def test_no_signature_headers_means_no_stamp():
    assert _check({"user-agent": "Mozilla/5.0"}) is None


@pytest.mark.parametrize("over,reason", [({"alg": "rsa-pss-sha512"}, "unsupported"),
                                          ({"tag": "something-else"}, "unsupported")])
def test_other_algorithms_and_tags_are_unsupported(over, reason):
    h = _sign(KEY, {'"@authority"': "shop.acme.example", '"signature-agent"': f'"{OP}"'}, **over)
    assert _check(h)["reason"] == reason


@pytest.mark.parametrize("headers", [
    {"Signature-Agent": f'"{OP}"', "Signature-Input": "garbage", "Signature": "garbage"},
    {"Signature-Agent": f'"{OP}"', "Signature-Input": 'sig1=("@authority");created=x;tag="web-bot-auth"',
     "Signature": "sig1=:AAAA:"},
    {"Signature-Agent": f'"{OP}"', "Signature-Input": 'sig1=("@authority");created=1;tag="web-bot-auth"',
     "Signature": "sig1=:not base64!:"},
    {"Signature-Agent": "not a structured value", "Signature-Input": 'sig1=("@authority" "signature-agent");'
     'created=1;keyid="k";tag="web-bot-auth"', "Signature": "sig1=:AAAA:"},
])
def test_garbage_is_malformed_never_an_error(headers):
    st = _check(headers)
    assert st["verified"] is False and st["reason"] in ("malformed", "unsupported")


def test_derived_and_header_components_are_covered():
    comps = {'"@authority"': "shop.acme.example", '"@method"': "POST", '"@path"': "/_shs/b",
             '"@scheme"': "https", '"content-type"': "text/plain", '"signature-agent"': f'"{OP}"'}
    h = {**_sign(KEY, comps), "content-type": "text/plain"}
    assert _check(h, method="post", path="/_shs/b")["verified"] is True
    assert _check(h, method="post", path="/elsewhere")["reason"] == "bad_signature"


def test_the_web_bot_auth_signature_is_picked_among_several():
    other = _sign(KEY2, {'"@authority"': "shop.acme.example"}, tag="other", label="s0")
    wba = _sign(KEY, {'"@authority"': "shop.acme.example", '"signature-agent"': f'"{OP}"'}, label="sig1")
    h = {"Signature-Agent": wba["Signature-Agent"],
         "Signature-Input": other["Signature-Input"] + ", " + wba["Signature-Input"],
         "Signature": other["Signature"] + ", " + wba["Signature"]}
    assert _check(h)["verified"] is True


def test_a_directory_url_names_its_origin():
    h = LAB.sign_headers(KEY, OP + registry.DIRECTORY_PATH, "shop.acme.example", created=NOW)
    assert _check(h)["agent"] == OP and _check(h)["verified"] is True


# ── registry ─────────────────────────────────────────────────────────


@pytest.fixture
def reg(monkeypatch):
    from storage import tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    for name in ("SHIELD_KYA", "SHIELD_KYA_OPERATORS", "SHIELD_KYA_OPERATOR_REFRESH_S"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(registry, "SEED_OPERATORS", {OP: "Operator A"})
    registry._reset_memory_for_tests()
    yield monkeypatch
    registry._reset_memory_for_tests()


def _directory(*jwks, extra=()):
    return json.dumps({"keys": list(jwks) + list(extra)}).encode()


@pytest.mark.parametrize("value,want", [
    ("https://ChatGPT.com", "https://chatgpt.com"), ('"https://chatgpt.com/"', "https://chatgpt.com"),
    ("https://chatgpt.com" + registry.DIRECTORY_PATH, "https://chatgpt.com"),
    ("https://x.example:8443", "https://x.example:8443"), ("https://x.example:443", "https://x.example"),
    ("http://chatgpt.com", ""), ("https://chatgpt.com/other", ""), ("https://u:p@x.example", ""),
    ("https://x.example?q=1", ""), ("", ""), ("chatgpt.com", "")])
def test_operator_origins_are_https_origins_only(value, want):
    assert registry.normalize_origin(value) == want


def test_a_directory_keeps_ed25519_keys_by_thumbprint():
    rsa = {"kty": "RSA", "n": "x", "e": "AQAB"}
    short = {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
    got = registry.parse_directory(_directory({**JWK, "kid": "whatever"}, extra=[rsa, short]))
    assert got == {KID: JWK}


@pytest.mark.parametrize("body", [b"not json", b'{"nokeys": 1}', b"x" * (registry.MAX_BYTES + 1)])
def test_a_bad_directory_raises(body):
    with pytest.raises(ValueError):
        registry.parse_directory(body)


def test_refresh_stores_keys_and_the_snapshot_serves_them(reg):
    fetched = []
    registry.refresh_all(now=NOW, fetch=lambda url: fetched.append(url) or _directory(JWK))
    assert fetched == [OP + registry.DIRECTORY_PATH]
    snap = registry.snapshot(now=NOW)
    assert snap == {"keys": {OP: {KID: JWK}}, "names": {OP: "Operator A"}}


def test_a_failed_fetch_keeps_the_last_good_keys_for_48_hours(reg):
    registry.refresh_one(OP, now=NOW, fetch=lambda url: _directory(JWK))

    def down(url):
        raise ValueError("status 503")
    rec = registry.refresh_one(OP, now=NOW + 3600, fetch=down)
    assert rec["keys"] == {KID: JWK} and rec["error"] == "status 503"
    assert registry.snapshot(now=NOW + 3600)["keys"] == {OP: {KID: JWK}}
    registry._reset_memory_for_tests()
    registry.refresh_one(OP, now=NOW, fetch=lambda url: _directory(JWK))
    registry.refresh_one(OP, now=NOW + 3600, fetch=down)
    assert registry.snapshot(now=NOW + registry.KEEP_S + 1)["keys"] == {}
    st = registry.status(now=NOW + 3600)[0]
    assert st["keys"] == 1 and st["error"] == "status 503"


def test_an_empty_directory_is_an_error_not_a_wipe(reg):
    registry.refresh_one(OP, now=NOW, fetch=lambda url: _directory(JWK))
    rec = registry.refresh_one(OP, now=NOW + 60, fetch=lambda url: _directory())
    assert rec["keys"] == {KID: JWK} and rec["error"] == "no Ed25519 keys"


def test_network_errors_are_recorded_by_type_only(reg):
    def boom(url):
        raise ConnectionError("internal host detail")
    rec = registry.refresh_one(OP, now=NOW, fetch=boom)
    assert rec["error"] == "ConnectionError"


@pytest.mark.parametrize("url", ["https://127.0.0.1/.well-known/http-message-signatures-directory",
                                 "https://169.254.169.254/.well-known/http-message-signatures-directory",
                                 "https://10.0.0.5/.well-known/http-message-signatures-directory"])
def test_the_fetch_refuses_internal_addresses_before_dialing(url, monkeypatch):
    import httpx

    def never(*a, **k):
        raise AssertionError("dialed")
    monkeypatch.setattr(httpx, "Client", never)
    with pytest.raises(UnsafeURLError):
        registry._http_get(url)


def test_operators_come_from_the_seed_env_and_redis(reg):
    class FakeRedis:
        def hgetall(self, k):
            assert k == "kya:operators"
            return {b"https://op-c.example": b'{"name": "Operator C"}', "http://insecure.example": "{}",
                    "https://op-d.example": "not json"}

        def get(self, k):
            return None
    reg.setenv("SHIELD_KYA_OPERATORS", "https://op-e.example, http://nope.example, junk")
    reg.setattr(registry, "_r", lambda: FakeRedis())
    ops = registry.operators()
    assert set(ops) == {OP, "https://op-c.example", "https://op-d.example", "https://op-e.example"}
    assert ops["https://op-c.example"]["name"] == "Operator C" and ops["https://op-e.example"]["added_by"] == "env"


def test_only_one_replica_refreshes_per_interval(reg):
    calls = []
    fetch = lambda url: calls.append(url) or _directory(JWK)   # noqa: E731
    assert registry.maybe_refresh(now=NOW, fetch=fetch, background=False) is True
    assert registry.maybe_refresh(now=NOW + 10, fetch=fetch, background=False) is False
    assert registry.maybe_refresh(now=NOW + 3601, fetch=fetch, background=False) is True
    assert len(calls) == 2


def test_the_redis_lock_is_set_nx_with_the_interval(reg):
    seen = {}

    class FakeRedis:
        def set(self, k, v, nx=False, ex=None):
            seen.update(k=k, nx=nx, ex=ex)
            return False
    reg.setenv("SHIELD_KYA_OPERATOR_REFRESH_S", "900")
    reg.setattr(registry, "_r", lambda: FakeRedis())
    assert registry.maybe_refresh(now=NOW, background=False) is False
    assert seen == {"k": "kya:refresh_lock", "nx": True, "ex": 900}


@pytest.mark.parametrize("value,want", [("900", 900), ("10", 3600), ("x", 3600), ("", 3600)])
def test_the_refresh_interval_falls_back_on_nonsense(reg, value, want):
    reg.setenv("SHIELD_KYA_OPERATOR_REFRESH_S", value)
    assert registry.refresh_interval_s() == want


def test_the_snapshot_reads_redis_at_most_once_a_minute(reg):
    registry.refresh_one(OP, now=NOW, fetch=lambda url: _directory(JWK))
    assert registry.snapshot(now=NOW)["keys"]
    registry._mem.clear()                               # keys gone from storage
    assert registry.snapshot(now=NOW + 30)["keys"]      # still cached
    assert registry.snapshot(now=NOW + 61)["keys"] == {}


# ── the collector stamps what it verified ────────────────────────────


@pytest.fixture
def signed(env):
    env.setattr(registry, "SEED_OPERATORS", {OP: "Operator A"})
    registry._reset_memory_for_tests()
    registry.refresh_one(OP, now=time.time(), fetch=lambda url: _directory(JWK))
    yield env
    registry._reset_memory_for_tests()


def _last_sig():
    return stream.memory_entries(ACME)[-1]["req"].get("sig")


def test_a_signed_report_to_the_collector_is_stamped_verified(admin, col, signed):
    key = _site_key(admin)["site_key"]
    _send(col, _beacon(key), headers=LAB.sign_headers(KEY, OP, "collect.example"))
    sig = _last_sig()
    assert sig["verified"] is True and sig["reason"] == "ok" and sig["operator"] == OP
    assert sig["name"] == "Operator A" and sig["input"] is True


def test_a_forged_claim_is_stamped_unverified(admin, col, signed):
    key = _site_key(admin)["site_key"]
    _send(col, _beacon(key), headers=LAB.sign_headers(KEY2, OP, "collect.example"))
    assert _last_sig()["verified"] is False and _last_sig()["reason"] == "unknown_key"
    _send(col, _beacon(key), headers={"signature-agent": f'"{OP}"'})
    assert _last_sig()["reason"] == "no_signature_input"


def test_a_replayed_signature_for_the_shop_needs_the_edge(admin, col, signed):
    """Sent straight to the collector, X-Forwarded-Host is not believed: an
    operator's signature for one site can't be replayed by naming it. A
    signature valid for the site's own host is a routing gap, not a forgery
    (task 2); one made for somewhere else is."""
    key = _site_key(admin)["site_key"]
    h = {**LAB.sign_headers(KEY, OP, "shop.acme.example"), "x-forwarded-host": "shop.acme.example"}
    _send(col, _beacon(key), headers=h)
    assert _last_sig()["verified"] is False and _last_sig()["reason"] == "host_unconfirmed"
    h = {**LAB.sign_headers(KEY, OP, "attacker.example"), "x-forwarded-host": "attacker.example"}
    _send(col, _beacon(key), headers=h)
    assert _last_sig()["reason"] == "bad_signature"


def test_through_the_edge_the_shops_host_is_accepted(admin, signed):
    made, c = _cdn_key(admin, signed)
    edge = {"x-forwarded-for": CDN, "x-shield-visitor": VISITOR, "x-shield-edge": made["forward_secret"]}
    h = {**LAB.sign_headers(KEY, OP, "shop.acme.example"), **edge, "x-forwarded-host": "shop.acme.example"}
    _send(c, _beacon(made["site_key"]), headers=h)
    assert _last_sig()["verified"] is True
    # The edge may only name the key's own origins.
    h = {**LAB.sign_headers(KEY, OP, "other.example"), **edge, "x-forwarded-host": "other.example"}
    _send(c, _beacon(made["site_key"]), headers=h)
    assert _last_sig()["reason"] == "bad_signature"


def test_the_edge_names_the_site_host_in_x_shield_host(admin, col, signed):
    """Hosting proxies may rewrite X-Forwarded-Host, so the recipes send
    X-Shield-Host; it is believed only through the edge, like the other."""
    made, c = _cdn_key(admin, signed)
    edge = {"x-forwarded-for": CDN, "x-shield-visitor": VISITOR, "x-shield-edge": made["forward_secret"]}
    h = {**LAB.sign_headers(KEY, OP, "shop.acme.example"), **edge, "x-shield-host": "shop.acme.example",
         "x-forwarded-host": "collect.example"}
    _send(c, _beacon(made["site_key"]), headers=h)
    assert _last_sig()["verified"] is True
    key = _site_key(admin)["site_key"]                  # straight to the collector: not believed
    h = {**LAB.sign_headers(KEY, OP, "shop.acme.example"), "x-shield-host": "shop.acme.example"}
    _send(col, _beacon(key), headers=h)
    assert _last_sig()["reason"] == "host_unconfirmed"


def test_kya_off_keeps_todays_unverified_claim(admin, col, signed):
    signed.setenv("SHIELD_KYA", "off")
    assert kya.enabled() is False
    key = _site_key(admin)["site_key"]
    _send(col, _beacon(key), headers=LAB.sign_headers(KEY, OP, "collect.example"))
    assert set(_last_sig()) == {"agent", "input"}


def test_a_verifier_error_leaves_the_claim_and_the_answer_alone(admin, col, signed):
    def boom(*a, **k):
        raise RuntimeError("bug")
    signed.setattr(verify, "check", boom)
    key = _site_key(admin)["site_key"]
    r = _send(col, _beacon(key), headers=LAB.sign_headers(KEY, OP, "collect.example"))
    assert r.status_code == 204 and set(_last_sig()) == {"agent", "input"}


def test_unsigned_reports_are_untouched(admin, col, signed):
    key = _site_key(admin)["site_key"]
    _send(col, _beacon(key))
    assert _last_sig() is None


# ── sessions carry the stamp; behaviour is unchanged in task 1 ────────


def _sess(*sigs):
    s = scoring.new_session("a" * 24)
    for sig in sigs:
        scoring.add(s, {"v": 1, "site_key": "k", "shs": "a" * 24, "kind": "load", "page": "/", "t": 1,
                        "req": {"ts": 1000.0, "net_hash": "n", "ua": "Mozilla/5.0", "hints": {}, "sig": sig}})
    return s


def test_a_verified_stamp_names_the_operator_and_wins():
    ok = {"agent": f'"{OP}"', "input": True, "verified": True, "reason": "ok", "operator": OP, "name": "Operator A"}
    bad = {"agent": f'"{OP}"', "input": True, "verified": False, "reason": "bad_signature", "operator": OP}
    s = _sess(bad, ok, bad)
    assert scoring.declared(s) == {"by": "signature", "name": "Operator A", "verified": True, "reason": "ok"}


def test_an_unverified_stamp_is_labelled_with_its_reason():
    bad = {"agent": f'"{OP}"', "input": True, "verified": False, "reason": "unknown_key", "operator": OP}
    assert scoring.declared(_sess(bad)) == {"by": "signature", "name": "operator-a.agents.example",
                                            "verified": False, "reason": "unknown_key"}


def test_an_unstamped_claim_reads_as_before():
    assert scoring.declared(_sess({"agent": f'"{OP}"', "input": True})) == {
        "by": "signature", "name": "operator-a.agents.example", "verified": False}


# ── the worker starts the refresh ────────────────────────────────────


def test_the_worker_refresh_never_fails_a_cycle(monkeypatch):
    calls = []
    monkeypatch.setattr(registry, "maybe_refresh", lambda: calls.append(1))
    monkeypatch.delenv("SHIELD_KYA", raising=False)
    worker._refresh_operators()
    assert calls == [1]

    def boom():
        raise RuntimeError("redis down")
    monkeypatch.setattr(registry, "maybe_refresh", boom)
    worker._refresh_operators()                          # logged, not raised
    monkeypatch.setenv("SHIELD_KYA", "off")
    monkeypatch.setattr(registry, "maybe_refresh", lambda: calls.append(2))
    worker._refresh_operators()
    assert calls == [1]


# ── task 2: only verified agents are exempt; forged claims count ─────


def test_a_signature_valid_only_for_an_unconfirmed_site_host_is_not_forged():
    h = LAB.sign_headers(KEY, OP, "shop.acme.example", created=NOW)
    st = verify.check({k.lower(): v for k, v in h.items()}, authorities=["collect.example"],
                      unconfirmed=["shop.acme.example"], keys=KEYS, names=NAMES, now=NOW)
    assert st["verified"] is False and st["reason"] == "host_unconfirmed"
    st = verify.check({k.lower(): v for k, v in h.items()}, authorities=["collect.example"],
                      unconfirmed=["other.example"], keys=KEYS, names=NAMES, now=NOW)
    assert st["reason"] == "bad_signature"


def _stamped(*reasons, verified=False):
    sigs = [{"agent": f'"{OP}"', "input": True, "verified": r == "ok", "reason": r, "operator": OP,
             **({"name": "Operator A"} if r == "ok" else {})} for r in reasons]
    return _sess(*sigs)


@pytest.fixture
def no_hatch(monkeypatch):
    monkeypatch.delenv("SHIELD_KYA_TRUST_DECLARED", raising=False)
    scoring.pack.cache_clear()
    yield monkeypatch
    scoring.pack.cache_clear()


def test_a_forged_signature_needs_review_on_its_own(no_hatch):
    v = scoring.score(_stamped("bad_signature"))
    assert v["signals"]["A14"] == 1.0 and v["score"] == 0.7 and v["band"] == "grey"
    assert v["findings"][0]["strength"] == "strong"
    assert "signature didn't check out" in v["findings"][0]["text"]
    assert v["declared"]["verified"] is False and scoring.exempt(v) is False


@pytest.mark.parametrize("reason", ["unknown_key", "expired", "host_unconfirmed", "no_signature_input",
                                    "unknown_operator", "malformed"])
def test_other_unverified_reasons_are_labels_not_evidence(no_hatch, reason):
    v = scoring.score(_stamped(reason))
    assert v["signals"].get("A14", 0) == 0 and v["score"] == 0
    assert scoring.exempt(v) is False                 # but no longer exempt either


def test_a_verified_signature_is_exempt_and_never_forged(no_hatch):
    v = scoring.score(_stamped("bad_signature", "ok"))
    assert v["signals"].get("A14", 0) == 0 and v["declared"]["verified"] is True
    assert scoring.exempt(v) is True


def test_a_user_agent_token_alone_is_not_exempt(no_hatch):
    assert scoring.exempt({"declared": {"by": "ua", "name": "Google Antigravity", "verified": False}}) is False
    assert scoring.exempt({"band": "clear_agent"}) is False
    assert scoring.exempt(None) is False


def test_the_escape_hatch_restores_the_old_behaviour(no_hatch):
    no_hatch.setenv("SHIELD_KYA_TRUST_DECLARED", "on")
    v = scoring.score(_stamped("bad_signature"))
    assert v["signals"].get("A14", 0) == 0 and v["score"] == 0
    assert scoring.exempt(v) is True
    assert scoring.exempt({"declared": {"by": "ua", "name": "x", "verified": False}}) is True


def test_the_legacy_pack_has_no_a14(no_hatch):
    no_hatch.setenv("SHIELD_AGENT_DETECTION_PACK", "legacy")
    scoring.pack.cache_clear()
    assert scoring.score(_stamped("bad_signature"))["signals"].get("A14", 0) == 0


def test_notifications_follow_the_same_rule(no_hatch):
    from core.agent_detection import notify
    st = {**notify.default_settings(), "enabled": True}
    claimed = {"verdict": {"band": "clear_agent", "score": 0.9, "declared": {"name": "x", "verified": False}}}
    verified = {"verdict": {"band": "clear_agent", "score": 0.9, "declared": {"name": "x", "verified": True}}}
    assert notify.trigger_for(st, claimed, "human_like") is not None
    assert notify.trigger_for(st, verified, "human_like") is None


# ── task 3: a tenant's own operators verify for that tenant only ─────


def test_a_tenant_operator_verifies_for_its_tenant_only(admin, col, signed):
    from tests.test_agent_detection_collector import GLOBEX, GLOBEX_ADMIN
    mine = "https://mine.agents.example"
    registry.add_tenant_operator(ACME, mine, fetch=lambda url: _directory(JWK))
    key = _site_key(admin)["site_key"]
    _send(col, _beacon(key), headers=LAB.sign_headers(KEY, mine, "collect.example"))
    assert _last_sig()["verified"] is True and _last_sig()["operator"] == mine
    other = _site_key(admin, key=GLOBEX_ADMIN)["site_key"]
    _send(col, _beacon(other), headers=LAB.sign_headers(KEY, mine, "collect.example"))
    assert stream.memory_entries(GLOBEX)[-1]["req"]["sig"]["reason"] == "unknown_operator"


def test_a_votal_operator_a_tenant_removed_no_longer_verifies_there(admin, col, signed):
    registry.remove_tenant_operator(ACME, OP)
    key = _site_key(admin)["site_key"]
    _send(col, _beacon(key), headers=LAB.sign_headers(KEY, OP, "collect.example"))
    assert _last_sig()["verified"] is False and _last_sig()["reason"] == "unknown_operator"
