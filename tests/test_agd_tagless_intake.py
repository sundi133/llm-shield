"""Tagless agent detection task 1: intake (docs/specs/tagless-agent-detection.md).

Pins: the collector's POST /r keeps a valid batch from the customer's app or
edge and drops everything else (unknown key, summaries off, wrong or missing
forward secret, tenant setting off, malformed or oversized batch, rate limit,
kill switch), always with 204 and no body; stored records carry no address,
no query values and no unknown fields; allow-listed and scanner clients are
never kept; the client id is stable per client and differs by network or
user agent; settings are off by default and validated; the site key's
summaries flag draws a forward secret shown once.
"""
import json
import time

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, decoys, sitekeys, summaries, tagless
from storage import tenant_store as ts

ROOT = "adm-test-root-key-aaaaaaaaaaaaaaaa"
ACME = "acme"
ACME_ADMIN = "sk-acme-admin-key-aaaaaaaaaaaa"
SHOP = "https://shop.acme.test"
NOW = time.time()


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_KEY", ROOT)
    monkeypatch.setenv("SHIELD_CONFIG_WRITE_SCOPE", "enforce")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "salt-for-tests")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "trap-for-tests")
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGENT_DETECTION_COLLECTOR", "SHIELD_AGD_TAGLESS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    for m in (decoys, sitekeys, summaries, tagless):
        m._reset_memory_for_tests()
    ts.create_tenant(ACME, {"name": ACME, "plan": "pro"})
    ts.add_api_key(ACME, ACME_ADMIN, scope=ts.SCOPE_ADMIN)
    yield monkeypatch
    for m in (decoys, sitekeys, summaries, tagless):
        m._reset_memory_for_tests()


def _site(summaries_on=True, tenant_on=True):
    key = sitekeys.create(ACME, origins=[SHOP], summaries=summaries_on)["site_key"]
    if tenant_on:
        tagless.save(ACME, {"enabled": True})
    return key, sitekeys.get(key)["forward_secret"]


def _rec(**kw):
    r = {"ts": int(NOW * 1000), "m": "GET", "p": "/api/users/{n}", "ph": "9f2c", "st": 403, "rb": 1,
         "rt": "api", "shs": "", "ua": "python-requests/2.32.3", "ch": {"ua": "", "pf": "", "mo": ""},
         "al": 0, "sf": 0, "ip": "203.0.113.7", "ja4": "", "lab": ["sqli"], "dk": "", "bc": "", "auth": "none"}
    r.update(kw)
    return r


def _post(c, key, secret, body, raw=False):
    h = {"X-Shield-Site": key, "Content-Type": "application/json"}
    if secret is not None:
        h["X-Shield-Edge"] = secret
    return c.post("/r", content=body if raw else json.dumps(body), headers=h)


@pytest.fixture
def col(env):
    return TestClient(collector.create_app(), base_url="https://collect.example")


def _stored():
    return summaries.memory_entries(ACME)


# ── the collector ────────────────────────────────────────────────────────

def test_a_valid_batch_is_kept_without_the_address(col):
    key, secret = _site()
    r = _post(col, key, secret, [_rec(), _rec(m="POST", p="/login", rt="browser", lab=[])])
    assert r.status_code == 204 and r.content == b""
    (entry,) = _stored()
    assert entry["site_key"] == key and entry["dropped"] == 0 and len(entry["recs"]) == 2
    rec = entry["recs"][0]
    assert "ip" not in rec and "203.0.113.7" not in json.dumps(entry)
    assert len(rec["net"]) == 16 and len(rec["cid"]) == 16 and rec["lab"] == ["sqli"]


def test_also_mounted_under_the_shs_prefix(col):
    key, secret = _site()
    r = col.post("/_shs/r", content=json.dumps([_rec()]),
                 headers={"X-Shield-Site": key, "X-Shield-Edge": secret})
    assert r.status_code == 204 and len(_stored()) == 1


@pytest.mark.parametrize("case", ["no_secret", "wrong_secret", "summaries_off", "tenant_off", "unknown_key",
                                  "bad_key"])
def test_everything_else_is_dropped_with_204(col, case):
    key, secret = _site(summaries_on=case != "summaries_off", tenant_on=case != "tenant_off")
    if case == "summaries_off":
        sitekeys.update(ACME, key, decoys_via_app=True)          # a secret exists, summaries still off
        secret = sitekeys.get(key)["forward_secret"]
    secret = {"no_secret": None, "wrong_secret": "shs_fw_" + "0" * 48}.get(case, secret)
    key = {"unknown_key": "shs_pk_" + "a" * 24, "bad_key": "nope"}.get(case, key)
    r = _post(col, key, secret, [_rec()])
    assert r.status_code == 204 and r.content == b"" and _stored() == []


@pytest.mark.parametrize("body", [b"not json", b"{}", b"[]", json.dumps([_rec()] * (summaries.MAX_BATCH + 1)).encode(),
                                  b"[" + b" " * summaries.MAX_BYTES + b"]"])
def test_malformed_or_oversized_batches_are_dropped(col, body):
    key, secret = _site()
    assert _post(col, key, secret, body, raw=True).status_code == 204
    assert _stored() == []


def test_bad_records_are_dropped_and_counted(col):
    key, secret = _site()
    bad = [_rec(st=999), _rec(m="BREW"), _rec(p="no-slash"), _rec(rt="weird"), _rec(ts=0), "x",
           _rec(ts=int((NOW + 3600) * 1000))]
    _post(col, key, secret, [_rec()] + bad)
    (entry,) = _stored()
    assert len(entry["recs"]) == 1 and entry["dropped"] == len(bad)


def test_strings_are_cut_and_unknown_fields_never_stored(col):
    key, secret = _site()
    _post(col, key, secret, [_rec(p="/" + "a" * 500, ua="u" * 900, dk="k" * 500, q="secret=1", body="pw",
                                  lab=["sqli", "made_up"], ph="ZZZZ", shs="not-a-session", bc="!!")])
    rec = _stored()[0]["recs"][0]
    assert len(rec["p"]) == 200 and len(rec["ua"]) == 300 and len(rec["dk"]) == 128
    assert "q" not in rec and "body" not in rec and rec["lab"] == ["sqli"]
    assert rec["ph"] == "" and rec["shs"] == "" and rec["bc"] == ""


def test_allow_list_and_decoy_scanners_are_never_kept(col):
    key, secret = _site()
    tagless.save(ACME, {"allow": {"cidrs": ["198.51.100.0/24"], "uas": ["AcmeMonitor"]}})
    decoys.save(ACME, {"scanners": {"cidrs": ["192.0.2.0/24"], "uas": []}})
    _post(col, key, secret, [_rec(ip="198.51.100.9"), _rec(ua="AcmeMonitor/1.0"), _rec(ip="192.0.2.5"),
                             _rec()])
    (entry,) = _stored()
    assert len(entry["recs"]) == 1 and entry["skipped"] == 3


def test_rate_limit_per_site_key(env):
    env.setenv("SHIELD_AGD_SUMMARY_BATCHES_PER_KEY_MIN", "2")
    c = TestClient(collector.create_app(), base_url="https://collect.example")
    key, secret = _site()
    for _ in range(4):
        assert _post(c, key, secret, [_rec()]).status_code == 204
    assert len(_stored()) == 2


@pytest.mark.parametrize("flag", ["SHIELD_AGD_TAGLESS", "SHIELD_AGENT_DETECTION_COLLECTOR"])
def test_kill_switches(env, flag):
    env.setenv(flag, "off")
    c = TestClient(collector.create_app(), base_url="https://collect.example")
    key, secret = _site()
    assert _post(c, key, secret, [_rec()]).status_code == 204
    assert _stored() == []


def test_redis_failure_still_answers_204(col, env):
    key, secret = _site()

    def boom(*a, **k):
        raise ConnectionError("down")
    env.setattr(summaries, "append", boom)
    assert _post(col, key, secret, [_rec()]).status_code == 204


# ── the client id ────────────────────────────────────────────────────────

def test_client_id_is_stable_and_separates_clients():
    def cid(ip, ua, chua=""):
        return summaries.clean(_rec(ip=ip, ua=ua, ch={"ua": chua, "pf": "", "mo": ""}), NOW, "s")["cid"]
    a = cid("203.0.113.7", "python-requests/2.32.3")
    assert a == cid("203.0.113.99", "python-requests/2.32.3")      # same /24, same client
    assert a != cid("203.0.114.7", "python-requests/2.32.3")       # another network
    assert a != cid("203.0.113.7", "curl/8.7")                     # another user agent
    assert a != cid("203.0.113.7", "python-requests/2.32.3", '"Chromium";v="131"')
    assert summaries.clean(_rec(), NOW, "other-salt")["cid"] != a  # salted per deployment


def test_no_address_no_network():
    rec = summaries.clean(_rec(ip="not-an-ip"), NOW, "s")
    assert rec["net"] == "" and len(rec["cid"]) == 16


def test_breadcrumb_code_shape_and_hourly_change():
    a = summaries.breadcrumb_code("shs_fw_x", "203.0.113.7", "curl/8.7", "", hour=10)
    assert len(a) == 10 and a.isalnum() and a == a.lower()
    assert a == summaries.breadcrumb_code("shs_fw_x", "203.0.113.200", "curl/8.7", "", hour=10)
    assert a != summaries.breadcrumb_code("shs_fw_x", "203.0.113.7", "curl/8.7", "", hour=11)
    assert a != summaries.breadcrumb_code("shs_fw_y", "203.0.113.7", "curl/8.7", "", hour=10)


# ── settings ─────────────────────────────────────────────────────────────

def test_settings_off_by_default(env):
    st = tagless.load(ACME)
    assert st["enabled"] is False and st["breadcrumbs"]["enabled"] is False
    assert st["routes"] == {"browser": [], "api": []} and st["sample"]["other_pct"] == 10


def test_settings_save_and_merge(env):
    tagless.save(ACME, {"routes": {"browser": ["/login", "/checkout*"], "api": ["/api/*"]}}, who="ops")
    tagless.save(ACME, {"breadcrumbs": {"enabled": True}}, who="ops")
    st = tagless.load(ACME)
    assert st["routes"]["api"] == ["/api/*"] and st["routes"]["browser"] == ["/checkout*", "/login"]
    assert st["breadcrumbs"] == {"enabled": True, "header": True, "json_404": False, "html_404": False}
    assert st["updated_by"] == "ops" and st["updated"] > 0


@pytest.mark.parametrize("change", [
    {"routes": {"api": ["api/*"]}}, {"routes": {"api": ["/a*b"]}}, {"routes": {"api": ["/a b"]}},
    {"routes": {"api": ["/x"] * 101}}, {"routes": {"admin": []}}, {"routes": {"api": ["/x"], "browser": ["/x"]}},
    {"allow": {"cidrs": ["not-a-net"]}}, {"allow": {"uas": ["ab"]}}, {"allow": "x"},
    {"breadcrumbs": {"body": True}}, {"sample": {"other_pct": 101}}, {"sample": {"other_pct": True}},
    {"surprise": 1}, "not-a-dict",
])
def test_settings_validation(env, change):
    with pytest.raises(tagless.TaglessError):
        tagless.save(ACME, change)


def test_allow_matching():
    st = {"allow": {"cidrs": ["198.51.100.0/24", "2001:db8::/32"], "uas": ["UptimeBot"]}}
    assert tagless.is_allowed(st, "198.51.100.4", "x") and tagless.is_allowed(st, "2001:db8::1", "x")
    assert tagless.is_allowed(st, "203.0.113.1", "Mozilla uptimebot/2")
    assert not tagless.is_allowed(st, "203.0.113.1", "curl/8") and not tagless.is_allowed(st, "", "")


# ── the site key flag ────────────────────────────────────────────────────

def test_summaries_flag_is_off_by_default_and_draws_a_secret_shown_once(env):
    import admin_app
    c = TestClient(admin_app.app, base_url="https://testserver")
    h = {"X-API-Key": ACME_ADMIN}
    r = c.post("/v1/agent-detection/sitekeys", json={"origins": [SHOP]}, headers=h)
    assert r.status_code == 201 and r.json()["summaries"] is False and "forward_secret" not in r.json()
    key = r.json()["site_key"]
    r = c.patch(f"/v1/agent-detection/sitekeys/{key}", json={"summaries": True}, headers=h)
    assert r.status_code == 200 and r.json()["summaries"] is True and r.json()["forward_secret"].startswith("shs_fw_")
    again = c.patch(f"/v1/agent-detection/sitekeys/{key}", json={"summaries": True}, headers=h).json()
    assert "forward_secret" not in again and again["forward_secret_set"] is True
    r = c.post("/v1/agent-detection/sitekeys", json={"origins": [SHOP], "summaries": True}, headers=h)
    assert r.json()["summaries"] is True and r.json()["forward_secret"].startswith("shs_fw_")


# ── 24 h retention at intake ─────────────────────────────────────────────

class _FakeRedis:
    """Records XADD / XTRIM calls the way redis-py takes them."""
    def __init__(self):
        self.calls = []

    def xadd(self, name, fields, maxlen=None, approximate=True):
        self.calls.append(("xadd", name, maxlen))
        return b"1-0"

    def xtrim(self, name, maxlen=None, approximate=True, minid=None, limit=None):
        self.calls.append(("xtrim", name, minid, approximate))
        return 0


def test_intake_trims_batches_older_than_a_day_once_a_minute(monkeypatch):
    summaries._reset_memory_for_tests()
    monkeypatch.delenv("SHIELD_AGD_SUMMARY_RETAIN_S", raising=False)
    r, now = _FakeRedis(), 1_800_000_000.0
    summaries.append("acme", "shs_pk_" + "a" * 24, [], 0, now=now, r=r)
    summaries.append("acme", "shs_pk_" + "a" * 24, [], 0, now=now + 30, r=r)      # throttled
    summaries.append("globex", "shs_pk_" + "b" * 24, [], 0, now=now + 30, r=r)    # per tenant
    summaries.append("acme", "shs_pk_" + "a" * 24, [], 0, now=now + 61, r=r)
    trims = [c for c in r.calls if c[0] == "xtrim"]
    assert trims == [("xtrim", "agd:acme:requests", f"{int((now - 86400) * 1000)}-0", True),
                     ("xtrim", "agd:globex:requests", f"{int((now + 30 - 86400) * 1000)}-0", True),
                     ("xtrim", "agd:acme:requests", f"{int((now + 61 - 86400) * 1000)}-0", True)]
    assert [c for c in r.calls if c[0] == "xadd"][0][2] == summaries.MAXLEN


def test_retention_env_is_bounded_and_a_failed_trim_never_fails_intake(monkeypatch):
    summaries._reset_memory_for_tests()
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_RETAIN_S", "3600")
    assert summaries.retain_s() == 3600
    for v, want in (("5", 300), ("99999999", 7 * 86400), ("junk", 86400)):
        monkeypatch.setenv("SHIELD_AGD_SUMMARY_RETAIN_S", v)
        assert summaries.retain_s() == want

    class Broken(_FakeRedis):
        def xtrim(self, *a, **k):
            raise ConnectionError("down")
    assert summaries.append("acme", "shs_pk_" + "a" * 24, [], 0, now=1.0e9, r=Broken()) == "1-0"
