"""Tool attribution, task 1 (docs/specs/agd-attribution-export.md 3.1 and 8).

Pins: each confidence level; two kinds agreeing raise the level; a User-Agent
alone is low and reads "Says it is X"; a generic automation entry wins over a
specific framework that has only the same one kind; conflicts are listed; a
missing or invalid custom catalog falls back to the built-in one; the same
session scores the same with attribution on and off; raw clients keep at most
3 TLS fingerprints; the read routes carry the key, None for old verdicts, and
leave it out when switched off.
"""
import json

import pytest

from core.agent_detection import attribution, scoring, tagless_score as ts_

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36")
HTTPX_JA4 = "t13d1312h2_aaaaaaaaaaaa_bbbbbbbbbbbb"
T0 = 1_767_052_800.0


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.delenv("SHIELD_AGD_ATTRIBUTION", raising=False)
    monkeypatch.delenv(attribution.CATALOG_ENV, raising=False)
    attribution.catalog.cache_clear()
    yield
    attribution.catalog.cache_clear()


@pytest.fixture
def ja4_catalog(tmp_path, monkeypatch):
    """The built-in catalog with a measured-looking JA4 on Python httpx."""
    cat = json.loads(attribution.CATALOG_PATH.read_text())
    for t in cat["tools"]:
        if t["name"] == "Python httpx":
            t["ja4"] = [HTTPX_JA4]
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(cat))
    monkeypatch.setenv(attribution.CATALOG_ENV, str(path))
    attribution.catalog.cache_clear()
    return path


# ── confidence levels ────────────────────────────────────────────────────

def test_a_user_agent_alone_is_low_and_only_a_claim():
    a = attribution.attribute(uas=["python-requests/2.32.3"])
    assert (a["name"], a["category"], a["confidence"]) == ("Python requests", "http_library", "low")
    assert a["display"] == "Says it is Python requests"
    assert a["evidence"] == [{"kind": "ua", "value": "python-requests/2.32.3", "supports": "Python requests"}]


def test_a_catalog_tls_fingerprint_alone_is_medium(ja4_catalog):
    a = attribution.attribute(ja4s=[HTTPX_JA4])
    assert (a["name"], a["confidence"], a["display"]) == ("Python httpx", "medium", "Python httpx")


def test_automation_traces_alone_name_the_generic_entry_not_a_framework():
    a = attribution.attribute(uas=[CHROME], automation={"cdp": True})
    assert (a["name"], a["confidence"]) == ("Browser remote control (CDP)", "medium")


def test_two_kinds_agreeing_raise_the_level():
    a = attribution.attribute(uas=["Mozilla/5.0 Playwright/1.50"], automation={"cdp": True})
    assert (a["name"], a["confidence"]) == ("Playwright", "high")
    assert {e["kind"] for e in a["evidence"] if e["supports"] == "Playwright"} == {"ua", "automation"}


def test_ua_and_tls_agreeing_is_high(ja4_catalog):
    a = attribution.attribute(uas=["python-httpx/0.28"], ja4s=[HTTPX_JA4])
    assert (a["name"], a["confidence"], a["conflicts"]) == ("Python httpx", "high", [])


def test_a_verified_signature_is_verified():
    a = attribution.attribute(uas=["curl/8.5"], signature={"name": "chatgpt.com", "verified": True})
    assert (a["name"], a["category"], a["confidence"]) == ("chatgpt.com", "ai_agent", "verified")


def test_an_unverified_signature_is_medium_and_says_so():
    a = attribution.attribute(signature={"name": "chatgpt.com", "verified": False})
    assert (a["name"], a["confidence"], a["display"]) == ("chatgpt.com", "medium", "chatgpt.com (unverified)")


def test_nothing_known_is_not_identified():
    assert attribution.attribute(uas=[CHROME]) is None
    assert attribution.attribute() is None
    assert attribution.attribute(automation={"headless_shape": True, "webdriver": "yes"}) is None


# ── conflicts ────────────────────────────────────────────────────────────

def test_a_browser_user_agent_over_a_library_fingerprint_is_a_conflict(ja4_catalog):
    a = attribution.attribute(uas=[CHROME], ja4s=[HTTPX_JA4])
    assert a["name"] == "Python httpx" and a["confidence"] == "medium"
    assert a["conflicts"] == ["User-Agent says Chrome; the TLS fingerprint matches Python httpx"]


def test_user_agent_and_fingerprint_naming_different_tools_is_a_conflict(ja4_catalog):
    a = attribution.attribute(uas=["curl/8.5"], ja4s=[HTTPX_JA4])
    assert a["name"] == "Python httpx"                     # medium beats the low UA claim
    assert "User-Agent names curl; the TLS fingerprint matches Python httpx" in a["conflicts"]


# ── catalog ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("content", ["not json", json.dumps({"tools": [{"name": "x", "category": "nope"}]}),
                                     json.dumps({"tools": "x"})])
def test_an_unusable_custom_catalog_falls_back(tmp_path, monkeypatch, caplog, content):
    path = tmp_path / "bad.json"
    path.write_text(content)
    monkeypatch.setenv(attribution.CATALOG_ENV, str(path))
    attribution.catalog.cache_clear()
    a = attribution.attribute(uas=["curl/8.5"])
    assert a["name"] == "curl"
    assert any("unusable" in r.message for r in caplog.records)


def test_a_missing_custom_catalog_falls_back(tmp_path, monkeypatch):
    monkeypatch.setenv(attribution.CATALOG_ENV, str(tmp_path / "missing.json"))
    attribution.catalog.cache_clear()
    assert attribution.attribute(uas=["sqlmap/1.8"])["category"] == "scanner"


def test_built_in_catalog_is_valid_and_carries_no_unmeasured_fingerprints():
    cat = json.loads(attribution.CATALOG_PATH.read_text())
    assert attribution._valid(cat)
    assert all(t["ja4"] == [] for t in cat["tools"]), "JA4 entries come only from a lab run (task 0)"
    assert len({t["name"] for t in cat["tools"]}) == len(cat["tools"])


def test_declared_agent_tokens_from_the_pack_are_ai_agents():
    tok = (scoring.pack().get("declared_ua") or [{}])[0]
    if not tok.get("token"):
        pytest.skip("pack has no declared_ua tokens")
    a = attribution.attribute(uas=[f"Mozilla/5.0 {tok['token']}1.0"])
    assert a["category"] == "ai_agent" and a["confidence"] == "low"


# ── scoring: a label only ────────────────────────────────────────────────

def _session(ua, automation=None):
    sess = scoring.new_session("a" * 24)
    scoring.add(sess, {"kind": "load", "page": "/login", "device": {"renderer": "x"},
                       "automation": automation or {},
                       "req": {"ts": T0, "ua": ua, "hints": {}, "net_hash": "n1"}})
    return sess


def test_attribution_never_changes_the_score_or_band(monkeypatch):
    sess = _session("Mozilla/5.0 Playwright/1.50", {"cdp": True, "webdriver": True})
    on = scoring.score(sess)
    monkeypatch.setenv("SHIELD_AGD_ATTRIBUTION", "off")
    off = scoring.score(sess)
    assert "attribution" not in off and on["attribution"]["name"] == "Playwright"
    assert {k: v for k, v in on.items() if k != "attribution"} == off


def test_a_session_signature_is_used(monkeypatch):
    sess = _session(CHROME)
    sess["sig_status"] = {"operator": "https://chatgpt.com", "verified": True, "reason": "", "name": "ChatGPT"}
    v = scoring.score(sess)
    assert v["attribution"]["confidence"] == "verified" and v["attribution"]["name"] == "ChatGPT"


def test_attribution_failure_never_stops_scoring(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(attribution, "for_session", boom)
    v = scoring.score(_session("curl/8.5"))
    assert "attribution" not in v and "band" in v


# ── raw clients ──────────────────────────────────────────────────────────

def _rec(ja4, ua="python-httpx/0.28"):
    return {"ts": int(T0 * 1000), "rt": "api", "st": 200, "p": "/api/x", "ua": ua, "ja4": ja4}


def test_a_client_keeps_at_most_three_distinct_fingerprints():
    cli = ts_.new_client("c")
    for j in ("j1", "j2", "j1", "j3", "j4"):
        ts_.add(cli, _rec(j), False)
    assert cli["ja4s"] == ["j1", "j2", "j3"]


def test_a_client_verdict_and_view_carry_attribution(ja4_catalog):
    cli = ts_.new_client("c")
    ts_.add(cli, _rec(HTTPX_JA4), False)
    cli["signals"] = ts_.signals(cli)
    cli["verdict"] = ts_.verdict(cli, cli["signals"])
    ts_._attribute(cli)
    v = ts_.view(cli)
    assert v["attribution"]["name"] == "Python httpx" and v["attribution"]["confidence"] == "high"
    assert v["ja4s"] == [HTTPX_JA4]


def test_client_view_leaves_attribution_out_when_off(monkeypatch):
    monkeypatch.setenv("SHIELD_AGD_ATTRIBUTION", "off")
    cli = ts_.new_client("c")
    ts_.add(cli, _rec("j1", ua="curl/8.5"), False)
    cli["verdict"] = ts_.verdict(cli, ts_.signals(cli))
    ts_._attribute(cli)
    assert "attribution" not in cli["verdict"] and "attribution" not in ts_.view(cli)


# ── read routes ──────────────────────────────────────────────────────────

def test_session_summary_carries_attribution_and_none_for_old_verdicts(monkeypatch):
    from api.routes_agent_detection import _summary
    sess = _session("curl/8.5")
    sess["verdict"] = scoring.score(sess)
    assert _summary(sess)["attribution"]["name"] == "curl"
    sess["verdict"].pop("attribution")                     # stored before task 1
    assert _summary(sess)["attribution"] is None
    monkeypatch.setenv("SHIELD_AGD_ATTRIBUTION", "off")
    assert "attribution" not in _summary(sess)
