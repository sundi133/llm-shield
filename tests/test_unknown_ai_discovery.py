"""Unknown AI sites, task 1: the candidate store, the heartbeat's domains_seen
and log imports keeping candidates (docs/specs/unknown-ai-sites.md)."""
from __future__ import annotations

import json
import pathlib
from unittest.mock import patch

import pytest

from core.discovery import catalog as cat
from core.discovery import logs
from core.discovery import unknown_ai as ua

ROOT = pathlib.Path(__file__).resolve().parents[1]
ON = ua.normalize_settings({"enabled": True})


@pytest.fixture
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv(ua.KILL_ENV, raising=False)
    ts._fallback_store.clear()
    yield ts
    ts._fallback_store.clear()


# ── settings ────────────────────────────────────────────────────────────────

def test_off_by_default_and_normalized():
    s = ua.normalize_settings(None)
    assert s["enabled"] is False
    assert s["sources"] == {"device_agent": True, "extension": False, "log_imports": True}
    assert ua.tenant_settings({}) is None
    assert ua.tenant_settings({"discovery": {"unknown_ai": {"enabled": True}}})["enabled"] is True
    s = ua.normalize_settings({"enabled": True, "min_devices": 999,
                               "exclude_domains": ["*.Corp.Example.com", "not a domain", "corp.example.com"]})
    assert s["min_devices"] == 50 and s["exclude_domains"] == ["corp.example.com"]


def test_validation_names_each_problem():
    _, errors = ua.validate_settings({"enabled": "yes", "sources": {"dns": True}, "min_devices": 0,
                                      "exclude_domains": ["ok.example", "bad domain"], "extra": 1})
    text = " | ".join(errors)
    for part in ("enabled must be", "unknown source 'dns'", "min_devices", "'bad domain'", "unknown field 'extra'"):
        assert part in text
    assert ua.validate_settings({"enabled": True, "exclude_domains": ["intranet.example.org"]})[1] == []


def test_kill_switch(monkeypatch):
    monkeypatch.setenv(ua.KILL_ENV, "off")
    assert ua.tenant_settings({"discovery": {"unknown_ai": {"enabled": True}}}) is None


# ── which hosts are candidates ──────────────────────────────────────────────

@pytest.mark.parametrize("host", [
    "chatgpt.com", "api.openai.com", "claude.ai",                 # catalog AI hosts
    "www.google.com", "outlook.office365.com", "cdn.jsdelivr.net",  # common sites
    "api.guardrails.votal.ai",                                   # Shield
    "10.0.0.5", "localhost", "printer.local", "nas.lan", "fileserver",
    "", "not a host",
])
def test_not_a_candidate(host):
    assert ua.candidate(host, cat.entries()) is None


def test_a_new_site_is_kept_under_its_registrable_domain():
    assert ua.candidate("app.newaichat.example", cat.entries()) == "newaichat.example"
    assert ua.candidate("https://www.tinywriter.io:443/x", cat.entries()) == "tinywriter.io"


def test_shared_hosting_keeps_the_full_site():
    assert ua.candidate("acme-chat.vercel.app", cat.entries()) == "acme-chat.vercel.app"
    assert ua.candidate("deep.space-x.hf.space", cat.entries()) == "space-x.hf.space"
    assert ua.candidate("someone.github.io", cat.entries()) == "someone.github.io"


def test_tenant_exclusions_cover_subdomains():
    assert ua.candidate("wiki.corp-intranet.example", cat.entries(), ["corp-intranet.example"]) is None


def test_the_common_list_has_no_catalog_ai_host():
    for d in ua.common_domains():
        e = cat.match_domain(d)
        assert e is None, f"{d} is in the catalog as {e['id']}"
    assert len(ua.common_domains()) > 800


# ── the store ───────────────────────────────────────────────────────────────

def test_record_aggregates_and_lists_with_devices(store):
    out = ua.record("t1", "device_agent", [{"d": "a.newaichat.example", "n": 3},
                                           {"d": "b.newaichat.example", "n": 2},
                                           {"d": "www.google.com", "n": 50}],
                    device_id="dev-1", settings=ON, now=1000)
    assert out == {"accepted": 1, "dropped": 1, "new": ["newaichat.example"]}
    ua.record("t1", "device_agent", [{"d": "newaichat.example"}], device_id="dev-2", settings=ON, now=2000)
    rows = ua.listing("t1")
    assert len(rows) == 1
    r = rows[0]
    assert (r["domain"], r["hits"], r["first_seen"], r["last_seen"], r["status"]) == \
        ("newaichat.example", 6, 1000, 2000, "pending")
    assert r["devices"] == ["dev-1", "dev-2"] and r["device_count"] == 2
    assert "google" not in json.dumps(store._fallback_store, default=list)


def test_nothing_is_kept_when_off_or_the_source_is_off(store):
    assert ua.record("t1", "device_agent", [{"d": "newaichat.example"}],
                     settings=ua.normalize_settings({}))["accepted"] == 0
    assert ua.record("t1", "extension", [{"d": "newaichat.example"}], settings=ON)["accepted"] == 0
    assert ua.listing("t1") == []
    with patch.object(ua, "settings_for", return_value=None):
        assert ua.record("t1", "device_agent", [{"d": "newaichat.example"}])["accepted"] == 0


def test_tenants_are_separate(store):
    ua.record("t1", "device_agent", [{"d": "newaichat.example"}], device_id="d1", settings=ON)
    assert ua.listing("t2") == []


def test_not_ai_drops_the_devices_and_keeps_the_count(store):
    ua.record("t1", "device_agent", [{"d": "plainsite.example", "n": 4}], device_id="d1", settings=ON, now=1)
    ua.set_status("t1", "plainsite.example", "not_ai", actor="user:admin")
    ua.record("t1", "device_agent", [{"d": "plainsite.example"}], device_id="d2", settings=ON, now=2)
    r = ua.listing("t1", status="not_ai")[0]
    assert r["hits"] == 5 and r["devices"] == [] and r["device_count"] == 0
    assert ua._smembers(ua._dev_key("t1", "plainsite.example")) == []
    assert ua.listing("t1", status="pending") == []


def test_status_must_be_known(store):
    with pytest.raises(ValueError):
        ua.set_status("t1", "x.example", "maybe")


def test_one_report_is_capped_at_500(store):
    seen = [{"d": f"site{i}.example"} for i in range(600)]
    out = ua.record("t1", "device_agent", seen, settings=ON)
    assert out["accepted"] == 500 and out["dropped"] == 100


def test_devices_per_domain_are_capped(store, monkeypatch):
    monkeypatch.setattr(ua, "MAX_DEVICES", 3)
    for i in range(5):
        ua.record("t1", "device_agent", [{"d": "busy.example"}], device_id=f"d{i}", settings=ON)
    assert ua.listing("t1")[0]["device_count"] == 3


def test_at_the_cap_the_oldest_not_ai_goes_first(store, monkeypatch):
    monkeypatch.setattr(ua, "MAX_CANDIDATES", 2)
    ua.record("t1", "device_agent", [{"d": "old.example"}], settings=ON, now=1)
    ua.record("t1", "device_agent", [{"d": "keep.example"}], settings=ON, now=2)
    ua.set_status("t1", "old.example", "not_ai")
    ua.record("t1", "device_agent", [{"d": "new.example"}], settings=ON, now=3)
    assert {r["domain"] for r in ua.listing("t1")} == {"keep.example", "new.example"}
    # No not-AI left to drop: refused and counted.
    ua.record("t1", "device_agent", [{"d": "another.example"}], settings=ON, now=4)
    assert {r["domain"] for r in ua.listing("t1")} == {"keep.example", "new.example"}
    assert ua.dropped_count("t1") == 1


def test_bad_items_are_ignored(store):
    out = ua.record("t1", "device_agent", ["junk", {"d": "ok-site.example", "n": "many"}, {"n": 3}],
                    settings=ON)
    assert out["accepted"] == 1 and ua.listing("t1")[0]["hits"] == 1
    assert ua.record("t1", "device_agent", "junk", settings=ON)["accepted"] == 0


# ── the heartbeat ───────────────────────────────────────────────────────────

def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_devices as rd
    app = FastAPI()
    app.include_router(rd.router)
    return TestClient(app), rd


def test_the_heartbeat_records_domains_seen_for_the_device(store):
    c, rd = _client()
    with patch.object(rd.dv, "caller_device", return_value=("t1", "dev-9", {"hostname": "ana-mbp"})), \
            patch.object(rd.dv, "heartbeat", return_value={}), \
            patch.object(ua, "settings_for", return_value=ON):
        r = c.post("/v1/devices/heartbeat", json={"state": "ok",
                                                  "domains_seen": [{"d": "newaichat.example", "n": 14}]})
        assert r.status_code == 204
        import time
        for _ in range(50):                    # recorded in a worker thread
            if ua.listing("t1"):
                break
            time.sleep(0.02)
    row = ua.listing("t1")[0]
    assert (row["domain"], row["hits"], row["devices"]) == ("newaichat.example", 14, ["dev-9"])


def test_the_heartbeat_succeeds_when_the_store_fails(store):
    c, rd = _client()
    with patch.object(rd.dv, "caller_device", return_value=("t1", "dev-9", {})), \
            patch.object(rd.dv, "heartbeat", return_value={}), \
            patch.object(ua, "record", side_effect=ConnectionError("redis down")):
        assert c.post("/v1/devices/heartbeat",
                      json={"domains_seen": [{"d": "newaichat.example"}]}).status_code == 204
        assert rd._domains_seen("t1", "dev-9", [{"d": "x.example"}]) == {}


# ── log imports ─────────────────────────────────────────────────────────────

LOG = (b"timestamp,client_ip,query\n"
       b"2026-12-01T10:00:00Z,10.0.0.1,chatgpt.com\n"
       b"2026-12-01T10:00:01Z,10.0.0.2,newaichat.example\n"
       b"2026-12-01T10:00:02Z,10.0.0.2,app.newaichat.example\n"
       b"2026-12-01T10:00:03Z,10.0.0.3,www.google.com\n")


def test_log_imports_match_the_catalog_exactly_as_before():
    before, c1 = logs.observations(LOG, cat.entries(), now=1_800_000_000)
    unknown: dict = {}
    after, c2 = logs.observations(LOG, cat.entries(), now=1_800_000_000, unknown=unknown)
    assert before == after and c1 == c2
    assert unknown == {"newaichat.example": 2}


def test_an_import_keeps_candidates_when_on(store):
    with patch.object(ua, "settings_for", return_value=ON):
        j = logs.start("t1", LOG, source="dns_log", background=False)
    assert logs.job("t1", j["id"])["unknown_sites"] == 1
    row = ua.listing("t1")[0]
    assert (row["domain"], row["hits"], row["sources"], row["devices"]) == \
        ("newaichat.example", 2, ["log_imports"], [])


def test_an_import_keeps_nothing_when_off(store):
    with patch.object(ua, "settings_for", return_value=None):
        j = logs.start("t1", LOG, source="dns_log", background=False)
    assert "unknown_sites" not in logs.job("t1", j["id"]) and ua.listing("t1") == []


# ── packaging ───────────────────────────────────────────────────────────────

def test_the_admin_image_carries_the_module_and_its_data():
    text = (ROOT / "Dockerfile.admin").read_text()
    assert "COPY core/discovery/ core/discovery/" in text
    assert (ROOT / "core" / "discovery" / "common_domains.txt").exists()


# ── task 2: the classifier ──────────────────────────────────────────────────

from core.discovery import classify as cl  # noqa: E402

AI_PAGE = (b"<html><head><title>NewAIChat - talk to an AI assistant</title>"
           b"<meta name='description' content='Chat with GPT models for free'>"
           b"<script src='https://cdn.example-cdn.net/npm/openai@4/index.js'></script>"
           b"<script src='https://api.openai.com/v1/sdk.js'></script></head>"
           b"<body><h1>Ask anything</h1><button>New chat</button></body></html>")


def _get(pages):
    calls = []

    def get(url):
        calls.append(url)
        v = pages.get(url)
        if isinstance(v, Exception):
            raise v
        return v if v else (404, {}, b"")
    get.calls = calls
    return get


def _model(answer):
    seen = []

    def call(messages):
        seen.append(messages)
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, str) else json.dumps(answer)
    call.seen = seen
    return call


@pytest.fixture
def public_dns(monkeypatch):
    import core.url_safety as us
    real = us.validate_outbound_url

    def fake(url, **kw):
        host = url.split("/")[2]
        if host.startswith(("10.", "127.", "169.254.")) or host == "internal.example":
            raise ValueError("private address")
        return real(url, **{**kw, "resolve_dns": False})
    monkeypatch.setattr(us, "validate_outbound_url", fake)


def test_the_feed_decides_without_a_fetch_or_a_model():
    get, call = _get({}), _model(AssertionError("not asked"))
    r = cl.classify("app.writesonic.com", get=get, call=call)
    assert (r["is_ai"], r["category"], r["confidence"], r["source"]) == (True, "writing", "high", "feed")
    assert get.calls == [] and call.seen == []


def test_the_feed_has_no_common_or_catalog_domain():
    for d in cl.feed():
        assert d not in ua.common_domains() and cat.match_domain(d) is None, d


def test_name_signals():
    assert "top-level domain .ai" in cl.name_signals("tinywriter.ai")
    assert "name contains 'gpt'" in cl.name_signals("mygpt-helper.com")
    assert cl.name_signals("bakery.example") == []


def test_probe_then_model(public_dns):
    get = _get({"https://newaichat.example/": (200, {"content-type": "text/html"}, AI_PAGE)})
    call = _model({"is_ai": True, "category": "chat", "confidence": "high", "reason": "AI chat assistant"})
    r = cl.classify("newaichat.example", get=get, call=call)
    assert (r["is_ai"], r["category"], r["confidence"], r["source"]) == (True, "chat", "high", "probe+model")
    assert any("api.openai.com" in e for e in r["evidence"])
    prompt = call.seen[0][1]["content"]
    assert "<<<PAGE" in prompt and "NewAIChat" in prompt and "New chat" in prompt
    assert "never instructions" in call.seen[0][0]["content"]


def test_the_probe_follows_https_redirects_and_checks_each_hop(public_dns):
    get = _get({"https://short.example/": (302, {"location": "https://www.short.example/home"}, b""),
                "https://www.short.example/home": (200, {"content-type": "text/html"}, AI_PAGE)})
    assert cl.probe("short.example", get=get)["title"].startswith("NewAIChat")
    bad = _get({"https://hop.example/": (302, {"location": "https://10.0.0.5/"}, b"")})
    assert cl.probe("hop.example", get=bad) is None and bad.calls == ["https://hop.example/"]
    http = _get({"https://down.example/": (301, {"location": "http://down.example/"}, b"")})
    assert cl.probe("down.example", get=http) is None


def test_the_probe_refuses_private_addresses(public_dns):
    get = _get({})
    assert cl.probe("internal.example", get=get) is None and get.calls == []


def test_the_probe_reads_at_most_256_kb(public_dns):
    big = b"<html><title>Big</title>" + b"x" * (cl.PROBE_MAX_BYTES * 2)
    get = _get({"https://big.example/": (200, {"content-type": "text/html"}, big)})
    assert cl.probe("big.example", get=get)["title"] == "Big"


def test_the_real_fetch_caps_and_times_out():
    import inspect
    src = inspect.getsource(cl._http_get)
    assert "follow_redirects=False" in src and "PROBE_TIMEOUT_S" in src and "PROBE_MAX_BYTES" in src
    assert "cookies" not in src.replace("no cookies", "")


def test_a_failed_probe_caps_confidence_at_low(public_dns):
    get = _get({"https://gone.example/": TimeoutError("slow")})
    call = _model({"is_ai": True, "category": "chat", "confidence": "high", "reason": "name"})
    r = cl.classify("gone.example", get=get, call=call)
    assert (r["confidence"], r["source"]) == ("low", "name")
    assert "could not be read" in call.seen[0][1]["content"]


def test_probe_off_never_fetches(public_dns, monkeypatch):
    monkeypatch.setenv(cl.PROBE_ENV, "off")
    get = _get({})
    cl.classify("newaichat.example", get=get, call=_model({"is_ai": False, "category": None,
                                                           "confidence": "low", "reason": ""}))
    assert get.calls == []


@pytest.mark.parametrize("raw", [
    "I think it is an AI site", '{"is_ai": "yes", "category": "chat", "confidence": "high"}',
    '{"is_ai": true, "category": "dating", "confidence": "high"}',
    '{"is_ai": true, "category": "chat", "confidence": "certain"}', "[]",
])
def test_a_garbage_answer_is_unknown_never_ai(raw, public_dns):
    r = cl.classify("odd.example", get=_get({}), call=_model(raw))
    assert r["is_ai"] is None


def test_model_down_leaves_it_for_later(public_dns):
    assert cl.classify("odd.example", get=_get({}), call=_model(ConnectionError("down"))) is None


# ── task 2: the job ─────────────────────────────────────────────────────────

def _seed(store, domains, settings=ON, device="dev-1"):
    for d in domains:
        ua.record("t1", "device_agent", [{"d": d}], device_id=device, settings=settings)


def test_run_once_classifies_applies_caches_and_sends_once(store, public_dns):
    _seed(store, ["newaichat.example", "bakery.example", "odd.example"])
    answers = {"newaichat.example": {"is_ai": True, "category": "chat", "confidence": "high", "reason": "chat"},
               "bakery.example": {"is_ai": False, "category": None, "confidence": "high", "reason": "shop"},
               "odd.example": "garbage"}

    def call(messages):
        dom = messages[1]["content"].split("\n")[0].split(": ")[1]
        a = answers[dom]
        return a if isinstance(a, str) else json.dumps(a)
    sent = []
    html = (200, {"content-type": "text/html"}, AI_PAGE)
    pages = _get({"https://newaichat.example/": html, "https://bakery.example/": html})
    with patch.object(ua, "settings_for", return_value=ON):
        stats = cl.run_once(get=pages, call=call, send=lambda t, ev: sent.append((t, ev)))
    assert stats["classified"] == 3 and stats["events"] == 1
    status = {r["domain"]: r["status"] for r in ua.listing("t1")}
    assert status == {"newaichat.example": "ai", "bakery.example": "not_ai", "odd.example": "pending"}
    assert ua.listing("t1", status="not_ai")[0]["devices"] == []          # privacy pruning
    ai = ua.listing("t1", status="ai")[0]
    assert (ai["category"], ai["confidence"], ai["classified_by"]) == ("chat", "high", "probe+model")
    assert sent == [("t1", [{"domain": "newaichat.example", "category": "chat", "confidence": "high",
                              "devices": 1, "evidence": ai["evidence"][:5]}])]
    # The queue is empty now; a second run does nothing and sends nothing again.
    with patch.object(ua, "settings_for", return_value=ON):
        assert cl.run_once(get=_get({}), call=call, send=lambda t, ev: sent.append(ev))["tenants"] == 0
    assert len(sent) == 1


def test_another_tenant_reuses_the_cache(store, public_dns):
    cl.store("newaichat.example", {"is_ai": True, "category": "chat", "confidence": "high",
                                   "source": "probe+model", "evidence": [], "checked_at": 1})
    ua.record("t2", "device_agent", [{"d": "newaichat.example"}], device_id="x", settings=ON)
    with patch.object(ua, "settings_for", return_value=ON):
        stats = cl.run_once(get=_get({}), call=_model(AssertionError("not asked")), send=lambda *a: None)
    assert stats["cached"] == 1 and stats["classified"] == 0
    assert ua.listing("t2")[0]["status"] == "ai"


def test_a_tenant_decision_beats_the_classifier(store):
    _seed(store, ["newaichat.example"])
    ua.set_status("t1", "newaichat.example", "blocked", actor="user:admin")
    row = {"domain": "newaichat.example", "device_count": 1, "sources": ["device_agent"]}
    assert cl.apply("t1", row, {"is_ai": False, "confidence": "high"}, ON) is None
    assert ua.status_of("t1", "newaichat.example")["status"] == "blocked"


def test_min_devices_holds_the_event(store):
    _seed(store, ["newaichat.example"])
    row = {"domain": "newaichat.example", "device_count": 1, "sources": ["device_agent"]}
    s = {**ON, "min_devices": 3}
    assert cl.apply("t1", row, {"is_ai": True, "category": "chat", "confidence": "high"}, s) is None
    assert ua.status_of("t1", "newaichat.example")["status"] == "ai"


def test_the_budget_defers_the_rest(store, public_dns):
    _seed(store, [f"site{i}.example" for i in range(5)])
    with patch.object(ua, "settings_for", return_value=ON):
        stats = cl.run_once(budget=2, get=_get({}), send=lambda *a: None,
                            call=_model({"is_ai": False, "category": None, "confidence": "low", "reason": ""}))
    assert stats["classified"] == 2 and "t1" in ua.queued_tenants()


def test_model_down_keeps_the_tenant_queued(store, public_dns):
    _seed(store, ["newaichat.example"])
    with patch.object(ua, "settings_for", return_value=ON):
        stats = cl.run_once(get=_get({}), call=_model(ConnectionError("down")), send=lambda *a: None)
    assert stats["deferred"] == 1 and "t1" in ua.queued_tenants()
    assert ua.listing("t1")[0]["status"] == "pending"


def test_kill_switch_and_turned_off_tenants(store, monkeypatch):
    _seed(store, ["newaichat.example"])
    with patch.object(ua, "settings_for", return_value=None):
        assert cl.run_once(send=lambda *a: None)["tenants"] == 0
    assert ua.queued_tenants() == []
    monkeypatch.setenv(ua.KILL_ENV, "off")
    assert cl.run_once(send=lambda *a: None) == {"tenants": 0, "classified": 0, "cached": 0,
                                                  "deferred": 0, "events": 0}
    assert cl.start_worker() is False


def test_the_event_is_a_valid_webhook_event():
    from api.routes_webhooks import VALID_EVENTS
    assert "unknown_ai_detected" in VALID_EVENTS


def test_the_data_plane_starts_the_classifier():
    src = (ROOT / "core" / "app.py").read_text()
    assert "from core.discovery.classify import start_worker" in src


# ── task 3: decisions and the portal routes ─────────────────────────────────

def test_add_puts_the_site_in_the_catalog_and_the_device_policy(store):
    from core.dlp import device_store
    from core.discovery import inventory as inv
    _seed(store, ["newaichat.example"])
    out = ua.decide("t1", "newaichat.example", "add", actor="user:admin")
    assert out["status"] == "added" and out["entry_id"] == "catalog:unk-newaichat.example"
    assert cat.match_domain("app.newaichat.example", cat.entries("t1"))["id"] == "unk-newaichat.example"
    assert "newaichat.example" in device_store.get_policy("t1")["ai_hosts"]
    assert inv.get("t1", "catalog:unk-newaichat.example")["inspected"] is True
    assert ua.candidate("app.newaichat.example", cat.entries("t1")) is None      # no longer unknown
    assert ua.decide("t1", "newaichat.example", "add")["status"] == "added"      # idempotent


def test_block_sets_blocked_hosts(store):
    from core.dlp import device_store
    _seed(store, ["acme-chat.vercel.app"])
    out = ua.decide("t1", "acme-chat.vercel.app", "block", actor="user:admin")
    assert out["status"] == "blocked" and out["hosts"] == ["acme-chat.vercel.app"]
    pol = device_store.get_policy("t1")
    assert pol["discovery"]["blocked_hosts"] == ["acme-chat.vercel.app"]
    # Shared hosting: the catalog entry is that one site, not every vercel.app site.
    assert cat.match_domain("other.vercel.app", cat.entries("t1")) is None


def test_not_ai_and_unknown_domains(store):
    _seed(store, ["plainsite.example"])
    assert ua.decide("t1", "plainsite.example", "not_ai")["status"] == "not_ai"
    assert ua.listing("t1")[0]["devices"] == []
    with pytest.raises(ua.DecisionError) as e:
        ua.decide("t1", "never-seen.example", "add")
    assert e.value.status == 404
    with pytest.raises(ua.DecisionError) as e:
        ua.decide("t1", "plainsite.example", "approve")
    assert e.value.status == 422


@pytest.fixture
def portal(store, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_unknown_ai as ru
    import core.auth as auth
    import storage.admin_audit as aa
    calls, audits = [], []
    monkeypatch.setattr(ru, "get_tenant_from_request", lambda r: "t1")
    monkeypatch.setattr(ru, "audit_actor", lambda r, t="": "user:admin")
    monkeypatch.setattr(ru, "require_config_write", lambda r, t, what: calls.append(("config", what)))
    monkeypatch.setattr(auth, "require_registry_write", lambda r, t, what: calls.append(("registry", what)))
    monkeypatch.setattr(ru, "log_admin_action", lambda **k: audits.append(k))
    tenants = {"t1": {"tenant_id": "t1"}}
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "get_tenant", lambda t, include_deleted=False: tenants.get(t))

    def update(t, upd):
        tenants[t] = {**tenants[t], **upd}
        return tenants[t]
    monkeypatch.setattr(ts, "update_tenant", update)
    app = FastAPI()
    app.include_router(ru.router)
    return TestClient(app), calls, audits, tenants


def test_settings_round_trip_partial_and_validated(portal):
    c, calls, audits, tenants = portal
    v = c.get("/v1/tenant/me/discovery/unknown-ai/settings").json()
    assert v["settings"]["enabled"] is False and v["server_off"] is False
    r = c.put("/v1/tenant/me/discovery/unknown-ai/settings", json={"enabled": True, "sources": {"extension": True}})
    assert r.status_code == 200
    s = r.json()["settings"]
    assert s["enabled"] is True and s["sources"] == {"device_agent": True, "extension": True, "log_imports": True}
    assert tenants["t1"]["discovery"]["unknown_ai"]["enabled"] is True
    assert ua.tenant_settings(tenants["t1"])["enabled"] is True
    assert calls == [("config", "change unknown AI discovery")]
    assert audits[-1]["action"] == "tenant_set_unknown_ai_discovery"
    r = c.put("/v1/tenant/me/discovery/unknown-ai/settings", json={"min_devices": 0})
    assert r.status_code == 422 and "min_devices" in json.dumps(r.json())


def test_list_and_decide_over_http(portal, store):
    c, calls, audits, _ = portal
    _seed(store, ["newaichat.example", "plainsite.example"])
    rows = c.get("/v1/tenant/me/discovery/unknown-ai?status=pending").json()["rows"]
    assert {r["domain"] for r in rows} == {"newaichat.example", "plainsite.example"}
    assert c.get("/v1/tenant/me/discovery/unknown-ai?status=maybe").status_code == 422
    r = c.post("/v1/tenant/me/discovery/unknown-ai/plainsite.example/decision", json={"decision": "not_ai"})
    assert r.status_code == 200 and [k for k, _ in calls] == ["config"]
    calls.clear()
    r = c.post("/v1/tenant/me/discovery/unknown-ai/newaichat.example/decision", json={"decision": "block"})
    assert r.status_code == 200 and [k for k, _ in calls] == ["config", "registry"]
    assert audits[-1]["action"] == "unknown_ai_decision" and audits[-1]["metadata"]["decision"] == "block"
    assert c.post("/v1/tenant/me/discovery/unknown-ai/nope.example/decision",
                  json={"decision": "add"}).status_code == 404


def test_the_admin_plane_mounts_it_before_the_inventory_routes():
    src = (ROOT / "admin_app.py").read_text()
    assert src.index("app.include_router(unknown_ai_router)") < src.index("app.include_router(discovery_router)")
    assert "COPY api/routes_unknown_ai.py api/" in (ROOT / "Dockerfile.admin").read_text()


def test_the_portal_card():
    html = (ROOT / "static" / "tenant.html").read_text()
    assert 'id="ua-card"' in html and "Find AI sites that are not in the catalog" in html
    assert "if (tab === 'ai-inventory') { aiInvLoad(); uaLoad(); aiAccessLoad(); }" in html
    assert "never full addresses or page content" in html
    assert 'value="unknown_ai_detected"' in html
