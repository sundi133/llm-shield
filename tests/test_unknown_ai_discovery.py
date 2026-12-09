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
