"""Agent detection's own Redis, task 3 (docs/specs/agd-separate-redis.md 4.3, 7, D4, D5).

Pins:
- with the AGD store down, AGD and KYA portal reads answer 503
  `agent_detection_store_unavailable` (not 500); config routes still answer;
  the edge feed answers 503 and never a 200 with an empty list;
- GET /v1/admin/storage/agd-redis is operator-only, names no host or token,
  and answers even with the store down;
- services that disagree are visible: a split process marks the shared
  Redis; a shared-mode process sees it (warning, `mismatch: true`);
- SHIELD_AGD_SUMMARY_MAXLEN bounds the summary stream (default unchanged);
- the portal pane shows the plain message in place of the table.
"""
from __future__ import annotations

import json
import logging
import pathlib

import fakeredis
import pytest
import redis
from starlette.testclient import TestClient

from core.agent_detection import decoys, hot_store, indicators as ind, notify, sitekeys, stream, summaries
from core.agent_detection import tagless, traps, worker
from storage import tenant_store as ts

ACME = "acme"
ROOT = "root-key-for-tests-aaaaaaaa"
ADMIN = "sk-acme-admin-key-aaaaaaaaaaaa"
SHOP = "https://shop.acme.test"
MODS = (decoys, sitekeys, summaries, tagless, traps, stream, ind, worker, notify)


class _Down:
    def __getattr__(self, name):
        def fail(*a, **k):
            raise redis.exceptions.ConnectionError("agd store down")
        return fail


@pytest.fixture
def portal(monkeypatch):
    for k in ("SHIELD_AGENT_DETECTION", "SHIELD_AGD_REDIS_URL", "SHIELD_AGD_UPSTASH_REDIS_REST_URL",
              "SHIELD_AGD_UPSTASH_REDIS_REST_TOKEN", "SHIELD_AGD_REDIS", "SHIELD_AGD_SUMMARY_MAXLEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_ADMIN_KEY", ROOT)
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "salt-for-tests")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "trap-for-tests")
    main = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(ts, "_get_redis", lambda: main)
    monkeypatch.setattr(ts, "_cache", {})
    hot_store._reset_for_tests()
    for m in MODS:
        m._reset_memory_for_tests()
    ts.create_tenant(ACME, {"name": ACME, "plan": "pro"})
    ts.add_api_key(ACME, ADMIN, scope=ts.SCOPE_ADMIN)
    sitekeys.create(ACME, origins=[SHOP])
    import config.schema as cs
    from config.schema import AuthConfig, PipelineConfig, RBACConfig, ShieldConfig
    monkeypatch.setattr(cs, "config", ShieldConfig(
        rbac=RBACConfig(), pipeline=PipelineConfig(),
        auth=AuthConfig(enabled=True, api_keys=["sk-some-global-key"]), telemetry={}, llm_backend={}))
    import admin_app
    yield monkeypatch, main, TestClient(admin_app.app, base_url="https://testserver", raise_server_exceptions=False)
    hot_store._reset_for_tests()
    for m in MODS:
        m._reset_memory_for_tests()


def _store_down(mp):
    mp.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    mp.setattr(hot_store, "_build", lambda: _Down())
    hot_store._reset_for_tests()


HOT_READS = ("/v1/agent-detection/detections", f"/v1/agent-detection/sessions/{'0' * 24}",
             "/v1/agent-detection/fleets", "/v1/agent-detection/stats", "/v1/agent-detection/indicators/preview",
             "/v1/kya/agents")
CONFIG_READS = ("/v1/agent-detection/sitekeys", "/v1/agent-detection/tagless", "/v1/agent-detection/decoys",
                "/v1/agent-detection/enforcement", "/v1/agent-detection/enforcement/log",
                "/v1/agent-detection/feed-tokens", "/v1/agent-detection/notifications")


# ── test 7: 503, never a crash ───────────────────────────────────────────


def test_hot_reads_answer_503_with_a_fixed_detail_when_the_agd_store_is_down(portal):
    mp, _, admin = portal
    _store_down(mp)
    for path in HOT_READS:
        r = admin.get(path, headers={"X-API-Key": ADMIN})
        assert r.status_code == 503, (path, r.status_code, r.text[:200])
        assert r.json() == {"detail": "agent_detection_store_unavailable"}, path


def test_config_reads_still_answer_with_the_agd_store_down(portal):
    mp, _, admin = portal
    _store_down(mp)
    for path in CONFIG_READS:
        assert admin.get(path, headers={"X-API-Key": ADMIN}).status_code == 200, path


def test_the_feed_answers_503_never_an_empty_200(portal):
    mp, _, admin = portal
    _rec, token = ind.mint_token(ACME, "edge")                            # config: works before and after
    assert admin.get("/v1/agent-detection/indicators", headers={"X-Shield-Feed-Token": token}).status_code == 200
    _store_down(mp)
    r = admin.get("/v1/agent-detection/indicators", headers={"X-Shield-Feed-Token": token})
    assert r.status_code == 503 and r.json()["detail"] == "agent_detection_store_unavailable"
    assert r.headers.get("cache-control") == "no-store"


def test_shared_mode_is_unchanged(portal):
    _, _, admin = portal
    for path in HOT_READS + CONFIG_READS:
        want = 404 if "/sessions/" in path else 200                      # no such session yet
        assert admin.get(path, headers={"X-API-Key": ADMIN}).status_code == want, path


def test_the_notifications_page_keeps_its_settings_with_the_agd_store_down(portal):
    mp, _, admin = portal
    _store_down(mp)
    body = admin.get("/v1/agent-detection/notifications", headers={"X-API-Key": ADMIN}).json()
    assert "settings" in body and body["live"] is False and body["queued"] is None and body["status"] == {}


# ── D5: the status route ─────────────────────────────────────────────────


def test_the_status_route_is_operator_only(portal):
    _, _, admin = portal
    assert admin.get("/v1/admin/storage/agd-redis", headers={"X-API-Key": ADMIN}).status_code in (401, 403)
    assert admin.get("/v1/admin/storage/agd-redis").status_code in (401, 403)
    r = admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT})
    assert r.status_code == 200
    assert r.json()["mode"] == "shared" and r.json()["mismatch"] is False and r.json()["summary_maxlen"] == 500_000


def test_the_status_route_answers_with_the_store_down_and_names_nothing(portal):
    mp, _, admin = portal
    mp.setenv("SHIELD_AGD_REDIS_URL", "rediss://user:s3cret@agd.internal:6379/0")
    mp.setattr(hot_store, "_build", lambda: _Down())
    hot_store._reset_for_tests()
    r = admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "split" and body["status"] == "unavailable" and body["breaker_open"] is True
    assert "s3cret" not in r.text and "agd.internal" not in r.text


def test_the_status_route_reports_memory_on_redis_py(portal):
    mp, _, admin = portal

    class _Mem(fakeredis.FakeRedis):
        def info(self, section=None, *a, **k):
            return {"used_memory": 850, "maxmemory": 1000, "maxmemory_policy": "noeviction"}

    mp.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    mp.setattr(hot_store, "_build", lambda: _Mem(decode_responses=True))
    hot_store._reset_for_tests()
    body = admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()
    assert body["used_ratio"] == 0.85 and body["status"] == "warn" and body["maxmemory_policy"] == "noeviction"


def test_a_misconfigured_store_shows_as_misconfigured(portal):
    mp, _, admin = portal
    mp.setenv("SHIELD_AGD_UPSTASH_REDIS_REST_URL", "https://agd.upstash.io")               # half a pair
    body = admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()
    assert body["status"] == "misconfigured" and body["error"]


# ── section 7: services that disagree ────────────────────────────────────


def test_a_split_process_marks_the_shared_redis_and_a_shared_one_notices(portal, caplog):
    mp, main, admin = portal
    agd = fakeredis.FakeRedis(decode_responses=True)
    mp.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    mp.setattr(hot_store, "_build", lambda: agd)
    hot_store._reset_for_tests()
    hot_store.hot()                                                       # split: writes the marker
    marker = json.loads(main.get("agd:hot_store"))
    assert marker["id"] == agd.get("agd:store_id") and 0 < main.ttl("agd:hot_store") <= hot_store.MARKER_TTL_S
    assert admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()["mismatch"] is False

    mp.delenv("SHIELD_AGD_REDIS_URL")                                     # this process now runs shared
    hot_store._reset_for_tests()
    with caplog.at_level(logging.WARNING, logger="shield.agent_detection.hot_store"):
        hot_store.hot()
        hot_store.hot()                                                   # one check per 10 minutes
    assert len([r for r in caplog.records if "another service" in r.getMessage()]) == 1
    assert admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()["mismatch"] is True


def test_two_split_processes_on_different_stores_disagree(portal):
    mp, main, admin = portal
    main.set("agd:hot_store", json.dumps({"id": "someone-else"}), ex=600)
    mp.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    agd = fakeredis.FakeRedis(decode_responses=True)
    agd.set("agd:store_id", "mine")
    mp.setattr(hot_store, "_build", lambda: agd)
    hot_store._reset_for_tests()
    mp.setattr(hot_store, "_refresh_marker", lambda c: setattr(hot_store, "_store_id", "mine"))
    assert admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()["mismatch"] is True


def test_the_marker_never_fails_a_request(portal):
    mp, main, _ = portal
    mp.setenv("SHIELD_AGD_REDIS_URL", "redis://agd.internal:6379/0")
    agd = fakeredis.FakeRedis(decode_responses=True)
    mp.setattr(hot_store, "_build", lambda: agd)
    mp.setattr(ts, "_get_redis", lambda: _Down())                         # the shared Redis is down
    hot_store._reset_for_tests()
    assert hot_store.hot() is not None


# ── D4: the summary stream cap ───────────────────────────────────────────


@pytest.mark.parametrize("val,want", [(None, 500_000), ("20000", 20_000), ("5", 1_000), ("99999999", 5_000_000),
                                      ("lots", 500_000)])
def test_the_summary_cap(monkeypatch, val, want):
    if val is None:
        monkeypatch.delenv("SHIELD_AGD_SUMMARY_MAXLEN", raising=False)
    else:
        monkeypatch.setenv("SHIELD_AGD_SUMMARY_MAXLEN", val)
    assert summaries.maxlen() == want


def test_the_summary_cap_reaches_the_xadd(monkeypatch):
    monkeypatch.setenv("SHIELD_AGD_SUMMARY_MAXLEN", "2000")
    seen = {}

    class _R:
        def xadd(self, k, data, maxlen=None, approximate=None):
            seen["maxlen"] = maxlen
            return "1-0"

        def xtrim(self, *a, **k):
            return 0

    summaries.append(ACME, "shs_pk_" + "a" * 24, [], 0, r=_R())
    assert seen["maxlen"] == 2000


# ── the pane in a browser ────────────────────────────────────────────────

REPO = pathlib.Path(__file__).resolve().parent.parent


def test_the_pane_says_the_data_is_temporarily_unavailable():
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"no Chromium for Playwright: {exc}")
        pg = b.new_page()
        pg.set_content("<!doctype html><div id=root></div>")
        pg.add_script_tag(content=(REPO / "static" / "agent-detection-ui.js").read_text())
        pg.evaluate("""() => {
            window.__toasts = [];
            const down = async (path) => {
                if (path.startsWith('/v1/agent-detection/tagless')) return {enabled: false, routes: {}, allow: {},
                    breadcrumbs: {}, sample: {}};
                throw new Error('agent_detection_store_unavailable');
            };
            window.AgentDetectionUI.mount({ root: document.getElementById('root'), api: down,
                toast: (m) => window.__toasts.push(m) });
        }""")
        pg.click("[data-ad-sec=detections]")
        pg.wait_for_timeout(150)
        text = pg.inner_text("#root")
        assert "Agent detection data is temporarily unavailable. Configuration is unaffected." in text
        assert pg.locator("[data-ad=store-down]").count() == 1
        assert "agent_detection_store_unavailable" not in text
        assert "Agent detection data is temporarily unavailable. Configuration is unaffected." in pg.evaluate(
            "window.__toasts.join('|')")
        b.close()


# ── phase 2 task 10: which summaries store each service uses (spec 10.7) ──

def test_the_status_route_shows_each_services_summaries_store(portal):
    mp, _, admin = portal
    from core.agent_detection import summaries
    summaries._reset_memory_for_tests()
    body = admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()
    assert body["summaries"] == {"store_here": "redis", "collector": None, "worker": None, "mismatch": False}
    r = fakeredis.FakeRedis()
    mp.setattr(summaries, "_r", lambda: r)
    mp.setattr(summaries, "store", lambda: "clickhouse")
    summaries.report_mode("collector")
    mp.setattr(summaries, "store", lambda: "redis")
    summaries.report_mode("worker")
    body = admin.get("/v1/admin/storage/agd-redis", headers={"X-Admin-Key": ROOT}).json()
    assert body["summaries"]["collector"] == "clickhouse" and body["summaries"]["worker"] == "redis"
    assert body["summaries"]["mismatch"] is True
    summaries._reset_memory_for_tests()


def test_mode_reports_are_throttled_and_go_stale():
    from core.agent_detection import summaries
    summaries._reset_memory_for_tests()
    r, now = fakeredis.FakeRedis(), 1_767_052_800.0
    calls = []
    real = r.hset
    r.hset = lambda *a, **k: calls.append(a) or real(*a, **k)
    summaries.report_mode("worker", r, now)
    summaries.report_mode("worker", r, now + 60)                    # within 10 minutes: no write
    assert len(calls) == 1 and 0 < r.ttl(summaries.MODE_KEY) <= summaries.MODE_TTL_S
    assert summaries.modes(r, now)["worker"] == "redis"
    assert summaries.modes(r, now + summaries.MODE_TTL_S + 1)["worker"] is None
    summaries.report_mode("worker", r, now + summaries.MODE_EVERY_S)
    assert len(calls) == 2
    r.hset(summaries.MODE_KEY, "collector", "garbage")
    assert summaries.modes(r, now + summaries.MODE_EVERY_S)["collector"] is None
    summaries._reset_memory_for_tests()


def test_a_mode_report_never_raises():
    from core.agent_detection import summaries
    summaries._reset_memory_for_tests()

    class Broken:
        def hset(self, *a, **k):
            raise ConnectionError("down")

    summaries.report_mode("collector", Broken(), 1.0)
    summaries._reset_memory_for_tests()


def test_both_services_report_their_mode(monkeypatch):
    from core.agent_detection import summaries, worker
    summaries._reset_memory_for_tests()
    seen = []
    monkeypatch.setattr(summaries, "report_mode", lambda role, *a, **k: seen.append(role))
    worker.run_cycle(worker.MemoryStore(), tenants=[])
    summaries.append("acme", "k", [], 1, r=fakeredis.FakeRedis())
    assert seen == ["worker", "collector"]
