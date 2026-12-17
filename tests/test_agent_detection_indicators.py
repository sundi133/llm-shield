"""AI agent detection rev 8, step R6: the enforcement handoff
(docs/specs/agent-impersonation-defense.md section 5).

Indicators are published for fleets and clear agents, renewed while the
fleet runs and lapse after; new tenants are in monitor (the feed is empty
and no webhook fires); the edge reads the feed with a feed token that can do
nothing else; revoke holds an indicator back; the kill switch clears all and
pauses; a fresh sandbox on a fleet's device is published on its first beacon.
"""

import json

import pytest
from starlette.testclient import TestClient

from core.agent_detection import indicators as ind
from core.agent_detection import scoring, sitekeys, stream, traps, worker
from storage import tenant_store as ts

ROOT = "adm-test-root-key-aaaaaaaaaaaaaaaa"
ACME, GLOBEX = "acme", "globex"
ACME_ADMIN = "sk-acme-admin-key-aaaaaaaaaaaa"
ACME_RUNTIME = "sk-acme-runtime-key-aaaaaaaaaa"
GLOBEX_ADMIN = "sk-globex-admin-key-aaaaaaaaaa"
T0 = 1_000_000.0
A = "a" * 24


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_KEY", ROOT)
    monkeypatch.setenv("SHIELD_CONFIG_WRITE_SCOPE", "enforce")
    monkeypatch.delenv("SHIELD_AGENT_DETECTION", raising=False)
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(ts, "_fallback_store", {})
    monkeypatch.setattr(ts, "_cache", {})
    for m in (sitekeys, stream, traps, ind):
        m._reset_memory_for_tests()
    worker._last_fleet_run.clear()
    for tid in (ACME, GLOBEX):
        ts.create_tenant(tid, {"name": tid, "plan": "pro"})
    ts.add_api_key(ACME, ACME_ADMIN, scope=ts.SCOPE_ADMIN)
    ts.add_api_key(ACME, ACME_RUNTIME, scope=ts.SCOPE_RUNTIME)
    ts.add_api_key(GLOBEX, GLOBEX_ADMIN, scope=ts.SCOPE_ADMIN)
    import config.schema as cs
    from config.schema import AuthConfig, PipelineConfig, RBACConfig, ShieldConfig
    monkeypatch.setattr(cs, "config", ShieldConfig(
        rbac=RBACConfig(), pipeline=PipelineConfig(),
        auth=AuthConfig(enabled=True, api_keys=["sk-some-global-key"]),
        telemetry={}, llm_backend={}))
    yield monkeypatch
    for m in (sitekeys, stream, traps, ind):
        m._reset_memory_for_tests()
    worker._last_fleet_run.clear()


@pytest.fixture
def admin(env):
    import admin_app
    return TestClient(admin_app.app, base_url="https://testserver")


def _k(key):
    return {"X-API-Key": key}


def _token(admin, key=ACME_ADMIN):
    r = admin.post("/v1/agent-detection/feed-tokens", json={"label": "edge"}, headers=_k(key))
    assert r.status_code == 201, r.text
    return r.json()["token"]


def _feed(admin, token, fmt="json", **h):
    return admin.get("/v1/agent-detection/indicators", params={"format": fmt},
                     headers={"X-Shield-Feed-Token": token, **h})


# ── the store ────────────────────────────────────────────────────────


def test_publish_renew_and_lapse(env):
    assert ind.publish(ACME, [{"type": "shs", "value": A}], now=T0) == 1
    assert ind.publish(ACME, [{"type": "shs", "value": A}], now=T0 + 600) == 0      # renewed, not new
    [i] = ind.active(ACME, now=T0 + 600)
    assert i["expires"] == T0 + 600 + ind.DEFAULT_LIFETIME_S and i["created"] == T0
    assert ind.active(ACME, now=T0 + 600 + ind.DEFAULT_LIFETIME_S + 1) == []         # lapsed


def test_bad_items_are_ignored(env):
    assert ind.publish(ACME, [{"type": "account", "value": "x"}, {"type": "shs", "value": ""}], now=T0) == 0


def test_revoke_holds_the_indicator_back(env):
    ind.publish(ACME, [{"type": "shs", "value": A}], now=T0)
    iid = ind.indicator_id("shs", A)
    assert ind.revoke(ACME, iid, who="ana", now=T0) is True
    assert ind.publish(ACME, [{"type": "shs", "value": A}], now=T0 + 60) == 0
    assert ind.active(ACME, now=T0 + 60) == []
    assert ind.publish(ACME, [{"type": "shs", "value": A}], now=T0 + ind.REVOKE_HOLD_S + 1) == 1
    assert ind.read_log(ACME)[-1]["event"] == "revoke"


def test_the_kill_switch_clears_and_pauses(env):
    ind.publish(ACME, [{"type": "shs", "value": A}, {"type": "client", "value": "UA|x|y|?0"}])
    assert ind.clear(ACME, who="ana") == 2
    assert ind.settings(ACME)["paused"] is True and ind.active(ACME) == []
    assert ind.publish(ACME, [{"type": "shs", "value": A}]) == 0
    ind.resume(ACME)
    assert ind.publish(ACME, [{"type": "shs", "value": A}]) == 1


def test_the_feed_holds_only_enforced_types(env):
    ind.publish(ACME, [{"type": "shs", "value": A}, {"type": "client", "value": "UA|x|y|?0"}])
    assert ind.feed(ACME) == []                                          # new tenants: monitor
    ind.save_settings(ACME, {"modes": {"shs": "enforce"}})
    assert [i["type"] for i in ind.feed(ACME)] == ["shs"]
    ind.save_settings(ACME, {"paused": True})
    assert ind.feed(ACME) == []


@pytest.mark.parametrize("bad", [{"modes": {"shs": "block"}}, {"modes": {"net": "enforce"}},
                                 {"action": "ban"}, {"lifetime_s": 10}, {"lifetime_s": True}])
def test_bad_settings_are_refused(env, bad):
    with pytest.raises(ValueError):
        ind.save_settings(ACME, bad)


def test_nginx_and_csv_formats_escape_safely():
    items = [{"id": "i1", "type": "shs", "value": A, "action": "challenge", "expires": 1},
             {"id": "i2", "type": "client", "value": 'Mozilla "x" \\ y|"Chromium";v="157"|"macOS"|?0',
              "action": "challenge", "expires": 1}]
    out = ind.as_nginx(items, now=T0)
    assert 'map $cookie__shs $shield_agd_shs {' in out and f'    "{A}" 1;' in out
    assert f'map "{ind.EDGE_CLIENT_KEY}" $shield_agd_client {{' in out
    assert r'"Mozilla \"x\" \\ y|\"Chromium\";v=\"157\"|\"macOS\"|?0" 1;' in out
    csv = ind.as_csv(items)
    assert csv.splitlines()[0] == "id,type,value,action,fleet_id,expires"
    assert '"Mozilla ""x"" \\ y' in csv
    assert json.loads(ind.as_json(items))["edge_client_key"] == ind.EDGE_CLIENT_KEY


def test_feed_tokens(env):
    rec, token = ind.mint_token(ACME, "edge")
    assert token.startswith(ind.FEED_TOKEN_PREFIX) and ind.resolve_token(token) == ACME
    assert "sha" not in ind.list_tokens(ACME)[0] and token not in json.dumps(ind.list_tokens(ACME))
    assert ind.resolve_token(token + "x") is None and ind.resolve_token("sk-anything") is None
    assert ind.delete_token(ACME, rec["id"]) and ind.resolve_token(token) is None
    for _ in range(ind.MAX_FEED_TOKENS):
        ind.mint_token(ACME)
    with pytest.raises(OverflowError):
        ind.mint_token(ACME)


# ── routes ───────────────────────────────────────────────────────────


def test_the_feed_takes_a_feed_token_and_nothing_else(admin):
    assert admin.get("/v1/agent-detection/indicators").status_code == 401
    assert admin.get("/v1/agent-detection/indicators", headers=_k(ACME_ADMIN)).status_code == 401
    token = _token(admin)
    r = _feed(admin, token)
    assert r.status_code == 200 and r.json()["indicators"] == []          # monitor
    # the token is not an API key anywhere else
    assert admin.get("/v1/agent-detection/sitekeys", headers={"X-Shield-Feed-Token": token}).status_code in (401, 403)
    assert admin.get("/v1/agent-detection/sitekeys", headers=_k(token)).status_code in (401, 403)


def test_enforce_then_the_feed_serves_json_csv_nginx_with_etag(admin):
    token = _token(admin)
    ind.publish(ACME, [{"type": "shs", "value": A, "fleet_id": "fl_1"}])
    r = admin.put("/v1/agent-detection/enforcement", json={"modes": {"shs": "enforce"}}, headers=_k(ACME_ADMIN))
    assert r.status_code == 200 and r.json()["modes"]["shs"] == "enforce"
    j = _feed(admin, token)
    assert [i["value"] for i in j.json()["indicators"]] == [A] and j.headers["x-indicator-count"] == "1"
    assert _feed(admin, token, "nginx").text.count(A) == 2          # the R6 map and the per-action map
    assert A in _feed(admin, token, "csv").text
    assert _feed(admin, token, "xml").status_code == 400
    again = _feed(admin, token, "json", **{"If-None-Match": j.headers["etag"]})
    assert again.status_code == 304 and again.content == b""
    ind.publish(ACME, [{"type": "shs", "value": "b" * 24}])
    assert _feed(admin, token, "json", **{"If-None-Match": j.headers["etag"]}).status_code == 200


def test_tenants_never_see_each_others_feed(admin):
    ind.publish(ACME, [{"type": "shs", "value": A}])
    ind.save_settings(ACME, {"modes": {"shs": "enforce"}})
    ind.save_settings(GLOBEX, {"modes": {"shs": "enforce"}})
    assert _feed(admin, _token(admin, GLOBEX_ADMIN)).json()["indicators"] == []


def test_a_runtime_key_reads_but_cannot_change_enforcement(admin):
    assert admin.get("/v1/agent-detection/indicators/preview", headers=_k(ACME_RUNTIME)).status_code == 200
    for method, path, body in (("put", "/v1/agent-detection/enforcement", {"modes": {"shs": "enforce"}}),
                               ("post", "/v1/agent-detection/indicators/clear", None),
                               ("post", "/v1/agent-detection/feed-tokens", {"label": "x"})):
        r = getattr(admin, method)(path, json=body, headers=_k(ACME_RUNTIME))
        assert r.status_code == 403, path


def test_preview_revoke_clear_resume(admin):
    ind.publish(ACME, [{"type": "shs", "value": A}])
    p = admin.get("/v1/agent-detection/indicators/preview", headers=_k(ACME_ADMIN)).json()
    assert p["would_publish"] == 1 and p["indicators"][0]["mode"] == "monitor"
    iid = p["indicators"][0]["id"]
    assert admin.post(f"/v1/agent-detection/indicators/{iid}/revoke", headers=_k(ACME_ADMIN)).status_code == 200
    assert admin.post(f"/v1/agent-detection/indicators/{iid}/revoke", headers=_k(ACME_ADMIN)).status_code == 404
    ind.publish(ACME, [{"type": "shs", "value": "c" * 24}])
    assert admin.post("/v1/agent-detection/indicators/clear", headers=_k(ACME_ADMIN)).json() == {"removed": 1, "paused": True}
    assert admin.post("/v1/agent-detection/indicators/resume", headers=_k(ACME_ADMIN)).json()["settings"]["paused"] is False
    events = [e["event"] for e in admin.get("/v1/agent-detection/enforcement/log", headers=_k(ACME_ADMIN)).json()["events"]]
    assert events[:3] == ["resume", "clear", "revoke"]


def test_bad_enforcement_input_is_400(admin):
    r = admin.put("/v1/agent-detection/enforcement", json={"modes": {"shs": "nuke"}}, headers=_k(ACME_ADMIN))
    assert r.status_code == 400


# ── the worker publishes ─────────────────────────────────────────────

SWIFT = {"renderer": "SwiftShader", "renderer_class": "software", "cores": 4, "memory": 8,
         "screen": "1280x720", "dpr": 1, "tz": "UTC", "canvas_hash": "cc", "fonts_hash": "ff"}
SCRIPT = {"keys": 0, "inputs": 7, "inputs_without_keys": 7, "fields_touched": 7, "corrections": 0,
          "clicks": 5, "centre_clicks": 5, "clicks_without_move": 5, "untrusted_events": 0}
FLEET_UA = "Mozilla/5.0 (X11; Linux x86_64) Chrome/157.0.0.0"


def _wave(start, n=12, shs_base=0, **load):
    for i in range(n):
        shs = f"{shs_base + i:024x}"
        req = {"ts": start + i * 2, "net_hash": f"net{shs_base + i}", "ua": FLEET_UA,
               "hints": {"ua": '"Chromium";v="157"', "platform": '"Linux"', "mobile": "?0"}}
        for page in ("/", "/signup", "/promo"):
            stream.append(ACME, {"shs": shs, "kind": "load", "page": page, "t": 10, "req": req,
                                 "device": SWIFT, **load})
        stream.append(ACME, {"shs": shs, "kind": "submit", "page": "/signup", "t": 4000,
                             "req": {**req, "ts": start + i * 2 + 4}, "interaction": SCRIPT})


@pytest.fixture
def hooks(env):
    sent = []

    async def fake_dispatch(tenant, event, payload):
        sent.append((tenant, event, payload))
    import core.webhook_dispatcher as wd
    env.setattr(wd, "dispatch_event", fake_dispatch)
    return sent


def test_a_fleet_publishes_members_and_its_rare_browser_signature(env, hooks):
    mem = worker.MemoryStore()
    _wave(T0)
    worker.process_tenant(mem, ACME, now=T0 + 60)
    by_type = {}
    for i in ind.active(ACME, now=T0 + 60):
        by_type.setdefault(i["type"], []).append(i)
    assert len(by_type["shs"]) == 12 and all(i["fleet_id"] for i in by_type["shs"])
    [client] = by_type["client"]
    assert client["value"] == f'{FLEET_UA}|"Chromium";v="157"|"Linux"|?0'
    assert hooks == []                                         # monitor: nothing goes out
    assert ind.get_json(ACME, "fleet_sigs", {})["devices"]


def test_a_fresh_sandbox_on_the_fleets_device_is_published_on_its_first_beacon(env, hooks):
    mem = worker.MemoryStore()
    _wave(T0)
    worker.process_tenant(mem, ACME, now=T0 + 60)
    newcomer = f"{999:024x}"
    stream.append(ACME, {"shs": newcomer, "kind": "load", "page": "/", "t": 10, "device": SWIFT,
                         "req": {"ts": T0 + 90, "net_hash": "fresh", "ua": "Mozilla/5.0 Other", "hints": {}}})
    worker.process_tenant(mem, ACME, now=T0 + 91)               # fleets not due: the signature does it
    hit = [i for i in ind.active(ACME, now=T0 + 91) if i["value"] == newcomer]
    assert hit and "device of fleet" in hit[0]["reason"]


def test_webhooks_fire_in_enforce_mode_and_when_the_fleet_ends(env, hooks):
    ind.save_settings(ACME, {"modes": {"shs": "enforce"}})
    mem = worker.MemoryStore()
    _wave(T0)
    worker.process_tenant(mem, ACME, now=T0 + 60)
    [(tenant, event, payload)] = hooks
    assert (tenant, event) == (ACME, "agent_fleet.indicators") and payload["size"] == 12
    assert {"type": "shs", "value": f"{0:024x}"} in payload["indicators"]
    assert payload["pages"]["/signup"] == 12
    worker._last_fleet_run.clear()
    worker.process_tenant(mem, ACME, now=T0 + 60 + 2 * ind.DEFAULT_LIFETIME_S)   # the fleet went quiet
    assert hooks[-1][1] == "agent_fleet.ended"
    assert [e["event"] for e in ind.read_log(ACME)][:2] == ["fleet_ended", "fleet_published"]


def test_a_clear_agent_alone_is_published(env):
    mem = worker.MemoryStore()
    stream.append(ACME, {"shs": A, "kind": "submit", "page": "/signup", "t": 900,
                         "req": {"ts": T0, "net_hash": "n", "ua": "UA", "hints": {}},
                         "traps": {"hit": [{"trap": "T1", "code_match": True}]}})
    worker.process_tenant(mem, ACME, now=T0 + 1)
    [i] = [i for i in ind.active(ACME, now=T0 + 1) if i["type"] == "shs"]
    assert i["value"] == A and i["reason"].startswith("clear agent")
    # proven by the hidden trap code: its rare browser signature too (proof enforcement, task 3)
    [c] = [i for i in ind.active(ACME, now=T0 + 1) if i["type"] == "client"]
    assert "proven session" in c["reason"]


def test_people_are_never_published(env):
    mem = worker.MemoryStore()
    stream.append(ACME, {"shs": A, "kind": "load", "page": "/", "t": 10, "device": SWIFT,
                         "req": {"ts": T0, "net_hash": "n", "ua": "UA", "hints": {}}})
    worker.process_tenant(mem, ACME, now=T0 + 1)
    assert ind.active(ACME, now=T0 + 1) == []


def test_only_the_feed_itself_skips_the_api_key_check():
    from core import auth
    assert "/v1/agent-detection/indicators" in auth._SELF_AUTHENTICATED_PATHS
    assert not any(p.startswith("/v1/agent-detection/") and p != "/v1/agent-detection/indicators"
                   for p in auth._SELF_AUTHENTICATED_PATHS)


def test_the_webhook_events_can_be_subscribed():
    from api.routes_webhooks import VALID_EVENTS
    assert {"agent_fleet.indicators", "agent_fleet.ended"} <= set(VALID_EVENTS)


def test_saving_every_setting_at_once_works(admin):
    """Regression: the portal sends modes, action and lifetime together; the
    action field once collided with the audit helper's own parameter (500)."""
    r = admin.put("/v1/agent-detection/enforcement", headers=_k(ACME_ADMIN), json={
        "modes": {"shs": "enforce", "client": "monitor"}, "action": "block", "lifetime_s": 1800})
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "block" and r.json()["lifetime_s"] == 1800
    [e] = [e for e in ind.read_log(ACME) if e["event"] == "settings"]
    assert e["action"] == "block"


# ── proof enforcement, task 1: ip type, per-verdict actions, formats ─
# (docs/specs/agent-detection-proof-enforcement.md)

def _old_nginx(items):
    """The R6 renderer's two maps, kept here to prove they never change."""
    out = ["map $cookie__shs $shield_agd_shs {", "    default 0;"]
    out += [f"    {ind._nginx_str(i['value'])} 1;" for i in items if i["type"] == "shs"]
    out += ["}", f'map "{ind.EDGE_CLIENT_KEY}" $shield_agd_client {{', "    default 0;"]
    out += [f"    {ind._nginx_str(i['value'])} 1;" for i in items if i["type"] == "client"]
    return "\n".join(out + ["}"])


def test_an_old_settings_record_keeps_todays_behaviour(env):
    ind._mem[f"agd:{ACME}:enforcement"] = json.dumps(
        {"modes": {"shs": "enforce", "client": "monitor"}, "action": "block", "lifetime_s": 1800, "paused": False})
    st = ind.settings(ACME)
    assert st["modes"] == {"shs": "enforce", "client": "monitor", "ip": "off"}
    assert st["actions"] == {"clear_agent": None, "grey": "challenge"} and st["publish_grey"] is False
    assert st["ip_lifetime_s"] == ind.DEFAULT_IP_LIFETIME_S
    ind.publish(ACME, [{"type": "shs", "value": A}], now=T0)
    [i] = ind.feed(ACME, now=T0)
    assert i["action"] == "block" and i["verdict"] == "clear_agent" and i["expires"] == T0 + 1800
    assert ind.as_csv([i]).splitlines()[0] == "id,type,value,action,fleet_id,expires"   # CSV (and the ETag) unchanged
    assert ind.as_nginx([i], now=T0).split("\n", 1)[1].startswith(_old_nginx([i]))


def test_each_verdict_gets_its_own_action(env):
    ind.save_settings(ACME, {"action": "challenge", "actions": {"clear_agent": "block", "grey": "log"}})
    ind.publish(ACME, [{"type": "shs", "value": A}, {"type": "shs", "value": "b" * 24, "verdict": "grey"},
                       {"type": "shs", "value": "c" * 24, "verdict": "nonsense"}], now=T0)
    got = {i["value"]: (i["verdict"], i["action"]) for i in ind.active(ACME, now=T0)}
    assert got == {A: ("clear_agent", "block"), "b" * 24: ("grey", "log"), "c" * 24: ("clear_agent", "block")}
    ind.save_settings(ACME, {"actions": {"clear_agent": None}})           # null: back to `action`
    assert ind.action_for(ind.settings(ACME), "clear_agent") == "challenge"


@pytest.mark.parametrize("addr,want", [
    ("8.8.8.8", "8.8.8.8/32"), ("2606:4700:4700::1111", "2606:4700:4700::/64"),
    ("::ffff:8.8.4.4", "8.8.4.4/32"), ("10.1.2.3", None), ("127.0.0.1", None), ("192.168.0.9", None),
    ("100.64.1.1", None), ("169.254.1.1", None), ("203.0.113.7", None), ("fe80::1", None),
    ("224.0.0.1", None), ("0.0.0.0", None), ("not an ip", None), ("", None), ("8.8.8.8/24", None)])
def test_only_public_addresses_can_become_ip_indicators(addr, want):
    assert ind.ip_value(addr) == want


def test_ip_indicators_are_off_by_default_then_short_lived(env):
    ind.publish(ACME, [{"type": "ip", "value": "8.8.8.8"}], now=T0)
    assert ind.active(ACME, now=T0) == []                                 # off: nothing, ever
    ind.save_settings(ACME, {"modes": {"ip": "monitor"}, "ip_lifetime_s": 600})
    ind.publish(ACME, [{"type": "ip", "value": "8.8.8.8"}, {"type": "ip", "value": "10.0.0.1"},
                       {"type": "ip", "value": "2606:4700:4700::1111"}, {"type": "shs", "value": A}], now=T0)
    got = {i["value"]: i["expires"] for i in ind.active(ACME, now=T0)}
    assert got == {"8.8.8.8/32": T0 + 600, "2606:4700:4700::/64": T0 + 600, A: T0 + 3600}
    assert ind.feed(ACME, now=T0) == []                                   # monitor
    ind.save_settings(ACME, {"modes": {"ip": "enforce"}})
    assert sorted(i["value"] for i in ind.feed(ACME, now=T0)) == ["2606:4700:4700::/64", "8.8.8.8/32"]
    assert ind.active(ACME, now=T0 + 601) and all(i["type"] == "shs" for i in ind.active(ACME, now=T0 + 601))


def test_the_nginx_feed_adds_a_geo_and_action_maps_after_the_old_two(env):
    ind.save_settings(ACME, {"modes": {"ip": "enforce", "shs": "enforce", "client": "enforce"},
                             "actions": {"clear_agent": "block", "grey": "challenge"}})
    ind.publish(ACME, [{"type": "ip", "value": "8.8.8.8"}, {"type": "shs", "value": A},
                       {"type": "shs", "value": "b" * 24, "verdict": "grey"},
                       {"type": "client", "value": 'curl/8.14.1|"x"||'}], now=T0)
    items = ind.feed(ACME, now=T0)
    out = ind.as_nginx(items, now=T0)
    assert out.split("\n", 1)[1].startswith(_old_nginx(items))
    assert 'geo $shield_agd_ip {\n    default "";\n    8.8.8.8/32 "block";\n}' in out
    assert f'map $cookie__shs $shield_agd_shs_action {{\n    default "";' in out
    assert f'    "{A}" "block";' in out and f'    "{"b" * 24}" "challenge";' in out
    assert r'    "curl/8.14.1|\"x\"||" "block";' in out
    j = json.loads(ind.as_json(items))["indicators"]
    assert {i["type"]: i["verdict"] for i in j if i["value"] != "b" * 24} == \
        {"ip": "clear_agent", "shs": "clear_agent", "client": "clear_agent"}


@pytest.mark.parametrize("value", ['8.8.8.8/32 "block"; } server { #', "8.8.8.8/24", "8.8.8.8", "10.0.0.1/32",
                                   "2606:4700:4700::1111/128", "8.8.8.8/32\n}"])
def test_a_hostile_ip_value_never_reaches_the_geo_block(value):
    """Stored values are written unquoted in the geo block: only an exact
    normalised public /32 or /64 may get there."""
    out = ind.as_nginx([{"id": "x", "type": "ip", "value": value, "action": "block", "expires": 1}], now=T0)
    assert 'geo $shield_agd_ip {\n    default "";\n}' in out and "server" not in out


def test_turning_ip_off_revokes_ip_indicators_and_forgets_addresses(env):
    ind.save_settings(ACME, {"modes": {"ip": "enforce"}})
    ind.publish(ACME, [{"type": "ip", "value": "8.8.8.8"}, {"type": "shs", "value": A}])
    ind.save_settings(GLOBEX, {"modes": {"ip": "monitor"}})
    assert ind.record_proof_ip(ACME, A, "8.8.8.8", "decoy_code", "xff")
    assert ind.record_proof_ip(GLOBEX, A, "1.1.1.1", "decoy_code", "xff")
    ind.save_settings(ACME, {"modes": {"ip": "off"}}, who="ops")
    assert [i["type"] for i in ind.active(ACME)] == ["shs"]
    assert ind.proof_ips(ACME, A) is None and ind.proof_ips(GLOBEX, A)["ips"] == ["1.1.1.1/32"]
    assert [e for e in ind.read_log(ACME) if e["event"] == "ip_off"][0]["revoked"] == 1
    ind.save_settings(ACME, {"modes": {"ip": "enforce"}})
    ind.publish(ACME, [{"type": "ip", "value": "8.8.8.8"}])
    assert [i["type"] for i in ind.active(ACME)] == ["shs"]               # revoked: held back 24 h


@pytest.mark.parametrize("bad", [{"modes": {"ip": "block"}}, {"modes": {"shs": "off"}}, {"actions": {"grey": None}},
                                 {"actions": {"human_like": "block"}}, {"actions": {"clear_agent": "ban"}},
                                 {"actions": ["block"]}, {"publish_grey": "yes"}, {"ip_lifetime_s": 60},
                                 {"ip_lifetime_s": 7200}, {"ip_lifetime_s": True}])
def test_bad_proof_enforcement_settings_are_refused(env, bad):
    with pytest.raises(ValueError):
        ind.save_settings(ACME, bad)
    assert ind.settings(ACME) == ind.default_settings()                  # nothing half-written


def test_the_api_takes_the_new_settings_and_audits_them(admin):
    r = admin.put("/v1/agent-detection/enforcement", headers=_k(ACME_ADMIN), json={
        "modes": {"ip": "monitor"}, "actions": {"clear_agent": "block", "grey": "challenge"},
        "publish_grey": True, "ip_lifetime_s": 1200})
    assert r.status_code == 200, r.text
    st = admin.get("/v1/agent-detection/enforcement", headers=_k(ACME_ADMIN)).json()
    assert st["modes"]["ip"] == "monitor" and st["actions"]["clear_agent"] == "block"
    assert st["publish_grey"] is True and st["ip_lifetime_s"] == 1200
    for bad in ({"modes": {"ip": "nuke"}}, {"ip_lifetime_s": 5}, {"actions": {"grey": "ban"}}):
        assert admin.put("/v1/agent-detection/enforcement", headers=_k(ACME_ADMIN), json=bad).status_code == 400
    ind.publish(ACME, [{"type": "ip", "value": "8.8.8.8"}])
    p = admin.get("/v1/agent-detection/indicators/preview", headers=_k(ACME_ADMIN)).json()
    assert [(i["type"], i["mode"]) for i in p["indicators"]] == [("ip", "monitor")] and p["would_publish"] == 1
    r = admin.put("/v1/agent-detection/enforcement", headers=_k(ACME_ADMIN), json={"modes": {"ip": "off"}})
    assert r.status_code == 200 and ind.active(ACME) == []
    assert admin.put("/v1/agent-detection/enforcement", headers=_k(ACME_RUNTIME),
                     json={"modes": {"ip": "enforce"}}).status_code in (401, 403)
