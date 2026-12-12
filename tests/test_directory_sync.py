"""The Entra connection and the sync thread (docs/specs/directory-ad-sync.md, task 3)."""
from __future__ import annotations

import json
import logging

import httpx
import pytest

from core.directory import graph as gr, store as st, sync
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_directory_graph import SECRET, U1, FakeGraph, em

DIR = "/v1/tenant/me/directory"
TENANT_GUID = "72f988bf-86f1-41af-91ab-2d7cd011db47"
CLIENT = "11111111-2222-3333-4444-555555555555"
BODY = {"entra_tenant": TENANT_GUID, "client_id": CLIENT, "client_secret": SECRET}


@pytest.fixture(autouse=True)
def _clean():
    st.reset_memory()
    yield
    st.reset_memory()


@pytest.fixture
def fake(monkeypatch):
    """Every Graph call any code path makes goes to one FakeGraph."""
    g = FakeGraph()
    real = gr.Http.__init__

    def init(self, *, transport=None, **kw):
        real(self, transport=httpx.MockTransport(g.handler), **kw)
    monkeypatch.setattr(gr.Http, "__init__", init)
    return g


def _save(shield, **over):
    return shield.put(f"{DIR}/source", json={**BODY, **over})


# ── the connection ───────────────────────────────────────────────────


def test_save_then_read_the_source_never_returns_the_secret(shield):
    r = _save(shield)
    assert r.status_code == 200, r.text
    src = r.json()["source"]
    assert (src["kind"], src["entra_tenant"], src["client_id"], src["enabled"], src["interval_min"]) == \
        ("entra", TENANT_GUID, CLIENT, True, 15)
    assert src["has_secret"] is True and src["permissions"] == ["User.Read.All", "GroupMember.Read.All"]
    got = shield.get(f"{DIR}/source").json()
    assert SECRET not in json.dumps(got) and "client_secret" not in got["source"]
    assert SECRET not in json.dumps(st.get_source(shield.tenant_id))
    assert st.get_secret(shield.tenant_id) == SECRET


def test_the_secret_is_kept_when_left_out_and_required_the_first_time(shield):
    assert shield.put(f"{DIR}/source", json={k: v for k, v in BODY.items() if k != "client_secret"}
                      ).status_code == 400
    _save(shield)
    r = shield.put(f"{DIR}/source", json={"interval_min": 30})
    assert r.status_code == 200 and r.json()["source"]["interval_min"] == 30
    assert st.get_secret(shield.tenant_id) == SECRET


@pytest.mark.parametrize("over", [
    {"entra_tenant": "evil.io/x"}, {"entra_tenant": "../../x"}, {"entra_tenant": "a"},
    {"entra_tenant": "169.254.169.254"}, {"client_id": "not-a-guid"}, {"client_secret": ""},
    {"client_secret": "x" * 2000}, {"interval_min": 1}, {"interval_min": 61}, {"interval_min": "15"},
    {"enabled": "yes"}, {"kind": "okta"},
])
def test_bad_values_are_refused(shield, over):
    assert _save(shield, **over).status_code == 400


def test_a_domain_names_the_tenant_too(shield):
    assert _save(shield, entra_tenant="Contoso.onmicrosoft.com").json()["source"]["entra_tenant"] \
        == "contoso.onmicrosoft.com"


def test_writes_need_registry_write(shield, monkeypatch):
    monkeypatch.setenv("SHIELD_REGISTRY_WRITE_SCOPE", "enforce")
    assert _save(shield).status_code == 403
    assert shield.post(f"{DIR}/source/test", json=BODY).status_code == 403
    assert shield.delete(f"{DIR}/source").status_code == 403
    assert shield.post(f"{DIR}/sync", json={}).status_code == 403


def test_the_connection_test(shield, fake):
    r = shield.post(f"{DIR}/source/test", json=BODY)
    assert r.json()["ok"] is True and r.json()["users_seen"] == 1
    fake.token_status = 401
    r = shield.post(f"{DIR}/source/test", json=BODY).json()
    assert r == {"tenant_id": shield.tenant_id, "ok": False, "error_code": "token",
                 "error_detail": "invalid_client"}
    assert SECRET not in json.dumps(r)


def test_secrets_go_to_the_vault_when_it_is_on(shield, monkeypatch):
    import base64, os
    monkeypatch.setenv("SECRET_VAULT_ENABLED", "true")
    monkeypatch.setenv("SECRET_VAULT_KEK", base64.b64encode(os.urandom(32)).decode())
    from core.secret_vault import keyprovider
    keyprovider._reset_provider_for_tests()
    try:
        assert _save(shield).status_code == 200
        assert st.get_str(st.k_secret(shield.tenant_id)) is None          # not in Redis
        assert st.get_secret(shield.tenant_id) == SECRET
        from storage import vault_store
        entry = [e for e in vault_store.get_vault_entries(shield.tenant_id) if e["ref"] == st.VAULT_REF][0]
        assert entry["bindings"] == ["login.microsoftonline.com"] and SECRET not in json.dumps(entry)
        shield.delete(f"{DIR}/source")
        assert not [e for e in vault_store.get_vault_entries(shield.tenant_id) if e["ref"] == st.VAULT_REF]
    finally:
        keyprovider._reset_provider_for_tests()


# ── syncing ──────────────────────────────────────────────────────────


def test_saving_starts_a_full_sync_on_the_next_tick(shield, fake):
    _save(shield)
    assert shield.tenant_id in st.smembers(sync.TENANTS_KEY)
    assert sync.tick() == 1
    status = shield.get(f"{DIR}/status").json()
    assert (status["source"], status["status"], status["users"], status["groups"], status["error_code"]) \
        == ("entra", "ok", 3, 3, "")
    assert status["last_full"] and status["next_sync_at"] > status["last_full"]
    assert sync.tick() == 0                                    # not due again yet
    names = [u["display"] for u in shield.get(f"{DIR}/users", params={"q": "john"}).json()["users"]]
    assert names == ["John Doe"]


def test_sync_now_runs_a_delta_and_full_true_a_full(shield, fake):
    _save(shield)
    sync.tick()
    fake.calls.clear()
    assert shield.post(f"{DIR}/sync", json={}).json()["requested"] is True
    sync.tick()
    assert any("deltatoken=d1" in u for _m, u in fake.calls)
    fake.calls.clear()
    shield.post(f"{DIR}/sync", json={"full": True})
    sync.tick()
    assert not any("deltatoken" in u for _m, u in fake.calls)


def test_a_due_delta_and_the_daily_full(shield, fake):
    _save(shield)
    sync.tick()
    meta = st.get_meta(shield.tenant_id)
    later = meta["next_sync_at"] + 1
    assert sync.due(shield.tenant_id, st.get_source(shield.tenant_id), meta, later) is False
    assert sync.due(shield.tenant_id, st.get_source(shield.tenant_id), meta,
                    meta["last_full"] + sync.FULL_EVERY_S) is True
    assert sync.due(shield.tenant_id, st.get_source(shield.tenant_id), meta, meta["last_full"] + 60) is None


def test_errors_are_shown_and_the_copy_stays(shield, fake):
    _save(shield)
    sync.tick()
    shield.post(f"{DIR}/sync", json={})
    fake.fail["users/delta"] = (403, {"error": {"code": "Authorization_RequestDenied"}})
    sync.tick()
    status = shield.get(f"{DIR}/status").json()
    assert (status["status"], status["error_code"], status["users"]) == ("error", "permission", 3)
    assert [u["display"] for u in shield.get(f"{DIR}/users", params={"q": "john"}).json()["users"]] \
        == ["John Doe"]


def test_a_run_out_of_time_resumes_and_does_not_restart(shield, fake, monkeypatch):
    _save(shield)
    t = {"n": 0}

    def factory(deadline):
        def clock():
            t["n"] += 1
            return t["n"]
        return gr.Http(transport=httpx.MockTransport(fake.handler), deadline=2.5, clock=clock)
    meta = sync.run_tenant(shield.tenant_id, http_factory=factory)
    assert meta["status"] == "syncing" and meta["resume"] is True
    cur = st.get_json(st.k_cursor(shield.tenant_id))
    assert cur["phase"] == "full" and "skiptoken=1" in cur["users"]
    fake.calls.clear()
    meta = sync.run_tenant(shield.tenant_id)
    assert meta["status"] == "ok" and meta["last_full"]
    assert not any(u.endswith("users/delta?$select=" + gr.USER_SELECT) for _m, u in fake.calls)


def test_one_replica_runs_a_tenant_at_a_time(shield, fake):
    _save(shield)
    assert st.take_lock(sync.lock_key(shield.tenant_id), 60)       # another replica is running it
    assert sync.tick() == 0
    st.release_lock(sync.lock_key(shield.tenant_id))
    assert sync.tick() == 1


def test_disabled_source_does_not_sync(shield, fake):
    _save(shield, enabled=False)
    assert sync.tick() == 0 and shield.tenant_id not in st.smembers(sync.TENANTS_KEY)


def test_connecting_entra_retires_a_csv_directory(shield, fake):
    shield.post(f"{DIR}/import", content=f"upn,display\n{em('csvonly')},CSV Person\n".encode(),
                headers={"Content-Type": "text/csv"})
    _save(shield)
    sync.tick()
    assert [u["display"] for u in shield.get(f"{DIR}/users", params={"q": "csv"}).json()["users"]] == []
    # Still resolvable for 30 days, marked removed.
    got = st.resolve(shield.tenant_id, [{"key": "local:x", "upn": em("csvonly")}])
    assert got["local:x"]["removed"] is True


def test_delete_removes_everything_and_stops_the_sync(shield, fake):
    _save(shield)
    sync.tick()
    assert shield.delete(f"{DIR}/source").json()["deleted"] is True
    assert shield.get(f"{DIR}/source").status_code == 404
    assert shield.tenant_id not in st.smembers(sync.TENANTS_KEY)
    for k in st.all_keys(shield.tenant_id):
        assert st.get_str(k) is None and st.hgetall_str(k) == {}
    assert shield.post(f"{DIR}/sync", json={}).status_code == 409


def test_a_source_deleted_mid_run_writes_nothing_back(shield, fake, monkeypatch):
    _save(shield)
    real = gr.EntraSync.run

    def run_then_delete(self, *a, **kw):
        out = real(self, *a, **kw)
        st.delete_all(shield.tenant_id)             # the admin deleted it meanwhile
        return out
    monkeypatch.setattr(gr.EntraSync, "run", run_then_delete)
    assert sync.run_tenant(shield.tenant_id) == {}
    assert st.get_meta(shield.tenant_id) == {} and st.hgetall_str(st.k_users(shield.tenant_id)) == {}


def test_a_crash_in_one_tenant_does_not_stop_the_others(shield, fake, monkeypatch, caplog):
    _save(shield)
    st.sadd(sync.TENANTS_KEY, "aaa-broken")
    st.put_source("aaa-broken", {"kind": "entra", "enabled": True, "entra_tenant": TENANT_GUID,
                                 "client_id": CLIENT})
    st.set_str(st.k_secret("aaa-broken"), "x")
    real = gr.EntraSync.run

    def boom(self, *a, **kw):
        if self.t == "aaa-broken":
            raise RuntimeError("bug")
        return real(self, *a, **kw)
    monkeypatch.setattr(gr.EntraSync, "run", boom)
    with caplog.at_level(logging.WARNING):
        assert sync.tick() == 2
    assert st.get_meta("aaa-broken")["error_code"] == "internal"
    assert st.get_meta(shield.tenant_id)["status"] == "ok"


def test_the_kill_switch_stops_the_thread_and_the_routes(shield, monkeypatch):
    monkeypatch.setenv("SHIELD_DIRECTORY", "off")
    assert sync.start() is False and sync.tick() == 0
    assert shield.get(f"{DIR}/source").status_code == 503


def test_the_admin_plane_starts_the_sync_thread():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "admin_app.py").read_text()
    assert "directory_sync.start()" in src
    assert "include_router(directory_router)" in src


def test_saved_source_actions_are_audited_without_the_secret(shield, monkeypatch):
    import api.routes_directory as rd
    got = []
    monkeypatch.setattr(rd, "log_admin_action", lambda **kw: got.append(kw))
    _save(shield)
    shield.delete(f"{DIR}/source")
    assert [g["action"] for g in got] == ["tenant_directory_source_save", "tenant_directory_delete"]
    assert SECRET not in json.dumps(got, default=str)
    assert got[0]["metadata"]["secret_changed"] is True


def test_a_tenant_cannot_read_anothers_source(shield, shield_app):
    import uuid
    from starlette.testclient import TestClient
    from storage import tenant_store as ts
    _save(shield)
    tid = "dy" + uuid.uuid4().hex[:10]
    key = "sk-dy-" + uuid.uuid4().hex
    ts.create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    other = TestClient(shield_app, headers={"X-API-Key": key})
    assert other.get(f"{DIR}/source").status_code == 404
    assert other.get(f"{DIR}/status").json()["source"] is None
    assert st.get_secret(tid) == ""
    assert U1  # (fixture import used)
