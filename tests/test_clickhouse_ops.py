"""Task 5 of docs/specs/clickhouse-telemetry.md: heartbeats, the operator status
endpoint, and the operator files (guide, compose, OpenShift component)."""

import json
import os
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from storage import clickhouse_sink as sink

ROOT = Path(__file__).resolve().parent.parent
_ENV = ("SHIELD_CLICKHOUSE_", "SHIELD_TELEMETRY_BACKEND")


class FakeCH:
    def __init__(self):
        self.inserts = {}
        self.selects = []
        self.fleet = []
        self.down = False

    def __call__(self, request):
        if self.down:
            return httpx.Response(503)
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        q = qs.get("query", "")
        if q.startswith("INSERT"):
            table = q.split(".", 1)[1].split()[0]
            self.inserts.setdefault(table, []).extend(
                json.loads(x) for x in request.content.decode().splitlines() if x)
            return httpx.Response(200)
        self.selects.append(request.content.decode())
        return httpx.Response(200, text="".join(json.dumps(r) + "\n" for r in self.fleet))


@pytest.fixture
def ch(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_CLICKHOUSE_URL", "http://localhost:8123")
    monkeypatch.setenv("SHIELD_CLICKHOUSE_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_CLICKHOUSE_FLUSH_MS", "20")
    monkeypatch.setenv("SHIELD_TELEMETRY_BACKEND", "dual")
    fake = FakeCH()
    sink.reset_for_tests(httpx.MockTransport(fake))
    yield fake
    sink.reset_for_tests()


def _wait(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


# ------------------------------------------------------------------ heartbeat

def test_writer_sends_heartbeats(ch, monkeypatch):
    monkeypatch.setattr(sink, "FIRST_HEARTBEAT_S", 0.0)
    monkeypatch.setattr(sink, "HEARTBEAT_S", 0.05)
    sink.enqueue("decisions", {"tenant_id": "t1"})
    assert _wait(lambda: len(ch.inserts.get("sink_heartbeat", [])) >= 2)
    hb = ch.inserts["sink_heartbeat"][-1]
    assert hb["pid"] == os.getpid() and hb["shield_node"]
    assert set(hb) == {c for c, _, _ in sink.TABLES["sink_heartbeat"]}
    assert _wait(lambda: ch.inserts["sink_heartbeat"][-1]["sent_rows_total"] >= 1)


def test_first_heartbeat_is_delayed_by_default():
    assert 0 < sink.FIRST_HEARTBEAT_S <= 10 and sink.HEARTBEAT_S == 60.0


def test_fleet_status_is_fixed_sql_and_typed(ch):
    ch.fleet = [{"shield_node": "dp-1", "pid": "41", "last_heartbeat": "2026-11-29 10:00:00.000",
                 "sent_rows_total": "184220", "dropped_total": "0", "failed_rows_total": "0",
                 "queue_depth": 12, "spool_bytes": "0", "spool_batches": 0}]
    out = sink.fleet_status()
    assert out == [{"shield_node": "dp-1", "pid": 41, "last_heartbeat": "2026-11-29 10:00:00.000",
                    "sent_rows_total": 184220, "dropped_total": 0, "failed_rows_total": 0,
                    "queue_depth": 12, "spool_bytes": 0, "spool_batches": 0}]
    assert ch.selects == [sink._FLEET_SQL]


# ------------------------------------------------------------------ status endpoint

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_KEY", "test-admin-key-0123456789")
    from core.app import create_app
    return TestClient(create_app())


def test_status_requires_admin(client, ch):
    r = client.get("/v1/admin/telemetry/clickhouse")
    assert r.status_code == 401
    r = client.get("/v1/admin/telemetry/clickhouse", headers={"X-Admin-Key": "wrong"})
    assert r.status_code in (401, 403)


def test_status_reports_fleet(client, ch):
    ch.fleet = [{"shield_node": "dp-1", "pid": "41", "last_heartbeat": "x", "sent_rows_total": "5",
                 "dropped_total": "0", "failed_rows_total": "0", "queue_depth": "0",
                 "spool_bytes": "0", "spool_batches": "0"}]
    r = client.get("/v1/admin/telemetry/clickhouse", headers={"X-Admin-Key": "test-admin-key-0123456789"})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "dual" and body["read_backend"] == "redis" and body["reachable"] is True
    assert body["nodes"][0]["shield_node"] == "dp-1" and body["nodes"][0]["sent_rows_total"] == 5
    assert "test-admin-key" not in r.text


def test_status_when_clickhouse_down(client, ch):
    ch.down = True
    r = client.get("/v1/admin/telemetry/clickhouse", headers={"X-Admin-Key": "test-admin-key-0123456789"})
    body = r.json()
    assert r.status_code == 200 and body["reachable"] is False and body["nodes"] == []
    assert "unreachable" in body["error"]


def test_status_when_off(client, monkeypatch):
    for k in list(os.environ):
        if k.startswith(_ENV):
            monkeypatch.delenv(k, raising=False)
    sink.reset_for_tests()
    r = client.get("/v1/admin/telemetry/clickhouse", headers={"X-Admin-Key": "test-admin-key-0123456789"})
    assert r.json()["mode"] == "off" and r.json()["reachable"] is None and r.json()["nodes"] == []


def test_admin_plane_mounts_the_status_route():
    import admin_app
    from tests.route_tables import flat_routes
    paths = {p for p, _ in flat_routes(admin_app.app)}
    assert len(paths) > 50                      # non-vacuous: the walk found the routes
    assert "/v1/admin/telemetry/clickhouse" in paths


# ------------------------------------------------------------------ operator files

def test_compose_applies_schema_and_binds_localhost():
    c = yaml.safe_load((ROOT / "docker-compose.clickhouse.yml").read_text())["services"]["clickhouse"]
    assert "./deploy/clickhouse/schema.sql:/docker-entrypoint-initdb.d/01-shield-schema.sql:ro" in c["volumes"]
    assert all(p.startswith("127.0.0.1:") for p in c["ports"])


def _component():
    return yaml.safe_load((ROOT / "openshift/components/clickhouse-telemetry/kustomization.yaml").read_text())


@pytest.mark.parametrize("deploy,container", [("shield-guardrail", "shield"), ("shield-admin", "shield-admin")])
def test_openshift_component_sets_both_planes(deploy, container):
    comp = _component()
    assert comp["kind"] == "Component"
    patch = next(yaml.safe_load(p["patch"]) for p in comp["patches"] if p["target"]["name"] == deploy)
    spec = patch["spec"]["template"]["spec"]
    c = next(x for x in spec["containers"] if x["name"] == container)
    env = {e["name"]: e for e in c["env"]}
    assert env["SHIELD_TELEMETRY_BACKEND"]["value"] == "dual"       # starts in dual, per the guide
    assert env["SHIELD_CLICKHOUSE_SPOOL_DIR"]["value"] == sink._Config().spool_dir
    for k in ("SHIELD_CLICKHOUSE_URL", "SHIELD_CLICKHOUSE_USER", "SHIELD_CLICKHOUSE_PASSWORD"):
        assert env[k]["valueFrom"]["secretKeyRef"] == {"name": "shield-clickhouse", "key": k}
    assert "envFrom" not in c          # a strategic-merge envFrom would replace the base secrets
    assert {"name": "telemetry-spool", "mountPath": "/var/lib/shield/spool"} in c["volumeMounts"]
    assert any(v["name"] == "telemetry-spool" and "ephemeral" in v for v in spec["volumes"])


def test_guide_documents_only_real_settings_and_has_no_em_dash():
    doc = (ROOT / "docs/clickhouse-telemetry-guide.md").read_text()
    assert "—" not in doc
    code = (ROOT / "storage/clickhouse_sink.py").read_text() + (ROOT / "storage/telemetry_rows.py").read_text()
    for name in set(re.findall(r"SHIELD_CLICKHOUSE_[A-Z_]+", doc)) | {"SHIELD_TELEMETRY_BACKEND"}:
        assert name in code, f"{name} is documented but not read by the code"
    assert "/v1/admin/telemetry/clickhouse" in doc
    assert "/clickhouse-telemetry/)" in (ROOT / "docs/on-premises-deployment-guide.md").read_text()
