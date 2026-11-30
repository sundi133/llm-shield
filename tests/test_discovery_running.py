"""AI discovery: running tools (docs/specs/discovery-running-mcp-graph-posture.md,
task 1). The catalog's process names, the device collector, the agent's daily
set, the inventory's running subjects and filter, and the policy switch."""

import json
import os
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "packages", "votal-device-agent"))

from votal_device_agent import discovery as dc  # noqa: E402
from core.discovery import catalog as cat  # noqa: E402
from core.discovery import inventory as inv  # noqa: E402

T = "run-acme"
CATALOG = cat.device_bundle()


@pytest.fixture
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv("SHIELD_DISCOVERY_HASH_USERS", raising=False)
    ts._fallback_store.clear()
    inv._shield_sync.clear()
    yield ts
    ts._fallback_store.clear()


# ── catalog ──────────────────────────────────────────────────────────


def test_process_names_come_from_the_field_binaries_and_windows_app_ids():
    cursor = cat.by_id()["cursor"]
    assert cursor["process_names"] == ["Cursor"]
    assert cat.process_names_of(cursor) == ["Cursor", "cursor-agent"]
    assert cat.process_names_of(cat.by_id()["claude"]) == ["Claude"]          # Claude.exe -> Claude, deduped
    assert cat.process_names_of(cat.by_id()["claude-code"]) == ["claude"]


@pytest.mark.parametrize("name,entry", [
    ("Claude", "claude"), ("Claude.exe", "claude"), ("claude", "claude-code"), ("claude.exe", "claude-code"),
    ("Cursor", "cursor"), ("LM Studio", "lm-studio"), ("ollama", "ollama"), ("Ollama", "ollama"),
    ("/Applications/Cursor.app/Contents/MacOS/Cursor", "cursor"),
])
def test_processes_match_case_sensitively(name, entry):
    assert cat.match_process(name)["id"] == entry


@pytest.mark.parametrize("name", ["cursor", "CLAUDE", "q", "chat", "chat.exe", "node", "python3", "", "Notes"])
def test_generic_wrong_case_and_unknown_names_never_match(name):
    assert cat.match_process(name) is None


def test_generic_names_still_match_as_installed_binaries():
    assert cat.match_field("binaries", "q")["id"] == "aws-q"
    assert "q" not in {n for p in CATALOG["processes"] for n in p["names"]}


def test_the_bundle_carries_processes_and_npm_packages_for_cli_agents_only():
    procs = {p["id"]: p for p in CATALOG["processes"]}
    assert procs["gemini-cli"] == {"id": "gemini-cli", "names": ["gemini"], "npm": ["@google/gemini-cli"]}
    assert procs["ollama"]["npm"] == []                     # npm:ollama is a client SDK, not the runtime
    assert all(p["names"] for p in CATALOG["processes"])


def test_tenant_entries_can_name_processes():
    out = cat.validate_custom([{"id": "acme-bot", "name": "Acme bot", "kind": "agent",
                                "process_names": ["acme-bot", ""]}])
    assert out[0]["process_names"] == ["acme-bot"]
    assert cat.match_process("acme-bot", out)["id"] == "acme-bot"


# ── the device collector ─────────────────────────────────────────────

PS_COMM = b"""  101 ana              /Applications/Cursor.app/Contents/MacOS/Cursor
  102 ana              /Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Renderer).app/Contents/MacOS/Cursor Helper (Renderer)
  103 ana              /opt/homebrew/bin/node
  104 bob              /opt/homebrew/bin/node
  105 root             /usr/local/bin/ollama
  106 ana              /Users/ana/.local/bin/claude
  107 ana              /Applications/Claude.app/Contents/MacOS/Claude
  108 ana              /System/Applications/Notes.app/Contents/MacOS/Notes
  109 ana              /opt/homebrew/bin/node
"""
PS_ARGS = b"""  103 node /opt/homebrew/bin/gemini --yolo
  104 node --no-warnings /usr/local/lib/node_modules/@qwen-code/qwen-code/dist/cli.js -p secret-prompt
  109 node /Users/ana/secret-project/server.js --workspace /Users/ana/private-notes
"""


def fake_run(outputs, calls=None):
    def run(cmd, input=None, timeout=60.0):
        if calls is not None:
            calls.append(list(cmd))
        key = " ".join(cmd)
        for k, v in outputs.items():
            if k in key:
                return v
        return 127, b"", b"not found"
    return run


def test_macos_reports_catalog_tools_with_their_users():
    calls = []
    found = dc.running(CATALOG, os_name="macos", run=fake_run(
        {"pid=,user=,comm=": (0, PS_COMM, b""), "pid=,args=": (0, PS_ARGS, b"")}, calls))
    assert found == {"Cursor": {"ana"}, "gemini": {"ana"}, "qwen": {"bob"}, "ollama": {"root"},
                     "claude": {"ana"}, "Claude": {"ana"}}
    assert all(c[0] == "ps" for c in calls)                   # never a shell


def test_interpreter_args_are_only_read_when_an_interpreter_runs():
    calls = []
    comm = b"  101 ana /Applications/Cursor.app/Contents/MacOS/Cursor\n"
    dc.running(CATALOG, os_name="macos", run=fake_run({"pid=,user=,comm=": (0, comm, b"")}, calls))
    assert len(calls) == 1


def test_windows_reports_from_tasklist_and_drops_window_titles():
    out = (b'"Cursor.exe","4412","Console","1","210,000 K","Running","ACME\\\\ana","0:01:02","secret.docx - Cursor"\r\n'
           b'"claude.exe","5120","Console","1","90,000 K","Running","ACME\\\\ana","0:00:10","N/A"\r\n'
           b'"Claude.exe","5200","Console","1","90,000 K","Running","N/A","0:00:10","N/A"\r\n'
           b'"chat.exe","6000","Console","1","90,000 K","Running","ACME\\\\ana","0:00:10","N/A"\r\n'
           b'"explorer.exe","1","Console","1","1 K","Running","ACME\\\\ana","0:00:10","N/A"\r\n')
    found = dc.running(CATALOG, os_name="windows", run=fake_run({"tasklist": (0, out, b"")}))
    assert found == {"Cursor": {"ACME\\\\ana"}, "claude": {"ACME\\\\ana"}, "Claude": set()}


def test_a_failing_process_list_is_none_and_other_systems_report_nothing():
    assert dc.running(CATALOG, os_name="macos", run=fake_run({})) is None
    assert dc.running(CATALOG, os_name="windows", run=fake_run({})) is None
    assert dc.running(CATALOG, os_name="other", run=fake_run({})) == {}
    assert dc.running({"processes": "garbage"}, os_name="macos", run=fake_run({})) in ({}, None)


def test_observations_never_carry_paths_pids_args_or_other_processes():
    rs = dc.RunningSet()
    rs.add(dc.running(CATALOG, os_name="macos", run=fake_run(
        {"pid=,user=,comm=": (0, PS_COMM, b""), "pid=,args=": (0, PS_ARGS, b"")})), time.time())
    blob = json.dumps(rs.observations())
    for leaked in ("/Applications", "/opt/homebrew", "secret-prompt", "secret-project", "private-notes",
                   "--yolo", "Notes", "Helper", "node_modules", "101", "server.js"):
        assert leaked not in blob, leaked
    assert {o["process"] for o in rs.observations()} == {"Cursor", "gemini", "qwen", "ollama", "claude", "Claude"}


def test_the_daily_set_grows_keeps_on_failure_and_resets_after_midnight():
    day = 20_000 * 86400
    rs = dc.RunningSet()
    rs.add({"Cursor": {"ana"}}, day + 3600)
    rs.add({"claude": {"ana"}}, day + 7200)
    rs.add(None, day + 9000)                                   # ps failed: keep what was seen
    assert [o["process"] for o in rs.observations()] == ["Cursor", "claude"]
    assert not rs.due(day + 9000 + 10) and rs.due(day + 9000 + dc.RUNNING_SAMPLE_S)
    rs.add({"Cursor": {"bob"}}, day + 86400 + 60)              # next UTC day
    assert rs.observations() == [{"kind": "process", "process": "Cursor", "users": ["bob"]}]


def test_users_are_capped_and_sorted():
    rs = dc.RunningSet()
    rs.add({"Cursor": {f"u{i:02d}" for i in range(30)}}, time.time())
    assert rs.observations()[0]["users"] == [f"u{i:02d}" for i in range(dc.RUNNING_USERS_MAX)]


# ── the agent ────────────────────────────────────────────────────────


def fake_agent(running):
    from votal_device_agent.agent import Agent
    section = {"enabled": True, **({"running": True} if running else {})}
    a = SimpleNamespace(engine=SimpleNamespace(policy={"discovery": section, "discovery_catalog": CATALOG},
                                               trust=SimpleNamespace(status="verified")),
                        DISCOVERY_EVERY_S=Agent.DISCOVERY_EVERY_S, DISCOVERY_RESEND_S=Agent.DISCOVERY_RESEND_S)
    a.ai_inventory = lambda: Agent.ai_inventory(a)
    return a


def test_the_agent_reports_running_tools_only_when_the_policy_asks(monkeypatch):
    monkeypatch.setattr(dc, "collect", lambda *a, **k: [{"kind": "binary", "binary": "claude"}])
    calls = []
    monkeypatch.setattr(dc, "running", lambda *a, **k: calls.append(1) or {"claude": {"ana"}})
    assert fake_agent(running=False).ai_inventory() == [{"kind": "binary", "binary": "claude"}]
    assert calls == []
    a = fake_agent(running=True)
    assert a.ai_inventory() == [{"kind": "binary", "binary": "claude"},
                                {"kind": "process", "process": "claude", "users": ["ana"]}]
    a._disc_sent = (a._disc_pending, time.time())
    assert a.ai_inventory() is None                           # sampled again too soon, unchanged
    assert calls == [1]


def test_a_new_tool_running_changes_the_report(monkeypatch):
    monkeypatch.setattr(dc, "collect", lambda *a, **k: [])
    seen = [{"claude": {"ana"}}]
    monkeypatch.setattr(dc, "running", lambda *a, **k: seen[-1])
    a = fake_agent(running=True)
    assert a.ai_inventory()
    a._disc_sent = (a._disc_pending, time.time())
    seen.append({"Cursor": {"ana"}})
    a._running.sampled_at = 0                                 # next sample
    out = a.ai_inventory()
    assert {o["process"] for o in out} == {"claude", "Cursor"}


# ── the server ───────────────────────────────────────────────────────


def heartbeat(observations, hostname="ana-mbp"):
    import api.routes_devices as rd
    app = FastAPI()
    app.include_router(rd.router)
    with patch.object(rd.dv, "caller_device", return_value=(T, "dev-1", {"hostname": hostname})), \
            patch.object(rd.dv, "heartbeat", return_value={}):
        return TestClient(app).post("/v1/devices/heartbeat", json={"state": "ok", "ai_inventory": observations})


def test_process_observations_record_running_devices_and_users(store):
    r = heartbeat([{"kind": "process", "process": "Cursor", "users": ["ana", "bob"]},
                   {"kind": "process", "process": "not-a-catalog-tool", "users": ["ana"]},
                   {"kind": "process", "process": "cursor", "users": ["ana"]}])
    assert r.status_code == 204
    e = inv.get(T, "catalog:cursor")
    assert e["sources"] == ["device_agent"] and e["last_running"] >= int(time.time()) - 5
    assert e["running"] == {"device": 1, "user": 2}
    assert set(inv.running_subjects(T, "catalog:cursor")) == {"device:ana-mbp", "user:ana", "user:bob"}
    assert set(inv.subjects(T, "catalog:cursor")) == {"device:ana-mbp"}
    assert [x["id"] for x in inv.all_entries(T)] == ["catalog:cursor"]


def test_running_users_follow_the_hashing_rule_and_cap(store, monkeypatch):
    monkeypatch.setenv("SHIELD_DISCOVERY_HASH_USERS", "true")
    inv.record(T, "device_agent", [{"kind": "process", "process": "claude", "subject": {"type": "device", "id": "m1"},
                                    "users": [f"u{i}" for i in range(25)] + [7, ""]}])
    subs = inv.running_subjects(T, "catalog:claude-code")
    users = [s for s in subs if s.startswith("user:")]
    assert len(users) == inv.RUNNING_USERS_MAX and all(s.startswith("user:h:") for s in users)


def test_the_running_filter_and_summary(store):
    now = int(time.time())
    inv.record(T, "device_agent", [{"kind": "binary", "binary": "codex", "subject": {"type": "device", "id": "m1"}},
                                   {"kind": "process", "process": "claude", "subject": {"type": "device", "id": "m1"}}])
    inv.record(T, "device_agent", [{"kind": "process", "process": "Cursor", "seen_at": now - 2 * 86400,
                                    "subject": {"type": "device", "id": "m1"}}], now=now)
    out = inv.listing(T, running="true")
    assert [e["id"] for e in out["entries"]] == ["catalog:claude-code"]
    assert out["summary"]["running_today"] == 1
    assert len(inv.listing(T)["entries"]) == 3


def test_entries_without_running_data_are_unchanged(store):
    inv.record(T, "device_agent", [{"kind": "binary", "binary": "codex", "subject": {"type": "device", "id": "m1"}}])
    e = inv.get(T, "catalog:codex")
    assert "last_running" not in e and "running" not in e
    assert inv.running_subjects(T, "catalog:codex") == {}


def test_the_admin_routes_show_running(store):
    from api.routes_discovery import router
    app = FastAPI()

    @app.middleware("http")
    async def _tenant(request: Request, call_next):
        request.state.tenant_id = T
        return await call_next(request)
    app.include_router(router)
    c = TestClient(app)
    inv.record(T, "device_agent", [{"kind": "process", "process": "Claude", "users": ["ana"],
                                    "subject": {"type": "device", "id": "m1"}}])
    lst = c.get("/v1/tenant/me/discovery/inventory?running=true").json()
    assert [e["id"] for e in lst["entries"]] == ["catalog:claude"]
    d = c.get("/v1/tenant/me/discovery/inventory/catalog:claude").json()
    assert d["running_total"] == 2 and {x["subject"] for x in d["running_list"]} == {"device:m1", "user:ana"}


# ── the policy switch ────────────────────────────────────────────────


def test_the_running_switch_is_opt_in_and_stored_only_when_on():
    from core.dlp.device_policy import PolicyError, policy_hash, validate_policy
    before = validate_policy({"discovery": {"enabled": True, "blocked_hosts": []}})
    off = validate_policy({"discovery": {"enabled": True, "running": False, "blocked_hosts": []}})
    assert "running" not in off["discovery"] and policy_hash(off) == policy_hash(before)
    on = validate_policy({"discovery": {"enabled": True, "running": True}})
    assert on["discovery"]["running"] is True
    for bad in ({"enabled": False, "running": True}, {"enabled": True, "running": "yes"}):
        with pytest.raises(PolicyError):
            validate_policy({"discovery": bad})
