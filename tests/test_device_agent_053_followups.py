"""Agent 0.5.3 follow-ups (docs/specs/device-agent-053-windows.md, tasks 2, 5,
6 and 9 to 12): Windows discovery, the inventory, the portal, the traffic
signal and pinned apps in the heartbeat, AI sites seen by the proxy, and the
on-laptop model's pin and refusal memory."""
from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from core.discovery import catalog as cat
from core.discovery import governed as gov
from core.discovery import inventory as inv
from core.dlp import device_policy, devices
from votal_device_agent import discovery
from votal_device_agent.agent import Agent
from votal_device_agent.platform import ollama

REPO = Path(__file__).resolve().parent.parent
T = "followups-acme"
BUNDLE = cat.device_bundle()


# ── fix 9 and 10: Windows discovery ──────────────────────────────────


def _tasklist(rows):
    out = "".join(f'"{name}","1","Console","1","10 K","Running","LAPTOP\\\\{user}","0:00:01","t"\r\n'
                  for name, user in rows)
    return lambda cmd, timeout=None: (0, out.encode(), b"")


def test_claude_desktop_runs_as_lower_case_claude_exe_and_is_found():
    # Electron: many processes, all claude.exe.
    run = _tasklist([("claude.exe", "asha")] * 19 + [("CHATGPT.EXE", "asha"), ("notepad.exe", "asha")])
    found = discovery.running(BUNDLE, os_name="windows", run=run)
    assert set(found) == {"Claude", "ChatGPT"}          # the catalog's own names
    assert cat.match_process("Claude")["id"] == "claude"
    assert cat.match_process("ChatGPT")["id"] == "chatgpt"


def test_one_claude_exe_is_the_claude_code_cli():
    run = _tasklist([("claude.exe", "asha")])
    found = discovery.running(BUNDLE, os_name="windows", run=run)
    assert set(found) == {"claude"} and cat.match_process("claude")["id"] == "claude-code"


def test_case_stays_exact_on_macos():
    run = lambda cmd, timeout=None: (0, b"  1 asha /Applications/x/claude\n", b"")  # noqa: E731
    assert "Claude" not in (discovery.running(BUNDLE, os_name="macos", run=run) or {})


def test_claude_in_appdata_local_and_chatgpt_from_the_store_are_found(tmp_path):
    local = tmp_path / "Users" / "asha" / "AppData" / "Local"
    (local / "AnthropicClaude" / "app-6.1.0").mkdir(parents=True)
    (local / "AnthropicClaude" / "app-6.1.0" / "claude.exe").write_text("")
    store = tmp_path / "WindowsApps"
    (store / "OpenAI.Codex_1.0.0.0_x64__2p2nqsd0c76g0").mkdir(parents=True)
    (store / "Microsoft.Paint_1.0_x64__8wekyb3d8bbwe").mkdir()
    obs = discovery.collect(BUNDLE, os_name="windows", homes=[], program_dirs=[],
                            local_dirs=[local], store_dir=store, port_open=lambda p: False)
    apps = {o["app_id"] for o in obs if o["kind"] == "app"}
    assert apps == {"claude.exe", "OpenAI.Codex"}
    assert cat.match_field("app_ids", "claude.exe")["id"] == "claude"
    assert cat.match_field("app_ids", "OpenAI.Codex")["id"] == "chatgpt"


def test_a_store_folder_that_cannot_be_listed_is_skipped(tmp_path):
    missing = tmp_path / "WindowsApps-no-access"
    obs = discovery.collect(BUNDLE, os_name="windows", homes=[], program_dirs=[],
                            local_dirs=[], store_dir=missing, port_open=lambda p: False)
    assert [o for o in obs if o["kind"] == "app"] == []


# ── fix 12: hook agents and laptop finds are one entry ───────────────


@pytest.fixture
def store(monkeypatch):
    import storage.tenant_store as ts
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    ts._fallback_store.clear()
    inv._shield_sync.clear()
    yield ts
    ts._fallback_store.clear()


def _ev(registered=(), seen=()):
    return {"registered": set(registered), "seen_agents": set(seen), "routes": [], "ai_hosts": [],
            "guarded": {}, "hooked": False}


def test_the_claude_code_hook_agent_lands_on_the_catalog_entry(store):
    ev = _ev({"claude-code"}, {"claude-code"})
    inv.record(T, "device_agent", [{"kind": "binary", "binary": "claude"}], ev=ev)
    inv.record(T, "shield", [{"kind": "agent", "name": "claude-code"}], ev=ev)
    rows = {r["id"]: r for r in inv.all_entries(T)}
    assert "agent:claude-code" not in rows
    e = rows["catalog:claude-code"]
    assert e["signals"]["agents"] == ["claude-code"]
    assert e["governed"] is True and "guard_path" in e["governed_by"]
    assert set(e["sources"]) == {"device_agent", "shield"}


def test_an_unlinked_agent_keeps_its_own_row(store):
    inv.record(T, "shield", [{"kind": "agent", "name": "payments-bot"}], ev=_ev())
    assert inv.get(T, "agent:payments-bot") is not None


def test_a_hook_agent_not_seen_lately_does_not_govern():
    e = {"id": "catalog:codex", "kind": "agent", "signals": {"agents": ["codex"]}}
    assert gov.compute(e, _ev({"codex"}, set()), cat.by_id()["codex"])[0] is False


def test_rows_from_before_the_link_are_folded_with_their_review(store):
    ev = _ev()
    old = {"id": "agent:claude-code", "kind": "agent", "name": "claude-code", "vendor": "",
           "catalog_id": None, "signals": {}, "sources": ["shield"], "subjects": {},
           "first_seen": 100, "last_seen": 200, "governed": False, "governed_by": [],
           "status": "sanctioned", "owner": "platform team", "note": "approved in Q3"}
    inv._put(T, old)
    inv.record(T, "device_agent", [{"kind": "binary", "binary": "claude", "seen_at": 300}],
               ev=ev, now=400)
    assert inv.fold_linked_agents(T) == 1
    e = inv.get(T, "catalog:claude-code")
    assert (e["status"], e["owner"], e["note"]) == ("sanctioned", "platform team", "approved in Q3")
    assert e["first_seen"] == 100 and "shield" in e["sources"]
    assert inv.get(T, "agent:claude-code") is None
    assert inv.fold_linked_agents(T) == 0


# ── fix 15: the cards follow the filters ─────────────────────────────


def test_the_cards_count_what_the_filters_show(store):
    ev = _ev()
    inv.record(T, "device_agent", [{"kind": "binary", "binary": "claude"},
                                   {"kind": "binary", "binary": "codex"},
                                   {"kind": "app", "app_id": "Cursor.exe"}], ev=ev)
    every = inv.listing(T)
    assert every["summary"]["entries"] == 3 and every["summary"]["filtered"] is False
    agents = inv.listing(T, kind="agent")
    assert agents["summary"]["entries"] == 2 == agents["total"]
    assert agents["summary"]["filtered"] is True and agents["summary"]["organization_entries"] == 3


# ── fix 11, 14 and 15 in the portal ──────────────────────────────────


def test_the_portal_has_the_switches_the_warning_and_the_filtered_note():
    html = (REPO / "static" / "tenant.html").read_text(encoding="utf-8")
    assert 'id="dd-discovery"' in html and "function ddRenderDiscovery" in html
    for key in ("'enabled'", "'running'", "'posture'"):
        assert key in html[html.index("const DD_DISCOVERY"):html.index("function ddRenderDiscovery")]
    assert "function ddFleetWarning" in html and "agent_hooks.fleets" in html
    assert "Filtered view." in html and "organization_entries" in html
    assert "Proxy set, no AI traffic seen in 24 h" in html and "Pinned apps:" in html


# ── fix 2 and 7: traffic and pinned apps in the heartbeat ────────────


def test_shield_reads_traffic_and_pinned_and_drops_bad_values():
    assert devices._traffic_state({"last_intercept_at": 5}) == {"last_intercept_at": 5}
    assert devices._traffic_state({"last_intercept_at": None}) == {"last_intercept_at": None}
    assert devices._traffic_state({"last_intercept_at": "x"}) is None
    rows = devices._pinned_state([{"host": "chatgpt.com", "count": 8, "last_at": 9, "action": "block"},
                                  {"host": "bad host!", "count": 1, "last_at": 1},
                                  {"host": "claude.ai", "count": True, "last_at": 1}])
    assert rows == [{"host": "chatgpt.com", "count": 8, "last_at": 9, "action": "block"}]


def test_idle_needs_a_day_of_running_and_no_traffic():
    now = 10_000_000
    base = {"at": now, "capture": {"state": "ok"}, "agent_started_at": now - 2 * 86400}
    assert devices.capture_idle({**base, "traffic": {"last_intercept_at": None}}, now)
    assert devices.capture_idle({**base, "traffic": {"last_intercept_at": now - 2 * 86400}}, now)
    assert not devices.capture_idle({**base, "traffic": {"last_intercept_at": now - 60}}, now)
    assert not devices.capture_idle({**base, "agent_started_at": now - 3600,
                                     "traffic": {"last_intercept_at": None}}, now)
    assert not devices.capture_idle(base, now)                   # older agent: no traffic field
    row = devices._row("dev_1", {"fleet": "f"}, {**base, "traffic": {"last_intercept_at": None},
                                                 "pinned": [{"host": "chatgpt.com"}]}, now, 3600)
    assert row["capture"]["idle"] is True and row["pinned"] == [{"host": "chatgpt.com"}]


def test_new_heartbeat_fields_stay_outside_capture():
    """Shield refuses unknown fields inside `capture`: the new data must be
    top-level so a laptop upgraded before Shield still reports."""
    src = (REPO / "packages" / "votal-device-agent" / "votal_device_agent" / "agent.py").read_text()
    assert 'out["traffic"] = {"last_intercept_at"' in src
    assert 'out["capture"]["' not in src
    with pytest.raises(devices.DeviceError):
        devices._capture_state({"state": "ok", "last_intercept_at": 1})


def test_the_proxy_counts_refusals_per_host():
    pytest.importorskip("mitmproxy")
    from votal_device_agent.proxy import DeviceProxyAddon
    engine = SimpleNamespace(is_ai_host=lambda h: True, pinned_action=lambda h: "block",
                             note=lambda *a: None, _count=lambda *a: None)
    addon = DeviceProxyAddon(engine, clock=lambda: 1000.0)
    data = SimpleNamespace(conn=SimpleNamespace(
        sni="chatgpt.com", error="The client does not trust the proxy's certificate for chatgpt.com"))
    addon.tls_failed_client(data)
    addon.tls_failed_client(data)
    assert addon.pinned == {"chatgpt.com": {"host": "chatgpt.com", "count": 2, "last_at": 1000,
                                            "action": "block"}}


# ── fix 16: AI sites seen by the proxy ───────────────────────────────


def test_ai_sites_are_reported_as_hosts_for_today_only():
    now = 20 * 86400 + 5000
    fake = SimpleNamespace(proxy=SimpleNamespace(addon=SimpleNamespace(_last_ok={
        "chatgpt.com": now - 60, "claude.ai": now - 86400})))
    assert Agent.ai_sites_today(fake, now) == [{"kind": "domain", "domain": "chatgpt.com"}]
    assert Agent.ai_sites_today(SimpleNamespace(), now) == []


# ── fix 5: the on-laptop model ───────────────────────────────────────


def test_the_default_pin_is_the_build_that_runs_and_its_ollama_is_bundled():
    m = device_policy.DEFAULT_MODEL
    assert m["digest"] == "sha256:abc31fdb0bf52506cc47091145ac19c4cfb509b73a6841789324f9e32200c099"
    lock = json.loads((REPO / "packages" / "votal-device-agent" / "packaging" / "ollama.lock").read_text())
    assert lock["version"] == m["min_ollama"] == "0.40.16"


class FakeOllama(ollama.OllamaSupervisor):
    url = "http://x"

    def __init__(self, models, pull_error=None):
        self.models, self.calls, self.pull_error = models, [], pull_error

    def _api(self, method, path, body=None, timeout=10.0):
        self.calls.append(path)
        if path == "/api/tags":
            return {"models": [{"name": n, "digest": d} for n, d in self.models.items()]}
        if path == "/api/pull":
            if self.pull_error:
                raise urllib.error.HTTPError(self.url, self.pull_error, "x", {}, io.BytesIO(b""))
            self.models["tev1:0.8b"] = "abc"
            return {}
        if path == "/api/delete":
            self.models.pop("tev1:0.8b", None)
        return {}


def test_a_refused_build_is_not_pulled_again_until_the_pin_changes(tmp_path):
    f = tmp_path / "model_refused.json"
    o = FakeOllama({})
    assert o.ensure_model("tev1:0.8b", "sha256:def", refused_path=f) == "model_mismatch"
    assert o.calls.count("/api/pull") == 1 and "/api/delete" in o.calls
    row = ollama.load_refused(f)["tev1:0.8b"]
    assert row["digest"] == "sha256:abc" and row["reason"] == "digest_mismatch"
    o.calls.clear()
    assert o.ensure_model("tev1:0.8b", "sha256:def", refused_path=f) == "model_mismatch"
    assert o.calls == []                                     # nothing pulled
    assert o.ensure_model("tev1:0.8b", "sha256:abc", refused_path=f) == "pulled"   # new pin


def test_412_means_ollama_is_too_old(tmp_path):
    f = tmp_path / "model_refused.json"
    o = FakeOllama({}, pull_error=412)
    assert o.ensure_model("tev1:0.8b", "sha256:def", refused_path=f) == "model_unsupported"
    assert ollama.load_refused(f)["tev1:0.8b"]["reason"] == "ollama_too_old"
    o.calls.clear()
    assert o.ensure_model("tev1:0.8b", "sha256:def", refused_path=f) == "model_unsupported"
    assert "/api/pull" not in o.calls


def test_status_says_why_the_model_was_refused(tmp_path):
    ollama.save_refused(tmp_path / ollama.REFUSED_FILE, "tev1:0.8b",
                        {"pin": "def", "digest": "sha256:abc", "reason": "digest_mismatch", "at": 1})
    fake = SimpleNamespace(engine=SimpleNamespace(policy={"model": {"name": "tev1:0.8b"}}),
                           cfg=SimpleNamespace(state_dir=str(tmp_path)))
    assert Agent.model_refused(fake)["reason"] == "digest_mismatch"
