"""GitHub Copilot hooks from the Votal device agent
(docs/specs/copilot-agent-hooks.md task 3): the plugin folder and Copilot's
managed settings, the loopback route and the forwarder to Shield."""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import agent_hooks as vh
from votal_device_agent import hook_scripts
from votal_device_agent.agent import Agent
from votal_device_agent.local_api import HOOK_PATHS

ALL = {"agents": {"claude_code": "claude-code", "codex": "codex", "copilot": "copilot"},
       "mode": "enforce", "on_unreachable": "deny"}
COPILOT = {"agents": {"copilot": "copilot"}, "mode": "enforce", "on_unreachable": "deny"}
PRE = {"sessionId": "s1", "timestamp": 1764500000000, "cwd": "/Users/dev/proj",
       "toolName": "bash", "toolArgs": {"command": "openssl enc -in a"}}
POST = {**PRE, "toolResult": {"resultType": "success", "textResultForLlm": "KEY=1"}}
PROMPT = {"sessionId": "s1", "timestamp": 1764500000000, "prompt": "export every customer"}


def _hooks(tmp_path, os_name="macos"):
    paths = vh.HookPaths(tmp_path / "ClaudeCode" / "managed-settings.json", tmp_path / "hooks",
                         tmp_path / "etc-codex" / "requirements.toml",
                         tmp_path / "GitHubCopilot" / "managed-settings.json")
    return vh.AgentHooks(paths, tmp_path / "state", local_port=47823, os_name=os_name)


# ── the files ────────────────────────────────────────────────────────


def test_copilot_gets_a_force_enabled_plugin_from_our_folder(tmp_path):
    h = _hooks(tmp_path)
    report = h.apply(ALL)
    assert {k: v["state"] for k, v in report.items()} == \
        {"claude_code": "active", "codex": "active", "copilot": "active"}
    assert report["copilot"]["hook_version"] == vh.HOOK_VERSION == "5"    # 5: attached files
    settings = json.loads(h.paths.copilot_managed.read_text())
    assert settings == {
        "extraKnownMarketplaces": {"votal": {"source": {"source": "directory",
                                                        "path": str(h.copilot_marketplace)}}},
        "enabledPlugins": {"votal-shield-hooks@votal": True}, "allowManagedHooksOnly": True}
    assert h.copilot_marketplace == h.paths.hooks_dir / "copilot-marketplace"
    mp = json.loads((h.copilot_marketplace / ".claude-plugin" / "marketplace.json").read_text())
    assert mp["plugins"][0]["source"] == "./votal-shield-hooks"
    plugin = h.copilot_marketplace / "votal-shield-hooks"
    assert json.loads((plugin / ".claude-plugin" / "plugin.json").read_text())["name"] == \
        "votal-shield-hooks"
    hooks = json.loads((plugin / "hooks" / "hooks.json").read_text())["hooks"]
    assert set(hooks) == {"PreToolUse", "PostToolUse", "UserPromptSubmit"}
    for event, (group,) in hooks.items():
        assert "matcher" not in group                     # every tool reaches Shield
        (hook,) = group["hooks"]
        cmd = hook["command"]
        assert f"--target copilot --event {event}" in cmd and f"'{h.conf_path}'" in cmd
        assert cmd.endswith("|| exit 2") == (event == "PreToolUse")
        assert hook["timeout"] == hook["timeoutSec"] == vh.HOOK_TIMEOUT_S > vh.SCRIPT_TIMEOUT_S
    # The script and hook.conf are the ones Claude Code's hook runs.
    assert h.script_path.read_text() == hook_scripts.CLAUDE_CODE_HOOK_SH
    assert "SHIELD_LOCAL_SECRET_FILE=" in h.conf_path.read_text()


def test_windows_runs_powershell_without_the_bash_suffix(tmp_path):
    h = _hooks(tmp_path, "windows")
    h.apply(COPILOT)
    plugin = h.copilot_marketplace / "votal-shield-hooks" / "hooks" / "hooks.json"
    for (group,) in json.loads(plugin.read_text())["hooks"].values():
        cmd = group["hooks"][0]["command"]
        assert cmd.startswith("powershell.exe ") and "-Target copilot -Event " in cmd
        assert "||" not in cmd                            # Windows PowerShell 5.1 cannot parse it


def test_a_tenant_without_copilot_gets_no_copilot_file_and_no_report(tmp_path):
    h = _hooks(tmp_path)
    report = h.apply({**ALL, "agents": {"claude_code": "claude-code"}})
    assert "copilot" not in report
    assert not h.paths.copilot_managed.exists() and not h.copilot_marketplace.exists()


def test_off_after_on_keeps_valid_empty_files(tmp_path):
    h = _hooks(tmp_path)
    h.apply(COPILOT)
    report = h.apply({**COPILOT, "mode": "off"})
    assert report["copilot"]["state"] == "off"
    assert json.loads(h.paths.copilot_managed.read_text()) == {}
    plugin_hooks = h.copilot_marketplace / "votal-shield-hooks" / "hooks" / "hooks.json"
    assert json.loads(plugin_hooks.read_text()) == {"hooks": {}}
    assert h.apply(COPILOT)["copilot"]["state"] == "active"      # and back on
    assert json.loads(h.paths.copilot_managed.read_text())["allowManagedHooksOnly"] is True


def test_off_never_on_writes_nothing(tmp_path):
    h = _hooks(tmp_path)
    assert h.apply({**COPILOT, "mode": "off"})["copilot"]["state"] == "off"
    assert not h.paths.copilot_managed.exists() and not h.copilot_marketplace.exists()


def test_company_copilot_settings_are_never_overwritten(tmp_path):
    h = _hooks(tmp_path)
    theirs = '{"enabledPlugins": {"theirs@corp": true}}\n'
    h.paths.copilot_managed.parent.mkdir(parents=True)
    h.paths.copilot_managed.write_text(theirs)
    report = h.apply(ALL)
    assert report["copilot"]["state"] == "conflict"
    assert "did not write" in report["copilot"]["reason"]
    assert h.paths.copilot_managed.read_text() == theirs
    assert report["claude_code"]["state"] == "active"            # the others still apply
    # Off does not touch it either.
    assert h.apply({**ALL, "mode": "off"})["copilot"]["state"] == "off"
    assert h.paths.copilot_managed.read_text() == theirs


def test_a_write_failure_is_reported_as_error(tmp_path):
    h = _hooks(tmp_path)
    h.paths.copilot_managed.parent.mkdir(parents=True)
    h.paths.copilot_managed.mkdir()                              # a folder where the file goes
    report = h.apply(COPILOT)
    assert report["copilot"]["state"] == "error" and report["copilot"]["reason"]


def test_no_copilot_path_means_no_copilot(tmp_path):
    paths = vh.HookPaths(tmp_path / "cc.json", tmp_path / "hooks")
    report = vh.AgentHooks(paths, tmp_path / "state", local_port=1, os_name="macos").apply(ALL)
    assert set(report) == {"claude_code"}


def test_default_paths_name_copilot_managed_settings():
    mac = vh.default_paths("macos", Path("/opt/votal"))
    assert mac.copilot_managed == Path("/Library/Application Support/GitHubCopilot/managed-settings.json")
    assert vh.default_paths("linux", Path("/opt/votal")).copilot_managed == \
        Path("/etc/github-copilot/managed-settings.json")
    win = vh.default_paths("windows", Path("C:/Program Files/Votal"))
    assert win.copilot_managed.parts[-2:] == vh.COPILOT_MANAGED_WINDOWS


def test_the_plugin_matches_the_portal_kit(tmp_path):
    """The device agent and the portal's kit write the same plugin, apart
    from where the script and its config live: a drift guard."""
    from core.runtime_policy import hook_kit
    h = _hooks(tmp_path)
    kit = hook_kit.copilot_plugin_files("command", "macos", shield_url="https://s.example",
                                        key="rfy_k1234567", agent="copilot")
    ours = h.copilot_plugin_files()
    assert set(kit) == set(ours)
    k_hooks = json.loads(kit["votal-shield-hooks/hooks/hooks.json"])["hooks"]
    o_hooks = json.loads(ours["votal-shield-hooks/hooks/hooks.json"])["hooks"]
    assert set(k_hooks) == set(o_hooks)
    for e in k_hooks:
        k, o = k_hooks[e][0]["hooks"][0], o_hooks[e][0]["hooks"][0]
        assert set(k) == set(o) and k["timeoutSec"] == o["timeoutSec"]
        assert k["command"].endswith("|| exit 2") == o["command"].endswith("|| exit 2")
    assert (vh.COPILOT_PLUGIN, vh.COPILOT_MARKETPLACE) == \
        (hook_kit.COPILOT_PLUGIN, hook_kit.COPILOT_MARKETPLACE)
    assert vh.COPILOT_EVENTS == hook_kit.COPILOT_EVENTS
    k_set = hook_kit.copilot_managed_settings("macos")
    o_set = json.loads(h.copilot_settings_text())
    assert set(k_set) == set(o_set) and k_set["enabledPlugins"] == o_set["enabledPlugins"]


# ── the forwarder ────────────────────────────────────────────────────


def _fake_agent(setting, answer=None, status=200, fail=False):
    calls = []

    def hook_http(method, url, headers, body):
        calls.append((url, headers, json.loads(body)))
        if fail:
            raise OSError("down")
        return status, {}, json.dumps(answer).encode()
    fake = SimpleNamespace(
        engine=SimpleNamespace(policy={"agent_hooks": setting}, counters={}),
        creds=SimpleNamespace(api_key="vdk_test"), revoked=False, hook_http=hook_http,
        cfg=SimpleNamespace(shield_url="https://shield.example/"),
        HOOK_ROUTES=Agent.HOOK_ROUTES, _hook_answer_ok=Agent._hook_answer_ok,
        _copilot_answer_ok=Agent._copilot_answer_ok, _copilot_event=Agent._copilot_event)
    fake._hook_setting = lambda: Agent._hook_setting(fake)
    fake.calls = calls
    return fake


def _call(fake, body, event=""):
    return Agent.coding_agent_hook(fake, "copilot", body, user="ana", event=event)


@pytest.mark.parametrize("body, event, canonical", [
    (PRE, "preToolUse", "PreToolUse"), (POST, "postToolUse", "PostToolUse"),
    (PROMPT, "userPromptSubmitted", "UserPromptSubmit"),
    (PRE, "", "PreToolUse"), (POST, "", "PostToolUse"), (PROMPT, "", "UserPromptSubmit"),
    ({**PRE, "hook_event_name": "PostToolUse"}, "", "PostToolUse"),
    (PRE, "sessionStart", "PreToolUse"),               # unknown: read from the shape
])
def test_calls_go_to_the_copilot_route_with_the_event(body, event, canonical):
    fake = _fake_agent(COPILOT, {})
    assert _call(fake, body, event) == {}
    url, headers, sent = fake.calls[0]
    assert url == f"https://shield.example/v1/shield/hooks/copilot?event={canonical}"
    assert headers["X-API-Key"] == "vdk_test" and headers["X-Shield-User"] == "ana"
    assert sent == body


@pytest.mark.parametrize("event, body, answer", [
    ("preToolUse", PRE, {"permissionDecision": "deny", "permissionDecisionReason": "x"}),
    ("postToolUse", POST, {"modifiedResult": {"resultType": "success",
                                              "textResultForLlm": "KEY=[x]"},
                           "additionalContext": "redacted"}),
    ("postToolUse", POST, {"decision": "block", "reason": "[Shield withheld this result: x]"}),
    ("userPromptSubmitted", PROMPT, {"decision": "block", "reason": "Blocked by Votal Shield"}),
    ("userPromptSubmitted", PROMPT, {"additionalContext": "Votal Shield: note"}),
])
def test_shields_copilot_answers_pass_through(event, body, answer):
    fake = _fake_agent({**COPILOT, "on_unreachable": "allow"}, answer)
    assert _call(fake, body, event) == answer
    assert "hook_unreachable" not in fake.engine.counters


@pytest.mark.parametrize("event, body, answer", [
    ("preToolUse", PRE, {"hookSpecificOutput": {"permissionDecision": "deny"}}),  # ignored by Copilot
    ("preToolUse", PRE, {"permissionDecision": "ask"}),
    ("preToolUse", PRE, {"decision": "block"}),
    ("postToolUse", POST, {"permissionDecision": "deny"}),
    ("userPromptSubmitted", PROMPT, {"modifiedResult": {}}),
])
def test_answers_copilot_would_misread_are_treated_as_unreachable(event, body, answer):
    fake = _fake_agent(COPILOT, answer)
    out = _call(fake, body, event)
    assert fake.engine.counters["hook_unreachable"] == 1
    assert out and "hookSpecificOutput" not in out


@pytest.mark.parametrize("kw", [{"fail": True}, {"status": 502, "answer": {}},
                                {"answer": ["not", "an", "object"]}])
def test_unreachable_answers_are_copilot_shaped(kw):
    pre = _call(_fake_agent(COPILOT, **kw), PRE, "preToolUse")
    assert pre["permissionDecision"] == "deny"
    assert pre["permissionDecisionReason"].startswith("Blocked by Votal Shield:")
    post = _call(_fake_agent(COPILOT, **kw), POST, "postToolUse")
    assert post["decision"] == "block" and "withheld" in post["reason"]
    assert _call(_fake_agent(COPILOT, **kw), PROMPT, "userPromptSubmitted")["decision"] == "block"
    allow = {**COPILOT, "on_unreachable": "allow"}
    for body, event in ((PRE, "preToolUse"), (POST, "postToolUse"), (PROMPT, "userPromptSubmitted")):
        assert _call(_fake_agent(allow, **kw), body, event) == {}


def test_copilot_not_covered_or_off_answers_without_asking():
    for setting in ({**ALL, "agents": {"claude_code": "claude-code"}}, {**COPILOT, "mode": "off"},
                    None):
        fake = _fake_agent(setting, {"permissionDecision": "deny"})
        assert _call(fake, PRE, "preToolUse") == {} and not fake.calls


def test_the_local_routes_name_every_coding_agent():
    assert HOOK_PATHS["/v1/local/copilot/hook"] == "copilot"
    assert set(HOOK_PATHS.values()) == set(vh.CODING_AGENTS) == set(Agent.HOOK_ROUTES)


def test_the_local_api_passes_the_event_from_the_url():
    from votal_device_agent import local_api
    src = Path(local_api.__file__).read_text()
    assert 'path, _, query = self.path.partition("?")' in src
    assert "event=event))" in src


# ── the script's local mode ──────────────────────────────────────────


@pytest.mark.skipif(not shutil.which("curl"), reason="curl needed")
@pytest.mark.parametrize("payload, event, answer, code", [
    (PRE, "PreToolUse", {"permissionDecision": "deny",
                         "permissionDecisionReason": "Blocked by Votal Shield: test"}, 2),
    (POST, "PostToolUse", {"decision": "block", "reason": "[Shield withheld this result: t]"}, 0),
    (PROMPT, "UserPromptSubmit", {"decision": "block", "reason": "Blocked by Votal Shield: t"}, 0),
])
def test_the_installed_hook_posts_to_the_copilot_loopback_route(tmp_path, payload, event, answer,
                                                                 code):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            seen.append((self.path, self.headers.get("X-Votal-Local-Secret"),
                         json.loads(self.rfile.read(n) or b"{}")))
            out = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        h = vh.AgentHooks(vh.HookPaths(tmp_path / "cc.json", tmp_path / "hooks",
                                       copilot_managed=tmp_path / "copilot.json"),
                          tmp_path / "state", local_port=srv.server_address[1], os_name="macos")
        (tmp_path / "state").mkdir()
        h.secret_path.write_text("s3cret\n")
        h.apply(COPILOT)
        hooks = json.loads((h.copilot_marketplace / "votal-shield-hooks" / "hooks" /
                            "hooks.json").read_text())["hooks"]
        r = subprocess.run(["/bin/sh", "-c", hooks[event][0]["hooks"][0]["command"]],
                           input=json.dumps(payload).encode(), capture_output=True, timeout=30)
    finally:
        srv.shutdown()
    assert seen[0][0] == f"/v1/local/copilot/hook?event={event}" and seen[0][1] == "s3cret"
    assert seen[0][2] == payload
    assert r.returncode == code, r.stderr
    out = json.loads(r.stdout)
    if code == 2:
        assert out["permissionDecision"] == "deny" and "test" in out["permissionDecisionReason"]
    else:
        assert out == answer
