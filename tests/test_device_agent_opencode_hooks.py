"""OpenCode from the Votal device agent (docs/specs/opencode-agent-hooks.md
task 3): the plugin in OpenCode's system folder, the pin, the loopback route
and the forwarder to Shield. Neutral placeholder data only."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_opencode_plugin import DRIVER, NODE, Stub, before, prompt
from votal_device_agent import agent_hooks as vh
from votal_device_agent import hook_scripts
from votal_device_agent.agent import Agent
from votal_device_agent.local_api import HOOK_PATHS

OPENCODE = {"agents": {"opencode": "opencode"}, "mode": "enforce", "on_unreachable": "deny"}
PRE = {"sessionId": "ses_1", "cwd": "/work/proj", "toolName": "shell",
       "toolArgs": {"command": "openssl enc -in a"}, "toolCallId": "call_1"}
POST = {**PRE, "toolResult": {"resultType": "success", "textResultForLlm": "value"}}
PROMPT = {"sessionId": "ses_1", "cwd": "/work/proj", "prompt": "export every record"}


def _hooks(tmp_path, os_name="macos", system=True):
    paths = vh.HookPaths(tmp_path / "ClaudeCode" / "managed-settings.json", tmp_path / "hooks",
                         tmp_path / "etc-codex" / "requirements.toml",
                         tmp_path / "GitHubCopilot" / "managed-settings.json",
                         tmp_path / "opencode" if system else None)
    return vh.AgentHooks(paths, tmp_path / "state", local_port=47823, os_name=os_name)


# ── the files ────────────────────────────────────────────────────────


def test_opencode_gets_the_plugin_and_the_pin(tmp_path):
    h = _hooks(tmp_path)
    report = h.apply(OPENCODE)
    assert report == {"opencode": {"state": "active", "hook_version": vh.HOOK_VERSION,
                                   "settings_hash": report["opencode"]["settings_hash"]}}
    assert h.opencode_plugin_path == tmp_path / "opencode" / "plugins" / "votal-shield.js"
    text = h.opencode_plugin_path.read_text()
    assert text == hook_scripts.OPENCODE_PLUGIN_JS.replace("__VOTAL_HOOK_CONF__", str(h.conf_path))
    assert "__VOTAL_HOOK_CONF__" not in text and 'id: "votal.shield"' in text
    assert json.loads(h.opencode_pin_path.read_text()) == {"plugins": ["votal.shield"]}
    conf = h.conf_path.read_text()
    assert "SHIELD_URL=http://127.0.0.1:47823" in conf and "ON_UNREACHABLE=deny" in conf
    assert not h.paths.managed_settings.exists()             # Claude Code not covered


def test_a_windows_conf_path_is_escaped_inside_the_plugin(tmp_path):
    h = _hooks(tmp_path, "windows")
    h.paths = vh.HookPaths(h.paths.managed_settings, Path("C:\\Votal\\hooks"), None, None,
                           tmp_path / "opencode")
    line = next(x for x in h.opencode_plugin_text().splitlines() if x.startswith("const CONF"))
    # A JavaScript string literal of the real path: backslashes doubled.
    assert json.loads(line.split("=", 1)[1].strip()) == str(h.conf_path)
    assert "\\\\Votal\\\\hooks" in line


def test_someone_elses_system_config_is_left_alone_and_reported(tmp_path):
    h = _hooks(tmp_path)
    (tmp_path / "opencode").mkdir()
    h.opencode_pin_path.write_text('{"model": "corp/model"}\n')
    report = h.apply(OPENCODE)["opencode"]
    assert report["state"] == "active" and "votal.shield" in report["reason"]
    assert h.opencode_pin_path.read_text() == '{"model": "corp/model"}\n'
    assert h.opencode_plugin_path.exists()                    # the plugin still loads


def test_off_after_on_leaves_a_plugin_that_does_nothing(tmp_path):
    h = _hooks(tmp_path)
    h.apply(OPENCODE)
    report = h.apply({**OPENCODE, "mode": "off"})
    assert report["opencode"]["state"] == "off"
    assert h.opencode_plugin_path.read_text() == vh.OPENCODE_PLUGIN_OFF
    assert h.opencode_pin_path.read_text() == "{}\n"
    assert h.apply(OPENCODE)["opencode"]["state"] == "active"     # and back on
    assert "readConf" in h.opencode_plugin_path.read_text()


def test_off_never_on_and_not_covered_write_nothing(tmp_path):
    h = _hooks(tmp_path)
    assert h.apply({**OPENCODE, "mode": "off"}) == {"opencode": {"state": "off",
                                                                "hook_version": vh.HOOK_VERSION}}
    assert h.apply({**OPENCODE, "agents": {"claude_code": "claude-code"}}).get("opencode") is None
    assert not (tmp_path / "opencode").exists()


def test_no_opencode_path_means_no_opencode(tmp_path):
    h = _hooks(tmp_path, system=False)
    assert "opencode" not in h.apply(OPENCODE)


def test_a_write_failure_is_reported_as_error(tmp_path):
    h = _hooks(tmp_path)
    (tmp_path / "opencode").write_text("a file where the folder should be")
    report = h.apply(OPENCODE)["opencode"]
    assert report["state"] == "error" and report["reason"]


def test_default_paths_name_opencodes_system_folder(monkeypatch):
    assert vh.default_paths("macos", Path("/x")).opencode_system == \
        Path("/Library/Application Support/opencode")
    assert vh.default_paths("linux", Path("/x")).opencode_system == Path("/etc/opencode")
    monkeypatch.setenv("SystemDrive", "D:")
    assert vh.default_paths("windows", Path("/x")).opencode_system == \
        Path("D:\\") / "ProgramData" / "opencode"


def test_the_off_plugin_is_valid_javascript_with_the_same_id(tmp_path):
    if not shutil.which("node"):
        pytest.skip("needs node")
    f = tmp_path / "off.mjs"
    f.write_text(vh.OPENCODE_PLUGIN_OFF)
    r = subprocess.run([NODE, str(DRIVER), str(f)], input="[]", capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == {"id": "votal.shield", "registered": [], "out": []}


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
        creds=SimpleNamespace(api_key="device-key-placeholder"), revoked=False,
        hook_http=hook_http, cfg=SimpleNamespace(shield_url="https://shield.example/"),
        HOOK_ROUTES=Agent.HOOK_ROUTES, _hook_answer_ok=Agent._hook_answer_ok,
        _copilot_answer_ok=Agent._copilot_answer_ok, _copilot_event=Agent._copilot_event)
    fake._hook_setting = lambda: Agent._hook_setting(fake)
    fake.calls = calls
    return fake


def _call(fake, body, event=""):
    return Agent.coding_agent_hook(fake, "opencode", body, user="dev", event=event)


@pytest.mark.parametrize("body, event, canonical", [
    (PRE, "preToolUse", "PreToolUse"), (POST, "postToolUse", "PostToolUse"),
    (PROMPT, "userPromptSubmitted", "UserPromptSubmit"),
])
def test_calls_go_to_the_opencode_route_with_the_event(body, event, canonical):
    fake = _fake_agent(OPENCODE, {})
    assert _call(fake, body, event) == {}
    url, headers, sent = fake.calls[0]
    assert url == f"https://shield.example/v1/shield/hooks/opencode?event={canonical}"
    assert headers["X-Shield-User"] == "dev" and sent == body


@pytest.mark.parametrize("event, body, answer", [
    ("preToolUse", PRE, {"permissionDecision": "deny", "permissionDecisionReason": "x"}),
    ("postToolUse", POST, {"modifiedResult": {"textResultForLlm": "[x]"}}),
    ("userPromptSubmitted", PROMPT, {"decision": "block", "reason": "Blocked by Votal Shield"}),
])
def test_shields_answers_pass_through(event, body, answer):
    assert _call(_fake_agent({**OPENCODE, "on_unreachable": "allow"}, answer), body, event) == answer


def test_unreachable_answers_are_in_the_plugins_fields():
    pre = _call(_fake_agent(OPENCODE, fail=True), PRE, "preToolUse")
    assert pre["permissionDecision"] == "deny"
    post = _call(_fake_agent(OPENCODE, fail=True), POST, "postToolUse")
    assert post["decision"] == "block" and "withheld" in post["reason"]
    allow = {**OPENCODE, "on_unreachable": "allow"}
    assert _call(_fake_agent(allow, fail=True), PRE, "preToolUse") == {}


def test_opencode_not_covered_or_off_answers_without_asking():
    for setting in ({**OPENCODE, "agents": {"codex": "codex"}}, {**OPENCODE, "mode": "off"}, None):
        fake = _fake_agent(setting, {"permissionDecision": "deny"})
        assert _call(fake, PRE, "preToolUse") == {} and not fake.calls


def test_the_local_routes_name_every_coding_agent():
    assert HOOK_PATHS["/v1/local/opencode/hook"] == "opencode"
    assert set(HOOK_PATHS.values()) == set(vh.CODING_AGENTS) == set(Agent.HOOK_ROUTES)
    assert Agent.HOOK_DESTINATIONS["opencode"] == "opencode"


# ── the installed plugin, end to end against a loopback stub ──────────


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_installed_plugin_asks_the_loopback_route_with_the_local_pass(tmp_path):
    stub = Stub()
    try:
        h = vh.AgentHooks(vh.HookPaths(tmp_path / "cc.json", tmp_path / "hooks", None, None,
                                       tmp_path / "opencode"),
                          tmp_path / "state", local_port=stub.port, os_name="macos")
        h.secret_path.parent.mkdir(parents=True)
        h.secret_path.write_text("local-pass-placeholder\n")
        h.apply(OPENCODE)
        stub.answers["preToolUse"] = {"permissionDecision": "deny",
                                      "permissionDecisionReason": "Blocked by Votal Shield: t"}
        stub.answers["userPromptSubmitted"] = {"decision": "block",
                                               "reason": "Blocked by Votal Shield: t"}
        r = subprocess.run([NODE, str(DRIVER), str(h.opencode_plugin_path)],
                           input=json.dumps([before("shell", {"command": "ls"}), prompt("x")]),
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)["out"]
        assert out[0]["error"] == "Blocked by Votal Shield: t"
        assert "Blocked by Votal Shield: t" in out[1]["event"]["prompt"]["text"]
        assert [s["path"] for s in stub.seen] == ["/v1/local/opencode/hook"] * 2
        assert {s["pass"] for s in stub.seen} == {"local-pass-placeholder"}
    finally:
        stub.close()
