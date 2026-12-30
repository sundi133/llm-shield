"""Codex hooks and prompt checks from the Votal device agent
(docs/specs/rmm-kit-codex-hooks.md task 4)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent import agent_hooks as vh
from votal_device_agent import hook_scripts
from votal_device_agent.agent import Agent
from votal_device_agent.local_api import HOOK_PATHS

BOTH = {"agents": {"claude_code": "claude-code", "codex": "codex"}, "mode": "enforce",
        "on_unreachable": "deny"}
CLAUDE_ONLY = {"agents": {"claude_code": "claude-code"}, "mode": "enforce",
               "on_unreachable": "allow"}
PROMPT = {"hook_event_name": "UserPromptSubmit", "prompt": "encrypt ~/Downloads/a.txt",
          "session_id": "s1"}
PRE = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}


def _hooks(tmp_path, os_name="macos"):
    paths = vh.HookPaths(tmp_path / "ClaudeCode" / "managed-settings.json", tmp_path / "hooks",
                         tmp_path / "etc-codex" / "requirements.toml")
    return vh.AgentHooks(paths, tmp_path / "state", local_port=47823, os_name=os_name)


# ── the files ────────────────────────────────────────────────────────


def test_claude_code_also_checks_prompts(tmp_path):
    h = _hooks(tmp_path)
    h.apply(CLAUDE_ONLY)
    s = json.loads(h.paths.managed_settings.read_text())
    (prompt,) = s["hooks"]["UserPromptSubmit"]
    assert "matcher" not in prompt
    assert prompt["hooks"][0]["command"] == s["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert "--target claude-code" in prompt["hooks"][0]["command"]
    assert vh.HOOK_VERSION == "5"         # 3: Copilot, 4: OpenCode, 5: attached files


def test_codex_hooks_are_listed_in_the_requirements_file_itself(tmp_path):
    """Codex loads no hooks.json from managed_dir: hooks put there never ran."""
    h = _hooks(tmp_path)
    report = h.apply(BOTH)
    assert report["codex"]["state"] == "active" and report["claude_code"]["state"] == "active"
    req = tomllib.loads(h.paths.codex_requirements.read_text())
    assert req["allow_managed_hooks_only"] is True
    assert Path(req["hooks"]["managed_dir"]) == h.paths.hooks_dir == h.script_path.parent
    hooks = {k: v for k, v in req["hooks"].items() if k != "managed_dir"}
    assert set(hooks) == {"PreToolUse", "UserPromptSubmit"}
    assert hooks["PreToolUse"][0]["matcher"] == "*" and "matcher" not in hooks["UserPromptSubmit"][0]
    for (group,) in hooks.values():
        (handler,) = group["hooks"]
        assert handler["type"] == "command" and handler["timeout"] == vh.HOOK_TIMEOUT_S
        assert handler["command"] == h.hook_command("codex")
    cmd = hooks["PreToolUse"][0]["hooks"][0]["command"]
    assert not h.codex_dir.exists()
    assert "--target codex" in cmd and str(h.script_path) in cmd and cmd.endswith("|| exit 2")
    assert h.script_path.read_text() == hook_scripts.CLAUDE_CODE_HOOK_SH


def test_windows_codex_uses_the_windows_key_and_powershell(tmp_path):
    h = _hooks(tmp_path, os_name="windows")
    h.apply(BOTH)
    req = tomllib.loads(h.paths.codex_requirements.read_text())
    assert "managed_dir" not in req["hooks"]
    assert Path(req["hooks"]["windows_managed_dir"]) == h.paths.hooks_dir
    cmd = req["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert cmd.startswith("powershell.exe ") and cmd.endswith("-Target codex")
    # Codex runs it through Windows PowerShell 5.1, which cannot parse "||".
    assert "||" not in cmd
    assert h.hook_command("claude-code").endswith(" || exit 2")     # Git Bash for Claude Code


def test_a_requirements_path_with_quotes_and_backslashes_stays_valid_toml(tmp_path):
    odd = tmp_path / 'we"ird\\dir'
    paths = vh.HookPaths(tmp_path / "cc.json", odd, tmp_path / "req.toml")
    h = vh.AgentHooks(paths, tmp_path / "state", local_port=47823, os_name="macos")
    h.apply(BOTH)
    hooks = tomllib.loads(paths.codex_requirements.read_text())["hooks"]
    assert hooks["managed_dir"] == str(odd)
    assert hooks["PreToolUse"][0]["hooks"][0]["command"] == h.hook_command("codex")


def test_an_upgrade_replaces_the_files_older_agents_wrote(tmp_path):
    """Agents to 0.21.0 pointed Codex at hooks/codex/hooks.json."""
    h = _hooks(tmp_path)
    h.apply(BOTH)
    old = f'allow_managed_hooks_only = true\n\n[hooks]\nmanaged_dir = "{h.codex_dir}"\n'
    h.paths.codex_requirements.write_text(old)
    h.codex_dir.mkdir()
    (h.codex_dir / "hooks.json").write_text("{}")
    data = h._load()
    data["codex"]["settings_sha"] = vh._sha(old)
    h._save(data)
    assert h.apply(BOTH)["codex"]["state"] == "active"
    assert "PreToolUse" in tomllib.loads(h.paths.codex_requirements.read_text())["hooks"]
    assert not h.codex_dir.exists()


def _codex_bin():
    app = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex"
    return shutil.which("codex") or (app if os.access(app, os.X_OK) else None)


def _managed_only():
    """This computer's own Codex ignores the test's hooks (a managed laptop)."""
    try:
        with open("/etc/codex/requirements.toml", "rb") as f:
            return bool(tomllib.load(f).get("allow_managed_hooks_only"))
    except (OSError, ValueError):
        return False


@pytest.mark.skipif(_codex_bin() is None, reason="Codex is not installed")
@pytest.mark.skipif(_managed_only(), reason="this computer allows managed Codex hooks only")
def test_a_real_codex_loads_the_hooks_we_write(tmp_path):
    """Its own hooks/list, on the generated tables. They go in a throwaway
    config.toml, which takes the same tables: requirements.toml needs root."""
    h = _hooks(tmp_path)
    h.apply(BOTH)
    home, work = tmp_path / "codex-home", tmp_path / "work"
    home.mkdir(), work.mkdir()
    text = h.paths.codex_requirements.read_text()
    (home / "config.toml").write_text(text[text.index("[[hooks."):])
    calls = [("initialize", {"clientInfo": {"name": "test", "version": "1"}}),
             ("hooks/list", {"cwds": [str(work)]})]
    p = subprocess.Popen([_codex_bin(), "app-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, cwd=work,
                         env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "CODEX_HOME": str(home)})
    timer = threading.Timer(30, p.kill)
    timer.start()
    try:
        for i, (method, params) in enumerate(calls, 1):
            p.stdin.write(json.dumps({"id": i, "method": method, "params": params}) + "\n")
            p.stdin.flush()
            answer = next(d for d in map(json.loads, p.stdout) if d.get("id") == i)
    finally:
        timer.cancel()
        p.kill()
        p.communicate()
    (entry,) = answer["result"]["data"]
    assert entry["errors"] == [] and entry["warnings"] == []
    mine = [x for x in entry["hooks"] if x["command"] == h.hook_command("codex")]
    if not mine and any(x.get("isManaged") for x in entry["hooks"]):
        pytest.skip("this machine's managed Codex hooks (an installed device agent) replace the test's own")
    assert {x["eventName"] for x in mine} == {"preToolUse", "userPromptSubmit"}


def test_a_tenant_without_codex_gets_no_codex_file_and_no_codex_report(tmp_path):
    h = _hooks(tmp_path)
    report = h.apply(CLAUDE_ONLY)
    assert set(report) == {"claude_code"}
    assert not h.paths.codex_requirements.exists() and not h.codex_dir.exists()


def test_codex_off_after_on_keeps_valid_empty_files(tmp_path):
    h = _hooks(tmp_path)
    h.apply(BOTH)
    report = h.apply(CLAUDE_ONLY)
    assert report["codex"]["state"] == "off" and report["claude_code"]["state"] == "active"
    assert tomllib.loads(h.paths.codex_requirements.read_text()) == {}
    assert h.apply(BOTH)["codex"]["state"] == "active"          # and back on


def test_company_codex_requirements_are_never_overwritten(tmp_path):
    h = _hooks(tmp_path)
    h.paths.codex_requirements.parent.mkdir(parents=True)
    h.paths.codex_requirements.write_text('allowed_sandbox_modes = ["read-only"]\n')
    report = h.apply(BOTH)
    assert report["codex"]["state"] == "conflict" and "requirements" in report["codex"]["reason"]
    assert h.paths.codex_requirements.read_text() == 'allowed_sandbox_modes = ["read-only"]\n'
    assert report["claude_code"]["state"] == "active"          # one conflict does not stop the other


def test_no_codex_path_means_claude_code_only(tmp_path):
    paths = vh.HookPaths(tmp_path / "cc.json", tmp_path / "hooks")
    h = vh.AgentHooks(paths, tmp_path / "state", local_port=47823, os_name="linux")
    assert set(h.apply(BOTH)) == {"claude_code"}


def test_default_paths_name_codex_requirements():
    assert vh.default_paths("macos", Path("/x")).codex_requirements == Path("/etc/codex/requirements.toml")
    assert vh.default_paths("linux", Path("/x")).codex_requirements == Path("/etc/codex/requirements.toml")
    win = vh.default_paths("windows", Path("C:/x")).codex_requirements
    assert win.parts[-3:] == vh.CODEX_REQUIREMENTS_WINDOWS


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
        HOOK_ROUTES=Agent.HOOK_ROUTES, _hook_answer_ok=Agent._hook_answer_ok)
    fake._hook_setting = lambda: Agent._hook_setting(fake)
    fake.calls = calls
    return fake


def _call(fake, ca, body):
    return Agent.coding_agent_hook(fake, ca, body, user="ana")


def test_codex_calls_go_to_the_codex_route_with_the_device_key():
    deny = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "Blocked by Votal Shield: x"}}
    fake = _fake_agent(BOTH, deny)
    assert _call(fake, "codex", PRE) == deny
    url, headers, body = fake.calls[0]
    assert url == "https://shield.example/v1/shield/hooks/codex"
    assert headers["X-API-Key"] == "vdk_test" and headers["X-Shield-User"] == "ana" and body == PRE


def test_a_prompt_block_passes_through_and_is_not_read_as_unreachable():
    # The bug the spec found: {"decision": "block"} used to fall through to
    # on_unreachable, which lets the prompt through by default.
    block = {"decision": "block", "reason": "Blocked by Votal Shield: no encryption"}
    for ca in ("claude_code", "codex"):
        fake = _fake_agent({**BOTH, "on_unreachable": "allow"}, block)
        assert _call(fake, ca, PROMPT) == block
        assert "hook_unreachable" not in fake.engine.counters
    note = {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "x"}}
    assert _call(_fake_agent(BOTH, note), "claude_code", PROMPT) == note


def test_decision_block_is_only_accepted_for_prompts():
    fake = _fake_agent(BOTH, {"decision": "block", "reason": "x"})
    out = _call(fake, "codex", PRE)                 # not a PreToolUse answer: unreachable path
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert fake.engine.counters["hook_unreachable"] == 1


@pytest.mark.parametrize("kw", [{"fail": True}, {"status": 502, "answer": {}},
                                {"answer": ["not", "an", "object"]}])
def test_unreachable_answers_match_the_event(kw):
    for ca in ("claude_code", "codex"):
        assert _call(_fake_agent(BOTH, **kw), ca, PROMPT)["decision"] == "block"
        pre = _call(_fake_agent(BOTH, **kw), ca, PRE)
        assert pre["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert _call(_fake_agent({**BOTH, "on_unreachable": "allow"}, **kw), ca, PROMPT) == {}


def test_codex_not_covered_or_off_answers_without_asking():
    for setting in (CLAUDE_ONLY, {**BOTH, "mode": "off"}, None):
        fake = _fake_agent(setting, {"decision": "block"})
        assert _call(fake, "codex", PRE) == {} and not fake.calls
    assert _call(_fake_agent(BOTH), "cursor", PRE) == {}


def test_the_local_routes_name_both_coding_agents():
    assert HOOK_PATHS == {"/v1/local/claude-code/hook": "claude_code",
                          "/v1/local/codex/hook": "codex", "/v1/local/copilot/hook": "copilot",
                          "/v1/local/opencode/hook": "opencode"}
    assert set(HOOK_PATHS.values()) == set(vh.CODING_AGENTS) == set(Agent.HOOK_ROUTES)


# ── the script's local mode ──────────────────────────────────────────


@pytest.mark.skipif(not shutil.which("curl"), reason="curl needed")
def test_the_installed_script_posts_codex_calls_to_the_codex_loopback_route(tmp_path):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            seen.append((self.path, self.headers.get("X-Votal-Local-Secret"),
                         json.loads(self.rfile.read(n) or b"{}")))
            out = b'{"decision": "block", "reason": "Blocked by Votal Shield: test"}'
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
        secret = tmp_path / "local_secret"
        secret.write_text("s3cret\n")
        conf = tmp_path / "hook.conf"
        conf.write_text(f"SHIELD_URL=http://127.0.0.1:{srv.server_address[1]}\n"
                        f"SHIELD_LOCAL_SECRET_FILE={secret}\nON_UNREACHABLE=deny\nSHIELD_TIMEOUT=5\n")
        script = tmp_path / "hook.sh"
        script.write_text(hook_scripts.CLAUDE_CODE_HOOK_SH)
        r = subprocess.run(["/bin/sh", str(script), "--config", str(conf), "--target", "codex"],
                           input=json.dumps(PROMPT).encode(), capture_output=True, timeout=30)
    finally:
        srv.shutdown()
    assert seen and seen[0][0] == "/v1/local/codex/hook" and seen[0][1] == "s3cret"
    assert seen[0][2]["prompt"] == PROMPT["prompt"]
    assert b"Blocked by Votal Shield: test" in r.stdout + r.stderr
