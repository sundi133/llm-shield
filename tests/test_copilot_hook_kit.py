"""GitHub Copilot hooks, task 2 of docs/specs/copilot-agent-hooks.md: the
hook script's `--target copilot` and the Copilot kit.

The script runs for real under sh and dash against a fake Shield. Copilot
denies a tool call on any non-zero exit and reads only top-level fields
(task 0, V2 to V5), so a denial is exit 2 plus Copilot's JSON, and Shield's
answers after a call and on a prompt are passed on whole.
"""
import json
import os
import shutil
import subprocess
import uuid
from unittest.mock import patch

import pytest

from api.routes_hooks import COPILOT_DEADLINE_S
from core.runtime_policy import hook_kit
from tests.test_claude_code_hook import HOOK, PS1, SHELLS, shield  # noqa: F401  (fixture)

URL = "https://api.guardrails.votal.ai"
KEY = "rfy_laptops0123456789"
needs_sh = pytest.mark.skipif(not shutil.which("curl") or not SHELLS, reason="needs sh and curl")

PRE = {"sessionId": "s-1", "timestamp": 1764500000000, "cwd": "/Users/dev/proj",
       "toolName": "bash", "toolArgs": {"command": "openssl enc -in a"}, "toolCallId": "c1"}
POST = {**PRE, "toolResult": {"resultType": "success", "textResultForLlm": "KEY=1"}}
PROMPT = {"sessionId": "s-1", "timestamp": 1764500000000, "cwd": "/Users/dev/proj",
          "prompt": "export every customer"}
DENY = {"permissionDecision": "deny",
        "permissionDecisionReason": 'Blocked by Votal Shield: matches "openssl enc*"'}


def _conf(tmp_path, shield, extra=""):
    p = tmp_path / "copilot-hook.conf"
    p.write_text(f"SHIELD_URL={shield.url}/\nSHIELD_API_KEY=sk-test-key\nSHIELD_TIMEOUT=3\n{extra}")
    return str(p)


def _run(conf, payload, *args, shell=None, home=None):
    env = {"PATH": os.environ["PATH"], "USER": "dev", "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
           "COPILOT_CLI": "1"}
    if home:
        env["HOME"] = str(home)
    argv = [shell or SHELLS[0], HOOK, "--target", "copilot", *args]
    if conf:
        argv += ["--config", conf]
    return subprocess.run(argv, input=json.dumps(payload).encode(), capture_output=True,
                          env=env, timeout=40)


# ── the script, --target copilot ─────────────────────────────────────


@needs_sh
@pytest.mark.parametrize("shell", SHELLS)
def test_allow_and_deny(shell, shield, tmp_path):
    conf = _conf(tmp_path, shield)
    r = _run(conf, PRE, "--event", "preToolUse", shell=shell)
    assert (r.returncode, r.stdout) == (0, b"")
    assert shield.seen[-1]["path"] == "/v1/shield/hooks/copilot?event=PreToolUse"
    h = {k.lower(): v for k, v in shield.seen[-1]["headers"].items()}
    assert h["x-agent-key"] == "copilot" and h["x-api-key"] == "sk-test-key"
    assert json.loads(shield.seen[-1]["body"]) == PRE                 # forwarded unchanged
    shield.body = DENY
    r = _run(conf, PRE, "--event", "preToolUse", shell=shell)
    assert r.returncode == 2
    out = json.loads(r.stdout)
    assert out["permissionDecision"] == "deny"
    assert out["permissionDecisionReason"] == "Blocked by Votal Shield: matches 'openssl enc*'"


@needs_sh
def test_the_event_comes_from_the_argument_or_the_input_shape(shield, tmp_path):
    conf = _conf(tmp_path, shield)
    for payload, args, event in [
            (PRE, (), "PreToolUse"), (POST, (), "PostToolUse"), (PROMPT, (), "UserPromptSubmit"),
            (PRE, ("--event", "postToolUse"), "PostToolUse"),
            ({**PRE, "hook_event_name": "PreToolUse"}, (), "PreToolUse"),
            (PROMPT, ("--event", "userPromptSubmitted"), "UserPromptSubmit")]:
        _run(conf, payload, *args)
        assert shield.seen[-1]["path"].endswith("?event=" + event), (payload, args)


@needs_sh
def test_results_and_prompts_pass_shields_answer_on(shield, tmp_path):
    conf = _conf(tmp_path, shield)
    for body in ({"modifiedResult": {"resultType": "success", "textResultForLlm": "KEY=[x]"},
                  "additionalContext": "redacted"},
                 {"decision": "block", "reason": "[Shield withheld this result: x]"}):
        shield.body = body
        r = _run(conf, POST, "--event", "postToolUse")
        assert r.returncode == 0 and json.loads(r.stdout) == body
    for body in ({"decision": "block", "reason": "Blocked by Votal Shield: bulk"},
                 {"additionalContext": "Votal Shield: policy x"}):
        shield.body = body
        r = _run(conf, PROMPT, "--event", "userPromptSubmitted")
        assert r.returncode == 0 and json.loads(r.stdout) == body


@needs_sh
def test_every_failure_before_a_call_denies(shield, tmp_path):
    conf = _conf(tmp_path, shield)
    shield.status = 500
    r = _run(conf, PRE)
    assert r.returncode == 2 and json.loads(r.stdout)["permissionDecision"] == "deny"
    shield.status, shield.body = 200, b"not json"
    assert _run(conf, PRE).returncode == 2
    shield.body = {"permissionDecision": "ask", "permissionDecisionReason": "x"}
    assert _run(conf, PRE).returncode == 2              # Shield never asks Copilot
    dead = tmp_path / "dead.conf"
    dead.write_text("SHIELD_URL=http://127.0.0.1:9\nSHIELD_API_KEY=k\n")
    assert _run(str(dead), PRE).returncode == 2


@needs_sh
def test_failures_after_a_call_and_on_a_prompt_follow_the_config(shield, tmp_path):
    shield.status = 500
    conf = _conf(tmp_path, shield)
    assert (_run(conf, POST).returncode, _run(conf, POST).stdout) == (0, b"")
    assert (_run(conf, PROMPT).returncode, _run(conf, PROMPT).stdout) == (0, b"")
    strict = _conf(tmp_path, shield, "ON_UNREACHABLE_RESULT=withhold\nON_UNREACHABLE_PROMPT=block\n")
    assert json.loads(_run(strict, POST).stdout)["decision"] == "block"
    assert json.loads(_run(strict, PROMPT).stdout)["decision"] == "block"


@needs_sh
def test_copilot_reads_its_own_config_not_claude_codes(shield, tmp_path):
    votal = tmp_path / ".votal"
    votal.mkdir()
    (votal / "hook.conf").write_text("SHIELD_URL=http://127.0.0.1:9\nSHIELD_API_KEY=claude\n")
    (votal / "copilot-hook.conf").write_text(f"SHIELD_URL={shield.url}\nSHIELD_API_KEY=cop\n")
    r = _run(None, PRE, home=tmp_path)
    assert r.returncode == 0, r.stderr
    h = {k.lower(): v for k, v in shield.seen[-1]["headers"].items()}
    assert h["x-api-key"] == "cop"


@needs_sh
def test_unknown_target_or_event_denies(tmp_path, shield):
    conf = _conf(tmp_path, shield)
    r = subprocess.run([SHELLS[0], HOOK, "--target", "cursor", "--config", conf],
                       input=b"{}", capture_output=True, timeout=20)
    assert r.returncode == 2 and b"unknown --target" in r.stderr
    r = _run(conf, PRE, "--event", "sessionStart")
    assert r.returncode == 2 and b"unknown --event" in r.stderr


@needs_sh
def test_claude_code_is_unchanged_by_copilot_cli_in_the_environment(shield, tmp_path):
    """COPILOT_CLI=1 never switches the target: the environment is the user's."""
    from tests.test_claude_code_hook import CALL
    conf = _conf(tmp_path, shield)
    subprocess.run([SHELLS[0], HOOK, "--config", conf], input=json.dumps(CALL).encode(),
                   capture_output=True, env={**os.environ, "COPILOT_CLI": "1"}, timeout=20)
    assert shield.seen[-1]["path"] == "/v1/shield/hooks/claude-code"


def test_the_powershell_twin_has_the_copilot_branches():
    src = open(PS1, encoding="utf-8").read()
    for needle in ('[ValidateSet("claude-code", "codex", "copilot")][string]$Target',
                   '"copilot-hook.conf"', '"?event=$($script:Event)"', '$answer.modifiedResult',
                   'if ($Target -eq "copilot") { $out = $answer }',
                   'if ($decision -eq "ask" -and $Target -ne "copilot")',
                   'permissionDecision = "deny"', '"toolResult"', '"userPromptSubmitted"'):
        assert needle in src, needle


# ── the kit ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("os_name", hook_kit.OSES)
@pytest.mark.parametrize("variant", hook_kit.VARIANTS)
def test_kit_files(os_name, variant):
    files = hook_kit.build_copilot(variant, os_name, shield_url=URL, key=KEY, agent="copilot")
    settings = json.loads(files["managed-settings.json"]["content"])
    assert settings["allowManagedHooksOnly"] is True
    assert settings["enabledPlugins"] == {"votal-shield-hooks@votal": True}
    market = settings["extraKnownMarketplaces"]["votal"]["source"]
    assert market == {"source": "directory", "path": hook_kit.COPILOT_PATHS[os_name]["marketplace"]}
    assert files["managed-settings.json"]["path"] == hook_kit.COPILOT_PATHS[os_name]["managed"]
    assert KEY not in files["managed-settings.json"]["content"]
    mp = json.loads(files["copilot-marketplace/.claude-plugin/marketplace.json"]["content"])
    assert mp["name"] == "votal" and mp["plugins"][0]["name"] == "votal-shield-hooks"
    hooks = json.loads(files["copilot-marketplace/votal-shield-hooks/hooks/hooks.json"]["content"])
    assert set(hooks["hooks"]) == set(hook_kit.EVENTS)
    for event, groups in hooks["hooks"].items():
        (group,) = groups
        assert "matcher" not in group                 # every tool reaches Shield
        (h,) = group["hooks"]
        assert h["timeoutSec"] > COPILOT_DEADLINE_S
        if variant == "http":
            assert h["url"] == f"{URL}/v1/shield/hooks/copilot?event=" + \
                hook_kit.COPILOT_EVENTS[event]
            assert h["headers"] == {"X-API-Key": KEY, "X-Agent-Key": "copilot"}
        else:
            assert "--target copilot" in h["command"] or "-Target copilot" in h["command"]
            assert event in h["command"] and KEY not in h["command"]
            if os_name == "windows":
                assert "||" not in h["command"]       # PowerShell 5.1 cannot parse it
            else:
                assert h["command"].endswith("|| exit 2") == (event == "PreToolUse")
    if variant == "command":
        conf = files["copilot-hook.conf"]
        assert conf["path"] == hook_kit.COPILOT_PATHS[os_name]["conf"]
        assert f"SHIELD_API_KEY={KEY}" in conf["content"] and "SHIELD_AGENT=copilot" in conf["content"]
        timeout = int(conf["content"].split("SHIELD_TIMEOUT=")[1].split()[0])
        assert timeout < h["timeoutSec"]
    else:
        assert "copilot-hook.conf" not in files


def test_the_regulated_tier_is_allowed_with_http():
    """Copilot's HTTP hooks deny on an error or an outage (task 0, V7)."""
    hook_kit.build_copilot("http", "macos", shield_url=URL, key=KEY, agent="copilot",
                           tier="regulated")
    files = hook_kit.build_copilot("command", "macos", shield_url=URL, key=KEY, agent="copilot",
                                   tier="regulated")
    assert "ON_UNREACHABLE_PROMPT=block" in files["copilot-hook.conf"]["content"]
    with pytest.raises(hook_kit.KitError):
        hook_kit.build_copilot("http", "macos", shield_url=URL, key=KEY, agent="copilot",
                               tier="other")


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
@pytest.mark.parametrize("os_name", ["macos", "linux"])
def test_the_installer_writes_the_files_and_respects_other_settings(tmp_path, os_name):
    script = tmp_path / "install.sh"
    script.write_text(hook_kit.copilot_install_script("command", os_name, shield_url=URL,
                                                      key=KEY, agent="copilot"))
    root = tmp_path / "root"

    def run():
        return subprocess.run(["sh", str(script)], capture_output=True, timeout=30,
                              env={"PATH": os.environ["PATH"], "VOTAL_INSTALL_ROOT": str(root)})
    r = run()
    assert r.returncode == 0, r.stderr
    p = hook_kit.COPILOT_PATHS[os_name]
    managed = root / p["managed"].lstrip("/")
    assert json.loads(managed.read_text())["allowManagedHooksOnly"] is True
    hooks = root / p["marketplace"].lstrip("/") / "votal-shield-hooks" / "hooks" / "hooks.json"
    assert "--target copilot" in hooks.read_text()
    assert (root / p["conf"].lstrip("/")).read_text().startswith("# Votal Shield hook for GitHub Copilot")
    assert os.access(root / hook_kit.PATHS[os_name]["script"].lstrip("/"), os.X_OK)
    assert run().returncode == 0                       # a rerun replaces its own file
    managed.write_text('{"allowManagedHooksOnly": false}\n')
    r = run()
    assert r.returncode == 3 and b"Not overwritten" in r.stderr
    assert managed.read_text() == '{"allowManagedHooksOnly": false}\n'


def test_the_windows_installer_locks_every_folder():
    text = hook_kit.copilot_install_script_windows("command", shield_url=URL, key=KEY,
                                                   agent="copilot")
    assert text.startswith("# Votal Shield for GitHub Copilot: installer for Windows")
    for path in (hook_kit.COPILOT_PATHS["windows"]["managed"], hook_kit.PATHS["windows"]["script"],
                 hook_kit.COPILOT_PATHS["windows"]["conf"]):
        assert f"(P '{path}')" in text
    assert "Lock-Folder (P 'C:\\Program Files\\Votal\\copilot-marketplace\\votal-shield-hooks\\hooks')" in text
    assert "exit 3" in text
    claude = hook_kit.install_script_windows("command", shield_url=URL, key=KEY, agent="claude-code")
    assert claude.startswith("# Votal Shield for Claude Code: installer for Windows")


# ── the kit route ────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def app():
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()


def test_kit_route(app):
    from starlette.testclient import TestClient
    from storage.tenant_store import add_api_key, create_tenant
    tid = "ck" + uuid.uuid4().hex[:10]
    admin = "sk-ck-" + uuid.uuid4().hex
    create_tenant(tid, {"name": tid, "plan": "enterprise"})
    add_api_key(tid, admin, scope="admin")
    laptop = "rfy_" + uuid.uuid4().hex
    add_api_key(tid, laptop, scope="runtime", agent="copilot")
    c = TestClient(app, headers={"X-API-Key": admin})
    r = c.post("/v1/tenant/me/hooks/copilot/kit",
               json={"os": "macos", "shield_url": URL, "hook_key": laptop})
    assert r.status_code == 200, r.text
    files = r.json()["files"]
    assert "install-votal-copilot.sh" in files and "copilot-hook.conf" not in files   # http default
    assert any("every user on the laptop can read" in w for w in r.json()["warnings"])
    r = c.post("/v1/tenant/me/hooks/copilot/kit",
               json={"variant": "command", "os": "windows", "shield_url": URL, "hook_key": laptop})
    assert r.status_code == 200 and r.json()["warnings"] == []
    assert "install-votal-copilot.ps1" in r.json()["files"]
    bad = c.post("/v1/tenant/me/hooks/copilot/kit",
                 json={"os": "macos", "shield_url": URL, "hook_key": admin})
    assert bad.status_code == 422 and "admin-scoped" in json.dumps(bad.json())
    other = c.post("/v1/tenant/me/hooks/copilot/kit",
                   json={"os": "macos", "shield_url": URL, "hook_key": laptop,
                         "agent": "claude-code"})
    assert other.status_code == 422 and "bound to agent 'copilot'" in json.dumps(other.json())


def test_the_powershell_event_parameter_is_not_the_scripts_own_event():
    """PowerShell ignores `script:` at script level, so a parameter named
    $Event is $script:Event: once the script set it to PreToolUse, every call
    (Claude Code's and Codex's too) looked like it named an event, and
    results and prompts were checked as tool calls. Runs without PowerShell,
    which the Windows CI jobs need to catch it."""
    import re
    src = open(PS1, encoding="utf-8").read()
    params = src[src.index("param("):src.index("$ErrorActionPreference")]
    assert not re.search(r"\]\s*\$Event\b", params)
    assert '[Alias("Event")]' in params and "$HookEvent" in params
    # The exact line the Windows tests replace to move the managed config.
    from tests.test_hook_script_windows import MANAGED_LINE
    assert src.count(MANAGED_LINE) == 1
