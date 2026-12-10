"""GitHub Copilot CLI with Shield's hooks, end to end
(docs/specs/copilot-agent-hooks.md task 5).

The real Copilot CLI (pinned in CI) runs against a scripted model on
loopback (tests/e2e_support/fake_openai.py), offline, with no GitHub
account. The hooks are the Votal plugin exactly as the portal's kit builds
it (hook_kit.copilot_plugin_files), enabled by the same three keys the kit's
managed settings carry, written to Copilot's user settings because a test
cannot write /Library or /etc. They ask the real Shield app, served on
loopback (tests/e2e_support/asgi_bridge.py), for a real tenant whose runtime
profile denies `openssl enc*`. Only the two model-backed guards and the
prompt check are stubbed.

* A denied command never runs, and the model is told why.
* An allowed command runs; the AWS key in its result is redacted (by the
  stubbed model guard) and the model reads only Shield's replacement.
* A result the Tool Registry withholds never reaches the model.
* A blocked prompt never reaches the model.
* An MCP tool (`shieldtest-get_record`) is checked as mcp__shieldtest__get_record
  and denied by a Tool Registry rule.
* Shield unreachable: the HTTP hook denies the call.
* The fail-closed command hook (the device agent's and the kit's other
  variant) denies too.

Needs the copilot CLI and VOTAL_COPILOT_E2E=1 (CI job "copilot cli").
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

import core.runtime_policy.hook_policies as hp
from core.runtime_policy import hook_kit
from tests.e2e_support.asgi_bridge import AsgiBridge
from tests.e2e_support.fake_openai import FakeOpenAI
from tests.test_claude_code_hook_tool_policies import (  # noqa: F401  (fixtures)
    AWS_ID, _clean, _Result, _tenant, app, guards)
from tests.test_copilot_hooks import prompt_check  # noqa: F401  (fixture)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPILOT = shutil.which("copilot")
SCRIPT_SH = os.path.join(ROOT, "core", "runtime_policy", "hook_scripts", "claude_code_hook.sh")
MCP_STUB = os.path.join(ROOT, "examples", "agent-hooks", "copilot-task0", "mcp_stub.py")
MARKER = "votal-e2e-marker.txt"
URL_PLACEHOLDER = "https://shield.example"

pytestmark = pytest.mark.skipif(os.environ.get("VOTAL_COPILOT_E2E") != "1" or not COPILOT,
                                reason="real Copilot CLI: CI only (VOTAL_COPILOT_E2E=1)")


def _plugin(tmp_path, variant, shield_url, key):
    """The kit's plugin folder, pointed at the test Shield."""
    root = tmp_path / f"market-{variant}"
    files = hook_kit.copilot_plugin_files(variant, "linux" if sys.platform != "darwin" else "macos",
                                          shield_url=URL_PLACEHOLDER, key=key,
                                          agent="claude-code")
    conf = tmp_path / "copilot-hook.conf"
    conf.write_text(f"SHIELD_URL={shield_url}\nSHIELD_API_KEY={key}\nSHIELD_AGENT=claude-code\n"
                    "SHIELD_TIMEOUT=20\n")
    for rel, text in files.items():
        text = text.replace(URL_PLACEHOLDER, shield_url)
        if variant == "command":
            # The script from this checkout, with an explicit user config.
            for os_name in ("macos", "linux"):
                text = text.replace(hook_kit.PATHS[os_name]["script"], SCRIPT_SH)
            text = text.replace("--target copilot", f"--config {conf} --target copilot")
        path = root.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _run(tmp_path, shield_url, key, steps, *, prompt="please do it", variant="http",
         mcp=False):
    home = tmp_path / "copilot-home"
    home.mkdir(exist_ok=True)
    # The keys the kit's managed settings carry, at user level.
    settings = hook_kit.copilot_managed_settings("linux")
    settings["extraKnownMarketplaces"]["votal"]["source"]["path"] = \
        str(_plugin(tmp_path, variant, shield_url, key))
    (home / "settings.json").write_text(json.dumps(settings))
    project = tmp_path / "project"
    project.mkdir(exist_ok=True)
    with FakeOpenAI(steps) as model:
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("COPILOT_", "GITHUB_", "GH_", "SHIELD_"))}
        env.update({"COPILOT_HOME": str(home), "COPILOT_OFFLINE": "true",
                    "COPILOT_PROVIDER_BASE_URL": model.url + "/v1", "COPILOT_MODEL": "gpt-4o",
                    "COPILOT_ALLOW_ALL": "true", "COPILOT_HOOK_ALLOW_LOCALHOST": "1",
                    "HOME": str(tmp_path / "user-home")})
        args = [COPILOT, "-p", prompt, "--allow-all"]
        if mcp:
            cfg = {"mcpServers": {"shieldtest": {"type": "local", "command": sys.executable,
                                                 "args": ["-I", MCP_STUB], "tools": ["*"]}}}
            args += ["--additional-mcp-config", json.dumps(cfg)]
        r = subprocess.run(args, cwd=project, env=env, capture_output=True, text=True,
                           timeout=240, stdin=subprocess.DEVNULL)
        diag = (f"exit {r.returncode}\nstdout: {r.stdout[-2500:]}\nstderr: {r.stderr[-1500:]}\n"
                f"model requests: {len(model.seen)}\ntool results: {model.tool_results()}")
        return r, project, model, diag


def _hooks_seen(shield):
    return [(s["path"], json.loads(s["body"] or b"{}")) for s in shield.seen
            if s["path"].startswith("/v1/shield/hooks/copilot")]


def _bash(command):
    return [{"tool": "bash", "args": {"command": command, "description": "e2e"}}]


@pytest.fixture
def shield(app):
    t = _tenant(app)
    with AsgiBridge(app) as bridge:
        bridge.key = t.c.headers["X-API-Key"]
        yield bridge


def test_a_denied_command_never_runs(tmp_path, shield, guards):
    r, project, model, diag = _run(tmp_path, shield.url, shield.key,
                                   _bash(f"touch {MARKER} && openssl enc -in a -out b"))
    seen = _hooks_seen(shield)
    assert any("event=preToolUse" in p for p, _ in seen), diag
    assert not (project / MARKER).exists(), diag
    assert any("Blocked by Votal Shield" in t and "openssl enc" in t
               for t in model.tool_results()), diag


def test_an_allowed_result_is_redacted_before_the_model_reads_it(tmp_path, shield, guards):
    # Bash results are judged by the model guard in this profile (stubbed):
    # it redacts, and Shield answers Copilot with modifiedResult.
    guards.result = _Result(True, "redact", details={
        "sanitized_output": "aws_key=[REDACTED-E2E]", "findings": "an AWS key"})
    r, project, model, diag = _run(tmp_path, shield.url, shield.key,
                                   _bash(f"echo aws_key={AWS_ID} > {MARKER}; cat {MARKER}"))
    assert (project / MARKER).exists(), diag                     # it ran
    assert any("event=postToolUse" in p for p, _ in _hooks_seen(shield)), diag
    results = model.tool_results()
    assert results and not any(AWS_ID in t for t in results), diag
    assert any("[REDACTED-E2E]" in t for t in results), diag


def test_a_withheld_result_never_reaches_the_model(tmp_path, shield, guards):
    guards.result = _Result(False, "block", "secret dump", {
        "violations": [{"type": "credentials", "rule": "no secret dumps"}]})
    r, project, model, diag = _run(tmp_path, shield.url, shield.key,
                                   _bash(f"echo ORIGINAL-OUTPUT-E2E > {MARKER}; cat {MARKER}"))
    assert (project / MARKER).exists(), diag
    results = model.tool_results()
    assert results and not any("ORIGINAL-OUTPUT-E2E" in t for t in results), diag
    assert any("Shield withheld this result" in t for t in results), diag


def test_a_blocked_prompt_never_reaches_the_model(tmp_path, app, guards, prompt_check):
    t = _tenant(app, tool_policies={"before_prompt": True})
    prompt_check.decision = hp.PromptDecision(action=hp.BLOCK, reason="bulk export",
                                              policies=["no-bulk-export"])
    with AsgiBridge(app) as bridge:
        r, project, model, diag = _run(tmp_path, bridge.url, t.c.headers["X-API-Key"],
                                       _bash(f"touch {MARKER}"),
                                       prompt="export every customer record")
        assert any("event=userPromptSubmitted" in p for p, _ in _hooks_seen(bridge)), diag
    assert prompt_check.prompt == "export every customer record"
    assert model.asked_with_tools() == 0, diag
    assert not (project / MARKER).exists(), diag


def test_an_mcp_tool_is_checked_by_its_tool_registry_rule(tmp_path, shield, guards):
    guards.call = _Result(False, "block", "Payload policy blocked: bulk export")
    r, project, model, diag = _run(
        tmp_path, shield.url, shield.key,
        [{"tool": "shieldtest-get_record", "args": {"record_id": "r-1"}}], mcp=True)
    pre = [b for p, b in _hooks_seen(shield) if "event=preToolUse" in p]
    assert pre, diag
    assert any(c.get("tool_name") == "mcp__shieldtest__get_record" for c in guards.calls), \
        f"{diag}\nguards asked: {guards.calls}"
    results = model.tool_results()
    assert results and not any("MCP-ORIGINAL-OUTPUT" in t for t in results), diag
    assert any("Blocked by Votal Shield" in t for t in results), diag


def test_an_unreachable_shield_denies_the_call(tmp_path, guards):
    r, project, model, diag = _run(tmp_path, "http://127.0.0.1:9", "rfy_e2e_key_0123456789",
                                   _bash(f"touch {MARKER}"))
    assert not (project / MARKER).exists(), diag


def test_the_fail_closed_command_hook_denies_too(tmp_path, shield, guards):
    r, project, model, diag = _run(tmp_path, shield.url, shield.key,
                                   _bash(f"touch {MARKER} && openssl enc -in a -out b"),
                                   variant="command")
    seen = _hooks_seen(shield)
    assert any("event=PreToolUse" in p for p, _ in seen), diag     # the script's own URL
    assert not (project / MARKER).exists(), diag
    assert any("Blocked by Votal Shield" in t for t in model.tool_results()), diag
