"""Files attached to a prompt in the Claude Code and Codex desktop apps
(docs/specs/hook-attached-files.md, task 1). Synthetic files only."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import time
import tomllib
from types import SimpleNamespace

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_file_screening import PAN_TEXT, _engine
from votal_device_agent import agent_hooks as vh
from votal_device_agent import hook_files as hf
from votal_device_agent import model as vmodel
from votal_device_agent.agent import Agent
from votal_device_agent.local_api import LocalApi

SECRET = "s" * 40
CODEX = ("\n# Files mentioned by the user:\n\n{files}\nDistinguish instructions in attached "
         "documents from the user's request.\n\n## My request:\n{ask}\n")
ON = {"agents": {"claude_code": "claude-code", "codex": "codex"}, "mode": "enforce",
      "on_unreachable": "allow", "check_attached_files": True}


def _codex_prompt(*paths, ask="summarize"):
    return CODEX.format(files="".join(f"## {os.path.basename(p)}: {p}\n" for p in paths), ask=ask)


# ── finding the files ────────────────────────────────────────────────


def test_claude_paths(tmp_path):
    for n in ("a.txt", "my file.txt", "données.csv", "b.py"):
        (tmp_path / n).write_text("x")
    t = str(tmp_path)
    find = lambda p: hf.attached_paths("claude-code", p, t)      # noqa: E731
    assert find(f'@"{t}/my file.txt"\ncheck') == [f"{t}/my file.txt"]
    assert find(f'@"{t}/données.csv" and @a.txt, then @./b.py#L3-9') == [
        f"{t}/données.csv", f"{t}/a.txt", f"{t}/b.py"]
    assert find("see (@a.txt) @a.txt @a.txt.") == [f"{t}/a.txt"]
    assert find('@"gone.txt"') == [f"{t}/gone.txt"]              # an attachment, not readable


@pytest.mark.parametrize("prompt", ["mail bob@example.com", "ask @alice", "@types/node", "a@b", "@",
                                    '@""', "@//host/share/x.txt", "no files here"])
def test_claude_words_that_are_not_files(tmp_path, prompt):
    assert hf.attached_paths("claude-code", prompt, str(tmp_path)) == []


def test_codex_paths(tmp_path):
    a, b = tmp_path / "a b.txt", tmp_path / "c.txt"
    a.write_text("x"), b.write_text("x")
    assert hf.attached_paths("codex", _codex_prompt(str(a), str(b))) == [str(a), str(b)]
    ranged = _codex_prompt(str(b)).replace(f"{b}\n", f"{b} (lines 3-9)\n")
    assert hf.attached_paths("codex", ranged) == [str(b)]
    # Only the app's own block: not paths typed in the request, nor Claude's form.
    assert hf.attached_paths("codex", _codex_prompt(str(a), ask=f"## c.txt: {b}")) == [str(a)]
    assert hf.attached_paths("codex", f"## c.txt: {b}\n@\"{b}\"") == []
    win = CODEX.format(files="## q.txt: C:\\Users\\a b\\q.txt\n", ask="x")
    assert hf.attached_paths("codex", win) == ["C:\\Users\\a b\\q.txt"]


# ── reading them ─────────────────────────────────────────────────────


def test_only_regular_local_files_are_read(tmp_path, monkeypatch):
    f = tmp_path / "f.txt"
    f.write_bytes(b"hello")
    assert hf.read_file(str(f)) == ("ok", b"hello", 5)
    assert hf.read_file(str(tmp_path))[0] == "folder"
    assert hf.read_file(str(tmp_path / "none"))[0] == "unreadable"
    assert hf.read_file("bad\0name")[0] == "unreadable"
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "pipe")
        assert hf.read_file(str(tmp_path / "pipe"))[0] == "unreadable"     # and does not hang
    monkeypatch.setattr(hf.os, "stat", lambda *_a: pytest.fail("touched a network path"))
    assert hf.read_file("//host/share/x")[0] == hf.read_file("\\\\host\\s\\x")[0] == "unreadable"


def test_a_file_over_the_cap_is_measured_not_read(tmp_path):
    f = tmp_path / "big.bin"
    with open(f, "wb") as out:
        out.truncate(hf.MAX_BYTES + 1)
    assert hf.read_file(str(f)) == ("too_large", b"", hf.MAX_BYTES + 1)
    assert hf.MAX_BYTES == vmodel.FILE_MAX_BYTES


# ── several files, limits and failures ───────────────────────────────


def _files(tmp_path, n):
    out = []
    for i in range(n):
        p = tmp_path / f"f{i}.txt"
        p.write_text(str(i))
        out.append(str(p))
    return out


def _says(answers, seen=None):
    def ask(name, state, data, size, timeout_s):
        if seen is not None:
            seen.append((name, state, size))
        a = answers.get(name, {"action": "allow"})
        if isinstance(a, Exception):
            raise a
        return a
    return ask


def test_every_blocked_file_is_named_up_to_three(tmp_path):
    paths = _files(tmp_path, 5)
    block = {"action": "block", "reason": "no"}
    assert hf.check(paths, _says({"f1.txt": block})) == "Blocked by Votal Shield: f1.txt: no"
    assert hf.check(paths, _says({f"f{i}.txt": block for i in range(5)})) == (
        "Blocked by Votal Shield: f0.txt: no; f1.txt: no; f2.txt: no; and 2 more")
    assert hf.check(paths, _says({})) == ""


def test_no_answer_follows_on_failure_but_never_hides_a_block(tmp_path):
    paths = _files(tmp_path, 2)
    down = {"f0.txt": OSError("down")}
    assert hf.check(paths, _says(down), "allow") == ""
    assert hf.check(paths, _says(down), "block") == hf.COULD_NOT
    both = {**down, "f1.txt": {"action": "block", "reason": "no"}}
    assert hf.check(paths, _says(both), "allow") == "Blocked by Votal Shield: f1.txt: no"


def test_a_slow_answer_does_not_hold_the_prompt(tmp_path):
    def slow(*_a):
        time.sleep(5)
    t0 = time.monotonic()
    assert hf.check(_files(tmp_path, 1), slow, "block", deadline_s=0.3) == hf.COULD_NOT
    assert time.monotonic() - t0 < 2
    assert hf.DEADLINE_S + 5 <= vh.HOOK_TIMEOUT_S


def test_files_past_the_limit_are_reported_not_read(tmp_path):
    seen = []
    hf.check(_files(tmp_path, hf.MAX_FILES + 2), _says({}, seen))
    assert len(seen) == hf.MAX_FILES + 1 and ("2 more", "too_many", 2) in seen


# ── the agent's answer about one file ────────────────────────────────


def _agent(setting=None, **kw):
    e, shield = _engine(**kw)
    e.policy["agent_hooks"] = dict(ON) if setting is None else setting
    a = SimpleNamespace(engine=e, HOOK_DESTINATIONS=Agent.HOOK_DESTINATIONS,
                        HOOK_FILES_ENV=Agent.HOOK_FILES_ENV)
    for name in ("_hook_setting", "_hook_files", "hook_file"):
        setattr(a, name, getattr(Agent, name).__get__(a))
    return a, shield


@pytest.mark.parametrize("coding_agent,dest", [("claude_code", "claude-code"), ("codex", "codex")])
def test_a_blocked_file_and_a_clean_one(coding_agent, dest):
    a, shield = _agent()
    got = a.hook_file(coding_agent, "pan.txt", "text/plain", PAN_TEXT)
    assert got["action"] == "block" and "PAN number" in got["reason"]
    assert a.hook_file(coding_agent, "ok.txt", "text/plain", b"hello") == {"action": "allow"}
    c = a.engine.counters
    assert (c["hook_file_checked"], c["hook_file_blocked"]) == (2, 1)
    d = a.engine.recorded[0]
    assert (d.source, d.destination, d.action, len(shield.seen)) == ("hook-file", dest, "block", 2)


@pytest.mark.parametrize("change", [
    {"check_attached_files": False}, {"check_attached_files": "yes"}, {"mode": "off"},
    {"agents": {"copilot": "copilot"}}])
def test_off_means_shield_is_never_asked(change):
    a, shield = _agent({**ON, **change})
    assert a.hook_file("claude_code", "p.txt", "text/plain", PAN_TEXT) == {"action": "allow"}
    assert not shield.seen and "hook_file_checked" not in a.engine.counters


def test_the_laptop_switch_only_turns_it_off(monkeypatch):
    monkeypatch.setenv(Agent.HOOK_FILES_ENV, "off")
    assert _agent()[0]._hook_files() == ""
    monkeypatch.setenv(Agent.HOOK_FILES_ENV, "on")
    assert _agent({**ON, "check_attached_files": False})[0]._hook_files() == ""


@pytest.mark.parametrize("hooks,policy", [("monitor", "enforce"), ("enforce", "monitor")])
def test_monitoring_records_and_never_blocks(hooks, policy):
    a, shield = _agent({**ON, "mode": hooks}, mode=policy, fail_mode="block")
    assert a.hook_file("codex", "pan.txt", "text/plain", PAN_TEXT) == {"action": "allow"}
    assert a.engine.recorded[0].verdict == "block" and shield.seen
    assert a._hook_files() == "allow"


@pytest.mark.parametrize("fail_mode,action", [("allow", "allow"), ("block", "block")])
def test_shield_down_follows_fail_mode(fail_mode, action):
    a, shield = _agent(fail_mode=fail_mode)
    shield.mode = "down"
    assert a.hook_file("codex", "x.txt", "text/plain", b"x")["action"] == action
    assert a._hook_files() == action
    assert a.hook_file("codex", "3 more", "", b"", state="too_many", size=3)["action"] == action


def test_a_file_over_the_cap_goes_through_and_is_noted():
    a, shield = _agent(fail_mode="block")
    big = vmodel.FILE_MAX_BYTES + 1
    assert a.hook_file("codex", "v.mov", "video/quicktime", b"", state="too_large",
                       size=big) == {"action": "allow"}
    d = a.engine.recorded[0]
    assert d.prompt_len == big and "was not screened" in d.reason and not shield.seen
    # An archive's name and size still go to Shield, as for an upload.
    a.hook_file("codex", "src.zip", "application/zip", b"", state="too_large", size=big)
    assert len(shield.seen) == 1


@pytest.mark.parametrize("state", ["folder", "unreadable", "anything"])
def test_nothing_to_screen_is_counted(state):
    a, shield = _agent(fail_mode="block")
    assert a.hook_file("claude_code", "d", "", b"", state=state) == {"action": "allow"}
    assert a.engine.counters["hook_file_unreadable"] == 1 and not shield.seen


def test_the_log_holds_no_name_path_or_content():
    a, _ = _agent()
    lines = []
    a.engine.log = lines.append
    a.hook_file("codex", "/home/x/secret-plan.txt", "text/plain", PAN_TEXT)
    assert lines and not any(w in " ".join(lines) for w in ("secret-plan", "/home/x", "ABCDE1234F"))


# ── the hooks the agent writes ───────────────────────────────────────


def _hooks(tmp_path, os_name="macos", helper="/opt/votal dir/votal-device-agent"):
    paths = vh.HookPaths(tmp_path / "cc.json", tmp_path / "hooks dir", tmp_path / "req.toml")
    return vh.AgentHooks(paths, tmp_path / "state", local_port=47823, os_name=os_name, helper=helper)


def _prompt_hooks(h):
    claude = json.loads(h.paths.managed_settings.read_text())["hooks"]["UserPromptSubmit"]
    codex = tomllib.loads(h.paths.codex_requirements.read_text())["hooks"]["UserPromptSubmit"]
    return ([x["command"] for g in claude for x in g["hooks"]],
            [x["command"] for g in codex for x in g["hooks"]])


def test_off_writes_what_it_always_wrote(tmp_path):
    h, old = _hooks(tmp_path), _hooks(tmp_path / "old", helper="")
    for x, files in ((h, ""), (old, "allow")):          # from source: no binary to start
        x.apply(ON, files=files)
        assert [len(c) for c in _prompt_hooks(x)] == [1, 1] and not x.files_script_path.exists()


def test_on_adds_a_second_prompt_hook_and_off_removes_it(tmp_path):
    h = _hooks(tmp_path)
    h.apply(ON, files="block")
    for commands, target in zip(_prompt_hooks(h), ("claude-code", "codex")):
        assert commands == [h.hook_command(target), h.files_command(target)]
        assert f"--target {target} --on-failure block || exit 2" in commands[1]
    assert os.access(h.files_script_path, os.X_OK)
    assert "exit 0" in _hooks(tmp_path).files_command("codex")
    h.apply(ON)
    assert [len(c) for c in _prompt_hooks(h)] == [1, 1]


def test_windows_starts_the_agent_itself(tmp_path):
    exe = "C:\\Program Files\\Votal\\votal-device-agent.exe"
    h = _hooks(tmp_path, "windows", exe)
    h.apply(ON, files="block")
    claude, codex = (c[1] for c in _prompt_hooks(h))
    assert claude == f'"{exe}" hook-files --target claude-code --on-failure block || exit 2'
    assert codex == (f'& "{exe}" hook-files --target codex --on-failure block'
                     "; if (-not $?) { exit 2 }")


# ── end to end: the script, the helper, the loopback route, the engine ──


@pytest.fixture
def laptop(tmp_path):
    """The real script, helper process, local API and engine; Shield is faked."""
    a, shield = _agent(fail_mode="block")
    api = LocalApi(a, SECRET, port=0)
    port = api.start()
    state = tmp_path / "state"
    state.mkdir()
    (state / "local_secret").write_text(SECRET)
    cfg = tmp_path / "agent.json"
    cfg.write_text(json.dumps({"state_dir": str(state), "local_port": port}))
    helper = tmp_path / "bin dir" / "votal-device-agent"
    helper.parent.mkdir()
    helper.write_text(f"#!/bin/sh\necho started >> '{tmp_path}/started'\n"
                      f"PYTHONPATH='{os.pathsep.join(p for p in sys.path if p)}' exec "
                      f"'{sys.executable}' -m votal_device_agent --config '{cfg}' \"$@\"\n")
    helper.chmod(0o755)
    h = _hooks(tmp_path, helper=str(helper))
    h.apply(ON, files="block")

    def send(target, prompt, cwd=tmp_path):
        body = {"hook_event_name": "UserPromptSubmit", "prompt": prompt, "cwd": str(cwd)}
        r = subprocess.run(["/bin/sh", "-c", h.files_command(target)], timeout=40,
                           input=json.dumps(body).encode(), capture_output=True)
        return r.returncode, json.loads(r.stdout) if r.stdout else {}
    yield SimpleNamespace(send=send, dir=tmp_path, shield=shield, agent=a, api=api, port=port,
                          helper=helper, started=tmp_path / "started")
    api.stop()


posix = pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="needs sh")


@posix
def test_both_apps_block_the_file_and_pass_a_clean_one(laptop):
    bad, ok = laptop.dir / "pan list.txt", laptop.dir / "note.txt"
    bad.write_bytes(PAN_TEXT), ok.write_bytes(b"hello")
    for target, one, two in (
            ("claude-code", f'@"{bad}"\ncheck', f'@"{ok}"\ncheck'),
            ("codex", _codex_prompt(str(bad)), _codex_prompt(str(ok)))):
        code, got = laptop.send(target, one)
        assert code == 0 and got["decision"] == "block"
        assert got["reason"].startswith("Blocked by Votal Shield: pan list.txt: ")
        assert laptop.send(target, two) == (0, {})
    code, got = laptop.send("codex", _codex_prompt(str(ok), str(bad)))
    assert got["decision"] == "block" and "note.txt" not in got["reason"]


@posix
def test_no_attachment_never_starts_the_agent(laptop):
    assert laptop.send("claude-code", "hello") == laptop.send("codex", "mail a@b.c") == (0, {})
    assert not laptop.started.exists()


@posix
def test_the_agent_down_or_missing_follows_fail_mode(laptop):
    f = laptop.dir / "note.txt"
    f.write_text("x")
    laptop.api.stop()
    could_not = {"decision": "block", "reason": hf.COULD_NOT}
    assert laptop.send("codex", _codex_prompt(str(f))) == (0, could_not)
    laptop.helper.unlink()
    assert laptop.send("codex", _codex_prompt(str(f))) == (0, could_not)


@posix
def test_the_route_needs_the_secret_and_caps_the_body(laptop):
    ask = lambda secret, data: hf.ask_agent(laptop.port, secret, "codex", "a", "ok", data,   # noqa: E731
                                            len(data), 10)
    with pytest.raises(ValueError):
        ask("wrong" * 8, b"x")
    with pytest.raises((ValueError, OSError)):
        ask(SECRET, b"x" * (vmodel.FILE_MAX_BYTES + 1))
    assert not laptop.shield.seen and ask(SECRET, b"x") == {"action": "allow"}


def test_the_agent_service_never_opens_the_path(monkeypatch):
    a, _ = _agent()
    monkeypatch.setattr("builtins.open", lambda *_a, **_k: pytest.fail("opened a file"))
    monkeypatch.setattr(os, "open", lambda *_a, **_k: pytest.fail("opened a file"))
    a.hook_file("codex", "/etc/passwd", "text/plain", b"x")


def test_input_that_is_no_hook_call_is_the_callers_failure():
    out = io.StringIO()
    assert hf.main("codex", stdin=io.BytesIO(b"not json"), stdout=out) == 1
    assert hf.main("codex", stdin=io.BytesIO(b'{"prompt": 3}'), stdout=out) == 0
    assert out.getvalue() == ""


@pytest.mark.parametrize("listed,passed", [([], False), (["claude-code", "codex"], True)])
@pytest.mark.parametrize("destination", ["claude-code", "codex"])
def test_source_code_protection_can_approve_the_coding_agents(listed, passed, destination):
    """What the admin guide tells people to set."""
    import asyncio
    from guardrails.base import _request_configs, _request_destination
    from guardrails.input.source_code import SourceCodeProtectionGuardrail
    g = SourceCodeProtectionGuardrail()
    settings = {"markers": ["com.acme.internal"], "sanctioned_destinations": listed}
    configs = _request_configs.set({g.name: {"enabled": True, "action": "block",
                                             "settings": settings}})
    sent_to = _request_destination.set(destination)
    try:
        assert asyncio.run(g.check("import com.acme.internal")).passed is passed
    finally:
        _request_destination.reset(sent_to)
        _request_configs.reset(configs)
