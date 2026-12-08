"""Coding-agent hooks on this laptop: the fleet's `agent_hooks` setting from
the signed bundle, applied to Claude Code and Codex. Specs:
docs/specs/claude-code-fleet-rollout.md section 4.5,
docs/specs/rmm-kit-codex-hooks.md section 4.4.

On every bundle the agent trusts, apply() makes the laptop match the fleet,
for each coding agent the tenant covers:

  * monitor or enforce: write the hook script and hook.conf into the agent's
    hooks folder, and the coding agent's managed configuration with a command
    hook that runs the script, before each tool call (PreToolUse) and on each
    prompt (UserPromptSubmit). The script asks this agent on 127.0.0.1 (local
    secret), which asks Shield with the device key (agent.coding_agent_hook).
      - Claude Code: its managed-settings.json.
      - Codex: its managed requirements.toml, pointing (hooks.managed_dir, or
        hooks.windows_managed_dir) at hooks/codex/hooks.json, which this agent
        owns. Both keys and allow_managed_hooks_only were read from the Codex
        0.155.1 binary; the Windows location of requirements.toml is not
        verified yet (spec task 0).
  * off, after having been on: rewrite the managed file to empty but valid
    instead of deleting it. A running Claude Code session follows edits to a
    settings file that exists but ignores one that appears mid-session (task
    0), so keeping the file lets later switches reach running sessions.
  * off, never on: write nothing.

The managed content does not depend on monitor or enforce (the server decides
that per call) nor on on_unreachable (hook.conf, read per call), so a mode
change rewrites at most hook.conf.

Never overwrites a managed file it did not write: the checksum of what it
wrote is kept in the state folder, and any other content is reported as
`conflict` and left alone, including a file of ours edited by hand.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from votal_device_agent import hook_scripts

CLAUDE_CODE = "claude_code"
CODEX = "codex"
CODING_AGENTS = (CLAUDE_CODE, CODEX)
#: 2: UserPromptSubmit next to PreToolUse, and Codex.
HOOK_VERSION = "2"
CODEX_MATCHER = "*"
#: The same matcher the portal's rollout files use (core/runtime_policy/hook_kit.py).
MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Glob|Grep|WebFetch|mcp__.*"
# Rules judged by Shield's model take seconds, so the same limits as the
# hook kit (docs/specs/hooks-plugin-production.md): the agent's call to Shield
# gives up first, then the script, then Claude Code.
HOOK_TIMEOUT_S = 30          # Claude Code's limit for the hook
SCRIPT_TIMEOUT_S = 25        # the script's own limit: below the hook's (agent-hook-adapter 4.3)
STATE_FILE = "agent_hooks.json"
ON_MODES = ("monitor", "enforce")


@dataclass(frozen=True)
class HookPaths:
    managed_settings: Path     # Claude Code's managed-settings.json
    hooks_dir: Path            # the hook script and hook.conf; root/SYSTEM-owned, user-readable
    codex_requirements: Optional[Path] = None   # Codex's managed requirements.toml


#: UNVERIFIED on Windows (spec task 0): the binary read on macOS names
#: /etc/codex/requirements.toml only.
CODEX_REQUIREMENTS_WINDOWS = ("OpenAI", "Codex", "requirements.toml")


def default_paths(os_name: str, install_dir: Path) -> HookPaths:
    if os_name == "macos":
        return HookPaths(Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
                         install_dir / "hooks", Path("/etc/codex/requirements.toml"))
    if os_name == "windows":
        prog = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        return HookPaths(prog / "ClaudeCode" / "managed-settings.json", install_dir / "hooks",
                         data.joinpath(*CODEX_REQUIREMENTS_WINDOWS))
    return HookPaths(Path("/etc/claude-code/managed-settings.json"), install_dir / "hooks",
                     Path("/etc/codex/requirements.toml"))


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write(path: Path, text: str, mode: int) -> None:
    """Atomic: a reader sees the old file or the new one, never half."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".votal-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class AgentHooks:
    def __init__(self, paths: HookPaths, state_dir: str | Path, *, local_port: int,
                 os_name: str):
        self.paths, self.local_port, self.os_name = paths, local_port, os_name
        self.state_path = Path(state_dir) / STATE_FILE
        self.secret_path = Path(state_dir) / "local_secret"
        self.report: dict = {}          # what the heartbeat sends: {coding_agent: state}

    # ── what we wrote before ────────────────────────────────────────

    def _load(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, data: dict) -> None:
        _write(self.state_path, json.dumps(data, sort_keys=True), 0o600)

    # ── the files ───────────────────────────────────────────────────

    @property
    def script_path(self) -> Path:
        name = "claude_code_hook.ps1" if self.os_name == "windows" else "claude_code_hook.sh"
        return self.paths.hooks_dir / name

    @property
    def conf_path(self) -> Path:
        return self.paths.hooks_dir / "hook.conf"

    def hook_command(self, target: str = "claude-code") -> str:
        if self.os_name == "windows":
            cmd = (f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '
                   f'"{self.script_path}" -Config "{self.conf_path}" -Target {target}')
            if target == "codex":
                # Codex runs hook commands through PowerShell (-NoProfile
                # -Command), and Windows PowerShell 5.1 cannot parse "||": the
                # whole command failed before the script ran, so every call
                # went through (seen on a Windows Server 2022 VM, Codex
                # 0.155.1). The script answers with JSON and exits non-zero
                # on its own failures, so the suffix adds nothing here.
                return cmd
            # Claude Code runs Windows hooks in Git Bash, which has "||".
            return cmd + " || exit 2"
        return (f"/bin/sh '{self.script_path}' --config '{self.conf_path}' --target {target} "
                f"|| exit 2")

    def settings_text(self) -> str:
        """Claude Code's managed settings: before each tool call and on each prompt."""
        cmd = {"type": "command", "command": self.hook_command("claude-code"),
               "timeout": HOOK_TIMEOUT_S}
        settings = {"hooks": {"PreToolUse": [{"matcher": MATCHER, "hooks": [dict(cmd)]}],
                              "UserPromptSubmit": [{"hooks": [dict(cmd)]}]},
                    "allowManagedHooksOnly": True}
        return json.dumps(settings, indent=2) + "\n"

    @property
    def codex_dir(self) -> Path:
        return self.paths.hooks_dir / "codex"

    def codex_hooks_text(self) -> str:
        """hooks/codex/hooks.json: the same shape as ~/.codex/hooks.json."""
        cmd = self.hook_command("codex")

        def hook(msg: str) -> dict:
            return {"type": "command", "command": cmd, "timeout": HOOK_TIMEOUT_S,
                    "statusMessage": msg}
        return json.dumps({"hooks": {
            "PreToolUse": [{"matcher": CODEX_MATCHER,
                            "hooks": [hook("Votal Shield: checking this call")]}],
            "UserPromptSubmit": [{"hooks": [hook("Votal Shield: checking this message")]}]}},
            indent=2) + "\n"

    def codex_requirements_text(self) -> str:
        """Codex's managed requirements: only managed hooks, from our folder."""
        key = "windows_managed_dir" if self.os_name == "windows" else "managed_dir"
        # A JSON string is a valid TOML basic string (the same escapes).
        return ("# Written by the Votal device agent (docs/specs/rmm-kit-codex-hooks.md).\n"
                "# Codex runs only the managed hooks in the folder below.\n"
                "allow_managed_hooks_only = true\n\n"
                "[hooks]\n"
                f"{key} = {json.dumps(str(self.codex_dir))}\n")

    CODEX_OFF = "# Written by the Votal device agent: Codex hooks are off.\n"

    def conf_text(self, on_unreachable: str) -> str:
        return ("# Written by the Votal device agent. Read by claude_code_hook on each call.\n"
                f"SHIELD_URL=http://127.0.0.1:{self.local_port}\n"
                f"SHIELD_LOCAL_SECRET_FILE={self.secret_path}\n"
                f"ON_UNREACHABLE={'allow' if on_unreachable == 'allow' else 'deny'}\n"
                f"SHIELD_TIMEOUT={SCRIPT_TIMEOUT_S}\n")

    def _grant_users_read(self) -> None:
        if self.os_name == "windows":
            # The agent's folders admit SYSTEM and Administrators only; Claude
            # Code runs the hook as the signed-in user.
            import subprocess
            try:
                subprocess.run(["icacls", str(self.paths.hooks_dir), "/grant",
                                "*S-1-5-32-545:(OI)(CI)RX"], capture_output=True)
            except OSError:
                pass        # no icacls (not Windows): nothing to grant

    def _managed(self, text: str, mine: dict, path: Optional[Path] = None,
                 hint: str = "merge the hooks block shown in the portal") -> tuple[str, str]:
        """Write a coding agent's managed file unless someone else owns it.
        Returns (state, reason)."""
        path = path or self.paths.managed_settings
        current = None
        try:
            current = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            pass
        if current is not None and current != text and _sha(current) != mine.get("settings_sha"):
            return "conflict", f"{path} has content this agent did not write; {hint}"
        if current != text:
            _write(path, text, 0o644)
        mine["settings_sha"] = _sha(text)
        return "", ""

    def _write_if_changed(self, path: Path, text: str, mode: int) -> None:
        try:
            same = path.read_text(encoding="utf-8") == text
        except OSError:
            same = False
        if not same:
            _write(path, text, mode)

    # ── apply ───────────────────────────────────────────────────────

    def apply(self, setting: Optional[dict]) -> dict:
        """Make this laptop match the fleet's resolved agent_hooks setting
        ({"agents", "mode", "on_unreachable"} or None). Returns the report:
        one entry per coding agent that is covered or was ever on."""
        data = self._load()
        mode_on = bool(setting) and setting.get("mode") in ON_MODES
        covered = set((setting or {}).get("agents") or {})
        report: dict = {}
        shared_done = False          # the script and hook.conf, written once

        for ca in CODING_AGENTS:
            if ca == CODEX and self.paths.codex_requirements is None:
                continue
            mine = data.setdefault(ca, {})
            on = mode_on and ca in covered
            if not on and not mine.get("ever_on") and ca not in covered:
                if not mine:
                    data.pop(ca, None)
                continue             # never covered, never on: say nothing
            reason = ""
            try:
                if on:
                    if not shared_done:
                        self._shared(setting)
                        shared_done = True
                    if ca == CLAUDE_CODE:
                        state, reason = self._managed(self.settings_text(), mine)
                    else:
                        self.codex_dir.mkdir(parents=True, exist_ok=True)
                        self._write_if_changed(self.codex_dir / "hooks.json",
                                               self.codex_hooks_text(), 0o644)
                        self._grant_users_read()
                        state, reason = self._managed(
                            self.codex_requirements_text(), mine, self.paths.codex_requirements,
                            "merge the requirements shown in the portal")
                    if not state:
                        mine["ever_on"] = True
                        state = "active"
                elif mine.get("ever_on"):
                    if ca == CLAUDE_CODE:
                        state, reason = self._managed("{}\n", mine)
                    else:
                        state, reason = self._managed(self.CODEX_OFF, mine,
                                                      self.paths.codex_requirements)
                        try:
                            self._write_if_changed(self.codex_dir / "hooks.json",
                                                   '{"hooks": {}}\n', 0o644)
                        except OSError:
                            pass
                    state = state or "off"
                else:
                    state = "off"
            except OSError as e:
                state, reason = "error", f"{type(e).__name__}: {e}"[:200]
            entry = {"state": state, "hook_version": HOOK_VERSION}
            if mine.get("settings_sha") and state in ("active", "off"):
                entry["settings_hash"] = mine["settings_sha"]
            if reason:
                entry["reason"] = reason[:200]
            report[ca] = entry
        try:
            self._save(data)
        except OSError:
            pass
        self.report = report
        return self.report

    def _shared(self, setting: dict) -> None:
        """The hook script and hook.conf every coding agent's hook runs."""
        self.paths.hooks_dir.mkdir(parents=True, exist_ok=True)
        script = (hook_scripts.CLAUDE_CODE_HOOK_PS1 if self.os_name == "windows"
                  else hook_scripts.CLAUDE_CODE_HOOK_SH)
        self._write_if_changed(self.script_path, script, 0o755)
        self._write_if_changed(self.conf_path, self.conf_text(
            setting.get("on_unreachable", "allow")), 0o644)
        os.chmod(self.paths.hooks_dir, 0o755)
        self._grant_users_read()


__all__ = ["AgentHooks", "CLAUDE_CODE", "CODEX", "CODING_AGENTS", "HookPaths", "MATCHER",
           "default_paths"]
