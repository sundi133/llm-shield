"""Coding-agent hooks on this laptop: the fleet's `agent_hooks` setting from
the signed bundle, applied to Claude Code, Codex, GitHub Copilot and
OpenCode. Specs:
docs/specs/claude-code-fleet-rollout.md section 4.5,
docs/specs/rmm-kit-codex-hooks.md section 4.4,
docs/specs/copilot-agent-hooks.md section 4.4,
docs/specs/opencode-agent-hooks.md section 4.5.

On every bundle the agent trusts, apply() makes the laptop match the fleet,
for each coding agent the tenant covers:

  * monitor or enforce: write the hook script and hook.conf into the agent's
    hooks folder, and the coding agent's managed configuration with a command
    hook that runs the script, before each tool call (PreToolUse) and on each
    prompt (UserPromptSubmit). The script asks this agent on 127.0.0.1 (local
    secret), which asks Shield with the device key (agent.coding_agent_hook).
      - Claude Code: its managed-settings.json.
      - Codex: its managed requirements.toml, with the hooks listed in the
        file itself. hooks.managed_dir (hooks.windows_managed_dir) only names
        the folder the script is in: Codex loads no hooks.json from it. The
        Windows location of requirements.toml is not verified yet (spec
        task 0).
      - GitHub Copilot (VS Code agent mode, Copilot CLI): its managed settings
        have no hooks key, so they force-enable a plugin from a folder this
        agent owns (hooks/copilot-marketplace), locked with
        allowManagedHooksOnly. The plugin's hooks run the same script with
        --target copilot, before and after each tool call and on each prompt.
      - OpenCode 2: no command hooks, so Shield's own plugin (a JavaScript
        module) goes into OpenCode's system plugin folder, loaded for every
        user, with the path of hook.conf written into it. A system
        opencode.json naming the plugin pins it on, so a repository's
        "-votal.*" cannot switch it off; written only when that file does not
        exist (otherwise reported). Off after on: a plugin that does nothing.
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

from votal_device_agent import hook_files, hook_scripts

CLAUDE_CODE = "claude_code"
CODEX = "codex"
COPILOT = "copilot"
OPENCODE = "opencode"
CODING_AGENTS = (CLAUDE_CODE, CODEX, COPILOT, OPENCODE)
#: 2: UserPromptSubmit next to PreToolUse, and Codex. 3: GitHub Copilot.
#: 4: OpenCode. 5: hooks that Codex loads, and files attached to a prompt.
HOOK_VERSION = "5"
CODEX_MATCHER = "*"
#: The same matcher the portal's rollout files use (core/runtime_policy/hook_kit.py).
MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Glob|Grep|WebFetch|mcp__.*"
# Rules judged by Shield's model take seconds, so the same limits as the
# hook kit (docs/specs/hooks-plugin-production.md): the agent's call to Shield
# gives up first, then the script, then Claude Code.
HOOK_TIMEOUT_S = 30          # Claude Code's limit for the hook
SCRIPT_TIMEOUT_S = 25        # the script's own limit: below the hook's (agent-hook-adapter 4.3)
STATE_FILE = "agent_hooks.json"
#: Copilot's plugin, the same names as the portal's Copilot kit (hook_kit.COPILOT_*).
COPILOT_PLUGIN, COPILOT_MARKETPLACE = "votal-shield-hooks", "votal"
#: Copilot's camelCase event names, which the hook commands pass on (--event).
COPILOT_EVENTS = {"PreToolUse": "preToolUse", "PostToolUse": "postToolUse",
                  "UserPromptSubmit": "userPromptSubmitted"}
ON_MODES = ("monitor", "enforce")
#: Shield's OpenCode plugin: its id (the name a config's "plugins" list uses)
#: and its file in the system plugin folder (docs/specs/opencode-agent-hooks.md 4.5).
OPENCODE_PLUGIN_ID = "votal.shield"
OPENCODE_PLUGIN_FILE = "votal-shield.js"
#: Replaces the plugin when OpenCode is turned off: the same id, no hooks.
OPENCODE_PLUGIN_OFF = ("// Written by the Votal device agent: Shield's OpenCode checks are off.\n"
                       f'export default {{ id: "{OPENCODE_PLUGIN_ID}", setup: async () => {{}} }}\n')


@dataclass(frozen=True)
class HookPaths:
    managed_settings: Path     # Claude Code's managed-settings.json
    hooks_dir: Path            # the hook script and hook.conf; root/SYSTEM-owned, user-readable
    codex_requirements: Optional[Path] = None   # Codex's managed requirements.toml
    copilot_managed: Optional[Path] = None      # GitHub Copilot's managed-settings.json
    opencode_system: Optional[Path] = None      # OpenCode's system config folder


#: UNVERIFIED on Windows (spec task 0): the binary read on macOS names
#: /etc/codex/requirements.toml only.
CODEX_REQUIREMENTS_WINDOWS = ("OpenAI", "Codex", "requirements.toml")
#: Inferred from the macOS and Linux paths (copilot-agent-hooks.md 9.1); not
#: checked on Windows yet.
COPILOT_MANAGED_WINDOWS = ("GitHubCopilot", "managed-settings.json")


def default_paths(os_name: str, install_dir: Path) -> HookPaths:
    if os_name == "macos":
        return HookPaths(Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
                         install_dir / "hooks", Path("/etc/codex/requirements.toml"),
                         Path("/Library/Application Support/GitHubCopilot/managed-settings.json"),
                         Path("/Library/Application Support/opencode"))
    if os_name == "windows":
        prog = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        # OpenCode reads ProgramData on the drive Windows runs from, not
        # %ProgramData% (its config/discovery.ts); SystemDrive is that drive.
        drive = os.environ.get("SystemDrive", "C:").rstrip("\\/") + "\\"
        return HookPaths(prog / "ClaudeCode" / "managed-settings.json", install_dir / "hooks",
                         data.joinpath(*CODEX_REQUIREMENTS_WINDOWS),
                         data.joinpath(*COPILOT_MANAGED_WINDOWS),
                         Path(drive) / "ProgramData" / "opencode")
    return HookPaths(Path("/etc/claude-code/managed-settings.json"), install_dir / "hooks",
                     Path("/etc/codex/requirements.toml"),
                     Path("/etc/github-copilot/managed-settings.json"),
                     Path("/etc/opencode"))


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


def _toml_str(value: str) -> str:
    """A TOML basic string. JSON's escapes are the same for everything a path
    or command can hold; DEL is the one character JSON leaves bare."""
    return json.dumps(value).replace("\x7f", "\\u007f")


class AgentHooks:
    def __init__(self, paths: HookPaths, state_dir: str | Path, *, local_port: int,
                 os_name: str, helper: str = ""):
        self.paths, self.local_port, self.os_name = paths, local_port, os_name
        #: This agent's own binary, which the attached-file hook starts as the
        #: person. "" when run from source: that hook is then not written.
        self.helper = helper
        self.files = ""                 # "", "allow" or "block": see apply()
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

    def hook_command(self, target: str = "claude-code", event: str = "") -> str:
        """event: Copilot only (its input does not name the event)."""
        if self.os_name == "windows":
            cmd = (f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '
                   f'"{self.script_path}" -Config "{self.conf_path}" -Target {target}')
            if event:
                cmd += f" -Event {event}"
            if target in ("codex", "copilot"):
                # Codex runs hook commands through PowerShell (-NoProfile
                # -Command), and Windows PowerShell 5.1 cannot parse "||": the
                # whole command failed before the script ran, so every call
                # went through (seen on a Windows Server 2022 VM, Codex
                # 0.155.1). The script answers with JSON and exits non-zero
                # on its own failures, so the suffix adds nothing here. Copilot
                # denies on any non-zero exit, so it needs none either.
                return cmd
            # Claude Code runs Windows hooks in Git Bash, which has "||".
            return cmd + " || exit 2"
        cmd = f"/bin/sh '{self.script_path}' --config '{self.conf_path}' --target {target}"
        if event:
            cmd += f" --event {event}"
            if event != "PreToolUse":
                # After a call and on a prompt Copilot reads the answer, not
                # the exit code: no suffix, the same as the portal's kit.
                return cmd
        return cmd + " || exit 2"

    @property
    def files_script_path(self) -> Path:
        return self.paths.hooks_dir / "hook_files.sh"

    def files_command(self, target: str) -> str:
        """The second prompt hook, for files attached to the prompt. The first
        stays as it is; the coding agent runs both at the same time, and either
        can refuse the prompt."""
        args = f"--target {target} --on-failure {self.files}"
        block = self.files == "block"
        if self.os_name == "windows":
            cmd = f'"{self.helper}" hook-files {args}'
            if target == "codex":           # run by PowerShell, which has no "||"
                return f"& {cmd}" + ("; if (-not $?) { exit 2 }" if block else "")
        else:
            cmd = f"/bin/sh '{self.files_script_path}' --helper '{self.helper}' {args}"
        return cmd + (" || exit 2" if block else " || exit 0")

    def settings_text(self) -> str:
        """Claude Code's managed settings: before each tool call and on each prompt."""
        cmd = {"type": "command", "command": self.hook_command("claude-code"),
               "timeout": HOOK_TIMEOUT_S}
        prompt = [dict(cmd)]
        if self.files:
            prompt.append({**cmd, "command": self.files_command("claude-code")})
        settings = {"hooks": {"PreToolUse": [{"matcher": MATCHER, "hooks": [dict(cmd)]}],
                              "UserPromptSubmit": [{"hooks": prompt}]},
                    "allowManagedHooksOnly": True}
        return json.dumps(settings, indent=2) + "\n"

    @property
    def codex_dir(self) -> Path:
        return self.paths.hooks_dir / "codex"

    def codex_requirements_text(self) -> str:
        """Codex's managed requirements: only managed hooks, before each tool
        call and on each prompt. The hooks are listed in this file. Codex only
        reads managed_dir as the folder the scripts live in; it never loads a
        hooks.json from it (measured on 0.155.1 and 0.180,
        docs/specs/hook-attached-files.md section 11)."""
        key = "windows_managed_dir" if self.os_name == "windows" else "managed_dir"
        q = _toml_str

        def hook(event: str, msg: str, matcher: str = "",
                 command: str = self.hook_command("codex")) -> str:
            return (f"\n[[hooks.{event}]]\n"
                    + (f"matcher = {q(matcher)}\n" if matcher else "")
                    + f"[[hooks.{event}.hooks]]\n"
                    'type = "command"\n'
                    f"command = {q(command)}\n"
                    f"timeout = {HOOK_TIMEOUT_S}\n"
                    f"statusMessage = {q(msg)}\n")
        return ("# Written by the Votal device agent (docs/specs/rmm-kit-codex-hooks.md).\n"
                "# Codex runs only the managed hooks below.\n"
                "allow_managed_hooks_only = true\n\n"
                "[hooks]\n"
                f"{key} = {q(str(self.paths.hooks_dir))}\n"
                + hook("PreToolUse", "Votal Shield: checking this call", CODEX_MATCHER)
                + hook("UserPromptSubmit", "Votal Shield: checking this message")
                + (hook("UserPromptSubmit", "Votal Shield: checking attached files",
                        command=self.files_command("codex")) if self.files else ""))

    def _drop_old_codex_hooks(self) -> None:
        """hooks/codex/hooks.json, which agents before this one wrote and Codex
        never read. Only that file, and its folder when empty."""
        try:
            (self.codex_dir / "hooks.json").unlink(missing_ok=True)
            self.codex_dir.rmdir()
        except OSError:
            pass

    CODEX_OFF = "# Written by the Votal device agent: Codex hooks are off.\n"

    @property
    def copilot_marketplace(self) -> Path:
        return self.paths.hooks_dir / "copilot-marketplace"

    def copilot_hooks_text(self) -> str:
        """The plugin's hooks/hooks.json. No matcher: every tool reaches
        Shield, which records the ones it does not check. Both timeout
        spellings: Claude's plugin format reads `timeout`, Copilot's own hook
        files `timeoutSec`."""
        def entry(event: str) -> dict:
            return {"type": "command", "command": self.hook_command("copilot", event),
                    "timeout": HOOK_TIMEOUT_S, "timeoutSec": HOOK_TIMEOUT_S}
        return json.dumps({
            "description": "Votal Shield for GitHub Copilot: every tool call, its result and "
                           "each prompt are checked by your organization's policy.",
            "hooks": {e: [{"hooks": [entry(e)]}] for e in COPILOT_EVENTS}}, indent=2) + "\n"

    def copilot_plugin_files(self) -> dict:
        """{path inside the marketplace folder: text}."""
        from votal_device_agent._version import __version__
        return {
            ".claude-plugin/marketplace.json": json.dumps({
                "name": COPILOT_MARKETPLACE, "owner": {"name": "Votal AI"},
                "plugins": [{"name": COPILOT_PLUGIN, "source": f"./{COPILOT_PLUGIN}",
                             "version": __version__,
                             "description": "Votal Shield for GitHub Copilot"}]}, indent=2) + "\n",
            f"{COPILOT_PLUGIN}/.claude-plugin/plugin.json": json.dumps({
                "name": COPILOT_PLUGIN, "version": __version__,
                "description": "Votal Shield for GitHub Copilot (installed by your organization)"},
                indent=2) + "\n",
            f"{COPILOT_PLUGIN}/hooks/hooks.json": self.copilot_hooks_text(),
        }

    def copilot_settings_text(self) -> str:
        """Copilot's managed settings: force-enable our plugin, managed hooks only."""
        return json.dumps({
            "extraKnownMarketplaces": {COPILOT_MARKETPLACE: {"source": {
                "source": "directory", "path": str(self.copilot_marketplace)}}},
            "enabledPlugins": {f"{COPILOT_PLUGIN}@{COPILOT_MARKETPLACE}": True},
            "allowManagedHooksOnly": True}, indent=2) + "\n"

    def _copilot_files(self, hooks_text: Optional[str] = None) -> None:
        for rel, text in self.copilot_plugin_files().items():
            if hooks_text is not None and rel.endswith("hooks/hooks.json"):
                text = hooks_text
            path = self.copilot_marketplace.joinpath(*rel.split("/"))
            if hooks_text is not None and not path.parent.exists():
                continue             # turning off: nothing of ours to empty
            path.parent.mkdir(parents=True, exist_ok=True)
            self._write_if_changed(path, text, 0o644)

    # ── OpenCode ───────────────────────────────────────────────────

    @property
    def opencode_plugin_path(self) -> Path:
        return self.paths.opencode_system / "plugins" / OPENCODE_PLUGIN_FILE

    @property
    def opencode_pin_path(self) -> Path:
        return self.paths.opencode_system / "opencode.json"

    def opencode_plugin_text(self) -> str:
        """The plugin with this laptop's hook.conf path written in (as the
        inside of a JavaScript string: JSON escaping is valid there)."""
        conf = json.dumps(str(self.conf_path))[1:-1]
        return hook_scripts.OPENCODE_PLUGIN_JS.replace("__VOTAL_HOOK_CONF__", conf)

    @staticmethod
    def opencode_pin_text() -> str:
        return json.dumps({"plugins": [OPENCODE_PLUGIN_ID]}, indent=2) + "\n"

    def _harden_opencode_dir(self) -> None:
        """Windows: a ProgramData folder admits files from any user, and
        OpenCode loads what is there as managed configuration. The folder
        this agent creates admits only SYSTEM and Administrators to write
        (OpenCode's enterprise guidance), and users to read."""
        if self.os_name != "windows":
            return
        import subprocess
        try:
            subprocess.run(["icacls", str(self.paths.opencode_system), "/inheritance:r",
                            "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
                            "*S-1-5-32-545:(OI)(CI)RX"], capture_output=True)
        except OSError:
            pass

    def _opencode_on(self, mine: dict) -> tuple[str, str]:
        """The plugin, then the pin. Returns (state, reason)."""
        system = self.paths.opencode_system
        created = not system.exists()
        plugins = system / "plugins"
        plugins.mkdir(parents=True, exist_ok=True)
        if created:
            self._harden_opencode_dir()
        self._write_if_changed(self.opencode_plugin_path, self.opencode_plugin_text(), 0o644)
        self._grant_users_read()
        pin, text = self.opencode_pin_path, self.opencode_pin_text()
        try:
            current = pin.read_text(encoding="utf-8")
        except FileNotFoundError:
            current = None
        if current is not None and current != text and _sha(current) != mine.get("settings_sha"):
            # Someone else's system config: the plugin still loads, but a
            # repository could switch it off.
            return "", (f'add "{OPENCODE_PLUGIN_ID}" to "plugins" in {pin} (not written by '
                        f"this agent) so a repository cannot turn the Votal plugin off")
        if current != text:
            _write(pin, text, 0o644)
        mine["settings_sha"] = _sha(text)
        return "", ""

    def _opencode_off(self, mine: dict) -> tuple[str, str]:
        state, reason = "", ""
        if self.opencode_plugin_path.parent.exists():
            self._write_if_changed(self.opencode_plugin_path, OPENCODE_PLUGIN_OFF, 0o644)
        pin = self.opencode_pin_path
        try:
            current = pin.read_text(encoding="utf-8")
        except FileNotFoundError:
            current = None
        if current is not None and _sha(current) == mine.get("settings_sha"):
            _write(pin, "{}\n", 0o644)
            mine["settings_sha"] = _sha("{}\n")
        return state, reason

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

    def apply(self, setting: Optional[dict], files: str = "") -> dict:
        """Make this laptop match the fleet's resolved agent_hooks setting
        ({"agents", "mode", "on_unreachable"} or None). Returns the report:
        one entry per coding agent that is covered or was ever on.

        files: "" when files attached to a prompt are not checked, else what
        happens to the prompt when they cannot be, "allow" or "block"."""
        self.files = files if self.helper else ""
        data = self._load()
        mode_on = bool(setting) and setting.get("mode") in ON_MODES
        covered = set((setting or {}).get("agents") or {})
        report: dict = {}
        shared_done = False          # the script and hook.conf, written once

        for ca in CODING_AGENTS:
            if ca == CODEX and self.paths.codex_requirements is None:
                continue
            if ca == COPILOT and self.paths.copilot_managed is None:
                continue
            if ca == OPENCODE and self.paths.opencode_system is None:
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
                    elif ca == OPENCODE:
                        state, reason = self._opencode_on(mine)
                    elif ca == COPILOT:
                        # The plugin first: the settings must never name a
                        # folder that is not there yet.
                        self._copilot_files()
                        self._grant_users_read()
                        state, reason = self._managed(
                            self.copilot_settings_text(), mine, self.paths.copilot_managed,
                            "merge the Copilot settings shown in the portal")
                    else:
                        self._drop_old_codex_hooks()
                        state, reason = self._managed(
                            self.codex_requirements_text(), mine, self.paths.codex_requirements,
                            "merge the requirements shown in the portal")
                    if not state:
                        mine["ever_on"] = True
                        state = "active"
                elif mine.get("ever_on"):
                    if ca == CLAUDE_CODE:
                        state, reason = self._managed("{}\n", mine)
                    elif ca == OPENCODE:
                        state, reason = self._opencode_off(mine)
                    elif ca == COPILOT:
                        # Empty but valid, like Claude Code's: a running
                        # session keeps following a file that exists.
                        state, reason = self._managed("{}\n", mine, self.paths.copilot_managed)
                        try:
                            self._copilot_files('{"hooks": {}}\n')
                        except OSError:
                            pass
                    else:
                        state, reason = self._managed(self.CODEX_OFF, mine,
                                                      self.paths.codex_requirements)
                        self._drop_old_codex_hooks()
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
        if self.files and self.os_name != "windows":
            self._write_if_changed(self.files_script_path, hook_files.HOOK_FILES_SH, 0o755)
        os.chmod(self.paths.hooks_dir, 0o755)
        self._grant_users_read()


__all__ = ["AgentHooks", "CLAUDE_CODE", "CODEX", "CODING_AGENTS", "COPILOT", "HookPaths",
           "MATCHER", "OPENCODE", "default_paths"]
