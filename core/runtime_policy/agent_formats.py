"""Coding-agent hook payloads in other formats, turned into the Claude Code
shape the shared decision code reads (core/runtime_policy/hooks.py,
hook_policies.py). Spec: docs/specs/copilot-agent-hooks.md section 4.2.

GitHub Copilot (VS Code agent mode, Copilot CLI) sends one of two styles:

* camelCase, its own (`preToolUse`, `postToolUse`, `userPromptSubmitted`):
  `sessionId`, `toolName`, `toolArgs`, `toolCallId`, `toolResult`, `prompt`.
  The body does not name the event, so the hook URL does (`?event=...`), and
  failing that the shape decides.
* the PascalCase alias (`PreToolUse`, ...): `hook_event_name`, `session_id`,
  `tool_name`, `tool_input`, `tool_use_id`, `tool_result`.

Both use Copilot's own tool names and arguments (`view {path}`, `create {path,
file_text}`, `edit {path, old_str, new_str}`) and name MCP tools
`<server>-<tool>`, all captured in task 0 (section 9.1).

OpenCode (V2 plugins, docs/specs/opencode-agent-hooks.md) is sent by Shield's
own plugin in Copilot's camelCase shape (the hook URL names the event), with
OpenCode's tool names and arguments (`read {path}`, `edit {path, oldString,
newString}`, `patch {patchText}`) and MCP tools named `<server>_<tool>`
(task 0, V9 and V10). normalise_opencode maps those.

Pure functions: no I/O, no imports beyond the standard library.
"""

from __future__ import annotations

import dataclasses
import json
import re
from typing import Any, Optional

PRE, POST, PROMPT = "PreToolUse", "PostToolUse", "UserPromptSubmit"

#: Event names, both styles -> the canonical (Claude Code) name.
EVENTS = {
    "preToolUse": PRE, "PreToolUse": PRE,
    "postToolUse": POST, "PostToolUse": POST,
    "userPromptSubmitted": PROMPT, "UserPromptSubmit": PROMPT,
}

#: Copilot's built-in tools (camelCase name and alias) -> the canonical tool,
#: and its arguments -> Claude Code's. `powershell` is Windows' shell tool
#: (assumed, section 9.2), checked as Bash.
_PATH = {"path": "file_path"}
BUILTIN = {
    "bash": ("Bash", {}), "powershell": ("Bash", {}),
    "view": ("Read", _PATH),
    "create": ("Write", {"path": "file_path", "file_text": "content"}),
    "edit": ("Edit", {"path": "file_path", "old_str": "old_string", "new_str": "new_string"}),
    "grep": ("Grep", {}), "glob": ("Glob", {}),
}
ALIAS = {"Bash": "bash", "Read": "view", "Write": "create", "Edit": "edit",
         "Grep": "grep", "Glob": "glob"}

#: Copilot's own session tools: nothing on the laptop or the network that the
#: runtime profile governs, so allowed without a check (like Claude Code's
#: TodoWrite). Exactly the ones captured in task 0: the shell helpers read or
#: stop a shell `bash` already started (checked when it started). A tool that
#: sends input to a shell is not here, so it gets the shape fallback.
SESSION_TOOLS = frozenset({
    "read_bash", "stop_bash", "list_bash", "sql", "session_store_sql", "task",
    "read_agent", "write_agent", "list_agents", "skill", "run_dynamic_workflow",
    "dynamic_workflows_manage", "fetch_copilot_cli_documentation",
})

_WRITE_NAME = re.compile(r"create|edit|write|replace|patch|insert", re.I)
_PATH_KEYS = ("path", "file_path", "filePath", "filename", "file")
_MAX_SPLITS = 16


@dataclasses.dataclass
class Call:
    """One Copilot hook call, in the shape the shared code reads.

    `payloads` holds one canonical payload per reading of the tool name: one
    for a built-in tool, one per possible `<server>-<tool>` split for an MCP
    tool (most restrictive answer wins). Empty for a session tool or an
    unknown tool that the shape fallback cannot place: allowed unchecked.
    """
    event: Optional[str]                 # PRE, POST, PROMPT, or None (not one we check)
    style: str                           # "camel" or "alias"
    payload: dict                        # the first canonical payload (events, audit)
    payloads: list
    tool_original: str = ""
    unchecked: bool = False              # allowed without a check
    result_type: str = ""                # postToolUse resultType, kept in the answer


def _s(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _args(raw: Any) -> dict:
    """toolArgs as an object, or a JSON string of one. Anything else (invalid
    JSON included) is no arguments: tools that need a path or a command are
    then denied by the shared code, as for Claude Code."""
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            v = json.loads(raw)
        except ValueError:
            return {}
        return dict(v) if isinstance(v, dict) else {}
    return {}


def _rename(args: dict, mapping: dict) -> dict:
    out = dict(args)
    for src, dst in mapping.items():
        if src in out and dst not in out:
            out[dst] = out.pop(src)
    return out


def _search(args: dict) -> dict:
    """grep/glob: `paths` (a list) -> `path`, the first one; the others are
    checked as separate readings by the caller."""
    out = dict(args)
    paths = out.get("paths")
    if "path" not in out and isinstance(paths, list) and paths and isinstance(paths[0], str):
        out["path"] = paths[0]
    return out


def event_of(body: dict, query_event: str = "") -> Optional[str]:
    """The canonical event: the hook URL's `?event=`, then the body's own
    name, then its shape."""
    for name in (query_event, _s(body.get("hook_event_name")), _s(body.get("hookEventName"))):
        if name:
            return EVENTS.get(name)
    if "toolResult" in body or "tool_result" in body:
        return POST
    if "toolName" in body or "tool_name" in body:
        return PRE
    if "prompt" in body:
        return PROMPT
    return None


def mcp_readings(name: str, sep: str = "-") -> list[str]:
    """Every `mcp__<server>__<tool>` a `<server><sep><tool>` name can mean. A
    server or a tool name may itself contain the separator, so each split is
    a reading. Copilot separates with `-`, OpenCode with `_`."""
    out = []
    for i, ch in enumerate(name):
        if ch == sep and 0 < i < len(name) - 1:
            out.append(f"mcp__{name[:i]}__{name[i + 1:]}")
            if len(out) >= _MAX_SPLITS:
                break
    return out


def _fallback(name: str, args: dict) -> Optional[tuple[str, dict]]:
    """An unknown tool checked by what it carries (section 4.2), or None."""
    if isinstance(args.get("command"), str):
        return "Bash", args
    if isinstance(args.get("url"), str):
        return "WebFetch", args
    if _WRITE_NAME.search(name):
        for k in _PATH_KEYS:
            if isinstance(args.get(k), str):
                return "Write", {**args, "file_path": args[k]}
    return None


def _result_text(raw: Any) -> tuple[str, str]:
    """(text the model would see, resultType) from toolResult/tool_result."""
    if isinstance(raw, str):
        return raw, ""
    if isinstance(raw, dict):
        text = raw.get("textResultForLlm", raw.get("text_result_for_llm"))
        rtype = _s(raw.get("resultType")) or _s(raw.get("result_type"))
        if isinstance(text, str):
            return text, rtype
        return json.dumps(raw, ensure_ascii=False), rtype
    if raw is None:
        return "", ""
    return json.dumps(raw, ensure_ascii=False), ""


def normalise_copilot(body: dict, query_event: str = "") -> Call:
    """One Copilot hook body -> a Call the hook route decides on."""
    event = event_of(body, query_event)
    style = "alias" if ("hook_event_name" in body or "tool_name" in body
                        or "session_id" in body) else "camel"
    base = {
        "hook_event_name": event or "",
        "session_id": _s(body.get("sessionId")) or _s(body.get("session_id")),
        "cwd": _s(body.get("cwd")),
        "tool_use_id": _s(body.get("toolCallId")) or _s(body.get("tool_use_id")),
    }
    if event == PROMPT:
        base["prompt"] = body.get("prompt")
        return Call(event, style, base, [base])
    name = _s(body.get("toolName")) or _s(body.get("tool_name"))
    args = _args(body["toolArgs"] if "toolArgs" in body else body.get("tool_input"))
    result_type = ""
    if event == POST:
        text, result_type = _result_text(
            body["toolResult"] if "toolResult" in body else body.get("tool_result"))
        base["tool_response"] = text

    def reading(tool: str, tool_input: dict) -> dict:
        return {**base, "tool_name": tool, "tool_input": tool_input}

    key = ALIAS.get(name, name)
    if key in BUILTIN:
        tool, mapping = BUILTIN[key]
        tool_input = _rename(args, mapping)
        if tool in ("Grep", "Glob"):
            tool_input = _search(tool_input)
            extra = [p for p in (args.get("paths") or [])[1:] if isinstance(p, str)]
            payloads = [reading(tool, tool_input)] + [
                reading(tool, {**tool_input, "path": p}) for p in extra[:_MAX_SPLITS]]
        else:
            payloads = [reading(tool, tool_input)]
        return Call(event, style, payloads[0], payloads, tool_original=name,
                    result_type=result_type)
    if name in SESSION_TOOLS or not name:
        p = reading(name, args)
        return Call(event, style, p, [], tool_original=name, unchecked=True,
                    result_type=result_type)
    if "-" in name:
        payloads = [reading(r, args) for r in mcp_readings(name)]
        if payloads:
            return Call(event, style, payloads[0], payloads, tool_original=name,
                        result_type=result_type)
    fb = _fallback(name, args)
    if fb is not None:
        p = reading(*fb)
        return Call(event, style, p, [p], tool_original=name, result_type=result_type)
    p = reading(name, args)
    return Call(event, style, p, [], tool_original=name, unchecked=True,
                result_type=result_type)


# ── OpenCode (docs/specs/opencode-agent-hooks.md section 4.4) ─────────────

#: OpenCode's built-in tools (V2.6.7, task 0 V9) -> the canonical tool and
#: its arguments -> Claude Code's.
OPENCODE_BUILTIN = {
    "shell": ("Bash", {}),
    "read": ("Read", _PATH),
    "write": ("Write", _PATH),
    "edit": ("Edit", {"path": "file_path", "oldString": "old_string",
                      "newString": "new_string", "replaceAll": "replace_all"}),
    "glob": ("Glob", {}), "grep": ("Grep", {}),
    "webfetch": ("WebFetch", {}), "websearch": ("WebSearch", {}),
}

#: Allowed without a check: nothing the runtime profile governs, or work
#: whose own tool calls run the hooks (a subagent's session, task 0 V5; Code
#: Mode's inner calls, V6).
OPENCODE_SESSION_TOOLS = frozenset({"question", "skill", "subagent", "execute"})

_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$",
                         re.M)


def patch_paths(text: Any) -> list[str]:
    """Every file an OpenCode `patch` names, in order, without repeats."""
    out: list[str] = []
    if not isinstance(text, str):
        return out
    for m in _PATCH_FILE.finditer(text):
        p = (m.group(1) or m.group(2) or "").strip()
        if p and p not in out:
            out.append(p)
        if len(out) >= _MAX_SPLITS:
            break
    return out


def normalise_opencode(body: dict, query_event: str = "") -> Call:
    """One body from Shield's OpenCode plugin -> a Call the hook route decides
    on. The plugin sends Copilot's camelCase fields; the tools are OpenCode's."""
    event = event_of(body, query_event)
    base = {
        "hook_event_name": event or "",
        "session_id": _s(body.get("sessionId")),
        "cwd": _s(body.get("cwd")),
        "tool_use_id": _s(body.get("toolCallId")),
    }
    if event == PROMPT:
        base["prompt"] = body.get("prompt")
        return Call(event, "camel", base, [base])
    name = _s(body.get("toolName"))
    args = _args(body.get("toolArgs"))
    result_type = ""
    if event == POST:
        text, result_type = _result_text(body.get("toolResult"))
        base["tool_response"] = text

    def reading(tool: str, tool_input: dict) -> dict:
        return {**base, "tool_name": tool, "tool_input": tool_input}

    def done(payloads: list, unchecked: bool = False) -> Call:
        first = payloads[0] if payloads else reading(name, args)
        return Call(event, "camel", first, [] if unchecked else payloads,
                    tool_original=name, unchecked=unchecked, result_type=result_type)

    if name in OPENCODE_BUILTIN:
        tool, mapping = OPENCODE_BUILTIN[name]
        return done([reading(tool, _rename(args, mapping))])
    if name == "patch":
        paths = patch_paths(args.get("patchText"))
        if not paths:
            # A patch that names no file cannot be placed: checked as a write
            # with no path, which the shared code denies (as a missing path).
            return done([reading("Write", {"content": _s(args.get("patchText"))})])
        content = _s(args.get("patchText"))
        return done([reading("Write", {"file_path": p, "content": content}) for p in paths])
    if name in OPENCODE_SESSION_TOOLS or not name:
        return done([], unchecked=True)
    if "_" in name:
        payloads = [reading(r, args) for r in mcp_readings(name, "_")]
        if payloads:
            return done(payloads)
    fb = _fallback(name, args)
    if fb is not None:
        return done([reading(*fb)])
    return done([], unchecked=True)


__all__ = ["ALIAS", "BUILTIN", "Call", "EVENTS", "OPENCODE_BUILTIN", "OPENCODE_SESSION_TOOLS",
           "POST", "PRE", "PROMPT", "SESSION_TOOLS", "event_of", "mcp_readings",
           "normalise_copilot", "normalise_opencode", "patch_paths"]
