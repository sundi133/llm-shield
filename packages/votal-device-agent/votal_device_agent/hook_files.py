"""Files attached to a prompt in the Claude Code and Codex desktop apps
(docs/specs/hook-attached-files.md).

  votal-device-agent hook-files --target <claude-code|codex> [--on-failure allow|block]

Started by the coding agent's prompt hook (hook_files.sh on macOS and Linux,
directly on Windows), so it runs as the signed-in person. It finds the files
the app attached to the prompt on stdin, reads them, and asks the agent on
127.0.0.1 about each; the agent asks Shield (Agent.hook_file). Any blocked
file refuses the prompt.

The agent service never opens a path a prompt names: it runs as root or
SYSTEM, and the person may not be allowed to read that file. Only names, sizes
and bytes go to it.
"""

from __future__ import annotations

import http.client
import json
import mimetypes
import os
import queue
import re
import stat
import sys
import threading
import time
from urllib.parse import quote

MAX_FILES = 20
MAX_BYTES = 10 * 1024 * 1024         # model.FILE_MAX_BYTES; a test pins them together
#: All files together. The hook's own limit is 30 s (agent_hooks.HOOK_TIMEOUT_S).
DEADLINE_S = 20.0
WORKERS = 4
MAX_NAMED = 3                        # blocked files named in the message
COULD_NOT = "Blocked by Votal Shield: the attached files could not be checked"

#: macOS and Linux: grep looks at the prompt first, so the agent's binary
#: starts only when something may be attached.
HOOK_FILES_SH = r"""#!/bin/sh
# Votal Shield: files attached to a prompt in Claude Code and Codex. Written by
# the Votal device agent (docs/specs/hook-attached-files.md).
#   --target claude-code|codex  --helper <votal-device-agent>  --on-failure allow|block
TARGET="" HELPER="" ONFAIL=allow
while [ $# -gt 0 ]; do
    case "$1" in
        --target) TARGET="${2:-}"; shift; [ $# -gt 0 ] && shift ;;
        --helper) HELPER="${2:-}"; shift; [ $# -gt 0 ] && shift ;;
        --on-failure) ONFAIL="${2:-}"; shift; [ $# -gt 0 ] && shift ;;
        *) shift ;;
    esac
done
could_not() {
    [ "$ONFAIL" = "block" ] && printf '{"decision":"block","reason":"%s"}\n' "@COULD_NOT@"
    exit 0
}
IN=$(mktemp "${TMPDIR:-/tmp}/votal-files.XXXXXX") || could_not
trap 'rm -f "$IN"' EXIT
trap 'exit 1' HUP INT TERM
chmod 600 "$IN"
cat > "$IN" || could_not
case "$TARGET" in
    codex) MARK='Files mentioned by the user' ;;
    *) MARK='@' ;;
esac
LC_ALL=C grep -qF "$MARK" "$IN" || exit 0
"$HELPER" hook-files --target "$TARGET" --on-failure "$ONFAIL" < "$IN" || could_not
exit 0
""".replace("@COULD_NOT@", COULD_NOT)

# ── which files a prompt attaches ────────────────────────────────────

_QUOTED = re.compile(r'(?:^|(?<=\s))@"([^"\n]+)"')
_BARE = re.compile(r'(?:^|(?<=\s))@([^\s"]+)')
_LINES = re.compile(r"#L\d+(?:-L?\d+)?$")
_CODEX_HEAD = re.compile(r"^# Files mentioned by the user:[ \t]*$", re.M)
_CODEX_END = re.compile(r"^## My request", re.M)
_CODEX_FILE = re.compile(r"^## .+?: ((?:/|[A-Za-z]:[\\/]|\\\\).*?)[ \t]*$", re.M)
_CODEX_RANGE = re.compile(r" \(lines? [\d, -]+\)$")


def _exists(path: str) -> bool:
    try:
        os.stat(path)
        return True
    except (OSError, ValueError):
        return False


def is_network(path: str) -> bool:
    return path.replace("\\", "/").startswith("//")


def _claude_paths(prompt: str, cwd: str) -> list[str]:
    def full(p: str) -> str:
        return os.path.join(cwd or os.getcwd(), os.path.expanduser(p))
    found = []
    for m in sorted([*_QUOTED.finditer(prompt), *_BARE.finditer(prompt)], key=lambda m: m.start()):
        raw, quoted = m.group(1), m.re is _QUOTED
        if is_network(raw):
            if quoted:
                found.append(raw)
            continue
        tries = [raw, _LINES.sub("", raw)]
        if not quoted:
            tries.append(_LINES.sub("", raw.rstrip(".,;:!?)]}'")))
        hit = next((full(t) for t in tries if t and _exists(full(t))), None)
        if hit:
            found.append(hit)
        elif quoted:
            found.append(full(raw))         # an attachment that cannot be read
        # A bare @word naming no file is an address or a handle, not a file.
    return found


def _codex_paths(prompt: str) -> list[str]:
    """Only the block Codex's desktop app writes, not paths typed elsewhere."""
    head = _CODEX_HEAD.search(prompt)
    if not head:
        return []
    end = _CODEX_END.search(prompt, head.end())
    found = []
    for m in _CODEX_FILE.finditer(prompt, head.end(), end.start() if end else len(prompt)):
        path = m.group(1)
        if not is_network(path) and not _exists(path):
            path = _CODEX_RANGE.sub("", path)
        found.append(path)
    return found


def attached_paths(target: str, prompt: str, cwd: str = "") -> list[str]:
    """The files the app attached, in order, each once."""
    paths = _codex_paths(prompt) if target == "codex" else _claude_paths(prompt, cwd)
    return list(dict.fromkeys(p if is_network(p) else os.path.normpath(p) for p in paths))


# ── reading one ──────────────────────────────────────────────────────


def read_file(path: str) -> tuple[str, bytes, int]:
    """(state, bytes, size). state: ok, too_large (no bytes), folder or
    unreadable. Regular files only: a pipe or device is never opened, and a
    network path is never touched."""
    if is_network(path):
        return "unreadable", b"", 0
    try:
        st = os.stat(path)
        if stat.S_ISDIR(st.st_mode):
            return "folder", b"", 0
        if not stat.S_ISREG(st.st_mode):
            return "unreadable", b"", 0
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                return "unreadable", b"", 0
            data = f.read(MAX_BYTES + 1) if st.st_size <= MAX_BYTES else b""
        size = max(st.st_size, len(data))
        return ("too_large", b"", size) if size > MAX_BYTES else ("ok", data, size)
    except (OSError, ValueError):
        return "unreadable", b"", 0


# ── asking the agent ─────────────────────────────────────────────────


def ask_agent(port: int, secret: str, target: str, name: str, state: str, data: bytes, size: int,
              timeout_s: float) -> dict:
    """The running agent's {"action", "reason"?}. Raises OSError or ValueError."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=max(0.1, timeout_s))
    try:
        conn.request("POST", f"/v1/local/{target}/hook-file", body=data, headers={
            "X-Votal-Local-Secret": secret, "X-Votal-File-Name": quote(name, errors="replace"),
            "X-Votal-File-State": state, "X-Votal-File-Size": str(size),
            "Content-Type": mimetypes.guess_type(name)[0] or "application/octet-stream"})
        r = conn.getresponse()
        raw = r.read(1 << 16)
        answer = json.loads(raw) if r.status == 200 else None
    except http.client.HTTPException as e:
        raise OSError(str(e)) from e
    finally:
        conn.close()
    if not isinstance(answer, dict) or answer.get("action") not in ("allow", "block"):
        raise ValueError("not an answer")
    return answer


def check(paths: list[str], ask, on_failure: str = "allow",
          deadline_s: float = DEADLINE_S) -> str:
    """The reason to refuse the prompt, or "". ask(name, state, data, size,
    timeout_s) is the agent's answer about one file."""
    end = time.monotonic() + deadline_s
    todo: queue.Queue = queue.Queue()
    done: queue.Queue = queue.Queue()
    jobs = list(paths[:MAX_FILES])
    extra = len(paths) - len(jobs)
    for i, path in enumerate(jobs):
        todo.put((i, path))
    if extra > 0:
        todo.put((len(jobs), None))      # not read: the agent counts them, fail_mode decides
    want = len(jobs) + (extra > 0)

    def work() -> None:
        while True:
            try:
                i, path = todo.get_nowait()
            except queue.Empty:
                return
            try:
                if path is None:
                    name, state, data, size = f"{extra} more", "too_many", b"", extra
                else:
                    name = os.path.basename(path.replace("\\", "/")) or "file"
                    state, data, size = read_file(path)
                done.put((i, name, ask(name, state, data, size, end - time.monotonic())))
            except Exception:       # noqa: BLE001 - no answer: on_failure decides
                done.put((i, "", None))

    # Daemon threads: one stuck in a slow read must not hold the prompt.
    for _ in range(min(WORKERS, want)):
        threading.Thread(target=work, daemon=True).start()
    answers: dict = {}
    while len(answers) < want:
        try:
            i, name, answer = done.get(timeout=max(0.0, end - time.monotonic()))
        except queue.Empty:
            break
        answers[i] = (name, answer)
    blocked = [f"{name}: {a.get('reason') or 'not allowed by policy'}"
               for _i, (name, a) in sorted(answers.items()) if a and a["action"] == "block"]
    if blocked:
        rest = len(blocked) - MAX_NAMED
        return ("Blocked by Votal Shield: " + "; ".join(blocked[:MAX_NAMED])
                + (f"; and {rest} more" if rest > 0 else ""))
    answered = sum(1 for _name, a in answers.values() if a)
    return COULD_NOT if answered < want and on_failure == "block" else ""


def main(target: str, on_failure: str = "allow", config_path: str = "", stdin=None,
         stdout=None) -> int:
    """Prints the hook's answer: nothing, or a decision to refuse the prompt."""
    from votal_device_agent import native_host
    stdin, stdout = stdin or sys.stdin.buffer, stdout or sys.stdout
    try:
        body = json.loads(stdin.read().decode("utf-8-sig"))
        prompt, cwd = body.get("prompt"), body.get("cwd")
    except (ValueError, AttributeError):
        return 1                         # not a hook's input: the caller's --on-failure decides
    if not isinstance(prompt, str):
        return 0
    paths = attached_paths(target, prompt, cwd if isinstance(cwd, str) else "")
    if not paths:
        return 0
    hello = native_host.answer({"type": "hello"}, config_path=config_path)

    def ask(name, state, data, size, timeout_s):
        if not hello.get("ok"):
            raise OSError("the agent is not running")
        return ask_agent(hello["port"], hello["secret"], target, name, state, data, size, timeout_s)

    reason = check(paths, ask, on_failure)
    if reason:
        stdout.write(json.dumps({"decision": "block", "reason": reason}) + "\n")
        stdout.flush()
    return 0
