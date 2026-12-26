"""What coding agents on laptops were seen doing, per runtime profile, as shapes.

Spec: docs/specs/coding-agent-policy-from-purpose.md, sections 2 and 3 (task 1).

The hook routes (/v1/shield/hooks/claude-code, /codex, /copilot) hand each
PreToolUse decision to `record` as a background task, after the answer has been
sent, so the hook's response time does not change. `record` turns the call into
SHAPES and updates an in-process buffer under a lock, with no I/O except a
cached tenant-setting lookup; a daemon thread flushes the buffer to Redis every
FLUSH_INTERVAL_S. A flush failure drops that batch and is logged.

Shapes, never content (section 3):
  exec  program basename, plus one subcommand for known multi-command tools when
        it is a lowercase word (`git push`), `python3 -m <module>`, `bash -c`;
        a script becomes its extension (`script .sh`)
  file  read|write, path under @project, ~ or /, two directory levels, then `*`
  net   host:port METHOD /first-segment (the segment only when it is a short word)
  mcp   the MCP tool name
  tool  any other tool's name (Agent, WebSearch, ...)
Arguments, flags, file and script names, query strings, contents: never.

Off unless the tenant sets `policy_learning_hooks: true` (opt-in: this is
employee-laptop activity). SHIELD_POLICY_LEARNING=off stops it process-wide.
Turning the setting off with `set_enabled` deletes every stored shape.

Storage, tenant-scoped, TTL SHIELD_POLICY_LEARNING_TTL_DAYS (default 30):
  policylearn:hook:{tenant}:{profile}    HASH "{kind}|{shape}" -> JSON entry,
                                              "_n:{kind}" -> count, "_dropped" -> count
  policylearn:hook:{tenant}:_profiles    SET of profile names with data
  policylearn:hook:{tenant}:_salt        random salt for the device and user hashes
Profile names cannot start with "_", so the two helper keys never collide.
"""

from __future__ import annotations

import collections
import hashlib
import json
import logging
import os
import posixpath
import re
import secrets
import shlex
import threading
import time
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from core.policy_learning.observe import enabled, ttl_seconds

logger = logging.getLogger("votal.policy_learning")

SETTING = "policy_learning_hooks"
KINDS = ("exec", "file", "net", "mcp", "tool")
CAPS = {"exec": 1000, "file": 1000, "net": 2000, "mcp": 500, "tool": 200}
OUTCOMES = {"allow": "allowed", "deny": "denied", "ask": "asked"}
AGENTS = {"claude-code": "claude_code", "codex": "codex", "copilot": "copilot",
          "opencode": "opencode"}
SPREAD_MAX = 50                 # device and user hashes kept per shape
FLEETS_MAX = 20
FLUSH_INTERVAL_S = 30
BUFFER_MAX = 50_000             # buffered shapes per process; further ones are dropped
SETTING_TTL_S = 60
EVICT_SHARE = 10                # over a cap, evict cap // EVICT_SHARE shapes at once
MAX_COMMAND = 8192              # longer commands are not parsed (the hook denies them anyway)

# ── shapes ───────────────────────────────────────────────────────────

SUBCOMMAND_TOOLS = frozenset("""git npm pnpm yarn npx pip pip3 uv docker podman kubectl oc helm
gh glab cargo go brew railway gcloud gsutil aws az terraform tofu launchctl security systemctl
poetry conda kustomize bun deno dotnet mvn gradle""".split())
INTERPRETERS = frozenset("python python3 node ruby perl bash sh zsh pwsh powershell".split())
WRAPPERS = frozenset("sudo doas env exec nohup time command xargs nice".split())
KEYWORDS = frozenset("""if then elif else fi while until do done in ! { } function [[ ]]""".split())
FETCHERS = frozenset(("curl", "wget"))
DATA_FLAGS = frozenset(("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F",
                        "--form", "--json", "-T", "--upload-file", "--post-data", "--post-file"))
OPERATORS = frozenset((";", "&&", "||", "|", "&", ";;", "(", ")", "|&"))
WRITE_TOOLS = frozenset(("Write", "Edit", "MultiEdit", "NotebookEdit"))
READ_TOOLS = frozenset(("Read", "Glob", "Grep"))

_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
_REDIRECT_DUP = re.compile(r"\d*[<>]&\d*-?|&>>?")
_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PROGRAM = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{1,40}$")
_SUBCOMMAND = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,40}$")
_EXT = re.compile(r"\.([A-Za-z0-9]{1,5})$")
_VERSIONED = re.compile(r"^[a-z]+\d+(\.\d+)*$")          # python3.12, node20
_SEGMENT = re.compile(r"^[A-Za-z0-9_.~-]{1,24}$")
_TOOL = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,59}$")


def _strip_heredocs(command: str) -> str:
    out, end = [], None
    for line in command.split("\n"):
        if end is not None:
            if line.strip() == end:
                end = None
            continue
        m = _HEREDOC.search(line)
        if m:
            end = m.group(2)
        out.append(line)
    return "\n".join(out)


def _newlines_to_separators(command: str) -> str:
    """A newline ends a command only outside quotes."""
    out, quote, escaped = [], None, False
    for ch in command:
        if escaped:
            escaped = False
        elif ch == "\\" and quote != "'":
            escaped = True
        elif quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "\n":
            ch = " ; "
        out.append(ch)
    return "".join(out)


def _segments(command: str) -> Iterable[list[str]]:
    text = _REDIRECT_DUP.sub(" ", _strip_heredocs(command))
    lex = shlex.shlex(_newlines_to_separators(text), posix=True, punctuation_chars=";&|()")
    lex.whitespace_split, lex.commenters = True, "#"
    seg: list[str] = []
    try:
        for tok in lex:
            if tok in OPERATORS:
                if seg:
                    yield seg
                seg = []
            else:
                seg.append(tok)
    except ValueError:          # unbalanced quotes: what was read so far still counts
        pass
    if seg:
        yield seg


def _url_shape(url: str, method: str) -> Optional[str]:
    if "$" in url or "{" in url or "`" in url:
        return None
    try:
        u = urlparse(url if "://" in url else "https://" + url)
        host = (u.hostname or "").lower()
        port = u.port or (80 if u.scheme == "http" else 443)
    except ValueError:
        return None
    if not host or len(host) > 253:
        return None
    first = (u.path or "/").strip("/").split("/")[0]
    seg = first if _SEGMENT.match(first) and first.count("-") <= 2 else ("*" if first else "")
    return f"{host}:{port} {method} /{seg}"


def exec_shapes(command: str) -> list[tuple[str, str]]:
    """Shapes for one Bash command line: ("exec", ...) per command, plus ("net", ...)
    for each URL curl or wget is given."""
    if not isinstance(command, str) or len(command) > MAX_COMMAND:
        return []
    out: list[tuple[str, str]] = []
    for toks in _segments(command):
        if toks[0] in ("for", "select", "case"):
            continue
        while toks:
            if _ENV.match(toks[0]) or toks[0] in KEYWORDS:
                toks = toks[1:]
            elif toks[0] in WRAPPERS:       # sudo -E git push: look through to git
                toks = toks[1:]
                while toks and toks[0].startswith("-") and toks[0] != "-":
                    toks = toks[1:]
            else:
                break
        if not toks:
            continue
        prog = posixpath.basename(toks[0])
        if not _PROGRAM.match(prog) or prog.isupper() or prog.isdigit():
            continue
        ext = _EXT.search(prog)
        if ext and not _VERSIONED.match(prog):
            out.append(("exec", f"script .{ext.group(1).lower()}"))
            continue
        args = toks[1:]
        shape = prog
        words = [a for a in args if not a.startswith("-")]
        if prog in SUBCOMMAND_TOOLS and words and _SUBCOMMAND.match(words[0]) \
                and words[0] == args[0]:
            shape = f"{prog} {words[0]}"
        elif prog.rstrip("0123456789.") in INTERPRETERS:
            if "-c" in args[:2]:
                shape = f"{prog} -c"
            elif "-m" in args[:2]:
                i = args.index("-m")
                mod = args[i + 1] if i + 1 < len(args) else ""
                shape = f"{prog} -m {mod}" if _MODULE.match(mod) else f"{prog} -m"
        out.append(("exec", shape[:80]))
        if prog in FETCHERS:
            method = "GET"
            for i, tok in enumerate(args):
                if tok in ("-X", "--request", "--method") and i + 1 < len(args):
                    method = re.sub(r"[^A-Z]", "", args[i + 1].upper())[:10] or "GET"
                elif tok.split("=", 1)[0] in DATA_FLAGS and method == "GET":
                    method = "POST"
            for tok in args:
                if tok.startswith(("http://", "https://")):
                    s = _url_shape(tok, method)
                    if s:
                        out.append(("net", s))
    return out


def file_shape(raw: Any, op: str, payload: dict) -> Optional[str]:
    """`write @project/src/lib/*`: two directory levels, never the file name."""
    from core.runtime_policy import hooks

    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_COMMAND:
        return None
    home = hooks.home_dir(payload)
    project = hooks.project_root(payload.get("cwd"), home)
    path = hooks.session_path(raw, project or "/", home)
    if project and (path == project or path.startswith(project.rstrip("/") + "/")):
        root, rest = "@project", path[len(project.rstrip("/")):]
    elif path == "~" or path.startswith("~/"):
        root, rest = "~", path[1:]
    else:
        root, rest = "", path
    parts = [p for p in rest.split("/") if p]
    dirs = parts[:-1][:2]
    return f"{op} " + "/".join([root, *dirs, "*"])[:200]


def shapes(payload: dict) -> list[tuple[str, str]]:
    """The shapes of one PreToolUse call (Claude Code's shape; Codex and Copilot
    calls arrive already normalized to it)."""
    tool = payload.get("tool_name") if isinstance(payload.get("tool_name"), str) else ""
    ti = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    if tool == "Bash":
        return exec_shapes(ti.get("command"))
    if tool in WRITE_TOOLS:
        s = file_shape(ti.get("notebook_path") or ti.get("file_path"), "write", payload)
        return [("file", s)] if s else []
    if tool in READ_TOOLS:
        raw = ti.get("file_path") or ti.get("path") or payload.get("cwd")
        s = file_shape(raw, "read", payload)
        return [("file", s)] if s else []
    if tool == "WebFetch":
        s = _url_shape(ti.get("url") or "", "GET") if isinstance(ti.get("url"), str) else None
        return [("net", s)] if s else []
    if tool.startswith("mcp__"):
        return [("mcp", tool[:120])]
    if _TOOL.match(tool):
        return [("tool", tool)]
    return []


# ── the tenant setting ───────────────────────────────────────────────

_setting_cache: dict[str, tuple[float, bool]] = {}
_setting_lock = threading.Lock()


def opted_in(tenant_id: str) -> bool:
    """`policy_learning_hooks: true` in the tenant config, cached SETTING_TTL_S."""
    now = time.time()
    with _setting_lock:
        hit = _setting_cache.get(tenant_id)
    if hit and now - hit[0] < SETTING_TTL_S:
        return hit[1]
    try:
        from storage.tenant_store import get_tenant
        on = (get_tenant(tenant_id) or {}).get(SETTING) is True
    except Exception:           # noqa: BLE001 - unknown means off
        on = False
    with _setting_lock:
        _setting_cache[tenant_id] = (now, on)
    return on


def set_enabled(tenant_id: str, on: bool, *, actor: str = "") -> dict:
    """Turn collection on or off for a tenant. Off deletes everything stored."""
    from storage.tenant_store import update_tenant

    update_tenant(tenant_id, {SETTING: bool(on)}, actor=actor,
                  history_reason="policy learning for coding agents " + ("on" if on else "off"))
    with _setting_lock:
        _setting_cache.pop(tenant_id, None)
    deleted = 0 if on else forget(tenant_id)
    return {"enabled": bool(on), "deleted_profiles": deleted}


# ── the buffer ───────────────────────────────────────────────────────

_buffer: dict[tuple, dict] = {}
_lock = threading.Lock()
_last_flush = 0.0
_flushing = False
dropped_in_process = 0


def record(tenant_id: str, *, profile: Optional[str], target: str, payload: dict,
           decision: str, monitor: bool = False, device: str = "", user: str = "",
           fleet: str = "") -> int:
    """Note one PreToolUse decision. Runs after the hook has answered. Never
    raises. Returns how many shapes were buffered."""
    global dropped_in_process
    if not (tenant_id and profile and isinstance(payload, dict)) or not enabled():
        return 0
    try:
        if not opted_in(tenant_id):
            return 0
        found = shapes(payload)
        if not found:
            return 0
        now = int(time.time())
        outcome = OUTCOMES.get(decision, "denied")
        agent = AGENTS.get(target, "claude_code")
        n = 0
        with _lock:
            for kind, shape in dict.fromkeys(found):
                key = (tenant_id, profile, kind, shape)
                e = _buffer.get(key)
                if e is None:
                    if len(_buffer) >= BUFFER_MAX:
                        dropped_in_process += 1
                        continue
                    e = _buffer[key] = {"calls": 0, "outcomes": collections.Counter(),
                                        "monitor": 0, "first_seen": now, "last_seen": now,
                                        "devices": set(), "users": set(),
                                        "fleets": collections.Counter(), "agents": set()}
                e["calls"] += 1
                e["last_seen"] = now
                e["outcomes"][outcome] += 1
                if monitor:
                    e["monitor"] += 1
                if device and len(e["devices"]) < SPREAD_MAX:
                    e["devices"].add(device[:200])
                if user and len(e["users"]) < SPREAD_MAX:
                    e["users"].add(user[:200])
                if fleet:
                    e["fleets"][fleet[:64]] += 1
                e["agents"].add(agent)
                n += 1
        _maybe_flush()
        return n
    except Exception:           # noqa: BLE001 - the hook has already answered
        logger.debug("hook observation failed", exc_info=True)
        return 0


def _maybe_flush() -> None:
    global _last_flush, _flushing
    now = time.time()
    if now - _last_flush < FLUSH_INTERVAL_S or _flushing:
        return
    _last_flush = now
    _flushing = True
    threading.Thread(target=_flush_guarded, daemon=True, name="policylearn-hook-flush").start()


def _flush_guarded() -> None:
    global _flushing
    try:
        flush()
    finally:
        _flushing = False


# ── the store ────────────────────────────────────────────────────────


def _key(tenant_id: str, profile: str) -> str:
    return f"policylearn:hook:{tenant_id}:{profile}"


def _index_key(tenant_id: str) -> str:
    return f"policylearn:hook:{tenant_id}:_profiles"


def _salt_key(tenant_id: str) -> str:
    return f"policylearn:hook:{tenant_id}:_salt"


def _s(v) -> str:
    return v.decode() if isinstance(v, bytes) else ("" if v is None else str(v))


class _Memory:
    """The in-memory fallback (dev and tests), with the few commands used here."""

    def __init__(self):
        from storage.tenant_store import _fallback_store
        self.d = _fallback_store

    def hget(self, k, f):
        return (self.d.get(k) or {}).get(f)

    def hset(self, k, f, v):
        self.d.setdefault(k, {})[f] = v

    def hdel(self, k, *fs):
        h = self.d.get(k) or {}
        for f in fs:
            h.pop(f, None)

    def hgetall(self, k):
        return dict(self.d.get(k) or {})

    def hincrby(self, k, f, n=1):
        h = self.d.setdefault(k, {})
        h[f] = str(int(h.get(f) or 0) + n)
        return int(h[f])

    def sadd(self, k, *ms):
        self.d.setdefault(k, set()).update(ms)

    def smembers(self, k):
        return set(self.d.get(k) or set())

    def get(self, k):
        return self.d.get(k)

    def set(self, k, v, nx=False):
        if nx and k in self.d:
            return None
        self.d[k] = v
        return True

    def delete(self, *ks):
        for k in ks:
            self.d.pop(k, None)

    def expire(self, k, ttl):
        return True


def _store():
    from storage.tenant_store import _get_redis
    return _get_redis() or _Memory()


def _salt(r, tenant_id: str) -> str:
    k = _salt_key(tenant_id)
    salt = _s(r.get(k))
    if not salt:
        r.set(k, secrets.token_hex(16), nx=True)
        salt = _s(r.get(k))
    r.expire(k, ttl_seconds())
    return salt


def _h8(salt: str, value: str) -> str:
    return hashlib.sha256(f"{salt}|{value}".encode()).hexdigest()[:8]


def _merge(old: Optional[dict], new: dict, salt: str) -> dict:
    out = dict(old or {})
    out["calls"] = int(out.get("calls") or 0) + new["calls"]
    outcomes = {k: int(v) for k, v in (out.get("outcomes") or {}).items()}
    for k, v in new["outcomes"].items():
        outcomes[k] = outcomes.get(k, 0) + v
    out["outcomes"] = outcomes
    out["monitor"] = int(out.get("monitor") or 0) + new["monitor"]
    out["first_seen"] = min(int(out.get("first_seen") or new["first_seen"]), new["first_seen"])
    out["last_seen"] = max(int(out.get("last_seen") or 0), new["last_seen"])
    for name in ("devices", "users"):
        merged = list(out.get(name) or [])
        for h in sorted(_h8(salt, v) for v in new[name]):
            if h not in merged and len(merged) < SPREAD_MAX:
                merged.append(h)
        out[name] = merged
    fleets = {k: int(v) for k, v in (out.get("fleets") or {}).items()}
    for k, v in new["fleets"].items():
        if k in fleets or len(fleets) < FLEETS_MAX:
            fleets[k] = fleets.get(k, 0) + v
    out["fleets"] = fleets
    out["agents"] = sorted(set(out.get("agents") or []) | new["agents"])
    return out


def _evict(r, name: str, kind: str, cap: int) -> int:
    """Make room in one kind: shapes seen on a single laptop go first, then the
    least seen, then the oldest. Returns how many were removed."""
    victims = []
    for field, raw in (r.hgetall(name) or {}).items():
        field = _s(field)
        if not field.startswith(kind + "|"):
            continue
        try:
            e = json.loads(_s(raw))
        except ValueError:
            victims.append(((False, 0, 0), field))
            continue
        spread = max(len(e.get("devices") or []), len(e.get("users") or []))
        victims.append(((spread > 1, int(e.get("calls") or 0), int(e.get("last_seen") or 0)),
                        field))
    victims.sort()
    gone = [f for _, f in victims[:max(1, cap // EVICT_SHARE)]]
    if gone:
        r.hdel(name, *gone)
        r.hincrby(name, f"_n:{kind}", -len(gone))
        r.hincrby(name, "_dropped", len(gone))
    return len(gone)


def flush() -> int:
    """Write the buffer to the store. Returns how many shapes were written. A
    store failure drops the batch (logged); nothing here reaches a request."""
    with _lock:
        batch = dict(_buffer)
        _buffer.clear()
    if not batch:
        return 0
    written = 0
    try:
        r = _store()
        ttl = ttl_seconds()
        by_profile: dict[tuple, list] = collections.defaultdict(list)
        for (tenant_id, profile, kind, shape), entry in batch.items():
            by_profile[(tenant_id, profile)].append((kind, shape, entry))
        salts: dict[str, Optional[str]] = {}
        for (tenant_id, profile), items in by_profile.items():
            if tenant_id not in salts:
                salts[tenant_id] = _salt(r, tenant_id) if opted_in(tenant_id) else None
            salt = salts[tenant_id]
            if salt is None:
                continue
            name = _key(tenant_id, profile)
            evicted: set = set()
            for kind, shape, entry in items:
                field = f"{kind}|{shape}"
                raw = r.hget(name, field)
                if raw is None:
                    cap = CAPS[kind]
                    if int(_s(r.hget(name, f"_n:{kind}")) or 0) >= cap:
                        if kind in evicted or not _evict(r, name, kind, cap):
                            r.hincrby(name, "_dropped", 1)
                            continue
                        evicted.add(kind)
                    r.hincrby(name, f"_n:{kind}", 1)
                old = json.loads(_s(raw)) if raw is not None else None
                r.hset(name, field, json.dumps(_merge(old, entry, salt), separators=(",", ":")))
                written += 1
            r.expire(name, ttl)
            r.sadd(_index_key(tenant_id), profile)
            r.expire(_index_key(tenant_id), ttl)
    except Exception as e:      # noqa: BLE001 - a lost batch is acceptable, a failed call is not
        logger.warning("hook policy learning flush dropped %d shapes: %s", len(batch), e)
    return written


def forget(tenant_id: str) -> int:
    """Delete every stored shape for a tenant, and its salt. Returns how many
    profiles had data."""
    with _lock:
        for key in [k for k in _buffer if k[0] == tenant_id]:
            del _buffer[key]
    r = _store()
    profiles = [_s(p) for p in (r.smembers(_index_key(tenant_id)) or [])]
    if profiles:
        r.delete(*[_key(tenant_id, p) for p in profiles])
    r.delete(_index_key(tenant_id), _salt_key(tenant_id))
    return len(profiles)


def read(tenant_id: str, profile: str, days: int = 14, fleet: str = "") -> dict:
    """Shapes seen in the last `days` (optionally on one fleet):
    {"shapes": [{kind, shape, calls, outcomes, monitor, first_seen, last_seen,
    devices, users, fleets, agents}], "dropped": n, "laptops": n, "people": n}.
    Device and user hashes are returned as counts only; "laptops" and "people"
    count distinct hashes across every shape in the window."""
    raw = _store().hgetall(_key(tenant_id, profile)) or {}
    since = int(time.time()) - max(1, int(days)) * 86400
    out, dropped = [], 0
    laptops, people = set(), set()
    for field, value in raw.items():
        field, value = _s(field), _s(value)
        if field == "_dropped":
            dropped = int(value or 0)
            continue
        kind, _, shape = field.partition("|")
        if kind not in KINDS or not shape:
            continue
        try:
            e = json.loads(value)
        except ValueError:
            continue
        if int(e.get("last_seen") or 0) < since or (fleet and fleet not in (e.get("fleets") or {})):
            continue
        laptops.update(e.get("devices") or [])
        people.update(e.get("users") or [])
        out.append({"kind": kind, "shape": shape, **e,
                    "devices": len(e.get("devices") or []), "users": len(e.get("users") or [])})
    out.sort(key=lambda e: (KINDS.index(e["kind"]), -int(e.get("calls") or 0), e["shape"]))
    return {"shapes": out, "dropped": dropped, "laptops": len(laptops), "people": len(people)}


def reset_for_tests() -> None:
    global _last_flush, _flushing, dropped_in_process
    with _lock:
        _buffer.clear()
    with _setting_lock:
        _setting_cache.clear()
    _last_flush = 0.0
    _flushing = False
    dropped_in_process = 0
