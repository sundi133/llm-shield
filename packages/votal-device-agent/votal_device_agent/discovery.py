"""The AI inventory collector: which AI apps, IDE extensions, coding agents,
local model servers and MCP servers this laptop has.

Spec: docs/specs/ai-discovery.md, task 2. Off unless the device policy turns it
on (`discovery.enabled`). It matches locally against the catalog signals the
signed bundle carries and reports matches only, so it never sends an app list,
an extension list, a path outside the known MCP config files, or anything from
those files beyond the server name, the command's base name, the package and
the host. MCP `env` values and arguments are never read into a report.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shutil
import socket
from pathlib import Path
from typing import Callable, Iterable, Optional

SKIP_HOMES = {"Shared", "Guest", "Public", "Default", "Default User", "All Users", "defaultuser0"}
EXTENSION_DIRS = (".vscode/extensions", ".vscode-insiders/extensions", ".cursor/extensions",
                  ".windsurf/extensions", ".vscode-oss/extensions")
USER_BIN_DIRS = (".local/bin", ".npm-global/bin", ".bun/bin", ".cargo/bin", "bin", ".volta/bin",
                 "AppData/Roaming/npm")
SYSTEM_BIN_DIRS = ("/usr/local/bin", "/opt/homebrew/bin")
OBS_MAX = 500
_VERSION_SUFFIX = re.compile(r"-\d+(\.\d+)*([-.][\w.]+)?$")


def user_homes(os_name: str) -> list[Path]:
    root = Path("/Users") if os_name == "macos" else Path(os.environ.get("SystemDrive", "C:") + "/Users") \
        if os_name == "windows" else Path("/home")
    try:
        return [p for p in root.iterdir() if p.is_dir() and p.name not in SKIP_HOMES
                and not p.name.startswith(".")]
    except OSError:
        return []


def _port_open(port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _apps_macos(app_dirs: Iterable[Path], wanted: set) -> set:
    found = set()
    for d in app_dirs:
        try:
            bundles = list(d.glob("*.app"))
        except OSError:
            continue
        for app in bundles:
            try:
                with open(app / "Contents" / "Info.plist", "rb") as f:
                    bid = plistlib.load(f).get("CFBundleIdentifier")
            except Exception:
                continue
            if isinstance(bid, str) and bid.lower() in wanted:
                found.add(bid)
    return found


def _apps_windows(roots: Iterable[Path], wanted: set, local_dirs: Iterable[Path] = (),
                  store_dir: Optional[Path] = None) -> set:
    r"""Catalog app ids found on a Windows laptop:

    * executables two folders deep under the program folders (vendor/app/app.exe);
    * per-user installs under AppData\Local: one folder deep, plus the
      `app-<version>` folder Squirrel installers use (Claude desktop:
      AppData\Local\AnthropicClaude\app-1.2.3\claude.exe);
    * Microsoft Store apps by package name, from the WindowsApps folder names
      (`OpenAI.Codex_1.0_x64__2p2nqsd0c76g0` is the ChatGPT app). Only the
      names are read, never the packages' contents.

    Matching is case-insensitive; the name reported is the one on disk."""
    found = set()

    def scan(root: Path, patterns) -> None:
        try:
            for pattern in patterns:
                for exe in root.glob(pattern):
                    if exe.name.lower() in wanted:
                        found.add(exe.name)
        except OSError:
            pass

    for root in roots:
        scan(root, ("*/*.exe", "*/*/*.exe"))
    for root in local_dirs:
        scan(root, ("*/*.exe", "*/app-*/*.exe"))
    if store_dir is not None:
        try:
            for d in store_dir.iterdir():
                package = d.name.split("_", 1)[0]
                if package.lower() in wanted:
                    found.add(package)
        except OSError:
            pass                      # WindowsApps cannot be listed: skipped
    return found


def _extensions(homes: Iterable[Path], wanted: set) -> set:
    found = set()
    for home in homes:
        for rel in EXTENSION_DIRS:
            try:
                names = [p.name for p in (home / rel).iterdir() if p.is_dir()]
            except OSError:
                continue
            for n in names:
                ext_id = _VERSION_SUFFIX.sub("", n).lower()
                if ext_id in wanted:
                    found.add(ext_id)
    return found


def _binaries(homes: Iterable[Path], names: set, which: Callable) -> set:
    found = set()
    dirs = [Path(d) for d in SYSTEM_BIN_DIRS] + [h / rel for h in homes for rel in USER_BIN_DIRS]
    for name in names:
        if which(name):
            found.add(name)
            continue
        for d in dirs:
            if (d / name).exists() or (d / f"{name}.exe").exists() or (d / f"{name}.cmd").exists():
                found.add(name)
                break
    return found


#: Flags whose next argument is a value (often a secret or a path), never a package.
_VALUE_FLAGS = {"-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish",
                "--name", "-w", "--workdir", "--network", "-u", "--user", "--from", "--with",
                "--python", "--prefix", "--registry", "--cwd", "--directory", "-c", "--config"}
_SUBCOMMANDS = {"run", "dlx", "exec", "x", "tool", "start"}
_PACKAGE = re.compile(r"^(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*(@[\w.^~<>=*-]+)?$", re.I)
_IMAGE = re.compile(r"^[a-z0-9][\w.-]*(/[a-z0-9][\w.-]*)+(:[\w.-]+)?$", re.I)


def _strip_version(name: str) -> str:
    if name.startswith("@"):
        i = name.find("@", 1)
        return name[:i] if i > 0 else name
    return name.split("@", 1)[0]


def _package_from(command: str, args: list) -> str:
    """The package or image an MCP server runs (npx -y @scope/pkg, uvx pkg,
    python -m module, docker run ... image), and nothing else: values of flags
    that take one, and anything with "=" or a file path, are never returned."""
    args = [a for a in args if isinstance(a, str)]
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
    if base.startswith("python") and "-m" in args:
        i = args.index("-m")
        return args[i + 1] if i + 1 < len(args) and _PACKAGE.match(args[i + 1]) else ""
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in _VALUE_FLAGS:
            skip = True
            continue
        if a.startswith("-") or a.lower() in _SUBCOMMANDS or "=" in a:
            continue
        if base == "docker" or base == "podman":
            if _IMAGE.match(a) or _PACKAGE.match(a):
                return a
            continue
        if _PACKAGE.match(a) and not a.endswith((".js", ".py", ".ts", ".mjs", ".cjs")):
            return _strip_version(a)
        return ""
    return ""


def _host(url: str) -> str:
    # Userinfo (user:token@) is skipped: the host comes after it, and the
    # credential must never be reported as one.
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?([^/:?#@]+)", str(url or "").strip().lower())
    return m.group(1) if m else ""


def _servers_from(data, key: str) -> dict:
    out = {}
    if not isinstance(data, dict):
        return out
    block = data.get(key)
    if isinstance(block, dict):
        out.update(block)
    # Claude Code keeps per-project servers under projects.<path>.mcpServers.
    for proj in (data.get("projects") or {}).values() if isinstance(data.get("projects"), dict) else []:
        if isinstance(proj, dict) and isinstance(proj.get(key), dict):
            out.update(proj[key])
    return out


def _read_config(path: Path):
    try:
        if path.stat().st_size > 5_000_000:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if path.suffix == ".toml":
        try:
            import tomllib
            return tomllib.loads(text)
        except Exception:
            return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _expand(path: str, home: Path) -> Path:
    p = path.replace("%APPDATA%", str(home / "AppData" / "Roaming")) \
            .replace("%USERPROFILE%", str(home))
    if p.startswith("~"):
        p = str(home) + p[1:]
    return Path(p)


def _mcp_servers(homes: Iterable[Path], paths: list, os_name: str) -> list:
    out, seen = [], set()
    for home in homes:
        for spec in paths:
            if spec.get("os") not in ("any", os_name):
                continue
            data = _read_config(_expand(spec["path"], home))
            for name, cfg in _servers_from(data, spec.get("key") or "mcpServers").items():
                if not isinstance(cfg, dict):
                    continue
                command = str(cfg.get("command") or "")
                mcp = {"server_name": str(name)[:100],
                       "command": command.replace("\\", "/").rsplit("/", 1)[-1][:64],
                       "package": _package_from(command, list(cfg.get("args") or []))[:200],
                       "host": _host(cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or ""),
                       "client": spec.get("client", "")}
                key = (mcp["server_name"], mcp["package"], mcp["host"], mcp["command"])
                if key in seen or not (mcp["command"] or mcp["host"]):
                    continue
                seen.add(key)
                out.append({"kind": "mcp_server", "mcp": mcp})
    return out


def collect(catalog: dict, *, os_name: str, homes: Optional[list] = None,
            app_dirs: Optional[list] = None, program_dirs: Optional[list] = None,
            local_dirs: Optional[list] = None, store_dir: Optional[Path] = None,
            which: Callable = shutil.which, port_open: Callable = _port_open) -> list[dict]:
    """Observations for the heartbeat's ai_inventory field. Never raises."""
    homes = homes if homes is not None else user_homes(os_name)
    obs: list[dict] = []
    try:
        wanted_apps = {a.lower() for e in catalog.get("apps") or [] for a in e.get("app_ids") or []}
        if os_name == "macos":
            dirs = app_dirs if app_dirs is not None else [Path("/Applications")] + [h / "Applications" for h in homes]
            for bid in sorted(_apps_macos(dirs, wanted_apps)):
                obs.append({"kind": "app", "app_id": bid})
        elif os_name == "windows":
            pf = program_dirs if program_dirs is not None else [
                Path(os.environ.get("ProgramFiles", "C:/Program Files")),
                Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)"))] + \
                [h / "AppData" / "Local" / "Programs" for h in homes]
            local = [h / "AppData" / "Local" for h in homes] if program_dirs is None else []
            store = (Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "WindowsApps"
                     if program_dirs is None else None)
            for exe in sorted(_apps_windows(pf, wanted_apps, local_dirs if local_dirs is not None
                                            else local, store_dir if store_dir is not None else store)):
                obs.append({"kind": "app", "app_id": exe})
        wanted_ext = {x.lower() for e in catalog.get("extensions") or [] for x in e.get("ids") or []}
        for ext in sorted(_extensions(homes, wanted_ext)):
            obs.append({"kind": "extension", "extension": ext})
        names = {n for e in catalog.get("binaries") or [] for n in e.get("names") or []}
        for b in sorted(_binaries(homes, names, which)):
            obs.append({"kind": "binary", "binary": b})
        for p in sorted({p for e in catalog.get("ports") or [] for p in e.get("ports") or []}):
            if port_open(p):
                obs.append({"kind": "port", "port": p})
        obs.extend(_mcp_servers(homes, catalog.get("mcp_config_paths") or [], os_name))
    except Exception:
        pass
    return obs[:OBS_MAX]


def digest(obs: list) -> str:
    return hashlib.sha256(json.dumps(obs, sort_keys=True).encode()).hexdigest()


# ── running AI tools (docs/specs/discovery-running-mcp-graph-posture.md, task 1) ──
#
# Which catalog tools ran on this laptop today, and as which OS users. The
# process list is read locally and matched against the bundle's `processes`;
# only matched catalog names and user names are reported, never a path, PID,
# command line or any other process.

RUNNING_SAMPLE_S = 300
RUNNING_USERS_MAX = 10
#: A CLI agent installed with npm (Gemini CLI, Qwen Code...) runs as `node`; the
#: script it runs names it. Read locally to match, never reported.
INTERPRETERS = frozenset({"node", "bun", "deno"})
_SCRIPT_EXT = re.compile(r"\.(c|m)?js$")
_NOT_A_USER = {"", "n/a"}


def _proc_base(path: str) -> str:
    b = str(path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return b[:-4] if b.lower().endswith(".exe") else b


def _script_of(args: str) -> list:
    """What an interpreter runs, as (how, value) candidates: the npm package the
    script sits in, and the script's name without extension. Flags are skipped."""
    for a in args.split()[1:]:
        if a.startswith("-"):
            continue
        p = a.replace("\\", "/")
        out = []
        if "/node_modules/" in p:
            parts = p.rsplit("/node_modules/", 1)[1].split("/")
            out.append(("npm", "/".join(parts[:2]) if parts[0].startswith("@") else parts[0]))
        out.append(("name", _SCRIPT_EXT.sub("", p.rsplit("/", 1)[-1])))
        return out
    return []


def _ps_macos(run: Callable) -> Optional[list]:
    """[(user, candidates)] from ps, or None when ps fails."""
    rc, out, _ = run(["ps", "-axww", "-o", "pid=,user=,comm="], timeout=20)
    if rc != 0:
        return None
    procs, interp = [], {}
    for line in out.decode("utf-8", "replace").splitlines():
        f = line.split(None, 2)
        if len(f) < 3:
            continue
        base = _proc_base(f[2].strip())
        procs.append((f[0], f[1], base))
        if base in INTERPRETERS:
            interp[f[0]] = None
    if interp:
        rc, out, _ = run(["ps", "-axww", "-o", "pid=,args="], timeout=20)
        if rc == 0:
            for line in out.decode("utf-8", "replace").splitlines():
                f = line.strip().split(None, 1)
                if len(f) == 2 and f[0] in interp:
                    interp[f[0]] = f[1]
    res = []
    for pid, user, base in procs:
        cands = [("name", base)]
        if interp.get(pid):
            cands += _script_of(interp[pid])
        res.append((user, cands))
    return res


def _tasklist_windows(run: Callable) -> Optional[list]:
    """[(user, candidates)] from tasklist, or None when it fails. Window
    titles are in the output and are never kept."""
    import csv
    import io
    rc, out, _ = run(["tasklist", "/v", "/fo", "csv", "/nh"], timeout=30)
    if rc != 0:
        return None
    res = []
    for row in csv.reader(io.StringIO(out.decode("utf-8", "replace"))):
        if len(row) >= 7:
            res.append((row[6], [("name", _proc_base(row[0]))]))
    return res


#: A desktop (Electron) app runs at least this many processes: main, GPU,
#: renderer, utility. Claude desktop ran 19 on the Windows test laptop.
ELECTRON_MIN_PROCS = 3


def running(catalog: dict, *, os_name: str, run: Optional[Callable] = None) -> Optional[dict]:
    """{catalog process name: {OS users}} for catalog tools running now, or
    None when the process list could not be read. Never raises."""
    try:
        if run is None:
            from votal_device_agent.platform import run as _run
            run = _run
        names, npm = {}, {}
        for p in catalog.get("processes") or []:
            pn = [n for n in p.get("names") or [] if isinstance(n, str) and n]
            if not pn:
                continue
            for n in pn:
                names[n] = n
            for pkg in p.get("npm") or []:
                npm[pkg] = pn[0]
        if not names:
            return {}
        if os_name == "macos":
            procs = _ps_macos(run)
        elif os_name == "windows":
            procs = _tasklist_windows(run)
        else:
            return {}
        if procs is None:
            return None
        # Windows process names do not keep the catalog's case: Claude desktop
        # runs as claude.exe. Match without case there and report the
        # catalog's own name, which is what Shield matches. When one folded
        # name is two catalog tools (claude.exe: Claude desktop or the Claude
        # Code CLI), the number of processes decides: a desktop (Electron) app
        # always runs several, a CLI one or two.
        folded: dict = {}
        many: dict = {}
        if os_name == "windows":
            for n in names:
                folded.setdefault(n.lower(), []).append(n)
            for user, cands in procs:
                for how, v in cands:
                    if how == "name":
                        k = (user, str(v).lower())
                        many[k] = many.get(k, 0) + 1

        def by_name(user, v):
            exact = names.get(v)
            if exact and exact != exact.lower():
                return exact                  # Claude.exe as the catalog spells it: the app
            options = folded.get(str(v).lower()) if folded else None
            if not options:
                return exact
            if len(options) == 1:
                return options[0]
            desktop = [n for n in options if n != n.lower()] or options
            cli = [n for n in options if n == n.lower()] or options
            return (desktop if many.get((user, str(v).lower()), 0) >= ELECTRON_MIN_PROCS else cli)[0]

        found: dict = {}
        for user, cands in procs:
            hit = None
            for how, v in cands:
                hit = by_name(user, v) if how == "name" else npm.get(v)
                if hit:
                    break
            if hit:
                users = found.setdefault(hit, set())
                u = str(user or "").strip()[:64]
                if u.lower() not in _NOT_A_USER:
                    users.add(u)
        return found
    except Exception:
        return None


class RunningSet:
    """Catalog tools seen running since the start of the current UTC day. The
    set grows during the day and resets at the first sample after midnight, so
    the inventory digest changes a few times a day, not with every app opened."""

    def __init__(self) -> None:
        self.day: Optional[int] = None
        self.seen: dict = {}
        self.sampled_at = 0.0

    def due(self, now: float) -> bool:
        return now - self.sampled_at >= RUNNING_SAMPLE_S

    def add(self, found: Optional[dict], now: float) -> None:
        day = int(now // 86400)
        if day != self.day:
            self.day, self.seen = day, {}
        self.sampled_at = now
        for name, users in (found or {}).items():
            s = self.seen.setdefault(name, set())
            if len(s) < 50:
                s.update(users)

    def observations(self) -> list:
        return [{"kind": "process", "process": n, "users": sorted(u)[:RUNNING_USERS_MAX]}
                for n, u in sorted(self.seen.items())]
