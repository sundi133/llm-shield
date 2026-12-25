"""The agent as the installers run it (spec §8): configured by MDM, keys in the
keychain or DPAPI, the CA handed to the trust store.

  install_hooks()   run by the .pkg postinstall / the .msi as root or SYSTEM
  run_installed()   the LaunchDaemon / Windows service entry point
  verify()          `votal-device-agent verify`: one line per check, for admins
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import signal
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from votal_device_agent import sync, terminal
from votal_device_agent.platform import Paths, Run, paths as os_paths, run as _run, system
from votal_device_agent.platform import credentials, machine_policies, managed, native_messaging, trust_store

NATIVE_HOST = {"macos": "bin/votal-native-host", "windows": "votal-native-host.cmd",
               "linux": "bin/votal-native-host"}
#: The service log rolls over to agent.log.1 at start when it is bigger.
SERVICE_LOG_ROTATE_BYTES = 10 * 1024 * 1024


def open_service_log(log_dir: Path):
    """The Windows service's log, <ProgramData>\\Votal\\DeviceAgent\\logs\\agent.log.

    launchd writes the macOS service's output to /Library/Logs/Votal/agent.log
    (the LaunchDaemon's StandardOutPath); the Windows Service Control Manager
    keeps none, so before 0.5.2 everything the Windows agent printed (its state,
    each Shield decision) went nowhere. Line-buffered, appended, rolled over to
    agent.log.1 at start past SERVICE_LOG_ROTATE_BYTES. Holds no prompt text:
    the agent prints none."""
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "agent.log"
    try:
        if path.stat().st_size > SERVICE_LOG_ROTATE_BYTES:
            os.replace(path, log_dir / "agent.log.1")
    except OSError:
        pass
    return open(path, "a", buffering=1, encoding="utf-8", errors="replace")


def _host_path(p: Paths, os_name: str) -> str:
    return str(p.install_dir / NATIVE_HOST.get(os_name, "bin/votal-native-host"))


def _detect_managed(os_name: str) -> Optional[dict]:
    """Whether Chrome and Edge treat this PC as managed (platform/win_managed.py);
    None when it cannot tell, which forces the extension as before 0.16.3."""
    from votal_device_agent.platform import win_managed
    return win_managed.detect(os_name=os_name)


def install_hooks(*, os_name: Optional[str] = None, p: Optional[Paths] = None,
                  settings: Optional[dict] = None, run: Run = _run, mac_dirs=None,
                  firefox_mac_dir=native_messaging.FIREFOX_MAC_DIR, registry=None,
                  detect: Optional[Callable] = None) -> dict:
    """Write agent.json from MDM settings, register the browser host and, on
    Windows, set the machine policies the installer asked for (proxy, Firefox,
    extension). Safe to run again (repair, upgrades, changed settings)."""
    os_name = os_name or system()
    p = p or os_paths(os_name)
    m = settings if settings is not None else managed.read(os_name)
    out: dict = {"os": os_name}
    if not m:
        out["config"] = "no MDM settings yet: the agent waits for them"
        return out
    out["config"] = str(managed.write_agent_json(m, p, os_name, run=run))
    if os_name == "windows":
        # chmod means nothing on Windows, and ProgramData lets every user read
        # what the service writes: the CA key and the audit log would be
        # readable. SYSTEM and Administrators only; users may list the folder
        # and read the two files the native host needs.
        run(["icacls", str(p.state_dir), "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:RX"])
        run(["icacls", str(p.config), "/grant", "*S-1-5-32-545:R"])
    else:
        os.chmod(p.state_dir, 0o755)      # the native host (the signed-in user) reads the port
    kw = {"mac_dirs": mac_dirs} if mac_dirs else {}
    out["native_messaging"] = native_messaging.install(
        _host_path(p, os_name), m.get("ExtensionIDs") or [], os_name=os_name,
        manifest_dir=p.install_dir, firefox_mac_dir=firefox_mac_dir, run=run, **kw)
    if os_name == "windows":
        try:
            found = (detect or _detect_managed)(os_name)
            out["machine_policies"] = machine_policies.apply(m, p.state_dir, registry, managed=found)
            if machine_policies.extension_asked(m):
                out["extension_forcelist"] = machine_policies.describe(
                    machine_policies.decide(m, found))
        except Exception as e:            # never fails the install: verify reports it
            out["machine_policies"] = f"failed: {type(e).__name__}: {e}"[:200]
    if os_name == "linux":
        # Browser policy files (docs/specs/linux-vdi-agent.md §4): proxy,
        # forcelist and Firefox; the CA follows when the agent makes it.
        from votal_device_agent.platform import linux
        from votal_device_agent.platform.machine_policies import PAC_URL
        try:
            out["browser_policies"] = linux.apply(m, p.state_dir, pac_url=PAC_URL)
        except Exception as e:
            out["browser_policies"] = f"failed: {type(e).__name__}: {e}"[:200]
    return out


def announce_uninstall(os_name: str, p: Paths, timeout_s: float = 3.0) -> bool:
    """Tell Shield this agent is being uninstalled, before the device key is
    deleted (NDML RFP AG-31): Shield alerts at once, as no heartbeat will
    follow. Upgrades never run uninstall-hooks. Best effort: never holds the
    uninstall past timeout_s, never raises."""
    done = []

    def send():
        try:
            agent, _token = build_agent(os_name, p)
            done.append(agent.send_stop("uninstall", timeout_s=timeout_s))
        except Exception:
            done.append(False)
    t = threading.Thread(target=send, daemon=True, name="announce-uninstall")
    t.start()
    t.join(timeout_s + 2.0)
    return bool(done and done[0])


def uninstall_hooks(*, os_name: Optional[str] = None, p: Optional[Paths] = None,
                    run: Run = _run, registry=None, announce=announce_uninstall) -> None:
    os_name = os_name or system()
    p = p or os_paths(os_name)
    try:
        announce(os_name, p)
    except Exception:                     # telling Shield must never stop the uninstall
        pass
    if os_name == "windows":
        try:
            machine_policies.remove(p.state_dir, registry)
        except Exception:                 # a registry error must not stop the uninstall
            pass
    native_messaging.uninstall(os_name=os_name, manifest_dir=p.install_dir, run=run)
    terminal.remove(p, os_name)               # shell block / machine variables, if any
    meta = p.state_dir / "ca" / "votal-ca.json"
    cert = p.state_dir / "ca" / "mitmproxy-ca-cert.pem"
    if os_name == "linux":
        # Every file we wrote goes back as it was: browser policies, the
        # system store copy of the CA, the sign-in entry, profile.d.
        from votal_device_agent.platform import linux
        try:
            linux.remove(p.state_dir, run=run)
        except Exception:
            pass
    elif cert.exists():
        trust_store.untrust(trust_store.sha1_thumbprint(cert), os_name=os_name, run=run)
    credentials.default_store(p.state_dir, os_name, run).clear()
    meta.unlink(missing_ok=True)


UPGRADE_BACKUP = "upgrade_backup"
CREDENTIALS_FILE = "credentials.dpapi"


def upgrade_restore(*, p: Optional[Paths] = None, os_name: Optional[str] = None) -> str:
    """Run by the installer before install-hooks: put back the device key the
    installer copied aside before an old version (0.5.2 or older) was removed
    and its uninstall deleted the key (docs/specs/device-agent-053-windows.md,
    fix 3). A key already in place wins. The backup is removed either way."""
    p = p or os_paths(os_name or system())
    backup_dir = Path(p.state_dir) / UPGRADE_BACKUP
    backup = backup_dir / CREDENTIALS_FILE
    target = Path(p.state_dir) / CREDENTIALS_FILE
    if not backup.exists():
        return "no backup"
    if target.exists():
        result = "kept the current device key"
    else:
        os.replace(backup, target)
        result = "restored the device key"
    for f in backup_dir.glob("*"):
        f.unlink(missing_ok=True)
    try:
        backup_dir.rmdir()
    except OSError:
        pass
    return result


def build_agent(os_name: Optional[str] = None, p: Optional[Paths] = None, *, run: Run = _run,
                agent_cls=None, **agent_kw):
    """The Agent, configured from MDM settings (refreshed on every start)."""
    from votal_device_agent.agent import Agent
    os_name = os_name or system()
    p = p or os_paths(os_name)
    m = managed.read(os_name)
    if m:
        try:
            managed.write_agent_json(m, p, os_name, run=run)
        except managed.ManagedError as e:
            if not p.config.exists():
                raise
            # A broken profile pushed later must not switch DLP off: keep the
            # last good settings, and say why.
            print(f"votal-device-agent: MDM settings invalid ({'; '.join(e.errors)}); "
                  f"keeping the last good settings", flush=True)
    cfg = sync.AgentConfig.load(p.config)
    agent = (agent_cls or Agent)(cfg, credentials=credentials.default_store(p.state_dir, os_name,
                                                                             run), **agent_kw)
    previous: dict = {}

    def on_rotated(cert_path: str) -> None:
        result = trust_store.trust(cert_path, previous=previous.get("thumbprint"),
                                   os_name=os_name, run=run)
        previous["thumbprint"] = trust_store.sha1_thumbprint(cert_path)
        if managed.terminal_coverage(m):
            # A new CA: rewrite the trust files terminals read.
            terminal.write_trust(p, os_name, run)
        if result != "trusted":
            raise RuntimeError(result)          # keeps ca_trust_pending set

    agent.on_ca_rotated = on_rotated
    return agent, m.get("EnrollmentToken", "")


SETTINGS_POLL_S = 30.0


def settings_problem(os_name: str, p: Paths) -> Optional[str]:
    """Why the agent cannot start yet, or None when it can."""
    m = managed.read(os_name)
    if m:
        try:
            managed.validate(m)
            return None
        except managed.ManagedError as e:
            if p.config.exists():
                return None                      # last good settings still apply
            return "MDM settings are invalid: " + "; ".join(e.errors)
    if p.config.exists():
        return None
    return ("waiting for MDM settings: no configuration profile (macOS), policy key "
            "(Windows) or managed.json (Linux, root-owned, mode 600) has arrived yet")


def wait_for_settings(os_name: str, p: Paths, stop: threading.Event, *,
                      poll_s: float = SETTINGS_POLL_S, log=print) -> bool:
    """Block until the agent has usable settings (True), or until `stop` (False).

    The installer and the MDM profile arrive in either order. Before this the
    service exited without settings and launchd restarted it every 10 s,
    filling the log; now it waits and says so once per change of reason.
    """
    said = None
    while True:
        problem = settings_problem(os_name, p)
        if problem is None:
            if said is not None:
                log("votal-device-agent: settings arrived, starting")
            return True
        if problem != said:
            log(f"votal-device-agent: {problem}")
            said = problem
        if stop.wait(poll_s):
            return False


def remove_local_model(p: Paths, log=print) -> list[str]:
    """Delete what agents before 0.5.3 left on the laptop: the bundled Ollama
    (<install_dir>/ollama) and its model store (several hundred MB). From 0.5.3
    the agent has no local model (docs/specs/device-agent-no-local-model.md).

    Only these two paths, both from the agent's own path table: never a path
    from a config file or the network. A symlink is unlinked, never followed.
    A file that cannot be deleted (locked on Windows) is logged and left for
    the next start; this never stops the agent. Returns what was removed."""
    removed = []
    for path in (Path(p.install_dir) / "ollama", Path(p.ollama_models)):
        try:
            if path.is_symlink():
                path.unlink()
            elif path.is_dir():
                failed: list = []
                shutil.rmtree(path, onerror=lambda _f, name, _e: failed.append(name))
                if failed or path.exists():
                    log(f"votal-device-agent: could not remove all of {path} "
                        f"({len(failed)} left); trying again at the next start")
                    continue
            elif path.exists():
                path.unlink()
            else:
                continue
            removed.append(str(path))
            log(f"votal-device-agent: removed the old local model files at {path}")
        except OSError as e:
            log(f"votal-device-agent: could not remove {path} ({type(e).__name__}); "
                f"trying again at the next start")
    return removed


def run_installed(os_name: Optional[str] = None, stop: Optional[threading.Event] = None) -> int:
    """The service: enrollment, capture, sync, until `stop` is set (the
    Windows service) or a signal arrives (launchd)."""
    os_name = os_name or system()
    p = os_paths(os_name)
    done = stop or threading.Event()
    if stop is None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, lambda *_: done.set())
            except ValueError:
                pass
    if not wait_for_settings(os_name, p, done, log=lambda m: print(m, flush=True)):
        return 0
    if os_name == "linux":
        # Config management may drop managed.json after the package installed
        # (its postinst found no settings): apply them now. Safe to repeat.
        try:
            install_hooks(os_name=os_name, p=p)
        except Exception as e:
            print(f"votal-device-agent: install-hooks failed: {type(e).__name__}: {e}", flush=True)
    # Off the start path: a model store can take a moment to delete.
    threading.Thread(target=remove_local_model, args=(p,),
                     kwargs={"log": lambda m: print(m, flush=True)},
                     name="remove-local-model", daemon=True).start()
    agent, token = build_agent(os_name, p)
    from votal_device_agent import vdi
    if vdi.baked_key(agent.cfg, agent.creds is not None):
        # A pooled seat started with a key issued to another host: it came with
        # the image. Drop it so this clone enrols as its own seat.
        print("votal-device-agent: this VDI seat's key belongs to another host "
              "(baked into the image); enrolling this seat again", flush=True)
        try:
            agent.credentials.clear()
        except Exception:
            pass
        agent.creds = None
    if token and agent.creds is None:
        if vdi.deferred(agent.cfg):
            print(f"votal-device-agent: ENROLLATBOOT: {vdi.hostname() or 'this host'} is the "
                  "golden image, not enrolling; each clone enrols at its first boot", flush=True)
        else:
            try:
                agent.enroll_if_needed(token)
            except sync.SyncError as e:
                print(f"votal-device-agent: enrollment failed: {e}", flush=True)
    try:
        agent.sync_once()
    except Exception as e:
        # A damaged audit line, a bad bundle or an odd reply must never stop
        # the service: the periodic sync retries, as it does for any other
        # error (docs/specs/device-agent-windows-crash-resilience.md).
        print(f"votal-device-agent: first sync failed: {type(e).__name__}: {str(e)[:300]}; "
              "continuing", flush=True)
    port = agent.start()
    print(f"votal-device-agent: running, loopback API 127.0.0.1:{port}, state {agent.state()}",
          flush=True)
    state: dict = {}
    coverage = _terminal_coverage(os_name, p, agent, state=state)
    if coverage and os_name == "windows":
        # Machine variables are not probed like the macOS block: keep them only
        # while the proxy answers, so a proxy that stops never strands the
        # laptop's terminals and coding agents on a dead port.
        applied = state.get("applied")
        while not done.wait(TERMINAL_RECHECK_S):
            applied = _recheck_terminal(p, agent, applied, sleep=done.wait)
        # And take them away on a clean stop so new terminals go direct
        # (terminals fail open). A failure here must not skip agent.stop().
        out = _safe_remove(p)
        if out.get("error"):
            print(f"votal-device-agent: terminal coverage: removing at stop failed: "
                  f"{out['error']}", flush=True)
    else:
        done.wait()
    agent.stop()
    return 0


#: How often a Windows service checks that the proxy its machine variables
#: point at still answers.
TERMINAL_RECHECK_S = 60.0
#: Before removing the variables, the proxy must miss this many probes in a
#: row, TERMINAL_PROBE_GAP_S apart: one refused connect (a backlog that is
#: full, a moment of load) never turns terminal coverage off.
TERMINAL_PROBES = 3
TERMINAL_PROBE_GAP_S = 2.0


def _proxy_busy(agent) -> bool:
    """True while another thread restarts or heals the proxy: `_restart_proxy`
    holds `_proxy_lock` from stopping the old proxy until the new one listens
    or every retry failed, so a probe in that gap says nothing."""
    lock = getattr(agent, "_proxy_lock", None)
    if lock is None:
        return False
    if not lock.acquire(blocking=False):
        return True
    lock.release()
    return False


def _live_port(agent, probes: int = 1, sleep: Callable[[float], object] = time.sleep) -> Optional[int]:
    """The port the proxy listens on now, or None when it missed `probes`
    probes in a row."""
    for i in range(max(1, probes)):
        if i:
            sleep(TERMINAL_PROBE_GAP_S)
        port = getattr(agent, "proxy_port", None)
        if port and terminal.port_answers(int(port)):
            return int(port)
    return None


def _safe_remove(p: Paths) -> dict:
    try:
        return terminal.remove(p, "windows")
    except Exception as e:                    # never fatal; the caller reports it
        return {"error": f"{type(e).__name__}: {e}"}


def _windows_terminal(p: Paths, agent, applied: Optional[int], run: Run = _run,
                      sleep: Callable[[float], object] = time.sleep) -> Optional[int]:
    """Set the machine variables while the proxy answers, remove them while it
    does not. `applied` is the port they point at (0: removed, None: unknown,
    so the next pass writes whichever way is right); returns the new value.
    Writes only on a change. A write that fails returns None: the registry may
    hold anything, and the next pass tries again."""
    port = _live_port(agent)
    if port is None and applied != 0:
        # About to remove: never on one probe, never in the middle of a restart.
        if _proxy_busy(agent):
            return applied
        port = _live_port(agent, TERMINAL_PROBES, sleep)
        if port is None and _proxy_busy(agent):
            return applied                    # a restart began while we probed
    if port is not None:
        if applied != port:
            out = terminal.apply(p, "windows", port, run=run)
            if out["trust"].get("reason"):
                print(f"votal-device-agent: terminal coverage: {out['trust']['reason']}", flush=True)
            err = (out.get("windows") or {}).get("error")
            if err:
                print(f"votal-device-agent: terminal coverage: setting the variables failed: {err}; "
                      "retrying", flush=True)
                return None
            if applied == 0:
                print("votal-device-agent: the proxy answers again: terminal coverage on", flush=True)
        return port
    if applied != 0:
        out = _safe_remove(p)
        if out.get("error"):
            print(f"votal-device-agent: terminal coverage: removing the variables failed: "
                  f"{out['error']}; retrying", flush=True)
            return None
        print("votal-device-agent: terminal coverage held back: the proxy is not listening",
              flush=True)
    return 0


def _recheck_terminal(p: Paths, agent, applied: Optional[int], run: Run = _run,
                      sleep: Callable[[float], object] = time.sleep) -> Optional[int]:
    """One pass of the Windows check. Never fatal: an error leaves the state
    unknown (None), so the next pass writes again."""
    try:
        return _windows_terminal(p, agent, applied, run, sleep)
    except Exception as e:
        print(f"votal-device-agent: terminal coverage check failed: {e}", flush=True)
        return None


def _terminal_coverage(os_name: str, p: Paths, agent, run: Run = _run,
                       state: Optional[dict] = None) -> bool:
    """Apply or remove terminal coverage from the MDM setting, once the proxy
    listens (docs/specs/device-kit-firefox-terminal.md). Never fatal. On
    Windows, only while the proxy answers; `state["applied"]` gets the port the
    variables point at (0 when held back)."""
    on = bool(managed.terminal_coverage(managed.read(os_name)))
    try:
        if on and os_name == "windows":
            applied = _windows_terminal(p, agent, None, run)
            if state is not None:
                state["applied"] = applied
        elif on:
            # The macOS and Linux shell blocks probe the port themselves.
            port = getattr(agent, "proxy_port", None) or agent.cfg.proxy_port
            out = terminal.apply(p, os_name, int(port), run=run)
            if out["trust"].get("reason"):
                print(f"votal-device-agent: terminal coverage: {out['trust']['reason']}", flush=True)
        else:
            terminal.remove(p, os_name)
    except Exception as e:                    # a shell file must never stop DLP
        print(f"votal-device-agent: terminal coverage failed: {e}", flush=True)
    return on


FIREFOX_APPS = {"macos": (Path("/Applications/Firefox.app"),),
                "windows": (Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Mozilla Firefox",),
                "linux": tuple(Path("/", b) for b in ("usr/bin/firefox", "usr/bin/firefox-esr",
                                                      "snap/bin/firefox"))}
FIREFOX_MAC_POLICY = Path("/Library/Managed Preferences/org.mozilla.firefox.plist")


def firefox_policy_check(os_name: str, run: Run = _run, apps=None,
                         mac_policy: Path = FIREFOX_MAC_POLICY) -> tuple[bool, str]:
    """(ok, detail): ok when Firefox is not installed, or its policy is present."""
    apps = FIREFOX_APPS.get(os_name, ()) if apps is None else apps
    if not any(Path(a).exists() for a in apps):
        return True, "Firefox not installed"
    if os_name == "macos":
        present = mac_policy.exists()
    elif os_name == "linux":
        from votal_device_agent.platform import linux
        try:
            present = linux.FIREFOX_HTTP3_PREF in linux._p(None, linux.FIREFOX_POLICY).read_text()
        except OSError:
            present = False
    else:
        code, out, _ = run(["reg", "query", r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\Certificates",
                            "/v", "ImportEnterpriseRoots"])
        present = code == 0 and b"0x1" in (out or b"")
    return present, ("policy present" if present else
                     "Firefox is installed without the Votal policy: prompts in Firefox are not checked")


# ── verify ───────────────────────────────────────────────────────────


def _local(port: int, secret: str, path: str) -> tuple:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "X-Votal-Local-Secret": secret})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


class NotRunning(OSError):
    """The running agent could not be asked (not started, or another port)."""


def running_status(*, os_name: Optional[str] = None, p: Optional[Paths] = None,
                   config: Optional[Path] = None, local: Callable = _local) -> dict:
    """The running agent's own view (GET /v1/local/status), for `status`: it
    reads nothing but agent.json and the loopback secret, and writes nothing
    (docs/specs/device-agent-053-windows.md, fix 6). A PermissionError (no
    admin rights) is left to the caller."""
    p = p or os_paths(os_name or system())
    cfg_path = Path(config) if config else p.config
    try:
        cfg = json.loads(cfg_path.read_text())
        state_dir = Path(cfg.get("state_dir") or p.state_dir)
        secret = (state_dir / "local_secret").read_text().strip()
    except PermissionError:
        raise
    except (OSError, ValueError) as e:
        raise NotRunning(f"agent settings not readable ({type(e).__name__})") from e
    port = int(cfg.get("local_port", 47823))
    try:
        code, body = local(port, secret, "/v1/local/status")
    except OSError as e:
        raise NotRunning(f"no agent answering on 127.0.0.1:{port} ({type(e).__name__})") from e
    if code != 200:
        raise NotRunning(f"the agent on 127.0.0.1:{port} answered HTTP {code}")
    return json.loads(body)


#: Device ids Shield issues ("dev_" + hex) or an admin set: short, plain.
_DEVICE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


def _printable(text, limit: int = 300) -> str:
    """Text from the loopback answer, made safe to print: control characters
    (terminal escape sequences) dropped, length capped."""
    return "".join(ch for ch in str(text) if ch.isprintable())[:limit]


def verify(*, os_name: Optional[str] = None, p: Optional[Paths] = None, run: Run = _run,
           local: Callable = _local, registry=None,
           detect: Optional[Callable] = None) -> tuple[bool, list[tuple[str, bool, str]]]:
    """(all critical checks passed, [(check, ok, detail)])."""
    os_name = os_name or system()
    p = p or os_paths(os_name)
    checks: list[tuple[str, bool, str]] = []

    def add(name, ok, detail=""):
        checks.append((name, bool(ok), detail))

    m = managed.read(os_name)
    try:
        managed.validate(m)
        add("MDM settings", True, f"tenant {m['TenantID']}, fleet {m['Fleet']}")
    except managed.ManagedError as e:
        add("MDM settings", False, "; ".join(e.errors) if m else "none found")
    add("agent.json", p.config.exists(), str(p.config))
    creds = credentials.default_store(p.state_dir, os_name, run).load()
    enrolled_at = len(checks)
    add("enrolled", creds is not None, creds.device_id if creds else "no device key yet")
    status = {}
    try:
        cfg = json.loads(p.config.read_text())
        secret = (p.state_dir / "local_secret").read_text().strip()
        code, body = local(int(cfg.get("local_port", 47823)), secret, "/v1/local/status")
        answer = json.loads(body) if code == 200 else {}
        if not isinstance(answer, dict):
            # An answer that is not a JSON object is not the agent's.
            raise ValueError("loopback status is not a JSON object")
        status = answer
        add("agent running", code == 200, f"state {_printable(status.get('state'), 40)}" if status else f"HTTP {code}")
        reported = status.get("device_id")
        if creds is None and status.get("enroll_error"):
            # Say why: e.g. the old install of this laptop is still reporting.
            # Checked first: an error always wins over a reported id.
            checks[enrolled_at] = ("enrolled", False, _printable(status["enroll_error"]))
        elif creds is None and isinstance(reported, str) and _DEVICE_ID.fullmatch(reported):
            # Windows: the key is DPAPI-encrypted for LocalSystem, so an
            # administrator running verify cannot read it; the agent can.
            # Whatever answers on the loopback port is not authenticated to
            # us, so only a well-formed id is shown (no terminal escapes).
            checks[enrolled_at] = ("enrolled", True, f"{reported} (reported by the agent)")
    except (OSError, ValueError) as e:
        add("agent running", False, f"not reachable ({type(e).__name__})")
    t = status.get("trust") or {}
    add("policy bundle", t.get("status") == "verified",
        f"{t.get('status', '?')} v{t.get('bundle_version')}" + (f": {t['reason']}" if t.get("reason") else ""))
    model = status.get("model") or {}
    # Shield's model, the only one: nothing runs on the laptop. "unknown" until
    # the first prompt; a slow answer is still an answer. Refused or
    # unreachable is what needs fixing.
    add("decision model", model.get("state") not in ("shield_refused", "shield_unreachable"),
        f"Shield's model, {model.get('state', '?')}, p95 {model.get('p95_ms')} ms, "
        f"wait {model.get('wait_ms')} ms")
    cap = status.get("capture") or {}
    add("local proxy", bool(cap.get("proxy_port")), f"127.0.0.1:{cap.get('proxy_port')}")
    sc = cap.get("self_check") or {}
    # `idle`: the setting is right, no AI traffic for a day; the line below says so.
    add("capture", sc.get("state") in ("ok", "idle"),
        (sc.get("state") or "not reported") + (f" ({sc['effective']})" if sc.get("effective") else ""))
    if status:
        # Not critical: right after an install nothing has been seen until
        # browsers and AI apps restart. It is the proof the proxy is in use.
        seen = cap.get("last_intercept_at")
        add("AI traffic seen", bool(seen),
            f"{max(0, int(time.time() - seen)) // 60} min ago" if seen else
            "none since the agent started: restart browsers and AI apps, then open an AI site")
    cert = p.state_dir / "ca" / "mitmproxy-ca-cert.pem"
    trusted = cert.exists() and trust_store.is_trusted(cert, os_name=os_name, run=run)
    add("device CA trusted", trusted, str(cert) if cert.exists() else "no CA yet")
    if os_name in ("macos", "windows", "linux"):
        # Votal's extension is always registered (0.16.0), so a missing host
        # means the extension screens on its own and its exception approvals
        # do not cover this agent (docs/specs/browser-exception-agent-identity.md).
        browsers = native_messaging.registered(os_name=os_name, manifest_dir=p.install_dir)
        ids = native_messaging.extension_ids(m.get("ExtensionIDs") if m else [])
        last = (status.get("extension") or {}).get("last_hello_at")
        add("browser extension host", {"chrome", "edge"} <= set(browsers),
            (", ".join(browsers) or "none registered: run install-hooks")
            + f"; ids {', '.join(ids)}"
            + (f"; last hello {max(0, int(time.time() - last)) // 60} min ago" if last else
               "; no extension has said hello since the agent started"))
    audit = status.get("audit") or ""
    add("audit chain", "intact" in audit, audit or "unknown")
    add("Firefox policy", *firefox_policy_check(os_name, run))
    if managed.terminal_coverage(m):
        add("terminal coverage", *terminal.status(p, os_name))
    if os_name == "windows":
        try:
            for line in machine_policies.status(m, registry, managed=(detect or _detect_managed)(os_name)):
                add(*line)
        except Exception as e:            # no registry access: say so, not crash
            add("installer policies", False, f"unreadable ({type(e).__name__})")
    if os_name == "linux":
        from votal_device_agent.platform import linux
        from votal_device_agent.platform.machine_policies import PAC_URL
        problem = linux.managed_problem()
        if problem:
            add("managed.json", False, problem)
        for line in linux.policy_status(m or {}, pac_url=PAC_URL):
            add(*line)
    critical = {"MDM settings", "agent.json", "enrolled", "agent running", "policy bundle",
                "local proxy", "device CA trusted", "audit chain"}
    return all(ok for name, ok, _ in checks if name in critical), checks
