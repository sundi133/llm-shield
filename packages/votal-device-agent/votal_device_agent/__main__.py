"""votal-device-agent command line.

Installed (the .pkg / .msi; settings come from MDM):
  votal-device-agent service            the LaunchDaemon / Windows service entry point
  votal-device-agent install-hooks      run by the installer: agent.json, browser host
  votal-device-agent uninstall-hooks    run by the uninstaller
  votal-device-agent upgrade-restore    run by the installer: the device key kept through an upgrade
  votal-device-agent verify             one line per check; exit 1 if a critical one fails
  votal-device-agent status             the running agent's own view (asked over loopback)
  votal-device-agent status --offline   build the agent here instead (rewrites agent.json)
  votal-device-agent native-host        started by Chrome or Edge (native messaging)
  votal-device-agent hook-files         started by Claude Code's or Codex's prompt hook

Development (an agent.json you wrote):
  votal-device-agent --config agent.json enroll --token vde....
  votal-device-agent --config agent.json run | status [--offline] | sync | verify-audit
  votal-device-agent --config agent.json check --destination chatgpt.com < prompt.txt
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading

from votal_device_agent._version import __version__ as VERSION  # noqa: E402


NOT_ADMIN = ("Run this as Administrator (the agent's state is readable by SYSTEM and "
             "Administrators only).")


def main(argv=None) -> int:
    try:
        return _main(argv)
    except PermissionError:
        # verify and status read the state folder; without admin rights that
        # used to end in a traceback (docs/specs/device-agent-053-windows.md, fix 6).
        print(NOT_ADMIN, file=sys.stderr)
        return 3


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="votal-device-agent")
    ap.add_argument("--config", help="agent.json (default: the installed location)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("service", "install-hooks", "uninstall-hooks", "upgrade-restore", "verify",
                 "version", "run", "sync", "verify-audit", "claude-code-hook", "notify-check",
                 "forcelist-check", "nss-trust",
                 "clipboard-helper"):
        sub.add_parser(name)
    st = sub.add_parser("status")
    st.add_argument("--offline", action="store_true",
                    help="build the agent here instead of asking the running one")
    sub.add_parser("native-host")
    hf = sub.add_parser("hook-files")
    hf.add_argument("--target", required=True, choices=("claude-code", "codex"))
    hf.add_argument("--on-failure", default="allow", choices=("allow", "block"))
    e = sub.add_parser("enroll")
    e.add_argument("--token", required=True)
    c = sub.add_parser("check")
    c.add_argument("--destination", required=True)
    c.add_argument("--app", default="cli")
    # Chrome passes the calling extension's origin (and on Windows a window
    # handle) to the native host; those are not ours to parse.
    args, _extra = ap.parse_known_args(argv)

    if args.cmd == "version":
        print(VERSION)
        return 0
    if args.cmd == "notify-check":
        # Block notifications (docs/specs/device-agent-block-notifications.md):
        # the installer smoke test checks that the OS API made it into the build.
        from votal_device_agent import notify
        print(json.dumps(notify.check(), indent=2))
        return 0
    if args.cmd == "nss-trust":
        # Linux, at desktop sign-in, as the user (XDG autostart): the device CA
        # into ~/.pki/nssdb for Chrome before its CA policy (linux-vdi-agent.md).
        from pathlib import Path as _P
        from votal_device_agent.platform import linux
        print(f"votal-device-agent: {linux.nss_trust(_P.home())}")
        return 0
    if args.cmd == "forcelist-check":
        # Whether Chrome and Edge treat this PC as managed, probe by probe
        # (docs/specs/windows-extension-forcelist-managed.md): the installer
        # smoke test checks the Windows APIs answer in the frozen build.
        from votal_device_agent.platform import win_managed
        probes = {}
        for name, fn in win_managed.PROBES.items():
            try:
                probes[name] = bool(fn())
            except Exception as e:
                probes[name] = f"error: {type(e).__name__}: {e}"[:200]
        print(json.dumps({"probes": probes, "managed": win_managed.detect()}, indent=2))
        return 0
    if args.cmd == "claude-code-hook":
        # What this build installs for Claude Code (agent_hooks.py): the hook
        # scripts' checksums (the release smoke test compares them with the
        # repository's) and where the settings go on this machine.
        import hashlib
        from votal_device_agent import agent_hooks, hook_scripts
        from votal_device_agent.platform import paths, system
        p = agent_hooks.default_paths(system(), paths().install_dir)
        print(json.dumps({
            "hook_version": agent_hooks.HOOK_VERSION,
            "sh_sha256": hashlib.sha256(hook_scripts.CLAUDE_CODE_HOOK_SH.encode()).hexdigest(),
            "ps1_sha256": hashlib.sha256(hook_scripts.CLAUDE_CODE_HOOK_PS1.encode()).hexdigest(),
            "managed_settings": str(p.managed_settings), "hooks_dir": str(p.hooks_dir)}, indent=2))
        return 0
    if args.cmd == "clipboard-helper":
        # Runs in the signed-in user's session (LaunchAgent / logon Run entry),
        # not as the service: docs/specs/clipboard-copy-controls.md, task 5.
        from votal_device_agent import clipboard
        from votal_device_agent.platform import paths
        return clipboard.run(args.config or str(paths().config))
    if args.cmd == "native-host":
        from votal_device_agent import native_host
        from votal_device_agent.platform import paths
        return native_host.main(config_path=args.config or str(paths().config))
    if args.cmd == "hook-files":
        # As the signed-in person, from a coding agent's prompt hook
        # (docs/specs/hook-attached-files.md).
        from votal_device_agent import hook_files
        from votal_device_agent.platform import paths
        return hook_files.main(args.target, args.on_failure, args.config or str(paths().config))
    if args.cmd == "install-hooks":
        from votal_device_agent.installed import install_hooks
        print(json.dumps(install_hooks(), indent=2))
        return 0
    if args.cmd == "upgrade-restore":
        from votal_device_agent.installed import upgrade_restore
        print(upgrade_restore())
        return 0
    if args.cmd == "uninstall-hooks":
        from votal_device_agent.installed import uninstall_hooks
        uninstall_hooks()
        return 0
    if args.cmd == "service":
        from votal_device_agent.platform import system
        if system() == "windows":
            from votal_device_agent.platform.winservice import dispatch
            return dispatch()
        from votal_device_agent import logstamp
        from votal_device_agent.installed import run_installed
        logstamp.install()                  # launchd writes stdout to agent.log
        try:
            return run_installed()
        except BaseException as e:
            if not isinstance(e, (KeyboardInterrupt, SystemExit)):
                logstamp.log_crash(e)
            raise
    if args.cmd == "verify":
        from votal_device_agent.installed import verify
        ok, checks = verify()
        width = max(len(n) for n, _, _ in checks)
        for name, passed, detail in checks:
            print(f"{'ok ' if passed else 'FAIL'}  {name.ljust(width)}  {detail}")
        return 0 if ok else 1
    if args.cmd == "status" and not args.offline:
        # Ask the running agent: building one here would rewrite agent.json
        # and show a fresh agent's view (docs/specs/device-agent-053-windows.md, fix 6).
        from votal_device_agent.installed import NotRunning, running_status
        try:
            print(json.dumps(running_status(config=args.config), indent=2))
        except NotRunning as err:
            print(f"The agent is not running: {err}. Start the service, or use "
                  f"'votal-device-agent status --offline'.", file=sys.stderr)
            return 1
        return 0

    from votal_device_agent.agent import Agent
    from votal_device_agent.sync import AgentConfig, SyncError
    if args.config:
        agent = Agent(AgentConfig.load(args.config))
    else:
        from votal_device_agent.installed import build_agent
        agent, _token = build_agent()
    if args.cmd == "enroll":
        try:
            creds = agent.enroll_if_needed(args.token)
        except SyncError as err:
            print(f"enrollment failed: {err}", file=sys.stderr)
            return 2
        print(json.dumps({"device_id": creds.device_id, "fleet": creds.fleet}))
        print(json.dumps(agent.sync_once()))
        return 0
    if args.cmd == "status":
        print(json.dumps(agent.status(), indent=2))
        return 0
    if args.cmd == "sync":
        print(json.dumps(agent.sync_once(), indent=2))
        return 0
    if args.cmd == "check":
        d = agent.engine.check(sys.stdin.read(), args.destination, app=args.app, source="cli")
        agent.engine.drain()
        print(json.dumps(d.public(), indent=2))
        return 0
    if args.cmd == "verify-audit":
        r = agent.audit.verify()
        print(r.detail)
        return 0 if r.intact else 1
    # run (development)
    port = agent.start()
    print(f"votal-device-agent: loopback API on 127.0.0.1:{port}, state {agent.state()}", flush=True)
    done = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: done.set())
    done.wait()
    agent.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
