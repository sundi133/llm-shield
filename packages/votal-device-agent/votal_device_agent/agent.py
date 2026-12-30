"""The agent: trust, Shield's model, engine, audit and sync wired together.

    agent = Agent(AgentConfig.load("/Library/Application Support/Votal/agent.json"))
    agent.enroll_if_needed(token)          # first run, token from MDM
    agent.start()                          # loopback API + background sync
    agent.engine.check(text, destination)  # what capture (task 5) calls per prompt

State directory layout:
  agent.json         MDM-written config (tenant, fleet, pinned key, Shield URL)
  credentials.json   the device key (keychain / DPAPI in task 6)
  bundle.json        last verified DLP bundle, trust_state.json, bundle.etag
  fallback.json      optional MDM-shipped secrets-only rules
  audit/             hash-chained decision log, uploaded.json
  local_secret       the loopback API secret
  ca/                the per-device CA (mitmproxy confdir layout)
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from votal_device_agent import capture_check, notify, tls, upstream_trust
from votal_device_agent import model as model_mod
from votal_device_agent._deps import DETECTORS_SCHEMA, BundleError
from votal_device_agent import sync
from votal_device_agent.platform import proxy_settings
from votal_device_agent.platform import system as os_system
from votal_device_agent.agent_hooks import AgentHooks, HookPaths, default_paths
from votal_device_agent.audit import AuditLog
from votal_device_agent.engine import Engine, shield_notice_reason
from votal_device_agent.exceptions import prompt_sha
from votal_device_agent.local_api import LocalApi, load_or_create_secret
from votal_device_agent.trust import TrustStore


#: A proxy restart (CA renewal or rotation) retries a failed start this many
#: times, waiting PROXY_RETRY_S, then 2x, 3x... (docs/specs/device-agent-proxy-restart.md).
PROXY_START_TRIES = 4
PROXY_RETRY_S = 1.0


def serial_hash(serial: str) -> str:
    """SHA-256 of the hardware serial, trimmed and uppercased: the same rule
    Shield applies to an MDM's serial export (core/dlp/devices.serial_hash), so
    the company inventory matches whatever case the firmware reports."""
    s = (serial or "").strip().upper()
    return hashlib.sha256(s.encode()).hexdigest() if s else ""


def device_info() -> dict:
    """hostname, os, os_version and a SHA-256 of the hardware serial (never the
    serial itself), for enrollment."""
    system = platform.system()
    os_name = {"Darwin": "macos", "Windows": "windows"}.get(system, system.lower())
    version = platform.mac_ver()[0] if system == "Darwin" else platform.version()
    if system == "Linux":
        # docs/specs/linux-vdi-agent.md §3: the distro, and the DMI serial
        # (root-readable) or the machine id.
        from votal_device_agent.platform import linux as linux_plat
        version = linux_plat.os_version() or platform.release()
    serial = ""
    try:
        if system == "Darwin":
            out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                                 capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                if "IOPlatformSerialNumber" in line:
                    serial = line.split("=", 1)[1].strip().strip('"')
        elif system == "Windows":
            serial = subprocess.run(["powershell", "-NoProfile", "-Command",
                                     "(Get-CimInstance Win32_BIOS).SerialNumber"],
                                    capture_output=True, text=True, timeout=10).stdout.strip()
        elif system == "Linux":
            serial = linux_plat.serial()
    except (OSError, subprocess.SubprocessError):
        serial = ""
    return {"hostname": platform.node()[:255] or "unknown", "os": os_name,
            "os_version": (version or "unknown")[:64],
            "serial_hash": serial_hash(serial)}


def _hook_urllib(method: str, url: str, headers: dict, body) -> tuple:
    """sync._urllib with a timeout a second under the hook script's, so this
    agent answers before the script gives up on it."""
    import urllib.error
    import urllib.request
    from votal_device_agent.agent_hooks import SCRIPT_TIMEOUT_S
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=SCRIPT_TIMEOUT_S - 1,
                                    context=tls.context()) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), b""



def system_uptime_s() -> Optional[int]:
    """Seconds since the machine booted, or None when it cannot be read."""
    try:
        if platform.system() == "Darwin":
            out = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"], capture_output=True,
                                 text=True, timeout=2).stdout
            sec = int(out.split("sec =")[1].split(",")[0])
            return max(0, int(time.time()) - sec)
        if platform.system() == "Windows":
            import ctypes
            ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_ulonglong
            return int(ctypes.windll.kernel32.GetTickCount64() // 1000)
    except Exception:
        return None
    return None

_NOT_SENT = object()


def _console_key(payload: dict) -> Optional[str]:
    """The console user's key a heartbeat payload names (None: nobody, or not sent)."""
    users = payload.get("users")
    console = users.get("console") if isinstance(users, dict) else None
    return console.get("key") if isinstance(console, dict) else None


class Agent:
    def __init__(self, cfg: sync.AgentConfig, *, http: sync.Http = sync._urllib, credentials=None,
                 hook_paths: Optional[HookPaths] = None, hook_http: Optional[sync.Http] = None,
                 shield_http: Optional[model_mod.Http] = None, identity=None, sessions=None):
        self.cfg, self.http = cfg, http
        # Coding-agent hooks (agent_hooks.py). Hook calls go to Shield with a
        # short timeout, so the agent answers before the hook script gives up.
        from votal_device_agent import platform as plat
        os_name = plat.system()
        self.hooks = AgentHooks(hook_paths or default_paths(os_name, plat.paths(os_name).install_dir),
                                cfg.state_dir, local_port=cfg.local_port, os_name=os_name,
                                helper=sys.executable if getattr(sys, "frozen", False) else "")
        self.hook_http = hook_http or _hook_urllib
        # Which browsers can reach this agent, and when an extension last did
        # (docs/specs/browser-exception-agent-identity.md): a laptop whose
        # extension screens on its own gets exception approvals this agent's
        # checks do not match.
        self._os_name, self._install_dir = os_name, plat.paths(os_name).install_dir
        self.extension_seen_at = 0.0
        self.store = TrustStore(cfg.state_dir, tenant_id=cfg.tenant_id, fleet=cfg.fleet,
                                pinned_key_hex=cfg.pinned_public_key,
                                fallback_path=cfg.fallback_path or None)
        # The keychain or DPAPI in an installed agent (platform/credentials.py).
        self.credentials = credentials or sync.CredentialStore(cfg.state_dir)
        self.creds = self.credentials.load()
        # A laptop moved in the portal takes its new fleet's bundles from the
        # start (docs/specs/device-fleet-reassign.md §4.5).
        if self.creds is not None:
            self.store.restore_assignment(self.creds.device_id)
        self._assign_logged = (0.0, "")
        self.audit = AuditLog(Path(cfg.state_dir) / "audit",
                              device_id=self.creds.device_id if self.creds else "")
        try:
            os.chmod(self.audit.dir, 0o700)   # which sites were used, and when: not for other users
        except OSError:
            pass
        # Shield's model, the only one from 0.5.3 (docs/specs/device-agent-no-
        # local-model.md): asked with this device's own key.
        # Who is signed in (docs/specs/device-user-identity.md): read only when
        # the tenant turned on privacy.capture_user, in the identity loop.
        from votal_device_agent import identity as identity_mod
        self.identity = identity_mod.default_reader(os_name) if identity is None else identity
        # Multi-session hosts (docs/specs/vdi-multi-session.md): which Windows
        # session opened each proxy connection. On only when the policy's
        # vdi.mode says so (auto: more than one session, or a multi-session SKU).
        from votal_device_agent.platform import sessions as sessions_mod
        self.sessions = sessions_mod.default_resolver(
            os_name, getattr(self.identity, "impl", None)) if sessions is None else sessions
        self.vdi_active = False
        self.shield = model_mod.ShieldModel(
            cfg.shield_url, key=lambda: self.creds.api_key if self.creds else None,
            device_id=lambda: self.creds.device_id if self.creds else "",
            user=self.current_user, per_minute=self.shield_per_minute,
            **({"http": shield_http} if shield_http else {}))
        self.audit.user = self.current_user
        self.audit.owner = self.decision_owner
        self.engine = Engine(self.store.load(), audit=self.audit, shield=self.shield)
        self.engine.log = lambda line: print(f"votal-device-agent: {line}", flush=True)
        # Exception requests for blocks Shield decided, offered only when the
        # bundle says the tenant accepts them (docs/specs/prompt-exception-always.md).
        from votal_device_agent.exceptions import Exceptions
        self.exceptions = Exceptions(self.shield, policy=lambda: self.engine.policy)
        self.engine.exceptions = self.exceptions
        # Asking to keep masked values, and keeping approved ones
        # (docs/specs/redaction-exception-requests.md): only when the bundle
        # carries redaction_requests.
        from votal_device_agent.redactions import Redactions
        self.redactions = Redactions(self.shield, policy=lambda: self.engine.policy)
        self.engine.redactions = self.redactions
        # Where a refused person asks for an AI service (local_api /access).
        self.engine.access_base = f"http://127.0.0.1:{cfg.local_port}"
        # AI apps and exception settings per signed-in user
        # (docs/specs/identity-ai-access-exceptions.md §4.2). A user with no
        # entry gets the fleet bundle's, as before.
        from votal_device_agent.people import People
        self.people = People(self.store)
        if self.creds is not None:
            self.people.load(self.creds.device_id)
        key_fn = self.current_user_key
        for part in (self.engine, self.exceptions, self.redactions):
            part.people, part.user_key_fn = self.people, key_fn
        self._people_last = ""
        self.revoked = False
        # Set by the installed service: run after a new bundle loads.
        self.on_policy_loaded = None
        self.enroll_error = ""
        self.last: dict = {}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.local_api: Optional[LocalApi] = None
        self.proxy = None
        self.proxy_port: Optional[int] = None
        self.proxy_error = ""                   # why the proxy is not running, when it should
        # The sync loop (CA renewal) and the capture loop (heal) both restart
        # the proxy: one at a time.
        self._proxy_lock = threading.RLock()
        self.notifier = None                 # created with the proxy (block notifications)
        self.ca_dir = Path(cfg.state_dir) / "ca"
        self.ca_trust_pending = False
        self.ca_error = ""
        # Capture self-check (docs/specs/device-agent-vpn-validation.md): is the
        # system proxy still our PAC? proxy_reader is injected by tests.
        self.capture = capture_check.CaptureState()
        self.proxy_reader = None
        # Set once Shield refused the 0.5.3 capture shape (an older admin plane).
        self._capture_legacy = False
        # Block alerts (docs/specs/device-block-and-stop-alerts.md): a block is
        # uploaded within seconds, not at the next 300 s sync; and the
        # heartbeat says how long the agent and the machine have been up, so
        # Shield can tell a stopped agent from a laptop that slept.
        self._push_soon = threading.Event()
        self._push_lock = threading.Lock()
        # Identity policies (docs/specs/identity-policy-layers.md, task 6):
        # Shield picks a laptop's policy by the user its last heartbeat named,
        # so a user switch is reported within REFRESH_S, not at the next sync.
        self._beat_lock = threading.Lock()
        self._beat_user = _NOT_SENT       # console key in the last heartbeat Shield took
        self._user_beat_at = 0.0
        self._t0_wall, self._t0_mono = time.time(), time.monotonic()
        self.engine.on_record = self._on_decision
        # Called with the CA certificate path when a new CA is issued; the
        # installer (task 6) sets it to add the CA to the system trust store.
        self.on_ca_rotated = None

    # ── lifecycle ──────────────────────────────────────────────────────

    ENROLL_RETRY_S = 3600
    #: Shield did not answer at all (0.8.3): try again sooner than a refusal.
    ENROLL_RETRY_UNREACHABLE_S = 300

    def enroll_if_needed(self, token: str = "", info: Optional[dict] = None) -> sync.Credentials:
        if self.creds is None:
            if not token:
                raise sync.SyncError("not enrolled and no enrollment token given")
            # Kept so sync_once can retry: a refusal can be temporary (Shield
            # unreachable, or the old install of this laptop still reporting).
            self._enroll_token, self._enroll_info = token, info
            self._enroll_tried = time.time()
            info = dict(info or device_info())
            from votal_device_agent import vdi
            pool = vdi.enrol_body(self.cfg)
            if pool:
                info["vdi"] = pool               # a pooled VDI seat (docs/specs/vdi-multi-session.md)
            try:
                self.creds = sync.enroll(self.cfg, token, info, http=self.http,
                                         store=self.credentials, trust=self.store)
            except sync.SyncError as e:
                self.enroll_error = str(e)[:300]
                self._enroll_unreachable = isinstance(e, sync.ShieldUnreachable)
                raise
            self.enroll_error = ""
            self._enroll_unreachable = False
            self.audit.device_id = self.creds.device_id
            if pool:
                vdi.note_seat(self.cfg)
        return self.creds

    def _retry_enroll(self) -> None:
        token = getattr(self, "_enroll_token", "")
        if self.creds is not None or not token:
            return
        wait = (self.ENROLL_RETRY_UNREACHABLE_S if getattr(self, "_enroll_unreachable", False)
                else self.ENROLL_RETRY_S)
        if time.time() - getattr(self, "_enroll_tried", 0) < wait:
            return
        try:
            self.enroll_if_needed(token, getattr(self, "_enroll_info", None))
        except sync.SyncError:
            pass

    def reload(self) -> None:
        before = self.engine.ai_hosts
        self.engine.set_trust(self.store.load())
        if self.proxy is not None and self.engine.ai_hosts != before:
            self._ensure_ca(restart=True)
        self.apply_hooks()
        self.apply_embedded_ai()
        try:
            self.refresh_identity()      # the switch may have changed with this bundle
        except Exception:
            pass

    def apply_embedded_ai(self, os_name: Optional[str] = None, reg=None) -> Optional[dict]:
        """Windows: make Chrome's and Edge's built-in AI policies match the
        portal's switch (docs/specs/ai-access-allowlist.md, task 5). The
        service runs as SYSTEM, so it can write HKLM policies. From a trusted
        bundle only, like apply_hooks: a broken bundle leaves the last state.
        macOS takes these from the MDM profile, not from the agent."""
        from votal_device_agent import platform as plat
        if (os_name or plat.system()) != "windows":
            return None
        if self.engine.trust.status not in ("verified", "grace"):
            return None
        try:
            from votal_device_agent.platform import machine_policies
            return machine_policies.apply_embedded_ai(
                bool(getattr(self.engine, "block_embedded_ai", False)), self.cfg.state_dir, reg)
        except Exception:
            return None

    FORCELIST_EVERY_S = 3600

    def recheck_forcelist(self, os_name: Optional[str] = None, reg=None,
                          detect=None, read=None) -> Optional[dict]:
        """Windows: whether Chrome and Edge treat this PC as managed, at start
        and hourly (docs/specs/windows-extension-forcelist-managed.md, task 3).
        A PC joined to a domain or enrolled after install gets the forcelist;
        one that left loses the entries we wrote. Applies again only when the
        per-browser decision changed, so a steady PC is never touched. The
        service runs as SYSTEM, so it can write HKLM policies."""
        from votal_device_agent import platform as plat
        os_name = os_name or plat.system()
        if os_name != "windows":
            return None
        from votal_device_agent.platform import machine_policies as mp, managed, win_managed
        m = (read or managed.read)(os_name) or {}
        if not mp.extension_asked(m):
            self.forcelist = None
            return None
        found = (detect or (lambda: win_managed.detect(os_name=os_name)))()
        decision = mp.decide(m, found)
        last = mp.last_decision(self.cfg.state_dir)
        if not last or last.get("decision") != decision:
            mp.apply(m, self.cfg.state_dir, reg, managed=found)
            print(f"votal-device-agent: extension forcelist: {mp.describe(decision)}", flush=True)
        self.forcelist = decision
        return decision

    def forcelist_report(self) -> Optional[dict]:
        """The per-browser decision for the heartbeat, or None (not Windows,
        or the installer does not force the extension)."""
        d = getattr(self, "forcelist", None)
        if d is None and getattr(self, "_os_name", "") == "windows":
            from votal_device_agent.platform import machine_policies as mp
            last = mp.last_decision(self.cfg.state_dir)
            d = last.get("decision") if last else None
        return dict(d) if isinstance(d, dict) else None

    def apply_hooks(self) -> None:
        """Make Claude Code's hook match the fleet, from a bundle this agent
        trusts only. On fallback (no bundle, tampered, expired past grace) the
        last applied state stays: a broken bundle must not switch the hook off."""
        if self.engine.trust.status not in ("verified", "grace"):
            return
        try:
            self.hooks.apply(self.engine.policy.get("agent_hooks"), files=self._hook_files())
        except Exception:
            pass

    # ── coding-agent hook calls (local_api: POST /v1/local/{claude-code,codex,copilot,opencode}/hook) ──

    def _hook_setting(self) -> dict:
        s = self.engine.policy.get("agent_hooks") or {}
        return s if isinstance(s, dict) else {}

    # ── files attached to a prompt (docs/specs/hook-attached-files.md) ──

    #: Read by the service, so an administrator sets it, not the person. It
    #: can only turn the check off.
    HOOK_FILES_ENV = "VOTAL_HOOK_FILES"

    def _hook_files(self) -> str:
        """"" when attached files are not checked, else what happens to the
        prompt when they cannot be: "allow" or "block" (the policy's fail_mode,
        and only where a block would be enforced)."""
        s, p = self._hook_setting(), self.engine.policy
        if s.get("check_attached_files") is not True or s.get("mode") not in ("monitor", "enforce") \
                or os.environ.get(self.HOOK_FILES_ENV, "").strip().lower() in ("off", "0", "false",
                                                                               "no"):
            return ""
        enforced = s["mode"] == "enforce" and p.get("mode") == "enforce"
        return "block" if enforced and p.get("fail_mode") == "block" else "allow"

    def hook_file(self, coding_agent: str, name: str, mime: str, data: bytes, *, state: str = "ok",
                  size: int = 0) -> dict:
        """One file attached to a prompt, read by the person's own helper
        (hook_files.py): {"action": "allow"} or {"action": "block", "reason"}.
        The same check as an upload in a browser."""
        s, on_failure = self._hook_setting(), self._hook_files()
        if not on_failure or coding_agent not in ("claude_code", "codex") \
                or coding_agent not in (s.get("agents") or {}):
            return {"action": "allow"}
        if state not in ("ok", "too_large"):
            # A folder, a file the person cannot read, or the files past the
            # helper's limit: nothing to screen. Only the last can block.
            self.engine._count("hook_file_unreadable")
            if state == "too_many" and on_failure == "block":
                return {"action": "block", "reason": "too many files to check at once"}
            return {"action": "allow"}
        name = "".join(c for c in name.replace("\\", "/").rsplit("/", 1)[-1]
                       if c.isprintable())[:200] or "file"
        app = self.HOOK_DESTINATIONS[coding_agent]
        d = self.engine.check_file(name, mime, data, app, app=app, source="hook-file",
                                   enforce=s["mode"] == "enforce",
                                   declared_size=size if state == "too_large" else 0)
        self.engine._count("hook_file_checked")
        if d.action != "block":
            return {"action": "allow"}
        self.engine._count("hook_file_blocked")
        why = getattr(d, "_shield_reason", None)
        reason = shield_notice_reason(why) if why else d.reason
        ask = self.engine.exception_url(d)
        return {"action": "block",
                "reason": reason.rstrip() + (f" Ask for an exception at {ask}" if ask else "")}

    #: The coding agent -> Shield's hook route for it.
    HOOK_ROUTES = {"claude_code": "claude-code", "codex": "codex", "copilot": "copilot",
                   "opencode": "opencode"}
    #: Coding agents whose hooks speak Copilot's camelCase fields: Copilot,
    #: and Shield's OpenCode plugin (docs/specs/opencode-agent-hooks.md 4.3).
    CAMEL_AGENTS = ("copilot", "opencode")
    #: Copilot's camelCase events and their alias -> the canonical name.
    COPILOT_EVENTS = {"preToolUse": "PreToolUse", "postToolUse": "PostToolUse",
                      "userPromptSubmitted": "UserPromptSubmit", "PreToolUse": "PreToolUse",
                      "PostToolUse": "PostToolUse", "UserPromptSubmit": "UserPromptSubmit"}

    @staticmethod
    def _copilot_event(body, query_event: str = "") -> str:
        """The URL's ?event= first (Copilot's camelCase input names no event),
        then the alias's hook_event_name, then the input's shape: the same
        order as Shield's route (core/runtime_policy/agent_formats.event_of)."""
        ev = Agent.COPILOT_EVENTS
        if query_event in ev:
            return ev[query_event]
        b = body if isinstance(body, dict) else {}
        named = b.get("hook_event_name") or b.get("hookEventName")
        if isinstance(named, str) and named in ev:
            return ev[named]
        if "toolResult" in b or "tool_result" in b:
            return "PostToolUse"
        if "prompt" in b and "toolName" not in b and "tool_name" not in b:
            return "UserPromptSubmit"
        return "PreToolUse"

    @staticmethod
    def _copilot_answer_ok(event: str, answer) -> bool:
        """Copilot reads top-level fields only (copilot-agent-hooks.md 4.1)."""
        if not isinstance(answer, dict):
            return False
        if answer == {}:
            return True
        if event == "PreToolUse":
            return answer.get("permissionDecision") == "deny"
        if event == "PostToolUse":
            return isinstance(answer.get("modifiedResult"), dict) \
                or answer.get("decision") == "block"
        return answer.get("decision") == "block" or isinstance(answer.get("additionalContext"), str)

    @staticmethod
    def _hook_answer_ok(event: str, answer) -> bool:
        """Whether Shield's answer is one the coding agent understands for this
        event. Anything else is treated as no answer (on_unreachable)."""
        if not isinstance(answer, dict):
            return False
        if answer == {} or isinstance(answer.get("hookSpecificOutput"), dict):
            return True
        # A refused prompt (docs/specs/agent-hooks-prompt-check.md); before
        # this was accepted, a prompt block read as "Shield unreachable".
        return event == "UserPromptSubmit" and answer.get("decision") == "block"

    def claude_code_hook(self, body: dict, user: str = "") -> dict:
        return self.coding_agent_hook("claude_code", body, user)

    # ── copies out of AI desktop apps (docs/specs/clipboard-copy-controls.md, task 5) ──

    def clipboard_seen(self, platform_name: str = "") -> None:
        """The user-session clipboard helper is running (its heartbeat)."""
        self._clipboard_helper = {"last_seen": time.time(), "platform": str(platform_name)[:20]}

    def clipboard_state(self) -> dict:
        h = getattr(self, "_clipboard_helper", None)
        if not h:
            return {"state": "missing", "last_seen": None}
        stale = time.time() - h["last_seen"] > 180
        return {"state": "missing" if stale else "running", "last_seen": h["last_seen"],
                "platform": h.get("platform", "")}

    def check_copy(self, text: str, app: str, destination: str) -> dict:
        """Text the helper read from an AI app's copy: Shield's answer, or
        {"error": state} (the helper then leaves the clipboard alone)."""
        from votal_device_agent.clipboard import APPS
        hosts = {h for _, h in APPS.values()}
        if destination not in hosts:
            return {"error": "not an AI desktop app this agent checks"}
        self.clipboard_seen(getattr(self, "_clipboard_helper", {}).get("platform", ""))
        try:
            ans = self.shield.judge_copy(text, destination=destination,
                                         timeout_s=self.engine.policy.get("model_timeout_ms", 5000) / 1000.0)
        except model_mod.ModelUnavailable as e:
            self.engine._count("copy_" + e.state)
            return {"error": e.state}
        self.engine._count("copy_" + ans["copy_action"])
        return ans

    def inspect_download(self, body: dict) -> tuple[int, dict]:
        """A finished download from an AI site, handed over by the extension
        (docs/specs/ai-download-controls.md, task 3): the path is checked at
        once; hash, Defender scan and the Telemetry row follow in the
        background (downloads.py)."""
        insp = getattr(self, "_downloads", None)
        if insp is None:
            from votal_device_agent import downloads
            from votal_device_agent import platform as plat
            insp = downloads.DownloadInspector(
                lambda ctx: self.shield.post_download(ctx), plat.system(), count=self.engine._count)
            self._downloads = insp
        return insp.accept(body)

    def coding_agent_hook(self, coding_agent: str, body: dict, user: str = "",
                          event: str = "") -> dict:
        """Ask Shield about one coding-agent hook call (a tool call, its result
        or a prompt), with this device's key. No answer, or an answer that is
        not the coding agent's format for that event, gets the fleet's
        on_unreachable decision. event: Copilot's ?event= from the loopback URL."""
        s = self._hook_setting()
        route = self.HOOK_ROUTES.get(coding_agent)
        if route is None or s.get("mode") not in ("monitor", "enforce") \
                or coding_agent not in (s.get("agents") or {}):
            return {}
        copilot = coding_agent in Agent.CAMEL_AGENTS
        if copilot:
            event = self._copilot_event(body, event)
            url = f"{self.cfg.shield_url.rstrip('/')}/v1/shield/hooks/{route}?event={event}"
            ok = self._copilot_answer_ok
        else:
            event = body.get("hook_event_name") if isinstance(body, dict) else None
            event = event if isinstance(event, str) and event else "PreToolUse"
            url = f"{self.cfg.shield_url.rstrip('/')}/v1/shield/hooks/{route}"
            ok = self._hook_answer_ok
        if self.creds is not None and not self.revoked:
            headers = {"X-API-Key": self.creds.api_key, "Content-Type": "application/json",
                       "X-Shield-User": user[:200]}
            exceptions = getattr(self, "exceptions", None)
            prompt = Agent._hook_prompt(event, body) if exceptions is not None else None
            destination = Agent.HOOK_DESTINATIONS.get(coding_agent, coding_agent)
            if prompt is not None:
                # An approved once-exception for exactly this prompt
                # (docs/specs/hook-prompt-exceptions.md).
                grant = exceptions.grant_for(prompt_sha(prompt), destination)
                if grant:
                    headers["X-Shield-Exception-Grant"] = grant
            try:
                status, _h, raw = self.hook_http("POST", url, headers, json.dumps(body).encode())
                if status == 200:
                    answer = json.loads(raw or b"{}")
                    if ok(event, answer):
                        if prompt is not None:
                            answer = Agent._offer_hook_exception(self, answer, destination,
                                                                 prompt)
                        return answer
            except (OSError, ValueError):
                pass
        self.engine.counters["hook_unreachable"] = self.engine.counters.get("hook_unreachable", 0) + 1
        if s.get("on_unreachable") == "deny":
            reason = ("Blocked by Votal Shield: Shield could not be reached, so this action is "
                      "not allowed")
            if event == "UserPromptSubmit":
                return {"decision": "block", "reason": reason}
            if copilot and event == "PostToolUse":
                # Withheld: the result never reaches the model unchecked.
                return {"decision": "block", "reason": "[Shield withheld this result: Shield "
                                                       "could not be reached]"}
            if copilot:
                return {"permissionDecision": "deny", "permissionDecisionReason": reason}
            return {"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": reason}}
        return {}

    #: The exception request's destination for each coding agent: the names
    #: Shield's hook route remembers blocks under (api/routes_hooks.py TARGET_*).
    HOOK_DESTINATIONS = {"claude_code": "claude-code", "codex": "codex", "copilot": "copilot",
                         "opencode": "opencode"}
    _BLOCK_PREFIX = "Blocked by Votal Shield: "

    @staticmethod
    def _hook_prompt(event: str, body) -> Optional[str]:
        """The submitted prompt, for a prompt hook call; None otherwise."""
        if event != "UserPromptSubmit" or not isinstance(body, dict):
            return None
        prompt = body.get("prompt")
        return prompt if isinstance(prompt, str) and prompt.strip() else None

    def _offer_hook_exception(self, answer: dict, destination: str, prompt: str) -> dict:
        """A prompt Shield's hook check blocked: kept for an hour so the person
        can ask for an exception, and the reason ends with the page's link.
        Only when the tenant offers requests; never raises."""
        try:
            reason = answer.get("reason") if isinstance(answer, dict) else None
            if answer.get("decision") != "block" or not isinstance(reason, str) \
                    or not getattr(self.engine, "exception_base", ""):
                return answer
            prefix = Agent._BLOCK_PREFIX
            why = reason[len(prefix):] if reason.startswith(prefix) else reason
            token = self.exceptions.note_block("prompt", destination, why, text=prompt)
            if not token:
                return answer
            link = f"{self.engine.exception_base.rstrip('/')}/exception/{token}"
            return {**answer, "reason": f"{reason.rstrip()} Ask for an exception at {link}"}
        except Exception:       # noqa: BLE001 - the block itself is never lost
            return answer

    def ca_valid(self) -> bool:
        """Whether the proxy holds a CA it may intercept with right now."""
        if self.cfg.ca_mode != "tenant":
            return True
        from votal_device_agent import ca
        return ca.status(self.ca_dir, self.engine.ai_hosts, self.store.now()) in ("ok", "renew")

    def _ensure_tenant_ca(self, restart: bool) -> bool:
        """Tenant mode: renew this laptop's intermediate when due (daily)."""
        from votal_device_agent import ca
        state = ca.status(self.ca_dir, self.engine.ai_hosts, self.store.now())
        if state == "ok" or self.creds is None:
            return False
        code, body = sync.request_ca(self.cfg, self.creds,
                                     ca.csr_pem(self.ca_dir, self.creds.device_id), http=self.http)
        if code != 200:
            self.ca_error = f"HTTP {code}: {str(body.get('detail', ''))[:200]}"
            return False
        try:
            ca.install_intermediate(self.ca_dir, body["certificate_pem"], body["root_pem"])
        except (KeyError, ValueError) as e:
            self.ca_error = f"refused the issued CA: {e}"
            return False
        self.ca_error = ""
        self.ca_trust_pending = False          # the root is trusted through MDM
        if restart and self.proxy is not None:
            self._restart_proxy("the intermediate CA was renewed")
        elif restart and self.proxy is None and self.local_api is not None \
                and self.cfg.capture == "proxy":
            self._start_proxy()                # first intermediate: capture can begin
        return True

    def _ensure_ca(self, restart: bool = False) -> bool:
        """A CA constrained to the current AI hosts; a new one when they grew."""
        if self.cfg.ca_mode == "tenant":
            return self._ensure_tenant_ca(restart)
        from votal_device_agent import ca
        rotated = ca.ensure_ca(self.ca_dir, self.engine.ai_hosts,
                               device_name=self.creds.device_id if self.creds else "")
        if rotated:
            self.ca_trust_pending = True
            if self.on_ca_rotated:
                try:
                    self.on_ca_rotated(str(self.ca_dir / ca.CERT_FILE))
                    self.ca_trust_pending = False
                except Exception:
                    pass
            if restart and self.proxy is not None:
                self._restart_proxy("the device CA was rotated")
        return rotated

    def _restart_proxy(self, why: str) -> Optional[int]:
        """Stop the running proxy, wait for its port, then start a new one,
        retrying a failed start (docs/specs/device-agent-proxy-restart.md).
        Before 0.7.3 the new proxy raced the old listener for the port, lost,
        and AI traffic went uninspected (DIRECT, fail_mode allow) until the
        agent restarted: once a day on Macs, at the intermediate's renewal."""
        with self._proxy_lock:
            old, self.proxy = self.proxy, None
            if old is not None and not old.stop():
                print("votal-device-agent: the old proxy did not stop in time; starting anyway",
                      flush=True)
            last: Optional[BaseException] = None
            for attempt in range(PROXY_START_TRIES):
                try:
                    port = self._start_proxy()
                    if port:
                        self.proxy_error = ""
                        print(f"votal-device-agent: proxy restarted on {port} ({why})", flush=True)
                    return port
                except Exception as e:                # the port not free yet, most often
                    last = e
                    self.proxy, self.proxy_port = None, None
                    self._stop.wait(PROXY_RETRY_S * (attempt + 1))
            self.proxy_error = f"{why}; restart failed: {last}"[:300]
            print(f"votal-device-agent: proxy restart failed ({self.proxy_error}); "
                  "retrying every minute", flush=True)
            return None

    def heal_proxy(self) -> bool:
        """Start the proxy again when it should run but is not listening (a
        failed restart, or mitmproxy ended). Runs with the capture check, every
        minute. True when it restarted one."""
        with self._proxy_lock:
            if self.cfg.capture != "proxy" or self.local_api is None or self._stop.is_set():
                return False
            if self.proxy is not None and getattr(self.proxy, "alive", True):
                return False
            if self.proxy is None and self.proxy_port is None and not self.proxy_error:
                return False                        # never started (no mitmproxy, no CA yet)
            return bool(self._restart_proxy("the proxy was not listening"))

    def _start_proxy(self) -> Optional[int]:
        try:
            from votal_device_agent.proxy import LocalProxy
        except ImportError:                 # mitmproxy not installed: extension-only capture
            return None
        base = f"http://127.0.0.1:{self.local_api.server.server_address[1]}" if self.local_api \
            else ""
        if not self.ca_valid() and self.cfg.ca_mode == "tenant":
            # Never let mitmproxy start without our CA: it would invent its own,
            # unconstrained and trusted by nobody.
            return None
        upstream, note = upstream_trust.build(self.cfg.state_dir, os_system(),
                                              trust=self.cfg.upstream_trust,
                                              ca_path=self.cfg.upstream_ca)
        if note:
            print(f"votal-device-agent: {note}", flush=True)
        # The same VPN that re-signs AI hosts re-signs Shield: trust its roots
        # on the agent's own calls too.
        tls.add_cafile(upstream)
        if self.notifier is None:
            # docs/specs/device-agent-block-notifications.md: reads the policy
            # on every block, so a new bundle applies without a restart.
            self.notifier = notify.Notifier(policy=lambda: self.engine.policy,
                                            count=self.engine._count,
                                            sender=notify.default_sender())
        self.proxy = LocalProxy(self.engine, port=self.cfg.proxy_port, confdir=self.ca_dir,
                                justify_base=base, intercept_ok=self.ca_valid,
                                upstream_ca=upstream, covers=self.host_covered,
                                notifier=self.notifier, owners=self.connection_owner)
        self.proxy_port = self.proxy.start()
        return self.proxy_port

    # ── which AI hosts this laptop's CA covers (task 1 of
    #    docs/specs/device-agent-google-ai-mode.md) ──────────────────────

    def _permitted(self) -> tuple[str, ...]:
        """The CA's name constraints, re-read only when its metadata changes
        (this runs on every TLS handshake)."""
        from votal_device_agent import ca
        try:
            stamp = (Path(self.ca_dir) / ca.META_FILE).stat().st_mtime_ns
        except OSError:
            stamp = None
        cached = getattr(self, "_permitted_cache", None)
        if cached is None or cached[0] != stamp:
            cached = (stamp, ca.permitted(self.ca_dir) if stamp is not None else ())
            self._permitted_cache = cached
        return cached[1]

    def host_covered(self, host: str) -> bool:
        from votal_device_agent import ca
        return ca.host_in(host, self._permitted())

    def covered_ai_hosts(self) -> tuple[str, ...]:
        """The policy's AI hosts this laptop's CA may sign for. Only these go
        to the proxy: a certificate for any other would be rejected and break
        the site (a host added after the tenant root was issued, until the new
        MDM profile is on the Mac)."""
        return tuple(h for h in self.engine.ai_hosts if self.host_covered(h))

    def uncovered_hosts(self) -> list[str]:
        if self.proxy_port is None:
            return []
        out = sorted(h for h in self.engine.ai_hosts if not self.host_covered(h))
        if out != getattr(self, "_uncovered_said", []):
            self._uncovered_said = out
            if out:
                print("votal-device-agent: not inspecting " + ", ".join(out[:10])
                      + ": this laptop's CA does not cover them yet (reissue the tenant root "
                      "and update the MDM profile)", flush=True)
        return out

    def _ca_not_after(self) -> Optional[int]:
        from votal_device_agent import ca
        return ca.not_after(self.ca_dir)

    def pac(self) -> Optional[str]:
        if self.proxy_port is None:
            return None
        from votal_device_agent.pac import render
        # Blocked and denied hosts go to the proxy too, which refuses them
        # (no CA needed: the tunnel is refused before TLS). AI hosts only when
        # the CA covers them (covered_ai_hosts).
        e = self.engine
        blocked, approved, denied = Agent.pac_hosts(self)
        return render(self.covered_ai_hosts(), self.proxy_port,
                      fail_open=e.policy.get("fail_mode") != "block",
                      blocked=blocked, approved=approved, denied=denied,
                      blocked_fail_open=getattr(e, "blocked_fail_open", False) is True,
                      observe=Agent.observe_tally(self) is not None)

    def pac_hosts(self) -> tuple[tuple, tuple, tuple]:
        """(blocked, approved, denied) for the PAC. The PAC is per machine, so
        with per-user settings cached it routes every user's blocked and
        denied hosts to the proxy, which decides per user; DIRECT goes only
        to hosts approved for everyone (docs/specs/identity-ai-access-
        exceptions.md §4.2). With none cached, the fleet's lists as before."""
        e = self.engine
        blocked = tuple(getattr(e, "blocked_hosts", ()))
        approved = tuple(getattr(e, "approved_hosts", ()))
        denied = tuple(getattr(e, "denied_hosts", ()))
        people = getattr(self, "people", None)
        if people is None or not people.users():
            return blocked, approved, denied
        p_blocked, p_denied, p_approved = people.union()
        blocked = tuple(sorted(set(blocked) | set(p_blocked)))
        denied = tuple(sorted(set(denied) | set(p_denied)))
        parties = ([set(approved)] if getattr(e, "ai_access_mode", "open") == "allowlist" else []) \
            + ([set(p_approved)] if p_approved is not None else [])
        approved = tuple(sorted(set.intersection(*parties))) if parties else ()
        return blocked, approved, denied

    # ── observe mode (docs/specs/unknown-ai-sites.md, task 4) ──────────

    def observe_tally(self):
        """The host counter when the trusted bundle turns observe mode on,
        else None (and the proxy counts nothing)."""
        from votal_device_agent import observe
        s = observe.settings(getattr(self.engine, "policy", None))
        trust = getattr(self.engine, "trust", None)
        if s is None or getattr(trust, "status", "") not in ("verified", "grace"):
            if getattr(self.engine, "observe_tally", None) is not None:
                self.engine.observe_tally = None
            return None
        tally = getattr(self.engine, "observe_tally", None)
        if tally is None:
            tally = self.engine.observe_tally = observe.Tally(s.get("common_domains") or (),
                                                            s.get("exclude_domains") or ())
        else:
            tally.update(s.get("common_domains") or (), s.get("exclude_domains") or ())
        return tally

    def sync_once(self) -> dict:
        """Pull the bundle, push the audit log, send a heartbeat. Offline is fine."""
        self._retry_enroll()
        if self.creds is None:
            return {"skipped": "not enrolled", "enroll_error": self.enroll_error}
        out = {"bundle": sync.pull_bundle(self.cfg, self.creds, self.store, http=self.http)}
        if out["bundle"] == "updated":
            self.reload()
            if self.on_policy_loaded is not None:
                try:
                    self.on_policy_loaded()
                except Exception:
                    pass
        else:
            self.reload()                   # an expiry or grace boundary may have passed
        if self.cfg.capture == "proxy" and self.cfg.ca_mode == "tenant":
            self._ensure_tenant_ca(restart=self.local_api is not None)
        with self._push_lock:
            out["audit"] = sync.push_audit(self.cfg, self.creds, self.audit, http=self.http)
        hints: dict = {}
        out["heartbeat"] = self.send_heartbeat(hints)
        if hints.get("fleet") and hints["fleet"] != self.store.fleet:
            out["fleet_move"] = self.follow_fleet_move()
        if out["heartbeat"] == 204:
            # After the heartbeat: Shield answers only for users it has heard of.
            out["people"] = self.refresh_people()
        self.revoked = (out["bundle"] == "revoked" or out["audit"] == -1
                        or out["heartbeat"] == 401)
        self.last = {**out, "at": int(time.time())}
        return out

    def send_heartbeat(self, hints: Optional[dict] = None) -> int:
        """One heartbeat, now. Returns the status (0 when it did not reach Shield).
        `hints`, when given, gets what Shield hinted (the portal's fleet for this
        laptop, docs/specs/device-fleet-reassign.md); the caller acts on it."""
        with self._beat_lock:
            payload = self.heartbeat_payload()
            status = sync.heartbeat(self.cfg, self.creds, payload, self.store,
                                    http=self.http, hints=hints)
            if status == 400 and not self._capture_legacy \
                    and payload["capture"] != capture_check.legacy(payload["capture"]):
                # A Shield before 0.5.3 refuses the whole heartbeat over `idle` or
                # `last_intercept_at`: send the older shape from now on.
                self._capture_legacy = True
                payload = {**payload, "capture": capture_check.legacy(payload["capture"])}
                status = sync.heartbeat(self.cfg, self.creds, payload, self.store,
                                        http=self.http, hints=hints)
            if status != 204 and payload.get("domains_seen") \
                    and getattr(self.engine, "observe_tally", None) is not None:
                # Not delivered: keep the visited domains for the next heartbeat.
                self.engine.observe_tally.put_back(payload["domains_seen"])
            if status == 204:
                if "ai_inventory" in payload:
                    # Only now is the inventory known to have reached Shield.
                    self._disc_sent = (self._disc_pending, time.time())
                self._beat_user = _console_key(payload)
            return status

    ASSIGN_LOG_EVERY_S = 3600

    def follow_fleet_move(self) -> str:
        """The portal has this laptop in another fleet (the heartbeat's hint).
        Fetch the signed assignment and take it only when it verifies against
        the pinned key for this device (docs/specs/device-fleet-reassign.md
        §4.3); then pull the new fleet's bundle. Until that bundle verifies the
        old one stays in force. Returns what happened, for the sync report."""
        try:
            signed = sync.fetch_assignment(self.cfg, self.creds, self.store, http=self.http)
            before = self.store.apply_assignment(signed, self.creds.device_id)
        except (sync.SyncError, BundleError, KeyError, TypeError, ValueError) as e:
            why = f"fleet assignment refused: {str(e)[:200]}"
            last_at, last_why = self._assign_logged
            if why != last_why or time.time() - last_at >= self.ASSIGN_LOG_EVERY_S:
                self._assign_logged = (time.time(), why)
                self.engine.log(why)
            return why
        if before is None:
            return "unchanged"
        self.engine.log(f"fleet {before} -> {self.store.fleet} (moved in the portal)")
        self.people.clear()             # bound to the old fleet; fetched again below
        self.creds = sync.Credentials(**{**self.creds.__dict__, "fleet": self.store.fleet})
        try:
            self.credentials.save(self.creds)
        except Exception:
            pass                            # the store's assignment is what counts
        result = sync.pull_bundle(self.cfg, self.creds, self.store, http=self.http)
        self.reload()
        if result == "updated" and self.on_policy_loaded is not None:
            try:
                self.on_policy_loaded()
            except Exception:
                pass
        return f"moved: {before} -> {self.store.fleet}; bundle {result}"

    def fleet_in_force(self) -> str:
        """The fleet whose verified bundle is enforced; while a move waits for
        its bundle, still the old one."""
        t = self.engine.trust
        if t.status in ("verified", "grace") and t.header.get("fleet_id"):
            return str(t.header["fleet_id"])
        return self.store.fleet

    PUSH_DEBOUNCE_S = 5.0

    def _on_decision(self, d) -> None:
        if getattr(d, "action", "") == "block":
            self._push_soon.set()

    def push_blocks_now(self) -> int:
        """Upload the audit log ahead of the sync (a block just happened)."""
        if self.creds is None:
            return 0
        with self._push_lock:
            return sync.push_audit(self.cfg, self.creds, self.audit, http=self.http)

    def _push_loop(self) -> None:
        while not self._stop.is_set():
            if not self._push_soon.wait(timeout=1.0):
                continue
            # Collect a burst, then one upload: within seconds of the first block.
            self._stop.wait(self.PUSH_DEBOUNCE_S)
            self._push_soon.clear()
            try:
                self.push_blocks_now()
            except Exception:
                pass

    def lifecycle(self) -> dict:
        """Durations, not clock times, so the server needs no clock agreement."""
        wall = time.time() - self._t0_wall
        mono = time.monotonic() - self._t0_mono
        out = {"agent_uptime_s": int(max(0.0, mono)),
               # macOS's monotonic clock stops while the Mac sleeps; wall time does not.
               "slept_s": int(max(0.0, wall - mono))}
        up = system_uptime_s()
        if up is not None:
            out["system_uptime_s"] = up
        return out

    def send_stop(self, reason: str = "signal", timeout_s: float = 3.0) -> bool:
        """Tell Shield the agent is stopping (a clean stop, not tampering is
        unknown here; the server decides). Never holds the exit past timeout_s."""
        if self.creds is None:
            return False
        payload = {**self.heartbeat_payload(), "lifecycle": {"event": "stop", "reason": reason}}
        done = []

        def send():
            done.append(sync.heartbeat(self.cfg, self.creds, payload, self.store, http=self.http))
        t = threading.Thread(target=send, daemon=True)
        t.start()
        t.join(timeout_s)
        return bool(done and done[0] == 204)

    def last_intercept_at(self) -> Optional[int]:
        """When the proxy last decrypted an AI site's connection (None: never
        since the agent started). A proxy setting that is on while no app
        restarted since the install shows here as None."""
        addon = getattr(self.proxy, "addon", None)
        seen = list(getattr(addon, "_last_ok", {}).values()) if addon is not None else []
        return int(max(seen)) if seen else None

    def check_capture(self) -> dict:
        """Classify the effective system proxy; keep `since` across checks."""
        try:
            self.heal_proxy()
        except Exception:                       # the check itself must still run
            pass
        try:
            settings = (self.proxy_reader or (lambda: proxy_settings.read_effective(os_system())))()
        except Exception:
            settings = None
        policy = self.engine.policy.get("capture") or {}
        allowed = policy.get("allowed_pac_urls") or []
        own = f"http://127.0.0.1:{self.cfg.local_port}/proxy.pac"
        verdict = capture_check.classify(settings, own, allowed, self.cfg.capture)
        now = time.time()
        # A right setting with no AI traffic for a day is `idle`, not `ok`
        # (docs/specs/device-agent-053-windows.md, fix 2).
        verdict = capture_check.with_traffic(verdict, self.last_intercept_at(), self._t0_wall,
                                             now, capture_check.idle_after_s(policy))
        return self.capture.update(verdict, now)

    def capture_report(self) -> dict:
        """The capture self-check as the heartbeat carries it: the last verdict
        plus when the proxy last inspected an AI site. In the older shape once
        Shield refused the new one (an admin plane before 0.5.3)."""
        out = dict(self.capture.current or self.check_capture())
        seen = self.last_intercept_at()
        if seen:
            out["last_intercept_at"] = seen
        uncovered = self.uncovered_hosts()
        if uncovered:
            out["uncovered_hosts"] = uncovered[:50]
        return capture_check.legacy(out) if self._capture_legacy else out

    def start(self, *, sync_every_s: float = 300.0, capture_every_s: float = 60.0) -> int:
        """Loopback API and background sync. Returns the loopback port."""
        # A log forked by two writes at once (before 0.16.2) is set aside and a
        # new chain started, before anything records (docs/specs/device-agent-audit-fork.md).
        try:
            restart = self.audit.heal_fork()
            if restart:
                print(f"votal-device-agent: audit chain restarted: {restart['reason']}; "
                      f"earlier log kept as {restart['archived']}", flush=True)
        except Exception as e:
            print(f"votal-device-agent: audit chain check failed: {e}", flush=True)
        self.local_api = LocalApi(self, load_or_create_secret(self.cfg.state_dir),
                                  port=self.cfg.local_port)
        port = self.local_api.start()
        self.engine.exception_base = f"http://127.0.0.1:{port}"
        if self.cfg.capture == "proxy":
            self._ensure_ca()
            try:
                self._start_proxy()
            except Exception as e:             # e.g. the previous agent still holds the port
                self.proxy, self.proxy_port = None, None
                self.proxy_error = f"start failed: {e}"[:300]
                print(f"votal-device-agent: proxy {self.proxy_error}; retrying every minute",
                      flush=True)

        def loop(every: float, fn):
            while not self._stop.is_set():
                try:
                    fn()
                except Exception:          # the agent keeps enforcing whatever sync does
                    pass
                self._stop.wait(every)

        from votal_device_agent.exceptions import POLL_S
        from votal_device_agent.identity import REFRESH_S
        for every, fn in ((sync_every_s, self.sync_once), (capture_every_s, self.check_capture),
                          (POLL_S, self.exceptions.poll_once), (POLL_S, self.redactions.poll_once),
                          (REFRESH_S, self.refresh_identity),
                          (self.FORCELIST_EVERY_S, self.recheck_forcelist)):
            t = threading.Thread(target=loop, args=(every, fn), daemon=True)
            t.start()
            self._threads.append(t)
        t = threading.Thread(target=self._push_loop, daemon=True)
        t.start()
        self._threads.append(t)
        return port

    def stop(self) -> None:
        if self.local_api is not None and self.creds is not None:
            # A clean stop tells Shield first, so it is not mistaken for silence.
            self.send_stop("service" if platform.system() == "Windows" else "signal")
        self._stop.set()
        if self.proxy:
            self.proxy.stop()
        if self.notifier is not None:
            self.notifier.stop()
        if self.local_api:
            self.local_api.stop()
        self.engine.drain()

    # ── reporting ──────────────────────────────────────────────────────

    # ── who is signed in (docs/specs/device-user-identity.md) ──────────

    def capture_user(self) -> bool:
        """Only from a bundle this agent trusts: a fallback never turns it on."""
        return bool(self.identity is not None
                    and self.engine.trust.status in ("verified", "grace")
                    and (self.engine.policy.get("privacy") or {}).get("capture_user"))

    USER_BEAT_MIN_S = 10.0

    def vdi_mode(self) -> str:
        from votal_device_agent.platform.sessions import MODES
        mode = ((self.engine.policy.get("vdi") or {}).get("mode") or "auto")
        return mode if mode in MODES else "auto"

    def refresh_sessions(self) -> bool:
        """Whether connection owners are looked up: re-read with the identity
        loop. The session count itself is re-read at most once a minute."""
        if self.sessions is None:
            self.vdi_active = False
            return False
        from votal_device_agent.platform.sessions import wanted
        mode = self.vdi_mode()
        self.vdi_active = mode != "off" and wanted(
            mode, self.sessions.interactive_sessions(), self.sessions.multi_session_sku())
        return self.vdi_active

    def shield_per_minute(self) -> int:
        """Shield calls a minute: 60 on a laptop; on a multi-session host
        min(max, per_session x interactive sessions), the count re-read at most
        once a minute (docs/specs/vdi-multi-session.md §4)."""
        if not self.vdi_active or self.sessions is None:
            return model_mod.SHIELD_PER_MINUTE
        v = self.engine.policy.get("vdi") or {}
        try:
            per = int(v.get("shield_per_minute_per_session") or model_mod.SHIELD_PER_MINUTE)
            top = int(v.get("shield_per_minute_max") or 1200)
        except (TypeError, ValueError):
            per, top = model_mod.SHIELD_PER_MINUTE, 1200
        return max(1, min(top, per * self.sessions.interactive_sessions()))

    def connection_owner(self, local_port: int, server_port: Optional[int] = None):
        """For the proxy: the owner of a client connection, or None when the
        lookup is off (a single-user laptop)."""
        if not self.vdi_active or self.sessions is None:
            return None
        return self.sessions.owner_of(local_port, server_port)

    @staticmethod
    def decision_owner() -> Optional[dict]:
        """The audit record's os_user and session_id, for a decision made for
        a connection whose owner was looked up."""
        from votal_device_agent.platform.sessions import current
        o = current()
        return o.record() if o is not None else None

    def refresh_identity(self) -> None:
        try:
            self.refresh_sessions()
        except Exception:
            self.vdi_active = False
        if self.identity is None:
            return
        if not self.capture_user():
            self.identity.clear()
            return
        self.identity.refresh()
        self.beat_if_user_changed()

    def beat_if_user_changed(self, now: Optional[float] = None) -> bool:
        """Send a heartbeat when the console user differs from the one Shield
        last heard about. At most one per USER_BEAT_MIN_S; a skipped or failed
        one is retried on the next refresh, since the difference stays. Before
        the first heartbeat there is nothing to correct: the sync sends it."""
        if self.creds is None or self._beat_user is _NOT_SENT or self.revoked:
            return False
        c = self.identity.current() if self.identity is not None else None
        if (c or {}).get("key") == self._beat_user:
            return False
        now = time.monotonic() if now is None else now
        if now - self._user_beat_at < self.USER_BEAT_MIN_S:
            return False
        self._user_beat_at = now
        try:
            sent = self.send_heartbeat() == 204
        except Exception:               # offline: the next refresh tries again
            return False
        if sent:
            self.refresh_people()       # the new user's AI apps, now that Shield knows them
        return sent

    def current_user_key(self) -> Optional[str]:
        u = self.current_user()
        k = (u or {}).get("key")
        return k if isinstance(k, str) and k else None

    def people_users(self) -> list:
        """The user keys to ask the people set for: the console user, then the
        sessions this laptop reports. None when users are not recorded."""
        if self.identity is None or not self.capture_user():
            return []
        try:
            rep_ = self.identity.report()
        except Exception:
            return []
        keys = [(rep_.get("console") or {}).get("key")]
        keys += [s.get("key") for s in rep_.get("sessions") or () if isinstance(s, dict)]
        from votal_device_agent.people import MAX_USERS
        return [k for k in dict.fromkeys(keys) if isinstance(k, str) and k][:MAX_USERS]

    def refresh_people(self) -> str:
        """Fetch this laptop's people set. Never raises; logged on a change."""
        try:
            got = self.people.fetch(self.cfg, self.creds, self.people_users(), http=self.http)
        except Exception as e:          # noqa: BLE001
            got = f"refused: {type(e).__name__}"
        state = got.split(":", 1)[0]
        if state in ("refused", "off", "updated") and got != self._people_last:
            self._people_last = got
            self.engine.log(f"per-user AI apps: {got}")
        return got

    def loopback_owner(self, client_port: int):
        """The session that opened a loopback connection to the local API, or
        None when the owner lookup is off (a single-user laptop)."""
        return self.connection_owner(client_port, self.cfg.local_port)

    def current_user(self) -> Optional[dict]:
        """The user for an event, or None (switched off, no one there).

        On a multi-session host, a decision made for a proxy connection names
        the person in the session that opened it, whatever capture_user says
        (docs/specs/vdi-multi-session.md §3, §5): the console user would be
        the wrong person. SYSTEM and unknown owners name no one."""
        from votal_device_agent.identity import valid_key
        from votal_device_agent.platform.sessions import current
        o = current()
        if o is not None:
            u = o.user
            if not u or not valid_key(u.get("key")):
                return None
            return {**u, "session_id": o.session_id}
        return self.identity.current() if self.capture_user() else None

    def state(self) -> str:
        # No local model to be missing: Shield's state is reported on its own
        # (heartbeat "model"), so a slow network never marks the laptop broken.
        return self.engine.trust.state

    def note_extension(self) -> None:
        """An extension called the local API with the secret: it reached us
        through the native host."""
        self.extension_seen_at = time.time()

    def extension_report(self) -> dict:
        """{"hosts": browsers with the native host registered, "last_hello_at"}."""
        from votal_device_agent.platform import native_messaging
        os_name = getattr(self, "_os_name", "")
        try:
            hosts = native_messaging.registered(os_name=os_name,
                                                manifest_dir=getattr(self, "_install_dir", None))
        except Exception:
            hosts = []
        seen = getattr(self, "extension_seen_at", 0.0)
        return {"hosts": hosts, "last_hello_at": int(seen) if seen else None}

    def heartbeat_payload(self) -> dict:
        out = {"bundle_version": self.engine.trust.bundle_version,
               "mode": self.engine.policy.get("mode", ""),
               "state": self.state(), "agent_version": sync.AGENT_VERSION,
               "counters": dict(list(self.engine.counters.items())[:20]),
               # the built-in detector schema this build runs, so the fleet view
               # can show laptops that do not run detectors yet
               "detectors_schema": DETECTORS_SCHEMA,
               # the fleet in force (docs/specs/device-fleet-reassign.md):
               # the portal shows a move as Moving until this matches
               "fleet": self.fleet_in_force()}
        # Optional top-level key: an older server ignores it (a new `state`
        # value would be refused and break the heartbeat).
        out["capture"] = self.capture_report()
        out.update(self.lifecycle())
        if self.hooks.report:
            out["agent_hooks"] = self.hooks.report
        # Optional top-level key, like capture: an older server ignores it.
        if getattr(self, "_os_name", "") in ("macos", "windows"):
            ext = self.extension_report()
            seen = ext.pop("last_hello_at")
            # A duration, not a time: Shield turns it into its own clock.
            out["extension"] = {**ext, "last_hello_s_ago": (max(0, int(time.time()) - seen)
                                                            if seen else None)}
            forcelist = self.forcelist_report()
            if forcelist:
                out["extension"]["forcelist"] = forcelist
        # Optional top-level key, like capture: an older server ignores it.
        out["model"] = {"source": "shield", "state": self.shield.state, "p95_ms": self.shield.p95()}
        inventory = self.ai_inventory()
        if inventory is not None:
            out["ai_inventory"] = inventory
        posture = self.device_posture()
        if posture is not None:
            out["posture"] = posture
        # Optional top-level key, like capture: an older server ignores it.
        if self.capture_user():
            out["users"] = self.identity.report()
        tally = self.observe_tally()
        if tally is not None and tally.due():
            seen = tally.take()
            if seen:
                out["domains_seen"] = seen
        return out

    # ── AI inventory (docs/specs/ai-discovery.md, task 2) ──────────────

    DISCOVERY_EVERY_S = 3600
    DISCOVERY_RESEND_S = 86400

    def ai_inventory(self):
        """What to report this heartbeat: the collector's observations when the
        trusted bundle turns discovery on and they changed (or a day passed),
        else None. Collects at most hourly."""
        policy = self.engine.policy or {}
        catalog = policy.get("discovery_catalog")
        section = policy.get("discovery") or {}
        if not section.get("enabled") or not catalog \
                or self.engine.trust.status not in ("verified", "grace"):
            return None
        now = time.time()
        from votal_device_agent import discovery, platform as plat
        if now - getattr(self, "_disc_at", 0) >= self.DISCOVERY_EVERY_S or not hasattr(self, "_disc_obs"):
            self._disc_obs = discovery.collect(catalog, os_name=plat.system())
            self._disc_at = now
        obs = self._disc_obs
        if section.get("running"):
            # Which catalog tools ran today (docs/specs/discovery-running-mcp-graph-posture.md).
            # Sampled every few minutes so short sessions count; reported as a
            # daily set, so the digest changes rarely.
            rs = getattr(self, "_running", None)
            if rs is None:
                rs = self._running = discovery.RunningSet()
            if rs.due(now):
                rs.add(discovery.running(catalog, os_name=plat.system()), now)
            obs = (list(obs) + rs.observations())[:discovery.OBS_MAX]
        d = discovery.digest(obs)
        sent, sent_at = getattr(self, "_disc_sent", ("", 0))
        if d == sent and now - sent_at < self.DISCOVERY_RESEND_S:
            return None
        self._disc_pending = d
        return obs

    # ── device posture (docs/specs/discovery-running-mcp-graph-posture.md, task 3) ──

    POSTURE_EVERY_S = 86400

    def device_posture(self):
        """The five posture checks when the trusted bundle asks for them
        (`discovery.posture`), else None. Collected at most daily and sent with
        every heartbeat, with its age, so the device record always holds the
        latest snapshot."""
        policy = self.engine.policy or {}
        if not (policy.get("discovery") or {}).get("posture") \
                or self.engine.trust.status not in ("verified", "grace"):
            return None
        now = time.time()
        every = getattr(self, "POSTURE_EVERY_S", Agent.POSTURE_EVERY_S)
        if getattr(self, "_posture", None) is None or now - getattr(self, "_posture_at", 0) >= every:
            from votal_device_agent import platform as plat, posture
            checks = posture.collect(plat.system())
            if checks is None:
                return None
            self._posture, self._posture_at = checks, now
        return {"collected_at_s_ago": max(0, int(now - self._posture_at)), "checks": self._posture}

    def status(self) -> dict:
        t = self.engine.trust
        return {"device_id": self.creds.device_id if self.creds else None,
                "enroll_error": self.enroll_error,
                "tenant_id": self.cfg.tenant_id, "fleet": self.fleet_in_force(),
                "initial_fleet": self.cfg.fleet, "assigned_fleet": self.store.fleet,
                "state": self.state(), "revoked": self.revoked,
                "capture_user": self.capture_user(), "user": self.current_user(),
                "trust": {"status": t.status, "reason": t.reason, "bundle_version": t.bundle_version,
                          "expires_at": t.header.get("expires_at")},
                "mode": self.engine.policy.get("mode"),
                "model": {"source": "shield", "state": self.shield.state, "inline": True,
                          "p95_ms": self.shield.p95(),
                          "wait_ms": self.engine.policy.get("model_timeout_ms")},
                "counters": dict(self.engine.counters), "last_sync": self.last,
                "capture": {"proxy_port": self.proxy_port,
                            "proxy_running": bool(self.proxy is not None
                                                  and getattr(self.proxy, "alive", True)),
                            "proxy_error": self.proxy_error,
                            "ca_trust_pending": self.ca_trust_pending,
                            "ca_mode": self.cfg.ca_mode, "ca_valid": self.ca_valid(),
                            "ca_not_after": self._ca_not_after(), "ca_error": self.ca_error,
                            "ai_hosts": list(self.engine.ai_hosts),
                            "uncovered_hosts": self.uncovered_hosts(),
                            "self_check": self.capture.current,
                            "last_intercept_at": self.last_intercept_at()},
                "audit": self.audit.verify().detail,
                "extension": self.extension_report(),
                "clipboard_helper": self.clipboard_state()}
