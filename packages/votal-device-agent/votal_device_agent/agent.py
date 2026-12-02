"""The agent: trust, model, engine, audit and sync wired together.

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
import threading
import time
from pathlib import Path
from typing import Optional

from votal_device_agent import capture_check, tls, upstream_trust
from votal_device_agent import model as model_mod
from votal_device_agent._deps import DETECTORS_SCHEMA
from votal_device_agent import sync
from votal_device_agent.platform import proxy_settings
from votal_device_agent.platform import system as os_system
from votal_device_agent.agent_hooks import AgentHooks, HookPaths, default_paths
from votal_device_agent.audit import AuditLog
from votal_device_agent.engine import Engine
from votal_device_agent.local_api import LocalApi, load_or_create_secret
from votal_device_agent.model import DecisionModel, LatencyGate
from votal_device_agent.trust import TrustStore

WARMUP_PROMPTS = ("How do I write a for loop in Python?", "Summarise the plot of Hamlet.",
                  "What is the capital of Australia?", "Explain what a REST API is.")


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

class Agent:
    def __init__(self, cfg: sync.AgentConfig, *, http: sync.Http = sync._urllib,
                 model_http: Optional[model_mod.Http] = None, credentials=None,
                 hook_paths: Optional[HookPaths] = None, hook_http: Optional[sync.Http] = None,
                 shield_http: Optional[model_mod.Http] = None):
        self.cfg, self.http = cfg, http
        # Coding-agent hooks (agent_hooks.py). Hook calls go to Shield with a
        # short timeout, so the agent answers before the hook script gives up.
        from votal_device_agent import platform as plat
        os_name = plat.system()
        self.hooks = AgentHooks(hook_paths or default_paths(os_name, plat.paths(os_name).install_dir),
                                cfg.state_dir, local_port=cfg.local_port, os_name=os_name)
        self.hook_http = hook_http or _hook_urllib
        self.store = TrustStore(cfg.state_dir, tenant_id=cfg.tenant_id, fleet=cfg.fleet,
                                pinned_key_hex=cfg.pinned_public_key,
                                fallback_path=cfg.fallback_path or None)
        # The keychain or DPAPI in an installed agent (platform/credentials.py).
        self.credentials = credentials or sync.CredentialStore(cfg.state_dir)
        self.creds = self.credentials.load()
        self.audit = AuditLog(Path(cfg.state_dir) / "audit",
                              device_id=self.creds.device_id if self.creds else "")
        try:
            os.chmod(self.audit.dir, 0o700)   # which sites were used, and when: not for other users
        except OSError:
            pass
        self.model = DecisionModel(cfg.ollama_url, http=model_http or model_mod._urllib,
                                   gate=LatencyGate(override=cfg.model_inline))
        # Shield's model (docs/specs/device-remote-model.md): asked with this
        # device's own key, only when the bundle says model.source: shield.
        self.shield = model_mod.ShieldModel(
            cfg.shield_url, key=lambda: self.creds.api_key if self.creds else None,
            device_id=lambda: self.creds.device_id if self.creds else "",
            **({"http": shield_http} if shield_http else {}))
        self.engine = Engine(self.store.load(), self.model, audit=self.audit, shield=self.shield)
        self.engine.log = lambda line: print(f"votal-device-agent: {line}", flush=True)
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
        self.ca_dir = Path(cfg.state_dir) / "ca"
        self.ca_trust_pending = False
        self.ca_error = ""
        # Capture self-check (docs/specs/device-agent-vpn-validation.md): is the
        # system proxy still our PAC? proxy_reader is injected by tests.
        self.capture = capture_check.CaptureState()
        self.proxy_reader = None
        # Block alerts (docs/specs/device-block-and-stop-alerts.md): a block is
        # uploaded within seconds, not at the next 300 s sync; and the
        # heartbeat says how long the agent and the machine have been up, so
        # Shield can tell a stopped agent from a laptop that slept.
        self._push_soon = threading.Event()
        self._push_lock = threading.Lock()
        self._t0_wall, self._t0_mono = time.time(), time.monotonic()
        self.engine.on_record = self._on_decision
        # Called with the CA certificate path when a new CA is issued; the
        # installer (task 6) sets it to add the CA to the system trust store.
        self.on_ca_rotated = None

    # ── lifecycle ──────────────────────────────────────────────────────

    ENROLL_RETRY_S = 3600

    def enroll_if_needed(self, token: str = "", info: Optional[dict] = None) -> sync.Credentials:
        if self.creds is None:
            if not token:
                raise sync.SyncError("not enrolled and no enrollment token given")
            # Kept so sync_once can retry: a refusal can be temporary (Shield
            # unreachable, or the old install of this laptop still reporting).
            self._enroll_token, self._enroll_info = token, info
            self._enroll_tried = time.time()
            try:
                self.creds = sync.enroll(self.cfg, token, info or device_info(), http=self.http,
                                         store=self.credentials)
            except sync.SyncError as e:
                self.enroll_error = str(e)[:300]
                raise
            self.enroll_error = ""
            self.audit.device_id = self.creds.device_id
        return self.creds

    def _retry_enroll(self) -> None:
        token = getattr(self, "_enroll_token", "")
        if self.creds is not None or not token:
            return
        if time.time() - getattr(self, "_enroll_tried", 0) < self.ENROLL_RETRY_S:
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

    def apply_hooks(self) -> None:
        """Make Claude Code's hook match the fleet, from a bundle this agent
        trusts only. On fallback (no bundle, tampered, expired past grace) the
        last applied state stays: a broken bundle must not switch the hook off."""
        if self.engine.trust.status not in ("verified", "grace"):
            return
        try:
            self.hooks.apply(self.engine.policy.get("agent_hooks"))
        except Exception:
            pass

    # ── coding-agent hook calls (local_api: POST /v1/local/{claude-code,codex}/hook) ──

    def _hook_setting(self) -> dict:
        s = self.engine.policy.get("agent_hooks") or {}
        return s if isinstance(s, dict) else {}

    #: The coding agent -> Shield's hook route for it.
    HOOK_ROUTES = {"claude_code": "claude-code", "codex": "codex"}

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

    def coding_agent_hook(self, coding_agent: str, body: dict, user: str = "") -> dict:
        """Ask Shield about one Claude Code or Codex hook call (a tool call or
        a prompt), with this device's key. No answer, or an answer that is not
        the coding agent's format for that event, gets the fleet's
        on_unreachable decision."""
        s = self._hook_setting()
        route = self.HOOK_ROUTES.get(coding_agent)
        if route is None or s.get("mode") not in ("monitor", "enforce") \
                or coding_agent not in (s.get("agents") or {}):
            return {}
        event = body.get("hook_event_name") if isinstance(body, dict) else None
        event = event if isinstance(event, str) and event else "PreToolUse"
        if self.creds is not None and not self.revoked:
            try:
                status, _h, raw = self.hook_http(
                    "POST", f"{self.cfg.shield_url.rstrip('/')}/v1/shield/hooks/{route}",
                    {"X-API-Key": self.creds.api_key, "Content-Type": "application/json",
                     "X-Shield-User": user[:200]}, json.dumps(body).encode())
                if status == 200:
                    answer = json.loads(raw or b"{}")
                    if self._hook_answer_ok(event, answer):
                        return answer
            except (OSError, ValueError):
                pass
        self.engine.counters["hook_unreachable"] = self.engine.counters.get("hook_unreachable", 0) + 1
        if s.get("on_unreachable") == "deny":
            reason = ("Blocked by Votal Shield: Shield could not be reached, so this action is "
                      "not allowed")
            if event == "UserPromptSubmit":
                return {"decision": "block", "reason": reason}
            return {"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": reason}}
        return {}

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
            self.proxy.stop()
            self._start_proxy()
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
                self.proxy.stop()
                self._start_proxy()
        return rotated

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
        self.proxy = LocalProxy(self.engine, port=self.cfg.proxy_port, confdir=self.ca_dir,
                                justify_base=base, intercept_ok=self.ca_valid,
                                upstream_ca=upstream)
        self.proxy_port = self.proxy.start()
        return self.proxy_port

    def _ca_not_after(self) -> Optional[int]:
        from votal_device_agent import ca
        return ca.not_after(self.ca_dir)

    def pac(self) -> Optional[str]:
        if self.proxy_port is None:
            return None
        from votal_device_agent.pac import render
        # Blocked hosts go to the proxy too, which refuses them.
        return render(tuple(self.engine.ai_hosts) + tuple(getattr(self.engine, "blocked_hosts", ())), self.proxy_port,
                      fail_open=self.engine.policy.get("fail_mode") != "block")

    def check_model(self) -> str:
        if self.engine.uses_shield():
            return "shield"                 # no model on this laptop
        m = self.engine.policy.get("model") or {}
        if not m.get("name") or self.engine.trust.status == "fallback":
            return "no_model"
        return self.model.health(m["name"], m.get("digest", ""), m.get("min_ollama", ""))

    def warm_up(self, rounds: int = 5) -> Optional[float]:
        """Measure the model's latency on harmless prompts, so the gate can decide
        whether it may sit on the send path. Returns p95 ms."""
        p = self.engine.policy
        if self.engine.uses_shield() or self.check_model() != "ok":
            return None
        self.model.load(p["model"]["name"])
        try:                               # the first answer after a load is slow; not measured
            self.model.decide(p["model"]["name"], {"prompt": WARMUP_PROMPTS[0], "destination": "",
                                                   "app": "warm-up"}, p["questions"], 60.0,
                              observe=False)
        except model_mod.ModelUnavailable:
            return None
        for _ in range(rounds):
            for text in WARMUP_PROMPTS:
                try:
                    self.model.decide(p["model"]["name"], {"prompt": text, "destination": "",
                                                           "app": "warm-up"},
                                      p["questions"], p.get("model_timeout_ms", 1500) / 1000.0)
                except model_mod.ModelUnavailable:
                    return None
        return self.model.gate.p95()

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
                    self.on_policy_loaded()     # e.g. start Ollama after a switch to local
                except Exception:
                    pass
            out["model"] = self.check_model()
        else:
            self.reload()                   # an expiry or grace boundary may have passed
        if self.cfg.capture == "proxy" and self.cfg.ca_mode == "tenant":
            self._ensure_tenant_ca(restart=self.local_api is not None)
        with self._push_lock:
            out["audit"] = sync.push_audit(self.cfg, self.creds, self.audit, http=self.http)
        payload = self.heartbeat_payload()
        out["heartbeat"] = sync.heartbeat(self.cfg, self.creds, payload, self.store, http=self.http)
        if out["heartbeat"] == 204 and "ai_inventory" in payload:
            # Only now is the inventory known to have reached Shield.
            self._disc_sent = (self._disc_pending, time.time())
        self.revoked = (out["bundle"] == "revoked" or out["audit"] == -1
                        or out["heartbeat"] == 401)
        self.last = {**out, "at": int(time.time())}
        return out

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

    def model_refused(self) -> Optional[dict]:
        """Why the pinned model build was refused (digest, reason), if it was."""
        from votal_device_agent.platform import ollama as _ollama
        name = (self.engine.policy.get("model") or {}).get("name") or ""
        row = _ollama.load_refused(Path(self.cfg.state_dir) / _ollama.REFUSED_FILE).get(name)
        return row or None

    def pinned_hosts(self) -> list:
        """Hosts an app refused the device certificate for, most recent first."""
        addon = getattr(self.proxy, "addon", None)
        rows = [dict(r) for r in (getattr(addon, "pinned", None) or {}).values()]
        return sorted(rows, key=lambda r: -int(r.get("last_at") or 0))[:20]

    def ai_sites_today(self, now: float) -> list:
        """AI hosts the proxy intercepted since the start of the UTC day, as
        inventory observations: host only, no path, prompt or app
        (docs/specs/device-agent-053-windows.md, fix 16). A daily set, so the
        inventory digest changes a few times a day at most."""
        addon = getattr(getattr(self, "proxy", None), "addon", None)
        day = now - (now % 86400)
        seen = getattr(addon, "_last_ok", None) or {}
        return [{"kind": "domain", "domain": h} for h in sorted(seen) if seen[h] >= day][:200]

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
            settings = (self.proxy_reader or (lambda: proxy_settings.read_effective(os_system())))()
        except Exception:
            settings = None
        allowed = (self.engine.policy.get("capture") or {}).get("allowed_pac_urls") or []
        own = f"http://127.0.0.1:{self.cfg.local_port}/proxy.pac"
        verdict = capture_check.classify(settings, own, allowed, self.cfg.capture)
        return self.capture.update(verdict, time.time())

    def start(self, *, sync_every_s: float = 300.0, model_every_s: float = 3600.0,
              capture_every_s: float = 60.0) -> int:
        """Loopback API and background sync. Returns the loopback port."""
        self.local_api = LocalApi(self, load_or_create_secret(self.cfg.state_dir),
                                  port=self.cfg.local_port)
        port = self.local_api.start()
        if self.cfg.capture == "proxy":
            self._ensure_ca()
            self._start_proxy()

        def loop(every: float, fn):
            while not self._stop.is_set():
                try:
                    fn()
                except Exception:          # the agent keeps enforcing whatever sync does
                    pass
                self._stop.wait(every)

        for every, fn in ((sync_every_s, self.sync_once), (model_every_s, self.check_model),
                          (capture_every_s, self.check_capture)):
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
        if self.local_api:
            self.local_api.stop()
        self.engine.drain()

    # ── reporting ──────────────────────────────────────────────────────

    def state(self) -> str:
        trust_state = self.engine.trust.state
        if trust_state != "ok":
            return trust_state
        if self.engine.uses_shield():
            return "ok"                     # Shield's model: no local model to be missing
        if self.model.state in ("model_unavailable", "model_unsupported", "model_mismatch"):
            return self.model.state
        return "ok"

    def heartbeat_payload(self) -> dict:
        digest = ""
        m = self.engine.policy.get("model") or {}
        if self.model.state == "ok":
            digest = m.get("digest", "")
        out = {"bundle_version": self.engine.trust.bundle_version,
               "model_digest": digest, "mode": self.engine.policy.get("mode", ""),
               "state": self.state(), "agent_version": sync.AGENT_VERSION,
               "counters": dict(list(self.engine.counters.items())[:20]),
               # the built-in detector schema this build runs, so the fleet view
               # can show laptops that do not run detectors yet
               "detectors_schema": DETECTORS_SCHEMA}
        # Optional top-level key: an older server ignores it (a new `state`
        # value would be refused and break the heartbeat).
        out["capture"] = dict(self.capture.current or self.check_capture())
        # Optional top-level keys (an older Shield ignores them, while a new
        # field inside `capture` would be refused): when the proxy last
        # intercepted AI traffic, from which Shield shows "idle", and the
        # hosts an app refused the device certificate for.
        out["traffic"] = {"last_intercept_at": self.last_intercept_at()}
        pinned = self.pinned_hosts()
        if pinned:
            out["pinned"] = pinned
        out.update(self.lifecycle())
        if self.hooks.report:
            out["agent_hooks"] = self.hooks.report
        if self.engine.uses_shield():
            # Optional top-level key, like capture: an older server ignores it.
            out["shield_model"] = {"state": self.shield.state, "p95_ms": self.shield.p95()}
        inventory = self.ai_inventory()
        if inventory is not None:
            out["ai_inventory"] = inventory
        posture = self.device_posture()
        if posture is not None:
            out["posture"] = posture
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
        obs = (list(obs) + Agent.ai_sites_today(self, now))[:discovery.OBS_MAX]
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
                "tenant_id": self.cfg.tenant_id, "fleet": self.cfg.fleet,
                "state": self.state(), "revoked": self.revoked,
                "trust": {"status": t.status, "reason": t.reason, "bundle_version": t.bundle_version,
                          "expires_at": t.header.get("expires_at")},
                "mode": self.engine.policy.get("mode"),
                "model": ({"source": "shield", "state": self.shield.state, "inline": True,
                           "p95_ms": self.shield.p95(),
                           "wait_ms": self.engine.policy.get("model_timeout_ms")}
                          if self.engine.uses_shield() else
                          {"source": "local", "state": self.model.state,
                           "inline": self.model.gate.inline(),
                           "p95_ms": self.model.gate.p95(), "gate_ms": self.model.gate.gate_ms,
                           "refused": self.model_refused()}),
                "counters": dict(self.engine.counters), "last_sync": self.last,
                "capture": {"proxy_port": self.proxy_port, "ca_trust_pending": self.ca_trust_pending,
                            "ca_mode": self.cfg.ca_mode, "ca_valid": self.ca_valid(),
                            "ca_not_after": self._ca_not_after(), "ca_error": self.ca_error,
                            "ai_hosts": list(self.engine.ai_hosts),
                            "self_check": self.capture.current,
                            "last_intercept_at": self.last_intercept_at(),
                            "pinned": self.pinned_hosts()},
                "audit": self.audit.verify().detail}
