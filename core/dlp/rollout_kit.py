"""Rollout kits: everything an admin uploads to Jamf, Kandji or Intune to put
the Votal device agent on a fleet's laptops, with every value filled in.

Spec: docs/specs/device-rollout-kit.md (approved), task 2. Pure: values in,
zip bytes out. Minting the kit's enrollment token and reading the tenant's
root and policy is the API's job (task 3).

Every value that lands in a script or a command line is validated against a
strict pattern first: a kit is run as root or SYSTEM on every laptop, so a
tenant id or a URL must not be able to carry shell or PowerShell syntax.

Templates live in core/dlp/kit_templates/ as *.tmpl (.dockerignore drops *.md,
so a template named README.md could vanish from an image), with {{name}}
placeholders; rendering fails on any unknown or leftover placeholder.
"""

from __future__ import annotations

import io
import json
import plistlib
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent / "kit_templates"
#: rmm: Kaseya and other RMM or software deployment tools, Windows only (a Mac
#: needs an MDM profile). docs/specs/rmm-kit-codex-hooks.md
#: linux: a Linux image or config management (Ansible, Packer, cloud-init, a
#: Citrix image). docs/specs/linux-vdi-agent.md
MDMS = ("jamf", "kandji", "intune", "rmm", "linux")
PLATFORMS = {"jamf": ("macos",), "kandji": ("macos",), "intune": ("windows", "macos"),
             "rmm": ("windows",), "linux": ("linux",)}
DEFAULT_PLATFORMS = {"jamf": ("macos",), "kandji": ("macos",), "intune": ("windows", "macos"),
                     "rmm": ("windows",), "linux": ("linux",)}
#: The first release with Linux packages, and their names on the release
#: (held equal to the packaging config by a test).
LINUX_SINCE = (0, 18, 0)
LINUX_MANAGED_DIR = "/etc/votal/device-agent"
LINUX_INSTALL_DIR = "/opt/votal/device-agent"


def linux_packages(version: str) -> tuple:
    """(.deb, .rpm) file names on the release."""
    return (f"votal-device-agent_{version}_amd64.deb", f"votal-device-agent-{version}-1.x86_64.rpm")
#: From this agent version the Windows installer sets the proxy, Firefox and
#: extension policies itself (MSI properties), so kits need no scripts for them.
MSI_POLICIES_SINCE = (0, 4, 0)
#: The first release with installers without Ollama (-lite), published next
#: to the full ones (docs/specs/device-remote-model.md, task 4).
LITE_SINCE = (0, 5, 0)
#: From this release there is one installer per OS and it has no Ollama
#: (docs/specs/device-agent-no-local-model.md): no suffix.
SINGLE_SINCE = (0, 5, 3)
LOCAL_PORT, PROXY_PORT = 47823, 47824
PAC_URL = f"http://127.0.0.1:{LOCAL_PORT}/proxy.pac"
AGENT_LABEL = "ai.votal.device-agent"
#: Where Chrome and Edge fetch the extension. The Chrome Web Store's update URL
#: works only for a store listing; Votal's self-hosted VotalAI Guardrails is
#: served from its own update manifest (docs/enterprise-install.md).
CRX_UPDATE_URL = "https://clients2.google.com/service/update2/crx"
VOTAL_EXTENSION_ID = "gcbcablddjeicimnfipalnckffoiihnb"
VOTAL_EXTENSION_UPDATE_URL = "https://storage.googleapis.com/votal-public/extension/update.xml"
PROFILE_NAME = "Votal-Device-Agent.mobileconfig"
#: The same profile without the managed login item, which macOS accepts only
#: from an MDM server. For trying a kit on one Mac by hand (double-click,
#: approve in System Settings) before rolling it out through MDM.
TEST_PROFILE_NAME = "Votal-Device-Agent-test-without-MDM.mobileconfig"
_NS = uuid.UUID("0b6f1e62-3a0f-4c1e-8e51-6a8c2f4d9b17")

_PATTERNS = {
    "tenant_id": r"^[A-Za-z0-9_-]{1,64}$",
    "fleet": r"^[a-z0-9][a-z0-9._-]{0,63}$",
    "kit_id": r"^kit_[0-9a-f]{16}$",
    "token": r"^vde\.[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_-]{32,}$",
    "token_id": r"^[0-9a-f]{16}$",
    "shield_url": r"^https://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$",
    "pinned_public_key": r"^[0-9a-f]{64}$",
    "agent_version": r"^\d+\.\d+\.\d+$",
    "release_base": r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/-]*)?$",
    "extension_update_url": r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/-]*)?$",
    "apple_team_id": r"^([A-Z0-9]{10})?$",
    "windows_signer": r"^[A-Za-z0-9 .,&()-]{0,100}$",
}
_EXT_ID = re.compile(r"^[a-p]{32}$")
_HOST = re.compile(r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class KitError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass
class KitRequest:
    tenant_id: str
    fleet: str
    mdm: str
    kit_id: str
    token: str                        # the enrollment token: goes into two files only
    token_id: str
    shield_url: str
    pinned_public_key: str
    agent_version: str
    release_base: str                 # e.g. https://github.com/<org>/<repo>/releases/download
    ai_hosts: list = field(default_factory=list)
    platforms: tuple = ()
    include_proxy: bool = True
    include_firefox: bool = True      # Firefox policy: its own proxy and trust store
    terminal_coverage: bool = False   # CLIs and SDKs through the agent (agent's terminal.py)
    extension_ids: list = field(default_factory=list)
    extension_update_url: str = VOTAL_EXTENSION_UPDATE_URL
    # Turn off the AI built into Chrome and Edge on Macs, from the fleet's
    # ai_access.block_embedded_ai when the kit is made
    # (docs/specs/ai-access-allowlist.md, task 5). Windows laptops follow the
    # portal switch live; a Mac needs a newer profile.
    block_embedded_ai: bool = False
    # A pooled VDI golden image (docs/vdi-deployment.md): adds VDIPOOL,
    # ENROLLATBOOT=1 and, for persistent desktops, VDIPERSISTENT=1.
    vdi_pool: str = ""
    vdi_persistent: bool = False
    root_pem: str = ""                # the tenant root (macOS)
    root_fingerprint: str = ""
    apple_team_id: str = ""           # Votal's Apple Team ID, once the release is signed
    windows_signer: str = "Votal"     # the Authenticode signer's name
    release_page: str = ""
    created_at: int = 0
    expires_at: int = 0
    uses: int = 0

    def resolved_platforms(self) -> tuple:
        return tuple(self.platforms) or DEFAULT_PLATFORMS.get(self.mdm, ())


def _version_tuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).split("-")[0].split(".")[:3])
    except ValueError:
        return ()


def installer_kind(req: KitRequest) -> str:
    """Which installer the kit downloads. Laptops never run a local model, so a
    kit takes the installer without Ollama whenever the release has one:
    "single" from 0.5.3 (the only installer), "lite" for 0.5.0 to 0.5.2, else "full"
    (releases before 0.5.0 only had the installer with Ollama)."""
    v = _version_tuple(req.agent_version)
    if v >= SINGLE_SINCE:
        return "single"
    return "lite" if v >= LITE_SINCE else "full"


def uses_lite(req: KitRequest) -> bool:
    return installer_kind(req) == "lite"


#: From agent 0.16.3 the Windows installer forces the extension only in a
#: browser that treats the PC as managed (docs/specs/windows-extension-forcelist-managed.md).
FORCELIST_MANAGED_SINCE = (0, 16, 3)

#: The RMM README's paragraph on the extension: older agents force it on every
#: PC, so the test on a workgroup PC drops EXTENSIONUPDATEURL by hand.
EXTENSION_FORCE_TEXT_OLD = """\
If the line has `EXTENSIONUPDATEURL=`, the installer force-installs the
browser extension. Chrome and Edge accept that only on a PC they treat as
managed. Check first, in Command Prompt:

    dsregcmd /status

- `DomainJoined : YES`: run the line as it is. After a browser restart,
  `chrome://extensions` shows the extension as installed by your
  administrator.
- Otherwise (a workgroup PC, which RMM-only PCs usually are): for the test,
  remove ` EXTENSIONUPDATEURL=...` from the line and keep `EXTENSIONIDS=`.
  Left in, `chrome://policy` shows the entry as `[BLOCKED]`, and the blocked
  entry also removes a copy you load yourself. Then download
"""
EXTENSION_FORCE_TEXT = """\
If the line has `EXTENSIONUPDATEURL=`, the installer force-installs the
browser extension, but only in a browser that accepts it on this PC: Chrome
and Edge accept it only on a PC that is domain-joined, Entra-joined or
enrolled in an MDM. Run the line as it is either way.

- On such a PC, after a browser restart `chrome://extensions` shows the
  extension as installed by your administrator.
- On any other PC (a workgroup PC, which RMM-only PCs usually are) the
  installer writes no force-install entry, and
  `votal-device-agent verify` says
  `extension forced ... skipped (PC not domain-joined ...)`. Load the
  extension yourself: download
"""


def extension_force_text(req: KitRequest) -> str:
    return (EXTENSION_FORCE_TEXT if _version_tuple(req.agent_version) >= FORCELIST_MANAGED_SINCE
            else EXTENSION_FORCE_TEXT_OLD)


#: From agent 0.17.0 the Windows installer takes the VDI properties.
VDI_SINCE = (0, 17, 0)


def _vdi_properties(req: KitRequest) -> str:
    if not req.vdi_pool:
        return ""
    props = [f"VDIPOOL={req.vdi_pool}", "ENROLLATBOOT=1"]
    if req.vdi_persistent:
        props.append("VDIPERSISTENT=1")
    return "".join(" " + p for p in props)


def msi_policies(req: KitRequest) -> bool:
    """Whether this kit's Windows installer sets the policies from properties."""
    return _version_tuple(req.agent_version) >= MSI_POLICIES_SINCE


def _msi_policy_properties(req: KitRequest) -> str:
    if not msi_policies(req):
        return ""
    props = []
    if req.include_proxy:
        props.append("INCLUDEPROXY=1")
    if req.include_firefox:
        props.append("INCLUDEFIREFOX=1")
    if req.extension_ids:
        props.append(f"EXTENSIONUPDATEURL={req.extension_update_url}")
    return "".join(" " + p for p in props)


def validate(req: KitRequest) -> KitRequest:
    errors = []
    for name, pattern in _PATTERNS.items():
        if not re.match(pattern, str(getattr(req, name) or "")):
            errors.append(f"{name}: not a valid value")
    if req.mdm not in MDMS:
        errors.append(f"mdm: one of {', '.join(MDMS)}")
    plats = req.resolved_platforms()
    for plat in plats:
        if plat not in PLATFORMS.get(req.mdm, ()):
            errors.append(f"platforms: {req.mdm} manages {', '.join(PLATFORMS.get(req.mdm, ()))} "
                          f"here, not {plat}")
    if not plats:
        errors.append("platforms: at least one")
    for i in req.extension_ids:
        if not _EXT_ID.match(str(i)):
            errors.append(f"extension_ids: {str(i)[:40]!r} is not an extension id")
    for h in req.ai_hosts:
        if not _HOST.match(str(h)):
            errors.append(f"ai_hosts: {str(h)[:80]!r} is not a hostname")
    if not req.ai_hosts:
        errors.append("ai_hosts: the policy lists none")
    if req.vdi_pool:
        if not re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", str(req.vdi_pool)):
            errors.append("vdi_pool: lowercase letters, digits, . _ -")
        if "windows" not in plats and "linux" not in plats:
            errors.append("vdi_pool: VDI pools are Windows or Linux session hosts")
        if _version_tuple(req.agent_version) < VDI_SINCE:
            errors.append("vdi_pool: needs agent 0.17.0 or later")
    if "macos" in plats and "BEGIN CERTIFICATE" not in (req.root_pem or ""):
        errors.append("root_pem: the tenant root is needed for macOS")
    if "linux" in plats and _version_tuple(req.agent_version) < LINUX_SINCE:
        errors.append("platforms: Linux needs agent 0.18.0 or later")
    if errors:
        raise KitError(errors)
    return req


# ── rendering ────────────────────────────────────────────────────────

_VAR = re.compile(r"\{\{([a-z_]+)\}\}")


def render(name: str, values: dict) -> str:
    text = (TEMPLATES / f"{name}.tmpl").read_text()

    def sub(m):
        key = m.group(1)
        if key not in values:
            raise KeyError(f"template {name} uses {{{{{key}}}}}, which the kit does not set")
        return str(values[key])
    out = _VAR.sub(sub, text)
    if "{{" in out or "}}" in out:
        raise ValueError(f"template {name}: a placeholder was left unrendered")
    return out


def _values(req: KitRequest) -> dict:
    ids = list(req.extension_ids)
    hosts = sorted(req.ai_hosts)
    return {
        "tenant_id": req.tenant_id, "fleet": req.fleet, "mdm": req.mdm, "kit_id": req.kit_id,
        "token": req.token, "shield_url": req.shield_url,
        "pinned_public_key": req.pinned_public_key, "version": req.agent_version,
        "release_base": req.release_base.rstrip("/"),
        "release_page": req.release_page or req.release_base.rstrip("/").rsplit("/download", 1)[0],
        "apple_team_id": req.apple_team_id, "windows_signer": req.windows_signer,
        "extension_ids_csv": ",".join(ids),
        "installer_suffix": "-lite" if uses_lite(req) else "",
        # Only with a value: msiexec reads "EXTENSIONIDS= INCLUDEPROXY=1" as
        # EXTENSIONIDS="INCLUDEPROXY=1", so an empty property swallowed the next
        # one and the agent refused its settings (found on a win-test kit).
        "extension_ids_property": f" EXTENSIONIDS={','.join(ids)}" if ids else "",
        "extension_ids_ps": ", ".join(f"'{i}'" for i in ids),
        "extension_update_url": req.extension_update_url,
        "pac_url": PAC_URL, "proxy_port": PROXY_PORT, "local_port": LOCAL_PORT,
        "root_fingerprint": req.root_fingerprint or "(no macOS in this kit)",
        "pac_snippet": _pac_snippet(hosts),
        "expires": _date(req.expires_at), "uses": req.uses or "(see portal)",
        "host_count": len(hosts),
        "profile_contents": _profile_contents(req),
        "windows_scripts_step": _windows_scripts_step(req),
        "firefox_policy_ps": _firefox_policy_ps(req),
        "terminal_property": " TERMINALCOVERAGE=1" if req.terminal_coverage else "",
        "policy_properties": _msi_policy_properties(req),
        "vdi_properties": _vdi_properties(req),
        "linux_deb": linux_packages(req.agent_version)[0],
        "linux_rpm": linux_packages(req.agent_version)[1],
        "linux_managed_dir": LINUX_MANAGED_DIR, "linux_install_dir": LINUX_INSTALL_DIR,
        "linux_vdi_text": LINUX_VDI_TEXT.format(
            pool=req.vdi_pool,
            persist=", and keeps its device across sign-ins (persistent desktops)"
            if req.vdi_persistent else ", and again after every reset, as the same device")
        if req.vdi_pool else "",
        "extension_force_text": extension_force_text(req),
        # An RMM job must not restart a laptop someone is working on.
        "msiexec_flags": "/qn /norestart" if req.mdm == "rmm" else "/qn",
        "install_command_intro": (
            "Intune (Apps > Windows > Line-of-business app), \"Command-line arguments\":"
            if req.mdm == "intune" else
            "Your RMM or deployment tool's arguments for the .msi, if it asks for them alone:"),
    }


def _join(items: list) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _profile_contents(req: KitRequest) -> str:
    """What the Mac profile holds, from what this kit put in it."""
    parts = ["the agent's settings", "the root certificate"]
    if req.include_proxy:
        parts.append("the AI proxy setting")
    if req.include_firefox:
        parts.append("the Firefox policy (" + ("proxy and " if req.include_proxy else "")
                     + "trust in the root certificate)")
    if req.extension_ids:
        parts.append("the browser extension")
    parts.append("a managed login item (so employees cannot turn the agent off). It "
                 "installs through MDM only; double-clicking it will not work")
    return _join(parts)


def _windows_scripts_step(req: KitRequest) -> str:
    """Step 2 of the Windows README, naming only the scripts this kit has."""
    if msi_policies(req):
        return ("2. **The scripts.** None needed: the installer sets the proxy, Firefox and "
                "browser extension policies from its arguments, and removes them when it is "
                "uninstalled.")
    scripts, does = [], []
    if req.include_proxy:
        scripts.append("`windows/set-pac.ps1`")
        does.append("send AI services to the agent" + (" (Firefox too)" if req.include_firefox else ""))
    elif req.include_firefox:
        scripts.append("`windows/firefox-policy.ps1`")
        does.append("make Firefox trust the agent's certificate")
    if req.extension_ids:
        scripts.append("`windows/browser-extensions.ps1`")
        does.append("install the browser extension")
    if not scripts:
        return ("2. **The scripts.** None needed: this kit leaves out the proxy setting "
                "and the browser extension.")
    if req.mdm == "rmm":
        return (f"2. **The scripts.** After the installer, run {_join(scripts)} as System in "
                f"64-bit PowerShell. {'It' if len(scripts) == 1 else 'They'} {_join(does)}. "
                f"(Agent {req.agent_version} predates installer policies; 0.4.0 and later need "
                f"no scripts.)")
    noun = "a platform script" if len(scripts) == 1 else "platform scripts"
    return (f"2. **The scripts.** Add {_join(scripts)} as {noun} (Devices, Scripts and "
            f"remediations, Platform scripts; run as system, 64-bit). "
            f"{'It' if len(scripts) == 1 else 'They'} {_join(does)}.")


# Firefox keeps its own proxy setting and trust store, so the system PAC and the
# OS root store do not reach it. Its enterprise policy fixes both:
# ImportEnterpriseRoots trusts the roots in the OS store (the tenant root on
# macOS, the device CA in LocalMachine\Root on Windows), Proxy points it at the
# agent's PAC, and HTTP/3 is locked off so it cannot go around the proxy.
FIREFOX_HTTP3_PREF = "network.http.http3.enable"


def firefox_policy(req: KitRequest) -> dict:
    """The Firefox enterprise policy (macOS managed preferences shape)."""
    pol = {"EnterprisePoliciesEnabled": True,
           "Certificates": {"ImportEnterpriseRoots": True},
           "Preferences": {FIREFOX_HTTP3_PREF: {"Value": False, "Status": "locked"}}}
    if req.include_proxy:
        pol["Proxy"] = {"Mode": "autoConfig", "AutoConfigURL": PAC_URL, "Locked": True}
    return pol


def _firefox_policy_ps(req: KitRequest) -> str:
    """The same policy as Windows registry writes (HKLM, Firefox's policy key)."""
    if not req.include_firefox:
        return "# Firefox policy: left out of this kit."
    lines = ['$Firefox = "HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox"',
             # Only if missing: New-Item -Force on an existing key wipes its values.
             'if (-not (Test-Path "$Firefox\\Certificates")) { New-Item -Path "$Firefox\\Certificates" -Force | Out-Null }',
             'Set-ItemProperty -Path "$Firefox\\Certificates" -Name "ImportEnterpriseRoots" -Type DWord -Value 1']
    if req.include_proxy:
        lines += ['if (-not (Test-Path "$Firefox\\Proxy")) { New-Item -Path "$Firefox\\Proxy" -Force | Out-Null }',
                  'Set-ItemProperty -Path "$Firefox\\Proxy" -Name "Mode" -Value "autoConfig"',
                  f'Set-ItemProperty -Path "$Firefox\\Proxy" -Name "AutoConfigURL" -Value "{PAC_URL}"',
                  'Set-ItemProperty -Path "$Firefox\\Proxy" -Name "Locked" -Type DWord -Value 1']
    lines += ['# HTTP/3 off, locked, so Firefox cannot go around the proxy over QUIC.',
              f'Set-ItemProperty -Path $Firefox -Name "Preferences" -Type MultiString -Value \'{{"{FIREFOX_HTTP3_PREF}": {{"Value": false, "Status": "locked"}} }}\'',
              'Write-Output "Firefox policy set"']
    return "\n".join(lines)


def _date(ts: int) -> str:
    import datetime
    return (datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d")
            if ts else "(see portal)")


def _pac_snippet(hosts: list) -> str:
    cond = " ||\n    ".join(f'shExpMatch(host, "{h}") || shExpMatch(host, "*.{h}")' for h in hosts)
    return (f"  // Votal device agent: AI services only. Put this first in FindProxyForURL.\n"
            f"  if (\n    {cond}\n  ) {{\n    return \"PROXY 127.0.0.1:{PROXY_PORT}; DIRECT\";\n  }}")


# ── the macOS profile ────────────────────────────────────────────────


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(_NS, "|".join(parts))).upper()


#: How block notifications show (com.apple.notificationsettings). AlertType 1 is
#: a banner that goes away; PreviewType 1 shows the text only when unlocked.
NOTIFICATION_SETTINGS = {
    "BundleIdentifier": "com.apple.ScriptEditor2", "NotificationsEnabled": True,
    "AlertType": 1, "ShowInNotificationCenter": True, "ShowInLockScreen": False,
    "PreviewType": 1, "BadgesEnabled": False, "SoundsEnabled": False,
    "CriticalAlertEnabled": False}


def mac_profile(req: KitRequest, login_item: bool = True) -> bytes:
    """One profile with every payload. Its identifier is stable per tenant and
    fleet, so uploading a newer kit's profile replaces the older one instead of
    installing a second (two proxy payloads on one Mac would conflict)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    ident = f"{AGENT_LABEL}.{req.tenant_id}.{req.fleet}"

    def payload(ptype: str, name: str, body: dict) -> dict:
        return {"PayloadType": ptype, "PayloadVersion": 1,
                "PayloadIdentifier": f"{ident}.{name}",
                "PayloadUUID": _uuid(req.kit_id, name), "PayloadDisplayName": body.pop(
                    "_display"), **body}

    settings = {"_display": "Votal device agent settings",
                "ShieldURL": req.shield_url, "TenantID": req.tenant_id, "Fleet": req.fleet,
                "PinnedPublicKey": req.pinned_public_key, "EnrollmentToken": req.token,
                "CAMode": "tenant"}
    if req.extension_ids:
        settings["ExtensionIDs"] = list(req.extension_ids)
    if req.terminal_coverage:
        settings["TerminalCoverage"] = True
    content = [payload("ai.votal.device-agent", "settings", settings)]
    der = x509.load_pem_x509_certificate(req.root_pem.encode()).public_bytes(
        serialization.Encoding.DER)
    content.append(payload("com.apple.security.root", "root", {
        "_display": "Votal Device DLP Root", "PayloadContent": der,
        "PayloadCertificateFileName": "votal-device-dlp-root.cer"}))
    if req.include_proxy:
        content.append(payload("com.apple.SystemConfiguration", "proxy", {
            "_display": "Votal: AI services through the device agent",
            "Proxies": {"ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": PAC_URL,
                        "FallBackAllowed": 1, "ProxyCaptiveLoginAllowed": 1}}))
    if req.include_firefox:
        # A profile, not policies.json inside Firefox.app: a Firefox update
        # replaces the app bundle and would delete that file.
        content.append(payload("org.mozilla.firefox", "firefox", {
            "_display": "Firefox: AI services through the device agent", **firefox_policy(req)}))
    chrome: dict = {}
    edge: dict = {}
    # The Chrome and Edge force-install only in the MDM profile. Both browsers
    # honour an extension from outside their store (our update.xml) only on a
    # Mac enrolled in MDM; from a hand-installed profile Chrome shows the entry
    # as [BLOCKED] and installs nothing. Worse, the blocked entry still claims
    # the extension's id, which an unpacked copy has had since extension 1.6.8
    # (manifest "key"), so Chrome stops loading that copy at its next start and
    # the test Mac is left with no extension at all. On the test Mac the
    # extension is loaded unpacked (examples/browser-extension/README.md).
    if req.extension_ids and login_item:
        forcelist = [f"{i};{req.extension_update_url}" for i in req.extension_ids]
        chrome["ExtensionInstallForcelist"] = forcelist
        edge["ExtensionInstallForcelist"] = list(forcelist)
    if req.block_embedded_ai:
        # The same values the Windows agent writes (machine_policies.embedded_ai_entries).
        chrome["GeminiSettings"] = 1
        edge["Microsoft365CopilotChatIconEnabled"] = False
    if chrome:
        content.append(payload("com.google.Chrome", "chrome", {
            "_display": "Chrome: Votal policies" if req.block_embedded_ai else
            "Chrome: Votal extension", **chrome}))
        content.append(payload("com.microsoft.Edge", "edge", {
            "_display": "Edge: Votal policies" if req.block_embedded_ai else
            "Edge: Votal extension", **edge}))
    rule = {"RuleType": "Label", "RuleValue": AGENT_LABEL,
            "Comment": "Votal device agent: keep it running, no background-item prompt"}
    if req.apple_team_id:
        rule["TeamIdentifier"] = req.apple_team_id
    if login_item:
        content.append(payload("com.apple.servicemanagement", "login-items", {
            "_display": "Votal device agent: managed login item", "Rules": [rule]}))
        # Block notifications (docs/specs/device-agent-block-notifications.md):
        # the agent posts them through osascript, which macOS files under Script
        # Editor. Allowed here so no Mac asks first; MDM-only, like the login
        # item, so the hand-installed test profile leaves it out. Hidden on the
        # lock screen: the reason can quote a label from the blocked content.
        content.append(payload("com.apple.notificationsettings", "notifications", {
            "_display": "Votal device agent: block notifications",
            "NotificationSettings": [NOTIFICATION_SETTINGS]}))
    # The test profile keeps the identifier, so installing the MDM profile later
    # replaces it instead of adding a second proxy payload.
    return plistlib.dumps({
        "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System",
        "PayloadIdentifier": ident,
        "PayloadUUID": _uuid(req.kit_id, "profile" if login_item else "profile-test"),
        "PayloadDisplayName": f"Votal device agent ({req.fleet})" + (
            "" if login_item else ", test without MDM"),
        "PayloadDescription": ("Settings, root certificate, AI proxy, browser extension, "
                               "login item and block notifications for the Votal device agent. "
                               "From rollout kit "
                               f"{req.kit_id}." if login_item else
                               "Settings, root certificate and AI proxy "
                               "for trying the Votal device agent on one Mac without MDM. "
                               f"From rollout kit {req.kit_id}."),
        "PayloadOrganization": "Votal AI", "PayloadRemovalDisallowed": True,
        "PayloadContent": content})


# ── the kit ──────────────────────────────────────────────────────────

MAC_HEALTH = {"jamf": "jamf-extension-attribute.sh", "kandji": "kandji-audit.sh",
              "intune": "intune-macos-attribute.sh"}
#: Files that carry the enrollment token. Nothing else may.
TOKEN_FILES = (f"macos/{PROFILE_NAME}", f"macos/{TEST_PROFILE_NAME}",
               "windows/install-command.txt", "linux/managed.json")


def linux_managed(req: KitRequest) -> dict:
    """linux/managed.json: the same settings keys as the MSI properties and
    the macOS profile (the agent's platform/managed.py reads them)."""
    m = {"ShieldURL": req.shield_url, "TenantID": req.tenant_id, "Fleet": req.fleet,
         "PinnedPublicKey": req.pinned_public_key, "EnrollmentToken": req.token,
         "IncludeProxy": req.include_proxy, "IncludeFirefox": req.include_firefox}
    if req.extension_ids:
        m["ExtensionIDs"] = list(req.extension_ids)
        m["ExtensionUpdateURL"] = req.extension_update_url
    if req.terminal_coverage:
        m["TerminalCoverage"] = True
    if req.vdi_pool:
        m["VdiPool"] = req.vdi_pool
        m["EnrollAtBoot"] = True
        if req.vdi_persistent:
            m["VdiPersistent"] = True
    return m


LINUX_VDI_TEXT = """
### This kit is for VDI pool `{pool}`

`managed.json` marks the image as a seat of pool `{pool}` and sets
EnrollAtBoot: install it in the golden image, clear `/etc/machine-id` before
sealing (your platform's usual step), then seal. Each clone enrols at its
first boot{persist}.
"""


def files(req: KitRequest) -> dict[str, bytes]:
    """name -> content. Deterministic for a given request."""
    validate(req)
    v = _values(req)
    plats = req.resolved_platforms()
    out: dict[str, bytes] = {}
    if "macos" in plats:
        out[f"macos/{PROFILE_NAME}"] = mac_profile(req)
        out[f"macos/{TEST_PROFILE_NAME}"] = mac_profile(req, login_item=False)
        out["macos/get-installer.sh"] = render("macos/get-installer.sh", v).encode()
        health = MAC_HEALTH[req.mdm]
        out[f"macos/{health}"] = render(f"macos/{health}", v).encode()
    if "windows" in plats:
        out["windows/install-command.txt"] = render("windows/install-command.txt", v).encode()
        out["windows/get-installer.ps1"] = render("windows/get-installer.ps1", v).encode()
        out["windows/detect.ps1"] = render("windows/detect.ps1", v).encode()
        if msi_policies(req):
            pass          # the installer sets the policies from its arguments
        elif req.include_proxy:
            out["windows/set-pac.ps1"] = render("windows/set-pac.ps1", v).encode()
        elif req.include_firefox:
            # No set-pac.ps1 to carry it (the customer has their own PAC), so
            # Firefox's trust in the device CA gets a script of its own.
            out["windows/firefox-policy.ps1"] = render("windows/firefox-policy.ps1", v).encode()
        if req.extension_ids and not msi_policies(req):
            out["windows/browser-extensions.ps1"] = render("windows/browser-extensions.ps1",
                                                           v).encode()
    if "linux" in plats:
        out["linux/managed.json"] = (json.dumps(linux_managed(req), indent=2) + "\n").encode()
        out["linux/install.sh"] = render("linux/install.sh", v).encode()
    out["README.md"] = readme(req, v).encode()
    out["SECURITY.txt"] = render("common/SECURITY.txt", {
        **v, "token_files": "\n".join(f"  - {f}" for f in TOKEN_FILES if f in out)}).encode()
    out["kit.json"] = (json.dumps(manifest(req), indent=2) + "\n").encode()
    return out


def readme(req: KitRequest, v: dict) -> str:
    plats = req.resolved_platforms()
    parts = [render("common/README-head.md", v)]
    if "macos" in plats:
        parts.append(render(f"macos/README-{req.mdm}.md", v))
        parts.append(render("macos/README-test-without-mdm.md", v))
    if "windows" in plats:
        parts.append(render("windows/README-intune.md" if req.mdm == "intune"
                            else "windows/README-rmm.md", v))
    if "linux" in plats:
        parts.append(render("linux/README-linux.md", v))
    if not req.include_proxy:
        parts.append(render("common/README-own-pac.md", v))
        if req.include_firefox:
            parts.append(render("common/README-own-pac-firefox.md", v))
    if req.include_firefox:
        parts.append(render("common/README-firefox.md", v))
    if req.terminal_coverage:
        parts.append(render("common/README-terminal.md", v))
    if not req.extension_ids:
        parts.append(render("common/README-no-extension.md", v))
    parts.append(render("common/README-tail.md", v))
    return "\n".join(p.rstrip() + "\n" for p in parts)


def manifest(req: KitRequest) -> dict:
    """kit.json: what the kit is, never the token."""
    return {"kit_id": req.kit_id, "tenant_id": req.tenant_id, "fleet": req.fleet,
            "mdm": req.mdm, "platforms": list(req.resolved_platforms()),
            "agent_version": req.agent_version, "include_proxy": req.include_proxy,
            "include_firefox": req.include_firefox, "terminal_coverage": req.terminal_coverage,
            "extension_ids": list(req.extension_ids),
            "extension_update_url": req.extension_update_url, "shield_url": req.shield_url,
            "root_fingerprint_sha256": req.root_fingerprint, "token_id": req.token_id,
            "created_at": req.created_at, "expires_at": req.expires_at,
            "installer": installer_kind(req),
            **({"vdi_pool": req.vdi_pool, "vdi_persistent": req.vdi_persistent}
               if req.vdi_pool else {})}


def build(req: KitRequest) -> bytes:
    """The kit as zip bytes. Scripts are marked executable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files(req).items()):
            info = zipfile.ZipInfo(f"votal-rollout-kit-{req.fleet}-{req.mdm}/{name}",
                                   date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = (0o755 if name.endswith(".sh") else 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()
