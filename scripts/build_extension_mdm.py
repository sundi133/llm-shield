#!/usr/bin/env python3
"""Write the MDM files that force-install the self-hosted browser extension.

One set per release location, for every MDM a customer might use: a macOS
configuration profile (Jamf, Kandji, Intune for Mac), an Intune or GPO script
and a .reg file for Windows, a Linux policy file, and the JSON for Google's
Admin console. Each installs VotalAI Guardrails in Chrome and Edge from the
self-hosted update URL and pushes its settings (tenant key, mode, user, device).
Separate Mac profiles do the same for Firefox (docs/specs/extension-mdm-firefox-mac.md).
See docs/enterprise-install.md.

    python scripts/build_extension_mdm.py \\
        --id gcbcablddjeicimnfipalnckffoiihnb \\
        --update-url https://storage.googleapis.com/votal-public/extension/update.xml \\
        --out dist/extension/mdm

The files hold placeholders, never a real key: REPLACE_WITH_TENANT_KEY is
replaced by the customer, in their MDM, with their own tenant key.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TENANT_KEY = "REPLACE_WITH_TENANT_KEY"
USER_ID = "REPLACE_WITH_USER_ID"
DEVICE_ID = "REPLACE_WITH_DEVICE_ID"
SHIELD_URL = "https://api.guardrails.votal.ai"
_NS = uuid.UUID("6f1c9a52-6d8e-4f0a-9a57-3c1f2b7e9d10")   # stable UUIDs across releases


def _uuid(name: str) -> str:
    return str(uuid.uuid5(_NS, name)).upper()


#: Pushed so a user cannot change them in the extension's Settings page (policy
#: wins): fail closed when Shield cannot be reached, and the 45 s default
#: timeout, so a short timeout cannot let prompts through unscreened.
FAIL_OPEN = False
TIMEOUT_MS = 45000


def settings(user_id: str = USER_ID, device_id: str = DEVICE_ID) -> dict:
    """The managed settings every platform pushes (managed_schema.json)."""
    return {"shieldUrl": SHIELD_URL, "tenantKey": TENANT_KEY, "mode": "enforce",
            "userId": user_id, "deviceId": device_id,
            "failOpen": FAIL_OPEN, "timeoutMs": TIMEOUT_MS}


#: Ready-made Mac profiles: each MDM fills in who and which Mac by itself, so
#: the tenant key is the only thing left to replace. Variable names as each
#: vendor documents them for custom profiles (Intune: tokens are case
#: sensitive; Kandji: support.kandji.io "Global Variables"; Jamf Pro: payload
#: variables).
MAC_MDM_VARIABLES = {
    "intune": {"user_id": "{{userprincipalname}}", "device_id": "{{serialnumber}}"},
    "jamf": {"user_id": "$EMAIL", "device_id": "$SERIALNUMBER"},
    "kandji": {"user_id": "$EMAIL", "device_id": "$SERIAL_NUMBER"},
}


def mobileconfig(ext_id: str, update_url: str, user_id: str = USER_ID,
                 device_id: str = DEVICE_ID) -> bytes:
    """One profile, four payloads: force-install and settings, for Chrome and Edge."""
    force = f"{ext_id};{update_url}"
    payloads = []
    for browser, domain in (("Chrome", "com.google.Chrome"), ("Edge", "com.microsoft.Edge")):
        payloads.append({
            "PayloadType": domain, "PayloadVersion": 1,
            "PayloadIdentifier": f"ai.votal.guardrails.extension.{browser.lower()}.install",
            "PayloadUUID": _uuid(f"{browser}-install"),
            "PayloadDisplayName": f"{browser}: install VotalAI Guardrails",
            "ExtensionInstallForcelist": [force],
        })
        payloads.append({
            "PayloadType": f"{domain}.extensions.{ext_id}", "PayloadVersion": 1,
            "PayloadIdentifier": f"ai.votal.guardrails.extension.{browser.lower()}.settings",
            "PayloadUUID": _uuid(f"{browser}-settings"),
            "PayloadDisplayName": f"{browser}: VotalAI Guardrails settings",
            **settings(user_id, device_id),
        })
    profile = {
        "PayloadType": "Configuration", "PayloadVersion": 1,
        "PayloadIdentifier": "ai.votal.guardrails.extension",
        "PayloadUUID": _uuid("profile"),
        "PayloadDisplayName": "VotalAI Guardrails browser extension",
        "PayloadDescription": "Installs VotalAI Guardrails in Chrome and Edge and sets your "
                              "organisation's Shield settings. Prompts to AI tools are checked "
                              "against your company's AI data policy.",
        "PayloadOrganization": "Votal AI",
        "PayloadScope": "System",
        "PayloadRemovalDisallowed": True,
        "PayloadContent": payloads,
    }
    return plistlib.dumps(profile, sort_keys=False)


#: The Firefox add-on id (scripts/pack_extension.py GECKO_ID).
GECKO_ID = "{6080efd5-81dd-480f-af95-2d1b30ea020b}"


def firefox_xpi_url(update_url: str) -> str:
    """The stable name of the newest signed add-on, next to update.xml."""
    return update_url.rsplit("/", 1)[0] + "/firefox/votalai-guardrails.xpi"


def firefox_mobileconfig(ext_id: str, update_url: str, user_id: str = USER_ID,
                         device_id: str = DEVICE_ID) -> bytes:
    """A Firefox-only profile, kept apart from the Chrome and Edge one: a
    customer who already sets Firefox's ExtensionSettings in a profile of their
    own adds our entry there instead (two profiles setting one key give an
    undefined winner). Firefox reads all of its policy from org.mozilla.firefox;
    the extension's settings sit under 3rdparty > Extensions > <add-on id>."""
    payload = {
        "PayloadType": "org.mozilla.firefox", "PayloadVersion": 1,
        "PayloadIdentifier": "ai.votal.guardrails.extension.firefox.policy",
        "PayloadUUID": _uuid("firefox"),
        "PayloadDisplayName": "Firefox: install and configure VotalAI Guardrails",
        "EnterprisePoliciesEnabled": True,
        "ExtensionSettings": {GECKO_ID: {"installation_mode": "force_installed",
                                         "install_url": firefox_xpi_url(update_url)}},
        "3rdparty": {"Extensions": {GECKO_ID: settings(user_id, device_id)}},
    }
    profile = {
        "PayloadType": "Configuration", "PayloadVersion": 1,
        "PayloadIdentifier": "ai.votal.guardrails.extension.firefox",
        "PayloadUUID": _uuid("firefox-profile"),
        "PayloadDisplayName": "VotalAI Guardrails for Firefox",
        "PayloadDescription": "Installs VotalAI Guardrails in Firefox and sets your "
                              "organisation's Shield settings. Prompts to AI tools are checked "
                              "against your company's AI data policy.",
        "PayloadOrganization": "Votal AI",
        "PayloadScope": "System",
        "PayloadRemovalDisallowed": True,
        "PayloadContent": [payload],
    }
    return plistlib.dumps(profile, sort_keys=False)


def powershell(ext_id: str, update_url: str) -> str:
    s = settings()
    return f'''# VotalAI Guardrails: force-install in Chrome and Edge, and set its settings.
# Intune: Devices > Scripts and remediations > Platform scripts, run as system,
# 64-bit. Group Policy: a computer startup script.
# Set $TenantKey to your Shield tenant key before uploading.
param(
  [string]$TenantKey = "{s["tenantKey"]}",
  [string]$Mode = "{s["mode"]}",
  # Who is using the laptop. Scripts run as SYSTEM, so the signed-in user is
  # not known here; leave it empty and the extension reports the device, or
  # set it per user from your own inventory.
  [string]$UserId = "",
  [string]$DeviceId = $env:COMPUTERNAME,
  [string]$ShieldUrl = "{s["shieldUrl"]}"
)
$ErrorActionPreference = "Stop"
if ($TenantKey -eq "{TENANT_KEY}") {{ throw "Set `$TenantKey to your Shield tenant key first." }}
$Id = "{ext_id}"
$Force = "{ext_id};{update_url}"
foreach ($Browser in @("Google\\Chrome", "Microsoft\\Edge")) {{
  # Force-install, keeping any other forced extensions.
  $Key = "HKLM:\\SOFTWARE\\Policies\\$Browser\\ExtensionInstallForcelist"
  # Create only if missing: New-Item -Force on an existing key wipes its values.
  if (-not (Test-Path $Key)) {{ New-Item -Path $Key -Force | Out-Null }}
  $Current = (Get-ItemProperty -Path $Key).PSObject.Properties | Where-Object {{ $_.Name -match '^\\d+$' }}
  $Mine = $Current | Where-Object {{ $_.Value -like "$Id;*" }}
  if ($Mine) {{
    Set-ItemProperty -Path $Key -Name $Mine[0].Name -Value $Force
  }} else {{
    $N = 1
    while ($Current.Name -contains "$N") {{ $N++ }}
    New-ItemProperty -Path $Key -Name "$N" -Value $Force -PropertyType String -Force | Out-Null
  }}
  # The extension's settings (managed storage).
  $Cfg = "HKLM:\\SOFTWARE\\Policies\\$Browser\\3rdparty\\extensions\\$Id\\policy"
  if (-not (Test-Path $Cfg)) {{ New-Item -Path $Cfg -Force | Out-Null }}
  $Values = @{{ shieldUrl = $ShieldUrl; tenantKey = $TenantKey; mode = $Mode; deviceId = $DeviceId }}
  if ($UserId) {{ $Values.userId = $UserId }}
  foreach ($Name in $Values.Keys) {{
    New-ItemProperty -Path $Cfg -Name $Name -Value $Values[$Name] -PropertyType String -Force | Out-Null
  }}
  # Locked so users cannot change them in the extension's Settings page.
  New-ItemProperty -Path $Cfg -Name failOpen -Value {int(s["failOpen"])} -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $Cfg -Name timeoutMs -Value {s["timeoutMs"]} -PropertyType DWord -Force | Out-Null
}}
Write-Output "VotalAI Guardrails set for Chrome and Edge"
'''


def reg(ext_id: str, update_url: str) -> str:
    s = settings(device_id=DEVICE_ID)
    lines = ["Windows Registry Editor Version 5.00", "",
             "; VotalAI Guardrails for Chrome and Edge. Replace the REPLACE_WITH_ values,",
             "; then import or deploy with Group Policy Preferences. Value \"1\" in",
             "; ExtensionInstallForcelist must not clash with another forced extension.", ""]
    for browser in ("Google\\Chrome", "Microsoft\\Edge"):
        base = f"HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\{browser}"
        lines += [f"[{base}\\ExtensionInstallForcelist]", f'"1"="{ext_id};{update_url}"', "",
                  f"[{base}\\3rdparty\\extensions\\{ext_id}\\policy]"]
        lines += [_reg_value(k, v) for k, v in s.items()] + [""]
    return "\r\n".join(lines)


def _reg_value(name: str, value) -> str:
    """A .reg line: booleans and integers are REG_DWORD, as Chrome reads them."""
    if isinstance(value, bool) or isinstance(value, int):
        return f'"{name}"=dword:{int(value):08x}'
    return f'"{name}"="{value}"'


def linux(ext_id: str, update_url: str) -> str:
    return json.dumps({
        "ExtensionInstallForcelist": [f"{ext_id};{update_url}"],
        "3rdparty": {"extensions": {ext_id: settings()}},
    }, indent=2) + "\n"


def google_admin(ext_id: str, update_url: str) -> str:
    """The "Policy for extensions" box takes each value wrapped in {"Value": ...}."""
    return json.dumps({k: {"Value": v} for k, v in settings().items()}, indent=2) + "\n"


#: The extension-only Windows installer (docs/specs/extension-windows-msi.md),
#: published next to the package by its release.
MSI_NAME = "votalai-guardrails-setup.msi"


def readme(ext_id: str, update_url: str, version: str) -> str:
    root = update_url.rsplit("/", 1)[0]
    base = root + "/mdm"
    return f"""VotalAI Guardrails {version}: install the browser extension
========================================================

Extension id:  {ext_id}
Update URL:    {update_url}
Force-install: {ext_id};{update_url}
Package:       {root}/votalai-guardrails-{version}.crx
Windows MSI:   {root}/{MSI_NAME}
MDM files:     {base}/

Chrome and Edge fetch the extension themselves from the update URL and keep
it updated. Deploy once: a new extension version needs no new upload.
You need one thing from Votal: your tenant key (use one made for this, not an
admin key: a local administrator can read it).

WINDOWS (Intune, Kaseya or any RMM, Group Policy)
-------------------------------------------------
Use the MSI. Nothing to edit: settings go on the command line.

  msiexec /i {MSI_NAME} /qn TENANTKEY=<your key> MODE=enforce

  Optional: MODE=monitor (warn only), USERID=<who>, DEVICEID=<laptop>
  (default: the computer name), SHIELDURL=<your Shield, if not Votal's>,
  FAILOPEN=1 (send unscreened when Shield cannot be reached; default 0
  blocks), TIMEOUTMS=<ms> (default 45000).

  Intune:  Apps > Windows > Add > Line-of-business app, upload the MSI,
           Command-line arguments: TENANTKEY=<your key> MODE=enforce
           Assign to a device group.
  Kaseya:  Agent Procedure, run as System: download the MSI from the URL
           above, then the msiexec line. Exit code 0 is success.
  Remove:  msiexec /x {MSI_NAME} /qn (removes only what it added).

  Check:   detect.ps1, exit 0 when Chrome and Edge both have it (and
           Firefox, when the installer set it up).
           Intune: a remediation's detection script. Kaseya: a monitor.

  Without the MSI: install-votalai-guardrails.ps1 (Intune platform script or
  GPO startup script, set $TenantKey first) or votalai-guardrails.reg.

MAC (Intune, Jamf Pro, Kandji)
------------------------------
Use a configuration profile; macOS lets browsers take this policy only from
an MDM profile, so there is no .pkg. Pick the file for your MDM: it already
fills in the user and the serial number. Replace one thing,
REPLACE_WITH_TENANT_KEY, then upload:

  sed -i '' 's/REPLACE_WITH_TENANT_KEY/<your key>/' votalai-guardrails-intune.mobileconfig

  Intune:  votalai-guardrails-intune.mobileconfig
           Devices > macOS > Configuration > Create > Templates > Custom.
  Jamf:    votalai-guardrails-jamf.mobileconfig ($EMAIL, $SERIALNUMBER;
           check them on your Jamf Pro's "Payload Variables" page)
           Computers > Configuration Profiles > Upload.
  Kandji:  votalai-guardrails-kandji.mobileconfig
           Library > Add new > Custom Profile.
  Other:   votalai-guardrails.mobileconfig, and also replace
           REPLACE_WITH_USER_ID (or delete that line) and REPLACE_WITH_DEVICE_ID.

  Check:   detect-macos.sh, exit 0 when Chrome and Edge both have it.
           Jamf: an extension attribute. Kandji: an audit script.

  Firefox (153 or later): upload the matching Firefox profile as well, the
  same way, after the same one edit:
           votalai-guardrails-firefox-intune.mobileconfig
           votalai-guardrails-firefox-jamf.mobileconfig
           votalai-guardrails-firefox-kandji.mobileconfig
           votalai-guardrails-firefox.mobileconfig (other MDMs)
  It installs Votal's signed add-on from
  {root}/firefox/votalai-guardrails.xpi. If you already set
  Firefox's ExtensionSettings in a profile of your own, add the Votal entry
  to it instead of uploading this one (two profiles setting the same key
  give an unpredictable result). Check: detect-macos.sh firefox.
  Kaseya on Macs cannot push a profile silently: use your MDM for this one
  file, or the user must approve it in System Settings and can remove it.

LINUX
-----
  votalai-guardrails-linux.json   copy to /etc/opt/chrome/policies/managed/

GOOGLE ADMIN CONSOLE (Chrome Browser Cloud Management)
------------------------------------------------------
  Apps & extensions > add by ID {ext_id} with custom URL {update_url},
  Installation policy "Force install", then paste
  google-admin-policy.json into "Policy for extensions".

CHECK ON ONE LAPTOP FIRST
-------------------------
  chrome://policy        shows ExtensionInstallForcelist and the settings
  chrome://extensions    VotalAI Guardrails {version}, installed by your organisation
  Send a prompt your policy blocks on chatgpt.com: the red banner appears.
  Off-store force-install works only on managed machines (MDM, domain-joined,
  or Chrome Browser Cloud Management).

LOCK IT DOWN
------------
  Every file here sets failOpen and timeoutMs as well as the key and mode:
  a value set by policy cannot be changed in the extension's Settings page.
  A force-installed extension has no Remove or Turn off. Extensions do not
  run in Guest windows, and the user may be able to keep it out of
  InPrivate/Incognito, so also set these browser policies (same names in
  Chrome and Edge): BrowserGuestModeEnabled = 0 and
  IncognitoModeAvailability = 1 (Edge: InPrivateModeAvailability = 1).
  Block or manage other browsers, and users must not be local
  administrators (an administrator can delete the policy).

Files: {base}/
Guide: https://github.com/sundi133/llm-shield/blob/main/docs/enterprise-install.md
"""


def _mac_for(mdm: str, build=None):
    build = build or mobileconfig
    return lambda ext_id, update_url: build(ext_id, update_url, **MAC_MDM_VARIABLES[mdm])


def _copy(rel: str):
    """A script kept in the repo, shipped as it is."""
    return lambda ext_id, update_url: (ROOT / "examples" / "browser-extension" / "policy" / rel).read_text()


FILES = {
    "votalai-guardrails.mobileconfig": mobileconfig,
    **{f"votalai-guardrails-{m}.mobileconfig": _mac_for(m) for m in MAC_MDM_VARIABLES},
    "votalai-guardrails-firefox.mobileconfig": firefox_mobileconfig,
    **{f"votalai-guardrails-firefox-{m}.mobileconfig": _mac_for(m, firefox_mobileconfig)
       for m in MAC_MDM_VARIABLES},
    "detect-macos.sh": _copy("macos/detect-macos.sh"),
    "detect.ps1": _copy("windows/installer/detect.ps1"),
    "install-votalai-guardrails.ps1": powershell,
    "votalai-guardrails.reg": reg,
    "votalai-guardrails-linux.json": linux,
    "google-admin-policy.json": google_admin,
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--id", required=True, help="the extension id")
    ap.add_argument("--update-url", required=True, help="https URL of update.xml")
    ap.add_argument("--out", type=Path, default=ROOT / "dist" / "extension" / "mdm")
    args = ap.parse_args(argv)
    if not re.match(r"^[a-p]{32}$", args.id):
        raise SystemExit("--id: 32 letters a-p (a Chrome extension id)")
    if not args.update_url.startswith("https://"):
        raise SystemExit("--update-url must be https")
    version = json.loads((ROOT / "examples" / "browser-extension" / "manifest.json")
                         .read_text())["version"]
    args.out.mkdir(parents=True, exist_ok=True)
    for name, build in FILES.items():
        data = build(args.id, args.update_url)
        (args.out / name).write_bytes(data if isinstance(data, bytes) else data.encode())
    (args.out / "README.txt").write_text(readme(args.id, args.update_url, version))
    for name in sorted(list(FILES) + ["README.txt"]):
        print(args.out / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
