# Sets who and which device the VotalAI Guardrails extension reports, through
# browser policy (the extension reads userId and deviceId from policy only).
# Chrome, Edge and Firefox. Run in an elevated PowerShell (Run as administrator).
#
#   powershell -ExecutionPolicy Bypass -File set-extension-policy.ps1 -ExtensionId <id>
#   ... -Browser Firefox                (Firefox only: its add-on id is fixed)
#   ... -UserId asha.rao -DeviceId LT-042
#   ... -Remove                         (takes the values away again)
#
# ExtensionId (Chrome and Edge only): chrome://extensions (edge://extensions),
# Developer mode on, the "ID" line under VotalAI Guardrails. An unpacked
# extension's ID depends on the folder it was loaded from, so read it on each
# laptop; a force-installed CRX has the ID printed by scripts/pack_extension.py.
# Only the user and device names are written here, never the tenant key.
param(
    [ValidatePattern('^([a-p]{32})?$')][string]$ExtensionId = "",
    [string]$UserId = "",
    [string]$DeviceId = $env:COMPUTERNAME,
    [ValidateSet("Chrome", "Edge", "Firefox", "All")][string]$Browser = "All",
    [switch]$Remove
)
$ErrorActionPreference = "Stop"

# The Firefox add-on id (scripts/pack_extension.py GECKO_ID). Fixed for every
# install, so Firefox needs no -ExtensionId.
$FirefoxId = "{6080efd5-81dd-480f-af95-2d1b30ea020b}"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this in an elevated PowerShell (Run as administrator)." }

if (-not $Remove -and -not $UserId) {
    # The person signed in at the screen, not the administrator account that
    # may be running this window.
    $UserId = (Get-CimInstance Win32_ComputerSystem).UserName
    if (-not $UserId) { throw "No one is signed in at the screen: pass -UserId." }
}

# Each browser keeps extension policy under its own key.
$keys = @()
if ($Browser -in "Chrome", "Edge", "All") {
    if ($ExtensionId) {
        if ($Browser -in "Chrome", "All") { $keys += "HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\$ExtensionId\policy" }
        if ($Browser -in "Edge", "All") { $keys += "HKLM:\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\$ExtensionId\policy" }
    } elseif ($Browser -ne "All") {
        throw "Chrome and Edge need -ExtensionId (chrome://extensions, Developer mode, the ID line)."
    } else {
        Write-Host "No -ExtensionId: skipping Chrome and Edge."
    }
}
if ($Browser -in "Firefox", "All") { $keys += "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\3rdparty\Extensions\$FirefoxId" }

foreach ($key in $keys) {
    if ($Remove) {
        # Chrome and Edge: ...\<id>\policy, so remove the <id> key. Firefox: ...\<id>.
        $target = if ($key.EndsWith("\policy")) { Split-Path $key -Parent } else { $key }
        if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
        Write-Host "Removed $target"
        continue
    }
    # Only if missing: New-Item -Force on an existing key wipes its values
    # (the tenant key and mode an MDM wrote there).
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    New-ItemProperty -LiteralPath $key -Name userId -Value $UserId -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $key -Name deviceId -Value $DeviceId -PropertyType String -Force | Out-Null
    Write-Host "Set $key  userId=$UserId  deviceId=$DeviceId"
}

Write-Host ""
Write-Host "Then reload policy: chrome://policy or edge://policy (Reload policies);"
Write-Host "Firefox reads it at start, so restart Firefox (about:policies shows it)."
Write-Host "The next prompt shows the user in the Votal portal's Telemetry, Agent column."
