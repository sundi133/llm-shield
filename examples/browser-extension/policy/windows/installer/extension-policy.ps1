# VotalAI Guardrails extension installer: the browser policy it adds and takes
# away (docs/specs/extension-windows-msi.md). Run by the MSI as SYSTEM, from
# 64-bit PowerShell, so HKLM: is the 64-bit view Chrome and Edge read.
#
#   extension-policy.ps1 -Action Install -TenantKey "=<key>" -Mode "=enforce" ...
#   extension-policy.ps1 -Action Uninstall
#
# Every value arrives with a leading "=": Windows PowerShell 5.1 drops an empty
# quoted argument after -File, which would shift the next one into its place.
# A value left empty keeps what an earlier install wrote (an upgrade run with
# no properties), then falls back to the default.
#
# The forcelist: Chrome reads a list policy's values 1, 2, ... and stops at the
# first gap, so the entry takes the first free number. The number taken is
# recorded, and uninstall removes only that value, only while it still holds
# this extension. An identical entry written by someone else (the device
# agent's kit) is kept and not recorded, so it outlives this uninstall.
#
# -Root lets the CI test run it against HKCU instead of HKLM.
param(
    [ValidateSet("Install", "Uninstall")][string]$Action = "Install",
    [string]$TenantKey = "=",
    [string]$Mode = "=",
    [string]$ShieldUrl = "=",
    [string]$DeviceId = "=",
    [string]$UserId = "=",
    [string]$UpdateUrl = "=",
    [string]$Root = "HKLM:\SOFTWARE"
)
$ErrorActionPreference = "Stop"

$ExtId = "gcbcablddjeicimnfipalnckffoiihnb"
$DefaultUpdateUrl = "https://storage.googleapis.com/votal-public/extension/update.xml"
$DefaultShieldUrl = "https://api.guardrails.votal.ai"
$Browsers = [ordered]@{ Chrome = "Policies\Google\Chrome"; Edge = "Policies\Microsoft\Edge" }
$State = "$Root\Votal\GuardrailsExtension"

function Strip([string]$v) { if ($v.StartsWith("=")) { return $v.Substring(1) } return $v }

function Get-Value([string]$Path, [string]$Name) {
    if (-not (Test-Path $Path)) { return "" }
    $v = (Get-Item $Path).GetValue($Name)
    if ($null -eq $v) { return "" }
    return [string]$v
}

function Settings-Key([string]$Browser) { "$Root\$($Browsers[$Browser])\3rdparty\extensions\$ExtId\policy" }
function List-Key([string]$Browser) { "$Root\$($Browsers[$Browser])\ExtensionInstallForcelist" }

function Numbered([string]$Key) {
    $out = @{}
    if (Test-Path $Key) {
        $item = Get-Item $Key
        foreach ($n in $item.GetValueNames()) {
            if ($n -match '^\d+$') { $out[$n] = [string]$item.GetValue($n) }
        }
    }
    return $out
}

# Never New-Item -Force on a key that exists: the registry provider recreates
# it and every value in it is lost (other forced extensions included).
function Ensure-Key([string]$Path) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
}

function Set-String([string]$Key, [string]$Name, [string]$Value) {
    New-ItemProperty -Path $Key -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

function Install {
    $old = Settings-Key "Chrome"
    function Pick([string]$Given, [string]$Name, [string]$Default) {
        $g = Strip $Given
        if ($g) { return $g }
        $prev = Get-Value $old $Name
        if ($prev) { return $prev }
        return $Default
    }
    # Everything is checked before anything is written.
    $key = Pick $TenantKey "tenantKey" ""
    if (-not $key) { throw "TENANTKEY is required: your Shield tenant key." }
    $mode = Pick $Mode "mode" "enforce"
    if ($mode -notin @("monitor", "enforce")) { throw "MODE must be monitor or enforce." }
    $shield = Pick $ShieldUrl "shieldUrl" $DefaultShieldUrl
    if ($shield -notmatch '^https?://[^\s;"]+$') { throw "SHIELDURL must be an http(s) URL." }
    $device = Pick $DeviceId "deviceId" $env:COMPUTERNAME
    $user = Pick $UserId "userId" ""
    $update = Strip $UpdateUrl
    if (-not $update) { $update = Get-Value $State "UpdateUrl" }
    if (-not $update) { $update = $DefaultUpdateUrl }
    if ($update -notmatch '^https://[^\s;"]+$') { throw "UPDATEURL must be an https URL." }

    Ensure-Key $State
    $entry = "$ExtId;$update"
    foreach ($b in $Browsers.Keys) {
        $list = List-Key $b
        Ensure-Key $list
        $cur = Numbered $list
        $recorded = Get-Value $State "${b}ForcelistName"
        $same = @($cur.Keys | Where-Object { $cur[$_] -eq $entry })
        if ($same.Count) {
            # Already forced with this URL: ours if we recorded it, else
            # someone else's, kept and left to them.
            if (-not ($recorded -and ($same -contains $recorded))) {
                Remove-ItemProperty -Path $State -Name "${b}ForcelistName" -ErrorAction SilentlyContinue
            }
        } else {
            # This extension from another URL (an older install): take it over.
            $mine = @($cur.Keys | Where-Object { $cur[$_] -like "$ExtId;*" } | Sort-Object { [int]$_ })
            if ($mine.Count) {
                $name = $mine[0]
            } else {
                $n = 1
                while ($cur.ContainsKey("$n")) { $n++ }
                $name = "$n"
            }
            Set-String $list $name $entry
            Set-String $State "${b}ForcelistName" $name
        }

        $cfg = Settings-Key $b
        Ensure-Key $cfg
        Set-String $cfg "shieldUrl" $shield
        Set-String $cfg "tenantKey" $key
        Set-String $cfg "mode" $mode
        Set-String $cfg "deviceId" $device
        if ($user) { Set-String $cfg "userId" $user }
        else { Remove-ItemProperty -Path $cfg -Name "userId" -ErrorAction SilentlyContinue }
    }
    Set-String $State "UpdateUrl" $update
    # Never the tenant key.
    Write-Output "VotalAI Guardrails set for Chrome and Edge (mode $mode, device $device)"
}

function Uninstall {
    foreach ($b in $Browsers.Keys) {
        $name = Get-Value $State "${b}ForcelistName"
        $list = List-Key $b
        if ($name -and (Get-Value $list $name) -like "$ExtId;*") {
            Remove-ItemProperty -Path $list -Name $name
        }
        $cfg = Settings-Key $b
        if (Test-Path $cfg) { Remove-Item -Path $cfg -Recurse -Force }
        $ext = Split-Path $cfg -Parent
        if ((Test-Path $ext) -and -not (Get-ChildItem $ext) -and -not (Get-Item $ext).ValueCount) {
            Remove-Item -Path $ext -Force
        }
    }
    if (Test-Path $State) { Remove-Item -Path $State -Recurse -Force }
    Write-Output "VotalAI Guardrails removed from Chrome and Edge"
}

if ($Action -eq "Install") { Install } else { Uninstall }
