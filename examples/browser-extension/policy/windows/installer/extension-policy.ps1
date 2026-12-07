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
# failOpen and timeoutMs are always written (default: fail closed, 45 s).
# Policy wins over the extension's Settings page, so a user cannot turn on
# fail open or shorten the timeout to let prompts through unscreened. FAILOPEN=1
# is the escape hatch for an organisation that wants fail open.
#
# Firefox (MSI 1.2.0, docs/specs/extension-msi-firefox.md): the same settings
# under HKLM\SOFTWARE\Policies\Mozilla\Firefox\3rdparty, and our entry merged
# into its ExtensionSettings JSON (other add-ons' entries kept). Skipped, and
# recorded, when a Firefox install folder has distribution\policies.json
# (registry policy would make Firefox ignore it), when ExtensionSettings is
# not one JSON value we can merge, or with FIREFOX=0. FIREFOX=force writes it
# despite a policies.json. Uninstall removes our entry only while it is still
# the one we wrote.
#
# -Root lets the CI test run it against HKCU instead of HKLM; -FirefoxDirs
# replaces the Firefox install folders looked at for policies.json.
param(
    [ValidateSet("Install", "Uninstall")][string]$Action = "Install",
    [string]$TenantKey = "=",
    [string]$Mode = "=",
    [string]$ShieldUrl = "=",
    [string]$DeviceId = "=",
    [string]$UserId = "=",
    [string]$UpdateUrl = "=",
    [string]$FailOpen = "=",
    [string]$TimeoutMs = "=",
    [string]$Firefox = "=",
    [string]$FirefoxUrl = "=",
    [string]$Root = "HKLM:\SOFTWARE",
    [string]$FirefoxDirs = ""
)
$ErrorActionPreference = "Stop"

$ExtId = "gcbcablddjeicimnfipalnckffoiihnb"
$DefaultUpdateUrl = "https://storage.googleapis.com/votal-public/extension/update.xml"
$DefaultShieldUrl = "https://api.guardrails.votal.ai"
$Browsers = [ordered]@{ Chrome = "Policies\Google\Chrome"; Edge = "Policies\Microsoft\Edge" }
$State = "$Root\Votal\GuardrailsExtension"
# The Firefox add-on id (scripts/pack_extension.py GECKO_ID) and the stable
# name of the newest signed .xpi (docs/specs/extension-msi-firefox.md).
$GeckoId = "{6080efd5-81dd-480f-af95-2d1b30ea020b}"
$DefaultFirefoxUrl = "https://storage.googleapis.com/votal-public/extension/firefox/votalai-guardrails.xpi"
$FirefoxPolicy = "$Root\Policies\Mozilla\Firefox"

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

# managed_schema.json's boolean and integer settings: Chrome and Edge read them
# from REG_DWORD values.
function Set-DWord([string]$Key, [string]$Name, [int]$Value) {
    New-ItemProperty -Path $Key -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

$DefaultTimeoutMs = 45000

# ── Firefox ───────────────────────────────────────────────────────────────

function Firefox-Settings-Key { "$FirefoxPolicy\3rdparty\Extensions\$GeckoId" }

function Firefox-Install-Dirs {
    if ($FirefoxDirs) { return @($FirefoxDirs -split ";" | Where-Object { $_ }) }
    $dirs = @()
    foreach ($p in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($p) { $dirs += (Join-Path $p "Mozilla Firefox") }
    }
    return $dirs
}

# The ExtensionSettings policy as an object we can merge into, or why not.
function Read-ExtensionSettings {
    if (Test-Path -LiteralPath "$FirefoxPolicy\ExtensionSettings") {
        return @{ ok = $false; why = "ExtensionSettings set as subkeys" }
    }
    $raw = $null
    $kind = "String"
    if (Test-Path -LiteralPath $FirefoxPolicy) {
        $item = Get-Item -LiteralPath $FirefoxPolicy
        $raw = $item.GetValue("ExtensionSettings")
        if ($null -ne $raw) { $kind = [string]$item.GetValueKind("ExtensionSettings") }
    }
    if ($raw -is [array]) { $raw = $raw -join "`n" }
    if ($null -eq $raw -or -not ([string]$raw).Trim()) {
        return @{ ok = $true; obj = (New-Object PSObject); kind = "String" }
    }
    try { $obj = [string]$raw | ConvertFrom-Json } catch { return @{ ok = $false; why = "ExtensionSettings is not valid JSON" } }
    if ($obj -isnot [System.Management.Automation.PSCustomObject]) {
        return @{ ok = $false; why = "ExtensionSettings is not a JSON object" }
    }
    return @{ ok = $true; obj = $obj; kind = $kind }
}

function Write-ExtensionSettings($Obj, [string]$Kind) {
    if (-not @($Obj.PSObject.Properties).Count) {
        Remove-ItemProperty -LiteralPath $FirefoxPolicy -Name "ExtensionSettings" -ErrorAction SilentlyContinue
        return
    }
    # Windows PowerShell 5.1 otherwise writes some arrays (another add-on's
    # allowed_types, say) as {"value": [...], "Count": n}.
    Remove-TypeData System.Array -ErrorAction SilentlyContinue
    $json = $Obj | ConvertTo-Json -Depth 20 -Compress
    if ($Kind -eq "MultiString") {
        New-ItemProperty -LiteralPath $FirefoxPolicy -Name "ExtensionSettings" -Value @($json) -PropertyType MultiString -Force | Out-Null
    } else {
        New-ItemProperty -LiteralPath $FirefoxPolicy -Name "ExtensionSettings" -Value $json -PropertyType String -Force | Out-Null
    }
}

# Takes away only what we wrote: our ExtensionSettings entry while it is still
# the one we wrote, and our 3rdparty subkey.
function Remove-Firefox {
    if ((Get-Value $State "Firefox") -ne "written") { return }
    $url = Get-Value $State "FirefoxUrl"
    $es = Read-ExtensionSettings
    if ($es.ok) {
        $p = $es.obj.PSObject.Properties[$GeckoId]
        if ($p -and $p.Value.installation_mode -eq "force_installed" -and $p.Value.install_url -eq $url) {
            $es.obj.PSObject.Properties.Remove($GeckoId)
            Write-ExtensionSettings $es.obj $es.kind
        }
    }
    $cfg = Firefox-Settings-Key
    if (Test-Path -LiteralPath $cfg) { Remove-Item -LiteralPath $cfg -Recurse -Force }
    foreach ($k in @("$FirefoxPolicy\3rdparty\Extensions", "$FirefoxPolicy\3rdparty")) {
        if ((Test-Path -LiteralPath $k) -and -not (Get-ChildItem -LiteralPath $k) -and -not (Get-Item -LiteralPath $k).ValueCount) {
            Remove-Item -LiteralPath $k -Force
        }
    }
    Set-String $State "Firefox" "removed"
}

# Returns "" when written, else why not, for the install message.
function Install-Firefox([string]$Choice, [string]$Url, [hashtable]$Values, [int]$Fail, [int]$Timeout) {
    Set-String $State "FirefoxChoice" $Choice
    if ($Choice -eq "0") {
        Remove-Firefox
        Set-String $State "Firefox" "off"
        return "Firefox not set (FIREFOX=0)"
    }
    if ($Choice -ne "force") {
        $found = @(Firefox-Install-Dirs | Where-Object { Test-Path -LiteralPath (Join-Path $_ "distribution\policies.json") })
        if ($found.Count) {
            # An entry an earlier run wrote would now override that file.
            Remove-Firefox
            Set-String $State "Firefox" "skipped:policies.json"
            return "Firefox skipped: $($found[0])\distribution\policies.json manages Firefox (add our entries there, or FIREFOX=force)"
        }
    }
    $es = Read-ExtensionSettings
    if (-not $es.ok) {
        Remove-Firefox
        Set-String $State "Firefox" "skipped:$($es.why)"
        return "Firefox skipped: $($es.why)"
    }
    Ensure-Key $FirefoxPolicy
    $entry = [pscustomobject]@{ installation_mode = "force_installed"; install_url = $Url }
    $prop = $es.obj.PSObject.Properties[$GeckoId]
    if ($prop) { $prop.Value = $entry } else { $es.obj | Add-Member -NotePropertyName $GeckoId -NotePropertyValue $entry }
    Write-ExtensionSettings $es.obj $es.kind

    $cfg = Firefox-Settings-Key
    Ensure-Key $cfg
    foreach ($n in @("shieldUrl", "tenantKey", "mode", "deviceId")) { Set-String $cfg $n $Values[$n] }
    if ($Values["userId"]) { Set-String $cfg "userId" $Values["userId"] }
    else { Remove-ItemProperty -LiteralPath $cfg -Name "userId" -ErrorAction SilentlyContinue }
    # Firefox passes a REG_DWORD on as a number (it has no schema to make it a
    # boolean), and the extension opens only on a real true: written so the
    # Settings page locks them, Firefox stays fail closed even with FAILOPEN=1.
    Set-DWord $cfg "failOpen" $Fail
    Set-DWord $cfg "timeoutMs" $Timeout
    Set-String $State "FirefoxUrl" $Url
    Set-String $State "Firefox" "written"
    return ""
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
    $fail = Pick $FailOpen "failOpen" "0"
    if ($fail -notin @("0", "1")) { throw "FAILOPEN must be 0 (block when Shield cannot be reached) or 1." }
    $timeout = Pick $TimeoutMs "timeoutMs" "$DefaultTimeoutMs"
    if ($timeout -notmatch '^\d+$' -or [int64]$timeout -lt 1000 -or [int64]$timeout -gt 120000) {
        throw "TIMEOUTMS must be a number of milliseconds from 1000 to 120000."
    }
    $ff = Strip $Firefox
    if (-not $ff) { $ff = Get-Value $State "FirefoxChoice" }
    if (-not $ff) { $ff = "1" }
    if ($ff -notin @("0", "1", "force")) { throw "FIREFOX must be 1, 0 or force." }
    $ffUrl = Strip $FirefoxUrl
    if (-not $ffUrl) { $ffUrl = Get-Value $State "FirefoxUrl" }
    if (-not $ffUrl) { $ffUrl = $DefaultFirefoxUrl }
    if ($ffUrl -notmatch '^https://[^\s;"]+$') { throw "FIREFOXURL must be an https URL." }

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
        Set-DWord $cfg "failOpen" ([int]$fail)
        Set-DWord $cfg "timeoutMs" ([int]$timeout)
    }
    Set-String $State "UpdateUrl" $update
    $values = @{ shieldUrl = $shield; tenantKey = $key; mode = $mode; deviceId = $device; userId = $user }
    $firefoxNote = Install-Firefox $ff $ffUrl $values ([int]$fail) ([int]$timeout)
    $set = if ($firefoxNote) { "Chrome and Edge" } else { "Chrome, Edge and Firefox" }
    # Never the tenant key.
    $msg = "VotalAI Guardrails set for $set (mode $mode, device $device, failOpen $fail, timeoutMs $timeout)"
    if ($firefoxNote) { $msg += ". $firefoxNote" }
    Write-Output $msg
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
    Remove-Firefox
    if (Test-Path $State) { Remove-Item -Path $State -Recurse -Force }
    Write-Output "VotalAI Guardrails removed from Chrome, Edge and Firefox"
}

if ($Action -eq "Install") { Install } else { Uninstall }
