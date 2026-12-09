# Is VotalAI Guardrails still forced in Chrome, Edge and Firefox on this
# laptop? Exit 0 and "installed" when every browser the MSI wrote has the
# force-install entry and a tenant key; exit 1 and what is missing otherwise.
# Firefox is checked only when the MSI wrote it (MSI 1.2.0): a Firefox the MSI
# skipped (FIREFOX=0, a policies.json) is reported, not counted as missing.
#
#   Intune:  Devices > Scripts and remediations > a remediation, this as the
#            detection script (run as system, 64-bit PowerShell).
#   Kaseya:  a monitor or an Agent Procedure step that alerts on exit code 1.
#
# It checks the browser policy itself, not only that the MSI is installed, so
# a key deleted by hand or by another tool shows up. Never prints the key.
$ExtId = "gcbcablddjeicimnfipalnckffoiihnb"
$missing = @()
$browsers = [ordered]@{ Chrome = "Google\Chrome"; Edge = "Microsoft\Edge" }
foreach ($b in $browsers.GetEnumerator()) {
    $list = "HKLM:\SOFTWARE\Policies\$($b.Value)\ExtensionInstallForcelist"
    $forced = $false
    if (Test-Path $list) {
        $item = Get-Item $list
        foreach ($n in $item.GetValueNames()) {
            if ([string]$item.GetValue($n) -like "$ExtId;*") { $forced = $true }
        }
    }
    if (-not $forced) { $missing += "$($b.Key): not forced" }
    $cfg = "HKLM:\SOFTWARE\Policies\$($b.Value)\3rdparty\extensions\$ExtId\policy"
    $key = if (Test-Path $cfg) { (Get-Item $cfg).GetValue("tenantKey") } else { $null }
    if (-not $key) { $missing += "$($b.Key): no tenant key" }
}

$GeckoId = "{6080efd5-81dd-480f-af95-2d1b30ea020b}"
$ff = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
$state = "HKLM:\SOFTWARE\Votal\GuardrailsExtension"
$ffState = if (Test-Path $state) { [string](Get-Item $state).GetValue("Firefox") } else { "" }
$covered = "Chrome, Edge"
$notes = @()
if ($ffState -eq "written") {
    $forced = $false
    if (Test-Path -LiteralPath $ff) {
        $raw = (Get-Item -LiteralPath $ff).GetValue("ExtensionSettings")
        if ($raw -is [array]) { $raw = $raw -join "`n" }
        try {
            $entry = ([string]$raw | ConvertFrom-Json).PSObject.Properties[$GeckoId]
            if ($entry -and $entry.Value.installation_mode -eq "force_installed") { $forced = $true }
        } catch { }
    }
    if (-not $forced) { $missing += "Firefox: not forced" }
    $cfg = "$ff\3rdparty\Extensions\$GeckoId"
    $key = if (Test-Path -LiteralPath $cfg) { (Get-Item -LiteralPath $cfg).GetValue("tenantKey") } else { $null }
    if (-not $key) { $missing += "Firefox: no tenant key" }
    $covered = "Chrome, Edge, Firefox"
    $installed = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ -and (Test-Path (Join-Path $_ "Mozilla Firefox\firefox.exe")) }
    if (-not $installed) { $notes += "Firefox not installed" }
} elseif ($ffState) {
    $notes += "Firefox $ffState"
}
$tail = if ($notes.Count) { " (" + ($notes -join "; ") + ")" } else { "" }
if ($missing.Count) {
    Write-Output ("VotalAI Guardrails missing: " + ($missing -join "; ") + $tail)
    exit 1
}
Write-Output "VotalAI Guardrails installed ($covered)$tail"
exit 0
