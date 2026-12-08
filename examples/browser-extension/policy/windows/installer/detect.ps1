# Is VotalAI Guardrails still forced in Chrome and Edge on this laptop?
# Exit 0 and "installed" when both browsers have the force-install entry and a
# tenant key; exit 1 and what is missing otherwise.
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
if ($missing.Count) {
    Write-Output ("VotalAI Guardrails missing: " + ($missing -join "; "))
    exit 1
}
Write-Output "VotalAI Guardrails installed (Chrome, Edge)"
exit 0
