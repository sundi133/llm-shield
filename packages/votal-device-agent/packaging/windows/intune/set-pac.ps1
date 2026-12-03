# Intune platform script (run as SYSTEM): send only AI services' traffic to the
# Votal device agent, machine-wide. Everything else keeps its current route.
$ErrorActionPreference = "Stop"
$Policy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
# Only if missing: New-Item -Force on an existing key wipes its values.
if (-not (Test-Path $Policy)) { New-Item -Path $Policy -Force | Out-Null }
# One proxy configuration for the machine, not per user.
Set-ItemProperty -Path $Policy -Name "ProxySettingsPerUser" -Type DWord -Value 0
$Machine = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $Machine -Name "AutoConfigURL" -Value "http://127.0.0.1:47823/proxy.pac"
Write-Output "PAC set to http://127.0.0.1:47823/proxy.pac"
$PacUrl = "http://127.0.0.1:47823/proxy.pac"
# Turn on "Use setup script" in the machine's connection record too: WinINET,
# WinHTTP and Chromium read the flag there, so AutoConfigURL alone routes
# nothing. The manual proxy, bypass list and auto-detect settings are kept.
$Conn = "$Machine\Connections"
if (-not (Test-Path $Conn)) { New-Item -Path $Conn | Out-Null }
$Latin1 = [Text.Encoding]::GetEncoding(28591)
function Read-VotalField([byte[]]$B, [ref]$At) {
  $N = [BitConverter]::ToInt32($B, $At.Value); $At.Value += 4
  if ($N -lt 0 -or $N -gt 4096 -or $At.Value + $N -gt $B.Length) { throw "length out of range" }
  $S = $Latin1.GetString($B, $At.Value, $N); $At.Value += $N; return $S
}
try {
  $Old = (Get-ItemProperty -Path $Conn -Name "DefaultConnectionSettings" -ErrorAction SilentlyContinue).DefaultConnectionSettings
  if ($Old) {
    if ($Old.Length -lt 24) { throw "record too short" }
    $Ver = [BitConverter]::ToInt32($Old, 0)
    if ($Ver -ne 0x3C -and $Ver -ne 0x46) { throw "unknown record version $Ver" }
    $Counter = [BitConverter]::ToInt32($Old, 4) + 1
    $Flags = [BitConverter]::ToInt32($Old, 8)
    $At = 12
    $ProxyServer = Read-VotalField $Old ([ref]$At)
    $Bypass = Read-VotalField $Old ([ref]$At)
    $null = Read-VotalField $Old ([ref]$At)
    if ($At -lt $Old.Length) { [byte[]]$Tail = $Old[$At..($Old.Length - 1)] } else { [byte[]]$Tail = @() }
  } else {
    $Ver = 0x46; $Counter = 1; $Flags = 1; $ProxyServer = ""; $Bypass = ""; [byte[]]$Tail = New-Object byte[] 32
  }
  $Out = New-Object 'System.Collections.Generic.List[byte]'
  foreach ($V in @($Ver, $Counter, ($Flags -bor 4))) { $Out.AddRange([BitConverter]::GetBytes([int]$V)) }
  foreach ($S in @($ProxyServer, $Bypass, $PacUrl)) {
    $Raw = $Latin1.GetBytes([string]$S)
    $Out.AddRange([BitConverter]::GetBytes([int]$Raw.Length)); $Out.AddRange($Raw)
  }
  if ($Tail.Length) { $Out.AddRange($Tail) }
  Set-ItemProperty -Path $Conn -Name "DefaultConnectionSettings" -Type Binary -Value ([byte[]]$Out.ToArray())
  Write-Output "Setup script turned on in the machine connection settings"
} catch {
  Write-Output "Connection settings left unchanged ($_); restart and check with 'votal-device-agent verify'"
}
