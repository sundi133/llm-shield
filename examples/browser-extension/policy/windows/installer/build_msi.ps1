# Build the extension-only Windows installer (docs/specs/extension-windows-msi.md).
# Needs WiX v5: dotnet tool install --global wix --version 5.0.2
#
#   ./build_msi.ps1                  (version from ./VERSION)
#   ./build_msi.ps1 -Version 1.0.1   (override)
#   Optional: $env:SIGN_CERT_THUMBPRINT   (release: signs the msi, as the agent's)
#
# The installer version is its own, not the extension's: a new extension
# version reaches laptops through update.xml and needs no new MSI.
param(
  [string]$Version = "",
  [string]$Out = ""
)
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Version) { $Version = (Get-Content "$Here\VERSION" -Raw).Trim() }
if (-not $Out) { $Out = "$Here\dist" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Msi = Join-Path $Out "votalai-guardrails-setup-$Version.msi"

Push-Location $Here
wix build votalai-guardrails.wxs -arch x64 -d Version=$Version -o $Msi
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { throw "wix build failed ($code)" }

if ($env:SIGN_CERT_THUMBPRINT) {
  $tool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
  if (-not $tool) {
    $tool = (Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe |
      Where-Object { $_.FullName -like "*x64*" } | Sort-Object FullName | Select-Object -Last 1).FullName
  }
  & $tool sign /sha1 $env:SIGN_CERT_THUMBPRINT /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $Msi
  if ($LASTEXITCODE -ne 0) { throw "signing $Msi failed" }
}
Write-Host $Msi
