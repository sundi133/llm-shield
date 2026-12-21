<#
.SYNOPSIS
  Export Microsoft Purview sensitivity labels, DLP rules and sensitive
  information types into one file for Shield's Purview import.

.DESCRIPTION
  Read-only. Calls only Get-* cmdlets in Security & Compliance PowerShell:
  Get-Label, Get-DlpCompliancePolicy, Get-DlpComplianceRule and
  Get-DlpSensitiveInformationTypeRulePackage. Nothing in Purview changes.

  The file holds label names and GUIDs, DLP rule conditions and the regexes and
  keyword lists of your sensitive information types. It holds no document
  content and no Exact Data Match values. Treat it as internal: it describes
  what your DLP looks for.

  Then in the Shield portal: Data Policies > Microsoft Purview > Upload.

.PARAMETER OutFile
  Where to write the export. Default: .\shield-purview-export.json

.PARAMETER UserPrincipalName
  The account to sign in with (a Compliance Administrator or a role that can
  read labels and DLP policies). Omit to be asked.

.EXAMPLE
  Install-Module ExchangeOnlineManagement -Scope CurrentUser
  .\Export-ShieldPurview.ps1 -UserPrincipalName admin@contoso.com
#>
[CmdletBinding()]
param(
  [string]$OutFile = ".\shield-purview-export.json",
  [string]$UserPrincipalName
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command Connect-IPPSSession -ErrorAction SilentlyContinue)) {
  Write-Error "Install the ExchangeOnlineManagement module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser"
}

if (-not (Get-Command Get-Label -ErrorAction SilentlyContinue)) {
  if ($UserPrincipalName) { Connect-IPPSSession -UserPrincipalName $UserPrincipalName }
  else { Connect-IPPSSession }
}

function Select-Plain($items, [string[]]$props) {
  # Only the listed properties, so the file stays small and holds nothing else.
  @($items | ForEach-Object {
      $o = [ordered]@{}
      foreach ($p in $props) {
        if ($_.PSObject.Properties[$p]) { $o[$p] = $_.$p }
      }
      [pscustomobject]$o
    })
}

Write-Host "Reading sensitivity labels..."
$labels = Select-Plain (Get-Label) @(
  "ImmutableId", "Guid", "Name", "DisplayName", "ParentId", "Disabled",
  "EncryptionEnabled", "ContentType", "Priority")

Write-Host "Reading DLP policies and rules..."
$policies = Select-Plain (Get-DlpCompliancePolicy) @("Name", "Guid", "Mode", "Enabled", "Workload")
$rules = Select-Plain (Get-DlpComplianceRule) @(
  "Name", "ImmutableId", "Guid", "ParentPolicyName", "Disabled", "Mode", "Priority",
  "ContentContainsSensitiveInformation", "ExceptIfContentContainsSensitiveInformation",
  "AdvancedRule", "BlockAccess", "BlockAccessScope", "NotifyUser",
  "NotifyPolicyTipCustomText", "GenerateIncidentReport")

Write-Host "Reading sensitive information type rule packages..."
$packs = @(Get-DlpSensitiveInformationTypeRulePackage | ForEach-Object {
    $bytes = $_.SerializedClassificationRuleCollection
    if ($bytes) { [System.Text.Encoding]::Unicode.GetString($bytes) }
  })

$tenantId = $null
try { $tenantId = (Get-ConnectionInformation | Select-Object -First 1).TenantID } catch { }

$export = [ordered]@{
  schema          = "shield-purview-export/1"
  exported_at     = (Get-Date).ToUniversalTime().ToString("o")
  entra_tenant_id = $tenantId
  labels          = $labels
  dlp_policies    = $policies
  dlp_rules       = $rules
  sit_rulepacks   = $packs
}

$export | ConvertTo-Json -Depth 12 -Compress | Set-Content -Path $OutFile -Encoding UTF8
Write-Host ("Wrote {0}: {1} labels, {2} DLP rules, {3} rule packages." -f $OutFile, $labels.Count, $rules.Count, $packs.Count)
Write-Host "Upload it in the Shield portal: Data Policies > Microsoft Purview."
