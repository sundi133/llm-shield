# Votal Shield fail-closed hook for Claude Code, Codex and GitHub Copilot
# (PreToolUse, PostToolUse, UserPromptSubmit), Windows. -Target claude-code
# (default), codex or copilot; -Event names the event when the input does not
# (Copilot's camelCase hooks). Copilot's config is copilot-hook.conf beside
# hook.conf, and its answers are its own top-level fields, passed on; a
# denial also exits 2 (docs/specs/copilot-agent-hooks.md). After a call
# Shield's answer is passed through, and a failure follows
# ON_UNREACHABLE_RESULT (allow, the default, or withhold). For a submitted
# prompt (UserPromptSubmit) a refusal or note is passed through, and a failure
# follows ON_UNREACHABLE_PROMPT (allow, the default, or block);
# docs/specs/agent-hooks-prompt-check.md.
# docs/specs/agent-hooks-tool-policies.md section 4.3.
# Spec: docs/specs/agent-hook-adapter.md, section 4.3. The twin of
# claude_code_hook.sh: same config, same answers, same rule that EVERY
# failure exits 2 (Claude Code lets a call through on any other exit code).
#
#   allow  ({})  -> exit 0, no output
#   deny         -> exit 2, reason on stderr
#   ask          -> exit 0, an "ask" decision on stdout
#   anything else, or any error -> exit 2
#
# Deploy with "|| exit 2" after the command, so a missing script denies too:
#   "command": "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"C:\\Program Files\\Votal\\claude_code_hook.ps1\" || exit 2"
#
# Config, in order (docs/specs/hooks-plugin-production.md section 5):
#   1. C:\ProgramData\Votal\hook.conf, the managed file, when it exists; it
#      wins over -Config. It must be owned by Administrators, SYSTEM or
#      TrustedInstaller and writable by no one else, or every call is refused.
#   2. Otherwise -Config <path>.  3. Otherwise %USERPROFILE%\.votal\hook.conf.
#   MANAGED when the file read passes that check; then SHIELD_URL may not be
#   a localhost address. KEY=value lines:
#   SHIELD_URL, SHIELD_API_KEY, SHIELD_AGENT (default claude-code),
#   SHIELD_TIMEOUT (seconds, 1 to 30, default 4), ON_UNREACHABLE (deny, the
#   default, or allow: what a FAILURE means; Shield's own denials always deny),
#   SHIELD_LOCAL_SECRET_FILE (set by the Votal device agent: ask the agent on
#   127.0.0.1 with its local secret instead of Shield with a tenant key).
#   Never read from the environment. Windows PowerShell 5.1 or later.

param([string]$Config = "",
      [ValidateSet("claude-code", "codex", "copilot")][string]$Target = "claude-code",
      # -Event on the command line. Not named $Event: that is $script:Event
      # below (PowerShell variables ignore scope prefixes at script level),
      # which would make every call look like it named an event.
      [Alias("Event")]
      [ValidateSet("", "PreToolUse", "PostToolUse", "UserPromptSubmit", "preToolUse",
                   "postToolUse", "userPromptSubmitted")][string]$HookEvent = "")

$ErrorActionPreference = "Stop"

$HookVersion = '1.2.0'   # the plugin's version (plugin.json); tests pin them together
# From the known-folder API, not $env:ProgramData: the environment is the user's.
$ConfName = if ($Target -eq "copilot") { "copilot-hook.conf" } else { "hook.conf" }
$ManagedConf = Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "Votal\hook.conf"
# Copilot's own file beside it: its key and agent never mix with Claude Code's.
if ($Target -eq "copilot") { $ManagedConf = Join-Path (Split-Path -Parent $ManagedConf) $ConfName }
# Administrators, SYSTEM, TrustedInstaller.
$ManagedOwners = @("S-1-5-32-544", "S-1-5-18",
                   "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")

# Owned by a managed owner, and no one else may write, delete or re-permission
# it. $script:ManagedWhy says what disqualified it, for the refusal message.
$script:ManagedWhy = ""
function Test-Managed([string]$Path) {
    try {
        $sid = [System.Security.Principal.SecurityIdentifier]
        # .NET, not Get-Acl: Windows PowerShell 5.1 started from PowerShell 7
        # inherits its PSModulePath and cannot load the cmdlet's module.
        $fi = New-Object System.IO.FileInfo $Path
        try { $acl = $fi.GetAccessControl() }
        catch { $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl($fi) }
        $owner = $acl.GetOwner($sid).Value
        if ($ManagedOwners -notcontains $owner) { $script:ManagedWhy = "owner $owner"; return $false }
        $write = [System.Security.AccessControl.FileSystemRights]"WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, ChangePermissions, TakeOwnership"
        foreach ($r in $acl.GetAccessRules($true, $true, $sid)) {
            if ($r.AccessControlType -ne "Allow") { continue }
            if ($ManagedOwners -contains $r.IdentityReference.Value) { continue }
            # OWNER RIGHTS grants the owner, already checked above; CREATOR
            # OWNER only seeds new children and never applies to this file.
            if (@("S-1-3-4", "S-1-3-0") -contains $r.IdentityReference.Value) { continue }
            if (([int]$r.FileSystemRights -band [int]$write) -ne 0) {
                $script:ManagedWhy = "$($r.IdentityReference.Value) can write it"
                return $false
            }
        }
        return $true
    } catch { $script:ManagedWhy = "its permissions could not be read ($($_.Exception.Message))"; return $false }
}

function Deny([string]$Why) {
    [Console]::Error.WriteLine("Blocked by Votal Shield: $Why")
    if ($Target -eq "copilot") {
        $o = @{ permissionDecision = "deny"; permissionDecisionReason = "Blocked by Votal Shield: $Why" }
        [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4))
    }
    exit 2
}

# A failure (no answer, bad answer, bad setup): denied unless the config says
# ON_UNREACHABLE=allow. Shield's own denials go through Deny, never here.
$script:OnUnreachable = "deny"
$script:OnUnreachableResult = "allow"
$script:OnUnreachablePrompt = "allow"
$script:Event = "PreToolUse"
function Fail([string]$Why) {
    if ($script:Event -eq "UserPromptSubmit") {
        if ($script:OnUnreachablePrompt -eq "block") {
            $o = @{ decision = "block"; reason = "Votal Shield could not check this request" }
            [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4))
        }
        exit 0
    }
    if ($script:Event -eq "PostToolUse") {
        if ($script:OnUnreachableResult -eq "withhold") {
            $note = "[Shield withheld this result: Shield could not check it]"
            if ($Target -ne "claude-code") { $o = @{ decision = "block"; reason = $note } }
            else { $o = @{ hookSpecificOutput = @{ hookEventName = "PostToolUse"; updatedToolOutput = $note } } }
            [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4))
        }
        exit 0
    }
    if ($script:OnUnreachable -eq "allow") {
        [Console]::Error.WriteLine("Votal Shield: $($Why -replace ', so this action is not allowed$', ''); allowed, because this fleet lets actions through when Shield cannot answer")
        exit 0
    }
    Deny $Why
}

trap { Fail "the hook failed ($($_.Exception.Message)), so this action is not allowed" }

# Read the event first, so a broken setup after a call is a PostToolUse failure.
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
$body = [Console]::In.ReadToEnd()
if ($HookEvent) {
    if ($HookEvent -in @("PostToolUse", "postToolUse")) { $script:Event = "PostToolUse" }
    elseif ($HookEvent -in @("UserPromptSubmit", "userPromptSubmitted")) { $script:Event = "UserPromptSubmit" }
} elseif ($body -match '"hook_event_name"\s*:\s*"PostToolUse"') { $script:Event = "PostToolUse" }
elseif ($body -match '"hook_event_name"\s*:\s*"UserPromptSubmit"') { $script:Event = "UserPromptSubmit" }
elseif ($Target -eq "copilot" -and -not ($body -match '"hook_event_name"\s*:')) {
    # Copilot's camelCase input names no event: its shape does.
    if ($body -match '"toolResult"\s*:') { $script:Event = "PostToolUse" }
    elseif (-not ($body -match '"toolName"\s*:') -and $body -match '"prompt"\s*:') { $script:Event = "UserPromptSubmit" }
}

$script:Mode = "user"
if (Test-Path -LiteralPath $ManagedConf) {
    $Config = $ManagedConf
    if (-not (Test-Managed $Config)) {
        Fail "$Config must be owned by Administrators and writable by no one else ($script:ManagedWhy), so this action is not allowed"
    }
    $script:Mode = "managed"
} else {
    if (-not $Config) { $Config = Join-Path $env:USERPROFILE ".votal\$ConfName" }
    if ((Test-Path -LiteralPath $Config -PathType Leaf) -and (Test-Managed $Config)) { $script:Mode = "managed" }
}
if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
    Fail "hook config $Config is missing or unreadable, so this action is not allowed"
}

$defaultAgent = if ($Target -eq "copilot") { "copilot" } else { "claude-code" }
$settings = @{ SHIELD_URL = ""; SHIELD_API_KEY = ""; SHIELD_AGENT = $defaultAgent; SHIELD_TIMEOUT = "4";
              SHIELD_LOCAL_SECRET_FILE = ""; ON_UNREACHABLE = "deny"; ON_UNREACHABLE_RESULT = "allow";
              ON_UNREACHABLE_PROMPT = "allow" }
foreach ($line in Get-Content -LiteralPath $Config) {
    $l = $line.Trim()
    if ($l -eq "" -or $l.StartsWith("#") -or -not $l.Contains("=")) { continue }
    $k, $v = $l.Split("=", 2)
    $k = $k.Trim(); $v = $v.Trim()
    if ($v.Length -ge 2 -and (($v[0] -eq '"' -and $v[-1] -eq '"') -or ($v[0] -eq "'" -and $v[-1] -eq "'"))) {
        $v = $v.Substring(1, $v.Length - 2)
    }
    if ($settings.ContainsKey($k)) { $settings[$k] = $v }
}

if ($settings.ON_UNREACHABLE -eq "allow") { $script:OnUnreachable = "allow" }
if ($settings.ON_UNREACHABLE_RESULT -eq "withhold") { $script:OnUnreachableResult = "withhold" }
if ($settings.ON_UNREACHABLE_PROMPT -eq "block") { $script:OnUnreachablePrompt = "block" }
$url = $settings.SHIELD_URL
$local = [bool]$settings.SHIELD_LOCAL_SECRET_FILE
if (-not $url) { Fail "SHIELD_URL is not set in $Config, so this action is not allowed" }
if ($local) {
    # The Votal device agent on this laptop: loopback only, its local secret.
    if (-not ($url -match '^http://(127\.0\.0\.1|localhost):\d+/?$')) {
        Fail "SHIELD_URL must be the local agent (http://127.0.0.1:<port>) when SHIELD_LOCAL_SECRET_FILE is set"
    }
    $secret = ""
    try { $secret = (Get-Content -LiteralPath $settings.SHIELD_LOCAL_SECRET_FILE -Raw).Trim() } catch { }
    if (-not $secret) { Fail "the Votal agent's local secret could not be read, so this action is not allowed" }
} else {
    if (-not $settings.SHIELD_API_KEY) { Fail "SHIELD_API_KEY is not set in $Config, so this action is not allowed" }
    if ($url -match '^http://(127\.0\.0\.1|localhost)([:/]|$)') {
        # A local stand-in answering {} would allow everything: testing only.
        if ($script:Mode -ne "user") { Fail "SHIELD_URL must be https in a managed install, so this action is not allowed" }
    } elseif (-not ($url -match '^https://')) {
        Fail "SHIELD_URL must be https (or a localhost address for testing)"
    }
}
$timeout = 4
[int]::TryParse($settings.SHIELD_TIMEOUT, [ref]$timeout) | Out-Null
if ($timeout -lt 1 -or $timeout -gt 30) { $timeout = 4 }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($local) {
    $headers = @{ "X-Votal-Local-Secret" = $secret; "X-Shield-User" = $env:USERNAME }
    # One loopback route per coding agent: /v1/local/claude-code/hook, /v1/local/codex/hook,
    # /v1/local/copilot/hook.
    $endpoint = $url.TrimEnd("/") + "/v1/local/$Target/hook"
} else {
    $headers = @{
        "X-API-Key"     = $settings.SHIELD_API_KEY
        "X-Agent-Key"   = $settings.SHIELD_AGENT
        "X-Shield-User" = $env:USERNAME
        "X-Device-Id"   = $env:COMPUTERNAME
    }
    $endpoint = $url.TrimEnd("/") + "/v1/shield/hooks/$Target"
}
# Copilot's camelCase input does not name its event, so the URL does (the
# device agent's loopback route passes it on).
if ($Target -eq "copilot") { $endpoint += "?event=$($script:Event)" }
$headers["X-Votal-Hook-Version"] = $HookVersion
$headers["X-Votal-Hook-Mode"] = $script:Mode
$headers["X-Votal-Hook-OS"] = "windows"
try {
    $resp = Invoke-WebRequest -Uri $endpoint -Method Post `
        -Headers $headers -ContentType "application/json" `
        -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec $timeout -UseBasicParsing
} catch {
    $code = $null
    if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    if ($code) { Fail "Shield answered HTTP $code, so this action is not allowed" }
    Fail "Shield could not be reached at $url, so this action is not allowed"
}
if ([int]$resp.StatusCode -ne 200) { Fail "Shield answered HTTP $($resp.StatusCode), so this action is not allowed" }

try { $answer = $resp.Content | ConvertFrom-Json } catch { Fail "Shield's answer was not understood, so this action is not allowed" }
if ($null -eq $answer) { Fail "Shield's answer was not understood, so this action is not allowed" }
$names = @($answer.PSObject.Properties | ForEach-Object { $_.Name })
if ($names.Count -eq 0) { exit 0 }                                  # {} = allow

if ($script:Event -eq "PostToolUse") {
    # Already in this agent's format (redacted result or withheld note): pass it on.
    $hso = $answer.hookSpecificOutput
    if (($hso -and $null -ne $hso.updatedToolOutput) -or [string]$answer.decision -eq "block" -or
        $null -ne $answer.modifiedResult) {
        [Console]::Out.WriteLine($resp.Content)
        exit 0
    }
    Fail "Shield's answer was not understood"
}

if ($script:Event -eq "UserPromptSubmit") {
    # A refusal or a note for the agent, already in its format: pass it on.
    $hso = $answer.hookSpecificOutput
    if ([string]$answer.decision -eq "block" -or ($hso -and $null -ne $hso.additionalContext) -or
        ($Target -eq "copilot" -and $null -ne $answer.additionalContext)) {
        [Console]::Out.WriteLine($resp.Content)
        exit 0
    }
    Fail "Shield's answer was not understood"
}

$out = $answer.hookSpecificOutput
if ($Target -eq "copilot") { $out = $answer }        # Copilot's answers are top-level
$decision = if ($out) { [string]$out.permissionDecision } else { "" }
$reason = if ($out) { [string]$out.permissionDecisionReason } else { "" }
$reason = ($reason -replace '[\x00-\x1f]', ' ')
if ($reason.Length -gt 500) { $reason = $reason.Substring(0, 500) }

if ($decision -eq "deny") {
    $why = $reason -replace '^Blocked by Votal Shield: ', ''
    if (-not $why) { $why = "denied by policy" }
    Deny $why
}
if ($decision -eq "ask" -and $Target -ne "copilot") {
    if (-not $reason) { $reason = "Votal Shield: this action needs your confirmation" }
    $ask = @{ hookSpecificOutput = @{ hookEventName = "PreToolUse"; permissionDecision = "ask";
                                      permissionDecisionReason = $reason } }
    [Console]::Out.WriteLine(($ask | ConvertTo-Json -Compress -Depth 4))
    exit 0
}
Fail "Shield's answer was not understood, so this action is not allowed"
