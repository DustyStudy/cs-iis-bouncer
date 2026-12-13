#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the CrowdSec AppSec bouncer module into IIS (run elevated).
.DESCRIPTION
  Copies the x64/x86 DLLs, writes the config (log_only: true unless -Enforce), registers the
  Event Log source, adds the native module to IIS for every site, and creates a daily task
  that updates the CrowdSec hub (Windows has no hub auto-update).
.PARAMETER ApiKeyFile
  File holding a bouncer API key. If omitted, one is created with 'cscli bouncers add'.
.PARAMETER Enforce
  Block requests (log_only: false). Default is log only.
#>
param(
    [string]$ApiKeyFile,
    [string]$AppsecUrl = 'http://127.0.0.1:7422/',
    [switch]$Enforce,
    [string]$SourceDir = (Join-Path $PSScriptRoot '..\out')
)
$ErrorActionPreference = 'Stop'

$Name       = 'CrowdSecAppSecBouncer'
$InstallDir = Join-Path $env:ProgramFiles 'CrowdSec IIS Bouncer'
$ConfigDir  = Join-Path $env:ProgramData 'CrowdSec\bouncers'
$ConfigPath = Join-Path $ConfigDir 'crowdsec-iis-bouncer.yaml'
$AppCmd     = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
$Cscli      = Join-Path $env:ProgramFiles 'CrowdSec\cscli.exe'
$TaskName   = 'CrowdSec hub upgrade'

if (-not (Test-Path $AppCmd)) { throw "IIS is not installed ($AppCmd not found)." }
if (-not (Test-Path $Cscli))  { throw "CrowdSec is not installed ($Cscli not found)." }

# A loaded module DLL cannot be overwritten: stop IIS while copying, start it again even on failure.
$Dlls = 'System32', 'SysWOW64' | ForEach-Object { Join-Path $env:windir "$_\inetsrv\crowdsec-iis-bouncer.dll" }
$iisStopped = $false
if ($Dlls | Where-Object { Test-Path $_ }) {
    iisreset /stop | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "iisreset /stop failed ($LASTEXITCODE)" }
    $iisStopped = $true
}
try {
# 1. Binaries, next to IIS's own modules: 64-bit pools load System32\inetsrv, and WOW64 redirects
#    32-bit pools to SysWOW64\inetsrv. One module entry then serves both, with no spaces in its path.
New-Item -ItemType Directory -Force $InstallDir | Out-Null
foreach ($t in @(@{ arch = 'x64'; dir = 'System32' }, @{ arch = 'x86'; dir = 'SysWOW64' })) {
    $src = Join-Path $SourceDir "$($t.arch)\crowdsec-iis-bouncer.dll"
    if (-not (Test-Path $src)) { throw "Missing $src. Run build.cmd first." }
    $dst = Join-Path $env:windir "$($t.dir)\inetsrv"
    if (Test-Path $dst) { Copy-Item $src $dst -Force }
}

# 2. Config (kept if it already exists). Readable only by SYSTEM, Administrators and IIS_IUSRS.
New-Item -ItemType Directory -Force $ConfigDir | Out-Null
$logOnly = if ($Enforce) { 'false' } else { 'true' }
$text = $null
if (Test-Path $ConfigPath) {
    Write-Host "Keeping existing config $ConfigPath"
} else {
    if ($ApiKeyFile) {
        $key = (Get-Content -Raw $ApiKeyFile).Trim()
    } else {
        $key = (& $Cscli bouncers add crowdsec-iis-bouncer -o raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $key) { throw "cscli bouncers add failed. Pass -ApiKeyFile instead." }
    }
    $text = @"
# CrowdSec IIS AppSec bouncer. Recycle the app pools (or iisreset) after editing.
appsec_url: $AppsecUrl
api_key: $key
appsec_timeout_ms: 200
# passthrough | ban : what to do when AppSec is down, times out or rejects the key
appsec_failure_action: passthrough
# true: only log what would be blocked (Event Log, source crowdsec-iis-bouncer)
log_only: $logOnly
# the first max_body_bytes of each request body are inspected
max_body_bytes: 65536
"@
    New-Item -ItemType File -Force $ConfigPath | Out-Null
}
# Always (re)apply owner and ACL, also on a pre-existing file someone else may have created.
& icacls $ConfigPath /setowner '*S-1-5-32-544' | Out-Null
& icacls $ConfigPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-568:R' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $ConfigPath" }
if ($text) {
    [IO.File]::WriteAllText($ConfigPath, $text)
    Write-Host "Wrote $ConfigPath (log_only: $logOnly)"
} elseif ($Enforce) {
    $c = [IO.File]::ReadAllText($ConfigPath) -replace '(?m)^\s*log_only\s*:.*$', 'log_only: false'
    [IO.File]::WriteAllText($ConfigPath, $c)
    Write-Host "Set log_only: false in $ConfigPath"
}

# 3. Event Log source, with the .NET message DLL so events read as plain text.
$evKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\crowdsec-iis-bouncer'
New-Item -Force $evKey | Out-Null
New-ItemProperty -Force $evKey -Name EventMessageFile -PropertyType ExpandString `
    -Value '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll' | Out-Null

# 4. IIS module, registered for all sites.
# shortcut: not locked, so a site's web.config can <remove> it; lock it (lockItem metadata) in v0.2.
function Invoke-AppCmd {
    $out = & $AppCmd @args 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "appcmd $($args -join ' ') failed ($LASTEXITCODE): $out" }
}
function Remove-AppCmdEntry($section, $n) {  # idempotent: a missing entry is not an error
    try { & $AppCmd set config /section:$section "/-[name='$n']" /commit:apphost 2>&1 | Out-Null }
    catch { Write-Verbose "no $section entry '$n' to remove" }  # 5.1 + Stop throws on appcmd's stderr
}
foreach ($n in $Name, "${Name}32") {  # ${Name}32: entry from earlier prototype installs
    Remove-AppCmdEntry system.webServer/modules $n
    Remove-AppCmdEntry system.webServer/globalModules $n
}
Invoke-AppCmd set config /section:system.webServer/globalModules "/+[name='$Name',image='%windir%\System32\inetsrv\crowdsec-iis-bouncer.dll']" /commit:apphost
Invoke-AppCmd set config /section:system.webServer/modules "/+[name='$Name']" /commit:apphost
Write-Host "Registered IIS module $Name"

# 5. Daily hub update so new virtual-patching rules arrive without manual work.
$hubScript = Join-Path $InstallDir 'hub-upgrade.ps1'
@"
# Restart CrowdSec only when the upgrade changed something: a restart briefly leaves sites uninspected.
& '$Cscli' hub update
`$before = & '$Cscli' hub list -o raw | Out-String
& '$Cscli' hub upgrade
`$after = & '$Cscli' hub list -o raw | Out-String
if (`$before -ne `$after) { Restart-Service crowdsec }
"@ | Set-Content -Encoding UTF8 $hubScript
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$hubScript`""
$trigger = New-ScheduledTaskTrigger -Daily -At 3am
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Write-Host "Scheduled task '$TaskName' runs daily at 03:00"

# 6. Is AppSec listening?
$u = [Uri]$AppsecUrl
$tcp = New-Object Net.Sockets.TcpClient
try { $tcp.Connect($u.Host, $u.Port); Write-Host "AppSec reachable at $AppsecUrl" }
catch { Write-Warning "Nothing listens on $AppsecUrl. Set up the CrowdSec AppSec component (see README); until then requests pass." }
finally { $tcp.Dispose() }

Write-Host "Done. IIS recycles app pools on config change; new worker processes load the module."
} finally {
    if ($iisStopped) { iisreset /start | Out-Null; Write-Host 'IIS started again' }
}
