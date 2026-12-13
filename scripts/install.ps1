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

# 1. Binaries go next to IIS's own modules: 64-bit pools load System32\inetsrv, and WOW64 redirects
#    32-bit pools to SysWOW64\inetsrv. One module entry then serves both, with no spaces in its path.
#    Both are checked here, before anything changes: present, a PE DLL, built for the right CPU.
function Assert-PeDll([string]$Path, [int]$Machine) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing $Path. Run build.cmd first." }
    $b = [IO.File]::ReadAllBytes($Path)
    $pe = if ($b.Length -ge 64 -and $b[0] -eq 0x4D -and $b[1] -eq 0x5A) { [BitConverter]::ToInt32($b, 0x3C) } else { -1 }
    if ($pe -lt 0 -or $pe + 24 -gt $b.Length -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { throw "$Path is not a PE file." }
    $m = [BitConverter]::ToUInt16($b, $pe + 4)
    if ($m -ne $Machine) { throw ('{0} is built for machine 0x{1:X4}, expected 0x{2:X4}.' -f $Path, $m, $Machine) }
    if (-not ([BitConverter]::ToUInt16($b, $pe + 22) -band 0x2000)) { throw "$Path is not a DLL." }
}
$Targets = @(@{ arch = 'x64'; dir = 'System32'; machine = 0x8664 }, @{ arch = 'x86'; dir = 'SysWOW64'; machine = 0x14C })
foreach ($t in $Targets) {
    $t.src = Join-Path $SourceDir "$($t.arch)\crowdsec-iis-bouncer.dll"
    $t.dst = Join-Path $env:windir "$($t.dir)\inetsrv\crowdsec-iis-bouncer.dll"
    Assert-PeDll $t.src $t.machine
}

# 2. Config (kept if it already exists). Readable only by SYSTEM, Administrators and IIS_IUSRS.
#    ProgramData lets any local user create folders and files (CREATOR OWNER gets full control), so a
#    user could pre-create the folder, the file or a link to steal the API key or plant a config.
$trusted = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'  # Administrators, SYSTEM, TrustedInstaller
# Links: a reparse point (junction, symlink) or a file with more than one hard link (it would carry our
# ACL and key to another name). Checked again after locking the folder and right before writing.
function Assert-NoLink([string[]]$Paths) {
    foreach ($p in $Paths) {
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if (-not $i) { continue }
        if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$p is a reparse point (link or junction); remove it and rerun." }
        if (-not $i.PSIsContainer) {
            $links = @(fsutil hardlink list $p | Where-Object { $_ })
            if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw "$p has $($links.Count) hard links (or fsutil failed); delete it and rerun." }
        }
    }
}
# A pre-existing folder owned by someone else may have been created by a user who still holds an open
# handle with WRITE_DAC or DELETE on it; our ACL would not shut them out.
function Assert-TrustedOwner([string]$Path, [string]$What) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $trusted) { throw "untrusted pre-existing $What $Path (owner $owner); delete it and rerun." }
}
Assert-NoLink (Split-Path $ConfigDir), $ConfigDir, $ConfigPath
Assert-TrustedOwner (Split-Path $ConfigDir) 'folder'
Assert-TrustedOwner $ConfigDir 'folder'
# Owner Administrators and a protected ACL holding only SYSTEM:F, Administrators:F, IIS_IUSRS:RX;
# every other entry, explicit or inherited, is dropped.
function Set-LockedAcl([string]$Path, [switch]$Directory) {
    if ($Directory) { $acl = New-Object Security.AccessControl.DirectorySecurity; $inherit = 'ContainerInherit, ObjectInherit' }
    else { $acl = New-Object Security.AccessControl.FileSecurity; $inherit = 'None' }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($r in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-568', 'ReadAndExecute'))) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            [Security.Principal.SecurityIdentifier]$r[0], $r[1], $inherit, 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
New-Item -ItemType Directory -Force $ConfigDir | Out-Null
# Again: a user may have created the folder since the first check. Ours is owned by Administrators.
Assert-TrustedOwner $ConfigDir 'folder'
# Links are checked right before each Set-LockedAcl: Set-Acl follows a link swapped in after an earlier check.
Assert-NoLink $ConfigDir
Set-LockedAcl $ConfigDir -Directory
Assert-NoLink $ConfigDir, $ConfigPath
$logOnly = if ($Enforce) { 'false' } else { 'true' }
$text = $null
if (Test-Path -LiteralPath $ConfigPath) {
    Assert-TrustedOwner $ConfigPath 'config'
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
# true: only log what would be blocked (event log "CrowdSec IIS Bouncer")
log_only: $logOnly
# the first max_body_bytes of each request body are inspected
max_body_bytes: 65536
"@
    New-Item -ItemType File -Force $ConfigPath | Out-Null
    Assert-TrustedOwner $ConfigPath 'config'
}
# Always (re)apply owner and ACL before the key is written, also on a pre-existing file.
Assert-NoLink $ConfigDir, $ConfigPath
Set-LockedAcl $ConfigPath
Assert-NoLink $ConfigDir, $ConfigPath
# The module reads 'key: value' lines, key trimmed and case-insensitive; a missing log_only means true.
function ConvertTo-LogOnlyFalse([string]$Text) {
    $re = '(?im)^[ \t]*log_only[ \t]*:[^\r\n]*'
    $n = [regex]::Matches($Text, $re).Count
    if ($n -gt 1) { throw "$ConfigPath has $n log_only lines; keep one and rerun." }
    if ($n -eq 1) { return [regex]::Replace($Text, $re, 'log_only: false') }
    return $Text.TrimEnd() + "`r`nlog_only: false`r`n"
}
$prevConfig = $null  # restored if the IIS step below fails
if ($text) {
    [IO.File]::WriteAllText($ConfigPath, $text)
} elseif ($Enforce) {
    $prevConfig = [IO.File]::ReadAllText($ConfigPath)
    [IO.File]::WriteAllText($ConfigPath, (ConvertTo-LogOnlyFalse $prevConfig))
}
if ($text -or $Enforce) {
    $lines = @([IO.File]::ReadAllLines($ConfigPath) | Where-Object { $_ -match '^[ \t]*log_only[ \t]*:' })
    if ($lines.Count -ne 1 -or $lines[0] -notmatch "^[ \t]*log_only[ \t]*:[ \t]*$logOnly[ \t]*$") {
        if ($prevConfig) { [IO.File]::WriteAllText($ConfigPath, $prevConfig) }
        throw "$ConfigPath does not hold exactly one 'log_only: $logOnly' line after writing it."
    }
    Write-Host "Set log_only: $logOnly in $ConfigPath"
}

# 3. Event Log source in its own log, so a flood of attacker-triggered events cannot wrap the shared
#    Application log; with the .NET message DLL so events read as plain text. A source can live in one
#    log only: drop the Application one from earlier installs.
$evRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog'
Remove-Item -Recurse -Force "$evRoot\Application\crowdsec-iis-bouncer" -ErrorAction SilentlyContinue
$logKey = "$evRoot\CrowdSec IIS Bouncer"
New-Item -Force "$logKey\crowdsec-iis-bouncer" | Out-Null
New-ItemProperty -Force $logKey -Name MaxSize -PropertyType DWord -Value 20971520 | Out-Null  # 20 MB
# Events hold client URIs: only admins and Event Log Readers may read the log (the default lets
# interactive and batch users read it). Rights: 0x1 read, 0x2 write, 0x4 clear.
$sd = 'O:BAG:SYD:' +
    '(A;;0xf0007;;;SY)' +         # SYSTEM: full
    '(A;;0x7;;;BA)' +             # Administrators: read, write, clear
    '(A;;0x1;;;S-1-5-32-573)' +   # Event Log Readers: read
    '(A;;0x2;;;S-1-5-32-568)' +   # IIS_IUSRS: write (the app pools log through the module)
    '(A;;0x2;;;SU)'               # SERVICE: write
New-ItemProperty -Force $logKey -Name CustomSD -PropertyType String -Value $sd | Out-Null
New-ItemProperty -Force "$logKey\crowdsec-iis-bouncer" -Name EventMessageFile -PropertyType ExpandString `
    -Value '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll' | Out-Null

# 4. IIS module, registered for all sites and locked so a site's web.config cannot <remove> it.
function Invoke-AppCmd {
    $out = & $AppCmd @args 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "appcmd $($args -join ' ') failed ($LASTEXITCODE): $out" }
}
function Remove-AppCmdEntry($section, $n) {  # idempotent: a missing entry is not an error
    try { & $AppCmd set config /section:$section "/-[name='$n']" /commit:apphost 2>&1 | Out-Null }
    catch { Write-Verbose "no $section entry '$n' to remove" }  # 5.1 + Stop throws on appcmd's stderr
}
# DLLs and registration change together: back up the installed DLLs and applicationHost.config first,
# put them back if any step fails, and start IIS again either way.
# Backups stay in admin-only places (inetsrv\backup, inetsrv), never in TEMP: when run as SYSTEM, TEMP is
# C:\Windows\Temp, where any user can pre-create a folder and plant a DLL for the rollback to copy in.
$Backup = "crowdsec-iis-bouncer-$([guid]::NewGuid())"
Invoke-AppCmd add backup $Backup
foreach ($t in $Targets) {
    $t.bak = "$($t.dst).bak"
    Remove-Item -LiteralPath $t.bak -Force -ErrorAction SilentlyContinue  # stale copy from an earlier failed run
    if (Test-Path -LiteralPath $t.dst) { Copy-Item -LiteralPath $t.dst $t.bak -Force }
}
$iisStopped = $false
$installed = $false
try {
    # A loaded module DLL cannot be overwritten: stop IIS while copying.
    if ($Targets | Where-Object { Test-Path -LiteralPath $_.dst }) {
        iisreset /stop | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "iisreset /stop failed ($LASTEXITCODE)" }
        $iisStopped = $true
    }
    foreach ($t in $Targets) { if (Test-Path -LiteralPath (Split-Path $t.dst)) { Copy-Item -LiteralPath $t.src $t.dst -Force } }

    foreach ($n in $Name, "${Name}32") {  # ${Name}32: entry from earlier prototype installs
        Remove-AppCmdEntry system.webServer/modules $n
        Remove-AppCmdEntry system.webServer/globalModules $n
    }
    Invoke-AppCmd set config /section:system.webServer/globalModules "/+[name='$Name',image='%windir%\System32\inetsrv\crowdsec-iis-bouncer.dll']" /commit:apphost
    Invoke-AppCmd set config /section:system.webServer/modules "/+[name='$Name']" /commit:apphost
    # appcmd cannot set lockItem; Microsoft.Web.Administration can. Uninstall still removes it at apphost.
    Add-Type -Path (Join-Path $env:windir 'system32\inetsrv\Microsoft.Web.Administration.dll')
    $sm = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $mods = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/modules').GetCollection()
        $entry = $mods | Where-Object { $_['name'] -eq $Name } | Select-Object -First 1
        if (-not $entry) { throw "module entry $Name not found after adding it" }
        $entry.SetMetadata('lockItem', $true)
        $sm.CommitChanges()
    } finally { $sm.Dispose() }
    # Read the registration back the way IIS sees it.
    $listed = & $AppCmd list module | Out-String
    $globals = & $AppCmd list config /section:system.webServer/globalModules | Out-String
    if ($listed -notmatch "`"$Name`"" -or $globals -notmatch "name=`"$Name`" image=`"[^`"]*crowdsec-iis-bouncer\.dll`"") {
        throw "module $Name is not listed by appcmd after registering it"
    }
    $installed = $true
    Write-Host "Registered IIS module $Name (locked)"
} catch {
    Write-Warning "Install failed, restoring the previous DLLs and IIS config: $_"
    $failed = @()
    try { Invoke-AppCmd restore backup $Backup }
    catch { $failed += "IIS config (appcmd restore backup $Backup)"; Write-Warning "Could not restore the IIS config. $_" }
    foreach ($t in $Targets) {
        try {
            if (Test-Path -LiteralPath $t.bak) { Copy-Item -LiteralPath $t.bak $t.dst -Force }
            elseif (Test-Path -LiteralPath $t.dst) { Remove-Item -LiteralPath $t.dst -Force }
        } catch { $failed += "$($t.dst) (copy back $($t.bak), or delete it if there is no .bak)"; Write-Warning "Could not restore $($t.dst). $_" }
    }
    if ($prevConfig) {
        try { [IO.File]::WriteAllText($ConfigPath, $prevConfig) }
        catch { $failed += "$ConfigPath (log_only was set to false)"; Write-Warning "Could not restore $ConfigPath. $_" }
    }
} finally {
    if ($iisStopped) { iisreset /start | Out-Null; Write-Host 'IIS started again' }
}
if (-not $installed) {
    if ($failed) { Write-Warning "ROLLBACK INCOMPLETE: restore these manually:`n  $($failed -join "`n  ")" }
    else { Write-Warning "Install did not complete and was rolled back (see warnings above; IIS config backup '$Backup' kept)." }
    exit 1
}
try { Invoke-AppCmd delete backup $Backup } catch { Write-Warning "Could not delete IIS config backup '$Backup'. $_" }
foreach ($t in $Targets) { Remove-Item -LiteralPath $t.bak -Force -ErrorAction SilentlyContinue }

# 5. Daily hub update so new virtual-patching rules arrive without manual work.
New-Item -ItemType Directory -Force $InstallDir | Out-Null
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
