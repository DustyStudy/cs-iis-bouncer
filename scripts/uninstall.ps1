#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Removes the CrowdSec AppSec bouncer module from IIS (run elevated).
.DESCRIPTION
  Also removes the port guard of install.ps1 (it lets only crowdsec.exe listen on the AppSec port), even if the rest is already gone.
.PARAMETER RemoveConfig
  Also delete the config file (it holds the API key) and the bouncer from CrowdSec.
  Both are kept (exit 1) while the module is still registered in IIS or its registration
  cannot be checked; to revoke the key anyway, run cscli bouncers delete crowdsec-iis-bouncer.
.PARAMETER KeepCrowdsecAcl
  With -RemoveConfig: do not lock <ProgramData>\CrowdSec (see install.ps1) before cscli reads its settings there.
#>
param([switch]$RemoveConfig, [switch]$KeepCrowdsecAcl)
# First, before any command: PowerShell looks up a cmdlet whose module is not loaded yet (Split-Path, Get-Service...)
# on PATH before autoloading it, so a user-writable folder on the machine PATH would run its Split-Path.cmd as SYSTEM.
# The same for a user-writable module folder listed before Windows' own.
$env:Path = [Environment]::SystemDirectory + ';' + [IO.Path]::GetDirectoryName([Environment]::SystemDirectory) + ';' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0'
$env:PSModulePath = $PSHOME + '\Modules;' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'
$ErrorActionPreference = 'Stop'
# A 32-bit host (Intune's default) sees Program Files (x86) and a System32 redirected to SysWOW64.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw "Run this in 64-bit PowerShell (from a 32-bit host: $env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe)."
}

# Windows and ProgramData as IIS and the module find them (see install.ps1), not from this process's environment.
$WinDir = Split-Path ([Environment]::SystemDirectory)
$ProgramData = (Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').GetValue('ProgramData', '', 'DoNotExpandEnvironmentNames') -ireplace '^%SystemDrive%', $WinDir.Substring(0, 2)
if ($ProgramData -isnot [string] -or $ProgramData -notmatch '^[A-Za-z]:\\' -or $ProgramData.Contains('%')) { throw "ProgramData in HKLM ProfileList ('$ProgramData') is not a local path." }
# Program Files from HKLM too: an elevated admin's HKCU\Environment can redirect the ProgramFiles variable (and the recursive delete below).
$ProgramFiles = (Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion').GetValue('ProgramFilesDir')
if ($ProgramFiles -isnot [string] -or $ProgramFiles -notmatch '^[A-Za-z]:\\' -or $ProgramFiles.Contains('%')) { throw "ProgramFilesDir in HKLM ('$ProgramFiles') is not a local path." }

$Name      = 'CrowdSecAppSecBouncer'
$InstallDir = Join-Path $ProgramFiles 'CrowdSec IIS Bouncer'
$ConfigDir  = Join-Path $ProgramData 'CrowdSec\bouncers'
$ConfigPath = Join-Path $ConfigDir 'crowdsec-iis-bouncer.yaml'
$AppCmd     = Join-Path $WinDir 'system32\inetsrv\appcmd.exe'
$Cscli      = Join-Path $ProgramFiles 'CrowdSec\cscli.exe'
$CrowdsecRoot = Join-Path $ProgramData 'CrowdSec'
# The copy of the config that install.ps1 made for the module (64-bit view of the registry).
$CopyHive = 'LocalMachine'
$CopyKey = 'SOFTWARE\CrowdSec IIS Bouncer'
# System tools by full path: a user-writable folder on the machine PATH (or the current folder) must not supply them.
$IisReset   = Join-Path $WinDir 'System32\iisreset.exe'
$CmdExe     = Join-Path $WinDir 'System32\cmd.exe'
$Fsutil     = Join-Path $WinDir 'System32\fsutil.exe'
$Subst      = Join-Path $WinDir 'System32\subst.exe'

# IIS Shared Configuration: appcmd edits the farm's shared applicationHost.config, so removing the registration
# here would take the module off every node (same check as install.ps1).
function Test-SharedConfig([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    ([xml][IO.File]::ReadAllText($Path)).configuration.configurationRedirection.enabled -eq 'true'
}
if (Test-SharedConfig (Join-Path $WinDir 'system32\inetsrv\config\redirection.config')) {
    throw "IIS Shared Configuration is enabled; this script does not support it. Removing the $Name registration here would remove it from the shared applicationHost.config, for every farm node. To take only this node out: turn off Shared Configuration on it and run this script; do not turn it back on while the shared file lists $Name (this node's app pools would fail without the DLLs). To remove the bouncer from the whole farm: delete the $Name globalModules and modules entries from the shared applicationHost.config, then run this script on each node with Shared Configuration off."
}

$left = @()  # what could not be removed; listed at the end, with exit code 1
if (Test-Path $AppCmd) {
    $sections = 'system.webServer/modules', 'system.webServer/globalModules'
    foreach ($n in $Name, "${Name}32") {
        foreach ($s in $sections) {
            # Fails, with an error on stderr, also when the entry is already absent; the listing below decides.
            # try: 5.1 + Stop throws on that stderr in hosts such as ISE and remoting.
            try { & $AppCmd set config "/section:$s" "/-[name='$n']" /commit:apphost 2>&1 | Out-Null }
            catch { Write-Verbose "appcmd removal of $n from $s failed: $_" }
        }
    }
    foreach ($s in $sections) {
        $out = $null
        try { $out = & $AppCmd list config "/section:$s" | Out-String } catch { Write-Verbose "appcmd list $s failed: $_" }
        if ($null -eq $out -or $LASTEXITCODE -ne 0) { $left += "IIS module registration: could not list $s (appcmd exit $LASTEXITCODE)" }
        elseif ($out -match "name=`"$Name") { $left += "IIS module registration: $Name is still in $s" }
        elseif ($out -match 'crowdsec-iis-bouncer\.dll') { $left += "IIS module registration: an entry in $s loads crowdsec-iis-bouncer.dll under another name; remove it by hand (appcmd list config /section:$s)" }
    }
    if (-not $left) { Write-Host 'Removed IIS module registration' }
}
$registered = [bool]$left  # registration still present, or unknown

# The port guard of install.ps1 (src\port_guard.cpp, same keys): eight filters and their sublayer in the Windows Filtering Platform. Straight from
# Windows, not through the module DLL, which may be gone or older than the guard.
function Remove-PortGuard {
    $code = @'
using System;
using System.Runtime.InteropServices;
public static class CsbFilters {
    [DllImport(@"SYSTEM\fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr server, uint authentication, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport(@"SYSTEM\fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(@"SYSTEM\fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(@"SYSTEM\fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engine);
}
'@.Replace('SYSTEM', [Environment]::SystemDirectory)
    # 5.1 compiles with csc.exe in the TMP folder, for SYSTEM one where any user can add files: in the Windows folder only administrators can.
    $tmp = $env:TMP
    try { $env:TMP = $WinDir; Add-Type -TypeDefinition $code } finally { $env:TMP = $tmp }
    $engine = [IntPtr]::Zero
    $e = [CsbFilters]::FwpmEngineOpen0([IntPtr]::Zero, 10, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$engine)  # 10: RPC_C_AUTHN_WINNT
    if ($e) { throw ('cannot be looked for, error 0x{0:X8}; start the Base Filtering Engine service (BFE)' -f $e) }
    try {
        foreach ($n in 1..8 + 0) {  # the sublayer last: it cannot go while it holds filters
            $key = [guid]"6d0e3f4b-52c7-4b0e-9a41-7c1d2a95e70$n"
            $e = if ($n) { [CsbFilters]::FwpmFilterDeleteByKey0($engine, [ref]$key) } else { [CsbFilters]::FwpmSubLayerDeleteByKey0($engine, [ref]$key) }
            if ($e -notin 0, 0x80320003L, 0x80320007L) { throw ('error 0x{0:X8}' -f $e) }  # filter not found, sublayer not found
        }
    } finally { $null = [CsbFilters]::FwpmEngineClose0($engine) }
}

# While the module is registered its workers still log: without the log's key (and its CustomSD) their events go to
# the Application log, which local users can read. Keep the keys, and the task with them, until it is gone.
if ($registered) {
    $left += "scheduled task 'CrowdSec hub upgrade', Event Log keys, the port guard and the config copy HKLM\$CopyKey (kept: the module is still registered in IIS)"
} else {
    try { Remove-PortGuard }
    catch { $left += "port guard, which lets only the crowdsec.exe it was made for listen on the AppSec port ($_). Then run this script again" }
    # Also without -RemoveConfig: it holds the API key, and every app pool can read it.
    try {
        $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey($CopyHive, 'Registry64')
        try { $hive.DeleteSubKeyTree($CopyKey, $false) } finally { $hive.Dispose() }
    } catch { $left += "config copy HKLM\$CopyKey, with the API key ($_)" }
    # Removal errors (including 'not found') are suppressed; the checks afterwards decide.
    Unregister-ScheduledTask -TaskName 'CrowdSec hub upgrade' -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-ScheduledTask -TaskName 'CrowdSec hub upgrade' -ErrorAction SilentlyContinue) { $left += "scheduled task 'CrowdSec hub upgrade'" }
    # The bouncer's own log (its .evtx file stays in winevt\Logs) and the Application source of older installs.
    foreach ($k in 'CrowdSec IIS Bouncer', 'Application\crowdsec-iis-bouncer') {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$k"
        Remove-Item -Recurse -Force $key -ErrorAction SilentlyContinue
        if (Test-Path $key) { $left += "Event Log registry key $key" }
    }
}

# A loaded DLL cannot be deleted: stop IIS while removing files, start it again even on failure.
$dlls = @('System32', 'SysWOW64' | ForEach-Object { Join-Path $WinDir "$_\inetsrv\crowdsec-iis-bouncer.dll" })
# A globalModules entry naming a deleted DLL fails every app pool (503): keep the DLLs, and IIS running, until it is gone.
$delDlls = @(if (-not $registered) { $dlls })
if ($registered) { $left += @($dlls | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "$_ (kept: the module is still registered in IIS)" }) }
# Also what a rolled-back install keeps: .bak DLLs, IIS config backups (restoring one would re-register
# the module) and Event Log key exports.
# Only our exact names, never a link: the config folder may be one users can write to (CrowdSec or another
# bouncer made it), and Remove-Item -Recurse in 5.1 follows a junction. The exports are deleted with
# File.Delete, which neither recurses nor follows a link swapped in after this listing.
$guid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
# The folder itself, and its parent, must be real folders owned by Administrators, SYSTEM or TrustedInstaller (as
# install.ps1 checks): ProgramData lets any user create folders, so a missing CrowdSec folder could be recreated with
# bouncers as a junction (to \RPC Control, say), and every delete below would hit a file of the user's choice.
# A user who may write to an empty folder can also make it a junction later, so the anchor holds it until the last step in it.
$trusted = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'  # Administrators, SYSTEM, TrustedInstaller
function Test-TrustedFolder([string]$Path) {
    $i = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $i -or -not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    try { return (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value -in $trusted } catch { return $false }
}
# As install.ps1: only SYSTEM and Administrators can change CrowdSec's folder.
function Lock-CrowdsecFolder([string]$Root) {
    $i = Get-Item -LiteralPath $Root -Force -ErrorAction SilentlyContinue
    if (-not $i) { return }
    if (-not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$Root is a file or a link (junction); remove it and rerun." }
    $old = Get-Acl -LiteralPath $Root
    $owner = $old.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') { throw "untrusted pre-existing folder $Root (owner $owner); delete it and rerun." }
    $broad = 'S-1-5-32-545', 'S-1-1-0', 'S-1-5-11', 'S-1-5-4'  # Users, Everyone, Authenticated Users, INTERACTIVE
    $rules = @($old.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    # Add file and folder, write attributes, delete child, delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL/WRITE.
    if (-not @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -in $broad -and ([int64]$_.FileSystemRights -band 0x500D0156L) })) { return }
    $svc = Get-CimInstance Win32_Service -Filter "Name='crowdsec'"
    if ($svc -and $svc.StartName -notin 'LocalSystem', 'NT AUTHORITY\SYSTEM') {
        $a = $svc.StartName -replace '^\.\\', "$([Environment]::MachineName)\"
        throw "The CrowdSec service runs as $($svc.StartName), which could no longer write to $Root once it is locked. Lock it yourself, so that this account keeps its data and log folders (and any other it writes to), in an elevated PowerShell: " +
            "icacls '$Root\data' /grant '${a}:(OI)(CI)M'; icacls '$Root\log' /grant '${a}:(OI)(CI)M'; icacls '$Root' /inheritance:r /remove:g '*S-1-5-32-545' '*S-1-1-0' '*S-1-5-11' '*S-1-5-4' '*S-1-3-0' /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'. " +
            "Then restart the server and rerun. Or pass -KeepCrowdsecAcl to leave the folder open to every local user."
    }
    $new = New-Object Security.AccessControl.DirectorySecurity
    $new.SetAccessRuleProtection($true, $false)
    # An administrator's own entries stay; CREATOR OWNER goes with the write rights it completed.
    foreach ($r in $rules) { if ($r.AccessControlType -eq 'Deny' -or $r.IdentityReference.Value -notin ($broad + 'S-1-3-0')) { $new.AddAccessRule($r) } }
    foreach ($e in @('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute')) {
        $new.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$e[0], $e[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    # Not Set-Acl: it would write the audit entries too.
    if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]$Root, $new) } else { [IO.Directory]::SetAccessControl($Root, $new) }
    # Our ACL does not reach a handle that is open already, not even one on an empty folder, which can still make it a junction.
    Write-Warning "Locked ${Root}: only SYSTEM and Administrators can change it now. Restart the server soon: a program that opened a file or folder there before can still change it until then. Each run of install.ps1 and the daily hub task look for what it left. The lock stays after a rollback or uninstall; to undo it: icacls `"$Root`" /reset"
}
# As install.ps1: what others own or can change in the folders cscli takes settings from, each with the command that fixes it.
function Get-UntrustedItem([string]$Root, [bool]$Locked, [switch]$LogFolder) {
    $trusted = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    if (-not (Get-Item -LiteralPath $Root -Force -ErrorAction SilentlyContinue)) { return }
    # In a shell at IIS:\ or HKLM:\ the cmdlets below would look for \\?\ paths there; naming the provider does not help Get-Acl in 5.1.
    if ((Get-Location).Provider.Name -ne 'FileSystem') { Push-Location -LiteralPath $Root.Substring(0, 3); try { return Get-UntrustedItem $Root $Locked -LogFolder:$LogFolder } finally { Pop-Location } }
    # A CrowdSec service with an account of its own has to write its database and logs: trusted in data and on the log folder only, since cscli runs as SYSTEM with the rest.
    $svcSid = $null
    try {
        $svc = (Get-CimInstance Win32_Service -Filter "Name='crowdsec'" -ErrorAction Stop).StartName
        if ($svc -and $svc -notin 'LocalSystem', 'NT AUTHORITY\SYSTEM') { $svcSid = ([Security.Principal.NTAccount]($svc -replace '^\.\\', "$([Environment]::MachineName)\")).Translate([Security.Principal.SecurityIdentifier]).Value }
    } catch { "$Root (cannot be checked: the account of the CrowdSec service '$svc' cannot be looked up: $($_.Exception.Message))"; return }
    # \\?\: such paths work over 260 characters whatever LongPathsEnabled says, and Windows takes their names as they are ('x.yaml.' is not 'x.yaml').
    $base = "\\?\$Root"
    $dirs = @(foreach ($d in 'config', 'hub', 'data', 'plugins') { "$Root\$d" })
    $hidden = '[\p{C}\p{Zl}\p{Zp}]'  # line separators, control characters and the like, which would change how a name looks in the list
    $todo = New-Object Collections.Stack
    $listed = New-Object 'Collections.Generic.Dictionary[string,object]'  # not @{}, which ignores case and, in 5.1, characters a user can put into a name
    foreach ($r in $(if ($LogFolder) { "$Root\log" } else { @($Root) + $dirs })) { if (Get-Item -LiteralPath $r -Force -ErrorAction SilentlyContinue) { $todo.Push((Get-Item -LiteralPath "\\?\$r" -Force -ErrorAction Stop)) } }
    while ($todo.Count) {
        $i = $todo.Pop()
        $p = $i.FullName
        $n = $p.Substring(4)
        if ($n.Length -ge 248 -or $n -match '[.\s](\\|$)|\\(con|prn|aux|nul|com.|lpt.)(\.|\\|$)') { $n = $p }  # only \\?\ reaches these
        $q = "'$([Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($n))'"  # a user may have chosen the name
        if ($n -match $hidden) { $q = "($([regex]::Replace($q, $hidden, { "'+[char]$([int]$args[0].Value[0])+'" })))"; $n = $n -replace $hidden, '?' }
        $link = $i.Attributes -band [IO.FileAttributes]::ReparsePoint
        $delete = "[IO.$(if ($i.PSIsContainer) { 'Directory' } else { 'File' })]::Delete($q)"
        # Never a new owner for a link: it would then be followed to where its creator pointed it.
        # The log folder is made anew: a service with its own account may not do that.
        $fix = if ($link -and $LogFolder) { "$delete; `$null = [IO.Directory]::CreateDirectory($q)" } elseif ($link) { $delete } else { "icacls $q /setowner *S-1-5-32-544" }
        # The service keeps its right to write its data (and log), whatever else the command takes away.
        $inherit = if ($i.PSIsContainer) { '(OI)(CI)' }
        $inData = "$p\".StartsWith("$base\data\", [StringComparison]::OrdinalIgnoreCase)
        $ok = $trusted
        if ($svcSid -and ($inData -or $LogFolder)) { $ok += $svcSid; if (-not $link -or $LogFolder) { $fix += "; icacls $q /grant '*${svcSid}:${inherit}M'" } }
        elseif ($svcSid -and $p -eq $base) { foreach ($d in 'data', 'log') { $fix += "; icacls $($q.TrimEnd("'"))\$d' /grant '*${svcSid}:(OI)(CI)M'" } }
        try {
            # Whoever owns it: a user who may write to an empty folder can make it a junction, and its owner stays. CrowdSec's own links lead into these folders.
            if ($link) {
                # Compared as Windows takes it, name by name: [IO.Path] would make the folder 'config.' the folder 'config'.
                $to = [string]@($i.Target)[0] -replace '^\\\\\?\\', ''
                if ($i.LinkType -eq 'SymbolicLink' -and $to -notmatch '^([A-Za-z]:|\\|UNC\\|Volume\{|GLOBALROOT\\)') { $to = "$($p.Substring(4, $p.LastIndexOf('\') - 4))\$to" }
                $to = $to -replace '\\\.(?=\\|$)', ''
                for ($dots = [regex]'\\[^\\]+\\\.\.(?=\\|$)'; $dots.IsMatch($to)) { $to = $dots.Replace($to, '', 1) }
                # Into data only from data when the service's account can write there: cscli would read as SYSTEM what that account chose.
                # The log folder may lead nowhere: what CrowdSec writes and deletes in it would hit the other folder.
                $in = @($dirs | Where-Object { -not $LogFolder -and ($_ -ne "$Root\data" -or $inData -or -not $svcSid) -and "$to\".StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) })
                # A target may hold any text, line breaks and quotes too, and an administrator runs what this message says.
                if (-not $in) { "$n (a link that leads to '$($to -replace '[^\w\\:. ~(){}$-]', '?' -replace '^(.{200}).+', '$1...')', out of the folders trusted here; to keep a folder elsewhere, name it $(if ($LogFolder) { 'as log_dir under common' } else { 'under config_paths' }) in CrowdSec's config.yaml)`n    $fix"; continue }
            }
            # Folders: delete child, delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL/WRITE, once locked also add file and folder, and write
            # attributes (enough to make an empty folder a junction). Files: also write and append.
            $mask = if (-not $i.PSIsContainer) { 0x500D0006L } elseif ($Locked) { 0x500D0146L } else { 0x500D0040L }
            $acl = Get-Acl -LiteralPath $p  # of a link: the link's own
            $who = @(@($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) + @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -ne 'S-1-3-0' -and ([int64]$r.FileSystemRights -band $mask)) { $r.IdentityReference.Value }
            }) | Where-Object { $_ -notin $ok } | Select-Object -Unique)
            # Inherited entries first become the item's own: /remove leaves inherited ones.
            if ($who) { "$n ($($who -join ', '))`n    $fix$(if (-not $link) { "; icacls $q /inheritance:d; icacls $q /remove:g *$($who -join ' *')$(if ($svcSid -in $who) { "; icacls $q /grant '*${svcSid}:${inherit}RX'" })" })" }
            elseif ($i.PSIsContainer -and -not $link -and $p -ne $base -and -not $LogFolder) { foreach ($c in Get-ChildItem -LiteralPath $p -Force -ErrorAction Stop) { $todo.Push($c) } }
        } catch {
            $why = $_
            # CrowdSec's own temporary file, gone again, only when its folder (or the one above, if that went too) no longer lists it. Test-Path also
            # says no for a path or name it cannot take, which a user may have chosen for that.
            $gone = $false
            for ($at = $p; $at.Length -gt $base.Length; $at = $up) {
                $up = $at.Substring(0, $at.LastIndexOf('\'))
                try {
                    # Once for each folder: a user may have put thousands of files there that cannot be opened.
                    if (-not $listed.ContainsKey($up)) { $listed[$up] = New-Object 'Collections.Generic.HashSet[string]' (, [string[]]@(Get-ChildItem -LiteralPath $up -Force -ErrorAction Stop | ForEach-Object { $_.Name })) }
                    $gone = -not $listed[$up].Contains($at.Substring($up.Length + 1)); break
                } catch { $null = $_ }
            }
            # One that Windows PowerShell cannot even open (named 'con', say) can only go.
            if (-not $gone) { "$n (cannot be checked: $($why.Exception.Message -replace $hidden, '?'))`n    $(if ($why.CategoryInfo.Category -eq 'ObjectNotFound') { $delete } else { "$fix$(if (-not $link) { "; icacls $q /grant *S-1-5-32-544:F" })" })" }
        }
    }
}
# Keeps a folder where it is until the returned handle closes: anyone who may write to an EMPTY folder can turn it into a junction,
# but not while a file is in it, and it cannot be renamed while one is open. fsutil gives the file's real path (without the
# drive), which shows that no link led elsewhere; a check of the folder alone would be out of date at once.
function Open-FolderAnchor([string]$Dir) {
    $f = Join-Path $Dir "crowdsec-iis-bouncer-$([guid]::NewGuid()).lock"
    $real = $f
    $pd = Get-Item -LiteralPath $ProgramData -Force
    if ($pd.Attributes -band [IO.FileAttributes]::ReparsePoint) { $real = [string]@($pd.Target)[0] + $f.Substring($ProgramData.Length) }  # an admin moved ProgramData
    $h = New-Object IO.FileStream($f, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose)
    try {
        $at = @(& $Fsutil hardlink list $f | Where-Object { $_ })
        # Another volume that shows the file is where a junction led (fsutil names no drive). A subst or network drive is only a second way to it.
        $same = @(& $Subst | ForEach-Object { $_[0] })
        $elsewhere = @([IO.Directory]::GetLogicalDrives() | Where-Object { $_[0] -ne $real[0] -and $_[0] -notin $same -and ([IO.DriveInfo]$_).DriveType -ne 'Network' -and [IO.File]::Exists($_.Substring(0, 2) + $real.Substring(2)) })
        if ($at.Count -ne 1 -or $at[0] -ine $real.Substring(2) -or $elsewhere) { throw "$Dir is behind a link or junction (a file created in it is at '$($at -join "', '")'$(if ($elsewhere) { " on $($elsewhere -join ', ')" })); remove the link and rerun." }
    } catch { $h.Dispose(); throw }
    $h
}
$cfgDirOk = $true
foreach ($d in (Split-Path $ConfigDir), $ConfigDir) {
    if (-not (Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue)) { $cfgDirOk = $false; break }  # nothing of ours in it
    if (-not (Test-TrustedFolder $d)) {
        $cfgDirOk = $false
        $left += "$d is a link or not owned by Administrators, SYSTEM or TrustedInstaller: nothing in $ConfigDir was deleted"
        break
    }
}
$anchor = $null
if ($cfgDirOk) {
    try {
        $anchor = Open-FolderAnchor $ConfigDir
        if (-not (Test-TrustedFolder $ConfigDir)) { throw 'it changed while this script ran' }
    } catch { $cfgDirOk = $false; $left += "${ConfigDir}: nothing in it was deleted ($_)" }
}
$regs = @(if ($cfgDirOk) { Get-ChildItem -LiteralPath $ConfigDir -File -Attributes !ReparsePoint -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match "^eventlog-backup-$guid\.reg$" } | ForEach-Object { $_.FullName } })
$paths = @($InstallDir) + $delDlls + @($dlls | ForEach-Object { "$_.bak" }) + "$($dlls[0]).guard" +
    @(Get-ChildItem -LiteralPath (Join-Path $WinDir 'system32\inetsrv\backup') -Directory -Attributes !ReparsePoint -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "^crowdsec-iis-bouncer-$guid$" } | ForEach-Object { $_.FullName })
if ($registered) {
    # An incomplete install rollback names the .bak DLLs, config backups and key exports as its restore sources,
    # and the kept task runs the hub script in $InstallDir: keep them all while the module is registered.
    $left += @($paths + $regs | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "$_ (kept: the module is still registered in IIS)" })
    $paths = @(); $regs = @()
}
$iisStopped = $false
# Only services running now must be running again afterwards: an admin may have stopped one on purpose.
# With IIS already stopped nothing has the DLL loaded: no stop, and no start that would undo the admin's stop.
$wasUp = @('WAS', 'W3SVC' | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -eq 'Running' })
# iisreset /stop also stops FTP, logging, management and WAS-activated (net.tcp, MSMQ) services: restart exactly those that ran.
$iisUp = @(Get-Service WAS, W3SVC, IISADMIN, FTPSVC, W3LOGSVC, WMSVC -ErrorAction SilentlyContinue | ForEach-Object { $_; $_.DependentServices } |
    Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name } | Select-Object -Unique)
if ($wasUp -and (Test-Path $AppCmd) -and ($delDlls | Where-Object { Test-Path $_ })) {
    $iisStopped = $true  # also when /stop fails: it may have stopped some services
    & $IisReset /stop | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "iisreset /stop failed ($LASTEXITCODE); files still in use are listed at the end." }
}
try {
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Continue }
        if (Test-Path -LiteralPath $p) { $left += "$p (in use? Run iisreset /stop, delete it, then start the IIS services)" }
    }
    foreach ($f in $regs) {
        try { [IO.File]::Delete($f) } catch { $left += "$f ($($_.Exception.Message))" }
    }
} finally {
    if ($iisStopped) {
        # Not iisreset /start: it also starts services an admin had stopped. Start only what ran before.
        Start-Service $iisUp -ErrorAction SilentlyContinue
        $down = @($iisUp | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -ne 'Running' })
        if ($down) { $left += "IIS did not start (services not running: $($down -join ', ')): start them with Start-Service" }
        else { Write-Host 'IIS started again' }
    }
}

# While the module is registered its w3wp still loads the config: with the file gone, a user who can create files in
# an inherited-ACL bouncers folder could plant one (its own appsec_url), and a deleted API key would pass everything.
if ($RemoveConfig -and $registered) {
    $left += "config $ConfigPath and CrowdSec bouncer crowdsec-iis-bouncer (kept: the module is still registered in IIS)"
} elseif ($RemoveConfig) {
    $hadConfig = $remote = $false
    if ($cfgDirOk) {  # otherwise listed in $left above
        # Only a regular file: Remove-Item on a user-made folder there prompts (or, non-interactive, throws and ends the script).
        $i = Get-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue
        if ($i -and ($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint))) { $left += "$ConfigPath is not a regular file: not deleted" }
        else {
            if ($i) {
                $hadConfig = $true
                try {
                    # The last appsec_url counts, as in the module. No pipeline: Module Logging would record the api_key line.
                    $urls = @([IO.File]::ReadAllLines($ConfigPath) -match '^[ \t]*appsec_url[ \t]*:')
                    $remote = $urls -and $urls[-1] -notmatch '://(127\.|\[::1\]|localhost([:/''"\s]|$))'
                } catch { Write-Verbose "read $ConfigPath failed: $_" }
                try { [IO.File]::Delete($ConfigPath) } catch { Write-Verbose "delete $ConfigPath failed: $_" }
            }
            if (Test-Path -LiteralPath $ConfigPath) { $left += "config $ConfigPath (it holds the API key)" }
            else { Write-Host "Removed $ConfigPath" }
        }
    }
    $bad = @(if (Test-Path $Cscli) {
        # Lock, then look, as install.ps1.
        try {
            if (-not $KeepCrowdsecAcl) { Lock-CrowdsecFolder $CrowdsecRoot }
            Get-UntrustedItem $CrowdsecRoot (-not $KeepCrowdsecAcl)
        } catch { "$_" }
    })
    if ($bad) {
        # With a user's config.yaml.local, say, cscli could delete the bouncer from another database and the key would still work.
        $left += "CrowdSec bouncer crowdsec-iis-bouncer (or the one the key in the config was issued to, if another: see cscli bouncers list), its API key still works: cscli was not run, because others own or can change files it takes settings from, or a link leads out of its folders:`n    $($bad -join "`n    ")`n    Delete each one you do not know. One that belongs there: delete it too and put a trusted copy back from an elevated PowerShell. Or run the command under it in an elevated PowerShell, then check its content, and restart the server before you rely on it: a program that already has it open can still change it. Then run this script again with -RemoveConfig"
    } elseif (Test-Path $Cscli) {
        # cmd /c keeps cscli's stderr from stopping the script. Delete also fails when the bouncer is
        # already gone, so the list afterwards decides.
        $out = & $CmdExe /c "`"$Cscli`" bouncers delete crowdsec-iis-bouncer 2>&1" | Out-String
        $deleted = $LASTEXITCODE -eq 0
        if (-not $deleted) { Write-Verbose "cscli bouncers delete exited $LASTEXITCODE`: $out" }
        $names = $null  # stays $null when the list cannot be read
        # Looked at again: with -KeepCrowdsecAcl a user can add a file at any time.
        $json = if (-not (Get-UntrustedItem $CrowdsecRoot (-not $KeepCrowdsecAcl))) { & $CmdExe /c "`"$Cscli`" bouncers list -o json 2>nul" | Out-String }
        if ($json -and $LASTEXITCODE -eq 0) {
            try { $names = @($json | ConvertFrom-Json | ForEach-Object { $_ } | ForEach-Object { $_.name }) }
            catch { Write-Verbose "cscli bouncers list output is not JSON: $json" }
        }
        if ($null -eq $names) { $left += "CrowdSec bouncer crowdsec-iis-bouncer: could not check, cscli bouncers list failed or others can change files in $CrowdsecRoot" }
        elseif ($names -contains 'crowdsec-iis-bouncer') {
            $left += "CrowdSec bouncer crowdsec-iis-bouncer, its API key still works: $($out.Trim())"
        } elseif ($deleted) { Write-Host 'Removed CrowdSec bouncer entry crowdsec-iis-bouncer' }
        elseif ($hadConfig) {
            Write-Warning "CrowdSec on this server has no bouncer crowdsec-iis-bouncer. If the API key in the config was issued under another name or by another CrowdSec, it still works: delete that bouncer (cscli bouncers list, cscli bouncers delete <name>)."
        } else { Write-Host 'CrowdSec has no bouncer entry crowdsec-iis-bouncer' }
    } else {
        Write-Warning "No CrowdSec on this server ($Cscli not found): if AppSec runs on another one, delete this server's bouncer there (cscli bouncers delete); its API key still works."
    }
    if ($remote -and (Test-Path $Cscli)) { Write-Warning "appsec_url in the config named another server: delete this server's bouncer there too (cscli bouncers delete); its API key still works." }
} else {
    Write-Host "Kept $ConfigPath (use -RemoveConfig to delete it)"
    # The module is gone, so the app pools need not read the API key any more: SYSTEM and Administrators only.
    $i = if ($cfgDirOk -and -not $registered) { Get-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue }
    if ($i -and -not $i.PSIsContainer -and -not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        try {
            # As install.ps1: a user-owned file or a hard link (to another bouncer's config, say) is not ours to re-ACL.
            $owner = (Get-Acl -LiteralPath $ConfigPath).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($owner -notin $trusted) { throw "owner $owner is not Administrators, SYSTEM or TrustedInstaller" }
            # Nor is one that others can change (its ACL is what makes install.ps1 and the module refuse it, and they may still hold it
            # open) or replace: delete child, delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL/WRITE on the folder.
            $writers = @(foreach ($c in @($ConfigPath, 0x500D0006L), @($ConfigDir, 0x500D0040L)) {
                foreach ($r in (Get-Acl -LiteralPath $c[0]).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                    if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin ($trusted + 'S-1-3-0') -and ([int64]$r.FileSystemRights -band $c[1])) { "$($r.IdentityReference.Value) on $($c[0])" }
                }
            })
            if ($writers) { throw "others can change or replace it: $($writers -join '; '). Check its content, or delete it, before installing again" }
            $links = @(& $Fsutil hardlink list $ConfigPath | Where-Object { $_ })
            if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw "it has $($links.Count) hard links (or fsutil failed)" }
            $acl = New-Object Security.AccessControl.FileSecurity
            $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
                $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$sid, 'FullControl', 'Allow')))
            }
            Set-Acl -LiteralPath $ConfigPath -AclObject $acl
            Write-Host "$ConfigPath is now readable by SYSTEM and Administrators only; its API key works until 'cscli bouncers delete crowdsec-iis-bouncer'"
        } catch { $left += "$ConfigPath is still readable by IIS_IUSRS (ACL not changed: $_)" }
    }
}
if ($anchor) { $anchor.Dispose() }
if ($left) {
    Write-Warning "Uninstall incomplete. Still present:`n  $($left -join "`n  ")"
    exit 1
}
Write-Host 'Done.'
