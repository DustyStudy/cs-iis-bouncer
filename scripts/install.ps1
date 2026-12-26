#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the CrowdSec AppSec bouncer module into IIS (run elevated).
.DESCRIPTION
  Copies the x64/x86 DLLs, writes the config (log_only: true unless -Enforce), registers the
  Event Log source, adds the native module to IIS for every site, and creates a daily task
  that updates the CrowdSec hub (Windows has no hub auto-update).
  An upgrade stops the whole server's IIS while the DLLs are replaced, and keeps the replaced DLLs in
  '<Program Files>\CrowdSec IIS Bouncer\previous': install.ps1 -SourceDir "<that folder>" goes back to them.
  With a plain http:// AppSec on this server it also adds a port guard, which stays over reboots: only CrowdSec's own crowdsec.exe,
  running as SYSTEM, can listen on the AppSec port. After you move CrowdSec or change its AppSec port (acquis.yaml and appsec_url),
  run this script again and then restart CrowdSec: a moved crowdsec.exe cannot listen until then. uninstall.ps1 removes the guard.

  Exit codes: 0 installed, and AppSec answered 200 to a test request. 1 not installed (rolled back), or
  installed but AppSec rejects the API key or IIS did not start. 3 installed, but requests are not being
  inspected: AppSec does not answer, answers with an unexpected status, or another process has taken its port.
.PARAMETER ApiKeyFile
  File holding a bouncer API key. If omitted, one is created with 'cscli bouncers add'.
  An existing config is kept: if its api_key differs, the install stops (edit api_key in the config instead).
.PARAMETER AppsecUrl
  AppSec endpoint, default http://127.0.0.1:7422/. Like -ApiKeyFile, it must match an existing config's appsec_url.
  With another server's AppSec, -ApiKeyFile and -NoHubTask, no local CrowdSec is needed.
.PARAMETER AllowInsecureAppsecUrl
  Accept a plain http:// -AppsecUrl on another host: the API key, cookies and bodies cross the network in clear text.
.PARAMETER Enforce
  Block requests (log_only: false). Default is log only. A new config then also refuses bodies longer than max_body_bytes
  (body_limit_action: block); allow larger uploads for their path with an override in the config. An existing config keeps its value.
.PARAMETER KeepCrowdsecAcl
  Leave the permissions of <ProgramData>\CrowdSec as they are, also in the daily hub task. Without it the folder is locked: only SYSTEM
  and Administrators can change it, Users can read it. With it any local user can stop rule updates by adding a file there.
.PARAMETER AllowOtherAppsecProcess
  Accept that a process other than the CrowdSec service listens on a plain http:// AppSec URL of this server (Docker, WSL, a service
  wrapper). Without it the install stops then: that process gets the API key and every request, and can allow them all.
  CrowdSec need not be installed on Windows then, with -ApiKeyFile (or an existing config) and -NoHubTask.
  With it there is no port guard, and one from an earlier run is removed: any account can take the port while your AppSec is down.
.PARAMETER NoHubTask
  Do not create the daily hub task, and remove the one an earlier run created (for fleets that roll out hub rules
  themselves). A run without the switch creates it again.
.PARAMETER ValidateConfig
  Only check the existing config: exit 0 when every line is valid, else list the bad lines and exit 1. Changes nothing.
#>
param(
    [string]$ApiKeyFile,
    [string]$AppsecUrl = 'http://127.0.0.1:7422/',
    [switch]$Enforce,
    [switch]$AllowInsecureAppsecUrl,
    [switch]$NoHubTask,
    [switch]$KeepCrowdsecAcl,
    [switch]$AllowOtherAppsecProcess,
    [switch]$ValidateConfig,
    [string]$SourceDir = "$PSScriptRoot\..\out"  # a string: a command here would run before the PATH below is set
)
# First, before any command: PowerShell looks up a cmdlet whose module is not loaded yet (Split-Path, Get-Service...)
# on PATH before autoloading it, so a user-writable folder on the machine PATH would run its Split-Path.cmd as SYSTEM.
# The same for a user-writable module folder listed before Windows' own. $PSHOME first: without its own modules
# PowerShell 7 takes Windows PowerShell's through proxy modules that it writes to TEMP and runs.
$env:Path = [Environment]::SystemDirectory + ';' + [IO.Path]::GetDirectoryName([Environment]::SystemDirectory) + ';' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0'
$env:PSModulePath = $PSHOME + '\Modules;' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'
$ErrorActionPreference = 'Stop'
# A 32-bit host (Intune's default) sees Program Files (x86) and a System32 redirected to SysWOW64.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw "Run this in 64-bit PowerShell (from a 32-bit host: $env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe)."
}
# The module is x64/x86 only. ARM64 Windows passes the check above (x64 PowerShell runs emulated there), but its
# native w3wp cannot load an x64 DLL and every app pool would fail. The registry shows the native CPU, not the emulated one.
$osArch = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
if ($osArch -ne 'AMD64') { throw "This module supports x64 (AMD64) Windows only; this OS is $osArch." }

# Windows and ProgramData as IIS and the module find them, not from this process's environment, which the admin's
# HKCU\Environment or a deployment agent can change: the config and DLLs would go where the module never looks.
$WinDir = Split-Path ([Environment]::SystemDirectory)
# As module.cpp ConfigPath: HKLM ProfileList, %SystemDrive% is the Windows drive.
$ProgramData = (Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').GetValue('ProgramData', '', 'DoNotExpandEnvironmentNames') -ireplace '^%SystemDrive%', $WinDir.Substring(0, 2)
if ($ProgramData -isnot [string] -or $ProgramData -notmatch '^[A-Za-z]:\\' -or $ProgramData.Contains('%') -or $ProgramData -match "['\u2018-\u201B]") { throw "ProgramData in HKLM ProfileList ('$ProgramData') is not a local path; the module could not find its config." }
# Program Files likewise: the SYSTEM hub task runs a script from it, and an elevated admin's HKCU\Environment can redirect the ProgramFiles variable.
$ProgramFiles = (Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion').GetValue('ProgramFilesDir')
if ($ProgramFiles -isnot [string] -or $ProgramFiles -notmatch '^[A-Za-z]:\\' -or $ProgramFiles.Contains('%') -or $ProgramFiles -match "['\u2018-\u201B]") { throw "ProgramFilesDir in HKLM ('$ProgramFiles') is not a local path." }

# One http(s) URL on one line: it goes into the config, where a newline would add lines (a second api_key, say).
if ($AppsecUrl -cnotmatch '\Ahttps?://[^\s#"'']+\z') { throw "-AppsecUrl '$AppsecUrl' is not a single http(s) URL." }

$Name      = 'CrowdSecAppSecBouncer'
$InstallDir = Join-Path $ProgramFiles 'CrowdSec IIS Bouncer'
$ConfigDir  = Join-Path $ProgramData 'CrowdSec\bouncers'
$ConfigPath = Join-Path $ConfigDir 'crowdsec-iis-bouncer.yaml'
$AppCmd     = Join-Path $WinDir 'system32\inetsrv\appcmd.exe'
$Cscli      = Join-Path $ProgramFiles 'CrowdSec\cscli.exe'
$Crowdsec   = Join-Path $ProgramFiles 'CrowdSec\crowdsec.exe'
$CrowdsecConfig = Join-Path $ProgramData 'CrowdSec\config\config.yaml'
$CrowdsecRoot = Join-Path $ProgramData 'CrowdSec'
# The copy of the config the module falls back to when the file cannot be read (64-bit view of the registry).
$CopyHive = 'LocalMachine'
$CopyKey = 'SOFTWARE\CrowdSec IIS Bouncer'
# System tools by full path: a user-writable folder on the machine PATH (or the current folder) must not supply them.
$IisReset   = Join-Path $WinDir 'System32\iisreset.exe'
$RegExe     = Join-Path $WinDir 'System32\reg.exe'
$Fsutil     = Join-Path $WinDir 'System32\fsutil.exe'
$Subst      = Join-Path $WinDir 'System32\subst.exe'
$CmdExe     = Join-Path $WinDir 'System32\cmd.exe'
$TaskName   = 'CrowdSec hub upgrade'

# The values of one key in file order, parsed as logic.cpp's ParseConfig does (the module keeps the last valid one).
# Key case folded for A-Z only, as ParseConfig: -match would also take U+212A (Kelvin) for k or U+017F for s.
function Get-ConfigValue([string]$Text, [string]$Key) {
    $k = [regex]::Replace($Key, '[a-z]', { param($m) "[$($m.Value.ToUpperInvariant())$($m.Value)]" })
    foreach ($l in $Text -split '\r\n|\r|\n') {
        if ($l -cnotmatch "^[ \t]*$k[ \t]*:(.*)$") { continue }
        $v = $Matches[1].Trim(" `t")
        if ($v -match "^'((?:[^']|'')*)'[ \t]*(#.*)?$") { $v = $Matches[1] -replace "''", "'" }
        elseif ($v -match '^"((?:[^"\\]|\\.)*)"[ \t]*(#.*)?$') { $v = $Matches[1] -replace '\\(["\\])', '$1' }
        elseif ($v -match '^[''"]') { continue }  # bad quoting: the module skips the line
        else { $v = ($v -replace '(^|[ \t])#.*$', '').Trim(" `t") }
        $v
    }
}
function ConvertTo-AsciiLower([string]$s) { [regex]::Replace($s, '[A-Z]', { param($m) $m.Value.ToLowerInvariant() }) }
function Test-Cidr([string]$s) {
    if ($s -cnotmatch '\A([0-9A-Fa-f:.]+)(?:/([0-9]{1,9}))?\z') { return $false }
    $ip = $Matches[1]; $bits = $Matches[2]; $max = 32
    if ($ip.Contains(':')) { $max = 128; $a = $null; if (-not [Net.IPAddress]::TryParse($ip, [ref]$a)) { return $false } }
    # Not TryParse: it also takes '10', '10.1' and octal parts, which the module rejects.
    elseif ($ip -cnotmatch '\A(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?!\z)|\z)){4}\z') { return $false }
    -not $bits -or [int]$bits -le $max
}
# The config keys, each with what its value must be.
$ConfigRules = @{
    appsec_url = 'an http:// or https:// URL'; api_key = 'a single-line API key'; appsec_timeout_ms = '10-60000'
    appsec_failure_action = 'passthrough or ban'; log_only = 'true or false'; max_body_bytes = '0-16777216'
    body_limit_action = 'pass, log or block'; log_query = 'full, names or none'
    trusted_proxies = 'a comma-separated list of IP addresses or CIDR ranges'; client_ip_header = 'a header name'
    max_concurrent_bodies = '1-1000'; max_concurrent_bodies_per_client = '1-1000'; appsec_routines = '0-1024'
    override = "'site=...; path=/...; setting=value' with at least a site or path and one setting, no name twice"
}
# Would the module (ParseConfig) take this value for this key?
function Test-ConfigSetting([string]$Key, [string]$Value) {
    $v = ConvertTo-AsciiLower $Value
    $range = switch ($Key) {
        'appsec_timeout_ms' { 10, 60000 }
        'max_body_bytes' { 0, 16777216 }
        'max_concurrent_bodies' { 1, 1000 }
        'max_concurrent_bodies_per_client' { 1, 1000 }
        'appsec_routines' { 0, 1024 }
    }
    if ($range) { return $v -cmatch '\A[0-9]{1,9}\z' -and [int]$v -ge $range[0] -and [int]$v -le $range[1] }
    switch ($Key) {
        # A URL the module cannot parse is an init failure: with ban and log_only: false every request gets 503.
        'appsec_url' { $u = $null; return $v -cmatch '\Ahttps?://\S+\z' -and [Uri]::TryCreate($v, [UriKind]::Absolute, [ref]$u) -and [bool]$u.Host }
        'api_key' { return $Value -cmatch '\A[A-Za-z0-9+/=_-]+\z' }  # as Assert-ApiKey
        'appsec_failure_action' { return $v -cin 'passthrough', 'ban' }
        'log_only' { return $v -cin 'true', 'yes', '1', 'false', 'no', '0' }
        'body_limit_action' { return $v -cin 'pass', 'log', 'block' }
        'log_query' { return $v -cin 'full', 'names', 'none' }
        'client_ip_header' { return $v -cmatch '\A[a-z0-9!#$%&''*+.^_`|~-]+\z' }
        'trusted_proxies' {
            foreach ($i in $v -split ',') { $i = $i.Trim(" `t"); if ($i -and -not (Test-Cidr $i)) { return $false } }
            return $true
        }
        'override' {
            $scope = $setting = $false; $seen = @()
            foreach ($i in $Value -split ';') {
                if (-not $i.Trim(" `t")) { continue }
                $n, $x = $i -split '=', 2
                if ($null -eq $x) { return $false }
                $n = ConvertTo-AsciiLower $n.Trim(" `t"); $x = $x.Trim(" `t")
                if ($n -cin $seen) { return $false }
                $seen += $n
                if ($n -ceq 'site') { if (-not $x) { return $false }; $scope = $true }
                elseif ($n -ceq 'path') { if ($x -cnotmatch '\A/') { return $false }; $scope = $true }
                elseif ($n -ceq 'allow') {
                    $any = $false
                    foreach ($c in (ConvertTo-AsciiLower $x) -split ',') {
                        $c = $c.Trim(" `t")
                        if (-not $c) { continue }
                        if ($c -cnotin 'charset', 'multipart', 'encoding', 'body_type', 'structured', 'form_copy', 'header') { return $false }
                        $any = $setting = $true
                    }
                    if (-not $any) { return $false }
                }
                elseif ($n -cin 'off', 'log_only', 'appsec_failure_action', 'max_body_bytes', 'body_limit_action') {
                    if (-not (Test-ConfigSetting ($n -creplace '\Aoff\z', 'log_only') $x)) { return $false }  # off: true or false too
                    $setting = $true
                }
                else { return $false }
            }
            return $scope -and $setting
        }
    }
    $false
}
# The lines the module would skip (it then runs on a default), as 'line N: why'. Never the text of a line, which may hold
# the api_key, and no pipelines (Module Logging).
function Get-ConfigProblem([string]$Text) {
    $n = 0; $hasKey = $false; $seen = @()
    foreach ($l in $Text -split '\r\n|\r|\n') {
        $n++
        $t = $l.Trim(" `t")
        if (-not $t -or $t[0] -eq [char]'#') { continue }
        $colon = $t.IndexOf([char]':')
        if ($colon -lt 0) { "line ${n}: expected 'key: value'"; continue }
        $k = ConvertTo-AsciiLower $t.Substring(0, $colon).Trim(" `t")
        if ($k -cnotin $ConfigRules.Keys) { "line ${n}: unknown key$(if ($k -cmatch '\A[a-z_]{1,40}\z') { " '$k'" })"; continue }
        $v = @(Get-ConfigValue $l $k)
        if (-not $v.Count) { "line ${n}: bad quoting for $k"; continue }
        if ($k -ceq 'api_key') { $hasKey = $true }
        if (-not (Test-ConfigSetting $k $v[0])) { "line ${n}: $k must be $($ConfigRules[$k])"; continue }
        if ($k -cne 'override' -and $k -cin $seen) { "line ${n}: $k is set twice" }
        $seen += $k
    }
    if (-not $hasKey) { 'no api_key line: the module passes every request' }
}
# The text of a kept config as the module reads it, from the file's bytes.
function Get-KeptConfigText([byte[]]$prevConfig) {
    # ParseConfig reads UTF-8 only; BOM-sniffing readers would decode a UTF-16 BOM file differently (and drop api_key on rewrite).
    if ($prevConfig.Length -ge 2 -and (($prevConfig[0] -eq 0xFF -and $prevConfig[1] -eq 0xFE) -or ($prevConfig[0] -eq 0xFE -and $prevConfig[1] -eq 0xFF))) { throw "$ConfigPath (kept) starts with a UTF-16 byte-order mark; the module reads UTF-8 only. Save it as UTF-8 and rerun." }
    $prevText = [Text.Encoding]::UTF8.GetString($prevConfig)
    # One BOM only, as ParseConfig. Index check, not StartsWith: on PS 5.1 that is culture-sensitive and always true for U+FEFF.
    if ($prevText.Length -gt 0 -and $prevText[0] -eq [char]0xFEFF) { $prevText = $prevText.Substring(1) }
    # A second BOM hides the first line from the module; the -Enforce rewrite (from $prevText, written without a BOM) would make it the only BOM and unhide that line.
    if ($prevText.Length -gt 0 -and $prevText[0] -eq [char]0xFEFF) { throw "$ConfigPath (kept) starts with two BOMs, so the module ignores its first line. Remove one and rerun." }
    $prevText
}
if ($ValidateConfig) {
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { Write-Warning "$ConfigPath does not exist."; exit 1 }
    try { $bad = @(Get-ConfigProblem (Get-KeptConfigText ([IO.File]::ReadAllBytes($ConfigPath)))) } catch { $bad = @("$_") }
    if ($bad) { Write-Warning "$ConfigPath has errors:`n  $($bad -join "`n  ")"; exit 1 }
    Write-Host "$ConfigPath is valid"
    exit 0
}

# AppSec on this server: 127.0.0.0/8, ::1 or localhost. Not [Uri]::IsLoopback, whose list of names is wider.
function Test-LoopbackUrl([string]$Url) {
    $u = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return $false }
    $u.Host -ieq 'localhost' -or ($u.HostNameType -eq 'IPv6' -and [Net.IPAddress]::IPv6Loopback.Equals([Net.IPAddress]::Parse($u.DnsSafeHost))) -or ($u.HostNameType -eq 'IPv4' -and $u.Host -cmatch '\A127\.')
}
$clearText = 'is plain http to another host: the API key, cookies and request bodies cross the network in clear text'
if (-not (Test-ConfigSetting 'appsec_url' $AppsecUrl)) { throw "-AppsecUrl '$AppsecUrl' is not a valid URL." }
$insecureUrl = -not $AllowInsecureAppsecUrl -and $AppsecUrl -cmatch '\Ahttp:' -and -not (Test-LoopbackUrl $AppsecUrl)
$insecureText = "-AppsecUrl '$AppsecUrl' $clearText. Use https://, or pass -AllowInsecureAppsecUrl to accept that."
if ($insecureUrl -and -not (Test-Path -LiteralPath $ConfigPath)) { throw $insecureText }

if (-not (Test-Path $AppCmd)) { throw "IIS is not installed ($AppCmd not found)." }
# Nothing here runs the local CrowdSec when AppSec is another server's, or one in Docker or WSL (https, or -AllowOtherAppsecProcess), the key is
# known and there is no hub task. A kept config (an upgrade, going back) holds the URL and key; it is checked further down, before anything changes.
$url = $AppsecUrl
$haveConfig = Test-Path -LiteralPath $ConfigPath -PathType Leaf
if ($haveConfig) {
    $urls = @(@(Get-ConfigValue (Get-KeptConfigText ([IO.File]::ReadAllBytes($ConfigPath))) 'appsec_url') -match '^https?://')
    if ($urls) { $url = $urls[-1] }
}
$needCrowdsec = -not (($ApiKeyFile -or $haveConfig) -and $NoHubTask -and ($AllowOtherAppsecProcess -or $url -match '^https:' -or -not (Test-LoopbackUrl $url)))
if ($needCrowdsec -and -not (Test-Path $Cscli))  { throw "CrowdSec is not installed ($Cscli not found). To use another server's AppSec, pass -AppsecUrl, -ApiKeyFile and -NoHubTask; for one on this server in Docker or WSL also -AllowOtherAppsecProcess, unless its URL is https." }
if ($needCrowdsec -and (-not (Test-Path $Crowdsec) -or -not (Test-Path $CrowdsecConfig))) { throw "CrowdSec is not installed as expected ($Crowdsec or $CrowdsecConfig not found); the hub task tests its config before restarting it." }
# CrowdSec leaves its folder with ProgramData's default ACL: any user can add files, which cscli and the CrowdSec service (SYSTEM) read.
# Locked, SYSTEM and Administrators change it and Users read it; what is below inherits that, except entries with an ACL of their own.
# Nothing is written when no broad account can write there. Uninstall and the hub script have this function too.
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
# What someone other than Administrators, SYSTEM or TrustedInstaller owns or can change of CrowdSec's folder itself and in the folders below
# that cscli and crowdsec take settings, rules, lists and programs from (config.yaml.local can move the hub and data folders, say). Not in
# bouncers and log, where other products may keep files of their own. The hub script gets this function too.
# $LogFolder: only the log folder itself, not what is in it. CrowdSec writes there but takes nothing from it: a warning, not a stop.
# Each comes with the command that fixes it, for PowerShell.
# $Locked: also who may add files. Without the lock every user may, by default: then only the owner of an added file tells.
# shortcut: folders moved with config_paths or log_dir only get a warning; read those settings here if installs move them.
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
$UntrustedHelp = 'Delete each one you do not know. One that belongs there: delete it too and put a trusted copy back from an elevated PowerShell. Or run the command under it in an elevated PowerShell, then check its content, and restart the server before you rely on it: a program that already has it open can still change it.'
$locked = -not $KeepCrowdsecAcl
function Assert-CrowdsecFile {
    $bad = @(Get-UntrustedItem $CrowdsecRoot $locked)
    if ($bad) { throw "Accounts other than Administrators, SYSTEM and TrustedInstaller own or can change files that CrowdSec takes settings and rules from, or a link there leads elsewhere, and this script and its daily task run cscli with them:`n  $($bad -join "`n  ")`n$UntrustedHelp Then rerun. -NoHubTask, with -ApiKeyFile or an existing config, installs without cscli." }
}
# Lock, then look: what a user added before stays his and is found, and nothing can be added after. Whatever $haveConfig says, which a planted config sets.
if ($locked) { Lock-CrowdsecFolder $CrowdsecRoot }
else { Write-Warning "-KeepCrowdsecAcl: unless you locked $CrowdsecRoot yourself, any local user can add files there and so stop the rule updates or feed settings to CrowdSec." }
$planted = $false
if (-not $NoHubTask -or -not ($ApiKeyFile -or $haveConfig)) { Assert-CrowdsecFile }
else {
    # No cscli runs here, so this does not stop the install, but nothing is read from such files below.
    $bad = @(Get-UntrustedItem $CrowdsecRoot $locked)
    if ($bad) {
        $planted = $true
        Write-Warning "Accounts other than Administrators, SYSTEM and TrustedInstaller own or can change files that CrowdSec takes settings and rules from, or a link there leads elsewhere:`n  $($bad -join "`n  ")`n$UntrustedHelp"
    }
}
$LogHelp = 'CrowdSec writes and deletes its logs there, as SYSTEM by default, so whoever can change this folder or made it a link chooses where. Run the command under it in an elevated PowerShell, then restart the server.'
$bad = @(try { Get-UntrustedItem $CrowdsecRoot $locked -LogFolder } catch { "$_" })
if ($bad) { Write-Warning "Accounts other than Administrators, SYSTEM and TrustedInstaller own or can change CrowdSec's log folder, or it is a link:`n  $($bad -join "`n  ")`n$LogHelp" }
# A setting of CrowdSec's config.yaml, or of config.yaml.local, which CrowdSec merges over it. No cmdlet gets the text: it can hold a database password.
# shortcut: one indented 'key: value' line; use a YAML parser if installs write these keys another way.
function Get-CrowdsecSetting([string]$Key) {
    foreach ($f in "$CrowdsecConfig.local", $CrowdsecConfig) {
        if (-not [IO.File]::Exists($f)) { continue }
        $m = [regex]::Match([IO.File]::ReadAllText($f), "(?m)^[ \t]+$Key[ \t]*:[ \t]*(\S.*?)[ \t]*(?: #.*)?\r?$")
        if (-not $m.Success) { continue }
        $v = $m.Groups[1].Value
        if ($v[0] -eq '"') { $v = $v.Replace('\\', '\') }
        return $v.Trim('"''').Replace('/', '\').TrimEnd('\')
    }
}
$moved = @(foreach ($k in @(if (-not $planted) { 'config_dir', 'data_dir', 'hub_dir', 'plugin_dir', 'notification_dir', 'log_dir' })) {
    $p = Get-CrowdsecSetting $k
    if ($p -match '^([A-Za-z]:|\\)' -and -not "$p\".StartsWith("$CrowdsecRoot\", [StringComparison]::OrdinalIgnoreCase)) { "$p ($k)" } })
if ($moved) { Write-Warning "CrowdSec uses folders outside ${CrowdsecRoot}: $($moved -join ', '). This script neither locks nor checks them: make sure that only SYSTEM and Administrators can change them." }
# A standard user can create a task with this name in the root folder and keeps rights on it (run it at a chosen time,
# disable it). Only ours runs as SYSTEM, which a user cannot set.
$oldTask = $null
try { $oldTask = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop }
catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw "Cannot read scheduled task '$TaskName' ($_); check who made it, delete it and rerun." } }
if ($oldTask -and $oldTask.Principal.UserId -notin 'SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18') { throw "A scheduled task '$TaskName' exists and does not run as SYSTEM ($($oldTask.Principal.UserId)): not ours. Check who made it, delete it and rerun." }
# IIS Shared Configuration: appcmd and Microsoft.Web.Administration would register the module in the farm's shared
# applicationHost.config, but the DLLs are copied to this server only; every other node's app pools would fail (503).
function Test-SharedConfig([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    ([xml][IO.File]::ReadAllText($Path)).configuration.configurationRedirection.enabled -eq 'true'
}
if (Test-SharedConfig (Join-Path $WinDir 'system32\inetsrv\config\redirection.config')) {
    # Every node needs the DLLs, the locked config with an api_key and the Event Log source; without the config the module passes everything.
    throw "IIS Shared Configuration is enabled; this script does not support it. Every farm node needs the DLLs, its own $ConfigPath (locked ACL, valid api_key) and the 'CrowdSec IIS Bouncer' Event Log source, or the module inspects nothing. On each node: turn off Shared Configuration, run this script, turn Shared Configuration back on. Then copy the $Name globalModules and modules entries (with lockItem) from a node's local applicationHost.config into the shared one."
}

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
    , $b
}
# Once, before any use: .NET resolves a relative path from the folder powershell.exe was started in, where a user may have put DLLs.
$SourceDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourceDir))
$Targets = @(@{ arch = 'x64'; dir = 'System32'; machine = 0x8664 }, @{ arch = 'x86'; dir = 'SysWOW64'; machine = 0x14C })
foreach ($t in $Targets) {
    $t.src = Join-Path $SourceDir "$($t.arch)\crowdsec-iis-bouncer.dll"
    $t.dst = Join-Path $WinDir "$($t.dir)\inetsrv\crowdsec-iis-bouncer.dll"
    # Installed from these bytes, not copied later: the source folder may be one another user can write to.
    $t.bytes = Assert-PeDll $t.src $t.machine
    # A .bak that differs from the installed DLL is either an incomplete rollback's restore source or the old DLL
    # left by an install that committed but skipped cleanup (IIS did not start, or it was interrupted). The
    # transaction below would delete it, so the admin decides. One equal to the DLL is a stale copy.
    $t.bak = "$($t.dst).bak"
    if ((Test-Path -LiteralPath $t.bak) -and -not ((Test-Path -LiteralPath $t.dst) -and
            (Get-FileHash -LiteralPath $t.bak).Hash -eq (Get-FileHash -LiteralPath $t.dst).Hash)) {
        throw ("$($t.bak) differs from $($t.dst). If the last install warned 'ROLLBACK INCOMPLETE', copy the .bak over the DLL " +
            "(it is the module that ran before). Otherwise that install completed (for example 'Installed, but IIS did not start') " +
            "and the .bak is the old module: delete it. Then rerun.")
    }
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
            $links = @(& $Fsutil hardlink list $p | Where-Object { $_ })
            if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw "$p has $($links.Count) hard links (or fsutil failed); delete it and rerun." }
        }
    }
}
# A pre-existing folder owned by someone else may have been created by a user who still holds an open
# handle with WRITE_DAC or DELETE on it; our ACL would not shut them out.
# An Allow entry for someone other than Administrators, SYSTEM, TrustedInstaller or CREATOR OWNER with delete child, delete,
# WRITE_DAC, WRITE_OWNER or GENERIC_ALL/WRITE; on files (object inherit) also write or append data.
function Test-WeakAce($Rule) {
    $m = 0x500D0040L
    if ($Rule.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) { $m = $m -bor 0x6 }
    $Rule.AccessControlType -eq 'Allow' -and $Rule.IdentityReference.Value -notin ($trusted + 'S-1-3-0') -and ([int64]$Rule.FileSystemRights -band $m) -ne 0
}
function Assert-TrustedOwner([string]$Path, [string]$What) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $trusted) { throw "untrusted pre-existing $What $Path (owner $owner); delete it and rerun." }
}
Assert-NoLink (Split-Path $ConfigDir), $ConfigDir, $ConfigPath
Assert-TrustedOwner (Split-Path $ConfigDir) 'folder'
Assert-TrustedOwner $ConfigDir 'folder'
# Owner Administrators and a protected ACL holding only SYSTEM:F, Administrators:F, IIS_IUSRS:RX;
# every other entry, explicit or inherited, is dropped. On the folder, IIS_IUSRS is not inherited: other
# bouncers keep their API keys in this shared folder, and app pools must not read them. Our config gets its own ACL.
# -AdminOnly: without IIS_IUSRS.
function Set-LockedAcl([string]$Path, [switch]$Directory, [switch]$AdminOnly) {
    Set-Acl -LiteralPath $Path -AclObject (Get-LockedAcl -Directory:$Directory -AdminOnly:$AdminOnly)
}
function Get-LockedAcl([switch]$Directory, [switch]$AdminOnly) {
    if ($Directory) { $acl = New-Object Security.AccessControl.DirectorySecurity; $inherit = 'ContainerInherit, ObjectInherit' }
    else { $acl = New-Object Security.AccessControl.FileSecurity; $inherit = 'None' }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($r in @(@('S-1-5-18', 'FullControl', $inherit), @('S-1-5-32-544', 'FullControl', $inherit), @('S-1-5-32-568', 'ReadAndExecute', 'None'))) {
        if ($AdminOnly -and $r[0] -eq 'S-1-5-32-568') { continue }
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            [Security.Principal.SecurityIdentifier]$r[0], $r[1], $r[2], 'None', 'Allow')))
    }
    $acl
}
# Created with the locked ACL in one call: locked a moment later, a user could already hold it open or have made it a junction.
# A folder that already exists (CrowdSec or another bouncer made it) is left as it is: replacing its ACL would cut off
# sibling bouncers' services that read their config through an inherited entry. Our config has its own protected ACL,
# an admin owner and the link checks, which do not depend on the folder's ACL.
function New-LockedDirectory([string]$Path) {
    $acl = Get-LockedAcl -Directory
    if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]$Path, $acl) }
    else { [IO.Directory]::CreateDirectory($Path, $acl) | Out-Null }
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
if (-not (Test-Path -LiteralPath (Split-Path $ConfigDir))) {
    New-Item -ItemType Directory -Force (Split-Path $ConfigDir) | Out-Null
    if ($locked) { Lock-CrowdsecFolder $CrowdsecRoot }
}
New-LockedDirectory $ConfigDir
# Again: a user may have created the folder, or its missing parent, since the first check. Ours are owned by Administrators.
Assert-NoLink (Split-Path $ConfigDir)
Assert-TrustedOwner (Split-Path $ConfigDir) 'folder'
Assert-TrustedOwner $ConfigDir 'folder'
Assert-NoLink $ConfigDir
# Others who may delete or rename files there, or the folder itself (also a new one) through its parent, can remove our
# config (locked or not): the module then passes everything.
$weak = @(foreach ($d in $ConfigDir, (Split-Path $ConfigDir)) {
    (Get-Acl -LiteralPath $d).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { Test-WeakAce $_ } |
        ForEach-Object { "$($_.IdentityReference.Value) on $d" } })
if ($weak) { throw "These entries let others delete or rename files in $ConfigDir, so they could remove this bouncer's config and turn it off: $($weak -join '; '). Remove them (other bouncers there need only read access) and rerun." }
Assert-NoLink $ConfigDir, $ConfigPath
# Everything from here to the scheduled task is one transaction: record what exists now, and the catch
# block below puts back whatever was changed (config bytes, Event Log keys, IIS config, DLLs, hub script).
# A single token: an empty key (whitespace-only file) makes the module pass everything; a newline or '#' breaks the config.
function Assert-ApiKey([string]$Key, [string]$From) {
    # -c: with IgnoreCase, [A-Za-z] also matches U+212A (Kelvin) and U+0130.
    if ($Key -cnotmatch '\A[A-Za-z0-9+/=_-]+\z') { throw "$From does not hold a single-line API key." }
}
# One request with the headers the module sends (logic.cpp). Returns the HTTP status, or 0 when nothing answers.
function Get-AppsecStatus([string]$Url, [string]$Key) {
    $resp = $null
    try {
        $req = [Net.WebRequest]::Create($Url)
        $req.Proxy = $null  # like the module: straight to AppSec
        $req.AllowAutoRedirect = $false
        $req.KeepAlive = $false  # a new connection each time: an open one would not show that the port guard refuses new ones
        $req.Timeout = 5000
        foreach ($h in @(@('Ip', '127.0.0.1'), @('Uri', '/'), @('Host', 'localhost'), @('Verb', 'GET'), @('Api-Key', $Key))) {
            $req.Headers.Add("X-Crowdsec-Appsec-$($h[0])", $h[1])
        }
        $resp = $req.GetResponse()
    } catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }  # PowerShell wraps it
        if ($e -and $e.Response) { $resp = $e.Response } else { return 0 }
    }
    try { [int]$resp.StatusCode } finally { $resp.Close() }
}
# The addresses of this server a plain-http URL leads to. None for another host, and for https, where the certificate says who answers.
# The hub script gets this function and the next one too.
function Get-LocalAddress([string]$Url) {
    $u = [Uri]$Url
    if ($u.Scheme -ne 'http') { return }
    try { $ips = [Net.Dns]::GetHostAddresses($u.DnsSafeHost) } catch { return }
    foreach ($a in $ips) { if ([Net.IPAddress]::IsLoopback($a) -or "$a" -in @(Get-NetIPAddress | ForEach-Object { $_.IPAddress })) { "$a" } }
}
# Who listens there: 'crowdsec' for the running CrowdSec service, by PID (a stopped one has PID 0), else that process. Without the port guard any account
# can take the port while CrowdSec is down; it then gets the API key and every request, and can answer 'allow'. A socket that is only bound counts
# too: it keeps CrowdSec off the port and can listen later.
# shortcut: Windows Server does not list such a socket (Windows 11 does); with the guard it gets no connection, and AppSec is reported as not answering.
function Get-AppsecListener([string]$Url) {
    $ips = @(Get-LocalAddress $Url) + '0.0.0.0', '::'
    if ($ips.Count -eq 2) { return }
    try { $rows = @(Get-NetTCPConnection -LocalPort ([Uri]$Url).Port -ErrorAction Stop) }
    catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { return }; throw }
    $csPid = [int](Get-CimInstance Win32_Service -Filter "Name='crowdsec'").ProcessId
    foreach ($id in $rows | Where-Object { "$($_.State)" -in 'Listen', 'Bound' -and $_.LocalAddress -in $ips } | ForEach-Object { [int]$_.OwningProcess } | Select-Object -Unique) {
        if ($csPid -and $id -eq $csPid) { 'crowdsec'; continue }
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$id"
        $o = try { Invoke-CimMethod -InputObject $p -MethodName GetOwner } catch { $null }
        "PID $id ($(if ($id -eq 4) { 'an application that listens through http.sys, see netsh http show servicestate' } else { "$($p.Name), account $($o.Domain)\$($o.User)" }))"
    }
}
# The program the port guard lets listen, then why there is no guard. Only for a plain http AppSec of this server that is the CrowdSec service itself:
# for any other the guard would keep the real AppSec off its port.
function Get-GuardProgram([string]$Url) {
    if ($AllowOtherAppsecProcess) { return '', '-AllowOtherAppsecProcess' }
    if (-not (Get-LocalAddress $Url)) { return '', "$Url uses https or is on another server" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='crowdsec'"
    if (-not $svc) { return '', 'there is no CrowdSec service' }
    if ($svc.StartName -notin 'LocalSystem', 'NT AUTHORITY\SYSTEM') { return '', "the CrowdSec service runs as $($svc.StartName), not as SYSTEM" }
    if ($svc.PathName -notmatch '^\s*(?:"([A-Za-z]:\\[^"]*\\crowdsec\.exe)"|([A-Za-z]:\\.*?\\crowdsec\.exe)(?=\s|$))') { return '', "the CrowdSec service runs $($svc.PathName), not crowdsec.exe" }
    "$($Matches[1])$($Matches[2])", ''
}
# 5.1 compiles with csc.exe in the TMP folder, for SYSTEM one where any user can add files: in the Windows folder only administrators can.
function Add-NativeType([string]$Code) {
    $tmp = $env:TMP
    try { $env:TMP = $WinDir; Add-Type -TypeDefinition $Code } finally { $env:TMP = $tmp }
}
# The port guard is code of the module DLL (src\port_guard.cpp).
$GuardCode = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class CsbPortGuard {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr LoadLibraryEx(string file, IntPtr zero, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)] static extern IntPtr GetProcAddress(IntPtr dll, string name);
    [DllImport("kernel32.dll")] static extern bool FreeLibrary(IntPtr dll);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)] delegate uint GetFn(out ushort port, StringBuilder program, uint size);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)] delegate uint AddFn(ushort port, string program);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate uint RemoveFn();
    // Loaded for one call only: a loaded file cannot be deleted or replaced.
    static void Call(string file, string name, Type type, Func<Delegate, uint> run) {
        IntPtr dll = LoadLibraryEx(file, IntPtr.Zero, 0x800);  // LOAD_LIBRARY_SEARCH_SYSTEM32, for the DLLs it imports
        if (dll == IntPtr.Zero) throw new Win32Exception();
        try {
            IntPtr at = GetProcAddress(dll, name);
            if (at == IntPtr.Zero) throw new Win32Exception();
            uint e = run(Marshal.GetDelegateForFunctionPointer(at, type));
            if (e != 0) throw new Win32Exception((int)e, string.Format("{0}: 0x{1:X8} {2}", name, e, new Win32Exception((int)e).Message));
        } finally { FreeLibrary(dll); }
    }
    // Port and program, or null when there is no guard.
    public static object[] Get(string file) {
        ushort port = 0;
        StringBuilder program = new StringBuilder(32768);
        Call(file, "GetPortGuard", typeof(GetFn), f => ((GetFn)f)(out port, program, (uint)program.Capacity));
        return port == 0 ? null : new object[] { (int)port, program.ToString() };
    }
    public static void Add(string file, int port, string program) { Call(file, "AddPortGuard", typeof(AddFn), f => ((AddFn)f)(checked((ushort)port), program)); }
    public static void Remove(string file) { Call(file, "RemovePortGuard", typeof(RemoveFn), f => ((RemoveFn)f)()); }
}
'@
# Called in a copy next to the installed DLL, where only administrators can write: the installed one is replaced below, and others may write to -SourceDir.
$GuardDll = "$($Targets[0].dst).guard"
function Test-GuardDll([byte[]]$Bytes) { [Text.Encoding]::ASCII.GetString($Bytes).Contains('AddPortGuard') }
# The guard that is there now, as port and program, or nothing.
function Get-PortGuard([byte[]]$DllBytes) {
    Add-NativeType $GuardCode
    [IO.File]::WriteAllBytes($GuardDll, $DllBytes)
    [CsbPortGuard]::Get($GuardDll)
}
# $Port 0 removes it.
function Set-PortGuard([int]$Port, [string]$Program) { if ($Port) { [CsbPortGuard]::Add($GuardDll, $Port, $Program) } else { [CsbPortGuard]::Remove($GuardDll) } }
# How many requests AppSec takes at once: 'routines' of the one appsec source on this port (missing or 0 is 1, as in CrowdSec), at most what the
# module takes. Nothing when that cannot be told. CrowdSec's files are only read.
# shortcut: finds plain 'key: value' lines at the start of a line; use a YAML parser if installs write their sources another way.
function Get-AppsecRoutine([int]$Port) {
    $files = @(Get-CrowdsecSetting 'acquisition_path')
    $dir = Get-CrowdsecSetting 'acquisition_dir'
    if ($dir) { $files += @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.yaml', '.yml' } | ForEach-Object { $_.FullName }) }
    $found = @(foreach ($f in $files | Select-Object -Unique) {
        if (-not [IO.File]::Exists($f)) { continue }
        foreach ($doc in [regex]::Split([IO.File]::ReadAllText($f), '(?m)^---.*$')) {
            if ($doc -cnotmatch '(?m)^source[ \t]*:[ \t]*["'']?appsec["'']?[ \t]*(#.*)?\r?$') { continue }
            $addr = [regex]::Match($doc, '(?m)^listen_addr[ \t]*:[ \t]*["'']?([^"''\s#]+)').Groups[1].Value
            if (-not $addr -and $doc -cnotmatch '(?m)^listen_socket[ \t]*:') { $addr = '127.0.0.1:7422' }
            if (-not $addr.EndsWith(":$Port", [StringComparison]::Ordinal)) { continue }
            $n = if ($doc -cmatch '(?m)^routines[ \t]*:[ \t]*([^\s#]*)') { $Matches[1] } else { '1' }
            if ($n -cmatch '\A[0-9]{1,9}\z') { [Math]::Min([Math]::Max([int]$n, 1), 1024) } else { 0 }
        }
    })
    if ($found.Count -eq 1 -and $found[0]) { $found[0] }
}
$fileKey = $null
if ($ApiKeyFile) {
    $fileKey = ([string](Get-Content -Raw -LiteralPath $ApiKeyFile)).Trim()
    Assert-ApiKey $fileKey $ApiKeyFile
}
$configExisted = Test-Path -LiteralPath $ConfigPath
$prevConfig = $null
$prevAcl = $null
if ($configExisted) {
    Assert-TrustedOwner $ConfigPath 'config'
    # Someone who could write to it may still hold it open, and our ACL would not shut that handle out. The module refuses
    # such a file too (TrustedConfigFile, same rights).
    $writers = @(foreach ($r in (Get-Acl -LiteralPath $ConfigPath).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $trusted -and ([int64]$r.FileSystemRights -band 0x500D0006L)) { $r.IdentityReference.Value }
    })
    if ($writers) { throw "$ConfigPath (kept) can be changed by others ($($writers -join ', ')), who may still hold it open. Check its content, delete it and rerun: a new one is written." }
    $prevConfig = [IO.File]::ReadAllBytes($ConfigPath)  # exact bytes, also of an empty file
    $prevText = Get-KeptConfigText $prevConfig
    # No cmdlet pipelines over config text: with Module Logging on, event 4103 records their input (the api_key line).
    $urls = @(@(Get-ConfigValue $prevText 'appsec_url') -match '^https?://')
    $cfgUrl = if ($urls) { $urls[-1] } else { 'http://127.0.0.1:7422/' }  # logic.h default
    $cfgKey = @(Get-ConfigValue $prevText 'api_key')
    # The module uses the last api_key line; none (misspelled, bad quoting, a UTF-16 file) or a blank one makes it pass everything.
    if (-not $cfgKey) { throw "$ConfigPath (kept) has no api_key line the module can read (it reads UTF-8 only). Fix it in place and rerun (do not delete it: until a config exists again, a user may plant one the app pools load)." }
    Assert-ApiKey $cfgKey[-1] "The last api_key line of $ConfigPath (kept)"
    $key = $cfgKey[-1]  # tested against AppSec at the end
    # A kept config keeps its key and URL: ignoring a different explicit one would leave a stale key that fails open.
    # The same values (a redeploy that passes them every time) are fine.
    $ignored = @()
    if ($PSBoundParameters.ContainsKey('AppsecUrl') -and $AppsecUrl -cne $cfgUrl) { $ignored += 'AppsecUrl' }
    if ($fileKey -and -not ($cfgKey -and $fileKey -ceq $cfgKey[-1])) { $ignored += 'ApiKeyFile' }
    if ($ignored) { throw "$ConfigPath exists and is kept, but holds a different value than -$($ignored -join ' and -'). Edit api_key/appsec_url in it and rerun." }
    $bad = @(Get-ConfigProblem $prevText)
    if ($bad) { throw "$ConfigPath (kept) has lines the module skips. Fix them in place and rerun (install.ps1 -ValidateConfig checks them):`n  $($bad -join "`n  ")" }
    if ($cfgUrl -match '^http:' -and -not (Test-LoopbackUrl $cfgUrl)) { Write-Warning "appsec_url in $ConfigPath (kept) $clearText. Use https://." }
    $failAction = @(Get-ConfigValue $prevText 'appsec_failure_action')
    if ($Enforce -and $failAction -and $failAction[-1] -eq 'passthrough') { Write-Warning "$ConfigPath (kept) has appsec_failure_action: passthrough: with -Enforce, small requests still pass uninspected while AppSec is down or rejects the key. Set it to ban to block them." }
    if ($Enforce -and @(Get-ConfigValue $prevText 'body_limit_action')[-1] -ne 'block') { Write-Warning "$ConfigPath (kept): body_limit_action is not block: with -Enforce, what a body holds past max_body_bytes still passes uninspected, so padding hides a payload. Set it to block, with an override for paths that take larger uploads." }
    $AppsecUrl = $cfgUrl  # the reachability check at the end tests the URL the module will use
}
# Again, now that a new config is certain: a user could have planted something at its path to skip the first refusal, and removed it.
elseif ($insecureUrl) { throw $insecureText }
# Before anything of IIS or the config changes: the module sends the API key and every request to whoever listens there.
$foreign = @(if (-not $AllowOtherAppsecProcess) { Get-AppsecListener $AppsecUrl }) -ne 'crowdsec'
if ($foreign) {
    throw "The process that listens on $AppsecUrl is not the running CrowdSec service: $($foreign -join ', '). It would get the API key and every request, and could allow them all. " +
        "If you do not know it, stop it, start CrowdSec and rerun. If it is your AppSec (Docker, WSL, a service wrapper), use https for appsec_url, or accept the risk with -AllowOtherAppsecProcess."
}
if ($AllowOtherAppsecProcess) { Write-Warning "-AllowOtherAppsecProcess: not checked who listens on $AppsecUrl. That process gets the API key and every request, and can allow them all." }
$routines = if (-not $planted -and (Test-LoopbackUrl $AppsecUrl)) { [int](Get-AppsecRoutine ([Uri]$AppsecUrl).Port) } else { 0 }  # 0: not known, and off in the module
# The key goes into a file created with the locked ACL (CreateNew): no handle opened under an inherited ACL can
# exist on it, not even one with only WRITE_DAC, and a file someone else created first makes this fail.
function New-LockedFile([string]$Path, [byte[]]$Bytes) {
    $acl = Get-LockedAcl
    $fs = if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create([IO.FileInfo]$Path, 'CreateNew', 'Write', 'None', 4096, 'None', $acl) }
          else { New-Object IO.FileStream($Path, 'CreateNew', 'Write', 'None', 4096, 'None', $acl) }
    try { $fs.Write($Bytes, 0, $Bytes.Length) } finally { $fs.Dispose() }
}
# w3wp opens the config (sharing read only) when a worker starts: retry a sharing violation for a few seconds.
function Write-ConfigFile([string]$Path, [byte[]]$Bytes) {
    for ($i = 1; ; $i++) {
        try { [IO.File]::WriteAllBytes($Path, $Bytes); return }
        catch [IO.IOException] { if ($i -ge 10 -or $_.Exception.HResult -ne -2147024864) { throw } }  # 0x80070020
        Start-Sleep -Milliseconds 300
    }
}
$utf8 = New-Object Text.UTF8Encoding $false  # as File.WriteAllText
$logOnly = if ($Enforce) { 'false' } else { 'true' }
$bodyLimit = if ($Enforce) { 'block' } else { 'log' }
# The module reads 'key: value' lines, key trimmed and case-insensitive; a missing log_only means true.
function ConvertTo-LogOnlyFalse([string]$Text) {
    # A line starts after CR or LF, as in ParseConfig: (?m)^ would miss one after a lone CR.
    $re = '(?i)(?<=^|[\r\n])[ \t]*log_only[ \t]*:[^\r\n]*'
    $n = [regex]::Matches($Text, $re).Count
    if ($n -gt 1) { throw "$ConfigPath has $n log_only lines; keep one and rerun." }
    if ($n -eq 1) { return [regex]::Replace($Text, $re, 'log_only: false') }
    return $Text.TrimEnd() + "`r`nlog_only: false`r`n"
}
# The config copy: SYSTEM and Administrators full, IIS_IUSRS read, nothing inherited, as the file (it holds the API key).
function Get-CopySecurity {
    $acl = New-Object Security.AccessControl.RegistrySecurity
    $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($r in @('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-568', 'ReadKey')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule([Security.Principal.SecurityIdentifier]$r[0], $r[1], 'Allow')))
    }
    $acl
}
# No cmdlet gets the bytes (Module Logging).
function Get-ConfigCopy {
    $h = [Microsoft.Win32.RegistryKey]::OpenBaseKey($CopyHive, 'Registry64')
    try {
        $k = $h.OpenSubKey($CopyKey)
        if ($k) { try { , $k.GetValue('Config') } finally { $k.Dispose() } }
    } finally { $h.Dispose() }
}
# Created with its ACL in one call; one that exists gets owner and ACL set again first. $null removes the key.
function Set-ConfigCopy($Bytes) {
    $h = [Microsoft.Win32.RegistryKey]::OpenBaseKey($CopyHive, 'Registry64')
    try {
        if ($null -eq $Bytes) { $h.DeleteSubKeyTree($CopyKey, $false); return }
        $acl = Get-CopySecurity
        $k = $h.CreateSubKey($CopyKey, 'ReadWriteSubTree', $acl)
        try { $k.SetAccessControl($acl); $k.SetValue('Config', [byte[]]$Bytes, 'Binary') } finally { $k.Dispose() }
    } finally { $h.Dispose() }
}
$evRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog'
$logKey = "$evRoot\CrowdSec IIS Bouncer"
$evKeys = "$evRoot\Application\crowdsec-iis-bouncer", $logKey
function Invoke-AppCmd {
    $out = & $AppCmd @args 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "appcmd $($args -join ' ') failed ($LASTEXITCODE): $out" }
}
function Remove-AppCmdEntry($section, $n) {  # idempotent: a missing entry is not an error
    try { & $AppCmd set config /section:$section "/-[name='$n']" /commit:apphost 2>&1 | Out-Null }
    catch { Write-Verbose "no $section entry '$n' to remove" }  # 5.1 + Stop throws on appcmd's stderr
}
# The way back after an upgrade: the replaced DLLs, laid out as a -SourceDir. Both or none, and not when this run installed
# the same DLLs again (that would lose the older ones). In the locked install folder, whose ACL the new folders inherit.
function Save-PreviousDll($Targets, [string]$Dir) {
    try {
        $changed = $false
        foreach ($t in $Targets) {
            if (-not (Test-Path -LiteralPath $t.bak)) { return }
            if ((Get-FileHash -LiteralPath $t.bak).Hash -ne (Get-FileHash -LiteralPath $t.dst).Hash) { $changed = $true }
        }
        if (-not $changed) { return }
        if (Test-Path -LiteralPath $Dir) { Remove-Item -LiteralPath $Dir -Recurse -Force }
        foreach ($t in $Targets) {
            New-Item -ItemType Directory -Force (Join-Path $Dir $t.arch) | Out-Null
            [IO.File]::WriteAllBytes((Join-Path $Dir "$($t.arch)\crowdsec-iis-bouncer.dll"), [IO.File]::ReadAllBytes($t.bak))
        }
        Write-Host "Kept the replaced DLLs; to go back: install.ps1 -SourceDir `"$Dir`""
    } catch { Write-Warning "Could not keep the replaced DLLs in $Dir (do not install from it). $_" }
}
# Bouncers registered in CrowdSec besides ours, from 'cscli bouncers list -o raw' (CSV). CrowdSec adds 'name@ip' entries
# itself for a key used from a second address.
function Get-OtherBouncer([string]$Csv) {
    @(ConvertFrom-Csv $Csv | ForEach-Object { $_.name } | Where-Object { $_ -and $_ -notmatch '^crowdsec-iis-bouncer(@|$)' })
}
# Sites where IIS accepts WebSocket connections: the role service is installed and not switched off for them (it is on by default).
# $ServerManager: a Microsoft.Web.Administration.ServerManager, only read.
function Get-WebSocketSite($ServerManager) {
    if (-not @($ServerManager.GetApplicationHostConfiguration().GetSection('system.webServer/globalModules').GetCollection() | Where-Object { $_['name'] -eq 'WebSocketModule' })) { return }
    foreach ($s in $ServerManager.Sites) {
        # A web.config IIS cannot read: listed, since nothing shows that it is off.
        $on = try { $ServerManager.GetWebConfiguration($s.Name).GetSection('system.webServer/webSocket')['enabled'] } catch { $true }
        if ($on) { $s.Name }
    }
}
# Backups stay in admin-only places (inetsrv\backup, inetsrv, the locked install folder), not in the bouncers folder (a kept one
# keeps its ACL, which may let users replace a file there for the rollback to reg-import as SYSTEM) and never in TEMP: when
# run as SYSTEM, TEMP is C:\Windows\Temp, where any user can pre-create a folder and plant a file for the
# rollback to copy in.
$Backup = "crowdsec-iis-bouncer-$([guid]::NewGuid())"
$hubScript = Join-Path $InstallDir 'hub-upgrade.ps1'
$evSaved = @{}  # Event Log key -> its reg export; no entry when the key did not exist
$bouncerAdded = $guardTouched = $configTouched = $copyTouched = $evTouched = $backedUp = $dllsTouched = $hubTouched = $false
$prevGuard = $null
$installDirExisted = $true  # until step 3 looks: the rollback removes the folder only if this run created it
$iisStopped = $false
$iisDown = $null
$anchor = $null
$oldTaskXml = $null  # set while the old hub task is removed and the new one is not registered yet
$installed = $false
$failed = @()
try {
    $anchor = Open-FolderAnchor $ConfigDir  # until the rollback is over: every step below goes through this folder's path
    Assert-TrustedOwner $ConfigDir 'folder'
    # The port guard before anything else: from here on no other process can take a local AppSec port while CrowdSec is down.
    $guardProgram, $noGuard = Get-GuardProgram $AppsecUrl
    $guardBytes = $Targets[0].bytes
    if (-not (Test-GuardDll $guardBytes) -and (Test-Path -LiteralPath $Targets[0].dst)) { $guardBytes = [IO.File]::ReadAllBytes($Targets[0].dst) }  # going back to a DLL from before v0.5.0
    if (-not (Test-GuardDll $guardBytes)) { Write-Warning 'The port guard was not looked at: these DLLs are from before v0.5.0 and do not have it. One that an earlier run added stays (uninstall.ps1 removes it).' }
    else {
        try { $prevGuard = Get-PortGuard $guardBytes }
        catch {
            if ($guardProgram) { throw "The port guard, which keeps other processes off the AppSec port, cannot be added: $_ It needs the Base Filtering Engine service (BFE). To install without it, pass -AllowOtherAppsecProcess: any account can then take the port while CrowdSec is down." }
            Write-Warning "Could not check for a port guard from an earlier run: $_ If there is one, it lets only crowdsec.exe as SYSTEM listen on the port it was made for. Start the Base Filtering Engine service (BFE) and rerun."
        }
        if ($guardProgram) {
            $guardPort = ([Uri]$AppsecUrl).Port
            $answered = Get-AppsecStatus $AppsecUrl 'port-guard-test'  # not the key: any status means that it answers
            $guardTouched = $true
            Set-PortGuard $guardPort $guardProgram
            # Again: someone may have taken the port since the first look, and keeps it.
            $foreign = @(Get-AppsecListener $AppsecUrl) -ne 'crowdsec'
            if ($foreign) { throw "Another process took the AppSec port ($AppsecUrl) before the port guard was there: $($foreign -join ', '). If you do not know it, stop it, start CrowdSec and rerun." }
            if ($answered -and -not (Get-AppsecStatus $AppsecUrl 'port-guard-test')) { throw "AppSec answered on $AppsecUrl, and no longer does with the port guard: Windows does not take its process for $guardProgram running as SYSTEM. Check the path of the CrowdSec service, or pass -AllowOtherAppsecProcess to install without the guard." }
            Write-Host "Port guard: only $guardProgram running as SYSTEM can listen on TCP port $guardPort. After you move CrowdSec or change its AppSec port, rerun this script, then restart CrowdSec."
        } else {
            if ($prevGuard) { $guardTouched = $true; Set-PortGuard 0 '' }
            Write-Host "No port guard: $noGuard.$(if ($prevGuard) { " Removed the one for $($prevGuard[1]) on TCP port $($prevGuard[0])." })"
        }
    }
    # 2. Config (kept if it already exists).
    $text = $null
    if ($configExisted) {
        Write-Host "Keeping existing config $ConfigPath"
    } else {
        if ($ApiKeyFile) {
            $key = $fileKey
        } else {
            Assert-CrowdsecFile  # again: files can be added at any time, and a config planted at the first check skipped it
            # Own pipes: 5.1 + Stop (ISE, remoting) would throw on cscli's stderr before $bouncerAdded is set,
            # and its error text is kept apart from the key on stdout.
            $psi = New-Object Diagnostics.ProcessStartInfo $Cscli, 'bouncers add crowdsec-iis-bouncer -o raw'
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $psi.RedirectStandardError = $true
            $p = [Diagnostics.Process]::Start($psi)
            $errRead = $p.StandardError.ReadToEndAsync()
            $key = $p.StandardOutput.ReadToEnd().Trim()
            $p.WaitForExit()
            if ($p.ExitCode -eq 0) { $bouncerAdded = $true }  # deleted again on rollback
            if ($p.ExitCode -ne 0 -or -not $key) {
                $e = $errRead.Result.Trim()
                $hint = if ($e -match 'already exist') { "The bouncer exists without this config: run 'cscli bouncers delete crowdsec-iis-bouncer', or pass -ApiKeyFile with its key." } else { 'Pass -ApiKeyFile instead.' }
                throw "cscli bouncers add failed ($($p.ExitCode)): $e $hint"
            }
            Assert-ApiKey $key 'cscli bouncers add'
        }
        $text = @"
# CrowdSec IIS AppSec bouncer. Recycle the app pools (or iisreset) after editing.
appsec_url: $AppsecUrl
api_key: $key
appsec_timeout_ms: 200
# ban | passthrough : what to do when AppSec is down or rejects the key. With log_only: false, a timeout, or any failure
# on a request that sends AppSec more than 16 KB, blocks with either value; with log_only: true nothing is blocked
appsec_failure_action: ban
# true: only log what would be blocked (event log "CrowdSec IIS Bouncer")
log_only: $logOnly
# the first max_body_bytes of each request body are inspected
max_body_bytes: 65536
# how many requests AppSec takes at once: 'routines' of its source in CrowdSec's acquis.yaml, change both together. One client then cannot
# fill AppSec for everyone. 0 is off. With several app pools, divide it by their number: each counts for itself
appsec_routines: $routines
# pass | log | block : a longer body whose inspected part is clean. Set it to block when you set log_only: false, or padding
# takes a payload past the inspected part. Allow larger uploads for one path with an override (last lines of this file):
# a larger max_body_bytes, which also needs a higher appsec_timeout_ms above (for all paths, several seconds per MB: a
# timeout blocks), or body_limit_action=log, which leaves the rest uninspected and takes no more time
body_limit_action: $bodyLimit
# full | names | none : how much of the query string events show (values may be tokens or personal data)
log_query: names
# Behind a load balancer or reverse proxy: its addresses, and the header it puts the client's address in
# trusted_proxies: 10.0.0.0/8, 192.0.2.10
# client_ip_header: X-Forwarded-For
# Other settings for one site or path (repeat the line for more)
# override: site=Default Web Site; path=/api/upload; log_only=true
# override: path=/api/import; max_body_bytes=1048576
# override: path=/files/upload; body_limit_action=log
"@
        Assert-NoLink $ConfigDir
        New-LockedFile $ConfigPath $utf8.GetBytes($text)
        $configTouched = $true  # only now: whatever else is at the path (CreateNew failed) is not ours to delete
    }
    # Always (re)apply owner and ACL, also on a pre-existing file. A handle opened on a kept config before
    # this already had access to the same key; the -Enforce edit below adds nothing it could not read.
    Assert-NoLink $ConfigDir, $ConfigPath
    if ($configExisted) { $prevAcl = Get-Acl -LiteralPath $ConfigPath }  # for the rollback
    Set-LockedAcl $ConfigPath
    Assert-NoLink $ConfigDir, $ConfigPath
    if (-not $text) {
        # From $prevText (UTF-8, one BOM stripped, as ParseConfig), not ReadAllText, whose BOM sniffing may decode differently.
        $edited = if ($Enforce) { ConvertTo-LogOnlyFalse $prevText } else { $prevText }
        # A kept config without the key gets it, like a new one: v0.4.0 did not write it. A value that is there, 0 too, stays.
        if ($routines -and -not @(Get-ConfigValue $prevText 'appsec_routines')) { $edited = "$($edited.TrimEnd())`r`nappsec_routines: $routines`r`n" }
        if ($edited -cne $prevText) {
            $configTouched = $true
            Write-ConfigFile $ConfigPath $utf8.GetBytes($edited)
        }
    }
    # Read back as ParseConfig does: UTF-8, one BOM stripped.
    $after = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($ConfigPath)) -replace "\A$([char]0xFEFF)", ''
    if ($text -or $Enforce) {
        # An operator, not Where-Object: Module Logging (event 4103) would record every line piped in, api_key too.
        $lines = @(($after -split '\r\n|\r|\n') -match '^[ \t]*log_only[ \t]*:')
        if ($lines.Count -ne 1 -or $lines[0] -notmatch "^[ \t]*log_only[ \t]*:[ \t]*$logOnly[ \t]*$") {
            throw "$ConfigPath does not hold exactly one 'log_only: $logOnly' line after writing it."
        }
        Write-Host "Set log_only: $logOnly in $ConfigPath"
    }
    # The api_key must survive the write: without one the module passes every request.
    $afterKey = @(Get-ConfigValue $after 'api_key')
    if (-not $afterKey -or $afterKey[-1] -cne $key) { throw "$ConfigPath no longer holds the api_key after writing it." }
    $bad = @(Get-ConfigProblem $after)
    if ($bad) { throw "$ConfigPath has lines the module skips after writing it: $($bad -join '; ')" }
    # The copy only now that the file is valid and in place, and before anything below recycles an app pool.
    $prevCopy = Get-ConfigCopy
    $copyTouched = $true
    Set-ConfigCopy ([IO.File]::ReadAllBytes($ConfigPath))

    # 3. Event Log source in its own log, so a flood of attacker-triggered events cannot wrap the shared
    #    Application log; with the .NET message DLL so events read as plain text. A source can live in one
    #    log only: drop the Application one from earlier installs. Both keys are exported first for the rollback.
    $installDirExisted = Test-Path -LiteralPath $InstallDir
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Assert-NoLink $InstallDir
    Assert-TrustedOwner $InstallDir 'folder'  # its creator may hold a WRITE_DAC handle that Set-LockedAcl does not revoke
    Set-LockedAcl $InstallDir -Directory
    foreach ($k in $evKeys) {
        if (-not (Test-Path $k)) { continue }
        $f = Join-Path $InstallDir "eventlog-backup-$([guid]::NewGuid()).reg"
        & $RegExe export ($k -replace '^HKLM:', 'HKLM') $f /y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg export $k failed ($LASTEXITCODE)" }
        $evSaved[$k] = $f
    }
    $evTouched = $true
    Remove-Item -Recurse -Force "$evRoot\Application\crowdsec-iis-bouncer" -ErrorAction SilentlyContinue
    New-Item -Force "$logKey\crowdsec-iis-bouncer" | Out-Null
    # 20 MB at least; a larger size an admin set (wevtutil sl /ms) is kept on a re-run. A DWORD of 2 GB or more may read as a negative Int32.
    $maxSize = (Get-ItemProperty $logKey -Name MaxSize -ErrorAction SilentlyContinue).MaxSize
    if ($null -eq $maxSize -or ($maxSize -ge 0 -and $maxSize -lt 20971520)) { New-ItemProperty -Force $logKey -Name MaxSize -PropertyType DWord -Value 20971520 | Out-Null }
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
    #    DLLs and registration change together: back up the installed DLLs and applicationHost.config first.
    Invoke-AppCmd add backup $Backup
    $backedUp = $true
    foreach ($t in $Targets) {
        Remove-Item -LiteralPath $t.bak -Force -ErrorAction SilentlyContinue  # stale copy, equal to the DLL (checked in step 1)
        if (Test-Path -LiteralPath $t.dst) { Copy-Item -LiteralPath $t.dst $t.bak -Force }
    }
    # A loaded module DLL cannot be overwritten: stop IIS while copying (started again in finally).
    # Only services running now must be running again afterwards: an admin may have stopped one on purpose.
    # With IIS already stopped nothing has the DLL loaded: no stop, and no start that would undo the admin's stop.
    $wasUp = @('WAS', 'W3SVC' | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -eq 'Running' })
    # iisreset /stop also stops FTP, logging, management and WAS-activated (net.tcp, MSMQ) services: restart exactly those that ran.
    $iisUp = @(Get-Service WAS, W3SVC, IISADMIN, FTPSVC, W3LOGSVC, WMSVC -ErrorAction SilentlyContinue | ForEach-Object { $_; $_.DependentServices } |
        Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    if ($wasUp -and ($Targets | Where-Object { Test-Path -LiteralPath $_.dst })) {
        Write-Warning 'Stopping IIS on the whole server to replace the DLLs: every site is down until it starts again below.'
        $iisStopped = $true  # also when /stop fails: it may have stopped some services
        & $IisReset /stop | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "iisreset /stop failed ($LASTEXITCODE)" }
    }
    $dllsTouched = $true
    foreach ($t in $Targets) { if (Test-Path -LiteralPath (Split-Path $t.dst)) { [IO.File]::WriteAllBytes($t.dst, $t.bytes) } }

    foreach ($n in $Name, "${Name}32") {  # ${Name}32: entry from earlier prototype installs
        Remove-AppCmdEntry system.webServer/modules $n
        Remove-AppCmdEntry system.webServer/globalModules $n
    }
    Invoke-AppCmd set config /section:system.webServer/globalModules "/+[name='$Name',image='%windir%\System32\inetsrv\crowdsec-iis-bouncer.dll']" /commit:apphost
    Invoke-AppCmd set config /section:system.webServer/modules "/+[name='$Name']" /commit:apphost
    # appcmd cannot set lockItem; Microsoft.Web.Administration can. Uninstall still removes it at apphost.
    Add-Type -Path (Join-Path $WinDir 'system32\inetsrv\Microsoft.Web.Administration.dll')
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
    Write-Host "Registered IIS module $Name (locked)"

    # 5. Daily hub update so new virtual-patching rules arrive without manual work. Last step of the
    #    transaction: if it fails, the previous task and hub script are put back and the whole install is rolled back.
    if ($NoHubTask) {
        # $oldTask is ours (SYSTEM, checked at the start). Last step too: a failure before it leaves the old task as it was.
        if ($oldTask) {
            Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
            Write-Host "Removed scheduled task '$TaskName' (-NoHubTask)"
        }
    } else {
        New-Item -ItemType Directory -Force $InstallDir | Out-Null
        # SYSTEM runs the hub script: folder and script get the admin-only ACL, whatever an existing folder had (not rolled back).
        Assert-NoLink $InstallDir, $hubScript
        Set-LockedAcl $InstallDir -Directory
        $hubExisted = Test-Path -LiteralPath $hubScript
        $prevHub = $null
        if ($hubExisted) { $prevHub = [IO.File]::ReadAllBytes($hubScript) }
        $hubTouched = $true
        # In single quotes there: a kept config's URL may hold one.
        $hubUrl = if (-not $AllowOtherAppsecProcess -and (Get-LocalAddress $AppsecUrl)) { [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($AppsecUrl) } else { '' }
        @"
# System folders only on PATH and for modules (SYSTEM runs this daily; see install.ps1).
`$env:Path = [Environment]::SystemDirectory + ';' + [IO.Path]::GetDirectoryName([Environment]::SystemDirectory) + ';' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0'
`$env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'
# Native stderr (cscli logs there) must never end the script, whatever the host's default.
`$ErrorActionPreference = 'Continue'
function Write-HubEvent([string]`$Message, [string]`$Type) {
    # Over about 31,800 characters the call fails, and a user can plant a file with an access list that long.
    if (`$Message.Length -gt 30000) { `$Message = `$Message.Substring(0, 30000) + ' [cut]' }
    Write-EventLog -LogName 'CrowdSec IIS Bouncer' -Source crowdsec-iis-bouncer -EventId 1005 -EntryType `$Type -Message "CrowdSec hub upgrade: `$Message"
}
function Stop-WithEvent([string]`$Message) { Write-HubEvent `$Message Error; exit 1 }
# See install.ps1. By default any user can add files to CrowdSec's folders, which cscli and crowdsec would read here as SYSTEM.
# shortcut: with -KeepCrowdsecAcl a user can still add one between a check and the command after it; install without it to end that.
function Lock-CrowdsecFolder {${function:Lock-CrowdsecFolder}}
function Get-UntrustedItem {${function:Get-UntrustedItem}}
function Get-LocalAddress {${function:Get-LocalAddress}}
function Get-AppsecListener {${function:Get-AppsecListener}}
`$locked = `$$("$locked".ToLower())
function Assert-CrowdsecFile {
    `$bad = @(try { Get-UntrustedItem '$CrowdsecRoot' `$locked } catch { "`$_" })
    if (`$bad) { Stop-WithEvent "skipped, because others than Administrators, SYSTEM and TrustedInstaller own or can change files that CrowdSec takes settings and rules from, or a link there leads elsewhere (`$(`$bad.Count) in all):``n  `$(`$bad[0..4] -join "``n  ")``nThe AppSec rules are not updated until this is fixed. $UntrustedHelp" }
}
# A server without egress would otherwise keep its old rules silently.
`$failed = 0
function Test-Hub([string]`$What) {
    if (`$LASTEXITCODE -eq 0) { return }
    `$script:failed = 1
    Write-HubEvent "cscli hub `$What failed (exit code `$LASTEXITCODE): the AppSec rules may be out of date. Run it by hand to see why (no internet access?)." Error
}
# Every night: a reinstalled CrowdSec may have made its folder anew.
if (`$locked) { try { `$said = Lock-CrowdsecFolder '$CrowdsecRoot' 3>&1; if (`$said) { Write-HubEvent "any user could change CrowdSec's folder until now. `$said" Warning } } catch { Stop-WithEvent "skipped, CrowdSec's folder could not be locked: `$_" } }
Assert-CrowdsecFile
`$bad = @(try { Get-UntrustedItem '$CrowdsecRoot' `$locked -LogFolder } catch { "`$_" })
if (`$bad) { Write-HubEvent "others than Administrators, SYSTEM and TrustedInstaller own or can change CrowdSec's log folder, or it is a link:``n  `$(`$bad -join "``n  ")``n$LogHelp The rules are updated all the same." Warning }
& '$Cscli' hub update
Test-Hub update
Assert-CrowdsecFile
& '$Cscli' hub upgrade
Test-Hub upgrade
Assert-CrowdsecFile
`$after = & '$Cscli' hub list -o raw | Out-String
`$listed = `$LASTEXITCODE -eq 0
Test-Hub list
`$after = `$after -replace ',update-available|"'  # a failed upgrade changes no rule (the quotes are only there with a comma)
# Every night, also when nothing changed: a config CrowdSec cannot load is reported until someone fixes it.
Assert-CrowdsecFile
& '$Crowdsec' -c '$CrowdsecConfig' -t *> `$null
if (`$LASTEXITCODE -ne 0) { Stop-WithEvent 'crowdsec -t rejects the config; CrowdSec was not restarted and runs the old rules, and it will not start again with this config. Fix it (cscli hub list, crowdsec -t), then restart CrowdSec.' }
# Restart CrowdSec only when it was last started with other rules: a restart leaves AppSec down for ~20 s (requests get
# appsec_failure_action). Not compared with the start of this run: an earlier one can have ended between the upgrade and the
# restart, or an admin upgraded by hand. No file yet: nobody knows, so once. No list: not every night, but once it works again.
`$loaded = "`$PSScriptRoot\hub-loaded.txt"
if (-not `$listed -or ([IO.File]::Exists(`$loaded) -and [IO.File]::ReadAllText(`$loaded) -ceq `$after)) { exit `$failed }
# Before the restart: if it cannot be written, every night would restart CrowdSec. Should this run end early, the next one restarts it.
try { [IO.File]::WriteAllText(`$loaded, 'restart due') } catch { Stop-WithEvent "CrowdSec was not restarted and runs the old rules, because `$loaded cannot be written: `$_ Fix that, and restart CrowdSec to load the new rules now." }
# Not Restart-Service: CrowdSec's stop can hang, and it would wait forever. After 60 s its own process (by PID) is killed.
`$svc = Get-Service crowdsec
try { if (`$svc.Status -notin 'Stopped', 'StopPending') { `$svc.Stop() } } catch { `$null = `$_ }  # no answer to the stop: wait, then kill
try { `$svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) }
catch {
    `$csPid = (Get-CimInstance Win32_Service -Filter "Name='crowdsec'").ProcessId
    if (`$csPid) { Stop-Process -Id `$csPid -Force }
    try { `$svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch { `$null = `$_ }  # the check below decides
}
try { `$svc.Start() } catch { `$null = `$_ }  # may already run again (service recovery): the check below decides
for (`$i = 0; `$i -lt 60 -and (Get-Service crowdsec).Status -ne 'Running'; `$i++) { Start-Sleep 1 }
if ((Get-Service crowdsec).Status -ne 'Running') { Stop-WithEvent 'CrowdSec did not start after the upgrade: AppSec is down and requests get appsec_failure_action.' }
# AppSec listens only some 20 s later, and without the port guard any account could take its port while it was down: AppSec then cannot start,
# and that process gets every request. Empty when AppSec is on another server, uses https, or with -AllowOtherAppsecProcess.
`$url = '$hubUrl'
if (`$url) {
    for (`$i = 0; `$i -lt 60; `$i++) {
        `$on = @(Get-AppsecListener `$url)
        if (`$on.Count -and -not (`$on -ne 'crowdsec')) { break }
        Start-Sleep 1
    }
    if (`$i -eq 60) { Stop-WithEvent "CrowdSec was restarted, but `$(if (`$on -ne 'crowdsec') { "another process listens on its AppSec address `${url}: `$((`$on -ne 'crowdsec') -join ', '). It gets the API key and every request, and can allow them all. If you do not know it, stop it, then restart CrowdSec." } else { "AppSec does not listen on `$url after 60 s: requests get appsec_failure_action. Check CrowdSec's log. If you moved CrowdSec, the port guard refuses it: rerun install.ps1, then restart CrowdSec." })" }
}
[IO.File]::WriteAllText(`$loaded, `$after)
Write-HubEvent 'CrowdSec was restarted and runs the upgraded rules.' Information
exit `$failed
"@ | Set-Content -Encoding UTF8 $hubScript
        Assert-NoLink $hubScript
        Set-LockedAcl $hubScript -AdminOnly  # an app pool that may read it could hold it open without sharing: the task would not start
        $action  = New-ScheduledTaskAction -Execute (Join-Path $WinDir 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$hubScript`""
        # Such a policy wins over -ExecutionPolicy, and the task then fails before the script can write an event.
        if (@(Get-ExecutionPolicy -List | Where-Object { "$($_.Scope)" -in 'MachinePolicy', 'UserPolicy' -and "$($_.ExecutionPolicy)" -in 'AllSigned', 'Restricted' })) {
            Write-Warning "Group Policy allows only signed scripts or none, so the daily task $TaskName cannot run and the AppSec rules will not be updated. Sign $hubScript after each run of install.ps1, or update the hub by hand."
        }
        # Each run starts at another random time, so an outage does not come at a fixed hour (it can still be noticed once it starts).
        $trigger = New-ScheduledTaskTrigger -Daily -At 3am -RandomDelay (New-TimeSpan -Hours 4)
        # A new task, not an update of the old one, which would keep the rights of whoever created it: v0.2.0 to v0.3.0 took over any
        # task of this name. No -Force: a task a user creates meanwhile makes this fail (rollback).
        if ($oldTask) {
            $xml = Export-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
            Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
            $oldTaskXml = $xml
        }
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest -ErrorAction Stop | Out-Null
        $oldTaskXml = $null
        Write-Host "Scheduled task '$TaskName' runs daily at a random time between 03:00 and 07:00"
    }
    $installed = $true
} catch {
    Write-Warning "Install failed, restoring what it changed: $_"
} finally {
    # The rollback and its report are here, not in catch: Ctrl+C (a pipeline stop) skips catch blocks, only finally runs.
    if (-not $installed) {
        $configRestored = $true
        if ($backedUp) {
            try { Invoke-AppCmd restore backup $Backup }
            catch { $configRestored = $false; $failed += "IIS config (appcmd restore backup $Backup)"; Write-Warning "Could not restore the IIS config. $_" }
        }
        # With the config not restored, globalModules may name the new DLL: deleting it would fail every app pool (503).
        if ($dllsTouched -and -not $configRestored) {
            $failed += @($Targets | Where-Object { Test-Path -LiteralPath $_.dst } | ForEach-Object { "$($_.dst) (kept, matches the IIS registration: run uninstall.ps1, or iisreset /stop, restore the IIS config backup, copy back $($_.bak) or delete it if there is no .bak, then start the IIS services)" })
        } elseif ($dllsTouched) {
            if (-not $iisStopped -and $wasUp) {  # fresh install: a recycled w3wp may have loaded the new DLL
                $iisStopped = $true
                & $IisReset /stop | Out-Null
                if ($LASTEXITCODE -ne 0) { Write-Warning "iisreset /stop failed ($LASTEXITCODE)" }
            }
            foreach ($t in $Targets) {
                try {
                    if (Test-Path -LiteralPath $t.bak) { Copy-Item -LiteralPath $t.bak $t.dst -Force }
                    elseif (Test-Path -LiteralPath $t.dst) { Remove-Item -LiteralPath $t.dst -Force }
                } catch { $failed += "$($t.dst) (copy back $($t.bak), or delete it if there is no .bak)"; Write-Warning "Could not restore $($t.dst). $_" }
            }
        }
        if ($hubTouched) {
            try {
                if ($hubExisted) { [IO.File]::WriteAllBytes($hubScript, $prevHub) }
                elseif (Test-Path -LiteralPath $hubScript) { Remove-Item -LiteralPath $hubScript -Force }
            } catch { $failed += "$hubScript (restore the previous version, or delete it if it was new)"; Write-Warning "Could not restore $hubScript. $_" }
        }
        if ($oldTaskXml) {
            try { Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Xml $oldTaskXml -User 'SYSTEM' -ErrorAction Stop | Out-Null }
            catch { $failed += "scheduled task '$TaskName' (rerun install.ps1, which creates it)"; Write-Warning "Could not put back the scheduled task '$TaskName'. $_" }
        }
        # Config not restored: the module may still be registered and loaded. Keep what it needs, as uninstall.ps1 does
        # while registered: without its Event Log keys it logs to the readable Application log, without its config it passes everything.
        if (-not $configRestored) {
            $why = 'kept, the IIS registration could not be restored: run uninstall.ps1'
            if ($evTouched) { $failed += @($evKeys | ForEach-Object { "Event Log key $_ ($why)" }) }
            if ($configTouched) { $failed += "$ConfigPath ($why)" }
            if ($copyTouched) { $failed += "config copy HKLM\$CopyKey ($why)" }
            if ($bouncerAdded) { $failed += "CrowdSec bouncer crowdsec-iis-bouncer ($why)" }
            if ($guardTouched) { $failed += "port guard as this run set it ($why)" }
        }
        if ($evTouched -and $configRestored) {
            foreach ($k in $evKeys) {
                try {
                    if (Test-Path $k) { Remove-Item -Recurse -Force $k }
                    if ($evSaved[$k]) {
                        # cmd /c: reg import reports success on stderr, which 5.1 + Stop would turn into an error.
                        # reg.exe unquoted (the Windows folder has no spaces): cmd /c strips the outer quotes of a line with more than two.
                        & $CmdExe /c "$RegExe import `"$($evSaved[$k])`" 2>nul" | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw "reg import $($evSaved[$k]) failed ($LASTEXITCODE)" }
                        Remove-Item -LiteralPath $evSaved[$k] -Force
                    }
                } catch { $failed += "Event Log key $k (reg import $($evSaved[$k]), or delete the key if no file is named)"; Write-Warning "Could not restore $k. $_" }
            }
        }
        # A folder this run created goes too, but only while empty (never a recursive delete): after the Event Log imports.
        if (-not $installDirExisted -and (Test-Path -LiteralPath $InstallDir -PathType Container) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) {
            try { Remove-Item -LiteralPath $InstallDir -Force } catch { Write-Warning "Could not remove the empty $InstallDir. $_" }
        }
        if ($configTouched -and $configRestored) {
            try {
                if ($configExisted) { Write-ConfigFile $ConfigPath $prevConfig }
                else {
                    # Only a regular file: a folder or link a user put there during the install is not ours (and
                    # Remove-Item on it prompts for a recursive delete, or throws).
                    $i = Get-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue
                    if ($i -and ($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint))) { $failed += "$ConfigPath is not a regular file (not created by this install): not deleted" }
                    elseif ($i) { [IO.File]::Delete($ConfigPath) }
                }
            } catch { $failed += "$ConfigPath (restore its previous content, or delete it if it was new)"; Write-Warning "Could not restore $ConfigPath. $_" }
        }
        if ($copyTouched -and $configRestored) {
            try { Set-ConfigCopy $prevCopy } catch { $failed += "config copy HKLM\$CopyKey (rerun install.ps1, or delete the key if this was the first install)"; Write-Warning "Could not restore the config copy. $_" }
        }
        if ($prevAcl -and $configRestored) {
            try { Assert-NoLink $ConfigPath; Set-Acl -LiteralPath $ConfigPath -AclObject $prevAcl }
            catch { $failed += "$ConfigPath ACL (restore it: it may now be readable by IIS_IUSRS)"; Write-Warning "Could not restore the ACL of $ConfigPath. $_" }
        }
        if ($bouncerAdded -and $configRestored) {  # its key was only in the config, which is gone again
            $bad = @(Get-UntrustedItem $CrowdsecRoot $locked)
            $out = if ($bad) { "not run, others can change files in $CrowdsecRoot" } else { & $CmdExe /c "`"$Cscli`" bouncers delete crowdsec-iis-bouncer 2>&1" | Out-String }
            if ($bad -or $LASTEXITCODE -ne 0) { $failed += "CrowdSec bouncer crowdsec-iis-bouncer (cscli bouncers delete crowdsec-iis-bouncer): $($out.Trim())" }
        }
        # Back to the guard of the earlier run, also for another port or program. A program that is gone makes that fail and changes nothing.
        if ($guardTouched -and $configRestored) {
            try { if ($prevGuard) { Set-PortGuard $prevGuard[0] $prevGuard[1] } else { Set-PortGuard 0 '' } }
            catch { $failed += "port guard (before: $(if ($prevGuard) { "$($prevGuard[1]) on TCP port $($prevGuard[0])" } else { 'none' }); this run's may still be there: rerun install.ps1, or uninstall.ps1 removes it)"; Write-Warning "Could not restore the port guard. $_" }
        }
    }
    Remove-Item -LiteralPath $GuardDll -Force -ErrorAction SilentlyContinue
    if ($anchor) { $anchor.Dispose() }
    if ($iisStopped) {
        # Not iisreset /start: it also starts services an admin had stopped. Start only what ran before.
        Start-Service $iisUp -ErrorAction SilentlyContinue
        $down = @($iisUp | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -ne 'Running' })
        if ($down) { $iisDown = "services not running: $($down -join ', ')" }
        else { Write-Host 'IIS started again' }
    }
    $kept = @()
    if ($backedUp) { $kept += "IIS config backup '$Backup' (appcmd restore backup $Backup)" }
    $kept += @($Targets | ForEach-Object { $_.bak } | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    $kept += @($evSaved.Values | Where-Object { Test-Path -LiteralPath $_ })
    if (-not $installed) {
        if ($iisDown) { $failed += "IIS did not start ($iisDown): start them with Start-Service" }
        if ($failed) { Write-Warning "ROLLBACK INCOMPLETE: restore these manually:`n  $($failed -join "`n  ")" }
        else { Write-Warning 'Install did not complete and was rolled back (see warnings above).' }
        if ($kept) { Write-Warning "Backups kept:`n  $($kept -join "`n  ")" }
    }
}
if (-not $installed) { exit 1 }
if ($iisDown) {
    Write-Warning "Installed, but IIS did not start ($iisDown). Start them with Start-Service. Backups kept:`n  $($kept -join "`n  ")"
    exit 1
}
# Commit: everything succeeded, drop the backups.
try { Invoke-AppCmd delete backup $Backup } catch { Write-Warning "Could not delete IIS config backup '$Backup'. $_" }
# Not when going back from it: 'previous' stays the good version, so running the same command again changes nothing.
$previous = Join-Path $InstallDir 'previous'
if ($SourceDir.TrimEnd('\') -ine $previous) { Save-PreviousDll $Targets $previous }
if ($NoHubTask) { Remove-Item -LiteralPath $hubScript -Force -ErrorAction SilentlyContinue }  # its task is gone
foreach ($f in @($Targets | ForEach-Object { $_.bak }) + @($evSaved.Values)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }

# log_only covers this module only: the alerts AppSec raises meanwhile can still become IP bans.
$log = if ($configExisted -and -not $Enforce) { @(Get-ConfigValue $prevText 'log_only') } else { @($logOnly) }
if ((-not $log -or $log[-1] -match '^(true|yes|1)$') -and (Test-Path $Cscli) -and -not (Get-UntrustedItem $CrowdsecRoot $locked)) {
    $others = @(Get-OtherBouncer (& $CmdExe /c "`"$Cscli`" bouncers list -o raw 2>nul" | Out-String))
    if ($others) { Write-Warning "log_only is true here, but CrowdSec has other bouncers ($($others -join ', ')): AppSec hits made meanwhile can still create IP bans, which those bouncers enforce." }
}

# What the module's per-client share of AppSec rests on. CrowdSec's files are never edited here: more routines cost it memory and start time.
$set = @(Get-ConfigValue $after 'appsec_routines')[-1]
$want = [Math]::Max(4, [Math]::Min([Environment]::ProcessorCount, 32))
$raise = "add or raise 'routines: $want' in the 'source: appsec' part of CrowdSec's acquis.yaml, restart CrowdSec, set appsec_routines to the same number in $ConfigPath and rerun this script. More routines cost CrowdSec memory and start time"
if (-not $routines -and -not [int]$set) { Write-Warning "appsec_routines is off, so one client that sends slow requests can delay AppSec for everyone: the number of AppSec's routines could not be read from CrowdSec's files on this server. Set appsec_routines in $ConfigPath to the 'routines' of your AppSec source (1 if it has none) and rerun this script." }
elseif ($routines -and -not [int]$set) { Write-Warning "appsec_routines is off (0) in $ConfigPath, so one client that sends slow requests can delay AppSec for everyone. AppSec has $routines routine(s) now. Set it to $routines$(if ($routines -lt $want) { ", or better $raise" } else { ' and rerun this script' })." }
elseif ($routines -and [int]$set -and [int]$set -gt $routines) { Write-Warning "appsec_routines is $set in $ConfigPath, but AppSec has only $routines routine(s): requests of one client can still queue up in AppSec. Set it to $routines at most, or $raise." }
elseif ($routines -and [int]$set -and [int]$set -lt $routines) { Write-Host "appsec_routines is $set in $ConfigPath and AppSec has $routines routines: right when about $([Math]::Ceiling($routines / [int]$set)) app pools share it, else requests wait for no reason (set it to $routines and rerun this script)." }
elseif ($routines -and [int]$set -and $routines -lt $want) { Write-Warning "AppSec takes only $routines request(s) at once, so a few slow requests can still delay everyone. To change that, $raise." }

# Messages on a WebSocket never pass a module, and AppSec judges HTTP requests only. Said, not changed: switching it off breaks sites that use it.
try {
    $sm = New-Object Microsoft.Web.Administration.ServerManager
    try { $ws = @(Get-WebSocketSite $sm) } finally { $sm.Dispose() }
    if ($ws) { Write-Warning "WebSocket is enabled for: $($ws -join ', '). The request that opens a WebSocket is inspected, the messages after it are not. For each site that does not need it, run: & `"$AppCmd`" set config `"<site>`" /section:system.webServer/webSocket /enabled:False /commit:apphost" }
} catch { Write-Warning "Could not check which sites have WebSocket enabled (messages on a WebSocket are not inspected). $_" }

# 6. Does AppSec answer, and accept the key? If not, every request gets appsec_failure_action, uninspected: never exit 0.
# Again who listens, right before the key goes there.
$foreign = @(if (-not $AllowOtherAppsecProcess) { Get-AppsecListener $AppsecUrl }) -ne 'crowdsec'
if ($foreign) {
    Write-Warning "Installed, but the process that now listens on $AppsecUrl is not the running CrowdSec service: $($foreign -join ', '). This script did not send it the API key, but the module sends it the key and every request. Stop it now, then start CrowdSec and rerun."
    exit 3
}
$code = Get-AppsecStatus $AppsecUrl $key
if ($code -eq 401) {
    Write-Warning "AppSec at $AppsecUrl rejected the api_key in $ConfigPath (401): no request is inspected. Put a valid bouncer key there ('cscli bouncers add'), then recycle the app pools."
    exit 1
}
if ($code -ne 200) {
    $why = if ($code -eq 0) { "nothing answers on $AppsecUrl. Set up the CrowdSec AppSec component (see README), or restart CrowdSec if you moved it or changed its AppSec port" } else { "AppSec at $AppsecUrl answered $code to a test request; check the CrowdSec AppSec setup" }
    Write-Warning "Installed, but requests are not being inspected: $why."
    exit 3
}
Write-Host "AppSec at $AppsecUrl accepts the API key"
Write-Host "Done. IIS recycles app pools on config change; new worker processes load the module."
exit 0
