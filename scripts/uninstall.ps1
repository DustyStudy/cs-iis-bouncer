#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Removes the CrowdSec AppSec bouncer module from IIS (run elevated).
.PARAMETER RemoveConfig
  Also delete the config file (it holds the API key) and the bouncer from CrowdSec.
#>
param([switch]$RemoveConfig)
$ErrorActionPreference = 'Stop'

$Name       = 'CrowdSecAppSecBouncer'
$InstallDir = Join-Path $env:ProgramFiles 'CrowdSec IIS Bouncer'
$ConfigPath = Join-Path $env:ProgramData 'CrowdSec\bouncers\crowdsec-iis-bouncer.yaml'
$AppCmd     = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
$Cscli      = Join-Path $env:ProgramFiles 'CrowdSec\cscli.exe'

$left = @()  # what could not be removed; listed at the end, with exit code 1
if (Test-Path $AppCmd) {
    $sections = 'system.webServer/modules', 'system.webServer/globalModules'
    foreach ($n in $Name, "${Name}32") {
        foreach ($s in $sections) {
            & $AppCmd set config "/section:$s" "/-[name='$n']" /commit:apphost | Out-Null
            # Non-zero also when the entry is already absent; the listing below decides.
            if ($LASTEXITCODE -ne 0) { Write-Verbose "appcmd removal of $n from $s exited $LASTEXITCODE" }
        }
    }
    foreach ($s in $sections) {
        $out = & $AppCmd list config "/section:$s" | Out-String
        if ($LASTEXITCODE -ne 0) { $left += "IIS module registration: could not list $s (appcmd exit $LASTEXITCODE)" }
        elseif ($out -match "name=`"$Name") { $left += "IIS module registration: $Name is still in $s" }
    }
    if (-not $left) { Write-Host 'Removed IIS module registration' }
}

# Removal errors (including 'not found') are suppressed; the checks afterwards decide.
Unregister-ScheduledTask -TaskName 'CrowdSec hub upgrade' -Confirm:$false -ErrorAction SilentlyContinue
if (Get-ScheduledTask -TaskName 'CrowdSec hub upgrade' -ErrorAction SilentlyContinue) { $left += "scheduled task 'CrowdSec hub upgrade'" }
# The bouncer's own log (its .evtx file stays in winevt\Logs) and the Application source of older installs.
foreach ($k in 'CrowdSec IIS Bouncer', 'Application\crowdsec-iis-bouncer') {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$k"
    Remove-Item -Recurse -Force $key -ErrorAction SilentlyContinue
    if (Test-Path $key) { $left += "Event Log registry key $key" }
}

# A loaded DLL cannot be deleted: stop IIS while removing files, start it again even on failure.
$paths = @($InstallDir) + ('System32', 'SysWOW64' | ForEach-Object { Join-Path $env:windir "$_\inetsrv\crowdsec-iis-bouncer.dll" })
$iisStopped = $false
# Only services running now must be running again afterwards: an admin may have stopped one on purpose.
$wasUp = @('WAS', 'W3SVC' | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -eq 'Running' })
if ((Test-Path $AppCmd) -and ($paths | Where-Object { Test-Path $_ })) {
    $iisStopped = $true  # also when /stop fails: it may have stopped some services
    iisreset /stop | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "iisreset /stop failed ($LASTEXITCODE); files still in use are listed at the end." }
}
try {
    foreach ($p in $paths) {
        if (Test-Path $p) { Remove-Item -Recurse -Force $p -ErrorAction Continue }
        if (Test-Path $p) { $left += "$p (in use? Run iisreset /stop, delete it, then iisreset /start)" }
    }
} finally {
    if ($iisStopped) {
        iisreset /start | Out-Null
        $code = $LASTEXITCODE
        $down = @($wasUp | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -ne 'Running' })
        if ($code -ne 0 -or $down) { $left += "IIS did not start (iisreset /start exit $code, services not running: $($down -join ', ')): run iisreset /start" }
        else { Write-Host 'IIS started again' }
    }
}

if ($RemoveConfig) {
    if (Test-Path -LiteralPath $ConfigPath) { Remove-Item -LiteralPath $ConfigPath -Force -ErrorAction Continue }
    if (Test-Path -LiteralPath $ConfigPath) { $left += "config $ConfigPath (it holds the API key)" }
    else { Write-Host "Removed $ConfigPath" }
    if (Test-Path $Cscli) {
        # cmd /c keeps cscli's stderr from stopping the script. Delete also fails when the bouncer is
        # already gone, so the list afterwards decides.
        $out = cmd /c "`"$Cscli`" bouncers delete crowdsec-iis-bouncer 2>&1" | Out-String
        if ($LASTEXITCODE -ne 0) { Write-Verbose "cscli bouncers delete exited $LASTEXITCODE`: $out" }
        $json = cmd /c "`"$Cscli`" bouncers list -o json 2>nul" | Out-String
        $names = $null  # stays $null when the list cannot be read
        if ($LASTEXITCODE -eq 0) {
            try { $names = @($json | ConvertFrom-Json | ForEach-Object { $_ } | ForEach-Object { $_.name }) }
            catch { Write-Verbose "cscli bouncers list output is not JSON: $json" }
        }
        if ($null -eq $names) { $left += "CrowdSec bouncer crowdsec-iis-bouncer: could not check, cscli bouncers list failed" }
        elseif ($names -contains 'crowdsec-iis-bouncer') {
            $left += "CrowdSec bouncer crowdsec-iis-bouncer, its API key still works: $($out.Trim())"
        } else { Write-Host 'Removed CrowdSec bouncer entry crowdsec-iis-bouncer' }
    } else {
        $left += "CrowdSec bouncer crowdsec-iis-bouncer: not deleted, $Cscli not found (its API key may still work)"
    }
} else {
    Write-Host "Kept $ConfigPath (use -RemoveConfig to delete it)"
}
if ($left) {
    Write-Warning "Uninstall incomplete. Still present:`n  $($left -join "`n  ")"
    exit 1
}
Write-Host 'Done.'
