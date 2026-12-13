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

if (Test-Path $AppCmd) {
    foreach ($n in $Name, "${Name}32") {
        & $AppCmd set config /section:system.webServer/modules "/-[name='$n']" /commit:apphost | Out-Null
        & $AppCmd set config /section:system.webServer/globalModules "/-[name='$n']" /commit:apphost | Out-Null
    }
    Write-Host 'Removed IIS module registration'
}

Unregister-ScheduledTask -TaskName 'CrowdSec hub upgrade' -Confirm:$false -ErrorAction SilentlyContinue
# The bouncer's own log (its .evtx file stays in winevt\Logs) and the Application source of older installs.
foreach ($k in 'CrowdSec IIS Bouncer', 'Application\crowdsec-iis-bouncer') {
    Remove-Item -Recurse -Force "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$k" -ErrorAction SilentlyContinue
}

# A loaded DLL cannot be deleted: stop IIS while removing files, start it again even on failure.
$paths = @($InstallDir) + ('System32', 'SysWOW64' | ForEach-Object { Join-Path $env:windir "$_\inetsrv\crowdsec-iis-bouncer.dll" })
$iisStopped = $false
if ((Test-Path $AppCmd) -and ($paths | Where-Object { Test-Path $_ })) {
    iisreset /stop | Out-Null
    $iisStopped = $LASTEXITCODE -eq 0
}
try {
    foreach ($p in $paths) {
        if (Test-Path $p) { Remove-Item -Recurse -Force $p -ErrorAction Continue }
        if (Test-Path $p) { Write-Warning "Could not delete $p (in use). Run iisreset /stop, delete it, then iisreset /start." }
    }
} finally {
    if ($iisStopped) { iisreset /start | Out-Null; Write-Host 'IIS started again' }
}

if ($RemoveConfig) {
    Remove-Item -Force $ConfigPath -ErrorAction SilentlyContinue
    # cmd /c keeps cscli's stderr (bouncer already gone) from stopping the script.
    if (Test-Path $Cscli) { cmd /c "`"$Cscli`" bouncers delete crowdsec-iis-bouncer >nul 2>&1" }
    Write-Host 'Removed config and CrowdSec bouncer entry'
} else {
    Write-Host "Kept $ConfigPath (use -RemoveConfig to delete it)"
}
Write-Host 'Done.'
