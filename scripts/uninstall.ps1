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
        & $AppCmd set config -section:system.webServer/modules "/-[name='$n']" /commit:apphost | Out-Null
        & $AppCmd set config -section:system.webServer/globalModules "/-[name='$n']" /commit:apphost | Out-Null
    }
    Write-Host 'Removed IIS module registration'
}

Unregister-ScheduledTask -TaskName 'CrowdSec hub upgrade' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\crowdsec-iis-bouncer' -ErrorAction SilentlyContinue

# Worker processes may hold the DLL for a moment after the config change.
$paths = @($InstallDir) + ('System32', 'SysWOW64' | ForEach-Object { Join-Path $env:windir "$_\inetsrv\crowdsec-iis-bouncer.dll" })
foreach ($p in $paths) {
    for ($i = 0; $i -lt 10 -and (Test-Path $p); $i++) {
        try { Remove-Item -Recurse -Force $p } catch { Start-Sleep 2 }
    }
    if (Test-Path $p) { Write-Warning "Could not delete $p (in use). Run iisreset, then delete it." }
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
