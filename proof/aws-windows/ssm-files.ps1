<#
.SYNOPSIS
  Writes the AWS-RunPowerShellScript parameter files for the live proof (gitignored *.json), so no JSON is
  typed by hand: setup-check.json, reinstall.json, fetch-runner.json and run-tests.json. Use with
  aws ssm send-command ... --document-name AWS-RunPowerShellScript --parameters file://<file>
.DESCRIPTION
  reinstall.json fetches the DLLs, install.ps1 and run-tests.ps1 from the artifact bucket again, checks the
  DLLs against the SHA256 of artifact\x64 and artifact\x86 here, reruns install.ps1 -Enforce (the existing
  bouncer config is kept) and checks the installed DLLs' hashes. Run it after terraform apply uploaded a new build.
  fetch-runner.json fetches only run-tests.ps1 and checks it against the local copy.
.PARAMETER Only
  Comma-separated test ids for run-tests.json, e.g. 23d,24a,27 (passed on as run-tests.ps1 -Only).
#>
param([string]$Region = 'us-east-1', [switch]$Skip431, [string]$Only)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $bucket = terraform output -raw artifact_bucket
    if ($LASTEXITCODE -or $bucket -notmatch '^cs-iis-proof-artifacts-[a-z0-9-]+$') { throw "terraform output artifact_bucket failed: $bucket" }
    $x64 = (Get-FileHash 'artifact\x64\crowdsec-iis-bouncer.dll' -Algorithm SHA256).Hash.ToLower()
    $x86 = (Get-FileHash 'artifact\x86\crowdsec-iis-bouncer.dll' -Algorithm SHA256).Hash.ToLower()
    $runner = (Get-FileHash 'run-tests.ps1' -Algorithm SHA256).Hash.ToLower()
    if ($Only -and $Only -notmatch '^[0-9a-z]+(,[0-9a-z]+)*$') { throw "-Only takes ids like 23d,24a,27: $Only" }
    $runArgs = "$(if ($Skip431) { ' -Skip431' })$(if ($Only) { ' -Only ' + (($Only -split ',' | ForEach-Object { "'$_'" }) -join ',') })"
    $fetch = "Read-S3Object -BucketName '$bucket' -Region '$Region' -Key 'run-tests.ps1' -File 'C:\cs-proof\run-tests.ps1' | Out-Null",
        "`$h = (Get-FileHash 'C:\cs-proof\run-tests.ps1').Hash.ToLower(); if (`$h -ne '$runner') { throw ('run-tests.ps1 on the box is ' + `$h + ', want $runner (run terraform apply first)') }; 'run-tests.ps1 ' + `$h + ' OK'"

    $reinstall = @'
$ErrorActionPreference = 'Stop'
$Work = 'C:\cs-proof'; $out = "$Work\out"
$want = @{ x64 = '__X64__'; x86 = '__X86__' }
$installed = @{ x64 = "$env:windir\System32\inetsrv\crowdsec-iis-bouncer.dll"; x86 = "$env:windir\SysWOW64\inetsrv\crowdsec-iis-bouncer.dll" }
foreach ($a in 'x64', 'x86') { Read-S3Object -BucketName '__BUCKET__' -Region '__REGION__' -Key "bouncer/$a/crowdsec-iis-bouncer.dll" -File "$out\$a\crowdsec-iis-bouncer.dll" | Out-Null }
Read-S3Object -BucketName '__BUCKET__' -Region '__REGION__' -Key 'scripts/install.ps1' -File "$Work\scripts\install.ps1" | Out-Null
Read-S3Object -BucketName '__BUCKET__' -Region '__REGION__' -Key 'run-tests.ps1' -File "$Work\run-tests.ps1" | Out-Null
foreach ($a in 'x64', 'x86') { $h = (Get-FileHash "$out\$a\crowdsec-iis-bouncer.dll").Hash.ToLower(); if ($h -ne $want[$a]) { throw "S3 copy of the $a DLL is $h, want $($want[$a]): run terraform apply first" } }
$global:LASTEXITCODE = 0
& "$Work\scripts\install.ps1" -SourceDir $out -Enforce
if ($LASTEXITCODE -ne 0) { throw "install.ps1 -Enforce failed (exit $LASTEXITCODE)" }
foreach ($a in 'x64', 'x86') { $h = (Get-FileHash $installed[$a]).Hash.ToLower(); if ($h -ne $want[$a]) { throw "installed $a DLL is $h, want $($want[$a])" }; "installed $a DLL $h OK" }
'@.Replace('__X64__', $x64).Replace('__X86__', $x86).Replace('__BUCKET__', $bucket).Replace('__REGION__', $Region)

    $files = [ordered]@{
        'setup-check.json' = @{ commands = @('Get-Content C:\cs-proof\setup.log -Tail 15', 'Test-Path C:\cs-proof\done.txt') }
        'reinstall.json'   = @{ commands = @($reinstall -split "`r?`n"); executionTimeout = @('900') }
        'fetch-runner.json' = @{ commands = $fetch }
        'run-tests.json'   = @{ commands = @("& C:\cs-proof\run-tests.ps1$runArgs"); executionTimeout = @('3600') }
    }
    foreach ($f in $files.Keys) {
        Set-Content -Encoding ascii -Path $f -Value (ConvertTo-Json -InputObject $files[$f] -Depth 3)
        Write-Output "wrote $f"
    }
    Write-Output "bucket $bucket; expected DLLs x64 $x64, x86 $x86; run-tests.ps1 $runner; run-tests args:$runArgs"
} finally { Pop-Location }
