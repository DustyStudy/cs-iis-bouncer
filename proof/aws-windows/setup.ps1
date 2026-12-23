#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Live-proof setup on Windows Server 2022: IIS + HTTPS, CrowdSec with AppSec, the bouncer (enforce), test pages.
.DESCRIPTION
  Run by user_data as SYSTEM. Idempotent: safe to rerun over SSM. Logs to C:\cs-proof\setup.log
  and stops at the first error. Writes C:\cs-proof\done.txt when everything finished.
.PARAMETER FileDir
  Off AWS (the live-test workflow): a folder laid out like the artifact bucket (testapps.zip, run-tests.ps1,
  bouncer\<arch>\crowdsec-iis-bouncer.dll, scripts\install.ps1), used instead of -Bucket/-Region. The
  certificate then names localhost and 127.0.0.1 instead of the instance's public name and IP.
#>
param(
    [string]$Bucket,
    [string]$Region,
    [string]$FileDir,
    [string]$CrowdSecVersion = '1.8.3',
    # GitHub's asset digest for crowdsec_1.8.3.msi (the release publishes no checksums file).
    [string]$CrowdSecMsiSha256 = 'decc7a065720934de3c27ae795b52cfe055ba37a637892d8f07a799284c5e374',
    # ASP.NET Core Hosting Bundle 10.0.16 (2026-12-08) and its SHA512 from Microsoft's release metadata
    # (builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json).
    [string]$HostingBundleUrl = 'https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.16/dotnet-hosting-10.0.16-win.exe',
    [string]$HostingBundleSha512 = '8b485eb2eee014129b8f622774329b7cccde1ebfce862a7f8a5fd48b3ba37c787e8a19c656915d914dd0522e828ad55d1c175a7756a545a6c4af832107baecee'
)
$ErrorActionPreference = 'Stop'
if (-not $FileDir -and -not ($Bucket -and $Region)) { throw 'Give -Bucket and -Region (AWS) or -FileDir.' }
$ProgressPreference = 'SilentlyContinue'  # Invoke-WebRequest is very slow with the progress bar on
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Work = 'C:\cs-proof'
New-Item -ItemType Directory -Force $Work | Out-Null
Start-Transcript -Append -Path (Join-Path $Work 'setup.log') | Out-Null

function Write-Step([string]$m) { Write-Host "$(Get-Date -Format o) === $m" }

# Native exes write progress to stderr; under 'Stop' Windows PowerShell 5.1 turns that into a throw.
function Invoke-Exe([string]$Exe, [string[]]$Arguments) {
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments 2>&1 | ForEach-Object { "$_" } | Out-Host }
    finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') exited $LASTEXITCODE" }
}

# One artifact by its S3 key, from the bucket or from -FileDir.
function Get-ProofFile([string]$Key, [string]$File) {
    if ($FileDir) { Copy-Item -LiteralPath (Join-Path $FileDir $Key) $File -Force }
    else { Read-S3Object -BucketName $Bucket -Region $Region -Key $Key -File $File | Out-Null }
}

function Test-Port([string]$HostName, [int]$Port) {
    $tcp = New-Object Net.Sockets.TcpClient
    try { $tcp.Connect($HostName, $Port); $true } catch { $false } finally { $tcp.Dispose() }
}

try {
    # 1. IIS with ASP.NET 4.x, classic ASP, CGI (FastCGI for PHP, row 40e), WCF HTTP Activation, the console and the scripting tools (WebAdministration, Microsoft.Web.Administration).
    Write-Step 'Install IIS features'
    $r = Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-ASP, Web-CGI, NET-WCF-HTTP-Activation45, Web-Mgmt-Console, Web-Scripting-Tools
    if (-not $r.Success) { throw "Install-WindowsFeature failed: $($r.ExitCode)" }
    if ($r.RestartNeeded -eq 'Yes') { Write-Warning 'Feature install asks for a restart; continuing.' }
    Import-Module WebAdministration
    foreach ($rule in 'IIS-WebServerRole-HTTP-In-TCP', 'IIS-WebServerRole-HTTPS-In-TCP') {
        Enable-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue
    }

    # 1b. ASP.NET Core Hosting Bundle (ASP.NET Core Module V2 + runtime) for the ASP.NET Core test app.
    if (-not (Test-Path "$env:ProgramFiles\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll")) {
        Write-Step 'Install ASP.NET Core Hosting Bundle'
        $exe = Join-Path $Work 'dotnet-hosting-win.exe'
        Invoke-WebRequest -UseBasicParsing -OutFile $exe -Uri $HostingBundleUrl
        $h = (Get-FileHash $exe -Algorithm SHA512).Hash
        if ($h -ne $HostingBundleSha512) { throw "Hosting Bundle SHA512 mismatch: got $h" }
        $p = Start-Process $exe -Wait -PassThru -ArgumentList '/install', '/quiet', '/norestart', '/log', "`"$Work\hosting-bundle.log`""
        if ($p.ExitCode -notin 0, 3010) { throw "Hosting Bundle install failed ($($p.ExitCode)); see $Work\hosting-bundle.log" }
        Invoke-Exe iisreset.exe '/restart'  # IIS picks up the module and the new PATH
    }

    # 2. Self-signed cert for the public DNS name and IP, HTTPS binding on 443 (HTTP/2 over TLS is on by default).
    Write-Step 'Self-signed certificate and HTTPS binding'
    if ($FileDir) { $ip = '127.0.0.1'; $dns = 'localhost' }
    else {
        $token = Invoke-RestMethod -Method Put -Uri 'http://169.254.169.254/latest/api/token' `
            -Headers @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '300' }
        $md = { param($p) Invoke-RestMethod -Uri "http://169.254.169.254/latest/meta-data/$p" -Headers @{ 'X-aws-ec2-metadata-token' = $token } }
        $ip = & $md 'public-ipv4'
        $dns = & $md 'public-hostname'
    }
    Write-Host "public ip $ip, dns $dns"
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'cs-iis-proof' } | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'cs-iis-proof' `
            -Subject "CN=$dns" -NotAfter (Get-Date).AddDays(7) `
            -TextExtension @("2.5.29.17={text}DNS=$dns&IPAddress=$ip")
    }
    Write-Host "cert $($cert.Thumbprint)"
    if (-not (Get-WebBinding -Name 'Default Web Site' -Protocol https -Port 443)) {
        New-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 -IPAddress '*'
    }
    if (-not (Test-Path 'IIS:\SslBindings\0.0.0.0!443')) {
        (Get-WebBinding -Name 'Default Web Site' -Protocol https -Port 443).AddSslCertificate($cert.Thumbprint, 'My')
    }

    # 3. CrowdSec from the pinned GitHub release MSI, AppSec rules and listener.
    $Cscli = Join-Path $env:ProgramFiles 'CrowdSec\cscli.exe'
    if (-not (Test-Path $Cscli)) {
        Write-Step "Install CrowdSec $CrowdSecVersion"
        $msi = Join-Path $Work "crowdsec_$CrowdSecVersion.msi"
        Invoke-WebRequest -UseBasicParsing -OutFile $msi `
            -Uri "https://github.com/crowdsecurity/crowdsec/releases/download/v$CrowdSecVersion/crowdsec_$CrowdSecVersion.msi"
        $h = (Get-FileHash $msi -Algorithm SHA256).Hash
        if ($h -ne $CrowdSecMsiSha256) { throw "CrowdSec MSI SHA256 mismatch: got $h, want $CrowdSecMsiSha256" }
        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$Work\crowdsec-msi.log`""
        if ($p.ExitCode -notin 0, 3010) { throw "CrowdSec MSI failed ($($p.ExitCode)); see $Work\crowdsec-msi.log" }
        if (-not (Test-Path $Cscli)) { throw "CrowdSec installed but $Cscli is missing" }
    }
    Write-Step 'CrowdSec hub and AppSec collections'
    Invoke-Exe $Cscli 'hub', 'update'
    # appsec-default (base-config + vpatches) and CRS inband, as the live-test plan asks. Hub content is not
    # version-pinned: cscli installs the current hub items, each checked against the hub index's SHA256, the
    # same as the existing collections. The versions installed go into setup.log so a run can be reproduced.
    Invoke-Exe $Cscli 'collections', 'install', 'crowdsecurity/appsec-virtual-patching', 'crowdsecurity/appsec-generic-rules', 'crowdsecurity/appsec-crs-inband'
    Invoke-Exe $Cscli 'hub', 'list'

    # Test apps and the live-test plan's own AppSec rules (T-JSON, T-XML, T-CMD, T-SQLI, inband, so tests do not
    # depend on hub content) come in testapps.zip (build-apps.ps1). custom/cs-proof also sets AppSec's body-size action.
    Write-Step 'Fetch testapps.zip and run-tests.ps1; install the custom AppSec rules'
    $apps = Join-Path $Work 'testapps'
    Get-ProofFile 'testapps.zip' "$Work\testapps.zip"
    Get-ProofFile 'run-tests.ps1' "$Work\run-tests.ps1"
    if (Test-Path $apps) { Remove-Item -Recurse -Force $apps }
    Expand-Archive "$Work\testapps.zip" -DestinationPath $apps
    $csCfg = Join-Path $env:ProgramData 'CrowdSec\config'
    foreach ($kind in 'appsec-rules', 'appsec-configs') { Copy-Item "$apps\appsec\$kind\*.yaml" (Join-Path $csCfg $kind) -Force }

    # Windows does not load acquis.d unless config.yaml names it, so append to acquis.yaml. routines: install.ps1 reads it
    # and writes appsec_routines, which the module shares among the clients (event 1003 at start without it).
    $acquis = Join-Path $csCfg 'acquis.yaml'
    if (-not (Select-String -Path $acquis -Pattern '^\s*source:\s*appsec' -Quiet)) {
        Write-Step "Add AppSec acquisition to $acquis"
        Add-Content -Path $acquis -Encoding ASCII -Value @'

---
source: appsec
listen_addr: 127.0.0.1:7422
routines: 8
appsec_configs:
  - crowdsecurity/appsec-default
  - crowdsecurity/crs-inband
  - custom/cs-proof
labels:
  type: appsec
'@
    }
    Write-Step 'Restart CrowdSec and wait for AppSec on 127.0.0.1:7422'
    Restart-Service crowdsec
    $deadline = (Get-Date).AddMinutes(3)
    while (-not (Test-Port '127.0.0.1' 7422)) {
        if ((Get-Date) -gt $deadline) { throw 'AppSec did not start listening on 127.0.0.1:7422 within 3 minutes' }
        Start-Sleep -Seconds 3
    }
    Write-Host 'AppSec is listening'

    # 4. Bouncer DLLs laid out like the CI artifact (out\x64, out\x86), then the repo's install.ps1 in enforce mode.
    Write-Step 'Fetch bouncer DLLs and install.ps1'
    $out = Join-Path $Work 'out'
    New-Item -ItemType Directory -Force (Join-Path $out 'x64'), (Join-Path $out 'x86'), (Join-Path $Work 'scripts') | Out-Null
    foreach ($arch in 'x64', 'x86') {
        Get-ProofFile "bouncer/$arch/crowdsec-iis-bouncer.dll" (Join-Path $out "$arch\crowdsec-iis-bouncer.dll")
    }
    $install = Join-Path $Work 'scripts\install.ps1'
    Get-ProofFile 'scripts/install.ps1' $install
    Get-ChildItem $out -Recurse -File | ForEach-Object { Write-Host "$((Get-FileHash $_.FullName).Hash.ToLower())  $($_.FullName)" }
    Write-Step 'Run install.ps1 -Enforce'
    # install.ps1 ends failures with `exit 1`, which does not throw through `&`; check the exit code.
    $global:LASTEXITCODE = 0
    & $install -SourceDir $out -Enforce
    if ($LASTEXITCODE -ne 0) { throw "install.ps1 -Enforce failed (exit $LASTEXITCODE)" }

    # 5. Test pages.
    Write-Step 'Write test pages'
    Set-Content -Encoding ASCII -Path 'C:\inetpub\wwwroot\default.aspx' `
        -Value '<%@ Page Language="C#" %><%= "ok " + Request.HttpMethod + " body=" + Request.InputStream.Length %>'
    Set-Content -Encoding ASCII -Path 'C:\inetpub\wwwroot\bitness.aspx' `
        -Value '<%@ Page Language="C#" %><%= IntPtr.Size * 8 %>-bit'

    # 5b. Test apps (live-test plan): classic files in the site root (DefaultAppPool, x64) and again as /x86 on a
    #     32-bit pool; /core on a No Managed Code pool (ASP.NET Core in-process); /mvc5 on its own .NET 4 pool.
    Write-Step 'Test apps and app pools'
    Copy-Item "$apps\classic\*" 'C:\inetpub\wwwroot' -Recurse -Force
    $pools = @(
        @{ name = 'CsCore'; runtime = ''; x86 = $false; app = 'core'; path = "$apps\core" }
        @{ name = 'CsMvc5'; runtime = 'v4.0'; x86 = $false; app = 'mvc5'; path = "$apps\mvc5" }
        @{ name = 'CsX86'; runtime = 'v4.0'; x86 = $true; app = 'x86'; path = 'C:\inetpub\wwwroot' }
    )
    foreach ($p in $pools) {
        if (-not (Test-Path "IIS:\AppPools\$($p.name)")) { New-WebAppPool -Name $p.name | Out-Null }
        Set-ItemProperty "IIS:\AppPools\$($p.name)" -Name managedRuntimeVersion -Value $p.runtime
        Set-ItemProperty "IIS:\AppPools\$($p.name)" -Name enable32BitAppOnWin64 -Value $p.x86
        New-WebApplication -Site 'Default Web Site' -Name $p.app -PhysicalPath $p.path -ApplicationPool $p.name -Force | Out-Null
    }
    # Smoke test every app (the first hit compiles it): a broken app would waste the test run.
    $smoke = [ordered]@{ '/x.aspx' = 'x ok'; '/x86/params.ashx' = 'bits=32'; '/params.ashx' = 'bits=64'; '/core/' = 'core ok'
        '/mvc5/' = 'mvc5 ok'; '/Svc.asmx?WSDL' = 'AsmxSvc'; '/Svc.svc' = '' }
    foreach ($u in $smoke.Keys) {
        # Warm-up: a cold pool's first AppSec call can exceed appsec_timeout_ms and fail closed (403); the check below is strict.
        [void](& curl.exe -s -o NUL --max-time 120 "http://localhost$u")
        $code = & curl.exe -s -o "$Work\smoke.txt" -w '%{http_code}' --max-time 120 "http://localhost$u"
        $body = Get-Content -Raw "$Work\smoke.txt" -ErrorAction SilentlyContinue
        # Svc.svc has a POST-only operation: GET gets 405 (or 307 to the service page), which still proves WCF activation hosted it.
        $ok = if ($u -eq '/Svc.svc') { $code -in '200', '307', '405' } else { $code -eq '200' -and $body -like "*$($smoke[$u])*" }
        Write-Host "smoke $u -> $code"
        if (-not $ok) { throw "test app $u answered $code`: $body" }
    }

    # 6. Done marker.
    Set-Content -Path (Join-Path $Work 'done.txt') -Value "done $(Get-Date -Format o)"
    Write-Step 'Setup complete'
} catch {
    Write-Host "$(Get-Date -Format o) === FAILED: $_"
    Write-Host $_.ScriptStackTrace
    exit 1
} finally {
    Stop-Transcript | Out-Null
}
