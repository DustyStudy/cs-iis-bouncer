#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Live-proof setup on Windows Server 2022: IIS + HTTPS, CrowdSec with AppSec, the bouncer (enforce), test pages.
.DESCRIPTION
  Run by user_data as SYSTEM. Idempotent: safe to rerun over SSM. Logs to C:\cs-proof\setup.log
  and stops at the first error. Writes C:\cs-proof\done.txt when everything finished.
#>
param(
    [Parameter(Mandatory)][string]$Bucket,
    [Parameter(Mandatory)][string]$Region,
    [string]$CrowdSecVersion = '1.8.3',
    # GitHub's asset digest for crowdsec_1.8.3.msi (the release publishes no checksums file).
    [string]$CrowdSecMsiSha256 = 'decc7a065720934de3c27ae795b52cfe055ba37a637892d8f07a799284c5e374'
)
$ErrorActionPreference = 'Stop'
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

function Test-Port([string]$HostName, [int]$Port) {
    $tcp = New-Object Net.Sockets.TcpClient
    try { $tcp.Connect($HostName, $Port); $true } catch { $false } finally { $tcp.Dispose() }
}

try {
    # 1. IIS with ASP.NET 4.x, the console and the scripting tools (WebAdministration, Microsoft.Web.Administration).
    Write-Step 'Install IIS features'
    $r = Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-Mgmt-Console, Web-Scripting-Tools
    if (-not $r.Success) { throw "Install-WindowsFeature failed: $($r.ExitCode)" }
    if ($r.RestartNeeded -eq 'Yes') { Write-Warning 'Feature install asks for a restart; continuing.' }
    Import-Module WebAdministration
    foreach ($rule in 'IIS-WebServerRole-HTTP-In-TCP', 'IIS-WebServerRole-HTTPS-In-TCP') {
        Enable-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue
    }

    # 2. Self-signed cert for the public DNS name and IP, HTTPS binding on 443 (HTTP/2 over TLS is on by default).
    Write-Step 'Self-signed certificate and HTTPS binding'
    $token = Invoke-RestMethod -Method Put -Uri 'http://169.254.169.254/latest/api/token' `
        -Headers @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '300' }
    $md = { param($p) Invoke-RestMethod -Uri "http://169.254.169.254/latest/meta-data/$p" -Headers @{ 'X-aws-ec2-metadata-token' = $token } }
    $ip = & $md 'public-ipv4'
    $dns = & $md 'public-hostname'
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
    Invoke-Exe $Cscli 'collections', 'install', 'crowdsecurity/appsec-virtual-patching', 'crowdsecurity/appsec-generic-rules'

    # Windows does not load acquis.d unless config.yaml names it, so append to acquis.yaml.
    $acquis = Join-Path $env:ProgramData 'CrowdSec\config\acquis.yaml'
    if (-not (Select-String -Path $acquis -Pattern '^\s*source:\s*appsec' -Quiet)) {
        Write-Step "Add AppSec acquisition to $acquis"
        Add-Content -Path $acquis -Encoding ASCII -Value @'

---
source: appsec
listen_addr: 127.0.0.1:7422
appsec_config: crowdsecurity/appsec-default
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
    Write-Step 'Fetch bouncer DLLs and install.ps1 from S3'
    $out = Join-Path $Work 'out'
    New-Item -ItemType Directory -Force (Join-Path $out 'x64'), (Join-Path $out 'x86'), (Join-Path $Work 'scripts') | Out-Null
    foreach ($arch in 'x64', 'x86') {
        Read-S3Object -BucketName $Bucket -Region $Region -Key "bouncer/$arch/crowdsec-iis-bouncer.dll" `
            -File (Join-Path $out "$arch\crowdsec-iis-bouncer.dll") | Out-Null
    }
    $install = Join-Path $Work 'scripts\install.ps1'
    Read-S3Object -BucketName $Bucket -Region $Region -Key 'scripts/install.ps1' -File $install | Out-Null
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
