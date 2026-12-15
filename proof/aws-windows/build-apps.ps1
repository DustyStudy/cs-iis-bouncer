<#
.SYNOPSIS
  Builds testapps.zip for the live proof: the ASP.NET Core app (framework-dependent publish), classic MVC 5
  (source + the four NuGet DLLs, SHA256-pinned; ASP.NET compiles App_Code at runtime, no msbuild needed) and
  the classic WebForms/ASMX/WCF files (compiled by ASP.NET at runtime), plus the custom AppSec rules in appsec\.
.PARAMETER Dotnet
  dotnet.exe of a .NET 10 SDK. Default: the one on PATH.
#>
param([string]$Dotnet = 'dotnet')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = Join-Path $PSScriptRoot 'testapps'
$stage = Join-Path ([IO.Path]::GetTempPath()) "cs-testapps-$([guid]::NewGuid())"
$zip = Join-Path $PSScriptRoot 'testapps.zip'

# nupkg => SHA256 of the .nupkg from nuget.org, and the DLLs taken from its lib folder.
$packages = @(
    @{ id = 'microsoft.aspnet.mvc';          v = '5.3.0'; sha = '3b0c8c0ba7aab4cfb5f3e55b693f3cc28707d05c4310bcca2477872632ea7b82'; dll = 'System.Web.Mvc.dll'; lib = 'net45' }
    @{ id = 'microsoft.aspnet.razor';        v = '3.3.0'; sha = '4ed1a3afaa6624a93b00834174c465f0a1e5758fff7535530c68fcd7a35c4278'; dll = 'System.Web.Razor.dll'; lib = 'net45' }
    @{ id = 'microsoft.aspnet.webpages';     v = '3.3.0'; sha = '0ddcd50f1c6a1aa2e0f76daa88d2a16d4dc22517eb34c65f18533a59eaabca00'; dll = 'System.Web.Helpers.dll', 'System.Web.WebPages.dll', 'System.Web.WebPages.Deployment.dll', 'System.Web.WebPages.Razor.dll'; lib = 'net45' }
    @{ id = 'microsoft.web.infrastructure';  v = '2.0.0'; sha = '1870cee553265b5d61b435c9e3a757993f7986cf527600c921f9a6abd5f653dd'; dll = 'Microsoft.Web.Infrastructure.dll'; lib = 'net40' }
)
try {
    New-Item -ItemType Directory -Force "$stage\core", "$stage\mvc5\bin", "$stage\pkg" | Out-Null

    & $Dotnet publish "$src\core\CoreTest.csproj" -c Release -o "$stage\core" --no-self-contained
    if ($LASTEXITCODE) { throw "dotnet publish failed ($LASTEXITCODE)" }

    Copy-Item -Recurse "$src\mvc5\*" "$stage\mvc5"
    foreach ($p in $packages) {
        $file = "$stage\pkg\$($p.id).$($p.v).nupkg"
        Invoke-WebRequest -UseBasicParsing -OutFile $file -Uri "https://api.nuget.org/v3-flatcontainer/$($p.id)/$($p.v)/$($p.id).$($p.v).nupkg"
        $h = (Get-FileHash $file -Algorithm SHA256).Hash
        if ($h -ne $p.sha) { throw "$($p.id) $($p.v) SHA256 mismatch: got $h" }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead($file)
        try {
            foreach ($d in $p.dll) {
                $e = $z.Entries | Where-Object { $_.FullName -eq "lib/$($p.lib)/$d" }
                if (-not $e) { throw "$d not in $($p.id)" }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e, "$stage\mvc5\bin\$d", $true)
            }
        } finally { $z.Dispose() }
    }
    Remove-Item -Recurse -Force "$stage\pkg"

    Copy-Item -Recurse "$src\classic" "$stage\classic"
    Copy-Item -Recurse (Join-Path $PSScriptRoot 'appsec') "$stage\appsec"
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path "$stage\core", "$stage\mvc5", "$stage\classic", "$stage\appsec" -DestinationPath $zip
    Write-Host "Wrote $zip ($((Get-Item $zip).Length) bytes)"
} finally {
    Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
}
