<#
.SYNOPSIS
  Writes the CycloneDX SBOM of a build: the module, its two DLLs, and what is linked into them.
.DESCRIPTION
  Used by ci.yml after build.cmd. The module has no third-party packages: the DLLs hold its own code and the static
  C/C++ runtime (/MT), whose version is that of the MSVC toolset and (for the UCRT) the Windows SDK.
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit,
    [Parameter(Mandatory)][string]$OutFile,
    [string]$Repo = 'DustyStudy/cs-iis-bouncer'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$version = [regex]::Match([IO.File]::ReadAllText("$root\src\version.h"), '(?m)^#define CSB_VERSION "([^"]+)"').Groups[1].Value
$tools = @('x64', 'x86' | ForEach-Object { [IO.File]::ReadAllText("$root\out\$_\obj\toolchain.txt").Trim() } | Select-Object -Unique)
if (-not $version -or $tools.Count -ne 1 -or $tools[0] -notmatch '^(\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)\\?$') { throw "No version ('$version'), or no single toolset and SDK version ('$($tools -join "', '")'); run build.cmd first." }
$msvc = $Matches[1]; $sdk = $Matches[2]
$microsoft = @{ name = 'Microsoft Corporation' }
$files = foreach ($a in 'x64', 'x86') {
    [ordered]@{ type = 'file'; 'bom-ref' = "dll-$a"; name = "out/$a/crowdsec-iis-bouncer.dll"; version = $version
        hashes = @(@{ alg = 'SHA-256'; content = (Get-FileHash "$root\out\$a\crowdsec-iis-bouncer.dll" -Algorithm SHA256).Hash.ToLowerInvariant() }) }
}
$libs = @(
    [ordered]@{ type = 'library'; 'bom-ref' = 'msvc-crt'; supplier = $microsoft; name = 'Microsoft Visual C++ runtime (static: libcmt, libcpmt, libvcruntime)'; version = $msvc }
    [ordered]@{ type = 'library'; 'bom-ref' = 'ucrt'; supplier = $microsoft; name = 'Microsoft Universal C Runtime (static: libucrt)'; version = $sdk }
)
$bom = [ordered]@{
    bomFormat = 'CycloneDX'; specVersion = '1.6'; serialNumber = "urn:uuid:$([guid]::NewGuid())"; version = 1
    metadata = [ordered]@{
        timestamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        tools = @{ components = @(
            [ordered]@{ type = 'application'; supplier = $microsoft; name = 'MSVC toolset'; version = $msvc }
            [ordered]@{ type = 'application'; supplier = $microsoft; name = 'Windows SDK'; version = $sdk }) }
        component = [ordered]@{
            type = 'library'; 'bom-ref' = 'cs-iis-bouncer'; name = 'cs-iis-bouncer'; version = $version
            licenses = @(@{ license = @{ id = 'MIT' } }); purl = "pkg:github/$($Repo.ToLowerInvariant())@$Commit"
            externalReferences = @(@{ type = 'vcs'; url = "https://github.com/$Repo/tree/$Commit" })
            properties = @(@{ name = 'git:commit'; value = $Commit })
        }
    }
    components = @($files) + $libs
    dependencies = @(@{ ref = 'cs-iis-bouncer'; dependsOn = @('dll-x64', 'dll-x86') }) +
        @('dll-x64', 'dll-x86' | ForEach-Object { @{ ref = $_; dependsOn = @('msvc-crt', 'ucrt') } })
}
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
[IO.File]::WriteAllText($path, (ConvertTo-Json $bom -Depth 10) + "`n")  # UTF-8 without a BOM
