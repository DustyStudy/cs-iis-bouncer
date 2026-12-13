# Verifies the hardening of the built DLLs with dumpbin; exits 1 if anything is missing.
# /sdl and /Qspectre leave no marker in the PE file: build.cmd sets them and /WX keeps their warnings fatal.
param([string]$OutDir = (Join-Path (Split-Path $PSScriptRoot) 'out'))
$ErrorActionPreference = 'Stop'

$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
$dumpbin = Get-ChildItem "$vs\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $dumpbin) { throw 'dumpbin.exe not found' }

$common = @{
    headers    = 'Dynamic base', 'NX compatible', 'Control Flow Guard'
    loadconfig = 'CF instrumented', 'FID table present', 'Security Cookie'
}
$x64Only = @{
    headers    = 'High Entropy Virtual Addresses', 'CET compatible'
    loadconfig = 'EH Continuation table present'
}
# Static CRT: nothing beyond these system DLLs may be imported (no VCRUNTIME/MSVCP/ucrtbase).
$allowedImports = 'WINHTTP.dll', 'WS2_32.dll', 'ADVAPI32.dll', 'KERNEL32.dll'

$fail = 0
foreach ($arch in 'x64', 'x86') {
    $dll = Join-Path $OutDir "$arch\crowdsec-iis-bouncer.dll"
    if (-not (Test-Path $dll)) { $fail++; "FAIL $arch missing $dll"; continue }
    $text = @{
        headers    = (& $dumpbin.FullName /nologo /headers $dll | Out-String)
        loadconfig = (& $dumpbin.FullName /nologo /loadconfig $dll | Out-String)
    }
    foreach ($kind in 'headers', 'loadconfig') {
        $want = @($common[$kind]) + $(if ($arch -eq 'x64') { @($x64Only[$kind]) } else { @() })
        foreach ($w in $want) {
            if ($text[$kind] -match [regex]::Escape($w)) { "ok   $arch $w" } else { $fail++; "FAIL $arch missing: $w" }
        }
    }
    $deps = & $dumpbin.FullName /nologo /dependents $dll | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '\.dll$' -and $_ -ne $dll -and $_ -notmatch '\\' }
    $extra = $deps | Where-Object { $allowedImports -notcontains $_ }
    if ($extra) { $fail++; "FAIL $arch unexpected imports: $($extra -join ', ')" } else { "ok   $arch imports only $($deps -join ', ')" }
    if ((& $dumpbin.FullName /nologo /exports $dll | Out-String) -match '\bRegisterModule\b') { "ok   $arch exports RegisterModule" }
    else { $fail++; "FAIL $arch does not export RegisterModule" }
}

if ($fail) { "$fail check(s) failed"; exit 1 }
'all binary checks passed'
exit 0
