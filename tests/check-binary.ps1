# Verifies the hardening of the built DLLs with dumpbin; exits 1 if anything is missing.
# /GS, /sdl, /Qspectre and per-object /guard:cf leave no marker in the PE file, so the build flags are checked instead (for /GS also
# any /GS- in build.cmd and per-function /GS, CFG and Spectre opt-outs in src); /WX keeps their warnings fatal.
# x86 also needs a SafeSEH table.
param([string]$OutDir = (Join-Path (Split-Path $PSScriptRoot) 'out'))
$ErrorActionPreference = 'Stop'

$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
$dumpbin = Get-ChildItem "$vs\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $dumpbin) { throw 'dumpbin.exe not found' }

$common = @{
    headers    = 'Dynamic base', 'NX compatible', 'Control Flow Guard'
    loadconfig = 'CF instrumented', 'FID table present'
}
$x64Only = @{
    headers    = 'High Entropy Virtual Addresses', 'CET compatible'
    loadconfig = 'EH Continuation table present'
}
# Static CRT: nothing beyond these system DLLs may be imported (no VCRUNTIME/MSVCP/ucrtbase).
$allowedImports = 'WINHTTP.dll', 'WS2_32.dll', 'ADVAPI32.dll', 'KERNEL32.dll'

$fail = 0
# /GS leaves no reliable PE marker (the static CRT always provides a Security Cookie), so check the build flags.
$cflags = Select-String -Path (Join-Path (Split-Path $PSScriptRoot) 'build.cmd') -Pattern '^set CFLAGS=' | Select-Object -First 1
# The PE CFG/EHCONT markers come from the linker and the static CRT, so they stay set even when module.obj is compiled without /guard:cf.
if ($cflags -and $cflags.Line -match '(?<=\s)/GS(?=\s)' -and $cflags.Line -match '(?<=\s)/sdl(?=\s)' -and $cflags.Line -match '(?<=\s)/Qspectre(?=\s)' -and $cflags.Line -match '(?<=\s)/guard:cf(?=\s)' -and $cflags.Line -notmatch '/GS-') { 'ok   build.cmd sets /GS /sdl /Qspectre /guard:cf' }
else { $fail++; 'FAIL build.cmd CFLAGS lack /GS, /sdl, /Qspectre or /guard:cf, or set /GS-' }
$buildCmd = Get-Content (Join-Path (Split-Path $PSScriptRoot) 'build.cmd') -Raw
# The flag check above reads one line, so any other CFLAGS reset or %CFLAGS:x=y% substitution could drop flags unseen.
$resets = @([regex]::Matches($buildCmd, '(?im)^\s*set\s+"?CFLAGS=(?!%CFLAGS%\s)'))
if ($resets.Count -eq 1 -and $buildCmd -notmatch '(?i)%CFLAGS:') { 'ok   build.cmd sets CFLAGS once and only appends to it' }
else { $fail++; 'FAIL build.cmd resets CFLAGS more than once or edits it with %CFLAGS:...%' }
# The flags only count if every compile uses them unedited (delayed expansion !CFLAGS:x=! included).
$clLines = @([regex]::Matches($buildCmd, '(?im)^\s*cl(\.exe)?\s[^\r\n]*'))
if ($clLines.Count -ge 2 -and -not ($clLines | Where-Object { $_.Value -notmatch '^\s*cl(\.exe)?\s+%CFLAGS%\s' }) -and $buildCmd -notmatch '(?i)!CFLAGS') { 'ok   every cl line starts with %CFLAGS%' }
else { $fail++; 'FAIL a cl line in build.cmd does not start with %CFLAGS%, or build.cmd uses !CFLAGS' }
# Anchored to the x64 block: its body lines are indented and its closing ')' is not.
if ($buildCmd -match '(?m)^if "%1"=="x64" \((\r?\n[ \t]+[^\r\n]*)*?\r?\n[ \t]+set CFLAGS=%CFLAGS%[^\r\n]*[ \t]/guard:ehcont[ \t]*\r?$') { 'ok   build.cmd adds /guard:ehcont to x64 CFLAGS' }
else { $fail++; 'FAIL build.cmd x64 CFLAGS lack /guard:ehcont' }
# cl lets a later off flag win (on any set CFLAGS line), and source can opt functions out of /GS, CFG (image flags stay set) or /Qspectre, so look everywhere.
$root = Split-Path $PSScriptRoot
$gsOff = @(Select-String -Path (Join-Path $root 'build.cmd') -Pattern '/GS-|/sdl-|/Qspectre-|/guard:cf-|/guard:ehcont-') +
         @(Get-ChildItem (Join-Path $root 'src') -Recurse -File | Select-String -Pattern 'safebuffers|strict_gs_check\s*\(\s*(push\s*,\s*)?off|guard\s*\(\s*(nocf|ignore)|spectre\s*\(\s*nomitigation')
if ($gsOff) { $fail++; $gsOff | ForEach-Object { "FAIL hardening opt-out: $($_.Path):$($_.LineNumber)" } }
else { 'ok   no /GS-, /sdl-, /Qspectre-, /guard:cf-, /guard:ehcont-, safebuffers, strict_gs_check(off), guard(nocf|ignore) or spectre(nomitigation)' }

# version.h is the one place the version is set: its string and numbers agree, and both DLLs carry it.
$vh = Get-Content (Join-Path $root 'src\version.h') -Raw
$ver = [regex]::Match($vh, '(?m)^#define CSB_VERSION "([^"]+)"').Groups[1].Value
$nums = (@('MAJOR', 'MINOR', 'PATCH' | ForEach-Object { [regex]::Match($vh, "(?m)^#define CSB_VERSION_$_ (\d+)").Groups[1].Value }) -join '.')
if ($ver -and $ver -eq $nums) { "ok   version.h: $ver" } else { $fail++; "FAIL version.h: CSB_VERSION '$ver' is not MAJOR.MINOR.PATCH ($nums)" }

foreach ($arch in 'x64', 'x86') {
    $dll = Join-Path $OutDir "$arch\crowdsec-iis-bouncer.dll"
    if (-not (Test-Path $dll)) { $fail++; "FAIL $arch missing $dll"; continue }
    $vi = (Get-Item $dll).VersionInfo
    $fixed = "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart)", "$($vi.ProductMajorPart).$($vi.ProductMinorPart).$($vi.ProductBuildPart)"
    if ($ver -and $vi.FileVersion -eq $ver -and $vi.ProductVersion -eq $ver -and $fixed[0] -eq $ver -and $fixed[1] -eq $ver) { "ok   $arch version $ver" }
    else { $fail++; "FAIL $arch FileVersion '$($vi.FileVersion)' ($($fixed[0])), ProductVersion '$($vi.ProductVersion)' ($($fixed[1])), version.h says '$ver'" }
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
    # dumpbin prints the SafeSEH fields even when empty, so require a nonzero table address and count.
    if ($arch -eq 'x86') {
        if ($text.loadconfig -match '(?m)^\s*0*[1-9A-Fa-f][0-9A-Fa-f]*\s+Safe Exception Handler Table\s*$' -and
            $text.loadconfig -match '(?m)^\s*0*[1-9A-Fa-f][0-9A-Fa-f]*\s+Safe Exception Handler Count\s*$') { "ok   $arch SafeSEH table" }
        else { $fail++; "FAIL $arch missing: SafeSEH table" }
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
