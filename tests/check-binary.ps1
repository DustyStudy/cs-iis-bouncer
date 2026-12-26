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
# Loaded only when install.ps1 calls the port guard, never by a worker process.
$delayedImports = 'fwpuclnt.dll'
$wantExports = 'AddPortGuard GetPortGuard RegisterModule RemovePortGuard'

$fail = 0
# /GS leaves no reliable PE marker (the static CRT always provides a Security Cookie), so check the build flags.
$cflags = Select-String -Path (Join-Path (Split-Path $PSScriptRoot) 'build.cmd') -Pattern '^set CFLAGS=' | Select-Object -First 1
# The PE CFG/EHCONT markers come from the linker and the static CRT, so they stay set even when module.obj is compiled without /guard:cf.
if ($cflags -and $cflags.Line -match '(?<=\s)/GS(?=\s)' -and $cflags.Line -match '(?<=\s)/sdl(?=\s)' -and $cflags.Line -match '(?<=\s)/Qspectre(?=\s)' -and $cflags.Line -match '(?<=\s)/guard:cf(?=\s)' -and $cflags.Line -notmatch '[/-]GS-') { 'ok   build.cmd sets /GS /sdl /Qspectre /guard:cf' }
else { $fail++; 'FAIL build.cmd CFLAGS lack /GS, /sdl, /Qspectre or /guard:cf, or set /GS-' }
$buildCmd = Get-Content (Join-Path (Split-Path $PSScriptRoot) 'build.cmd') -Raw
# The flag check above reads one line, so any other CFLAGS reset or %CFLAGS:x=y% substitution could drop flags unseen.
$resets = @([regex]::Matches($buildCmd, '(?im)^\s*set\s+"?CFLAGS=(?!%CFLAGS%\s)'))
if ($resets.Count -eq 1 -and $buildCmd -notmatch '(?i)%CFLAGS:') { 'ok   build.cmd sets CFLAGS once and only appends to it' }
else { $fail++; 'FAIL build.cmd resets CFLAGS more than once or edits it with %CFLAGS:...%' }
# The flags only count if every compile uses them unedited (delayed expansion !CFLAGS:x=! included).
# cl is looked for anywhere on a line, so "if ... cl", "call cl" or a path to it is refused too. Three compiles: the DLL and two tests.
$clLine = '(?im)^(?!\s*rem\b)[^\r\n]*?\bcl(\.exe)?"?\s[^\r\n]*'
foreach ($bad in 'if defined OUT cl /LD x', 'call cl /LD x', '"%VC%\bin\cl.exe" /LD x', '%VC%cl.exe /LD x', 'echo x&cl /LD x') {
    if ($bad -notmatch $clLine) { $fail++; "FAIL the cl pattern misses: $bad" }
}
$clLines = @([regex]::Matches($buildCmd, $clLine))
if ($clLines.Count -ge 3 -and -not ($clLines | Where-Object { $_.Value -notmatch '^\s*cl(\.exe)?\s+%CFLAGS%\s' }) -and $buildCmd -notmatch '(?i)!CFLAGS') { 'ok   every cl line starts with %CFLAGS%' }
else { $fail++; 'FAIL a cl line in build.cmd does not start with cl %CFLAGS%, there are fewer than three, or build.cmd uses !CFLAGS' }
# cl also takes options from inherited CL and _CL_ variables (a workflow's env, say), so both are cleared before the first compile.
$beforeCl = if ($clLines) { $buildCmd.Substring(0, $clLines[0].Index) } else { '' }
if ($beforeCl -match '(?m)^set "CL="\r?$' -and $beforeCl -match '(?m)^set "_CL_="\r?$' -and $beforeCl -match '(?m)^set "LINK="\r?$' -and $beforeCl -match '(?m)^set "_LINK_="\r?$') { 'ok   build.cmd clears CL, _CL_, LINK and _LINK_ before the first compile' }
else { $fail++; 'FAIL build.cmd does not clear CL, _CL_, LINK and _LINK_ before the first compile' }
# Anchored to the x64 block: its body lines are indented and its closing ')' is not.
if ($buildCmd -match '(?m)^if "%1"=="x64" \((\r?\n[ \t]+[^\r\n]*)*?\r?\n[ \t]+set CFLAGS=%CFLAGS%[^\r\n]*[ \t]/guard:ehcont[ \t]*\r?$') { 'ok   build.cmd adds /guard:ehcont to x64 CFLAGS' }
else { $fail++; 'FAIL build.cmd x64 CFLAGS lack /guard:ehcont' }
# cl lets a later off flag win (with / or -, on any set CFLAGS line, from the CL and _CL_ variables or in an @ response file), and source can opt functions out of /GS, CFG (image flags stay set) or /Qspectre, so look everywhere.
$root = Split-Path $PSScriptRoot
$optOut = '[/-](GS|sdl|Qspectre|guard:cf|guard:ehcont)-|\bset\s+/[ap]\s+"?_?CL_?=|\bset\s+"?_?CL_?=(?!"?\s*$)|(\bcl|CFLAGS=).*\s"?@'
foreach ($bad in '/GS-', '-GS-', '-sdl-', '-Qspectre-', '-guard:cf-', '-guard:ehcont-', 'set CL=-GS', '@set _CL_=%X%', 'if defined X set "_CL_=%X%"', 'set /p CL=<f', '<f set /p _CL_=', 'cl %CFLAGS% @"f.rsp"', 'set CFLAGS=%CFLAGS% @f.rsp') {
    if ($bad -notmatch $optOut) { $fail++; "FAIL the opt-out pattern misses: $bad" }
}
foreach ($good in 'set "CL="', 'set "_CL_="', '@echo off') { if ($good -match $optOut) { $fail++; "FAIL the opt-out pattern refuses: $good" } }
$gsOff = @(Select-String -Path (Join-Path $root 'build.cmd') -Pattern $optOut) +
         @(Get-ChildItem (Join-Path $root 'src') -Recurse -File | Select-String -Pattern 'safebuffers|strict_gs_check\s*\(\s*(push\s*,\s*)?off|guard\s*\(\s*(nocf|ignore)|spectre\s*\(\s*nomitigation')
if ($gsOff) { $fail++; $gsOff | ForEach-Object { "FAIL hardening opt-out: $($_.Path):$($_.LineNumber)" } }
else { 'ok   no /GS-, /sdl-, /Qspectre-, /guard:cf-, /guard:ehcont- (or with a dash), CL or _CL_ value, response file, safebuffers, strict_gs_check(off), guard(nocf|ignore) or spectre(nomitigation)' }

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
    $deps = @{ now = @(); delayed = @() }; $kind = 'now'
    foreach ($l in & $dumpbin.FullName /nologo /dependents $dll) {
        $l = $l.Trim()
        if ($l -match 'delay load dependencies') { $kind = 'delayed' }
        elseif ($l -match '\.dll$' -and $l -ne $dll -and $l -notmatch '\\') { $deps[$kind] += $l }
    }
    $extra = @($deps.now | Where-Object { $allowedImports -notcontains $_ })
    if ($extra -or -not $deps.now) { $fail++; "FAIL $arch unexpected imports: $($extra -join ', ')" } else { "ok   $arch imports only $($deps.now -join ', ')" }
    if (($deps.delayed -join ',') -eq $delayedImports) { "ok   $arch delay-loads only $delayedImports" } else { $fail++; "FAIL $arch must delay-load $delayedImports and nothing else: $($deps.delayed -join ', ')" }
    $exports = @(& $dumpbin.FullName /nologo /exports $dll | ForEach-Object { if ($_ -match '^\s+\d+\s+[0-9A-F]+\s+[0-9A-F]{8}\s+(\S+)') { $Matches[1] } } | Sort-Object) -join ' '
    if ($exports -eq $wantExports) { "ok   $arch exports only $exports" } else { $fail++; "FAIL $arch exports '$exports', not '$wantExports'" }
}

# The port guard as the scripts call it: install.ps1's native code on the built x64 DLL. A bad argument is refused before Windows' filters are touched.
$code = [regex]::Match([IO.File]::ReadAllText((Join-Path $root 'scripts\install.ps1')), "(?s)\`$GuardCode = @'\r?\n(.*?)\r?\n'@").Groups[1].Value
$x64 = Join-Path $OutDir 'x64\crowdsec-iis-bouncer.dll'
if ($code -and (Test-Path $x64)) {
    Add-Type -TypeDefinition $code
    $copy = Join-Path ([IO.Path]::GetTempPath()) "guard-$([guid]::NewGuid()).dll.guard"
    [IO.File]::WriteAllBytes($copy, [IO.File]::ReadAllBytes((Resolve-Path $x64).ProviderPath))
    $why = try { [CsbPortGuard]::Add($copy, 0, 'x') } catch { $_.Exception.InnerException.Message }
    $mods = @([Diagnostics.Process]::GetCurrentProcess().Modules | Where-Object { $_.FileName -eq $copy -or $_.ModuleName -eq 'fwpuclnt.dll' })
    if ($why -like 'AddPortGuard: 0x00000057 *' -and -not $mods) { 'ok   install.ps1 calls the port guard in the DLL, which loads fwpuclnt.dll only when it needs it and is let go of' }
    else { $fail++; "FAIL port guard call: '$why', still loaded: $($mods.ModuleName -join ', ')" }
    # The real thing on a throwaway machine only (an administrator there): it would replace and remove the guard of an installed bouncer.
    if ($env:GITHUB_ACTIONS) {
        $rm = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts\uninstall.ps1'), [ref]$null, [ref]$null).Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Remove-PortGuard' }, $true)
        . ([scriptblock]::Create($rm.Extent.Text))
        $WinDir = Split-Path ([Environment]::SystemDirectory); $program = "$WinDir\System32\cmd.exe"
        $listen = { param($port) $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, $port); try { $l.Start(); 'listens' } catch { "$($_.Exception.InnerException.ErrorCode)" } finally { $l.Stop() } }
        $got = try {
            "$([CsbPortGuard]::Get($copy))", (& $listen 17422)
            [CsbPortGuard]::Add($copy, 17421, "$WinDir\explorer.exe"); "$([CsbPortGuard]::Get($copy))"
            [CsbPortGuard]::Add($copy, 17422, $program); "$([CsbPortGuard]::Get($copy))"; & $listen 17422; & $listen 17421
            Remove-PortGuard; "$([CsbPortGuard]::Get($copy))"; & $listen 17422
            [CsbPortGuard]::Add($copy, 17422, $program); [CsbPortGuard]::Remove($copy); "$([CsbPortGuard]::Get($copy))"
        } catch { "$_" }
        try { [CsbPortGuard]::Remove($copy) } catch { $got = @($got) + "cleanup: $_" }
        if (($got -join ',') -eq ",listens,17421 $WinDir\explorer.exe,17422 $program,10013,listens,,listens,") { 'ok   the port guard refuses others, reads back port and program, is replaced by a second one, and both scripts can remove it' }
        else { $fail++; "FAIL port guard on this machine: $($got -join ',')" }
    } else { 'skip the port guard on real filters (only on a CI runner)' }
    Remove-Item -LiteralPath $copy
} else { $fail++; 'FAIL $GuardCode not found in install.ps1, or no x64 DLL' }

if ($fail) { "$fail check(s) failed"; exit 1 }
'all binary checks passed'
exit 0
