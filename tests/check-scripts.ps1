# Non-admin checks of scripts\*.ps1, for CI and local use (run under pwsh and Windows PowerShell 5.1):
#  1. every script parses;
#  2. each Invoke-AppCmd call in install.ps1 reaches appcmd as exactly the intended tokens
#     (regression check for PowerShell splitting '-section:x' into two arguments).
# Needs python on PATH as a stand-in for appcmd.exe that prints the argv it receives.
#  3. with -Lint: PSScriptAnalyzer over scripts\ and tests\; Error findings fail, warnings are listed.
#  4. install.ps1's log_only edit for -Enforce and its PE check of the source DLLs (python3*.dll as sample).
#  5. iisreset exit codes are checked; install.ps1 commits only after its scheduled task is registered.
param([switch]$Lint)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$fail = 0

if ($Lint) {
    # Pinned: another installed version would report different findings.
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer | Where-Object Version -EQ '1.25.0')) {
        Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force -Repository PSGallery
    }
    Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Force
    $findings = foreach ($d in 'scripts', 'tests') { Invoke-ScriptAnalyzer -Path (Join-Path $root $d) -Recurse }
    foreach ($f in $findings) { '{0,-11} {1}:{2} {3}: {4}' -f $f.Severity, $f.ScriptName, $f.Line, $f.RuleName, $f.Message }
    $errs = @($findings | Where-Object Severity -EQ 'Error')
    if ($errs) { $fail += $errs.Count } else { "ok   PSScriptAnalyzer: no errors ($(@($findings).Count) warning/info findings listed above)" }
}

foreach ($f in Get-ChildItem (Join-Path $root 'scripts') -Filter *.ps1) {
    $errs = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs) | Out-Null
    if ($errs) { $fail++; "FAIL parse $($f.Name): $($errs[0].Message) (line $($errs[0].Extent.StartLineNumber))" }
    else { "ok   parse $($f.Name)" }
}

$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts\install.ps1'), [ref]$null, [ref]$null)
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-AppCmd' }, $true)
$calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-AppCmd' }, $true)
if (-not $fn -or -not $calls) { $fail++; 'FAIL argv: Invoke-AppCmd or its calls not found in install.ps1' }
else {
    . ([scriptblock]::Create($fn.Extent.Text))
    $AppCmd = (Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $argvPy = Join-Path ([IO.Path]::GetTempPath()) 'argv-print.py'
    Set-Content -Encoding ASCII $argvPy 'import sys, json; print(json.dumps(sys.argv[1:])); sys.exit(1)'
    $Name = 'CrowdSecAppSecBouncer'
    $Backup = 'crowdsec-iis-bouncer-0000'
    foreach ($c in $calls) {
        # Same call, with the printer script inserted as python's first argument.
        $text = $c.Extent.Text -replace '^Invoke-AppCmd', "Invoke-AppCmd '$argvPy'"
        $argv = $null
        try { Invoke-Expression $text } catch {
            # Invoke-AppCmd throws "... failed (1): <output>"; the output is the JSON argv list.
            if ($_.Exception.Message -match '(\["[^\r\n]*\])') { $argv = @($Matches[1] | ConvertFrom-Json | ForEach-Object { $_ }) }  # 5.1 emits the array as one object
        }
        $ok = $argv -and $argv.Count -eq 5 -and $argv[0] -eq 'set' -and $argv[1] -eq 'config' -and
              $argv[2] -like '/section:system.webServer/*' -and $argv[3] -like '/+`[*`]' -and $argv[4] -eq '/commit:apphost'
        if (-not $ok) { $ok = $argv -and $argv.Count -eq 3 -and $argv[0] -in 'add', 'restore', 'delete' -and $argv[1] -eq 'backup' -and $argv[2] -eq $Backup }
        if ($ok) { "ok   argv $($argv -join ' ')" }
        else { $fail++; "FAIL argv for: $($c.Extent.Text)`n     got: $($argv -join ' | ')" }
    }
    Remove-Item $argvPy -ErrorAction SilentlyContinue
}

# 4. install.ps1's ConvertTo-LogOnlyFalse (-Enforce on a kept config) and Assert-PeDll (source DLL check).
$fns = @{}
foreach ($n in 'ConvertTo-LogOnlyFalse', 'Assert-PeDll') {
    $fns[$n] = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
    if ($fns[$n]) { . ([scriptblock]::Create($fns[$n].Extent.Text)) } else { $fail++; "FAIL $n not found in install.ps1" }
}
if ($fns['ConvertTo-LogOnlyFalse']) {
    $ConfigPath = 'test.yaml'
    $cases = @(
        @("a: 1`r`nlog_only: true`r`nb: 2`r`n", "a: 1`r`nlog_only: false`r`nb: 2`r`n"),
        @("a: 1`r`n  LOG_ONLY : yes`r`n", "a: 1`r`nlog_only: false`r`n"),
        @("a: 1`r`n# log_only: true`r`n", "a: 1`r`n# log_only: true`r`nlog_only: false`r`n"),
        @("a: 1`r`n`r`n", "a: 1`r`nlog_only: false`r`n"))
    foreach ($c in $cases) {
        $got = ConvertTo-LogOnlyFalse $c[0]
        if ($got -ceq $c[1]) { "ok   log_only $($c[0] -replace '\r\n', '\n')" } else { $fail++; "FAIL log_only $($c[0] -replace '\r\n', '\n') got: $($got -replace '\r\n', '\n')" }
    }
    $threw = $false
    try { ConvertTo-LogOnlyFalse "log_only: true`r`nlog_only: true`r`n" | Out-Null } catch { $threw = $true }
    if ($threw) { 'ok   log_only: two lines rejected' } else { $fail++; 'FAIL log_only: two lines accepted' }
}
if ($fns['Assert-PeDll']) {
    # python's own DLL stands in for a built module: an x64 DLL on CI and dev machines.
    $dll = Get-ChildItem (Split-Path $AppCmd) -Filter 'python3*.dll' | Select-Object -First 1
    $expect = @(
        @($dll.FullName, 0x8664, $true), @($dll.FullName, 0x14C, $false),
        @($AppCmd, 0x8664, $false), @((Join-Path $root 'scripts\install.ps1'), 0x8664, $false))
    foreach ($e in $expect) {
        $ok = $true
        try { Assert-PeDll $e[0] $e[1] } catch { $ok = $false }
        if ($ok -eq $e[2]) { "ok   Assert-PeDll $(Split-Path -Leaf $e[0]) 0x$('{0:X}' -f $e[1]) -> $($e[2])" }
        else { $fail++; "FAIL Assert-PeDll $($e[0]) 0x$('{0:X}' -f $e[1]): expected $($e[2])" }
    }
}

# 5. Order checks: every iisreset is followed by a $LASTEXITCODE check, and install.ps1 deletes its backups
#    (the commit) only after the scheduled task is registered, outside the transaction's try block.
foreach ($s in 'install.ps1', 'uninstall.ps1') {
    $sAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root "scripts\$s"), [ref]$null, [ref]$null)
    $resets = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'iisreset' }, $true))
    if (-not $resets) { $fail++; "FAIL iisreset: no calls found in $s" }
    foreach ($r in $resets) {
        $stmt = $r.Parent  # the pipeline 'iisreset ... | Out-Null'
        $list = @($stmt.Parent.Statements)
        $next = $list[[array]::IndexOf($list, $stmt) + 1]
        if ($next -and $next.Extent.Text -match 'LASTEXITCODE') { "ok   $s checks $($r.Extent.Text)" }
        else { $fail++; "FAIL $s does not check `$LASTEXITCODE right after $($r.Extent.Text)" }
    }
}
$reg = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Register-ScheduledTask' }, $true)
$del = @($calls | Where-Object { $_.Extent.Text -match '^Invoke-AppCmd delete backup' })
$inTry = $false
if ($del -and $reg) {  # inside the try that also holds the task registration = the transaction
    for ($p = $del[0].Parent; $p; $p = $p.Parent) {
        if ($p -is [System.Management.Automation.Language.TryStatementAst] -and $p.Extent.StartOffset -lt $reg.Extent.StartOffset -and $p.Extent.EndOffset -gt $reg.Extent.EndOffset) { $inTry = $true }
    }
}
if ($reg -and $del.Count -eq 1 -and $reg.Extent.StartOffset -lt $del[0].Extent.StartOffset -and -not $inTry) { 'ok   install.ps1 commits after the scheduled task' }
else { $fail++; 'FAIL install.ps1: delete backup must come after Register-ScheduledTask, outside the transaction' }

if ($fail) { "$fail check(s) failed"; exit 1 }
'all script checks passed'
exit 0  # the argv printer leaves $LASTEXITCODE at 1; CI's wrapper would report that
