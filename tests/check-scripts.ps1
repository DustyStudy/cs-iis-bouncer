# Non-admin checks of scripts\*.ps1, for CI and local use (run under pwsh and Windows PowerShell 5.1):
#  1. every script parses;
#  2. each Invoke-AppCmd call in install.ps1 reaches appcmd as exactly the intended tokens
#     (regression check for PowerShell splitting '-section:x' into two arguments).
# Needs python on PATH as a stand-in for appcmd.exe that prints the argv it receives.
#  3. with -Lint: PSScriptAnalyzer over scripts\ and tests\; Error findings fail, warnings are listed.
param([switch]$Lint)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$fail = 0

if ($Lint) {
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
        Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force -Repository PSGallery
    }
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
        if ($ok) { "ok   argv $($argv[2]) $($argv[3])" }
        else { $fail++; "FAIL argv for: $($c.Extent.Text)`n     got: $($argv -join ' | ')" }
    }
    Remove-Item $argvPy -ErrorAction SilentlyContinue
}

if ($fail) { "$fail check(s) failed"; exit 1 }
'all script checks passed'
exit 0  # the argv printer leaves $LASTEXITCODE at 1; CI's wrapper would report that
