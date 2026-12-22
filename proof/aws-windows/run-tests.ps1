#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Runs the live tests (blocks 0-35) on the proof instance.
.DESCRIPTION
  Sends every request to http://localhost (no laptop proxy in the way), reads the bouncer's events that each
  request produced, and prints one compact PASS/FAIL/OBSERVE/SKIP table (small enough for SSM's 24,000-char
  output). Full detail (response snippets, whole event messages) goes to C:\cs-proof\results.txt.
  Tests that change the bouncer config, CrowdSec's AppSec config or http.sys limits restore them at the end,
  also when the run fails.
.PARAMETER Skip431
  Skip test 22 (raises http.sys MaxFieldLength/MaxRequestBytes and restarts the HTTP service twice).
.PARAMETER Only
  Test ids to run, e.g. -Only 23d,24a,27. A block runs whole when it holds one of the ids (27 is a CrowdSec
  restart probe). The baseline checks before the tests and every restore still run.
#>
param([switch]$Skip431, [string[]]$Only)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Service cmdlets print "WARNING: Waiting for service ..." every second; on Dec 15 those filled SSM's output.
$WarningPreference = 'SilentlyContinue'

$Work = 'C:\cs-proof'
$Bodies = Join-Path $Work 'bodies'
$ResultsFile = Join-Path $Work 'results.txt'
$Base = 'http://localhost'
$LogName = 'CrowdSec IIS Bouncer'
$AppCmd = "$env:windir\system32\inetsrv\appcmd.exe"
$Pools = 'DefaultAppPool', 'CsCore', 'CsMvc5', 'CsX86'
$BouncerCfg = Join-Path $env:ProgramData 'CrowdSec\bouncers\crowdsec-iis-bouncer.yaml'
$AppsecCfg = Join-Path $env:ProgramData 'CrowdSec\config\appsec-configs\cs-proof.yaml'
$HttpParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$XssQuery = '/x.aspx?q=%3Cscript%3Ealert(1)%3C/script%3E'

New-Item -ItemType Directory -Force $Bodies | Out-Null
Set-Content -Path $ResultsFile -Value "cs-iis-bouncer live test $(Get-Date -Format o)" -Encoding UTF8
function Write-Detail([string]$m) { Add-Content -Path $ResultsFile -Value $m -Encoding UTF8 }

$rows = New-Object System.Collections.ArrayList

# ---------- helpers ----------

function Get-Watermark {
    $e = Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { $e.RecordId } else { 0 }
}
function Get-EventsSince([long]$Mark) {
    @(Get-WinEvent -LogName $LogName -MaxEvents 300 -ErrorAction SilentlyContinue |
        Where-Object { $_.RecordId -gt $Mark } | Sort-Object RecordId)
}
function Get-EventText($e) {
    $m = if ($e.Message) { $e.Message } else { [string]$e.Properties[0].Value }
    $m -replace '\s+', ' '
}
# "1000 blocked: <local reason> st=403 us=812", without ip/host/uri noise. -Uri adds the cooked_uri tail.
function Format-Event($e, [switch]$Uri) {
    $m = Get-EventText $e
    $s = "$($e.Id) $(($m -split ' ip=')[0])"
    if ($m -match 'appsec_status=(\d+)') { $s += " st=$($Matches[1])" }
    if ($m -match 'appsec_us=(\d+)') { $s += " us=$($Matches[1])" }
    if ($Uri -and $m -match 'cooked_uri=(\S+)') { $c = $Matches[1]; $s += " cooked=..." + $c.Substring([Math]::Max(0, $c.Length - 70)) }
    $s
}

function New-Body([string]$Name, [string]$Text) {
    $p = Join-Path $Bodies $Name
    [IO.File]::WriteAllText($p, $Text, (New-Object Text.ASCIIEncoding))
    $p
}

# One request through curl.exe. Headers go through a file (-H @file): Windows PowerShell 5.1 mangles quotes in
# native arguments, and a file keeps real tabs. "Expect:" stops curl's 100-continue on large bodies.
function Invoke-Req([string]$Path, [string]$Method = 'GET', [string[]]$Headers = @(), [string]$BodyFile) {
    $hdr = Join-Path $Bodies 'headers.txt'
    [IO.File]::WriteAllText($hdr, ((@('Expect:') + $Headers) -join "`n") + "`n", (New-Object Text.ASCIIEncoding))
    $resp = Join-Path $Work 'resp.txt'
    $a = @('-s', '-o', $resp, '-w', '%{http_code}', '--max-time', '180', '--path-as-is', '-X', $Method, '-H', "@$hdr")
    if ($BodyFile) { $a += '--data-binary', "@$BodyFile" }
    $a += "$Base$Path"
    $code = & curl.exe @a
    $exit = $LASTEXITCODE
    $body = if (Test-Path $resp) { [IO.File]::ReadAllText($resp) } else { '' }
    @{ code = [string]$code; body = $body; exit = $exit }
}

# Runs one request and records a row. Want: '403', '200|403', '!200' (anything but 200). Event: the event id
# that must appear (with EventText in its message); NoBlockEvent: no 1000/1001 may appear.
function Test-Req {
    param([string]$Id, [string]$Name, [string]$Path, [string]$Method = 'GET', [string[]]$Headers = @(),
        [string]$BodyFile, [string]$Want, [int]$EventId, [string]$EventText, [switch]$NoBlockEvent,
        [switch]$Observe, [switch]$ShowUri, [switch]$Fresh, [long]$MaxUs)
    if ($Fresh) { Invoke-Recycle (Get-PoolFor $Path) }
    $mark = Get-Watermark
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Req -Path $Path -Method $Method -Headers $Headers -BodyFile $BodyFile
    $ms = $sw.ElapsedMilliseconds
    Start-Sleep -Milliseconds 300  # the event is written before the response, but give the log a moment
    $ev = Get-EventsSince $mark
    $codeOk = if ($Want -match '^!(\d+)$') { $r.code -ne $Matches[1] } else { $r.code -in ($Want -split '\|') }
    $evOk = $true
    $hit = @($ev | Where-Object { $_.Id -eq $EventId -and (-not $EventText -or (Get-EventText $_) -like "*$EventText*") })
    if ($EventId) { $evOk = $hit.Count -gt 0 }
    if ($NoBlockEvent) { $evOk = -not ($ev | Where-Object { $_.Id -in 1000, 1001 }) }
    # Round 7: appsec_us of the matching event must be within the deadline plus a margin.
    $us = if ($hit) { Get-AppsecDuration $hit[0] } else { $null }
    if ($MaxUs -and -not ($null -ne $us -and $us -le $MaxUs)) { $evOk = $false }
    $result = if ($Observe) { 'OBSERVE' } elseif ($codeOk -and $evOk) { 'PASS' } else { 'FAIL' }
    $evShort = (@($ev | ForEach-Object { Format-Event $_ -Uri:$ShowUri }) -join ' | ')
    Add-Row $Id $Name $(if ($MaxUs) { "$Want us<=$($MaxUs / 1000)ms" } else { $Want }) $r.code $result $evShort
    $b = $r.body -replace '\s+', ' '
    if ($b.Length -gt 200) { $b = $b.Substring(0, 200) }
    $h = $Headers | ForEach-Object { if ($_.Length -gt 120) { $_.Substring(0, 120) + '...' } else { $_ } }
    Write-Detail "[$Id] $Name`n  $Method $Path  headers: $($h -join ' ; ')  body: $BodyFile`n  -> $($r.code) $result  response: $b"
    foreach ($e in $ev) { Write-Detail "  event $($e.Id) $(Get-EventText $e)" }
    $script:last = @{ code = $r.code; events = $ev; ms = $ms; exit = $r.exit; us = $us }
}
function Get-AppsecDuration($e) { if ((Get-EventText $e) -match 'appsec_us=(\d+)') { [long]$Matches[1] } else { $null } }
# Fails the last row (with a note) when a check made after Test-Req does not hold.
function Set-LastRow($Ok, [string]$Note) {
    $row = $rows[$rows.Count - 1]
    if (-not [bool]$Ok -and $row.Result -eq 'PASS') { $row.Result = 'FAIL' }
    $row.Event = "$Note; $($row.Event)"
    if ($row.Event.Length -gt 110) { $row.Event = $row.Event.Substring(0, 107) + '...' }
}
# Event 1002 is logged at most once a minute per worker process: tests that need a fresh one use -Fresh,
# which recycles the pool serving the path (a new worker logs its first failure at once).
function Get-PoolFor([string]$Path) {
    switch -regex ($Path) { '^/core/' { 'CsCore' } '^/mvc5/' { 'CsMvc5' } '^/x86/' { 'CsX86' } default { 'DefaultAppPool' } }
}
function Add-Row($Id, $Name, $Want, $Got, $Result, $Ev) {
    $evCap = if ($Ev.Length -gt 110) { $Ev.Substring(0, 107) + '...' } else { $Ev }
    [void]$rows.Add([pscustomobject]@{ T = $Id; Test = $Name; Want = $Want; Got = $Got; Result = $Result; Event = $evCap })
}

# Windows PowerShell 5.1 under 'Stop' turns a native exe's stderr into a throw; collect it as text instead.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { (& $Exe @Arguments 2>&1 | ForEach-Object { "$_" }) -join ' ' } finally { $ErrorActionPreference = $eap }
}

# net stop http /y stops every service that depends on HTTP (IIS, WinRM, ...): start again exactly those that ran.
function Restart-HttpService {
    $up = @((Get-Service http).DependentServices | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
    Write-Detail "net stop http: $(Invoke-Native net.exe 'stop', 'http', '/y')"
    Start-Service http
    if ($up) { Start-Service $up }
    # IIS needs a few seconds after the restart; a request sent at once gets no answer (curl 000).
    foreach ($i in 1..60) {
        if ((& curl.exe -s -o NUL -w '%{http_code}' --max-time 5 'http://localhost/x.aspx') -eq '200') { return }
        Start-Sleep -Seconds 1
    }
    throw 'IIS did not answer within 60 s after the HTTP service restart'
}

function Invoke-Recycle([string[]]$Names = $Pools) {
    $old = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | Where-Object { $c = $_.CommandLine; $Names | Where-Object { $c -like "*-ap `"$_`"*" } } | ForEach-Object { [int]$_.ProcessId })
    foreach ($n in $Names) { [void](Invoke-Native $AppCmd 'recycle', 'apppool', "/apppool.name:$n") }
    Start-Sleep -Seconds 2
    # The old worker serves requests until the new one has started, which takes 2 s longer while AppSec hangs.
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($old -and (Get-Process -Id $old -ErrorAction SilentlyContinue)) {
        if ($sw.Elapsed.TotalSeconds -gt 30) { Write-Detail "recycle: an old worker of $($Names -join ', ') still runs after 30 s"; break }
        Start-Sleep -Milliseconds 200
    }
}

# key: value lines, as install.ps1 writes them. A key the file does not have (a kept older config) is added.
function Set-BouncerConfig([hashtable]$Values) {
    $t = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($BouncerCfg))
    foreach ($k in $Values.Keys) {
        $re = "(?im)^[ \t]*$k[ \t]*:[^\r\n]*"
        $n = [regex]::Matches($t, $re).Count
        if ($n -gt 1) { throw "$BouncerCfg holds more than one '$k' line" }
        $t = if ($n) { [regex]::Replace($t, $re, "${k}: $($Values[$k])") } else { $t.TrimEnd() + "`r`n${k}: $($Values[$k])`r`n" }
    }
    Write-ConfigBytes ((New-Object Text.UTF8Encoding $false).GetBytes($t))
    Write-Detail "config: $(($Values.Keys | ForEach-Object { "$_=$($Values[$_])" }) -join ', ')"
    Invoke-Recycle
}
# w3wp opens the config (sharing read) when a worker starts: retry a sharing violation, as install.ps1 does.
function Write-ConfigBytes([byte[]]$Bytes) {
    for ($i = 1; ; $i++) {
        try { [IO.File]::WriteAllBytes($BouncerCfg, $Bytes); return }
        catch { if ($i -ge 20) { throw } }
        Start-Sleep -Milliseconds 300
    }
}

# Extra lines at the end of the config (override, trusted_proxies: keys Set-BouncerConfig does not find in it). The
# caller puts the file back with Write-ConfigBytes.
function Add-BouncerConfig([string[]]$Lines) {
    $t = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($BouncerCfg)).TrimEnd()
    Write-ConfigBytes ((New-Object Text.UTF8Encoding $false).GetBytes($t + "`r`n" + ($Lines -join "`r`n") + "`r`n"))
    Write-Detail "config: added $($Lines -join ' | ')"
    Invoke-Recycle
}

function Test-Port([int]$Port) {
    $tcp = New-Object Net.Sockets.TcpClient
    try { $tcp.Connect('127.0.0.1', $Port); $true } catch { $false } finally { $tcp.Dispose() }
}
# AppSec is ready when an XSS probe is blocked again (CRS takes a while to load after a restart).
function Wait-AppsecReady {
    $deadline = (Get-Date).AddMinutes(4)
    while ($true) {
        if ((Test-Port 7422) -and (Invoke-Req $XssQuery).code -eq '403') { return }
        if ((Get-Date) -gt $deadline) { throw 'AppSec did not block the XSS probe within 4 minutes of a CrowdSec start' }
        Start-Sleep -Seconds 3
    }
}
# Who holds TCP connections to and on AppSec's port, by state and process.
function Get-AppsecConnection {
    $parts = foreach ($side in 'RemotePort', 'LocalPort') {
        $q = @{ $side = 7422; ErrorAction = 'SilentlyContinue' }
        $g = @(Get-NetTCPConnection @q) | Group-Object State, OwningProcess | ForEach-Object {
            $o = $_.Group[0].OwningProcess
            "$($_.Group[0].State) $((Get-Process -Id $o -ErrorAction SilentlyContinue).ProcessName)/$o x$($_.Count)"
        }
        "$(if ($side -eq 'RemotePort') { 'to' } else { 'on' }) 7422: $(if ($g) { $g -join ', ' } else { 'none' })"
    }
    $parts -join '; '
}
# A stop is bounded at 60 s: on Dec 15 (round 7 DLLs) CrowdSec hung in StopPending for 33 min. After that the
# process is killed; the kill and the connections at that moment are logged.
$csKills = 0
$csNote = ''
function Stop-CrowdSec {
    $svc = Get-Service crowdsec
    if ($svc.Status -eq 'Stopped') { return }
    Write-Detail "crowdsec stop; $(Get-AppsecConnection)"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if ($svc.Status -ne 'StopPending') { $svc.Stop() }
    try {
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        $script:csNote = "stopped in $([int]$sw.Elapsed.TotalSeconds) s"
    } catch {
        $note = "not stopped after 60 s; $(Get-AppsecConnection)"
        $csPid = (Get-CimInstance Win32_Service -Filter "Name='crowdsec'").ProcessId
        if ($csPid) { Stop-Process -Id $csPid -Force }
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        $script:csKills++
        $script:csNote = "KILLED pid ${csPid}: $note"
    }
    Write-Detail "crowdsec: $($script:csNote)"
}
function Start-CrowdSec {
    $svc = Get-Service crowdsec
    if ($svc.Status -ne 'Running') { $svc.Start(); $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(120)) }
    Wait-AppsecReady
}
function Restart-CrowdSec { Stop-CrowdSec; Start-CrowdSec }
# -Only: does this block hold one of the requested ids?
function Test-Block([string[]]$Ids) { -not $Only -or [bool]($Ids | Where-Object { $_ -in $Only }) }
function Set-BodySizeAction([string]$Action) {
    $t = [IO.File]::ReadAllText($AppsecCfg)
    $t = $t -replace 'SetBodySizeExceededAction\("[a-z]+"\)', "SetBodySizeExceededAction(`"$Action`")"
    [IO.File]::WriteAllText($AppsecCfg, $t, (New-Object Text.ASCIIEncoding))
    Write-Detail "crowdsec body_size_exceeded_action=$Action"
    Restart-CrowdSec
}

# Puts back the http.sys values saved before test 22 (or removes them if there were none), then restarts HTTP.
function Restore-HttpLimits {
    foreach ($n in 'MaxFieldLength', 'MaxRequestBytes') {
        if ($null -ne $httpSaved[$n]) { New-ItemProperty -Force $HttpParams -Name $n -PropertyType DWord -Value $httpSaved[$n] | Out-Null }
        elseif ($null -ne (Get-ItemProperty $HttpParams -Name $n -ErrorAction SilentlyContinue)) { Remove-ItemProperty $HttpParams -Name $n }
    }
    Restart-HttpService
}

function Get-PoolPid([string]$Pool) {
    $p = Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | Where-Object { $_.CommandLine -match "-ap `"$Pool`"" } | Select-Object -First 1
    if ($p) { [int]$p.ProcessId } else { 0 }
}

# ---------- saved state, restored in finally ----------
$origBouncer = [IO.File]::ReadAllBytes($BouncerCfg)
$origAppsec = [IO.File]::ReadAllBytes($AppsecCfg)
$httpTouched = $false
$httpSaved = @{}

$soap11 = '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Echo xmlns="http://tempuri.org/"><s>{0}</s></Echo></soap:Body></soap:Envelope>'
$soapAction = 'SOAPAction: "http://tempuri.org/Echo"'
$form = 'Content-Type: application/x-www-form-urlencoded'
$hpp = 'id=1/*&id=*/union/*&id=*/select/*&id=*/pw'
$hppTail = '&id=1/*&id=*/union/*&id=*/select/*'
$copyCap = 'form copy for AppSec over its limit'
$failClosedTimeout = 'appsec timeout (fails closed)'
# Round 7 (PR #23): an AppSec call ends at appsec_timeout_ms (measured overshoot under 20 ms); allow 250 ms for
# IIS and event overhead. 450 ms is the 200 ms default plus that margin.
$marginUs = 250000
$max200 = 200000 + $marginUs
$big35 = New-Body 'pct-3.5m.txt' ('a=' + ('%' * 3500000))
$big33 = New-Body 'pct-3.3m-hpp.txt' ('a=' + ('%' * 3300000) + $hppTail)
$big27 = New-Body 'pct-2.7m-hpp.txt' ('a=' + ('%' * 2700000) + $hppTail)
$x1m = New-Body 'x-1m.txt' ('a=' + ('x' * 1000000) + '&id=1&id=2')
if ($Only) { Write-Detail "only: $($Only -join ',')" }

try {
    Write-Detail "curl: $(Invoke-Native curl.exe '-V')"
    Write-Detail "cscli: $(Invoke-Native "$env:ProgramFiles\CrowdSec\cscli.exe" 'version')"
    Wait-AppsecReady
    # ---- 33: the config as install.ps1 -Enforce wrote it, so before the first change to it ----
    if (Test-Block @('33a', '33b')) {
        Test-Req '33a' 'new -Enforce config: a body over 64 KB blocked' '/params.ashx' POST @($form) (New-Body 'x-70k.txt' ('a=' + ('x' * 70000))) -Want 403 -EventId 1000 -EventText 'reason=body_limit'
        Test-Req '33b' 'no FP: a 2 KB form with that config' '/params.ashx' POST @($form) (New-Body 'x-2k.txt' ('a=' + ('x' * 2000))) -Want 200 -NoBlockEvent
    }

    # install.ps1 -Enforce writes ban and block; most tests below were written for passthrough and log (23b tests ban, 29b block).
    Set-BouncerConfig @{ appsec_failure_action = 'passthrough'; body_limit_action = 'log' }

    $jsonHit = New-Body 'json-hit.json' '{"VMwareSSOToken":"saml2"}'
    $jsonOk = New-Body 'json-ok.json' '{"VMwareSSOToken":"ok"}'
    $xmlHit = New-Body 'xml-hit.xml' '<a>saml2</a>'
    $any = New-Body 'any.txt' 'x=1'

    # ---- Baseline ----
    if (Test-Block @('0a', '0b', '0c', '0d', '0e', '0f', '0g')) {
        Test-Req '0a' 'x.aspx plain' '/x.aspx' -Want 200 -NoBlockEvent
        Test-Req '0b' 'x.aspx XSS query' $XssQuery -Want 403 -EventId 1000
        Stop-CrowdSec
        Test-Req '0c' 'XSS GET, CrowdSec stopped (passthrough)' $XssQuery -Want 200 -EventId 1002 -EventText 'request passed' -Fresh -MaxUs $max200
        Test-Req '0d' 'CrowdSec stopped: 20 KB form fails closed' '/params.ashx' POST @($form) (New-Body 'x-20k.txt' ('a=' + ('x' * 20000))) -Want 403 -EventId 1002 -EventText 'over 16 KiB (fails closed)' -Fresh -MaxUs $max200
        Test-Req '0e' 'CrowdSec stopped: 2 KB form passes' '/params.ashx' POST @($form) (New-Body 'x-2k.txt' ('a=' + ('x' * 2000))) -Want 200 -NoBlockEvent
        # The decoded path differs, which means a second AppSec call: a stopped engine must not look like a slow one.
        Test-Req '0f' 'CrowdSec stopped: GET /./x.aspx passes' '/./x.aspx' -Want 200 -EventId 1002 -EventText 'request passed' -Fresh -MaxUs $max200
        Test-Req '0g' 'CrowdSec stopped: the next small GET passes' '/x.aspx' -Want 200 -NoBlockEvent
        Start-CrowdSec
    }

    # ---- R1 (PR #16) ----
    if (Test-Block @('1a', '1b', '1c', '1d', '1e', '2a', '2b', '3', '4', '5a', '5b', '5c', '6a', '6b', '7', '8a', '8b', '8c', '8d', '9', '10a', '10b', '10c', '11a', '11b', '12a', '12b', '12c', '12d', '13', '14', '15', '16', '17')) {
        $i = 0
        foreach ($ct in 'application/json', 'text/json', 'Application/JSON', 'application/vnd.api+json') {
            Test-Req "1$([char](97 + $i))" "core [FromBody] $ct" '/core/home/json' POST @("Content-Type: $ct") $jsonHit -Want 403 -EventId 1000; $i++
        }
        Test-Req '1e' 'core minimal API /min application/json' '/core/min' POST @('Content-Type: application/json') $jsonHit -Want 403 -EventId 1000
        Test-Req '2a' 'ASMX T-XML Text/Xml' '/Svc.asmx' POST @('Content-Type: Text/Xml') $xmlHit -Want 403 -EventId 1000
        Test-Req '2b' 'ASMX T-XML application/soap+xml' '/Svc.asmx' POST @('Content-Type: application/soap+xml') $xmlHit -Want 403 -EventId 1000
        Test-Req '3' 'x-www-form-urlencoded+json' '/core/home/json' POST @('Content-Type: application/x-www-form-urlencoded+json') $any -Want 403 -EventId 1000 -EventText 'different body type'
        Test-Req '4' 'no FP: json; charset=utf-8, ok' '/core/home/json' POST @('Content-Type: application/json; charset=utf-8') $jsonOk -Want 200 -NoBlockEvent

        # ---- R2 (PR #17) ----
        $i = 0
        foreach ($ct in 'application/xml+json', 'text/json, application/xml', 'text/json (c)') {
            Test-Req "5$([char](97 + $i))" "core T-JSON $ct" '/core/home/json' POST @("Content-Type: $ct") $jsonHit -Want 403 -EventId 1000; $i++
        }
        Test-Req '6a' 'MVC5 T-JSON Application/JSONx' '/mvc5/home/json' POST @('Content-Type: Application/JSONx') $jsonHit -Want 403 -EventId 1000
        Test-Req '6b' 'MVC5 T-JSON APPLICATION/JSON-patch' '/mvc5/home/json' POST @('Content-Type: APPLICATION/JSON-patch') $jsonHit -Want 403 -EventId 1000
        Test-Req '7' 'application/json+xml' '/core/home/json' POST @('Content-Type: application/json+xml') $jsonHit -Want 403 -EventId 1000 -EventText 'different body type to classic ASP.NET and ASP.NET Core'
        $i = 0
        foreach ($p in '/x.aspx.', '/x.aspx%20', '/x.aspx::$DATA', '/x.aspx;.jpg') {
            Test-Req "8$([char](97 + $i))" "path suffix $p not served" $p -Want '!200'; $i++
        }
        Add-Row '9' 'HTTP/2 request trailers (observe)' '-' '-' 'SKIP' 'needs an HTTP/2 client that sends request trailers; not run here'

        # ---- R3 (PR #18) ----
        $cmdHit = New-Body 'cmd-hit.txt' 'cmd=whoami'
        Test-Req '10a' "form CT 'application /x-www...'" '/core/home/form' POST @('Content-Type: application /x-www-form-urlencoded') $cmdHit -Want 403 -EventId 1000
        Test-Req '10b' 'form CT application<TAB>/x-www...' '/core/home/form' POST @("Content-Type: application`t/x-www-form-urlencoded") $cmdHit -Want 403 -EventId 1000
        Test-Req '10c' 'no FP: plain form cmd=ls' '/core/home/form' POST @($form) (New-Body 'cmd-ok.txt' 'cmd=ls') -Want 200 -NoBlockEvent
        $ibm = Join-Path $Bodies 'soap-ibm037.xml'
        $ibmText = ($soap11 -f 'saml2') -replace 'encoding="utf-8"', 'encoding="ibm037"'   # not inline: a comma inside a method call splits the arguments
        [IO.File]::WriteAllBytes($ibm, [Text.Encoding]::GetEncoding(37).GetBytes($ibmText))
        Test-Req '11a' 'ASMX charset_=ibm037 envelope' '/Svc.asmx' POST @('Content-Type: text/xml; charset_=ibm037', $soapAction) $ibm -Want 403 -EventId 1000 -EventText 'charset AppSec cannot read'
        Test-Req '11b' 'no FP: ASMX utf-8 envelope' '/Svc.asmx' POST @('Content-Type: text/xml; charset=utf-8', $soapAction) (New-Body 'soap-ok.xml' ($soap11 -f 'hello')) -Want 200 -NoBlockEvent
        Test-Req '12a' 'HPP GET id=1/*&id=*/union/*...' "/params.ashx?$hpp" -Want 403 -EventId 1000
        Test-Req '12b' 'HPP POST form same pairs' '/params.ashx' POST @($form) (New-Body 'hpp.txt' $hpp) -Want 403 -EventId 1000
        Test-Req '12c' 'no FP: checkbox form c=a&c=b' '/params.ashx' POST @($form) (New-Body 'checkbox.txt' 'c=a&c=b') -Want 200 -NoBlockEvent
        Test-Req '12d' 'c=a&c=b + HPP: cooked_uri shows c=a,b' '/params.ashx' POST @($form) (New-Body 'checkbox-hpp.txt' "c=a&c=b&$hpp") -Want 403 -EventId 1000 -Observe -ShowUri
        Test-Req '13' 'WCF text/html T-XML' '/Svc.svc' POST @('Content-Type: text/html') (New-Body 'wcf-hit.xml' '<Item><x>saml2</x></Item>') -Want 403 -EventId 1000
        Test-Req '14' '1001 form pairs (too_many_args)' '/params.ashx' POST @($form) (New-Body 'pairs1001.txt' (('a=1&' * 1000) + 'cmd=whoami')) -Want 403 -EventId 1000

        # ---- R4 (PR #19) ----
        Test-Req '15' 'Params join query+form+cookie' '/params.ashx?id=1/*' POST @($form, 'Cookie: id=*/select/*') (New-Body 'id-union.txt' 'id=*/union/*') -Want 403 -EventId 1000
        Test-Req '16' 'query id + cookie id join' '/params.ashx?id=1/*union/*' -Headers @('Cookie: id=*/select 1') -Want 403 -EventId 1000 -ShowUri
        Test-Req '17' 'no FP: ?lang=en + Cookie lang=en' '/params.ashx?lang=en' -Headers @('Cookie: lang=en') -Want 200 -NoBlockEvent
    }

    # ---- R5 (PR #20) + round 6 (PR #22): max_body_bytes 4 MiB, form copy cap 8 MiB, timeouts fail closed ----
    if (Test-Block @('18', '19a', '19b', '19c', '19d', '19e', '19f', '20')) {
        Set-BouncerConfig @{ max_body_bytes = 4194304 }
        Set-BodySizeAction 'partial'
        Test-Req '18' 'copy cap: a= + 3.5 MB % (copy 10.5 MB)' '/params.ashx' POST @($form) $big35 -Want 403 -EventId 1000 -EventText $copyCap
        Test-Req '19a' 'copy cap: 3.3 MB % + HPP (copy 9.9 MB)' '/params.ashx' POST @($form) $big33 -Want 403 -EventId 1000 -EventText $copyCap
        Test-Req '19c' 'under cap: 2.7 MB % + HPP, AppSec times out' '/params.ashx' POST @($form) $big27 -Want 403 -EventId 1002 -EventText $failClosedTimeout -Fresh -MaxUs $max200
        $bytes19c = ($script:last.events | ForEach-Object { if ((Get-EventText $_) -match 'appsec_bytes=(\d+)') { $Matches[1] } }) -join ','
        Test-Req '19b' '1 MB form, appsec_timeout_ms 200: fails closed' '/params.ashx' POST @($form) $x1m -Want 403 -EventId 1002 -EventText $failClosedTimeout -Fresh -MaxUs $max200

        # Round 7: slow AppSec calls at once each end at the deadline, and a small GET sent meanwhile still answers
        # quickly (the old sync calls held each IIS thread for about 4 s). Wall-clock bounds include curl and the
        # 1 MB upload, so they are wider than the appsec_us bounds.
        Invoke-Recycle 'DefaultAppPool'
        [void](Invoke-Req '/x.aspx')  # start the worker first, so start-up time is not counted
        $mark = Get-Watermark
        $par = 6
        $procs = @(foreach ($n in 1..$par) {
            Start-Process curl.exe -PassThru -NoNewWindow -RedirectStandardOutput "$Bodies\par-$n.txt" -ArgumentList @(
                '-s', '-o', 'NUL', '-w', '%{http_code}:%{time_total}', '--max-time', '60', '-H', 'Expect:', '-H', "`"$form`"",
                '--data-binary', "@$x1m", "$Base/params.ashx")
        })
        Start-Sleep -Milliseconds 150
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $get = Invoke-Req '/x.aspx'
        $getMs = $sw.ElapsedMilliseconds
        while ($procs | Where-Object { -not $_.HasExited }) { Start-Sleep -Milliseconds 100 }
        $par19 = foreach ($n in 1..$par) {
            $o = [IO.File]::ReadAllText("$Bodies\par-$n.txt").Trim()
            if ($o -match '^(\d+):([\d.]+)$') { @{ code = $Matches[1]; ms = [int]([double]::Parse($Matches[2], [Globalization.CultureInfo]::InvariantCulture) * 1000) } }
            else { @{ code = $o; ms = 999999 } }
        }
        $parMax = ($par19 | ForEach-Object { $_.ms } | Measure-Object -Maximum).Maximum
        $ev = Get-EventsSince $mark
        $parUs = @($ev | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like "*$failClosedTimeout*" } | ForEach-Object { Get-AppsecDuration $_ })
        # 1002 is logged at most once a minute per worker, so there may be none: bound the ones that exist.
        $ok19e = -not ($par19 | Where-Object { $_.code -ne '403' }) -and $parMax -le 1000 -and -not ($parUs | Where-Object { $_ -gt $max200 })
        Add-Row '19e' "$par x 1 MB form at once, timeout 200" '403 <=1000ms' (($par19 | ForEach-Object { $_.code }) -join ',') $(if ($ok19e) { 'PASS' } else { 'FAIL' }) "max $parMax ms; 1002 us=$(if ($parUs) { $parUs -join ',' } else { 'none (rate-limited)' })"
        Add-Row '19f' 'GET /x.aspx during 19e answers quickly' '200|403 <=700ms' $get.code $(if ($get.code -in '200', '403' -and $getMs -le 700) { 'PASS' } else { 'FAIL' }) "$getMs ms"
        Write-Detail "[19e] $(($par19 | ForEach-Object { "$($_.code):$($_.ms)ms" }) -join ' ') [19f] $($get.code) in $getMs ms"
        foreach ($e in $ev) { Write-Detail "  event $($e.Id) $(Get-EventText $e)" }
        Set-BouncerConfig @{ appsec_timeout_ms = 5000 }
        # On t3.large with CRS a 1 MB form took over 8 s (Dec 15). Round 7: a 403 is a timeout that ends at 5 s
        # (appsec_us 5,000,000 up to the margin); a 200 means AppSec answered within the deadline.
        Test-Req '19d' '1 MB form, appsec_timeout_ms 5000' '/params.ashx' POST @($form) $x1m -Want '200|403' -Fresh
        $ms19d = $script:last.ms
        $us19d = @($script:last.events | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like "*$failClosedTimeout*" } | ForEach-Object { Get-AppsecDuration $_ })
        $ok19d = if ($script:last.code -eq '403') { $us19d.Count -gt 0 -and $us19d[0] -ge 5000000 -and $us19d[0] -le 5000000 + $marginUs } else { $ms19d -lt 5000 + 500 }
        Set-LastRow $ok19d "us=$($us19d -join ',') ms=$ms19d"
        Set-BouncerConfig @{ appsec_timeout_ms = 200 }
        Set-BodySizeAction 'drop'
        Add-Row '20' 'AppSec time for 1 MB form; 19c bytes sent' '-' '-' 'OBSERVE' "19d $($script:last.code) in ${ms19d} ms at timeout 5000; 19c appsec_bytes=$bytes19c"
    }

    # ---- 21: x86 pool, 16 MiB bodies, 10 at once ----
    if (Test-Block @('21')) {
        Set-BouncerConfig @{ max_body_bytes = 16777216 }
        [void](Invoke-Req '/x86/params.ashx')  # start the CsX86 worker
        $wp = Get-PoolPid 'CsX86'
        $big16 = New-Body 'pct-16m.txt' ('a=' + ('%' * 16000000))
        $mark = Get-Watermark
        $procs = foreach ($n in 1..10) {
            Start-Process curl.exe -PassThru -NoNewWindow -RedirectStandardOutput "$Bodies\code21-$n.txt" -ArgumentList @(
                '-s', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '300', '-H', 'Expect:', '-H', "`"$form`"",
                '--data-binary', "@$big16", "$Base/x86/params.ashx")
        }
        $peak = 0
        while ($procs | Where-Object { -not $_.HasExited }) {
            if ($wp) { $m = (Get-Process -Id $wp -ErrorAction SilentlyContinue).PrivateMemorySize64; if ($m -gt $peak) { $peak = $m } }
            Start-Sleep -Milliseconds 200
        }
        $codes = foreach ($n in 1..10) { [IO.File]::ReadAllText("$Bodies\code21-$n.txt").Trim() }
        $ev = Get-EventsSince $mark
        $unexpected = @($ev | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like '*unexpected error*' })
        # 503 can also be IIS itself (a crashed or disabled pool): a pass also needs at least one bouncer block and
        # the same worker still alive afterwards.
        $blocked = @($ev | Where-Object { $_.Id -eq 1000 -and (Get-EventText $_) -like '* uri="/x86/params.ashx*' }).Count
        $alive = $wp -and (Get-Process -Id $wp -ErrorAction SilentlyContinue)
        $ok21 = -not ($codes | Where-Object { $_ -notin '403', '503' }) -and -not $unexpected -and $blocked -gt 0 -and $alive
        $evSum = ($ev | Group-Object Id | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' '
        Add-Row '21' 'x86 pool: 10 x 16 MB % forms at once' '403|503' ($codes -join ',') $(if ($ok21) { 'PASS' } else { 'FAIL' }) "$evSum; w3wp CsX86 pid $wp alive=$([bool]$alive) peak private $([int]($peak / 1MB)) MB"
        Write-Detail "[21] codes $($codes -join ',') peak private bytes $peak pid $wp"
        foreach ($e in $ev) { Write-Detail "  event $($e.Id) $(Get-EventText $e)" }
        Set-BouncerConfig @{ max_body_bytes = 65536 }
    }

    # ---- 22: 431 with raised http.sys limits ----
    if (Test-Block @('22', '22x')) {
        if ($Skip431) {
            Add-Row '22' '431 from AppSec (20 x 60 KB headers)' '403' '-' 'SKIP' '-Skip431'
        } else {
            $httpSaved = @{}
            foreach ($n in 'MaxFieldLength', 'MaxRequestBytes') { $httpSaved[$n] = (Get-ItemProperty $HttpParams -Name $n -ErrorAction SilentlyContinue).$n }
            $httpTouched = $true
            New-ItemProperty -Force $HttpParams -Name MaxFieldLength -PropertyType DWord -Value 65534 | Out-Null
            New-ItemProperty -Force $HttpParams -Name MaxRequestBytes -PropertyType DWord -Value 16777216 | Out-Null
            Restart-HttpService
            $big = 'a' * 61440
            # Observe: twice on the live box curl got no response (000) even with raised http.sys limits.
            Test-Req '22' '431 from AppSec (20 x 60 KB headers)' '/x.aspx' -Headers @(1..20 | ForEach-Object { "X-Big-${_}: $big" }) -Want 403 -EventId 1000 -EventText 'appsec_status=431' -Observe
            $httperr = Get-ChildItem "$env:windir\System32\LogFiles\HTTPERR\*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
            $errTail = if ($httperr) { (Get-Content $httperr.FullName -Tail 2 | Where-Object { $_ -notlike '#*' }) -join ' / ' } else { 'no HTTPERR log' }
            Write-Detail "[22] curl exit $($script:last.exit); HTTPERR tail: $errTail"
            Add-Row '22x' 'test 22 curl exit + http.sys HTTPERR tail' '-' '-' 'OBSERVE' "curl exit $($script:last.exit); $errTail"
            Restore-HttpLimits
            $httpTouched = $false
        }
    }

    # ---- 23: CrowdSec down mid-test: passthrough, then ban, then recovery ----
    if (Test-Block @('23a', '23b', '23c')) {
        Stop-CrowdSec
        $mark = Get-Watermark  # the new worker logs 1008 at start, before Test-Req looks
        Test-Req '23a' 'CrowdSec stopped, GET passthrough' $XssQuery -Want 200 -EventId 1002 -EventText 'request passed' -Fresh -MaxUs $max200
        Set-LastRow (Get-EventsSince $mark | Where-Object { $_.Id -eq 1008 }) '1008 protection lost'
        Set-BouncerConfig @{ appsec_failure_action = 'ban' }
        Test-Req '23b' 'CrowdSec stopped, ban' '/x.aspx' -Want '403|503' -EventId 1002
        Set-BouncerConfig @{ appsec_failure_action = 'passthrough' }
        Start-CrowdSec
        Test-Req '23c' 'CrowdSec back: XSS blocked again' $XssQuery -Want 403 -EventId 1000
    }

    # ---- 23d: one deadline of 10 ms ----
    if (Test-Block @('23d')) {
        Set-BouncerConfig @{ appsec_timeout_ms = 10 }
        # Round 7, three valid outcomes: AppSec answers within 10 ms (200, no event; a GET takes about 6 ms); the
        # deadline hits while connecting ("cannot connect", 200 under passthrough); any other missed deadline is a
        # timeout (403). A 1002 must end near 10 ms.
        Test-Req '23d' 'appsec_timeout_ms 10: GET ends at the deadline' '/x.aspx' -Want '200|403' -Fresh
        $e23d = @($script:last.events | Where-Object { $_.Id -eq 1002 }) | Select-Object -First 1
        if (-not $e23d) {
            $ok23d = $script:last.code -eq '200'; $kind23d = 'AppSec answered in time'
        } else {
            $t23d = Get-EventText $e23d; $u23d = Get-AppsecDuration $e23d
            $is403 = $script:last.code -eq '403'
            $kind23d = if ($is403) { 'timeout' } else { 'cannot connect' }
            $ok23d = ($null -ne $u23d -and $u23d -le 10000 + $marginUs) -and ($(if ($is403) { $t23d -like "*$failClosedTimeout*" } else { $t23d -like '*request passed*' }))
        }
        Set-LastRow $ok23d $kind23d
        Set-BouncerConfig @{ appsec_timeout_ms = 200 }
    }

    # ---- 24: log_only true repeats 1, 12, 18, 19a, 19c ----
    if (Test-Block @('24a', '24b', '24c', '24d', '24e')) {
        Set-BouncerConfig @{ log_only = 'true'; max_body_bytes = 4194304 }
        Test-Req '24a' 'log_only: test 1a' '/core/home/json' POST @('Content-Type: application/json') $jsonHit -Want 200 -EventId 1001
        Test-Req '24b' 'log_only: test 12a' "/params.ashx?$hpp" -Want 200 -EventId 1001
        Test-Req '24c' 'log_only: test 18' '/params.ashx' POST @($form) $big35 -Want 200 -EventId 1001 -EventText $copyCap
        Test-Req '24d' 'log_only: test 19a' '/params.ashx' POST @($form) $big33 -Want 200 -EventId 1001 -EventText $copyCap
        Test-Req '24e' 'log_only: test 19c (timeout passes)' '/params.ashx' POST @($form) $big27 -Want 200 -EventId 1002 -EventText 'request passed' -Fresh
        Set-BouncerConfig @{ log_only = 'false'; max_body_bytes = 65536 }
        # AppSec can work on 24e's 8 MB copy long after the module gave up on it; the tests below need its verdict.
        Restart-CrowdSec
    }

    # ---- 26: event 1003 at start only when appsec_url uses a host name (round 7) ----
    if (Test-Block @('26a', '26b')) {
        # The module logs these when a worker starts, which can be during the recycle: take the watermark before it.
        $cfgBefore = [IO.File]::ReadAllBytes($BouncerCfg)
        $url = if ([Text.Encoding]::UTF8.GetString($cfgBefore) -match '(?im)^[ \t]*appsec_url[ \t]*:[ \t]*(\S+)') { $Matches[1] } else { '?' }
        foreach ($case in @(@{ id = '26a'; url = $null }, @{ id = '26b'; url = 'http://localhost:7422/' })) {
            $mark = Get-Watermark
            if ($case.url) { Set-BouncerConfig @{ appsec_url = $case.url } } else { Invoke-Recycle 'DefaultAppPool' }
            $r = Invoke-Req '/x.aspx'
            Start-Sleep -Milliseconds 500
            $ev = Get-EventsSince $mark
            $warn = @($ev | Where-Object { $_.Id -eq 1003 })
            $started = [bool]($ev | Where-Object { $_.Id -eq 1004 })
            if ($case.url) {
                $ok = $started -and [bool]($warn | Where-Object { (Get-EventText $_) -like '*host is a name*' })
                Add-Row $case.id 'appsec_url localhost: 1003 at start' '1003' $r.code $(if ($ok) { 'PASS' } else { 'FAIL' }) "1003x$($warn.Count) 1004=$started"
            } else {
                $ok = $started -and $warn.Count -eq 0
                Add-Row $case.id "appsec_url $url`: no 1003 at start" 'no 1003' $r.code $(if ($ok) { 'PASS' } else { 'FAIL' }) "1003x$($warn.Count) 1004=$started"
            }
            foreach ($e in $ev) { Write-Detail "  [$($case.id)] event $($e.Id) $(Get-EventText $e)" }
        }
        Write-ConfigBytes $cfgBefore; Invoke-Recycle
        Write-Detail 'config: appsec_url restored'
    }

    # ---- 28: repeated multipart fields reach AppSec joined, as ASP.NET joins them ----
    if (Test-Block @('28a', '28b', '28c', '28d', '28e')) {
        $mp = 'Content-Type: multipart/form-data; boundary=b1'
        function New-Multipart([string]$Name, [string[][]]$Fields) {
            $s = -join ($Fields | ForEach-Object { "--b1`r`nContent-Disposition: form-data; name=`"$($_[0])`"`r`n`r`n$($_[1])`r`n" })
            New-Body $Name ($s + "--b1--`r`n")
        }
        $hppParts = New-Multipart 'mp-hpp.txt' @(@('id', '1/*'), @('id', '*/union/*'), @('id', '*/select/*'), @('id', '*/pw'))
        Test-Req '28a' 'multipart HPP: id split over 4 parts' '/params.ashx' POST @($mp) $hppParts -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '28b' 'multipart + query + cookie join (Params)' '/params.ashx?id=1/*' POST @($mp, 'Cookie: id=*/select/*') (New-Multipart 'mp-one.txt' @(@('id', '*/union/*'), @('z', '1'))) -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '28c' 'no FP: multipart checkbox c=a, c=b' '/params.ashx' POST @($mp) (New-Multipart 'mp-ok.txt' @(@('c', 'a'), @('c', 'b'))) -Want 200 -NoBlockEvent
        # The application must get its own body, not AppSec's copy.
        Test-Req '28d' 'application still reads id=7,8' '/params.ashx' POST @($mp) (New-Multipart 'mp-78.txt' @(@('id', '7'), @('id', '8'))) -Want 200 -NoBlockEvent
        $got28 = (Invoke-Req '/params.ashx' POST @($mp) (Join-Path $Bodies 'mp-78.txt')).body
        Set-LastRow ($got28 -match '(?m)^form=7,8\s*$') "body '$($got28 -replace '\s+', ' ')'"
        # filename="": a file to System.Web, a field to AppSec. Its value must not split the join (rule 9012 needs it whole).
        $part = "--b1`r`nContent-Disposition: form-data; name=`"id`""
        $junk = New-Body 'mp-empty-file.txt' ("$part`r`n`r`nlane28`r`n$part; filename=`"`"`r`n`r`njunk`r`n$part`r`n`r`njoin`r`n--b1--`r`n")
        Test-Req '28e' 'multipart HPP split by a filename="" part' '/params.ashx' POST @($mp) $junk -Want 403 -EventId 1000 -EventText 'reason=appsec'
    }

    # ---- 29: a body longer than max_body_bytes is never passed silently ----
    if (Test-Block @('29a', '29b', '29c', '29d', '29e')) {
        $pad = New-Body 'pad-4k.txt' ('a=' + ('x' * 4000) + '&cmd=whoami')
        Set-BouncerConfig @{ max_body_bytes = 1024; body_limit_action = 'log' }
        Test-Req '29a' 'body over the limit: passed, event 1006' '/params.ashx' POST @($form) $pad -Want 200 -EventId 1006 -EventText 'inspected_bytes=1024 content_length='
        # More than the ten events a minute, all for one path: the first one for another path is still logged.
        $mark = Get-Watermark
        foreach ($n in 1..12) { [void](Invoke-Req '/params.ashx' POST @($form) $pad) }
        Start-Sleep -Milliseconds 300
        $noise = @(Get-EventsSince $mark | Where-Object { $_.Id -eq 1006 }).Count
        Test-Req '29e' 'event 1006 for another path after 12 bodies' '/x.aspx' POST @($form) $pad -Want 200 -EventId 1006 -EventText 'uri="/x.aspx"'
        Set-LastRow ($noise -le 10) "$noise events for the 12"
        Set-BouncerConfig @{ body_limit_action = 'block' }
        Test-Req '29b' 'body_limit_action block' '/params.ashx' POST @($form) $pad -Want 403 -EventId 1000 -EventText 'reason=body_limit'
        Test-Req '29c' 'no FP: a body under the limit' '/params.ashx' POST @($form) $any -Want 200 -NoBlockEvent
        Test-Req '29d' 'no FP: chunked, exactly max_body_bytes' '/params.ashx' POST @($form, 'Transfer-Encoding: chunked') (New-Body 'pad-1k.txt' ('a=' + ('x' * 1022))) -Want 200 -NoBlockEvent
        Set-BouncerConfig @{ body_limit_action = 'log'; max_body_bytes = 65536 }
    }

    # ---- 34: v0.5.0: names, headers, paths and bodies that AppSec used to read in another way than the application ----
    # Observe: whether http.sys, IIS or CRS lets the request through was not proven.
    if (Test-Block @(97..122 | ForEach-Object { "34$([char]$_)" })) {
        $noType = 'Content-Type:'  # curl then sends none
        Test-Req '34a' 'JSON without a Content-Type' '/params.ashx' POST @($noType) $jsonHit -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34b' 'no FP: harmless JSON without a Content-Type' '/params.ashx' POST @($noType) $jsonOk -Want 200 -NoBlockEvent
        $bom = Join-Path $Bodies 'json-bom.json'
        [IO.File]::WriteAllBytes($bom, [byte[]](0xEF, 0xBB, 0xBF) + [IO.File]::ReadAllBytes($jsonHit))
        Test-Req '34c' 'the same with a UTF-8 byte-order mark' '/params.ashx' POST @($noType) $bom -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34d' 'harmless JSON as text/plain' '/params.ashx' POST @('Content-Type: text/plain') $jsonOk -Want 200 -Observe
        Test-Req '34e' 'payload in the Content-Type, body {}' '/params.ashx' POST @('Content-Type: lane32/x') (New-Body 'json-empty.json' '{}') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34f' 'payload in Keep-Alive' '/x.aspx' -Headers @('Keep-Alive: lane32') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34g' 'no FP: Keep-Alive: timeout=5, empty Accept and Content-Type' '/x.aspx' -Headers @('Keep-Alive: timeout=5', 'Accept;', 'Content-Type;') -Want 200 -NoBlockEvent
        Test-Req '34h' 'rule on the name of an empty header' '/x.aspx' -Headers @('X-Lane33;') -Want 403 -EventId 1000 -Observe
        Test-Req '34i' 'Params join of two cookies, no query' '/params.ashx' -Headers @('Cookie: id=lane28; id=join') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34j' 'no FP: two cookies, no query' '/params.ashx' -Headers @('Cookie: a=1; b=2') -Want 200 -NoBlockEvent
        Test-Req '34k' 'join not split by a U+0130 name' '/params.ashx?id=lane28&%C4%B0d=junk&id=join' -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34l' 'join of pairs without a name' '/params.ashx?lane28&join' -Want 403 -EventId 1000 -Observe
        Test-Req '34m' 'indexed name cmd[0]' '/params.ashx' POST @($form) (New-Body 'cmd-index.txt' 'cmd[0]=whoami') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34n' 'no FP: cmd[0]=ls' '/params.ashx' POST @($form) (New-Body 'cmd-index-ok.txt' 'cmd[0]=ls') -Want 200 -NoBlockEvent
        Test-Req '34o' 'second handler segment /x.php/lane28.axd/z' '/x.php/lane28.axd/z' -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34p' 'more handler segments than AppSec is asked about' '/a.asp/b.asp/c.asp/d.asp/e.asp/f' -Want 403 -EventId 1000 -EventText 'reason=path'
        Test-Req '34q' 'no FP: PATH_INFO and parentheses' '/params.ashx/Foo_(bar)?id=1' -Want '!403' -NoBlockEvent
        Test-Req '34r' 'XML with a stray end tag after the root' '/Svc.svc' POST @('Content-Type: application/xml') (New-Body 'xml-tail.xml' '<Item><x>saml2</x></Item><!--x--></z>') -Want 403 -EventId 1000 -EventText 'reason=structured'
        Test-Req '34s' 'no FP: XML with a comment after the root' '/Svc.svc' POST @('Content-Type: application/xml') (New-Body 'xml-tail-ok.xml' '<Item><x>ok</x></Item><!-- end -->') -Want '!403' -NoBlockEvent
        Test-Req '34t' 'us-ascii form with %FF' '/params.ashx' POST @("$form; charset=us-ascii") (New-Body 'ascii-ff.txt' 'a=%3C%FFphp') -Want 403 -EventId 1000 -EventText 'reason=charset'
        Test-Req '34u' 'no FP: utf-8 form with %C3%A9' '/params.ashx' POST @("$form; charset=utf-8") (New-Body 'utf8-e9.txt' 'a=%C3%A9') -Want 200 -NoBlockEvent
        Test-Req '34v' 'JSON name whose value is {}' '/core/home/json' POST @('Content-Type: application/json') (New-Body 'json-name.json' '{"VMwareSSOToken":"ok","p":{"$lane32":{}}}') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '34w' 'no FP: JSON with [] and {}' '/core/home/json' POST @('Content-Type: application/json') (New-Body 'json-name-ok.json' '{"VMwareSSOToken":"ok","tags":[],"p":{}}') -Want 200 -NoBlockEvent
        Test-Req '34x' 'method post, cmd=whoami' '/core/home/form' post @($form) (New-Body 'cmd-hit.txt' 'cmd=whoami') -Want 403 -EventId 1000 -EventText 'verb="post"' -Observe
        Test-Req '34y' 'method post, cmd=ls' '/core/home/form' post @($form) (New-Body 'cmd-ok.txt' 'cmd=ls') -Want 200 -Observe
        Test-Req '34z' 'GET, Content-Length: 00, charset ibm037' '/x.aspx' -Headers @('Content-Length: 00', 'Content-Type: a/b; charset=ibm037') -Want '403|400' -Observe
    }

    # ---- 35: the names added for AppSec stay within its 1000 arguments (too_many_args would block) ----
    if (Test-Block @('35a', '35b')) {
        Set-BouncerConfig @{ appsec_timeout_ms = 5000 }  # many arguments are slow to inspect
        $grid = 'token=1&Id=5' + (-join (0..498 | ForEach-Object { "&Lines[$_].Qty=1" }))
        Test-Req '35a' '501-field grid, Id also in the query' '/params.ashx?Id=5' POST @("$form", 'Cookie: token=1') (New-Body 'grid.txt' $grid) -Want 200 -Observe
        $map = '{' + ((1..1001 | ForEach-Object { "`"u$_@example.com`":[]" }) -join ',') + '}'
        Test-Req '35b' 'JSON map of 1001 e-mail names with []' '/params.ashx' POST @('Content-Type: application/json') (New-Body 'json-map.json' $map) -Want 200 -Observe
        Set-BouncerConfig @{ appsec_timeout_ms = 200 }
    }

    # ---- 30-32: overrides, trusted proxies, config errors. Each adds lines, then the file is put back. ----
    $cfgClean = [IO.File]::ReadAllBytes($BouncerCfg)
    if (Test-Block @('30a', '30b', '30c', '30d', '30e', '30f', '30g', '30h', '30i', '30j')) {
        Add-BouncerConfig 'override: path=/params.ashx; log_only=true', 'override: site=Default Web Site; path=/x.aspx; off=true', 'override: path=/health; off=true'
        Test-Req '30a' 'override log_only on one path' "/params.ashx?$hpp" -Want 200 -EventId 1001
        Test-Req '30b' 'other paths still enforce' "/core/home/form?$hpp" -Want 403 -EventId 1000
        Test-Req '30c' '/./params.ashx does not get the override' "/./params.ashx?$hpp" -Want 403 -EventId 1000
        Test-Req '30d' 'override off: not inspected' $XssQuery -Want 200 -NoBlockEvent
        Test-Req '30f' '//params.ashx does not get the override' "//params.ashx?$hpp" -Want 403 -EventId 1000
        Test-Req '30e' '/%2e/x.aspx does not get off' "/%2e$XssQuery" -Want '403|400|404'
        # /health does not exist: anything but 403 without an event means the module let the request through.
        $xss = $XssQuery.Substring($XssQuery.IndexOf('?'))
        Test-Req '30g' 'override kept for ;jsessionid and %2F below it' "/health/a%2Fb;jsessionid=1$xss" -Want '!403' -NoBlockEvent
        Test-Req '30h' '/health/..;/ does not get off' "/health/..;/x.aspx$xss" -Want 403 -EventId 1000
        Test-Req '30i' '/health%2Fx does not get off' "/health%2Fx$xss" -Want 403 -EventId 1000
        Test-Req '30j' '/health2 does not get off' "/health2/a$xss" -Want 403 -EventId 1000
        Write-ConfigBytes $cfgClean; Invoke-Recycle
    }
    if (Test-Block @('31a', '31b')) {
        $xff = 'X-Forwarded-For: 198.51.100.7, 203.0.113.9'
        Test-Req '31a' 'X-Forwarded-For from an untrusted peer ignored' $XssQuery -Headers @($xff) -Want 403 -EventId 1000
        Set-LastRow (-not ($script:last.events | Where-Object { (Get-EventText $_) -like '*ip=203.0.113.9*' })) 'ip is the peer'
        Add-BouncerConfig 'trusted_proxies: 127.0.0.0/8, ::1'
        Test-Req '31b' 'trusted proxy: ip is the last untrusted hop' $XssQuery -Headers @($xff) -Want 403 -EventId 1000 -EventText ' ip=203.0.113.9 peer='
        Write-ConfigBytes $cfgClean; Invoke-Recycle
    }
    if (Test-Block @('32')) {
        $mark = Get-Watermark
        Add-BouncerConfig 'log_onyl: false'
        $r = Invoke-Req '/x.aspx'
        Start-Sleep -Milliseconds 500
        $ev = Get-EventsSince $mark
        $ok32 = ($ev | Where-Object { $_.Id -eq 1003 -and (Get-EventText $_) -like '*log_onyl*' }) -and
            ($ev | Where-Object { $_.Id -eq 1004 -and (Get-EventText $_) -like '*version=*config_errors=1 appsec_check=ok*' })
        Add-Row '32' 'unknown config key: 1003, 1004 config_errors=1' '1003 1004' $r.code $(if ($ok32) { 'PASS' } else { 'FAIL' }) (($ev | ForEach-Object { $_.Id }) -join ',')
        foreach ($e in $ev) { Write-Detail "  [32] event $($e.Id) $(Get-EventText $e)" }
        Write-ConfigBytes $cfgClean; Invoke-Recycle
    }

    # ---- 27: CrowdSec restart probe (bounded stop) ----
    if (Test-Block '27') {
        $k = $csKills
        Restart-CrowdSec
        Add-Row '27' 'CrowdSec restart: stops within 60 s' 'no kill' '-' $(if ($csKills -eq $k) { 'PASS' } else { 'FAIL' }) $csNote
    }

    # ---- 25: which build is installed ----
    if (Test-Block @('25')) {
        $h = foreach ($d in 'System32', 'SysWOW64') { "$d $((Get-FileHash "$env:windir\$d\inetsrv\crowdsec-iis-bouncer.dll").Hash.Substring(0, 16).ToLower())" }
        Add-Row '25' 'installed DLLs (SHA256 prefix; compare SHA256SUMS)' '-' '-' 'OBSERVE' ($h -join ' ')
    }
} catch {
    Add-Row 'ERR' 'runner stopped' '-' '-' 'FAIL' (($_ | Out-String) -replace '\s+', ' ')
    Write-Detail "RUNNER ERROR: $_`n$($_.ScriptStackTrace)"
} finally {
    # Restore everything a test changed; each step on its own so one failure does not skip the rest.
    $restore = [ordered]@{
        'bouncer config' = { Write-ConfigBytes $origBouncer; Invoke-Recycle }
        'http.sys limits' = { if ($httpTouched) { Restore-HttpLimits } }
        'AppSec config' = {
            if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($AppsecCfg)) -ne [Convert]::ToBase64String($origAppsec)) {
                [IO.File]::WriteAllBytes($AppsecCfg, $origAppsec); Restart-CrowdSec
            }
        }
        'CrowdSec running' = { Start-CrowdSec }
    }
    foreach ($k in $restore.Keys) {
        try { & $restore[$k]; Write-Detail "restored: $k" }
        catch { Add-Row 'ERR' "restore $k failed" '-' '-' 'FAIL' (($_ | Out-String) -replace '\s+', ' ') }
    }
}

if ($csKills) { Add-Row 'CSK' 'CrowdSec stop needed a kill (see results.txt)' '0' $csKills 'FAIL' $csNote }
$table = $rows | Format-Table -AutoSize -Wrap:$false | Out-String -Width 260
$sum = ($rows | Group-Object Result | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
Write-Detail "`n$table`n$sum"
Write-Output $table
Write-Output "$sum$(if ($Only) { "   only: $($Only -join ',')" })   (full detail: $ResultsFile)"
