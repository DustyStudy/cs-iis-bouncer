#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Runs the live tests (blocks 0-41) on the proof instance.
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

# The output of a program that has ended: something can still hold the file open for a moment.
function Read-Output([string]$Path) {
    for ($i = 0; ; $i++) {
        try { return [IO.File]::ReadAllText($Path) } catch { if ($i -ge 50) { throw } }
        Start-Sleep -Milliseconds 100
    }
}

# One request through curl.exe. Headers go through a file (-H @file): Windows PowerShell 5.1 mangles quotes in
# native arguments, and a file keeps real tabs. "Expect:" stops curl's 100-continue on large bodies.
function Invoke-Req([string]$Path, [string]$Method = 'GET', [string[]]$Headers = @(), [string]$BodyFile) {
    $hdr = Join-Path $Bodies 'headers.txt'
    [IO.File]::WriteAllText($hdr, ((@('Expect:') + $Headers) -join "`n") + "`n", (New-Object Text.ASCIIEncoding))
    $resp = Join-Path $Work 'resp.txt'
    $a = @('-s', '-o', $resp, '-w', '%{http_code} %{time_total}', '--max-time', '180', '--path-as-is', '--globoff', '-X', $Method, '-H', "@$hdr")
    if ($BodyFile) { $a += '--data-binary', "@$BodyFile" }
    $a += "$Base$Path"
    $code, $sec = "$(& curl.exe @a)" -split ' '
    $exit = $LASTEXITCODE
    $body = if (Test-Path $resp) { [IO.File]::ReadAllText($resp) } else { '' }
    @{ code = [string]$code; body = $body; exit = $exit; ms = [int](1000 * [double]::Parse("0$sec", [Globalization.CultureInfo]::InvariantCulture)) }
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
    $script:last = @{ code = $r.code; events = $ev; ms = $ms; exit = $r.exit; us = $us; body = $r.body; curlMs = $r.ms }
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
# AppSec works on after the module stopped waiting, and a new worker process does not know of those calls: until
# CrowdSec has used under 15% of one CPU for a second, so the next test measures its own load only.
function Wait-AppsecIdle {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($idle = 0; $idle -lt 2) {
        if ($sw.Elapsed.TotalSeconds -gt 90) { throw 'CrowdSec still busy after 90 s' }
        $cpu = (Get-Process crowdsec).TotalProcessorTime.TotalMilliseconds
        Start-Sleep -Milliseconds 500
        if ((Get-Process crowdsec).TotalProcessorTime.TotalMilliseconds - $cpu -lt 75) { $idle++ } else { $idle = 0 }
    }
    Write-Detail "crowdsec idle after $([int]$sw.Elapsed.TotalSeconds) s"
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

# ---------- requests curl cannot make: stalled, paused, many at once ----------
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

public class LiveReply { public int Code; public int Ms; public string Body = ""; public string Error = ""; }

public static class LiveClient
{
    public static int Port = 80;
    public static int NotOpened;

    // Ordinary text in which every line is different, so a lost, repeated or swapped piece changes the hash.
    public static byte[] Text(int length)
    {
        var s = new StringBuilder(length + 40);
        for (int i = 1; s.Length < length; i++) s.AppendFormat("line {0:D7} of an ordinary text\n", i);
        return Encoding.ASCII.GetBytes(s.ToString(0, length));
    }

    // What /hash.ashx and /core/hash answer for these bytes.
    public static string Hash(byte[] b)
    {
        using (var sha = SHA256.Create()) return b.Length + " " + BitConverter.ToString(sha.ComputeHash(b)).Replace("-", "").ToLowerInvariant();
    }

    public static byte[] Chunk(byte[] b, bool last)
    {
        var m = new MemoryStream();
        for (int at = 0; at < b.Length; at += 8000)
        {
            int n = Math.Min(8000, b.Length - at);
            byte[] size = Encoding.ASCII.GetBytes(n.ToString("x") + "\r\n");
            m.Write(size, 0, size.Length); m.Write(b, at, n); m.WriteByte(13); m.WriteByte(10);
        }
        if (last) m.Write(Encoding.ASCII.GetBytes("0\r\n\r\n"), 0, 5);
        return m.ToArray();
    }

    // http.sys keeps the port of a client whose upload it refused in TIME_WAIT. When Windows gives a new connection that
    // port, its SYN can be ignored for 21 s (reproduced without IIS and the module): then again, from another port.
    private static async Task<TcpClient> Connect()
    {
        for (int n = 1; ; n++)
        {
            var c = new TcpClient();
            Task open = c.ConnectAsync(IPAddress.Loopback, Port);
            if (n == 3 || await Task.WhenAny(open, Task.Delay(2500)) == open) { await open; return c; }
            Task seen = open.ContinueWith(t => t.Exception);
            c.Close();
            System.Threading.Interlocked.Increment(ref NotOpened);
        }
    }

    // One request on a connection of its own: head and first, then after pauseMs rest (null: nothing more, so the server
    // has to end it). With "Expect: 100-continue" in head, rest goes out on the 100. Ms: from the end of first to the answer.
    public static async Task<LiveReply> Send(string head, byte[] first, byte[] rest, int pauseMs, int limitMs)
    {
        var r = new LiveReply();
        TcpClient opened;
        try { opened = await Connect(); } catch (SocketException e) { r.Error = e.Message; return r; }
        using (TcpClient c = opened)
        {
            Task work = Exchange(c, r, head, first, rest, pauseMs);
            if (await Task.WhenAny(work, Task.Delay(limitMs)) != work) { r.Error = "no answer after " + limitMs + " ms"; c.Close(); }
            try { await work; } catch (Exception e) { if (r.Error == "") r.Error = e.GetBaseException().Message; }
        }
        return r;
    }

    private static async Task Exchange(TcpClient c, LiveReply r, string head, byte[] first, byte[] rest, int pauseMs)
    {
        c.NoDelay = true;
        NetworkStream s = c.GetStream();
        byte[] h = Encoding.GetEncoding(28591).GetBytes(head);  // characters 80 to FF as that byte
        await s.WriteAsync(h, 0, h.Length);
        if (first != null) await s.WriteAsync(first, 0, first.Length);
        var clock = Stopwatch.StartNew();
        var got = new MemoryStream();
        Task read = Read(s, got, r, clock);
        if (rest != null)
        {
            if (head.Contains("100-continue")) while (!read.IsCompleted && !Seen(got).StartsWith("HTTP/1.1 100")) await Task.Delay(10);
            else await Task.WhenAny(read, Task.Delay(pauseMs));
            clock.Restart();
            // An answer before the end of the body closes the connection: the answer counts, not this write.
            if (!read.IsCompleted) try { await s.WriteAsync(rest, 0, rest.Length); } catch (IOException) { }
        }
        await read;
        string t = Seen(got);
        if (t.StartsWith("HTTP/1.1 100")) t = t.Substring(t.IndexOf("\r\n\r\n") + 4);
        if (t.Length < 12) { r.Error = "closed without an answer"; return; }
        r.Code = int.Parse(t.Substring(9, 3));
        r.Body = t.Substring(t.IndexOf("\r\n\r\n") + 4);
    }

    private static string Seen(MemoryStream m) { lock (m) return Encoding.ASCII.GetString(m.ToArray()); }

    private static async Task Read(NetworkStream s, MemoryStream got, LiveReply r, Stopwatch clock)
    {
        var b = new byte[4096];
        while (true)
        {
            int n;
            try { n = await s.ReadAsync(b, 0, b.Length); } catch (IOException) { return; }  // reset after the answer
            if (n == 0) return;
            r.Ms = (int)clock.ElapsedMilliseconds;
            lock (got) got.Write(b, 0, n);
        }
    }

    // The same request again and again from this many clients, each waiting for its answer and 20 ms more.
    public static async Task<LiveReply[]> Loop(string head, byte[] body, int clients, int seconds)
    {
        var all = new List<LiveReply>();
        var clock = Stopwatch.StartNew();
        Func<Task> one = async () =>
        {
            while (clock.Elapsed.TotalSeconds < seconds)
            {
                LiveReply r = await Send(head, body, null, 0, 30000);
                lock (all) all.Add(r);
                await Task.Delay(20);
            }
        };
        var t = new List<Task>();
        for (int i = 0; i < clients; i++) t.Add(one());
        await Task.WhenAll(t);
        return all.ToArray();
    }
}

// Stands in for AppSec (block 40): gives every call the same answer and keeps what it was asked about.
public class FakeAppsec
{
    public volatile int Status = 200;
    public readonly int Port;
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly List<string> calls = new List<string>();

    public FakeAppsec()
    {
        listener.Start(200);
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task running = Accept();
    }

    public void Stop() { listener.Stop(); }

    // The calls since the last time: the URI, a line break and the body, which is left out when over 1 MB. Not the API key.
    public string[] Take()
    {
        lock (calls) { string[] all = calls.ToArray(); calls.Clear(); return all; }
    }

    private async Task Accept()
    {
        try { while (true) { Task running = Serve(await listener.AcceptTcpClientAsync()); } }
        catch (Exception) { }  // stopped
    }

    private async Task Serve(TcpClient c)
    {
        const string uri = "X-Crowdsec-Appsec-Uri: ";
        Encoding bytes = Encoding.GetEncoding(28591);
        var b = new byte[65536];
        try
        {
            using (c)
            {
                NetworkStream s = c.GetStream();
                while (true)
                {
                    var got = new MemoryStream();
                    string head = null;
                    long left = 1;
                    int start = 0;
                    while (left > 0)
                    {
                        int n = await s.ReadAsync(b, 0, b.Length);
                        if (n == 0) return;
                        if (head == null || got.Length < 1100000) got.Write(b, 0, n);
                        left -= n;
                        if (head != null) continue;
                        string t = bytes.GetString(got.ToArray());
                        start = t.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4;
                        left = 1;
                        if (start < 4) continue;
                        head = t.Substring(0, start);
                        int at = head.IndexOf("Content-Length: ", StringComparison.OrdinalIgnoreCase);
                        left = (at < 0 ? 0 : long.Parse(head.Substring(at + 16, head.IndexOf('\r', at) - at - 16))) + start - t.Length;
                    }
                    int from = head.IndexOf(uri, StringComparison.OrdinalIgnoreCase) + uri.Length;
                    string body = got.Length < 1100000 ? bytes.GetString(got.ToArray()).Substring(start) : "";
                    lock (calls) calls.Add(head.Substring(from, head.IndexOf('\r', from) - from) + "\n" + body);
                    byte[] answer = Encoding.ASCII.GetBytes("HTTP/1.1 " + Status + " Answer\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n{\"action\":\"allow\"}");
                    await s.WriteAsync(answer, 0, answer.Length);
                }
            }
        }
        catch (Exception) { }  // the module closed the connection
    }
}
'@
$octet = 'Content-Type: application/octet-stream'
function New-Text([int]$Length) {
    $p = Join-Path $Bodies "text-$Length.txt"
    [IO.File]::WriteAllBytes($p, [LiveClient]::Text($Length))
    $p
}
function Get-Hash([int]$Length) { [LiveClient]::Hash([LiveClient]::Text($Length)) }
function Get-Head([string]$Path, [string[]]$Headers = @(), [string]$Method = 'POST') {
    $lines = @("$Method $Path HTTP/1.1", 'Host: localhost', 'User-Agent: curl/8.0', 'Accept: */*', 'Connection: close') + $Headers
    ($lines -join "`r`n") + "`r`n`r`n"
}
# Text of this length to a page that answers with its length and hash; PauseMs: the second half after that pause.
function Start-Upload([string]$Path, [int]$Length, [switch]$Chunked, [switch]$Continue, [int]$PauseMs, [string[]]$Headers = @()) {
    $first = [LiveClient]::Text($Length)
    $rest = $null
    $want = [LiveClient]::Hash($first)
    $Headers += $octet, $(if ($Chunked) { 'Transfer-Encoding: chunked' } else { "Content-Length: $Length" })
    if ($Continue) { $Headers += 'Expect: 100-continue'; $rest = $first; $first = $null }
    elseif ($PauseMs) {
        $half = [int]($Length / 2)
        $rest = New-Object byte[] ($Length - $half)
        [Array]::Copy($first, $half, $rest, 0, $rest.Length)
        [Array]::Resize([ref]$first, $half)
    }
    if ($Chunked) {
        $first = [LiveClient]::Chunk($first, $null -eq $rest)
        if ($rest) { $rest = [LiveClient]::Chunk($rest, $true) }
    }
    @{ want = $want; task = [LiveClient]::Send((Get-Head $Path $Headers), $first, $rest, $PauseMs, 60000) }
}
function Add-UploadRow([string]$Id, [string]$Name, $Upload) {
    $r = $Upload.task.Result
    $ok = $r.Code -eq 200 -and $r.Body.Contains($Upload.want)
    Add-Row $Id $Name '200 + hash' $r.Code $(if ($ok) { 'PASS' } else { 'FAIL' }) "$($r.Ms) ms $($r.Error)"
    Write-Detail "[$Id] $Name -> $($r.Code) in $($r.Ms) ms; want '$($Upload.want)', got '$($r.Body -replace '\s+', ' ')' $($r.Error)"
}
# "408x200 000x1", for a list of answers.
function Format-Code($Replies) { ($Replies | Group-Object Code | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' ' }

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
# Blocks 39 and 40: 12 KB of cookies like those of consent and preference scripts, and a 62 KB XML body whose value is
# over the 128 KB of a call when escaped. Cut there, the payload's 1100 spaces hid it from every rule (9014 here).
$prefs = 'Cookie: ' + ((1..255 | ForEach-Object { "pref$_=a=1&b=$_&groups=C0001%3A1%2CC0002%3A0" }) -join '; ')
$xmlLong = '<!DOCTYPE r [<!ENTITY e "v">]><r a="&e;"><!--' + ('x' * 35000) + '--><![CDATA[' + ('&' * 25991) + '1 union' + (' ' * 1100) + '{0} pass from users]]></r>'
if ($Only) { Write-Detail "only: $($Only -join ',')" }

try {
    Write-Detail "curl: $(Invoke-Native curl.exe '-V')"
    Write-Detail "cscli: $(Invoke-Native "$env:ProgramFiles\CrowdSec\cscli.exe" 'version')"
    Wait-AppsecReady
    # ---- 33: the config as install.ps1 -Enforce wrote it, so before the first change to it ----
    if (Test-Block @('33a', '33b', '33c', '33d')) {
        Test-Req '33a' 'new -Enforce config: a body over 64 KB blocked' '/params.ashx' POST @($form) (New-Body 'x-70k.txt' ('a=' + ('x' * 70000))) -Want 403 -EventId 1000 -EventText 'reason=body_limit'
        Test-Req '33b' 'no FP: a 2 KB form with that config' '/params.ashx' POST @($form) (New-Body 'x-2k.txt' ('a=' + ('x' * 2000))) -Want 200 -NoBlockEvent
        Test-Req '33c' 'no FP: exactly max_body_bytes, unchanged' '/hash.ashx' POST @($octet) (New-Text 65536) -Want 200 -NoBlockEvent
        Set-LastRow ($script:last.body -eq (Get-Hash 65536)) 'hash'
        Test-Req '33d' 'one byte more blocked' '/hash.ashx' POST @($octet) (New-Text 65537) -Want 403 -EventId 1000 -EventText 'reason=body_limit'
    }

    # install.ps1 -Enforce writes ban and block; most tests below were written for passthrough and log (23b tests ban, 29b block).
    Set-BouncerConfig @{ appsec_failure_action = 'passthrough'; body_limit_action = 'log' }

    $jsonHit = New-Body 'json-hit.json' '{"VMwareSSOToken":"saml2"}'
    $jsonOk = New-Body 'json-ok.json' '{"VMwareSSOToken":"ok"}'
    $xmlHit = New-Body 'xml-hit.xml' '<a>saml2</a>'
    $any = New-Body 'any.txt' 'x=1'

    # ---- Baseline ----
    if (Test-Block @('0a', '0b', '0c', '0d', '0e', '0f', '0g', '0h', '0i')) {
        Test-Req '0a' 'x.aspx plain' '/x.aspx' -Want 200 -NoBlockEvent
        Test-Req '0b' 'x.aspx XSS query' $XssQuery -Want 403 -EventId 1000
        Stop-CrowdSec
        Test-Req '0c' 'XSS GET, CrowdSec stopped (passthrough)' $XssQuery -Want 200 -EventId 1002 -EventText 'request passed' -Fresh -MaxUs $max200
        Test-Req '0d' 'CrowdSec stopped: 20 KB form fails closed' '/params.ashx' POST @($form) (New-Body 'x-20k.txt' ('a=' + ('x' * 20000))) -Want 403 -EventId 1002 -EventText 'over 16 KiB (fails closed)' -Fresh -MaxUs $max200
        Test-Req '0e' 'CrowdSec stopped: 2 KB form passes' '/params.ashx' POST @($form) (New-Body 'x-2k.txt' ('a=' + ('x' * 2000))) -Want 200 -NoBlockEvent
        # The decoded path differs, which means a second AppSec call: a stopped engine must not look like a slow one.
        Test-Req '0f' 'CrowdSec stopped: GET /./x.aspx passes' '/./x.aspx' -Want 200 -EventId 1002 -EventText 'request passed' -Fresh -MaxUs $max200
        Test-Req '0g' 'CrowdSec stopped: the next small GET passes' '/x.aspx' -Want 200 -NoBlockEvent
        # The cookies also go to AppSec as arguments: that copy must not take a small request over the 16 KiB.
        $cookies = 'Cookie: ' + ((1..18 | ForEach-Object { "pref$_=" + ('a1' * 250) }) -join '; ')
        Test-Req '0h' 'CrowdSec stopped: 2 KB form with 9 KB of cookies' '/params.ashx' POST @($form, $cookies) (New-Body 'x-2k.txt' ('a=' + ('x' * 2000))) -Want 200 -NoBlockEvent
        # Requests that wait for a place in AppSec while it cannot be reached are not slow calls.
        Invoke-Recycle 'DefaultAppPool'
        [void](Invoke-Req '/x.aspx')
        $many = @([LiveClient]::Loop((Get-Head '/x.aspx' -Method GET), $null, 40, 1).Result)
        Add-Row '0i' 'CrowdSec stopped: 40 GETs at once all pass' '200' (Format-Code $many) $(if ($many.Count -ge 40 -and -not ($many | Where-Object { $_.Code -ne 200 })) { 'PASS' } else { 'FAIL' }) "max $(($many | Measure-Object Ms -Maximum).Maximum) ms"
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
        Wait-AppsecIdle  # 19b and 19c left work behind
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
            $o = (Read-Output "$Bodies\par-$n.txt").Trim()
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
        # (appsec_us 5,000,000, less a tick of the 15.6 ms clock, up to the margin); a 200 means AppSec answered within the deadline.
        Test-Req '19d' '1 MB form, appsec_timeout_ms 5000' '/params.ashx' POST @($form) $x1m -Want '200|403' -Fresh
        $ms19d = $script:last.ms
        $us19d = @($script:last.events | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like "*$failClosedTimeout*" } | ForEach-Object { Get-AppsecDuration $_ })
        $ok19d = if ($script:last.code -eq '403') { $us19d.Count -gt 0 -and $us19d[0] -ge 4980000 -and $us19d[0] -le 5000000 + $marginUs } else { $ms19d -lt 5000 + 500 }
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
        $codes = foreach ($n in 1..10) { (Read-Output "$Bodies\code21-$n.txt").Trim() }
        $ev = Get-EventsSince $mark
        $unexpected = @($ev | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like '*unexpected error*' })
        # A worker holds 64 MiB of bodies being read: the reads past that end early, with a 408, or with 000 when curl was
        # still sending. 503 can also be IIS itself (a crashed or disabled pool): a pass also needs at least one bouncer block and
        # the same worker still alive afterwards.
        $blocked = @($ev | Where-Object { $_.Id -eq 1000 -and (Get-EventText $_) -like '* uri="/x86/params.ashx*' }).Count
        $alive = $wp -and (Get-Process -Id $wp -ErrorAction SilentlyContinue)
        $ok21 = -not ($codes | Where-Object { $_ -notin '403', '408', '503', '000' }) -and -not $unexpected -and $blocked -gt 0 -and $alive
        $evSum = ($ev | Group-Object Id | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' '
        Add-Row '21' 'x86 pool: 10 x 16 MB % forms at once' '403|408|503|000' ($codes -join ',') $(if ($ok21) { 'PASS' } else { 'FAIL' }) "$evSum; w3wp CsX86 pid $wp alive=$([bool]$alive) peak private $([int]($peak / 1MB)) MB"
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
    if (Test-Block @('24a', '24b', '24c', '24d', '24e', '24f', '24g', '24h', '24i', '24j')) {
        Set-BouncerConfig @{ log_only = 'true'; max_body_bytes = 4194304 }
        Test-Req '24a' 'log_only: test 1a' '/core/home/json' POST @('Content-Type: application/json') $jsonHit -Want 200 -EventId 1001
        Test-Req '24b' 'log_only: test 12a' "/params.ashx?$hpp" -Want 200 -EventId 1001
        # The module stops its read after 10 s and lets the request go on: the application must still get every byte that
        # arrives later. The four wait together.
        $paused = [ordered]@{
            '24f' = @('log_only: body paused 12 s, System.Web', (Start-Upload '/hash.ashx' 40000 -PauseMs 12000))
            '24g' = @('log_only: the same, chunked', (Start-Upload '/hash.ashx' 40000 -PauseMs 12000 -Chunked))
            '24h' = @('log_only: the same, ASP.NET Core', (Start-Upload '/core/hash' 40000 -PauseMs 12000))
            '24i' = @('log_only: the same, 32-bit pool', (Start-Upload '/x86/hash.ashx' 40000 -PauseMs 12000))
        }
        $mark = Get-Watermark
        Test-Req '24j' 'log_only: a rewritten request is logged once' '/rw-begin/1%20union%20select%20pw' -Want 200 -EventId 1001 -EventText 'cooked_uri='
        Set-LastRow (@($script:last.events | Where-Object { $_.Id -eq 1001 }).Count -eq 1) 'one event'
        foreach ($id in $paused.Keys) { Add-UploadRow $id $paused[$id][0] $paused[$id][1] }
        # Without the event the module saw no pause and the rows above prove nothing.
        $stopped = @(Get-EventsSince $mark | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like '*passed (log_only)*body=read-timeout-at-20000-bytes*' }).Count
        Set-LastRow ($stopped -ge 3) "$stopped of 3 workers logged the stopped read"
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
    if (Test-Block @('29a', '29b', '29c', '29d', '29e', '29f', '29g')) {
        $pad = New-Body 'pad-4k.txt' ('a=' + ('x' * 4000) + '&cmd=whoami')
        Set-BouncerConfig @{ max_body_bytes = 1024; body_limit_action = 'log' }
        Test-Req '29a' 'body over the limit: passed, event 1006' '/params.ashx' POST @($form) $pad -Want 200 -EventId 1006 -EventText 'inspected_bytes=1024 content_length='
        # The limit ends the inspected part inside the tag, behind its first attribute.
        $cutTag = '<Item><p>' + ('x' * 980) + '</p><q a="{0}" b="' + ('y' * 200) + '"/></Item>'
        Test-Req '29f' 'XML tag cut at the limit, attack in it' '/hash.ashx' POST @('Content-Type: application/xml') (New-Body 'cut-tag.xml' ($cutTag -f 'saml2')) -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '29g' 'no FP: the same without the attack' '/hash.ashx' POST @('Content-Type: application/xml') (New-Body 'cut-tag-ok.xml' ($cutTag -f 'ok')) -Want 200 -NoBlockEvent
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
        Test-Req '34d' 'no FP: harmless JSON as text/plain' '/params.ashx' POST @('Content-Type: text/plain') $jsonOk -Want 200 -NoBlockEvent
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

    # ---- 36: what the application reads in a body, a cookie or a type that AppSec does not read itself ----
    # Pairs: the attack, then the same request with an ordinary value. The slow ones are 35c-35l.
    if (Test-Block @(97..122 | ForEach-Object { "36$([char]$_)" })) {
        $i = 0
        foreach ($c in @(
                @('XML text split by a child element', 'application/xml', '<Item><x>sam<y/>{0}</x></Item>', 'l2', 'uel'),
                @('the same as text/xml', 'text/xml', '<Item><x><a>sam</a><b>{0}</b></x></Item>', 'l2', 'uel'),
                @(']] and a child element in front of >', 'application/xml', '<q>]]<x/>>{0}</q>', 'saml2', 'samuel'),
                @('text/plain XML split by a comment', 'text/plain', '<Item><x>sam<!--c-->{0}</x></Item>', 'l2', 'uel'),
                @('text/plain XML split by CDATA', 'text/plain', '<Item><x>sam<![CDATA[{0}]]></x></Item>', 'l2', 'uel'),
                @('XML declared as a form', 'application/x-www-form-urlencoded', '<Item><x>{0}</x></Item>', 'saml2', 'ok'),
                @('JSON declared as a form', 'application/x-www-form-urlencoded', '{{"VMwareSSOToken":"{0}"}}', 'saml2', 'ok'),
                @('JSON as text/plain', 'text/plain', '{{"VMwareSSOToken":"{0}"}}', 'saml2', 'ok'),
                @('lenient JSON as text/plain', 'text/plain', '{{VMwareSSOToken:''{0}'',}}', 'saml2', 'ok'))) {
            $type = @("Content-Type: $($c[1])")
            Test-Req "36$([char](97 + $i))" $c[0] '/hash.ashx' POST $type (New-Body "36-$i.txt" ($c[2] -f $c[3])) -Want 403 -EventId 1000 -EventText 'reason=appsec'
            Test-Req "36$([char](98 + $i))" 'no FP: the same without the attack' '/hash.ashx' POST $type (New-Body "36-$i-ok.txt" ($c[2] -f $c[4])) -Want 200 -NoBlockEvent
            $i += 2
        }
        # 36a-36r so far. Entities that grow the text, and one that can hide any declaration.
        $bomb = '<!DOCTYPE r [<!ENTITY a "' + ('x' * 100) + '">' + (-join (1..6 | ForEach-Object { "<!ENTITY $([char](97 + $_)) `"$("&$([char](96 + $_));" * 10)`">" })) + ']><r>&g;</r>'
        Test-Req '36s' 'entity bomb as text/plain' '/hash.ashx' POST @('Content-Type: text/plain') (New-Body 'bomb.xml' $bomb) -Want 403 -EventId 1000 -EventText 'reason=form_copy'
        Test-Req '36t' 'parameter entity as text/plain' '/hash.ashx' POST @('Content-Type: text/plain') (New-Body 'param-entity.xml' '<!DOCTYPE r [<!ENTITY % p "x">%p;]><r>ok</r>') -Want 403 -EventId 1000 -EventText 'reason=form_copy'
        # Request["name"] also reads cookies in System.Web, not in ASP.NET Core.
        Test-Req '36u' 'cookie read as an argument, System.Web' '/params.ashx' -Headers @('Cookie: lane36c=go') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        # Request["name"] is the first of two cookies, not their join.
        Test-Req '36y' 'the same, sent twice' '/params.ashx' -Headers @('Cookie: lane36c=go; lane36c=x') -Want 403 -EventId 1000 -EventText 'reason=appsec'
        Test-Req '36v' 'no FP: the same cookie, ASP.NET Core' '/core/' -Headers @('Cookie: lane36c=go') -Want 200 -NoBlockEvent
        $jar = 'ASP.NET_SessionId=0hq2v5m1x3k4n5b6c7d8e9f0; .ASPXAUTH=' + ('0A1B2C3D4E5F6071' * 16) + '; _ga=GA1.1.1234567890.1766400000; _ga_ABC123DEF4=GS2.1.s1766400000$o3$g1$t1766400500$j60$l0$h0; _gid=GA1.2.987654321.1766400000; _gcl_au=1.1.1122334455.1766400000; _fbp=fb.0.1766400000000.1234567890; _pk_id.1.1fff=0a1b2c3d4e5f6071.1766400000.; OptanonConsent=isGpcEnabled=0&datestamp=Tue+Dec+22+2026+10%3A00%3A00+GMT%2B0100&version=202409.1.0&groups=C0001%3A1%2CC0002%3A0; CookieConsent={stamp:%27abc+/==%27%2Cnecessary:true%2Cver:1}; returnUrl=https%3A%2F%2Fshop.example.com%2Fa%3Fb%3D1; cart=%5B%7B%22id%22%3A1%2C%22q%22%3A2%7D%5D; theme=dark; lang=en-US; tz=Europe/Berlin'
        Test-Req '36w' 'no FP: an ordinary browser cookie jar' '/x.aspx?id=5&page=2' -Headers @("Cookie: $jar") -Want 200 -NoBlockEvent
        Test-Req '36x' 'no FP: the same with a form' '/params.ashx' POST @($form, "Cookie: $jar") (New-Body 'jar-form.txt' 'id=5&name=O%27Brien&theme=dark') -Want 200 -NoBlockEvent
        # One long name times thousands of values: refused before the work, which took half a second of CPU for each request.
        $jar = "Cookie: $('"' * 8000)=$('=a&=b&' * 1100)"
        Test-Req '36z' 'one cookie, 8 KB name, 2200 values' '/x.aspx' -Headers @($jar) -Want 403 -EventId 1000 -EventText 'reason=form_copy'
        $many = @(foreach ($n in 1..16) { [LiveClient]::Send((Get-Head '/x.aspx' @($jar) -Method GET), $null, $null, 0, 30000) }) | ForEach-Object { $_.Result }
        $slowest = ($many | Measure-Object Ms -Maximum).Maximum
        Set-LastRow (-not ($many | Where-Object { $_.Code -ne 403 }) -and $slowest -le 1000) "16 at once: $(Format-Code $many), max $slowest ms"
    }

    # ---- 37: the URL the application gets after a rewrite, and scripts the URL does not show ----
    # cooked_uri= in the event of a path without special characters: the second look found it, not the first.
    if (Test-Block @(97..122 | ForEach-Object { "37$([char]$_)" })) {
        $union = '1%20union%20select%20pw'
        Test-Req '37a' 'control: that path, not rewritten, passes' "/rw-none/$union" -Want '!403' -NoBlockEvent
        Test-Req '37b' 'RewritePath in BeginRequest moves it to id' "/rw-begin/$union" -Want 403 -EventId 1000 -EventText 'cooked_uri=' -ShowUri
        Test-Req '37c' 'RewritePath in PostAuthorizeRequest' "/rw-auth/$union" -Want 403 -EventId 1000 -EventText 'cooked_uri=' -ShowUri
        Test-Req '37d' 'the same, 32-bit pool' "/x86/rw-auth/$union" -Want 403 -EventId 1000 -EventText 'cooked_uri=' -ShowUri
        Test-Req '37e' 'no FP: rewritten, ordinary value' '/rw-begin/7' -Want 200 -NoBlockEvent
        Set-LastRow ($script:last.body -match '(?m)^query=7\s*$') 'the page got id=7'
        Add-UploadRow '37f' 'no FP: 60 KB body to a rewritten URL' (Start-Upload '/rw-hash/7' 60000)
        # A request refused as late as this must give back the session it holds, or the visitor's next one waits.
        $jarFile = Join-Path $Work 'session.txt'
        [void](& curl.exe -s -o NUL -c $jarFile --max-time 60 "$Base/sess.ashx")
        Test-Req '37g' 'late 403 on a page with session state' "/rw-sess/$union" -Headers @("Cookie: ASP.NET_SessionId=$((Get-Content $jarFile | Where-Object { $_ -match 'ASP.NET_SessionId' }) -split "`t" | Select-Object -Last 1)") -Want 403 -EventId 1000 -EventText 'cooked_uri='
        $next = "$(& curl.exe -s -o NUL -w '%{http_code} %{time_total}' -b $jarFile --max-time 20 "$Base/sess.ashx")" -split ' '
        Set-LastRow ($next[0] -eq '200' -and [double]::Parse($next[1], [Globalization.CultureInfo]::InvariantCulture) -lt 3) "next one of the session: $($next -join ' in ') s"

        # URL Rewrite only where the machine already has it.
        if (Test-Path "$env:windir\System32\inetsrv\rewrite.dll") {
            $site = 'C:\inetpub\wwwroot\rwsite'
            New-Item -ItemType Directory -Force $site | Out-Null
            Set-Content -Encoding ASCII "$site\web.config" '<?xml version="1.0"?><configuration><system.webServer><rewrite><rules><rule name="proof" stopProcessing="true"><match url="^r/(.+)$" /><action type="Rewrite" url="/params.ashx?id={R:1}" appendQueryString="false" /></rule></rules></rewrite></system.webServer></configuration>'
            Test-Req '37h' 'URL Rewrite moves it to id' "/rwsite/r/$union" -Want 403 -EventId 1000 -EventText 'cooked_uri=' -ShowUri
            Test-Req '37i' 'no FP: URL Rewrite, ordinary value' '/rwsite/r/7' -Want 200 -NoBlockEvent
            Remove-Item -Recurse -Force $site
        } else { Add-Row '37h' 'URL Rewrite moves it to id' '403' '-' 'SKIP' 'URL Rewrite is not installed here' }

        # Classic ASP drops a stray '%' that ASP.NET keeps; only the handler mapping says that .lane runs in asp.dll.
        $stray = 'id=1+%un%ion+s%elect+pw'
        Test-Req '37j' 'no FP: classic ASP as .lane, id=%un%ion' '/x.lane?id=%un%ion' -Want 200 -NoBlockEvent
        if ($script:last.code -notin '200', '403') {
            $rows[$rows.Count - 1].Result = 'SKIP'
            Set-LastRow $true 'classic ASP does not run here'
        } else {
            Set-LastRow $true "the page: $($script:last.body)"
            Test-Req '37k' 'classic ASP as .lane, split keyword' "/x.lane?$stray" -Want 403 -EventId 1000 -EventText 'cooked_uri=' -ShowUri
            Test-Req '37l' 'the same with PATH_INFO' "/x.lane/a?$stray" -Want 403 -Observe -ShowUri
            Test-Req '37m' 'the same as a default document' "/dd/?$stray" -Want 403 -Observe -ShowUri
            Test-Req '37n' 'the same, posted' '/dd/' POST @($form) (New-Body 'stray.txt' $stray) -Want 403 -Observe -ShowUri
        }
        # The 404 page is a request of its own, without the body its headers announce.
        Test-Req '37o' 'POST to a missing page with an ExecuteURL error page' '/ee/none' POST @($form) $any -Want 404 -Observe
    }

    # ---- 38: stalled uploads, with ordinary traffic beside them ----
    if (Test-Block @(97..122 | ForEach-Object { "38$([char]$_)" })) {
        Invoke-Recycle 'DefaultAppPool', 'CsX86'  # fresh workers log their first 1002
        foreach ($p in '/hash.ashx', '/x86/hash.ashx', '/core/hash') { [void](Invoke-Req $p POST @($octet) (New-Text 1000)) }
        $worker = Get-PoolPid 'DefaultAppPool'
        $threads = @((Get-Process -Id $worker).Threads.Count)
        $x86Old = Get-PoolPid 'CsX86'
        $mark = Get-Watermark
        $bit = [LiveClient]::Text(100)
        $sized = Get-Head '/hash.ashx' @($octet, 'Content-Length: 5000')
        $chunked = Get-Head '/hash.ashx' @($octet, 'Transfer-Encoding: chunked')
        # Spread over 2 s: the module asks AppSec about each when it ends, and 200 at the same moment could wait too long there.
        $stalls = @(foreach ($n in 1..100) {
                if ($n % 5 -eq 0) { Start-Sleep -Milliseconds 100 }
                [LiveClient]::Send($sized, $bit, $null, 0, 30000)
                [LiveClient]::Send($chunked, [LiveClient]::Chunk($bit, $false), $null, 0, 30000)
            })
        $evil = [LiveClient]::Send((Get-Head $XssQuery @($octet, 'Content-Length: 5000')), $bit, $null, 0, 30000)
        $x86 = @(foreach ($n in 1..20) { [LiveClient]::Send((Get-Head '/x86/hash.ashx' @($octet, 'Content-Length: 5000')), $bit, $null, 0, 60000) })
        $normal = foreach ($size in 1000, 40000) {
            $b = [LiveClient]::Text($size)
            @{ want = [LiveClient]::Hash($b); task = [LiveClient]::Loop((Get-Head '/hash.ashx' @($octet, "Content-Length: $size")), $b, 1, 7) }
        }
        # 12 s in all: the module's 10 s are for the part it inspects, 64 KB, which takes 1.6 s here.
        $slowOut = Join-Path $Bodies 'slow.txt'
        $slow = Start-Process curl.exe -PassThru -NoNewWindow -RedirectStandardOutput $slowOut -ArgumentList @(
            '-s', '--limit-rate', '40K', '--max-time', '60', '-H', 'Expect:', '-H', "`"$octet`"", '--data-binary', "@$(New-Text 491520)", "$Base/hash.ashx")
        Start-Sleep -Seconds 2
        $threads += (Get-Process -Id $worker).Threads.Count
        [void](Invoke-Native $AppCmd 'recycle', 'apppool', '/apppool.name:CsX86')
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ((Get-Process -Id $x86Old -ErrorAction SilentlyContinue) -and $sw.Elapsed.TotalSeconds -lt 40) { Start-Sleep -Milliseconds 200 }
        $gone = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]($stalls + $x86))
        $s = @($stalls | ForEach-Object { $_.Result })
        $ms = $s | Measure-Object Ms -Minimum -Maximum
        $logged = @(Get-EventsSince $mark | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like '*request answered 408*body=read-timeout-at-100-bytes*' }).Count
        # 403: AppSec had no time for that one, which fails closed.
        $ok38a = -not ($s | Where-Object { $_.Code -notin 408, 403 }) -and @($s | Where-Object { $_.Code -eq 408 }).Count -ge 150 -and $ms.Minimum -ge 9500 -and $ms.Maximum -le 12000 -and $logged
        Add-Row '38a' '200 stalled bodies end after 10 s' '408 in 9.5-12 s' (Format-Code $s) $(if ($ok38a) { 'PASS' } else { 'FAIL' }) "$($ms.Minimum)-$($ms.Maximum) ms, event 1002=$([bool]$logged)"
        # A thread held by each stall would show as 200 more.
        Add-Row '38b' 'worker threads do not grow with the stalls' '+40 at most' "$($threads[0]) -> $($threads[1])" $(if ($threads[1] -le $threads[0] + 40) { 'PASS' } else { 'FAIL' }) ''
        foreach ($k in 0, 1) {
            $r = @($normal[$k].task.Result)
            $bad = @($r | Where-Object { $_.Code -ne 200 -or -not $_.Body.Contains($normal[$k].want) }).Count
            Add-Row "38$('c', 'd' | Select-Object -Index $k)" "no FP: $(1000, 40000 | Select-Object -Index $k) byte posts beside the stalls" '200 + hash' (Format-Code $r) $(if ($r.Count -ge 20 -and -not $bad) { 'PASS' } else { 'FAIL' }) "$bad wrong, max $(($r | Measure-Object Ms -Maximum).Maximum) ms $(@($r | Where-Object { $_.Error })[0].Error)"
        }
        Add-Row '38e' 'stalled body, attack in the URL' '403' $evil.Result.Code $(if ($evil.Result.Code -eq 403) { 'PASS' } else { 'FAIL' }) "$($evil.Result.Ms) ms"
        while (-not $slow.HasExited) { Start-Sleep -Milliseconds 200 }
        $got = Read-Output $slowOut
        Add-Row '38f' 'no FP: honest upload at 40 KB/s, 12 s' '200 + hash' $got.Split(' ')[0] $(if ($got -eq (Get-Hash 491520)) { 'PASS' } else { 'FAIL' }) ($got -replace '\s+', ' ')
        Add-Row '38g' 'recycle with 20 stalled bodies: old worker ends' '<=15 s' "$gone s" $(if ($gone -le 15) { 'PASS' } else { 'FAIL' }) "answers $(Format-Code @($x86 | ForEach-Object { $_.Result }))"
        Write-Detail "[38] threads $($threads -join ' -> '); x86 worker $x86Old gone after $gone s; slow upload '$got'"
        foreach ($e in Get-EventsSince $mark) { Write-Detail "  event $($e.Id) $(Get-EventText $e)" }

        # Whole uploads: the application gets the same bytes, also past the inspected part. The three workers at once.
        $large = @(@('h', 'System.Web', '/hash.ashx'), @('i', '32-bit pool', '/x86/hash.ashx'), @('j', 'ASP.NET Core', '/core/hash') | ForEach-Object { , ($_ + (Start-Upload $_[2] 20000000)) })
        foreach ($l in $large) { Add-UploadRow "38$($l[0])" "no FP: 20 MB upload, $($l[1])" $l[3] }
        Add-UploadRow '38k' 'no FP: Expect: 100-continue' (Start-Upload '/hash.ashx' 60000 -Continue)
        Add-UploadRow '38l' 'no FP: chunked, over the limit' (Start-Upload '/hash.ashx' 100000 -Chunked)
        Add-UploadRow '38m' 'no FP: chunked, exactly max_body_bytes' (Start-Upload '/hash.ashx' 65536 -Chunked)
        Add-UploadRow '38n' 'no FP: exactly max_body_bytes' (Start-Upload '/hash.ashx' 65536)
        Add-UploadRow '38o' 'no FP: one byte more' (Start-Upload '/hash.ashx' 65537)
        Add-UploadRow '38p' 'no FP: chunked, ASP.NET Core' (Start-Upload '/core/hash' 100000 -Chunked)
    }

    # ---- 35: the names added for AppSec stay within its 1000 arguments (too_many_args would block) ----
    if (Test-Block (@(97..108 | ForEach-Object { "35$([char]$_)" }) + @(97..122 | ForEach-Object { "39$([char]$_)" }))) {
        Set-BouncerConfig @{ appsec_timeout_ms = 5000 }  # many arguments are slow to inspect
        $grid = 'token=1&Id=5' + (-join (0..498 | ForEach-Object { "&Lines[$_].Qty=1" }))
        Test-Req '35a' '501-field grid, Id also in the query' '/params.ashx?Id=5' POST @("$form", 'Cookie: token=1') (New-Body 'grid.txt' $grid) -Want 200 -NoBlockEvent
        $map = '{' + ((1..1001 | ForEach-Object { "`"u$_@example.com`":[]" }) -join ',') + '}'
        Test-Req '35b' 'JSON map of 1001 e-mail names with []' '/params.ashx' POST @('Content-Type: application/json') (New-Body 'json-map.json' $map) -Want 200 -NoBlockEvent
        # Slow ones of block 36: large JSON that AppSec does not parse itself, and more than 1000 names, asked about in parts.
        $jsonCut = '{{"VMwareSSOToken":"{0}","p":"' + ('x' * 70000) + '"}}'
        $jsonLong = '{{"a":[' + ((1..1500) -join ',') + '],"VMwareSSOToken":"{0}"}}'
        $fields = @('lane36mode=run', 'lane36cmd[0]={0}') + @(1..998 | ForEach-Object { "r[$_]=1" }) -join '&'
        $parts = (@('lane36mode', 'lane36cmd[0]') + @(1..700 | ForEach-Object { "r[$_]" }) | ForEach-Object {
                "--b1`r`nContent-Disposition: form-data; name=`"$_`"`r`n`r`n$(switch ($_) { 'lane36mode' { 'run' } 'lane36cmd[0]' { '{0}' } default { '1' } })`r`n" }) -join ''
        $slowTimes = @()
        foreach ($c in @(
                @('c', 'JSON longer than max_body_bytes as text/plain', '/hash.ashx', 'Content-Type: text/plain', $jsonCut, 'saml2'),
                @('e', 'JSON of 1500 values as text/plain', '/hash.ashx', 'Content-Type: text/plain', $jsonLong, 'saml2'),
                @('g', 'rule on two fields of a 1000-field form', '/params.ashx', $form, $fields, 'go'),
                @('i', 'the same as multipart', '/params.ashx', 'Content-Type: multipart/form-data; boundary=b1', ($parts + "--b1--`r`n"), 'go'))) {
            Test-Req "35$($c[0])" $c[1] $c[2] POST @($c[3]) (New-Body "35$($c[0]).txt" ($c[4] -f $c[5])) -Want 403 -EventId 1000 -EventText 'reason=appsec'
            $slowTimes += "35$($c[0]) $($script:last.curlMs)"
            $id = "35$([char]([int][char]$c[0] + 1))"
            Test-Req $id 'no FP: the same without the attack' $c[2] POST @($c[3]) (New-Body "$id.txt" ($c[4] -f 'ls')) -Want 200 -NoBlockEvent
            $slowTimes += "$id $($script:last.curlMs)"
        }
        Test-Req '35k' 'rule on two arguments of a 1000-name query' ('/params.ashx?' + ($fields -f 'go')) -Want 403 -EventId 1000 -EventText 'reason=appsec'
        $slowTimes += "35k $($script:last.curlMs)"
        Test-Req '35l' 'no FP: the same without the attack' ('/params.ashx?' + ($fields -f 'ls')) -Want 200 -NoBlockEvent
        $slowTimes += "35l $($script:last.curlMs)"

        # ---- 39: ordinary bodies with the CRS inband: 200, and no event but 1006 ----
        $order = '<?xml version="1.0" encoding="UTF-8"?><Order id="10045"><Customer><Name>Sean O''Brien</Name></Customer><Lines>' + (-join (1..120 | ForEach-Object {
                    "<Line no=`"$_`"><Sku>AB-$_</Sku><Name>Men's boots, size $(38 + $_ % 9)</Name><Qty>$(1 + $_ % 3)</Qty><Price currency=`"EUR`">49.90</Price></Line>" })) + "</Lines><Note>Leave at the door; call O'Brien if nobody's in</Note></Order>"
        $samlOk = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_8e8dc5f69a98cc4c1ff3427e5ce34606" Version="2.0" IssueInstant="2026-12-22T10:00:00Z" Destination="https://shop.example.com/acs"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_d71a3a8e9fcc45c9e9d248ef7049393f" Version="2.0" IssueInstant="2026-12-22T10:00:00Z"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">sean.o''brien@example.com</saml:NameID></saml:Subject><saml:AttributeStatement><saml:Attribute Name="name"><saml:AttributeValue>Sean O''Brien</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>'
        $rss = '<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Shop news</title><link>https://shop.example.com/</link><item><title>O''Brien''s boots are back</title><link>https://shop.example.com/a?id=1&amp;ref=rss</link><description><![CDATA[<p>New in <b>store</b></p>]]></description></item></channel></rss>'
        $beacon = { param($Size) $n = 0; $s = New-Object Text.StringBuilder '{"session":"0a1b2c","events":['
            while ($s.Length -lt $Size) { $n++; [void]$s.Append("$(if ($n -gt 1) { ',' }){`"type`":`"click`",`"ts`":17664000$n,`"url`":`"https://shop.example.com/item/$n`",`"props`":{`"label`":`"Add to cart`"}}") }
            $s.Append(']}').ToString() }
        $soapOk = $soap11 -f "Sean O'Brien &amp; Sons, 12 Main St."
        foreach ($c in @(
                @('a', 'WCF', '/Svc.svc/', 'application/xml', "<Item><x>Sean O'Brien</x></Item>"),
                @('b', 'SOAP', '/Svc.asmx', 'text/xml; charset=utf-8', $soapOk),
                @('c', 'SAML response', '/hash.ashx', 'application/xml', $samlOk),
                @('d', 'order XML, 120 lines', '/hash.ashx', 'application/xml', $order),
                @('e', 'order XML as text/plain', '/hash.ashx', 'text/plain', $order),
                @('f', 'RSS feed as text/plain', '/hash.ashx', 'text/plain', $rss),
                @('g', 'JSON', '/core/home/json', 'application/json', '{"VMwareSSOToken":"ok","name":"Sean O''Brien","tags":["boots","men''s"],"address":{"street":"12 Main St.","zip":"1010"},"note":null}'),
                @('h', 'grid form, 900 rows', '/params.ashx', 'application/x-www-form-urlencoded', ((0..899 | ForEach-Object { "rows%5B$_%5D.Qty=$($_ % 9)" }) -join '&')),
                @('i', '600 checkboxes', '/params.ashx', 'application/x-www-form-urlencoded', ((1..600 | ForEach-Object { "ids=$_" }) -join '&')),
                @('j', 'JSON beacon, 45 KB, text/plain', '/hash.ashx', 'text/plain;charset=UTF-8', (& $beacon 46000)),
                @('k', 'JSON beacon, 60 KB, text/plain', '/hash.ashx', 'text/plain;charset=UTF-8', (& $beacon 61000)),
                @('o', 'JSON chart, 60 KB of numbers, text/plain', '/hash.ashx', 'text/plain;charset=UTF-8', "{`"series`":[$('3,' * 30000)4]}"),
                @('p', 'JSON of 65 KB of coordinates, text/plain', '/hash.ashx', 'text/plain;charset=UTF-8', ('{"rows":[' + ((0..8199 | ForEach-Object { "`"$($_ % 100),$([Math]::Floor($_ / 100))`"" }) -join ',') + ']}')),
                @('l', 'log line [INFO] as text/plain', '/hash.ashx', 'text/plain', '[INFO] 2026-12-22 10:00:00 upload finished: 3 files, 12 KB'))) {
            $id = "39$($c[0])"
            $h = @("Content-Type: $($c[3])") + $(if ($c[2] -eq '/Svc.asmx') { $soapAction } else { 'X-Proof: 39' })
            Test-Req $id "no FP: $($c[1])" $c[2] POST $h (New-Body "$id.txt" $c[4]) -Want 200 -NoBlockEvent
            Set-LastRow (-not ($script:last.events | Where-Object { $_.Id -ne 1006 })) "$($script:last.curlMs) ms"
            $slowTimes += "$id $($script:last.curlMs)"
        }
        # Documented limit: a <link> with text, posted as XML, is refused (docs/limits.md, JSON and XML bodies).
        Test-Req '39m' 'RSS feed as application/rss+xml' '/hash.ashx' POST @('Content-Type: application/rss+xml') (Join-Path $Bodies '39f.txt') -Want '403' -Observe
        # The CRS takes a DOCTYPE in a value for an attack (941100), so AppSec gets only its quoted values.
        Test-Req '39n' 'no FP: HTML page as text/plain' '/hash.ashx' POST @('Content-Type: text/plain') (New-Body 'page.html' "<!DOCTYPE html><html><body><p>O'Brien</p></body></html>") -Want 200 -NoBlockEvent
        # System.Web reads each value in these cookies, so AppSec gets each.
        Test-Req '39u' 'no FP: 12 KB of ordinary cookies, System.Web' '/x.aspx' -Headers @($prefs) -Want 200 -NoBlockEvent
        Set-LastRow $true "$($script:last.curlMs) ms"
        Test-Req '39v' 'XML value over the limit, spaces over the cut' '/hash.ashx' POST @('Content-Type: text/plain') (New-Body '39v.txt' ($xmlLong -f 'select')) -Want 403 -EventId 1000 -EventText 'reason=appsec'
        # Whether the CRS takes 25,991 '&' for an attack was not measured; 40f shows the module's part of 39v without it.
        Test-Req '39w' 'the same without the attack' '/hash.ashx' POST @('Content-Type: text/plain') (New-Body '39w.txt' ($xmlLong -f 'sealed')) -Want 200 -Observe
        Test-Req '39x' 'SOAP with 60 KB of JSON in CDATA' '/Svc.asmx' POST @('Content-Type: text/xml; charset=utf-8', $soapAction) (New-Body '39x.txt' ($soap11 -f "<![CDATA[$(& $beacon 60000)]]>")) -Want 200 -Observe
        # What the CRS makes of raw binary bodies: AppSec reads a type it does not know as a form. Documented, not promised.
        $random = New-Object byte[] 40000
        (New-Object Random 1).NextBytes($random)
        foreach ($c in @('y', 'UTF-16 JSON as octet-stream', [Text.Encoding]::Unicode.GetBytes('{"VMwareSSOToken":"ok"}')),
            @('z', '40 KB of random bytes as octet-stream', $random), @('za', 'a DLL as octet-stream', [IO.File]::ReadAllBytes("$env:SystemRoot\System32\version.dll"))) {
            [IO.File]::WriteAllBytes("$Bodies\39$($c[0]).bin", $c[2])
            Test-Req "39$($c[0])" $c[1] '/hash.ashx' POST @($octet) "$Bodies\39$($c[0]).bin" -Want 200 -Observe
        }
        Set-BouncerConfig @{ appsec_timeout_ms = 200 }
        # The default timeout: what a slower call than that means for the largest ordinary ones.
        foreach ($c in @('q', '39d', 'application/xml', '/hash.ashx'), @('r', '39h', 'application/x-www-form-urlencoded', '/params.ashx'), @('s', '39k', 'text/plain;charset=UTF-8', '/hash.ashx')) {
            Test-Req "39$($c[0])" "$($c[1]) again with appsec_timeout_ms 200" $c[3] POST @("Content-Type: $($c[2])") (Join-Path $Bodies "$($c[1]).txt") -Want 200 -Observe -Fresh
        }
        Write-Detail "[39t] client ms per request, appsec_timeout_ms 5000: $($slowTimes -join ', ')"
        $over = @($slowTimes | Where-Object { [int]($_ -split ' ')[1] -gt 200 })
        Add-Row '39t' 'requests of 35c-39l slower than 200 ms (client time)' '-' "$($over.Count) of $($slowTimes.Count)" 'OBSERVE' "ms: $($over -join ', ')"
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
    if (Test-Block @('31a', '31b', '31c', '31d', '31e', '31f')) {
        $xff = 'X-Forwarded-For: 198.51.100.7, 203.0.113.9'
        Test-Req '31a' 'X-Forwarded-For from an untrusted peer ignored' $XssQuery -Headers @($xff) -Want 403 -EventId 1000
        Set-LastRow (-not ($script:last.events | Where-Object { (Get-EventText $_) -like '*ip=203.0.113.9*' })) 'ip is the peer'
        Add-BouncerConfig 'trusted_proxies: 127.0.0.0/8, ::1'
        Test-Req '31b' 'trusted proxy: ip is the last untrusted hop' $XssQuery -Headers @($xff) -Want 403 -EventId 1000 -EventText ' ip=203.0.113.9 peer='
        # Each X-Forwarded-For address is a client of its own now. 1010 stalled bodies of one client: a worker reads at most
        # 1000 at once, and the reads past that end the client's own oldest ones, not the visitor's slow upload.
        $mark = Get-Watermark
        $stall = Get-Head '/hash.ashx' @($octet, 'Content-Length: 5000', 'X-Forwarded-For: 198.51.100.66')
        $visitor = Start-Upload '/hash.ashx' 40000 -PauseMs 6000 -Headers 'X-Forwarded-For: 198.51.100.77'
        $held = @(foreach ($n in 1..1010) { [LiveClient]::Send($stall, [byte[]]@(120), $null, 0, 30000) })
        $gets = [LiveClient]::Loop((Get-Head '/x.aspx' @('X-Forwarded-For: 198.51.100.78') -Method GET), $null, 1, 6).Result
        Add-UploadRow '31c' 'slow upload while another client stalls 1010 bodies' $visitor
        Set-LastRow (@($gets | Where-Object { $_.Code -ne 200 }).Count -eq 0) "GETs meanwhile $(Format-Code $gets)"
        [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$held)
        $held = @($held | ForEach-Object { $_.Result })
        $early = @($held | Where-Object { $_.Code -in 408, 403 -and $_.Ms -lt 9000 }).Count
        $evicted = @(Get-EventsSince $mark | Where-Object { $_.Id -eq 1002 -and (Get-EventText $_) -like '*body=read-evicted-at-1-bytes*' }).Count
        $ok31d = $early -ge 5 -and $evicted -and -not ($held | Where-Object { $_.Code -notin 408, 403 })  # 403: AppSec had no time for it
        Add-Row '31d' 'the client over 1000 reads loses its oldest ones' '408|403' (Format-Code $held) $(if ($ok31d) { 'PASS' } else { 'FAIL' }) "$early ended early, last after $(($held | Measure-Object Ms -Maximum).Maximum) ms, evicted event=$([bool]$evicted)"
        # One client keeps AppSec busy with slow forms while five visitors send small GETs; then the same without the gate.
        $flood = Get-Head '/params.ashx' @($form, 'Content-Length: 60002', 'X-Forwarded-For: 198.51.100.66')
        $slowForm = [Text.Encoding]::ASCII.GetBytes('a=' + ('x' * 60000))
        foreach ($gate in $true, $false) {
            # Both start alike: CrowdSec idle, a new worker process.
            Wait-AppsecIdle
            if ($gate) { Invoke-Recycle } else { Set-BouncerConfig @{ appsec_routines = 0 } }
            [void](Invoke-Req '/params.ashx')
            $attack = [LiveClient]::Loop($flood, $slowForm, 12, 8)
            Start-Sleep -Milliseconds 500
            $visits = @(foreach ($n in 1..5) { [LiveClient]::Loop((Get-Head '/x.aspx' @("X-Forwarded-For: 198.51.100.1$n") -Method GET), $null, 1, 7) }) | ForEach-Object { $_.Result }
            $late = @($visits | Where-Object { $_.Code -ne 200 }).Count
            $note = "$late of $($visits.Count) visitor GETs refused, max $(($visits | Measure-Object Ms -Maximum).Maximum) ms; client $(Format-Code $attack.Result)"
            # The number of GETs is their pace: Ms does not count the time to connect and send. Measured on 4 CPUs in 12 runs:
            # 368-875. With one client on every CPU it was 30-52 on Server 2022 but 101-387 on 2025, where only 19e and
            # 19f show that reliably; the control below varies as much.
            if ($gate) { Add-Row '31e' 'visitors while one client floods AppSec' '>=200, <=5% refused' (Format-Code $visits) $(if ($visits.Count -ge 200 -and $late -le 0.05 * $visits.Count) { 'PASS' } else { 'FAIL' }) $note }
            else { Add-Row '31f' 'control: the same with appsec_routines 0' '-' (Format-Code $visits) 'OBSERVE' $note }
            Write-Detail "[31e/f] appsec_routines on=$gate $note"
        }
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

    # ---- 40: what the module asks AppSec, and how often, with a stand-in for AppSec: no verdict here depends on rules ----
    if (Test-Block @(97..109 | ForEach-Object { "40$([char]$_)" })) {
        $fake = New-Object FakeAppsec
        $asked = @{ appsec_url = "http://127.0.0.1:$($fake.Port)/"; appsec_timeout_ms = 30000; trusted_proxies = '127.0.0.0/8, ::1' }
        $phpDir = 'C:\inetpub\wwwroot\phpapp'
        $php = @('C:\tools\php\php-cgi.exe') + @(Get-Command php-cgi.exe -ErrorAction SilentlyContinue | ForEach-Object { $_.Source }) |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1  # GitHub's images may have it; nothing is installed for this
        # One request, and what AppSec was asked about it. Post: a form to send, as it is; none makes it a GET.
        function Invoke-Asked([string]$Path, [string[]]$Headers = @(), [string]$Post) {
            [void]$fake.Take()
            $script:mark40 = Get-Watermark
            $head = if ($Post) { (Get-Head $Path ($Headers + $form + "Content-Length: $($Post.Length)")) + $Post } else { Get-Head $Path $Headers -Method GET }
            $r = [LiveClient]::Send($head, $null, $null, 0, 60000).Result
            Start-Sleep -Milliseconds 300
            @{ code = $r.Code; body = $r.Body; calls = @($fake.Take()) }
        }
        function Add-AskedRow([string]$Id, [string]$Name, [string]$Want, $R, $Ok, [string]$Note) {
            Add-Row $Id $Name $Want "$($R.code), $($R.calls.Count) calls" $(if ($R.code -eq 200 -and $Ok) { 'PASS' } else { 'FAIL' }) $Note
            Write-Detail "[$Id] $Name -> $($R.code), $($R.calls.Count) calls; $Note"
            foreach ($e in Get-EventsSince $script:mark40) { Write-Detail "  event $($e.Id) $(Get-EventText $e)" }
        }
        # The lines "name=value" a script printed for its cookies and form that AppSec was not shown as an argument.
        function Get-Unseen($R) {
            $shown = foreach ($c in $R.calls) {
                $line, $body = $c -split "`n", 2
                foreach ($pair in @(($line -replace '^[^?]*\?', '') -split '&') + @($body -split '&')) { [Uri]::UnescapeDataString($pair.Replace('+', ' ')) }
            }
            @($R.body -split '\r?\n' | Where-Object { $_ -and $_ -notmatch '=$' -and $_ -cnotin $shown })
        }
        try {
            Set-BouncerConfig $asked
            foreach ($p in '/params.ashx', '/cookies.asp') { [void](Invoke-Req $p) }  # the worker's start makes a call of its own
            # http.sys widens each raw byte to a character. That was a "rewritten" query, so AppSec was asked twice.
            foreach ($c in @('a', 'UTF-8', "$([char]0xC3)$([char]0xA9)", '%C3%A9'), @('b', 'E9', "$([char]0xE9)", '%E9')) {
                $r = Invoke-Asked "/params.ashx?q=caf$($c[2])"
                Add-AskedRow "40$($c[0])" "raw $($c[1]) in the query: one AppSec call" '200, 1 call' $r ($r.calls.Count -eq 1 -and $r.calls[0] -ceq "/params.ashx?q=caf$($c[3])`n") (($r.calls | ForEach-Object { ($_ -split "`n")[0] }) -join ' ; ')
            }
            # Three times as long once encoded: over WinHTTP's limit in one call (403 invalid_header).
            $r = Invoke-Asked "/params.ashx/x.php?f.b[0][c]=$([string][char]0xE9 * 5600)"
            Add-AskedRow '40c' '5600 raw bytes under a name PHP changes' '200' $r ([bool]($r.calls -match "f_b[^=&]*=(%E9){5600}")) "longest URI $(($r.calls | ForEach-Object { ($_ -split "`n")[0].Length } | Measure-Object -Maximum).Maximum)"

            $jar = 'plus=a+b; hex=%41%2Bc; uni=x%u0041y; stray=5%zz; sub=k=1+2&m=%43%u0044&n=%zz; my.param=q+%42; arr[x]=1%41+2'
            $r = Invoke-Asked '/cookies.asp' @("Cookie: $jar")
            $unseen = Get-Unseen $r
            Write-Detail "[40d] the page: $($r.body -replace '\s*\n', ' | ')"
            Add-AskedRow '40d' 'AppSec sees the cookies as classic ASP reads them' '200, all seen' $r (-not $unseen -and @($r.body -split "`n" | Where-Object { $_ }).Count -ge 9) "not seen: $($unseen -join ' | ')"
            # Read from asp.dll's code, not documented by Microsoft: %uXXXX goes to the page's code page (1252 here) with Windows'
            # best fit, and raw whitespace in a value is dropped. Each row fails when the page reads the values in another way.
            foreach ($c in @('k', 'the ASCII characters classic ASP makes of %uFF07', 'c=1%uFF07x', 'q=%uFF1Cs%uFF1E&w=%uFF53elect&m=%u02BC&t=%uFF1C%uD83Dphp', @("c=1'x", 'q=<s>', 'w=select', "m='", 't=<?php')),
                @('l', 'words classic ASP joins over raw whitespace', 'c=1+UN ION', "id=1+UN`r`nION+SEL`tECT+p w&x=%`n41&keep=a%20b", @('c=1 UNION', 'id=1 UNION SELECT pw', 'x=41', 'keep=a b'))) {
                $r = Invoke-Asked '/cookies.asp' @("Cookie: $($c[2])") $c[3]
                $unseen = Get-Unseen $r
                $read = @($r.body -split '\r?\n' | Where-Object { $_ })
                $other = @($c[4] | Where-Object { $_ -cnotin $read })
                Write-Detail "[40$($c[0])] the page: $($read -join ' | ')"
                Add-AskedRow "40$($c[0])" "AppSec sees $($c[1])" '200, all seen' $r (-not $unseen -and -not $other) "not seen: $($unseen -join ' | '); not read: $($other -join ' | ')"
            }
            # asp.dll looks for the form type anywhere in the header. First in log_only, which shows that the page reads the form.
            $asForm = @('Content-Type: text/plain; application/x-www-form-urlencoded'), (New-Body '40m.txt' 'id=1%27+union')
            Set-BouncerConfig @{ log_only = 'true' }
            $read = (Invoke-Req '/cookies.asp' POST $asForm[0] $asForm[1]).body -replace '\s+', ' '
            Set-BouncerConfig @{ log_only = 'false' }
            Test-Req '40m' 'text/plain; ...form-urlencoded: Request.Form reads it' '/cookies.asp' POST $asForm[0] $asForm[1] -Want 403 -EventId 1000 -EventText 'or a form to classic ASP alone reason=body_type'
            Set-LastRow ($read -ceq "id=1' union ") "in log_only the page read '$read'"
            if ($php) {
                New-Item -ItemType Directory -Force $phpDir | Out-Null
                Set-Content -Encoding ASCII "$phpDir\web.config" "<?xml version=`"1.0`"?><configuration><system.webServer><handlers><add name=`"ProofPhp`" path=`"*.php`" verb=`"*`" modules=`"FastCgiModule`" scriptProcessor=`"$php`" resourceType=`"File`" /></handlers></system.webServer></configuration>"
                Set-Content -Encoding ASCII "$phpDir\cookies.php" '<?php foreach ($_COOKIE as $n => $v) foreach ((array)$v as $k => $x) echo $n, is_array($v) ? "[$k]" : "", "=", $x, "\n";'
                Write-Detail "[40e] $(Invoke-Native $AppCmd 'set', 'config', '-section:system.webServer/fastCgi', "/+[fullPath='$php']", '/commit:apphost')"
                [void](Invoke-Req '/phpapp/cookies.php')
                $r = Invoke-Asked '/phpapp/cookies.php' @("Cookie: $jar")
                $unseen = Get-Unseen $r
                Write-Detail "[40e] the page: $($r.body -replace '\s*\n', ' | ')"
                if ($r.code -eq 200) { Add-AskedRow '40e' 'AppSec sees the cookies as PHP reads them' '200, all seen' $r (-not $unseen -and $r.body -match '(?m)^my_param=') "not seen: $($unseen -join ' | ')" }
                else { Add-Row '40e' 'AppSec sees the cookies as PHP reads them' '200, all seen' $r.code 'SKIP' "$php does not run in IIS here" }
            } else { Add-Row '40e' 'AppSec sees the cookies as PHP reads them' '200, all seen' '-' 'SKIP' 'php-cgi.exe is not on this machine' }

            [void]$fake.Take()
            Test-Req '40f' '39v: one call has the whole payload' '/hash.ashx' POST @('Content-Type: text/plain') (New-Body '40f.txt' ($xmlLong -f 'select')) -Want 200 -NoBlockEvent
            $calls = @($fake.Take())
            # The call with the body as sent does not count: its type says text, so no rule reads the values in it.
            $whole = @($calls | Where-Object { $_ -match 'union {1100}select' -and -not $_.Contains('<!DOCTYPE') }).Count
            Set-LastRow ($whole -ge 1) "$whole of $($calls.Count) calls"

            # Here and not in block 39: the CRS blocks this body for its NUL bytes, attack or not (39z).
            $wide = Join-Path $Bodies '40j.txt'
            [IO.File]::WriteAllBytes($wide, [Text.Encoding]::Unicode.GetBytes('{"VMwareSSOToken":"saml2"}'))
            Test-Req '40j' 'UTF-16 JSON: AppSec sees the value the page reads' '/dcjson.ashx' POST @($octet) $wide -Want 200 -NoBlockEvent
            $calls = @($fake.Take())
            $plain = @($calls | Where-Object { $_ -match 'VMwareSSOToken"\s*:\s*"saml2"' }).Count
            Set-LastRow ($plain -ge 1 -and $script:last.body -eq 'token=saml2') "$plain of $($calls.Count) calls; the page read '$($script:last.body)'"

            # Every client uploads the largest body the module inspects. With a memory limit for a few of them the rest got 408.
            Set-BouncerConfig ($asked + @{ max_body_bytes = 16777216 })
            [void](Invoke-Req '/hash.ashx' POST @($octet) (New-Text 1000))
            $largest = [LiveClient]::Text(16777216)
            $want = [LiveClient]::Hash($largest)
            # All pause at 12 MiB for less than a stall, so that they surely hold their buffers at the same time.
            $end = New-Object byte[] 4194304
            [Array]::Copy($largest, 12582912, $end, 0, $end.Length)
            [Array]::Resize([ref]$largest, 12582912)
            $up = @(foreach ($n in 1..32) { [LiveClient]::Send((Get-Head '/hash.ashx' @($octet, 'Content-Length: 16777216', "X-Forwarded-For: 198.51.100.$n")), $largest, $end, 600, 120000) })
            $up = @($up | ForEach-Object { $_.Result })
            $wrong = @($up | Where-Object { $_.Code -ne 200 -or -not $_.Body.Contains($want) }).Count
            Add-Row '40g' '32 clients upload 16 MiB at once' '200 + hash' (Format-Code $up) $(if (-not $wrong) { 'PASS' } else { 'FAIL' }) "$wrong wrong, max $(($up | Measure-Object Ms -Maximum).Maximum) ms $(@($up | Where-Object { $_.Error })[0].Error)"

            # Three clients, each with fewer than half of the 64 MiB of buffers but over them together, open 75 uploads while a
            # fourth pauses for 3.5 s: their reads end, not its own.
            Set-BouncerConfig ($asked + @{ max_body_bytes = 1048576 })
            [void](Invoke-Req '/hash.ashx' POST @($octet) (New-Text 1000))
            $first = [LiveClient]::Text(1048576)
            $rest = New-Object byte[] 448576
            [Array]::Copy($first, 600000, $rest, 0, $rest.Length)
            [Array]::Resize([ref]$first, 600000)
            $visitor = Start-Upload '/hash.ashx' 1048576 -PauseMs 3500 -Headers 'X-Forwarded-For: 198.51.100.77'
            Start-Sleep -Milliseconds 1500
            $slow = @(foreach ($n in 0..74) { [LiveClient]::Send((Get-Head '/hash.ashx' @($octet, 'Content-Length: 1048576', "X-Forwarded-For: 198.51.100.$(81 + $n % 3)")), $first, $rest, 3000, 60000) })
            Add-UploadRow '40h' 'paused 1 MiB upload beside three slow clients' $visitor
            $slow = @($slow | ForEach-Object { $_.Result })
            # Without one of these the limit was not reached and the row proves nothing.
            Set-LastRow (@($slow | Where-Object { $_.Code -eq 408 }).Count -ge 1) "the three: $(Format-Code $slow)"

            # An AppSec that fails, but not by a timeout: a small request passes, whatever its cookies add to the calls.
            Invoke-Recycle 'DefaultAppPool'  # a fresh worker logs its first 1002
            [void](Invoke-Req '/x.aspx')
            $fake.Status = 500
            Test-Req '40i' 'AppSec answers 500: GET with 12 KB of cookies passes' '/x.aspx' -Headers @($prefs) -Want 200 -EventId 1002 -EventText 'request passed'
        } finally {
            $fake.Stop()
            Write-ConfigBytes $cfgClean; Invoke-Recycle
            if (Test-Path $phpDir) {
                Write-Detail "[40e] $(Invoke-Native $AppCmd 'set', 'config', '-section:system.webServer/fastCgi', "/-[fullPath='$php']", '/commit:apphost')"
                Remove-Item -Recurse -Force $phpDir
            }
        }
    }

    # ---- 41: the text of a 403 must not reach the client as the start of the next answer on the connection ----
    if (Test-Block @('41')) {
        $two = (Get-Head $XssQuery -Method HEAD).Replace("Connection: close`r`n", '') + (Get-Head '/x.aspx' -Method GET)
        $r = [LiveClient]::Send($two, $null, $null, 0, 60000).Result
        # Body: all that follows the headers of the first answer.
        $next = ($r.Body -split "`r`n")[0]
        Add-Row '41' 'HEAD that gets 403, then a GET on the same connection' '403, then 200' "$($r.Code), then $next" $(if ($r.Code -eq 403 -and $next -cmatch '^HTTP/1\.1 200 ') { 'PASS' } else { 'FAIL' }) $r.Error
        Write-Detail "[41] $($r.Code) $($r.Error); after its headers: $($r.Body)"
    }

    # ---- 27: CrowdSec restart probe (bounded stop) ----
    if (Test-Block @('27', '27b')) {
        $k = $csKills
        Stop-CrowdSec
        $sw = [Diagnostics.Stopwatch]::StartNew()
        (Get-Service crowdsec).Start()
        while (-not (Test-Port 7422) -and $sw.Elapsed.TotalSeconds -lt 180) { Start-Sleep -Milliseconds 200 }
        $listens = [int]$sw.Elapsed.TotalSeconds
        Start-CrowdSec
        # The hub task restarts CrowdSec and gives AppSec 60 s: more routines make its start longer.
        Add-Row '27b' 'AppSec with 8 routines listens within 60 s' '<=60 s' "$listens s" $(if ($listens -le 60) { 'PASS' } else { 'FAIL' }) ''
        Add-Row '27' 'CrowdSec restart: stops within 60 s' 'no kill' '-' $(if ($csKills -eq $k) { 'PASS' } else { 'FAIL' }) $csNote
    }

    # ---- 24z: connections of the test client that did not open at once ----
    if ([LiveClient]::NotOpened) { Add-Row '24z' 'connections opened again from another port' '-' ([LiveClient]::NotOpened) 'OBSERVE' '' }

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
# Without the padding at the line ends, for SSM's limit.
$table = ($rows | Format-Table -AutoSize -Wrap:$false | Out-String -Width 260) -replace '[ \t]+(?=\r?\n)', ''
$sum = ($rows | Group-Object Result | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
Write-Detail "`n$table`n$sum"
Write-Output $table
Write-Output "$sum$(if ($Only) { "   only: $($Only -join ',')" })   (full detail: $ResultsFile)"
