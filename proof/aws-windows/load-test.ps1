#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Load, hung-AppSec and soak tests on a box that setup.ps1 has prepared.
.DESCRIPTION
  Sends traffic to a static page in an application pool of its own (no managed code), so the worker's memory and
  handles are IIS plus this module. Prints one row per check; any FAIL makes the script exit 1.
  The load generator, IIS and CrowdSec share the machine: compare the numbers with each other, not with production.
  The bouncer config is restored and the test application removed at the end, also after a failure.
.PARAMETER LoadSeconds
  Length of each load run.
.PARAMETER SoakMinutes
  Length of the soak run.
#>
param([ValidateRange(5, 600)][int]$LoadSeconds = 30, [ValidateRange(3, 300)][int]$SoakMinutes = 5)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$LogName = 'CrowdSec IIS Bouncer'
$AppCmd = "$env:windir\system32\inetsrv\appcmd.exe"
$Cfg = Join-Path $env:ProgramData 'CrowdSec\bouncers\crowdsec-iis-bouncer.yaml'
$Pool = 'CsSoak'
$Dir = 'C:\cs-proof\soak'
$Page = 'http://localhost/soak/a.htm'  # a numeric host or an odd charset costs points in the OWASP core rule set
$Xss = "${Page}?q=%3Cscript%3Ealert(1)%3C/script%3E"

Add-Type -ReferencedAssemblies System.Net.Http -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public class LoadResult {
    public long Requests, Good, GoodBlocked, Attacks, AttacksPassed, Errors;
    public double Seconds, P50, P95, P99, Max;  // milliseconds, harmless requests that were served
    public string Codes;
}

public static class LoadGen {
    const string Form = "application/x-www-form-urlencoded";
    const string Hpp = "id=1/*&id=*/union/*&id=*/select/*&id=*/pw";

    static HttpRequestMessage Build(string page, long n, out bool attack) {
        var kind = n % 5;
        attack = kind == 1 || kind == 4;
        if (kind == 0) return new HttpRequestMessage(HttpMethod.Get, page + "?n=" + n);
        if (kind == 1) return new HttpRequestMessage(HttpMethod.Get, page + "?q=%3Cscript%3Ealert(1)%3C/script%3E");
        var m = new HttpRequestMessage(HttpMethod.Post, page);
        if (kind == 2) m.Content = new StringContent("name=anna&city=oslo&note=" + new string('x', 2000), Encoding.UTF8, Form);
        else if (kind == 4) m.Content = new StringContent(Hpp, Encoding.UTF8, Form);
        else {
            m.Content = new ByteArrayContent(Encoding.ASCII.GetBytes(
                "--b1\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\na\r\n--b1\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\nb\r\n--b1--\r\n"));
            m.Content.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=b1");
        }
        return m;
    }

    // A static page answers a GET with 200 and a POST that the module let through with 405.
    public static LoadResult Run(string page, int threads, int seconds, int gapMs) {
        ServicePointManager.DefaultConnectionLimit = 1000;
        ServicePointManager.Expect100Continue = false;
        var r = new LoadResult();
        var served = new List<double>();
        var codes = new SortedDictionary<int, long>();
        long next = 0;
        using (var client = new HttpClient { Timeout = TimeSpan.FromSeconds(30) }) {
            var clock = Stopwatch.StartNew();
            var pool = Enumerable.Range(0, threads).Select(i => new Thread(() => {
                var ms = new List<double>();
                var seen = new Dictionary<int, long>();
                long good = 0, goodBlocked = 0, attacks = 0, passed = 0, errors = 0;
                while (clock.Elapsed.TotalSeconds < seconds) {
                    bool attack;
                    int code = 0;
                    var one = Stopwatch.StartNew();
                    using (var m = Build(page, Interlocked.Increment(ref next), out attack)) {
                        try { using (var a = client.SendAsync(m).Result) code = (int)a.StatusCode; }
                        catch (AggregateException) { }
                    }
                    var took = one.Elapsed.TotalMilliseconds;
                    long c;
                    seen.TryGetValue(code, out c);
                    seen[code] = c + 1;
                    bool blocked = code == 403 || code == 503;
                    if (code == 0) errors++;
                    if (attack) { attacks++; if (code != 0 && !blocked) passed++; }
                    else { good++; if (blocked) goodBlocked++; else if (code == 200 || code == 405) ms.Add(took); }
                    if (gapMs > 0) Thread.Sleep(gapMs);
                }
                lock (r) {
                    r.Good += good; r.GoodBlocked += goodBlocked; r.Attacks += attacks; r.AttacksPassed += passed; r.Errors += errors;
                    served.AddRange(ms);
                    foreach (var k in seen) { long c; codes.TryGetValue(k.Key, out c); codes[k.Key] = c + k.Value; }
                }
            })).ToList();
            pool.ForEach(t => t.Start());
            pool.ForEach(t => t.Join());
            r.Seconds = clock.Elapsed.TotalSeconds;
        }
        r.Requests = r.Good + r.Attacks;
        r.Codes = string.Join(" ", codes.Select(k => k.Key + "x" + k.Value));
        served.Sort();
        Func<double, double> at = q => served.Count == 0 ? -1 : Math.Round(served[(int)Math.Min(served.Count - 1, q * served.Count)], 1);
        r.P50 = at(0.5); r.P95 = at(0.95); r.P99 = at(0.99); r.Max = at(1);
        return r;
    }
}

public static class Freeze {
    [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
    [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr process);
}
'@

$rows = New-Object Collections.ArrayList
function Add-Check($Ok, [string]$What, [string]$Note) {
    $result = if ($null -eq $Ok) { 'INFO' } elseif ($Ok) { 'PASS' } else { 'FAIL' }
    [void]$rows.Add($result)
    "$result  $What$(if ($Note) { ": $Note" })"
}
function Format-Load($R) {
    "$($R.Requests) requests, $([int]($R.Requests / $R.Seconds))/s, p50=$($R.P50) p95=$($R.P95) p99=$($R.P99) max=$($R.Max) ms, " +
    "harmless blocked $($R.GoodBlocked)/$($R.Good), attacks passed $($R.AttacksPassed)/$($R.Attacks), errors $($R.Errors), codes $($R.Codes)"
}
function Get-Code([string]$Url) { [string](& curl.exe -s -o NUL -w '%{http_code}' --max-time 30 $Url) }
function Get-Mark { $e = Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction SilentlyContinue; if ($e) { $e.RecordId } else { 0 } }
function Get-Protection([long]$Mark, [string]$Text) {
    @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = 1008 } -ErrorAction SilentlyContinue |
        Where-Object { $_.RecordId -gt $Mark -and [string]$_.Properties[0].Value -like "*$Text*" } | Sort-Object RecordId)
}
function Get-Worker {
    @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | Where-Object { $_.CommandLine -like "*-ap `"$Pool`"*" } | ForEach-Object { [int]$_.ProcessId })
}
function Get-Median($Values) { $s = @($Values | Sort-Object); $s[[int][Math]::Floor($s.Count / 2)] }
# Waits until AppSec gives verdicts again: a harmless request is served and an attack is blocked.
function Wait-Ready([int]$Seconds = 120) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
        if ((Get-Code $Page) -eq '200' -and (Get-Code $Xss) -eq '403') { return [int]$sw.Elapsed.TotalSeconds }
        Start-Sleep -Milliseconds 500
    }
    throw "no normal answers within $Seconds s"
}
# The original config with one failure action and extra lines, read by a new worker process.
function Set-Config([string]$FailureAction, [string[]]$Extra = @()) {
    $t = [regex]::Replace([Text.Encoding]::UTF8.GetString($original), '(?im)^[ \t]*appsec_failure_action[ \t]*:[^\r\n]*\r?\n?', '').TrimEnd()
    $lines = @($t, "appsec_failure_action: $FailureAction") + $Extra
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes(($lines -join "`r`n") + "`r`n")
    [void](& $AppCmd stop apppool "/apppool.name:$Pool")
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (Get-Worker) { if ($sw.Elapsed.TotalSeconds -gt 60) { throw "the $Pool worker did not stop" }; Start-Sleep -Milliseconds 200 }
    [IO.File]::WriteAllBytes($Cfg, $bytes)
    [void](& $AppCmd start apppool "/apppool.name:$Pool")
}

$original = [IO.File]::ReadAllBytes($Cfg)
$frozen = $null
try {
    New-Item -ItemType Directory -Force $Dir | Out-Null
    Set-Content -Encoding ASCII "$Dir\a.htm" 'ok'
    Import-Module WebAdministration
    if (-not (Test-Path "IIS:\AppPools\$Pool")) { New-WebAppPool -Name $Pool | Out-Null }
    Set-ItemProperty "IIS:\AppPools\$Pool" managedRuntimeVersion ''
    New-WebApplication -Site 'Default Web Site' -Name soak -PhysicalPath $Dir -ApplicationPool $Pool -Force | Out-Null

    # ---- load ----
    # The start check still calls AppSec once with off=true; the requests do not.
    Set-Config ban @('override: path=/soak; off=true')
    if ((Get-Code $Xss) -ne '200') { throw 'the baseline is inspected: the off override did not apply' }
    $off = [LoadGen]::Run($Page, 8, $LoadSeconds, 0)
    Add-Check $null 'load, 8 clients, inspection off' (Format-Load $off)

    Set-Config ban
    [void](Wait-Ready)
    $on = [LoadGen]::Run($Page, 8, $LoadSeconds, 0)
    Add-Check $null 'load, 8 clients, inspection on' (Format-Load $on)
    Add-Check ($on.AttacksPassed -eq 0 -and $on.Attacks -gt 0) '8 clients: no attack passes'
    Add-Check ($on.Errors -eq 0) '8 clients: every request is answered'
    Add-Check ($on.GoodBlocked -le 0.01 * $on.Good) '8 clients: at most 1% of harmless requests blocked' "$($on.GoodBlocked) of $($on.Good)"
    Add-Check $null 'added latency at 8 clients' "p50 +$([Math]::Round($on.P50 - $off.P50, 1)) ms, p95 +$([Math]::Round($on.P95 - $off.P95, 1)) ms"

    # Overload: harmless requests may time out and be blocked, attacks must still never pass.
    $worker = Get-Worker
    $many = [LoadGen]::Run($Page, 64, $LoadSeconds, 0)
    Add-Check $null 'load, 64 clients, inspection on' (Format-Load $many)
    Add-Check ($many.AttacksPassed -eq 0 -and $many.Attacks -gt 0) '64 clients: no attack passes'
    Add-Check ($many.Errors -eq 0) '64 clients: every request is answered'
    Add-Check ("$(Get-Worker)" -eq "$worker" -and $worker) '64 clients: the worker process did not restart'
    Add-Check $true 'normal answers after the overload' "after $(Wait-Ready) s"

    # ---- hung AppSec: CrowdSec accepts connections and never answers ----
    # passthrough on purpose: a hang is a timeout, and timeouts must block even then.
    Set-Config passthrough
    [void](Wait-Ready)
    $mark = Get-Mark
    $cs = Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='crowdsec'").ProcessId
    if ([Freeze]::NtSuspendProcess($cs.Handle) -ne 0) { throw 'could not suspend CrowdSec' }
    $frozen = $cs
    $start = Get-Date
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $answers = @(while ($clock.Elapsed.TotalSeconds -lt 80) {
        $one = [Diagnostics.Stopwatch]::StartNew()
        $code = Get-Code $Page
        [pscustomobject]@{ Code = $code; Ms = $one.ElapsedMilliseconds }
        Start-Sleep -Seconds 1
    })
    $slowest = ($answers | Measure-Object Ms -Maximum).Maximum
    Add-Check (-not ($answers | Where-Object { $_.Code -ne '403' })) 'hung AppSec: every request is blocked' "$($answers.Count) requests, codes $(($answers | Group-Object Code | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' ')"
    Add-Check ($slowest -le 1000) 'hung AppSec: each answer comes at the deadline' "slowest $slowest ms, curl included"
    $lost = Get-Protection $mark 'protection lost'
    $after = if ($lost) { [int]($lost[0].TimeCreated - $start).TotalSeconds } else { -1 }
    Add-Check ($lost.Count -eq 1 -and $after -ge 55 -and $after -le 70) 'hung AppSec: one event 1008 (protection lost) after about 60 s' "$($lost.Count) event(s), first after $after s"
    [void][Freeze]::NtResumeProcess($cs.Handle)
    $frozen = $null
    Add-Check $true 'normal answers after the hang' "after $(Wait-Ready) s"
    Start-Sleep -Milliseconds 500
    Add-Check ((Get-Protection $mark 'protection restored').Count -eq 1) 'after the hang: one event 1008 (protection restored)'

    # ---- soak ----
    Set-Config ban
    [void](Wait-Ready)
    $worker = Get-Worker
    if ($worker.Count -ne 1) { throw "expected one $Pool worker, found $($worker.Count)" }
    $samples = New-Object Collections.ArrayList
    $total = @{ Requests = 0; Attacks = 0; AttacksPassed = 0; Good = 0; GoodBlocked = 0; Errors = 0 }
    $slices = $SoakMinutes * 4
    foreach ($i in 1..$slices) {
        $s = [LoadGen]::Run($Page, 4, 15, 20)
        foreach ($k in @($total.Keys)) { $total[$k] += $s.$k }
        $p = Get-Process -Id $worker[0] -ErrorAction SilentlyContinue
        if (-not $p) { break }
        [void]$samples.Add([pscustomobject]@{ Mb = [Math]::Round($p.PrivateMemorySize64 / 1MB, 1); Handles = $p.HandleCount })
    }
    Add-Check ($samples.Count -eq $slices -and "$(Get-Worker)" -eq "$worker") "soak, $SoakMinutes min: the worker process did not restart"
    Add-Check ($total.AttacksPassed -eq 0 -and $total.Attacks -gt 0) 'soak: no attack passes' "$($total.AttacksPassed) of $($total.Attacks)"
    Add-Check ($total.Errors -eq 0 -and $total.GoodBlocked -le 0.01 * $total.Good) 'soak: harmless requests are served' "$($total.GoodBlocked) of $($total.Good) blocked, $($total.Errors) errors"
    # The first third is warm-up; then the last quarter is compared with the first one.
    $steady = @($samples | Select-Object -Skip ([int][Math]::Floor($samples.Count / 3)))
    $q = [int][Math]::Max(1, [Math]::Floor($steady.Count / 4))
    $mb = (Get-Median ($steady | Select-Object -Last $q).Mb) - (Get-Median ($steady | Select-Object -First $q).Mb)
    $handles = (Get-Median ($steady | Select-Object -Last $q).Handles) - (Get-Median ($steady | Select-Object -First $q).Handles)
    $line = "samples (MB/handles): $(($samples | ForEach-Object { "$($_.Mb)/$($_.Handles)" }) -join ' ')"
    # shortcut: a leak under these limits passes; a longer -SoakMinutes finds smaller ones.
    Add-Check ($mb -le 10) 'soak: private memory does not grow by more than 10 MB' "$([Math]::Round($mb, 1)) MB over $($total.Requests) requests"
    Add-Check ($handles -le 50) 'soak: handles do not grow by more than 50' "$handles"
    $line
} catch {
    Add-Check $false 'the script stopped' "$_ $($_.ScriptStackTrace)"
} finally {
    if ($frozen) { [void][Freeze]::NtResumeProcess($frozen.Handle) }
    # Remove the test pool first: its worker holds the config only at start, the others need the original.
    & $AppCmd delete app 'Default Web Site/soak' | Out-Null
    & $AppCmd delete apppool $Pool | Out-Null
    [IO.File]::WriteAllBytes($Cfg, $original)
}
$fail = @($rows | Where-Object { $_ -eq 'FAIL' }).Count
"load-test: PASS=$(@($rows | Where-Object { $_ -eq 'PASS' }).Count) FAIL=$fail"
exit [int]($fail -gt 0)
