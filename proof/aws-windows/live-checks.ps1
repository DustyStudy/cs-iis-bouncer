#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Functions for the steps of .github/workflows/live-test.yml, which load this file with a dot. For throwaway machines
  only: Invoke-AsUser creates a local user, runs the code as that user and removes the user.
#>

# Runs PowerShell code as a new standard user (member of Users, nothing more) and returns its output lines.
function Invoke-AsUser([scriptblock]$Code) {
    $name = 'cs-live-user'
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = New-Object Security.SecureString
    foreach ($c in ([Convert]::ToBase64String($bytes) + 'aA1!').ToCharArray()) { $password.AppendChar($c) }
    New-LocalUser -Name $name -Password $password | Out-Null
    try {
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
        $si = New-Object Diagnostics.ProcessStartInfo "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe",
            '-NoProfile -Command "Invoke-Expression ([Console]::In.ReadToEnd())"'  # Windows takes 1024 characters at most with a user name
        $si.UseShellExecute = $false
        $si.WorkingDirectory = $env:windir  # the workspace may be closed to this user
        $si.RedirectStandardInput = $si.RedirectStandardOutput = $true
        $si.UserName = $name
        $si.Domain = $env:COMPUTERNAME
        $si.Password = $password
        $si.LoadUserProfile = $true
        $p = [Diagnostics.Process]::Start($si)
        $p.StandardInput.Write("$Code")
        $p.StandardInput.Close()
        $text = $p.StandardOutput.ReadToEndAsync()
        if (-not $p.WaitForExit(120000)) { $p.Kill(); throw 'the code did not end within 2 minutes' }
        $text.Result -split '\r?\n' | Where-Object { $_ }
    } finally { Remove-LocalUser $name }
}

# Who may listen on the AppSec port, and on the next one as a control: "127.0.0.1/7422 ok", or the socket error (10013: not allowed).
$TryListen = {
    foreach ($address in '127.0.0.1', '0.0.0.0', '::1') {
        foreach ($port in 7422, 7423) {
            $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]$address), $port
            try { $l.Start(); "$address/$port ok" } catch { "$address/$port $($_.Exception.InnerException.ErrorCode)" } finally { $l.Stop() }
        }
    }
}

# The CrowdSec service can hang while it stops (see run-tests.ps1, row 27); then it is killed.
function Stop-CrowdSec {
    $svc = Get-Service crowdsec
    if ($svc.Status -notin 'Stopped', 'StopPending') { $svc.Stop() }
    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) } catch {
        $id = (Get-CimInstance Win32_Service -Filter "Name='crowdsec'").ProcessId
        if ($id) { Stop-Process -Id $id -Force }
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-NetTCPConnection -LocalPort 7422 -State Listen -ErrorAction SilentlyContinue) -and $sw.Elapsed.TotalSeconds -lt 10) { Start-Sleep -Milliseconds 200 }
}
