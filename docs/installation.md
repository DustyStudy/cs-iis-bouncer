# Installation

The full install reference: requirements, every installer option, upgrades, rollback and uninstall. For the short path see the
[Quick start](../README.md#quick-start).

- [Requirements](#requirements)
- [1. Set up CrowdSec AppSec](#1-set-up-crowdsec-appsec)
- [2. Get the module](#2-get-the-module)
- [3. Install](#3-install)
- [4. Switch to blocking](#4-switch-to-blocking)
- [Uninstall](#uninstall)

## Requirements

- IIS 8.5 or later on x64 Windows (Windows Server 2012 R2 or newer). ARM64 and 32-bit Windows are not
  supported; 32-bit app pools are.
- [CrowdSec for Windows](https://docs.crowdsec.net/u/getting_started/installation/windows) 1.8.3 or
  later, with the AppSec component.
- An elevated 64-bit PowerShell.
- Windows 10/11 are for testing only ([why](limits.md#concurrency-and-memory)).

## 1. Set up CrowdSec AppSec

Install CrowdSec ([Windows MSI](https://docs.crowdsec.net/u/getting_started/installation/windows)),
then the virtual-patching rules:

```powershell
& "$env:ProgramFiles\CrowdSec\cscli.exe" collections install crowdsecurity/appsec-virtual-patching
```

Append an AppSec listener to `C:\ProgramData\CrowdSec\config\acquis.yaml`:

```yaml
---
source: appsec
listen_addr: 127.0.0.1:7422
appsec_config: crowdsecurity/virtual-patching
routines: 4
labels:
  type: appsec
```

`routines` is how many requests AppSec inspects at once. Without it that is 1, and one slow request delays all others. As a
start, use one per CPU, at least 4 and at most 32 (measured with 4 CPUs only; more cost memory).

Then restart CrowdSec:

```powershell
Restart-Service crowdsec
```

## 2. Get the module

Either build it yourself (`build.cmd`, needs Visual Studio Build Tools with C++), or download the
[latest release](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest) zip and verify it before you
unzip it. Releases after v0.4.0 hold the DLLs (`out\`), the install scripts, the license and an SBOM; v0.4.0
and older hold only `out\`.

> [!IMPORTANT]
> Do not take DLLs from an Actions run artifact: pull request runs, forks included, upload artifacts
> with the same name. Step 3 runs a script from the release zip as administrator: verify the zip against
> the release tag first, and stop if the check fails.

Replace `<tag>` with the release tag, and let `$dir` name a folder that does not exist yet. Keep both in a folder that
other users cannot change, such as your profile: the check covers the zip, not the unzipped files, and every local user may
be able to change a new folder directly under `C:\`. The check needs the [GitHub CLI](https://cli.github.com).

```powershell
$zip = "$env:USERPROFILE\Downloads\crowdsec-iis-bouncer-<tag>.zip"
$dir = "$env:USERPROFILE\crowdsec-iis-bouncer-<tag>"
$global:LASTEXITCODE = 1  # stays 1 when gh is not installed
gh attestation verify $zip --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
if ($LASTEXITCODE) { throw "attestation check failed: $zip" } else { Expand-Archive -LiteralPath $zip -DestinationPath $dir; $out = "$dir\out" }
```

The zips of v0.4.0 and older are not attested, only their DLLs. Unzip those first, then verify the two DLLs
that step 3 installs:

```powershell
$out = "$env:USERPROFILE\crowdsec-iis-bouncer-<tag>\out"
$global:LASTEXITCODE = 1  # stays 1 when gh is not installed
if (@(Get-ChildItem -LiteralPath $out -Recurse -Force -Filter *.dll -ErrorAction Stop).Count -ne 2) { throw "expected only the x64 and x86 DLLs in $out" }
foreach ($dll in "$out\x64\crowdsec-iis-bouncer.dll", "$out\x86\crowdsec-iis-bouncer.dll") {
    gh attestation verify $dll --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
    if ($LASTEXITCODE) { throw "attestation check failed: $dll" }
}
```

The DLLs and scripts are not code-signed (no Authenticode signature). The attestation check above is what proves that
they come from this repository's CI. If your server allows only signed code (App Control, AppLocker), read
[Unsigned DLLs and scripts](limits.md#unsigned-dlls-and-scripts) before you install.

## 3. Install

In an **elevated** PowerShell, from the unzip folder, or for v0.4.0 and older from a checkout of the same
tag (after a local build, set `$out = '.\out'` first):

```powershell
.\scripts\install.ps1 -SourceDir $out
```

The script:

- locks `C:\ProgramData\CrowdSec`: SYSTEM and Administrators can change it, Users only read it. CrowdSec's own installer
  lets every local user add files there. Restart the server after the first install: until then a program that opened
  something there before can still change it;
- adds a [port guard](how-it-works.md#port-guard) for an AppSec on this server over plain `http`: only the CrowdSec
  service can then use AppSec's port;
- creates a CrowdSec bouncer key (`cscli bouncers add crowdsec-iis-bouncer`);
- writes the config in log-only mode, and a copy of it to `HKLM\SOFTWARE\CrowdSec IIS Bouncer` for when the file cannot be
  read;
- copies the DLLs to `System32\inetsrv` (x64) and `SysWOW64\inetsrv` (x86);
- registers the module for all sites;
- adds a daily `CrowdSec hub upgrade` scheduled task (`cscli hub update`, `cscli hub upgrade`,
  restart CrowdSec only if something changed), because CrowdSec on Windows does not update its rules
  by itself. It logs event 1005 when a step fails.

> [!WARNING]
> An upgrade stops IIS for the whole server while the DLLs are replaced. Plan a short outage.

| Option | Effect |
|---|---|
| `-ApiKeyFile <file>` | Use an existing bouncer key. |
| `-AppsecUrl <url>` | AppSec endpoint other than `http://127.0.0.1:7422/`. |
| `-Enforce` | Start in blocking mode (`log_only: false`). A new config also gets `body_limit_action: block`: bodies over 64 KB get 403 until an [override](configuration.md#overrides) allows them for their path. |
| `-NoHubTask` | Do not create the daily hub task, and remove an existing one. For fleets that test hub rules before rolling them out. |
| `-AllowInsecureAppsecUrl` | Accept plain `http://` to AppSec on another machine (key, cookies and bodies cross the network in clear text). |
| `-KeepCrowdsecAcl` | Do not lock `C:\ProgramData\CrowdSec`, now or in the daily task. Any local user can then stop the rule updates. |
| `-AllowOtherAppsecProcess` | Accept that something other than the CrowdSec service listens on a plain `http://` AppSec URL of this server (Docker, WSL, a service wrapper). It gets the API key and every request, and no port guard is added. `https` does not need this. Pass it on every upgrade. |
| `-ValidateConfig` | Only check the existing config; exits 0 or 1 and changes nothing. |

An existing config is kept: `-Enforce` only sets `log_only: false` in it, and warns when it does not say
`body_limit_action: block`. A config without `appsec_routines` gets it, read from CrowdSec's `acquis.yaml`. If
`-ApiKeyFile` or an explicit `-AppsecUrl` differ from its values, or a line in it is invalid, the install stops. It also
stops when accounts other than administrators own or can change files in CrowdSec's `config`, `hub`, `data` or `plugins`
folder, or a link there leads out of these folders, and names each one with the command that fixes it
([why](limits.md#deployment-and-trust)), and when a process other than the running CrowdSec service listens on
AppSec's port. When the CrowdSec service runs under an account of its own, it stops before it locks the folder and prints
the commands that lock it and leave that account its data.

Run `install.ps1` again after:

- every edit of the config, a new API key included: it renews the copy in the registry;
- a change of AppSec's port or `routines`, of the place of `crowdsec.exe` or of the account of the service: otherwise
  the port guard keeps AppSec from starting, or does not cover the new port.

It warns when `appsec_routines` is off or low, and names the sites with WebSocket enabled, because messages on a
WebSocket are not inspected.

| Exit code | Meaning |
|---|---|
| 0 | Installed, and AppSec answered a test request. |
| 1 | Not installed (rolled back), or installed but AppSec refused the API key or IIS did not start. |
| 3 | Installed, but requests are not being inspected: AppSec did not answer as expected, or another process took its port. |

**Go back to the previous version:** an upgrade keeps the DLLs it replaced.

```powershell
.\scripts\install.ps1 -SourceDir "$env:ProgramFiles\CrowdSec IIS Bouncer\previous"
```

Add `-NoHubTask` if you installed with it. v0.4.0 ignores the settings it does not know, overrides
included.

**AppSec on another server, or in Docker or WSL on this one:** pass `-AppsecUrl`, `-ApiKeyFile` and `-NoHubTask`;
CrowdSec for Windows is then not needed on the IIS server. Later upgrades need only `-NoHubTask`. For Docker or WSL over
plain `http` also pass `-AllowOtherAppsecProcess`, every time. IIS Shared Configuration is not supported (the install stops).

## 4. Switch to blocking

Watch events 1001 and 1006 for a few days. When nothing legitimate shows up:

1. Set `log_only: false` and `body_limit_action: block`, and add an [override](configuration.md#overrides) for each path that takes larger
   uploads. One that raises `max_body_bytes` also needs a higher `appsec_timeout_ms` (global, several seconds per MB), or
   the larger bodies time out and get 403; `body_limit_action=log` does not.
2. Run `install.ps1` again and recycle the app pools.

## Uninstall

```powershell
.\scripts\uninstall.ps1
```

This removes the copy of the config in the registry and the port guard too. `C:\ProgramData\CrowdSec` stays locked; to
undo that, run `icacls C:\ProgramData\CrowdSec /reset`.

Add `-RemoveConfig` to also delete the config and the CrowdSec bouncer entry. Without it the config
is kept, readable by SYSTEM and Administrators only, and its API key still works until
`cscli bouncers delete crowdsec-iis-bouncer`. If the key was issued under another name or by another CrowdSec,
the script says so: delete that bouncer there. A kept config that other users can change is reported and left as
it is (exit 1).

`-RemoveConfig` locks CrowdSec's folder first (not with `-KeepCrowdsecAcl`), and does not run cscli while others can
change files in it: it lists them, says that the API key still works, and exits 1. Fix them and run it again.
