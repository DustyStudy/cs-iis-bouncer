# CrowdSec IIS Bouncer

![cs-iis-bouncer: Free WAF for IIS](docs/social-preview.png)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cs-iis-bouncer/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cs-iis-bouncer)
[![CI](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/DustyStudy/cs-iis-bouncer)](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest)
[![License: MIT](https://img.shields.io/github/license/DustyStudy/cs-iis-bouncer)](LICENSE)

A free, open-source [CrowdSec AppSec](https://docs.crowdsec.net/docs/appsec/intro) remediation
component for IIS. It gives IIS and classic ASP.NET (.NET Framework) servers that have no WAF in
front of them CrowdSec's virtual-patching rules.

**Status: v0.5.2.** Security-reviewed. Every PR that changes the module, scripts or test kit runs the live
IIS + CrowdSec test on Windows Server 2022 and 2025. [Test results](docs/testing.md#live-test-results) say what was
not measured. Read the [Limits](#limits) before you rely on it.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Monitoring](#monitoring)
- [Limits](#limits)
- [Development](#development)
- [Security](#security)
- [License](#license)

## Features

- **Native IIS module** in C++: no .NET dependency, no VC++ redistributable (static CRT).
- **Runs first:** hooks `RQ_BEGIN_REQUEST` at priority `FIRST`, before URL Rewrite site rules,
  authentication and ASP.NET, and looks again when a rewrite changed the URL.
- **Inspects** the client IP, raw URI, host, verb, headers and the first `max_body_bytes` of the
  request body (64 KB by default). A longer body is blocked in new installs with `-Enforce`, otherwise logged.
- **Closes parser gaps between AppSec and ASP.NET:** `%u` encoding, repeated parameter names,
  `Content-Type` spellings, charsets, compressed bodies and non-canonical multipart are normalized or
  blocked. This covers the differences we know of; [some remain](docs/limits.md#request-inspection).
- **Policy per site and path:** log-only, body limits or a single check can be changed for one
  application without opening the rest of the server.
- **Works behind a proxy:** the real client IP comes from `X-Forwarded-For`, only from proxies you list.
- **Safe rollout:** starts in log-only mode; switch to blocking once the logs are clean.
- **Fails closed** when AppSec times out or is down; a circuit breaker protects IIS while the engine is down.
- **Shares AppSec between clients,** so that slow requests of one address do not delay everyone
  ([limits](docs/limits.md#concurrency-and-memory)).
- **Supply-chain hardened:** CFG/CET/ASLR builds, fuzzing, CodeQL, OpenSSF Scorecard and signed
  build provenance on every release.

## How it works

A 108-second film (narrated):

https://github.com/user-attachments/assets/ac856799-4450-4de0-a7d5-ca6a5f1c93d6

<details>
<summary>Transcript</summary>

Your IIS server is doing its job. Requests come in. Pages go out. Then an exploit for your app goes public. And the patch isn't installed yet. Nothing stands in front of the server. So it goes straight through. Unless something is in the way.

This is the CrowdSec IIS Bouncer: a free, native module that runs inside IIS, and looks at each request before your app does.

It takes the client IP, the URI, the headers, and the start of the body. Then it asks the CrowdSec AppSec engine, on the same server.

A normal request gets a 200, and continues. The exploit matches a virtual-patching rule. The attacker gets a 403.

So attackers wear a disguise. Odd encodings. Repeated parameters. Strange character sets. Compressed bodies. The module undoes the tricks it knows, or blocks them outright. So the rule still matches.

You start in log-only mode. It records what it would block, and lets it pass. When the logs are clean, you turn on blocking.

From then on, it fails closed by default. If AppSec times out, or goes down, requests are refused. And a circuit breaker protects IIS until the engine is back.

Set policies per site. See real client IP addresses behind a proxy. Verify signed build provenance. And every release is live-tested on Windows Server 2022 and 2025.

It won't stop every attack, and it doesn't replace the patch. It buys you time to install it. The CrowdSec IIS Bouncer. Free, and open source.

The requests, events and test counts on screen are from v0.5.2; see [Testing](docs/testing.md).

</details>

For each request the module calls the local CrowdSec AppSec engine and acts on its answer:

| AppSec answer | `log_only: true` (default) | `log_only: false` |
|---|---|---|
| 200 | Request continues | Request continues |
| 403 (or 431) | Logged (event 1001), request continues | Client gets 403 (event 1000) |
| Error status, unreachable, or circuit breaker open | Logged, request continues | `appsec_failure_action`: `ban` (default, 403) or `passthrough` |
| Timeout, or any failure of a request that sends AppSec over 16 KiB | Logged, request continues | Client gets 403 |

The full request flow, URI and body normalization, and every detection reason are in
[docs/how-it-works.md](docs/how-it-works.md).

## Requirements

- IIS 8.5 or later on x64 Windows (Windows Server 2012 R2 or newer). ARM64 and 32-bit Windows are not
  supported; 32-bit app pools are.
- [CrowdSec for Windows](https://docs.crowdsec.net/u/getting_started/installation/windows) 1.8.3 or
  later, with the AppSec component.
- An elevated 64-bit PowerShell.
- Windows 10/11 are for testing only ([why](docs/limits.md#concurrency-and-memory)).

## Installation

### 1. Set up CrowdSec AppSec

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

### 2. Get the module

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
[Unsigned DLLs and scripts](docs/limits.md#unsigned-dlls-and-scripts) before you install.

### 3. Install

In an **elevated** PowerShell, from the unzip folder, or for v0.4.0 and older from a checkout of the same
tag (after a local build, set `$out = '.\out'` first):

```powershell
.\scripts\install.ps1 -SourceDir $out
```

The script:

- locks `C:\ProgramData\CrowdSec`: SYSTEM and Administrators can change it, Users only read it. CrowdSec's own installer
  lets every local user add files there. Restart the server after the first install: until then a program that opened
  something there before can still change it;
- adds a [port guard](docs/how-it-works.md#port-guard) for an AppSec on this server over plain `http`: only the CrowdSec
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
| `-Enforce` | Start in blocking mode (`log_only: false`). A new config also gets `body_limit_action: block`: bodies over 64 KB get 403 until an [override](#overrides) allows them for their path. |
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
([why](docs/limits.md#deployment-and-trust)), and when a process other than the running CrowdSec service listens on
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

### 4. Switch to blocking

Watch events 1001 and 1006 for a few days. When nothing legitimate shows up:

1. Set `log_only: false` and `body_limit_action: block`, and add an [override](#overrides) for each path that takes larger
   uploads. One that raises `max_body_bytes` also needs a higher `appsec_timeout_ms` (global, several seconds per MB), or
   the larger bodies time out and get 403; `body_limit_action=log` does not.
2. Run `install.ps1` again and recycle the app pools.

### Uninstall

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

## Configuration

`C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, plain `key: value` lines. Changes apply
when the app pools recycle; then run `install.ps1` again, which renews
[the copy](docs/how-it-works.md#config-file-and-its-copy) the module uses when it cannot read the file. The file holds the API key and is readable by every app pool (IIS_IUSRS);
see [Deployment and trust](docs/limits.md#deployment-and-trust) for its permissions.

| Key | Default | Meaning |
|---|---|---|
| `appsec_url` | `http://127.0.0.1:7422/` | AppSec endpoint. Use the IP address of AppSec's `listen_addr`, not a host name: a name is resolved per connection and its addresses tried in turn (`localhost` tries `::1` first; a refused connect takes about 2 s, past the timeout, so AppSec is never reached). The module logs event 1003 at start for a name. |
| `api_key` | (required) | Bouncer key from `cscli bouncers add`. Without it the module is **disabled and every request passes uninspected**. |
| `appsec_timeout_ms` | `200` | The deadline (10-60000) of an AppSec call: waiting for a place, connect, sending, and the answer. An ordinary request takes one call. Some take more, and a few of these [get a new deadline](docs/how-it-works.md#calls-and-deadlines). A request that times out is blocked, so [size it for `max_body_bytes`](docs/limits.md#timeouts-and-body-size). |
| `appsec_failure_action` | `ban` | What happens when AppSec fails and `log_only` is off: `ban` blocks, `passthrough` lets small requests through uninspected. Timeouts and failures of requests over 16 KiB block either way. Up to v0.4.0 the default was `passthrough`; a config that names a value keeps it. |
| `log_only` | `true` | `true` logs verdicts only; `false` blocks. |
| `max_body_bytes` | `65536` | How much of each request body is inspected (0-16777216; 0 = none). Above 10 MiB, raise AppSec's `max_body_size` to at least this. Larger values also [cost memory](docs/limits.md#concurrency-and-memory), which matters most for 32-bit app pools. |
| `body_limit_action` | `log` | A body longer than `max_body_bytes` whose inspected part is clean: `pass`, `log` (event 1006) or `block`. Padding hides a payload past the limit, so set `block` when you set `log_only: false`, and allow larger uploads for their path with an override (a larger `max_body_bytes` needs a higher `appsec_timeout_ms` too). A new config written with `install.ps1 -Enforce` has `block`; an existing config is not changed. |
| `log_query` | `names` | Query strings in events: `full`, `names` (values shown as `...`) or `none`. |
| `trusted_proxies` | (none) | Comma-separated addresses or CIDR ranges of your load balancers. Only requests from these get their client IP from `client_ip_header`. |
| `client_ip_header` | `X-Forwarded-For` | The header those proxies append the client address to. |
| `appsec_routines` | `0` (off) | The `routines` of your AppSec (0-1024; 1 if it has none), divided by the number of protected worker processes. One client then gets only [a part of them](docs/how-it-works.md#sharing-appsec). install.ps1 fills it in when it can read it. Change it together with `routines`: too high and requests of one client queue up in AppSec again, too low and requests wait for nothing. |
| `max_concurrent_bodies` | `32` | Requests that send AppSec more than 16 KiB of body and may be inspected at once, per worker process (1-1000). Past it they get 503. |
| `max_concurrent_bodies_per_client` | `8` | The most for one client address; an IPv6 /48 gets at most twice that once half of all places are taken, and a client's share shrinks while others hold many places. Behind a proxy, set `trusted_proxies`, or all clients share this. |
| `override` | (none) | Repeatable. Other settings for one site or path, see below. |

### Overrides

```yaml
override: site=Default Web Site; path=/legacy/upload; allow=multipart
override: site=Telemetry; log_only=true
override: path=/api/import; max_body_bytes=1048576; body_limit_action=block
override: path=/files/upload; body_limit_action=log
```

Each needs a `site` (the IIS site name) or a `path` (it and everything under it), and at least one of
`log_only`, `appsec_failure_action`, `max_body_bytes`, `body_limit_action`, `off=true` (not inspected
at all) or `allow`. `allow` turns off local checks and still asks AppSec: `charset`, `multipart`,
`encoding`, `body_type`, `structured`, `form_copy`, `header`. Later lines win.
What each one gives up: [docs/how-it-works.md](docs/how-it-works.md#overrides).

`appsec_timeout_ms` cannot be overridden. The third line above needs it at several seconds for the whole server: at
200 ms, form, JSON and text bodies of a few hundred KB time out and are blocked
([sizing](docs/limits.md#timeouts-and-body-size)).

A line the module cannot read is logged (event 1003) and ignored, so check a hand-edited file first:

```powershell
.\scripts\install.ps1 -ValidateConfig
```

## Monitoring

Verdicts go to their own Windows event log, **CrowdSec IIS Bouncer** (Applications and Services
Logs), so an attack flood cannot wrap the shared Application log.

```powershell
Get-WinEvent -LogName 'CrowdSec IIS Bouncer'
```

| Event ID | Meaning |
|---|---|
| 1000 | Request blocked. |
| 1001 | Detected in `log_only` mode, not blocked. |
| 1002 | A failure: AppSec or the module failed, no place in AppSec or no inspection slot was free, or a body read ended early (at most once a minute per kind). |
| 1003 | Config problem: an invalid line, the file cannot be used (the copy is, if there is one), or the module is disabled. Also warns at start about a host name or plain http to another machine in `appsec_url`, and when `appsec_routines` is off. **Alert on it.** |
| 1004 | Module started, with its version, the active settings, whether they came from the file or the copy, and whether AppSec answered. |
| 1005 | From the daily hub task, not the module: rules updated, or a step failed, others can change CrowdSec's files, a link there leads elsewhere, or another process has AppSec's port. A warning when it had to lock CrowdSec's folder again. **Alert on errors and warnings.** |
| 1006 | A body longer than `max_body_bytes` was allowed after only its start was inspected (`body_limit_action: log`). Rate-limited, see [docs/how-it-works.md](docs/how-it-works.md#event-log). |
| 1007 | Totals of a worker process (requests, blocked, detected, passed uninspected or partly inspected), every 15 minutes under traffic and when it stops. |
| 1008 | Protection lost (AppSec does not answer, gives no verdicts, or refuses the API key) or restored. **Alert on it.** |

A blocked client sees a request ID; the event has the same `request_id`. Full event details and rate
limits: [docs/how-it-works.md](docs/how-it-works.md#event-log).

## Limits

The most important ones; [docs/limits.md](docs/limits.md) has all of them.

- **Mitigation only. Patch anyway.** This buys time; it does not fix the vulnerable code.
- **No protection against http.sys bugs** (for example IIS2Bleed, CVE-2026-145705): http.sys parses
  the request in the kernel before any IIS module runs.
- **Coverage is whatever the CrowdSec hub has rules for.** Today there are no hub rules for
  CVE-2026-105519, recent SharePoint bugs, Sitecore CVE-2025-53690 or ViewState abuse.
- **Not seen:** routing inside the application, and messages on a WebSocket after the request that opens it.
  [Details](docs/limits.md#request-inspection).
- **Only the first `max_body_bytes` of a body are inspected.** Event 1006 shows when that happened;
  `body_limit_action: block` (new installs with `-Enforce`) refuses such requests.
- **Large bodies can make AppSec time out, and timeouts block.** Size `appsec_timeout_ms` for
  `max_body_bytes`. [Details](docs/limits.md#timeouts-and-body-size).
- **Many addresses together can still make AppSec too slow for everyone.** `appsec_routines` limits what one client can
  take, in each worker process, and does little with fewer than 4 routines.
  [Details](docs/limits.md#concurrency-and-memory).
- **The port guard does not stop administrators,** starts shortly after Windows does, and is not there with
  `-AllowOtherAppsecProcess` or a CrowdSec service that does not run as SYSTEM.
  [Details](docs/limits.md#deployment-and-trust).
- **Some legitimate requests are blocked:** compressed request bodies (`Content-Encoding: gzip`),
  unusual charsets and non-canonical multipart uploads. Run in `log_only` mode first.
  [Known cases](docs/limits.md#known-legitimate-senders-that-are-blocked).
- **`log_only` does not stop CrowdSec from banning.** AppSec still reports the hits, and CrowdSec
  scenarios can turn them into IP bans that other bouncers on the same CrowdSec enforce.
- **Behind a load balancer or CDN, set `trusted_proxies`.** Without it every request carries the
  proxy's IP.
- **Not for isolating co-hosted sites:** every app pool can read the API key.
- Only `ban` is enforced (`captcha` and `challenge` get 403). No LAPI decision stream, no metrics
  push, no MSI.

## Development

```powershell
.\build.cmd
```

Builds the x64 and x86 DLLs into `out\` and runs the unit tests; `.\build.cmd x64` or `.\build.cmd x86` does only that
one. Script checks, binary hardening checks, fuzzing, CI and live test results are in [docs/testing.md](docs/testing.md).

`bash scripts/check.sh` runs the fast portable checks (actionlint and shellcheck); it needs both on
`PATH`. In Claude Code cloud sessions a Stop hook (`.claude/settings.json`) runs it before Claude ends
a turn. The build and every Windows check stay in CI. [REVIEW.md](REVIEW.md) says what code review
treats as Important here.

### What's new in v0.5.2

Low-severity security fixes; upgrade from v0.5.1 by running the new `install.ps1`. If you block already, set
`log_only: true` first.

- AppSec gets more requests the way the application reads them: a JSON body cut at `max_body_bytes` inside a string,
  a cookie value ending in `&` (System.Web), a query split at `;` (OWIN), and MVC index names written with `%u`.
- A lock on the config file can no longer block the start of worker processes: the open ends after 10 s and the
  registry copy applies.
- The daily hub task no longer skips a CrowdSec restart for good when a run ends between the upgrade and the restart.
  The first night after an install or upgrade restarts CrowdSec once.
- The README release check now refuses when `gh` is not installed.

**Now blocked in enforce mode**, where System.Web runs: a query with over 1000 `name=value` pairs, counted at both `&`
and `;`.

### What's new in v0.5.1

Security fixes; upgrade from v0.5.0 by running the new `install.ps1`. If you block already, set `log_only: true` first.

- **High:** classic ASP reads a form when `Content-Type` merely names the form type, and AppSec read no fields. Such a
  request is now blocked.
- AppSec gets more requests the way the application reads them: classic ASP encodings and NUL bytes, XML entities,
  UTF-32 JSON.
- The module no longer answers a logon request from AppSec's port with the app pool's Windows identity.
- XML entity expansion is refused while it grows. A crafted XML body can still take up to about 100 times its size
  [for a moment](docs/limits.md#concurrency-and-memory).
- Install scripts load PowerShell modules from system folders only and warn about an unsafe CrowdSec log folder.

**Now blocked in enforce mode:** an unquoted multipart field name with an apostrophe, a classic ASP request whose
`Content-Type` names the form type without being a form, XML whose entities hold open very many elements.

### What's new in v0.5.0

**Upgrade from v0.4.0:**

1. If you block already, set `log_only: true` first. AppSec now also gets rewritten URLs, more spellings of names, and
   JSON or XML under other types, so its rules can match more.
2. Run the new `install.ps1`. It stops when others can change CrowdSec's files, when a line in the config is invalid, or
   when something other than the CrowdSec service has AppSec's port, and says what to do. Restart the server when it says
   that it locked CrowdSec's folder.
3. A kept config keeps its values, and v0.4.0 wrote `appsec_failure_action: passthrough`. Set it to `ban`, and
   `body_limit_action` to `block`. Give AppSec more `routines` and set `appsec_routines` to match.
4. Watch the events, then [switch to blocking](#4-switch-to-blocking).

**New defaults:** a new config has `appsec_failure_action: ban`, so requests are blocked while AppSec is down. With
`-Enforce` it also has `body_limit_action: block`: bodies over 64 KB get 403 until an override allows them.

**Added**

- Settings: `appsec_routines`, `body_limit_action`, `override`, `trusted_proxies`, `client_ip_header`, `log_query`,
  `max_concurrent_bodies`, `max_concurrent_bodies_per_client`.
- install.ps1: `-KeepCrowdsecAcl`, `-AllowOtherAppsecProcess`, `-AllowInsecureAppsecUrl`, `-NoHubTask`, `-ValidateConfig`,
  exit code 3, and a way back to the previous version.
- Events 1006 to 1008 and request IDs. Query values are masked, client values quoted.
- The release zip holds the scripts and an SBOM, and is attested.

**Changed**

- A URL changed by URL Rewrite, ARR or `RewritePath` is inspected too. That costs one or two more AppSec calls per
  rewritten request.
- Request bodies are read without holding an IIS thread or an inspection slot.
- One client can no longer take all of AppSec, within [these limits](docs/limits.md#concurrency-and-memory).
- When a request can be read in several ways (repeated and other names, cookies, multipart, JSON or XML under another
  type), AppSec is asked about each. What AppSec cannot parse is refused.
- A config file that cannot be read is replaced by a copy in the registry, so run install.ps1 after every edit.
- `C:\ProgramData\CrowdSec` is locked, and AppSec's port is kept for the CrowdSec service.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE). Prior art: the IIS module of
[ModSecurity v2](https://github.com/owasp-modsecurity/ModSecurity/tree/v2/master/iis).
