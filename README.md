# CrowdSec IIS Bouncer

![cs-iis-bouncer: Free WAF for IIS](docs/social-preview.png)

**Stop known exploits at your IIS server while you get the patch installed.**

When an exploit for your app goes public, an IIS server with no WAF in front of it is exposed until you patch. This free,
open-source module runs inside IIS and checks each request against CrowdSec's virtual-patching rules before your app sees
it. It is for anyone who runs IIS and classic ASP.NET (.NET Framework) sites without a WAF.

[Quick start](#quick-start) · [How it works](#how-it-works) · [Test results](#tested) · [Limits](#good-to-know) · [Docs](#documentation)

[![Release](https://img.shields.io/github/v/release/DustyStudy/cs-iis-bouncer)](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest)
[![CI](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml?query=branch%3Amain)
[![License: MIT](https://img.shields.io/github/license/DustyStudy/cs-iis-bouncer)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cs-iis-bouncer/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cs-iis-bouncer)

See it in 108 seconds (narrated):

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

**Status: v0.5.2.** Low-severity security fixes. [What's new](CHANGELOG.md#v052)

<a name="installation"></a>

## Quick start

It starts in **log-only mode**: it records what it would block and lets every request through. You turn on blocking when
the log is clean.

<a name="requirements"></a>You need:

- x64 Windows Server with IIS 8.5 or later (tested on Windows Server 2022 and 2025)
- [CrowdSec for Windows](https://docs.crowdsec.net/u/getting_started/installation/windows) 1.8.3 or later
- the [GitHub CLI](https://cli.github.com), to verify the download
- an elevated 64-bit PowerShell

### 1. Set up CrowdSec AppSec

Install the virtual-patching rules:

```powershell
& "$env:ProgramFiles\CrowdSec\cscli.exe" collections install crowdsecurity/appsec-virtual-patching
```

Append this listener to `C:\ProgramData\CrowdSec\config\acquis.yaml`, then run `Restart-Service crowdsec`:

```yaml
---
source: appsec
listen_addr: 127.0.0.1:7422
appsec_config: crowdsecurity/virtual-patching
routines: 4
labels:
  type: appsec
```

### 2. Get the module

Download the zip of the [latest release](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest) and replace `<tag>` with
its tag. The zip is unzipped only if the check passes:

```powershell
$zip = "$env:USERPROFILE\Downloads\crowdsec-iis-bouncer-<tag>.zip"
$dir = "$env:USERPROFILE\crowdsec-iis-bouncer-<tag>"
$global:LASTEXITCODE = 1  # stays 1 when gh is not installed
gh attestation verify $zip --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
if ($LASTEXITCODE) { throw "attestation check failed: $zip" } else { Expand-Archive -LiteralPath $zip -DestinationPath $dir; $out = "$dir\out" }
```

> [!IMPORTANT]
> The DLLs and scripts are **not code-signed** (no Authenticode signature). This check is what proves that they come from
> this repository's CI, and step 3 runs a script from the zip as administrator, so stop if it fails. If your server allows
> only signed code, read [Unsigned DLLs and scripts](docs/limits.md#unsigned-dlls-and-scripts) first.

### 3. Install

In the same PowerShell window:

```powershell
Set-Location $dir
.\scripts\install.ps1 -SourceDir $out
```

This changes the whole server. It registers the module for **all sites**, locks `C:\ProgramData\CrowdSec` so that only
administrators can change it, reserves AppSec's port for CrowdSec, and adds a daily task that updates the CrowdSec rules.
Restart the server after the first install. A later upgrade stops IIS for a short time.
[Everything the installer does](docs/installation.md#3-install)

Now send a request that a CrowdSec rule matches, and look at the log:

```powershell
curl.exe -s -o NUL http://localhost/.env
Get-WinEvent -LogName 'CrowdSec IIS Bouncer' -MaxEvents 5 | Format-List Id, Message
```

Event 1001 is the detection. The request still reached your site, because nothing is blocked yet.

### 4. Switch to blocking

Watch events 1001 and 1006 for a few days. When nothing legitimate shows up:

1. In `C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, set `log_only: false` and `body_limit_action: block`.
2. Run `install.ps1` again and recycle the app pools.

The same request now gets a 403 (event 1000). From here on, requests are also refused while AppSec is down, and bodies over
64 KB are refused until you [allow them for their path](docs/configuration.md#overrides).

Full guide: [installer options, upgrades, rollback and uninstall](docs/installation.md).

<a name="features"></a>

## What you get

- **Fewer ways around a rule.** `%u` escapes, repeated parameters, odd charsets, compressed bodies and malformed multipart are
  normalized or blocked, so a disguised payload still meets the rule.
  [Some gaps remain](docs/limits.md#request-inspection).
- **Exploits stop before your code runs.** The module goes first in IIS, before URL Rewrite site rules, authentication and
  ASP.NET, and looks again when a rewrite changes the URL.
- **An outage doesn't open the door.** With blocking on, it fails closed by default, and a circuit breaker protects IIS until
  AppSec is back.
- **One noisy client can't take all of AppSec.** Each gets only a share of its capacity
  ([limits](docs/limits.md#concurrency-and-memory)).
- **One awkward app doesn't weaken the server.** Override a check, a limit or log-only mode for one site or path.
- **You can check what you run.** Every release has signed build provenance and an SBOM. The native
  C++ module needs no .NET or VC++ redistributable.

## How it works

```mermaid
flowchart LR
  C["Client"] --> M["Bouncer module<br/>runs first in IIS"]
  M -- "client IP, URI, headers,<br/>start of the body" --> A["CrowdSec AppSec<br/>on the same server"]
  A -- "verdict" --> M
  M -- "allowed" --> S["Your site"]
  M -- "blocked: 403" --> C
```

AppSec judges each request and the module acts on the answer. When your app could read the same bytes in another way, AppSec is
asked about that reading too. [The full request flow](docs/how-it-works.md)

## Tested

| Result | Where |
|---|---|
| 214 checks passed and 0 failed on each of Windows Server 2022 and 2025, with real IIS and CrowdSec 1.8.3 | [v0.5.2 live test](docs/testing.md#live-test-results) |
| While one client flooded AppSec (8 routines), five other visitors waited 6 ms (median). Without the sharing limit they waited about 520 ms and some were refused | [v0.5.0 live test](docs/testing.md#v050-on-windows-server-2022-and-2025-runners-2026-12-23) |
| About 2 ms added per request on average, with AppSec on the same server | [First round, 2026-12-13](docs/testing.md#first-round-2026-12-13) |

Every release waits for the live test and a 5-minute fuzz run. The test page also lists what was not measured.

<a name="limits"></a>

## Good to know

- **It is a mitigation, not a patch.** Patch anyway. It only stops what the CrowdSec hub has rules for, and it cannot see attacks
  on http.sys, routing inside your app or WebSocket messages.
- **Log-only does not stop CrowdSec from banning.** Repeated hits can become IP bans that other bouncers on the same CrowdSec
  enforce.
- **Only the first 64 KB of a body are inspected** by default, and some legitimate requests are blocked: compressed bodies,
  unusual charsets and some multipart uploads. See the [known cases](docs/limits.md#known-legitimate-senders-that-are-blocked).
- **Without a usable config, every request passes uninspected.** Alert on
  [events 1003, 1005 and 1008](docs/how-it-works.md#event-log).
- **It does not isolate co-hosted sites:** every app pool can read the API key.
- **Behind a load balancer, set `trusted_proxies`,** or every request carries the proxy's IP.

Read [all limits](docs/limits.md) before you rely on it.

<a name="configuration"></a><a name="monitoring"></a>

## Documentation

- [Installation](docs/installation.md): requirements, options, exit codes, rollback, uninstall
- [Configuration](docs/configuration.md): every setting, and overrides per site or path
- [Monitoring](docs/how-it-works.md#event-log): event IDs and what to alert on
- [How it works](docs/how-it-works.md): what AppSec is asked, and why
- [Limits](docs/limits.md): what stays open, and what you can do about it
- [Testing](docs/testing.md): build, tests, fuzzing, CI and live results
- [Changelog](CHANGELOG.md)

<a name="development"></a>Contributing: `.\build.cmd` builds and tests ([details](docs/testing.md)); [REVIEW.md](REVIEW.md) says what review looks for.

<a name="security"></a>Security: report a vulnerability [privately](SECURITY.md).

<a name="license"></a>License: [MIT](LICENSE). Prior art: the IIS module of [ModSecurity v2](https://github.com/owasp-modsecurity/ModSecurity/tree/v2/master/iis).
