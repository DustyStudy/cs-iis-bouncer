# CrowdSec IIS Bouncer

![cs-iis-bouncer: Free WAF for IIS](docs/social-preview.png)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cs-iis-bouncer/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cs-iis-bouncer)
[![CI](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/DustyStudy/cs-iis-bouncer)](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest)
[![License: MIT](https://img.shields.io/github/license/DustyStudy/cs-iis-bouncer)](LICENSE)

A free, open-source [CrowdSec AppSec](https://docs.crowdsec.net/docs/appsec/intro) remediation
component for IIS. It gives IIS and classic ASP.NET (.NET Framework) servers that have no WAF in
front of them CrowdSec's virtual-patching rules.

**Status: v0.4.0.** Security-reviewed and live-tested on Windows Server 2022 and 2025: every PR
that changes the module, scripts or test kit runs the live IIS + CrowdSec test on both
([results](docs/testing.md#live-test-results)). Read the [Limits](#limits) before you rely on it.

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
  authentication and ASP.NET.
- **Inspects the full request:** client IP, raw URI, host, verb, headers and the request body (up to
  `max_body_bytes`).
- **Closes parser gaps between AppSec and ASP.NET:** `%u` encoding, repeated parameter names,
  `Content-Type` spellings, charsets, compressed bodies and non-canonical multipart are normalized or
  blocked, so an attack cannot slip past AppSec while ASP.NET still reads it.
- **Safe rollout:** starts in log-only mode; switch to blocking once the logs are clean.
- **Fails closed on timeouts** and on failures of large requests; a circuit breaker protects IIS
  when the engine is down.
- **Supply-chain hardened:** CFG/CET/ASLR builds, fuzzing, CodeQL, OpenSSF Scorecard and signed
  build provenance on every release.

## How it works

For each request the module calls the local CrowdSec AppSec engine and acts on its answer:

| AppSec answer | `log_only: true` (default) | `log_only: false` |
|---|---|---|
| 200 | Request continues | Request continues |
| 403 (or 431) | Logged (event 1001), request continues | Client gets 403 (event 1000) |
| Error status, unreachable, or circuit breaker open | `appsec_failure_action` (default `passthrough`) | `appsec_failure_action` (default `passthrough`) |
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
labels:
  type: appsec
```

Then restart CrowdSec:

```powershell
Restart-Service crowdsec
```

### 2. Get the module

Either build it yourself (`build.cmd`, needs Visual Studio Build Tools with C++), or unzip the
[latest release](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest) zip (it unpacks to
`out\`).

> [!IMPORTANT]
> Do not take DLLs from an Actions run artifact: pull request runs, forks included, upload artifacts
> with the same name. Before installing a downloaded build, verify every DLL against the release tag
> and stop if any check fails.

Set `$out` to the `out` folder you verify (step 3 installs from that same folder) and replace
`<tag>` with the release tag:

```powershell
$out = 'C:\path\to\unzipped\out'
Get-Command gh -ErrorAction Stop | Out-Null
$dlls = @(Get-ChildItem $out -Recurse -Filter *.dll -ErrorAction Stop)
if ($dlls.Count -ne 2) { throw "expected the x64 and x86 DLLs, found $($dlls.Count)" }
$dlls | ForEach-Object {
    gh attestation verify $_.FullName --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
    if ($LASTEXITCODE) { throw "attestation check failed: $($_.FullName)" }
}
```

### 3. Install

In an **elevated** PowerShell, from a checkout of the same tag (after a local build, set
`$out = '.\out'` first):

```powershell
.\scripts\install.ps1 -SourceDir $out
```

The script:

- creates a CrowdSec bouncer key (`cscli bouncers add crowdsec-iis-bouncer`);
- writes the config in log-only mode;
- copies the DLLs to `System32\inetsrv` (x64) and `SysWOW64\inetsrv` (x86);
- registers the module for all sites;
- adds a daily `CrowdSec hub upgrade` scheduled task (`cscli hub update`, `cscli hub upgrade`,
  restart CrowdSec only if something changed), because CrowdSec on Windows does not update its rules
  by itself.

| Option | Effect |
|---|---|
| `-ApiKeyFile <file>` | Use an existing bouncer key. |
| `-AppsecUrl <url>` | AppSec endpoint other than `http://127.0.0.1:7422/`. |
| `-Enforce` | Start in blocking mode (`log_only: false`). |

An existing config is kept (`-Enforce` only sets `log_only: false` in it). If `-ApiKeyFile` or an
explicit `-AppsecUrl` differ from its values, the install stops (the same values are fine).

### 4. Switch to blocking

Watch event 1001 for a few days. When nothing legitimate shows up, set `log_only: false` and recycle
the app pools.

### Uninstall

```powershell
.\scripts\uninstall.ps1
```

Add `-RemoveConfig` to also delete the config and the CrowdSec bouncer entry. Without it the config
is kept, readable by SYSTEM and Administrators only, and its API key still works until
`cscli bouncers delete crowdsec-iis-bouncer`.

## Configuration

`C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, plain `key: value` lines. Changes apply
when the app pools recycle. The file holds the API key and is readable by every app pool (IIS_IUSRS);
see [Deployment and trust](docs/limits.md#deployment-and-trust) for its permissions.

| Key | Default | Meaning |
|---|---|---|
| `appsec_url` | `http://127.0.0.1:7422/` | AppSec endpoint. Use the IP address of AppSec's `listen_addr`, not a host name: a name is resolved per connection and its addresses tried in turn (`localhost` tries `::1` first; a refused connect takes about 2 s, past the timeout, so AppSec is never reached). The module logs event 1003 at start for a name. |
| `api_key` | (required) | Bouncer key from `cscli bouncers add`. Without it the module is **disabled and every request passes uninspected**. |
| `appsec_timeout_ms` | `200` | One deadline (10-60000) for all AppSec work of a request: connect, sending headers and body, and the answer, for both calls when the decoded path is checked too. A request that times out is blocked, so [size it for `max_body_bytes`](docs/limits.md#timeouts-and-body-size). |
| `appsec_failure_action` | `passthrough` | `passthrough` or `ban` when AppSec fails. Timeouts and failures of requests over 16 KiB always fail closed. |
| `log_only` | `true` | `true` logs verdicts only; `false` blocks. |
| `max_body_bytes` | `65536` | How much of each request body is inspected (0-16777216; 0 = none). Above 10 MiB, raise AppSec's `max_body_size` to at least this. |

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
| 1002 | AppSec or bouncer failure, skipped body inspection, or a body read timeout (at most once a minute). |
| 1003 | Config problem (module disabled or init failed), or `appsec_url` uses a host name. **Watch for it.** |
| 1004 | Module started, with the active settings. |

Full event details and rate limits: [docs/how-it-works.md](docs/how-it-works.md#event-log).

## Limits

The most important ones; [docs/limits.md](docs/limits.md) has all of them.

- **Mitigation only. Patch anyway.** This buys time; it does not fix the vulnerable code.
- **No protection against http.sys bugs** (for example IIS2Bleed, CVE-2026-145705): http.sys parses
  the request in the kernel before any IIS module runs.
- **Coverage is whatever the CrowdSec hub has rules for.** Today there are no hub rules for
  CVE-2026-105519, recent SharePoint bugs, Sitecore CVE-2025-53690 or ViewState abuse.
- **Query strings made by URL Rewrite (or ARR) rules are never inspected.**
  [Details](docs/limits.md#request-inspection).
- **Only the first `max_body_bytes` of a body are inspected.**
- **Large bodies can make AppSec time out, and timeouts block.** Size `appsec_timeout_ms` for
  `max_body_bytes`. [Details](docs/limits.md#timeouts-and-body-size).
- **Some legitimate requests are blocked:** compressed request bodies (`Content-Encoding: gzip`),
  unusual charsets and non-canonical multipart uploads. Run in `log_only` mode first.
  [Known cases](docs/limits.md#known-legitimate-senders-that-are-blocked).
- **The client IP is the TCP peer:** no `X-Forwarded-For` support yet, so behind a load balancer or
  CDN every request carries the proxy's IP.
- **Not for isolating co-hosted sites:** every app pool can read the API key.
- Only `ban` is enforced (`captcha` and `challenge` get 403). No LAPI decision stream, no metrics
  push, no MSI.

## Development

```powershell
.\build.cmd
```

Builds the x64 and x86 DLLs into `out\` and runs the unit tests. Script checks, binary hardening
checks, fuzzing, CI and live test results are in [docs/testing.md](docs/testing.md).

`bash scripts/check.sh` runs the fast portable checks (actionlint and shellcheck); it needs both on
`PATH`. In Claude Code cloud sessions a Stop hook (`.claude/settings.json`) runs it before Claude ends
a turn. The build and every Windows check stay in CI. [REVIEW.md](REVIEW.md) says what code review
treats as Important here.

**Unreleased:** `scripts/check.sh`, the Claude Code Stop hook and deny rules, `REVIEW.md`, and more
paths in CODEOWNERS.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE). Prior art: the IIS module of
[ModSecurity v2](https://github.com/owasp-modsecurity/ModSecurity/tree/v2/master/iis).
