# CrowdSec IIS Bouncer

![cs-iis-bouncer: Free WAF for IIS](docs/social-preview.png)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cs-iis-bouncer/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cs-iis-bouncer)
[![CI](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/DustyStudy/cs-iis-bouncer)](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest)
[![License: MIT](https://img.shields.io/github/license/DustyStudy/cs-iis-bouncer)](LICENSE)

A free, open-source [CrowdSec AppSec](https://docs.crowdsec.net/docs/appsec/intro) remediation
component for IIS. It gives IIS and classic ASP.NET (.NET Framework) servers that have no WAF in
front of them CrowdSec's virtual-patching rules.

**Status: v0.5.0.** Security-reviewed and live-tested on Windows Server 2022 and 2025: every PR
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
- **Inspects** the client IP, raw URI, host, verb, headers and the first `max_body_bytes` of the
  request body (64 KB by default). A longer body is blocked in new installs with `-Enforce`, otherwise logged.
- **Closes parser gaps between AppSec and ASP.NET:** `%u` encoding, repeated parameter names,
  `Content-Type` spellings, charsets, compressed bodies and non-canonical multipart are normalized or
  blocked. This covers the differences we know of; [some remain](docs/limits.md#request-inspection).
- **Policy per site and path:** log-only, body limits or a single check can be changed for one
  application without opening the rest of the server.
- **Works behind a proxy:** the real client IP comes from `X-Forwarded-For`, only from proxies you list.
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
labels:
  type: appsec
```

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

Replace `<tag>` with the release tag, and let `$dir` name a folder that does not exist yet:

```powershell
$zip = 'C:\path\to\crowdsec-iis-bouncer-<tag>.zip'
$dir = 'C:\path\to\new-folder'
Get-Command gh -ErrorAction Stop | Out-Null
gh attestation verify $zip --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
if ($LASTEXITCODE) { throw "attestation check failed: $zip" } else { Expand-Archive -LiteralPath $zip -DestinationPath $dir; $out = "$dir\out" }
```

The zips of v0.4.0 and older are not attested, only their DLLs. Unzip those first, then verify the two DLLs
that step 3 installs:

```powershell
$out = 'C:\path\to\unzipped\out'
Get-Command gh -ErrorAction Stop | Out-Null
if (@(Get-ChildItem -LiteralPath $out -Recurse -Force -Filter *.dll -ErrorAction Stop).Count -ne 2) { throw "expected only the x64 and x86 DLLs in $out" }
foreach ($dll in "$out\x64\crowdsec-iis-bouncer.dll", "$out\x86\crowdsec-iis-bouncer.dll") {
    gh attestation verify $dll --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
    if ($LASTEXITCODE) { throw "attestation check failed: $dll" }
}
```

### 3. Install

In an **elevated** PowerShell, from the unzip folder, or for v0.4.0 and older from a checkout of the same
tag (after a local build, set `$out = '.\out'` first):

```powershell
.\scripts\install.ps1 -SourceDir $out
```

The script:

- locks `C:\ProgramData\CrowdSec`: SYSTEM and Administrators can change it, Users only read it. CrowdSec's own installer
  lets every local user add files there;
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
| `-AllowOtherAppsecProcess` | Accept that something other than the CrowdSec service listens on a plain `http://` AppSec URL of this server (Docker, WSL, a service wrapper). It gets the API key and every request. `https` does not need this. Pass it on every upgrade. |
| `-ValidateConfig` | Only check the existing config; exits 0 or 1 and changes nothing. |

An existing config is kept: `-Enforce` only sets `log_only: false` in it, and warns when it does not say
`body_limit_action: block`. A config without `appsec_routines` gets it, read from CrowdSec's `acquis.yaml`. If
`-ApiKeyFile` or an explicit `-AppsecUrl` differ from its values, or a line in it is invalid, the install stops. It also
stops when accounts other than administrators own or can change files in CrowdSec's `config`, `hub`, `data` or `plugins`
folder, and names each file with the command that fixes it ([why](docs/limits.md#deployment-and-trust)), and when a
process other than the running CrowdSec service listens on AppSec's port.

After every edit of the config, a new API key included, run `install.ps1` again: it renews the copy in the registry.
It ends with a warning that names the sites with WebSocket enabled, because messages on a WebSocket are not inspected.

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

**AppSec on another server:** pass `-AppsecUrl`, `-ApiKeyFile` and `-NoHubTask`; CrowdSec is then not
needed on the IIS server. Later upgrades need only `-NoHubTask`. IIS Shared Configuration is not supported (the install stops).

### 4. Switch to blocking

Watch events 1001 and 1006 for a few days. When nothing legitimate shows up, set `log_only: false` and
`body_limit_action: block`, add an [override](#overrides) for each path that takes larger uploads, and recycle
the app pools. An override that raises `max_body_bytes` also needs a higher `appsec_timeout_ms` (global, several
seconds per MB), or the larger bodies time out and get 403; `body_limit_action=log` does not.

### Uninstall

```powershell
.\scripts\uninstall.ps1
```

This removes the copy of the config in the registry too. `C:\ProgramData\CrowdSec` stays locked; to undo that, run
`icacls C:\ProgramData\CrowdSec /reset`.

Add `-RemoveConfig` to also delete the config and the CrowdSec bouncer entry. Without it the config
is kept, readable by SYSTEM and Administrators only, and its API key still works until
`cscli bouncers delete crowdsec-iis-bouncer`. If the key was issued under another name or by another CrowdSec,
the script says so: delete that bouncer there. A kept config that other users can change is reported and left as
it is (exit 1).

`-RemoveConfig` locks CrowdSec's folder first (not with `-KeepCrowdsecAcl`), and does not run cscli while others can
change files in it: it lists them, says that the API key still works, and exits 1. Fix them and run it again.

## Configuration

`C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, plain `key: value` lines. Changes apply
when the app pools recycle. The file holds the API key and is readable by every app pool (IIS_IUSRS);
see [Deployment and trust](docs/limits.md#deployment-and-trust) for its permissions.

| Key | Default | Meaning |
|---|---|---|
| `appsec_url` | `http://127.0.0.1:7422/` | AppSec endpoint. Use the IP address of AppSec's `listen_addr`, not a host name: a name is resolved per connection and its addresses tried in turn (`localhost` tries `::1` first; a refused connect takes about 2 s, past the timeout, so AppSec is never reached). The module logs event 1003 at start for a name. |
| `api_key` | (required) | Bouncer key from `cscli bouncers add`. Without it the module is **disabled and every request passes uninspected**. |
| `appsec_timeout_ms` | `200` | One deadline (10-60000) for all AppSec work of a request: connect, sending headers and body, and the answer, for every call when it takes more than one. A request that times out is blocked, so [size it for `max_body_bytes`](docs/limits.md#timeouts-and-body-size). |
| `appsec_failure_action` | `ban` | What happens when AppSec fails and `log_only` is off: `ban` blocks, `passthrough` lets small requests through uninspected. Timeouts and failures of requests over 16 KiB block either way. Up to v0.4.0 the default was `passthrough`; a config that names a value keeps it. |
| `log_only` | `true` | `true` logs verdicts only; `false` blocks. |
| `max_body_bytes` | `65536` | How much of each request body is inspected (0-16777216; 0 = none). Above 10 MiB, raise AppSec's `max_body_size` to at least this. |
| `body_limit_action` | `log` | A body longer than `max_body_bytes` whose inspected part is clean: `pass`, `log` (event 1006) or `block`. Padding hides a payload past the limit, so set `block` when you set `log_only: false`, and allow larger uploads for their path with an override (a larger `max_body_bytes` needs a higher `appsec_timeout_ms` too). A new config written with `install.ps1 -Enforce` has `block`; an existing config is not changed. |
| `log_query` | `names` | Query strings in events: `full`, `names` (values shown as `...`) or `none`. |
| `trusted_proxies` | (none) | Comma-separated addresses or CIDR ranges of your load balancers. Only requests from these get their client IP from `client_ip_header`. |
| `client_ip_header` | `X-Forwarded-For` | The header those proxies append the client address to. |
| `max_concurrent_bodies` | `32` | Requests with a body that may be read at once per worker process (1-1000). |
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
What each one gives up: [docs/limits.md](docs/limits.md#overrides).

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
| 1002 | AppSec or bouncer failure, skipped body inspection, or a body read timeout (at most once a minute per kind). |
| 1003 | Config problem: an invalid line, the module disabled or init failed, `appsec_url` uses a host name or plain http to another machine. **Alert on it.** |
| 1004 | Module started, with its version, the active settings and whether AppSec answered. |
| 1005 | From the daily hub task, not the module: rules updated, the update, config test or CrowdSec restart failed, or the run was skipped because others can change CrowdSec's files. **Alert on errors:** any local user can stop rule updates by adding a file to CrowdSec's folders. |
| 1006 | A body longer than `max_body_bytes` was allowed after only its start was inspected (`body_limit_action: log`). Rate-limited, see [docs/how-it-works.md](docs/how-it-works.md#event-log). |
| 1007 | Totals of a worker process (requests, blocked, detected, passed uninspected), every 15 minutes under traffic and when it stops. |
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
- **Query strings made by URL Rewrite (or ARR) rules are never inspected.**
  [Details](docs/limits.md#request-inspection).
- **Only the first `max_body_bytes` of a body are inspected.** Event 1006 shows when that happened;
  `body_limit_action: block` (new installs with `-Enforce`) refuses such requests.
- **Large bodies can make AppSec time out, and timeouts block.** Size `appsec_timeout_ms` for
  `max_body_bytes`. One client that keeps sending slow requests can make AppSec time out for everyone: limit
  request rates in front of the module. [Details](docs/limits.md#timeouts-and-body-size).
- **The module does not check who listens on AppSec's port.** While CrowdSec is stopped, any local process can
  take it, read every request and allow all of them. [Details](docs/limits.md#deployment-and-trust).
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

Builds the x64 and x86 DLLs into `out\` and runs the unit tests. Script checks, binary hardening
checks, fuzzing, CI and live test results are in [docs/testing.md](docs/testing.md).

`bash scripts/check.sh` runs the fast portable checks (actionlint and shellcheck); it needs both on
`PATH`. In Claude Code cloud sessions a Stop hook (`.claude/settings.json`) runs it before Claude ends
a turn. The build and every Windows check stay in CI. [REVIEW.md](REVIEW.md) says what code review
treats as Important here.

### What's new in v0.5.0

New installs behave differently in two ways:

- `appsec_failure_action` is `ban` by default: while AppSec is down, requests are blocked. An existing config that
  names a value keeps it, and v0.4.0's install.ps1 wrote `passthrough`.
- `install.ps1 -Enforce` writes `body_limit_action: block` into a new config: bodies over 64 KB get 403 until an
  override allows them for their path. An existing config is kept, with a warning if it does not say `block`.

After an upgrade you will notice:

- More requests are detected: XML that AppSec's parser fails on after the root element or for an invalid name,
  `us-ascii` bodies with other bytes, and paths with more than four handler segments (reason `path`). Run with
  `log_only: true` first if you accept XML from many clients.
- JSON or XML without a `Content-Type`, or with one AppSec does not parse, takes a second AppSec call. AppSec also
  sees more names (PHP, MVC collections, cookies), so its rules can match more.
- Bodies longer than `max_body_bytes` log event 1006. Query values in events are masked and client values are quoted.
- install.ps1 refuses invalid config lines, a config or config folder other users can change, and files in CrowdSec's
  `config` or `hub` folder that belong to, or can be changed by, others; the daily hub task then does nothing but
  log event 1005. install.ps1 exits 3 when AppSec does not answer, and registers the hub task anew on every install.

Added: `body_limit_action`, `override`, `trusted_proxies`, `client_ip_header`, `log_query`,
`max_concurrent_bodies(_per_client)`; events 1006 to 1008 and request IDs; `-NoHubTask`, `-ValidateConfig`,
`-AllowInsecureAppsecUrl` and a way back after an upgrade; DLL version info, an SBOM and the scripts in the
release zip, which is attested and verified before unzipping; releases wait for the live test and the fuzz run.

Fixed:

- Payloads AppSec did not see as the application does: split over repeated multipart fields, cookies or pairs
  without a name; in JSON names with an empty value, headers with an empty value and hop-by-hop headers; behind
  a control byte; under a handler segment that is not the first; with the method in lower case.
- One request to a stopped AppSec could make small requests fail closed for 150 s under `passthrough`; a request whose
  AppSec connection failed right after a timeout passed.
- Four clients with stalled uploads could take every place for requests with a body. Longer bodies were allowed
  without an event.
- install.ps1 with a relative `-SourceDir` could read DLLs from the folder PowerShell was started in; a local user
  could redirect the work of both scripts in an empty `bouncers` folder; `uninstall.ps1 -RemoveConfig` reported a key
  as removed that another bouncer owned, and ran cscli on files a local user could have added.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE). Prior art: the IIS module of
[ModSecurity v2](https://github.com/owasp-modsecurity/ModSecurity/tree/v2/master/iis).
