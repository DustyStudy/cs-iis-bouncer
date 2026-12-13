# crowdsec-iis-bouncer

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cs-iis-bouncer/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cs-iis-bouncer)

A free, open-source (MIT) CrowdSec AppSec remediation component for IIS. It gives IIS and
classic ASP.NET (.NET Framework) servers that have no WAF in front of them CrowdSec's
virtual-patching rules.

**Status: v0.1 prototype.** Read [Limits](#limits) before you rely on it.

## What it does

A native IIS module (C++, no .NET dependency) hooks `RQ_BEGIN_REQUEST` at priority `FIRST`,
so it runs before URL Rewrite, authentication and ASP.NET. For each request it calls the
local CrowdSec AppSec engine
([protocol](https://docs.crowdsec.net/docs/appsec/protocol)) with the client IP, raw URI,
host, verb, user agent, HTTP version, the client's headers and (up to `max_body_bytes`) the
request body.

| AppSec answer | Result |
|---|---|
| 200 | request continues |
| 403 | `log_only: true`: logged, request continues. `log_only: false`: client gets 403 |
| 401, 500, timeout, unreachable | `appsec_failure_action` (default `passthrough`) |

Verdicts go to their own Windows event log, **CrowdSec IIS Bouncer** (Event Viewer: Applications
and Services Logs; 20 MB, oldest events overwritten), source `crowdsec-iis-bouncer`. A separate log
means an attack flood cannot wrap the shared Application log. Read it with
`Get-WinEvent -LogName 'CrowdSec IIS Bouncer'`.

| Event ID | Meaning |
|---|---|
| 1000 | blocked |
| 1001 | detected in `log_only` mode, not blocked |
| 1002 | AppSec failure or a bouncer failure (no memory, internal error), logged at most once a minute; or body inspection skipped because too many body reads were in progress |
| 1003 | config problem (module disabled, all requests pass) |
| 1004 | module started, with the active settings |

Each event shows the IP, verb, host, URI, AppSec status and the AppSec round-trip time in µs.
Host and URI are cut at 512 bytes (marked `...`). Events 1000 and 1001 are limited to bursts of
20 and 5 a second sustained (20 per 4 s); the next logged one says how many were dropped
(`suppressed_since_last_log=N`). When IIS's decoded path differs from the raw one (for example
`%u002E`, `\`, `..`), AppSec is asked a second time with the decoded path, shown as `cooked_uri`,
also when the first call failed. A 403 from either call blocks.

The URI is adjusted so that AppSec's Go URL parser reads it the way IIS and ASP.NET do:
leading slashes are collapsed to one (`//admin/x` would otherwise parse as host `admin`),
`%uXXXX` (lowercase `u`, as ASP.NET decodes it) is sent as the `%XX`-encoded UTF-8 bytes of that
character (a lone or broken surrogate falls back to `%25uXXXX`), any other `%` that does not start
a valid `%XX` escape is sent as `%25` (AppSec rejects such a URI otherwise), and `#` is sent as
`%23` (Go would put the rest in the fragment, which is not inspected). Everything sent to AppSec in
headers is 7-bit ASCII: bytes 0x80-0xFF in the URI, host, user agent and forwarded header values
are sent as `%XX`. If WinHTTP still refuses to send a request's headers, the request is treated as
a detection (event 1000/1001), not a failure.

## Install

Needs: IIS 7.5+ (Windows Server 2012 R2 or newer), CrowdSec for Windows with the AppSec
component.

1. Install CrowdSec ([Windows MSI](https://docs.crowdsec.net/u/getting_started/installation/windows)),
   then the virtual-patching rules and an AppSec listener:

   ```powershell
   & "$env:ProgramFiles\CrowdSec\cscli.exe" collections install crowdsecurity/appsec-virtual-patching
   ```

   Append to `C:\ProgramData\CrowdSec\config\acquis.yaml`, then `Restart-Service crowdsec`:

   ```yaml
   ---
   source: appsec
   listen_addr: 127.0.0.1:7422
   appsec_config: crowdsecurity/virtual-patching
   labels:
     type: appsec
   ```

2. Build (`build.cmd`, needs Visual Studio Build Tools with C++) or take `out\x64` and
   `out\x86` from a release / CI artifact.
3. In an **elevated** PowerShell:

   ```powershell
   .\scripts\install.ps1
   ```

   This creates a CrowdSec bouncer key (`cscli bouncers add crowdsec-iis-bouncer`), writes the
   config in log-only mode, copies the DLLs to `System32\inetsrv` (x64) and `SysWOW64\inetsrv`
   (x86), registers the module for all sites, and adds a daily `CrowdSec hub upgrade` scheduled task (`cscli hub update`,
   `cscli hub upgrade`, restart CrowdSec only if something changed), because CrowdSec on Windows does not update its
   rules by itself. Options: `-ApiKeyFile <file>` to use an existing key, `-Enforce` to start
   in blocking mode.
4. Watch event 1001 for a few days. When nothing legitimate shows up, set `log_only: false`
   and recycle the app pools.

Uninstall: `.\scripts\uninstall.ps1` (add `-RemoveConfig` to delete the config and the
CrowdSec bouncer entry).

## Configuration

`C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, plain `key: value` lines.
The file holds the API key: install.ps1 gives the folder and the file owner Administrators and
an ACL with only SYSTEM, Administrators (full) and IIS_IUSRS (read). It refuses to run if the
folder or file is a link (checked again after locking the folder and before writing), if the file
has more than one hard link, or if `C:\ProgramData\CrowdSec`, the `bouncers` folder or an existing
config is owned by anyone other than Administrators, SYSTEM or TrustedInstaller. Changes apply when
the app pools recycle.

| Key | Default | Meaning |
|---|---|---|
| `appsec_url` | `http://127.0.0.1:7422/` | AppSec endpoint |
| `api_key` | (none, required) | bouncer key from `cscli bouncers add` |
| `appsec_timeout_ms` | `200` | per-phase WinHTTP timeout (10-60000) |
| `appsec_failure_action` | `passthrough` | `passthrough` or `ban` when AppSec fails |
| `log_only` | `true` | `true` logs verdicts only; `false` blocks |
| `max_body_bytes` | `65536` | how much of each request body is inspected (0 = none) |

## Limits

- **Mitigation only. Patch anyway.** This buys time; it does not fix the vulnerable code.
- **It cannot protect against http.sys bugs** (for example IIS2Bleed, CVE-2026-145705):
  http.sys parses the request in the kernel before any IIS module runs.
- **Coverage is whatever the CrowdSec hub has rules for.** Today there are no hub rules for
  CVE-2026-105519, recent SharePoint bugs, Sitecore CVE-2025-53690 or ViewState abuse.
- The CrowdSec NemesIIS rule misses a double-encoded variant. Keep IIS request filtering's
  `allowDoubleEscaping="false"` (the default).
- Only the first `max_body_bytes` of a body (chunked or not) are inspected; a payload placed
  after them is not seen (logged as `body=truncated-to-max_body_bytes`).
- The body read and the AppSec call are synchronous on the IIS thread. At most 32 body reads run
  at once, and at most 8 from one client (an IPv4 address, or an IPv6 /64); past either limit, a
  request with a body gets 503 (with `log_only: true` it passes uninspected), and event 1002 is
  logged at most once a minute. Many clients behind one proxy or NAT address share that limit.
- Reading one body may take at most 10 s. After that, the part that arrived is inspected as usual
  (a 403 blocks; noted as `body=read-timeout-at-N-bytes`); if it passes, the client gets 408
  Request Timeout (with `log_only: true` it continues); either way event 1002 is logged, at most
  once a minute. A single read call can still block until
  the IIS/http.sys entity-body timeout (default 120 s), so a client trickling a body can hold a
  slot and a thread that long.
- **Slow uploads can stall the whole site, with or without this module.** Tested on IIS 10: three
  or four connections that send part of a request body and then stop make every request to the
  app pool wait up to the entity-body timeout (120 s), because the worker process keeps only a
  few receives posted to http.sys and does not replace one while a request waits on its body.
  ASP.NET reading the body (`Request.InputStream`) stalls the site the same way, so this is IIS
  behavior, but the bouncer reads the body of every request, so any URL can be used, not only
  pages that accept uploads. Reading the body asynchronously was tried and did not help. Put a
  reverse proxy or load balancer with request-body timeouts in front of public sites. Lowering
  the site's `connectionTimeout` (`system.applicationHost/sites/siteDefaults/limits`, default
  120 s) may shorten the stall; that is not tested yet.
- Bodies of unknown length (chunked, HTTP/2 without `Content-Length`) are read into a 16 KiB
  buffer that grows up to `max_body_bytes` only as data arrives.
- Circuit breaker: if AppSec cannot be reached (connection refused or reset, name not resolved)
  5 times in a row, it is skipped for 10 s and `appsec_failure_action` applies. Timeouts and
  error statuses from AppSec fail only that request. Connection errors do not count while any
  AppSec call has timed out in the last 150 s, because a flood of timed-out requests can use up
  local ports and make connects fail; so a client cannot trip the breaker with timeouts.
- Out of memory or an internal error in the module also gets `appsec_failure_action` (503 when
  it blocks), not a silent pass.
- With the default `passthrough`, anyone who can make AppSec fail or exceed the timeout gets
  through uninspected. Watch event 1002.
- Responses served from the http.sys kernel cache (static files) never reach the module.
- The module entry is locked (`lockItem`) in `applicationHost.config`, so a site's
  `web.config` cannot `<remove>` it. An administrator can still remove or unlock it.
- Every app pool on the server can read the config (and so the API key) through IIS_IUSRS.
  On shared hosting, any site's code can read the key.
- The event log is readable only by SYSTEM, Administrators and Event Log Readers (install.ps1 sets
  its `CustomSD`), but every app pool (IIS_IUSRS) can write to it, so any site's code can add
  fake events or fill it.
- The client IP is the TCP peer. Behind a load balancer or CDN, every request carries the
  proxy's IP (no `X-Forwarded-For` support yet).
- Only `ban` is enforced; `captcha` and `challenge` verdicts are answered with 403.
- No LAPI decision stream (IP bans from other CrowdSec scenarios), no metrics push, no MSI.
- Windows Server 2012 / 2012 R2 are untested until someone runs it there. The DLLs use the
  static CRT and only Windows 8.1-era APIs, so they need no VC++ redistributable.

## Tested

Only on Windows 11 with IIS 10, ASP.NET 4.8 and CrowdSec 1.8.3 (64-bit app pool), on 2026-12-13.
Windows Server 2012 / 2012 R2 and 32-bit app pools are untested.

| Check | `log_only: false` | `log_only: true` |
|---|---|---|
| CrowdSec hub NemesIIS test request | 403 from the module (event 1000) | passes the module (event 1001); ASP.NET itself then answers 400 |
| `iisstart.htm`, `default.aspx`, cookieless `(S(...))` URL | 200 | 200 |
| POST 1 KB / 100 KB / 100 KB chunked to an ASP.NET page | 200, page receives all 1024 / 102400 / 102400 bytes | same |
| Double-encoded NemesIIS variant (missed by the CrowdSec rule) | 404.11 from IIS request filtering | same |

Added latency per request, local AppSec, 200 requests each: about 2 ms on average
(static file 1.83 → 3.52 ms, ASP.NET page 2.30 → 4.58 ms).

ASP.NET's cookieless-session filter removes `(X(...))` from the URL before this module sees
it, so AppSec gets the URI without that segment. The hub NemesIIS rule still matched.

## Build and test

```powershell
.\build.cmd
```

Builds `out\x64` and `out\x86` (`/MT`, `/guard:cf`) and runs `test_logic.exe` (config parsing,
AppSec header building, verdict mapping) for each architecture.

```powershell
.\tests\check-scripts.ps1
```

Checks that the install scripts parse and that `install.ps1` passes appcmd its arguments intact
(needs `python` on PATH as a stand-in for appcmd); `-Lint` adds PSScriptAnalyzer.
`.\tests\check-binary.ps1` verifies the DLL hardening (CFG, ASLR, DEP, CET, EH continuation,
static CRT) with dumpbin.

CI, all actions pinned to commit SHAs, with least-privilege tokens:

| Workflow | Enforces |
|---|---|
| `ci.yml` | build + unit tests (x64, x86); hardening check on the uploaded DLLs; SHA256SUMS; PSScriptAnalyzer and script checks under PowerShell 7 and 5.1; gitleaks over the full history; build provenance attestation on `main` |
| `codeql.yml` | CodeQL `security-extended` for C/C++ and for the workflows, results in code scanning |
| `workflow-lint.yml` | actionlint (with shellcheck) and zizmor on workflow changes |

Dependabot keeps the pinned actions current, waiting 7 days after each release.

Integration tests (IIS + CrowdSec, see [Tested](#tested)) are manual: they need admin rights and
a local CrowdSec AppSec engine.

## License

MIT. Prior art: the IIS module of [ModSecurity v2](https://github.com/owasp-modsecurity/ModSecurity/tree/v2/master/iis).
