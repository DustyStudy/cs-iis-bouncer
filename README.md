# crowdsec-iis-bouncer

![cs-iis-bouncer: Free WAF for IIS](docs/social-preview.png)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cs-iis-bouncer/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cs-iis-bouncer)
[![CI](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DustyStudy/cs-iis-bouncer/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/DustyStudy/cs-iis-bouncer)](https://github.com/DustyStudy/cs-iis-bouncer/releases/latest)
[![License: MIT](https://img.shields.io/github/license/DustyStudy/cs-iis-bouncer)](LICENSE)

A free, open-source (MIT) CrowdSec AppSec remediation component for IIS. It gives IIS and
classic ASP.NET (.NET Framework) servers that have no WAF in front of them CrowdSec's
virtual-patching rules.

**Status: v0.3.0.** Security-reviewed and live-tested on Windows Server 2022 (see [Tested](#tested)). Read [Limits](#limits) before you rely on it.

## What it does

A native IIS module (C++, no .NET dependency) hooks `RQ_BEGIN_REQUEST` at priority `FIRST`,
so it runs before URL Rewrite site and application rules, authentication and ASP.NET (URL
Rewrite global rules run earlier; see Limits). For each request it calls the
local CrowdSec AppSec engine
([protocol](https://docs.crowdsec.net/docs/appsec/protocol)) with the client IP, raw URI,
host, verb, user agent, HTTP version, the client's headers and (up to `max_body_bytes`) the
request body.

| AppSec answer | Result |
|---|---|
| 200 | request continues |
| 403, or 431 (AppSec got more than 1 MB of headers, which only a client's own headers cause) | `log_only: true`: logged, request continues. `log_only: false`: client gets 403 |
| any other status (401, 500, 3xx...), timeout, unreachable, or skipped by the circuit breaker (see Limits) | `appsec_failure_action` (default `passthrough`; `ban` blocks unless `log_only`). A timeout, or any failure of a request that sends AppSec more than 16 KiB, blocks either way unless `log_only`: a client can make AppSec time out (see Limits) |

Verdicts go to their own Windows event log, **CrowdSec IIS Bouncer** (Event Viewer: Applications
and Services Logs; 20 MB, oldest events overwritten), source `crowdsec-iis-bouncer`. A separate log
means an attack flood cannot wrap the shared Application log. Read it with
`Get-WinEvent -LogName 'CrowdSec IIS Bouncer'`.

| Event ID | Meaning |
|---|---|
| 1000 | blocked |
| 1001 | detected in `log_only` mode, not blocked |
| 1002 | AppSec failure or a bouncer failure (no memory, internal error, init failed, config file unreadable), logged at most once a minute; or body inspection skipped because too many body reads were in progress; or a body read timed out (408 unless `log_only`); or the body could not be put back (500, also with `log_only`) |
| 1003 | config problem (module disabled or init failed, with the Windows error code), or a warning at start that `appsec_url` uses a host name instead of an IP address |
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

Bodies: for `Content-Type: application/x-www-form-urlencoded...` AppSec gets a copy of the body
with `%uXXXX` and stray `%` translated the same way (`#` is left alone), because ASP.NET's
`Request.Form` decodes `%uXXXX` too; the application still gets the original bytes. A stray `%`
becomes `%25`, and the joined pairs below are added to it, so that copy can be up to 9x the
inspected body plus 3x the query string and cookies. CrowdSec AppSec reads at most its
`max_body_size` (default 10 MiB) of a body and then drops the request (`body_size_exceeded_action:
drop`, the default), cuts the body (`partial`, which would cut off the joined pairs at its end) or
skips body inspection (`allow`); and AppSec's time grows with the copy (a 10 MB copy took 3.8 s in
the live test). So a form copy longer than 2x `max_body_bytes` (at most 10 MiB, or `max_body_bytes`
when that is larger), or one the module cannot allocate, is never sent: the request is a detection
(event reason `form copy for AppSec over its limit`). An ordinary form's copy (no stray `%`, some repeated
names joined) stays under 2x; one whose names nearly all repeat, and also appear in a long query or
cookie, can exceed it and is blocked. Keep AppSec's `max_body_size` at least 10 MiB, or `max_body_bytes` when
larger, which the default already is.
ASP.NET's `Request.Form["id"]` and `Request.QueryString["id"]` (ASP.NET Core's `Request.Form` and
`Request.Query` too) join the values of a repeated name with `,`, so `id=1/*&id=*/union` is
`1/*,*/union` to the application while AppSec sees each value alone: for each name given more than
once in the query string or form body, AppSec also gets one more `name=v1,v2` pair at the end (names
compared decoded, ignoring ASCII case). AppSec's `REQUEST_URI` and the URI in its alerts then end
with that pair. System.Web's `Request.Params["id"]` joins the query string, form and cookie values
of a name (`?id=1/*`, form `id=*/union/*`, cookie `id=*/select/*` read `1/*,*/union/*,*/select/*`):
for each name in more than one of them, AppSec gets that joined pair too, in the form copy, or in
the URI when there is no form body (cookie names and values `%XX`-encoded). Multipart form fields
and server variables, which `Request.Params` also holds, are not joined, and a cookie value with
repeated subkeys goes as sent (`a=1&b=2&a=3`; System.Web regroups it to `a=1&a=3&b=2`).
CrowdSec's `base-config` turns on AppSec's JSON and XML body parsers only for a `Content-Type`
starting with exactly `application/json`, `application/xml` or `text/xml` (case-sensitive); for
anything else, rules on `json.*` body fields or XML never match. ASP.NET reads JSON from
`application/json`, `text/json` and any `+json` type, and XML from `application/xml`, `text/xml`
and any `+xml` type, in any letter case (with spaces allowed around `/`); the suffix after the
last `+` decides (`application/xml+json` is JSON), and ASP.NET Core MVC ignores whatever follows
the subtype (`text/json, application/xml` is JSON); classic ASP.NET MVC reads JSON from any
`Content-Type` starting with `application/json` in any case (`Application/JSONx`). Such a
`Content-Type` (for example `Application/JSON`, `text/json`, `application/vnd.api+json`,
`application/soap+xml`) is sent to AppSec as `application/json` or `application/xml`, the rest of
the value unchanged. So is `text/html` (WCF webHttp reads it as XML) and, as
`application/x-www-form-urlencoded`, a form type with spaces around `/` (ASP.NET Core and Web API 2
read `application / x-www-form-urlencoded` as a form, AppSec would see a raw body); the application still gets the original header, but AppSec rules that match
the original media type (say `vnd.api+json`) no longer see it. A request with a body whose
`Content-Type` classic ASP.NET and ASP.NET Core read as different types, a form to classic ASP.NET
(which prefix-matches `application/x-www-form-urlencoded`) and JSON or XML to ASP.NET Core
(`application/x-www-form-urlencoded+json`), or JSON to classic MVC and XML to ASP.NET Core
(`application/json+xml`), is a detection (event reason `Content-Type is a different body type to
classic ASP.NET and ASP.NET Core`): AppSec can parse it only one way.
A request with a body (inspected or not, so also with `max_body_bytes: 0`) whose `Content-Type`
names a charset other than `utf-8`, `us-ascii`, `iso-8859-1` or `windows-1252` (or the aliases
`utf8`, `ascii`, `latin1`, `cp1252`; any other label, such as `ibm037`, `utf-16`, `utf-7`, `UTF_8`), names `charset` more than once
(any text starting with `charset` followed by `=` before the next `;` counts: ASMX reads
`text/xml; charset_=ibm037` as IBM037), or holds a byte outside printable
ASCII, is treated as a detection without asking AppSec. So is any request, body or not, whose
`x-up-devcap-post-charset` header names a charset outside that list or is sent twice (ASP.NET
prefers that header for `UP...` user agents). ASP.NET would decode the body and the query string
with that charset, which AppSec cannot read. So is a request whose inspected body starts with a
UTF-16 or UTF-32 byte-order mark, with a `<` next to a NUL in its first 4 bytes (XML's UTF-16/UCS-4
auto-detect; no declaration needed), or with an XML declaration whose `encoding=` is outside that
list (or with no `?>` in its first 512 bytes, for example a body cut short by `max_body_bytes` or the
body deadline): .NET's `StreamReader` and `XmlReader` decode such a body even with no charset in
`Content-Type`. So a valid XML body declared as `Shift_JIS`, `ISO-8859-15` or any other label is
blocked (unless `log_only`). A UTF-8
byte-order mark is fine. The event says `charset AppSec cannot read`.
A request with a body and a `Content-Encoding` other than `identity` (`gzip`, `br`, `deflate`...)
is a detection too: AppSec would see only compressed bytes, while ASP.NET Core's request
decompression (`UseRequestDecompression`) hands the application the inflated body. The event says
`Content-Encoding AppSec cannot read`. This applies to every site, whatever the app: once
`log_only` is off, every compressed request body is blocked, including clients that gzip uploads
on purpose (OTLP and telemetry exporters, some SDKs, bulk-indexing clients). Run with `log_only`
first to see who sends them, and remove the module from sites that must accept them.
A request carrying any `X-Crowdsec-Appsec-*` header is a detection too: the module sets those
headers itself for AppSec, so a client's copy is never sent to AppSec but would still reach the
application. AppSec still inspects the rest of the request (minus those headers), so its rules
still alert on it. The event says `client sent an X-Crowdsec-Appsec-* header`. A proxy in front of IIS
must not add such headers.

## Install

Needs: IIS 8.5+ on x64 (AMD64) Windows (Windows Server 2012 R2 or newer; ARM64 and 32-bit
Windows are not supported), CrowdSec for Windows with the AppSec component. Run `install.ps1` from
an elevated 64-bit PowerShell.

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

2. Build (`build.cmd`, needs Visual Studio Build Tools with C++) or unzip the GitHub Release zip
   (it unpacks to `out\`). Do not take DLLs from an Actions run artifact: pull request runs, forks
   included, upload artifacts with the same name. Before installing a downloaded build, verify
   every DLL against the release tag, and stop if any fails. Set `$out` to the `out` folder you
   verify; step 3 installs from that same folder:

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
3. In an **elevated** PowerShell, from a checkout of the same tag (after a local build, set
   `$out = '.\out'` first):

   ```powershell
   .\scripts\install.ps1 -SourceDir $out
   ```

   This creates a CrowdSec bouncer key (`cscli bouncers add crowdsec-iis-bouncer`), writes the
   config in log-only mode, copies the DLLs to `System32\inetsrv` (x64) and `SysWOW64\inetsrv`
   (x86), registers the module for all sites, and adds a daily `CrowdSec hub upgrade` scheduled task (`cscli hub update`,
   `cscli hub upgrade`, restart CrowdSec only if something changed), because CrowdSec on Windows does not update its
   rules by itself. Options: `-ApiKeyFile <file>` to use an existing key, `-AppsecUrl <url>` for an
   AppSec endpoint other than `http://127.0.0.1:7422/`, `-Enforce` to start in blocking mode. An
   existing config is kept (`-Enforce` only sets `log_only: false` in it); if `-ApiKeyFile` or an
   explicit `-AppsecUrl` differ from its values, the install stops (the same values are fine).
4. Watch event 1001 for a few days. When nothing legitimate shows up, set `log_only: false`
   and recycle the app pools.

Uninstall: `.\scripts\uninstall.ps1` (add `-RemoveConfig` to delete the config and the
CrowdSec bouncer entry).

## Configuration

`C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, plain `key: value` lines. The module
finds ProgramData in HKLM (ProfileList), not in the worker's `%ProgramData%`, which an app pool
identity can change for its own profile; if that lookup fails, init fails (event 1003). The config is
not read, so the default `appsec_failure_action` (`passthrough`) applies to every request, logged as
event 1002 at most once a minute.
The file holds the API key: install.ps1 gives the file owner Administrators and an ACL with only
SYSTEM, Administrators (full) and IIS_IUSRS (read). The `bouncers` folder gets the same only when
install.ps1 creates it; a folder that already exists (usually created by CrowdSec) keeps its own
ACL, and so do the `eventlog-backup-*.reg` files written there. It refuses to run if the
folder or file is a link (checked again after locking the folder and before writing), if the file
has more than one hard link, or if `C:\ProgramData\CrowdSec`, the `bouncers` folder or an existing
config is owned by anyone other than Administrators, SYSTEM or TrustedInstaller. Changes apply when
the app pools recycle.

| Key | Default | Meaning |
|---|---|---|
| `appsec_url` | `http://127.0.0.1:7422/` | AppSec endpoint. Use the IP address of AppSec's `listen_addr`, not a name: a name is resolved per connection and its addresses tried in turn (`localhost` tries `::1` first; a refused connect takes about 2 s, past the timeout, so AppSec is never reached). The module logs event 1003 at start for a name |
| `api_key` | (none, required) | bouncer key from `cscli bouncers add` |
| `appsec_timeout_ms` | `200` | one deadline for all AppSec work of a request (10-60000): connect, sending the headers and body, and the answer, for both calls when the cooked path is checked too. The module gives up within a few tens of ms after it (measured with an IP address in `appsec_url`). Size it for `max_body_bytes` (see Limits): a request that times out is blocked |
| `appsec_failure_action` | `passthrough` | `passthrough` or `ban` when AppSec fails; timeouts and failures of requests over 16 KiB (to AppSec) always fail closed |
| `log_only` | `true` | `true` logs verdicts only; `false` blocks |
| `max_body_bytes` | `65536` | how much of each request body is inspected (0-16777216; 0 = none). Above 10 MiB, raise AppSec's `max_body_size` to at least this |

## Limits

- **Mitigation only. Patch anyway.** This buys time; it does not fix the vulnerable code.
- **It cannot protect against http.sys bugs** (for example IIS2Bleed, CVE-2026-145705):
  http.sys parses the request in the kernel before any IIS module runs.
- **Coverage is whatever the CrowdSec hub has rules for.** Today there are no hub rules for
  CVE-2026-105519, recent SharePoint bugs, Sitecore CVE-2025-53690 or ViewState abuse.
- The CrowdSec NemesIIS rule misses a double-encoded variant. Keep IIS request filtering's
  `allowDoubleEscaping="false"` (the default).
- **Query strings made by URL Rewrite (or ARR) rules are never inspected.** With site and
  application rules, AppSec sees only the URL the client sent (and the path http.sys decoded from
  it), not the rewritten one. Global (applicationHost) rules run before this module and change the
  cooked URL, so there the second AppSec call carries the rewritten path, still without the
  rewritten query string; the first call keeps the URL the client sent. A rule such as
  `^product/(.+)$` -> `product.aspx?id={R:1}` turns a payload in the path into a query argument
  that AppSec never sees as an argument: rules that look at arguments (ARGS, most CRS SQLi/XSS
  rules, virtual patches keyed to a parameter) do not fire. With site or application rules, rules
  anchored on the rewritten path (`/product.aspx`) do not match either. On sites with rewrite
  rules, add AppSec rules that also match the path as clients send it.
- Only the first `max_body_bytes` of a body (chunked or not) are inspected; a payload placed
  after them is not seen (logged as `body=truncated-to-max_body_bytes`).
- AppSec parses only the first 1000 arguments of a query string, form or JSON body
  (`SecArgumentsLimit`); ASP.NET reads more. CrowdSec 1.8.3 and later block a request over that
  limit (`too_many_args`); older versions let the rest through uninspected, so run 1.8.3 or later.
  The joined pairs (see Bodies) count too, so a form or query string just under 1000 arguments
  with repeated names can cross it (blocked on 1.8.3; on older versions the joined pairs are lost).
  A `pre_eval` hook that allows `too_many_args` has the same effect.
- CrowdSec AppSec stops reading a body after its `body_read_timeout` (default 1 s) and inspects
  only what arrived. On a loopback engine a body of a few MiB arrives well within that; with a
  remote or overloaded engine, raise it, or the end of a large body (and the joined pairs) may go
  uninspected.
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
- **Windows client editions (Windows 10/11) are for testing only.** Their IIS serves only a few
  requests at once, so three or four uploads that send part of a body and then stop make every
  request wait up to the entity-body timeout (120 s), with or without this module. Windows Server
  has no such limit: on Server 2022, 30 stalled uploads from one address left the site answering
  in 0.2 s (8 held, the rest got 503 from the per-client limit).
- Bodies are read into a 16 KiB buffer that doubles, up to `max_body_bytes`, only as data
  arrives (a large `Content-Length` alone costs nothing). While a buffer grows, old and new
  briefly coexist, so a read can peak at about 2x `max_body_bytes`; once read, the body is kept in
  request memory (its own size) until the request ends. A form body's inspection copy (see
  Bodies above) adds up to 2x more while AppSec is asked (capped at 2x `max_body_bytes`, within 10 MiB
  unless `max_body_bytes` is larger, with up to 3x that while it is built); if it cannot be allocated,
  the request is a detection.
- Multipart bodies are accepted (sent to AppSec) only in the canonical form browsers, curl and
  common HTTP client libraries send. AppSec (Go), ASP.NET Core and classic ASP.NET (System.Web)
  parse multipart differently, so any other shape could hide a form field from AppSec or rename
  it; it is a detection (blocked unless `log_only`, event reason "multipart body not in canonical
  form"). Any Content-Type starting with `multipart` is checked. Accepted means all of:
  - Content-Type exactly `multipart/form-data; boundary=B`, optionally with `; charset=utf-8`
    (case-insensitive; the space after `;` is optional, Spring omits it). B is 1-70 RFC 2046
    characters (letters, digits and `'()+_-./:=?`, no space and no `,`), quoted or unquoted; an
    unquoted B uses only letters, digits and `'+_-.`. (System.Web finds `charset=` after a `,` even
    inside a quoted boundary and would decode the form with it.)
  - The body starts with `--B` CRLF (no preamble), and `--B` appears only right after a CRLF,
    followed by CRLF (next part) or `--` (close). After the close only one optional CRLF. An
    empty form is the close alone (`--B--`), or Go's `CRLF--B--`.
  - Part headers are CRLF lines (at most 8 KB per part): exactly one `Content-Disposition:
    form-data; name=N` (`form-data` in lowercase: ASP.NET Core skips a `Form-Data` part, Go reads it), optionally followed by `; filename=F` and then (only after a non-empty F)
    `; filename*=utf-8''F` with F percent-encoded (.NET `HttpClient`), each `; ` with one space.
    For a non-ASCII file name .NET writes F as `=?utf-8?B?...?=`; that is accepted only when it
    decodes to exactly the `filename*` bytes;
    at most one `Content-Type` whose only allowed parameter is `charset=utf-8`, `us-ascii` or
    `iso-8859-1` (space after `;` optional); at most one `Content-Length` (1 to 19 digits: OkHttp,
    Guzzle, Spring); at most one `Content-Transfer-Encoding: 8bit` or `binary` (Apache
    HttpClient).
  - N and F are double-quoted with no backslash or control byte, or unquoted tokens. N is not
    empty, is all ASCII (System.Web finds `filename=` with a linguistic match in which U+FE66 counts
    as `=` and U+FB01 as `fi`, so a non-ASCII name could hold a fake filename), has no `=` and no leading or trailing whitespace (ASP.NET trims it, Go does not). F has
    no `=?` (ASP.NET Core decodes an RFC 2047 `=?utf-8?B?...?=` filename, Go does not), except the
    .NET form above. A quoted N or F does not end in a byte 0x80 or above (System.Web decodes part headers with the request
    encoding, and in shift_jis, gbk, big5 or euc-kr such a byte can swallow the closing quote).
  - A form field (no `filename`, or `filename=""`) does not start with a byte-order mark (UTF-8,
    UTF-16 or UTF-32), and is all ASCII when its part charset is `us-ascii` or `iso-8859-1`
    (ASP.NET Core decodes it with that charset, Go keeps the bytes).

  So these are rejected: other `multipart/*` types; extra, duplicate or RFC 2231 (`boundary*`,
  `name*`, a lone `filename*`, or one that differs from `filename`) parameters; a preamble,
  leading CRLF, transport padding after a delimiter, bare LF line endings, `--B` in mid-line or
  after a bare LF; any other part header (`Content-Transfer-Encoding: quoted-printable` or
  `base64` included), folded or repeated headers, control bytes; empty names; part charsets such
  as `utf-16`, `utf-7` or `windows-1252`; an epilogue; a body with no close delimiter, unless the
  body was cut at `max_body_bytes` (or its read timed out or failed): then only the inspected
  prefix is judged.
  Known legitimate senders that are blocked: any client (every browser included) whose field name
  has a non-ASCII character, for example `<input name="имя">`, or whose file name ends in one, for
  example a Japanese file name with no ASCII extension (the last UTF-8 byte is also a shift_jis, gbk
  or big5 lead byte); uploads from a shift_jis, big5 or gbk page whose field or file name has a
  character with trail byte 0x5C (for example `表` or `ソ` in shift_jis), and browser uploads of a
  macOS or Linux file whose name contains `\` (Go reads a backslash as an escape, System.Web does
  not); Jersey (JAX-RS) file parts (`filename`, `modification-date` and `size` come before `name`);
  a form field (no file name) that starts with a UTF-8 byte-order mark, such as an Excel "CSV UTF-8"
  file sent with `curl -F 'csv=<file.csv'` or Python `files={'csv': (None, f)}`;
  Internet Explorer and IE mode (the client path in `filename` has backslashes); Go
  `mime/multipart`, Ruby `Net::HTTP` and Python `urllib3`/`requests` when a name contains `"` or `\` (they escape it with a
  backslash, which System.Web reads differently); and Apache HttpClient text parts with non-ASCII
  text in its default `ISO-8859-1` charset. If an application needs another multipart
  shape, set `log_only: true`, or have an administrator remove the module
  (`CrowdSecAppSecBouncer`) for that site or path in `applicationHost.config` (a `<location>` with
  `<remove>`) and protect it another way.
- Circuit breaker: if AppSec cannot be reached (connection refused or reset, name not resolved)
  5 times in a row, it is skipped for 10 s and `appsec_failure_action` applies. A refused
  loopback connect takes about 2 s on Windows (SYN retries); the module stops waiting at
  `appsec_timeout_ms`, and a deadline reached while still connecting counts as refused, so while
  the engine is stopped the requests that probe it (the first 5, then 5 every 10 s, plus any in
  flight with them) wait `appsec_timeout_ms` each (at most about 2 s). A connect cut by the deadline
  after an earlier call of the same request got an answer is a timeout. Timeouts and
  error statuses from AppSec fail only that request. Connection errors do not count while any
  AppSec call has timed out in the last 150 s: an engine swamped by slow requests can miss
  connects, and a client must not trip the breaker with timeouts. (Cancelled calls reset their
  connections, so they do not use up local ports: 0 TIME_WAIT after 12,800 cancels.)
- Out of memory or an internal error in the module also gets `appsec_failure_action` (503 when
  it blocks), not a silent pass. So does a request body that cannot be read (a read error, or the
  body ending before its `Content-Length`): the URI, headers and the part that arrived are still
  sent to AppSec and a 403 blocks; otherwise the failure action applies, since the part read is not
  the whole body. When the request continues, its body is put back first. If the body cannot be put back,
  the request gets 500 (also with `log_only: true`, since the application would see a truncated
  body), logged as event 1002 at most once a minute.
- If the module cannot start its AppSec client (`appsec_url` is not a valid URL, WinHTTP fails,
  or an internal error during start-up), every request gets `appsec_failure_action` (503 with
  `ban` and `log_only: false`), and event 1002 is logged at most once a minute. If the config file
  does not exist or has no `api_key`, there is no policy to apply: the module is **disabled and
  every request passes uninspected**; only event 1003 at app-pool start says so. Watch for it.
  If the file exists but cannot be read (still locked after a 2 s retry, access denied, or 1 MiB
  (1048576 bytes) or larger: error 13), its policy is unknown too: the default `passthrough`
  applies to every request, logged as event 1003 (with the error code) and event 1002 at most once
  a minute.
- AppSec redirects are never followed, and WinHTTP's automatic cookie handling is off (no
  cookies are stored from AppSec or added to calls). The client's own `Cookie` header is still
  forwarded to AppSec, like its other headers, so it can be inspected. A 3xx (or any status
  other than 200 and 403) from AppSec is an AppSec failure.
- `appsec_timeout_ms` bounds the whole AppSec call, not each step: the call runs asynchronously and
  is cancelled at the deadline (measured overshoot under 20 ms for a slow reader, a slow or dripped
  answer, a refused connect and an unreachable host). Up to v0.2.1 it was a WinHTTP per-phase timeout,
  which fires on a coarse timer and restarts with every byte: 200 ms waited about 4 s, 5000 ms 8 s, and
  a dripped answer had no bound. Each request waiting on AppSec holds an IIS worker thread for at most
  this long.
- AppSec's time grows with the body: with the CRS (Coraza, one desktop core) about 3-5 ms per KB
  of form, JSON or text (a 64 KB form 200-300 ms, 1 MB 3-4 s, so roughly 3-5 s per MB). On the live
  Server 2022 box (t3.large, CRS inband) a 1 MB form did not finish in 5 s (v0.3.0 at
  `appsec_timeout_ms: 5000` failed closed at `appsec_us` 5,029,563). A form near `max_body_bytes`
  above a few hundred KB needs a timeout of seconds (several per MB), or a smaller `max_body_bytes`.
  So any client can make AppSec exceed `appsec_timeout_ms` with a large enough body, and AppSec
  keeps working on it after the module gives up, so a small request queued behind such bodies times out
  too. Therefore, even with `passthrough` (and unless `log_only`), the request is blocked (403, event
  1002 `appsec timeout (fails closed)` or `appsec failure on a request over 16 KiB (fails closed)`):
  - on any AppSec timeout;
  - on any other failure (error status, unreachable, skipped by the circuit breaker, body read error,
    internal error) of a request that sends AppSec more than 16 KiB (its header block plus the body or
    form copy; `appsec_bytes` in the event).
  A stopped engine refuses the connection (not a timeout), so small requests still pass while it is
  down. The cost is availability: while AppSec is too slow, every request that times out is refused, and
  while it is down, larger requests (uploads, but also small posts with large cookies) are refused. Size
  `appsec_timeout_ms` for `max_body_bytes`: send a form of `max_body_bytes` (2x for a form with repeated
  names) through a test rule that blocks, read `appsec_us` in event 1000 and set the timeout well above
  it, or lower `max_body_bytes`. Event 1002 is logged at most once a minute (with a count).
- With the default `passthrough`, anyone who can make AppSec fail in another way than a timeout (an
  error status, for example) on a request of 16 KiB or less gets through uninspected. Watch event 1002,
  or use `ban`.
- Responses served from the http.sys kernel cache (static files) never reach the module.
- The module entry is locked (`lockItem`) in `applicationHost.config`, so a site's
  `web.config` cannot `<remove>` it. An administrator can still remove or unlock it.
- Every app pool on the server can read the config (and so the API key) through IIS_IUSRS.
  On shared hosting, any site's code can read the key, and can also hold the file open without
  sharing: every app pool that starts meanwhile cannot read it and passes requests uninspected
  (event 1003 with error 32, then event 1002). Do not rely on the module to protect co-hosted sites
  from each other's code.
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

On 2026-12-13, with IIS 10, ASP.NET 4.8 and CrowdSec 1.8.3:

- Windows 11, 64-bit and 32-bit app pools, HTTP/1.1 and HTTP/2.
- Windows Server 2022 (AWS EC2, [proof/aws-windows](proof/aws-windows)), 64-bit app pool, HTTP/1.1
  and HTTP/2 over TLS: the same blocks as on Windows 11, including a body that arrives after
  10 s, path tricks (`\`, dot segments, leading `//`), `%u` in the query and non-ASCII header
  bytes. http.sys itself rejects `%u` and control bytes in the path with 400 before any module runs.
  `uninstall.ps1` removed the locked module registration and the DLL; the site kept serving.
- Retest on a fresh Windows Server 2022 instance after the security review rounds, using the CI build
  of PR #9 (`a1a5ece`). Over TLS from outside:
  - **Passed:** a plain GET, a form POST, a browser-shaped multipart upload and an empty multipart
    form (200).
  - **Blocked (403):**
    - the CVE-2019-7276 body rule, sent urlencoded, `%u`-encoded and as multipart;
    - non-canonical multipart: a preamble, `filename*`, LF-only line endings, a part charset, a
      non-ASCII field name and `multipart/mixed`;
    - an `ibm037` charset, a UTF-16 BOM body, a gzip-encoded body and a client
      `X-Crowdsec-Appsec-Ip` header.
  - **Stalled body:** the client sent 3 bytes and stopped. The URI was still inspected and blocked
    (event 1000, `body=read-stopped-at-3-bytes`). IIS dropped the connection after 120 s without
    sending a response.

  On the server:
  - **Re-running `install.ps1 -Enforce`** over the existing install: exit 0, with nothing changed.
  - **A failure forced inside the install transaction:** exit 1 and a clean rollback. The DLL,
    config, module registration and scheduled task were byte-identical afterwards, and blocking
    kept working.
  - **`uninstall.ps1`:** removed the registration, both DLLs, the `.bak` files, the IIS config
    backups, the task, the Event Log and the install folder. It kept the config and the bouncer key.
  - **`uninstall.ps1 -RemoveConfig`:** then removed the config and the bouncer key. No w3wp still
    held the DLL, and IIS kept serving throughout.
- v0.3.0 on a fresh Windows Server 2022 instance (AWS EC2, t3.large) on 2026-12-15, with CrowdSec
  AppSec and the CRS inband rules, using the CI build of `38c69ad` (attested, hashes checked on the
  box). The [proof/aws-windows](proof/aws-windows) runner covers WebForms, `.ashx`, ASMX, WCF, MVC 5
  and ASP.NET Core on 64-bit and 32-bit pools:
  - **Parser differentials** (Content-Type spellings, charsets, repeated names, `Request.Params`
    query+form+cookie joins, oversized form copies) are blocked, and clean requests to every app pass.
  - **Timeouts end at the deadline:** a 1 MB form at `appsec_timeout_ms` 200 failed closed at
    `appsec_us` 205,339 (v0.2.1: about 4 s); at 5000, at 5,029,563 (v0.2.1: 8.0 s). Six slow
    1 MB forms at once were all blocked within 641 ms.
  - **`log_only`** let the blocked cases it was tested with through and logged them (events 1001
    and 1002).
  - Event 1003 appears for `appsec_url` `http://localhost:7422/` and not for the default IP.
  - Not measured: AppSec's 431 for oversized headers (http.sys resets the connection first).

Windows Server 2012 / 2012 R2 are untested (AWS no longer offers images).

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
AppSec header building, verdict mapping) and `test_appsec.exe` (the AppSec call against local
stand-ins that read slowly, answer late, drip the answer, refuse or never answer: each call must end
by its deadline plus 100 ms and keep its error) for each architecture.

```powershell
.\tests\check-scripts.ps1
```

Checks that the install scripts parse and that `install.ps1` passes appcmd its arguments intact
(needs `python` on PATH as a stand-in for appcmd); `-Lint` adds PSScriptAnalyzer.
`.\tests\check-binary.ps1` verifies the DLL hardening (CFG, ASLR, DEP, CET, EH continuation,
static CRT) with dumpbin.

`tests\fuzz\fuzz.cmd` builds `out\fuzz\fuzz_logic.exe`, a libFuzzer + ASan harness (x64, MSVC
`/fsanitize=fuzzer`) over every request-parsing function in `src\logic.cpp`; the first input byte
picks the function. Run it on a copy of the seed corpus, which libFuzzer adds new inputs to:
`xcopy /e /i tests\fuzz\corpus out\fuzz\run` then
`out\fuzz\fuzz_logic.exe -dict=tests\fuzz\fuzz.dict -max_total_time=60 -timeout=10 out\fuzz\run`. A crash
is written as `crash-<sha1>` in the current folder; pass that file to the exe to reproduce it.
CI fuzzes for 5 minutes on pull requests, pushes to main and `v*` tags (not a required check, and
releases do not wait for it).

CI, all actions pinned to commit SHAs, with least-privilege tokens:

| Workflow | Enforces |
|---|---|
| `ci.yml` | build + unit tests (x64, x86); 5-minute libFuzzer run (not required yet); hardening check on the uploaded DLLs; SHA256SUMS; PSScriptAnalyzer and script checks under PowerShell 7 and 5.1; gitleaks over the full history; build provenance attestation on `main` and `v*` tags; GitHub Release for `v*` tags |
| `codeql.yml` | CodeQL `security-extended` for C/C++ and for the workflows, results in code scanning |
| `workflow-lint.yml` | actionlint (with shellcheck) and zizmor on workflow changes |
| `scorecard.yml` | OpenSSF Scorecard on pushes to main, branch-protection changes, weekly and on demand; results published to scorecard.dev (badge above), not to code scanning |

Dependabot keeps the pinned actions current, waiting 7 days after each release.

Integration tests (IIS + CrowdSec, see [Tested](#tested)) are manual: they need admin rights and
a local CrowdSec AppSec engine.

## License

MIT. Prior art: the IIS module of [ModSecurity v2](https://github.com/owasp-modsecurity/ModSecurity/tree/v2/master/iis).
