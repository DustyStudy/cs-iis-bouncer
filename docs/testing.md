# Testing

- [Build and unit tests](#build-and-unit-tests)
- [Fuzzing](#fuzzing)
- [CI](#ci)
- [Live test results](#live-test-results)

## Build and unit tests

```powershell
.\build.cmd
```

Builds `out\x64` and `out\x86` (`/MT`, `/guard:cf`) and, for each architecture, runs the tests below. `build.cmd x64` or
`build.cmd x86` does only that one, so the two can run at the same time.

- `test_logic.exe`: config parsing, overrides, client IP, event text, AppSec header building, the copies and other
  readings of query and body, every local check, verdict mapping.
- `test_appsec.exe`: the AppSec call against local stand-ins that read slowly, answer late, drip
  the answer, refuse or never answer. Each call must end by its deadline plus 250 ms and keep its
  error, also when it is given up while AppSec still works on it. Also the parts of module.cpp that need no IIS
  (`src/module_logic.h`): body reads and their limits, body slots, order and deadlines of several calls, when a
  rewritten URL is asked about, the config copy, the event 1006 budget, method spelling, and the sharing of AppSec: a
  stand-in engine with 8 runners on 2 CPUs is attacked from several addresses.

```powershell
.\tests\check-scripts.ps1
```

Checks the install scripts without admin rights, IIS or CrowdSec: they parse, `install.ps1` passes appcmd its arguments
intact (needs `python` on PATH as a stand-in for appcmd), and functions of both scripts and the hub script run against
stand-ins; `-Lint` adds PSScriptAnalyzer.

```powershell
.\tests\check-binary.ps1
```

Verifies the DLL hardening (CFG, ASLR, DEP, CET, EH continuation, static CRT) with dumpbin, and that the DLLs
carry the version in `src/version.h`.

`bash scripts/check.sh` runs the fast portable checks (actionlint and shellcheck); it needs both on
`PATH`. The build and every Windows check run in CI.

## Fuzzing

`tests\fuzz\fuzz.cmd` builds `out\fuzz\fuzz_logic.exe`, a libFuzzer + ASan harness (x64, MSVC
`/fsanitize=fuzzer`) over every request-parsing function in `src\logic.cpp`; the first input byte
picks the function. Run it on a copy of the seed corpus, which libFuzzer adds new inputs to:

```powershell
xcopy /e /i tests\fuzz\corpus out\fuzz\run
out\fuzz\fuzz_logic.exe -dict=tests\fuzz\fuzz.dict -max_total_time=60 -timeout=10 out\fuzz\run
```

A crash is written as `crash-<sha1>` in the current folder; pass that file to the exe to reproduce
it. CI fuzzes for 5 minutes on pull requests, pushes to main and `v*` tags (a required check
on pull requests; releases wait for it too).

## CI

All actions are pinned to commit SHAs, with least-privilege tokens. Dependabot keeps the pinned
actions current, waiting 7 days after each release.

| Workflow | Enforces |
|---|---|
| `ci.yml` | Build + unit tests (x64, x86); 5-minute libFuzzer run; hardening and version check on the uploaded DLLs; SHA256SUMS; the release zip and SBOM; PSScriptAnalyzer and script checks under PowerShell 7 and 5.1; gitleaks over the full history; build provenance attestation on `main` and `v*` tags; GitHub Release for `v*` tags, after the live test and the fuzz run, only for a tag on `main` whose version matches README, `src/version.h` and SECURITY.md. |
| `codeql.yml` | CodeQL `security-extended` for C/C++ and for the workflows, results in code scanning. |
| `live-test.yml` | Live test on `windows-2022` and `windows-2025` runners: IIS + ASP.NET, CrowdSec 1.8.3 with AppSec, `install.ps1 -Enforce`, the [proof/aws-windows](../proof/aws-windows) test apps and `run-tests.ps1` (any FAIL fails the job; tests 27/CSK, a CrowdSec-side service-stop hang, only warn), install-path hardening (SYSTEM hub task, System32-only PATH, locked ACLs, Event Log access; a file others can change in CrowdSec's config folder stops the hub task, install.ps1 and `uninstall.ps1 -RemoveConfig`), config trust (a writable or linked config is refused), module lock against a folder `web.config`, then `uninstall.ps1` with and without `-RemoveConfig` leaving nothing behind. On manual dispatch, on pull requests that change code, scripts or the test kit (on others `Live test result` passes without it), and from `ci.yml` for `v*` tags (the release waits for it). |
| `load-test.yml` | [`load-test.ps1`](../proof/aws-windows/load-test.ps1) on a `windows-2025` runner, weekly, on manual dispatch and when the test itself changes: 8 and 64 clients at once (no attack may pass, the worker must not restart; reports the added latency), CrowdSec frozen for 80 s (every request blocked at the deadline, event 1008 after about 60 s, recovery), and a soak run (60 minutes, 5 on pull requests) that fails when the worker's memory or handles keep growing. Not a release gate. Clients, IIS and CrowdSec share one machine, so the latency is no production figure. |
| `workflow-lint.yml` | actionlint (with shellcheck) and zizmor on every pull request, and on `.github/`, `.claude/` and `scripts/check.sh` changes on `main`. |
| `scorecard.yml` | OpenSSF Scorecard on pushes to main, branch-protection changes, weekly and on demand; results published to scorecard.dev, not to code scanning. |

Integration tests (IIS + CrowdSec) run in `live-test.yml` on GitHub's Windows Server runners, and
by hand on the AWS proof stack. Results of the manual runs are below.

## Live test results

### v0.5.2 on Windows Server 2022 and 2025 runners (2026-12-26)

The same test as for v0.5.1: 214 PASS, 0 FAIL on each
([PR 56](https://github.com/DustyStudy/cs-iis-bouncer/pull/56)). The fixes in v0.5.2 have unit and script tests, but
no rows of their own in this test.

### v0.5.1 on Windows Server 2022 and 2025 runners (2026-12-26)

The same test with the rows added since v0.5.0 (classic ASP's decoding and form types, a blocked `HEAD`): 214 PASS,
0 FAIL on each ([PR 54](https://github.com/DustyStudy/cs-iis-bouncer/pull/54)). The figures below are from v0.5.0.

### v0.5.0 on Windows Server 2022 and 2025 runners (2026-12-23)

[`live-test.yml`](../.github/workflows/live-test.yml) on GitHub-hosted runners with 4 CPUs, CrowdSec 1.8.3 and the CRS
([PR 46](https://github.com/DustyStudy/cs-iis-bouncer/pull/46) links the runs). A version is released only after the same
test passes on its tag. Shown on both servers:

- **Body reads:** 200 stalled bodies end after 10 s without more IIS threads, 32 uploads of 16 MiB at once arrive whole,
  and a paused upload finishes beside three slow clients.
- **Changed URLs:** AppSec sees the target of `RewritePath`, a default document, and a raw non-ASCII query as sent.
- **Other readings:** cookies as classic ASP and PHP read them, JSON, XML and SOAP under other types, and no block for the
  ordinary forms, JSON, XML, SAML and cookies in block 39.
- **Installer:** the registry copy of the config applies when the file is not trusted, the port guard keeps an
  administrator off CrowdSec's port, the locked folders still take rule updates, a long path or a link that leads out
  stops the installer and the hub task, and uninstall removes all of it.
- **One client that floods AppSec** (12 connections with slow 60 KB forms, 3 runs for each figure): with 8 routines, five
  other visitors waited 6 ms (median) and 182 to 190 ms (95th percentile). Without `appsec_routines` they waited about
  520 ms and some were refused.

Not measured: the URL Rewrite module and ARR themselves (not on the runners), PHP before 7.4.11, 2 CPUs or fewer, more
than 4 CPUs, a remote AppSec, and several worker processes under load.

With the default `appsec_timeout_ms` of 200, a harmless 60 KB JSON body as `text/plain` was refused in some runs, because
AppSec took 240 to 260 ms on these runners. Run with `log_only: true` first and
[set the timeout](limits.md#timeouts-and-body-size) for your server.


### Port guard probe on Windows Server 2022 and 2025

A test program ran the guard's own code against real Windows filters, as a user, an administrator and SYSTEM:

- Without the guard, all 9 ways to listen on the port worked for a user and for an administrator. With it, all 9 were
  refused for both, and for another program that runs as SYSTEM.
- The permitted program, as SYSTEM, listened on `127.0.0.1`, `0.0.0.0` and `::1`, and a user got its answer. UDP and the
  next port were not affected.
- A user could not remove the guard. After its removal everything was as before.
- A socket bound to the port before the guard could still listen. On Server 2022 it got no connection, and while it was
  open the permitted program could not take the port. Neither was measured on 2025.

### v0.4.0 on Windows Server 2022 and 2025 runners (2026-12-17)

[`live-test.yml`](../.github/workflows/live-test.yml) on GitHub-hosted `windows-2022` and `windows-2025`
([PR 38 run](https://github.com/DustyStudy/cs-iis-bouncer/actions/runs/50136765405)):

- Kit: Server 2022 PASS=56, Server 2025 PASS=57, plus 1 SKIP (test 9, HTTP/2 trailers) and 5 OBSERVE each.
  The only FAILs were tests 27/CSK on 2022 and CSK on 2025: the CrowdSec service hangs on stop and is killed (CrowdSec-side; reported as a warning).
- Install hardening: hub task as SYSTEM with a System32-only PATH, locked ACLs on config, install folder and hub script, Event Log CustomSD.
- Config trust: a Users-writable config and a symlinked config are both refused (event 1003, error 1307).
- Module lock: `<remove>` and `<clear/>` in a folder web.config do not drop the module.
- Uninstall with and without `-RemoveConfig` leaves no files, task, Event Log key or globalModules entry.
- Not covered on runners: HTTP/2, the 431 for oversized headers (OBSERVE), and lane-4 probes 1-3.

### v0.3.0 on Windows Server 2022 (2026-12-15)

A fresh AWS EC2 instance (t3.large) with CrowdSec AppSec and the CRS inband rules, using the CI
build of `38c69ad` (attested, hashes checked on the box). The [proof/aws-windows](../proof/aws-windows)
runner covers WebForms, `.ashx`, ASMX, WCF, MVC 5 and ASP.NET Core on 64-bit and 32-bit pools.

- **Parser differentials** (Content-Type spellings, charsets, repeated names, `Request.Params`
  query+form+cookie joins, oversized form copies) are blocked, and clean requests to every app pass.
- **Timeouts end at the deadline:** a 1 MB form at `appsec_timeout_ms` 200 failed closed at
  `appsec_us` 205,339 (v0.2.1: about 4 s); at 5000, at 5,029,563 (v0.2.1: 8.0 s). Six slow 1 MB
  forms at once were all blocked within 641 ms.
- **`log_only`** let the blocked cases it was tested with through and logged them (events 1001 and
  1002).
- Event 1003 appears for `appsec_url` `http://localhost:7422/` and not for the default IP.
- Not measured: AppSec's 431 for oversized headers (http.sys resets the connection first).

### Security-review retest on Windows Server 2022

A fresh instance after the security review rounds, using the CI build of PR #9 (`a1a5ece`). Over
TLS from outside:

- **Passed (200):** a plain GET, a form POST, a browser-shaped multipart upload and an empty
  multipart form.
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
- **A failure forced inside the install transaction:** exit 1 and a clean rollback. The DLL, config,
  module registration and scheduled task were byte-identical afterwards, and blocking kept working.
- **`uninstall.ps1`:** removed the registration, both DLLs, the `.bak` files, the IIS config
  backups, the task, the Event Log and the install folder. It kept the config and the bouncer key.
- **`uninstall.ps1 -RemoveConfig`:** then removed the config and the bouncer key. No w3wp still held
  the DLL, and IIS kept serving throughout.

### First round (2026-12-13)

IIS 10, ASP.NET 4.8 and CrowdSec 1.8.3:

- Windows 11, 64-bit and 32-bit app pools, HTTP/1.1 and HTTP/2.
- Windows Server 2022 (AWS EC2, [proof/aws-windows](../proof/aws-windows)), 64-bit app pool,
  HTTP/1.1 and HTTP/2 over TLS: the same blocks as on Windows 11, including a body that arrives
  after 10 s, path tricks (`\`, dot segments, leading `//`), `%u` in the query and non-ASCII header
  bytes. http.sys itself rejects `%u` and control bytes in the path with 400 before any module runs.
  `uninstall.ps1` removed the locked module registration and the DLL; the site kept serving.

| Check | `log_only: false` | `log_only: true` |
|---|---|---|
| CrowdSec hub NemesIIS test request | 403 from the module (event 1000) | Passes the module (event 1001); ASP.NET itself then answers 400 |
| `iisstart.htm`, `default.aspx`, cookieless `(S(...))` URL | 200 | 200 |
| POST 1 KB / 100 KB / 100 KB chunked to an ASP.NET page | 200, page receives all 1024 / 102400 / 102400 bytes | Same |
| Double-encoded NemesIIS variant (missed by the CrowdSec rule) | 404.11 from IIS request filtering | Same |

Added latency per request, local AppSec, 200 requests each: about 2 ms on average (static file
1.83 → 3.52 ms, ASP.NET page 2.30 → 4.58 ms).

ASP.NET's cookieless-session filter removes `(X(...))` from the URL before this module sees it, so
AppSec gets the URI without that segment. The hub NemesIIS rule still matched.

Windows Server 2012 / 2012 R2 are untested (AWS no longer offers images).
