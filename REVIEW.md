# Review guide

For Claude Code Review and `/code-review` on this repo. The bouncer is a native IIS module (C++,
`src/`) that sends each request to CrowdSec AppSec and returns 403 on a ban, plus the PowerShell
installer (`scripts/`). The worst failure is a request that AppSec would ban reaching the app.

## Important

Report these as Important, each with file and line evidence and the request or input that triggers it:

- **Bypass:** a request that reaches the app without AppSec seeing what ASP.NET or IIS will act on:
  a path, header, query, form, cookie, charset, Content-Type or body form that the module normalizes,
  skips or truncates differently from how IIS or ASP.NET parses it. Past fixes: backslash and `%u`
  cooked-path bypasses and the non-ASCII header bypass (#3, #4), Content-Type bypasses of the JSON/XML
  normalization (#17), form, charset and parameter-pollution gaps (#18), the ASP.NET handler path for
  PATH_INFO requests (#30, #31).
- **Fail-open:** an AppSec failure (error status, unreachable, timeout, circuit breaker, body read
  error, init or config error) that lets a request through where the documented policy blocks it:
  `appsec_failure_action: ban`, any timeout, or any failure when more than 16 KiB (header block plus
  body or form copy) is sent to AppSec (`FailureBlocks`, `src/logic.h`). In `log_only` nothing blocks
  by design; passthrough of small requests under `passthrough` is intended. Also a new path where a missing or bad config disables the module
  silently. Past fixes: fail-closed init and body read errors (#9), fail closed on timeouts and
  large-request failures (#22), one deadline for the whole AppSec call (#23).
- **Memory safety** in `src/`: out-of-bounds reads or writes, use-after-free, integer overflow in a
  size or length, unchecked IIS or WinHTTP buffer lengths, a data race between request threads, or a
  lock held across a blocking call. The module runs inside every IIS worker process.
- **Installer and config trust:** `scripts/install.ps1` or `uninstall.ps1` accepting a config or
  folder that non-admins own or can write, a link, a path built from the environment instead of HKLM,
  or a key written where app pools or logs expose it. Past fixes: #27, #33, #34, #35.
- **Release integrity:** release artifacts that are not built by `ci.yml` from a tag on main, lose the
  `SHA256SUMS` check or the build provenance attestation, or a binary that loses a hardening flag
  checked by `tests/check-binary.ps1` (CFG, ASLR, DEP, CET, /GS, static CRT).
- **Workflow hardening weakened:** an action not pinned to a full commit SHA, a job without
  `harden-runner`, broader `permissions`, `persist-credentials` turned on, a `pull_request_target`
  trigger, untrusted input in a `run:` block, or a required job renamed or given an `if:` that can skip it.
- **Weaker checks:** any change that makes `scripts/check.sh`, `build.cmd`, the unit tests, the fuzz
  harness, `tests/check-*.ps1` or the live test (`live-test.yml`, `proof/aws-windows/run-tests.ps1`)
  check less. A passing check never ends the review of what the code does.

## Not findings

- Lockfiles, `tests/fuzz/corpus/`, `docs/social-preview.png` and other binary files.
- What the tools report themselves (actionlint, shellcheck, PSScriptAnalyzer, CodeQL, gitleaks,
  zizmor). Review the behaviour they cannot see.
- Style that `build.cmd` (`/W4 /WX`) or PSScriptAnalyzer accepts.
- Limits already documented in `docs/limits.md`, unless the change makes them worse.

## Nits

Report at most 5 nits per review, and only when there is no Important finding left to fix.
