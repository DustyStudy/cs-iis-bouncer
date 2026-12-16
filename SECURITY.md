# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository ([report here](https://github.com/DustyStudy/cs-iis-bouncer/security/advisories/new); private vulnerability reporting).
Do not open a public issue for a vulnerability.

Include what you found, how to reproduce it, and the version (commit) you tested. You will get an
answer within 7 days. Fixes for confirmed issues are released as soon as they are ready, and you
are credited in the advisory unless you ask not to be.

In scope: the IIS module (`src/`), the install and uninstall scripts (`scripts/`) and the build
and release pipeline (`.github/`). Bypasses of a CrowdSec rule itself belong to
[crowdsecurity/hub](https://github.com/crowdsecurity/hub); bugs in the AppSec engine belong to
[crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec).

## Supported versions

| Version | Supported |
|---|---|
| `v0.3.x` and `main` | yes |
| anything older | no |

## Security model you should know about

- **It fails open by default.** With the default `appsec_failure_action: passthrough`, requests go
  through uninspected whenever the CrowdSec AppSec engine is down, slow (past
  `appsec_timeout_ms`) or rejects the API key. Set `appsec_failure_action: ban` if you prefer
  failing closed (an AppSec outage then blocks every request).
  The daily `CrowdSec hub upgrade` task that `install.ps1` creates restarts CrowdSec when the hub
  changed, which is such an outage: about 20 s in our tests. It starts at a random time between
  03:00 and 07:00, so the outage has no fixed hour, but an attacker who keeps sending a request
  AppSec blocks can notice when it passes. Only `ban` closes that window. The task tests the new
  config (`crowdsec -t`) before restarting and logs event 1005 if the test fails or CrowdSec does
  not come back.
  With `ban`, the same applies when the module cannot start its AppSec client (bad `appsec_url`,
  WinHTTP failure) and when a request body cannot be read (read error, a body that ends before its
  `Content-Length`, or an allocation failure; the URI, headers and the part that arrived are still
  inspected first, and a ban from AppSec blocks). A missing or unreadable
  config file, or a missing `api_key`, means no policy: every request passes uninspected, and
  an error event (1003, with the error code) at app-pool start tells you (an unreadable one also
  logs event 1002 at most once a minute). Any app pool can read the config, so any site's code can
  hold it open without sharing and make app pools that start meanwhile pass everything.
- A request whose body cannot be put back after inspection gets 500, also in `log_only` mode.
- A request body not fully received within 10 s is inspected as far as it arrived; if AppSec allows
  it, the client gets 408 in enforce mode (in `log_only` mode it passes). `appsec_failure_action`
  does not change this 408; it applies only if the AppSec call itself fails.
- **It starts in `log_only: true`**: nothing is blocked until you turn that off.
- When 32 request bodies (or 8 from the same IPv4 address or IPv6 /64) are already being read,
  further requests with a body get 503 (in `log_only` mode they pass uninspected).
- It is a mitigation, not a patch. It cannot see attacks on http.sys itself, responses served from
  the kernel cache, query strings made by URL Rewrite (or ARR) rules, or anything past the first
  `max_body_bytes` of a request body. See [docs/limits.md](docs/limits.md).
- The config file holds the CrowdSec bouncer API key. Every IIS app pool on the server can read it.
- Release DLLs are built by CI with Control Flow Guard, ASLR, DEP, CET shadow-stack compatibility
  (x64) and a static CRT, and CI checks those flags on every build. Builds pushed to `main` and
  `v*` tags come with a SHA256SUMS file and a GitHub build provenance attestation; `v*` tags are
  also published as a GitHub Release. Pull request runs (forks included) are never attested, so
  do not install DLLs from an Actions run artifact. Verify each DLL pinned to this repository's
  CI workflow, the ref it was built from (`refs/tags/<tag>` for a release, `refs/heads/main` for a
  `main` build) and a GitHub-hosted runner:

  ```
  gh attestation verify <dll> --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
  ```
