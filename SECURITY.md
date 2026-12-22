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
| `v0.5.x` and `main` | yes |
| anything older | no |

## Security model you should know about

- **What happens when AppSec fails** depends on `appsec_failure_action`, once `log_only` is off. With
  `ban` (the default after v0.4.0, and what `install.ps1` writes) an AppSec outage or a rejected API
  key blocks every request. With `passthrough` (the default up to v0.4.0, kept in configs that name
  it) requests of 16 KiB or less go through uninspected during an outage; a timeout, and any failure
  of a larger request, still blocks.
  The daily `CrowdSec hub upgrade` task that `install.ps1` creates (unless `-NoHubTask`) restarts
  CrowdSec when the hub changed, which is such an outage: about 20 s in our tests. It starts at a
  random time between 03:00 and 07:00, but an attacker who keeps sending a request AppSec blocks can
  notice when it passes. Only `ban` closes that window. The task tests the new config (`crowdsec -t`)
  every night, also when nothing changed, restarts only with a config that loads, kills CrowdSec if it does not
  stop within 60 s, and logs event 1005 if any step fails, or if others can change CrowdSec's `config` or `hub`
  files (it then does nothing).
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
- **It starts in `log_only: true`**: the module blocks nothing until you turn that off. CrowdSec can
  still ban a client's IP for its AppSec hits, and other bouncers enforce that.
- An `override` with `off`, `log_only`, `allow` or a lower body limit weakens protection for its site or
  path on purpose. It is matched on the path IIS decoded; when the URL was sent in another form (dot
  segments, `%u` escapes, a `;` or `%2F` that can lead to another folder), a path override that weakens a
  setting does not apply.
- `trusted_proxies` decides whose `X-Forwarded-For` is believed. List only your own proxies, and make
  sure clients cannot reach IIS except through them if you rely on it.
- When 32 request bodies (or 8 from the same IPv4 address or IPv6 /64) are already being read, or, above
  16 KiB, being inspected, further requests with a body get 503 (in `log_only` mode they pass
  uninspected). Both numbers can be configured. A few clients cannot hold all places, but enough addresses
  with stalled uploads can.
- One client sending requests that are slow to inspect can make AppSec time out for others: see
  [docs/limits.md](docs/limits.md#timeouts-and-body-size).
- The AppSec listener is not authenticated: while CrowdSec is stopped, any local process can take its port, read
  every request with the API key, and allow them all. See [docs/limits.md](docs/limits.md#deployment-and-trust).
- It is a mitigation, not a patch. It cannot see attacks on http.sys itself, responses served from
  the kernel cache, query strings made by URL Rewrite (or ARR) rules, or anything past the first
  `max_body_bytes` of a request body (event 1006; `body_limit_action: block` refuses
  those, and is what `install.ps1 -Enforce` writes into a new config). See [docs/limits.md](docs/limits.md).
- The config file holds the CrowdSec bouncer API key. Every IIS app pool on the server can read it.
- Release DLLs are built by CI with Control Flow Guard, ASLR, DEP, CET shadow-stack compatibility
  (x64) and a static CRT, and CI checks those flags on every build. Builds pushed to `main` and
  `v*` tags come with a SHA256SUMS file and a GitHub build provenance attestation; `v*` tags are
  also published as a GitHub Release, whose zip and SBOM are attested too, after the fuzz run on that commit and
  the live test of those DLLs passed. Pull request runs (forks included) are never attested, so
  do not install DLLs from an Actions run artifact. Verify the release zip before you unzip it (it also
  holds the install script you run as administrator), pinned to this repository's CI workflow, the ref it
  was built from (`refs/tags/<tag>` for a release, `refs/heads/main` for a `main` build) and a
  GitHub-hosted runner. The zips of v0.4.0 and older are not attested: verify both DLLs with the same
  command, as [README.md](README.md#2-get-the-module) shows:

  ```
  gh attestation verify <zip> --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
  ```
