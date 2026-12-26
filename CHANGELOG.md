# Changelog

What changed for someone who upgrades. Downloads, and versions before v0.5.0, are on the
[releases page](https://github.com/DustyStudy/cs-iis-bouncer/releases).

## v0.5.2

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

## v0.5.1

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

## v0.5.0

**Upgrade from v0.4.0:**

1. If you block already, set `log_only: true` first. AppSec now also gets rewritten URLs, more spellings of names, and
   JSON or XML under other types, so its rules can match more.
2. Run the new `install.ps1`. It stops when others can change CrowdSec's files, when a line in the config is invalid, or
   when something other than the CrowdSec service has AppSec's port, and says what to do. Restart the server when it says
   that it locked CrowdSec's folder.
3. A kept config keeps its values, and v0.4.0 wrote `appsec_failure_action: passthrough`. Set it to `ban`, and
   `body_limit_action` to `block`. Give AppSec more `routines` and set `appsec_routines` to match.
4. Watch the events, then [switch to blocking](docs/installation.md#4-switch-to-blocking).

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
