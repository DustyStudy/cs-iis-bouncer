# Configuration

Events and what to alert on are in [Event log](how-it-works.md#event-log).

- [Settings](#settings)
- [Overrides](#overrides)

## Settings

`C:\ProgramData\CrowdSec\bouncers\crowdsec-iis-bouncer.yaml`, plain `key: value` lines. Changes apply
when the app pools recycle; then run `install.ps1` again, which renews
[the copy](how-it-works.md#config-file-and-its-copy) the module uses when it cannot read the file. The file holds the API key and is readable by every app pool (IIS_IUSRS);
see [Deployment and trust](limits.md#deployment-and-trust) for its permissions.

| Key | Default | Meaning |
|---|---|---|
| `appsec_url` | `http://127.0.0.1:7422/` | AppSec endpoint. Use the IP address of AppSec's `listen_addr`, not a host name: a name is resolved per connection and its addresses tried in turn (`localhost` tries `::1` first; a refused connect takes about 2 s, past the timeout, so AppSec is never reached). The module logs event 1003 at start for a name. |
| `api_key` | (required) | Bouncer key from `cscli bouncers add`. Without it the module is **disabled and every request passes uninspected**. |
| `appsec_timeout_ms` | `200` | The deadline (10-60000) of an AppSec call: waiting for a place, connect, sending, and the answer. An ordinary request takes one call. Some take more, and a few of these [get a new deadline](how-it-works.md#calls-and-deadlines). A request that times out is blocked, so [size it for `max_body_bytes`](limits.md#timeouts-and-body-size). |
| `appsec_failure_action` | `ban` | What happens when AppSec fails and `log_only` is off: `ban` blocks, `passthrough` lets small requests through uninspected. Timeouts and failures of requests over 16 KiB block either way. Up to v0.4.0 the default was `passthrough`; a config that names a value keeps it. |
| `log_only` | `true` | `true` logs verdicts only; `false` blocks. |
| `max_body_bytes` | `65536` | How much of each request body is inspected (0-16777216; 0 = none). Above 10 MiB, raise AppSec's `max_body_size` to at least this. Larger values also [cost memory](limits.md#concurrency-and-memory), which matters most for 32-bit app pools. |
| `body_limit_action` | `log` | A body longer than `max_body_bytes` whose inspected part is clean: `pass`, `log` (event 1006) or `block`. Padding hides a payload past the limit, so set `block` when you set `log_only: false`, and allow larger uploads for their path with an override (a larger `max_body_bytes` needs a higher `appsec_timeout_ms` too). A new config written with `install.ps1 -Enforce` has `block`; an existing config is not changed. |
| `log_query` | `names` | Query strings in events: `full`, `names` (values shown as `...`) or `none`. |
| `trusted_proxies` | (none) | Comma-separated addresses or CIDR ranges of your load balancers. Only requests from these get their client IP from `client_ip_header`. |
| `client_ip_header` | `X-Forwarded-For` | The header those proxies append the client address to. |
| `appsec_routines` | `0` (off) | The `routines` of your AppSec (0-1024; 1 if it has none), divided by the number of protected worker processes. One client then gets only [a part of them](how-it-works.md#sharing-appsec). install.ps1 fills it in when it can read it. Change it together with `routines`: too high and requests of one client queue up in AppSec again, too low and requests wait for nothing. |
| `max_concurrent_bodies` | `32` | Requests that send AppSec more than 16 KiB of body and may be inspected at once, per worker process (1-1000). Past it they get 503. |
| `max_concurrent_bodies_per_client` | `8` | The most for one client address; an IPv6 /48 gets at most twice that once half of all places are taken, and a client's share shrinks while others hold many places. Behind a proxy, set `trusted_proxies`, or all clients share this. |
| `override` | (none) | Repeatable. Other settings for one site or path, see below. |

## Overrides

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
What each one gives up: [How it works](how-it-works.md#overrides).

`appsec_timeout_ms` cannot be overridden. The third line above needs it at several seconds for the whole server: at
200 ms, form, JSON and text bodies of a few hundred KB time out and are blocked
([sizing](limits.md#timeouts-and-body-size)).

A line the module cannot read is logged (event 1003) and ignored, so check a hand-edited file first:

```powershell
.\scripts\install.ps1 -ValidateConfig
```
