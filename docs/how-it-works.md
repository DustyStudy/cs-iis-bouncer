# How it works

This page explains what the module sends to CrowdSec AppSec and why. For the short version see the
[README](../README.md); for what it cannot do see [Limits](limits.md).

- [Request flow](#request-flow)
- [Verdicts](#verdicts)
- [Sharing AppSec](#sharing-appsec)
- [When AppSec or the module fails](#when-appsec-or-the-module-fails)
- [Event log](#event-log)
- [URI normalization](#uri-normalization)
- [Request bodies](#request-bodies)
- [Content-Type normalization](#content-type-normalization)
- [Charsets](#charsets)
- [Content-Encoding](#content-encoding)
- [Reserved `X-Crowdsec-Appsec-*` headers](#reserved-x-crowdsec-appsec--headers)
- [Overrides](#overrides)
- [Config file and its copy](#config-file-and-its-copy)
- [Port guard](#port-guard)

## Request flow

A native IIS module (C++, no .NET dependency) hooks `RQ_BEGIN_REQUEST` at priority `FIRST`, so it
runs before URL Rewrite site and application rules, authentication and ASP.NET. For each request it calls the
CrowdSec AppSec engine ([protocol](https://docs.crowdsec.net/docs/appsec/protocol)) with the client
IP, raw URI, host, verb, user agent, HTTP version, the client's headers and (up to
`max_body_bytes`) the request body.

The client IP is the TCP peer unless that peer is in `trusted_proxies`. Then it is the last address in
`client_ip_header` that is not itself a trusted proxy: entries to the left of it come from the client
and are never used. An entry that is not an IP address ends the search at the proxy that sent it.

### Reading the body

The body is read asynchronously, so a client that stalls holds no IIS thread and no inspection slot. A read ends 10
to 10.5 s after it started. The part that arrived is then inspected as usual (a 403 blocks); if it passes, the client
gets 408 (with `log_only: true` the request continues). The buffer starts at 16 to 32 KiB and doubles as data arrives, so
a large `Content-Length` alone costs little. A request that sends AppSec more than 16 KiB of body takes a slot
(`max_concurrent_bodies`) once its body is complete, and keeps it until AppSec has answered. As slots run out, a
client's share shrinks: it may take another while it holds less than half of the free ones, and once half are taken an
IPv6 /48 gets at most twice the per-client number, and not over half of the slots unless one client may.
[What this does not cover](limits.md#concurrency-and-memory).

### Paths

When IIS's decoded path differs from the raw one (for example `%u002E`, `\`, `..`), AppSec is also asked about the
decoded path, shown as `cooked_uri`.

When the decoded path has more after a segment ending in a handler extension (`.aspx`, `.asmx`,
`.ashx`, `.axd`, `.svc`, `.cshtml`, `.vbhtml`, `.cshtm`, `.vbhtm`, `.rem`, `.soap`, `.xamlx`, `.xoml`,
`.rules`, `.php`, `.asp`, `.dll`, `.exe`, `.cfm`, `.cfc`, `.cfml`; any case), the handler runs and reads the
rest as PATH_INFO (`/upload.aspx/a` runs `/upload.aspx`). AppSec is then also asked about the path cut after
each such segment (`/x.php/T.axd/z`: `/x.php` and `/x.php/T.axd`), since which one runs depends on the
handlers mapped on the server. When a cookieless group (`/(S(x))`) is still in the path, AppSec is also asked
about the path without it, as System.Web may run that.

### Calls and deadlines

An ordinary request takes one AppSec call. The most for one URL is:

1. The request as sent, then with each other path: up to 5. A path with more is a detection (event reason `path`).
2. Each other *reading* of the query and body, with each of these paths: up to 8 readings. A reading is what an
   application can make of the same bytes in another way: more names or cookies than fit into one call, or a body of
   [another type](#json-or-xml-under-another-type) than declared. More than 8 is a detection (reason `form_copy`).

The calls run one after the other. Those under 1 share one deadline of `appsec_timeout_ms`; each reading gets a new one,
and is asked about only when every earlier call got an answer. So a slow but working AppSec does not refuse a request
only because it needs more calls, and one that hangs costs a single `appsec_timeout_ms`. A block (403 or 431) from any
call blocks and ends the calls; otherwise a failure of any call counts as a failure. When the first call finds no AppSec
at all, no others are made.

### Rewritten URLs

URL Rewrite, ARR and `HttpContext.RewritePath` can change the URL after the module looked at it. The module therefore
compares again at two points: after every module's BeginRequest, and right before the handler runs. When the path, the
raw path, the query or (at the first point) a header is not what AppSec was asked about, AppSec is asked again, with the
new URL, the same body and a new deadline. The same happens when only then IIS shows that PHP, classic ASP or System.Web
runs the request.

- `uri=` in events stays the URL the client sent; `cooked_uri=` shows the final one.
- The settings, client address and `request_id` stay those of the first look, so an [override](#overrides) for the path
  the client asked for (after global URL Rewrite rules) still applies.
- URL Rewrite adds `X-Original-URL` to what it rewrites. That header is not sent in the second look, or rules on it would
  refuse every rewritten request. One the client sent is in the first look.
- After a detection in `log_only` there is no second look, so one request logs one event.

A site that rewrites every page needs one or two more AppSec calls per page.
[What is still not seen](limits.md#request-inspection).

### Methods and headers

A standard method in another letter case (`post`) is sent in upper case, as ASP.NET Core and MVC route it;
events show it as sent. Headers with an empty value are forwarded, except an empty `Accept` or
`Content-Type`: it means the same as none, and the CRS would block it.

## Verdicts

| AppSec answer | Result |
|---|---|
| 200 | Request continues. |
| 403, or 431 (AppSec got more than 1 MB of headers, which only a client's own headers cause) | `log_only: true`: logged, request continues. `log_only: false`: client gets 403. |
| Any other status (401, 500, 3xx...), timeout, unreachable, or skipped by the [circuit breaker](#when-appsec-or-the-module-fails) | `appsec_failure_action` (default `ban`: blocks unless `log_only`). |

A timeout, or any failure of a request that sends AppSec more than 16 KiB (headers plus body or copy, `appsec_bytes` in
the event; cookies the module repeats as arguments do not count), blocks whatever `appsec_failure_action` says (unless
`log_only`), because a client can make AppSec time out. See [Timeouts](limits.md#timeouts-and-body-size).

Only `ban` is enforced; `captcha` and `challenge` verdicts are answered with 403.

## Sharing AppSec

AppSec works on as many requests at a time as its `routines` say (1 without that line in `acquis.yaml`) and queues the
rest, also those the module gave up on. Without a limit, one client's slow requests make everybody else's time out.

With `appsec_routines` set to that number, the module keeps at most so many calls in AppSec. One client (an IPv4 address
or IPv6 /64) gets at most a quarter of these places; with AppSec on this server, half of them or half as many as it has
CPUs, whichever is less (always at least one). A slow call keeps a CPU busy, and IIS adds no threads while all CPUs are
busy: everybody else would then wait for a thread. As with the body slots, a client's share shrinks as places run out,
and one that holds none may take any free place. An IPv6 /48 gets at most half of the places once half are taken.

Other calls wait in the module, within their own deadline, at most 64 of one client (here an IPv4 address or IPv6 /48):
each holds an IIS thread. The next one is refused as a timeout at once. A free place goes to the client that holds the
fewest, then to the one that waited longest. A call that gets no place in time is a timeout (event 1002, `waited for AppSec, other
requests in progress`). A call that passes its deadline after AppSec got all of it keeps its place until AppSec is done
with it, at most about 33 s.

install.ps1 reads `routines` of an AppSec on this server and writes `appsec_routines` into a new config, or into a kept
one that has no such line. It never edits CrowdSec's files. It warns when the number is low or higher than AppSec's own,
and suggests one per CPU, at least 4 and at most 32. On a server with 4 CPUs, more than that made visitors wait longer
when two or three clients attacked at once; other sizes were not measured. Each worker process counts for itself: with several protected app pools, divide the number by theirs.
[What this does not cover](limits.md#concurrency-and-memory).

## When AppSec or the module fails

- **Circuit breaker:** if AppSec cannot be reached (connection refused or reset, name not resolved) 5 times in a row, it
  is skipped for 10 s and `appsec_failure_action` applies. A refused connect on this server takes about 2 s on Windows;
  the module stops waiting at `appsec_timeout_ms`, and a deadline reached while still connecting counts as refused.
- Timeouts and error statuses from AppSec fail only that request. Connection errors within 150 s of an AppSec timeout do
  not count for the breaker and are treated as timeouts (they block, also with `passthrough`): an AppSec swamped by slow
  requests can miss connects, and a client must not get its next request through that way. The cost: if AppSec really
  stops within that time, requests are refused until it has passed.
- Event 1008 says when the breaker opens, or when requests kept failing for a minute without one AppSec verdict (a hung
  AppSec), and when AppSec answers again.
- Out of memory or an internal error in the module, an `appsec_url` that is not a valid URL, or a WinHTTP failure at
  start also get `appsec_failure_action` (503 when it blocks), not a silent pass.
- When a request body cannot be read (a read error, or the body ends before its `Content-Length`), the URI, headers and
  the part that arrived are still sent to AppSec, and a 403 blocks. Otherwise the failure action applies.
- If the body cannot be put back for the application, the request gets 500, also with `log_only: true`, since the
  application would see a truncated body.
- AppSec redirects are never followed, and WinHTTP's automatic cookie handling is off. The client's own `Cookie` header
  is still forwarded, so it can be inspected.

## Event log

Verdicts go to their own Windows event log, **CrowdSec IIS Bouncer** (Event Viewer: Applications
and Services Logs; 20 MB, oldest events overwritten), source `crowdsec-iis-bouncer`. A separate log
means an attack flood cannot wrap the shared Application log.

```powershell
Get-WinEvent -LogName 'CrowdSec IIS Bouncer'
```

| Event ID | Meaning |
|---|---|
| 1000 | Blocked. |
| 1001 | Detected in `log_only` mode, not blocked. |
| 1002 | A failure, at most once a minute for each kind: AppSec failed or timed out; no place in AppSec was free in time (`waited for AppSec, other requests in progress`); the module failed (no memory, internal error, init failed); no inspection slot was left (503); a body read timed out, or was ended because too many were open or they held too much memory (408; `body=read-timeout-at-N-bytes`, `body=read-evicted-at-N-bytes`); the body could not be put back (500, also with `log_only`). |
| 1003 | Config problem. Errors: a line that was ignored or a key set twice; the config file cannot be used (with the Windows error code, and whether the [copy](#config-file-and-its-copy) is used); the module is disabled or init failed. Warnings at each start: `appsec_url` uses a host name, or plain http to another machine; `appsec_routines` is not set. **Alert on it.** |
| 1004 | Module started, see below. |
| 1005 | From the daily hub task, not the module. Information: CrowdSec runs the upgraded rules. Warning: any user could change CrowdSec's folder until now, and it was locked (a reinstalled CrowdSec, say); restart the server. Error: the update failed; CrowdSec's folder could not be locked, others own or can change files in it, or a link leads out of it (nothing is run then); `crowdsec -t` rejects the config (CrowdSec is not restarted); CrowdSec did not start again; or 60 s after a restart AppSec does not listen, or another process has its port. **Alert on errors and warnings.** |
| 1006 | A body longer than `max_body_bytes` was allowed after only its start was inspected (`body_limit_action: log`). At most 10 a minute, then the first of each client and path, up to 100. |
| 1007 | Totals of a worker process, every 15 minutes under traffic and when it stops: `requests`, `blocked`, `detected`, `passed_uninspected`, `passed_body_partly_inspected`. |
| 1008 | Protection lost (AppSec cannot be reached, refuses the API key, or gave no verdict during a minute of failing requests) or restored. **Alert on it.** |

- A verdict event reads `blocked[: text] reason=R ip=... request_id=... site="..." verb="..." host="..."
  uri="..." appsec_status=... appsec_us=...`. `reason` lists everything that matched: `appsec`, `charset`,
  `multipart`, `encoding`, `body_type`, `structured`, `form_copy`, `body_limit`, `path`, `header` or
  `invalid_header`.
- Event 1004 holds `version`, `appsec_url`, `log_only`, `timeout_ms`, `failure_action`, `max_body_bytes`,
  `body_limit_action`, `overrides`, `appsec_routines`, `trusted_proxies`, `config=file` or `config=copy`, `config_errors`
  and `appsec_check=ok` or `failed` (a test call made at start). `fallback_copy=stale` or `missing` appears when the
  registry copy differs from the file or does not exist.
- **Every value a client controls is in double quotes**, with `"`, `\`, control and non-ASCII bytes escaped, so a
  request cannot forge another field. Parse the unquoted fields before the first quote as trusted. When the
  client address came from `client_ip_header`, `peer=` shows the proxy.
- `request_id` is also in the 403, 408 and 503 body the client gets, so a complaint leads to its event.
- Quoted values are cut at 512 characters (marked `...`), and query values are masked by default (`log_query`).
- Verdict events are rate-limited to bursts of 20 and 5 a second sustained (20 per 4 s), separately for
  AppSec verdicts and for the module's own checks, so a flood of malformed requests cannot hide a rule hit.
  The next logged one says how many were dropped (`suppressed_since_last_log=N`). Event 1007 counts all.
- With `log_only`, a request the module would refuse itself is still sent to AppSec, so its rules are logged
  too.

## URI normalization

The URI is adjusted so that AppSec's Go URL parser reads it the way IIS and ASP.NET do:

- Leading slashes are collapsed to one (`//admin/x` would otherwise parse as host `admin`).
- `%uXXXX` (lowercase `u`, as ASP.NET decodes it) is sent as the `%XX`-encoded UTF-8 bytes of that
  character. A lone or broken surrogate falls back to `%25uXXXX`.
- Any other `%` that does not start a valid `%XX` escape is sent as `%25` (AppSec rejects such a
  URI otherwise).
- `#` is sent as `%23` (Go would put the rest in the fragment, which is not inspected).

Everything sent to AppSec in headers is 7-bit ASCII: bytes 0x80-0xFF in the URI, host, user agent
and forwarded header values are sent as `%XX`. Each control byte in those values is sent as a space, so
`union<0x0B>select` does not reach AppSec as one word. Hop-by-hop headers (`Connection`, `Keep-Alive`,
`Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Expect`, `Proxy-Connection`) are not forwarded; one with an
unusual value is sent as `X-Client-<name>`, because the application can read it. If WinHTTP still refuses to send a request's
headers, the request is treated as a detection (event 1000/1001), not a failure.

## Request bodies

### Form bodies

For `Content-Type: application/x-www-form-urlencoded...` AppSec gets a copy of the body with
`%uXXXX` and stray `%` translated the same way as the URI (`#` is left alone), because ASP.NET's
`Request.Form` decodes `%uXXXX` too. The application still gets the original bytes.

### Repeated names

ASP.NET's `Request.Form["id"]` and `Request.QueryString["id"]` (ASP.NET Core's `Request.Form` and
`Request.Query` too) join the values of a repeated name with `,`, so `id=1/*&id=*/union` is
`1/*,*/union` to the application while AppSec sees each value alone. So for each name given more
than once in the query string or form body, AppSec also gets one more `name=v1,v2` pair at the end
(names compared decoded and ignoring case; where Go and .NET disagree on case, as for U+0130 and the Kelvin
sign, AppSec gets the join for both). Where System.Web runs, a query with a `;` goes once more split there too, as OWIN
(Katana) reads it. Pairs without `=` are one nameless value to System.Web
(`Request.QueryString[null]`), so two or more are sent joined as `=v1,v2`. AppSec's `REQUEST_URI` and the URI in
its alerts then end with those pairs.

System.Web's `Request.Params["id"]` joins the query string, form and cookie values of a name
(`?id=1/*`, form `id=*/union/*`, cookie `id=*/select/*` read `1/*,*/union/*,*/select/*`). For each
name in more than one of them, or in more than one cookie, AppSec gets that joined pair too: in the form copy,
or in the URI when there is no form body, also when the URL has no query string (cookie names and values
`%XX`-encoded). Server variables, which `Request.Params` also holds, are not joined, and a cookie value with
repeated subkeys goes into that pair as sent (`a=1&b=2&a=3`; System.Web regroups it to `a=1&a=3&b=2`).

Where classic ASP, PHP or System.Web runs, a cookie can be read as a parameter too (`Request.Params["x"]`, `$_REQUEST`),
and `Request["x"]` takes only the first of a repeated name. So AppSec also gets each cookie alone as an argument in the
URI, also when its name is repeated or is in the query too. Known session and tracking cookies are left out. The cookie
goes as sent, not decoded, and each engine that may run adds its own reading:

- System.Web: the values of a cookie `p=a=1&b=2` (`Cookies["p"]["a"]`) one by one under the cookie's name, those of a
  repeated key joined; and the value without the one `&` that System.Web drops at its end (`pay&` reads as `pay`), or in
  front of keys.
- PHP: the value `%XX`-decoded (`+` stays), under the name PHP registers; and once more with the name decoded first, as
  PHP before 7.4.11 did.
- Classic ASP: name and value decoded as in [a query](#other-names), and the values of `a=1&b=2` under the cookie's name.

[Not all of this was tested on a real engine](limits.md#request-inspection). These arguments may take 384,000 bytes per
request (8 calls of 48,000), repeats counted. Past that the request is a detection (reason `form_copy`): one cookie with a
very long name and thousands of `a=1&b=2` keys, for example.

These scripts are recognised by a path segment (`.asp`, `.php`, the ASP.NET extensions), by the file name of
the handler IIS chose (`asp.dll`, `php*`, `aspnet_isapi.dll`), and System.Web also by being loaded in the worker
process, so MVC and Web API URLs without an extension count.

### Other names

AppSec keeps one spelling of a form name that differs only in case, chosen at random, so
`cmd=whoami&CMD=b` lost the payload most of the time. The form copy therefore writes each name in
one spelling (`K=x` goes as `k=x`). ASP.NET Core binds jQuery-style names to the plain name
(`x[]=` and `[x]=` to `x`, `x[y]=` to `x.y`), so the query string and the form copy also carry the
name it binds, and rules keyed to `x` see the value. ASP.NET MVC binds `ids[0]` to the collection `ids` and
`items[0].cmd` to its elements, so AppSec also gets the name without the index, and `ids` for `ids[k]`, because a
pair `ids.index=k` makes `k` an index. Where PHP runs, AppSec also gets the name PHP registers (`+cmd` as `cmd`,
`my.param` as `my_param`), and where classic ASP runs, each pair as it decodes it:

- without stray `%` (`%S%E%LECT` is `SELECT`);
- without raw spaces, tabs and line breaks (`UN` CRLF `ION` is `UNION`; `+`, `%20` and `%0A` stay);
- with its name and its value each cut at the first decoded NUL (`cmd%00x=1%002` is `cmd=1`), in a cookie too. In a query
  or form only `=` ends a name, so `cmd%00&x=1` is `cmd=1` as well. A raw NUL byte (not `%00`) ends the whole form;
- with the ASCII character that Windows puts in place of a `%uXXXX` the code page does not have (`%uFF07` is `'`,
  `%uFF1C` is `<`, half of a surrogate pair such as `%uD83D` is `?`). The pair as sent, with the original
  character, goes to AppSec too.

The last three come from reading the code of `asp.dll`. Rows 40k and 40l of the live test check them, but not the cut at
a NUL, which has not been run on IIS.

### More than 1000 names

AppSec takes at most 1000 arguments in a query string or form. The URI goes to it in a header line, and WinHTTP refuses
one over 64 KB. When the joined values, other names and cookies do not fit, or would take the query over 48,000 bytes
(as sent: a raw non-ASCII byte counts as three) or the copy of a form over its limit, they go in more calls
([readings](#calls-and-deadlines)): the whole list once more for each way to read its names, so a rule on two arguments
sees both. Nothing is left out silently: more than 8 such lists, or one over the copy limit, is a detection (reason
`form_copy`).

### Copy limit

The copy of a body can be several times its size, and AppSec's time grows with it (a 10 MB copy took 3.8 s in the live
test). AppSec also reads at most its `max_body_size` (default 10 MiB). So a copy or reading longer than 2x
`max_body_bytes` (at most 10 MiB, or `max_body_bytes` when that is larger), or one the module cannot allocate, is never
sent: the request is a detection (reason `form_copy`, event text `form copy for AppSec over its limit`). An ordinary
form stays under it.

Keep AppSec's `max_body_size` at least 10 MiB, or `max_body_bytes` when larger. The default already is.

### Multipart bodies

ASP.NET joins repeated multipart fields the same way (`Request.Form["id"]` is `1/*,*/union/*`), and AppSec
keeps each part's value apart. So AppSec gets a copy with the joined values and other names (as above) as extra form
fields in front of the original parts, or, when they do not fit, forms of all the fields in more calls. A part with
`filename=""` is a field to ASP.NET Core and a file to classic ASP.NET, so when that changes a joined value AppSec gets
both. The application gets the original body.

AppSec (Go), ASP.NET Core and classic ASP.NET (System.Web) parse multipart differently, so any
non-canonical shape could hide a form field from AppSec or rename it. Multipart bodies are
therefore sent to AppSec only in the canonical form browsers, curl and common HTTP client
libraries send. Anything else is a detection (reason `multipart`). Any `Content-Type` starting with `multipart` is
checked. [Legitimate senders this blocks](limits.md#multipart-senders).

#### Accepted shape

All of the following must hold:

- **Content-Type** is exactly `multipart/form-data; boundary=B`, optionally with `; charset=utf-8`
  (case-insensitive; the space after `;` is optional, Spring omits it). B is 1-70 RFC 2046
  characters (letters, digits and `'()+_-./:=?`, no space and no `,`), quoted or unquoted; an
  unquoted B uses only letters, digits and `'+_-.`. (System.Web finds `charset=` after a `,` even
  inside a quoted boundary and would decode the form with it.)
- **Delimiters:** the body starts with `--B` CRLF (no preamble), and `--B` appears only right after
  a CRLF, followed by CRLF (next part) or `--` (close). After the close only one optional CRLF. An
  empty form is the close alone (`--B--`), or Go's `CRLF--B--`.
- **Part headers** are CRLF lines (at most 8 KB per part):
  - exactly one `Content-Disposition: form-data; name=N` (`form-data` in lowercase: ASP.NET Core
    skips a `Form-Data` part, Go reads it), optionally followed by `; filename=F` and then (only
    after a non-empty F) `; filename*=utf-8''F` with F percent-encoded (.NET `HttpClient`), each
    `; ` with one space. For a non-ASCII file name .NET writes F as `=?utf-8?B?...?=`; that is
    accepted only when it decodes to exactly the `filename*` bytes;
  - at most one `Content-Type` whose only allowed parameter is `charset=utf-8`, `us-ascii` or
    `iso-8859-1` (space after `;` optional);
  - at most one `Content-Length` (1 to 19 digits: OkHttp, Guzzle, Spring);
  - at most one `Content-Transfer-Encoding: 8bit` or `binary` (Apache HttpClient).
- **Names:** N and F are double-quoted with no backslash or control byte, or unquoted tokens.
  - An unquoted N has no `'`: PHP reads it as a quote, so `name='cmd'` is `cmd` and `name=a'; filename=b'` has no file name.
  - N is not empty, is all ASCII (System.Web finds `filename=` with a linguistic match in which
    U+FE66 counts as `=` and U+FB01 as `fi`, so a non-ASCII name could hold a fake filename), has
    no `=` and no leading or trailing whitespace (ASP.NET trims it, Go does not).
  - F has no `=?` (ASP.NET Core decodes an RFC 2047 `=?utf-8?B?...?=` filename, Go does not),
    except the .NET form above.
  - A quoted N or F does not end in a byte 0x80 or above (System.Web decodes part headers with the
    request encoding, and in shift_jis, gbk, big5 or euc-kr such a byte can swallow the closing
    quote).
- **Form fields** (no `filename`, or `filename=""`) do not start with a byte-order mark (UTF-8,
  UTF-16 or UTF-32), and are all ASCII when their part charset is `us-ascii` or `iso-8859-1`
  (ASP.NET Core decodes them with that charset, Go keeps the bytes).

#### Rejected

- other `multipart/*` types;
- extra, duplicate or RFC 2231 (`boundary*`, `name*`, a lone `filename*`, or one that differs from
  `filename`) parameters;
- a preamble, leading CRLF, transport padding after a delimiter, bare LF line endings, `--B` in
  mid-line or after a bare LF;
- any other part header (`Content-Transfer-Encoding: quoted-printable` or `base64` included),
  folded or repeated headers, control bytes;
- empty names;
- part charsets such as `utf-16`, `utf-7` or `windows-1252`;
- an epilogue;
- a body with no close delimiter, unless the body was cut at `max_body_bytes` (or its read timed out
  or failed): then only the inspected prefix is judged.

### JSON and XML bodies

When AppSec's JSON or XML parser fails on a body, AppSec sees no arguments in it and lets the request
through, while .NET may still read the payload. So a body that AppSec would read as JSON or XML (after
[Content-Type normalization](#content-type-normalization)) and could not parse is a detection
(blocked unless `log_only`, event reason `JSON or XML body AppSec cannot parse`):

- **JSON** that is not strict RFC 8259 JSON: single-quoted strings or bare names (JavaScriptSerializer,
  Newtonsoft), comments, trailing commas, a UTF-8 byte-order mark (System.Text.Json and Newtonsoft
  skip it), or an unpaired surrogate escape such as `\ud800`;
- JSON whose flattened `json.a.b` entries would exceed Coraza's budget (8x the body, at least
  4096 bytes): Coraza stops walking there, so later fields go unseen (deeply nested arrays, about 62
  levels of `[]`, reach it first); and JSON nested more than 1000 levels;
- **XML** that is not UTF-8, or holds characters XML 1.0 forbids, raw or as `&#N;` references, or an
  unclosed CDATA section; a body cut at `max_body_bytes` inside a CDATA section or inside an entity
  reference (`&am`), where AppSec drops the last text node or fails the whole document (a body cut
  inside a UTF-8 character is sent without that partial character, so it is not refused for that);
- anything AppSec's parser (Go) fails on, before or after the root element: an end tag that closes no open
  element, `]]>` in text, `--` in a comment, a processing instruction without a valid name, `<` in an attribute
  value, a malformed tag, or a name outside XML 1.0 fourth edition (the names .NET accepts). `XmlSerializer` and
  `DataContractSerializer` stop reading at the end of the root element, so they would accept such a body. A
  second root element or text after the root is not refused: AppSec sees it;
- a non-ASCII character directly before a `>` inside a processing instruction: ASMX reads `text/xml` without a
  charset as us-ascii, where `<?a é>` is `<?a ??>`, a complete instruction;
- any `<!DOCTYPE` or other `<!` declaration (an internal entity is expanded by XmlDocument, kept
  literal by AppSec);
- an `<?xml?>` declaration with a version other than 1.0 or an encoding other than utf-8;
- more than one text piece between two tags: text split by a comment, a processing instruction or a
  CDATA section (WCF, XmlReader and XmlDocument join the pieces, AppSec sees each apart);
- a non-self-closed element named `basefont`, `br`, `area`, `link`, `img`, `param`, `hr`, `input`, `col`,
  `frame`, `isindex`, `base` or `meta` (any case, any prefix): AppSec's parser auto-closes these as
  HTML and then fails the whole document.

The legitimate senders this blocks are in [Limits](limits.md#json-and-xml-senders).

AppSec makes no argument of a JSON member whose value is `{}` or `[]`, so a name such as `$ne` in
`{"password":{"$ne":{}}}` would go unseen. When the path to such a member holds a name with anything but
letters, digits, `-` and single `_`, AppSec gets a copy of the body with `"$ne":"",` in front of the member
(once per path). When these would take the body over 1000 arguments or Coraza's budget, one member carries all
unusual names. A body cut at `max_body_bytes` inside a string value goes with that string closed, since AppSec drops a string
without its end. The application gets the original body.

`InnerText` and `XElement.Value` join the text of an element over its child elements (`<q>1' union <x/>select</q>`),
while AppSec sees each piece alone. So AppSec gets the joined texts in front of the XML body, for the whole document and
for each element with two or more pieces of text. `XmlTextReader` gives a reference to an entity (`&x;`, declared or not) as a
node of its own, so a loop that adds up the text nodes reads `un&x;ion` as `union`. AppSec gets text with such references
once more without them. An XML tag cut at `max_body_bytes` is completed in AppSec's copy, so
its attributes up to the cut are inspected.

### JSON or XML under another type

A handler that reads the raw body can parse JSON or XML whatever the `Content-Type` says. So when a body starts as JSON
(`{`, `[` or a string, after any commas, numbers and literals) or XML (`<`), after any blanks and byte-order marks, but has no `Content-Type` or one AppSec does not parse that way (`text/plain`,
`application/octet-stream`, or a form, as `curl -d` declares it), AppSec is asked once more, besides the body as
declared:

- Strict JSON with at most 1000 values, and XML AppSec can read, go as they are under `application/json` or
  `application/xml`. A UTF-8 byte-order mark is skipped.
- Other JSON (single quotes, comments, cut at `max_body_bytes`, over 1000 values) goes as flat strict JSON:
  `{"a.b.0":"v"}`, which gives a rule the same `json.a.b.0` as the original. At most 1000 values per call. To make long
  lists fit, some values share one argument, joined with commas, when their paths differ only in array indexes:
  - always: numbers, `true`, `false` and `null`;
  - after 4000 values, or when less than 8 times the body's size is left of the limit below: words, numbers and lists of
    numbers under 8 bytes in arrays (`admin`, `12,34`).

  After the first 1000 values, a string under 16 bytes that an array repeats goes once.
- Of strings outside any object or list (`"a","b"`, as in a CSV file) the first goes as `json.0`, and later ones only when
  they hold an escape (`\u0077`), joined with commas.
- JSON in UTF-16 without a byte-order mark (exactly one of its first two bytes is NUL), or in UTF-32 (three of its first
  four, as Python's `json.loads` detects it), is converted to UTF-8 and then treated in the same way.
- Other XML goes as a new document of its values, with internal entities expanded and references to external ones left out
  (also to undeclared ones, when the DOCTYPE names an external DTD: libxml2 does so), and text with any reference once more
  without it, as an `XmlTextReader` loop [reads it](#json-and-xml-bodies): attributes, texts joined over comments,
  CDATA sections and child elements, and the quoted values of the DOCTYPE (entity values, attribute defaults, ids except
  the W3C's four for XHTML 1.0 and 1.1, which the CRS takes for an attack). A value over the [copy limit](#copy-limit)
  goes whole, as text in one CDATA section (`]]>` as `]] >`, a byte that is not UTF-8 as `?`).

Reason `form_copy` when:

- the values need more than 8 calls;
- JSON values with their paths pass 16 times the body's size (or the copy limit, when that is larger), or are nested over
  1000 levels;
- XML values pass 16 times the body's size (at least 16 KB), counted with `&`, `<` and `>` escaped, or one is still
  over the copy limit in its CDATA section, because entities made it longer, for example. Reading stops as soon as the
  text can no longer fit, or when entities open so many elements at once that the list of them passes 8 times the
  body's size (at least 8 KB), so [memory](limits.md#concurrency-and-memory) stays bounded;
- entities are nested over 16 levels, or a DOCTYPE uses a parameter entity (`%name;`), which could declare anything;
- more than one DOCTYPE has an internal subset (`[...]`): .NET takes that only with `DtdProcessing.Ignore`.

Text that only looks like JSON (`[INFO] ...`) is left alone.
[What this does not cover](limits.md#request-inspection).

## Content-Type normalization

CrowdSec's `base-config` turns on AppSec's JSON and XML body parsers only for a `Content-Type`
starting with exactly `application/json`, `application/xml` or `text/xml` (case-sensitive). For
anything else, rules on `json.*` body fields or XML never match.

ASP.NET is more lenient:

- It reads JSON from `application/json`, `text/json` and any `+json` type, and XML from
  `application/xml`, `text/xml` and any `+xml` type, in any letter case (with spaces allowed
  around `/`).
- The suffix after the last `+` decides (`application/xml+json` is JSON).
- ASP.NET Core MVC ignores whatever follows the subtype (`text/json, application/xml` is JSON).
- Classic ASP.NET MVC reads JSON from any `Content-Type` starting with `application/json` in any
  case (`Application/JSONx`).

So the module rewrites, for AppSec only:

- Such a `Content-Type` (for example `Application/JSON`, `text/json`, `application/vnd.api+json`,
  `application/soap+xml`) is sent as `application/json` or `application/xml`, the rest of the value
  unchanged.
- `text/html` (WCF webHttp reads it as XML) is sent as `application/xml`.
- A form type with spaces around `/` is sent as `application/x-www-form-urlencoded` (ASP.NET Core
  and Web API 2 read `application / x-www-form-urlencoded` as a form; AppSec would see a raw body).

JSON or XML under a missing or unlisted type is sent as declared and once more with its real type; so is JSON
declared as XML ([details](#json-or-xml-under-another-type)).

The application still gets the original header, but AppSec rules that match the original media
type (say `vnd.api+json`) no longer see it.

A request with a body whose `Content-Type` classic ASP.NET and ASP.NET Core read as different
types is a detection (event reason `Content-Type is a different body type to classic ASP.NET and
ASP.NET Core, or a form to classic ASP alone`), since AppSec can parse it only one way. Examples: a form to classic ASP.NET (which
prefix-matches `application/x-www-form-urlencoded`) and JSON or XML to ASP.NET Core
(`application/x-www-form-urlencoded+json`), or JSON to classic MVC and XML to ASP.NET Core
(`application/json+xml`).

Classic ASP fills `Request.Form` when `application/x-www-form-urlencoded` occurs anywhere in the `Content-Type`, in any
case: `text/plain; application/x-www-form-urlencoded`, or a multipart boundary with that text. Where classic ASP runs, such
a type that is not a form to AppSec too is the same detection. Row 40m of the live test checks it.

## Charsets

ASP.NET would decode the body and the query string with a declared charset that AppSec cannot read.
So these are treated as a detection without asking AppSec (event reason `charset AppSec cannot
read`):

- A request with a body (inspected or not, so also with `max_body_bytes: 0`), or with any `Content-Length`
  other than exactly `0` or any `Transfer-Encoding`, whose `Content-Type`:
  - names a charset other than `utf-8`, `us-ascii`, `iso-8859-1` or `windows-1252` (or the aliases
    `utf8`, `ascii`, `latin1`, `cp1252`). Any other label is blocked, such as `ibm037`, `utf-16`,
    `utf-7`, `UTF_8`;
  - names `charset` more than once (any text starting with `charset` followed by `=` before the next
    `;` counts: ASMX reads `text/xml; charset_=ibm037` as IBM037);
  - or holds a byte outside printable ASCII.
- Any request, body or not, whose `x-up-devcap-post-charset` header names a charset outside that
  list or is sent twice (ASP.NET prefers that header for `UP...` user agents).
- A request whose inspected body:
  - starts with a UTF-16 or UTF-32 byte-order mark;
  - has a `<` next to a NUL in its first 4 bytes (XML's UTF-16/UCS-4 auto-detect; no declaration
    needed);
  - starts with `<?xm` in EBCDIC (`4C 6F A7 94`), which libxml2 (PHP) detects;
  - or has an XML declaration whose `encoding=` is outside that list, or no `?>` in its first 512
    bytes (for example a body cut short by `max_body_bytes` or the body deadline).

  .NET's `StreamReader` and `XmlReader` decode such a body even with no charset in
  `Content-Type`. So a valid XML body declared as `Shift_JIS`, `ISO-8859-15` or any other label is
  blocked (unless `log_only`).

- `us-ascii` (in `Content-Type`, `x-up-devcap-post-charset` or the XML declaration) when the inspected body holds
  a byte over 0x7F, raw or as `%XX` in a form, or (for the two headers) the decoded query string is not valid
  UTF-8: .NET reads every such byte as `?`, so `<%FFphp` is `<?php` to the application.

A UTF-8 byte-order mark is fine.

## Content-Encoding

A request with a body and a `Content-Encoding` other than `identity` (`gzip`, `br`, `deflate`...) is
a detection (event reason `Content-Encoding AppSec cannot read`): AppSec would see only compressed
bytes, while ASP.NET Core's request decompression (`UseRequestDecompression`) hands the application
the inflated body.

> [!WARNING]
> This applies to every site, whatever the app. Once `log_only` is off, every compressed request
> body is blocked, including clients that gzip uploads on purpose (OTLP and telemetry exporters,
> some SDKs, bulk-indexing clients). Run with `log_only` first to see who sends them, and add an
> [override](#overrides) with `allow=encoding` for the paths that must accept them.

## Reserved `X-Crowdsec-Appsec-*` headers

A request carrying any `X-Crowdsec-Appsec-*` header is a detection (event reason `client sent an
X-Crowdsec-Appsec-* header`). The module sets those headers itself for AppSec, so a client's copy is
never sent to AppSec but would still reach the application. AppSec still inspects the rest of the
request (minus those headers), so its rules still alert on it.

A proxy in front of IIS must not add such headers.

## Overrides

An `override` line changes settings for one IIS site, one path (and everything under it) or both. The
whole file is read first, then every matching line is applied in order.

- **Paths are compared with the path IIS decoded** (any case). When the client sent the path in another
  form (`/x/../api`, `/%61pi` is fine, `/a\..\api` is not), each setting is the strictest that any path
  override or the site gives: otherwise a client could pick a weaker policy by how it writes the URL.
- A path with a `;` or an encoded slash (`%2F`) can be another path to Tomcat, ASP.NET Core or another server. The
  override applies when every such reading is in its folder: `/app/page;jsessionid=1` and `/app/items/a%2Fb` keep
  the override for `/app`. Otherwise (`/app%2Fx`, or `/app/;x/admin` with a stricter override for `/app/admin`) each
  setting is the strictest of the readings. With a `.` or `..` segment as well (`/app/..;/admin`), or a letter only
  some case tables fold (U+0130, the Kelvin sign), it is the strictest of the site settings and any path override.
  `/app;v=1/x` is not in `/app`: IIS reads `/app;v=1` as another folder.
- The same holds for spellings classic ASP.NET folds: `//admin` and `/(S(x))/admin` get the stricter of the
  settings for `/admin` and for the path as sent.
- **Keep the general setting strict and loosen it by path, not the other way round** ([why](limits.md#failure-handling)).
  A [rewritten](#rewritten-urls) request keeps the settings of the path the client asked for.
- `off=true` skips everything: no AppSec call, no event.
- `allow` turns off one local check, for clients you know, and still asks AppSec:

| `allow` | The check it turns off | What you give up |
|---|---|---|
| `charset` | Charsets AppSec cannot read | A payload in that charset is invisible to AppSec. |
| `multipart` | [Canonical multipart](#multipart-bodies) | AppSec may see other fields than the application. |
| `encoding` | Compressed bodies | The body of any request that carries such a `Content-Encoding` header, compressed or not, gets no useful inspection. |
| `body_type` | Types classic ASP.NET, ASP.NET Core and classic ASP [read differently](#content-type-normalization) | AppSec reads the body one way only. |
| `structured` | [JSON and XML AppSec cannot parse](#json-and-xml-bodies) | JSON and XML rules may see nothing. |
| `form_copy` | [Copies over their limit](#copy-limit), cookies with too many arguments, more than 8 readings, and [values that pass their limits](#json-or-xml-under-another-type) | Those bodies go to AppSec as sent: joined values, added names and other readings of them, and the cookie arguments over the limit, are not inspected. |
| `header` | Client-sent `X-Crowdsec-Appsec-*` headers | The application sees them; AppSec never does. |

## Config file and its copy

`install.ps1` makes the config file owned by Administrators, with full access for SYSTEM and Administrators and read
access for IIS_IUSRS. The module reads it only if it is not a link, is owned by Administrators, SYSTEM or
TrustedInstaller, and nobody else may change it. If you edit the ACL by hand, keep it that way.

The installer also writes the exact bytes of the file to `HKLM\SOFTWARE\CrowdSec IIS Bouncer`, with the same
permissions. The module uses that copy when the file exists but cannot be used: still locked after 2 s, not opened after 10 s (a program
with an opportunistic lock on it can make every open wait), access denied, not trusted as above, or 1 MiB or larger. So site
code that holds the file open does not switch inspection off. Event
1003 names the reason. The copy is as old as the last run of `install.ps1`: run it again after every edit, a new API key
included. [When requests pass uninspected](limits.md#failure-handling).

The module finds ProgramData in HKLM (ProfileList), not in the worker's `%ProgramData%`, which an app pool identity can
change for its own profile.

install.ps1 refuses to run if `C:\ProgramData\CrowdSec`, the `bouncers` folder or the config is owned by anyone but
Administrators, SYSTEM or TrustedInstaller, if the folder or file is a link or the file has more than one hard link, or
if others can delete or rename files in the folder: they could remove the config, and without one the module is off. A
`bouncers` folder that already exists keeps its own ACL, so other bouncers that read through it keep working. While they
work there, install.ps1 and uninstall.ps1 keep a temporary `crowdsec-iis-bouncer-<guid>.lock` file open in it, so nobody
can turn it into a junction or rename it.

install.ps1, `uninstall.ps1 -RemoveConfig` and the daily task lock `C:\ProgramData\CrowdSec` (not with
`-KeepCrowdsecAcl`), and check it and its `config`, `hub`, `data` and `plugins` folders before each `cscli` or `crowdsec`
call. When anyone but Administrators, SYSTEM or TrustedInstaller owns or can change something there, they do not run it
and name each file with a command that fixes it. Delete a file you do not know. A file you copied there from a program
that was not elevated belongs to your own account and counts too.

A link (junction or symbolic link) in these folders counts when it leads out of them, whoever owns it: a user who could
write to an empty folder can turn it into a junction, and it still belongs to an administrator. The links `cscli` makes
from `config` into `hub` do not count. To keep a folder elsewhere, name it under `config_paths` in CrowdSec's
`config.yaml`. Paths over 260 characters are checked too, whatever Windows' `LongPathsEnabled` says. What cannot be checked
counts as a finding.

When the CrowdSec service runs under an account of its own, that account may own and change files in `data`, and nowhere
else. The commands that the scripts print leave it that right. A link into `data` from the other folders then counts
too: the account would choose what `cscli` reads through it.

## Port guard

Any account can listen on a free port, and AppSec over plain http does not prove who it is. So for an AppSec on this
server over plain http that the `crowdsec` service runs as SYSTEM, install.ps1 adds persistent Windows Filtering Platform
filters: only that program, running as SYSTEM, can listen or receive connections on AppSec's TCP port. That holds for
every other account, administrators included, also while CrowdSec is stopped or restarting. `uninstall.ps1` removes
the filters.

They are not added for `https` or an AppSec on another server, with `-AllowOtherAppsecProcess`, or when the service runs
under another account (the installer then warns). Run install.ps1 again after you change AppSec's port, move
`crowdsec.exe` or change the account of the service. Until then a moved program or another account cannot open the port,
so AppSec does not start, and a new port has no guard.
[What the guard does not cover](limits.md#deployment-and-trust).

Besides, install.ps1 stops when a process other than the CrowdSec service listens on the port, and looks again before it
sends the API key. The daily task looks after each restart of CrowdSec (event 1005).
