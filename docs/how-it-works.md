# How it works

This page explains what the module sends to CrowdSec AppSec and why. For the short version see the
[README](../README.md); for what it cannot do see [Limits](limits.md).

- [Request flow](#request-flow)
- [Verdicts](#verdicts)
- [Event log](#event-log)
- [URI normalization](#uri-normalization)
- [Request bodies](#request-bodies)
- [Content-Type normalization](#content-type-normalization)
- [Charsets](#charsets)
- [Content-Encoding](#content-encoding)
- [Reserved `X-Crowdsec-Appsec-*` headers](#reserved-x-crowdsec-appsec--headers)

## Request flow

A native IIS module (C++, no .NET dependency) hooks `RQ_BEGIN_REQUEST` at priority `FIRST`, so it
runs before URL Rewrite site and application rules, authentication and ASP.NET (URL Rewrite global
rules run earlier; see [Limits](limits.md#request-inspection)). For each request it calls the local
CrowdSec AppSec engine ([protocol](https://docs.crowdsec.net/docs/appsec/protocol)) with the client
IP, raw URI, host, verb, user agent, HTTP version, the client's headers and (up to
`max_body_bytes`) the request body.

When IIS's decoded path differs from the raw one (for example `%u002E`, `\`, `..`), AppSec is asked
a second time with the decoded path, shown as `cooked_uri`, also when the first call failed (but not when
AppSec could not be reached at all).

When the decoded path has more after a segment ending in a handler extension (`.aspx`, `.asmx`,
`.ashx`, `.axd`, `.svc`, `.cshtml`, `.vbhtml`, `.cshtm`, `.vbhtm`, `.rem`, `.soap`, `.xamlx`, `.xoml`,
`.rules`, `.php`, `.asp`, `.dll`, `.exe`, `.cfm`, `.cfc`, `.cfml`; any case), the handler runs and reads the
rest as PATH_INFO (`/upload.aspx/a` runs `/upload.aspx`). AppSec is then also asked about the path cut after
each such segment (`/x.php/T.axd/z`: `/x.php` and `/x.php/T.axd`), since which one runs depends on the
handlers mapped on the server. When a cookieless group (`/(S(x))`) is still in the path, AppSec is also asked
about the path without it, as System.Web may run that.

A request can therefore take up to seven AppSec calls: the raw path, five other spellings, and a
[body of a recognised type](#content-type-normalization). All share one `appsec_timeout_ms`, so such requests
with large bodies are likelier to time out (which fails closed). Ordinary requests take one. A path with more
spellings than that is a detection (event reason `path`). A block (403 or 431) from any call blocks.

A standard method in another letter case (`post`) is sent in upper case, as ASP.NET Core and MVC route it;
events show it as sent. Headers with an empty value are forwarded, except an empty `Accept` or
`Content-Type`: it means the same as none, and the CRS would block it.

## Verdicts

| AppSec answer | Result |
|---|---|
| 200 | Request continues. |
| 403, or 431 (AppSec got more than 1 MB of headers, which only a client's own headers cause) | `log_only: true`: logged, request continues. `log_only: false`: client gets 403. |
| Any other status (401, 500, 3xx...), timeout, unreachable, or skipped by the [circuit breaker](limits.md#failure-handling) | `appsec_failure_action` (default `ban`: blocks unless `log_only`). |

A timeout, or any failure of a request that sends AppSec more than 16 KiB, blocks whatever
`appsec_failure_action` says (unless `log_only`), because a client can make AppSec time out. See
[Timeouts](limits.md#timeouts-and-body-size).

Only `ban` is enforced; `captcha` and `challenge` verdicts are answered with 403.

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
| 1002 | AppSec failure or a bouncer failure (no memory, internal error, init failed, config file unreadable), logged at most once a minute for each outcome (passed, blocked); or inspection skipped because too many requests with a body were in progress; or a body read timed out (408 unless `log_only`); or the body could not be put back (500, also with `log_only`). |
| 1003 | Config problem: a line that was ignored or a key set twice, the module disabled or init failed (with the Windows error code), or a warning at start that `appsec_url` uses a host name instead of an IP address or plain http to another machine. |
| 1004 | Module started: version, active settings, number of config errors, and `appsec_check=ok` or `failed` for a test call made at start. |
| 1005 | From the daily hub task, not the module: rules updated; the update, config test or CrowdSec restart failed; or skipped, because others own or can change files in CrowdSec's `config` or `hub` folder. |
| 1006 | A body longer than `max_body_bytes` was allowed after only its start was inspected (`body_limit_action: log`). At most 10 a minute, then the first of each client and path, up to 100. |
| 1007 | Totals of a worker process (requests, blocked, detected, passed uninspected), every 15 minutes under traffic and when it stops. |
| 1008 | Protection lost (AppSec cannot be reached, refuses the API key, or gave no verdict during a minute of failing requests) or restored. **Alert on it.** |

- A verdict event reads `blocked[: text] reason=R ip=... request_id=... site="..." verb="..." host="..."
  uri="..." appsec_status=... appsec_us=...`. `reason` lists everything that matched: `appsec`, `charset`,
  `multipart`, `encoding`, `body_type`, `structured`, `form_copy`, `body_limit`, `path`, `header` or
  `invalid_header`.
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
sign, AppSec gets the join for both). Pairs without `=` are one nameless value to System.Web
(`Request.QueryString[null]`), so two or more are sent joined as `=v1,v2`. AppSec's `REQUEST_URI` and the URI in
its alerts then end with those pairs.

System.Web's `Request.Params["id"]` joins the query string, form and cookie values of a name
(`?id=1/*`, form `id=*/union/*`, cookie `id=*/select/*` read `1/*,*/union/*,*/select/*`). For each
name in more than one of them, or in more than one cookie, AppSec gets that joined pair too: in the form copy,
or in the URI when there is no form body, also when the URL has no query string (cookie names and values
`%XX`-encoded). Server
variables, which `Request.Params` also holds, are not joined, and a cookie value with
repeated subkeys goes as sent (`a=1&b=2&a=3`; System.Web regroups it to `a=1&a=3&b=2`).

AppSec keeps one spelling of a form name that differs only in case, chosen at random, so
`cmd=whoami&CMD=b` lost the payload most of the time. The form copy therefore writes each name in
one spelling (`K=x` goes as `k=x`). ASP.NET Core binds jQuery-style names to the plain name
(`x[]=` and `[x]=` to `x`, `x[y]=` to `x.y`), so the query string and the form copy also carry the
name it binds, and rules keyed to `x` see the value. ASP.NET MVC binds `ids[0]` to the collection `ids` and
`items[0].cmd` to its elements, so AppSec also gets the name without the index, and `ids` for `ids[k]`, because a
pair `ids.index=k` makes `k` an index. For a path with a `.php` segment
AppSec also gets the name PHP registers (`+cmd` as `cmd`, `my.param` as `my_param`), and for one with an `.asp`
segment each pair without its stray `%` (`%S%E%LECT` is `SELECT` to classic ASP).

### Form copy size limit

A stray `%` becomes `%25`, and the joined pairs are added to the copy, so it can be up to 9x the
inspected body plus 3x the query string and cookies. CrowdSec AppSec reads at most its
`max_body_size` (default 10 MiB) of a body and then drops the request (`body_size_exceeded_action:
drop`, the default), cuts the body (`partial`, which would cut off the joined pairs at its end) or
skips body inspection (`allow`). AppSec's time also grows with the copy (a 10 MB copy took 3.8 s in
the live test).

So a form copy longer than 2x `max_body_bytes` (at most 10 MiB, or `max_body_bytes` when that is
larger), or one the module cannot allocate, is never sent: the request is a detection (event reason
`form copy for AppSec over its limit`). An ordinary form's copy (no stray `%`, some repeated names
joined) stays under 2x; one whose names nearly all repeat, and also appear in a long query or
cookie, can exceed it and is blocked.

Keep AppSec's `max_body_size` at least 10 MiB, or `max_body_bytes` when larger. The default already
is.

### Multipart bodies

ASP.NET joins repeated multipart fields the same way (`Request.Form["id"]` is `1/*,*/union/*`), and AppSec
keeps each part's value apart. So AppSec gets a copy with the joined values (repeated names,
`Request.Params` joins and jQuery-style names, as above) as extra form fields in front of the original
parts. A part with `filename=""` is a field to ASP.NET Core and a file to classic ASP.NET, so when that changes
a joined value AppSec gets both. The size limit above applies to that copy too; the application gets the original body.

Multipart bodies are sent to AppSec only in the canonical form browsers and common clients send;
anything else is a detection. The exact rules and the known legitimate senders that get blocked
are in [Limits: Multipart](limits.md#multipart-bodies).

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

The legitimate senders this blocks are in [Limits](limits.md#json-and-xml-bodies).

AppSec makes no argument of a JSON member whose value is `{}` or `[]`, so a name such as `$ne` in
`{"password":{"$ne":{}}}` would go unseen. When the path to such a member holds a name with anything but
letters, digits, `-` and single `_`, AppSec gets a copy of the body with `"$ne":"",` in front of the member
(once per path). When these would take the body over 1000 arguments or Coraza's budget, one member carries all
unusual names. The application gets the original body. The copy limit of form bodies applies.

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
declared as XML ([Limits](limits.md#json-and-xml-bodies)).

The application still gets the original header, but AppSec rules that match the original media
type (say `vnd.api+json`) no longer see it.

A request with a body whose `Content-Type` classic ASP.NET and ASP.NET Core read as different
types is a detection (event reason `Content-Type is a different body type to classic ASP.NET and
ASP.NET Core`), since AppSec can parse it only one way. Examples: a form to classic ASP.NET (which
prefix-matches `application/x-www-form-urlencoded`) and JSON or XML to ASP.NET Core
(`application/x-www-form-urlencoded+json`), or JSON to classic MVC and XML to ASP.NET Core
(`application/json+xml`).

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
> [override](limits.md#overrides) with `allow=encoding` for the paths that must accept them.

## Reserved `X-Crowdsec-Appsec-*` headers

A request carrying any `X-Crowdsec-Appsec-*` header is a detection (event reason `client sent an
X-Crowdsec-Appsec-* header`). The module sets those headers itself for AppSec, so a client's copy is
never sent to AppSec but would still reach the application. AppSec still inspects the rest of the
request (minus those headers), so its rules still alert on it.

A proxy in front of IIS must not add such headers.
