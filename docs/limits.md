# Limits

Read this before you rely on the module. The [README](../README.md#limits) lists the most important
points; this page has all of them.

- [Scope of protection](#scope-of-protection)
- [Request inspection](#request-inspection)
- [Multipart bodies](#multipart-bodies)
- [JSON and XML bodies](#json-and-xml-bodies)
- [Timeouts and body size](#timeouts-and-body-size)
- [Concurrency and memory](#concurrency-and-memory)
- [Failure handling](#failure-handling)
- [Overrides](#overrides)
- [Deployment and trust](#deployment-and-trust)

## Scope of protection

- **Mitigation only. Patch anyway.** This buys time; it does not fix the vulnerable code.
- **It cannot protect against http.sys bugs** (for example IIS2Bleed, CVE-2026-145705): http.sys
  parses the request in the kernel before any IIS module runs.
- **Coverage is whatever the CrowdSec hub has rules for.** Today there are no hub rules for
  CVE-2026-105519, recent SharePoint bugs, Sitecore CVE-2025-53690 or ViewState abuse.
- The CrowdSec NemesIIS rule misses a double-encoded variant. Keep IIS request filtering's
  `allowDoubleEscaping="false"` (the default).
- Responses served from the http.sys kernel cache (static files) never reach the module.
- The client IP is the TCP peer unless that peer is in `trusted_proxies`. Then it is the last address in
  `client_ip_header` that is not itself a trusted proxy: entries to the left of it come from the client
  and are never used. An entry that is not an IP address ends the search at the proxy that sent it.
- **`log_only` stops this module from blocking, not CrowdSec from banning.** AppSec reports every hit, and
  the hub's `appsec-vpatch` and `appsec-native` scenarios turn repeated hits into IP bans. Any other bouncer
  on the same CrowdSec (a firewall bouncer, for example) enforces them, so a false positive can still
  lock a client out while you are testing.
- Only `ban` is enforced; `captcha` and `challenge` verdicts are answered with 403.
- No LAPI decision stream (IP bans from other CrowdSec scenarios), no metrics push, no MSI.

## Request inspection

- **Query strings made by URL Rewrite (or ARR) rules are never inspected.** With site and
  application rules, AppSec sees only the URL the client sent (and the path http.sys decoded from
  it), not the rewritten one. Global (applicationHost) rules run before this module and change the
  cooked URL, so there the second AppSec call carries the rewritten path, still without the
  rewritten query string; the first call keeps the URL the client sent.

  A rule such as `^product/(.+)$` -> `product.aspx?id={R:1}` turns a payload in the path into a
  query argument that AppSec never sees as an argument: rules that look at arguments (ARGS, most
  CRS SQLi/XSS rules, virtual patches keyed to a parameter) do not fire. With site or application
  rules, rules anchored on the rewritten path (`/product.aspx`) do not match either. On sites with
  rewrite rules, add AppSec rules that also match the path as clients send it.
- **Write path rules for how ASP.NET routes.** ASP.NET Core and MVC routes also match with a trailing
  slash, a different case or a default action (`/home/json/` reaches the same action as `/home/json`),
  so a rule that matches an extensionless path with `equals` or `endsWith` misses those forms: match a
  route prefix with `contains` instead.
- **ASP.NET Core URL-decodes cookie values** (`a=%3Cx%3E` reads as `<x>`); AppSec gets the header as
  sent. CRS and the hub's cookie rules decode first; a custom rule keyed to a cookie needs a
  `urldecode` transform too.
- **WebSocket messages and HTTP/2 request trailers are never inspected.** AppSec sees the upgrade
  request (URI and headers) only; after it, frames go to the application directly. Trailers arrive after
  the body and are not sent to AppSec.
- Only the first `max_body_bytes` of a body (chunked or not) are inspected; a payload placed after
  them is not seen. If the inspected part is clean, `body_limit_action` decides: `log` (the default when the key
  is missing, and what install.ps1 writes without `-Enforce`) allows the request and logs event 1006, `pass`
  allows it silently, `block` refuses it (what install.ps1 writes into a new config with `-Enforce`). With
  `max_body_bytes: 0` no body is inspected and event 1006 is still logged, but `block` does not apply. With
  `block`, allow larger uploads for one path with an override: a larger `max_body_bytes` (raise
  `appsec_timeout_ms` with it), or `body_limit_action=log`, which leaves the rest of the body uninspected.
- Event 1006 is limited to 10 a minute per worker process. After those, the first one of each client (an IPv4
  address, or an IPv6 /48) and path is still logged, up to 10 paths per client and 100 events in all; dropped
  ones are counted in the next event and in event 1007. A client that sends harmless long bodies first can still
  keep its next one out of the log, on the same path or after ten different ones. Use `body_limit_action: block`
  where long bodies are not expected.
- AppSec parses only the first 1000 arguments of a query string, form or JSON body
  (`SecArgumentsLimit`); ASP.NET reads more. CrowdSec 1.8.3 and later block a request over that
  limit (`too_many_args`); older versions let the rest through uninspected, so **run 1.8.3 or
  later**. The [joined pairs](how-it-works.md#repeated-names) count too, so a form or query string
  just under 1000 arguments with repeated names can cross it (blocked on 1.8.3; on older versions
  the joined pairs are lost). A `pre_eval` hook that allows `too_many_args` has the same effect.
  The aliases for bracketed names (`ids[]`, `rows[0][qty]`) and, on `.php` paths, PHP names are joined per name when
  they would take a request over 1000 arguments; those for indexed and PHP names are left out when that is not
  enough. A name with a text key (`perm[read]`, bound as `perm.read`) always counts twice, so more than about 500
  different ones are refused. The names of empty JSON members go in one member, joined with commas, when one each
  would take the body over 1000 arguments or over Coraza's budget (many of them under long names): a rule that
  compares a whole name then misses them. The aliases of indexed names and the join
  of pairs without a name are also left out when they would push the form copy over its limit. A client can cause
  any of these by padding.
- MVC also binds `lists[k][0]` to `lists` when a pair `lists.index=k` exists. AppSec gets that name only when both
  pairs are in the query string, or both in the form.
- A value that `Request.Params["x"]` or `Request["x"]` reads from a single cookie is not given to AppSec as an
  argument, only as a cookie: rules keyed to an argument name do not see it there. Repeated cookies, and names
  also in the query or form, are joined and sent as arguments.
- PHP and classic ASP readings of names and `%` are added only when the URL path has a `.php` or `.asp` segment,
  not for a default document (`/`) or a URL rewritten to a script.
- CrowdSec AppSec stops reading a body after its `body_read_timeout` (default 1 s) and inspects only
  what arrived. On a loopback engine a body of a few MiB arrives well within that; with a remote or
  overloaded engine, raise it, or the end of a large body (and the joined pairs) may go
  uninspected.

## Multipart bodies

AppSec (Go), ASP.NET Core and classic ASP.NET (System.Web) parse multipart differently, so any
non-canonical shape could hide a form field from AppSec or rename it. Multipart bodies are
therefore accepted (sent to AppSec) only in the canonical form browsers, curl and common HTTP client
libraries send. Anything else is a detection (blocked unless `log_only`, event reason `multipart
body not in canonical form`). Any `Content-Type` starting with `multipart` is checked.

### Accepted shape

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

### Rejected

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

### Known legitimate senders that are blocked

- Any client (every browser included) whose field name has a non-ASCII character, for example
  `<input name="имя">`, or whose file name ends in one, for example a Japanese file name with no
  ASCII extension (the last UTF-8 byte is also a shift_jis, gbk or big5 lead byte).
- Uploads from a shift_jis, big5 or gbk page whose field or file name has a character with trail
  byte 0x5C (for example `表` or `ソ` in shift_jis).
- Browser uploads of a macOS or Linux file whose name contains `\` (Go reads a backslash as an
  escape, System.Web does not).
- Jersey (JAX-RS) file parts (`filename`, `modification-date` and `size` come before `name`).
- A form field (no file name) that starts with a UTF-8 byte-order mark, such as an Excel "CSV UTF-8"
  file sent with `curl -F 'csv=<file.csv'` or Python `files={'csv': (None, f)}`.
- Internet Explorer and IE mode (the client path in `filename` has backslashes).
- Go `mime/multipart`, Ruby `Net::HTTP` and Python `urllib3`/`requests` when a name contains `"` or
  `\` (they escape it with a backslash, which System.Web reads differently).
- Apache HttpClient text parts with non-ASCII text in its default `ISO-8859-1` charset.

If an application needs another multipart shape, add an [override](#overrides) for its path with
`allow=multipart` (AppSec is still asked, but may read the body differently from the application) or
`log_only=true`.

## JSON and XML bodies

JSON and XML bodies that AppSec cannot parse are a detection (see
[How it works](how-it-works.md#json-and-xml-bodies)). Known legitimate senders that get blocked:

- JSON with a UTF-8 byte-order mark, for example written with .NET's `StreamWriter(stream, Encoding.UTF8)`;
- XML-RPC (its `<params><param>` elements) and RSS or Atom feeds (`<link>`) posted as XML;
- WCF and ASMX messages whose data contract has an element named `param`, `area`, `link`, `meta`,
  `base`, `input`, `col` or `frame` (any case) with content;
- XML whose declaration names `ISO-8859-1` or `us-ascii`; and any body or form sent with `charset=us-ascii` that
  holds a non-ASCII byte (raw, or `%XX` in a form): .NET reads each such byte as `?`;
- XML that is not well formed in a way AppSec's parser fails on, also after the root element (an end tag that
  closes nothing, `]]>` in text, `--` in a comment, `<` in an attribute value, an invalid name). .NET's own
  parsers refuse these too, unless they stop reading at the root's end. HTML fragments sent as `text/html` are
  judged the same way;
- XML element or attribute names with characters only XML 1.0 fifth edition allows (for example U+0132 or
  anything over U+FFFF): .NET refuses them, PHP's libxml2 takes them;
- JSON whose flattening exceeds Coraza's budget, for example a chart payload with about 150 or more
  small integers in nested arrays.

JSON or XML sent without a `Content-Type`, or with one AppSec does not parse (`text/plain`,
`application/octet-stream`), is sent to AppSec twice: as the client declared it, and once more as
`application/json` or `application/xml` when it is strict JSON (object or array, at most 1000 values) or XML that
AppSec can read. A UTF-8 byte-order mark is skipped for that. Such a request takes one more AppSec call within the
same `appsec_timeout_ms`. It is not recognised, and AppSec sees raw text only (`json.*` and XML rules miss it),
when:

- it has more than 1000 values (CrowdSec 1.8.3 would block it as JSON);
- it is longer than `max_body_bytes`;
- it is lenient JSON (single quotes, comments, a trailing record separator) or malformed XML;
- it is valid, but would be refused under its own type (see the list above): XML with a `DOCTYPE`, with text split
  by a comment or CDATA, or with an element such as `<br></br>` or `<param>1</param>`; or JSON over Coraza's budget,
  for example about 70 nested arrays;
- or it is declared as `application/x-www-form-urlencoded`, as `curl -d` does by default: that is inspected as a
  form.

No event is logged for these, and a client can choose any of them. If a handler reads JSON or XML from the raw
stream, let it accept only `application/json` or `application/xml`.
The additional call uses the decoded path, not each handler path, so a rule that needs both a cut path (`/x.ashx`
of `/x.ashx/a`) and a JSON field does not match such a body.

When `max_body_bytes` cuts an XML body inside a tag, that tag's attributes are not inspected.

Text split by a child element (`<q>1' union <x/>select</q>`) is still a gap: `XElement.Value` and
`InnerText` join it, while AppSec sees two pieces. It is ordinary structured XML, so it cannot be
blocked; rules that match a whole element's text miss it.

## Timeouts and body size

- `appsec_timeout_ms` bounds the whole AppSec call, not each step: the call runs asynchronously and
  is cancelled at the deadline (measured overshoot under 20 ms for a slow reader, a slow or dripped
  answer, a refused connect and an unreachable host). Up to v0.2.1 it was a WinHTTP per-phase
  timeout, which fires on a coarse timer and restarts with every byte: 200 ms waited about 4 s,
  5000 ms 8 s, and a dripped answer had no bound. Each request waiting on AppSec holds an IIS worker
  thread for at most this long.
- **AppSec's time grows with the body.** With the CRS (Coraza, one desktop core) it takes about
  3-5 ms per KB of form, JSON or text (a 64 KB form 200-300 ms, 1 MB 3-4 s, so roughly 3-5 s per
  MB). On the live Server 2022 box (t3.large, CRS inband) a 1 MB form did not finish in 5 s (v0.3.0
  at `appsec_timeout_ms: 5000` failed closed at `appsec_us` 5,029,563). A form near
  `max_body_bytes` above a few hundred KB needs a timeout of seconds (several per MB), or a smaller
  `max_body_bytes`.
- **So any client can make AppSec exceed `appsec_timeout_ms`** with a large enough body, and AppSec
  keeps working on it after the module gives up, so a small request queued behind such bodies times
  out too. Therefore, even with `passthrough` (and unless `log_only`), the request is blocked (403,
  event 1002 `appsec timeout (fails closed)` or `appsec failure on a request over 16 KiB (fails
  closed)`):
  - on any AppSec timeout;
  - on any other failure (error status, unreachable, skipped by the circuit breaker, body read
    error, internal error) of a request that sends AppSec more than 16 KiB (its header block plus
    the body or form copy; `appsec_bytes` in the event).

  A stopped engine refuses the connection (not a timeout), so small requests still pass while it is
  down. The cost is availability: while AppSec is too slow, every request that times out is
  refused, and while it is down, larger requests (uploads, but also small posts with large cookies)
  are refused. Event 1002 is logged at most once a minute (with a count).

  **Size `appsec_timeout_ms` for `max_body_bytes`:** send a form of `max_body_bytes` (2x for a form
  with repeated names) through a test rule that blocks, read `appsec_us` in event 1000 and set the
  timeout well above it, or lower `max_body_bytes`.
- With `passthrough`, anyone who can make AppSec fail in another way than a timeout (an
  error status, for example) on a request of 16 KiB or less gets through uninspected. Watch event
  1002, or use `ban` (the default).
- **One client can make AppSec too slow for everyone.** AppSec goes on working on a request after the module gave
  up on it, and requests without a body or with a body of 16 KiB or less are not capped per client. A client that
  keeps sending requests that are slow to inspect can therefore use up AppSec's CPU; other visitors' requests then
  time out and are blocked (with `log_only: true` they pass uninspected). The module does not limit such a client:
  before the call it knows only the address and the size, so it would also refuse the visitors who share that
  address (NAT, or a proxy missing from `trusted_proxies`). Limit request rates in front of the module (IIS
  Dynamic IP Restrictions, for example; behind a proxy use its proxy mode or the proxy's own limit; not tested
  with this module), lower `max_body_bytes`, and give AppSec enough CPU.

## Concurrency and memory

- The body read and the AppSec call are synchronous on the IIS thread. At most 32
  bodies (`max_concurrent_bodies`) are read at once, and at most 8 from one client
  (`max_concurrent_bodies_per_client`; an IPv4 address, or an IPv6 /64). Once half of all places are taken, one
  IPv6 /48 gets at most twice the per-client number. As places run out, a client's share shrinks with them (it may
  take another while it holds less than half of the free ones), so a few clients cannot hold them all; a client
  that holds none may take any free place, and a client alone always reaches its limit. About eight or more IPv4
  addresses with stalled uploads can still fill them. A body over 16 KiB, or whose copy for AppSec is, keeps its
  place until AppSec has answered or `appsec_timeout_ms` has passed. Past either limit,
  a request with a body gets 503 (with `log_only: true` it passes uninspected), and event 1002 is logged
  at most once a minute. Clients behind one NAT address share that limit; for your own proxies, set
  `trusted_proxies`.
- Reading one body may take at most 10 s. After that, the part that arrived is inspected as usual (a
  403 blocks; noted as `body=read-timeout-at-N-bytes`); if it passes, the client gets 408 Request
  Timeout (with `log_only: true` it continues); either way event 1002 is logged, at most once a
  minute. A single read call can still block until the IIS/http.sys entity-body timeout (default
  120 s), so a client trickling a body can hold a slot and a thread that long.
- **Windows client editions (Windows 10/11) are for testing only.** Their IIS serves only a few
  requests at once, so three or four uploads that send part of a body and then stop make every
  request wait up to the entity-body timeout (120 s), with or without this module. Windows Server
  has no such limit: on Server 2022, 30 stalled uploads from one address left the site answering in
  0.2 s (8 held, the rest got 503 from the per-client limit).
- Bodies are read into a 16 KiB buffer that doubles, up to `max_body_bytes`, only as data arrives (a
  large `Content-Length` alone costs nothing). While a buffer grows, old and new briefly coexist, so
  a read can peak at about 2x `max_body_bytes`; once read, the body is kept in request memory (its
  own size) until the request ends. A [form body's inspection copy](how-it-works.md#form-copy-size-limit)
  adds up to 2x more while AppSec is asked (capped at 2x `max_body_bytes`, within 10 MiB unless
  `max_body_bytes` is larger, and up to about 18x `max_body_bytes` for a moment while a hostile multipart body's copy is
  built, 3x for a form's); if it cannot be allocated, the
  request is a detection.

## Failure handling

- **Circuit breaker:** if AppSec cannot be reached (connection refused or reset, name not resolved)
  5 times in a row, it is skipped for 10 s and `appsec_failure_action` applies.
  - A refused loopback connect takes about 2 s on Windows (SYN retries); the module stops waiting at
    `appsec_timeout_ms`, and a deadline reached while still connecting counts as refused. So while
    the engine is stopped, the requests that probe it (the first 5, then 5 every 10 s, plus any in
    flight with them) wait `appsec_timeout_ms` each (at most about 2 s).
  - When the first AppSec call of a request gets no connection, its follow-up calls (decoded path, handler paths,
    recognised body) are not made, and the failure is not counted as a timeout.
  - A connect cut by the deadline after an earlier call of the same request got an answer is a
    timeout. Timeouts and error statuses from AppSec fail only that request.
  - Connection errors within 150 s of an AppSec timeout do not count, and are treated as timeouts (they
    block, also with `passthrough`): an engine swamped by slow requests can miss connects, and a client
    must not get its next request through that way. The cost: if the engine really stops within that
    time, requests are refused until it has passed.
  - Event 1008 says when the breaker opens, or when requests kept failing for a minute without one AppSec verdict
    (a hung engine), and when AppSec answers again.
  - Cancelled calls reset their connections, so they do not use up local ports: 0 TIME_WAIT after
    12,800 cancels.
- **Every CrowdSec restart is a window.** AppSec refuses connections for about 17-19 s while CrowdSec
  restarts (measured with v1.8.3 and the CRS inband rules). With `passthrough`, requests of
  16 KiB or less pass uninspected in that window; with `ban` (the default) they get 403. The daily `CrowdSec hub
  upgrade` task that install.ps1 adds restarts CrowdSec only when the hub changed, at a random time
  between 03:00 and 07:00, so the window is not predictable to the minute. The task runs `crowdsec -t` every night; if that
  rejects the config, it does not restart CrowdSec (it keeps the old rules and logs event 1005). It does
  nothing but log event 1005 when others can change CrowdSec's files (see
  [Deployment and trust](#deployment-and-trust)). If CrowdSec
  does not stop within 60 s, the task kills it. Use `ban` if that window matters, or `-NoHubTask` and
  update the hub yourself at a quiet time.
- Out of memory or an internal error in the module also gets `appsec_failure_action` (503 when it
  blocks), not a silent pass.
- A request body that cannot be read (a read error, or the body ending before its `Content-Length`)
  also gets `appsec_failure_action`: the URI, headers and the part that arrived are still sent to
  AppSec and a 403 blocks; otherwise the failure action applies, since the part read is not the
  whole body. When the request continues, its body is put back first. If the body cannot be put
  back, the request gets 500 (also with `log_only: true`, since the application would see a
  truncated body), logged as event 1002 at most once a minute.
- If the module cannot start its AppSec client (`appsec_url` is not a valid URL, WinHTTP fails, or
  an internal error during start-up), every request gets `appsec_failure_action` (503 with `ban`
  and `log_only: false`), and event 1002 is logged at most once a minute.
- **If the config file does not exist or has no `api_key`, the module is disabled and every request
  passes uninspected.** There is no policy to apply; only event 1003 at app-pool start says so.
  Watch for it.
- If the config file exists but cannot be read (still locked after a 2 s retry, access denied, or
  1 MiB (1048576 bytes) or larger: error 13), its policy is unknown: every request
  passes uninspected, logged as event 1003 (with the error code) and event 1002 at most once a
  minute.
- The module reads the config only if it is not a link (symlink or other reparse point), is owned by
  Administrators, SYSTEM or TrustedInstaller, and its ACL gives write, append, change-permissions,
  take-ownership or delete to no one else. Otherwise it logs event 1003 ("a link, or owned or
  writable by someone other than Administrators, SYSTEM or TrustedInstaller") and every request
  passes uninspected. install.ps1 sets an ACL that passes; if you edit
  the ACL by hand, keep the file writable by admins only.
- The module finds ProgramData in HKLM (ProfileList), not in the worker's `%ProgramData%`, which an
  app pool identity can change for its own profile. If that lookup fails, init fails (event 1003),
  the config is not read, and every request passes uninspected, logged as event
  1002 at most once a minute.
- AppSec redirects are never followed, and WinHTTP's automatic cookie handling is off (no cookies
  are stored from AppSec or added to calls). The client's own `Cookie` header is still forwarded to
  AppSec, like its other headers, so it can be inspected. A 3xx (or any status other than 200 and
  403) from AppSec is an AppSec failure.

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
- **Keep the general setting strict and loosen it by path, not the other way round.** URL rewriting, virtual
  directories or application routing can serve `/admin` under a path no override names.
- An application that chooses its handler from something other than the path (a query value, a header
  such as `X-Original-URL`, or the body) can be reached under a weaker path override. Scope overrides to
  a site when the application does that.
- `off=true` skips everything: no AppSec call, no event.
- `allow` turns off one local check, for clients you know, and still asks AppSec:

| `allow` | The check it turns off | What you give up |
|---|---|---|
| `charset` | Charsets AppSec cannot read | A payload in that charset is invisible to AppSec. |
| `multipart` | [Canonical multipart](#multipart-bodies) | AppSec may see other fields than the application. |
| `encoding` | Compressed bodies | The body of any request that carries such a `Content-Encoding` header, compressed or not, gets no useful inspection. |
| `body_type` | Types classic ASP.NET and ASP.NET Core read differently | AppSec reads the body one way only. |
| `structured` | [JSON and XML AppSec cannot parse](#json-and-xml-bodies) | JSON and XML rules may see nothing. |
| `form_copy` | Form, multipart and JSON copies over their limit | Joined values and added names are not inspected for those bodies. |
| `header` | Client-sent `X-Crowdsec-Appsec-*` headers | The application sees them; AppSec never does. |

Senders that usually need one:

| Client or format | Default result | Override |
|---|---|---|
| gzip or br request bodies (OTLP, some SDKs, bulk imports) | blocked | `allow=encoding` on that path |
| SOAP with MTOM or attachments, OData `$batch` (`multipart/related`, `multipart/mixed`) | blocked | `allow=multipart` |
| cXML and other XML with a `<!DOCTYPE` | blocked | `allow=structured` |
| JSON sent with a UTF-8 byte-order mark | blocked | `allow=structured` |
| UTF-16 XML or text | blocked | `allow=charset` (and `structured` for XML) |
| Newline-delimited JSON sent as `application/x-ndjson` | allowed; AppSec sees raw text, no `json.*` fields (a single document is also parsed as JSON) | none |

## Deployment and trust

- **The connection to AppSec carries the API key and each request's cookies, credentials and body.** Keep
  AppSec on the same machine, or use `https`. The module logs event 1003 for plain http to another machine,
  and install.ps1 refuses to write such a URL without `-AllowInsecureAppsecUrl`.
- **The module does not check who listens on `appsec_url`.** Port 7422 is not reserved: while CrowdSec is stopped or
  restarting, any local user or app pool that binds 127.0.0.1:7422 first receives every site's requests (cookies,
  credentials, bodies and the API key) and can answer "allow" for all of them, also with
  `appsec_failure_action: ban`. Do not let untrusted accounts or sites run code on the server. After a restart, check
  that the port belongs to CrowdSec:
  `Get-Process -Id (Get-NetTCPConnection -LocalPort 7422 -State Listen).OwningProcess`.
- **Any local user can stop the rule updates.** CrowdSec leaves `C:\ProgramData\CrowdSec` with the ProgramData default
  ACL, so any local user or app pool can add files there, `config.yaml.local` included, which CrowdSec merges over
  `config.yaml`. install.ps1, `uninstall.ps1 -RemoveConfig` and each step of the daily task therefore check `config` and
  `hub` before they run cscli, and do not run it when anyone other than Administrators, SYSTEM or TrustedInstaller
  owns or can change something in them. One added file is enough to stop rule updates, installs that use cscli,
  and the removal of the API key, until an administrator acts. **Raise an alert on event 1005 with level Error.**
  - The message names the files (the event: the first five) and gives a command for each. Delete a file you do not
    know; for one that belongs there, run its command in an elevated PowerShell and then check its content. A file
    you copied there from a program that is not elevated belongs to your own account and counts too.
  - Not covered: a file added between a check and the command after it; CrowdSec's `data` folder, which holds the
    lists and patterns hub rules read; folders moved with `config_paths`; and the CrowdSec service itself, which
    reads these files at every start. To close all of that, remove the Users write entries from
    `C:\ProgramData\CrowdSec`.
- **Events can hold personal data:** URLs, host names and client addresses. `log_query: names` (the
  default) hides query values; paths are always logged. Mind this when you forward the log.
- The module entry is locked (`lockItem`) in `applicationHost.config`, so a site's `web.config`
  cannot `<remove>` it. An administrator can still remove or unlock it.
- **Every app pool on the server can read the config (and so the API key) through IIS_IUSRS.** On
  shared hosting, any site's code can read the key, and can also hold the file open without sharing:
  every app pool that starts meanwhile cannot read it and passes requests uninspected (event 1003
  with error 32, then event 1002). With the key, site code can also call AppSec itself with any
  `X-Crowdsec-Appsec-Ip`: a few blocked requests get that IP banned (a 4 h `appsec-native` ban on
  CrowdSec 1.8.3), by every bouncer on that LAPI, firewall bouncers included, so an admin's or a
  monitoring host's IP can be locked out. Do not rely on the module to protect co-hosted sites from
  each other's code.
- The event log is readable only by SYSTEM, Administrators and Event Log Readers (install.ps1 sets
  its `CustomSD`), but every app pool (IIS_IUSRS) can write to it, so any site's code can add fake
  events or fill it.
- Config file permissions: install.ps1 gives the file owner Administrators and an ACL with only
  SYSTEM, Administrators (full) and IIS_IUSRS (read). The `bouncers` folder gets the same, in the call that
  creates it, only when install.ps1 creates it; a folder that already exists keeps its own ACL, so other bouncers
  that read through it keep working. install.ps1 refuses to run if that folder or `C:\ProgramData\CrowdSec` lets
  anyone else delete or rename files there: they could delete the config, and without a config the
  module is off. The CrowdSec and firewall bouncer installers set no ACL on `C:\ProgramData\CrowdSec`
  (it inherits the ProgramData default) and do not create `bouncers` (their bouncers use
  `config\bouncers`), so that refusal usually means someone changed the ACL. The
  `eventlog-backup-*.reg` exports go to the locked install folder
  (`C:\Program Files\CrowdSec IIS Bouncer`). install.ps1 refuses to run if the
  folder or file is a link (while they work in the folder, install.ps1 and uninstall.ps1 keep a temporary
  `crowdsec-iis-bouncer-<guid>.lock` file open in it, so nobody can turn it into a junction or rename it), if the file
  has more than one hard link, or if `C:\ProgramData\CrowdSec`, the `bouncers` folder or an existing
  config is owned by anyone other than Administrators, SYSTEM or TrustedInstaller.
- Windows Server 2012 / 2012 R2 are untested until someone runs it there. The DLLs use the static
  CRT and only Windows 8.1-era APIs, so they need no VC++ redistributable.
