# Limits

Read this before you rely on the module. It lists what stays open, why, and what you can do about it. How the
module works otherwise is in [How it works](how-it-works.md). What ran on a live server, and what only in unit
tests so far, is in [Testing](testing.md#live-test-results).

- [Scope of protection](#scope-of-protection)
- [Request inspection](#request-inspection)
- [Timeouts and body size](#timeouts-and-body-size)
- [Concurrency and memory](#concurrency-and-memory)
- [Failure handling](#failure-handling)
- [Known legitimate senders that are blocked](#known-legitimate-senders-that-are-blocked)
- [Deployment and trust](#deployment-and-trust)
- [Unsigned DLLs and scripts](#unsigned-dlls-and-scripts)

## Scope of protection

- **Mitigation only. Patch anyway.** This buys time; it does not fix the vulnerable code.
- **It cannot protect against http.sys bugs** (for example IIS2Bleed, CVE-2026-145705): http.sys parses the request
  in the kernel before any IIS module runs. Responses served from its kernel cache (static files) never reach the
  module either.
- **Coverage is whatever the CrowdSec hub has rules for.** Today there are no hub rules for CVE-2026-105519, recent
  SharePoint bugs, Sitecore CVE-2025-53690 or ViewState abuse. The hub's NemesIIS rule misses a double-encoded
  variant: keep IIS request filtering's `allowDoubleEscaping="false"` (the default).
- **`log_only` stops this module from blocking, not CrowdSec from banning.** AppSec reports every hit, and the hub's
  `appsec-vpatch` and `appsec-native` scenarios turn repeated hits into IP bans. Any other bouncer on the same
  CrowdSec (a firewall bouncer, for example) enforces them, so a false positive can still lock a client out while
  you are testing.
- Only `ban` is enforced; `captcha` and `challenge` verdicts are answered with 403. There is no LAPI decision stream
  (IP bans from other CrowdSec scenarios), no metrics push and no MSI.

## Request inspection

- **Routing inside the application is not seen.** AppSec is asked about the URL the client sent, and again about the
  one [a rewrite left](how-it-works.md#rewritten-urls). IIS tells a module nothing about changes made after the
  handler starts: ASP.NET Core's `UseRewriter`, MVC routes, a PHP front controller, `Server.Transfer` or
  `RewritePath` in a handler. The same holds for `RewritePath` and `urlMappings` in an app pool in Classic pipeline
  mode, and for a rewrite on a server behind ARR. Use Integrated mode, and write rules that match the path as the
  client sends it.
- **Write path rules for how ASP.NET routes.** ASP.NET Core and MVC routes also match with a trailing slash, a
  different case or a default action (`/home/json/` reaches the same action as `/home/json`), so a rule that matches
  an extensionless path with `equals` or `endsWith` misses those forms: match a route prefix with `contains`.
- **WebSocket messages are not inspected.** The request that opens a WebSocket is inspected and blocked like any
  other. After it, IIS gives a module no way to filter messages, and AppSec judges HTTP requests only. install.ps1
  names the sites that have WebSocket enabled, with the command that turns it off:
  `appcmd set config "<site>" /section:system.webServer/webSocket /enabled:False /commit:apphost`. Where it is
  needed, the application must validate each message.
- **Request trailers are not sent to AppSec.** They arrive after the body. Whether IIS hands them to an application at
  all is not tested.
- **Only the first `max_body_bytes` of a body are inspected.** AppSec's time grows with the body, so there has to be a
  limit. `body_limit_action: block` refuses longer bodies (`install.ps1 -Enforce` writes it into a new config). With
  `log`, the default, the request passes and event 1006 says so; with `pass` it passes silently. For larger uploads on
  one path use an override: a larger `max_body_bytes` (with a higher `appsec_timeout_ms`), or `body_limit_action=log`,
  which leaves the rest uninspected. With `max_body_bytes: 0` no body is inspected and `block` does not apply.
- **Event 1006 can be kept quiet.** It is limited to 10 a minute per worker process; after those, to the first of each
  client (an IPv4 address or IPv6 /48) and path, up to 10 paths per client and 100 events. A client that sends
  harmless long bodies first can hide its next one. Without a limit, anyone could flood the log. The next event and
  event 1007 count what was dropped. Use `block`.
- **AppSec takes at most 1000 arguments** in a query string, form or JSON body. CrowdSec 1.8.3 and later block a
  request over that (`too_many_args`). Older versions let the rest through uninspected, so run 1.8.3 or later, and do
  not allow `too_many_args` in a `pre_eval` hook. What the module adds is sent in
  [more calls](how-it-works.md#more-than-1000-names) when it does not fit. Two kinds of data are then cut into pieces,
  and a rule that needs two values at once misses them when they fall into different pieces:
  - the values of a JSON body that AppSec cannot take as it is (see the next entry), when there are over 1000;
  - a query that has over 1000 arguments, or over 48,000 bytes, together with the cookies (classic ASP, PHP and
    System.Web only).
- **JSON or XML under another type is judged by its values.** AppSec reads JSON and XML only under a few content types,
  and only in strict form. For other bodies that start as JSON or XML it gets
  [the values in a new document](how-it-works.md#json-or-xml-under-another-type). In that document, numbers, `true`,
  `false` and `null` with the same path share one argument, so a rule that compares one such number can miss. In a body
  with over 4000 values, or with long paths, the same holds for words, numbers and lists of numbers under 8 bytes in
  arrays (`admin`), and a client can pad its body to get there. An XML attribute value over the
  [copy limit](how-it-works.md#copy-limit) (131,072 bytes by default, after escaping) is shown as text, so a rule that
  looks only at attributes misses it.
  What an external DTD or entity adds is never inspected: fetching it would be a request to a URL the client chose.
  Rules see that URL, and the text around a reference to it joined, as a parser reads it that does not fetch it. Let
  the application refuse DTDs, and let a handler that reads the raw body accept only `application/json` or
  `application/xml`.
- **Other body formats** (MessagePack, protobuf, YAML, CSV, plain text and so on) reach AppSec as raw bytes: it has no
  parser for them, and most CRS rules look only at arguments.
- **Long XML text:** AppSec gets the text of each element [joined over its child elements](how-it-works.md#json-and-xml-bodies),
  but of a text over 2 KB only the first and last 1 KB as a value of its own. The whole text is part of the document's
  text. A rule that must match exactly the whole of such a value misses it.
- **Entity references in XML attributes:** a loop over `XmlTextReader.ReadAttributeValue` that adds up the text parts reads
  `a="un&x;ion"` as `union`, while AppSec sees the reference. AppSec gets only the
  [text of elements](how-it-works.md#json-and-xml-bodies) without such references. `GetAttribute` keeps them.
- **Names of empty JSON members** that do not fit into the 1000 arguments go as one argument, joined with commas. A
  rule that compares a whole name then misses them.
- **PHP and classic ASP under another name.** Their way to read names, `%` and cookies is shown to AppSec when the path
  has a `.php` or `.asp` segment, or when the IIS handler runs a file named `php*` or `asp.dll`. A renamed PHP, or a
  reverse proxy to a PHP server, is not recognised: nothing in IIS says what it is. Whether a default document (`/`
  that runs `index.php`) is recognised is not tested yet; link to the script by its name, or write rules that do not
  depend on such names.
- **Classic ASP with another code page.** Classic ASP turns `%uXXXX` into the page's code page, and Windows then replaces
  many characters with similar ASCII ones (`%uFF07`, a fullwidth apostrophe, becomes `'`). AppSec also gets the value as
  the server's ANSI code page makes it (1252 when that is UTF-8). A site that sets another one (`codePage` in IIS,
  `@CODEPAGE`, `Session.CodePage`) can read a few characters differently, and a rule can miss those. A UTF-8 page replaces
  none.
- **Classic ASP with a Chinese, Japanese or Korean code page** (932, 936, 949 or 950, of the server or set by the site).
  There a lead byte such as `%81` takes the next byte with it, so classic ASP reads a `&` or `=` behind it (and a `;` in a
  cookie) as part of the value: `id=1/*%81&*/union` is one value. AppSec splits there and sees `id=1/*%81` and an argument
  named `*/union`. Rules over all arguments and names still see each piece; one keyed to `id`, or that needs both pieces,
  misses. This comes from reading the code of `asp.dll`.
- **Cookies:** ASP.NET Core URL-decodes cookie values (`a=%3Cx%3E` reads as `<x>`), AppSec gets them as sent. CRS and
  the hub's cookie rules decode first; a custom rule keyed to a cookie needs a `urldecode` transform. Known session and
  tracking cookies (`ASP.NET_SessionId`, `PHPSESSID`, `_ga` and so on) are not shown to AppSec as arguments, because
  the CRS blocks session names there. They are still in the `Cookie` header.
  [How classic ASP and PHP read a cookie](how-it-works.md#repeated-names) is confirmed by the live test on Windows
  Server 2022 and 2025, but not for PHP before 7.4.11. If an engine reads a cookie in another way, a rule can miss it.
- **Cookies in old ASP.NET Core versions:** 6, 7, 8.0 up to at least 8.0.16 and 9.0 up to at least 9.0.6 also start a new
  cookie at a `,` and after a character that a cookie may not hold. `x=1,cmd=...` holds a cookie `cmd` there, which AppSec
  sees as part of `x`, so a rule keyed to `cmd` misses it. 8.0.18, 9.0.8 and 10.0 do not (all read from their source code).
  Update the runtime, or write such a rule over the whole `Cookie` header.
- **OWIN (Katana):** its `Request.Query` splits at `;` too, and AppSec gets the query that way as well when System.Web runs
  the request, without the names of session and tracking cookies (`;jsessionid=`), which the CRS would block. A query with over 1000 `name=value` pairs,
  counted at `&` and `;`, is over AppSec's argument limit then. Its form reader also drops blanks in front of a name (`a=1&%0D%0Acmd=...` sent raw, not encoded), which
  AppSec keeps, so a rule keyed to that name misses it.
- **AppSec stops reading a body after its `body_read_timeout`** (default 1 s) and inspects what arrived. An AppSec on
  this server gets a body of a few MiB well within that. With a remote or overloaded one, raise it, or the end of a
  large body may go uninspected.

## Timeouts and body size

- **AppSec's time grows with the body.** With the CRS (Coraza, one desktop core) it takes about 3-5 ms per KB of form,
  JSON or text: a 64 KB form 200-300 ms, 1 MB 3-4 s. On the live Server 2022 box (t3.large, CRS in-band) a 1 MB form
  did not finish in 5 s.
- **A timeout blocks**, also with `passthrough` (unless `log_only`). So does any other AppSec failure of a request that
  sends AppSec more than 16 KiB. A client can cause both with a large body, so letting them pass would be a bypass. The
  cost is availability: while AppSec is too slow or down, such requests get 403, ordinary uploads included.

  **Size `appsec_timeout_ms` for `max_body_bytes`:** send a form of `max_body_bytes` (2x for a form with repeated
  names) through a test rule that blocks, read `appsec_us` in event 1000 and set the timeout well above it, or lower
  `max_body_bytes`.
- **A request can hold an IIS thread for more than one `appsec_timeout_ms`.** The AppSec calls are synchronous. The first
  call and its path spellings share one deadline, and each of up to 8 other
  [readings](how-it-works.md#calls-and-deadlines) gets a new one, so 9 times the timeout is the most for one URL. A
  rewritten URL is asked about again, at most twice. A reading is only asked about after AppSec answered every call
  before it, so an AppSec that hangs costs one timeout.
- With `passthrough`, anyone who can make AppSec fail in another way than a timeout (an error status, for example) on a
  request of 16 KiB or less gets through uninspected. Use `ban` (the default).

## Concurrency and memory

- **Enough clients together can still make AppSec too slow for everyone.** AppSec works on `routines` requests at a time
  and queues the rest, also those nobody waits for any more. With [`appsec_routines`](how-it-works.md#sharing-appsec)
  set, one client gets only a part of these places. That does not cover:
  - two or more addresses that send slow requests at the same time, with AppSec on this server (about four or more with
    AppSec elsewhere): each looks like an ordinary visitor. With 4 CPUs and 4 routines, visitors then waited about 0.2 s
    per request for two such addresses and 0.3 to 0.4 s for three, against 6 ms for one;
  - visitors who share the attacker's address (NAT, or a proxy missing from `trusted_proxies`): they share its places, and
    past 64 calls that wait the next is refused at once;
  - 1 routine, CrowdSec's default: one client can hold the only place, most other visitors are then refused, and a request
    that AppSec never answers holds it for about 33 s;
  - several worker processes (app pools, web gardens): each counts for itself;
  - out-of-band rules: they run after AppSec's answer on the same CPUs, and only CrowdSec could limit them;
  - a config without `appsec_routines`, or with 0: every client can fill AppSec. Event 1003 warns at each start.

  Give CrowdSec one routine per CPU, at least 4, set `appsec_routines` to that number divided by the number of
  protected worker processes, lower `max_body_bytes`, and limit request rates in front of the module (IIS Dynamic IP
  Restrictions, for example; behind a proxy use its proxy mode or the proxy's own limit; not tested with this module).
  More routines cost CrowdSec memory and start time; how much is not measured yet.
- **Many stalled uploads can end an honest slow one.** A stalled body holds no IIS thread, but memory and one of the
  application's concurrent requests. A worker process therefore limits both, by ending reads as if they had timed out
  (408, `body=read-evicted-at-N-bytes`). A client is an IPv4 address or IPv6 /48 here:
  - Past 1000 body reads, one of the client with the most reads ends: a stalled one if it has any, else its oldest.
  - Past the memory limit (see Memory below), one of the client with the most memory ends in the same way. Two kinds go
    before that: any read of a client with over half of the memory in use, then a large read that has stalled for a second,
    if its client holds more than an eighth of the limit.

  One address only hurts itself that way. A flood from about seven or more addresses can hit others. So can fewer that
  keep sending, when the other client itself holds more than an eighth of the limit (8 MiB of 64) and pauses for over a
  second. Limit connections in front of IIS.
- **About eight or more addresses that keep sending complete bodies over 16 KiB can use up the inspection slots.** At
  most 32 requests that send AppSec more than 16 KiB of body are inspected at once (`max_concurrent_bodies`), 8 per
  client (`max_concurrent_bodies_per_client`; an IPv4 address or IPv6 /64). Past that such a request gets 503 (with
  `log_only` it passes uninspected; event 1002). Smaller bodies need no slot. Clients behind one NAT address share the
  limit; for your own proxies set `trusted_proxies`.
- **Memory:** a body takes up to `max_body_bytes` until the request ends, and one and a half times that for a moment while
  its buffer grows. Each worker process counts for itself, so several app pools can together use a multiple of this:
  - **Bodies being read:** at most 1.5 times the largest `max_body_bytes` (overrides included) for 32 uploads, or for
    `max_concurrent_bodies` if that is higher. The limit is never under 64 MiB, which is what the default settings give,
    and otherwise at most a quarter of the server's memory or, in a 32-bit pool, of its address space.
  - **With `max_body_bytes` at 16 MiB** that is 768 MiB, in an x64 pool on a server with more than 3 GB. An x86 pool has 2 or
    4 GB of address space: with 2 GB the limit is 512 MiB, and fewer than 32 full uploads fit at once. A higher
    `max_concurrent_bodies` raises it to at most 1 GiB in an x86 pool, and to a quarter of the server's memory in an x64
    pool.
  - **While AppSec is asked,** a crafted body can add up to about 18 times `max_body_bytes` (its copy and 8 readings, each
    at most twice as large), and for a moment before that, while an XML body is read, up to about 100 times (the most
    measured is 88, in a Linux build of the same code). Count that for each of the `max_concurrent_bodies` requests
    inspected at once: 6 MB each with the default 64 KB, about 1.6 GB each at 16 MiB. That is not part of the limit above.
    Copies that cannot be allocated make the request a detection.

  Work this out before you raise `max_body_bytes`, above all for 32-bit app pools.
- **Windows client editions (Windows 10/11) are for testing only.** Their IIS serves only a few requests at once, so a
  few stalled uploads make every other request wait, with or without this module.

## Failure handling

- **Every CrowdSec restart is a window.** AppSec refuses connections for about 17-19 s then (measured with v1.8.3 and
  the CRS in-band rules). With `ban` (the default) every request gets 403 in that time. With `passthrough`, requests of
  16 KiB or less pass uninspected. The daily hub task restarts CrowdSec only when the hub's list of installed rules (names, versions,
  descriptions) is not the one it last started it with (so also once after the first install or upgrade that keeps that record), at a random time
  between 03:00 and 07:00. To choose the time yourself, use `-NoHubTask` and update the hub by hand.
- **No config file, or one without `api_key`: every request passes uninspected.** The module then has no policy to
  apply. Only event 1003 at the start of the app pool says so. Raise an alert on it.
- **A config file that exists but cannot be used** is replaced by [the copy install.ps1 made](how-it-works.md#config-file-and-its-copy).
  Requests still pass uninspected (events 1003 and 1002) when there is no copy, because the v0.5.0 installer never ran,
  or when AppSec refuses the copy's key. The copy does not follow edits by itself: run `install.ps1` again after every
  edit, a new API key included. Event 1004 shows `fallback_copy=stale` or `fallback_copy=missing`.
- **An override weakens protection for its path on purpose.** An application that chooses its handler from something
  other than the path (a query value, a header such as `X-Original-URL`, or the body), or that is also reachable under
  another path (a virtual directory, application routing), can be reached under the weaker setting. Keep the general
  setting strict and loosen it by path, not the other way round, and use a `site` override for such applications. More
  in [Overrides](how-it-works.md#overrides).

## Known legitimate senders that are blocked

Run with `log_only: true` first: event 1001 shows them. For the ones you need, add an
[override](how-it-works.md#overrides) for their path.

| Client or format | Override |
|---|---|
| gzip or br request bodies (OTLP, some SDKs, bulk imports) | `allow=encoding` |
| SOAP with MTOM or attachments, OData `$batch` (`multipart/related`, `multipart/mixed`), and the multipart senders below | `allow=multipart` |
| cXML and other XML with a `<!DOCTYPE`, JSON with a UTF-8 byte-order mark, and the JSON and XML senders below | `allow=structured` |
| UTF-16 XML or text | `allow=charset` (and `structured` for XML) |
| A body over its [copy limit](how-it-works.md#copy-limit), XML under an unlisted type whose DOCTYPE uses a parameter entity, or JSON under one with over 8000 values that cannot [share an argument](how-it-works.md#json-or-xml-under-another-type) (for example, in 64 KB, different strings under 6 characters that mix letters with spaces or hold quotes) | `allow=form_copy` |

`log_only=true` or `off=true` for the path also work, but give up more. Newline-delimited JSON is allowed.

With the CRS, AppSec can also block a raw binary body sent as `application/octet-stream` (for example with
`curl --data-binary`; not a file in a `multipart/form-data` form): it reads a type it does not know as a form. In the live
test it blocked harmless UTF-16 JSON, and passed 40 KB of random bytes and a DLL. This is AppSec's verdict, so no `allow`
changes it. Test such a path with `log_only=true` first, then keep that, use `off=true`, or turn the rule off in CrowdSec.

A client that needs more than 10 s to send the first `max_body_bytes` of its body gets 408: at 64 KB that is slower than
about 6.5 KB/s, at 1 MB slower than about 100 KB/s. No `allow` changes that; lower `max_body_bytes` for the path.

### Multipart senders

- Any client (every browser included) whose field name has a non-ASCII character, for example `<input name="имя">`, or
  whose file name ends in one, for example a Japanese file name with no ASCII extension (the last UTF-8 byte is also a
  shift_jis, gbk or big5 lead byte).
- Uploads from a shift_jis, big5 or gbk page whose field or file name has a character with trail byte 0x5C (for example
  `表` or `ソ` in shift_jis).
- Browser uploads of a macOS or Linux file whose name contains `\` (Go reads a backslash as an escape, System.Web does
  not), and Internet Explorer and IE mode (the client path in `filename` has backslashes).
- Jersey (JAX-RS) file parts (`filename`, `modification-date` and `size` come before `name`).
- A form field (no file name) that starts with a UTF-8 byte-order mark, such as an Excel "CSV UTF-8" file sent with
  `curl -F 'csv=<file.csv'` or Python `files={'csv': (None, f)}`.
- Go `mime/multipart`, Ruby `Net::HTTP` and Python `urllib3`/`requests` when a name contains `"` or `\` (they escape it
  with a backslash, which System.Web reads differently).
- Apache HttpClient text parts with non-ASCII text in its default `ISO-8859-1` charset.
- A client that sends a field name with an apostrophe without quotes (`name=it's`), such as .NET `HttpClient`: PHP reads `'`
  as a quote there. Browsers and curl quote names. An apostrophe in a file name is fine.

### JSON and XML senders

- JSON with a UTF-8 byte-order mark, for example written with .NET's `StreamWriter(stream, Encoding.UTF8)`.
- XML-RPC (its `<params><param>` elements) and RSS or Atom feeds (`<link>`) posted as XML.
- WCF and ASMX messages whose data contract has an element named `param`, `area`, `link`, `meta`, `base`, `input`, `col`
  or `frame` (any case) with content.
- XML whose declaration names `ISO-8859-1` or `us-ascii`; and any body or form sent with `charset=us-ascii` that holds a
  non-ASCII byte (raw, or `%XX` in a form): .NET reads each such byte as `?`.
- XML that is not well formed in a way AppSec's parser fails on, also after the root element. .NET's own parsers refuse
  these too, unless they stop reading at the root's end. HTML fragments sent as `text/html` are judged the same way.
- XML element or attribute names with characters only XML 1.0 fifth edition allows (for example U+0132 or anything over
  U+FFFF): .NET refuses them, PHP's libxml2 takes them.
- JSON whose flattening exceeds Coraza's budget, for example a chart payload with about 150 or more small integers in
  nested arrays.

## Deployment and trust

- **Every app pool on the server can read the API key.** The module runs inside the app pools and has to send it. With
  the key, any site's code can call AppSec itself with any `X-Crowdsec-Appsec-Ip`: a few blocked requests get that IP
  banned (a 4 h `appsec-native` ban on CrowdSec 1.8.3) by every bouncer on that LAPI, so an admin's or a monitoring
  host's IP can be locked out. Do not rely on the module to protect co-hosted sites from each other's code; use separate
  servers for sites you do not trust.
- **Any app pool can write to the event log**, because the module does. Any site's code can add fake events or fill it.
  Only SYSTEM, Administrators and Event Log Readers can read it.
- **The connection to AppSec carries the API key and each request's cookies, credentials and body.** Keep AppSec on the
  same machine, or use `https`. The module logs event 1003 for plain http to another machine, and install.ps1 refuses to
  write such a URL without `-AllowInsecureAppsecUrl`.
- **Over plain http nothing proves who answers on AppSec's port.** Whoever listens there gets every site's requests and
  the API key, and can allow them all. For an AppSec on this server that the `crowdsec` service runs as SYSTEM,
  install.ps1 adds a [port guard](how-it-works.md#port-guard): Windows then lets only that program use the port, also
  while CrowdSec is stopped. [Tested](testing.md#port-guard-probe-on-windows-server-2022-and-2025) on Windows Server 2022 and
  2025. What stays open:
  - An administrator can remove the guard. Nothing on the server can stop one.
  - At boot there is a short time before Windows' filtering service (Base Filtering Engine) starts and loads the filters.
  - There is no guard with `-AllowOtherAppsecProcess` (Docker, WSL, a service wrapper), or when the service runs under
    another account (install.ps1 warns). Any local account can then take the port while AppSec is down. Use `https`: its
    certificate says who answers. install.ps1 and the daily task check who listens, but cannot prevent it.
  - After you change AppSec's port, move `crowdsec.exe` or change the account of the service, run install.ps1 again.
    Otherwise AppSec cannot start, or its new port has no guard.
  - A program that took the port before the guard was added can still listen on it. It gets no connections, but while it
    runs CrowdSec cannot take the port (measured on Windows Server 2022). End it and start CrowdSec again.
- **CrowdSec's folder:** install.ps1 locks `C:\ProgramData\CrowdSec`, because CrowdSec's installer lets every local user
  add files there, which `cscli` and the CrowdSec service then read as SYSTEM. What the lock does not cover:
  - A program that opened a file or folder there before the lock keeps its access until it closes it, or ends. It can
    still change that file, or turn an empty folder into a link, without a change of owner or rights to see. Restart the
    server after the first lock, and after you repair a file. What it left behind (a file, a link) the next run of
    install.ps1 or the daily task finds, but not changed content of a file that administrators own.
  - A CrowdSec service under an account of its own must be able to write its database, so the scripts do not lock the
    folder for it: install.ps1 stops and prints the commands that do, and that leave the account its `data` and `log`
    folders. That account is then trusted in `data`, and only there.
  - Folders moved elsewhere with `config_paths` are neither locked nor checked, because the scripts do not know who else
    needs them. install.ps1 names them; make sure that only SYSTEM and Administrators can change them.
  - With `-KeepCrowdsecAcl` any local user can stop the rule updates with one added file, and can add one between a check
    and the command after it.
- **Events and alerts can hold personal data:** URLs, host names and client addresses. `log_query: names` (the default)
  hides query values in this module's events; paths are always logged. CrowdSec's own alerts show the URI AppSec got.
  Where classic ASP, PHP or System.Web runs, that includes the values of cookies other than known session and tracking
  ones. Mind this when you forward logs or enrol CrowdSec in its console.
- The module entry is locked (`lockItem`) in `applicationHost.config`, so a site's `web.config` cannot `<remove>` it. An
  administrator can still remove or unlock it.
- Windows Server 2012 R2 is untested. The DLLs use the static CRT and only Windows 8.1-era APIs, so they need no VC++
  redistributable.

## Unsigned DLLs and scripts

The DLLs and PowerShell scripts have no Authenticode signature, so Windows shows no publisher for them. The
[attestation check](installation.md#2-get-the-module) proves that the zip comes from this repository's CI, but Windows
itself does not look at it. This matters on a server that allows only signed code. Nothing in this section is tested with
the module; the commands follow Microsoft's documentation. Try the policy in audit mode first.

- **App Control for Business (WDAC) and AppLocker DLL rules** need a hash rule for each DLL, and new ones for every
  release. They compare the Authenticode hash, not the file hash in `SHA256SUMS`, so let Windows make the rules from the
  DLLs you verified (`$out` as in that check):

  ```powershell
  $dlls = "$out\x64\crowdsec-iis-bouncer.dll", "$out\x86\crowdsec-iis-bouncer.dll"

  # App Control: writes a policy file with only these rules. Merge it into your policy, do not deploy it alone.
  $rules = $dlls | ForEach-Object { New-CIPolicyRule -DriverFilePath $_ -Level Hash }
  New-CIPolicy -Rules $rules -FilePath .\crowdsec-iis-bouncer.xml

  # AppLocker: prints the rules as XML.
  Get-AppLockerFileInformation -Path $dlls | New-AppLockerPolicy -RuleType Hash -User Everyone -Xml
  ```
- **App Control also limits the scripts.** PowerShell runs a script that the policy does not allow in
  [Constrained Language Mode](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement),
  and `install.ps1` uses .NET calls that this mode refuses. It also compiles a little code while it runs, which the
  policy may block even when the script itself is allowed.
- **Antivirus and EDR products** may trust an unsigned DLL less. If one reports it, verify the zip again before you add
  an exception.
