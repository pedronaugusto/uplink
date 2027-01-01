# uplink design

uplink is an HTTP client and server, HTTP/1.1, HTTP/2 and WebSocket, with the
codecs they are built from. This page says
how it is put together and why: the layers, who owns which state, what always
holds, and the decisions that shaped it. The README says what it does and how
to use it.

## Layers

```
 ws         WebSocket over what a client or a server hands over; capsules, the
            datagrams of RFC 9297 over the same; ReverseProxy, a server's handler
            over a client
 server     Server, its connections, Request, Response, Handler; Router and the
            comptime routes; Files
 client     Client, Request, Response, Outgoing; the policy: redirects, retries,
            origin authentication, cookies, decoding, hooks
 pool       which connection serves which exchange: idle sets, route limits, waiters
 coding     warp's decoders and encoders, a body's codings undone or applied
 transport  one connection: TCP, then TLS to a proxy, a CONNECT or SOCKS tunnel,
            TLS to the server; connections shared by requests, HTTP/2's; the
            buffers connections borrow; a body as its framing delimits it; a
            head gathered from a socket
 net        names and sockets: lookup, resolvers, DNS, Happy Eyeballs, socket
            options, an operation and its deadline
 tls        how connections use cloak's TLS: client options, what an alert says
            about a client certificate, the shape of the buffers
 wire       sans-I/O codecs: HTTP/1.1 heads and bodies, HTTP/2 and HPACK,
            HTTP/3's frames and QPACK, capsules, WebSocket frames, fields, dates, ranges, cookies, cache rules, auth
            challenges, SigV4, netrc, DNS, SOCKS, SSE, form, multipart, media types, URLs
```

Each layer imports only the ones below it. `wire` imports `std`, aegis and
almanac, which has the calendar; `tls` imports `std` and cloak, the TLS engine;
`net` and `transport` import reactor, the evented `std.Io`, for the sockets' deadlines, name lookup and
connecting. `net` and `tls` are siblings: neither knows the other. The rule is not a
convention: `ci/layers.zig` gives every production source one place in an
ordered list of finer layers, and gantry's lint fails a source that imports
upward or has no place. A second rule bans the spelling of `io.async` and
`Group.async` from `src/` (see "What always holds").

`wire` is public, and it is a module of its own, `uplink.wire`. A program that
wants HTTP's syntax without a client, or a stack of its own, takes the codecs;
none of them takes an `Io` or opens a socket, and the few that allocate take the
allocator in the call.

## Modules

Three modules are published. `uplink.wire` is `src/wire.zig` and what it
reaches, on `std`, aegis and almanac. `uplink` is everything else on top of it, and
re-exports it as `wire`. It is `src/uplink.zig` alone, a list of names over a third
module, `uplink.core` (`src/core.zig` and what it reaches), which the build makes and
does not publish: no program can name it. So another public module can stand on the
same connections and bodies, with the same types, and hold what only some programs
should compile. `uplink.h3` is the one there is: HTTP/3, which alone needs QUIC. Its
package is a lazy dependency, asked for by the function `h3` of build.zig, so a
program that does not call it fetches nothing of it. The client imports the codecs through the module, never
by path, so a type is one declaration whichever name a program reaches it by,
and the compiler holds `wire` to its three imports.

Why a module and not only the layer: Zig analyses what is used, so a program that
imports `uplink` and calls the codecs compiles none of the client. What neither avoids
is the download: a build that depends on uplink downloads reactor, cloak, warp,
xenoglyph and airlock with it, whichever module it imports. A separate module buys
something only where a part's dependencies should not be compiled by those who do not
use it, and the codecs are such a part: a server or a proxy parsing HTTP/1.1 has no use
for the client's runtime or its TLS. `tls`, `net`, `transport`, `coding`, `pool` and
`client` are not modules: they share reactor, cloak and warp, and no user wants one
without the rest.

The build has no option. Every module is always declared, and reactor, cloak, warp,
xenoglyph and airlock are plain dependencies, for `uplink` needs them all: Zig downloads
them with uplink before its `build` runs, and compiles them only in a program that imports
`uplink`. A wire-only user imports `uplink.wire` and compiles `std`, aegis and almanac; the common
user, who builds the client, imports `uplink` and gets the whole package. A choice of what
to build is the program's imports, never an argument to the dependency: two dependents
asking with different arguments would get two copies of the package.
`zig build check-consumer` builds the client's project from the package's directory
with fetching off and only the packages uplink's graph needs in the package directory;
`check-wire-consumer` is the wire-only one, with the same packages: a project that
imports `uplink.wire` alone compiles nothing of the client, and a build script that
reached for shakedown or preflight, which no consumer has, fails there. `wire`'s own tests run as the root of their own build (`src/wire_test.zig`),
because a module's tests run only from the build that has it as root.

## One owner per state

| State | Owner |
|---|---|
| A socket, its layers, its buffers while busy | `transport.Connection`, held by an exchange while busy and by the pool while idle |
| Which connection serves which request; idle sets; per-route counts and waiters | `pool.Pool`, and nothing else |
| The I/O buffers connections and exchanges borrow | `transport.BufferPool` |
| A connection requests share, its streams and its protocol state | `transport.H2`, behind `transport.Multiplexed` and `transport.Stream`, which the pool and an exchange go by |
| Read and write deadlines | `net.Timed`, one for each socket, over reactor's `net.Deadlines`: a connection hands it each operation's nearest deadline |
| The proxies, and their answers to challenges | `transport.Context` (the proxies), `transport.ProxyAuth` (one answer per proxy, shared by its connections) |
| Answers to servers' 401s | `client.OriginAuth`: per origin, counted by the requests using them, told to `Credentials` once |
| Trusted authorities | cloak's `Trust.Snapshot`, immutable and shared between clients; the system's one is `transport.Context.SystemTrust`'s |
| Cookies | `CookieJar`, the caller's, shareable between clients |
| Hosts reached over TLS alone | `Hsts`, the caller's, shareable between clients |
| Where an origin answers over HTTP/3, and where that failed | `client.Alternatives`, a client's own |
| The HTTP/3 connection being made to an origin, and who waits for it | `client.Ways`, a client's own |
| Name answers | `net.Resolver.Cache` (a client's own) around the caller's or the system's resolver |
| Body framing state | the exchange's `transport.Body` |
| Everything a request of one client shares | `client.Shared` |
| What a server's connections share: options, buffers, encoders, counters, the live list | `server.Context` |
| A server's tasks, each canceled alone: its connections', and the requests' on one that carries several | `server.Tasks` |
| One served connection's socket, TLS session and wait, and who its client is | `server.Socket` |
| A served HTTP/2 connection's streams and protocol state | `h2.Session`, behind `server.Stream`, which a request and its response go by |
| The patterns and their tree | `server.Router` |

A lock sits beside the data it guards, in aegis's `BlockingGuarded`, so the
state cannot be reached without it. The few counters read without the lock
(`Pool.count`, the number of kept answers, `Client.stats`) are atomics beside
the lock, and say so where they are declared.

## What always holds

- **`Io` is an argument.** Every call that can block takes `io` right after
  `self`; a `Client`, a pool, a jar or a cache keeps an allocator at most.
  std's `Io.Reader` and `Io.Writer` take no `Io` in a call, so what reads or
  writes through one (a connection, a body's reader or writer) holds the `Io` of
  the exchange it is in, and of no other after.
- **No uplink task waits on work started with `io.async`.** Zig 0.17 no
  longer promises `io.async` runs beside its caller, so a wait on it can be a
  wait on nothing. Work another task waits on is started with `io.concurrent`
  or done inline.
- **No task per client connection.** An idle one has none, on any `Io`: idle
  expiry is judged when a connection is taken or kept, and a wait is its
  caller's. An HTTP/3 connection made beside the requests has one while it is
  made. An operation with a deadline costs none on a reactor runtime, where the
  kernel keeps it, and one while it lasts on any other `Io`.
- **A warm exchange allocates nothing.** On a kept HTTP/1.1 connection,
  cookies and a kept answer to a challenge included, a small exchange takes
  buffers from the client's pool, writes with one `writev`, reads once and
  looks at the socket once. An answer from a memory cache allocates nothing
  either. Tests count it; none is timed.
- **A fired deadline poisons its connection.** It reports `TimedOut` and is
  never reused. A cancel during a head leaves nothing in the pool, and a
  cancel during a body closes the connection.
- **Nothing a caller passes can add a line to a request.** Every method,
  target, name and value is checked before a byte is written.
- **Credentials do not leave their origin.** A kept answer is sent to the
  origin it was given for and no other; a redirect that crosses origins drops
  `Authorization`, `Cookie` and `Proxy-Authorization`. Secrets live in aegis
  secret owners and are wiped before they are freed.
- **A client does not move once it has made a request, nor a response once
  its reader has been asked for.** Connections and readers point into
  them. The doc comment of each says so.
- **Every function has a named error set**, but a handler and what stands in for
  one (`Files`, the routers, a `Rewrite`), which fail with any error; a failable
  end leaves its value valid; `deinit` never fails.

## Decisions

### Messages

- **The HTTP/1.1 parser and the chunked codec are uplink's own.** Framing is
  where request smuggling lives, so the grammar is held to the RFC in one
  place: a status is three digits, a `Content-Length` is digits only, `Connection`
  and `Transfer-Encoding` are read as the lists RFC 9110 defines, a chunk size is
  at most sixteen hex digits, a chunk extension is skipped under a cap
  (4 KiB), a body's framing takes no more than 16 KiB past 16 bytes a chunk and
  twice its data (Go's rule), and a head is capped (64 KiB). Heads are parsed in place, lines found
  thirty-two bytes at a time, values checked for control characters sixteen at
  a time, and the names uplink itself reads indexed once, so a lookup of
  `content-length` is a field read. The response parser is held, on fixed and
  random heads, to a reference written from the RFC's grammar.
- **Strict in what it writes, lenient in what it reads.** Requests are
  validated whole before they are sent. Responses accept a bare LF and unfold
  an obsolete folded value, which RFC 9112 permits a recipient and which real
  servers send. `h1.Lenience` names the two modes, `response` and `request`.
- **Framing follows RFC 9112 §6.3 in its order**, and a response whose framing
  is ambiguous (`Transfer-Encoding` beside `Content-Length`, differing lengths)
  is never trusted with another exchange: its connection is closed.
- **The wire layer is public and sans-I/O** so the same grammar serves the
  client, tests (including a reference parser and differential tests) and
  anyone building another stack.
- **A body that can go again says how.** `Body.source` is opened each time the
  request is written and closed after, so a redirect, a retry or a challenge
  sends it from its start. A reader has no start to go back to, and seeking one
  would be a guess about the caller's stream. The source is opened before the
  head goes: one that cannot be opened costs the connection nothing.
- **A trailer's values are read when the body has gone.** A checksum is known
  then and not before. The names go in `Trailer` ahead of the body, and a body
  with trailers goes in chunks in HTTP/1.1, whatever its length. Fields that
  are needed before the body (framing, routing, credentials, conditions, the
  content's type) are refused, as RFC 9110 §6.5.1 has it, by the one rule
  (`wire.fields.mayTrail`) a server's response and the proxy keep to as well.
- **An answer before the answer is a hint.** A 1xx but 101, which is the
  caller's response, is told to the request's
  hook as it is read, in the order they came, and changes nothing of the
  exchange. Over HTTP/2 at most sixteen wait for a request that has not come to
  read them; past that they are dropped, as RFC 9110 §15.2 lets a client. A
  server sends them only before its response, and none to HTTP/1.0.
- **A media type is a value** (`wire.media.Type`), read by RFC 9110's grammar
  and refused whole where it is none. Names have no case, a parameter's value is
  compared exactly and a charset without case, and a token is the same as the
  string that says it.
- **What a client wants is one number for a type** (`wire.media.Accept`): the
  weight of the most specific range that holds it, wherever it stands in the
  field, 0 for a refusal and for a type nobody named. Without the field every
  type is wanted; an empty one names none. An element that is no range is
  passed over and a weight that is none is 0, as in `Accept-Encoding`. A range
  with a parameter holds only the types that have it: a server that means
  `application/json` for `application/json;charset=utf-8` offers both. One pass
  over the field answers for one type, and nothing of it is kept.

### URIs

- **`wire.uri` is the strict URI recognizer**: RFC 3986's generic
  syntax with every component's grammar (IPv6 in all its forms, IPvFuture,
  IPv4 dec-octets) and RFC 3987's IRIs (`ucschar` everywhere, `iprivate` in
  the query). It is sans-I/O, allocates nothing, and reads nothing past its
  text. `parse` takes the text as `aegis.input.Untrusted` and the production
  it must be (`Form`: URI, reference, absolute, relative); `check` answers
  JSON Schema's `uri`, `uri-reference`, `iri` and `iri-reference`; `resolve`
  is RFC 3986 §5.2 with dot segments removed, and nothing more normalized.
- **Refused by the grammar, not by taste**: an IPv6 zone identifier (RFC 6874
  is not RFC 3986), a non-digit port, a `%` without two hex digits, spaces,
  controls and backslashes, a scheme not starting with a letter, any byte past
  ASCII in the `uri` charset, and in the `iri` charset invalid UTF-8, code
  points outside `ucschar` and the bidi formatting characters RFC 3987 §4.1
  forbids.
- **Two URIs are compared by RFC 3986 §6.2, and no further**
  (`uri.equivalent`): case of scheme, host and hex digits, an unreserved
  character encoded for nothing, dot segments, the scheme's own port, no path
  for `/`. It serves checks a credential hangs on, as DPoP's `htu`, so where the
  RFCs leave room two URIs are not equal: no reserved character equals its
  encoding, nothing is decoded twice, a userinfo counts, and a host's other
  spellings are other hosts. The caller says whether the query and the fragment
  count (`uri.Extent`). The two are compared as they are walked, a path from
  its end, where a `..` says what before it is gone; `uri.normalize` writes the
  same form into the caller's buffer, and the tests hold each to the other.
- **`wire.url` is a different job**: an `http` or `https` request's parts,
  read leniently, as written, as a browser takes a `Location`. It is not to
  be made strict; what must be exactly a URI is asked of `wire.uri`.
- The proof is JSON-Schema-Test-Suite's format cases (vendored under
  testdata/, MIT), RFC 3986 §5.4's 41 resolution examples, every IPv6 form and
  its near misses, recomposition and resolution properties, the equivalent URIs
  of RFC 3986 §6.2 and RFC 9110 §4.2.3 beside pairs that only look so, and
  fuzzing.

### Connections and the pool

- **A route is where a connection goes**: TLS or not, host (compared without
  case), port, and the proxy it goes through. It holds its host by value, in
  a bounded array the size of the longest host name, so a copy of a route is
  whole on its own: nothing it names can be freed under it, as a host slice
  into a closed connection once was. TLS settings are the client's,
  the same for every route, so they are not part of the key. Connections with
  equal routes are interchangeable.
- **The most recently used idle connection is taken first.** It is the one most
  likely still open at the server. An idle list is allocated once, at its cap;
  keeping and taking a connection allocate nothing after that. One idle longer
  than `idle_timeout` is closed instead of used. An HTTP/2 connection no request
  uses is idle too: it counts against `max_idle`, and the one idle longest,
  whichever protocol it speaks, is closed for a new one.
- **One request dials an HTTP/2 route, the others wait for its connection.**
  Many requests at once to a server the client has no connection to yet would
  each open one, where one carries them all. The pool knows a route speaks
  HTTP/2 by prior knowledge or by what ALPN last agreed there. A dial that
  fails, or agrees HTTP/1.1, lets those waiting dial for themselves, all at
  once, so a server that is down costs each its own timeout and not the sum. To
  a TLS server not met before each request dials, since waiting would put
  HTTP/1.1 requests in a row; those that find another's HTTP/2 connection
  already there use it and close their own.
- **A kept connection is looked at before it is used**: one `recv` that peeks
  and does not wait, so an end or stray bytes close a plain connection. Over
  TLS the bytes may be a ticket or a close, and only the session can tell: each
  session takes in the records that came (`Session.takeArrived`), a proxy's
  before the target's and a tunnel's stream before both, and the connection is
  used when none closed and nothing is there to read. On Windows the look asks
  the system whether the socket has something, without waiting, and reads it. The old way, noticing a stale
  connection at the write and sending again, misses the streaming `begin`, and
  costs a failed write; the look is the fast path and a single resend stays for
  the race between the look and the write, which every HTTP client has, allowed
  only when no response byte arrived and the request is idempotent, its body
  none or in memory: the server may have acted on one it did not answer. A
  request is idempotent by its method, or because its caller says so
  (`Request.idempotent`, RFC 9110 §9.2.2): no rule of the client's can tell.
- **An HTTP/2 connection is looked at too, by reading it.** Bytes are no fault
  there: settings, pings and window updates come between requests, and so does
  the GOAWAY that ends the connection. A request about to share one takes the
  reading token when it is free, takes the whole frames that came, waiting for
  none, and goes on another connection when one of them was a GOAWAY or the
  socket is at its end. Over TLS the sessions take in what came first, as above.
  With part of a frame already read, the look goes no further: a close behind
  it is found by the exchange that reads next.
- **A route may be limited**, and past its limit a request waits first come
  first served, until a connection comes back or closes, its deadline passes or
  its task is canceled. A connection given back goes straight to the first
  waiter; an HTTP/2 one goes to as many as it has room for, when it is first
  shared and as each stream on it ends.
- **A response released with a little of its body unread reads it**, within
  one budget, `drain` (64 KiB, all of it by 100 ms from the drain's start), so
  the connection can be kept instead of closed. A body that does not end within
  it, whatever kept it (more left, a trickling peer, an event stream), closes
  the connection instead, as Go's client does; the server drains a request's
  unread body by the same rule.
- **An idle connection holds no I/O buffer of its own.** Buffers come from the
  client's `BufferPool` in three sizes (4 KiB, one TLS record, 72 KiB) and go
  back when the connection is put away; a response's head, its fields and its
  body reader share one buffer, and a decoder with its window another. The
  pool keeps a bounded number of each size, threaded through the free buffers
  themselves.
- **`Pool.Kind` is a union** of an HTTP/1.1 connection, held by one exchange at
  a time, and an HTTP/2 one, shared; routes, limits and waiters are the same for
  both. `wire.Version` names `h3` too, so that a `switch` over it is exhaustive.
- **Layers on a connection are what the route needs, in order**: TLS to an
  `https` proxy, a `CONNECT` tunnel or a SOCKS negotiation, TLS to the server.
  A request to an `http` server through an HTTP proxy goes in absolute form
  instead. SOCKS4 refuses an IPv6 host; 4a and 5h leave resolving to the proxy.
- **A tunnel over HTTP/2 is one stream on a proxy connection of its own**
  (`Proxy.http2`, `transport.H2Tunnel`; RFC 9113 §8.5). The target's connection
  runs over the stream as another's over a socket, owns the proxy connection
  under it, and closes both. Sharing one proxy connection between tunnels would
  tie routes that know nothing of each other to one window and one failure. A
  proxy that does not speak HTTP/2 is refused (`ProxyProtocolError`) and not
  asked again over HTTP/1.1: a caller who asked for it gets it or hears why not.
  A 407 is answered on a new connection, twice at the most, the second for a
  Digest nonce gone stale. An `http` target still goes in absolute form over
  HTTP/1.1, which needs no tunnel.

### Time

- **Deadlines are per operation, not a task per connection.** `connect` covers
  the lookup and every attempt, `handshake` each TLS handshake, `CONNECT`
  exchange and SOCKS negotiation, `activity` any read or write that moves
  nothing, `low_speed` a connection that moves too little over a window, and a
  request's own `timeout` everything from waiting for a connection to the last
  read of its body, retries and redirects included. The nearest deadline of an
  operation goes to reactor's `Deadlines` with the operation. On a reactor
  runtime it is the kernel's: the operation ends at its deadline and no task
  watches. On any other `Io` the operation runs in a task of its own, raced
  against its deadline and canceled by it, so an idle client costs no task and
  no wakeups. Either way an operation with no deadline
  reads no clock.
- **A deadline in the middle of a write ends the connection**, for part of a
  message may have gone. On an HTTP/2 connection that is the end for every
  request on it, so a write there has the time of the task that makes it, and
  the harm is kept small: the task's own request fails with `TimedOut`, the
  others with `ConnectionFailed`, and those that may be sent again are. A write
  the socket took whole ends nothing, whatever the clock says after. A task
  whose time is over begins none: the frames it leaves go with the next task
  that waits or writes, one that waits is woken for them, and only on a
  connection with no other request does it write them itself, its stream's
  reset for one, within 100 ms (`Connection.last_word`). The frames a reader
  answers with have the reader's time, but a wait that only asks whether
  something came (`awaitReadable`) gives them none of its own, as it is to
  leave the connection as it was. HTTP/2's preface goes before the connection
  is shared, within the time of the request that opened it, and the GOAWAY and
  the close_notify of one that closes within 100 ms.
- **Why a task on other `Io`s.** Zig 0.17's `Io.Threaded` cannot bound a socket
  operation everywhere: on Windows a timed read or write is refused, on POSIX
  a timed write waits only for the socket to take bytes and then blocks in
  `sendmsg` while the peer keeps its window shut, and the connect timeout is
  not implemented on any system. reactor's connect keeps its timeout in the
  kernel on a runtime and, on any other `Io`, abandons the attempt by canceling
  the task it runs on.
- **Without a task to spare nothing runs unbounded**: a socket's reads and
  writes are bounded on the calling thread, by `Io.operateTimeout` where the
  `Io` can and by reactor where it cannot; a pipe's the `Io` cannot bound are
  refused with `ConcurrencyUnavailable`; a lookup, a service binding's
  lookup and a Unix socket's connect, which only a task can bound, are
  refused so too, and so is a connect with a timeout.
- **A Unix socket is read by reactor's `readUnix`**, a kind of `Endpoint` of its
  own: on Windows and macOS a read that waits in the system can miss that the
  other end shut its sending side, on Windows that it closed too, and wait for
  good. The dial knows its socket is one. A server asks
  the system once for each listener (`reactor.net.isUnix`), as std's `Stream`
  holds an IP address either way, and reads one of unknown kind so too there.
- **An answer ends the body it did not wait for** (RFC 9112 §9.5, RFC 9113
  §8.1). Over HTTP/1.1 a final head of 300 or above is looked for past the
  body's first 64 KiB (4 KiB over a Unix socket or a named pipe, whose buffers
  take less), before each write and while one waits: the write is then in a task
  of its own, so that it can be given up, on a socket and on a proxy's HTTP/2
  stream. With no task to spare a write that waits is not watched. A success is
  no reason to stop, for the server may make it of the body as it goes. The rest
  of the body is dropped and the connection closed after the response.
- **A request and its response go at the same time where two tasks have them**
  (`client.Request.Body.streamed.both_ways`, `server.Request.bothWays`), over
  every version. One writes and one reads, and neither waits for the other:
  `transport.Duplex` holds what each has to know, whether the body has any use
  left and when something last moved.
  - Asked for, and not found out: the common request has one task and its
    fields, and pays nothing for the second.
  - A wait ends once both ways were silent for `Timeouts.activity`. A way that is
    quiet by design, a call that listens for an hour, is no fault while the other
    moves; two that are quiet together are the silence the timeout is for.
  - An answer of 300 or above leaves the rest of the body, and any other when the
    caller says so (`Outgoing.leave`). What is written from then on goes nowhere,
    so the task that writes comes to its own end without a failure to tell from a
    real one. Over HTTP/2 and HTTP/3 the stream is reset and the connection goes
    on; HTTP/1.1 has no other way to say it than to close.
  - A body given up (`Outgoing.giveUp`) is not ended: the server is not to take
    a part for the whole. That is a reset, and over HTTP/1.1 a connection cut.
  - Over HTTP/1.1 a write past what the socket's buffers take has a task of its
    own, as one that watches for an early answer has: a deadline under way cannot
    be moved, and this one moves with every byte that comes.
  - `Outgoing.receive` follows no policy. A redirect or a retry needs the body
    again, which has gone, and its caller is a task that cannot stop the other.
- **A write that failed leaves what the server said before it.** Any final head
  is then the response, a success too, on either protocol, and the connection
  carries nothing more; with none the write's failure stands. What came before
  the peer broke the connection is there already, and a connection that ended
  ends the look at once, so only a write that failed on a connection still open
  waits: 100 ms (`Connection.last_word`), or over HTTP/1.1 to the call's own
  deadline when that is sooner. Over HTTP/2 the frames are read for every stream
  before the connection fails for all. A peer's reset may make the system drop
  what came and was not read, and that answer is lost.
- **Every span uplink takes or reports is std's `Io.Duration`**: a timeout, a
  delay, a keepalive, a lifetime, and what the observer is told a step took. Any
  value may be written: one below zero is zero, and one longer than 584 years is
  that, held to it by aegis's `clampSpan` where a span meets a clock
  (`span.after`) and by `clampTimeout` for an `Io.Timeout`, so no deadline
  overflows. Sizes are aegis's `Bytes` (`max_head`, `drain.bytes`, the zstd
  and Brotli windows). A value of the wire (`wire.sse.Retry`, `wire.cookie.MaxAge`,
  `wire.Second`) keeps the unit its field is counted in.
- **Instants on the awake clock are a type of their own** (`transport.awake`),
  stored as `i64` nanoseconds in the pool's idle list. A time
  from another clock cannot meet one, spans are checked, and a deadline too far
  off to hold is the latest instant instead of an overflow.
- **Every wait is `io.sleep` or a timed wait on the `Io`**, so tests move time
  by hand with shakedown's `Clock`, and a wait is cancelable.

### Names and dialing

- **A lookup is reactor's.** std's lookup puts its answers one at a time into a
  queue, and run inline with nothing draining the queue it waits on itself once
  a name has more answers than the queue holds: `getaddrinfo` puts every result
  libc gives, and std's own DNS client puts one per record and one per line of
  the hosts file, whatever its documented bound. reactor's `net.resolve` never
  puts more than its queue holds on a runtime, runs as a task of its own
  elsewhere, and with no task to spare a libc target calls `getaddrinfo` on the
  caller's task into a bounded slice while any other target returns
  `ConcurrencyUnavailable` for a name (an address needs no lookup). It does not
  hang. The limit on a lookup is uplink's, an `Io.Timeout` that
  `Resolver.lookup` takes: it races the lookup against a sleep, and a dial
  gives it the one deadline its attempts end at. With `.none` the lookup runs
  on the caller's task.
- **Happy Eyeballs is uplink's own** (RFC 8305): the addresses are ordered
  with the families alternating from the first the resolver gave, attempts
  start one at a time, each `attempt_delay` (250 ms) after the last or at once
  when it fails, and the first to connect wins while the rest are canceled. std's
  `HostName.connect` is not used, because it starts its attempts with
  `io.async`. Each attempt is reactor's `net.connect` ending at the one
  deadline, so a single address is dialed on the caller's own task, with no
  task beside it on a runtime. The delay is armed beside an attempt and a delay
  outrun by a failure is recognised as stale by the count of attempts it was
  armed at. Without a task to spare the addresses are tried in turn. A broken IPv6 path
  costs a quarter second, not a timeout, and a healthy host is not hit with a
  connection per address.
- **The test for the delay runs on a manual clock**, so its bound is exact: the
  second attempt starts exactly one delay after the first, one millisecond
  short of it starts nothing, and a refusal starts the next attempt with the
  clock not having moved.
- **Neither family crowds the other out.** A name may have more addresses than
  there is room for, 16 in a cache and 32 in a dial. Half the room is each
  family's, and what one cannot fill the other takes (`Resolver.Room`), so a
  name with 16 IPv6 addresses is still tried over IPv4. The order stays the
  resolver's.
- **Resolvers stack.** A `Resolver` is a context and a function; `Static`
  answers chosen names, as a pinned address does, and passes the rest on;
  `Cache` keeps answers for a minute and wraps another. A client keeps a cache by
  default. The time is the cache's option, the same for every name: the records'
  own are not carried through the `Resolver`, whose system lookup has none to
  tell.
- **A socket's options are reactor's** (`reactor.net.SocketOptions`): the
  client's are set before its connect (`Dial.socket`), where the buffers fix
  the window scale; a server's on each accepted socket (`setOptions`).
  `TCP_NODELAY` is on by default, `SO_NOSIGPIPE` set where the system has it,
  because a library cannot count on its program having ignored the signal. A
  refused option is named: a dial returns it at once (the same for every
  address), before anything was sent. A server tells its observer
  (`option_refused`), sets the others and serves on: none of them changes an
  answer, a keepalive's work is done by the server's own timeouts too, and a
  client cannot mend what the server was asked for. A local address or interface goes to reactor's connect,
  and Happy Eyeballs then tries only the addresses of the local family.
  HTTP/3's sockets are jumpgate's to ask, for datagrams that go whole, ECN marks
  and many of them in one call: at both ends, wherever the `Io`'s sockets are the
  system's (`reactor.net.hasSystemSockets`), with no option for it. What a system
  refuses is done without.
  Everything else uplink does to a socket goes through the caller's `Io`, or
  through reactor's networking over it.

- **A connection's stream is a socket or a named pipe.** `net/stream.zig`'s
  `Endpoint` makes each read and write for its kind (`net_read` or a
  streaming file read), its deadline watch and its wait for something to
  read, so the client's connection and the server's socket never ask which
  it is. What only a socket has (options, a peek, a half close, a peer's
  address) is asked of `socketStream()`, and a pipe goes without. reactor
  opens the pipe overlapped and keeps its deadlines on its runtime; on any
  other `Io` an operation runs in a task its deadline ends, and with no task
  to spare it is refused with `ConcurrencyUnavailable`.

### Policy

- **Redirects are followed, up to ten, and the default is the safe one.**
  301 and 302 turn a POST into a GET, 303 turns anything but HEAD into one,
  307 and 308 keep the method and send the body again, or fail with
  `BodyNotReplayable` when it came from a reader. `https` to `http` fails
  with `InsecureRedirect` unless allowed. A client that keeps to one origin has
  every 3xx that leads elsewhere returned, before any other rule is asked. A
  hop that leaves the origin drops the credentials and cookies, and the jar
  judges the cookies again for each hop.
- **Retries are opt-out for connections and opt-in for statuses.** A failure
  before any byte of a response is retried (three attempts, full-jitter
  backoff) when nothing of the request was sent or it is idempotent, by its
  method or its caller's word, and its body replayable. A redirect's change of
  method and the cache go by the method alone, and a `ReverseProxy`, which
  cannot know, gives no such word for a request it passes on. A status is retried only when `Retries.statuses`
  names it, after `Retry-After` when there is one; a wait that does not fit
  the request's deadline returns the response instead. The resend on a stale
  kept connection is outside the attempt count, and falls under
  `Retries.connection` too: a request signed for one use may have used its
  signature up, so who says `none` hears of the failure and signs the next.
  What an HTTP/2 server says it did not process goes again regardless.
- **A 401 is answered once per origin and the answer kept.** `Credentials`
  fills it; Basic, Digest or Bearer goes with every later request to that
  origin and no other. The store is told once whether the answer was taken (the
  first response that is not a 401) or refused, which is what a credential
  helper needs to approve or reject it.
- **What a client sends by itself has a place to go.** `Options.headers` are
  joined to a request's own as it starts, in a pooled buffer, so every rule
  that reads a request's fields reads them too. A credential among them would
  go wherever a URL points, so it is refused there, and `Options.auth` names
  the one origin it is for. A redirect from elsewhere to that origin does not
  bring it: the server that redirects chose the request, not the caller.
- **One interception point, not a middleware chain.** `Prepare` sees every
  attempt after redirects and before the write, so a signature is made again
  for each. `Observer` is told every step with its timing. Neither can change
  what the client owns.
- **Compression is warp's, and every check it offers is made.** gzip,
  deflate, zstd and Brotli are decoded by warp's streaming decoders (`coding`):
  gzip's CRC-32 and length, zlib's Adler-32 and zstd's content checksum are
  verified (Brotli carries none), a gzip body of several members is read whole, a stream cut short
  is refused, and a body under several codings is undone last first. HTTP's
  `deflate` is zlib, and a raw stream sent under the name is read too. std's
  decoders were not enough: they read gzip's and zlib's checksums without
  comparing them, and zstd's not at all. The zstd and Brotli windows are
  each capped by an option; one buffer of each is kept for the next such body,
  taken and given back under a lock held for no more than that.
  `Accept-Encoding` offers the four, and nothing when decoding is off. A body in any other coding is handed over
  as it came, with its `Content-Encoding`.
- **Cookies follow RFC 6265bis** and the Netscape cookie file. The public
  suffix list is a seam (`Options.public_suffix`), not a table in the package;
  without one a cookie for a domain of one label is refused. A name with the
  root's dot is the name without it. A full jar lets go of expired cookies,
  then of the oldest without `Secure`, then of the oldest: what a plain
  connection sets makes no `Secure` cookie go.
- **A cookie a server sets is the safe one unless told otherwise**
  (`wire.cookie.New`): over TLS alone, hidden from scripts, not sent with
  another site's requests. A value is refused, never escaped: no coding of it
  is standard, so only its reader knows how it is coded. What a browser would
  drop without a word is an error where it is written.
- **A host that asks for TLS is asked no other way.** With `Options.hsts` a
  request's URL and each redirect's are looked up before anything else reads
  them, so the cache, the cookies, the credentials' origin and the redirect
  policy all see `https`. A host is believed over TLS that was checked, and
  the first field alone, as RFC 6797 has it. The store is the caller's and in
  curl's file format; a full one learns no more rather than forget a host
  that is still in its time.
- **A proxy per URL is a hook's, and known by its address.** The hook hands
  out a pointer to a proxy that stays where it is, so that finding the
  connections kept for it and its answer to a challenge costs one lookup, and
  two proxies that read alike may still be two.

### A handler without a socket

- **`Trial` runs the server, not a likeness of it.** A request in memory is
  parsed, checked and answered by `Connection`'s own code over a `Socket` whose
  reader is those bytes and whose writer is a buffer. A stand-in for `Request`
  and `Response` would be a second reading of HTTP that agrees with the first
  until it does not. The socket's two adapters have a table of functions
  already, so a connection that has a socket pays nothing for this.

### Pages of other origins

- **CORS and the check against cross-site requests are two handlers**
  (`server/Cors.zig`, `server/CrossSite.zig`), as they do opposite things: one
  lets a page read what browsers keep from it, the other refuses what a page
  sends. Each wraps the handler it is for, so a route that needs neither pays
  nothing. An allowed origin is compared whole, as a browser writes it, and one
  no browser would send is an error where the handler is made: `https://a/` in
  a list would never match, and nobody would be told.
- **No token against cross-site requests.** A browser says where a request
  comes from, so nothing is put in forms and no state is kept. A WebSocket is
  opened by a `GET` that no browser holds back, so it is checked as a `POST`.

### Content and files

- **Conditions and ranges are written once** (`server/Content.zig`): a source of
  bytes that can be read from any place, its type, tag and time. A file, bytes
  in memory and a caller's own source differ in one function, the read.
  `Files` finds the file and leaves the rest to it. A 200 for a `GET` or a
  `HEAD` is held to the request's conditions, and one for a `GET` alone to its
  ranges, as RFC 9110 defines them (§13.1, §14.2); any other answer goes
  whole.

### The cache

- **The cache sits in the run** (`client/Cache.zig`, RFC 9111): each hop of a
  request asks it, so a redirect's 301 is cached as its target is. A response
  goes into the store as the caller reads it, content-coded as it came (one
  decoder for the network and the store), and is kept only when its body ended
  whole. A store that fails costs the cache, never the request
  (`cache_failed`); a cancel met in it is the task's own, and ends the request
  or stays asked for. No ranges: a 206 is not stored, nor a 304, 412 or 416,
  which answer the condition or range of one request, nor a 401 or 407, which
  ask for its credentials. Nor is a response the run sends another attempt in
  place of: its write into the store is given up before that attempt looks
  there. A followed redirect is stored as any response is. What `Vary` names,
  and whether a shared cache may keep an answer to credentials, is judged by
  the request as sent: the caller's fields, and the client's own (the origin's
  answer, the jar's cookies, a `Prepare` hook's). A store keeps a digest where
  the value is a credential.
- **One place says what a 304 does to a variant** (`Run.weigh`), and what
  follows only acts on it. The variant is brought up to date; or stays as it
  was (a shared cache, and a 304 with fields for one user); or goes, this
  request served from it a last time (`no-store`, or a `Vary` by a field it has
  no value for); or goes and the origin is asked again without a condition, as
  when the 304 names another tag or makes a head past the client's limits.
  Asking again is no retry and happens once at most: the rest of the run asks
  no store. A request can always be asked again so, since one with a body asks
  no store at all: a store knows a response by its URL and its `Vary` fields,
  and whoever sends a `GET` a body means something by it.
- **An error is an error whether the origin says it or not.** `stale-if-error`
  is asked in one place (`Run.staleIfError`), for a 500, 502, 503 or 504 and
  for an attempt that failed to connect or ran out of time, which a gateway
  would have told as one of these. A failure's retries come first: the stale
  response stands in for the last one.
- **A store on disk is one file per variant** (`client/CacheDisk.zig`): named
  by the key's hash and the `Vary` values' hash, a header with the format's
  version, the times, the age it came with and the lengths, the key, the
  values, the head, the body as it came and a trailer with the body's length.
  airlock writes it under a temp name and renames it over the variant it
  replaces, the directory synced after (`Options.level`), so a crash leaves the
  old variant or the whole new one. A 304 changes a variant's head and times
  and nothing else, so they go in a small head file beside it and its body is
  not written again. That file names its variant by a digest and ends with one
  of its own bytes: a torn or stray one is passed over and the variant's own
  head stands, so it is written without a sync. Evicting syncs nothing either:
  a file that comes back is counted at the next `open`. The index (sizes, least
  recently used order) is held in memory and rebuilt from the directory's names
  at `open`, newest first by write time; a crash's temps go then, and what is
  past the bound. What a file says is read once, at one boundary
  (`Framing.parse`), and a file that is not a variant of the key asked for is
  never served: the lookup fails by name and the file goes. One in another
  version of the format is not stored: it goes too, and the lookup goes on. A
  holder reads its body from the file it opened, so an eviction or a
  replacement leaves it readable.
- **The disk store's index and files change together, under a lock per name.**
  Publishing a variant, writing its head file and removing it each take the
  lock of its name (one of sixteen, by the name's hash) around the rename or
  the unlinks and the index's change, so a removal never takes the file of a
  variant stored since, and a variant is in the index before it is in place:
  want of memory fails a commit with nothing published. A cancel waits until
  the section ends and stays asked for. No two names are locked at once, and a
  body is written with none locked. A removal tries every file and reports the
  first that would not go. Each file in place has a serial in the index: a
  304's head for a variant replaced since is not written, and a file a lookup
  could not read is removed only if it is still the one there.

### The server

- **The server is a DAG of its own.** `Context` holds what connections share
  and knows nothing of requests; `Socket` is one connection's I/O and its
  deadlines, with who its client is (`Peer`); `Stream` is what a request on a
  connection shared with others is read and answered by; `Request` and
  `Response` sit on one of the two; `Handler` names them; `Connection` is the
  loop that reads requests and calls the handler, and `answer` does that for a
  stream's;
  `Server` accepts. Nothing imports upward, so the response cannot reach the
  accept loop and the context cannot reach a handler.
- **One way to time an operation.** The client's connections and the
  server's share `net.Timed`: an operation and its deadline, kept by reactor's
  `Deadlines` or the `Io`'s own timeout, or refused. It lives in `net`, since a
  deadline is a socket's concern and the DNS stub needs it too.
  Each side only decides which deadline: the client the nearest of its
  limits, the server the wait it is in (handshake, idle, head, answer).
- **One way to read a head.** `transport.Head` gathers a head into a pooled
  buffer with room for its fields and a body buffer, taking exactly its bytes
  from the connection, for the client's responses and the server's requests
  alike, so a head's fields never point into a buffer the body read refills.
- **A head timeout ends the connection without a 408.** A deadline that
  fires poisons its socket, as on the client, so nothing can be written
  after it: the client of a slowloris gets a closed connection, as nginx and
  Go give it.
- **Nothing goes out before it must.** A response's fields are kept as their
  lines until the head goes, at the first drain of its 4 KiB body buffer or
  at `end`, so a handler sets status and fields in any order and a small
  body gets its `Content-Length` counted. A declared length is held to.
- **A failure is never a short success.** Before the head, a 500; after it,
  what went out is flushed and the connection closed without a chunked
  body's last chunk. A body of no declared length to an HTTP/1.0 client has
  only the connection's end to mark its own, so a cut one ends with a reset
  (`reactor.net.reset`), with TLS or without: the client's read fails, and
  the end it would take for the body's never comes. What was not yet sent is
  dropped with it. Three ends stay a FIN there, which such a client over a
  plain socket cannot tell from a whole body's: a write past
  `timeouts.activity` and the end of `timeouts.shutdown`, which shut the
  socket down under the task that waits on it, and a Unix socket's, whose
  protocol has no reset.
- **What a handler took over the server still ends.** The handler's own times
  end with it: TLS's close_notify, and what it left unflushed, go within the
  linger's time, whatever its client takes.
- **A connection ends with a FIN, then a short read** (RFC 9112 §9.6). The
  server shuts its sending side and reads and drops what the client still
  sends until the client ends its side or `timeouts.linger` runs out: closed
  with bytes unread, a socket is reset, and a reset can reach the client
  before the server's last bytes do (on Windows it always takes them). An idle
  connection past its time ends so too, where the `Io` can wait a bounded time
  for the next request and leave the socket as it was when none comes: a
  deadline that fired would end it with a reset, which on Windows took the last
  response along.
- **A request's own time is one more bound on the waits there are.** Each read
  and write already ends at a moment (`span.Patience`): the activity timeout
  from now. `Timeouts.request` is the moment none of them passes, kept with the
  connection or the stream, so it costs no timer and no task. What it cannot do
  follows from that: a handler that computes, or waits for something else, is
  not stopped. `Request.deadline` is for the second, and nothing in this server
  could stop the first.
- **A client that leaves cancels its handler** (`Options.cancel_gone`), as Go's server
  does, once its request is whole: before that the read of the body says so. After its
  whole answer a handler may go on, and is let be.
  - The cancel is of the task the handler is on, which costs a request no other one. Who
    cancels a task waits for its end, so `server.Tasks` gives every task a group of its
    own and every cancel a task, and nobody who reads a connection waits for either.
  - Over HTTP/2 the reading task knows at once that a stream was reset or the connection
    ended. Over HTTP/1.1 nobody reads while a handler works, and over HTTP/3 nobody waits
    for a request's fate, so there one task for the whole server asks (`Context.lookAround`):
    every 100 ms, of the connections whose handlers were at work the last time already.
    A quick answer costs no call of the system's, and with no handler at work that task
    sleeps.
  - Over HTTP/1.1 the question is a read that does not wait. What it finds of a next
    request stays in the connection's buffer, and the end behind more of them than that
    holds is not seen. The end of the client's sending side is all that TCP tells of a
    client that closed, so a half-closed one counts as gone, as it does for nginx and
    hyper. With TLS it is the socket's end that counts: a close_notify alone is none.
  - A task canceled so takes no other request: an HTTP/1.1 connection ends with it, and a
    stream's task has ended before its place is given to the next.
- **One connection's failure is not the listener's.** An accept that fails for
  the connection that came asks for the next; one the system has nothing for,
  or fails without a name of its own, is asked again after a wait that doubles
  to a second; only what the listener itself is to blame for ends `serve`.
- **Shutdown knows which connections are idle.** The live list marks a
  connection idle under its lock while it waits for a request, from its
  accept to the first byte of its first one too, a PROXY header and TLS's
  handshake included; `shutdown` ends those sockets at once and gives the
  rest their grace.
- **Compression is negotiated, not assumed.** The client's weights decide
  between the codings offered, ties going to the server's order; a body
  shorter than `min_size`, of a type not listed, already coded, partial or
  marked `no-transform` goes as it is; a whole body is compressed into a buffer and
  sent with its own length when that is shorter, a streamed one is chunked. A
  whole body whose coded form outgrows the buffer goes on as a streamed one
  from there, so nothing is coded twice or thrown away; an HTTP/1.0 client,
  which knows no chunks, is sent it as it is.
  A coded body's strong `ETag` goes out weak, since it names other bytes.
  One rule (`Response.unsentCoding`) says what the head of a body that is not
  sent has of this: a `HEAD`'s names the coding, the weak tag and `Vary`, and
  no length, since a coded one's is known only once it is made; a 304's has
  its 200's tag and `Vary`, and says nothing else of it.
  Encoders live in pooled blocks of their own, so many at work at once
  (`Compression.max_open`) and no more: megabytes each, held for as long as a
  client takes over its answer, they would else be a client's to multiply. The
  encoder is had before the head is written, so that an answer there is none
  for, or no memory, is a plain one and not a failed one.
- **A flush ends the compressor's block, not its stream.** Every codec of
  warp's has such a flush, so none is left out for an answer that streams.
  What was written so far can be decoded when it arrives, and the window stays
  for what follows. A flush with nothing new written since the last asks
  nothing of the compressor, or each would send an empty block. A flush before
  the head begins an answer of unknown length, which is coded as any other is:
  `min_size` has no length to go by. One of a declared length keeps its
  length, and an HTTP/1.0 client gets the body as it is. An event stream under
  a coding holds its encoder for as long as it is open, mostly idle, so
  `text/` in `Compression.types` does not cover it: it is named itself.
- **What compressing gives away is the program's to weigh.** Where a body holds
  a secret beside text a stranger chose, its compressed length says how much of
  the text the secret repeats, and the secret is guessed piece by piece
  (BREACH). A server cannot see which body that is, so compression is off until
  it is asked for. Flushes make it no safer: each piece shows its own length.
- **No `sendfile`.** `Io.Writer.sendFile` goes through `netWriteFile`, which
  no deadline bounds; a file is read and written through the response's
  writer with the activity timeout kept, until reactor's deadlines cover it.

### Who connects, behind a balancer

- **The PROXY protocol is on or off for a whole listener.**
  `Options.proxy_protocol` names the balancers, and then every connection
  begins with a header: one that does not, or that comes from elsewhere, is
  closed. A server that took both kinds would let a stranger write its own
  address. The header is read before TLS, on the time a request's head has,
  and `Request.remote` is what it says.
- **What it does not say is the connection's own.** A balancer's own check
  (`LOCAL`) and a family with no address keep the balancer's address, as the
  protocol has it. What a version 2 header holds past the addresses is
  skipped, whatever its length, and none of it is kept.
- **Whom to believe is one type**, `net.Networks`, here and in
  `ReverseProxy`: ranges, with an address that has bits past its range
  refused, and IPv4 told from IPv6 however it is written.

### Routing

- **Go 1.22's semantics, one implementation.** `Pattern` parses a pattern
  and relates two of them (equivalent, more specific, more general,
  disjoint, overlapping), purely, so the runtime `Router` and the comptime
  `Routes` refuse the same conflicts, one at `add`, the other at compile
  time.
- **A tree of segments.** Literal children are sorted for a binary search;
  one wildcard child serves every name, the names belonging to the pattern;
  the routes that end at a node, take the rest from it or end with `{$}` sit
  on it. A match tries literal before wildcard before the rest and backs out
  of a branch with no route for the method; conflicts having been refused,
  the first route found is the most specific. A match allocates nothing;
  captures are unescaped into a buffer the request keeps for them.
- **Comptime routes are an ordered list.** The patterns are sorted at compile
  time, the more specific first, and matched in that order with every
  literal comparison unrolled; a handler's captures are a struct made from
  its pattern.
- **A handler's state is of its own type.** `Router.addFor` binds a function
  to the context it takes first, in the router's arena, and `Routes` is a type
  made for a context whose values each hold one, so one table serves two
  states and no handler reaches for a global.
- **Both routers answer alike.** `Router.dispatch` does the cleaning
  redirects, the subtree redirect, the 405 with `Allow` and the 404 for any
  table with `find`, `run` and `notFound`.

### WebSocket

- **Above both, known to neither.** `ws` imports the client and the server;
  they hand over an upgraded stream (`Response.upgrade`, `Response.hijack`)
  and know nothing of WebSocket. The codec (`wire.ws`) is sans-I/O. On
  HTTP/1.1 the new protocol starts where the request ends, so `hijack` reads
  a body to its end first, within the server's `drain`, and a WebSocket's
  handshake has none. On
  HTTP/2 and HTTP/3, `hijack` after a 2xx to an extended `CONNECT` hands over the
  stream instead of the connection, and a WebSocket over it is the same
  `Conn`. The client's side is the same: a request with `protocol` is an
  extended `CONNECT`, and `upgrade` after its 2xx hands over the stream
  (`Upgraded.carrier`), its writes DATA through a buffer of the pool and
  its reads through one, as a connection's are.
- **The client asks for a stream first, as it negotiates anything.** `connect`
  sends an extended `CONNECT` when the client speaks HTTP/2 or HTTP/3; the client
  waits for the server's first SETTINGS before it does (RFC 8441 §3, RFC 9220
  §3), and a connection in HTTP/1.1 or a server without
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` refuses it with nothing sent
  (`ExtendedConnectUnsupported`), so `connect` asks by `Upgrade` next, on
  the HTTP/1.1 connection kept for it. Not a fallback that hides a
  failure: the forms are one handshake in each version, as ALPN picks
  a version. The settings are each connection's own, so a client that found
  HTTP/3 itself asks over TCP before it says that the server takes none.
- **A message is a stream.** The reader yields a message's payload as it
  arrives across its frames, answering control frames between them, so a
  message of any size costs its reader's buffer, and the limits are checked
  as bytes come, never after. One written in pieces is flushed as any stream
  is: the piece goes as a frame, a compressed one with its sync flush, and is
  sent on within the turn that wrote it.
- **No task watches.** A keepalive is the reader's: a wait for a frame with
  `ping_interval` asks the stream whether anything came, without a deadline
  that would end it, pings, and closes after a second silence. Within a
  frame a pong has no place, so the read itself ends at twice the interval
  (`Transport.readByFn`), and while `close` waits, at its timeout. A write
  ends when the peer took nothing of it for twice the interval
  (`Transport.boundWritesFn`), so a task that waits for its turn to write a
  ping or a close waits for no longer than the one that has it.
- **A server keeps no compressor between messages by default**
  (`no_context_takeover`): a kept DEFLATE state costs its memory per
  connection. A message takes one from the few the server keeps
  (`max_free_buffers`), and gives it back at its end.

### Reverse proxy

- **A handler above both, as `ws` is.** `ReverseProxy` is a server
  `Handler` that sends each request on through a `Client` and writes back
  what came; neither knows it. Go's `httputil.ReverseProxy` is the model.
- **One hop, said once.** The fields that belong to a connection are not
  forwarded either way: `Connection` and the fields it names, `Keep-Alive`,
  `Proxy-Connection`, `TE` (except `trailers`), `Trailer`,
  `Transfer-Encoding`, `Upgrade`, `Proxy-Authenticate` and
  `Proxy-Authorization` (RFC 9110 §7.6.1). `Host` and `Content-Length` are
  each side's to write.
- **Who asked is said by those who can know.** The proxy adds itself to
  `Forwarded` (RFC 7239: `for`, `host`, `proto`) and writes
  `X-Forwarded-For`, `-Host` and `-Proto`, which most servers read;
  `Options.forwarded` chooses. What a request brings in those fields, any
  `X-Forwarded-` one, is passed on only from `Options.trusted`, a
  `net.Networks`: the address a stranger gives for itself is the one it
  wants the upstream to believe. From a trusted proxy the first host and
  scheme stand, and this hop's address is added after.
- **Bytes pass as they came.** The request's body is read with its codings
  on (`Request.rawReader`) and sent with the length the server holds it to
  (`Request.length`), or in chunks; the response's is written back the same way, its length
  declared when the upstream gave one and announced no trailer. Neither
  side decodes: a request names its own `Accept-Encoding`, so the client
  undoes no coding it did not offer (Go's rule), and a request that came
  without one is sent with `identity`, which is what it can read, whatever a
  rewrite did to the other fields. A body streams; nothing is gathered whole.
- **The upstream's answer, unchanged.** No redirect is followed and no
  status tried again (`redirects = .none`, `retries = .{ .max_attempts = 1 }`):
  the client behind the proxy decides. A request a stale kept connection
  fails under still goes once more, when it can: that connection is the
  proxy's own affair. The response's trailer goes back as its trailer.
- **A failure has its status.** An upstream that cannot be reached or
  breaks before its head is a 502, one that runs out of time a 504, a
  request whose own body was at fault its 400 or 413. A cancel is the
  handler's `Canceled`, never a status. After the head went out, a failure
  ends the connection, as any handler's does, so the client sees a cut
  body, never a short success.
- **Where to is the caller's, by an embedded hook.** The common case is
  one upstream: its scheme, authority and path prefix, the request's path
  and query joined after it. A `Rewrite`, embedded in the caller's type and
  found by `@fieldParentPtr`, sees the request and changes the outbound
  URL and fields instead. On the way back an `Answered` changes the status
  and fields before they go, and a `Failed` writes the answer to a request
  the upstream could not answer, told why. Without them no list of fields
  is made: each goes straight to the response.
- **The client is the caller's, and keeps nothing of its own.** A cookie
  jar would add cookies to requests that came without, and credentials
  would answer the upstream's 401s for someone else, and a `User-Agent` of
  its own would name it where the request named none: `ReverseProxy.init`
  refuses a client with any of them. A cache is the caller's choice.
- **A switch of protocols passes through, in the version each side speaks.**
  An `Upgrade` (never `h2c`, the hop's own) goes on as one, and an extended
  `CONNECT` (RFC 8441, RFC 9220) as one. A WebSocket, whose handshake both have,
  goes as a `CONNECT` where the client speaks HTTP/2 or HTTP/3 and the upstream's
  settings take one, else as an `Upgrade`, whichever the request was: nothing of the
  first has been sent when the second is tried. The key of an `Upgrade` is
  the requester's, and its proof the upstream's; where only one side has
  them the proxy makes the key and checks the proof, or answers it. Then
  each side's bytes go to the other (`client.Response.upgrade`, `hijack`)
  on a task each way, both had before the head goes, until either end ends.
  A switch to another protocol is a 502.
- **Trailers and 1xx answers go through both ways.** A request's trailer is
  asked for once its body has gone (`client.Request.Trailers.after`), for a
  body of no declared length or one that announced it: any other is sent
  with its length, and nothing can follow it. A 1xx is written on as it is
  heard; one too large, or that comes after the client left, is dropped,
  as any may be. A trailer never says who asked (`Forwarded`,
  `X-Forwarded-`), whoever sent it: an upstream may read it as a field.
- **An answer of the proxy's own keeps what is around it.** What was set from
  the upstream is forgotten, and what a handler around the proxy set stays, so
  a page of an origin `Cors` allows can read a 502 as well.
- **Each piece as it comes, both ways.** A body whose length nobody declared may be
  one that a client writes while it reads something else, an event stream or a call
  that lasts. What came of it goes on before the proxy waits for more, over every
  version. One of a known length is gathered to whole records, but for an answer
  that goes beside its request.
- **A body and its answer go at the same time**, each at its own pace, over every
  pair of versions. The answer is heard however long the client is silent, a 413
  among them, and a call that answers what it is sent as it comes passes.
  - The body has a task and a buffer of its own only where some of it is still to
    come (`server.Request.bodyArrived`): a request with none, or with one that came
    whole beside its head, is sent as any client's is.
  - The answer's head goes to the client before its first piece does, as a client
    may send nothing until it has seen it.
  - An answer that is whole ends the exchange. The rest of the body is left, the
    client told so where its version can (RFC 9113 §8.1, RFC 9114 §4.1), and over
    HTTP/1.1 by the connection's close (RFC 9112 §9.6).
  - A client that goes ends the exchange, while its body stands before an upstream
    that takes nothing, and after its end. The upstream's stream is reset, or its
    connection closed. Over HTTP/1.1 an end that waits behind more of the body than
    was read is not seen before that is; and a client that ends its side alone has
    its answer if that comes soon, and is gone after that as for any handler
    (`cancel_gone`).
  - The task that has the answer ends the one that has the body, which waits for
    nothing of it: the body is left first, and then the task canceled, so no write
    on a connection that others share is cut in the middle.
  - On an `Io` with no task to spare, and where one task does all the work of an
    HTTP/2 connection, the body goes first and its answer after it.
- **HTTP/3 is a side like the others.** The front is served by `h3.serve` and the
  upstream reached by the client's `http3`, each on its own: nothing here names a
  version but where a protocol is switched.
- **One time for both.** The upstream has the nearer of `Options.timeout`
  and the request's own deadline; when that is what ran out it is lifted,
  so that the 504 can be written.
- **Not here:** `CONNECT` itself, which is a forward proxy's (a 501).

### HTTP/2

- **The protocol is sans-I/O.** `wire.h2.Connection` holds the settings,
  streams, windows and HPACK tables in memory its caller gives, takes whole
  frames, answers what the protocol answers by itself onto a writer, and
  returns events. The server's driver is one reading task, one sending task
  and a task per stream; nothing in the codec knows which.
- **What is HTTP/2's own is behind the calls of a stream.** `transport.Stream`
  and `server.Stream` hold what a stream has in any version that has streams: a
  head, trailers, a body's reader, the times it is kept to, and the rules a head
  is taken by. HTTP/2's struct holds that one beside its id, its window's data
  and its reset, and gives a table of functions, as what is behind an
  `Io.Reader` does. So the policy, the pool, `Request`, `Response` and what is
  done around a handler are written once. A body given whole goes in one such
  call, and one that streams in one for each buffer of it; it is read by the
  stream's own `Io.Reader`. Neither costs a copy or an allocation. HTTP/1.1 has no streams, and stays
  outside: its body is framed on the connection itself.
- **A stream's data waits in a buffer no larger than its window.** The
  window is given back as its reader reads. The connection's is given back with it
  on a server, whose client says how much is sent: what waits there is at most the
  connection's window, however many streams it has, and a stream that ends gives
  back what nobody read of it. On a client it is given back as the data comes. The
  program asked for each response it leaves unread, and one that waits for another
  on the same connection would wait for ever: an unread response stops its own
  stream and no other, and what waits is at most a stream's window for each stream.
- **Every limit is a test of the attack it stops.** Streams at once,
  header-block bytes across CONTINUATION frames, the decoded header list,
  resets (the peer's and those its errors draw), SETTINGS, PINGs and empty
  frames per window of frames, and the answers a peer leaves unread.
- **A stream is reset once.** The peer goes on sending until the reset
  reaches it, so frames on a stream this end reset are passed over, their
  data given back to the connection's window. A connection remembers its
  last resets, more than its streams at once, for that.
- **One lock, a wake for whom it is for, no write under the lock.** Frames are encoded
  into an outbox under the session's lock, the protocol state behind it, and
  one task at a time writes the outbox to the socket with the lock let go:
  on the server a sending task of its own, on the client whichever request
  finds no one writing. An end that held its lock across a socket write
  could not read while the write waited, and two such ends stop each other
  once the socket buffers between them fill. A stream waits for room past a
  high-water mark; the reading task never waits. On the server a stream
  waits for its data or its window on a condition of its own, for room or the
  connection's window on one of the session's, and the sending task on
  another, signaled when there is something to send; the connection's end
  wakes them all from one place (`Session.hangUp`). One condition for
  everything, as it was, woke every waiting stream for each frame read and
  each read of a body.
- **The server's reading task gives up a wait, never the socket.** Its reads
  end at a deadline that leaves the socket as it was, looked at again as
  streams open and end while it waits: none of its own while one is open,
  since each stream bounds its waits by the activity timeout, and the idle
  timeout from the last one's end or the last whole frame since, when
  `shutdown` may end the connection as it may an idle HTTP/1.1 one. The
  preface and a header block, its CONTINUATIONs included, have the head
  timeout.
- **The client has no reading task.** A connection shared by requests that
  each run on their caller's task is read by whichever of them waits: it
  takes a token, reads one frame with the lock let go, hands the frame to the
  protocol state under the lock, and goes on until what it waits for came. A
  frame wakes the tasks that wait for its stream, and a task that lets the
  lock go with the token free leaves one waiting task awake to take it, so a
  frame costs a wake or two however many requests share the connection.
  Its reads end at the request's deadline without ending the socket, and what
  came of a frame, or of a TLS record, stays for the next reader, so a request
  that gives up gives up its turn and nothing else. Its writes are another
  matter (Time, above). A connection costs no task while it sits idle.
- **Whoever reads asks after a silent end.** With `http2_settings.ping` a read
  that brings nothing for that long sends a PING and goes on; any byte is an
  answer, and none within the ping's own time ends the connection and the
  writes under way on it. No task and no timer of its own is behind it: on the
  server it is the reading task's wait, while a stream is open; on the client
  the turn of whichever request reads. A client's connection that nobody read
  for that long is asked before a request goes on it, so that one whose body
  cannot go again does not find out by losing it. A pong does not count as
  progress: a request's activity timeout and deadline run on.
- **A stream's data waits in as much memory as it takes.** What came and is
  not read yet lies in a ring (`transport.Ring`) that starts in a pooled
  buffer and grows, up to the window, only when it is full: a small body
  allocates nothing on a warm connection, and the window a peer is given is
  no memory until the peer uses it. Finished streams are kept for the next.
- **A head too large is answered on its stream.** The protocol state still
  decodes the block, as the connection's table must see it, opens the stream
  and says that the fields were not kept; the server answers 431 and resets a
  request whose body is to come with NO_ERROR (RFC 9113 §8.1). REFUSED_STREAM
  would invite the same request again. A block past 64 KiB before it is decoded
  ends the connection, since it is gathered no further. A client's own limits
  (`Options.limits`) are those of its HTTP/2 connections too: whether a head is
  taken does not depend on what carried it, and a cache can read again what it
  stored. A head that grows past them as the store writes it, a space after each
  colon, is not stored.
- **One way to say what HTTP/2 refuses.** `wire.message` checks request,
  response and trailer blocks, puts a request's pseudo-fields first and turns
  HTTP/1.1 field lines into fields, dropping those of a connection's own; the
  server and the client both use it, and HTTP/3's request streams do, since
  the two versions refuse the same messages. A request's `cookie` fields are kept as one (RFC 9113 §8.2.3), so a
  handler reads them, and `ReverseProxy` sends them on, as over HTTP/1.1.
- **HTTP/2 over TLS rests on a full-duplex session.** A connection reads in
  one task while others write; cloak's `tls.Session` (0.5.0 on) keeps the two
  halves apart, so both ends offer `h2` first by ALPN.

### HTTP/3's wire

`wire.h3` and `wire.qpack` are HTTP/3 (RFC 9114) and its field compression
(RFC 9204) without a connection under them. [http3.md](http3.md) says rule by
rule what the RFCs ask of HTTP/3 and which test holds it.

- **The connection's state is what goes beside the requests.** HTTP/3 has no
  frames of its own for streams, windows or resets, which are QUIC's, so
  `h3.Connection` is not `h2.Connection` again: it knows of no request but
  which have begun. It ties `h3.Control`, `h3.Streams` and both ends of QPACK
  together, and says of GOAWAY which requests are taken and which may go again.
  `h3.Incoming` reads the message on a request's own stream.
- **The connection keeps what is cut short, both ways.** The driver moves bytes
  between QUIC's streams and it, and knows no more of them. An instruction for
  the peer's table goes only when nothing before it still waits for credit, and
  a peer that takes none of the answers to its sections is stopped.
- **The readers keep no bytes.** Each is given all that came on its stream and
  was not used, and says how much is done with. A body is lent as it came. A
  field section, a control frame and a QPACK instruction are read whole, each
  with a bound on what the caller keeps for it: a section past
  `h1.Limits.max_head`, the limit HTTP/1.1 and HTTP/2 have, is never waited for.
- **Every error has its code.** The errors are named after the RFCs' codes,
  `h3.ErrorCode.of` gives the number, and `h3.endsConnection` says whether it
  costs the stream or the connection.
- **The encoder blocks no stream.** A section refers only to entries the peer
  has confirmed, so it never waits for the encoder stream. That costs a field a
  round trip before its index can be used, and spares every request the wait
  behind a lost packet that is not its own, which HTTP/3 is there to avoid. An
  instruction goes whole within the credit it is told of or not at all.
- **An entry is earned.** A field goes into the table the second time it is
  sent, so that ids and dates, which never come back, do not push out what
  does. Entries that a section not yet acknowledged refers to are never
  evicted; one of the oldest quarter is copied to the front instead of being
  held there by its use.
- **What a peer can make grow is the caller's memory.** The tables, the
  streams that wait and the sections unacknowledged are slices given at the
  start. Work without a use is counted too: frames that carry nothing, and
  entries inserted while no section is read.
- **One copy of what HPACK and QPACK share.** The Huffman code, the prefixed
  integers and strings, and the dynamic table are files of their own under
  both.
- **Capsules, priorities and WebSockets belong to no version.** `wire.capsule`
  and `wire.Priority` serve HTTP/2 and HTTP/1.1 as well. Extended `CONNECT` is
  one set of pseudo-fields (`message.Pseudo`), so `ws` needs nothing of its own
  for HTTP/3.

### HTTP/3's connections

`uplink.h3` puts the client and the server on QUIC: `h3.engine` makes a
client's connections, and `h3.serve` a server's.

- **The rest of uplink knows no version by name.** A client's request is sent on
  a `transport.Stream`, and a handler answers on the server's `Stream`; HTTP/2 and
  HTTP/3 each fill in the calls. `Client.Options.http3` holds a pointer to the
  engine, so a client that is given none compiles none.
- **No task is the connection's alone.** What goes beside the requests (the
  control stream, QPACK's two) is taken by whoever waits (`h3/Session.zig`): at a
  client the tasks of its requests, at a server the one that takes the
  connection's requests. A client with a request under way starts no task of
  uplink's own, over HTTP/3 as over HTTP/2.
- **A request's stream is its task's.** What came stays in QUIC's hands until it
  is read, and its window holds the sender back, so a body nobody reads holds up
  nothing: a server's connection has room for 16 such requests at first, and for
  more as the handlers read.
  A body is read from QUIC straight to where it goes; what `h3/Exchange.zig` keeps
  is the front of the message, 4 KiB, or one field section.
- **What a peer can have kept is bounded.** 4 KiB of table each way, 16 requests
  that wait for an entry, 8 streams beside the requests, 16 priorities said for
  requests to come, and for each request one field section within the limits and,
  at a server, 64 KiB of its body until a handler reads it. All bodies of a
  connection together have its window, 1 MiB at a server until its handlers read
  what comes, and QUIC's memory for them is less than twice that. What this end
  sent stays, up to 8 MiB a connection, until the peer has it.
- **A silence is judged by what the peer lacks.** QUIC takes a whole window of a
  body at once, and a slow network carries it for longer than the activity
  timeout; a less urgent answer waits longer still behind others. A write that
  finds no room, or a read that finds nothing, is out of time only when the peer
  took none of what the stream sent meanwhile, and either lacks nothing of it or
  was not heard on any stream (`Exchange.wait`). One that reads nothing is found
  out within twice the timeout. One that speaks and never says it has an answer
  keeps that answer's handler, as one that reads a byte at a time does: of those
  a connection has as many as `http2_settings.streams` allows.
- **Datagrams go beside a stream, not on it.** RFC 9297 lets a request have
  datagrams in QUIC's own, and capsules that carry the same where there are none.
  `capsules.Conn` is one call for both: which it is depends on the version and on both
  ends' settings, and a program sees it in `maxDatagram` alone. A peer whose setting
  says that it takes them and whose QUIC does not say so is sent capsules: RFC 9297
  leaves that case open. They go before what
  any stream carries, but for an answer asked for as the most urgent, which takes
  turns with them. A receiver looks at them before the stream, and gives the stream a
  turn after 64, so a flood of them holds no capsule back for good.
- **Who waits for a datagram shares them out.** A connection has one row of them. The
  receiver of one request takes its own and hands on what it finds before it, and
  the connection's other tasks are woken once something was handed on. A task that
  did nothing else would cost every connection one. What nobody waits for stays with
  QUIC. A receiver that finds one for a request that has no use for any, which is
  every request but an extended `CONNECT` and that one too for a WebSocket, gives that
  request up with H3_DATAGRAM_ERROR (RFC 9297 §2). Where no request of a connection
  takes datagrams none is looked at.
- **A datagram that finds no room is lost, the oldest first.** QUIC keeps 128 each
  way, 1.5 KB each at most. A request whose datagrams another's receiver took has 72
  KiB for them, taken once there is one; those of requests nobody listens for yet
  have 16 KiB together, as the first may overtake its request. No datagram costs an
  allocation of uplink's. Each loss an end can know of is counted for it: what gave way
  before it was read (`Conn.dropped`, and `Conn.overflowed` for the connection), and
  what never went (`Conn.displaced`, for the connection too). A peer can have all that kept, so `http3_datagrams` is off at
  first; and a handler that takes a stream over without `capsules` would not hear of
  them.
- **An idle connection is asked after.** QUIC forgets a connection that says
  nothing, and a network's translation of a UDP address goes sooner than TCP's.
  Without a `ping` of the program's, a silent peer is asked after 15 seconds and has
  15 to answer: by a client for as long as it keeps the connection, by a server while
  a request is open.
- **What ends a silent connection is the ping's own time.** `after` and `timeout`
  together since the peer's last word, as `Quic.heardAt` has it: QUIC's question goes
  no later than `after`, and whatever else asks for an answer is one too, so the peer
  has `timeout` at least. Whoever waits and tends ends it (`Session.wait`), the
  server's task of the connection or a client's of a request; where none waits, the
  next request finds it out before it goes there. QUIC's idle time has the same
  length but begins again with the first question, so it comes later, up to
  `after` more. It is the net below: for a client's connection nobody uses, and
  a server's with no request open, whose client is not asked.
- **A connection's end goes before a cancel.** At its shutdown a server ends its
  connections and then cancels what still runs, so both reach a handler at about
  once. One that waits for its body, for room to write or for its client to leave
  hears that the connection is over, whichever of the two woke it, and meets the
  cancel at its next wait that is none of the connection's (`Session.wait`).
  The cancel for a client that left comes later still, by a look.
- **A WebSocket is a request that goes on.** Its stream is open until both ends
  close, so its connection is never idle meanwhile, and no timeout of a request's
  ends it: how long it may say nothing is its `ping_interval`'s to say. QUIC's
  questions tell of a peer that is gone.
- **Answers go in the order their client asks for** (RFC 9218). A request that says
  nothing takes turns with the others, as over HTTP/2; one with a `Priority` field
  is taken at its word: the more urgent first, and among those as urgent one after
  the other, but for answers that are of use in parts, which share. It is QUIC's
  scheduler that keeps the order, so what a handler has written and is done with
  is in it too. HTTP/2's answers take turns whatever their requests say.
- **What is said beside a request goes before its field** (PRIORITY_UPDATE). It
  holds for an answer under way at once, and is kept for a request whose head was
  not read yet: the latest of each, for 16 of them. For a seventeenth the one that
  came first is dropped, and its answer goes as its field says.
- **A connection ends once the other end has what was sent.** An answer is
  written long before a slow network has carried it. A server's idle time runs
  only while no request's stream is left, and `Server.shutdown` waits for the
  client to have every answer, up to `Timeouts.shutdown`. A client closes a
  connection whose request or tunnel is still on its way on a task of its own,
  which `Client.deinit` waits for.
- **And no longer than the other end takes it.** A client's connection that closes
  has two minutes in all, however much its server takes, and has its room on its
  route (`max_per_route`) until it is gone. With no handler left at work a
  server's connection looks at each activity timeout whether its client has more
  of the answers than before; where it has not, the connection ends. So does a
  client that acknowledges all and never ends the request it was told to stop. A
  client that closes waits for its server in the same way. A request that has no
  answer is reset instead, and waited for by nobody.
- **A server leaves in two steps** (RFC 9114 §5.2). Its first GOAWAY says that it
  will and refuses nothing; the second, two round trips later, says which request
  was the last. One that was on its way meanwhile is answered.
- **The addresses are raced as TCP's are.** The next is tried `attempt_delay` after
  the one before, or at once when that one fails, as it does where the system has
  no way there; the first whose handshake is done is the connection. The handshake
  is one for transport and TLS, so a second try costs a server a handshake, not a
  packet, and only one that needs longer than the delay has a second. A server that
  TLS refuses is refused at its other addresses too, and ends the attempt.

### Requests ahead of the handshake

A client that was at a server before can send requests in its first packets (0-RTT).
They save a round trip, and whoever saw them go by can send them again. The server's
memory of what it took (`http3_early`) refuses the second of two copies, and a server
with the same ticket keys but a memory of its own takes neither, as the ticket names the
one it is good at. What is left is what RFC 8470 §4 says of a copy that is the first:
whoever holds a client's packets back can send them in its place, and the client, which
heard nothing, asks again. So nothing goes or is taken early until the program has
written the word, at both ends.

- **The caller's word is about the request, not the method.** `Request.early` says
  that anybody may repeat it, any number of times. `idempotent` says that this client
  may, after a failure: a DELETE that comes again a day later is idempotent and does
  harm. So `early` implies `idempotent`, and never the other way round; a GET is not
  early by itself either, as only the caller knows what it does.
- **What is not taken goes once more, by itself.** A server that refuses the early
  packets did nothing with them, so the request goes on the same connection after the
  handshake; that is no retry of `Retries`. One answered with a 425 goes again as any
  other request goes, once. Both need the body again, so only `bytes` and a `source`
  go early, up to 16 KiB.
- **It goes whole and at once, or after the handshake.** A source is read before the
  connection is made, on the request's own time: its failure and its caller's cancel
  end the request as they do any, and nobody else waits for it. A request that the
  window the server gave the last time has no room for, others before it having taken
  it, is not begun: a server gives no more before the handshake is done, and TCP is not
  to wait for that.
- **A connection that dies before its handshake is done** says nothing of what the
  server did. The request may go again on a new one, since it may be repeated, and
  goes ahead no more.
- **The attempt behind an early one is an ordinary one.** Where a connection with
  requests on it fails, the client makes the next as if there had been none, in the
  time that is left. ECH that was refused, an address that does not answer and the
  time-outs are met in one place so. Of a name with several addresses requests go
  ahead to the first alone, so that no two servers have them at once.
- **What is refused says nothing against HTTP/3.** A connection whose early requests
  the server did not take works, and one that was given up for another before its
  handshake was done was never there. HTTP/3 rests for neither.
- **What a client goes by ahead of the handshake is HTTP/3's defaults**
  (RFC 9114 §7.2.4.2): no table for the fields, no extended `CONNECT`, no datagram.
- **A server takes none under other settings than it gave.** Its own settings are
  part of what a ticket is good for, compared for being the same. One that takes less
  now than the client may remember, in any setting, would have to end the connection
  (RFC 9114 §7.2.4.2, RFC 9297 §2.1.1).
- **A server waits before it asks a handler** (RFC 8470 §3). To wait is as good as to
  refuse, and costs what was to be saved; to take a request at once is safe only by
  what it does, so the route says it. `Request.confirm` is for a handler that finds
  out on the way. A request whose client never proves to be there reaches no other
  handler, and nobody is answered.
- **It is taken from a proven address alone**, one the client shows with its first
  packets to have been at before: by an address token (RFC 9000 §8.1.3), which the
  server gave to that address, and which is good once. jumpgate refuses the others
  theirs, and uplink has no option for it. An
  early request has a task and up to 1 MiB kept for its connection while nobody has
  proven to be there, and without the token one ticket would have that for any number of
  addresses made up. The price: a client that changed networks since, or opens more
  connections at once than it has tokens, waits a round trip as if it had not been here.
  It is given a ticket and a token for the next time all the same.
- **Until then nothing is known of the client.** Who copied its first packets can send
  them before it, with its address (`Request.remote`) on them, and `tls` is null. A rule
  by address has to
  `confirm` first; `ReverseProxy` waits before it believes a `trusted` one. What such a
  request says of itself changes nothing of that: with `Early-Data` on it, as from a
  proxy, it is `.ahead` until the handshake is done, and `.passed_on` only then.
- **A proxy says what it did not wait for.** `Early-Data: 1` stands on such a request,
  whatever a rewrite left of its fields, and the origin's 425 goes back to the client,
  which knows whether it can ask again. That its origin knows the field only
  `ReverseProxy.Options.early` says (RFC 8470 §6.1), so `forward` holds to it itself: a
  route that takes early requests knows its handler, not what is behind it.
- **A request that came with the field is a 425 by default**, over every version. The
  field counts from anybody, and no proxy has to be trusted for it, as all it can do is
  have a request refused. The request cannot be waited for here: the handshake is another
  machine's (RFC 8470 §5.1). So an origin of uplink's behind a proxy that passes such on
  says on its handlers what they take, and answers the rest without asking them. A client
  that knows the status asks again after its handshake, and pays a round trip. One that
  always goes early and takes the 425 as final gets nothing, and nobody does behind a
  proxy that puts the field on every request. That is the better mistake: such a server
  finds out with its first request and says the word, and one that acted on copies would
  not find out. A page reads the 425 as it does any answer (`Cors`).
- **What is remembered of early requests is bounded** by `max_remembered`, for `window`.
  Full, just started or in doubt, the server refuses them, and the clients wait a
  round trip.

### How a client comes to HTTP/3

`Client.Options.http3` is `.off`, or one of three: `.prior_knowledge`, HTTP/3 and
nothing else to every `https` origin; `.negotiate`, HTTP/3 to those that say they
answer there; `.race`, which asks the others too. This is what the last two do.

A server answers over HTTP/3 on another transport, so somebody has to say that
it does: its HTTPS record, or `Alt-Svc` in an answer (RFC 7838). And a network may
carry no UDP, so TCP is there beside it. What is known of an origin is
`client.Alternatives`', and the connections being made are `client.Ways`'.

| Case | What the client does |
|---|---|
| Nothing known of the origin | TCP, with no guess. With `.race`, as HTTP/3 known at the origin's own host and port |
| Its HTTPS record names `h3` | QUIC to the record's target, port and hints: the record goes before `Alt-Svc` |
| A response over checked TLS has `Alt-Svc: h3=…; ma=…` | Kept for the origin until `ma` is over, less the response's `Age`; `clear`, or a field without `h3`, takes it back |
| `persist` | Nothing: what is known lives in memory, with the client |
| The alternative is at a loopback, link-local or private address | That address is passed over, unless the origin itself was reached at such a one. With no other address it is as QUIC that failed |
| An HTTP/3 connection is there | It is used |
| Only a TCP connection is there, and HTTP/3 known | The request goes on it at once, and QUIC is dialed beside for those that follow |
| Neither is there, and HTTP/3 known | QUIC first; TCP after 100 ms, or at once when QUIC fails. The first one done carries the request |
| TCP is done first | QUIC goes on beside for up to 3 s: its connection is shared, or its failure remembered |
| QUIC is done first | TCP's dial is canceled |
| QUIC failed and TCP worked | HTTP/3 rests for 5 minutes, twice as long each time it fails again, 48 hours at most; once a response came over it that is forgotten |
| An HTTP/3 connection ends, whoever ended it, before one response came on it | HTTP/3 rests in the same way, once TCP reaches the origin: the next request goes there, this one too where it may go again |
| The server refuses a request twice over HTTP/3 | The third time it goes over TCP |
| The server resets a request with `H3_VERSION_FALLBACK` | It goes over TCP, whatever its method, and HTTP/3 rests once TCP reaches the origin |
| QUIC came to nothing for want of memory or a task, by the machine's own socket, or as the records lead nowhere | TCP, and no QUIC for a minute. It says nothing of the path or of the server, so no more is remembered |
| Both failed | Nothing is remembered, and the caller is told TCP's error |
| An HTTP/3 connection dies of silence under a request, or says nothing for an activity timeout | No other request goes on it. HTTP/3 rests, where nothing came of the server on any stream since the request went out, the machine did not sleep meanwhile, and TCP then reaches the origin. The request goes again as any does (`Retries`), over TCP |
| The origin names another place while HTTP/3 rests | That one is tried at once. Where it fails too HTTP/3 rests for twice as long, whatever place is named by then |
| The machine slept, or reaches the origin from another address of its own | What rests is tried again |
| The certificate at the alternative is not the origin's | As any failure: TCP. It is checked against the origin's name, never the alternative's |
| A 421 from an alternative | The alternative is forgotten, and the origin asked itself |
| The record publishes ECH, and the client uses it | HTTP/3 only with that config. `Alt-Svc` is not followed: it brings none, and the name would show |
| An extended `CONNECT`, as a WebSocket's, and HTTP/3's server takes none, or has not sent its settings five seconds after the handshake | TCP, with nothing sent before |
| A proxy, a Unix socket, a named pipe, any other `CONNECT`, an `Upgrade`, no TLS 1.3 | TCP. Nothing is learned through a proxy |

- **100 ms cost nobody who has UDP.** QUIC is ready after one round trip and TCP
  with TLS 1.3 after two, so QUIC is done first at any distance; the head start
  spares a connection that nobody would use. Without UDP it is waited for once for
  each origin and rest.
- **One HTTP/3 connection is made to an origin at a time**, on a task of the
  client's own, so it outlives the request that began it. Requests that come
  meanwhile join it, and the 100 ms count from its beginning: one that comes
  later than that waits for nothing.
- **Only connections race.** A request is written on the one it goes on, so no
  server is sent one twice.
- **An origin out in the network names no machine near the client.** An address of
  the client's own machine, link or private network means another machine to each
  client, so an origin at a public one cannot know what is there; it is the
  address that counts, not the name, which anybody's DNS may point anywhere. One
  reached at such an address is on that network, and may name its neighbours. An
  HTTPS record is not held to it: its target is DNS's word, as the origin's own
  address is.
- **What failed, failed on one network.** No `Io` tells of the machine's networks,
  so two signs stand for it: the clocks say that it slept, and TCP's connection
  what its own address is. A network that gives the same address goes unnoticed
  until the rest is over.
- **What a server can have kept is bounded** (`client/Alternatives.zig`): 256
  origins with one place each, the one longest not asked for going first.
- **Left out**: a file of what was learned, which would outlive the network it was
  learned on; HTTP/3 at rest for all origins once several failed, which would
  spare 100 ms for each new one; the HTTPS records of the place an `Alt-Svc` names
  (RFC 9460 §9.3), which could say more of the way there, at a lookup more for each
  place, where a place that does not answer as named costs what any failed QUIC
  does; and dropping what came without `persist` once the network changes (RFC 7838
  §2.2), as no `Io` says when it does: a place that is no use on the new network
  fails there, and TCP carries the request.

### HTTPS records

- **An `https` origin is dialed as its HTTPS records say** (RFC 9460), when the
  resolver reads them: `Resolver.serviceFn`, which `Dns` fills and the
  system's lookup leaves null. The records live under the host on 443 and
  under `_port._https.host` elsewhere; AliasMode is followed, ServiceMode
  records beside an alias are ignored, and those a client can use (every
  mandatory key known and there) come back most preferred first, a target of
  "." being the record's own name. The dialer (`dial.dialHttps`) takes each endpoint
  that speaks a protocol the connection offers, at its target and port, the
  target's addresses or else its hints, all within the `connect` budget, and
  the connection offers by ALPN only the protocols both speak. When every
  endpoint fails the origin is dialed as it is (SVCB-optional), unless one of
  them publishes ECH: that bare dial would put the hidden name on the wire.
  Records that cannot be had are none (RFC 9460 §3); a failed allocation is
  an error.
- **The cache keeps records beside addresses**, none included, for its TTL,
  so a client asks once per name per minute rather than once per
  connection. An answer serves every port, as DNS's do, unless the resolver
  under the cache answers by port and says so (`Interface.byPortFn`). A
  `Static` name is reached at its addresses alone on the ports its entry is
  for: it has no binding to send it elsewhere.
- **Through a proxy no record is asked for**: the proxy finds the target, and
  a local lookup would show the name a SOCKS5h proxy is chosen to hide. An
  `http` URL is not upgraded by a record (§9.5): that would change the
  request's scheme under the caller.

### TLS

- **TLS is cloak's, and uplink owns only its HTTP side.** The engine, the
  certificates, the keys and the authorities live in cloak, which fixes its own
  bugs and measures its own handshake; what is left here is `tls.ClientOptions`
  (what a client takes), the reading of an alert as a client certificate's
  refusal, and the size of a record buffer. A connection opens a
  `cloak.tls.Session` for each TLS layer it stacks, over the reader and writer
  below, so a tunnel inside TLS inside TCP is the same code as TLS alone, and
  a handshake that fails reports its alerts through the session's diagnostics.
  An end of stream without close_notify ends a body cleanly, since HTTP says
  where a body ends.
- **A server's certificates change under a handle, not a lock.** Each handshake
  takes one count on the set of that moment (`tls.Certificates`) and keeps it
  until its connection ends, since the session points into it; `replace` swaps
  the set for the handshakes after it, and whoever holds the old one last frees
  it. A new set is put through the checks a handshake makes before it takes the
  old one's place, so a renewal that went wrong is the renewing task's error and
  not every client's.
- **TLS 1.2 is cloak's too.** A server that speaks nothing newer is answered
  in TLS 1.2 with ECDHE, AEAD suites and the extended master secret; RSA key
  exchange, CBC and legacy suites are refused by cloak, not filtered here.
- **Resumption is on by default, both ends.** A client keeps one
  `cloak.tls.SessionCache`, made at its first handshake that can use it and
  keyed as cloak keys it (server name, identity, ALPN, the verification
  policy and trust generation, the client certificate), with a namespace
  naming the proxy a target is reached through, so a ticket never links a
  client's proxied connections to its direct ones. A server's own keys
  (`tickets = .own`) are a `cloak.tls.TicketKeys` ring with a fresh key drawn
  at the first handshake that finds none issuing; a ring the caller rotates
  (`.keys`) serves servers that share tickets. A ticket of a connection that began in
  version 2 of QUIC opens in no other (RFC 9369 §5), and what is sealed does not say
  where it came from. So a server has a second ring of its own for those, and a
  caller's ring, which is one, seals none of them. TLS 1.2 tickets give up forward
  secrecy between a session's connections and are off unless asked for.
- **Certificate decoders are warp's**, zstd then zlib, their tables (under
  96 KiB, about 11 KiB) allocated for each compressed certificate, since a
  codec has no allocator of its own and two handshakes may decode at once.
  The certificate must fill exactly the length the server declared.
- **ECH comes from the endpoint's record.** Its config list is the
  handshake's `ech`; a refusal by a server that authenticated as the
  config's public name gives retry configs, and the connection is made once
  more on a new socket with them, or with ECH off when there were none (RFC
  9849 §6.1.6). A second refusal is a failure. `.grease` sends GREASE where
  no record gives a config.
- **Authorities are cloak's snapshots.** An immutable `Trust.Snapshot` is
  shared by any number of clients; a client without one builds the system's
  once, at its first verifying handshake, and keeps it until it is deinitialized.
  A reload is a new snapshot. Each handshake checks certificates at the current
  real time.
- **Key logs are explicit.** A writer in the options, never the environment.
  Tests, and users, are not subject to a stray variable.
- **The environment is never read by uplink.** `Proxy.fromEnvironment` takes the
  environment it is given. Programs differ in variables, default port and what
  `no_proxy` can name, so the rules are a parameter.
- **What was agreed is said to both sides, as a value.** `tls.Info` is taken
  once the handshake is done, so a request or a response tells its version,
  suite and name while other tasks use the session. A client's certificate
  stays in `Request.peer_certificate`: bytes, and no agreement. cloak's own types name the versions, suites and groups: a
  second list of them here would be one to keep in step.
- **A key may be elsewhere.** `ServerOptions.signer` is cloak's hook, asked on
  the task of the connection that waits for it, and only for credentials
  without a key.
- **A connection may be given a longest life.** `Pool.Options.max_lifetime`
  is checked where a connection is taken and where it comes back, never by a
  timer: one in use is not cut, and HTTP/2 only takes no new stream on it.

## What std leaves to uplink

std is taken as fixed, and uplink (or reactor, below it) owns each gap:
std's client sends a request in the clear through a CONNECT tunnel; its chunk
parser can panic and misparse; 0.17's `Io.Threaded` cannot bound a socket
operation (`ConnectOptions.timeout` panics, `operateTimeout` blocks timed
writes), so resolving, dialing and their deadlines are reactor's;
`HostName.connect` waits on `io.async` work (above), so uplink does not use it;
`http.Method` is exhaustive; std has no Brotli
(warp's) and no TLS server (cloak's).

## Rivals and targets

The rivals are libcurl, hyper and reqwest, ureq, Go's net/http, undici, httpx,
std.http, and http.zig and websocket.zig for the server; fastwebsockets for
WebSocket, picohttpparser and httparse for heads, nghttp2 for HPACK. Their
drivers and results live outside this repository, which names no rival in
code. Where uplink aims:

- No allocation per request on the HTTP/1.1 keep-alive path after warm-up,
  and an idle pooled connection holds no I/O buffer: about 1 KiB for plain TCP,
  each TLS state about 2 KiB plus keys on cloak's engine. Both are tests.
- Requests per second and tail latency at least the best of curl and hyper,
  1.5x std.http; a server at least http.zig's rate; head parsing at least
  httparse's. A miss is a defect, reported with the `Io` named where the gap
  is the runtime's.
- HPACK on a ring-buffer table with table-driven Huffman; WebSocket masking 32
  bytes a step and payloads unmasked in place; a kept permessage-deflate
  compressor is costly, so the server's default is `no_context_takeover`.

## Tests

The suite proves behaviour with fakes first and a peer where a peer is the
point. The shape is in the README; what the design depends on is:

- **Counts are tests, timing is not.** Allocations per warm exchange and the
  syscalls of a small one are asserted on shakedown's counting allocator and
  layered `Io`; benchmarks are compiled by CI and timed by hand.
- **Time is moved by the test.** Timeouts, the delay between attempts and the
  stepped clock a certificate is checked at all run on shakedown's `Clock`.
- **Concurrency is varied.** Every timeout runs with a task to spare and
  without. The client's and the server's suites run on shakedown's simulated
  network, once; what only the system's sockets show, and a round trip of every
  feature, runs on `Io.Threaded` and on a reactor runtime with worker threads of
  its own, for each kernel backend. The codecs, which take no `Io`, run once, as
  the root of their own build.
- **Peers are real where they are the proof**: `openssl s_server` for TLS 1.3
  and 1.2 and every key kind and format, with certificates made per run in a
  scratch `HOME`, X.509 v3 ones for clients too, which `x509 -req` makes only
  with an extension file and cloak asks for; a proxy and a server of the test
  tree for the rest.
- **Autobahn takes about 45 minutes a mode**, and one mode runs at a time.
- **Hostile input is a table**, not luck: framing smuggling cases, oversized
  heads, chunk sizes that overflow, folded and bare-LF heads in both modes.

## Left out, and why

- **A TLS engine of uplink's own** never will be: the `Session` layer
  assumes no one TLS engine.
- **QUIC** belongs to a package of its own: it is a transport, as large as this
  package, with users that have no HTTP. `uplink.h3` stands on jumpgate's.
- **NTLM, Negotiate and SOCKS5 GSSAPI** need the system's SSPI or GSSAPI. **PAC
  files** need a JavaScript engine. **OCSP** is gone from the ecosystem in favour of
  short-lived certificates. **0-RTT over TCP** carries the replay risk for less:
  TCP's own round trip stays. HTTP/3 has it, where both ends say so.
- **No client pipelining.** Head-of-line blocking and broken intermediaries.
- **No JSON.** JSON belongs to the JSON library, and uplink hands over
  readers and bytes.
- **No bandwidth limit**: the caller throttles its reader or writer.
- **No event loop of its own.** uplink makes only `Io` calls on sockets, apart
  from the socket options, and runs on the `Io` it is given. reactor's runtime
  is the evented one: std 0.17's `Uring` and `Dispatch` cannot open a TCP
  connection, and its `Kqueue` panics on a connect timeout.
