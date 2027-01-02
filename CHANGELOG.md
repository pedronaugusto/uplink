# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.19.1] - 2027-01-02

### Changed

- Pins airlock 0.11.1; developed on preflight 0.28.1.

## [0.19.0] - 2027-01-01

### Breaking

- uplink is on jumpgate 0.2: a program that uses it beside uplink moves to it.

### Added

- `wire.media`: media types read strictly (`wire.media.Type`), with their parameters and `charset`, and a whole `Accept` field weighed (`wire.media.Accept`): `weight` says how much a client wants a type, 0 for not at all, and `negotiate` which of several it wants most, the most specific range counting.
- `wire.coding.qvalue` reads a weight, in thousandths.
- `server.Compression.max_open`: the most bodies a server compresses at once, 64 by default. One more, or one there is no memory to compress, goes as it is; its documentation says what each holds.
- `wire.uri.equivalent` says whether two URIs are the same under the normalization of RFC 3986 §6.2 and RFC 9110 §4.2.3, as a whole or without query and fragment (`wire.uri.Extent`), and `wire.uri.normalize` writes the normal form into the caller's buffer.

### Changed

- HTTP/3 goes over version 2 of QUIC (RFC 9369) as well as version 1, which a client begins with. A server resumes the sessions of clients that come in version 2 by keys of its own, and those that come so to a ring of the caller's (`tls.ServerOptions.tickets`, `.keys`) shake hands in full.
- `server.Response.flush` makes all that was written readable to a client that gets the body compressed. Flushed before its head, an answer of no declared length is compressed like any other, where it went as it was, and so is one that `ReverseProxy` streams. Such an answer that holds a secret beside text a stranger chose gives the secret away by its length (BREACH): say `Cache-Control: no-transform` on it, or leave its type out of `server.Compression.types`.
- A server compresses `text/event-stream` only where `server.Compression.types` names it: `text/` does not cover it.

### Fixed

- A server with `Options.compression` leaves a response whose `Cache-Control` says `no-transform` as it is, one that `ReverseProxy` passes on too.
- A body decoded from `deflate` ends once the body under it has: its trailers are there at its end (`client.Response.trailers`, `server.Request.trailers`), and one cut short after the coding's last byte fails, as does one with bytes after it.
- A weight in `Accept-Encoding` that is none, such as `q=1.5` or `q=10`, counts as 0.

## [0.18.0] - 2027-01-01

### Breaking

- `wire.h2.Connection` at a server's end takes what is unread of all its streams from the connection's window, `Limits.connection_window`, where only a stream's own window counted it. Migration: a program that drives one itself calls `giveBack` once for every byte of an `Event.data`, also after its stream was reset or forgotten; what is never given back is lost to the connection's window for good. `Server` does so already.
- A server cancels the handler of a request whose client has gone before it was answered, and with it a proxy's request upstream: at once over HTTP/2, within about a fifth of a second over HTTP/1.1 and HTTP/3. Over HTTP/1.1 a client that closes its sending side and waits counts as gone. Migration: `server.Options.cancel_gone = false` where every handler is to finish, or clients close their side and wait; one handler finishes by `io.swapCancelProtection(.blocked)`.
- A private field, `server.Server.tasks` (`Server.tasks`), is of another type and has no default, so a `server.Server` (`Server`) is made by its `init` alone. Migration: `server.Server.init(gpa, handler, options)` for one written out by its fields.
- uplink is on reactor 0.14: a program that uses reactor beside it moves to it.

### Changed

- A server's `http2_settings.window` is 1 MiB, instead of 256 KiB, for HTTP/2 and HTTP/3: an upload from far away goes faster, as a client waits less often for the handler. What a connection may have the server keep is 16 MiB, its `connection_window`. Migration: a server that is short of memory sets both.
- Over HTTP/2 a server's `http2_settings.connection_window` bounds what a connection has it keep of bodies no handler has read, all of them together, as over HTTP/3. Once that much waits, no body on the connection goes on until a handler reads its own or ends.
- Pins reactor 0.14.0; developed on preflight 0.28.1.

## [0.17.1] - 2026-12-31

### Changed

- Over HTTP/3 a server takes 256 KiB of a request's body before its handler reads, instead of 64 KiB, so that a body as long as that waits for no window. What a client may have kept for the asking is 1 MiB a connection, as before: four such bodies that nobody reads leave the others on their connection little room.
- HTTP/3 goes in packets as large as the path carries, up to 1472 bytes instead of 1200, with ECN marks, and on Linux with many datagrams in one call of the system's, at both ends. An `Io` whose sockets are simulated is given by `reactor.testing`, as for the options of TCP's.

## [0.17.0] - 2026-12-31

### Breaking

- `server.Response.Hijacked` has `carrier`, a `server.Request.Carrier`: the connection taken over (`socket`) or the stream (`stream`), where it had the fields `server.Response.Hijacked.socket` and `server.Response.Hijacked.stream`, both of which are gone. Migration: `hijacked.carrier.stream` for `hijacked.stream.?`, and `hijacked.carrier.socket` for `hijacked.socket` on HTTP/1.1; its `reader`, `writer` and calls are as they were.
- `Upgraded.Carrier.stream` (`client.Upgraded.Carrier.stream`) has the fields `shared` and `stream`, where the first was `h2`. Migration: write `carrier.stream.shared` for `carrier.stream.h2` where two are compared.
- In private fields, what an exchange goes on is one union. `server.Request` and `server.Response` are made of other private fields for it. `client.Response.carrier` (`Response.carrier`) is in place of `client.Response.conn`, `client.Response.h2` and `client.Response.stream` (`Response.conn`, `Response.h2`, `Response.stream`); `client.Outgoing.carrier` (`Outgoing.carrier`) in place of `client.Outgoing.conn`, `client.Outgoing.h2` and `client.Outgoing.stream` (`Outgoing.conn`, `Outgoing.h2`, `Outgoing.stream`); `server.Request.carrier` in place of `server.Request.socket` and `server.Request.stream`; and `server.Response.carrier` in place of `server.Response.socket` and `server.Response.stream`. `client.Outgoing.DataWriter.h2` (`Outgoing.DataWriter.h2`) is gone, and `client.Outgoing.DataWriter.stream`, `client.Outgoing.DataWriter.failure`, `client.Upgraded.write_failure` (`Outgoing.DataWriter.stream`, `Outgoing.DataWriter.failure`, `Upgraded.write_failure`) and `server.Response.cut` name types of another file. Migration: none, for no program had to read them.
- `wire.h2.message` (`h2.message` in the module `uplink.wire`) is `wire.message` (`message`), as HTTP/3's messages are checked by it too: `wire.h2.message.connectionSpecific`, `wire.h2.message.Request`, `wire.h2.message.Response`, `wire.h2.message.checkRequest`, `wire.h2.message.checkResponse`, `wire.h2.message.checkTrailers`, `wire.h2.message.appendLines`, `wire.h2.message.copySize`, `wire.h2.message.Layout`, `wire.h2.message.copy` and `wire.h2.message.copyRequest` are what they were, under the new name. Migration: write `wire.message` for `wire.h2.message`.
- `wire.hpack.huffmanDecode`, `wire.hpack.huffmanLen` and `wire.hpack.huffmanEncode` (`hpack.huffmanDecode`, `hpack.huffmanLen` and `hpack.huffmanEncode` in the module `uplink.wire`) are gone: the code has a file of its own, `wire.huffman`. Migration: `wire.huffman.decode`, which returns `error.InvalidCode` for `error.Compression` and `error.NoSpaceLeft` for `error.HeaderListTooLarge`; `wire.huffman.encodedLen`; `wire.huffman.encode`.
- `Upgraded.canceled` (`client.Upgraded.canceled`) and `server.Response.Hijacked.canceled` are gone for `readCanceled` and `writeCanceled`, one for each of the two tasks a connection taken over may have: on a stream of HTTP/2 or HTTP/3 the cancel of one is not told to the other as its own. `ws.Conn.Transport` changes with them: its `ws.Conn.Transport.canceledFn` is `ws.Conn.Transport.readCanceledFn` and `ws.Conn.Transport.writeCanceledFn` for the same reason. Migration: ask `readCanceled` after a read that failed and `writeCanceled` after a write; a transport of yours gives both functions, which may be the same one.
- `transport.Observer.Event` (`uplink.Observer.Event`) has one more member, `http3_failed`: an exhaustive `switch` over it names it.
- A server answers a request with the field `Early-Data`, which a proxy adds to one that came ahead of its client's handshake (RFC 8470), with a 425, over every version, where it handed it over like any other. Migration: name the routes that may be asked twice, `router.takeEarly("GET /page")`, or `.early` as the third part of a route of `server.Routes`; a handler of yours says so in `takesEarlyFn`. For other routes a request that a CDN passed on early costs its client a round trip more, as it asks again once its handshake is done. Two kinds of clients are shut out of those for good: one that goes early on a new connection every time and takes a 425 for the last word, and everybody behind a proxy that puts the field on every request. A server behind such a proxy sets `takesEarlyFn` of its outermost handler to one that says true, which has every request handled as before, copies too.
- `Request.Body.streamed` (`client.Request.Body.streamed`) has the field `both_ways`, false by default, beside `length`. Migration: a program that names the type of its value, or writes that type out, adds the field.
- `wire.fields.Known` has the member `early-data`. Migration: an exhaustive `switch` over it names it.
- `server.Router.routes` (`Router.routes`), a private field, holds pointers to routes that can change.
- `ReverseProxy.Error` has `TooEarly`, `ConnectionFailed` and `TimedOut` (`server.Request.ConfirmError`): `ReverseProxy.forward` waits by itself for the client of a request that came early, unless `ReverseProxy.Options.early` has it go on. Migration: a `switch` that names each error of `forward` needs a case for the three, and a handler that calls it passes `TooEarly` on, which the server answers with a 425.

### Added

- HTTP/3, as the module `uplink.h3`, which the function `h3` of build.zig makes for a program that asks: its QUIC is jumpgate, a lazy dependency nobody else fetches. `h3.engine` is given to a client in `Client.Options.http3` (`Client.Http3`): with `.negotiate` it goes by HTTP/3 to an `https` origin whose HTTPS record or `Alt-Svc` says that it answers there, with TCP tried beside it 100 ms later, and leaves HTTP/3 alone for a while where it failed; with `.race` to every other `https` origin as well; with `.prior_knowledge` over HTTP/3 alone. `h3.serve` serves a `Server` on a UDP socket, with the handler and options it has.
- WebSockets over HTTP/3 (RFC 9220), by the `ws.accept`, `ws.connect` and `ReverseProxy` there are, and with them any extended `CONNECT` (`Request.protocol`). Where the origin's HTTP/3 server takes none, a client that found HTTP/3 itself asks over TCP.
- `capsules`: datagrams and capsules (RFC 9297), which CONNECT-UDP and its like are made of, on the client (`capsules.connect`) and the server (`capsules.accept`), over every version. A `capsules.Conn` sends and receives both. Over HTTP/3 a datagram goes in QUIC's own where both ends take them so, which `Client.Options.http3_datagrams` and `Server.Options.http3_datagrams` say (off by default): it waits for no lost packet and for nothing sent before it, and is given up where too many wait. Elsewhere it goes on the stream.
- `server.Request.early` says whether a request may be a copy of what its client sent once, and `server.Request.confirm` waits until it is not. A handler gets such a request only where it takes them: `server.Handler.takesEarlyFn`, `server.Router.takeEarly`, or `.early` in `server.Routes`.
- `Server.Options.http3_early` has a server take requests in the first packets of a client that was here before, a round trip sooner (0-RTT): off by default. They are taken from a client that is where it was before, by an address token, and from any other after its handshake. Such a request waits for the client's handshake but where its handler takes early ones, and a copy of those packets is refused by a record of them, whose size and time `Server.EarlyRequests` says.
- `ReverseProxy.Options.early` passes on a request that came ahead of its client's handshake, with `Early-Data: 1`, to an upstream that knows the field, and its 425 back. Without it such a request waits at the proxy.
- `Request.early` sends a request in the first packets to a server that was reached before over HTTP/3, a round trip sooner (0-RTT, RFC 8470): for one that does no harm however often anybody repeats it. What the server does not take goes once more by itself, after the handshake, and so does one answered with a 425, which now counts among the statuses `Retries` may repeat any request after (`client.policy.notActedOn`).
- A client keeps what an HTTP/3 server gives it to be known by (an address token, RFC 9000 §8.1.3), so that a crowded one need not ask it to come again; one that resumes no sessions keeps none.
- `Request.priority` says how soon an answer is wanted beside others and whether it is of use in parts (RFC 9218), as the `Priority` field, over every version. Over HTTP/3 the server sends its answers in that order, and in the one a client asks for later (PRIORITY_UPDATE).
- `Request.never_index` (`client.Request.never_index`), `client.Request.Trailers.After.never_index` and `server.Response.never_index` name fields whose values are in no table of HTTP/2's or HTTP/3's compression, and `wire.fields.Field.never_index` says that a field came so. `ReverseProxy` sends such a field on as it came. `wire.message.neverIndex` marks fields by their names.
- `transport.Observer.Event.http3_failed` tells of an HTTP/3 connection made beside the requests that came to nothing. A client that makes such connections calls its observer from a task of its own for them.
- `net.dial.candidates`, `net.dial.Candidates`, `net.dial.Target` and `net.dial.max_addresses`: the addresses of a name, or of an HTTPS record's endpoint, in the order a dial tries them.
- `net.dial.records` asks for an origin's HTTPS records, and `net.dial.Https.records` gives them to `net.dial.dialHttps`, for a caller who chooses by them first.
- `tls.Info.agreed`, of cloak's own `Info`; `tls.http3_protocols`, the ALPN of HTTP/3; and `tls.ClientOptions.allowsTls13`.
- `wire.h3`: HTTP/3 (RFC 9114) without I/O and without QUIC, which `uplink.h3` stands on. `h3.Head` and the frames written, `h3.Settings` with the form a client keeps for 0-RTT and the check of it, `h3.Control` for the control streams, `h3.Streams` for the unidirectional ones, `h3.Incoming` for the message on a request stream, `h3.Datagram` (RFC 9297), `h3.Connection` for what ties a connection's streams together (settings, QPACK both ways, GOAWAY, and what a client may give up), `h3.sectionSize`, and every error with its code (`h3.ErrorCode.of`, `h3.endsConnection`).
- `wire.qpack`: HTTP/3's field compression (RFC 9204), `qpack.Decoder` and `qpack.Encoder`. The encoder refers only to what the peer has confirmed, so no stream waits for it.
- `wire.alt_svc`: the alternatives of an `Alt-Svc` field (RFC 7838) read.
- `wire.message.Pseudo` puts a request's pseudo-fields first among its fields, those of an extended `CONNECT` too.
- `wire.huffman`, the Huffman code of HPACK and QPACK, with `huffman.decodedLen`.
- `wire.capsule`: the capsules of RFC 9297 read and written, for any version of HTTP, and `Capsule-Protocol` read.
- `wire.Priority`: RFC 9218's `Priority` field and the value of a PRIORITY_UPDATE frame, read and written.
- `wire.hpack.Table` has `addHashed`, `addAgain`, `place`, `hashOf` and `textOf`, which QPACK's table needs.
- `client.Request.Body.streamed` has `both_ways`: one task writes a request's body while another reads the response, over every version. `Outgoing.flush` sends what is written so far and `Outgoing.end` ends the body; `Outgoing.receive` returns the response as soon as its head is there, with no policy after it. An answer of 300 or above leaves the rest of the body, and `Outgoing.leave` does so for any other; `Outgoing.isLeft` says it to the task that writes, `Outgoing.giveUp` tells the server that the body will not come to its end, `Outgoing.failure` names why a write failed, and `Outgoing.heedEnd` asks a caller's `Outgoing.Heed` while one waits. The activity timeout counts the silence of both ways together, so that one may be quiet for as long as the other is not.
- `server.Request.bothWays` lets a handler read the body in one task while another writes the response, over every version, with the activity timeout counted over both ways. `server.Request.bodyReady` says whether the next read of the body waits for the client, and `server.Request.bodyArrived` whether any of it is still to come.

### Changed

- Pins cloak 0.28.0, reactor 0.13.2 and, for HTTP/3 alone, jumpgate 0.1.0; development on preflight 0.28.0.

### Fixed

- Over HTTP/2, a PRIORITY_UPDATE that names no request, one too short to name any, and one from a server end the connection, as RFC 9218 §7.1 asks. They were passed over.
- `Diagnostics.timeout` names the limit that ran out while an `https` origin was looked up or connected to: it was null there, and set for `http` and through a proxy.
- A task that reads a WebSocket over HTTP/2 no longer hears `Canceled` for a cancel of the task that writes it, nor the other way round.
- A request that an HTTP/2 server resets with `HTTP_1_1_REQUIRED` goes again over HTTP/1.1, whatever its method, while its body is whole.
- A request whose HTTP/2 connection is over before any of it was sent goes on another connection, whatever its method and `Retries`, as one the server says it did not process does.
- A request's body of no declared length, from a reader or a source, goes to the server as it comes. 16 KiB of it were gathered first, or it waited in the connection's buffer over HTTP/1.1. So `ReverseProxy` passes on each piece of a body that its client streams.
- `Client.begin` asks again where a server refuses the request unprocessed, before any of its body is taken, as `Client.send` does. It failed with `ConnectionFailed`.
- `ReverseProxy` sends a request's body on and its answer back at the same time, over every pair of versions. An answer that came while the client was silent in its body, a 413 for one, was not heard before the activity timeout and was lost then; an upstream that answers as it reads stood once the answer filled the windows, a 502; and a client that went while the upstream took nothing was not noticed. A body that is here whole goes as it did, with no second task.
- `Early-Data` is refused in a trailer (`wire.fields.mayTrail`), as it has to be known before the body.

## [0.16.0] - 2026-12-30

### Breaking

- What uplink takes and gives of its dependencies' types are those of aegis 0.7, reactor 0.13, cloak 0.27 and airlock 0.11: `Cache.Options.max_entry`, `net.dial.Options.socket`, `tls.ClientOptions.trust` and `Cache.Disk.Options.level` are one of each. Migration: a program that names one of the four in its own manifest pins that version beside this one. cloak 0.27 holds the PEM text it reads to RFC 7468's form: write a file it refuses anew with `openssl x509` or `openssl pkey`.
- `tls.ServerOptions.credentials` is a union (`tls.ServerOptions.Credentials`), as a server's certificates may now change while it runs. Migration: write `.credentials = .{ .fixed = list }` for `.credentials = list`.
- `Request.Body` (`client.Request.Body`) has `source`. Migration: a `switch` that names each kind of body needs a case for it.
- `ReverseProxy.InitError` has `ClientAddsFields`: a client with `Options.headers` or `Options.auth` is refused, as one with a `User-Agent` is. Migration: a `switch` that names each error of `ReverseProxy.init` needs a case for it.
- `ReverseProxy` passes on what a request's `Forwarded` and `X-Forwarded-` fields say only when it came from one of `ReverseProxy.Options.trusted`, and drops them from anyone else. Migration: name the proxies in front of this one, `.trusted = .{ .ranges = &.{.of("10.0.0.0/8")} }`.
- `ReverseProxy` tells the upstream who asked in `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` too. Migration: `.forwarded = .standard` sends `Forwarded` alone.
- A `ReverseProxy.Rewrite` does not see the `Connection`, `Upgrade` and `Sec-WebSocket-Key` of a request that switches protocols, which are written after it, and `ReverseProxy.Error` has `AnsweredHookFailed` and `FailedHookFailed`. Migration: a `switch` that names each error of `ReverseProxy.forward` needs a case for both.
- `Server.Observer.Event` (`server.Server.Observer.Event`) has `proxy_refused`. Migration: a `switch` that names each event needs a case for it.
- `Proxy.Choice` has `chosen`. Migration: a `switch` that names each choice needs a case for it.
- `Retries.connection` (`client.policy.Retries.connection`) decides over the one resend of an idempotent request that a kept connection fails under, too: with `Retries.none` (`client.policy.Retries.none`) such a request fails with `ConnectionFailed` and is sent once. Migration: write `.retries = .{ .max_attempts = 1 }` for `.retries = .none` to keep the resend and try nothing else again.
- `wire.date` is gone: HTTP's dates are almanac's `text.http`. Migration: `almanac.text.http.read(text, now, .{ .weekday = .ignore })` for `wire.date.parse(text)`, with no blanks around the text; `almanac.text.http.write(w, at)` for `wire.date.format`, `almanac.text.http.text_len` for `wire.date.formatted_len`, `almanac.instant.fromDateTime` for `wire.date.civil`, `wire.Second` for `wire.date.Second` and `aegis.units.Duration(.second, i64)` for `wire.date.Seconds`.
- `wire.cache.freshFor` and `wire.cache.lifetime` take the time now as their last argument, which tells the century of a date whose year has two digits. Migration: pass the instant the cache reckons the response's age at.
- `wire.Second` is the name of the instants in `Cache.Meta.requested`, `Cache.Meta.received`, `client.policy.retryAfter`, `wire.cache.Times.requested`, `wire.cache.Times.received`, `wire.cache.currentAge`, `wire.cookie.SetCookie.expires` and `wire.cookie.parseDate`. It is the type they had: no program needs a change.
- `Cache.Meta` (`client.Cache.Meta`) has `age`, what a response's `Age` said when it arrived, in seconds. Migration: a `Cache.Store` of yours keeps it with `requested` and `received` and gives it back in `Cache.Entry.meta`; code that makes a `Cache.Meta` writes `.age = 0` for a response without one.
- `wire.cache.Times` has `age`, and `wire.cache.currentAge` reckons by it, not by an `Age` among the headers. Migration: write `.age = wire.cache.age(&headers)`, of the headers as they arrived.
- `Cache.Disk` (`client.Cache.Disk`) has the private field `names`, and its `update` keeps the `Vary` values a variant was stored with, whatever `Cache.Meta.vary` says, as `Cache.Memory` does. Migration: none for a store made with `Cache.Disk.open`; to store a response under other `Vary` values, write it with `begin`.
- `server.Response.hijack` returns `server.Response.HijackError`, which has `BodyUnread` beside what `server.Response.Error` has. The private fields `server.Response.request` and `server.Response.stood_for` are new. Migration: a `switch` that names each error of `hijack` needs a case for `BodyUnread`.
- The private field `ws.Conn.Reading.ended` is `ws.Conn.Reading.decoded`, where a compressed message's decoder stopped, and `ws.Conn.Reading.refused` is new. Migration: none, for no program had to read them.
- `ws.Conn.MessageWriter` (`Conn.MessageWriter`) has the private field `kept`. Migration: none for a writer made with `ws.Conn.writer`.
- `wire.h1.ChunkedDecoder` (`h1.ChunkedDecoder` in the module `uplink.wire`) has the private field `excess`. Migration: none for a decoder made with its defaults.
- `wire.h2.Connection.Event` (`h2.Connection.Event` in the module `uplink.wire`) has `headers_too_large`, for a request whose header list is past `wire.h2.Connection.Limits.max_header_list` or the memory given for fields: its stream is open, where it was reset with REFUSED_STREAM. Migration: a `switch` that names each event needs a case for it; a server answers it on the stream or resets it.

### Added

- `ReverseProxy` sends a request's trailer and a WebSocket's extended `CONNECT` on, the WebSocket as an `Upgrade` to an upstream that speaks HTTP/1.1 and the other way round, and passes 1xx answers back. `ReverseProxy.Options.answered` (`Answered`, `Answer`) changes an answer's status and fields before they go back; `ReverseProxy.Options.failed` (`Failed`, `Failure`) answers for an upstream that could not.
- `ReverseProxy.Options.forwarded` (`Forwarded`) says which fields tell the upstream who asked: `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`, both kinds by default.
- `Hsts` (`client.Hsts`), the hosts that asked to be reached over TLS alone (RFC 6797), which a client given one in `Client.Options.hsts` keeps to and adds to; it reads and writes curl's file. `wire.hsts` reads the field, and `wire.url.withTls` writes an `http` URL by `https`.
- `Proxy.Choice.chosen`: a hook of yours names the proxy for each request's URL (`Proxy.Chooser`).
- `Client.Options.http2_settings` and `Server.Options.http2_settings`: the windows and the requests at once of an HTTP/2 connection, and `ping`, which asks a silent other end whether it is there and ends the connection with one that does not say so. `wire.h2.Connection.ping` writes the question.
- `client.Response.peer` is the address a response came from, and `client.Response.tls` and `server.Request.tls` what TLS agreed (`tls.Info`): its version, suite, group, protocol and name.
- `tls.ClientOptions` has `suites`, `groups` and `crls`, and `tls.ServerOptions` `min_version`, `suites`, `groups` and `signer`, which signs for credentials whose key is held elsewhere.
- `Pool.Options.max_lifetime`: a connection open longer closes once the requests under way are done.
- `Server.Options.proxy_protocol` reads the PROXY protocol, version 1 or 2, from the load balancers it names, so that `Request.remote` is who they connect for; `wire.proxy` reads its header.
- `net.Networks`, addresses and ranges whose word is believed (`net.Networks.Range`).
- `server.Response.interim` sends a 1xx answer before the response, `103 Early Hints` for one, and `client.Request.interim` hears those a server sends (`client.Request.Interim`), by HTTP/1.1 and HTTP/2.
- `client.Request.trailers` are sent after a request's body, by HTTP/1.1 and HTTP/2: fields known by name before it (`Trailers.fields`), their values read when it has gone, or asked for then (`Trailers.after`). `wire.h1.ChunkedWriter.endWith` writes them after a chunked body.
- `client.Request.Body.source` is a body that is opened again each time the request is sent (`client.Request.Source`), so a redirect, a retry or a challenge can send it a second time; `FileBody` is a file's.
- `server.Timeouts.request`, null by default, limits a whole request from its head's arrival to its answer's end. `server.Request.limit` says otherwise for one, and `server.Request.deadline` is what a handler passes on to whatever else it waits for; one that fails at that time with nothing sent is answered for with a 503.
- `tls.Certificates` are a server's certificates that change while it runs: `tls.ServerOptions.credentials = .{ .changing = &certificates }`, and `Certificates.replace` for every handshake from then on. Connections under way keep theirs, and a set no handshake would take is refused with the one before left in place; a key held elsewhere is taken without a look for `tls.ServerOptions.signer`.
- `server.Trial.run` gives what a handler answers to a request without a socket, for a program's own tests: the server's reader and writer run in memory, so what would go wrong on the wire goes wrong there.
- `Client.Options.headers` are sent with every request that does not name them itself. `Authorization` and `Cookie` are refused there, as they would go to every server.
- `Client.Options.auth` (`Client.FixedAuth`) sends credentials to one origin from the first request on, and nowhere else: a redirect leaves them behind.
- `server.Cors` says which pages of other origins may read a handler's answers, and answers a browser that asks before it sends. Any origin together with credentials is refused.
- `server.CrossSite` refuses a request that changes something, or opens a WebSocket, when a page of another site had a browser send it: by `Sec-Fetch-Site`, or by `Origin` where that is not said.
- `server.Request.basic` gives the name and password of an `Authorization: Basic`, and `wire.auth.Basic.is` compares them in a time that tells nothing; `wire.auth.readBasic` reads the value alone.
- `server.Content` answers a request with bytes from memory, a file or a source of the caller's own (`Content.At`), with the conditions, ranges and tags `server.Files` has.
- `server.Files.Options.listing`, off by default, answers a directory without an index file with a page of links to what the server would answer for in it.
- `server.Files.Options.fallback` names the page answered with for a name that is not there, under 200 or a status of your own.
- `server.Files.Options.precompressed` answers with the file beside the one asked for that is under a coding the client takes: `app.js.br` for `app.js`.
- `server.Response.setCookie` sets a cookie on the client, and `wire.cookie.New` writes the `Set-Cookie` value: `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/` unless told otherwise. A name or value that is none, and a cookie a browser would not keep (`SameSite=None` without `Secure`, a `__Host-` name with a domain), is refused.
- `wire.url.percentByte` is the byte that the escape a text starts with stands for: `%` and two hex digits.
- `wire.cache.mayServeStale` says whether a stored response may answer a request though it is stale.
- `wire.cache.neverStored` says whether a response's directives keep it out of every cache, and `Cache.varyCovers` whether a variant's `Vary` values are kept for every field a later `Vary` names.
- `wire.fields.mayTrail` (`fields.mayTrail` in the module `uplink.wire`) says whether a field may follow a body in its trailer.
- `net.Resolver.fit` puts the addresses a resolver of one's own has at hand in the room it was given, and `net.Resolver.Room` says how many of each family that is.
- `client.Request.idempotent` says that sending the request twice does what sending it once does, whatever its method (RFC 9110 §9.2.2): a `POST` that says so goes again where a `PUT` would, after a kept connection that failed and under `client.policy.Retries`. It is false by default, and a `ReverseProxy` never says so of a request it passes on.

### Changed

- `server.Files` reads `If-Match` and `If-None-Match` sent in several lines as one list; it read the first. Its 412 and 416, which have no body, have no `Content-Type`.
- A server that compresses adds no second `Vary: Accept-Encoding` to a response whose handler has said it.
- `server.Files` says in its doc and in the README that a symbolic link in the directory is followed wherever it leads, outside the root too, as it always was: they said that nothing outside the root is reached. Serve no directory that somebody can write to who may not read every file the server can.
- A date in a field is read as RFC 9110 has it: a year of two digits is the one at most fifty years ahead with those digits, where 70 to 99 were always the 1900s, the names and `GMT` are read in any case, and `UTC` for `GMT` is no date.
- A server's response has no `Date` or `Last-Modified` for a time past the year 9999, which such a date cannot name. It named the last second of 9999.
- `uplink.wire` stands on almanac beside `std` and aegis.
- Pins aegis 0.7.0, almanac 0.3.0, reactor 0.13.0, cloak 0.27.0, warp 0.8.0, xenoglyph 0.8.0 and airlock 0.11.0.
- `Cache.Disk` writes version 2 of its file format. A variant in another version is not stored: its file goes when its URL is next asked for, or as the least recently used.
- A `GET` with a body is neither answered from a `Cache` nor stored, and its `Response.cache` is `none`: a store knows a response by its URL and its `Vary` fields, which say nothing of the body. With `only-if-cached` it is a 504.
- `wire.cache.storable` says no to a 401 and a 407, whatever lifetime they have: a cache does not store them.
- `Cache.Disk.open` removes the least recently written variants past `max_bytes`: the store is within its bound from the start.
- `Response.hijack` on HTTP/1.1 reads the request's body to its end before it hands the connection over, a client that waits for `100 Continue` told to send it, so what the handler reads is the new protocol's. A body that does not end within `Server.Options.drain` fails it with `BodyUnread`, nothing sent.
- `ws.accept` answers a handshake over HTTP/1.1 that has a body with a 400 and returns `NotWebSocket`.
- With `Options.compression` a `HEAD` is answered with the head of the `GET` where that is compressed: `Content-Encoding`, the weak `ETag` and `Vary`, and no `Content-Length`, which is known only once the body is made.
- A chunked body whose framing takes more than 16 KiB beyond 16 bytes a chunk and twice its data, as one of long chunk extensions does, is malformed: a 400 from the server, `HttpProtocolError` from the client (`wire.h1.ChunkedDecoder.max_excess`).
- `server.Response.trailer` refuses with `InvalidHeader`, and `client.Request.Trailers` too, a field that is needed before the body: what frames the message, routes it, carries credentials or a cookie, conditions it, controls its caching or names its content's type or coding (`wire.fields.mayTrail`). `ReverseProxy` leaves such a field out of the trailer it passes on.
- An HTTP/2 request whose head has more fields or bytes than the server keeps is answered with a 431, as over HTTP/1.1, which `server.Server.Observer` hears of as `refused`, and its connection goes on.
- A `client.Request.timeout` that comes in the middle of a write on an HTTP/2 connection ends that connection, as part of a frame may have gone: the request fails with `TimedOut` and `Diagnostics.timeout` says `deadline`, the others on the connection fail with `ConnectionFailed`, and those that may be sent again are. One that comes while the request waits or reads, or between two writes, leaves the connection as it was.

### Fixed

- Over HTTP/2, a peer that changes `SETTINGS_HEADER_TABLE_SIZE` after the first message is told the size its table really had: both ends keep the same header table, and the connection goes on.
- `stale-if-error` serves the stored response, once the retries are used up, for a server that cannot be reached or does not answer in time (`ConnectionFailed`, `TimedOut`) as for one that answers with an error, which is a 500, 502, 503 or 504 (RFC 5861 §4) and no other status.
- `stale-if-error` serves a stored response that has no `ETag` and no `Last-Modified` as one that has.
- `only-if-cached` asks no server when the cache's store fails or keeps a head that cannot be read: it is a 504, as with nothing stored.
- `Client.Options.limits` holds over HTTP/2 as over HTTP/1.1: a response with more fields than `max_fields`, or whose names and values are more than `max_head` together, fails its request with `ConnectionFailed`, which is not sent again. HTTP/2 took 255 fields and 64 KiB whatever the option said, and a cache kept heads that no later request could read.
- A cache stores no response whose head, as the store writes it, is past the client's limits.
- `Redirects.Follow.same_origin_only` returns every 3xx that leads elsewhere, as it says: one past `max`, one from `https` to `http` and one to a URL of another scheme, as a sign-in for a native program ends with, failed with `TooManyRedirects`, `InsecureRedirect` and `InvalidRedirect`.
- A number in `resolv.conf` past its limit is held to it however long it is, and one that is not digits alone is passed over (`wire.dns.Config.parse`). One past 4,294,967,295 left the default in place, and `ndots:1_0` was ten.
- `Observer.Event.cache` is told once for each response, when it has come, and once for a request that ends without one. A plain miss was told twice, and a request that failed while a stored response was asked about not at all.
- A removal from `Cache.Disk` takes the variants its key had when it began: one stored meanwhile is kept, as `Cache.Memory` keeps it.
- Closing a client's connection says TLS's close_notify within 100 ms, whatever the activity timeout, and a cancel that comes meanwhile is there at the task's next cancelation point, over HTTP/1.1 as over HTTP/2.
- `Cache.Disk.open` finds its variants in a directory on a file system that lists names without saying what each is, as some do. It passed over them, so what earlier runs had stored was not served, counted or evicted, and the directory grew past `Cache.Disk.Options.max_bytes`.
- A `%` that a sign and a digit follow, `%+1` or `%-0`, is no escape and stays as it is in `wire.url.percentDecode` and in the path and query that `wire.sigv4.Signer` signs. It was read as a byte: a proxy's password with one in its URL was sent as another, and a request signed for another path or query than the one sent.
- A URL's port is digits alone, as RFC 3986 has it: `wire.url.parse` and `wire.url.parts` refuse `http://h:+80/` and `http://h:8_0/`.
- A server without the memory for the trailers of an HTTP/2 request ends its connection, and the read of the request's body fails at once.
- With `Pool.Options.max_per_route`, an unused HTTP/2 connection whose server allows it no more requests is closed to make room for the next request on its route, one that waits already too.
- A server that closes a connection over a Unix socket hears its client's close on macOS and Windows as soon as it comes.
- A request without conditions of its own is never answered with a 304: with no memory to bring the cached response up to date, it fails with `OutOfMemory`.
- `wire.h2.Connection.giveBack` writes no WINDOW_UPDATE where nothing is owed.
- `wire.multipart.Reader` refuses a part as `Malformed` whose `Content-Disposition` says `name` or `filename` twice, in any case, has text between a closing quote and the next `;`, or has a `"` in a value that is not quoted. A backslash in a quoted name is the name's own, as a browser writes it.
- `wire.dns.Service.usable` is false for a service record that makes a key mandatory and does not carry it (RFC 9460 §8), and for one with `no-default-alpn` and no `alpn` (§7.1.1), so `net.Dns` leaves it out of a service binding.
- `client.policy.retryAfter` reads a count of seconds as digits alone, and holds one past 4,294,967,295 to that: a server that asks for a longer wait than `client.policy.Retries.max_wait`, however long, gets its response handed back.
- A cookie set over a plain connection for a domain (`Domain`) is not taken by a `CookieJar` that has a `Secure` one of the same name for any host under that domain, at the same path or above it.
- An expired `Secure` cookie in a `CookieJar` keeps no name from a plain one.
- A full `CookieJar` lets go of expired cookies first, then of the oldest without `Secure`, then of the oldest, for `CookieJar.Options.max_per_domain` and `CookieJar.Options.max_total` alike.
- `CookieJar` takes a host or a domain with the root's dot, `example.com.`, as the name without it, in requests, in `Domain` and in a cookie file: `Domain=com.` is a domain of one label, and `CookieJar.Options.public_suffix` is asked about the name without the dot. An address with a dot after it has no cookies.
- A cookie in a `CookieJar` stays as it was when there is no memory for the one that would replace it, from a response or a cookie file.
- A stored response is as old as its `Age` said when it arrived, and the time since: its lifetime ends and the `Age` it is served with counts by that. After a 304 it is as old as the 304 said.
- `stale-if-error` serves no stored response where the response says `no-cache` or `must-revalidate`, the request says `no-cache`, or, in a shared cache, the response says `proxy-revalidate` or `s-maxage`.
- A response the client answers with credentials, or tries again after, is not stored: the next attempt goes to the server. A redirect it follows is stored as any response is.
- A field that a response's `Connection` names is not stored, nor taken from a 304.
- A 304 brings a stored response up to date only where it is about it. One that names another `ETag`, or whose fields make a head past the client's limits, has the request sent once more without a condition, which is no retry. One that says `no-store`, or whose `Vary` names a field the response was not kept by, is the last answer served from what is stored for the URL.
- A cancel that a cache's store meets is the request's: `send` returns `Canceled`, and where the store is called with nothing to fail, as in `Response.deinit`, the task's next cancelation point returns it.
- `Cache.Disk` changes its index and its files together: a variant stored while its URL is being removed or evicted keeps its file, and a 304's head is written only for the variant it is about.
- `Cache.Disk` tries every file of a URL it removes, and reports the first that would not go. A cancel met meanwhile is told to the task once the removal is done.
- An unsafe method's success removes what is stored for the `Location` and `Content-Location` it names, however long they are.
- A Digest answer, to a server or a proxy, is made over the request target that is sent, however long it is.
- `Server.shutdown` ends a connection that has sent no byte of a request yet at once, as it does one between two requests.
- `wire.h2.message.checkRequest` and a server refuse an HTTP/2 request whose `:path` does not begin with `/`, but for the `*` of an `OPTIONS` (RFC 9113 §8.3.1): a host stands in `:authority` alone.
- A request that switches to HTTP/2 with `Upgrade: h2c` is for the host its target names in absolute form, as one that stays in HTTP/1.1 is, and its `:path` is the path and query alone. A `CONNECT` is not switched.
- A request the server refuses before its handler (a 400, 413, 414, 417, 431 or 505) is answered with a `Date`, as every other is.
- Over HTTP/2 a handler that fails after its whole answer went out leaves the answer as it is: the stream is not reset.
- `server.Request.trailers` gives an HTTP/2 request's trailer once the body is read to its end, as it does an HTTP/1.1 one's, however early it came.
- A 304 of `server.Files` or `server.Content` has the `ETag` and `Vary` of the 200 it stands for where that is compressed.
- `server.Files` and `server.Content` answer a `HEAD` with a `Range` as one without: a 200 with the whole length. Ranges are a `GET`'s alone (RFC 9110 §14.2).
- A compressed WebSocket message whose data ends inside a DEFLATE block is refused with 1007.
- A WebSocket subprotocol is agreed only by the exact name the client offered: `Chat` is not `chat`.
- A flush of `ws.Conn.MessageWriter.interface` sends all of the message written so far for the peer to read before the message ends, compressed or not.
- After what a WebSocket peer sent was refused (`ws.Conn.failure`), `ws.Conn.next` and `ws.Conn.readMessage` return `error.ProtocolError` every time, and read nothing that follows.
- An error of the one connection being accepted, such as a network error Linux passes on or a firewall's refusal, no longer ends `server.Server.serve` with `AcceptFailed`: the server goes on accepting, after a wait where the error may come again at once.
- `server.Files` and `server.Content` answer a range under an `If-Range` with a date once the second it names is over, and with the whole content before: within it the content may change under the same date.
- A connection taken over by `server.Response.hijack` over TLS is closed within `Server.Options.Timeouts.linger` (0.1 seconds where that is null) once its handler returns, though its client reads nothing.
- `client.Request.timeout` ends every write of a request over HTTP/2 that its server does not take: the head, the body, the trailer, and the preface of a connection made for it. `client.Upgraded.boundWrites` does on a stream of an HTTP/2 connection too, and one that closes takes no longer than 0.1 seconds to say so.
- A preface that a new HTTP/2 connection cannot send fails the request with the error that ended it: `TimedOut`, `Canceled`, `TlsFailed` or `ClientCertificateRejected`, not `ConnectionFailed` for each.
- `client.Request.interim` hears an interim answer that comes over HTTP/1.1 while the request's body is written, as one that comes after it. Of more than the connection's buffer holds, the oldest are left out.
- `net.Dns`, `net.Resolver.Cache`, `net.Resolver.Static` and a service record's address hints give addresses of both families where a name has more than there is room for: half the room is each family's, and what one cannot fill the other takes.
- `client.Response.peer` is the proxy's address for a response through an HTTP/2 proxy's tunnel, as through any other proxy.
- `ReverseProxy` asks its upstream for `identity` where the fields a `ReverseProxy.Rewrite` leaves name no `Accept-Encoding`, so the answer passes through as it came. The rewrite does not see that field, and one it sets itself stands.
- `server.Timeouts.request` ends an HTTP/2 answer that its client does not take where the `Io` has no task to spare, and the connection with it.

## [0.15.1] - 2026-12-28

### Fixed

- `server.Files` on Windows answers 404 for a name longer than 255 units, for one with a character no name there has (`a%3Fb`), and for a path longer than any that system has, 32,767 units, over HTTP/1.1 and HTTP/2.

## [0.15.0] - 2026-12-28

### Breaking

- A lack of memory that ends an HTTP/2 connection is `error.OutOfMemory` to every exchange on it, where each heard `error.ConnectionFailed`. `Response.ReadError` (what `Response.failure` returns), and `Upgraded.Error` (`Upgraded.flush`, `Upgraded.readFailure`) have `OutOfMemory`. `Client.send`, `Client.begin`, `Outgoing.finish` and `Response.collect` had it already. A request that fails so is not sent again on another connection, by the client or its `Retries`, as one lost to a failed connection may be. In the types the package keeps to itself, `Connection.IoError` and `Carrier.Error` have it too, `Connection.Failure` and `H2.Failure` a case `out_of_memory`. Migration: a `switch` that names each error of a body or an `Upgraded` needs a case for `error.OutOfMemory`; send the request again yourself where that is safe and memory may have come back.
- `net.Dns.ExchangeError` (`Dns.ExchangeError`, what a `Dns.Transport` returns) has `OutOfMemory`: DNS over HTTPS (`Doh`) whose client has no memory for a query fails with it, where it said `SendFailed` or `ReceiveFailed`. `net.Dns.https` passes it on, and a lookup is then `SystemResources`, not `NameServerFailure`. A transport of yours compiles as before. In the set are `Dns.Transport.exchange` and `Dns.Transport.exchangeFn` (`net.Dns.Transport.exchange`, `net.Dns.Transport.exchangeFn`), and in `Dns.HttpsError` (`net.Dns.HttpsError`) `Dns.https`. Migration: a `switch` that names each error of a transport's `exchange` or of `net.Dns.https` needs a case for `error.OutOfMemory`; where a lookup's `NameServerFailure` is asked again later, do so for `SystemResources` too.
- What `net.dial.Dialed.stream` owns, a private `Endpoint` until now, is `net.Endpoint` and has a third kind, `unix`, which `net.dial.dialUnix` gives where it gave `socket`. Migration: a `switch` on it needs a case for `.unix`, which holds a stream as `.socket` does; `socketStream` gives either's.
- `Outgoing.init`, `Outgoing.initStream`, `Outgoing.refused` and `server.Response.init` are gone. Each was documented as private and took what no program could make. Migration: none; `Client.begin` gives an `Outgoing`, and a server gives its handler the `Response`.
- `Server.Observer.Event.option_refused` (`server.Server.Observer.Event.option_refused`) has a field more, `option`, which of `Server.Options.socket` was refused, and no longer says that the connection was closed. Migration: a program that makes the event itself, as a test of its observer may, gives it an `option`; one that counted it as a closed connection stops.

### Added

- `net.Endpoint` (a socket, a Unix socket or a named pipe) names what `net.dial.Dialed.stream` owns and every operation of `net.Timed` takes, `net.Timed.read` reads one within a deadline whichever it is, and `Server.Codecs` what `Server.offer` returns and `Server.Compression.codecs` holds: a program can write either type down.

### Changed

- The README opens its usage with a short whole program, `examples/quickstart.zig`, which the tests run.
- A server serves on where an accepted socket refuses one of `Server.Options.socket`: it sets the others and tells the observer. It closed the connection, unanswered.
- Pins reactor 0.11.4 and warp 0.7.0.

### Fixed

- A server on a Unix listener answers with its default options. It set `TCP_NODELAY` on each socket it accepted, which the system refuses on a Unix one, and closed the connection. A Unix socket is given its buffers alone.
- Over a Unix socket on Windows and macOS, off a reactor runtime, a client and a server hear the other end's close. A read of the system's that begins to wait just as the other end shuts its sending side, as uplink's server does before it closes, can miss it, on Windows also one that begins just as it closes: a client with no timeouts waited for ever, one with an activity timeout failed with `TimedOut`, and a server kept the connection until its idle limit. A client that dials a Unix socket now reads by reactor's `net.readUnix`; a server asks its listener once whether it is a Unix one, and `Server.serveConnection` its stream.
- Over DNS over HTTPS an answer whose body stopped coming is `TimedOut`, where it was `ReceiveFailed`, and a cancel while an answer too long for DNS is read to its end is `Canceled`, where it was `BadAnswer`.
- A long table of `server.Routes`, of some fifty routes, compiles: serving it ran into the compiler's limit on evaluated branches, which no program could raise there. `Routes` needs no `@setEvalBranchQuota` around it either.
- `ReverseProxy.forward` returns `error.OutOfMemory` when the rewrite hook runs out of memory, not `error.RewriteFailed`.
- `server.Files` answers a request for a name longer than the file system's names may be with 404, whatever the build mode.
- `Cache.Disk.open` says in its doc that the directory is opened with `.iterate = true`.

## [0.14.0] - 2026-12-26

### Breaking

- Private fields of `Server` have moved, which no program had to read: `Server.acceptor`, `Server.acceptor_taken` and `Server.accepting_ended` (`server.Server.acceptor`, `server.Server.acceptor_taken`, `server.Server.accepting_ended`) are gone, and `Server.accepting` says where the accept loop is in a type of its own.

### Fixed

- `Server.shutdown` may come at any moment of `serve`: before it is called, while it starts, while it accepts and while it serves a connection on its own task. Once both have returned no task of the server's is left, and `serve` called after `shutdown` returns without accepting. A `shutdown` that came before the accept loop had started let `serve` return while the loop's task was still ending, and that task then wrote to a server the program had released.

## [0.13.0] - 2026-12-25

### Breaking

- Every timeout, delay and lifetime an option takes, and every duration an event reports, is a `std.Io.Duration`; `uplink.Duration` does not exist. Write `.fromSeconds(10)` for `.literal("10s")` and `.zero` for `.fromRaw(0)`. The defaults are the same. This is `Client.Options`, `Server.Options`, `Timeouts` on both sides, `Dial`, `Pool.Options`, `Body.Drain`, `policy.Retries`, `Cache.Options.heuristic_cap`, `tls.ClientOptions.Resumption`, `tls.ServerOptions.Rotation`, `net.dial.Options`, `net.dial.Dialed.lookup`, `net.Dns.Stub`, `net.Resolver.Cache.Options`, `ws.Conn.Options`, `wire.dns.Config.timeout` and both `Observer`s' events, and what `Retries.backoff` returns. (`Client.Options.expect_continue_timeout`, `Timeouts.connect`, `Timeouts.handshake`, `Timeouts.activity`, `Timeouts.LowSpeed.window`, `Server.Timeouts.head`, `Server.Timeouts.idle`, `Server.Timeouts.activity`, `Server.Timeouts.handshake`, `Server.Timeouts.shutdown`, `Server.Timeouts.linger`, `server.Server.Timeouts.head`, `server.Server.Timeouts.idle`, `server.Server.Timeouts.activity`, `server.Server.Timeouts.handshake`, `server.Server.Timeouts.shutdown`, `server.Server.Timeouts.linger`, `Dial.attempt_delay`, `Pool.Options.idle_timeout`, `Retries.base`, `Retries.cap`, `Retries.max_wait`, `Observer.Event.connected`, `Observer.Event.tunnel`, `Observer.Event.tls`, `Observer.Event.head`, `Observer.Event.retry`, `Server.Observer.Event.answered`, `server.Server.Observer.Event.answered`, `tls.ClientOptions.Resumption.max_age`, `tls.ServerOptions.Rotation.lifetime`, `tls.ServerOptions.Rotation.rotation`, `net.dial.Options.timeout`, `net.dial.Options.attempt_delay`, `Dns.Stub.timeout`, `Dns.Stub.Options.timeout`, `net.Dns.Stub.timeout`, `net.Dns.Stub.Options.timeout`, `net.Resolver.Cache.Options.ttl`, `ws.Conn.Options.close_timeout`, `ws.Conn.Options.ping_interval`, `dns.Config.timeout`; and where the package itself names them: `Shared.Options.expect_continue_timeout`, `Context.Timeouts.connect`, `Context.Timeouts.handshake`, `Context.Timeouts.activity`, `Context.Timeouts.LowSpeed.window`, `Context.Timeouts.head`, `Context.Timeouts.idle`, `Context.Timeouts.shutdown`, `Context.Timeouts.linger`, `Context.Dial.attempt_delay`, `Context.Observer.Event.answered`, `Options.idle_timeout`, `Drain.time`, `Socket.startDrain`.)
- `tls.ServerOptions.Rotation` with a lifetime and a rotation that together need more than 32 keys (the lifetime over the rotation, rounded up, and one) is refused when the server is made, as a lifetime past seven days is. Give a longer rotation.
- `Server.init` (`server.Server.init`) takes the handler before the options, which come last: `.init(gpa, handler, .{})`.
- `net.Resolver.lookup` takes an `Io.Timeout` as its last argument, in place of `net.Resolver.lookupWithin`: write `.none` for no limit, which runs the lookup on the caller's task. `net.Resolver.LookupError` holds `TimedOut` and `ConcurrencyUnavailable`, in place of `net.Resolver.LookupWithinError`. `net.Resolver.Interface.lookupFn` returns that set too: a function of yours that names it stays as it is.
- `gpa` stands before `io` in `net.Resolver.service`, `net.Resolver.Interface.serviceFn`, `net.Dns.https` (`Dns.https`) and `net.dial.dialHttps`. What `net.Dns.https` fails with is `net.Dns.HttpsError`.
- `server.Routes` takes the type of its handlers' context before the table, and each handler takes a context first: `Routes(*App, table)`, or `Routes(void, table)` for handlers that need none, which keep their parameters. It is a value, made with `init(context)`, whose `handler` the server is given; `server.Routes(Context, table).handler` takes that value and `server.Routes(table).serve` does not exist. What the router calls takes it by pointer (`server.Routes(Context, table).find`, `server.Routes(Context, table).run`, `server.Routes(Context, table).notFound`).
- `Response.fromStored`, `Response.storeInto`, `Response.releaseHead`, `Response.release`, `Response.releaseShared`, `Response.fromStream`, `Response.StoredOptions` and `Response.StreamOptions` are not declared: they were the client's own. `Response.deinit` releases a response. (`Response.StoredOptions.method`, `Response.StoredOptions.limits`, `Response.StoredOptions.decompress`, `Response.StreamOptions.method`, `Response.StreamOptions.deadline`, `Response.StreamOptions.decompress`.)
- `Upgraded.awaitReadable`, `server.Response.Hijacked.awaitReadable`, `ws.Conn.Transport.readableFn` and `net.Timed.awaitReadable` take an `Io.Timeout` in place of an `Io.Duration`: write `.{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } }` for `.fromSeconds(1)`. A deadline is one too, and `.none` waits until something comes. The package's own waits take one likewise (`Connection.awaitReadable`, `Connection.readable`, `Connection.Carrier.VTable.awaitReadable`, `Carrier.VTable.awaitReadable`, `H2.Stream.awaitReadable`, `Stream.awaitReadable`, `Socket.awaitReadable`).
- `ws.Conn.readMessage` takes `gpa` before `io`, and what it returns has a name: `ws.Conn.WholeMessage`, with the fields `kind` and `bytes`. What it fails with is `ws.Conn.ReadMessageError`.
- `tls.ServerOptions.ech_keys` takes cloak's checked keys: make each once with `cloak.tls.ech.Key.init(gpa, config, secret)` in place of `.{ .config = config, .secret = secret }`, and release it with `deinit` once the server is done with it. A config and a secret that are no pair fail there, with `error.InvalidConfig`, and no connection checks them again.
- `wire.h2.Connection.giveBack` (`h2.Connection.giveBack` in the module `uplink.wire`) takes the stream the data was read from, never null: the connection's window is given back by `wire.h2.Connection.receive`, as the data comes.
- `ws.Conn.WriteError` has `TimedOut`: the peer took nothing for twice `ping_interval`. `ws.Conn.send`, `ws.Conn.ping`, `ws.Conn.pong` and `ws.Conn.MessageWriter.end` may fail with it, and `ws.Conn.MessageWriter.failed` may hold it: a `switch` that names each error needs one more case.
- `wire.hpack.Encoder.pending_size` (`hpack.Encoder.pending_size` in the module `uplink.wire`) is `wire.hpack.Encoder.pending`, a `wire.hpack.Encoder.Resized` of the smallest size and the size now.
- Private fields have moved, which no program had to read: `Server.accepting_done` (`server.Server.accepting_done`) is `accepting`, which says where the accept loop is; `server.Response.canceled` is `cut`, the error a write on the HTTP/2 stream failed with; `ws.Conn.writing` is a plain struct, with no lock around it; and `h2.Connection.reset_ids` holds `u32`s.
- In the types the package keeps to itself: `Connection.Patience` is `span.Patience`, the type of `Connection.patience`, with the same two fields (`Connection.Patience.until`, `Connection.Patience.silence`); `Pool.grants` and `H2.changed` are gone, for each task that waits has a wake of its own; `Pool.Acquired` (`Acquired`) has a `dial` case, a connection others wait for, and `Idle` a `turn`; `Revalidating.parsed` (of `Revalidating`) is `stored`. A stream's `H2.Stream.recv` (`Stream.recv`) is a ring that knows its own start and length, in place of a slice with `H2.Stream.recv_start` and `H2.Stream.recv_len` (`Stream.recv_start`, `Stream.recv_len`), and `go_ahead`, whether a 100 came, stands for the count `H2.Stream.interim` (`Stream.interim`).
- These changed in how their types are written alone, and every call compiles as before. `net.dial.DialError`, `net.dial.HttpsError`, `Client.SendError`, `Outgoing.FinishError` and `ws.ConnectError` are made from `net.Resolver.LookupError` as it is now, and hold the errors they held; so do those of `net.dial.dial`, `net.dial.dialUnix`, `net.dial.dialPipe`, `Client.send`, `Client.begin`, `Outgoing.finish` and `ws.connect`. The buffers a zstd or a Brotli body is decoded in are of a type that holds warp's reader (`Windows.zstd`, `Windows.brotli`). The package's own errors are made likewise (`Shared.SendError`, `Connection.OpenError`, `Connection.open`, `Connection.openOver`, `Run.Error`, `Run.H2Error`, `Run.init`, `Run.complete`, `Run.route`, `Run.acquire`, `Run.switchToH2`, `Run.openStream`, `Run.noRefusal`, `Run.h2Failure`, `Run.sendH2`, `Run.endH2`, `Run.awaitContinueH2`, `Run.receiveH2`, `Run.awaitContinue`, `Run.receive`, `Run.prepareAttempt`).

### Added

- `client.Outgoing.answered`: whether the server answered without the rest of a body the caller writes, who may then stop writing and call `finish` for the answer.
- `server.Router.addFor` routes a pattern to a function together with the context it takes first, of any type.
- `ws.Conn.Transport.boundWritesFn` and `timedOutFn`, `client.Upgraded.boundWrites` and `timedOut`, and `server.Response.Hijacked.boundWrites` and `timedOut`: a stream taken over has its writes bounded as its reads are, by a silence and by a moment.

### Changed

- Pins aegis 0.6.0, reactor 0.11.1, cloak 0.26.0, warp 0.6.0, xenoglyph 0.7.0 and airlock 0.9.0.
- reactor, cloak, warp, xenoglyph and airlock are plain dependencies of the package, where they were lazy ones that `build` asked for every time: Zig downloads them with uplink, and a first build configures once. `dependency.module("uplink")` is the client as before, and a program that imports `uplink.wire` alone still compiles `std` and aegis alone, though the five are downloaded with the package either way.
- A frame on a shared HTTP/2 connection wakes the client request it is for, and one more to go on reading where the reader is done, in place of every request waiting on the connection.
- An HTTP/2 stream holds the data it has not handed over in a pooled buffer that grows as it fills, in place of 1 MiB per response at the client and 256 KiB per request body at the server. A small exchange on a warm HTTP/2 connection allocates nothing at either end.
- An HTTP/2 upload takes fewer socket writes. A body given as bytes sends up to 64 KiB of frames in one write, where each frame of 16 KiB was a write of its own, and a body from a reader or written by the caller goes in whole frames, where a frame of a few hundred bytes followed nearly every full one.
- Requests sent at once to an HTTP/2 server the client has no connection to share one: the first opens it and the others wait for it, where each opened its own and all were kept.
- With `Pool.Options.max_per_route` set, a connection that comes free wakes the one request it goes to, not every request waiting on any route.
- An HTTP/2 answer known whole goes to the socket in one write, its body with its head.
- A frame on an HTTP/2 connection the server answers wakes the stream it is for, not every stream that waits.
- An HTTP/2 connection at rest frees the buffers a large answer or upload grew, up to 240 KiB each connection.
- A file, or any response body whose length was declared and is more than 4 KiB, goes in steps of up to 72 KiB: 15 reads and writes for each MiB in place of 256 reads and some 52 writes. A download under way holds the larger buffer.
- `ReverseProxy` writes a body of no declared length on as much at a time as came from the upstream, where it flushed after every 4 KiB. A piece still goes on before the proxy waits for the next.
- `Cache.Disk` writes a 304's new head to a small file beside the variant, where it copied the whole stored body and synced it, and evicts without a directory sync per file. Files stored before are read as they were.
- A body given whole to `Response.send` whose compressed form is longer than 72 KiB goes compressed and chunked, as the same body written through `writer` does. It was compressed up to there, and then sent as it was, with its length. An HTTP/1.0 client is still sent it as it is.
- `server.Request.collect` and `client.Response.collect` take a body whose length was declared, and that no coding covers, into one allocation of that length, where a buffer grew step by step and was copied at each. A length past 1 MiB claims 1 MiB until the bytes come.
- A `CookieJar` keeps its cookies in the order they were made in: `save` writes them so without a sort, a full jar finds its oldest at once, and a cookie set over plain HTTP looks for a `Secure` one it would shadow only where the jar has one.
- `Cache.Memory` gives back the room a body grew by once it is stored, so what it holds is what it counts against its `max_bytes`; it could be half as much again.
- A URL whose host is plain lower-case ASCII, as nearly every one is, is sent to without IDNA's tables read for it.
- An HTTP/2 head is encoded with a few string comparisons for each field, where each was compared with all 61 names of HPACK's static table and then with every entry of the dynamic one. What goes on the wire is the same.
- An HTTP/2 connection counts its open streams as they come and go, and looks for no stream or reset it can have none of: a request opened looked at each of its stream slots two or three times and at 256 remembered resets, under the connection's lock.
- A multipart part read in small pieces is searched for its end once for what is buffered, where every read searched all of it again.
- A server's WebSockets hold no compressor between messages, as was said of them: each kept over 200 KiB from its first compressed message to its close. A message takes one from the few the server keeps (`max_free_buffers` at most). Those are made with the allocator `Server.init` was given; the one given to `ws.accept` makes what is the connection's own: what it unpacks messages with, its buffers, and a compressor that keeps its history between messages. A client told to keep no context holds none either.
- A WebSocket client masks a frame in the stream's buffer, or 64 KiB at a time, where it kept a copy as large as the largest message sent; a message written in pieces is not gathered into a second buffer first, but for a client's of several; and a connection gives back what a large message grew.
- The reverse proxy makes a request's URL and fields in a buffer of its client's pool, where each request allocated and freed an arena.
- A response served from the cache is copied and parsed once, in a pooled buffer, and one from `Cache.Memory` allocates nothing: its head was copied three times and parsed twice, with at least four allocations.
- The server reads the clock for a request's time only where an observer is told it.
- `Pool.Options.max_idle_per_route` is 32 by default, where it was 2: a client that sends up to 32 requests at once to one HTTP/1.1 server opens their connections once, where each burst opened all but two again, with a handshake each. `max_idle` (64) and `idle_timeout` (90 s) bound what is kept as before; write `.max_idle_per_route = 2` for the old number.
- An HTTP/1.1 connection taken for a request of which nothing was sent, a prepare hook's refusal among the reasons, is kept for the next one. It was closed.

### Fixed

- A compressed HTTP/2 request body is decoded whenever it comes. One that had all come before its handler ran was handed over as it was sent, as if it had been decoded.
- Any span or timeout may be given, `std.Io.Duration.max` included, to an option, a request's `timeout`, `Request.gone` or a wait for something to read: one below zero is zero, one past 584 years is that, and no deadline overflows.
- A handler that fails partway through a body of no declared length to an HTTP/1.0 client over TCP ends the connection with a reset, with TLS and without: the client's read fails, and the cut body is not read as a whole one.
- `server.Files` on Windows answers a path that names a device, in any directory and with any extension (`NUL`, `com1.txt`, `a/aux`), with a 404, as it does one with a segment that ends in a dot or a space.
- Over HTTP/2 a body is handed to the caller's writer with the connection's lock let go, on the client and on the server. A handler that writes the request's body into its own response as it reads it finishes, where it waited for ever, and a reader whose writer is slow holds up no other stream of the connection.
- An HTTP/2 connection that no request uses is closed once it is past `Pool.Options.idle_timeout`, also when requests keep going to another connection. It stayed open until the client was freed.
- An HTTP/2 connection that no request uses counts against `Pool.Options.max_idle`, and the connection idle longest is closed for a new one, whichever protocol it speaks. A client of many HTTP/2 servers kept one connection to each until its `idle_timeout`, however many there were, and with `.max_idle = 0` too.
- An HTTP/1.1 answer of 300 or above that comes before the request's body has gone is the response however many pieces it
  comes in, through a proxy's HTTP/2 tunnel, and to a body past its first 4 KiB over a Unix socket or a named pipe, where
  0.12.4 looked for one past 64 KiB. Once a write of the body has failed any final answer is the response, a success too,
  whether it was there by then or comes within 100 ms or the request's deadline, the sooner of the two.
- An idempotent HTTP/1.1 request with a body, on a kept connection that broke when part of an answer had come, fails with
  `error.ConnectionFailed`. It was sent again, though the server had begun to answer it.
- An HTTP/2 answer that came before a write on its connection failed is its request's response, and one whose head alone
  came fails as its body is read. Every request on the connection failed with `error.ConnectionFailed`, whatever the
  server had said before. What it said is read for at most 100 ms once the write has failed.
- A body of no bytes labelled with a coding, as an answer an intermediary emptied or a server's empty file comes, reads as an empty body on the client and on the server. It failed with `error.BadContentEncoding`.
- `net.Dns.System` keeps a name server written with its interface, `nameserver fe80::1%eth0`, as a router's link-local address is. It was passed over without a word, and every lookup failed where it was the only one.
- `net.Dns.System` asks the local host where `/etc/resolv.conf` has no `nameserver` line, as the C library does and as it already did where the file is missing. Every lookup failed.
- `net.Dns.Stub` asks the next name server where one answers SERVFAIL, NOTIMP or REFUSED, as the C library does; the answer stands where no server gives a better one. The first server's failure was the lookup's.
- A DNS answer's CNAMEs are followed 16 deep and no further. A long answer whose aliases go in a circle was read once for each of its records, seconds of work that no timeout ended.
- `Server.serve` returns without an error when the server is shut down while it has `max_connections` open. It returned `error.Canceled`.
- `Server.shutdown` gives a connection the accept loop serves itself, where the `Io` had no other task for it, the time to finish that every other has. It was cut at once.
- A write on a client's WebSocket over HTTP/2 that is canceled fails with `error.Canceled`, as over HTTP/1.1. It failed with `error.ConnectionFailed`, and the cancel was lost.
- `Upgraded.awaitReadable` and `server.Response.Hijacked.awaitReadable` say at once that there is something to read where the reader has it in its buffer already, over HTTP/2 as over HTTP/1.1. They waited for the next frame, for ever with `.none`.
- A `GET` with an `Upgrade` field goes to the server whatever the client's cache holds, so a WebSocket opens at a URL whose page is stored, also through a `ReverseProxy`. It was answered with the page.
- The client's cache keeps one entry for a resource, whatever fragment its URL is asked with and however its host is spelt. A `POST` to a URL left what was stored for the same URL with a `#fragment`, or without its closing `/`, to be served on.
- A redirect the client follows is stored with its body, where its fields allow it and the body ends within the pool's `drain`. Only one without a body was, and any other was asked for again each time.
- The 504 a client's cache makes for `only-if-cached`, as any response from the cache, is given at once where `Retries.statuses` covers it. It came after every backoff.
- `Client.begin` refuses a request with a `protocol` as `Client.send` does, with `error.ExtendedConnectUnsupported` and nothing sent, on an HTTP/1.1 connection and to an HTTP/2 server whose settings take none. It sent the `CONNECT`.
- A request that waits for `100 Continue` sends its body once `expect_continue_timeout` is over, whatever other interim answer came, a `103 Early Hints` or a `102`. Over HTTP/1.1 it waited for the 100 without end; over HTTP/2 it sent the body at the 103.
- `CookieJar.load` reads a cookie whose value has a tab as `save` wrote it; it was passed over. `save` leaves out a cookie with a tab in its name or path, which the file's format cannot hold.
- `wire.sse.Parser.lastId` is the id of the last event that came whole. It was that of one cut off by the stream's end, which no caller was given and a server asked to go on after it never sent again.
- A body under both a transfer coding and another content coding (`Transfer-Encoding: gzip, chunked` with `Content-Encoding: br`) is decoded, the transfer coding undone first. It failed with `error.BadContentEncoding`.
- A request body in a coding the server does not know reaches the handler: `server.Request.rawReader` gives it as it came, so a `ReverseProxy` sends it on. `server.Request.reader` and `server.Request.collect` fail with `error.BadContentEncoding` on it, and a handler that ends with that has its client told 415. With `Server.Options.decompress`, which is on by default, every such request was answered 415 before the handler saw it.
- A `ReverseProxy` answers 501 to a request whose body came under a transfer coding besides `chunked`, which it does not undo. It sent the coded bytes on without a word of their coding.
- Bodies that wait to be read over HTTP/2 hold up no other stream of their connection, on the client and on the server. Once more than 8 MiB waited on one connection, nine responses not read yet or thirty-three uploads, the others came to a stop, for ever where no timeout was set. What may wait on a connection is a stream's window for each open stream: 256 KiB at the server, 1 MiB at the client.
- Both routers redirect a path that names a subtree without its `/` where a wider pattern matches the path too, as Go does: with `/` and `/files/` routed, `/files` goes to `/files/`. The wider one answered it. A pattern for the path itself, `/files`, answers it as before.
- A redirect of `server.Files` or of a router keeps the whole query, however long the head may be. Where the path and the query passed 8 KiB together the request was answered 500.
- A byte or a short piece written many times over (`splatByteAll`, padding) to an HTTP/2 body or to a stream taken over goes many to a frame, a kilobyte or more of them. Each time went as a frame of its own, ten bytes for each byte of padding.
- A WebSocket on which a write failed partway sends nothing more: a ping, a message or a close after it is refused with `ConnectionFailed`. Over HTTP/2, where the stream outlives a canceled write, they went, and the peer read them as the rest of the frame that was cut. A stream taken over (`client.Upgraded`, `server.Response.hijack`) and a body written over HTTP/2 fail for good after a failed write likewise, and such a stream is reset, not ended.
- `ws.Conn` keeps `ping_interval` and `close_timeout` against a peer that stops reading. A write it takes nothing of for twice the interval ends the connection, the reading task with it, and `close` gives up in its time though its own frame cannot go or another task is writing one. Both waited for the write, for as long as the peer kept the connection open.
- A server answers an HTTP/1.0 client that asked for its connection to be kept with `Connection: keep-alive`. It kept the connection and did not say so, and a client that takes silence for a close, as `ab -k` does, waited out the idle timeout.
- A handler that returns with a response the server cannot end, a body written under a 204 or a 304 among them, has its request answered 500, and the observer hears `failed`. The connection closed, or the stream was reset, with no response and no event.
- The head of a `HEAD` or of a 304 that says a length may be pushed out (`Response.flush`) before `end`, which failed with `BodyIncomplete` and closed the connection.
- An HTTP/1.1 request whose absolute target names no valid host (`http://user@a/`, `http://a,b/`) is a 400, as one whose `Host` does is. `server.Request.host` was what stood there.
- A challenge whose first parameter has whitespace around its `=` (`Digest realm = "files"`) is read whole. The parameter was lost, and a right answer made without its realm refused.
- A request whose `Transfer-Encoding` gives `chunked` parameters (`chunked;x=y`) is a 400. It was read as `chunked`, which something in front of the server may not do.
- A client whose proxy refuses its Digest answer without saying the nonce is stale, as one that restarted may, is asked again at its next request. Every later request gave the refused answer again and failed, until a new `Client`.
- `Diagnostics.timeout` names the limit that ran out of a `CONNECT` over an HTTP/2 proxy, and of a SOCKS proxy's target being looked up here. The first left it null and the second said `connect` whatever the limit was.
- `Timeouts.activity` bounds the wait for an HTTP/2 server's window from the last byte written. It was counted from before the write, so an upload on a slow link ended `TimedOut` as its bytes were moving.
- An HTTP/2 peer that makes its header table smaller and larger again before the next header block is told both sizes (RFC 7541 §4.2), and the table size in an `h2c` upgrade's `HTTP2-Settings` holds from the first response. A peer that checks ended the connection.
- `wire.multipart.boundaryFrom` returns null for a `Content-Type` that is not `multipart/`, whatever parameters it has.
- `wire.multipart.Reader` reads a part's head line longer than the buffer of the reader it is given; the head buffer alone bounds a head, as `HeadTooLarge` says.
- An `https` origin whose first HTTPS record names an endpoint the system gives up connecting to is tried at the next record, and then as it is. With no connect timeout set, or one still to come, the request failed `TimedOut` there.
- `wire.sigv4` signs a field given more than once as one, its values joined by commas, as SigV4 has it; the storage refused the signature. A `Host` among `Request.headers`, which the URL already says, is `InvalidRequest`.
- A WebSocket message whose destination fails, a file that is full or a list with no memory, is read on or skipped as it was. Its bytes were counted and checked as UTF-8 a second time, which could fail the connection of a peer that sent valid text.
- `ws.Conn.close` cuts a reason past 123 bytes at a whole character, and sends a code no close may carry, 1005 as a peer without one is reported with, as a close with none. A peer answered either by failing the connection.
- `Dial.unix_socket` and `net.dialUnix` connect through reactor: a path past the room the system's address has for one is `InvalidHostName` before a socket is made, and on Windows an `Io` that is no reactor runtime connects through Winsock, where the system refused the connect.

## [0.12.4] - 2026-12-24

### Changed

- Pins warp 0.5.4.

### Fixed

- A shared `Cache` stores no response whose `Cache-Control` says `private`, whether it names fields (`private="Set-Cookie"`)
  or not, and takes nothing of such a 304 into a stored one. One that named fields was stored whole and served to others,
  those fields with it.
- A WebSocket message whose decompression found no memory fails its read with `error.OutOfMemory` and leaves the
  connection usable: `close` closes it, and a later read skips that message and reads the next. Both read memory nothing
  had been written to.
- A request in progress when an HTTP/2 server fails with a GOAWAY that counts it among those the server may have
  processed ends as `error.ConnectionFailed`. It was sent again, up to three times, a `POST` too.
- A request whose HTTP/2 response has more fields, or longer ones, than the client takes ends as
  `error.ConnectionFailed`. It was sent again, up to three times, a `POST` too. The server resets a stream whose
  trailer section is too large with `ENHANCE_YOUR_CALM`, no longer with `REFUSED_STREAM`, which says it did nothing.
- A handler that returns `error.Canceled` over HTTP/2 for a cancel its own task never had, such as that of a task it
  ended when its client left, ends its stream alone. The server panicked.
- A `serve` canceled while `shutdown` runs returns once its accept loop has stopped. It could return before, and the
  loop then wrote to memory that was no longer its own.
- A request's body reader has a buffer over HTTP/2 as over HTTP/1.1, a kilobyte or more, so `takeByte`, `peek`, a line
  at a time and `wire.multipart.Reader` work on it. It had none, and each of them panicked.
- A write that fails on an HTTP/2 connection leaves reading the connection to the task that reads it. Where the server
  asks for a client certificate, the task whose write failed read the connection's TLS too, at the same time as the other.
- A request canceled while its bytes are written to an HTTP/2 connection is the only one that ends as `error.Canceled`.
  The other requests on the connection ended so too, though no one had canceled them; they end as
  `error.ConnectionFailed`, or with their answer when that still comes. A cancel in a look at a connection that goes
  through an HTTP/2 proxy ends no other request.
- An HTTP/1.1 answer of 300 or above that comes before the request's body has gone is the response, as over HTTP/2: a
  413 to a large upload, whether the server then closes the connection or only stops reading. The request failed with
  `error.ConnectionFailed` and could be sent again, or waited for as long as the server did. The rest of the body is not
  sent, and the connection is not kept. A write past a body's first 64 KiB runs in a task of its own where one can be
  had; with none, a server that stops reading and closes nothing is waited for as before.

## [0.12.3] - 2026-12-22

### Changed

- Pins airlock 0.8.3 and reactor 0.10.4.

## [0.12.2] - 2026-12-22

### Fixed

- A kept TLS connection the server closed while it was idle is seen as closed before a request goes on it, over HTTP/1.1
  and HTTP/2 and through proxies. A `POST` sent on one failed. On cloak 0.25.3.
- On Windows under `Io.Threaded` a kept connection's close is seen before a request goes on it, plain or TLS: the look at
  its socket found nothing there, ever.

## [0.12.1] - 2026-12-22

### Fixed

- On cloak 0.25.2, for the client and the server alike. A TLS write that fails or is canceled ends the connection's writing, and no byte is sealed or sent twice. A TLS session is resumed only under the signature schemes and the authentication it was made with. Host names with `--` in a label's third and fourth places, wildcard certificates over internationalised subdomains and certificates with an empty subject verify as they should.

## [0.12.0] - 2026-12-22

### Breaking

- A chunked request's trailer section is read as strictly as its head: each line a field ended by CRLF, with no fold, bare LF or control character, or the body is malformed (a 400). `uplink.wire.h1.ChunkedDecoder.State` gains `trailer_name` and `trailer_lf`.
- A chunk's size line is bounded: at most sixteen hex digits, leading zeros included, and 4 KiB of whitespace after them, on a client's responses and a server's requests alike (`wire.h1.ChunkedDecoder.max_size_digits`).
- `Response.trailer` is sent after a body of any length, over HTTP/1.1 (chunked) and HTTP/2. Where the head has already gone out in a form with no place for a trailer it is `error.HeadSent`.
- A request whose method is not idempotent is sent once on a kept connection that fails without an answer, with a body or without one.
- `ws.Conn.readMessage` and `next` name why a message's read failed: `TimedOut` where the peer fell silent between its frames for twice `ping_interval`, no longer `ProtocolError`.
- `Dns` answers with the addresses of the family that has some when the other's question fails, A's as AAAA's; when neither has one, a question that failed is `NameServerFailure`, no longer `NoAddressReturned`.
- `Options.max_body` holds over HTTP/2 as over HTTP/1.1: a body declared longer is a 413 before any handler sees it, and one that turns out longer fails its read with `error.BodyTooLarge`, a 413 when the handler fails on it.
- An HTTP/2 connection keeps the server's timeouts from its first byte: its preface, and every header block, whatever frames it is in, comes within `Timeouts.head`, and `Timeouts.idle` runs from the end of its last stream, or from the last whole frame since, a frame begun or not. The observer hears of both.
- `Timeouts.activity` bounds an HTTP/2 stream's waits too: one whose client sends no data the handler waits for, or opens no window for its answer, is reset. A stream a handler took over keeps its own time, as a connection does.
- An HTTP/2 request that names its host in a `host` field alone has it as `request.host`, and is routed by it. One whose `:authority` or `host` is no valid host, or whose two differ, is a 400, as over HTTP/1.1.
- A body the server compresses goes out with its `ETag` made weak (`W/"..."`): a range asked for with `If-Range` and that tag gets the whole file, never bytes of the uncompressed one.
- A secret from `Credentials` goes into a field only where the field can carry it: an empty token, a token with a control character, or such a user name in a Digest answer that does not hash it, is refused to the store and the request fails with `CredentialsUnavailable`. An HTTP proxy whose user has a control character is `InvalidProxy`. `wire.auth.isBearer` and `wire.auth.Digest.names` say what may go, and `wire.auth.writeBearer` and `wire.auth.Digest.writeAnswer` assert it of a direct caller.
- The private field `server.Request.scratch` holds every buffer `scratchBuffer` handed out, and `server.Request.retired`, which held the one before the last, is gone.

### Fixed

- `Files` on Windows answers a path with a colon in it with a 404: no file under the root has such a name.
- With `max_per_route`, requests waiting for a route go on its connection when it turns out to speak HTTP/2, as many as it has room for, and the next each time a stream on it ends. The room on a shared connection counts the requests about to open their stream too.
- A handler may answer on an `Io` of its own (a layer over the one it was given): the connection goes back to the server's as soon as the handler returns.
- A body sent to an HTTP/1.0 client without its length, and cut short, ends its TLS connection without a close_notify, and is reset on Windows, so the client can tell it from a whole one.
- `Files` answers a `HEAD` from the file's size, without reading the file.
- `100 Continue` goes out before a response's head or not at all: a handler that starts its answer before it reads the body sends none.
- A `HEAD` whose handler streams its body is answered with the head alone: no last chunk follows it on a kept connection.
- An answer sent in place of one part set (`Response.reset`, as the reverse proxy's 502 after it had begun the upstream's answer) goes out on its request's HTTP/2 stream.
- `Request.scratchBuffer` gives back every buffer it handed out, however often one request asks for a larger one.
- A route's captures have a buffer of their own: `Request.param` reads the same after the handler has written to `Request.scratchBuffer`, or handed the request to a router within it.
- A server the system has no descriptor or memory to accept with waits before it asks again, 5 ms doubled up to a second, or until a connection ends.
- A request canceled just as a full route gives it a connection is canceled at its next wait.
- Over a named pipe, an HTTP/2 connection waits for its streams' answers however long they take, as over a socket, and a client's low-speed limit counts its reads.
- An HTTP/2 header block past the field or size limit is read to its end before its stream is refused, so the connection's HPACK table stays the peer's and the blocks after it decode as they were written. `wire.hpack.Decoder.decode` does so for any caller.
- Data no HTTP/2 stream takes, and what a handler or a response's reader left unread, goes back to the connection's window once, its padding with it: a connection's uploads and downloads go on however many were left before their end.
- HTTP/2 streams an end resets for its peer's errors count against `wire.h2.Connection.Limits.max_resets` with the open ones the peer resets itself, each stream once, and a peer that leaves more than 1 MiB of answers unread has its connection ended.
- Frames under way to an HTTP/2 stream this end reset or refused, or past the last its GOAWAY takes, trailers among them, are dropped and their data given back; the stream is not reset again, and the connection goes on. A second GOAWAY names the same last stream as the first.
- A client's HTTP/2 connection that has used its last stream identifier is retired as one its server is leaving, and the next request opens another. `wire.h2.Connection.opens` says whether a connection may still open streams.
- `shutdown` ends an HTTP/2 connection with no stream open at once, as it does an idle HTTP/1.1 one, and one whose last stream ends meanwhile after its GOAWAY and `Timeouts.linger`.
- On an `Io` with no task to spare, an HTTP/2 handler reads a body that comes after its head, and writes past its client's window: the one task reads the connection while it waits. On any other, a stream no task is left for is refused with REFUSED_STREAM, which its client may send again, and the rest of its connection goes on.
- A request whose head is too large for an HTTP/2 header block (64 KiB encoded) is `error.InvalidHeader`, and the others on its connection go on; a response's fails its stream alone. `wire.h2.Connection.writeHeaders` refuses one before it touches the HPACK table, and `wire.hpack.Encoder.fitsIn` says so beforehand.
- A request's timeout, and its cancelation, end its wait over HTTP/2 within a frame or a TLS record that has begun to arrive as they do between two: what came is kept for the connection's next reader, and its other requests go on.
- Requests made at once through a proxy that asks for credentials are each answered for: one refused before it carried the answer, or with a nonce replaced since, goes again with the one there is.
- An HTTP/2 connection has at most as many handlers under way as the streams it may have open (100), counting those whose stream the client has left: a request past them is refused with REFUSED_STREAM, which a client may send again.
- An HTTP/2 message is as long as its `content-length` however it ends, with a trailer section or with its head alone, or its stream is reset.
- A cached variant answers only a request whose values of the fields its `Vary` names are the ones it was stored for. A response whose `Vary` has a member that is no field's name is not stored.
- A 304, 412 or 416 is not stored: it answers the condition or the range of the request that made it, and goes to that caller alone.
- The cookies an HTTP/2 client splits over several fields reach a handler, and the upstream of a `ReverseProxy`, as one `Cookie`. `wire.h2.message.copyRequest`, new, joins them.
- `ReverseProxy` answers a `HEAD` whose upstream declares no length without one.
- `ws.connect` sends every field of `ConnectOptions.headers`, however many.
- `ws.connect` refuses, with `InvalidHandshake`, an answer that asks for a compression window below 2^9, which its encoder cannot keep to.
- The success of an unsafe method whose body went through `Client.begin` removes what the cache stores for its URL, as one from `Client.send` does.
- The cookies of a response the cache gives are not stored in the jar again: the jar has had them since it came from the server, and a later one stands.
- A `CookieJar` forgets a domain with its last cookie, however the cookie went: past a cap, expired or with the session.
- The cache judges a request by all it sends: `Vary` and a shared cache's rule for `Authorization` count every field, the credentials, cookies and `Prepare` fields the client adds among them, and a field's repeated lines count together. A store is given a digest of an `Authorization` or `Cookie` value, never the value.
- A caller's `If-None-Match` or `If-Modified-Since` goes alone, without the stored variant's beside it, and its 304 is returned as it came; it brings the stored variant up to date only when it names that variant's `ETag`.
- A body on its way into the cache is read as it arrives, each read returning what has come: an event stream's events are not held until its buffer fills.
- A response whose body is larger than `Cache.Options.max_entry` is not stored.
- `Cache.Memory` frees the heads a revalidation replaced once nobody reads the variant, and counts them against its bound until then.
- A `Prepare` hook is shown the fields its attempt sends: after a redirect, not the ones the redirect dropped (the caller's credentials off the origin, the fields of a body turned into a GET).
- A request whose HTTP/2 response came malformed is not sent again: a response that has begun ends the retries, whether or not it can be taken, as over HTTP/1.1.
- A request an HTTP/2 server refuses goes again only while its body is whole: one whose reader already gave some of it fails with `ConnectionFailed`.
- An HTTP/2 server's answer that comes before the request's body went is the response, whether or not a reset follows it: the rest of the body is not sent once the whole answer came, or the head of one that is no success.
- `Response.deinit` reads the rest of a body through the response's own buffer: one given to `Response.readerBuffered` is the caller's again after its last read.
- An HTTP/2 connection over plain TCP that the server closed or sent a GOAWAY on between requests is not used again: the next request goes on a new connection, one whose body is streamed among them. Over TLS that holds only where the connection ended with nothing sent before its end.
- `Resolver.Cache` keeps an answer for its port alone where the resolver under it answers by port, as `Resolver.Static` does for an entry with one; a resolver of one's own says so with `Resolver.Interface.byPortFn`. A `Static` entry for one port leaves the HTTPS records of the name's other ports to the fallback.
- `Dns` goes on to the next search domain where the name has no address in one, or its server fails, as the C library does, and says so only when none has an address.
- A request sent with `Upgrade: h2c` whose response fails after the 101 leaves no stream behind on the HTTP/2 connection.
- A response's folded field is unfolded in time proportional to its bytes, however many continuation lines it has.
- `wire.multipart.Reader`: a part's data starts at its own first byte. `next` drops what the last part's reader still held, also when a `peek` or `take` had met that part's end.
- `wire.multipart.contentType` quotes a boundary that is not a token, as RFC 2046 asks.
- `Dns` under `search .` in `resolv.conf`, as systemd-resolved writes it, asks a name as it is and names an unknown one `UnknownHostName`. A search domain that is no name is passed over, as `wire.dns.Config.candidates` says.
- `ws.accept` takes a `Sec-WebSocket-Key` only when it is sixteen bytes in base64 with its padding, and answers any other with a 400 (`wire.ws.validKey`).
- A compressed WebSocket message may hold final DEFLATE blocks, at its end or before it, as RFC 7692 §7.2.1 allows. The blocks after one, and the next message, keep its history.
- `Credentials.Netrc` answers with a quoted login or password as the file has it. A store that makes its answer as it is asked makes it in `Credentials.Query.buffer`, new, which lasts until the client has copied the secret and is wiped then.
- A `.netrc` line or line end commented out with `#` is passed over, as curl passes it; a value keeps its `#` (`wire.netrc.find`, `Credentials.Netrc`).
- A `.netrc` entry is found however many quoted values come before it, the buffer holding its own alone, and a macro in a file with CRLF line ends stops at its blank line (`wire.netrc.find`, `Credentials.Netrc`).
- `ws.Conn`: `ping_interval` and `close_timeout` bound every wait for the peer, one within a frame too, over HTTP/1.1, TLS and HTTP/2, on a socket or a named pipe. `ws.Conn.Transport.readByFn`, `client.Upgraded.readBy` and `server.Response.Hijacked.readBy`, new, set when a stream's reads end.
- A WebSocket message that runs out of memory sends none of itself, and the next is whole; a control frame takes no memory. One written in pieces that fails after its first frame went ends the sending (`ConnectionFailed`), control frames and the close aside.
- An HTTP/2 request whose `:authority`, `:scheme` or `:protocol` holds a control character, or a space at either end, is malformed, as its path and fields are. So is one whose `:scheme` or `:protocol` is not a token.

## [0.11.3] - 2026-12-20

### Changed

- Pins reactor 0.10.3 and cloak 0.25.1 and warp 0.5.2 and xenoglyph 0.6.3 and airlock 0.8.2 and aegis 0.5.1.
- Development on preflight 0.23.1, the workflow generated for it; `site` in ci/preflight.json says what the package
  is in a release's `site.json`.

## [0.11.2] - 2026-12-20

### Changed

- Pins reactor 0.10.2: under a runtime, a cancel that reaches a task as it starts a futex wait (a mutex, condition or event wait on the runtime's `Io`), or as it hands a call to a lane, ends the wait canceled, where it was lost and the wait went on: for good, until its timeout, or for the call's whole run.

## [0.11.1] - 2026-12-20

### Changed

- Pins reactor 0.10.1: on a libc target, a lookup of an absolute name such as `localhost.` finds the hosts file's entry for its relative name, where FreeBSD's libc matched only the name as written. Development on preflight 0.21.1, with the release tier's Linux legs laid out by their measured seconds (`legs_seconds` in ci/workflow.json).

## [0.11.0] - 2026-12-20

### Added

- `wire.uri.split`: a reference's scheme, authority, path, query and fragment by RFC 3986 Appendix B's expression, none of them checked, each a slice of the text. `wire.url.parts`: a URL's scheme, userinfo, host and port, read leniently, as written.
- `wire.uri`: URIs and IRIs read strictly, by RFC 3986's generic syntax with every component's grammar (IPv6 in all nine forms, IPv4 dec-octets, IPvFuture) and RFC 3987's `ucschar` and `iprivate`, sans I/O and allocation-free. `parse` gives a `Reference` whose every slice points into the text, with a `Diagnostic` where it refuses; `check` answers whether a text is exactly `URI`, `URI-reference`, `absolute-URI` or `relative-ref` in either charset (JSON Schema's `uri`, `uri-reference`, `iri`, `iri-reference`); `Reference.format` recomposes it. `resolve` makes RFC 3986 §5.2's target of a reference against a base into the caller's buffer, dot segments removed in place, with no normalization beyond §5.2's: all 42 of §5.4's examples. Checked against JSON-Schema-Test-Suite's format cases (vendored, MIT).
- `CONNECT` over HTTP/2 to a proxy (RFC 9113 §8.5): `Proxy.http2` asks for a tunnel as a stream, on a proxy connection of its own. An `https` proxy must agree `h2` by ALPN or the connection fails with `ProxyProtocolError`; an `http` one is spoken to by prior knowledge. Off by default.
- A server writes Brotli: `Encoder.Coding.br`, offered when `Server.offer` names it, at `Encoder.Settings.brotli_quality` 5 and `brotli_window_bits` 20. Its encoder's buffers stay with its pooled block for the next body.
- Brotli bodies decoded: a client offers `br` (`Accept-Encoding: gzip, deflate, zstd, br`) and decodes what comes back, and a server decodes a request body under it, through warp's streaming decoder. `max_brotli_window`, on the client's and the server's options, caps the window a body may ask for; its default, 16 MiB, is RFC 7932's largest, so it refuses no stream a server may send, and a client keeps one window of it once it has decoded Brotli.
- `ReverseProxy`: a server handler that sends each request on to an upstream through a `Client` and answers with what came back, as Go's `httputil.ReverseProxy` does. The fields of a connection (`Connection` and those it names, `Keep-Alive`, `Proxy-Connection`, `TE` but `trailers`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-Authenticate`, `Proxy-Authorization`) stay behind both ways; `Forwarded` (RFC 7239) gains the proxy's element; bodies stream through as they came, coded or not, with their length when declared and their trailer; a body of no declared length is flushed as it comes. No redirect is followed and no status tried again. An upgrade passes through: the upstream's 101 to the protocol asked for is the client's, and each connection's bytes go to the other on a task each way, until either end ends. An upstream that cannot be reached is a 502, one out of time a 504, a request whose own body was at fault its 400 or 413, a cancel the handler's `Canceled`. One upstream URL is the common case; a `Rewrite` embedded in the caller's type changes the outbound URL and fields. `init` refuses a client with a cookie jar, credentials or a `User-Agent` of its own, which would add to what is forwarded. Design: docs/design.md, "Reverse proxy".
- WebSocket over HTTP/2 from the client (RFC 8441): `ws.connect` sends an extended `CONNECT` when the client speaks HTTP/2 and the server's settings allow it, a stream of the shared connection carrying the frames, and asks by `Upgrade` otherwise. Under it, `Request.protocol` makes any request an extended `CONNECT`: the client waits for the server's first SETTINGS, and `Response.upgrade` after the 2xx hands over the stream, read and written as a connection is, with `awaitReadable` and `unbind`.
- Windows named pipes, both ends (reactor's `connectPipe` and `listenPipe`): `Dial.named_pipe` sends a client's requests over the pipe at that path whatever the URL's host, as `unix_socket` does a Unix socket's, the connection kept and reused as a socket's; `Server.servePipe` serves on a pipe listener, as Docker's daemon serves its API on `\\.\pipe\docker_engine`, a request's `remote` null. A connection's stream is a socket or a pipe (`net/stream.zig`'s `Endpoint`), each read, write, deadline and wait made for its kind; a pipe's deadlines are kept on reactor's runtime and elsewhere by a task each operation runs in, refused with `ConcurrencyUnavailable` with none to spare, it has no half close to linger in, and the server's shutdown ends its client by the pipe's disconnect. Off Windows a named pipe is `NamedPipeUnsupported`.
- `server.Request.rawReader`: the body as it came, its codings left on whatever the server's `decompress`, for a handler that forwards it.
- `server.Request.length`: the body's declared length, which the server holds the body to: `Content-Length` over HTTP/1.1, `content-length` over HTTP/2, 0 for none, null for a chunked body.
- `Cache.Disk`: a cache's store in a directory, bounded by bytes and evicting the least recently used variant, each variant one file written through airlock (temp, sync, rename, directory sync; `Options.level` says how durable), its index rebuilt from the directory at `open`, a crash's temps removed. A file that is not a variant of the key asked for is never served: the lookup fails by name (`cache_failed`) and the file goes. uplink depends on airlock (lazy, with the client). Every exchange of the cache's tests runs over both stores.
- `server.Request.peer_certificate`: the client's leaf certificate (DER) when `tls.ServerOptions.client_certificate` asked for one and the client proved it, in the handshake or answering a post-handshake request; null otherwise and on a resumed session. What a resource server checks an RFC 8705 certificate-bound token against (clearance's `bearer.Verifier`). The certificate is kept only on connections that ask for one.
- `Server.Stats.dropped`: the connections closed unserved for want of memory (a buffer to read their requests into, a TLS handshake's buffers, an HTTP/2 session), which closed uncounted.

### Breaking

- A DNS query that got no answer says why: `net.Dns.ExchangeError` (`Dns.ExchangeError`, what a `Dns.Transport` returns) is `Dns.ExchangeFailure` with `ConcurrencyUnavailable` and `Canceled`, where every failure was `NoAnswer`, which is gone from it: `NoServers`, `InvalidQuery`, `SendFailed`, `ReceiveFailed`, `TimedOut`, `StrayReplies` (datagrams from another address, or answering another question, and no answer by the timeout), `BadAnswer` and `Refused` (DoH: a status other than 200, or a body that is no DNS message). The stub returns the last server's. `Dns.https` (`net.Dns.https`) passes them on; `net.Resolver.lookup` still names them all `NameServerFailure`, as reactor's `net.resolve` does, and `net.Resolver.service` reads them all as no records.
- A server's compression names its codings at compile time: `Server.Compression.codecs`, made by `Server.offer(&.{ .zstd, .gzip })`, takes the place of `Server.Compression.codings` (also `server.Server.Compression.codings`), and has no default, so `Server.Compression` (also `server.Server.Compression`) requires it; `Encoder.Pool.init` takes the codecs (`Encoder.offer`). A program compiles the codecs it offers and no others. With the codings a run-time list, every program that linked the server compiled all four encoders, compressing or not: warp's zstd matchers alone are 39 specializations, and relic's test binary, which compresses nothing, handed LLVM 9% of its code for them (consolidate-4, 2026-12-15; relic's ReleaseSafe compile ran past its hosted job's 15 minutes). `.compression = .{}` becomes `.compression = .{ .codecs = Server.offer(&.{ .zstd, .gzip }) }`.
- With no task to spare nothing of a lookup or a Unix socket's connect runs unbounded: `net.Resolver.lookupWithin` (which takes no `bounded` any more), `net.dialHttps`'s service-binding lookup and `net.dialUnix` race their work against a timer started first, and with no task for either refuse with `ConcurrencyUnavailable` before the work starts, where they ran it unbounded and said so. `Server.Stats.timeouts_unenforced` (`server.Server.Stats.timeouts_unenforced`) is gone: nothing a server does runs unbounded.
- On reactor main 3cd0a09, a dial with a timeout no task can keep is refused with `ConcurrencyUnavailable` before it connects, where reactor connected unbounded and said so: `net.DialError` (`net.dial`, `net.dialHttps`) has it, and `transport.Connection.OpenError` passes it on. `net.dial.Dialed.timeout_enforced` (`Dialed.timeout_enforced`) and `Client.Stats.timeouts_unenforced` (`client.Client.Stats.timeouts_unenforced`, what `Client.stats` returns) are gone: nothing a client does runs unbounded.
- A WebSocket ping interval the `Io` cannot keep refuses the connection at setup, where the connection only read and never pinged: `ws.accept` and `ws.connect` fail with `ConcurrencyUnavailable` (`ws.AcceptError`), and `ws.Conn.ReadError` (`Conn.ReadError`) has it for a wait for a frame that cannot be bounded, which `Conn.next` and `Conn.readMessage` (`ws.Conn.next`, `ws.Conn.readMessage`) return. A close no longer reads unbounded for the peer's close when its wait cannot be bounded: it ends there. `ws.Conn.keepsPingInterval` (`Conn.keepsPingInterval`) says up front whether the interval can be kept.
- `net.Resolver.ServiceError` (`net.Resolver.service`, and a resolver's `serviceFn`) has `ConcurrencyUnavailable`: a service-binding lookup no wait of which the `Io` can bound is refused by name, where the DNS stub read it as a name with no records. RFC 9460's proceed-without applies to what DNS answers, an answer or a failure, never to a query this side could not make; `net.dialHttps` returns the refusal.
- A lookup's or a dial's failure is named as reactor's `net.resolve` names it, where every one but a cancel was `NameNotResolved`, which is gone: `UnknownHostName` (NXDOMAIN, or no such name), `NoAddressReturned` (NOERROR with no record of the family asked, an address of the other family written as the name, or a static or cached answer with none of it), `NameServerFailure` (SERVFAIL, REFUSED, an unreadable answer, or no reply in time), `DetectingNetworkConfigurationFailed`, `ResolvConfParseFailed` and `SystemResources`. `net.Resolver.LookupWithinError` is `LookupError` and `TimedOut`, and `net.Resolver.lookupWithin` returns it; `net.DialError` (`net.dial`, `net.dialHttps`, `net.dialUnix`, `net.dialPipe`), `transport.Connection.OpenError`, `client.Shared.SendError` and `client.Outgoing.FinishError` carry the lookup's names. A Unix socket's or a named pipe's path that names no file is `FileNotFound`, where it was `NameNotResolved`: a path, not a host name. A SOCKS proxy's target with no address is `ProxyHostUnreachable` as before; a server's failure there passes through by its name. An endpoint's service hints stand in only for `UnknownHostName` and `NoAddressReturned`; a cancel is the dial's.
- On reactor main 49e3753's one-call `net.Deadlines.operate`: an operation whose deadline neither a task nor a bound of the `Io`'s own can keep is refused with `ConcurrencyUnavailable` and never runs, where it ran unbounded and was counted. `net.Timed.perform` takes no `Keeper` and fails with `ConcurrencyUnavailable` then; `net.Timed.Keeper`, `net.Timed.Keeper.deadlines` and `net.Timed.deinit` are gone (a `net.Timed` holds nothing to release). The refusal is named where a connection's operations fail: `transport.Connection.IoError`, `transport.Connection.Failure.unbounded`, `client.Response.ReadError`, `client.Response.ReceiveError`, `client.Response.CollectError`, `transport.H2.Error`, `server.Request.ReadError` and `server.Socket.ReadError`, `server.Socket.Failure.unbounded`; `net.Dns.ExchangeError` carries it from a transport. In the code form the declarations take: `net.Timed.Error`, `Dns.ExchangeError` and `Dns.https` (`net.Dns.https`), `Response.ReadError`, `Response.ReceiveError`, `Response.CollectError`, `Response.collect`, `Response.failure` and `Response.receive`, `Upgraded.Error`, `Upgraded.flush` and `Upgraded.readFailure`, `server.Request.CollectError`, `server.Request.collect` and `server.Request.failure` each gain `ConcurrencyUnavailable`. `Dns.Stub.deinit` (also `net.Dns.Stub.deinit`) is gone, with `Dns.Stub.deadlines` (`net.Dns.Stub.deadlines`) and `Dns.Stub.unenforced`: a stub holds nothing to release. `Timeouts.shortestPerOperation` is gone: it set the tick of reactor's watching task, which reactor removed, each operation now ending at its own deadline.
- The build option `client` is gone: both modules, `uplink.wire` and `uplink`, are always declared, and reactor, cloak, warp, xenoglyph and airlock are lazy dependencies, fetched with uplink and compiled only in a program that imports `uplink`. A project that wrote `.client = false` drops it and imports `uplink.wire` as before; it now fetches the client's packages and compiles none of them. A build option of a library makes a second copy of the package for every dependent that passes a different value.
- `wire.h1.writeStatusLine` returns `wire.h1.WriteStatusError`: a code outside 100 to 999, which the status line's reader refuses, is `error.InvalidStatusLine` with nothing written, where it wrote a line no reader takes. Both callers (a server's response and its connection's own answers) already fail on any error.
- `wire.socks.reply`, `authenticate` and `request` and `wire.sse.Reader.init` take the stream as ends that say why a read or a write failed, `aegis.io.ReadEnd` and `aegis.io.WriteEnd`, where they took a bare `*Io.Reader` and `*Io.Writer`; a canceled read or write is `error.Canceled` (in `ReplyError`, `AuthenticateError`, `RequestError` and `Reader.NextError`), where it was `ReadFailed` or `WriteFailed`. `Response.readEnd(io)` gives a response body's reader as an end. Write `.fromStream(&reader)` / `.fromFile(&reader)` for a std stream or file, `response.readEnd(io)` for a body, and `.causeless(&reader)` for a reader that records no cause (a fixed buffer). The client's and the server's TLS sessions are handed ends made from the connection's own record, so a canceled handshake read or write is `Canceled` there too. On cloak c4d7357 and aegis 525f909 (`aegis.io`).
- `coding.Decoder`'s `init`, `start`, `failure` and `deinit` take a `coding.Windows`, which holds a zstd and a Brotli buffer, where they took a `coding.ZstdBuffer`.
- `client.Response.storeInto` takes the observer a store that fails at `deinit` is told to (`cache_failed`), as every other store failure is.
- The certificate decoders and the key log sink are cloak's context-less interfaces, each a field of uplink's own type that a connection is given a pointer to: `tls.decoder` is `tls.Decoder` (`.init(algorithm, gpa)`, offered as `&decoder.codec`), `tls.keyLog` is `tls.KeyLogWriter`, and `ClientOptions.CertificateCompression.codecs` takes `[]const *tls.Codec`. Pins cloak main e7c45f4, which links on x86_64 Windows (0.23.1 did not).
- The unread body a finished exchange drains has one budget, `transport.Body.Drain` (`bytes`, 64 KiB, and `time`, 100 ms, from the drain's start), on both ends: `Pool.Options.drain` and `server.Options.drain` replace `drain_limit`. A body that does not end within it closes its connection instead of keeping it.
- `Cache.Body.file` names where the body begins in its file (`offset`): a store keeping a variant's head and body in one file serves the body from there.
- The client's errors (`Client.SendError`, `Outgoing.FinishError`, `transport.Connection.OpenError`, `net.dial.DialError`) gain `NamedPipeUnsupported`. `Server.serveConnection` is as it was; `server.Socket.init` takes a `net.stream.Endpoint`.
- `Upgraded` carries a connection or an HTTP/2 stream: `Upgraded.carrier` replaces its `conn` field. `Response.UpgradeError` gains `OutOfMemory` (a stream's buffers), and the client's errors (`Client.SendError`, `Outgoing.FinishError`, `ws.ConnectError`) gain `ExtendedConnectUnsupported`.
- The client decodes only the codings it offered: a request that names its own `Accept-Encoding` reads its body as it came, `Content-Encoding` and all, as Go's transport does, where a client with `decompress` decoded every body under gzip, deflate or zstd whoever asked for them.
- A dial's stream has its one owner: `net.Dialed.stream` is an `aegis.own.OwnedIo` over the stream, closed by `stream.deinit(io)` and reached with `stream.borrow()`, which checks in Debug that it is closed once and not moved once in use. A client connection and a server's socket keep it the same way.
- Time is aegis's where it comes in: `wire.date` reads and writes `wire.date.Second`, an instant on the calendar clock, where it took and gave seconds as an `i64`; `wire.cookie.SetCookie.expires`, `wire.cache.Times`, `currentAge` and `Cache.Meta` are in it too. `policy.retryAfter` takes one.
- `Server.stats` takes the `Io`: the connections open are counted under the lock the accept loop's wait for room and `shutdown`'s wait for the last connection share, where a futex waited on a bare counter.
- `transport.Body.state` is a state machine (`state.current()` reads it): a body ends once, read whole or in one of its failures.
- Every interface uplink defines is a value its implementor embeds, and its functions take a pointer to that value, from which the implementor finds itself: `net.Resolver`, `net.Dns.Transport`, `Credentials`, both `Observer`s, `Prepare`, `CookieJar.PublicSuffix`, `ws.Conn.Transport` and `Cache.Store` no longer carry a context pointer, and are held by pointer (`Resolver.interface`, `Dns.transport`, the `credentials`, `observer` and `public_suffix` options, `Cache.store`). `server.Handler` is held by `*Handler`, mutable as `Observer` and `Cache.Store` are, so a handler reaches its own state; its function runs for many requests at once, so the handler guards what it changes. `Handler.of(fn)` makes one from a function, `Router.handler()` and `Files.handler()` give theirs (from a `*Router` and a `*Files`), and `Handler.init` is gone.
- `net.Resolver.Static` is made by `Static.init(entries, fallback)`, as `Resolver.Cache` is by its `init`: each sets its functions once, and `resolver()` writes nothing, where it wrote them on every call and two tasks dialing through one client raced on them (ThreadSanitizer).
- `wire.sigv4.formatDate` returns null past `wire.sigv4.max_time`, the last time its sixteen bytes hold.
- A server's `limits.max_fields` is at most 256 (`transport.Head.field_limit`), checked at `init` as `max_head` is; the client takes at most that many, as it took 256.
- Pins cloak 0.23 (was 0.19.0): a build with uplink moves to that line.
- `net.sys` is gone: its peek, whether a kept connection's peer has closed, is reactor's `net.peek` (reactor 1e62940), which asks the `Io` first, so a test's simulated network answers it and no raw call runs there.

- The declarations the entries above change, by name. The embedded interfaces lose their context pointer and take a pointer to themselves: `Cache.Store` (`Cache.Store.context` is gone; `Cache.Store.abort`, `Cache.Store.append`, `Cache.Store.begin`, `Cache.Store.commit`, `Cache.Store.lookup`, `Cache.Store.release`, `Cache.Store.remove` and `Cache.Store.update` take `*Store`, as do `Cache.Store.VTable.abort`, `Cache.Store.VTable.append`, `Cache.Store.VTable.begin`, `Cache.Store.VTable.commit`, `Cache.Store.VTable.lookup`, `Cache.Store.VTable.release`, `Cache.Store.VTable.remove` and `Cache.Store.VTable.update`; `Cache.init` takes the pointer and `Cache.Memory.store` gives it; `Cache.Entry.handle` and `Cache.Writing.handle` are a `*Cache.Handle`), `Credentials` (`Credentials.context` is gone; `Credentials.fill`, `Credentials.done`, `Credentials.fillFn` and `Credentials.doneFn` take `*Credentials`, which `Credentials.Netrc.credentials` gives), `Observer` (`Observer.context`; `Observer.emit`, `Observer.eventFn`), `Prepare` (`Prepare.context`; `Prepare.run`, `Prepare.prepareFn`), held by pointer in `Client.Options.credentials`, `Client.Options.observer` and `Client.Options.prepare`; `CookieJar.PublicSuffix` (`CookieJar.PublicSuffix.context`; `CookieJar.PublicSuffix.isFn`; `CookieJar.Options.public_suffix` is a pointer); `Dns.Transport`, also `net.Dns.Transport` (`Dns.Transport.context` and `net.Dns.Transport.context` are gone; `Dns.Transport.exchange`, `net.Dns.Transport.exchange`, `Dns.Transport.exchangeFn` and `net.Dns.Transport.exchangeFn` take `*Transport`, which `Dns.Stub.transport`, `net.Dns.Stub.transport` and `Doh.transport` give and `net.Dns.transport` holds; `Dns.resolver`, `net.Dns.resolver` and `net.Resolver.Static.resolver` take a mutable pointer); `net.Resolver` (`net.Resolver.context`, `net.Resolver.lookupFn` and `net.Resolver.serviceFn` are gone for the embedded functions, and `net.Resolver.Cache` holds what it is resolving); `Server.Handler`, also `server.Handler` and `server.Server.Handler` (`Server.Handler.context`, `server.Handler.context` and `server.Server.Handler.context` are gone, as are `Server.Handler.init`, `server.Handler.init` and `server.Server.Handler.init`; `Server.Handler.handle`, `server.Handler.handle`, `server.Server.Handler.handle`, `Server.Handler.handleFn`, `server.Handler.handleFn` and `server.Server.Handler.handleFn` take `*Handler`, and `Server.Handler.of`, `server.Handler.of` and `server.Server.Handler.of` give one), held by pointer in `Server.handler`, `server.Server.handler`, `Server.init`, `server.Server.init`, `server.Router.add` and `server.Router.not_found`, and given by `server.Files.handler` and `server.Router.handler`; `Server.Observer`, also `server.Server.Observer` (`Server.Observer.context` and `server.Server.Observer.context` are gone; `Server.Observer.emit`, `server.Server.Observer.emit`, `Server.Observer.eventFn` and `server.Server.Observer.eventFn` take `*Observer`; `Server.Options.observer` and `server.Server.Options.observer` are pointers); `ws.Conn.Transport` (`ws.Conn.Transport.context`; `ws.Conn.Transport.canceledFn`, `ws.Conn.Transport.flushFn`, `ws.Conn.Transport.readableFn`); and `tls.ClientOptions.CertificateCompression.codecs`, which takes pointers. `server.Files.serve` and `server.Router.serve` take a const pointer.
- The error sets that gain `NamedPipeUnsupported` or `ExtendedConnectUnsupported`, by name: `Client.begin`, `Client.send`, `Outgoing.finish`, `ws.connect`, `net.dial.dial`, `net.dial.dialHttps`, `net.dial.dialUnix` and `net.dial.HttpsError`; `Response.upgrade` gains `OutOfMemory`, and `Response.storeInto` takes the observer (above). `Server.Options.drain_limit` and `server.Server.Options.drain_limit` are gone for `drain`; `server.Server.stats` takes the `Io`; `Upgraded.conn` is gone for `Upgraded.carrier`; `net.dial.Dialed.stream` is the owned endpoint; `net.Timed.init` and `net.Timed.awaitReadable` take a `net.stream.Endpoint`, where they took a socket's handle. `net.sys`, `net.sys.Peek` (`net.sys.Peek.closed`, `net.sys.Peek.idle`, `net.sys.Peek.readable`) and `net.sys.peek` are gone, for reactor's `net.peek`.
- A counter or flag several tasks share is an aegis `Atomic` (of a `units.Count`, or of a two-state enum), where it was a `std.atomic.Value`, and a wait is under an aegis guard: `CookieJar.total`, `Dns.Stub.turn`, `Dns.Stub.unenforced`, `net.Dns.Stub.turn`, `net.Dns.Stub.unenforced`, `net.Timed.Keeper.unenforced`, `net.Timed.counted`, `ws.Conn.close_sent`, `Server.acceptor_taken` and `server.Server.acceptor_taken`; `Server.accepting_done` and `server.Server.accepting_done` are an `aegis.BlockingGuarded(bool)`, where they were an `Io.Event`.
- A time is aegis's calendar instant (`wire.date.Second`, real seconds) where it was an `i64`: `Cache.Meta.received`, `Cache.Meta.requested`, `uplink.wire.cache.Times.received`, `uplink.wire.cache.Times.requested`, `uplink.wire.cache.currentAge`, `uplink.wire.cookie.SetCookie.expires`, `uplink.wire.cookie.parseDate`, `uplink.wire.date.civil`, `uplink.wire.date.format` and `uplink.wire.date.parse`. `uplink.wire.sigv4.formatDate` returns an optional, and `uplink.wire.h1.writeStatusLine` its own error set (both above).
- The buffers uplink lays typed values out in are aligned for them, as the pooled block they come from is: `Outgoing.buffer`, `Response.head_buffer`, `Response.url_buffer`, `server.Request.retired`, `server.Request.scratch`, `server.Response.body_buffer`, `server.Response.fields_buffer`, `server.Response.framed_buffer`, `server.Response.trailer_buffer` and `server.Response.tunnel_in`, and the buffer `Outgoing.init`, `Outgoing.initStream`, `Outgoing.refused` and `uplink.wire.h2.message.copy` take.
- The stream ends of `wire.socks` and `wire.sse` (above), by name: `uplink.wire.socks.authenticate`, `uplink.wire.socks.reply`, `uplink.wire.socks.request`, `uplink.wire.socks.AuthenticateError`, `uplink.wire.socks.ReplyError`, `uplink.wire.socks.RequestError`, `uplink.wire.sse.Reader.in`, `uplink.wire.sse.Reader.init`, `uplink.wire.sse.Reader.next` and `uplink.wire.sse.Reader.NextError`.
- A state that ends once is a state machine, read with `current()`: `server.Response.state` and `uplink.wire.multipart.Reader.state`. The types these fields hold are public, so the fields name them: `Outgoing.body` (`Outgoing.Writer`), `Response.stored`, `Response.tee`, `server.Response.framing`, `server.Router.Match.route`, `server.Router.any_host`, `server.Router.routes`, `net.Timed.reads`, `net.Timed.writes`, `uplink.wire.h1.ChunkedDecoder.ext`, `uplink.wire.h1.ChunkedDecoder.state`, `uplink.wire.sse.Parser.field`, `uplink.wire.sse.Parser.state` and `ws.Conn.reading`; `Cache.max_variants` reads as the constant it is.
- What uplink is lent and never closes is an `aegis.own.Unowned`, read with `.get()`: `server.Files.root` (the directory served, which its caller keeps open) and `Cache.Body.file`'s file (which the store keeps open for the holder).
- The standard methods are named in Zig's case for a value (glint's Z006): `uplink.wire.Method.get`, `uplink.wire.Method.head`, `uplink.wire.Method.post`, `uplink.wire.Method.put`, `uplink.wire.Method.delete`, `uplink.wire.Method.connect`, `uplink.wire.Method.options`, `uplink.wire.Method.trace` and `uplink.wire.Method.patch` (`Method.get`, `.method = .post`), where they were `uplink.wire.Method.GET`, `uplink.wire.Method.HEAD`, `uplink.wire.Method.POST`, `uplink.wire.Method.PUT`, `uplink.wire.Method.DELETE`, `uplink.wire.Method.CONNECT`, `uplink.wire.Method.OPTIONS`, `uplink.wire.Method.TRACE` and `uplink.wire.Method.PATCH` (`uplink.Method.GET`, `uplink.Method.HEAD`, `uplink.Method.POST`, `uplink.Method.PUT`, `uplink.Method.DELETE`, `uplink.Method.CONNECT`, `uplink.Method.OPTIONS`, `uplink.Method.TRACE` and `uplink.Method.PATCH`, the same declarations). Each still goes on the wire as RFC 9110 spells it.
- `ws.Conn.close` returns `Io.Cancelable!void`: a cancel that stops the close is its answer, where the close swallowed it (glint 0.8's Z026, a dropped error handled where it lands).
- `server.Socket.handshake` returns whether the handshake finished, a failure told to the observer (`handshake_failed`) or counted (`Server.Stats.dropped`), where it returned an `error{Failed}` its caller dropped.
- `uplink.Server.Stats` (`uplink.server.Server.Stats`) has a field more, `dropped` (under Added): a literal of it names it too.
- `uplink.wire.h2.message.copy` takes the room for a block's strings and for its fields apart (`copy(strings, out, fields)`), the two laid out in one buffer by `uplink.wire.h2.message.Layout`: the wire module views no bytes as fields (P007), and uplink's one place that does (`place.fields`) keeps a decoded block in a pooled buffer.
- A connection's endpoint is a view of the handle its one owner keeps (A015): `net.stream.Endpoint.socket` and `net.stream.Endpoint.pipe` are `aegis.own.Unowned`, read with `.get()` and made by `net.stream.Endpoint.ofSocket` and `net.stream.Endpoint.ofPipe`, and `net.stream.Owned` closes what its endpoint names.
- `Response.receive`, `Response.ReceiveError` and `Response.ReceiveOptions` (`Response.ReceiveOptions.method`, `Response.ReceiveOptions.limits`, `Response.ReceiveOptions.decompress`, `Response.ReceiveOptions.diagnostics`, `Response.ReceiveOptions.progress`, `Response.ReceiveOptions.want_continue`) are gone from the API: reading a response from a connection is the client's own work, which `Client` and `Request` do. Nothing outside uplink called it with a connection of its own.
- `uplink.wire.sse`'s reconnection time is a `uplink.wire.sse.Retry`, an aegis duration in milliseconds, where it was a bare `?u64` of milliseconds: `uplink.wire.sse.Event.retry`, `uplink.wire.sse.Outgoing.retry`, `uplink.wire.sse.Head.retry` and `uplink.wire.sse.Parser.retry`. Write `.retry = .literal("2500ms")` where `.retry = 2500` was, and read `retry.?.raw()` for the milliseconds.

### Changed

- On reactor 0.10.0, a DNS lookup on a runtime's task through a layer over the runtime that has no task to spare waits for its reply on the task's own loop, where it held the task's processor: on io_uring a server answering from a task of that processor was not heard, and the lookup timed out.
- Requires Zig 0.17.1 (`minimum_zig_version`), the family's Zig.
- Pins aegis 0.5.0, reactor 0.10.0, warp 0.5.1, airlock 0.8.1 and cloak 0.25.0; development on preflight 0.20.1 and shakedown 0.8.0, and the workflow generated for that preflight's ci, release and nightly tiers (its Linux release legs in one job, and its Windows links in one). A named pipe's accept that reactor refuses under a hooked `Io` (`NamedPipeUnsupported`) ends `servePipe` with `AcceptFailed`, as the system's refusal does; the pipe test makes its listener through the `Io`, which `listenPipe` takes first.
- uplink's own development holds it to the family's policy: `"policy": "family"` in ci/preflight.json, beside the hardened profile ci/workflow.json declares; the hardened and hardened-tsan legs pass.
- `wire.url` and `Proxy.parse` read URLs without the standard library's `std.Uri`, on a new `wire.uri.split` (RFC 3986 Appendix B, nothing checked) and `wire.url.parts`, which reads scheme, userinfo, host and port exactly as `std.Uri.parse` did: a differential test runs both readers over generated and mutated URLs and requires the same result, error and slice for each. What they accept and refuse is unchanged. `url.parse` is lenient on purpose, as HTTP clients are, and its doc comment lists what it takes that RFC 3986 refuses. `wire.url.percentDecode` undoes percent escapes as `std.Uri` did.
- Pins airlock 55f0265, the commit the development build's preflight selects (bay tidy), where it pinned da96dda.
- Pins xenoglyph d643260, the commit the development build's preflight selects (bay tidy), where it pinned a182c3b.
- A Timed test's read-ended flag is an aegis `Atomic` of a two-state enum, where it was a `std.atomic.Value(bool)`. Tests only; no public API changes.
- `server.Files`' `ETag` is the modification time's typed bits, big-endian, in hex (24 digits, leading zeros kept), where it was the time's integer bits: every etag changes once, which costs a client one revalidation.
- aegis 0.3's names: `assert.invariant` where `assert.pre` and `assert.post` were, `aegis.Secret` where `aegis.secret.Secret` was, and every condition wait the guard's (`held.wait(&condition, io, timeout)`). Pins aegis breaking-0.3 (7bdb587), and reactor, cloak, warp, xenoglyph, airlock (reflink-lock) and shakedown on it. A dialed or accepted pipe or socket comes out of the owner reactor now hands it in (`take`) into the connection's own, and warp 0.5's codec inits, which refuse short memory and options where they asserted, are given what they ask for, so those refusals cannot occur.
- Pins cloak 0.23.1 (was 0.23.0): its x25519 routines link on Windows.
- On preflight 0.18.1, under the aegis pack: the counters, gauges and flags are aegis's atomic cells over domains of their own; an exchange waiting for its route, the accept loop's end and `shutdown`'s drain wait on an aegis `Condition` under the lock of the state they wait for, where each had an `Io.Event`; the ticket key a server draws is an aegis `Secret`; the zstd buffer kept for the next body is guarded. A socket's deadline mode, a response's life, a server socket's phase and a multipart body's parts are aegis state machines, and the response's framing is chosen in one place for HTTP/1 and HTTP/2. Pool buffers carry their alignment in their type (`BufferPool.Buffer`), so what is placed in one, a head's fields, a trailer's, a decoder's state, an encoder, a free list's link, is checked at compile time to be aligned and in every safe build to fit; the conformance and CI programs read their files through `aegis.own.readFile`.
- A connection's socket options and its peek go through reactor's seam, taking the `Io` (`reactor.net.setOptions(io, ...)`, `reactor.net.peek(io, ...)`): uplink makes no raw socket call of its own, and its tests run an exchange on shakedown's simulated network (`src/sim_test.zig`: seed by seed; over a slow link and a lossy one; a reset mid-body, failing the read as `ConnectionFailed` and dialing again; a partition healed, settled live; every single fault and every cancel on either side of one request: on the client's, a typed error or a whole response and the next request succeeding; on the server's, the faulted connection ending and the next served; HTTP/2 by prior knowledge and by an h2c upgrade, four requests on one connection, over loss, a reset mid-body and a healed partition; TLS over both, HTTP/2 agreed by ALPN, with a certificate cloak issues in process, the handshake over loss, a reset and a healed partition; every single fault and every cancel on the client's side of one request over TLS, the handshake's calls among them, against a server whose random is seeded so each run reads the same records; a proxy's tunnel, by `CONNECT` and by SOCKS5h, carrying TLS with HTTP/1.1 and HTTP/2, over lossy links, reset mid-body and partitioned from its proxy, the proxy's log showing the server asked for by name; every single fault and every cancel on the server's side of one request over TLS, the handshake's calls among them, against a client whose random is seeded). Pins shakedown 2b51b93 (a fault's record comes before what the call owes runs, so a canceled group's members are excused). The suites move onto it, each test's body the root task of a one-node simulation (`testing/io.zig`'s `simulated`, its `Io` the node's through reactor's seam; `Seamed` puts the seam back over a test's own layer), run in the `Io.Threaded` binary alone: ws_test, and client_test but its test of the system's peek, which stays on the system's sockets. Pins shakedown 325f9df (`localhost` looked up as a system does). server_test too, but its two interop tests with curl; its TLS tests make their openssl PKI on the system before the simulated exchange, its file tests serve from the node's disk, and a simulation's wall clock starts an hour past the system's, so a certificate dated from the system's now is valid. What the moved suites covered on every backend is kept in `conformance_test.zig`: one round trip per feature over the system's sockets (HTTP/1.1 kept, over a Unix socket and through a proxy in absolute form; HTTP/2 by prior knowledge and h2c; TLS from cloak both ends with ALPN and a client certificate; WebSocket by Upgrade and by extended CONNECT; tunnels by CONNECT and SOCKS5h; gzip, zstd and Brotli decoded; a file whole and by range; an activity timeout, a canceled request, a handler learning its client left). `testing/Pki.zig`: a server's and a client's certificates issued in process, shared. policy_test too, all 25 (its Unix socket in the node's own namespace). reverse_proxy_test, all 11; the pool's own tests, all 5; tls_test's five whose peers are in process (its ten against openssl's s_server are interop and stay on the system's sockets); dial_test's nine (two stay on the system's sockets: the system `getaddrinfo` fallback; each backend's own connect timeout); a bind to a local address and options set before the connect, where reactor makes the socket itself, are made on the node through reactor's seam (reactor b40f6ba, shakedown ac61e4c's `Sim.socketsOf`), the listener seeing the dial come from the bound endpoint, only the name's addresses of that family dialed, and the options told to the seam; conformance gains a request and an upgrade through the reverse proxy. Pins shakedown 29cc695 (a connection to loopback comes from loopback, so `Forwarded: for=` reads 127.0.0.1). The test proxy (`testing/Proxy.zig`) listens where it is told and can find a target's name by the `Io`'s lookup. Pins reactor 3c8abba (a lookup canceled in its task is `Canceled`) and shakedown 90166be (a fault keeps the call's contract; everyFault compares by step). Pins reactor 1e62940 and shakedown 590974b, then the ones below.

### Fixed

- On an `Io` with no task to spare, a connection's reads and writes under a timeout are bounded and served, the client's and the server's both, where on Windows every one was refused with `ConcurrencyUnavailable` and the connection closed unserved: `Io.Threaded` refuses a timed socket operation there, and reactor now bounds a stream socket's read or write on the calling thread instead (reactor 768bbf4). A DNS stub's wait on such an `Io` is bounded so too, and answered. reactor pinned at its main.

- A WebSocket connection no longer keeps a buffer that is gone. `ws.Conn.readMessage` and a close's drain read through a stack buffer the connection kept as its message reader's, and `next` skipped a message left part read by reading what that buffer held, so a `readMessage` refused with `StreamTooLong`, or a caller's freed buffer, left the next `next` reading and writing freed memory. The connection now reads its own messages through a buffer of its own, and a skipped message's held bytes are dropped unread.
- A `Dns.Stub` lookup whose server never answers fails at the stub's timeout, where it waited forever on Darwin and the BSDs, and on Windows: a deadline ended a wait by shutting the socket down, which an unconnected datagram socket refuses as not connected. reactor's `net.Deadlines` now ends the wait by canceling the receive itself, on any socket and every system, so the stub's UDP socket is the same unconnected one everywhere.
- A brotli body is decoded by warp main fb3a584, whose bit reader keeps its place across a stream fed in pieces, where a piece's end could panic a ReleaseSafe build (the release tier's fuzz finding, on Windows): a response or request body under `br` reached it from the peer. warp was pinned at 4649084.
- A target `wire.uri.resolve` and `wire.url.resolve` write with no authority keeps a path that begins with `//` a path, `/.` before it (RFC 3986 §3.3, as the URL Standard writes it), where it read back as an authority: `urn:a:b` with `/.//` gave `urn://`, and a `Location` of `x:/.//h` resolved to `x://h`, a URL naming the host `h`. The release tier's fuzz job found it (tape `0:2:0:0:6:1:0:3:2f`, now a regression of the resolution property).
- A zstd body is decoded by warp main 79a4611, whose decoder no longer reads out of bounds on a crafted frame (advisory GHSA-9r52-p7vw-225m): a response or request body under `zstd` reached it from the peer. warp was pinned at 569a2f8.
- A head's writer and its reader hold each part to one test, so neither takes what the other refuses. `wire.h1.writeRequestHead` sent a target byte past ASCII, or a `#`, which `parseRequest` refuses (RFC 9112 §3.2); the release tier's fuzz job found it (tape `30d40:e:0:30d40:0:0:0:30d40`, now a regression of the property). A target's bytes are `wire.h1.isTargetByte`, read by the request line's reader and writer and by HTTP/2's `:path` reader, which took any byte. A status code is `wire.h1.isStatusCode` and a reason `wire.h1.isReason`, the status line's reader's and writer's. A field value is `fields.isFieldValue`, h1's writer's and reader's and HTTP/2's reader's, which took a tab at a value's end (RFC 9113 §8.2.1). Tests: for every byte, a target's and a field value's writer and readers agree; for every code, the status line's.
- On Windows a Unix socket connects on reactor's IOCP runtime: reactor c8b94e3 -> ba831b3 connects it through Winsock, where its own AFD bind was refused and the IOCP conformance binary crashed on "HTTP/1.1 over a Unix socket".
- On Windows a deadline ends an operation on the simulated network, as it does on every other system: shakedown 29cc695 -> 2140f83 models AFD's abortive disconnect, which reactor's deadline abort sends there, where the simulation answered it as a bad handle and the operation waited for ever. Nine tests that ran into the simulation's step or time limit on Windows (the server-side fault and cancel sweeps, plain and over TLS; the SOCKS, activity and handshake timeouts; the reverse proxy's 504; a request's deadline) end as they do elsewhere. reactor 3c8abba -> c8b94e3 (its abort checks the answer in Debug), and aegis 525f909 -> c43e90d, which `bay tidy` selects with them.
- `zig build check-imports` passes: `reactor.testing` is named as a test dependency, `src/net/sys.zig`, gone since its peek moved behind reactor's seam, is out of the layers, and an unused import is gone.
- `wire.url.parse` refuses a horizontal tab anywhere in a URL, as it refuses a space and every other control character: a tab in the path or query went onto the HTTP/1.1 request line (and HTTP/2's `:path`) as it was, and one in the host reached the `Host` field, since the client's IDNA conversion passes it. A URL a server supplies (an href in a JSON reply) could put it there. Every released version has it; 0.10.3 carries the fix.
- A host whose IDNA ASCII form holds one of the URL Standard's forbidden domain code points (any C0 control, space, `#` `%` `/` `:` `<` `>` `?` `@` `[` `\` `]` `^` `|`, DEL) is refused (`InvalidUrl`), as the URL Standard's host parser refuses it after domain-to-ASCII, which leaves the check to it. Without a proxy the name lookup refused most of them; through an HTTP proxy, where nothing is looked up here, such a host went to the proxy as written. `wire.url.forbiddenDomainCodePoint` says which bytes.
- A URL's bytes past ASCII in its path and query are written percent-encoded on the request line (`Url.writeTarget`, as browsers encode them), where they went as they were: RFC 9112's request target is ASCII, and a server reading it strictly (uplink's own) refused the request. `url.parse` still takes them. A Digest answer's `uri` names the target as written (`Url.originTarget`). Every released version has it; 0.10.3 carries the fix.
- The benchmarks compile again: `bench/` hands cloak's session and `wire.sse.Reader` the stream ends they take since the streams' ends went in (`.fromStream`, `.causeless`), where it passed bare readers and writers and `bay dev test` stopped at the bench.
- A server connection whose TLS handshake met a cancel on a call of the session's own (its entropy draw, a signature, a key-log line) ends there, where its close went on to linger: a half close and a read waiting up to `Timeouts.linger` on a client, in a task told to stop. Only a cancel on a socket operation was recorded as one.
- A cancel that lands on a call the client's TLS handshake makes itself (its entropy draw, a signature, a key-log line) fails the request as `Canceled`, where it was `TlsFailed`: only a cancel on a socket operation was taken for one. Found by everyFault over the handshake on the simulated network (a cancel at `randomSecure`).
- A connection reset beneath a TLS session fails the read as `ConnectionFailed`, as it does with no TLS, where it was `TlsFailed`, which names a TLS failure: the session keeps the socket's error as its failure, and a broken socket with no alert read is now the transport's. Found on the simulated network (a reset mid-body over TLS).
- A key-log line never takes the task's cancel: `tls.KeyLogWriter` writes under blocked cancel protection with the `Io` cloak now hands it, so a cancel that lands while the key log writes ends the handshake at its next cancellation point. Before, a writer that is a cancellation point (a file in a canceled task) took the cancel, its failure was dropped by design, and the handshake completed. On cloak 985fdb1, whose `KeyLog.write` takes the task's `Io`.
- A `ReverseProxy` tunnel (after an upstream's 101) whose read or write is canceled ends its exchange with `error.Canceled`, both connections closed, where it ended as if a stream had: a canceled direction now returns its cancel, and only a stream's end or a broken connection ends the tunnel quietly. `Upgraded.canceled()` says whether a read or write on an upgraded connection failed for a cancel.
- A cancel that lands while a finished exchange drains what is left of its body stays asked for at the task's next cancelation point. The drain read it as "the body did not end" and dropped it, so a client task went on after `Response.deinit` as if never canceled, and a server task likewise after a request body left unread.
- An HTTP/2 tunnel's flush with nothing to send wrote an empty DATA frame, client and server: enough of them tripped a peer's flood limit (`enhance_your_calm`). `wire.h2`'s `writeData` writes no frame for no bytes and no end.
- A cached response whose store fails to commit at `deinit` is told to the observer as `cache_failed`; the response itself still succeeds, as before.
- Over HTTP/2, a handler's failure whose 500 cannot be written resets the stream with `INTERNAL_ERROR` (RFC 9113 §8.1), where the stream was left open with no answer; and a cancel that ends an answer (the handler's, or a write's) resets it with `CANCEL` and stays asked for at the task's next cancelation point, where it was dropped. No test: the 500's write fails only under a contended lock or a full outbox, which no fault point reaches deterministically.
- A response released with its body unread no longer waits on a body that trickles: the drain was bounded in bytes, and in time only per read, so an event stream's keep-alives or any slow peer held `Response.deinit` for as long as `drain_limit` took to arrive at their pace (minutes) before pooling the connection. The drain now ends at its time, and the connection is closed. A server draining a request's unread body had the same flaw and the same fix.
- A 101 the caller does not take over (`Response.upgrade`) gives its connection back to no later request: the connection speaks another protocol after it, and was kept as an HTTP/1.1 one.
- A server's answer to a `HEAD`, or a 304, with a declared length and no body written says that length and keeps its connection, where `end` took it for a short body and closed the connection.
- The reverse proxy takes the upstream's reader and writer before its two tasks start: each task took its own, and each set the connection's `Io`, a race ThreadSanitizer found.
- `wire.sigv4`'s `sign` and `presign` refuse a time past 9999-12-31T23:59:59 (`InvalidRequest`): its date has no room for a fifth digit of the year, and the write was `unreachable` there, undefined behavior in a fast build, with the date left unwritten.
- `Retries.backoff` with a `cap` at the longest `Duration` overflowed past it, a panic or in a fast build undefined behavior; a base doubled past any `Duration` saturated, where it now counts as the cap.
- `Outgoing.finish` after a body write that failed said `BodyIncomplete`, the bytes it had not taken, where the write had failed for a reason of its own: a cancel was lost, a dead connection called a short body. It now returns why the write failed (`Canceled`, `TimedOut`, `ConnectionFailed`, ...), over HTTP/1.1 and over HTTP/2. In every release since `Client.begin` came.
- The contracts uplink stated with a `catch unreachable` (a value formatted into a buffer it fits, a state machine's edge, a checked conversion) are checked in every build (`aegis.assert.never`), where a broken one was undefined behaviour in a ReleaseFast build; a value formatted into a buffer that a caller's input sizes is its error, and a percent escape or a number that does not parse is read as the text it is.
- A cancel the client swallowed reaches its caller: `Cache.Disk` returns one that stops it removing a file that is no variant of its key, and a WebSocket read whose close is canceled answers `error.Canceled`.
- A client's HTTP/2 reset or GOAWAY that the outbox cannot take fails the connection, where it was dropped and the connection went on; an upgraded stream's close sends its END_STREAM without waiting for room (`transport.H2.endAndFinish`).
- A client's dial whose delay between attempts finds no task tries the rest in turn, as when an attempt finds none.
- A TLS key log that cannot take a line says so (a warning, `uplink` scope), where the capture was cut silently.
- A cancel the server swallowed reaches its caller: `stop` re-arms one that ends its wait for the connections, and an HTTP/2 connection's end one that ends its wait for its streams' tasks.
- An HTTP/2 server's sending task that can wait no more (aegis's waiter limit) ends its connection, where it ended alone and left the connection's frames unsent; a reset or a GOAWAY the outbox cannot take ends the connection, where it was dropped.
- A server whose TLS close_notify, refusal, `500` or `100 Continue` cannot be written marks its socket broken, so it closes without lingering for the client.
- A `405`'s `Allow` lists whole methods only, where a list past its 256 bytes could end in a method cut short.
- The benchmarks' server and the conformance harnesses report what ends a connection or a case: a report that cannot be written fails the run, and `build.zig` takes a lazy dependency not fetched yet as absent for the pass (`fetched`), where it dropped the error.

## [0.10.3] - 2026-11-12

### Security

- `wire.url.parse` refuses a horizontal tab anywhere in a URL, as it refuses a space and every other control character. A tab in the path or query went onto the HTTP/1.1 request line (and HTTP/2's `:path`) as it was, where a server or intermediary that splits the line on any whitespace reads a different request; one in the host reached the `Host` field, since the client's IDNA conversion passes it. A URL a server supplies (an href in a JSON reply) could carry one. Every earlier release has it.
- A URL's bytes past ASCII in its path and query are written percent-encoded on the request line (`Url.writeTarget`), as browsers encode them, where they went as they were: RFC 9112's request target is ASCII. `url.parse` still takes them. A Digest answer's `uri` names the target as written (`Url.originTarget`).

## [0.10.2] - 2026-10-31

### Added

- `Cache.Memory.overhead`: what each variant costs against the store's bound beyond its key, `Vary` values, head and body, which the build decides (a safe build's record is larger). A store sized for a count of variants is sized with it; the suite's own LRU test guessed it, and held three variants in ReleaseFast where it meant to hold two.

### Fixed

- A server whose `limits.max_fields` passed about two thousand underflowed when it gathered a head longer than its connection's buffer: a panic, or in a fast build its fields laid past the large buffer they share with the head. Such a head is now too large (a 431), as one copied whole already was. In every release since 0.4.0.

## [0.10.1] - 2026-10-25

### Added

- An HTTP cache (RFC 9111): `Client.Options.cache`, a `Cache` over a `Store` (`Cache.Memory`, bounded by bytes, least recently used out first; or the caller's), private by default or shared. A fresh stored response is served with its `Age`, without the network; a stale one with validators is asked about (`If-None-Match`, `If-Modified-Since`) and a 304 brings its head up to date (§3.2); `Vary` keeps a variant per value of the fields it names; an unsafe method's success removes its URL and its same-origin `Location` and `Content-Location` (§4.4); `only-if-cached` with nothing usable is a 504 the cache makes; `stale-if-error` serves the stale response to a 5xx; a body is stored as the caller reads it, as it came, and kept only when read whole. `Response.cache` says where a response came from; the observer gets `cache` and, when the store fails, `cache_failed`, the request going on without it. `wire.cache` gains a request's directives, `storable`, `lifetime` (with §4.2.2's heuristic), `currentAge` and `use`. The bench gains `client/cache/hit` and `client/cache/revalidated`, compiled.

## [0.10.0] - 2026-10-25

### Breaking

- A connection's socket options are reactor's: `Dial.socket` (and `dial.Options.socket`), a `reactor.net.SocketOptions` with `nodelay` on by default, replaces `Dial.nodelay` and `Dial.keepalive`, and adds keepalive's interval and probe count, the buffers and the traffic class. A server's `socket` option replaces its `keepalive`. `net.sys.tune` is gone. A refused option was passed over; a dial now returns it at once (`DialError.OptionUnsupported`), and a server closes that connection and tells its observer (`option_refused`). The client's errors (`Client` calls, `Outgoing.FinishError`, `transport.Connection.OpenError`) gain `OptionUnsupported`, `AccessDenied` and `AddressFamilyMismatch`.

### Added

- `Dial.local_address` and `Dial.interface`: a connection from a local address or through an interface, by reactor's connect. With a local address only the name's addresses of its family are tried, and a name with none is `DialError.AddressFamilyMismatch`. A dial whose every address was refused to this process is `DialError.AccessDenied`, where it was `ConnectionFailed`.

### Changed

- reactor 0.8.5, for its socket options.

## [0.9.3] - 2026-10-22

### Changed

- reactor 0.8.1, the family's one reactor line: its `net.connectUnix` connects a Unix socket with std's error names on every `Io`, Windows included.

## [0.9.2] - 2026-10-21

### Fixed

- The manifest declares the release's version: 0.9.0 and 0.9.1 were tagged with `build.zig.zon` still saying 0.8.7, so a fetch of either named itself `uplink-0.8.7`. Their code is this release's; take 0.9.2.

## [0.9.1] - 2026-10-21

### Fixed

- `Request.gone` with a timeout said the client was still there at once on an `Io` that cannot bound a read of a socket (std's `Io.Threaded` on Windows, which refuses a timed socket read as `ConcurrencyUnavailable`): a handler never learned its client left (the leaving-client test, red on every Windows leg since 2026-10-18). There it waits through reactor for the socket to have something to read, within the time, and the read then finds the client's end. The leaving-client test names its case and what the handler had when it fails.

## [0.9.0] - 2026-10-21

### Breaking

- `Client.Options.http2` has `upgrade`, and a route's protocol `h2c_upgrade`: an exhaustive switch over either names them.

### Added

- HTTP/2 over plain TCP by upgrade (RFC 7540 §3.2), both ways. A client with `http2 = .upgrade` sends each HTTP/1.1 request with `Connection: Upgrade, HTTP2-Settings`, `Upgrade: h2c` and its settings in `HTTP2-Settings`, as curl's `CURL_HTTP_VERSION_2_0` does (git's `http.version=HTTP/2` over `http://`), asks no `100-continue` of it, and on a 101 naming `h2c` goes on in HTTP/2, the request's response on stream 1 and later requests sharing the connection; a server that does not switch is asked again on every request. A server with `h2c = .alongside_http1` answers such a request in HTTP/2 after a 101 when it has no body, as Apache's and nghttpx's do, and in HTTP/1.1 when it has one. Held to curl's `--http2` against the server.
- `Diagnostics.tls_verification`: why the verifier refused the server's chain, as cloak names the reason (`PinMismatch` for a chain whose key no pin names, `Expired`, `Revoked`), beside `tls_error`'s `VerificationRejected`.
- `CookieJar.load` reads a cookie file's `Set-Cookie:` lines as curl 8.5 reads them (`cookie_load`): a `Domain` makes the cookie that domain's and its hosts', one with none has no domain and goes only where curl's table keeps such cookies (an address, or a name whose last two labels share its slot), one with no `Path` goes to every path, `Secure` is kept; `save` leaves out one with no domain, as curl does.

### Changed

- The loopback host (`localhost`, `127.0.0.1`, `::1`) is a secure context for cookies over plain HTTP, as curl and RFC 6265bis treat it: a `Secure` cookie is set by it and sent to it.

## [0.8.7] - 2026-10-21

### Added

- `Proxy.parseKept`: `Proxy.parse` for a value that may carry a password, parsed in scratch that is wiped, the host in the caller's arena and the user and password in an `aegis.SecretBytes` the credential borrows. The environment's proxies already went through it; a program that reads a proxy setting of its own (relic's `http.proxy`) now can too.

### Fixed

- A proxy written without a scheme (`proxy.example:8080`) in `http_proxy` or `https_proxy` failed with `OutOfMemory`: the `http://` prefix was printed through a writer that grows past the scratch sized for it.

## [0.8.6] - 2026-10-21

### Added

- `wire.sigv4`: AWS Signature Version 4, sans I/O. `Signer.sign` makes the fields that sign a request (`X-Amz-Date`, `X-Amz-Content-Sha256`, `Authorization`, and `X-Amz-Security-Token` for a session's key) and `Signer.presign` writes a URL whose query signs it for a time, as S3 and S3-compatible storage take them: the canonical request hashed as it is made, the path encoded once (twice for other services), the query's names and values encoded and sorted, the signed fields' values trimmed. Held to AWS's own examples for both forms.

## [0.8.5] - 2026-10-21

### Added

- Pins with `verify = .none` check the server's leaf key against them alone, no path, name or validity (cloak's `Verify.leaf_key`): curl's pinned public key with peer verification off, git's `http.pinnedPubkey` under `http.sslVerify=false`. A mismatch fails the handshake with `PinMismatch`; such pins were refused (`InvalidOptions`).

### Changed

- cloak 0.19.0 (from 0.14.0): a client's certificate goes to cloak as a one-element `credentials` list.

## [0.8.4] - 2026-10-20

### Added

- `tls.ClientOptions.min_version` and `max_version`: the TLS versions spoken with a server (a proxy's own TLS keeps both), as curl's `CURLOPT_SSLVERSION` bounds them for git's `http.sslVersion`; and `tls.ClientOptions.pins`, the SHA-256 of each SubjectPublicKeyInfo the server's certificate may hold, as curl's `CURLOPT_PINNEDPUBLICKEY` for git's `http.pinnedPubkey`, checked beside the authorities (a pin under `verify = .none` is refused at the handshake rather than left unchecked).

## [0.8.3] - 2026-10-20

### Changed

- Pins reactor 0.7.1 (on shuttle 0.3) and xenoglyph 0.4.1, where it pinned reactor 0.4.3 on shuttle 0.2.1, which kept a graph holding uplink from taking shakedown 0.4.11 or later; aegis 0.1.14. Development: preflight 0.10.2, shakedown 0.4.12.

## [0.8.2] - 2026-10-17

### Added

- `wire.sse.EventWriter`: one event whose data is written as it is made, for data too large to hold whole (`begin` with the event's `Head`, the data to its `interface`, a line break in it starting another `data` line, then `end`). `writeEvent` writes through it.

## [0.8.1] - 2026-10-17

### Added

- `wire.cache`: `Cache-Control` directives read (RFC 9111 §5.2, RFC 5861's stale directives), and `freshFor`, how long a private cache keeps a response: `max-age` less `Age`, else `Expires` less `Date`, none under `no-store`, `no-cache` or conflicting directives.

## [0.8.0] - 2026-10-17

### Breaking

- Pins cloak 0.14.0 (from 0.10.1): the TLS options name cloak's types, so a program that builds them takes cloak 0.14 (its open enums, raw public keys in `Verify` and `Trust`, `credentialFor` taking forms, `.ecdsa_p1363`).

### Changed

- Pins aegis 0.1.11, which cloak 0.14 selects.

## [0.7.3] - 2026-10-17

### Added

- `server.Request.gone`: whether the client left while its request is answered (HTTP/1.1: it ended the connection, a half-close included; HTTP/2: it reset the stream; either: the connection failed), waiting up to a timeout for it. A handler that computes for long runs its work beside the wait and stops when the client leaves; one that loops asks with a zero duration. The body is read first (`error.BodyUnread`); what an HTTP/1.1 client sends meanwhile is kept for its next request.

### Fixed

- Shutdown could end a socket a connection had just closed, before it left the server's list: a `BADF` panic in Debug, and in release a handle that may already name another socket. A closing connection is now marked under the list's lock and left alone.

## [0.7.2] - 2026-10-17

### Added

- `server.Options.timeouts.linger`: how long a connection the server ends waits for its client to end it too (RFC 9112 §9.6), two seconds by default; null closes at once.

### Fixed

- HTTP/2, both ends: a connection whose socket buffers filled stopped both ends until the activity timeout ended it (Windows' loopback buffers fill with a few streams' windows). Each end wrote under the lock its reading task needs, so a write the peer was not taking kept that end from reading, and the peer's write the same. Frames are now encoded into an outbox under the lock and written by one task at a time with the lock released; the server writes from a task of its own, so its reading never waits on a write.
- The server's HTTP/2 connection left a request's stream allocated when the connection ended as the request came.
- A connection the server ends goes with its FIN, and the server reads and drops what the client still sends for up to `timeouts.linger`: closed with bytes unread, the connection was reset, and the reset took the server's last bytes (a refusal, a TLS alert) from a client that had not read them yet; on Windows a client whose certificate was refused saw a broken connection, not the refusal.

### Changed

- Pins warp 0.4.1.

## [0.7.1] - 2026-10-17

### Added

- `server.Response.flush`: pushes the head and what the body has buffered to the client as it is written, for a response that streams (an event stream, a long poll); one flushed before its head went goes without a coding. Nothing reached the client before the body's buffer filled or the response ended.

### Changed

- Pins aegis 0.1.9.

## [0.7.0] - 2026-10-15

### Breaking

- `Dns.https` returns the name's usable HTTPS records owned by an allocator, as a `net.Resolver.Binding`, the most preferred first and each with its effective target (the record's own name for "."); `Dns.ServiceCopy` is gone.

### Added

- HTTPS records when dialing (RFC 9460): with a resolver that reads them (`Dns`, over the stub or DoH), a client dials an `https` origin as its records say, each endpoint that speaks a protocol the client offers in turn, at its target and port, the target's addresses or else its hints, offering by ALPN only the protocols both speak; when every endpoint fails, the origin as it is, unless one publishes ECH. Records live under `_port._https.host` off port 443. `Resolver` has `serviceFn` and `service`; the cache keeps records, none included, beside the addresses; a `Static` name has none.
- Encrypted Client Hello (RFC 9849), `tls.ClientOptions.ech`: from the config an endpoint's HTTPS record publishes, the connection then TLS 1.3 only; a server that refuses a stale config with new ones is tried once more with them, one with ECH off once more without it. `.grease` sends GREASE to every other server. A server takes `tls.ServerOptions.ech_keys`.
- TLS session resumption, on by default: a client resumes TLS 1.3 sessions from a ticket cache of its own (`tls.ClientOptions.resumption`: its bounds, the longest a session lives, TLS 1.2 tickets when asked), keeping the tickets of connections through a proxy apart from direct ones; a server issues tickets from keys of its own, a fresh one drawn whenever none issues, or from a ring the caller rotates (`tls.ServerOptions.tickets`, `tls12_tickets`).
- Certificate compression (RFC 8879), `tls.ClientOptions.certificate_compression`: a client offers zstd and zlib, decoded by warp (`tls.decoder`), or the caller's codecs.
- `Observer.Event.tls` says whether a handshake `resumed` and whether it used `ech`; `dial.Dialed.peer`.
- `wire.h2.Lifecycle`, an HTTP/2 stream's states and the edges between them (RFC 9113 §5.1) as an aegis typestate machine, validated whole when analyzed, with `wire.h2.StreamEvent`; a stream receives where its end can still come and sends where its own can, read off the one table.

### Fixed

- `Diagnostics.peer` and `Observer.Event.connected.peer` name the address connected to, where they named the connection's own local end.

### Changed

- Pins cloak 0.10.1 and warp 0.4.0.

## [0.6.0] - 2026-10-14

### Breaking

- `wire.h2.Connection.Limits`: `max_header_block`, `max_header_list` and `connection_window` are aegis sizes (`.literal("64KiB")`), and `stream_window`, which nothing read, is gone: a stream's receive window is the local SETTINGS' `initial_window_size`.
- `wire.dns.Config.timeout_seconds` is `timeout`, an aegis duration.
- `wire.cookie.SetCookie.max_age` is a `wire.cookie.MaxAge`, whole seconds, zero for an age of zero or less.
- `ws.Conn.Transport` has `canceledFn`, which tells a cancelation from a broken stream; `server.Response.Hijacked` has the response it came from.
- `server.Response.Error` and `ws.AcceptError` have `Canceled`.

### Fixed

- Cancelation is returned as `error.Canceled` where it was taken for something else, and no socket operation follows it: a server response's write canceled says so (`Response.failure` names it after the body writer's `error.WriteFailed`), and a canceled handler gets no 500 written after it; a connection waiting idle for its next request whose task is canceled ends, where the wait was taken for a request coming; a file whose stat or open is canceled is no 404; a canceled HTTP/2 `100 Continue` fails the body's read at once; a WebSocket's read or write on a canceled stream returns `Canceled`, a ping or close answer's failure is not `ConnectionFailed` when it was a cancelation, and a message writer keeps why a frame it drained failed for `end`; the DNS stub's socket canceled at its bind or send ends the query instead of moving to the next server. A lookup or Unix-socket dial with no task to spare for its time limit is waited for, where it was canceled and returned `Canceled` to a caller no one canceled. Setting a socket option on Windows is no cancelation point.

### Changed

- glint's A001 and A002 gated (glint 0.2.7 decides every site); pins preflight 0.5.4 for development.

## [0.5.0] - 2026-10-14

### Breaking

- `tls.h2_over_tls` is gone: over TLS both ends offer `h2` first by ALPN (`tls.client_protocols`, `tls.server_protocols`), as cloak's `tls.Session` reads in one task while others write (cloak 0.5.0).

### Changed

- HTTP/2 over TLS, both ends: the client speaks it to a server that agrees it by ALPN, its requests streams of one connection, and the server serves it to a client that asks (WebSocket over HTTP/2, RFC 8441, with it). h2spec 2.6.0 `--strict` passes over TLS as over plain TCP: 146 of 147, 1 skipped, none failed. `bay h2spec` takes `--tls <cert.pem> <key.pem>`.
- Pins cloak 0.6.0.

## [0.4.2] - 2026-10-14

### Changed

- A URL's host, the request's and a `Location`'s, goes as IDNA's ASCII form (xenoglyph's `idna`: UTS #46 ToASCII with the URL Standard's options): a name in Unicode or upper case is looked up, sent in `Host` and the request line, given as SNI and matched for cookies and proxies as `xn--bcher-kva.de` and `example.com`; a host IDNA refuses (a disallowed code point, a joiner out of context, Punycode that does not decode, a Bidi label that breaks RFC 5893) is `InvalidUrl` (`InvalidRedirect` for a `Location`).
- Pins xenoglyph 0.3.2, a new dependency fetched only with the client.

## [0.4.1] - 2026-10-14

### Changed

- Pins reactor 0.4.3 (shuttle 0.2.1: one aegis in a plain `zig build` consumer's graph; a task's file calls on Windows on a lane, where the file server's handler overflowed its stack), shakedown 0.4.2 and preflight 0.5.0.

### Fixed

- HTTP/2 reads in one task while the streams write in others, and ThreadSanitizer found what they shared without a lock; each now has one owner or a lock. A socket keeps a read's deadline apart from a write's, so a write no longer replaced the deadline of a read under way, or left it unarmed once done (on any `Io` but reactor's runtime, an idle HTTP/2 connection's read could then wait past its timeout). The server's HTTP/2 writes keep the activity timeout whatever the reading task waits for; a stream never moves its connection's `Io`, and reads its state (the body's end, its trailers, a reset) under the session's lock; a connection's failure is recorded atomically. The client's shared connection keeps the `Io` it was opened on, and only its reads, which one request makes at a time, count toward the low-speed window.

## [0.4.0] - 2026-10-14

### Breaking

- `pool.Pool.Kind` has an `h2` arm and `Pool.Acquired` a `shared` one, for HTTP/2 connections; `client.Run.Lease` holds a `Pool.Kind`.
- `transport.Head.Error` names a start line past `max_head` apart from a head past it: `StartLineTooLong` and `NoStartLine`.
- `server.Router` answers `OPTIONS *` and a `CONNECT` to a host and port itself, and routes an extended `CONNECT` by its path, where all three were 404s.
- `wire.Version.h2` is a version messages are exchanged in.

### Notes

- HTTP/2 goes over plain TCP alone for now: over TLS both ends agree HTTP/1.1 by ALPN until cloak's `tls.Session` reads and writes from two tasks at once, which an HTTP/2 connection does.

### Changed

- The server reads a request strictly where Http11Probe found it lenient: a chunked body's line ends and extensions as RFC 9112 writes them, a target with a raw byte past 0x7f or a `#` refused, a `Host` that is empty or not a URI's host refused; a body the client got wrong is answered 400 (or 413 past `max_body`) rather than 500, and a request line past `max_head` 414 or 400 rather than 431.
- Pins aegis 0.1.6, reactor 0.3.1, cloak 0.4.0, shakedown 0.4.1, warp 0.3.1 and preflight 0.4.5.
- `Router` answers `OPTIONS *` 200 and a `CONNECT` to a host and port 405, and routes an extended `CONNECT` by its path.

### Added

- `Server`: an HTTP/1.1 server on any `std.Io`, evented on reactor's runtime. Requests are read strictly (bare LF, folded fields, request smuggling, `Host`, limits), pipelined requests answered in order, every wait bounded (head, idle, activity, handshake), `100 Continue` sent when the body is first read, TLS terminated by cloak with client certificates, request bodies decoded and responses compressed through warp, `Response.hijack` after a 101, trailers both ways, a connection limit, an observer, and a graceful `shutdown`.
- `server.Router`: Go 1.22's patterns and precedence on a tree of segments, conflicts refused at `add`, 405 with `Allow`, clean-path and subtree redirects, captures unescaped; `server.Routes`: the same at compile time, conflicts a compile error and captures a struct.
- `server.Files`: a directory served with `Content-Type`, `ETag` and `Last-Modified`, conditional requests, byte ranges one or several, and index files.
- `ws`: WebSocket (RFC 6455) on the client (`ws.connect`, through the `Client`'s proxies, TLS, cookies and credentials) and the server (`ws.accept`): subprotocols, messages streamed across fragments with pings, pongs and closes answered between them, text checked as UTF-8 as it arrives, limits, keepalive pings with no task, and permessage-deflate (RFC 7692) through warp with or without context takeover.
- HTTP/2 on the server (RFC 9113): by ALPN over TLS, or by prior knowledge over plain TCP (`Options.h2c`), each stream answered by the handler on a task of its own through the same `Request` and `Response`, flow control both ways, HPACK, and the limits against Rapid Reset, CONTINUATION floods, the HPACK bomb and SETTINGS, PING and empty-frame floods. `wire.h2` holds the frames and a sans-I/O connection, `wire.hpack` HPACK with its Huffman code decoded four bits at a time.
- HTTP/2 on the client: `Options.http2` (`.negotiate` by default, `.prior_knowledge` for plain TCP, `.off`). Requests to one route share one connection, each a stream; no task reads on its own, a request waiting for its answer reads the frames for all of them in turn, and no request's deadline ends the connection the others share. A request the server refused unprocessed goes again on another connection. `CONNECT`, an `Upgrade` and a request sent whole to an HTTP proxy go in HTTP/1.1. `wire.h2.message` checks request, response and trailer blocks for both ends.
- WebSocket over HTTP/2 on the server (RFC 8441): `ws.accept` takes an extended `CONNECT`, and `Response.hijack` after a 2xx to one hands over the stream; `Request.protocol` names what it asks for.
- `Dns`: a resolver that speaks DNS itself: the stub over UDP and TCP from `resolv.conf` or Windows' adapters (`Dns.System`), or DNS over HTTPS through `Doh` (RFC 8484); AAAA and A at once, CNAMEs followed, search domains, and HTTPS records (RFC 9460) through `Dns.https`. `wire.dns` writes queries and reads answers, names and SVCB/HTTPS parameters with every length and pointer bounded, and `resolv.conf`.
- HTTP/2 connections idle past the pool's `idle_timeout` are closed, as HTTP/1.1 ones are.
- `Credentials.Netrc` and `wire.netrc`: a 401 answered from a `.netrc`, read as curl reads one, quoted values and `macdef` included.
- `Request.cookie` and `wire.cookie.Pairs`: a `Cookie` field's pairs as a server reads them.
- `conformance/h1.zig` (`zig build h1`): an HTTP/1.1 conformance tool run against the server, as h1spec and Http11Probe are.
- Fuzz properties for HPACK blocks, HTTP/2 frame sequences, WebSocket frame heads and `--resolve` entries.
- `wire.range` (`Range` and `Content-Range`), `wire.ws` (frames, masking, keys, close codes, incremental UTF-8, extension parameters), `wire.multipart.Reader` (parts read as they arrive), `wire.coding.negotiate` (`Accept-Encoding`), `wire.h1.writeStatusLine`, `wire.fields.ListIterator.contains`.

## [0.3.1] - 2026-10-13

### Added

- TLS 1.2 through cloak for servers that speak nothing newer: ECDHE with AEAD suites and the extended master secret. TLS 1.2 with RSA key exchange, CBC or without the extended master secret is refused.
- A client answers a server's request for a certificate with an RSA key too, signed by cloak (RSA-PSS in TLS 1.3, PSS or PKCS#1 v1.5 in TLS 1.2).

### Changed

- Pins cloak 0.4.0 and aegis 0.1.6.

## [0.3.0] - 2026-10-13

### Breaking

- Every timeout, delay, keepalive and lifetime is an aegis `Duration` (`uplink.Duration`, nanoseconds), and every duration the observer reports: `Timeouts`, `Dial`, `Pool.Options.idle_timeout`, `Retries`, `Resolver.Cache.Options.ttl`, `expect_continue_timeout`. Write one as `.literal("30s")`, or read it with `Duration.parse`; log one with `{f}`. `h1.Limits.max_head` is an aegis `Bytes(u32)`.
- A coded body that does not decode is `error.BadContentEncoding`, not `HttpProtocolError`, and `Response.decodingFailure` says why: not a stream of its coding, a checksum that is not the data's, a zstd window past the cap, or a stream cut short.

### Changed

- gzip, deflate and zstd bodies are decoded by warp, with every checksum verified: gzip's CRC-32 and length and zlib's Adler-32, which std's decoders read without comparing, and zstd's content checksum, which they did not read. A gzip body of several members is read whole, a raw DEFLATE stream sent as `deflate` is read, and a body under several codings is undone, the last applied first.
- A route holds its host by value, so a copy of one cannot point at a freed connection.
- Pins aegis 0.1.5, reactor 0.3.0, preflight 0.4.4 and shakedown 0.4.0, and adds warp 0.2.3 (lazy, with the client).
- The release tier fuzzes the codecs and runs the threaded suite under ThreadSanitizer; glint's A003, A005 and Z013 gate.

## [0.2.5] - 2026-10-13

### Changed

- Pins aegis 0.1.3, reactor 0.2.3, cloak 0.3.0, preflight 0.4.1 and shakedown 0.3.2.

## [0.2.4] - 2026-10-13

### Changed

- The tests take shakedown as bay gives it, with no `.aegis = .consumer` or `useAegis` binding: bay gives a graph one aegis, so shakedown's is this package's.

## [0.2.3] - 2026-10-12

### Changed

- Pins aegis 0.1.1, reactor 0.2.2, cloak 0.2.1, preflight 0.3.4 and shakedown 0.2.6.

## [0.2.2] - 2026-10-12

### Fixed

- Pins reactor 0.2.1, whose context switch keeps the vector registers on x86_64: on Windows, in optimized builds, a request read values a task held in them across a switch after another task had overwritten them, and crashed or hung.

## [0.2.1] - 2026-10-12

### Fixed

- A closed connection gives its room on a limited route back. Closing it read its route's host from the connection after freeing it, so the pool could miss the route: a request waiting for the route then waited forever, and a read of the freed bytes could crash, as it did on Windows in ReleaseSafe. The pool closes a connection itself now, its route read first, and a route it does not know is an assertion, not a silent miss.

## [0.2.0] - 2026-10-12

### Breaking

- uplink is developed with [bay](https://github.com/pedronaugusto/bay): preflight and shakedown are dev dependencies, and the tests, example, checks and benchmarks are the development build's (`bay test`, `bay check`, `bay bench`). uplink ships with aegis and, for the client, the lazy reactor and cloak, and the option `-Dclient`; what a project that depends on it builds is unchanged.

### Added

- `check-cold-consumer`: a project that depends on uplink as a client is built from an empty package cache, so the module is declared before the lazy dependencies are fetched.
- `Client`: HTTP/1.1 requests over kept connections, shared by tasks, with
  `send` for a body given whole or from a reader and `begin` for one the caller
  writes. A kept connection is checked before reuse, and a request that fails
  on a stale one before any response byte is sent once more when it had no body
  or its method is idempotent. `stats` reads the client's counters without a
  lock.
- `Response`: the head, read through a pooled buffer, and the body by its
  framing, decoded for the codings the client offers, which it offers on
  every request but a `HEAD` or a range. `readerBuffered` reads the body through
  the caller's buffer, for one that peeks further at once. `collect`,
  `failure` and `deinit`, which keeps the connection when the body was read
  to its end.
- Proxies: HTTP (absolute form, or a `CONNECT` tunnel with TLS to the server
  inside it), HTTPS, and SOCKS 4, 4a, 5 and 5h; Basic and Digest (MD5,
  SHA-256, SHA-512-256, `-sess`, userhash) answers to a proxy's challenge.
  `Proxy.parse`, `Proxy.fromEnvironment` and `Proxy.bypassed` by either of
  two sets of rules, `Proxy.Rules`.
- Timeouts for connecting, each handshake, and each read or write, kept in the
  kernel on a reactor runtime, by one task per client on any other `Io`, by the
  `Io` itself where it has no task to spare, and counted where neither can.
- `tls`: the options a client takes for cloak's TLS (authorities, a client
  certificate and key, a key log through a writer), and what an alert says about
  a client certificate.
- `net`: connections raced over a name's addresses within one deadline.
- `uplink.wire`: the codecs as a module of their own, on `std` and aegis alone,
  for a server, a proxy or a test tool that reads and writes HTTP messages and
  has no use for a client. `.client = false` on the dependency leaves it the
  only module and fetches no reactor; the default, `.client = true`, builds the
  `uplink` module, which still exposes everything, `uplink.wire` as `wire`. A check builds such a
  project with reactor absent.
- `wire`: HTTP/1.1 heads parsed in place, strict on requests and lenient on
  responses; framing by RFC 9112 §6.3; a chunked decoder and writers; header
  fields and lists; content codings; authentication challenges; SOCKS; URLs.
- `Diagnostics`: why an exchange failed, with no allocation, and how many
  redirects and retries it took.
- Redirects: `Redirects.follow` up to ten by default, the method and body
  changed or kept by status as RFC 9110 has it, `https` to `http` refused
  unless allowed, the caller's credentials and cookies dropped when the
  origin changes; `Response.url` is where they led.
- Retries: a connection that failed before any answer, when the request can
  go again, and the statuses `Retries.statuses` names, after `Retry-After` or
  a full-jitter backoff, within the request's deadline.
- `Credentials`: answers to a server's 401, filled once per origin and sent
  with every later request there as Basic, Digest or Bearer, with the store
  told whether each was taken; `Request.auth` for credentials sent from the
  first request.
- `CookieJar`: cookies kept and sent by RFC 6265bis, with a public suffix
  seam, and read from and written to the Netscape cookie file.
- `Prepare`, a hook called before every attempt is written, and `Observer`,
  told every step of every request with its timing.
- Timeouts: `Request.timeout` over the whole request, its retries, redirects
  and body reads included, and `Timeouts.low_speed`, a low speed limit as
  git has it.
- Pool: `max_per_route` with first-come waiters bounded by the request's
  deadline, `idle_timeout`, and `drain_limit`, the unread body read so its
  connection is kept.
- `Proxy.Choice.environment`: the environment's proxy chosen per request.
- `net.Resolver`: the system's lookup, `Resolver.Static` (chosen names
  with chosen addresses) and `Resolver.Cache`, which a client keeps by default;
  addresses raced by Happy Eyeballs; `Dial.unix_socket`; TCP keepalive.
- `Expect: 100-continue` for a body given or written; `Response.upgrade` for
  a 101 or a `CONNECT`'s tunnel; `Response.trailers`; zstd bodies, with the
  window capped by `max_zstd_window`.
- `wire`: HTTP dates, `Set-Cookie` values and cookie dates, Server-Sent
  Events read and written, form and multipart bodies, references resolved
  against a URL, Bearer.

### Changed

- The Smith fuzz tests are shakedown `check` properties.
- Breaking: TLS is [cloak](https://github.com/pedronaugusto/cloak)'s. The copy of std's TLS client with client authentication, its recorded diff and check, `tls.Trust`, `tls.ClientAuth`, `tls.PrivateKey`, `tls.key` and `tls.Session` are gone; `tls.ClientOptions` takes a `cloak.Trust.Snapshot` for `trust` and a `cloak.ClientAuth` for `client_auth` (build them with cloak's `Trust.addPem`, `PrivateKey.parse` and `ClientAuth.initPem`), `Proxy.Tls` the same, and `Diagnostics.tls_alert` is a `cloak.tls.Alert`, the server's or the one the client sent for a failure of its own. `Diagnostics.tls_error` names what cloak reports (`PeerAlert`, `VerificationRejected`) instead of `TlsAlert...` and `Certificate...` errors.
- Breaking: TLS 1.3 only, until cloak adds TLS 1.2, which the std client's fork spoke: a server that speaks only TLS 1.2 is turned away with a `protocol_version` alert. A client key that is RSA fails a handshake with `ClientCertificateSchemeUnsupported` until cloak signs with RSA-PSS; ECDSA on P-256 and P-384 and Ed25519 keys are answered. A server's request for a certificate a client has no usable scheme for is no longer an error of its own: the client sends none and the server decides.
- cloak is a lazy dependency like reactor, fetched only for the client; `uplink.wire` still imports `std` and aegis alone. On macOS and Windows cloak links the platform's trust store.
- The family's newest aegis, preflight, shakedown and reactor; the exception files and `ci/glint.json` give way to glint's rules in `ci/preflight.json` (Z026 gates) and `glint-ignore` comments at the sites.
- Pins aegis 0.1.0, reactor 0.2.0 and cloak 0.2.0.
- reactor is a lazy dependency, fetched only for the client: a project that
  sets `.client = false` does not fetch it.
- Depends on [reactor](https://github.com/pedronaugusto/reactor), the family's
  evented `std.Io`, which now owns what uplink kept for itself: the task that
  keeps socket deadlines (`net.Deadlines`), name lookup (`net.resolve`) and
  connecting with a timeout (`net.connect`). uplink runs on any `Io` and is
  evented on reactor's runtime, where a deadline is the kernel's and a single
  address is dialed with no task beside the caller's; std 0.17's own evented
  `Io`s cannot open a TCP connection (`Uring`, `Dispatch`) or panic on a
  connect timeout (`Kqueue`). The test suite runs twice, on `Io.Threaded` and
  on a reactor runtime, and the benchmarks run on a runtime unless asked for
  `--io threaded`.
- Depends on aegis, the family's std-only safety library. Locks sit beside the
  data they guard (`BlockingGuarded`) in the pool, the buffer pool, the
  cookie jar, the answers kept per origin and for the proxy, the name cache,
  the timer and the proxies. Waiters are granted and queued as before.
- Credentials are held in aegis secret owners and wiped before they are
  freed: an answer kept for an origin, the user and password of a proxy the
  environment names (parsed in wiped scratch, no longer left in the arena
  the proxies free), and the Digest and Basic intermediates of an answer.
- A timeout deadline too far off for an `i64` of nanoseconds is the latest
  instant instead of an integer overflow.
- Breaking: `Proxy.Rules` is `lowercase` and `uppercase`, which were named for
  the programs whose environment conventions they follow.
- Breaking: `net.resolve`, `net.sys.abort` and `net.sys.getaddrinfo` are gone,
  reactor's `net.resolve` and `net.abort` being their owners; `Resolver.LookupError`
  is reactor's `net.ResolveError`.
- Breaking: `CookieJar.deinit`, `Resolver.Cache.deinit` take the `Io`, as
  `Client.deinit` does.
- Breaking: `Pool.Options.max_per_route` is `?u16`, null for no limit; zero,
  which was no limit, is refused.
- Breaking: `Pool.Options.drain_limit`, `Client.Options.max_zstd_window` and
  `Timeouts.lowSpeedNeed` are aegis byte counts (`units.Bytes`): construct
  with `.fromRaw(n)`, read with `.raw()`.

### Fixed

- A client checks a server against the system's authorities on macOS and Windows: cloak verifies a snapshot of the system's policy with the system's own verifier, where it handed it, rootless, to the portable verifier, so no public server verified there. A host written with its trailing dot (`example.com.`) is opened; a CA file with comments before its certificates, as common CA bundles and the Fedora and RHEL bundles have, is read.

[Unreleased]: https://github.com/pedronaugusto/uplink/commits/main
