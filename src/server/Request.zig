//! A request as the server received it: its head, parsed in a buffer of
//! the server's pool, and its body, read through `reader`. Everything here
//! is valid until the handler returns.
//!
//! A request must not move once `reader` has been called: the reader
//! points into it.

const std = @import("std");
const place = @import("../place.zig");
const span = @import("../span.zig");
const TlsInfo = @import("../tls.zig").Info;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const fields = wire.fields;
const Method = wire.Method;
const Version = wire.Version;
const Body = @import("../transport/Body.zig");
const collecting = @import("../transport/collect.zig");
const Decoder = @import("../coding/Decoder.zig");
const Borrowed = @import("Borrowed.zig");
const Socket = @import("Socket.zig");
const Stream = @import("Stream.zig");
const Context = @import("Context.zig");
const aegis = @import("aegis");

const Request = @This();

method: Method,
/// The request target as it came: a path and query (origin form), a whole
/// URL (absolute form), `host:port` for `CONNECT`, or `*`.
target: []const u8,
/// The target's path, its escapes left in: `/` at least for a request to
/// a resource, empty for `CONNECT` and `*`.
path: []const u8,
/// What follows the `?`, without it; null when there is no `?`.
query: ?[]const u8,
version: Version,
headers: fields.Headers,
/// The host the request names: its `Host` field, or the authority of an
/// absolute target or of an HTTP/2 request, port included when one was
/// given.
host: []const u8,
/// The peer, when the connection is over IP.
remote: ?Io.net.IpAddress,
/// Whether the request came over TLS.
secure: bool,
/// What TLS agreed: null without it. Its text is valid as long as the
/// request.
tls: ?TlsInfo = null,
/// The client's leaf certificate (DER), when the server asked for one
/// (`tls.ServerOptions.client_certificate`) and the client proved it in the
/// handshake or, later, answering a post-handshake request: what RFC 8705
/// binds an access token to. Null otherwise, and on a resumed session, whose
/// ticket carries no certificate.
peer_certificate: ?[]const u8 = null,
/// What a router captured from the path, by name.
params: Params = .{},
/// The protocol an extended `CONNECT` asks the stream to carry, over HTTP/2
/// (RFC 8441) or HTTP/3 (RFC 9220): `websocket`, for one.
protocol: ?[]const u8 = null,
/// Whether the request may be a copy of what its client sent once (RFC 8470):
/// anything but `.no` reaches only a handler that takes such requests
/// (`Handler.takesEarlyFn`, `Router.takeEarly`).
early: Early = .no,

/// Private: what the request came on.
carrier: Carrier,
/// Private: the body as its framing delimits it, on HTTP/1.1.
body: Body,
/// Private: the body's codings undone, when the server decodes them, or why
/// it cannot, which `reader` fails for; its failing reader.
decoder: ?Decoder = null,
decoded: ?*Io.Reader = null,
unreadable: ?wire.coding.Codings.Error = null,
refusing: Io.Reader = .failing,
/// Private: whether the body reader was asked for, and which.
started: bool = false,
raw: bool = false,
/// Private: `confirm` found the client's connection over: nobody proved to be there,
/// and nobody is there to be answered.
abandoned: bool = false,
/// Private: the client waits for `100 Continue` before it sends the body.
expects_continue: bool,
/// Private: `100 Continue` was sent.
continued: bool = false,
/// Private: the trailer's fields, once parsed.
trailer_fields: ?fields.Headers = null,
/// Private: what `scratchBuffer` handed out, given back when the request is
/// done.
scratch: Borrowed = .{},
/// Private: the captures with their escapes undone, one after another, in
/// buffers no handler is given to write to.
captured: Borrowed = .{},
/// Private: how much of the last of them the captures take.
captured_len: usize = 0,

/// How a request stands to its client's handshake. One that came ahead of it can
/// be sent again by whoever saw it go by, any number of times, to any server
/// that would take it.
pub const Early = enum {
    /// Its client proved itself first, as every client does that does not say
    /// otherwise.
    no,
    /// It came in the first packets of a client that was here before, over
    /// HTTP/3 (`Server.Options.http3_early`). Until `confirm` it may be a copy, which
    /// somebody else sent with the address of that client on it: a list of allowed ones
    /// says nothing of it by `remote`, and `tls` is null. So it stands whatever its fields
    /// say: one with `Early-Data` is `passed_on` once its own client is known.
    ahead,
    /// A proxy in front of this server took it so and passed it on, as its field
    /// `Early-Data` says. Only that proxy knows when its client has proven
    /// itself: there is nothing to wait for here. `remote` is who passed it on.
    passed_on,
};

/// What a request comes on, and its response goes on.
pub const Carrier = union(enum) {
    /// A connection in HTTP/1.1, which answers one request at a time.
    socket: *Socket,
    /// A stream of a connection that carries several.
    stream: *Stream,

    /// The stream, when it is one.
    pub fn asStream(c: Carrier) ?*Stream {
        return switch (c) {
            .socket => null,
            .stream => |st| st,
        };
    }

    /// What the server's connections share.
    pub fn context(c: Carrier) *Context {
        return switch (c) {
            inline else => |on| on.context,
        };
    }

    /// The `Io` the connection's own work runs on.
    pub fn ownIo(c: Carrier) Io {
        return switch (c) {
            inline else => |on| on.io,
        };
    }

    /// Run a connection on `io` from here on, the handler's while it answers.
    /// A stream's tasks share the `Io` its connection started on.
    pub fn adopt(c: Carrier, io: Io) void {
        switch (c) {
            .socket => |socket| socket.adopt(io),
            .stream => {},
        }
    }

    /// The handler has answered, or takes the connection or stream over: whether its
    /// client leaves is no reason to cancel it any more.
    pub fn letGo(c: Carrier) void {
        switch (c) {
            .socket => |socket| _ = socket.letGo(socket.io),
            .stream => |st| st.let_go.store(.set, .release),
        }
    }

    /// Whether a cancel of the connection's task ended its reads or writes.
    pub fn canceled(c: Carrier) bool {
        return switch (c) {
            .socket => |socket| socket.failed() == .canceled,
            .stream => |st| st.canceled(),
        };
    }
};

/// Captures by name, at most `max` of them; a value is the path's segment
/// with its escapes undone, or for a `{name...}` capture the rest of the
/// path, so too.
///
/// A value is the client's text and no checked path: escapes may have put any
/// byte in it, a `/`, a `\`, a NUL or a `..` segment among them, in a
/// one-segment capture as in `{name...}`. Do not join one to a directory's path:
/// `Files` serves a directory by names no path leaves, and airlock's `Root`
/// (0.11.0 on) opens, creates and lists beneath one.
pub const Params = struct {
    names: [max][]const u8 = undefined,
    values: [max][]const u8 = undefined,
    len: u8 = 0,

    pub const max = 16;

    /// The value captured as `name`, or null.
    pub fn get(p: *const Params, name: []const u8) ?[]const u8 {
        for (p.names[0..p.len], p.values[0..p.len]) |n, v| if (std.mem.eql(u8, n, name)) return v;
        return null;
    }

    /// Add a capture; past `max`, the router refused the pattern already.
    pub fn put(p: *Params, name: []const u8, value: []const u8) void {
        aegis.assert.invariant(p.len < max, "p.len < max");
        p.names[p.len] = name;
        p.values[p.len] = value;
        p.len += 1;
    }
};

/// Why reading the body failed.
pub const ReadError = error{
    /// The connection failed, or a wait for the body ran past the activity
    /// timeout.
    ConnectionFailed,
    TimedOut,
    /// No task and no bound of the `Io`'s own could keep a wait's timeout:
    /// the read did not run.
    ConcurrencyUnavailable,
    Canceled,
    /// Chunk framing that does not parse.
    HttpProtocolError,
    /// A coded body that does not decode, or whose checksum is wrong, or
    /// one in a coding the server does not know.
    BadContentEncoding,
    /// The connection ended before the body did.
    BodyIncomplete,
    /// The body passed `Options.max_body`.
    BodyTooLarge,
};

/// Why `collect` failed.
pub const CollectError = ReadError || error{ OutOfMemory, StreamTooLong };

/// A buffer of at least `len` bytes, valid until the handler returns:
/// the request keeps one, taken from the server's pool, and hands the same
/// one out at each call, replaced by a larger one when asked for more (the
/// old one's bytes then stay valid too, until the request is done).
pub fn scratchBuffer(r: *Request, io: Io, len: usize) error{OutOfMemory}![]u8 {
    return try r.scratch.holding(&r.carrier.context().buffers, io, len);
}

/// Private: room for `len` bytes of captures, for a router, or of a password:
/// its own, whatever the handler does with `scratchBuffer` and whatever a
/// router within this one captures.
pub fn captureBuffer(r: *Request, io: Io, len: usize) error{OutOfMemory}![]u8 {
    const at = r.captured_len;
    const buffer = try r.captured.holding(&r.carrier.context().buffers, io, at + len);
    r.captured_len = at + len;
    return buffer[at..][0..len];
}

/// Private: make ready to undo the body's codings, as the head names them,
/// should `reader` be asked for. One the server cannot undo is not refused
/// here: a handler that forwards the body reads it as it came.
pub fn readCodings(r: *Request, io: Io) error{OutOfMemory}!void {
    const context = r.carrier.context();
    const codings = wire.coding.Codings.of(&r.headers) catch |err| {
        r.unreadable = err;
        return;
    };
    if (codings.len != 0 and Decoder.decodes(codings.slice()))
        r.decoder = try .init(io, context.gpa, &context.buffers, &context.windows, codings.slice());
}

/// Private: give back the request's buffers.
pub fn release(r: *Request, io: Io) void {
    const context = r.carrier.context();
    if (r.decoder) |*d| d.deinit(io, context.gpa, &context.buffers, &context.windows);
    r.decoder = null;
    r.scratch.release(&context.buffers, io);
    r.captured.release(&context.buffers, io);
    r.captured_len = 0;
}

/// The value captured as `name` by the router: the client's text, its escapes
/// undone, which is no safe path (`Params`).
pub fn param(r: *const Request, name: []const u8) ?[]const u8 {
    return r.params.get(name);
}

/// The body, decoded per `Content-Encoding` when the server decompresses:
/// gzip, deflate, zstd and Brotli. Under any other coding its first read
/// fails with `BadContentEncoding`, and a handler that ends with that has the
/// client told 415 (`bodyFault`): a coded body is never handed on as if it
/// were decoded. `rawReader` gives such a body, and so does this with the
/// server's `decompress` off. The first call sends `100 Continue` to a client
/// waiting for it, unless the response's head went first: an interim answer
/// comes before the final one or not at all. So a handler that answers from
/// another task than the one that reads calls it before that begins.
pub fn reader(r: *Request, io: Io) *Io.Reader {
    return r.open(io, true);
}

/// Let one task read the body while another writes the response, over any version:
/// what a handler asks for that answers what it has before it has all, as a proxy and
/// a call that goes on both ways do. A wait of either for the client then ends when
/// both ways were silent for `Timeouts.activity`, and not when its own was.
///
/// Called before the second task begins, and `reader` before it too. Both tasks have
/// ended when the handler returns. The response may end first: what the client still
/// sends then has no use to anybody, and the task that reads it is canceled. Over HTTP/2
/// and HTTP/3 the client is told to stop; over HTTP/1.1 the connection closes after the
/// response. A client may read nothing before it has sent all, over HTTP/1.1 above
/// all: the response then waits for it once the system's buffers are full, and the body
/// is to be read meanwhile.
///
/// `ConcurrencyUnavailable`: the connection's one task does all of its work, as on an
/// `Io` that has no more of them. The body is read first then, and answered after.
pub fn bothWays(r: *Request, io: Io) error{ConcurrencyUnavailable}!void {
    r.carrier.adopt(io);
    switch (r.carrier) {
        .socket => |socket| socket.goBothWays(),
        .stream => |st| try st.goBothWays(),
    }
}

/// Whether the next read of the body has some of it, or its end, with nothing more from
/// the client: a task that passes it on sends what it has before it waits. As
/// `bodyArrived`.
pub fn bodyReady(r: *const Request) bool {
    const st = r.carrier.asStream() orelse return r.body.ready();
    if (st.interface.bufferedLen() != 0) return true;
    const came = st.vtable.seen(st);
    return came.waits or came.ended;
}

/// Whether all of the body is here, read or not: nothing of it is waited for. For the
/// task that reads it.
pub fn bodyArrived(r: *const Request) bool {
    if (r.carrier.asStream()) |st| return st.dataEnded();
    return r.body.arrived();
}

/// Why a request that came early was not confirmed.
pub const ConfirmError = error{
    /// It was `passed_on`: the client is to ask again. A handler that ends with
    /// this has it told so, with a 425, also without a wait for one that is
    /// `ahead`: it asks again after its handshake.
    TooEarly,
    /// The connection ended first: nobody proved to be there.
    ConnectionFailed,
    /// The request's time ran out.
    TimedOut,
    Canceled,
};

/// Wait until the request is no copy, and its client the one it says: what a
/// handler that takes early requests does before anything that may happen once
/// only. `early` is `.no` after it, and `tls` says what was agreed. At once for a
/// request that did not come early. One that came both ways, ahead of the handshake
/// and with `Early-Data`, is waited for too: `remote` and `tls` are its client's
/// then, and it is `TooEarly` all the same.
///
/// It waits for as long as the handshake may take (`Timeouts.handshake`) and the
/// request has (`Timeouts.request`). With neither, a client that says something now and
/// then without ever ending its handshake holds its handler for as long as it likes.
pub fn confirm(r: *Request, io: Io) ConfirmError!void {
    switch (r.early) {
        .no => return,
        .passed_on => return error.TooEarly,
        .ahead => {},
    }
    const st = r.carrier.asStream() orelse aegis.assert.never("only a stream has a request ahead of the handshake");
    const peer = st.confirm(io) catch |err| {
        r.abandoned = err == error.ConnectionFailed;
        return err;
    };
    r.remote = peer.remote;
    r.tls = peer.tls;
    r.peer_certificate = peer.certificate;
    // The client is there, but it is a proxy that did not wait for its own (RFC 8470
    // §5.1).
    r.early = if (r.headers.getKnown(.@"early-data") != null) .passed_on else .no;
    if (r.early == .passed_on) return error.TooEarly;
}

/// End this request `time` from now, whatever `Timeouts.request` said; null
/// takes its limit away. For a handler that knows its answer takes longer than
/// the others', or that gives a client less.
pub fn limit(r: *Request, io: Io, time: ?Io.Duration) void {
    r.endsAt().* = if (time) |t| span.after(Io.Clock.awake.now(io), t) else null;
}

/// When this request ends, for what a handler waits for beside the request
/// and its answer: another server, a lock, a queue. `.none` when nothing
/// limits it.
pub fn deadline(r: *const Request) Io.Timeout {
    return .{ .deadline = .{ .raw = r.endsAt().* orelse return .none, .clock = .awake } };
}

/// Whether the request's time has run out.
pub fn overdue(r: *const Request, io: Io) bool {
    const at = r.endsAt().* orelse return false;
    return !span.before(Io.Clock.awake.now(io), at);
}

fn endsAt(r: *const Request) *?Io.Timestamp {
    return switch (r.carrier) {
        inline else => |on| &on.answer_by,
    };
}

/// The body as it came, its codings left on whatever the server's
/// `decompress`: what a proxy forwards under its `Content-Encoding`. Asked
/// for in place of `reader`, never beside it.
pub fn rawReader(r: *Request, io: Io) *Io.Reader {
    return r.open(io, false);
}

fn open(r: *Request, io: Io, decode: bool) *Io.Reader {
    r.carrier.adopt(io);
    const raw = switch (r.carrier) {
        .socket => &r.body.interface,
        .stream => |st| st.reader(io),
    };
    if (!r.started) {
        r.started = true;
        r.raw = !decode;
        const responded = switch (r.carrier) {
            inline else => |on| on.responded,
        };
        if (r.unread()) {
            // The body is not asked for.
            r.refusing.buffer = raw.buffer;
            r.decoded = &r.refusing;
        } else if (r.expects_continue and !responded) {
            r.continued = true;
            switch (r.carrier) {
                .socket => |socket| socket.sendContinue(),
                // A client that cannot hear the 100 sends its body after its
                // own wait, or the read that follows names the failure; a
                // canceled task's read fails at once.
                .stream => |st| st.writeHeaders(io, &.{.{ .name = ":status", .value = "100" }}, false) catch |err| switch (err) {
                    error.Canceled => st.read_failure = error.Canceled,
                    error.StreamClosed, error.WriteFailed, error.TimedOut => {},
                },
            }
        }
        if (decode) if (r.decoder) |*d| {
            r.decoded = d.start(raw, &r.carrier.context().windows);
        };
    }
    aegis.assert.invariant(r.raw == !decode, "r.raw == !decode");
    return r.decoded orelse raw;
}

/// Whether `reader` was asked for a body whose codings the server cannot
/// undo.
fn unread(r: *const Request) bool {
    return r.started and !r.raw and r.unreadable != null;
}

/// The whole body, `most` bytes at most, in `gpa`: one allocation where the
/// head declared its length, 1 MiB of it before the body has come.
pub fn collect(r: *Request, gpa: Allocator, io: Io, most: Io.Limit) CollectError![]u8 {
    // The length declared is the body's as it is sent, and all of it.
    const said = if (r.started or r.decoder != null or r.unreadable != null) null else r.length();
    return collecting.collect(r.reader(io), gpa, most, said) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.StreamTooLong => error.StreamTooLong,
        error.ReadFailed => r.failure(),
    };
}

/// Why the last read of the body failed.
pub fn failure(r: *const Request) ReadError {
    if (r.unread()) return error.BadContentEncoding;
    if (r.carrier.asStream()) |st| return if (st.read_failure) |e| switch (e) {
        error.StreamClosed => error.ConnectionFailed,
        error.BodyTooLarge => error.BodyTooLarge,
        error.TimedOut => error.TimedOut,
        error.Canceled => error.Canceled,
    } else error.BadContentEncoding;
    return switch (r.body.state.current()) {
        .incomplete => error.BodyIncomplete,
        .malformed => error.HttpProtocolError,
        .too_large => error.BodyTooLarge,
        .read_failed => r.carrier.socket.readError(),
        .reading, .done => error.BadContentEncoding,
    };
}

/// The value of the cookie `name` the request carries, from its first
/// `Cookie` field that has it; null when none does.
pub fn cookie(r: *const Request, name: []const u8) ?[]const u8 {
    for (r.headers.fields) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "cookie")) continue;
        var pairs: wire.cookie.Pairs = .init(f.value);
        while (pairs.next()) |p| if (std.mem.eql(u8, p.name, name)) return p.value;
    }
    return null;
}

/// The name and password the request brings (`Authorization: Basic`), valid
/// until the handler returns; null when it brings none that can be read, to
/// be answered with a 401 and a `WWW-Authenticate: Basic realm="…"`. They
/// come as good as in the clear: ask for them over TLS alone. Compare them
/// with `Basic.is`: a comparison that ends at the first difference takes
/// longer the more of a guess is right.
pub fn basic(r: *Request, io: Io) error{OutOfMemory}!?wire.auth.Basic {
    const value = r.headers.get("authorization") orelse return null;
    return wire.auth.readBasic(value, try r.captureBuffer(io, value.len));
}

/// The status a request is answered with when its handler failed on a
/// body that was the client's fault: 400 for framing or a coding that
/// does not parse, 413 for a body past `Options.max_body`, 415 for one in a
/// coding the server does not know (RFC 9110 §8.4.1); null when the body was
/// not at fault.
pub fn bodyFault(r: *const Request) ?std.http.Status {
    if (r.unread()) return .unsupported_media_type;
    if (r.carrier.asStream()) |st| {
        if (st.read_failure) |err| if (err == error.BodyTooLarge) return .payload_too_large;
    } else switch (r.body.state.current()) {
        .malformed => return .bad_request,
        .too_large => return .payload_too_large,
        .incomplete, .read_failed, .reading, .done => {},
    }
    if (r.decodingFailure() != null) return .bad_request;
    return null;
}

/// Why a coded body did not decode, after a read failed with
/// `BadContentEncoding`.
pub fn decodingFailure(r: *const Request) ?Decoder.Error {
    const d = &(r.decoder orelse return null);
    return d.failure(&r.carrier.context().windows);
}

/// After the body's end: the fields of a chunked body's trailer section, or
/// of an HTTP/2 one's, or null when it had none or the body is not read to its
/// end, whether or not they have come.
pub fn trailers(r: *Request) ?fields.Headers {
    if (r.trailer_fields) |t| return t;
    if (r.carrier.asStream()) |st| {
        if (!st.drained()) return null;
        const t = st.trailerFields() orelse return null;
        r.trailer_fields = .init(t);
        return r.trailer_fields;
    }
    const bytes = r.body.trailerBytes() orelse return null;
    const end = std.mem.alignForward(usize, bytes.len, @alignOf(fields.Field));
    const parsed = h1.parseTrailer(bytes, place.many(fields.Field, r.body.trailer, end, Body.trailer_fields)) catch return null;
    r.trailer_fields = parsed;
    return parsed;
}

/// Why `gone` could not say. `BodyUnread`: on HTTP/1.1 what the client
/// sends before the body's end is the body, so the body is read first.
pub const GoneError = Io.Cancelable || error{BodyUnread};

/// Whether the client left while its request is answered: it ended the
/// connection (HTTP/1.1, its FIN or a reset; a half-close counts, as it
/// does for proxies), reset the request's stream (HTTP/2), or the
/// connection failed. Waits up to `timeout` for that (`.none`: until it
/// happens or the task is canceled): a handler that computes for long, where
/// no cancel reaches it (`Server.Options.cancel_gone`), asks with a zero
/// duration from time to time. A handler that waits here as its client
/// leaves is told so, and not canceled for it; one at work then is canceled,
/// and may be told as well where it asks: what it must finish it does under
/// `io.swapCancelProtection(.blocked)`. The body is read to its end first,
/// on every version. What the client sends meanwhile on HTTP/1.1 is
/// kept for its next request. Of a named pipe's client it is always false
/// there but on reactor's runtime. One wait at a time, from any task, ended
/// before the handler returns.
pub fn gone(r: *Request, io: Io, timeout: Io.Timeout) GoneError!bool {
    if (!r.bodyComplete()) return error.BodyUnread;
    return switch (r.carrier) {
        .socket => |socket| socket.awaitGone(io, timeout),
        .stream => |st| st.awaitGone(io, timeout),
    };
}

/// The body's length as the head declared it, which the server holds the
/// body to (and to `Options.max_body`, before it is read): 0 for a request
/// with no body, null for a chunked one or HTTP/2's without a
/// `content-length`.
pub fn length(r: *const Request) ?u64 {
    if (r.carrier.asStream()) |st| return st.content_length;
    return switch (r.body.framing) {
        .none => 0,
        .length => |n| n,
        .chunked, .until_close => null,
    };
}

/// Whether the body was read to its end.
pub fn bodyComplete(r: *const Request) bool {
    if (r.carrier.asStream()) |st| return st.drained();
    return r.body.complete();
}

/// Private: read what is left of an HTTP/1.1 request's body, so that what the
/// client sends after it can be read: whether it ended within the server's
/// `drain`.
pub fn finishBody(r: *Request) Io.Cancelable!bool {
    if (r.body.complete()) return true;
    const socket = r.carrier.socket;
    const budget = socket.context.options.drain;
    socket.startDrain(socket.io, budget.time);
    const before = socket.failed();
    const ended = r.body.drain(budget.bytes);
    if (before != .canceled and socket.failed() == .canceled) return error.Canceled;
    return ended;
}

/// Where a request target's path and query are, and its host for the
/// absolute form.
pub const Target = struct {
    path: []const u8,
    query: ?[]const u8,
    /// The authority of an absolute target.
    authority: ?[]const u8 = null,

    /// Why a target is refused.
    pub const Error = error{InvalidTarget};

    /// Split `target` as `method` sends it (RFC 9112 §3.2): origin form
    /// for any method, absolute form (`http://` or `https://`, as a server
    /// must accept it), authority form only for `CONNECT`, and `*` only
    /// for `OPTIONS`.
    pub fn parse(method: Method, target: []const u8) Error!Target {
        if (target.len == 0) return error.InvalidTarget;
        if (method.eql(.connect)) {
            if (target.len == 0 or target[0] == '/' or std.mem.findScalar(u8, target, '/') != null) return error.InvalidTarget;
            return .{ .path = "", .query = null, .authority = target };
        }
        return resource(method, target);
    }

    /// The target of an extended `CONNECT` (RFC 8441): a path, as other
    /// methods have, not an authority.
    pub fn parseExtended(target: []const u8) Error!Target {
        if (target.len == 0 or target[0] != '/') return error.InvalidTarget;
        return resource(.connect, target);
    }

    fn resource(method: Method, target: []const u8) Error!Target {
        if (std.mem.eql(u8, target, "*")) {
            if (!method.eql(.options)) return error.InvalidTarget;
            return .{ .path = "", .query = null };
        }
        var rest = target;
        var authority: ?[]const u8 = null;
        if (target[0] != '/') {
            const scheme_end = std.mem.find(u8, target, "://") orelse return error.InvalidTarget;
            const scheme = target[0..scheme_end];
            if (!std.ascii.eqlIgnoreCase(scheme, "http") and !std.ascii.eqlIgnoreCase(scheme, "https")) return error.InvalidTarget;
            const after = target[scheme_end + 3 ..];
            const slash = std.mem.findAny(u8, after, "/?") orelse after.len;
            authority = after[0..slash];
            if (authority.?.len == 0) return error.InvalidTarget;
            rest = after[slash..];
        }
        const q = std.mem.findScalar(u8, rest, '?');
        const path = rest[0 .. q orelse rest.len];
        return .{
            .path = if (path.len == 0) "/" else path,
            .query = if (q) |i| rest[i + 1 ..] else null,
            .authority = authority,
        };
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a target is split into its path and query, in every form a server takes" {
    const origin = try Target.parse(.get, "/a/b?x=1&y");
    try testing.expectEqualStrings("/a/b", origin.path);
    try testing.expectEqualStrings("x=1&y", origin.query.?);
    try expect.equal(null, origin.authority);
    const absolute = try Target.parse(.get, "http://example.com:8080?q");
    try testing.expectEqualStrings("/", absolute.path);
    try testing.expectEqualStrings("q", absolute.query.?);
    try testing.expectEqualStrings("example.com:8080", absolute.authority.?);
    const connect = try Target.parse(.connect, "example.com:443");
    try testing.expectEqualStrings("example.com:443", connect.authority.?);
    try testing.expectEqualStrings("", (try Target.parse(.options, "*")).path);
    try expect.failure(error.InvalidTarget, Target.parse(.get, "*"));
    try expect.failure(error.InvalidTarget, Target.parse(.get, "ftp://x/"));
    try expect.failure(error.InvalidTarget, Target.parse(.connect, "/x"));
    try expect.failure(error.InvalidTarget, Target.parse(.get, "http:///x"));
}

test "params are found by name" {
    var p: Params = .{};
    p.put("id", "42");
    p.put("rest", "a/b");
    try testing.expectEqualStrings("42", p.get("id").?);
    try testing.expectEqualStrings("a/b", p.get("rest").?);
    try expect.equal(null, p.get("none"));
}

test "fuzz: any target is read or refused, and one read names a path, a query or an authority" {
    const shakedown = @import("shakedown");
    const seeds = [_][]const u8{ "/a/b?c=d", "http://h:1/p?q", "h:443", "*", "/", "https://x" };
    try shakedown.check(std.testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const gen = shakedown.gen;
            const s = case.source;
            var buf: [64]u8 = undefined;
            var len: usize = 0;
            if (gen.boolean(s)) {
                const seed = gen.oneOf(s, []const u8, &seeds);
                @memcpy(buf[0..seed.len], seed);
                len = seed.len;
                for (0..gen.intRange(s, u8, 0, 3)) |_| buf[gen.intRange(s, usize, 0, len - 1)] = gen.oneOf(s, u8, "/?:*h#%");
            } else {
                while (len < buf.len and s.more(12)) : (len += 1) buf[len] = gen.oneOf(s, u8, "/?:*hp.#%");
            }
            const text = buf[0..len];
            const methods = [_]Method{ .get, .connect, .options };
            const method = gen.oneOf(s, Method, &methods);
            // a generated target may parse or not; the property checks only one that does
            if (Target.parse(method, text)) |t| {
                if (t.path.len != 0) try std.testing.expect(t.path[0] == '/');
                if (t.query) |q| try std.testing.expect(std.mem.findScalar(u8, q, '?') == null or std.mem.findScalar(u8, text, '?') != null);
            } else |_| {}
            // a generated target may parse or not; the property checks only one that does
            if (Target.parseExtended(text)) |t| {
                try std.testing.expect(t.path.len != 0 and t.path[0] == '/');
            } else |_| {}
        }
    }.one, .{});
}
