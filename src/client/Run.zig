//! One request carried out under its client's policy: the attempts it
//! takes — a connection reused or made, the head and body written, the
//! response's head read — and what is done between them. A stale kept
//! connection is replaced; a proxy's 407 and a server's 401 are answered;
//! a redirect is followed; a failed connection or a status the retries
//! cover is tried again after a wait; cookies are stored and sent; the
//! prepare hook sees every attempt. `Client.send` runs one to its end;
//! `Client.begin` starts one whose body the caller writes, and
//! `Outgoing.finish` ends it.
//!
//! A run owns nothing the caller passed; it borrows the final URL's buffer
//! from the client's pool when a redirect was followed, and hands it to the
//! response.

const std = @import("std");
const aegis = @import("aegis");
const sync = @import("../sync.zig");
const Io = std.Io;
const place = @import("../place.zig");
const span = @import("../span.zig");
const wire = @import("uplink.wire");
const h1 = wire.h1;
const fields = wire.fields;
const url_mod = wire.url;
const auth = wire.auth;
const Method = wire.Method;
const hpack = wire.hpack;
const message = wire.message;
const Connection = @import("../transport/Connection.zig");
const H2 = @import("../transport/H2.zig");
const Multiplexed = @import("../transport/Multiplexed.zig");
const Stream = @import("../transport/Stream.zig");
const H2Tunnel = @import("../transport/H2Tunnel.zig");
const ProxyAuth = @import("../transport/ProxyAuth.zig");
const Pool = @import("../pool/Pool.zig");
const Context = @import("../transport/Context.zig");
const Diagnostics = @import("../transport/Diagnostics.zig");
const Engine = @import("../transport/Engine.zig");
const dial = @import("../net/dial.zig");
const Resolver = @import("../net/Resolver.zig");
const Head = @import("../transport/Head.zig");
const Scratch = @import("../transport/Scratch.zig");
const BufferPool = @import("../transport/BufferPool.zig");
const Shared = @import("Shared.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const receiving = @import("receiving.zig");
const OriginAuth = @import("OriginAuth.zig");
const Credentials = @import("Credentials.zig");
const Alternatives = @import("Alternatives.zig");
const Ways = @import("Ways.zig");
const Prepare = @import("Prepare.zig");
const Cache = @import("Cache.zig");
const policy = @import("policy.zig");
const rules = wire.cache;
const ascii_host = @import("ascii_host.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

const Run = @This();

shared: *Shared,
/// The request as the caller gave it.
request: Request,
/// What the next attempt sends: a redirect may change all of it.
method: Method,
/// The caller's fields that still go: past a redirect off the first origin
/// none that carry its credentials, and past one that turned the request
/// into a GET none that describe a body.
headers: []const std.http.Header,
body: Request.Body,
url: url_mod.Url,
url_text: []const u8,
/// Private: where `headers` lives once a redirect dropped some of them.
kept_headers: []std.http.Header = &.{},
/// Private: where `headers` lives when the client adds fields of its own.
headers_buffer: BufferPool.Buffer = &.{},
/// What the first origin is sent from the start: the request's credentials, or
/// the client's when it has some for that origin.
credentials: ?Request.Auth,
/// Private: where `url_text` lives once a redirect was followed.
url_buffer: BufferPool.Buffer = &.{},
/// On the awake clock.
deadline: ?Io.Timestamp,
redirects: policy.Redirects,
retries: policy.Retries,
/// Attempts made in all, for the prepare hook.
attempts: u8 = 0,
/// Attempts made at the current URL, for `retries.max_attempts`.
tries: u8 = 1,
hops: u8 = 0,
/// Set once a redirect left the first origin: `credentials` are no longer sent.
left_origin: bool = false,
/// Whether a byte of the current attempt may have reached the server.
sent: bool = false,
/// Whether the current attempt saw a byte of a response.
progress: bool = false,
/// Whether some of a body from a reader was taken: what is left of it is
/// not the body.
body_taken: bool = false,
/// The cached answer the current attempt sent, held until judged.
origin_entry: ?*OriginAuth.Entry = null,
/// A 401 was answered with a filled secret in this run.
filled: bool = false,
/// A stale Digest nonce was answered again in this run.
refreshed: bool = false,
/// 407s answered for requests sent whole to an HTTP proxy.
proxy_answers: u8 = 0,
/// The answer the current attempt gave such a proxy.
proxy_given: ProxyAuth.Given = .none,
/// The route the last attempt took, for its proxy to be answered.
through: ?Context.Route = null,
/// A proxy was answered: the next attempt goes the same way.
stays: bool = false,
/// When the current attempt's request was written, for the observer.
sent_at: ?Io.Timestamp = null,
/// The current attempt's request target as it is sent, for a Digest answer,
/// which is made over it: in `url_text`, or in `target_buffer` where it is
/// written otherwise than the URL has it.
target: []const u8 = "/",
target_buffer: BufferPool.Buffer = &.{},
/// The prepare hook's view of the current attempt; its added fields are
/// written from here.
prepared: Prepare.Attempt = undefined,
has_prepared: bool = false,
/// When the current attempt was asked for, by the real clock, in seconds:
/// a stored response's age counts from it.
requested_at: wire.Second = .fromRaw(0),
/// With a cache and a jar, the `Cookie` line the current attempt sends, empty
/// for none: read from the jar before the store is asked, so that what the
/// cache judged the request by is what goes.
jar_cookie: ?[]u8 = null,
/// A stale stored variant for the current attempt, held until the answer: its
/// validators, where it has any, are sent, and it may stand in for an error.
revalidating: ?Revalidating = null,
/// A 304 did not fit the variant asked about: the rest of the run asks no
/// store, so that this happens once at most.
anew: bool = false,
/// An HTTP/3 connection came to nothing under the last attempt: the next goes
/// over TCP.
goes_without: bool = false,
/// A server wanted the request over HTTP/1.1 instead of HTTP/2: the rest of the run
/// goes so.
needs_http1: bool = false,
/// When the current attempt was given an HTTP/3 connection; null for another, and
/// for a client that does not find the ways to an origin itself.
over_http3: ?Alternatives.Moment = null,
/// Private: how long the lookup of the records that are given to a dial took.
records_took: Io.Duration = .zero,
/// The request goes ahead of no handshake any more: it did once, or a redirect led to
/// another origin, of which its caller said nothing.
early_spent: bool = false,
/// It did on the connection the current attempt waits for, or came by.
begun: ?Begun = null,
/// Whether the current attempt's request is the one that went ahead.
went_early: bool = false,
/// Private: a source's body, read before the connection is made as it may go ahead of
/// its handshake: the next exchange sends this, and those after it open the source.
gathered: ?Gathered = null,
/// The place an `Alt-Svc` named answered that it does not speak for the origin
/// (421), and the request went again: once at most.
was_misdirected: bool = false,

/// Errors from a run.
pub const Error = Shared.SendError;

/// A request on its way ahead of the handshake of its connection. Until the
/// attempt has the connection (`acquire`), it is a user of its own there.
const Begun = struct {
    h: *Multiplexed,
    st: *Stream,
    /// Who makes the connection, where that is not the run itself.
    dial: ?*Ways.Dial,
};

const Gathered = struct { buffer: BufferPool.Buffer, reader: Io.Reader };

/// The longest body that goes ahead of a handshake: it takes no more of what the
/// server lets come so than the others may need, and is sent at once.
const max_early_body = 16 << 10;

/// A run of `request`, checked whole before anything is sent.
pub fn init(c: *Shared, io: Io, request: Request) Error!Run {
    if (request.diagnostics) |d| d.reset();
    const url = url_mod.parse(request.url) catch |err| return switch (err) {
        error.InvalidUrl => error.InvalidUrl,
        error.UnsupportedScheme => error.UnsupportedScheme,
    };
    if (!fields.isToken(request.method.name)) return error.InvalidHeader;
    // An extended `CONNECT` names its protocol as a token, and is a `CONNECT`.
    if (request.protocol) |p| if (!request.method.eql(.connect) or !fields.isToken(p)) return error.InvalidHeader;
    for (request.headers) |h| try checkOwn(h);
    if (request.trailers != .none and request.body == .none) return error.InvalidBody;
    if (request.trailers == .fields) for (request.trailers.fields) |t| if (!fields.isToken(t.name) or !fields.mayTrail(t.name)) return error.InvalidHeader;
    for (c.options.headers) |h| {
        try checkOwn(h);
        if (isCredential(h.name)) return error.InvalidHeader;
    }
    if (c.options.user_agent) |ua| if (!fields.isFieldValue(ua)) return error.InvalidHeader;
    var deadline: ?Io.Timestamp = null;
    if (aegis.units.clampTimeout(request.timeout).toTimestamp(io)) |t| deadline = t.toClock(io, .awake).raw;
    const ascii = try asciiUrl(c, io, request.url, url);
    errdefer if (ascii.buffer.len != 0) c.context.buffers.release(io, ascii.buffer);
    const credentials = request.auth orelse try fixedAuth(c, io, ascii.url);
    if (credentials) |a| switch (a) {
        .basic => {},
        .bearer => |t| if (!wire.auth.isBearer(t)) return error.InvalidHeader,
    };
    const all = try withDefaults(c, io, request.headers);
    return .{
        .shared = c,
        .request = request,
        .method = request.method,
        .headers = all.headers,
        .headers_buffer = all.buffer,
        .credentials = credentials,
        .body = request.body,
        .url = ascii.url,
        .url_text = ascii.text,
        .url_buffer = ascii.buffer,
        .deadline = deadline,
        .redirects = request.redirects orelse c.options.redirects,
        .retries = request.retries orelse c.options.retries,
    };
}

/// Refuse a caller's field that cannot be sent, or that is uplink's to write.
fn checkOwn(h: std.http.Header) error{InvalidHeader}!void {
    h1.checkHeader(h) catch return error.InvalidHeader;
    if (isOwn(h.name)) return error.InvalidHeader;
}

/// The fields that are uplink's to write.
fn isOwn(name: []const u8) bool {
    for ([_][]const u8{ "host", "content-length", "transfer-encoding" }) |own| if (std.ascii.eqlIgnoreCase(name, own)) return true;
    return false;
}

/// Whether trailers follow the body the current attempt sends.
pub fn sendsTrailers(run: *const Run) bool {
    if (run.body == .none) return false;
    return switch (run.request.trailers) {
        .none => false,
        .fields => |list| list.len != 0,
        .after => true,
    };
}

/// The trailers, now that the body has gone.
fn trailerFields(run: *const Run, io: Io) error{InvalidHeader}![]const std.http.Header {
    const list = switch (run.request.trailers) {
        .none => &.{},
        .fields => |list| list,
        .after => |a| a.fieldsFn(a, io),
    };
    for (list) |t| {
        h1.checkHeader(t) catch return error.InvalidHeader;
        if (!fields.mayTrail(t.name)) return error.InvalidHeader;
    }
    return list;
}

/// The client's own credentials (`Shared.Options.auth`), when `url` is at the
/// origin they are for.
fn fixedAuth(c: *Shared, io: Io, url: url_mod.Url) Error!?Request.Auth {
    const fixed = c.options.auth orelse return null;
    const origin = try asciiUrl(c, io, fixed.origin, try url_mod.parse(fixed.origin));
    defer if (origin.buffer.len != 0) c.context.buffers.release(io, origin.buffer);
    return if (url_mod.sameOrigin(origin.url, url)) fixed.auth else null;
}

const AllHeaders = struct { headers: []const std.http.Header, buffer: BufferPool.Buffer = &.{} };

/// The client's fields that `own`, a request's, does not name, then `own`, in
/// a pooled buffer; `own` as it is when the client has none to add. From here
/// on the run treats all of them as the request's.
fn withDefaults(c: *Shared, io: Io, own: []const std.http.Header) std.mem.Allocator.Error!AllHeaders {
    var added: usize = 0;
    for (c.options.headers) |h| added += @intFromBool(!named(own, h.name));
    if (added == 0) return .{ .headers = own };
    const count = added + own.len;
    const buffer = try c.context.buffers.atLeast(io, count * @sizeOf(std.http.Header));
    const all = place.many(std.http.Header, buffer, 0, count);
    var at: usize = 0;
    for (c.options.headers) |h| if (!named(own, h.name)) {
        all[at] = h;
        at += 1;
    };
    @memcpy(all[at..], own);
    return .{ .headers = all, .buffer = buffer };
}

/// Give back what the run borrowed and the response did not take.
pub fn deinit(run: *Run, io: Io) void {
    run.releaseEntry(io);
    run.dropGathered(io);
    if (run.headers_buffer.len != 0) run.shared.context.buffers.release(io, run.headers_buffer);
    if (run.url_buffer.len != 0) run.shared.context.buffers.release(io, run.url_buffer);
    if (run.target_buffer.len != 0) run.shared.context.buffers.release(io, run.target_buffer);
    run.shared.context.gpa.free(run.kept_headers);
    run.dropCookie();
    run.* = undefined;
}

fn releaseEntry(run: *Run, io: Io) void {
    const e = run.origin_entry orelse return;
    run.shared.origin_auth.release(io, e);
    run.origin_entry = null;
}

/// Carry the run through from `first`, a response already read, or from a
/// new attempt, to its final response. A `first`, to a body the caller
/// wrote, is not kept by the cache.
pub fn complete(run: *Run, io: Io, first: ?Response) Error!Response {
    var pending = first;
    defer run.endRevalidating(io);
    while (true) {
        var response = if (pending) |answered| written: {
            pending = null;
            var r = answered;
            try run.arrived(io, &r);
            break :written r;
        } else (run.nextResponse(io) catch |err| {
            // Nothing the cache had answered.
            if (run.cacheable()) run.cacheSaid(.miss);
            return err;
        }) orelse continue;
        run.cacheSaid(response.cache);
        if (try run.decide(io, &response)) continue;
        return run.finish(response);
    }
}

/// The next response, from the cache or from the network through it; null when
/// both are to be asked again: after a failure that is tried again, or without
/// a condition.
fn nextResponse(run: *Run, io: Io) Error!?Response {
    if (try run.fromCache(io)) |kept| return kept;
    run.requested_at = span.calendar(io);
    var r = run.attempt(io) catch |err| {
        if (try run.retryFailure(io, err)) return null;
        if (try run.insteadOf(io, err)) |kept| {
            // The next request may be to another origin.
            run.goes_without = false;
            return kept;
        }
        return err;
    };
    try run.arrived(io, &r);
    if (run.isMisdirected(&r)) {
        r.deinit(io);
        return null;
    }
    return run.throughCache(io, r);
}

/// A response came from the network: the jar takes its cookies, which a
/// response the cache gives set when it came, and the cache drops what an
/// unsafe method's success made stale (§4.4). Released on an error.
fn arrived(run: *Run, io: Io, response: *Response) Error!void {
    errdefer response.deinit(io);
    return run.learn(io, response);
}

fn learn(run: *Run, io: Io, response: *const Response) Error!void {
    const c = run.shared;
    if (c.options.cookies) |jar| try jar.storeAll(io, run.url, &response.headers);
    // The first field alone counts (RFC 6797 §8.1).
    if (c.options.hsts) |hsts| if (run.url.secure and c.context.tls.verify == .full) if (response.headers.get("strict-transport-security")) |value| try hsts.learn(io, run.url.host, value);
    if (c.options.cache) |cache| if (!run.method.safe() and @backingInt(response.status) < 400) run.invalidate(io, cache, response);
    run.learnWays(io, response);
}

/// Take what `response` says of the ways to its origin: `Alt-Svc`, over checked
/// TLS and with no proxy between, or that the place one named is none (421, where
/// an `Alt-Svc` counts for nothing: RFC 7838 §6).
fn learnWays(run: *Run, io: Io, response: *const Response) void {
    const c = run.shared;
    if (!c.options.http3.finds()) return;
    if (viaAlternative(response)) |h| if (response.status == .misdirected_request) {
        _ = h.isFirstAnswer();
        h.retire();
        return c.ways.known.forget(io, run.url.host, run.url.port);
    };
    // One out of the cache came on no connection.
    const carrier = response.carrier orelse return;
    var peer: ?Io.net.IpAddress = null;
    const r = switch (carrier) {
        .conn => |conn| route: {
            peer = conn.peer;
            break :route &conn.route;
        },
        .stream => |s| route: {
            if (s.shared.version == .h3 and s.shared.isFirstAnswer()) c.ways.known.worked(io, run.url.host, run.url.port);
            if (s.shared.alternative.slice().len == 0) peer = s.shared.peer;
            break :route s.shared.route;
        },
    };
    if (!r.secure or r.proxy != null or c.context.tls.verify != .full or response.status == .misdirected_request) return;
    c.ways.known.learn(io, run.url.host, run.url.port, &response.headers, peer);
}

/// The connection `response` came on, where an `Alt-Svc` led to it.
fn viaAlternative(response: *const Response) ?*Multiplexed {
    const h = switch (response.carrier orelse return null) {
        .conn => return null,
        .stream => |stream| stream.shared,
    };
    return if (h.alternative.slice().len == 0) null else h;
}

/// Whether the origin itself is to be asked, as the place its `Alt-Svc` named
/// answers for it no longer: the request was not acted on, whatever its method
/// (RFC 9110 §15.5.20).
fn isMisdirected(run: *Run, response: *const Response) bool {
    if (response.status != .misdirected_request or run.was_misdirected or viaAlternative(response) == null) return false;
    run.was_misdirected = run.bodyWhole();
    return run.was_misdirected;
}

/// `complete`, of a response to a body that another task may still write: the last one,
/// whatever it says. On an error `response` stays the caller's.
pub fn settle(run: *Run, io: Io, response: *Response) Error!Response {
    try run.learn(io, response);
    run.cacheSaid(response.cache);
    return run.finish(response.*);
}

/// Hand the run's final URL to `response`.
fn finish(run: *Run, response: Response) Response {
    var r = response;
    r.url = run.url_text;
    r.url_buffer = run.url_buffer;
    run.url_buffer = &.{};
    return r;
}

fn diagnostics(run: *const Run) ?*Diagnostics {
    return run.request.diagnostics;
}

/// The route of the current URL, through the proxy the client chooses
/// for it.
pub fn route(run: *Run, io: Io) Error!Context.Route {
    const proxy = run.shared.context.proxies.forUrl(io, run.url) catch |err| return switch (err) {
        error.InvalidProxy => error.InvalidProxy,
        error.OutOfMemory => error.OutOfMemory,
    };
    var r = Context.Route.init(run.url.secure, run.url.host, run.url.port, proxy) catch return error.InvalidUrl;
    r.protocol = run.protocolFor(r);
    return r;
}

/// Which HTTP the request may go in: HTTP/2 as the client allows it, but
/// HTTP/1.1 for what only it carries — a `CONNECT` that is not an extended one,
/// an `Upgrade`, a request sent whole to an HTTP proxy. HTTP/3 where the client
/// goes by nothing else and there is a way (`Http3.prior_knowledge`).
fn protocolFor(run: *const Run, r: Context.Route) Context.Route.Protocol {
    if (run.shared.options.http3 == .prior_knowledge and run.fitsHttp3(r)) return .h3;
    const choice = run.shared.options.http2;
    // An extended `CONNECT` goes as any request that may, and a connection in
    // HTTP/1.1 refuses it.
    if (choice == .off or run.needs_http1 or run.opensTunnel() or named(run.headers, "upgrade") or absoluteForm(r)) return .http1;
    if (r.secure) return .negotiate;
    return switch (choice) {
        .prior_knowledge => .h2_prior_knowledge,
        // The switch is an answer, which comes before any other: a body that is
        // written while the answer is read has no place for it.
        .upgrade => if (run.goesBothWays()) .http1 else .h2c_upgrade,
        .off, .negotiate => .http1,
    };
}

/// Whether one task writes the body while another reads the response.
fn goesBothWays(run: *const Run) bool {
    return run.request.body == .streamed and run.request.body.streamed.both_ways;
}

/// Whether HTTP/3 has a way for the request.
fn fitsHttp3(run: *const Run, r: Context.Route) bool {
    const context = &run.shared.context;
    if (!r.secure or r.proxy != null or !context.tls.allowsTls13()) return false;
    if (context.dial.unix_socket != null or context.dial.named_pipe != null) return false;
    return !run.needs_http1 and !run.opensTunnel() and !named(run.headers, "upgrade");
}

/// Whether the request is a `CONNECT` to another host, not an extended one, whose
/// stream carries a protocol to the server itself.
fn opensTunnel(run: *const Run) bool {
    return run.method.eql(.connect) and run.request.protocol == null;
}

/// Whether requests to the current URL go to an HTTP proxy whole, as
/// absolute URLs.
fn absoluteForm(r: Context.Route) bool {
    const slot = r.proxy orelse return false;
    return !r.secure and !slot.proxy.kind.socks();
}

/// A connection for an attempt: one of its own over HTTP/1.1, or a share
/// of one in HTTP/2 or HTTP/3.
pub const Lease = struct {
    kind: Pool.Kind,
    reused: bool,

    /// The machine's own address on the connection, where that is known.
    fn from(lease: Lease) ?Io.net.IpAddress {
        return switch (lease.kind) {
            .h1 => |conn| conn.ownAddress(),
            .shared => |h| h.from,
        };
    }
};

/// Whether the request may go on `lease`: an extended `CONNECT` on a connection
/// of streams whose server's settings take one (RFC 8441 §3, RFC 9220 §3), and on
/// no other. Asked before anything of it is sent.
///
/// The settings are a connection's own: a client that found the way over HTTP/3
/// itself asks the origin over TCP where HTTP/3's server takes none, and `lease`
/// is that connection's then.
pub fn mayGoOn(run: *Run, io: Io, lease: *Lease, r: Context.Route) StreamError!void {
    if (run.request.protocol == null or try run.takesConnect(io, lease.*)) return;
    const is_http3 = lease.kind == .shared and lease.kind.shared.version == .h3;
    if (!is_http3 or !run.shared.options.http3.finds()) return error.ExtendedConnectUnsupported;
    const over_tcp = try run.acquireOn(io, &r, .asked_for);
    run.releaseFailed(io, lease.*);
    lease.* = over_tcp;
    if (!try run.takesConnect(io, lease.*)) return error.ExtendedConnectUnsupported;
}

fn takesConnect(run: *Run, io: Io, lease: Lease) StreamError!bool {
    return switch (lease.kind) {
        .h1 => false,
        .shared => |h| h.takesConnect(io, run.deadline) catch |err| return run.streamFailure(io, err),
    };
}

/// Give back a lease whose exchange failed: an HTTP/1.1 connection is
/// closed, or kept when nothing of the request went on it; a share of an
/// HTTP/2 one is returned.
pub fn releaseFailed(run: *Run, io: Io, lease: Lease) void {
    const c = run.shared;
    switch (lease.kind) {
        .h1 => |conn| receiving.release(io, &c.context, &c.pool, conn, !run.sent),
        .shared => |h| {
            run.heedEnd(io, h);
            receiving.releaseShared(io, &c.context, &c.pool, h);
        },
    }
}

/// The attempt on `h` failed, or was given up: an HTTP/3 connection that came to
/// its end without one response on it says of HTTP/3 to the origin that it does
/// not work, whoever ended it. On a machine that slept meanwhile it says nothing.
pub fn heedEnd(run: *Run, io: Io, h: *Multiplexed) void {
    const since = run.over_http3 orelse return;
    if (h.version != .h3 or h.hasAnswered() or h.usable(io) or since.sleptUntil(.now(io))) return;
    run.doubtHttp3(io);
}

/// The attempt on `st`, a stream of `h`, failed: whether `h` ever carried a
/// response, a server that is not heard any more is on no way that works. No other
/// request goes on `h` then.
pub fn heedFailure(run: *Run, io: Io, h: *Multiplexed, st: *Stream) void {
    if (st.falls_back) return run.fallBack(io, h);
    if (!st.unheard(io)) return;
    h.retire();
    const since = run.over_http3 orelse return;
    if (!since.sleptUntil(.now(io))) run.doubtHttp3(io);
}

/// The server at `h` wants the request over an earlier version: HTTP/1.1 instead of
/// HTTP/2, and TCP's instead of HTTP/3, where the client goes by more than that.
fn fallBack(run: *Run, io: Io, h: *Multiplexed) void {
    if (h.version != .h3) {
        run.needs_http1 = true;
        return;
    }
    if (run.over_http3 == null) return;
    h.retire();
    run.doubtHttp3(io);
}

/// The next attempt goes over TCP, this run's or another's; once that reaches the
/// origin, HTTP/3 rests.
fn doubtHttp3(run: *Run, io: Io) void {
    run.goes_without = true;
    run.shared.ways.known.doubt(io, run.url.host, run.url.port);
}

/// A connection for the request on `r`: one that is there and still looks
/// alive, or a new one, waiting for one while the route is at its limit. A client
/// that finds the ways to an origin itself goes over HTTP/3 where there is one.
pub fn acquire(run: *Run, io: Io, r: Context.Route) Error!Lease {
    if (run.shared.options.http3.finds() and run.fitsHttp3(r)) {
        const lease = try run.acquireEither(io, &r);
        if (lease.kind == .shared and lease.kind.shared.version == .h3) run.over_http3 = .now(io);
        return lease;
    }
    if (r.protocol == .h3 and run.body == .source and run.goesEarly()) {
        // Before the room for a connection is the run's, as others wait for that one.
        if (try run.takeOpen(io, &r, .kept)) |lease| return lease;
        try run.gather(io);
    }
    return run.acquireOn(io, &r, .asked_for);
}

/// A connection to the origin of `r`, over HTTP/3 or on `r` itself, as
/// docs/design.md has it ("How a client comes to HTTP/3").
fn acquireEither(run: *Run, io: Io, r: *const Context.Route) Error!Lease {
    const c = run.shared;
    const ways = &c.ways;
    var quic = r.*;
    quic.protocol = .h3;
    const goes_without = run.goes_without;
    run.goes_without = false;
    if (!goes_without) if (try run.takeOpen(io, &quic, .kept)) |lease| return lease;
    const known = ways.known.of(io, r.host(), r.port);
    const is_doubted = goes_without or known.is_doubted;
    if (is_doubted or known.rests) {
        const lease = run.acquireOn(io, r, .asked_for) catch |err| {
            // These say nothing of the way.
            if (is_doubted and err != error.Canceled and err != error.OutOfMemory) ways.known.undoubt(io, r.host(), r.port);
            return err;
        };
        if (is_doubted) {
            ways.known.failed(io, r.host(), r.port, lease.from());
        } else if (!lease.reused) if (lease.from()) |from| ways.known.reached(io, r.host(), r.port, from);
        return lease;
    }
    if (known.came_to_nothing) return run.acquireOn(io, r, .asked_for);
    const means: Ways.Means = .{ .engine = c.options.http3.engine().?, .kept = &c.engine_kept, .context = &c.context, .pool = &c.pool }; // one that finds has one
    const is_guessed = c.options.http3 == .race;
    // TCP is there: the request goes at once, and HTTP/3 is for those to come.
    if (try run.takeOpen(io, r, .kept)) |lease| {
        if (known.said != null or is_guessed) if (ways.begin(io, means, &quic, .{ .said = known.said, .is_guessed = is_guessed })) |d| {
            ways.wentWithout(io, d, lease.from());
            ways.leave(io, &c.pool, d);
        };
        return lease;
    }
    try run.gather(io);
    if (run.diagnostics()) |d| d.stage = .connect;
    if (ways.join(io, &quic)) |d| return run.acquireBeside(io, r, &quic, d, .asked_for);
    var binding = try run.serviceRecords(io, r);
    defer if (binding) |*b| b.deinit(c.context.gpa);
    const records: dial.Https.Records = .{ .given = if (binding) |*b| b else null };
    const d = ways.begin(io, means, &quic, .{ .said = known.said, .records = records, .is_guessed = is_guessed, .is_early = run.goesEarly() }) orelse return run.acquireOn(io, r, records);
    return run.acquireBeside(io, r, &quic, d, records);
}

/// The HTTPS records of the origin of `r`, which say whether it answers over
/// HTTP/3: null for none, and where the resolver reads none.
fn serviceRecords(run: *Run, io: Io, r: *const Context.Route) Error!?Resolver.Binding {
    const context = &run.shared.context;
    const resolver = context.resolve();
    if (!resolver.readsServices()) return null;
    const now = Io.Clock.awake.now(io);
    const connect_by: ?Io.Timestamp = if (context.timeouts.connect) |limit| span.after(now, limit) else null;
    const by = span.nearer(connect_by, run.deadline);
    const limit: ?Io.Duration = if (by) |t| now.durationTo(t) else null;
    defer run.records_took = span.since(io, now);
    return dial.records(context.gpa, io, r.host(), r.port, .{ .resolver = resolver, .timeout = limit }) catch |err| switch (err) {
        error.TimedOut => {
            if (run.diagnostics()) |d| d.timeout = if (run.deadline != null and span.order(by.?, run.deadline.?) == .eq) .deadline else .connect;
            return error.TimedOut;
        },
        error.InvalidHostName => error.InvalidUrl,
        else => |e| e,
    };
}

/// A connection to an origin that `d` is being made to over HTTP/3, on `quic`:
/// that one where it is there in its time, or before TCP's, on `r`, which is
/// tried beside it then. Gives `d` back.
fn acquireBeside(run: *Run, io: Io, r: *const Context.Route, quic: *const Context.Route, d: *Ways.Dial, records: dial.Https.Records) Error!Lease {
    const c = run.shared;
    defer c.ways.leave(io, &c.pool, d);
    if (run.goesEarly()) if (try c.ways.goesAhead(io, d, span.nearer(d.tcp_at, run.deadline))) |h| {
        if (!run.goAhead(io, h, d)) c.ways.giveBack(io, &c.pool, d, h);
    };
    errdefer run.dropBegun(io);
    const lease = try run.acquireFirst(io, r, quic, d, records);
    if (run.begun) |b| if (lease.kind != .shared or lease.kind.shared != b.h) run.dropBegun(io);
    return lease;
}

fn acquireFirst(run: *Run, io: Io, r: *const Context.Route, quic: *const Context.Route, d: *Ways.Dial, records: dial.Https.Records) Error!Lease {
    const c = run.shared;
    if (!try c.ways.wait(io, d, span.nearer(d.tcp_at, run.deadline))) return run.race(io, r, quic, d, records);
    if (try run.takeMade(io, quic, d)) |lease| return lease;
    const lease = try run.acquireOn(io, r, records);
    c.ways.wentWithout(io, d, lease.from());
    return lease;
}

/// The first there is of `d`'s connection and one on `r`. Where TCP fails, `d`
/// has its time, and where both do, TCP's failure is told. The loser over TCP is
/// given up; `d` goes on by itself, for the requests to come.
fn race(run: *Run, io: Io, r: *const Context.Route, quic: *const Context.Route, d: *Ways.Dial, records: dial.Https.Records) Error!Lease {
    const c = run.shared;
    const Leg = union(enum) {
        tcp: Error!Lease,
        quic: Io.Cancelable!bool,
    };
    var buffer: [2]Leg = undefined;
    var legs: Io.Select(Leg) = .init(io, &buffer);
    var by_quic = false;
    defer {
        while (legs.cancel()) |late| switch (late) {
            // One that came too late serves the next request.
            .tcp => |result| if (result catch null) |lease| run.releaseFailed(io, lease),
            .quic => {},
        };
        // What TCP met is no part of what this request came to.
        if (by_quic) if (run.diagnostics()) |x| x.forgive();
    }
    var failure: ?Error = null;
    var is_over = false;
    const runs = runs: {
        legs.concurrent(.quic, Ways.wait, .{ &c.ways, io, d, run.deadline }) catch break :runs false;
        legs.concurrent(.tcp, acquireOn, .{ run, io, r, records }) catch break :runs false;
        break :runs true;
    };
    // Without a task to spare TCP is not raced.
    if (!runs) {
        const lease = try run.acquireOn(io, r, records);
        c.ways.wentWithout(io, d, lease.from());
        return lease;
    }
    while (true) switch (try legs.await()) {
        .tcp => |result| {
            const lease = result catch |err| {
                // These are this task's own, or this machine's.
                if (is_over or err == error.Canceled or err == error.OutOfMemory) return err;
                failure = err;
                continue;
            };
            c.ways.wentWithout(io, d, lease.from());
            return lease;
        },
        .quic => |over| {
            _ = try over;
            is_over = true;
            if (try run.takeMade(io, quic, d)) |lease| {
                by_quic = true;
                return lease;
            }
            if (failure) |err| return err;
        },
    };
}

/// The connection `d` came to: the one the request went ahead on, or the pool's.
fn takeMade(run: *Run, io: Io, quic: *const Context.Route, d: *Ways.Dial) Error!?Lease {
    const c = run.shared;
    if (run.begun) |b| if (c.ways.takeOver(io, d, b.h)) {
        _ = c.context.counters.in_use.fetchAddWrapping(.fromRaw(1), .monotonic);
        return .{ .kind = .{ .shared = b.h }, .reused = false };
    };
    return run.takeOpen(io, quic, .made);
}

/// Whether the request may go ahead of the handshake of a connection that is made
/// for it: its caller said so, it did not yet, and all of it can go at once and
/// again.
fn goesEarly(run: *const Run) bool {
    if (!run.request.early or run.early_spent or run.shared.context.tls.resumption == null) return false;
    if (run.request.protocol != null or run.request.expect_continue or run.sendsTrailers()) return false;
    const length: ?u64 = switch (run.body) {
        .none => 0,
        .bytes => |b| b.len,
        .source => |s| s.length,
        .reader, .streamed => null,
    };
    return if (length) |n| n <= max_early_body else false;
}

/// Read the body of a request that may go ahead of a handshake, where a source gives
/// it. That takes as long as the source likes, and may fail or be canceled, which ends
/// the run: it is not to happen where others wait for the connection, nor where TCP
/// is to be tried meanwhile.
fn gather(run: *Run, io: Io) Error!void {
    if (run.body != .source or run.gathered != null or !run.goesEarly()) return;
    const buffers = &run.shared.context.buffers;
    const source = run.body.source;
    const len: usize = @intCast(source.length.?); // safe: `goesEarly` found it known and short
    const buffer = try buffers.atLeast(io, len);
    errdefer buffers.release(io, buffer);
    const reader = try source.openFn(source, io);
    defer source.closeFn(source, io);
    const got = reader.readSliceShort(buffer[0..len]) catch return error.BodyReadFailed;
    if (got != len) return error.BodyIncomplete;
    run.gathered = .{ .buffer = buffer, .reader = .fixed(buffer[0..len]) };
}

fn dropGathered(run: *Run, io: Io) void {
    const gathered = run.gathered orelse return;
    run.gathered = null;
    run.shared.context.buffers.release(io, gathered.buffer);
}

/// Send the request on `h`, whose handshake is under way: whether it went. The use
/// of `h` its caller has is the request's then. Where it did not, it goes after the
/// handshake, which says why it cannot, if so.
fn goAhead(run: *Run, io: Io, h: *Multiplexed, d: ?*Ways.Dial) bool {
    run.early_spent = true;
    const st = run.sendAhead(io, h) catch |err| {
        if (err == error.Canceled) io.recancel();
        return false;
    };
    run.begun = .{ .h = h, .st = st, .dial = d };
    return true;
}

/// The request goes whole or not at all: nothing is waited for here.
fn sendAhead(run: *Run, io: Io, h: *Multiplexed) StreamError!*Stream {
    const body: []const u8 = switch (run.body) {
        .bytes => |b| b,
        .source => if (run.gathered) |*g| g.reader.buffered() else return error.Refused,
        .none, .reader, .streamed => "",
    };
    defer run.dropGathered(io);
    try run.prepareAttempt(io);
    run.sent = true;
    return run.openStream(io, h, run.streamLength(), true, .{ .early = body });
}

/// Give up the request that went ahead, for another that goes.
fn dropBegun(run: *Run, io: Io) void {
    const c = run.shared;
    const b = run.begun orelse return;
    run.begun = null;
    b.st.finish(io);
    if (b.dial) |d| c.ways.giveBack(io, &c.pool, d, b.h) else c.pool.unshare(io, b.h);
}

/// The run as one that has a request to go ahead on the connection it opens itself.
const Ahead = struct {
    early: Engine.Early = .{ .givenFn = given, .takenBackFn = takenBack },
    run: *Run,

    fn given(e: *Engine.Early, io: Io, h: *Multiplexed) void {
        const a: *Ahead = @alignCast(@fieldParentPtr("early", e)); // safe: this function is installed only on an Ahead's field
        _ = h.users.fetchAddWrapping(.fromRaw(1), .monotonic);
        // The engine is a user still, so this is not the last.
        if (!a.run.goAhead(io, h, null)) _ = h.users.fetchSubWrapping(.fromRaw(1), .monotonic);
    }

    fn takenBack(e: *Engine.Early, io: Io, h: *Multiplexed) void {
        const a: *Ahead = @alignCast(@fieldParentPtr("early", e)); // safe: as above
        const b = a.run.begun orelse return;
        a.run.begun = null;
        b.st.finish(io);
        _ = h.users.fetchSubWrapping(.fromRaw(1), .monotonic);
    }
};

/// Whether a connection was there before the request, or was made for it.
const Found = enum { kept, made };

/// A connection on `r` that is there and still looks alive; null for none. It
/// makes none, and waits for none.
fn takeOpen(run: *Run, io: Io, r: *const Context.Route, how: Found) Error!?Lease {
    while (run.shared.pool.look(io, r)) |found| if (try run.take(io, r, found, how)) |lease| return lease;
    return null;
}

/// Use the connection the pool found; null for one past its time or whose
/// server is gone, which is closed.
fn take(run: *Run, io: Io, r: *const Context.Route, found: Pool.Acquired, how: Found) Error!?Lease {
    const c = run.shared;
    const kind: Pool.Kind = switch (found) {
        .open, .dial => aegis.assert.never("the room for a connection is none"),
        .expired => |k| {
            c.pool.close(io, k);
            return null;
        },
        .shared => |h| shared: {
            const alive = h.alive(io, run.deadline) catch {
                c.pool.unshare(io, h);
                return error.Canceled;
            };
            if (!alive) {
                // Closed with its last exchange, this one or another.
                c.pool.unshare(io, h);
                return null;
            }
            break :shared .{ .shared = h };
        },
        .idle => |k| idle: {
            // Only HTTP/1.1 connections are kept idle.
            const conn = k.h1;
            conn.unpark(io, run.diagnostics(), run.deadline) catch {
                c.pool.close(io, .{ .h1 = conn });
                return error.OutOfMemory;
            };
            const alive = conn.alive(io) catch {
                c.pool.close(io, .{ .h1 = conn });
                return error.Canceled;
            };
            if (!alive) {
                c.pool.close(io, .{ .h1 = conn });
                return null;
            }
            break :idle .{ .h1 = conn };
        },
    };
    _ = c.context.counters.in_use.fetchAddWrapping(.fromRaw(1), .monotonic);
    if (how == .kept) if (c.context.observer) |o| o.emit(.{ .reused = .{ .host = r.host(), .port = r.port } });
    return .{ .kind = kind, .reused = how == .kept };
}

/// A connection on `r` and no other: one that is there, or a new one, dialed by
/// `records` where the origin has some.
fn acquireOn(run: *Run, io: Io, r: *const Context.Route, records: dial.Https.Records) Error!Lease {
    const c = run.shared;
    const d = run.diagnostics();
    while (true) {
        var waited = false;
        if (d) |x| x.stage = .wait;
        const got = c.pool.acquire(io, r, run.deadline, &waited) catch |err| return switch (err) {
            error.TimedOut => {
                if (d) |x| x.timeout = .deadline;
                return error.TimedOut;
            },
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
        };
        switch (got) {
            .open, .dial => return run.openNew(io, r, got == .dial, records),
            .expired, .shared, .idle => if (try run.take(io, r, got, .kept)) |lease| return lease,
        }
    }
}

/// A new connection on `r`, whose room the pool gave. Where it `is_awaited`,
/// others wait for it, whatever becomes of it.
fn openNew(run: *Run, io: Io, r: *const Context.Route, is_awaited: bool, records: dial.Https.Records) Error!Lease {
    const c = run.shared;
    const d = run.diagnostics();
    errdefer if (is_awaited) c.pool.dialed(io, r, .failed);
    if (r.protocol == .h3) {
        const lease = try run.connectHttp3(io, r, .{ .diagnostics = d, .deadline = run.deadline });
        if (is_awaited) c.pool.dialed(io, r, .shared);
        return lease;
    }
    const options: Connection.OpenOptions = .{ .diagnostics = d, .deadline = run.deadline, .records = records, .records_took = if (records == .given) run.records_took else .zero };
    const opened = if (H2Tunnel.serves(r.*)) H2Tunnel.open(&c.context, io, r.*, options) else Connection.open(&c.context, io, r.*, options);
    const conn = opened catch |err| {
        c.pool.closed(io, r);
        return switch (err) {
            error.InvalidHostName => error.InvalidUrl,
            else => |e| e,
        };
    };
    _ = c.context.counters.in_use.fetchAddWrapping(.fromRaw(1), .monotonic);
    if (!conn.speaksH2()) {
        if (is_awaited) c.pool.dialed(io, r, .alone);
        return .{ .kind = .{ .h1 = conn }, .reused = false };
    }
    const lease = try run.multiplex(io, conn);
    if (is_awaited) c.pool.dialed(io, r, .shared);
    return lease;
}

/// A new connection to `r` over HTTP/3, shared as `share` does.
fn connectHttp3(run: *Run, io: Io, r: *const Context.Route, options: Engine.Options) Error!Lease {
    const c = run.shared;
    const engine = c.options.http3.engine().?; // no other client has such a route
    var ahead: Ahead = .{ .run = run };
    var with = options;
    if (run.goesEarly()) with.early = &ahead.early;
    const h = engine.connect(&c.engine_kept, &c.context, io, r, with) catch |err| {
        c.pool.closed(io, r);
        return switch (err) {
            error.InvalidHostName => error.InvalidUrl,
            error.SocketFailed => error.ConnectionFailed,
            else => |e| e,
        };
    };
    _ = c.context.counters.in_use.fetchAddWrapping(.fromRaw(1), .monotonic);
    errdefer run.dropBegun(io);
    const lease = try run.share(io, h);
    // From here on it is on the attempt's own share.
    if (run.begun) |b| if (lease.kind.shared == b.h) c.pool.unshare(io, b.h) else run.dropBegun(io);
    return lease;
}

/// Speak HTTP/2 on `conn`, just opened, and `share` it.
fn multiplex(run: *Run, io: Io, conn: *Connection) Error!Lease {
    const c = run.shared;
    const h = H2.create(&c.context, io, conn) catch |err| {
        _ = c.context.counters.in_use.fetchSubWrapping(.fromRaw(1), .monotonic);
        c.pool.close(io, .{ .h1 = conn });
        return err;
    };
    h.users.store(.fromRaw(1), .monotonic);
    return run.share(io, h);
}

/// Share `h`, just opened, with one user and counted in use, with the route's
/// other exchanges; or, when another exchange's dial was first and its connection
/// has room, share that one and give `h` up.
fn share(run: *Run, io: Io, h: *Multiplexed) Error!Lease {
    const c = run.shared;
    errdefer {
        _ = c.context.counters.in_use.fetchSubWrapping(.fromRaw(1), .monotonic);
        c.pool.unshare(io, h);
    }
    while (try c.pool.offer(io, h)) |other| {
        const alive = other.alive(io, run.deadline) catch |err| {
            c.pool.unshare(io, other);
            return err;
        };
        if (alive) {
            c.pool.unshare(io, h);
            return .{ .kind = .{ .shared = other }, .reused = true };
        }
        // Closed with its last exchange, this one or another.
        c.pool.unshare(io, other);
    }
    return .{ .kind = .{ .shared = h }, .reused = false };
}

/// One attempt: a connection, the request on it, the response's head. A
/// kept connection that fails before a byte of the response comes back is
/// replaced once, when the request can go again and its retries cover a
/// failed connection; a request an HTTP/2 server refused unprocessed goes
/// again on another connection, while its body is whole, the last time over TCP
/// where the client finds the ways to an origin itself. One it wants over HTTP/1.1
/// goes so.
fn attempt(run: *Run, io: Io) Error!Response {
    const c = run.shared;
    var r = if (run.stays) run.through.? else try run.route(io);
    run.stays = false;
    run.through = r;
    var resent = false;
    var refusals: u8 = 0;
    while (true) {
        var lease = try run.acquireAgain(io, &r, refusals);
        const result: StreamError!Response = result: {
            run.mayGoOn(io, &lease, r) catch |err| break :result err;
            break :result switch (lease.kind) {
                .h1 => run.exchange(io, &lease, r),
                .shared => |h| run.exchangeStream(io, h),
            };
        };
        const response = result catch |failure| {
            run.releaseFailed(io, lease);
            const err = switch (failure) {
                error.Refused => {
                    const goes_again = run.goesAgain(&r, &refusals);
                    run.through = r;
                    if (goes_again and run.bodyWhole()) continue;
                    return error.ConnectionFailed;
                },
                else => |e| e,
            };
            // The server may have acted on what it did not answer.
            const replayable = run.mayRepeat() and run.body.replayable();
            if (err == error.ConnectionFailed and run.retries.connection and lease.reused and !resent and !run.progress and replayable) {
                resent = true;
                continue;
            }
            return err;
        };
        if (lease.reused) sync.bump(&c.context.counters.reused);
        return response;
    }
}

/// A connection for an attempt on `r`, after `refusals` others that a server refused.
pub fn acquireAgain(run: *Run, io: Io, r: *const Context.Route, refusals: u8) Error!Lease {
    run.sent = false;
    run.progress = false;
    run.over_http3 = null;
    run.went_early = false;
    run.releaseEntry(io);
    return if (refusals < max_refusals - 1) run.acquire(io, r.*) else run.acquireOn(io, r, .asked_for);
}

/// A server refused the request unprocessed, one more of `refusals`: whether it is
/// asked again, on `r` as that is to be then.
pub fn goesAgain(run: *const Run, r: *Context.Route, refusals: *u8) bool {
    refusals.* += 1;
    if (run.needs_http1) r.protocol = .http1;
    return refusals.* < max_refusals;
}

/// Whether the server may act on the request twice, as one that failed may
/// have been acted on: its method says so, or its caller.
fn mayRepeat(run: *const Run) bool {
    return run.request.idempotent or run.request.early or run.method.idempotent();
}

/// Whether the whole body is still there to send: bytes and a source always,
/// a reader's until some of it was taken.
fn bodyWhole(run: *const Run) bool {
    return switch (run.body) {
        .none, .bytes, .source => true,
        .reader => !run.body_taken,
        .streamed => false,
    };
}

/// Requests an HTTP/2 server refuses unprocessed are sent again, on
/// another connection, this many times in all.
const max_refusals = 3;

/// A body read as it is sent: where from, and how long it is.
const Incoming = struct { reader: *Io.Reader, length: ?u64 };

/// The body to read for this attempt, a source's opened for it where it was not
/// gathered; null for one that is not read. `closeBody` follows.
fn openBody(run: *Run, io: Io) Error!?Incoming {
    return switch (run.body) {
        .none, .bytes, .streamed => null,
        .reader => |rd| .{ .reader = rd.reader, .length = rd.length },
        .source => |s| .{ .reader = if (run.gathered) |*g| &g.reader else try s.openFn(s, io), .length = s.length },
    };
}

fn closeBody(run: *Run, io: Io) void {
    if (run.gathered != null) return run.dropGathered(io);
    if (run.body == .source) run.body.source.closeFn(run.body.source, io);
}

/// Write the request on `conn` and read its response's head.
fn exchange(run: *Run, io: Io, lease: *Lease, r: Context.Route) StreamError!Response {
    const conn = lease.kind.h1;
    // A body with a trailer goes in chunks: nothing else has a place for one.
    const framing: h1.Framing = if (run.sendsTrailers()) .chunked else switch (run.body) {
        .none => if (run.method.eql(.post) or run.method.eql(.put) or run.method.eql(.patch)) .{ .length = 0 } else .none,
        .bytes => |b| .{ .length = b.len },
        .reader => |rd| if (rd.length) |n| .{ .length = n } else .chunked,
        .source => |s| if (s.length) |n| .{ .length = n } else .chunked,
        .streamed => unreachable, // unreachable: a body the caller writes goes through `begin`
    };
    const has_body = switch (framing) {
        .length => |n| n != 0,
        .chunked => true,
        .none, .until_close => false,
    };
    // curl asks no `100-continue` of a request that asks to upgrade.
    const expect = run.request.expect_continue and has_body and r.protocol != .h2c_upgrade;
    const incoming = try run.openBody(io);
    defer run.closeBody(io);
    try run.prepareAttempt(io);
    if (run.diagnostics()) |d| d.stage = .write;
    run.sent = true;
    run.writeHead(io, conn, r, framing, expect) catch return conn.writeError();
    if (expect) {
        conn.flush() catch return conn.writeError();
        if (try run.awaitContinue(io, conn)) |refused| return refused;
    }
    if (has_body) conn.heedAnswer();
    // An answer that began is progress, one the write's failure cut short too.
    errdefer run.progress = run.progress or (has_body and conn.heard);
    if (incoming) |in| try run.writeReader(io, conn, in, framing);
    if (run.body == .bytes) {
        if (framing == .chunked) {
            var whole: Io.Reader = .fixed(run.body.bytes);
            try run.writeReader(io, conn, .{ .reader = &whole, .length = run.body.bytes.len }, framing);
        } else conn.writer().writeAll(run.body.bytes) catch return conn.writeError();
    }
    conn.flush() catch return conn.writeError();
    conn.bodyOver();
    var response = try run.receive(io, conn, false);
    if (!switches(r, &response)) return response;
    return run.switchToH2(io, &response, lease);
}

/// Whether `response` is the 101 that switches a request's connection to
/// HTTP/2: the request asked (`h2c_upgrade`), and the server named `h2c`.
pub fn switches(r: Context.Route, response: *const Response) bool {
    if (r.protocol != .h2c_upgrade or response.status != .switching_protocols) return false;
    const upgrade = response.headers.get("upgrade") orelse return false;
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, upgrade, " \t"), "h2c");
}

/// After the 101 to the request's `Upgrade: h2c`: the connection goes on in
/// HTTP/2, shared, and the request's response comes on stream 1. `lease`
/// follows the connection: a share of the HTTP/2 one once it is made, the
/// HTTP/1.1 one still while it is not.
pub fn switchToH2(run: *Run, io: Io, switched: *Response, lease: *Lease) StreamError!Response {
    const c = run.shared;
    const conn = (switched.upgrade(io) catch aegis.assert.never("`switches` took a 101 whose body nobody read")).carrier.conn;
    switched.deinit(io);
    // The upgrade took the exchange's own off it: it goes on.
    conn.deadline = run.deadline;
    conn.diagnostics = run.diagnostics();
    const up = try H2.upgraded(&c.context, io, conn, run.method.eql(.head));
    // Nobody else reads the connection before it is shared.
    up.stream.hears = run.request.interim != null;
    const m = &up.h2.base;
    m.users.store(.fromRaw(1), .monotonic);
    c.pool.share(io, m) catch {
        up.h2.abandon();
        return error.OutOfMemory;
    };
    lease.kind = .{ .shared = m };
    // Until the response holds it, the stream is the run's to finish.
    errdefer up.stream.finish(io);
    return run.receiveStream(io, m, up.stream);
}

/// Errors from an exchange on a stream: `Refused` when the server took
/// none of it, and it may go again.
pub const StreamError = Error || error{Refused};

/// The exchange as a stream of `h`: the head as fields, the body as data,
/// the response's head read.
fn exchangeStream(run: *Run, io: Io, h: *Multiplexed) StreamError!Response {
    if (try run.hearAhead(io, h)) |response| return response;
    const has_body = run.hasBody();
    const expect = run.request.expect_continue and has_body;
    const incoming = try run.openBody(io);
    defer run.closeBody(io);
    try run.prepareAttempt(io);
    if (run.diagnostics()) |d| d.stage = .write;
    run.sent = true;
    // A tunnel's stream stays open for what it carries.
    const st = try run.openStream(io, h, run.streamLength(), !has_body and run.request.protocol == null, if (expect) .expects else .plain);
    errdefer run.gaveUp(io, h, st);
    if (expect) if (try run.awaitContinueStream(io, h, st)) |refused| return refused;
    // Sent whole or answered before that: the response comes next.
    if (has_body) try run.sendWhole(io, st, incoming);
    return run.receiveStream(io, h, st);
}

/// The response to the request that went ahead of the handshake of `h`. Null where
/// none did, and where the server took nothing of it: it goes on `h` then as it
/// would have.
fn hearAhead(run: *Run, io: Io, h: *Multiplexed) StreamError!?Response {
    const b = run.begun orelse return null;
    run.begun = null;
    aegis.assert.invariant(b.h == h, "an attempt's connection is the one its request went ahead on");
    run.sent = true;
    run.went_early = true;
    return run.receiveStream(io, h, b.st) catch |err| {
        // What the server wants over another version goes on no stream of this one.
        const falls_back = b.st.falls_back;
        run.gaveUp(io, h, b.st);
        if (err != error.Refused or falls_back or !run.bodyWhole()) return err;
        run.went_early = false;
        run.progress = false;
        return null;
    };
}

/// The length a stream's head declares of the body; null for none, and for one
/// that is not known.
fn streamLength(run: *const Run) ?u64 {
    return switch (run.body) {
        .none => if (run.method.eql(.post) or run.method.eql(.put) or run.method.eql(.patch)) 0 else null,
        .bytes => |b| b.len,
        .reader => |rd| rd.length,
        .source => |s| s.length,
        .streamed => unreachable, // unreachable: a body the caller writes goes through `begin`
    };
}

/// Whether anything follows a stream's head.
fn hasBody(run: *const Run) bool {
    return run.sendsTrailers() or switch (run.body) {
        .none => false,
        .bytes => |b| b.len != 0,
        .reader => |rd| rd.length != 0,
        .source => |s| s.length != 0,
        .streamed => unreachable, // unreachable: as above
    };
}

/// Send the body, and what follows it, on `st`: whole, or until it is answered.
fn sendWhole(run: *Run, io: Io, st: *Stream, incoming: ?Incoming) StreamError!void {
    if (incoming) |in| return run.sendReader(io, st, in.reader, in.length);
    const more = run.sendsTrailers();
    if (try run.sendData(io, st, run.body.bytes, !more) == .whole and more) try run.endData(io, st);
}

/// The exchange on `st`, a stream of `h`, failed.
fn gaveUp(run: *Run, io: Io, h: *Multiplexed, st: *Stream) void {
    run.heedFailure(io, h, st);
    // As over HTTP/1.1, an answer that began is progress, a malformed one too.
    run.progress = run.progress or st.heard(io);
    st.finish(io);
}

/// How a request's stream begins.
pub const Opening = union(enum) {
    plain,
    /// With `Expect: 100-continue`.
    expects,
    /// Ahead of the connection's handshake, with this as its whole body.
    early: []const u8,
};

/// Open the request's stream on `h`: its head as fields, the
/// pseudo-fields first, then the fields HTTP/1.1 would write, less those
/// of a connection's own; `end_stream` when nothing is to follow this.
pub fn openStream(run: *Run, io: Io, h: *Multiplexed, length: ?u64, end_stream: bool, how: Opening) StreamError!*Stream {
    const c = run.shared;
    const buffer = try c.context.buffers.acquire(io, .large);
    defer c.context.buffers.release(io, buffer);
    var w: Io.Writer = .fixed(buffer);
    var list: [max_fields]hpack.Field = undefined;
    const r = h.route.*;
    run.url.writeAuthority(&w, false) catch return error.InvalidHeader;
    const authority_end = w.end;
    run.url.writeTarget(&w) catch return error.InvalidHeader;
    const target = buffer[authority_end..w.end];
    const opening: message.Pseudo = .{
        .method = run.method.name,
        .scheme = if (r.secure) "https" else "http",
        .authority = buffer[0..authority_end],
        .path = if (target.len == 0) "/" else target,
        .protocol = run.request.protocol,
    };
    const pseudo = opening.put(&list) catch return error.InvalidHeader;
    const lines_start = w.end;
    const framing: h1.Framing = if (length) |n| .{ .length = n } else .none;
    run.writeFields(io, &w, r, false, framing, how == .expects) catch return error.InvalidHeader;
    const alternative = h.alternative.slice();
    if (alternative.len != 0 and !named(run.headers, "alt-used")) h1.writeField(&w, .{ .name = "Alt-Used", .value = alternative }) catch return error.InvalidHeader;
    const n = message.appendLines(&list, pseudo, buffer[lines_start..w.end]) catch return error.InvalidHeader;
    for (list[pseudo..n]) |*f| f.never_index = isCredential(f.name);
    message.neverIndex(list[0..n], run.request.never_index);
    return h.open(io, list[0..n], .{ .end_stream = end_stream, .head = run.method.eql(.head), .early = if (how == .early) how.early else null, .hears = run.request.interim != null, .deadline = run.deadline }) catch |err| switch (err) {
        error.HeadTooLarge => error.InvalidHeader,
        else => |e| run.streamFailure(io, e),
    };
}

/// A run's error where nothing can go again: a refusal is a failed
/// connection, as a body the caller streamed cannot be sent twice.
pub fn noRefusal(err: StreamError) Error {
    return switch (err) {
        error.Refused => error.ConnectionFailed,
        else => |e| e,
    };
}

/// The most fields a request sends on a stream.
const max_fields = 256;

/// What a stream's failure means for the run.
pub fn streamFailure(run: *Run, io: Io, err: Stream.Error) StreamError {
    return switch (err) {
        error.TimedOut => {
            if (run.diagnostics()) |d| d.timeout = if (run.deadline) |t| (if (!span.before(Io.Clock.awake.now(io), t)) .deadline else .activity) else .activity;
            return error.TimedOut;
        },
        else => |e| namedFailure(e),
    };
}

/// `streamFailure`, of a write: beside a task that reads, the exchange's details are
/// that one's.
pub fn sendFailure(run: *Run, io: Io, err: Stream.Error) StreamError {
    return if (run.goesBothWays()) namedFailure(err) else run.streamFailure(io, err);
}

fn namedFailure(err: Stream.Error) StreamError {
    return switch (err) {
        error.TimedOut => error.TimedOut,
        error.Refused => error.Refused,
        error.ConnectionFailed => error.ConnectionFailed,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.TlsFailed => error.TlsFailed,
        error.ClientCertificateRejected => error.ClientCertificateRejected,
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
    };
}

/// Send `bytes` of the body on `st`, unless the server answered without
/// them.
pub fn sendData(run: *Run, io: Io, st: *Stream, bytes: []const u8, end_stream: bool) StreamError!Stream.Sent {
    return st.sendBody(io, bytes, end_stream, run.deadline) catch |err| return run.sendFailure(io, err);
}

/// A body from a reader, as data: exactly `length` bytes, or to its end, each
/// piece as it comes then; less when the server answers without the rest.
fn sendReader(run: *Run, io: Io, st: *Stream, source: *Io.Reader, length: ?u64) StreamError!void {
    const pooled = try run.shared.context.buffers.acquire(io, .record);
    defer run.shared.context.buffers.release(io, pooled);
    const buffer = pooled[0..Stream.frame_data];
    var left = length;
    while (true) {
        const want: usize = if (left) |n| @min(n, buffer.len) else buffer.len;
        if (want == 0) return run.endData(io, st);
        const got = (if (left == null) readSome(source, buffer) else source.readSliceShort(buffer[0..want])) catch return error.BodyReadFailed;
        if (got == 0) {
            if (left != null) return error.BodyIncomplete;
            return run.endData(io, st);
        }
        run.body_taken = true;
        if (left) |*n| n.* -= got;
        if (try run.sendData(io, st, buffer[0..got], false) == .answered) return;
    }
}

/// What `source` has now, or gives next: how much, 0 at its end.
fn readSome(source: *Io.Reader, into: []u8) error{ReadFailed}!usize {
    while (true) {
        const held = source.buffered();
        if (held.len != 0) {
            const n = @min(held.len, into.len);
            @memcpy(into[0..n], held[0..n]);
            source.toss(n);
            return n;
        }
        var parts: [1][]u8 = .{into};
        const n = source.readVec(&parts) catch |err| return switch (err) {
            error.EndOfStream => 0,
            error.ReadFailed => |e| e,
        };
        if (n != 0) return n;
    }
}

/// End the body on `st`, unless the server answered before its end.
pub fn endData(run: *Run, io: Io, st: *Stream) StreamError!void {
    const trailers = if (run.sendsTrailers()) try run.trailerFields(io) else &.{};
    if (trailers.len == 0) {
        // Sent, or answered before the body's end: the response says which.
        _ = try run.sendData(io, st, "", true);
        return;
    }
    const buffers = &run.shared.context.buffers;
    const buffer = try buffers.acquire(io, .large);
    defer buffers.release(io, buffer);
    var w: Io.Writer = .fixed(buffer);
    for (trailers) |t| h1.writeField(&w, t) catch return error.InvalidHeader;
    var list: [max_fields]hpack.Field = undefined;
    const n = message.appendLines(&list, 0, w.buffered()) catch return error.InvalidHeader;
    message.neverIndex(list[0..n], if (run.request.trailers == .after) run.request.trailers.after.never_index else run.request.never_index);
    st.sendTrailers(io, list[0..n]) catch |err| return switch (err) {
        error.HeadTooLarge => error.InvalidHeader,
        else => |e| run.sendFailure(io, e),
    };
}

/// After a head that asked `Expect: 100-continue` on `st`: null to send
/// the body — an interim head came, or nothing in time; else the server's
/// final answer, and the body is never sent.
pub fn awaitContinueStream(run: *Run, io: Io, h: *Multiplexed, st: *Stream) StreamError!?Response {
    const until = span.after(Io.Clock.awake.now(io), run.shared.options.expect_continue_timeout);
    st.awaitInterim(io, until) catch |err| return run.streamFailure(io, err);
    if (st.status == null) return null;
    return try run.receiveStream(io, h, st);
}

/// Read the response's head on `st`, which the response then holds.
pub fn receiveStream(run: *Run, io: Io, h: *Multiplexed, st: *Stream) StreamError!Response {
    const c = run.shared;
    if (c.context.observer) |o| {
        o.emit(.{ .sent = .{ .method = run.method.name, .url = run.url_text } });
        run.sent_at = Io.Clock.awake.now(io);
    }
    if (run.diagnostics()) |d| d.stage = .head;
    while (true) {
        st.awaitHead(io, run.deadline) catch |err| return run.streamFailure(io, err);
        run.progress = true;
        const early = st.takeInterim(io) orelse break;
        defer c.context.buffers.release(io, early.buffer);
        const headers: fields.Headers = .init(early.fields);
        run.hear(io, @fromBackingInt(early.status), &headers);
    }
    const response = try run.fromStream(io, h, st);
    if (run.diagnostics()) |d| d.stage = .body;
    if (c.context.observer) |o| o.emit(.{ .head = .{ .status = @backingInt(response.status), .wait = span.since(io, run.sent_at.?) } });
    return response;
}

/// Tell the request's hook of an interim answer, but for a 100, which says
/// only what `expect_continue` waits for.
fn hear(run: *const Run, io: Io, status: std.http.Status, headers: *const fields.Headers) void {
    if (status == .@"continue") return;
    if (run.request.interim) |hook| hook.headFn(hook, io, status, headers);
}

/// The response whose head came on `st`, which it then holds; its body is
/// the stream's data, its reads kept to the run's deadline.
fn fromStream(run: *const Run, io: Io, h: *Multiplexed, st: *Stream) error{OutOfMemory}!Response {
    const ctx = &run.shared.context;
    const buffer = try ctx.buffers.acquire(io, .small);
    errdefer ctx.buffers.release(io, buffer);
    const code = st.status.?;
    const status: std.http.Status = @fromBackingInt(code);
    // A 2xx to an extended `CONNECT`: the stream's data is the tunnel's,
    // no body, and never decoded.
    const tunnel = run.method.eql(.connect) and code / 100 == 2;
    const bodiless = tunnel or run.method.bodiless() or code == 204 or code == 304;
    st.read_deadline = run.deadline;
    var response: Response = .{
        .status = status,
        .version = h.version,
        .reason = "",
        .headers = .init(st.fields),
        .ctx = ctx,
        .pool = &run.shared.pool,
        .carrier = .{ .stream = .{ .shared = h, .stream = st } },
        .peer = h.peer,
        .tls = h.tls,
        .head_buffer = buffer,
        .body_buffer = buffer,
        // The stream ends the exchange; the connection goes on regardless.
        .keep_alive = true,
        .body = .init(Io.Reader.ending, if (bodiless) .none else .until_close, buffer),
        .tunnel = tunnel,
    };
    if (run.decodes() and !tunnel) response.decoder = try receiving.decoderFor(io, ctx, &response.headers, response.body.state.current() == .done);
    return response;
}

/// After a head that asked `Expect: 100-continue`: wait for the server's
/// word. Null to send the body — a 100 came, or no answer came in time,
/// whatever other interim head did; else the server's final answer, sent
/// before the body, which then is never sent and the connection never
/// reused.
pub fn awaitContinue(run: *Run, io: Io, conn: *Connection) Error!?Response {
    const until = span.after(Io.Clock.awake.now(io), run.shared.options.expect_continue_timeout);
    while (try conn.readable(io, .{ .deadline = .{ .raw = until, .clock = .awake } })) {
        var answer = try run.receive(io, conn, true);
        if (@backingInt(answer.status) / 100 != 1 or answer.status == .switching_protocols) {
            answer.keep_alive = false;
            return answer;
        }
        // The head is given back and nothing else: the connection stays with
        // the request that waits on it.
        aegis.assert.invariant(answer.decoder == null, "answer.decoder == null");
        run.hear(io, answer.status, &answer.headers);
        run.shared.context.buffers.release(io, answer.head_buffer);
        if (answer.status == .@"continue") return null;
    }
    return null;
}

/// Read the response's head, telling the observer the request went and
/// how long its answer took; `want_interim` reads what comes to a request
/// that waits for a go-ahead before its body, which is not yet the request
/// sent.
pub fn receive(run: *Run, io: Io, conn: *Connection, want_interim: bool) Error!Response {
    const c = run.shared;
    if (c.context.observer) |o| {
        if (!want_interim) o.emit(.{ .sent = .{ .method = run.method.name, .url = run.url_text } });
        run.sent_at = Io.Clock.awake.now(io);
    }
    const response = try run.receiveResponse(io, &c.context, &c.pool, conn, .{
        .method = run.method,
        .limits = c.options.limits,
        .decompress = run.decodes(),
        .diagnostics = run.diagnostics(),
        .progress = &run.progress,
        .want_interim = want_interim,
    });
    if (c.context.observer) |o| o.emit(.{ .head = .{ .status = @backingInt(response.status), .wait = span.since(io, run.sent_at.?) } });
    return response;
}

/// Read the response to the request just written on `conn`, which it then
/// holds. Interim 1xx heads other than 101 go to `run`'s hook.
fn receiveResponse(run: *const Run, io: Io, ctx: *Context, pool: *Pool, conn: *Connection, options: receiving.ReceiveOptions) receiving.ReceiveError!Response {
    if (options.diagnostics) |d| d.stage = .head;
    while (true) {
        var head = try receiving.receiveHead(io, ctx, conn, options);
        errdefer ctx.buffers.release(io, head.buffer);
        const code = @backingInt(head.head.status);
        if (code / 100 == 1 and code != 101 and !options.want_interim) {
            run.hear(io, head.head.status, &head.head.headers);
            ctx.buffers.release(io, head.buffer);
            continue;
        }
        const framing = h1.responseFraming(options.method, &head.head) catch return error.HttpProtocolError;
        var response: Response = .{
            .status = head.head.status,
            .version = head.head.version,
            .reason = head.head.reason,
            .headers = head.head.headers,
            .ctx = ctx,
            .pool = pool,
            .carrier = .{ .conn = conn },
            .peer = conn.peer,
            .tls = conn.tlsInfo(),
            .head_buffer = head.buffer,
            .body_buffer = head.body_buffer,
            .keep_alive = framing.keep_alive,
            .tunnel = options.method.eql(.connect),
            .body = .init(Io.Reader.ending, framing.framing, head.body_buffer),
        };
        if (options.decompress) response.decoder = try receiving.decoderFor(io, ctx, &response.headers, response.body.state.current() == .done);
        if (options.diagnostics) |d| d.stage = .body;
        return response;
    }
}

/// Take down the target of the attempt about to be written, and run the
/// prepare hook for it.
pub fn prepareAttempt(run: *Run, io: Io) Error!void {
    run.attempts +|= 1;
    run.has_prepared = false;
    try run.takeTarget(io);
    const hook = run.shared.options.prepare orelse return;
    run.prepared = .{
        .method = run.method,
        .url = run.url_text,
        .headers = run.headers,
        .body = switch (run.body) {
            .bytes => |b| b,
            .none, .reader, .source, .streamed => null,
        },
        .number = run.attempts,
    };
    hook.run(io, &run.prepared) catch |err| return switch (err) {
        error.PrepareFailed => error.PrepareFailed,
        error.Canceled => error.Canceled,
    };
    run.has_prepared = true;
}

/// The target of the current URL as the request line has it, into `target`.
fn takeTarget(run: *Run, io: Io) std.mem.Allocator.Error!void {
    const buffers = &run.shared.context.buffers;
    if (run.target_buffer.len != 0) buffers.release(io, run.target_buffer);
    run.target_buffer = &.{};
    // Without room, only a target that is sent as the URL has it.
    run.target = run.url.originTarget(&.{}) catch written: {
        // Room for a `/` and every byte percent-encoded.
        run.target_buffer = try buffers.atLeast(io, 3 * run.url.target.len + 1);
        break :written run.url.originTarget(run.target_buffer) catch aegis.assert.never("the buffer has room for the target encoded");
    };
}

/// A body read as it is sent: exactly as long as it says, or to its end, under
/// `framing`; no more of it is read once the server answered without it.
fn writeReader(run: *Run, io: Io, conn: *Connection, in: Incoming, framing: h1.Framing) Error!void {
    if (in.length != 0) run.body_taken = true;
    if (framing != .chunked) return copyBody(conn, in, conn.writer(), .whole);
    const buffer = try run.shared.context.buffers.acquire(io, .record);
    defer run.shared.context.buffers.release(io, buffer);
    var chunked: h1.ChunkedWriter = .init(conn.writer(), buffer);
    try copyBody(conn, in, &chunked.interface, if (in.length == null) .streams else .whole);
    return run.endChunked(io, conn, &chunked);
}

/// `in` to `w`. Of one that `.streams`, what came goes on before the wait for more.
fn copyBody(conn: *Connection, in: Incoming, w: *Io.Writer, how: enum { whole, streams }) Error!void {
    var left = in.length;
    while (left != 0 and !conn.answeredEarly()) {
        const n = in.reader.stream(w, if (left) |n| .limited64(n) else .unlimited) catch |err| switch (err) {
            error.ReadFailed => return error.BodyReadFailed,
            error.EndOfStream => return if (left != null) error.BodyIncomplete else {},
            error.WriteFailed => return conn.writeError(),
        };
        if (left) |*l| l.* -= n;
        if (how == .whole or n == 0 or in.reader.bufferedLen() != 0) continue;
        w.flush() catch return conn.writeError();
        conn.flush() catch return conn.writeError();
    }
}

/// End a body sent in chunks, with the request's trailers.
pub fn endChunked(run: *Run, io: Io, conn: *Connection, chunked: *h1.ChunkedWriter) Error!void {
    const trailers = if (run.sendsTrailers() and !conn.answeredEarly()) try run.trailerFields(io) else &.{};
    chunked.endWith(trailers) catch |err| return switch (err) {
        error.InvalidHeader => error.InvalidHeader,
        error.WriteFailed => conn.writeError(),
    };
}

/// Write the request line and fields, everything checked by `init` or as
/// it is added, into the connection's writer.
pub fn writeHead(run: *Run, io: Io, conn: *Connection, r: Context.Route, framing: h1.Framing, expect: bool) Io.Writer.Error!void {
    const w = conn.writer();
    const url = run.url;
    try w.writeAll(run.method.name);
    try w.writeByte(' ');
    if (run.method.eql(.connect)) {
        try url.writeAuthority(w, true);
    } else {
        if (conn.absolute_form) {
            try w.writeAll("http://");
            try url.writeAuthority(w, false);
        }
        try url.writeTarget(w);
    }
    try w.writeAll(" HTTP/1.1\r\nHost: ");
    try url.writeAuthority(w, false);
    try w.writeAll("\r\n");
    if (r.protocol == .h2c_upgrade) {
        // curl's `Curl_http2_request_upgrade`, its fields as it writes them.
        var b64: [H2.upgrade_settings_len]u8 = undefined;
        try w.print("Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {s}\r\n", .{H2.upgradeSettings(&run.shared.context, &b64)});
    }
    try run.writeFields(io, w, r, conn.absolute_form, framing, expect);
    try w.writeAll("\r\n");
}

/// The request's fields after `Host`, each a line, as HTTP/1.1 writes them
/// and HTTP/2 takes them in.
fn writeFields(run: *Run, io: Io, w: *Io.Writer, r: Context.Route, absolute_form: bool, framing: h1.Framing, expect: bool) Io.Writer.Error!void {
    const c = run.shared;
    const url = run.url;
    if (absolute_form) {
        // Answered for with the target as the request line has it.
        const slot = r.proxy.?;
        run.proxy_given = try slot.auth.writeField(io, w, slot.proxy.credential, run.method.name, run.target);
    }
    if (c.options.user_agent) |ua| if (!named(run.headers, "user-agent")) try h1.writeField(w, .{ .name = "User-Agent", .value = ua });
    if (run.decodes()) try w.writeAll("Accept-Encoding: " ++ accepted_codings ++ "\r\n");
    try run.writeAuthorization(io, w);
    if (run.saysPriority()) |p| {
        try w.writeAll("Priority: ");
        try writePriority(p, w);
        try w.writeAll("\r\n");
    }
    // The jar's cookies, unless the caller's own `Cookie` is still sent.
    if (run.jar_cookie) |line| try w.writeAll(line) else if (c.options.cookies) |jar| if (!named(run.headers, "cookie")) {
        _ = try jar.writeField(io, w, url);
    };
    for (run.headers) |h| try h1.writeField(w, h);
    if (run.has_prepared) for (run.prepared.addedHeaders()) |h| try h1.writeField(w, h);
    // The caller's own conditions go alone: with the variant's beside them
    // a 304 would not say which of the two still holds.
    if (run.revalidating) |*v| if (!run.conditional()) {
        if (v.etag) |etag| try h1.writeField(w, .{ .name = "If-None-Match", .value = etag });
        if (v.modified) |modified| try h1.writeField(w, .{ .name = "If-Modified-Since", .value = modified });
    };
    if (expect) try w.writeAll("Expect: 100-continue\r\n");
    switch (framing) {
        .none, .until_close => {},
        .length => |n| try w.print("Content-Length: {d}\r\n", .{n}),
        .chunked => try w.writeAll("Transfer-Encoding: chunked\r\n"),
    }
    if (run.sendsTrailers() and run.request.trailers == .fields and !named(run.headers, "trailer")) {
        try w.writeAll("Trailer: ");
        for (run.request.trailers.fields, 0..) |t, i| {
            if (i != 0) try w.writeAll(", ");
            try w.writeAll(t.name);
        }
        try w.writeAll("\r\n");
    }
}

/// The priority sent as a field of its own: none where the caller wrote one.
fn saysPriority(run: *const Run) ?wire.Priority {
    return if (named(run.headers, "priority")) null else run.request.priority;
}

/// A priority that is all default has no words, but a request that says so is
/// not one that says nothing.
fn writePriority(p: wire.Priority, w: *Io.Writer) Io.Writer.Error!void {
    if (std.meta.eql(p, .{})) return w.writeAll("u=3");
    return p.write(w);
}

/// `Authorization`, from the request's own credentials while they apply,
/// else from the answers the client keeps for the origin; none when the
/// caller wrote the field.
fn writeAuthorization(run: *Run, io: Io, w: *Io.Writer) Io.Writer.Error!void {
    if (run.credentials == null and run.shared.origin_auth.live.load(.acquire).eql(.fromRaw(0))) return;
    if (named(run.headers, "authorization")) return;
    if (run.credentials) |a| if (!run.left_origin) {
        try w.writeAll("Authorization: ");
        switch (a) {
            .basic => |b| try auth.writeBasic(w, b.user, b.password),
            .bearer => |t| try auth.writeBearer(w, t),
        }
        try w.writeAll("\r\n");
        return;
    };
    run.origin_entry = try run.shared.origin_auth.writeField(io, w, run.url, run.method.name, run.target);
}

fn named(headers: []const std.http.Header, name: []const u8) bool {
    for (headers) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return true;
    return false;
}

/// Whether the client offers its codings: not when the request names its
/// own, asks for a range, whose bytes would be the coded ones, or is a
/// `HEAD`, whose length would be the coded one.
/// Whether the client offers its codings and decodes what comes back
/// under them. A request that names its own `Accept-Encoding` reads the
/// body as it came: the codings are the caller's to undo, as a proxy
/// forwards them.
/// What the client offers when it decodes for the caller: what `Decoder` reads.
const accepted_codings = "gzip, deflate, zstd, br";

fn decodes(run: *const Run) bool {
    return run.shared.options.decompress and run.offersCodings();
}

fn offersCodings(run: *const Run) bool {
    return !run.method.eql(.head) and !named(run.headers, "accept-encoding") and !named(run.headers, "range");
}

/// Fields that carry the caller's credentials, dropped when a redirect
/// leaves the origin.
fn isCredential(name: []const u8) bool {
    for ([_][]const u8{ "authorization", "cookie", "proxy-authorization" }) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    return false;
}

/// Fields that describe a request's body, dropped when a redirect turns
/// it into a GET (the Fetch standard's list).
fn describesBody(name: []const u8) bool {
    for ([_][]const u8{ "content-type", "content-encoding", "content-language", "content-location" }) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    return false;
}

/// After a response: whether the run goes on with another attempt — a
/// challenge answered, a redirect followed, a status tried again — in
/// which case the response has been released. On an error it is released
/// too.
fn decide(run: *Run, io: Io, response: *Response) Error!bool {
    const next = run.judge(io, response) catch |err| {
        response.deinit(io);
        return err;
    };
    switch (next) {
        .done => return false,
        // Its place in the store is a response's like any other.
        .followed => {
            response.readForStore(io);
            response.deinit(io);
            return true;
        },
        // What the next attempt is there to replace.
        .again => {
            response.leaveUnstored(io);
            response.deinit(io);
            return true;
        },
        .wait => |w| {
            response.leaveUnstored(io);
            response.deinit(io);
            try run.pause(io, w.duration, w.status, null);
            return true;
        },
    }
}

/// What follows a response.
const Next = union(enum) {
    /// It is the run's answer.
    done,
    /// A redirect: an attempt at the URL it leads to.
    followed,
    /// Another attempt, at once.
    again,
    /// Another attempt, after a wait, for a status the retries cover.
    wait: struct { duration: Io.Duration, status: u16 },
};

/// Decide what follows `response`, which stays the caller's to release.
fn judge(run: *Run, io: Io, response: *Response) Error!Next {
    const c = run.shared;
    const status = response.status;
    // The server, or one behind it, would not have it early (RFC 8470 §5.2).
    if (status == .too_early and run.went_early and run.body.replayable()) return .again;
    if (status == .proxy_auth_required) return if (try run.answerProxy(io, response)) .again else .done;
    if (status == .unauthorized) {
        if (try run.answerOrigin(io, response)) return .again;
    } else if (run.origin_entry) |e| {
        run.origin_entry = null;
        c.origin_auth.settle(io, e, c.options.credentials, true);
    }
    if (try run.followRedirect(io, response)) return .followed;
    return switch (response.cache) {
        .none, .miss => run.retryStatus(io, response),
        // The cache would say the same again, and no server was at fault.
        .hit, .stale, .revalidated, .synthesized => .done,
    };
}

/// A 407 from an HTTP proxy the request went to whole: answered, and the
/// request sent again; a stale Digest nonce once more.
fn answerProxy(run: *Run, io: Io, response: *Response) Error!bool {
    const r = run.through orelse return false;
    if (!absoluteForm(r)) return false;
    if (run.diagnostics()) |d| d.proxy_status = 407;
    if (run.proxy_answers == 2 or !run.body.replayable()) return false;
    var offered_buf: [256]u8 = undefined;
    var offered: Io.Writer = .fixed(&offered_buf);
    const slot = r.proxy.?;
    const again = slot.auth.challenged(run.shared.context.gpa, io, slot.proxy.credential, run.proxy_given, &response.headers, &offered) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ProxyAuthMethodUnsupported => {
            if (run.diagnostics()) |d| d.proxy_offered.set(offered.buffered(), offered.end == offered_buf.len);
            return error.ProxyAuthMethodUnsupported;
        },
    };
    if (!again) return false;
    run.stays = true;
    run.proxy_answers += 1;
    run.emitChallenged(407);
    return true;
}

/// A 401: the answer the run sent is judged, a stale Digest nonce answered
/// again, and a secret filled once from the client's credentials.
fn answerOrigin(run: *Run, io: Io, response: *Response) Error!bool {
    const c = run.shared;
    const credentials = c.options.credentials;
    if (named(run.headers, "authorization")) return false;
    if (run.credentials != null and !run.left_origin) return false;
    if (response.headers.getKnown(.@"www-authenticate") == null) {
        if (run.origin_entry) |e| {
            run.origin_entry = null;
            c.origin_auth.settle(io, e, credentials, false);
        }
        return false;
    }
    var arena: std.heap.ArenaAllocator = .init(c.context.gpa);
    defer arena.deinit();
    var challenges: std.ArrayList(auth.Challenge) = .empty;
    var it = response.headers.iterator();
    while (it.next()) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "www-authenticate")) continue;
        const list = auth.parse(arena.allocator(), f.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MalformedChallenge => continue,
        };
        try challenges.appendSlice(arena.allocator(), list);
    }
    if (run.origin_entry) |e| {
        if (!run.refreshed and run.body.replayable() and try c.origin_auth.refreshNonce(io, e, challenges.items)) {
            run.refreshed = true;
            run.emitChallenged(401);
            return true;
        }
        run.origin_entry = null;
        c.origin_auth.settle(io, e, credentials, false);
    }
    const creds = credentials orelse return false;
    if (run.filled or !run.body.replayable()) return false;
    run.filled = true;
    const answered = c.origin_auth.answer(io, creds, run.url, run.url_text, challenges.items) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.CredentialsUnavailable => error.CredentialsUnavailable,
    };
    if (!answered) return false;
    run.emitChallenged(401);
    return true;
}

fn emitChallenged(run: *Run, status: u16) void {
    if (run.shared.context.observer) |o| o.emit(.{ .challenged = .{ .status = status } });
}

/// A redirect the policy follows: the next URL, method and body set.
fn followRedirect(run: *Run, io: Io, response: *Response) Error!bool {
    const follow = switch (run.redirects) {
        .none => return false,
        .follow => |f| f,
    };
    const code = @backingInt(response.status);
    const hop = policy.hop(code, run.method) orelse return false;
    const location = response.headers.getKnown(.location) orelse return false;
    const located = try run.resolveLocation(io, location);
    const located_url = url_mod.parse(located.text) catch |err| {
        run.shared.context.buffers.release(io, located.buffer);
        // Another scheme's URL is no place of this origin.
        if (err == error.UnsupportedScheme and follow.same_origin_only) return false;
        return error.InvalidRedirect;
    };
    // The name as DNS has it: the Location's text, or a copy with its host
    // in IDNA's ASCII form, which the resolved text's buffer then gives way
    // to.
    const ascii = asciiUrl(run.shared, io, located.text, located_url) catch |err| {
        run.shared.context.buffers.release(io, located.buffer);
        return switch (err) {
            error.InvalidUrl => error.InvalidRedirect,
            else => err,
        };
    };
    var resolved = located;
    if (ascii.buffer.len != 0) {
        run.shared.context.buffers.release(io, located.buffer);
        resolved = .{ .buffer = ascii.buffer, .text = ascii.text };
    }
    var keep = true;
    defer if (keep) run.shared.context.buffers.release(io, resolved.buffer);
    const next = ascii.url;
    if (!try policy.mayFollow(follow, run.url, next, run.hops)) return false;
    const same = url_mod.sameOrigin(run.url, next);
    if (hop.keep_body and !run.body.replayable()) {
        const empty = switch (run.body) {
            .reader => |rd| rd.length != null and rd.length.? == 0,
            .streamed => |st| st.length != null and st.length.? == 0,
            .none, .bytes, .source => true,
        };
        if (!empty) return error.BodyNotReplayable;
    }
    // A body that cannot go again goes again only when it was empty: as
    // none, which a POST still sends with its zero length.
    const body: Request.Body = if (hop.keep_body and run.body.replayable()) run.body else .none;
    try run.dropHeaders(!same, !hop.keep_body);
    if (run.shared.context.observer) |o| o.emit(.{ .redirect = .{ .status = code, .url = resolved.text } });
    keep = false;
    if (run.url_buffer.len != 0) run.shared.context.buffers.release(io, run.url_buffer);
    run.url_buffer = resolved.buffer;
    run.url_text = resolved.text;
    run.url = next;
    run.left_origin = run.left_origin or !same;
    run.early_spent = run.early_spent or !same;
    run.body = body;
    run.method = hop.method;
    run.hops += 1;
    run.tries = 1;
    run.filled = false;
    run.refreshed = false;
    if (run.diagnostics()) |d| d.redirects = run.hops;
    return true;
}

/// Leave out of `headers`, for a redirect, those that carry the caller's
/// credentials and those that describe a body, as asked.
fn dropHeaders(run: *Run, credentials: bool, body: bool) std.mem.Allocator.Error!void {
    var n: usize = 0;
    for (run.headers) |h| n += @intFromBool(!dropped(h.name, credentials, body));
    if (n == run.headers.len) return;
    const gpa = run.shared.context.gpa;
    const kept = try gpa.alloc(std.http.Header, n);
    var at: usize = 0;
    for (run.headers) |h| if (!dropped(h.name, credentials, body)) {
        kept[at] = h;
        at += 1;
    };
    gpa.free(run.kept_headers);
    run.kept_headers = kept;
    run.headers = kept;
}

fn dropped(name: []const u8, credentials: bool, body: bool) bool {
    return (credentials and isCredential(name)) or (body and describesBody(name));
}

const Resolved = struct { buffer: BufferPool.Buffer, text: []const u8 };

/// `location` resolved against the current URL, in a buffer from the
/// pool.
/// A URL with its host as DNS has it, and the pooled buffer its text is in
/// (empty when it is the text it came from).
const AsciiUrl = struct { url: url_mod.Url, text: []const u8, buffer: BufferPool.Buffer };

/// `text`, which parsed as `u`, with its host in IDNA's ASCII form
/// (`ascii_host.zig`): `text`
/// itself when its host is that already, else a copy in a pooled buffer.
/// A host IDNA refuses is an invalid URL.
/// A host that asked for TLS alone is then reached by `https`.
fn asciiUrl(c: *Shared, io: Io, text: []const u8, u: url_mod.Url) Error!AsciiUrl {
    const plain = try asciiHost(c, io, text, u);
    const hsts = c.options.hsts orelse return plain;
    if (plain.url.secure or !hsts.covers(io, plain.url.host)) return plain;
    const buffers = &c.context.buffers;
    defer if (plain.buffer.len != 0) buffers.release(io, plain.buffer);
    for ([_]BufferPool.Class{ .small, .record, .large }) |class| {
        const buffer = try buffers.acquire(io, class);
        const by_tls = url_mod.withTls(plain.text, plain.url, buffer) catch {
            buffers.release(io, buffer);
            continue;
        };
        const parsed = url_mod.parse(by_tls) catch aegis.assert.never("a URL that parsed by http parses by https");
        return .{ .url = parsed, .text = by_tls, .buffer = buffer };
    }
    return error.InvalidUrl;
}

fn asciiHost(c: *Shared, io: Io, text: []const u8, u: url_mod.Url) Error!AsciiUrl {
    if (u.ipv6()) return .{ .url = u, .text = text, .buffer = &.{} };
    var host_bytes: [ascii_host.max_len]u8 = undefined;
    const host = try ascii_host.of(u.host, &host_bytes);
    if (std.mem.eql(u8, host, u.host)) return .{ .url = u, .text = text, .buffer = &.{} };
    const buffers = &c.context.buffers;
    for ([_]BufferPool.Class{ .small, .record, .large }) |class| {
        const buffer = try buffers.acquire(io, class);
        const mapped = url_mod.withHost(text, u, host, buffer) catch {
            buffers.release(io, buffer);
            continue;
        };
        const parsed = url_mod.parse(mapped) catch {
            buffers.release(io, buffer);
            return error.InvalidUrl;
        };
        return .{ .url = parsed, .text = mapped, .buffer = buffer };
    }
    return error.InvalidUrl;
}

fn resolveLocation(run: *Run, io: Io, location: []const u8) Error!Resolved {
    const buffers = &run.shared.context.buffers;
    for ([_]BufferPool.Class{ .small, .record, .large }) |class| {
        const buffer = try buffers.acquire(io, class);
        const text = url_mod.resolve(run.url_text, location, buffer) catch |err| {
            buffers.release(io, buffer);
            switch (err) {
                error.NoSpaceLeft => continue,
                error.InvalidUrl => return error.InvalidRedirect,
            }
        };
        return .{ .buffer = buffer, .text = text };
    }
    return error.InvalidRedirect;
}

/// A status the retries cover: how long to wait before sending again.
fn retryStatus(run: *Run, io: Io, response: *Response) Error!Next {
    const r = run.retries;
    if (!r.retriesStatus(response.status)) return .done;
    if (run.tries >= r.max_attempts or !run.body.replayable()) return .done;
    if (!run.mayRepeat() and !policy.notActedOn(response.status)) return .done;
    var wait = r.backoff(run.tries + 1, random(io));
    if (response.headers.getKnown(.@"retry-after")) |value| if (policy.retryAfter(value, span.calendar(io))) |asked| {
        if (span.shorter(aegis.units.clampSpan(r.max_wait), asked)) return .done;
        wait = asked;
    };
    if (!run.withinDeadline(io, wait)) return .done;
    return .{ .wait = .{ .duration = wait, .status = @backingInt(response.status) } };
}

/// After a failed attempt: whether to try again, having waited.
fn retryFailure(run: *Run, io: Io, err: Error) Error!bool {
    const r = run.retries;
    if (err != error.ConnectionFailed or !r.connection) return false;
    if (run.tries >= r.max_attempts or run.progress) return false;
    // Some of it may have gone: only an idempotent request whose body can
    // go again. None went: anything whose body has not been read.
    if (run.sent and !(run.mayRepeat() and run.body.replayable())) return false;
    if (!run.sent and !run.bodyWhole()) return false;
    const wait = r.backoff(run.tries + 1, random(io));
    if (!run.withinDeadline(io, wait)) return false;
    try run.pause(io, wait, null, @errorName(err));
    return true;
}

fn withinDeadline(run: *const Run, io: Io, wait: Io.Duration) bool {
    const d = run.deadline orelse return true;
    return span.before(span.after(Io.Clock.awake.now(io), wait), d);
}

/// Wait before the next try, counting it.
fn pause(run: *Run, io: Io, wait: Io.Duration, status: ?u16, error_name: ?[]const u8) Error!void {
    run.tries += 1;
    if (run.diagnostics()) |d| d.retries +|= 1;
    if (run.shared.context.observer) |o| o.emit(.{ .retry = .{ .attempt = run.tries, .delay = wait, .status = status, .error_name = error_name } });
    if (!span.spent(wait)) io.sleep(wait, .awake) catch return error.Canceled;
}

fn random(io: Io) u64 {
    var bytes: [8]u8 = undefined;
    io.random(&bytes);
    return std.mem.readInt(u64, &bytes, .little);
}

// The cache (RFC 9111): a stored response answers when it may, a stale
// one is revalidated, a response from the network is stored as it is read,
// and an unsafe method's success invalidates.

/// A stale stored variant held while its origin is asked: its head parsed, held
/// with the variant.
const Revalidating = struct {
    entry: Cache.Entry,
    stored: Stored,
    etag: ?[]const u8,
    modified: ?[]const u8,
    /// What the request asks of a cache.
    asked: rules.Request,

    /// Whether the origin can be asked about it, by a validator.
    fn validates(v: *const Revalidating) bool {
        return v.etag != null or v.modified != null;
    }
};

/// A stored head, copied into a pooled buffer and parsed there once: the cache's
/// rules read it, and the response it serves takes the buffer over.
const Stored = struct {
    head: Head,
    parsed: h1.ResponseHead,
    pool: *BufferPool,

    fn release(s: *Stored, io: Io) void {
        s.head.release(io, s.pool);
        s.* = undefined;
    }
};

/// `text`, a head as the store keeps it, its lines with no blank line after.
fn readStored(run: *const Run, io: Io, text: []const u8) error{ OutOfMemory, HttpProtocolError }!Stored {
    const pool = &run.shared.context.buffers;
    const limits = run.shared.options.limits;
    var head = Head.restore(io, pool, text, limits) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.HttpProtocolError,
    };
    errdefer head.release(io, pool);
    const parsed = (h1.parseResponse(head.bytes(), head.fields(), limits) catch return error.HttpProtocolError) orelse
        return error.HttpProtocolError;
    return .{ .head = head, .parsed = parsed.head, .pool = pool };
}

/// Whether a 304's fields name the stored variant by its `ETag` (§4.3.4).
fn answersFor(v: *const Revalidating, answered: *const fields.Headers) bool {
    return std.mem.eql(u8, v.etag orelse return false, answered.get("etag") orelse return false);
}

fn endRevalidating(run: *Run, io: Io) void {
    var v = run.revalidating orelse return;
    run.revalidating = null;
    v.stored.release(io);
    run.shared.options.cache.?.store.release(io, &v.entry);
}

fn cacheFailed(run: *Run, err: anyerror) void {
    if (run.shared.context.observer) |o| o.emit(.{ .cache_failed = .{ .error_name = @errorName(err) } });
}

/// A store's call that the request goes on without failed: a cancel met in it
/// is asked for again, for the task's next cancelation point to tell.
fn storeFailed(run: *Run, io: Io, err: Cache.Error) void {
    if (err == error.Canceled) return io.recancel();
    run.cacheFailed(err);
}

/// Tell the observer what the cache gave for the current URL, unless it had no
/// part. Said by `complete` alone: once for each response, and once for a
/// request that ends without one.
fn cacheSaid(run: *Run, status: Response.CacheStatus) void {
    if (run.shared.options.cache == null or status == .none) return;
    if (run.shared.context.observer) |o| o.emit(.{ .cache = .{ .url = run.url_text, .status = @tagName(status) } });
}

/// The request as the cache's rules read it: every field it sends, the
/// caller's and the client's own, each name once with its lines joined, and
/// a digest for the value of one that carries credentials.
const Asking = struct {
    headers: fields.Headers,
    /// A prepare hook runs after the lookup, and may add a field.
    hooked: bool,

    /// Equal to no stored value, each of which is a line.
    const unforeseen = "\n";

    /// The value the request sends for a field `Vary` names.
    fn value(a: *const Asking, name: []const u8) ?[]const u8 {
        return a.headers.get(name) orelse if (a.hooked) unforeseen else null;
    }
};

/// The request as it is about to be sent (`asked`), or as the attempt that
/// was answered sent it (`sent`), the prepare hook's fields among it.
fn asking(run: *Run, io: Io, arena: std.mem.Allocator, when: enum { asked, sent }) std.mem.Allocator.Error!Asking {
    const c = run.shared;
    var list: std.ArrayList(fields.Field) = .empty;
    if (c.options.user_agent) |ua| if (!named(run.headers, "user-agent")) try list.append(arena, .{ .name = "User-Agent", .value = ua });
    if (run.decodes()) try list.append(arena, .{ .name = "Accept-Encoding", .value = accepted_codings });
    if (run.saysPriority()) |p| {
        var w: Io.Writer = .fixed(try arena.alloc(u8, wire.Priority.max_len));
        writePriority(p, &w) catch aegis.assert.never("the room is for the longest");
        try list.append(arena, .{ .name = "Priority", .value = w.buffered() });
    }
    const entry = switch (when) {
        .asked => c.origin_auth.hold(io, run.url),
        .sent => run.origin_entry,
    };
    defer if (when == .asked) if (entry) |e| c.origin_auth.release(io, e);
    if (!named(run.headers, "authorization")) {
        const own: ?Credentials.Secret = if (run.credentials != null and !run.left_origin) switch (run.credentials.?) {
            .basic => |b| .{ .password = .{ .user = b.user, .password = b.password } },
            .bearer => |t| .{ .token = t },
        } else if (entry) |e| e.secret else null;
        if (own) |secret| try list.append(arena, .{ .name = "Authorization", .value = switch (secret) {
            .password => |p| try fingerprint(arena, &.{ "password", p.user, p.password }),
            .token => |t| try fingerprint(arena, &.{ "token", t }),
        } });
    }
    if (run.jar_cookie) |line| if (line.len != 0) try list.append(arena, .{ .name = "Cookie", .value = line });
    for (run.headers) |h| try list.append(arena, .{ .name = h.name, .value = h.value });
    if (when == .sent and run.has_prepared) for (run.prepared.addedHeaders()) |h| try list.append(arena, .{ .name = h.name, .value = h.value });

    const once = try arena.alloc(fields.Field, list.items.len);
    var n: usize = 0;
    each: for (list.items) |f| {
        for (once[0..n]) |o| if (std.ascii.eqlIgnoreCase(o.name, f.name)) continue :each;
        const value = (try together(arena, list.items, f.name)).?;
        // No store is given a secret to keep among a variant's `Vary` values.
        once[n] = .{ .name = f.name, .value = if (isCredential(f.name)) try fingerprint(arena, &.{value}) else value };
        n += 1;
    }
    return .{ .headers = .init(once[0..n]), .hooked = c.options.prepare != null };
}

/// The values of every line of `name` in `list` as one value, `, ` between
/// them (RFC 9110 §5.3), `; ` for `Cookie` (RFC 9113 §8.2.3); null with no
/// such line.
fn together(arena: std.mem.Allocator, list: []const fields.Field, name: []const u8) std.mem.Allocator.Error!?[]const u8 {
    const separator = if (std.ascii.eqlIgnoreCase(name, "cookie")) "; " else ", ";
    var first: ?[]const u8 = null;
    var text: std.ArrayList(u8) = .empty;
    for (list) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, name)) continue;
        const one = first orelse {
            first = f.value;
            continue;
        };
        if (text.items.len == 0) try text.appendSlice(arena, one);
        try text.appendSlice(arena, separator);
        try text.appendSlice(arena, f.value);
    }
    return if (text.items.len != 0) text.items else first;
}

/// What stands for a credential made of `parts`: their digest, in hex.
fn fingerprint(arena: std.mem.Allocator, parts: []const []const u8) std.mem.Allocator.Error![]const u8 {
    // The hash state holds the credential: wiped.
    var state: aegis.Secret(Sha256) = .init(.init(.{}));
    defer state.deinit();
    const h = state.exposeMut();
    for (parts) |p| {
        var len: [8]u8 = undefined;
        std.mem.writeInt(u64, &len, p.len, .little);
        h.update(&len);
        h.update(p);
    }
    const hex = std.fmt.bytesToHex(h.finalResult(), .lower);
    return arena.dupe(u8, &hex);
}

/// Whether a lookup, which comes before the prepare hook, can tell what a
/// request sends for every field `vary` names: not one the hook added, nor
/// one it did not but might.
fn foreseen(run: *const Run, sent: *const Asking, vary: []const u8) bool {
    if (!sent.hooked) return true;
    var it: fields.ListIterator = .{ .text = vary };
    while (it.next()) |name| {
        if (sent.headers.get(name) == null) return false;
        if (run.has_prepared and named(run.prepared.addedHeaders(), name)) return false;
    }
    return true;
}

/// Read the jar's cookies for the attempt to come, which sends them so.
fn takeCookie(run: *Run, io: Io) std.mem.Allocator.Error!void {
    const jar = run.shared.options.cookies orelse return;
    if (named(run.headers, "cookie")) return;
    var out: Io.Writer.Allocating = .init(run.shared.context.gpa);
    errdefer out.deinit();
    // An allocating writer fails only for want of memory.
    _ = jar.writeField(io, &out.writer, run.url) catch return error.OutOfMemory;
    run.jar_cookie = try out.toOwnedSlice();
}

fn dropCookie(run: *Run) void {
    if (run.jar_cookie) |line| run.shared.context.gpa.free(line);
    run.jar_cookie = null;
}

/// Whether the attempt asks about a response of the caller's own (§4.3.2),
/// by a field of the request's or one the prepare hook added.
fn conditional(run: *const Run) bool {
    const added: []const std.http.Header = if (run.has_prepared) run.prepared.addedHeaders() else &.{};
    for ([_][]const std.http.Header{ run.headers, added }) |list| {
        if (named(list, "if-none-match") or named(list, "if-modified-since")) return true;
    }
    return false;
}

/// Whether the request is a `GET` that asks for the URL's content, not for its
/// connection to change hands, which no stored response can do.
fn asksContent(run: *const Run) bool {
    return run.method.eql(.get) and !named(run.headers, "upgrade");
}

/// Whether the cache has a part in the request: it asks for the URL's content,
/// and says no more of what it asks in a body, which no store keeps.
fn cacheable(run: *const Run) bool {
    return run.asksContent() and run.body == .none;
}

/// A response the cache gives for the current URL without going to the
/// network, or null to go: then `revalidating` holds a stale variant there is,
/// and the attempt asks the origin about it.
fn fromCache(run: *Run, io: Io) Error!?Response {
    const c = run.shared;
    const cache = c.options.cache orelse return null;
    run.dropCookie();
    if (!run.asksContent()) return null;
    run.endRevalidating(io);
    try run.takeCookie(io);
    if (run.anew) return null;
    var scratch: Scratch = undefined;
    try scratch.init(io, &c.context.buffers, .record, c.context.gpa);
    defer scratch.deinit(io);
    const request = try run.asking(io, scratch.allocator(), .asked);
    const asked = rules.readRequest(&request.headers);
    if (!run.cacheable()) return if (asked.only_if_cached) try run.synthesized(io, cache) else null;
    if (asked.no_store and !asked.only_if_cached) return null;
    var found: [Cache.max_variants]Cache.Entry = undefined;
    const key = try storeKey(scratch.allocator(), run.url);
    // Store.lookup's contract (CacheStore.zig) writes out[0..n] it counts; a store is any implementor's, behind a function pointer
    const n = cache.store.lookup(io, key, &found) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        run.cacheFailed(err);
        return if (asked.only_if_cached) try run.synthesized(io, cache) else null;
    };
    var chosen: ?Cache.Entry = null;
    for (found[0..n]) |*e| {
        if (chosen == null and Cache.varyMatches(e.meta.vary, &request, Asking.value)) chosen = e.* else cache.store.release(io, e);
    }
    const entry = chosen orelse return if (asked.only_if_cached) try run.synthesized(io, cache) else null;
    var stored = run.readStored(io, entry.head) catch {
        cache.store.release(io, &entry);
        run.cacheFailed(error.StoreFailed);
        return if (asked.only_if_cached) try run.synthesized(io, cache) else null;
    };
    const headers = &stored.parsed.headers;
    const now = span.calendar(io);
    const age = ageOf(headers, entry.meta, now);
    const life = rules.lifetime(cache.options.kind, @backingInt(stored.parsed.status), headers, cache.heuristicCap(), now) orelse 0;
    switch (rules.use(cache.options.kind, headers, life, age, asked)) {
        .fresh, .stale => |use| return try run.fromStored(io, cache, entry, stored, age, if (use == .fresh) .hit else .stale),
        .revalidate => {
            if (asked.only_if_cached) {
                stored.release(io);
                cache.store.release(io, &entry);
                return try run.synthesized(io, cache);
            }
            run.revalidating = .{ .entry = entry, .stored = stored, .etag = headers.get("etag"), .modified = headers.get("last-modified"), .asked = asked };
            return null;
        },
    }
}

/// How old a stored response is at `now` (§4.2.3), in seconds.
fn ageOf(headers: *const fields.Headers, meta: Cache.Meta, now: wire.Second) u32 {
    return rules.currentAge(headers, .{ .requested = meta.requested, .received = meta.received, .age = meta.age }, now);
}

/// What a store keeps the responses of `u` under: the URL as the server is
/// asked for it, so that one resource is one, whatever fragment, spelling of
/// its host or default port a caller writes.
fn storeKey(gpa: std.mem.Allocator, u: url_mod.Url) std.mem.Allocator.Error![]u8 {
    var out: Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    // An allocating writer fails only for want of memory.
    u.write(&out.writer) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// A response from `stored`, a head the store kept, with `Age` when `age` says
/// one (§4, §5.1) and the body's length: its body the variant's, which it holds
/// until `deinit`; with no variant, a response the cache made, with no body.
/// Both are the response's from here, or released.
fn fromStored(run: *const Run, io: Io, cache: *Cache, entry: ?Cache.Entry, stored: Stored, age: ?u32, status: Response.CacheStatus) error{OutOfMemory}!Response {
    errdefer if (entry) |e| cache.store.release(io, &e);
    var s = stored;
    errdefer s.release(io);
    const ctx = &run.shared.context;
    const length = if (entry) |e| e.body.len() else 0;
    // Their values go past the head, and the head is not parsed again.
    var numbers: Io.Writer = .fixed(s.head.spareBytes());
    var n = s.parsed.headers.fields.len;
    const all = s.head.fields();
    if (age) |seconds| {
        all[n] = .{ .name = "Age", .value = numberIn(&numbers, seconds) };
        n += 1;
    }
    all[n] = .{ .name = "Content-Length", .value = numberIn(&numbers, length) };
    n += 1;
    var response: Response = .{
        .status = s.parsed.status,
        .version = s.parsed.version,
        .reason = s.parsed.reason,
        .headers = .init(all[0..n]),
        .ctx = ctx,
        .pool = &run.shared.pool,
        .head_buffer = s.head.buffer,
        .body_buffer = s.head.bodyBuffer(),
        .keep_alive = false,
        .body = .init(Io.Reader.ending, if (run.method.bodiless()) .none else .{ .length = length }, s.head.bodyBuffer()),
        .cache = status,
        .stored = if (entry) |e| .{ .cache = cache, .entry = e } else null,
    };
    if (entry != null and run.decodes()) response.decoder = try receiving.decoderFor(io, ctx, &response.headers, response.body.state.current() == .done);
    return response;
}

/// `number` in digits, in `w`'s buffer.
fn numberIn(w: *Io.Writer, number: u64) []const u8 {
    const start = w.end;
    w.print("{d}", .{number}) catch aegis.assert.never("a restored head has room for its two numbers");
    return w.buffered()[start..];
}

/// The 504 `only-if-cached` gets when nothing stored may answer
/// (§5.2.1.7).
fn synthesized(run: *Run, io: Io, cache: *Cache) Error!Response {
    const stored = run.readStored(io, "HTTP/1.1 504 Gateway Timeout\r\n") catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.HttpProtocolError => unreachable, // unreachable: the head is this file's own, and parses
    };
    return run.fromStored(io, cache, null, stored, null, .synthesized);
}

/// What a 304 does to the variant it was asked about (§4.3.4), whose head
/// with the 304's fields in it is `fresh`.
const Verdict = struct {
    does: enum {
        /// The variant is brought up to date.
        update,
        /// The variant stays as it was, to be asked about again.
        leave,
        /// What is stored for the URL goes; this request is still served.
        remove,
        /// The 304 is not about the variant, or has no head to serve it with:
        /// what is stored for the URL goes, and the origin is asked again
        /// without a condition.
        anew,
    },
    fresh: ?Fresh = null,

    /// The head as the store keeps it, and as it is served.
    const Fresh = struct {
        text: []u8,
        stored: Stored,

        fn release(f: *Fresh, io: Io, gpa: std.mem.Allocator) void {
            f.stored.release(io);
            gpa.free(f.text);
            f.* = undefined;
        }
    };
};

/// What the 304 with the fields `answered`, come `now`, does to `v`.
fn weigh(run: *const Run, io: Io, kind: rules.Kind, v: *const Revalidating, answered: *const fields.Headers, now: wire.Second) std.mem.Allocator.Error!Verdict {
    if (v.etag) |asked_of| if (answered.get("etag")) |named_one| if (!sameTag(asked_of, named_one)) return .{ .does = .anew };
    const gpa = run.shared.context.gpa;
    const text = try mergeHead(gpa, &v.stored, answered, now);
    errdefer gpa.free(text);
    const stored = run.readStored(io, text) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Past the client's limits with the 304's fields in it.
        error.HttpProtocolError => {
            gpa.free(text);
            return .{ .does = .anew };
        },
    };
    const fresh: Verdict.Fresh = .{ .text = text, .stored = stored };
    const res = rules.readResponse(answered);
    if (rules.neverStored(res, @backingInt(v.stored.parsed.status))) return .{ .does = .remove, .fresh = fresh };
    // The values the variant has are not those a later request is told
    // apart by.
    var it = answered.iterator();
    while (it.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, "vary") and !Cache.varyCovers(v.entry.meta.vary, f.value)) return .{ .does = .remove, .fresh = fresh };
    // What a shared cache may not store of a 200 it may not take from a 304
    // either.
    if (kind == .shared and res.private) return .{ .does = .leave, .fresh = fresh };
    return .{ .does = .update, .fresh = fresh };
}

/// Whether two entity tags are the same by the weak comparison (RFC 9110
/// §8.8.3.2).
fn sameTag(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, std.mem.cutPrefix(u8, a, "W/") orelse a, std.mem.cutPrefix(u8, b, "W/") orelse b);
}

/// A 304 to an attempt that `revalidating` has a variant for. To a caller's
/// own condition it is the caller's, and the variant's too when it names its
/// `ETag`; else the variant is served with the 304's fields. Null when the
/// origin is to be asked again (`anew`).
fn notModified(run: *Run, io: Io, cache: *Cache, response: Response) Error!?Response {
    const gpa = run.shared.context.gpa;
    var r = response;
    const v = &run.revalidating.?;
    const callers = run.conditional();
    if (callers and !answersFor(v, &r.headers)) {
        run.endRevalidating(io);
        return r;
    }
    const now = span.calendar(io);
    var verdict = run.weigh(io, cache.options.kind, v, &r.headers, now) catch |err| {
        // A 304 answers the client's question, not the caller's.
        if (!callers) {
            r.deinit(io);
            return err;
        }
        run.cacheFailed(err);
        return r;
    };
    const meta: Cache.Meta = .{ .requested = run.requested_at, .received = now, .age = rules.age(&r.headers), .vary = v.entry.meta.vary };
    switch (verdict.does) {
        .update => cache.store.update(io, &v.entry, meta, verdict.fresh.?.text) catch |err| run.storeFailed(io, err),
        .leave => {},
        .remove, .anew => run.forget(io, cache, run.url),
    }
    if (callers) {
        if (verdict.fresh) |*f| f.release(io, gpa);
        run.endRevalidating(io);
        return r;
    }
    r.deinit(io);
    const fresh = verdict.fresh orelse {
        run.endRevalidating(io);
        run.anew = true;
        return null;
    };
    gpa.free(fresh.text);
    // `entry` still names the variant's old head; the fresh one is served.
    const entry = v.entry;
    v.stored.release(io);
    run.revalidating = null;
    return try run.fromStored(io, cache, entry, fresh.stored, ageOf(&fresh.stored.parsed.headers, meta, now), .revalidated);
}

/// What answers in place of an attempt that failed with `err` and is not made
/// again; null for the failure itself. An origin that is not reached, or does
/// not answer in time, is what a gateway says 502 and 504 for.
fn insteadOf(run: *Run, io: Io, err: Error) Error!?Response {
    if (err != error.ConnectionFailed and err != error.TimedOut) return null;
    const cache = run.shared.options.cache orelse return null;
    const kept = try run.staleIfError(io, cache) orelse return null;
    // No response came to judge the credentials sent by.
    run.releaseEntry(io);
    return kept;
}

/// The stale variant the origin was asked about, served where its
/// `stale-if-error` lets it stand in for an error now (RFC 5861 §4); null with
/// none, or with one that may not, which stays the run's.
fn staleIfError(run: *Run, io: Io, cache: *Cache) Error!?Response {
    const v = run.revalidating orelse return null;
    const headers = &v.stored.parsed.headers;
    const said = rules.readResponse(headers);
    const allowed = said.stale_if_error orelse return null;
    if (!rules.mayServeStale(cache.options.kind, said, v.asked)) return null;
    const now = span.calendar(io);
    const age = ageOf(headers, v.entry.meta, now);
    const life = rules.lifetime(cache.options.kind, @backingInt(v.stored.parsed.status), headers, cache.heuristicCap(), now) orelse 0;
    if (age -| life > allowed) return null;
    run.revalidating = null;
    return try run.fromStored(io, cache, v.entry, v.stored, age, .stale);
}

/// Whether `status` is one of those `stale-if-error` counts as an error (RFC
/// 5861 §4): 500, 502, 503 and 504.
fn isError(status: std.http.Status) bool {
    return switch (status) {
        .internal_server_error, .bad_gateway, .service_unavailable, .gateway_timeout => true,
        else => false,
    };
}

/// A response from the network, through the cache: a 304 answering a
/// revalidation goes to `notModified`, null when it has the origin asked
/// again; an error answering one becomes the stale variant where
/// `staleIfError` allows; and a response that may be stored goes into the
/// store as it is read (§3).
fn throughCache(run: *Run, io: Io, response: Response) Error!?Response {
    const c = run.shared;
    const cache = c.options.cache orelse return response;
    var r = response;
    const status = @backingInt(r.status);
    if (!run.cacheable()) return r;
    r.cache = .miss;
    if (run.revalidating) |*v| {
        if (status == 304 and v.validates()) return run.notModified(io, cache, r);
        if (isError(r.status)) {
            errdefer r.deinit(io);
            if (try run.staleIfError(io, cache)) |kept| {
                r.deinit(io);
                return kept;
            }
        }
        run.endRevalidating(io);
    }
    var arena: std.heap.ArenaAllocator = .init(c.context.gpa);
    defer arena.deinit();
    const request = run.asking(io, arena.allocator(), .sent) catch {
        run.cacheFailed(error.OutOfMemory);
        return r;
    };
    const vary_field = together(arena.allocator(), r.headers.fields, "vary") catch {
        run.cacheFailed(error.OutOfMemory);
        return r;
    };
    if (!rules.storable(cache.options.kind, true, status, &request.headers, &r.headers) or !run.foreseen(&request, vary_field orelse "")) return r;
    if (r.headers.get("content-length")) |text| if (h1.parseLength(text)) |n| if (aegis.units.Bytes(u64).fromRaw(n).compare(cache.options.max_entry) == .gt) return r;
    const vary = (Cache.varyOf(arena.allocator(), vary_field, &request, Asking.value) catch {
        run.cacheFailed(error.OutOfMemory);
        return r;
    }) orelse return r;
    const head = storedHead(c.context.gpa, &r) catch {
        run.cacheFailed(error.OutOfMemory);
        return r;
    };
    defer c.context.gpa.free(head);
    // Written out, it may be longer than it came, and past what is read again.
    if (!Head.restores(head.len, c.options.limits)) return r;
    const meta: Cache.Meta = .{ .requested = run.requested_at, .received = span.calendar(io), .age = rules.age(&r.headers), .vary = vary };
    const key = storeKey(arena.allocator(), run.url) catch {
        run.cacheFailed(error.OutOfMemory);
        return r;
    };
    const writing = cache.store.begin(io, key, meta, head) catch |err| {
        if (err == error.Canceled) {
            r.deinit(io);
            return error.Canceled;
        }
        run.cacheFailed(err);
        return r;
    };
    if (writing) |w| {
        // The body goes to the store as it is read, and is kept at `deinit`
        // when it ended whole.
        aegis.assert.invariant(!r.started, "!r.started");
        aegis.assert.invariant(r.tee == null, "r.tee == null");
        aegis.assert.invariant(r.stored == null, "r.stored == null");
        r.tee = .{ .cache = cache, .writing = w, .observer = c.context.observer };
    }
    return r;
}

/// Whether no cache stores the field nor takes it from a 304: the connection's
/// own (RFC 9110 §7.6.1), the framing, which a stored body has its own of,
/// and `Age`, which `Cache.Meta` has and the cache sets (§3.1, §3.2).
fn notStored(name: []const u8) bool {
    for ([_][]const u8{ "connection", "keep-alive", "proxy-connection", "te", "transfer-encoding", "upgrade", "trailer", "proxy-authenticate", "proxy-authorization", "content-length", "age" }) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    return false;
}

/// Fields a cache goes by, which stay whatever `Connection` says: they are for
/// every recipient (RFC 9110 §7.6.1).
const always_kept = [_][]const u8{ "cache-control", "date", "etag", "expires", "last-modified", "vary" };

/// Whether a cache stores `f`, a field of `headers`: none of `notStored`, and
/// none the message's `Connection` names as this connection's.
fn stores(headers: *const fields.Headers, f: fields.Field) bool {
    if (notStored(f.name)) return false;
    for (always_kept) |name| if (std.ascii.eqlIgnoreCase(f.name, name)) return true;
    var lines = headers.iterator();
    while (lines.next()) |line| if (std.ascii.eqlIgnoreCase(line.name, "connection") and fields.ListIterator.contains(line.value, f.name)) return false;
    return true;
}

/// Whether `headers` has a field `name` that a cache stores.
fn storesNamed(headers: *const fields.Headers, name: []const u8) bool {
    var it = headers.iterator();
    while (it.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, name) and stores(headers, f)) return true;
    return false;
}

/// A response's head as the store keeps it: its status line and the fields
/// a cache keeps, each a line, with no blank line after.
fn storedHead(gpa: std.mem.Allocator, r: *const Response) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = &out.writer;
    w.print("HTTP/1.1 {d} {s}\r\n", .{ @backingInt(r.status), if (r.reason.len != 0) r.reason else r.status.phrase() orelse "" }) catch return error.OutOfMemory;
    var it = r.headers.iterator();
    while (it.next()) |f| if (stores(&r.headers, f)) h1.writeField(w, .{ .name = f.name, .value = f.value }) catch return error.OutOfMemory;
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

/// The stored head brought up to date by a 304's fields (§3.2): each field
/// the 304 sends replaces the stored ones of its name; the rest stay. A
/// stored `Date` is `now`, when the 304 came, where the 304 has none (RFC
/// 9110 §6.6.1): the response is as old as its last check.
fn mergeHead(gpa: std.mem.Allocator, stored: *const Stored, answered: *const fields.Headers, now: wire.Second) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = &out.writer;
    const text = stored.head.bytes();
    const line_end = std.mem.findScalar(u8, text, '\n').? + 1;
    w.writeAll(text[0..line_end]) catch return error.OutOfMemory;
    var kept = stored.parsed.headers.iterator();
    while (kept.next()) |f| {
        if (storesNamed(answered, f.name)) continue;
        var date: [span.http_date_len]u8 = undefined;
        const value = if (std.ascii.eqlIgnoreCase(f.name, "date")) span.httpDateOf(now, &date) orelse f.value else f.value;
        h1.writeField(w, .{ .name = f.name, .value = value }) catch return error.OutOfMemory;
    }
    var fresh = answered.iterator();
    while (fresh.next()) |f| if (stores(answered, f)) h1.writeField(w, .{ .name = f.name, .value = f.value }) catch return error.OutOfMemory;
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

/// An unsafe method's success removes the stored responses of its URL, and
/// of `Location` and `Content-Location` on the same origin (§4.4).
fn invalidate(run: *Run, io: Io, cache: *Cache, r: *const Response) void {
    run.forget(io, cache, run.url);
    const buffers = &run.shared.context.buffers;
    for ([_][]const u8{ "location", "content-location" }) |name| {
        const reference = r.headers.get(name) orelse continue;
        // Room for every byte of both percent-encoded.
        const buffer = buffers.atLeast(io, 3 * (run.url_text.len + reference.len) + 16) catch return run.cacheFailed(error.OutOfMemory);
        defer buffers.release(io, buffer);
        // A reference that does not resolve, or does not parse, names no stored response to remove.
        const target = (url_mod.resolve(run.url_text, reference, buffer) catch null) orelse continue;
        const parsed = (url_mod.parse(target) catch null) orelse continue;
        if (url_mod.sameOrigin(run.url, parsed)) run.forget(io, cache, parsed);
    }
}

/// Remove what is stored for `u`.
fn forget(run: *Run, io: Io, cache: *Cache, u: url_mod.Url) void {
    const gpa = run.shared.context.gpa;
    const key = storeKey(gpa, u) catch return run.cacheFailed(error.OutOfMemory);
    defer gpa.free(key);
    cache.store.remove(io, key) catch |err| run.storeFailed(io, err);
}
