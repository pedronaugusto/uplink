//! A reverse proxy: a server `Handler` that sends each request on to an
//! upstream through a `Client` and writes back what came, the bytes as they
//! came both ways. Go's `httputil.ReverseProxy` is the model.
//!
//! The fields that belong to one connection stay on it, `Forwarded` says
//! who asked (RFC 7239), no redirect is followed and no status tried
//! again, and a body streams through without being decoded or gathered.
//! An upstream that cannot be reached is a 502, one that runs out of time
//! a 504. Neither `Client` nor `Server` knows a proxy exists.
//!
//! A proxy must not move once a server holds its `handler`.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const fields = wire.fields;
const Url = wire.url.Url;
const Scratch = @import("transport/Scratch.zig");
const Client = @import("client/Client.zig");
const ClientRequest = @import("client/Request.zig");
const ClientResponse = @import("client/Response.zig");
const ClientUpgraded = @import("client/Upgraded.zig");
const Handler = @import("server/Handler.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");

const ReverseProxy = @This();

/// What a server calls: the proxy finds itself from it.
handler: Handler = .{ .handleFn = handle },
/// Private: where each request's outbound URL and fields are made.
gpa: Allocator,
client: *Client,
options: Options,
/// Private: the upstream, taken apart.
upstream: Url,

/// Where requests go, and how.
pub const Options = struct {
    /// An `http` or `https` URL: a request goes to its scheme and
    /// authority, the request's path joined after the upstream's, and the
    /// request's query after the upstream's. Its text must outlive the
    /// proxy.
    upstream: []const u8,
    /// Changes each request's outbound URL and fields; null sends them as
    /// the proxy made them.
    rewrite: ?*const Rewrite = null,
    /// Each request's time upstream: connecting, the head, each read of
    /// the body. Past it, a 504, or the connection ended when the head has
    /// gone out.
    timeout: Io.Timeout = .none,
};

/// A request on its way upstream, for a `Rewrite` to change.
pub const Outbound = struct {
    /// Where it goes: the upstream with the request's path and query.
    url: []const u8,
    /// What it carries: the request's fields, those of its connection left
    /// out, then the proxy's `Forwarded`.
    headers: std.ArrayList(std.http.Header),
    /// Where a rewrite makes what it sets: freed when the request is done.
    arena: Allocator,
};

/// The hook that decides where a request goes: a field of the type that
/// decides, found from here by `@fieldParentPtr`. What it sets must live
/// until the handler returns: the request's own bytes, the caller's, or
/// `Outbound.arena`'s. An error answers the request with a 500.
pub const Rewrite = struct {
    rewriteFn: *const fn (r: *const Rewrite, io: Io, request: *const Request, out: *Outbound) anyerror!void,

    pub fn rewrite(r: *const Rewrite, io: Io, request: *const Request, out: *Outbound) anyerror!void {
        return r.rewriteFn(r, io, request, out);
    }
};

/// Why a proxy was not made.
pub const InitError = error{
    /// Not an `http` or `https` URL.
    InvalidUpstream,
    /// A client with a cookie jar, which would add its cookies to
    /// requests that came without.
    ClientKeepsCookies,
    /// A client with credentials, which would answer the upstream's 401s
    /// for whoever asked.
    ClientAnswersChallenges,
    /// A client with a `User-Agent` of its own, sent for requests that
    /// came without one.
    ClientNamesItself,
    /// A client with fields or credentials of its own, sent for requests
    /// that came without them.
    ClientAddsFields,
};

/// A proxy to `options.upstream` through `client`, which must outlive it
/// and add nothing of its own to a request.
pub fn init(gpa: Allocator, client: *Client, options: Options) InitError!ReverseProxy {
    const o = &client.shared.options;
    if (o.cookies != null) return error.ClientKeepsCookies;
    if (o.credentials != null) return error.ClientAnswersChallenges;
    if (o.user_agent != null) return error.ClientNamesItself;
    if (o.headers.len != 0 or o.auth != null) return error.ClientAddsFields;
    const upstream = wire.url.parse(options.upstream) catch return error.InvalidUpstream;
    return .{ .gpa = gpa, .client = client, .options = options, .upstream = upstream };
}

/// Why a request could not be answered. Every failure upstream is a
/// status sent instead; these are the downstream's, after its head went.
pub const Error = error{
    /// Writing to the client failed.
    WriteFailed,
    /// The task answering was canceled, or the connection's.
    Canceled,
    /// The upstream's body failed after the head went out: the connection
    /// is ended, so the client sees it cut.
    UpstreamFailed,
    /// The upstream sent a trailer after a body whose length had gone out
    /// in the head, where no trailer can follow. It announced none.
    TrailerAfterLength,
    /// The request's body could not be read.
    BodyFailed,
    /// The rewrite hook failed with an error of its own: answered with a
    /// 500. Its `Canceled` and `OutOfMemory` keep their names.
    RewriteFailed,
    /// No task could be had beside this one to carry a switched
    /// exchange's two directions: answered with a 500.
    ConcurrencyUnavailable,
    OutOfMemory,
};

fn handle(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    const p: *const ReverseProxy = @alignCast(@fieldParentPtr("handler", h));
    return p.forward(io, request, response);
}

/// Send `request` upstream and answer it with what came back.
pub fn forward(p: *const ReverseProxy, io: Io, request: *Request, response: *Response) Error!void {
    if (request.method.eql(.connect)) return answer(io, response, .not_implemented);
    // A transfer coding is this hop's alone, and its bytes would go on with
    // nothing to say what they are.
    if (transferCoded(&request.headers)) return answer(io, response, .not_implemented);
    var scratch: Scratch = undefined;
    try scratch.init(io, &p.client.shared.context.buffers, .small, p.gpa);
    defer scratch.deinit(io);
    const arena = scratch.allocator();
    var out: Outbound = .{ .url = try p.join(arena, request), .headers = .empty, .arena = arena };
    try outboundFields(arena, request, &out.headers);
    if (p.options.rewrite) |r| r.rewrite(io, request, &out) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.RewriteFailed,
    };
    const length = request.length();
    const body: ClientRequest.Body = if (length == 0 or (length == null and request.bodyComplete()))
        .none
    else
        .{ .reader = .{ .reader = request.rawReader(io), .length = length } };
    var upstream = p.client.send(io, .{
        .method = request.method,
        .url = out.url,
        .headers = out.headers.items,
        .body = body,
        .timeout = p.options.timeout,
        .redirects = .none,
        .retries = .none,
        .expect_continue = request.headers.hasToken("expect", "100-continue") and body != .none,
    }) catch |err| return failedUpstream(io, request, response, err);
    defer upstream.deinit(io);
    if (upstream.status == .switching_protocols) return switchWith(io, request, response, &upstream);
    return answerWith(io, response, &upstream);
}

/// After the upstream's 101: the same 101 to the client, then each
/// connection's bytes to the other until either ends.
fn switchWith(io: Io, request: *Request, response: *Response, upstream: *ClientResponse) Error!void {
    const asked = upgradeAsked(request) orelse return answer(io, response, .bad_gateway);
    const switched = std.mem.trim(u8, upstream.headers.get("upgrade") orelse "", " \t");
    // Switched to a protocol nobody asked for.
    if (!std.ascii.eqlIgnoreCase(switched, asked)) return answer(io, response, .bad_gateway);
    response.status = .switching_protocols;
    const h = &upstream.headers;
    for (h.fields) |f| {
        if (hopByHop(h, f.name) or std.ascii.eqlIgnoreCase(f.name, "content-length")) continue;
        response.header(f.name, f.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return answerReset(io, response, .bad_gateway),
        };
    }
    response.header("Connection", "Upgrade") catch |err| return sendFailed(err);
    response.header("Upgrade", switched) catch |err| return sendFailed(err);
    var upgraded = upstream.upgrade(io) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotUpgraded => return answerReset(io, response, .bad_gateway),
    };
    defer upgraded.close(io);
    // The protocol keeps its own time now, as a WebSocket's keepalive does.
    upgraded.unbind();
    // Both ends are taken here, on the task that has the connection to
    // itself: taking one sets the connection's `Io`, which the two tasks
    // must not both do.
    var pipe: Pipe = .{ .upgraded = &upgraded, .from_upstream = upgraded.reader(io), .to_upstream = upgraded.writer(io) };
    var ended: [2]Pipe.Ended = undefined;
    var select: Io.Select(Pipe.Ended) = .init(io, &ended);
    defer select.cancelDiscard();
    // Both directions have their tasks before the 101 goes: past it there
    // is no status left to say that one could not be had.
    select.concurrent(.up, Pipe.toUpstream, .{ io, &pipe }) catch return error.ConcurrencyUnavailable;
    select.concurrent(.down, Pipe.toDownstream, .{ io, &pipe }) catch return error.ConcurrencyUnavailable;
    pipe.take(io, response.hijack(io) catch |err| return sendFailed(err));
    // Either end ending ends both; a direction canceled is the exchange's
    // cancel, both connections closed on the way out.
    switch (select.await() catch return error.Canceled) {
        inline else => |outcome| outcome catch return error.Canceled,
    }
}

/// The two connections of a switched exchange, and a task each way.
const Pipe = struct {
    /// The upstream's connection, whose record says why a read or write on it failed.
    upgraded: *ClientUpgraded,
    /// The upstream's two ends.
    from_upstream: *Io.Reader,
    to_upstream: *Io.Writer,
    /// The client's connection once it is taken over, and the two tasks'
    /// wait for it.
    hijacked: aegis.BlockingGuarded(?Response.Hijacked) = .init(null),
    taken: aegis.Condition = .initLimit(2),

    /// How each direction ended: its stream's end or a failure, or its cancel.
    const Ended = union(enum) { up: Io.Cancelable!void, down: Io.Cancelable!void };

    /// Hand the tasks the client's connection.
    fn take(pipe: *Pipe, io: Io, hijacked: Response.Hijacked) void {
        {
            var held = pipe.hijacked.acquireUncancelable(io);
            defer held.deinit(io);
            held.value().* = hijacked;
        }
        pipe.taken.broadcast(io);
    }

    /// The client's connection, once it is taken over.
    fn awaitTaken(pipe: *Pipe, io: Io) Io.Cancelable!Response.Hijacked {
        var held = try pipe.hijacked.acquire(io);
        defer held.deinit(io);
        while (held.value().* == null) held.wait(&pipe.taken, io, .none) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            // No deadline, and two waiters at most.
            error.Timeout, error.WaiterLimit => unreachable,
        };
        return held.value().*.?;
    }

    /// The client's bytes to the upstream, until either end ends or fails.
    fn toUpstream(io: Io, pipe: *Pipe) Io.Cancelable!void {
        const hijacked = try pipe.awaitTaken(io);
        while (true) {
            try io.checkCancel();
            pump(hijacked.reader, pipe.to_upstream) catch return pipe.ended(hijacked);
            pipe.to_upstream.flush() catch return pipe.ended(hijacked);
        }
    }

    /// The upstream's bytes to the client, until either end ends or fails.
    fn toDownstream(io: Io, pipe: *Pipe) Io.Cancelable!void {
        const hijacked = try pipe.awaitTaken(io);
        while (true) {
            try io.checkCancel();
            pump(pipe.from_upstream, hijacked.writer) catch return pipe.ended(hijacked);
            hijacked.flush() catch return pipe.ended(hijacked);
        }
    }

    /// Why a direction stopped: a read or write either connection failed for
    /// a cancel is the task's cancel; anything else (a stream's end, a broken
    /// connection) ends the pipe.
    fn ended(pipe: *Pipe, hijacked: Response.Hijacked) Io.Cancelable!void {
        if (hijacked.canceled() or pipe.upgraded.canceled()) return error.Canceled;
    }

    /// One read's worth from `from` into `to`; the end of either is a
    /// failure here, as it ends the pipe.
    fn pump(from: *Io.Reader, to: *Io.Writer) error{Ended}!void {
        _ = from.stream(to, .limited(to.buffer.len)) catch return error.Ended;
    }
};

/// Answer with the upstream's response: its status, its fields but those
/// of its connection, its body as it came, and its trailer.
fn answerWith(io: Io, response: *Response, upstream: *ClientResponse) Error!void {
    response.status = upstream.status;
    const h = &upstream.headers;
    for (h.fields) |f| {
        if (hopByHop(h, f.name) or std.ascii.eqlIgnoreCase(f.name, "content-length")) continue;
        response.header(f.name, f.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // A field the server cannot send is a broken upstream.
            else => return answerReset(io, response, .bad_gateway),
        };
    }
    const announced = h.get("trailer") != null;
    const length = declaredLength(h) catch return answerReset(io, response, .bad_gateway);
    if (length) |n| if (!announced) response.setLength(n) catch |err| return sendFailed(err);
    const from = upstream.reader(io);
    const to = response.writer(io) catch |err| return sendFailed(err);
    var flushed = false;
    var owed = false;
    while (true) {
        // A step moves at most what the response's buffer holds.
        const n = from.stream(to, .limited(to.buffer.len)) catch |err| switch (err) {
            error.EndOfStream => break,
            error.WriteFailed => return response.failure(),
            error.ReadFailed => {
                const failed = upstream.failure();
                if (failed == error.Canceled) return error.Canceled;
                if (response.headSent()) return error.UpstreamFailed;
                return answerReset(io, response, if (failed == error.TimedOut) .gateway_timeout else .bad_gateway);
            },
        };
        if (length != null) continue;
        // A body of no declared length streams: what came goes on before the
        // wait for more, as an event stream needs it to. The first piece goes
        // at once, which keeps the server from coding the rest.
        owed = owed or n != 0;
        if (!owed or (flushed and upstream.ready(io))) continue;
        response.flush(io) catch |err| return sendFailed(err);
        flushed = true;
        owed = false;
    }
    if (upstream.trailers()) |t| {
        if (length != null and !announced) return error.TrailerAfterLength;
        for (t.fields) |f| response.trailer(f.name, f.value) catch |err| return sendFailed(err);
    }
    // A HEAD's answer with no length declared goes as a streamed body's head
    // does: ended with nothing written, it would say the length is zero.
    if (response.head_only and (length == null or announced)) response.flush(io) catch |err| return sendFailed(err);
    response.end(io) catch |err| return sendFailed(err);
}

/// The status a failure to send stands for, or the failure itself when it
/// is the downstream's.
fn failedUpstream(io: Io, request: *Request, response: *Response, err: Client.SendError) Error!void {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.TimedOut => answer(io, response, .gateway_timeout),
        // The request's own body failed: the client's fault, or its
        // connection's.
        error.BodyReadFailed, error.BodyIncomplete => if (request.bodyFault()) |status|
            answer(io, response, status)
        else switch (request.failure()) {
            error.Canceled => error.Canceled,
            else => error.BodyFailed,
        },
        else => answer(io, response, .bad_gateway),
    };
}

/// Send `status` alone, as the whole answer.
fn answer(io: Io, response: *Response, status: std.http.Status) Error!void {
    response.status = status;
    response.send(io, "") catch |err| return sendFailed(err);
}

/// Forget what was set from the upstream and send `status` instead.
fn answerReset(io: Io, response: *Response, status: std.http.Status) Error!void {
    response.reset(io);
    return answer(io, response, status);
}

fn sendFailed(err: Response.Error) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.WriteFailed,
    };
}

/// The upstream's URL with the request's path joined after its own, and
/// the request's query after its own.
fn join(p: *const ReverseProxy, arena: Allocator, request: *const Request) error{OutOfMemory}![]const u8 {
    const u = p.upstream;
    var w: Io.Writer.Allocating = .init(arena);
    const query_at = std.mem.findScalar(u8, u.target, '?') orelse u.target.len;
    const base_path = std.mem.trimEnd(u8, u.target[0..query_at], "/");
    const base_query: ?[]const u8 = if (query_at < u.target.len) u.target[query_at + 1 ..] else null;
    // An allocating writer fails only for want of memory.
    writeJoined(&w.writer, u, base_path, base_query, request) catch return error.OutOfMemory;
    return w.written();
}

fn writeJoined(w: *Io.Writer, u: Url, base_path: []const u8, base_query: ?[]const u8, request: *const Request) Io.Writer.Error!void {
    try w.writeAll(if (u.secure) "https://" else "http://");
    try u.writeAuthority(w, false);
    try w.writeAll(base_path);
    if (request.path.len == 0 or request.path[0] != '/') try w.writeByte('/');
    try w.writeAll(request.path);
    if (base_query != null or request.query != null) try w.writeByte('?');
    if (base_query) |q| try w.writeAll(q);
    if (base_query != null and request.query != null) try w.writeByte('&');
    if (request.query) |q| try w.writeAll(q);
}

/// The request's fields but its connection's, `Host` and its length,
/// which the client writes, then the proxy's `Forwarded` element.
fn outboundFields(arena: Allocator, request: *const Request, out: *std.ArrayList(std.http.Header)) error{OutOfMemory}!void {
    const h = &request.headers;
    try out.ensureTotalCapacity(arena, h.count() + 3);
    var offers_codings = false;
    for (h.fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "te")) {
            // `trailers` is the one element that reaches past a hop: it
            // says the client reads a trailer.
            if (fields.ListIterator.contains(f.value, "trailers")) out.appendAssumeCapacity(.{ .name = "TE", .value = "trailers" });
            continue;
        }
        if (hopByHop(h, f.name)) continue;
        if (std.ascii.eqlIgnoreCase(f.name, "host") or std.ascii.eqlIgnoreCase(f.name, "content-length") or
            std.ascii.eqlIgnoreCase(f.name, "expect")) continue;
        if (std.ascii.eqlIgnoreCase(f.name, "accept-encoding")) offers_codings = true;
        out.appendAssumeCapacity(.{ .name = f.name, .value = f.value });
    }
    // The client's own codings would be decoded for a requester that
    // asked for none: it is sent what it can read.
    if (!offers_codings) out.appendAssumeCapacity(.{ .name = "Accept-Encoding", .value = "identity" });
    out.appendAssumeCapacity(.{ .name = "Forwarded", .value = try forwardedElement(arena, request) });
    if (upgradeAsked(request)) |protocol| {
        try out.append(arena, .{ .name = "Connection", .value = "Upgrade" });
        try out.append(arena, .{ .name = "Upgrade", .value = protocol });
    }
}

/// The protocol an HTTP/1.1 request asks its connection to switch to,
/// carried past the hop; null when it asks none, or asks `h2c`, which is
/// the hop's own.
fn upgradeAsked(request: *const Request) ?[]const u8 {
    if (request.version != .http1_1) return null;
    const h = &request.headers;
    if (!h.hasToken("connection", "upgrade")) return null;
    const protocol = std.mem.trim(u8, h.get("upgrade") orelse return null, " \t");
    if (protocol.len == 0 or std.ascii.eqlIgnoreCase(protocol, "h2c")) return null;
    return protocol;
}

/// `for`, `host` and `proto` of RFC 7239 for this hop.
fn forwardedElement(arena: Allocator, request: *const Request) error{OutOfMemory}![]const u8 {
    var w: Io.Writer.Allocating = .init(arena);
    // An allocating writer fails only for want of memory.
    writeForwarded(&w.writer, request) catch return error.OutOfMemory;
    return w.written();
}

fn writeForwarded(w: *Io.Writer, request: *const Request) Io.Writer.Error!void {
    try w.writeAll("for=");
    if (request.remote) |remote| {
        var buf: [64]u8 = undefined;
        var node: Io.Writer = .fixed(&buf);
        // An address and its port fit 64 bytes.
        try remote.format(&node);
        try writeValue(w, node.buffered());
    } else try w.writeAll("unknown");
    try w.writeAll(";host=");
    try writeValue(w, request.host);
    try w.writeAll(if (request.secure) ";proto=https" else ";proto=http");
}

/// A token as it is, anything else as a quoted string.
fn writeValue(w: *Io.Writer, value: []const u8) Io.Writer.Error!void {
    if (fields.isToken(value)) return w.writeAll(value);
    try w.writeByte('"');
    for (value) |c| {
        if (c == '"' or c == '\\') try w.writeByte('\\');
        try w.writeByte(c);
    }
    try w.writeByte('"');
}

/// The fields that belong to one connection (RFC 9110 §7.6.1), and the
/// ones its `Connection` names.
fn hopByHop(h: *const fields.Headers, name: []const u8) bool {
    const always = [_][]const u8{ "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "proxy-authenticate", "proxy-authorization" };
    for (always) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    var named = h.values("connection");
    while (named.next()) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    return false;
}

/// Whether the body came under a transfer coding besides `chunked`.
fn transferCoded(h: *const fields.Headers) bool {
    var codings = h.values("transfer-encoding");
    while (codings.next()) |c| if (!std.ascii.eqlIgnoreCase(c, "chunked")) return true;
    return false;
}

/// The body's declared length, null when it declares none.
fn declaredLength(h: *const fields.Headers) error{InvalidLength}!?u64 {
    var length: ?u64 = null;
    var values = h.values("content-length");
    while (values.next()) |v| {
        const n = std.fmt.parseUnsigned(u64, v, 10) catch return error.InvalidLength;
        if (length) |l| if (l != n) return error.InvalidLength;
        length = n;
    }
    return length;
}
