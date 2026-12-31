//! An HTTP client: requests over kept HTTP/1.1 connections or multiplexed
//! HTTP/2 ones, or HTTP/3 where asked for, through a proxy when one is set, with TLS, timeouts,
//! decompression, redirects, retries, cookies and answers to servers' and
//! proxies' challenges.
//!
//! A client may be used by several tasks at once. It must not move once it
//! has made a request: connections point at its shared state.

const std = @import("std");
const sync = @import("../sync.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Outgoing = @import("Outgoing.zig");
const Run = @import("Run.zig");
const BufferPool = @import("../transport/BufferPool.zig");
const Context = @import("../transport/Context.zig");
const Stream = @import("../transport/Stream.zig");
const Head = @import("../transport/Head.zig");
const Shared = @import("Shared.zig");

const Client = @This();

/// Private: the connections, the pool, the answers and the options.
shared: Shared,

/// A client with `options`. Nothing is allocated until the first request.
pub fn init(gpa: Allocator, options: Options) Client {
    var o = options;
    o.limits.max_head = .fromRaw(@min(o.limits.max_head.raw(), 64 << 10));
    o.limits.max_fields = @min(o.limits.max_fields, Head.field_limit);
    return .{ .shared = .{
        .context = .init(gpa, .{
            .proxy = options.proxy,
            .tls = options.tls,
            .timeouts = options.timeouts,
            .limits = o.limits,
            .http2 = options.http2_settings,
            .http3_datagrams = options.http3_datagrams,
            .dial = options.dial,
            .resolver = options.resolver,
            .dns_cache = options.dns_cache,
            .observer = options.observer,
            .max_zstd_window = options.max_zstd_window,
            .max_brotli_window = options.max_brotli_window,
            .max_free_buffers = @as(u32, options.pool.max_idle) * 2 + 4,
        }),
        .pool = .init(gpa, options.pool),
        .origin_auth = .init(gpa),
        .options = o,
        .ways = .init(gpa),
    } };
}

/// Close every kept connection, TLS close_notify sent as a courtesy within
/// the activity timeout, and release everything. What was sent over HTTP/3 and
/// is on its way still arrives, for as long as the server takes some of it
/// within that time. Exchanges still holding connections must have been
/// released first.
pub fn deinit(c: *Client, io: Io) void {
    const s = &c.shared;
    s.ways.deinit(io);
    while (s.pool.drain(io)) |k| s.pool.close(io, k);
    if (s.options.http3.engine()) |engine| engine.end(&s.engine_kept, &s.context, io);
    s.pool.deinit(io);
    s.origin_auth.deinit(io);
    s.context.deinit(io);
    c.* = undefined;
}

/// How a client connects and what it does with what comes back.
pub const Options = Shared.Options;

/// What a client's HTTP/2 connections allow, and whether they ask after a
/// silent server (`Options.http2_settings`).
pub const Http2Settings = Shared.Http2Settings;

/// When a client speaks HTTP/3 (`Options.http3`).
pub const Http3 = Shared.Http3;

/// Credentials for one origin (`Options.auth`).
pub const FixedAuth = Shared.FixedAuth;

/// Why a request failed.
pub const SendError = Shared.SendError;

/// A request, to its final response: connect or reuse, write the request,
/// read the response's head, and follow the policy — redirects, retries,
/// challenges answered — until a response is the answer. The body is read
/// through the response.
pub fn send(c: *Client, io: Io, request: Request) SendError!Response {
    if (request.body == .streamed) return error.InvalidBody;
    var run: Run = try .init(&c.shared, io, request);
    defer run.deinit(io);
    return run.complete(io, null);
}

/// Start a request whose body the caller writes: the request's body must
/// be `.streamed`, or `.none` for chunks. The head goes out with the body,
/// or, with `expect_continue`, before it, waiting for the go-ahead: a
/// server that answers instead has the body dropped as it is written, and
/// its answer is `finish`'s. `Outgoing.finish` reads the response and
/// follows the policy, though no redirect or retry can send a body the
/// caller streamed again. `Request.trailers` follow a body of no declared
/// length alone.
pub fn begin(c: *Client, io: Io, request: Request) SendError!Outgoing {
    const length: ?u64 = switch (request.body) {
        .streamed => |s| s.length,
        .none => null,
        .bytes, .reader, .source => return error.InvalidBody,
    };
    // HTTP/1.1 has no place for a trailer after a declared length.
    if (length != null and request.trailers != .none) return error.InvalidBody;
    const s = &c.shared;
    var written = request;
    written.body = .{ .streamed = .{ .length = length, .both_ways = request.body == .streamed and request.body.streamed.both_ways } };
    var run: Run = try .init(s, io, written);
    errdefer run.deinit(io);
    const buffer = try s.context.buffers.acquire(io, .record);
    errdefer s.context.buffers.release(io, buffer);
    var r = try run.route(io);
    var refusals: u8 = 0;
    // Nothing of the body is taken yet: one that a server refuses unprocessed goes
    // again, as `send` has it.
    while (true) return open(io, &run, r, refusals, buffer) catch |err| switch (err) {
        error.Refused => if (run.goesAgain(&r, &refusals)) continue else return error.ConnectionFailed,
        else => |e| return e,
    };
}

/// One attempt at beginning a request on `r`: a connection, and the head on it.
fn open(io: Io, run: *Run, r: Context.Route, refusals: u8, buffer: BufferPool.Buffer) Run.StreamError!Outgoing {
    const s = run.shared;
    const request = &run.request;
    const length = request.body.streamed.length;
    var lease = try run.acquireAgain(io, &r, refusals);
    errdefer run.releaseFailed(io, lease);
    try run.mayGoOn(io, &lease, r);
    try run.prepareAttempt(io);
    if (request.diagnostics) |d| d.stage = .write;
    run.sent = true;
    const expect = request.expect_continue and (length orelse 1) != 0;
    if (lease.reused) sync.bump(&s.context.counters.reused);
    switch (lease.kind) {
        .h1 => |conn| {
            run.writeHead(io, conn, r, if (length) |n| .{ .length = n } else .chunked, expect) catch
                return conn.writeError();
            if (expect) {
                conn.flush() catch return conn.writeError();
                if (try run.awaitContinue(io, conn)) |refused| return refusedEarly(run.*, refused, buffer);
            }
            if (request.body.streamed.both_ways) conn.goBothWays() else if ((length orelse 1) != 0) conn.heedAnswer();
            const out = conn.writer();
            return .{
                .run = run.*,
                .carrier = .{ .conn = conn },
                .buffer = buffer,
                .body = if (length) |n| .{ .length = .init(out, n, buffer) } else .{ .chunked = .init(out, buffer) },
            };
        },
        .shared => |h| {
            const st = try run.openStream(io, h, length, length == 0, if (expect) .expects else .plain);
            errdefer st.finish(io);
            errdefer run.heedFailure(io, h, st);
            if (expect) if (try run.awaitContinueStream(io, h, st)) |refused| return refusedEarly(run.*, refused, buffer);
            if (request.body.streamed.both_ways) st.goBothWays();
            var out: Outgoing = .{
                .run = run.*,
                .carrier = .{ .stream = .{ .shared = h, .stream = st } },
                .buffer = buffer,
                .body = .{ .data = .{ .stream = st, .io = io, .deadline = run.deadline, .remaining = length } },
            };
            out.body.data.interface.buffer = buffer[0..Stream.frame_data];
            return out;
        },
    }
}

/// A request the server answered before its body: what is written is
/// dropped, and `finish` returns `response`.
fn refusedEarly(run: Run, response: Response, buffer: BufferPool.Buffer) Outgoing {
    return .{ .run = run, .buffer = buffer, .body = .{ .dropped = .init(buffer) }, .early = response };
}

/// What a client has done, read without a lock.
pub const Stats = struct {
    connections_opened: u64,
    /// Exchanges that went over a kept connection: a stale one replaced
    /// by a new connection does not count.
    reused: u64,
    idle: u32,
    in_use: u32,
};

pub fn stats(c: *const Client) Stats {
    const k = &c.shared.context.counters;
    return .{
        .connections_opened = k.opened.load(.monotonic).raw(),
        .reused = k.reused.load(.monotonic).raw(),
        .idle = c.shared.pool.count(),
        .in_use = k.in_use.load(.monotonic).raw(),
    };
}
