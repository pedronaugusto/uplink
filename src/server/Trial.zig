//! What a handler answers to a request, found out without a socket: the
//! request is read and the answer written by the server's own code, in
//! memory. So a field that cannot be sent, a body that is not as long as its
//! head says or a request the server refuses comes out here as it does on the
//! wire. For the tests of a program's handlers, wrapped and routed as they
//! are served.
//!
//! It is one request in HTTP/1.1 on a connection of its own. Nothing waits, so
//! no timeout runs.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const Headers = wire.fields.Headers;
const Field = wire.fields.Field;
const Body = @import("../transport/Body.zig");
const Context = @import("Context.zig");
const Connection = @import("Connection.zig");
const Handler = @import("Handler.zig");
const tls = @import("../tls.zig");
const Socket = @import("Socket.zig");

const Trial = @This();

status: std.http.Status,
headers: Headers,
/// The body with its framing undone, and under whatever coding its
/// `Content-Encoding` says. After a takeover (`Response.hijack`), what the
/// handler wrote.
body: []const u8,
/// The fields after a chunked body.
trailers: Headers,
/// Whether the body came to the end its head promised. False too for a
/// handler that ended with a 1xx, which no answer followed.
whole: bool,
/// The name of the error the handler failed with; null when it did not.
failed: ?[]const u8,
/// Every byte sent, as it would go over the wire: a 1xx before the answer
/// too.
raw: []const u8,
/// Private: what all of the above is in.
arena: std.heap.ArenaAllocator,

/// The request to answer.
pub const Ask = struct {
    method: wire.Method = .get,
    /// The path and query, escaped as they would be sent.
    target: []const u8 = "/",
    host: []const u8 = "localhost",
    /// `Host`, `Content-Length` and `Transfer-Encoding` are written for you.
    headers: []const std.http.Header = &.{},
    /// Sent with its length; null sends none.
    body: ?[]const u8 = null,
    /// What the handler is told of the connection.
    remote: ?Io.net.IpAddress = null,
    secure: bool = false,
    tls: ?tls.Info = null,
    peer_certificate: ?[]const u8 = null,
    /// The server's options, those of its connections (`tls`, HTTP/2, the
    /// timeouts) set aside.
    options: Context.Options = .{},
};

pub const Error = error{
    /// A method, target or field that no client could send.
    InvalidRequest,
    /// The handler was canceled, and with it the caller's task.
    Canceled,
    OutOfMemory,
};

/// The answer of `handler` to `ask`. Free it with `deinit`.
pub fn run(gpa: Allocator, io: Io, handler: *Handler, ask: Ask) Error!Trial {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const request = try write(arena.allocator(), ask);
    var options = ask.options;
    options.tls = null;
    options.http2 = false;
    options.h2c = .off;
    var watching: Watching = .{ .then = ask.options.observer };
    options.observer = &watching.observer;
    var context: Context = .init(gpa, options);
    defer context.deinit(io);
    var sent: Io.Writer.Allocating = .init(arena.allocator());
    var other: Socket.Offline = .{ .sink = &sent.writer, .remote = ask.remote, .secure = ask.secure, .tls = ask.tls, .peer_certificate = ask.peer_certificate };
    const marked = Connection.answerOnce(&context, handler, io, &other, request);
    if (watching.failed) |name| if (std.mem.eql(u8, name, @errorName(error.Canceled))) return error.Canceled;
    var t = try read(arena.allocator(), &context, io, ask.method, sent.written());
    t.whole = t.whole and marked;
    t.failed = watching.failed;
    // Last: what the arena holds is all taken by now.
    t.arena = arena;
    return t;
}

pub fn deinit(t: *Trial) void {
    t.arena.deinit();
    t.* = undefined;
}

/// `ask` as a client would write it.
fn write(arena: Allocator, ask: Ask) Error![]u8 {
    for (ask.headers) |h| for ([_][]const u8{ "host", "content-length", "transfer-encoding" }) |own| {
        if (std.ascii.eqlIgnoreCase(h.name, own)) return error.InvalidRequest;
    };
    var out: Io.Writer.Allocating = .init(arena);
    h1.writeRequestHead(&out.writer, .{
        .method = ask.method,
        .target = &.{ask.target},
        .host = ask.host,
        .headers = ask.headers,
        .framing = if (ask.body) |b| .{ .length = b.len } else .none,
    }) catch |err| return switch (err) {
        error.InvalidRequestLine, error.InvalidHeader => error.InvalidRequest,
        error.WriteFailed => error.OutOfMemory,
    };
    out.writer.writeAll(ask.body orelse "") catch return error.OutOfMemory;
    return out.written();
}

/// The answer in `raw`. The server wrote it, so it parses; one that was not
/// written at all had no memory to be.
fn read(arena: Allocator, context: *Context, io: Io, method: wire.Method, raw: []const u8) Error!Trial {
    const bytes = try arena.dupe(u8, raw);
    const list = try arena.alloc(Field, std.mem.countScalar(u8, bytes, '\n'));
    var at: usize = 0;
    // A handler that ends with a 1xx has given no answer: that is what is told.
    var early: ?h1.ResponseHead = null;
    var unanswered = false;
    const head = while (true) {
        const parsed = h1.parseResponse(bytes[at..], list, .{
            .max_head = .fromRaw(std.math.lossyCast(u32, bytes.len + 1)),
            .max_fields = std.math.lossyCast(u16, list.len),
        }) catch aegis.assert.never("a server writes a head its own reader takes");
        const found = parsed orelse {
            unanswered = true;
            break early orelse return error.OutOfMemory;
        };
        at += found.len;
        early = found.head;
        // The answer follows a 1xx, all but a switch of protocols.
        if (@backingInt(found.head.status) / 100 != 1 or found.head.status == .switching_protocols) break found.head;
    };
    const taken_over = head.status == .switching_protocols or (method.eql(.connect) and @backingInt(head.status) / 100 == 2);
    const framing: h1.Framing = if (taken_over) .until_close else (h1.responseFraming(method, &head) catch aegis.assert.never("a server frames a body its own reader takes")).framing;
    var in: Io.Reader = .fixed(bytes[at..]);
    var body: Body = .init(&in, framing, &.{});
    body.trailer_pool = &context.buffers;
    body.trailer_io = io;
    defer if (body.trailer.len != 0) context.buffers.release(io, body.trailer);
    var out: Io.Writer.Allocating = .init(arena);
    _ = body.interface.streamRemaining(&out.writer) catch |err| switch (err) {
        // Cut short: `whole` says so, and what there is of it is kept.
        error.ReadFailed => {},
        error.WriteFailed => return error.OutOfMemory,
    };
    return .{
        .status = head.status,
        .headers = head.headers,
        .body = out.written(),
        .trailers = try trailersOf(arena, &body),
        .whole = !unanswered and body.state.current() == .done,
        .failed = null,
        .raw = raw,
        .arena = undefined,
    };
}

fn trailersOf(arena: Allocator, body: *Body) Allocator.Error!Headers {
    const bytes = try arena.dupe(u8, body.trailerBytes() orelse return .{});
    const list = try arena.alloc(Field, std.mem.countScalar(u8, bytes, '\n'));
    return h1.parseTrailer(bytes, list) catch aegis.assert.never("a server writes a trailer its own reader takes");
}

/// Keeps the name of the error a handler failed with, and tells the caller's
/// own observer everything.
const Watching = struct {
    observer: Context.Observer = .{ .eventFn = event },
    then: ?*Context.Observer,
    failed: ?[]const u8 = null,

    fn event(o: *Context.Observer, e: Context.Observer.Event) void {
        const w: *Watching = @alignCast(@fieldParentPtr("observer", o));
        switch (e) {
            .failed => |f| w.failed = f.error_name,
            else => {},
        }
        if (w.then) |then| then.emit(e);
    }
};
