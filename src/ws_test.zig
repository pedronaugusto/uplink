//! WebSocket between uplink's own client and server, over loopback on
//! shakedown's simulated network (`test_io.simulated`): the
//! handshake, messages of every kind and size whole and in pieces, control
//! frames, compression both ways, and the protocol's refusals.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const Counting = @import("shakedown").alloc.Counting;
const test_io = @import("testing/io.zig");
const ws = @import("ws.zig");
const wire = @import("uplink.wire");
const Client = @import("client/Client.zig");
const Server = @import("server/Server.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");

const Running = struct {
    server: Server,
    listener: Io.net.Server,
    task: Io.Future(Server.ServeError!void),
    port: u16,

    fn start(gpa: std.mem.Allocator, handler: *Server.Handler) !*Running {
        return startWith(gpa, .{}, handler);
    }

    fn startWith(gpa: std.mem.Allocator, options: Server.Options, handler: *Server.Handler) !*Running {
        const io = test_io.io();
        const r = try gpa.create(Running);
        errdefer gpa.destroy(r);
        r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        errdefer r.listener.deinit(io);
        r.port = r.listener.socket.address.getPort();
        r.server = .init(gpa, handler, options);
        r.task = io.concurrent(Server.serve, .{ &r.server, io, &r.listener }) catch return error.SkipZigTest;
        return r;
    }

    fn stop(r: *Running) void {
        const io = test_io.io();
        r.server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        r.task.await(io) catch {};
        r.server.deinit(io);
        r.listener.deinit(io);
        testing.allocator.destroy(r);
    }

    fn url(r: *const Running, buffer: []u8, path: []const u8) []const u8 {
        return std.mem.print(buffer, "ws://127.0.0.1:{d}{s}", .{ r.port, path }) catch unreachable; // unreachable: callers pass room for a URL
    }
};

/// Echo every message back, as it came.
fn echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const options: ws.AcceptOptions = .{ .protocols = &.{ "chat", "echo" } };
    var accepted: ws.Accepted = undefined;
    ws.accept(&accepted, testing.allocator, io, request, response, options) catch return;
    defer accepted.deinit();
    while (true) {
        const next = accepted.conn.readMessage(testing.allocator, io, .limited(1 << 24)) catch return;
        const message = next orelse return;
        defer testing.allocator.free(message.bytes);
        try accepted.conn.send(io, message.kind, message.bytes);
    }
}

/// Where `echoCounted` takes its memory.
var counted: std.mem.Allocator = undefined;

/// Echo every message back, the connection's own memory from `counted`.
fn echoCounted(io: Io, request: *Request, response: *Response) anyerror!void {
    var accepted: ws.Accepted = undefined;
    try ws.accept(&accepted, counted, io, request, response, .{});
    defer accepted.deinit();
    while (true) {
        const message = try accepted.conn.readMessage(testing.allocator, io, .limited(1 << 16)) orelse return;
        defer testing.allocator.free(message.bytes);
        try accepted.conn.send(io, message.kind, message.bytes);
    }
}

test "a server's idle WebSockets hold no compressor" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var counting: Counting = .init(gpa);
            counted = counting.allocator();
            const running = try Running.startWith(counted, .{}, .of(echoCounted));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var sockets: [8]ws.Opened = undefined;
            var n: usize = 0;
            defer for (sockets[0..n]) |*s| s.deinit(io);
            for (&sockets) |*s| {
                try open(running, &client, s, .{});
                n += 1;
            }
            const before = counting.live_bytes;
            for (&sockets) |*s| {
                try testing.expect(s.conn.deflate != null);
                for (0..2) |_| {
                    try s.conn.send(io, .text, "hello, hello, hello");
                    const back = (try s.conn.readMessage(gpa, io, .limited(1 << 10))).?;
                    defer gpa.free(back.bytes);
                    try testing.expectEqualStrings("hello, hello, hello", back.bytes);
                }
            }
            // Each keeps a decoder and a little room; the compressor, over
            // 200 KiB, is one for them all.
            try testing.expect(counting.live_bytes <= before + sockets.len * (128 << 10));
        }
    }.inSim, .{});
}

test "a client masks a frame where it goes, and a large one leaves little behind" {
    const io = test_io.io();
    const gpa = testing.allocator;
    var counting: Counting = .init(gpa);
    var frames: Frames = .{ .reader = undefined };
    const conn = frames.open("");
    defer conn.deinit();
    conn.gpa = counting.allocator();
    var buffer: [4096]u8 = undefined;
    var sink: Io.Writer.Discarding = .init(&buffer);
    conn.transport.writer = &sink.writer;
    const large = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(large);
    @memset(large, 'x');
    try conn.send(io, .binary, large[0..1000]);
    try expect.equal(@as(u64, 0), counting.allocations);
    try conn.send(io, .binary, large);
    try testing.expect(counting.live_bytes <= 64 << 10);
}

test "a message in pieces goes from the buffers it was written to" {
    const io = test_io.io();
    const gpa = testing.allocator;
    var counting: Counting = .init(gpa);
    var sending: Frames = .{ .reader = undefined };
    const from = sending.open("");
    defer from.deinit();
    from.role = .server;
    from.gpa = counting.allocator();
    var piece: [16]u8 = undefined;
    var small = from.writer(io, .text, &piece);
    try small.interface.writeAll("in one");
    try small.end();
    var long = from.writer(io, .text, &piece);
    try long.interface.writeAll("then ");
    try long.interface.splatByteAll('y', 100);
    try long.interface.writeAll("!");
    try long.end();
    try expect.equal(@as(u64, 0), counting.allocations);

    var receiving: Frames = .{ .reader = undefined };
    const to = receiving.open(sending.writer.buffered());
    defer to.deinit();
    const y: [100]u8 = @splat('y');
    for ([_][]const u8{ "in one", "then " ++ y ++ "!" }) |want| {
        const got = (try to.readMessage(gpa, io, .limited(1 << 10))).?;
        defer gpa.free(got.bytes);
        try testing.expectEqualStrings(want, got.bytes);
    }
}

/// Why the last connection `pinged` read ended, once its handler returned.
var pinged_end: ?anyerror = null;

/// Read messages with a ping after a second's silence, until a read fails.
fn pinged(io: Io, request: *Request, response: *Response) anyerror!void {
    var accepted: ws.Accepted = undefined;
    try ws.accept(&accepted, testing.allocator, io, request, response, .{ .conn = .{ .ping_interval = .fromSeconds(1) } });
    defer accepted.deinit();
    while (true) {
        const next = accepted.conn.readMessage(testing.allocator, io, .limited(1 << 16)) catch |err| {
            pinged_end = err;
            return;
        };
        const message = next orelse return;
        testing.allocator.free(message.bytes);
    }
}

/// How long the server waits for more than `bytes` on a connection to
/// `pinged`, whose client sends them and nothing after: until its close or
/// the connection's end reaches the client.
fn silence(http2: bool, bytes: []const u8) !Io.Duration {
    const gpa = testing.allocator;
    const io = test_io.io();
    pinged_end = null;
    const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(pinged));
    // Stopped last, so the handler has returned.
    defer running.stop();
    var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
    defer client.deinit(io);
    var opened: ws.Opened = undefined;
    try open(running, &client, &opened, .{ .compression = null });
    defer opened.deinit(io);
    const t = &opened.conn.transport;
    const began = Io.Clock.awake.now(io);
    try t.writer.writeAll(bytes);
    try t.flushFn(t, io);
    // The raw reader, so no ping is answered.
    while (true) {
        const h, const size = (wire.ws.parseHeader(t.reader.buffered()) catch break) orelse {
            t.reader.fillMore() catch break;
            continue;
        };
        if (h.opcode == .close) break;
        t.reader.toss(size);
        t.reader.discardAll(@intCast(h.len)) catch break;
    }
    return began.durationTo(Io.Clock.awake.now(io));
}

test "a peer silent between a message's frames, its ping unanswered, is a read that timed out" {
    try test_io.simulated(struct {
        fn inSim() !void {
            for ([_]bool{ false, true }) |http2| {
                const took = try silence(http2, "\x01\x82\x00\x00\x00\x00hi");
                try testing.expect(pinged_end.? == error.TimedOut);
                try testing.expect(took.nanoseconds >= 2 * std.time.ns_per_s and took.nanoseconds < 3 * std.time.ns_per_s);
            }
        }
    }.inSim, .{});
}

test "a peer silent within a frame is a read that timed out, after twice the ping interval" {
    try test_io.simulated(struct {
        fn inSim() !void {
            for ([_]bool{ false, true }) |http2| {
                // A head cut, a payload cut, and a control frame's payload cut.
                for ([_][]const u8{ "\x81", "\x82\xe4\x00\x00\x00\x00ten bytes!", "\x89\x84\x00\x00\x00\x00hi" }) |cut| {
                    const took = try silence(http2, cut);
                    try testing.expect(pinged_end.? == error.TimedOut);
                    try testing.expect(took.nanoseconds >= 2 * std.time.ns_per_s and took.nanoseconds < 3 * std.time.ns_per_s);
                }
            }
        }
    }.inSim, .{});
}

/// Send the first byte of a frame, then nothing until the client is gone.
fn stalled(io: Io, request: *Request, response: *Response) anyerror!void {
    var accepted: ws.Accepted = undefined;
    try ws.accept(&accepted, testing.allocator, io, request, response, .{});
    defer accepted.deinit();
    try accepted.stream.writer.writeByte(0x88);
    try accepted.stream.flush();
    // However the client's side ends, the wait for it is over.
    _ = accepted.stream.reader.discardRemaining() catch return;
}

test "a close waits its timeout for the peer's, a frame begun or not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(stalled));
            defer running.stop();
            for ([_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } }) |options| {
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var opened: ws.Opened = undefined;
                try open(running, &client, &opened, .{ .conn = .{ .close_timeout = .fromSeconds(1) } });
                defer opened.deinit(io);
                const began = Io.Clock.awake.now(io);
                try opened.conn.close(io, wire.ws.Close.normal, "");
                const took = began.durationTo(Io.Clock.awake.now(io));
                try testing.expect(took.nanoseconds >= std.time.ns_per_s and took.nanoseconds < 2 * std.time.ns_per_s);
                try testing.expect(opened.conn.peer_close == null);
            }
        }
    }.inSim, .{});
}

fn open(running: *Running, client: *Client, opened: *ws.Opened, options: ws.ConnectOptions) !void {
    var buf: [64]u8 = undefined;
    try ws.connect(opened, client, testing.allocator, test_io.io(), running.url(&buf, "/"), options);
}

/// An `Io` with no task to spare and no bound of its own on an operation.
const Unbounding = @import("shakedown").Layer(u8, .{
    .concurrent = struct {
        fn concurrent(_: ?*anyopaque, _: usize, _: std.mem.Alignment, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque, *anyopaque) void) Io.ConcurrentError!*Io.AnyFuture {
            return error.ConcurrencyUnavailable;
        }
    }.concurrent,
    .groupConcurrent = struct {
        fn groupConcurrent(_: ?*anyopaque, _: *Io.Group, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.groupConcurrent,
    .batchAwaitConcurrent = struct {
        fn awaitBatch(_: ?*anyopaque, _: *Io.Batch, _: Io.Timeout) Io.Batch.AwaitConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.awaitBatch,
});

test "a ping interval the Io cannot keep refuses the connection at setup, never a connection that just reads" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .of(echo));
            defer running.stop();
            var unbounding: Unbounding = .init(io, 0);
            var seamed: test_io.Seamed = .{};
            const bare = seamed.over(unbounding.io());
            var client: Client = .init(gpa, .{});
            defer client.deinit(bare);
            var buf: [64]u8 = undefined;
            var opened: ws.Opened = undefined;
            if (ws.connect(&opened, &client, gpa, bare, running.url(&buf, "/"), .{ .conn = .{ .ping_interval = .fromSeconds(1) } })) |_| {
                opened.deinit(bare);
                return error.TestUnexpectedResult;
            } else |err| try expect.equal(@as(anyerror, error.ConcurrencyUnavailable), @as(anyerror, err));
        }
    }.inSim, .{});
}

/// Echo for a request that came with its last field.
fn echoLast(io: Io, request: *Request, response: *Response) anyerror!void {
    if (request.headers.get("x-last") != null) return echo(io, request, response);
    response.status = .unauthorized;
    try response.send(io, "");
}

test "every field given for the handshake goes with it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .of(echoLast));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(test_io.io());
            const pads: [50]std.http.Header = @splat(.{ .name = "X-Pad", .value = "1" });
            const headers = pads ++ [_]std.http.Header{.{ .name = "X-Last", .value = "1" }};
            var opened: ws.Opened = undefined;
            try open(running, &client, &opened, .{ .headers = &headers });
            opened.deinit(test_io.io());
        }
    }.inSim, .{});
}

/// The handshake's answer by hand, asking the client for a window of 2^8.
fn narrow(io: Io, request: *Request, response: *Response) anyerror!void {
    const key = std.mem.trim(u8, request.headers.get("sec-websocket-key") orelse return error.TestUnexpectedResult, " \t");
    response.status = .switching_protocols;
    try response.header("Upgrade", "websocket");
    try response.header("Connection", "Upgrade");
    try response.header("Sec-WebSocket-Accept", &wire.ws.acceptKey(key));
    try response.header("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits=8");
    _ = try response.hijack(io);
}

test "an answer that asks the client for a window its encoder cannot keep to is refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .of(narrow));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(test_io.io());
            var opened: ws.Opened = undefined;
            try expect.failure(error.InvalidHandshake, open(running, &client, &opened, .{}));
        }
    }.inSim, .{});
}

test "messages of every kind and size come back whole, compressed or not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .of(echo));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            for ([_]?ws.Compression{ null, .{}, .{ .no_context_takeover = true, .window_bits = 10 } }) |compression| {
                var opened: ws.Opened = undefined;
                try open(running, &client, &opened, .{ .protocols = &.{ "echo", "chat" }, .compression = compression });
                defer opened.deinit(io);
                try testing.expectEqualStrings("chat", opened.protocol.?);
                try expect.equal(compression != null, opened.conn.deflate != null);
                const big = try gpa.alloc(u8, 300_000);
                defer gpa.free(big);
                for (big, 0..) |*b, i| b.* = @truncate(i % 251);
                for ([_]struct { ws.Conn.Kind, []const u8 }{ .{ .text, "hello, κόσμε" }, .{ .binary, big }, .{ .text, "" }, .{ .binary, big[0..126] }, .{ .binary, big[0..65536] } }) |case| {
                    try opened.conn.send(io, case[0], case[1]);
                    const back = (try opened.conn.readMessage(gpa, io, .limited(1 << 24))).?;
                    defer gpa.free(back.bytes);
                    try expect.equal(case[0], back.kind);
                    try expect.equalSlices(u8, case[1], back.bytes);
                }
                // In pieces, a ping between them.
                var piece_buf: [64]u8 = undefined;
                var mw = opened.conn.writer(io, .text, &piece_buf);
                for (0..50) |i| try mw.interface.print("piece {d}; ", .{i});
                try opened.conn.ping(io, "between");
                try mw.end();
                const back = (try opened.conn.readMessage(gpa, io, .limited(1 << 24))).?;
                defer gpa.free(back.bytes);
                try expect.equal(ws.Conn.Kind.text, back.kind);
                try testing.expect(std.mem.startsWith(u8, back.bytes, "piece 0; piece 1; "));
                try testing.expect(std.mem.endsWith(u8, back.bytes, "piece 49; "));
                try opened.conn.close(io, wire.ws.Close.normal, "done");
                try expect.equal(wire.ws.Close.normal, opened.conn.peer_close.?.code);
            }
        }
    }.inSim, .{});
}

/// Send the first half of a message, and the rest once the client has
/// answered it.
fn halves(io: Io, request: *Request, response: *Response) anyerror!void {
    var accepted: ws.Accepted = undefined;
    ws.accept(&accepted, testing.allocator, io, request, response, .{}) catch return;
    defer accepted.deinit();
    var piece: [64]u8 = undefined;
    var mw = accepted.conn.writer(io, .text, &piece);
    try mw.interface.writeAll("the first half, ");
    try mw.interface.flush();
    const answer = (try accepted.conn.readMessage(testing.allocator, io, .limited(16))).?;
    defer testing.allocator.free(answer.bytes);
    try mw.interface.writeAll(answer.bytes);
    try mw.end();
}

test "a flushed piece of a message is read before the message ends, compressed or not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .of(halves));
            defer running.stop();
            for ([_]?ws.Compression{ null, .{} }) |compression| {
                errdefer std.debug.print("compressed: {}\n", .{compression != null});
                var client: Client = .init(gpa, .{});
                defer client.deinit(io);
                var opened: ws.Opened = undefined;
                try open(running, &client, &opened, .{ .compression = compression });
                defer opened.deinit(io);
                try expect.equal(compression != null, opened.conn.deflate != null);
                var buf: [64]u8 = undefined;
                const m = (try opened.conn.next(io, &buf)).?;
                try testing.expectEqualStrings("the first half, ", try m.reader().take("the first half, ".len));
                try opened.conn.send(io, .text, "and the rest");
                try testing.expectEqualStrings("and the rest", try m.reader().take("and the rest".len));
                try expect.failure(error.EndOfStream, m.reader().takeByte());
            }
        }
    }.inSim, .{});
}

test "a flush with nothing written since the last adds no frame" {
    const io = test_io.io();
    const gpa = testing.allocator;
    for ([_]?wire.ws.Deflate{ null, .{} }) |deflate| {
        errdefer std.debug.print("compressed: {}\n", .{deflate != null});
        var sending: Frames = .{ .reader = undefined };
        const from = sending.open("");
        defer from.deinit();
        from.role = .server;
        from.deflate = deflate;
        var piece: [8]u8 = undefined;
        var mw = from.writer(io, .text, &piece);
        try mw.interface.flush();
        try expect.equal(@as(usize, 0), sending.writer.end);
        // More than the buffer holds: a frame has gone, which may lack bytes
        // the compressor keeps.
        try mw.interface.writeAll("longer than it");
        try mw.interface.flush();
        const sent = sending.writer.end;
        try mw.interface.flush();
        try expect.equal(sent, sending.writer.end);
        try mw.end();

        var receiving: Frames = .{ .reader = undefined };
        const to = receiving.open(sending.writer.buffered());
        defer to.deinit();
        to.deflate = deflate;
        const got = (try to.readMessage(gpa, io, .limited(64))).?;
        defer gpa.free(got.bytes);
        try testing.expectEqualStrings("longer than it", got.bytes);
    }
}

/// The fields of a WebSocket handshake over HTTP/1.1, after `Host`.
const handshake_fields = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// Send raw frames from the client side of a WebSocket; what the server
/// sends back, until it closes.
fn rawExchange(running: *Running, gpa: std.mem.Allocator, frames: []const u8) ![]u8 {
    const all = try rawAnswer(running, gpa, "GET / HTTP/1.1\r\nHost: x\r\n" ++ handshake_fields ++ "\r\n", frames);
    defer gpa.free(all);
    if (all.len == 0) return gpa.dupe(u8, "");
    const head_end = std.mem.find(u8, all, "\r\n\r\n").? + 4;
    try testing.expect(std.mem.find(u8, all[0..head_end], "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != null);
    return gpa.dupe(u8, all[head_end..]);
}

/// Send `head`, then `rest`, on a connection of their own; all the server
/// sends back, until it closes, and nothing where it resets.
fn rawAnswer(running: *Running, gpa: std.mem.Allocator, head: []const u8, rest: []const u8) ![]u8 {
    const io = test_io.io();
    const address = try Io.net.IpAddress.parse("127.0.0.1", running.port);
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(head);
    try w.interface.writeAll(rest);
    try w.interface.flush();
    var rbuf: [4096]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    return r.interface.allocRemaining(gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.ReadFailed => gpa.dupe(u8, ""),
        else => |e| e,
    };
}

/// A client's frame: masked with a zero key, which leaves the payload as
/// it is.
fn clientFrame(buf: []u8, first: u8, payload: []const u8) []const u8 {
    std.debug.assert(payload.len < 126);
    buf[0] = first;
    buf[1] = 0x80 | @as(u8, @intCast(payload.len));
    @memset(buf[2..6], 0);
    @memcpy(buf[6..][0..payload.len], payload);
    return buf[0 .. 6 + payload.len];
}

/// The close code of the close frame at the end of what a server sent.
fn closeCode(bytes: []const u8) ?u16 {
    var at: usize = 0;
    var code: ?u16 = null;
    while (at + 2 <= bytes.len) {
        const h, const size = (wire.ws.parseHeader(bytes[at..]) catch return null) orelse return code;
        const payload = bytes[at + size ..][0..@intCast(h.len)];
        if (h.opcode == .close and payload.len >= 2) code = std.mem.readInt(u16, payload[0..2], .big);
        at += size + payload.len;
    }
    return code;
}

test "a WebSocket handshake with a body is a 400" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .of(echo));
            defer running.stop();
            var buf: [256]u8 = undefined;
            const frame = clientFrame(&buf, 0x81, "hi");
            for ([_][]const u8{ "Content-Length: 4\r\n\r\nabcd", "Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n" }) |body| {
                const head = try std.mem.concat(gpa, u8, &.{ "GET / HTTP/1.1\r\nHost: x\r\n", handshake_fields, body });
                defer gpa.free(head);
                const got = try rawAnswer(running, gpa, head, frame);
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 "));
            }
            // One that says it has none is a handshake.
            const empty = try rawAnswer(running, gpa, "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n" ++ handshake_fields ++ "\r\n", clientFrame(&buf, 0x88, "\x03\xe8"));
            defer gpa.free(empty);
            try testing.expect(std.mem.startsWith(u8, empty, "HTTP/1.1 101 "));
        }
    }.inSim, .{});
}

test "a subprotocol is agreed by its exact name, the server's preference first" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .of(echo));
            defer running.stop();
            var buf: [16]u8 = undefined;
            const close = clientFrame(&buf, 0x88, "\x03\xe8");
            for ([_]struct { []const u8, ?[]const u8 }{
                .{ "echo, chat", "chat" },
                .{ "Chat, echo", "echo" },
                .{ "Chat, ECHO", null },
            }) |case| {
                errdefer std.debug.print("{s}\n", .{case[0]});
                var head_buf: [512]u8 = undefined;
                const got = try rawAnswer(running, gpa, try std.mem.print(&head_buf, "GET / HTTP/1.1\r\nHost: x\r\nSec-WebSocket-Protocol: {s}\r\n" ++ handshake_fields ++ "\r\n", .{case[0]}), close);
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 101 "));
                const name = "Sec-WebSocket-Protocol: ";
                const at = std.mem.find(u8, got, name);
                try expect.equal(case[1] != null, at != null);
                if (case[1]) |want| try testing.expect(std.mem.startsWith(u8, got[at.? + name.len ..], want) and got[at.? + name.len + want.len] == '\r');
            }
        }
    }.inSim, .{});
}

test "frames RFC 6455 forbids are refused with the close code it names" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .of(echo));
            defer running.stop();
            var buf: [256]u8 = undefined;
            const Case = struct { []const u8, u16 };
            var cases: [6]Case = undefined;
            var storage: [6][256]u8 = undefined;
            cases[0] = .{ clientFrame(&storage[0], 0x81, "ok \xc3\x28"), wire.ws.Close.invalid_payload };
            cases[1] = .{ clientFrame(&storage[1], 0x80, "lone continuation"), wire.ws.Close.protocol_error };
            cases[2] = .{ clientFrame(&storage[2], 0x83, "reserved opcode"), wire.ws.Close.protocol_error };
            cases[3] = .{ clientFrame(&storage[3], 0xc1, "rsv1 with no extension"), wire.ws.Close.protocol_error };
            cases[4] = .{ clientFrame(&storage[4], 0x09, "fragmented ping"), wire.ws.Close.protocol_error };
            // Unmasked from a client.
            @memcpy(buf[0..4], &[_]u8{ 0x81, 0x02, 'h', 'i' });
            cases[5] = .{ buf[0..4], wire.ws.Close.protocol_error };
            for (cases) |case| {
                const got = try rawExchange(running, gpa, case[0]);
                defer gpa.free(got);
                try expect.equal(case[1], closeCode(got).?);
            }
        }
    }.inSim, .{});
}

test "a ping is answered with its payload, and a close with the same code" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .of(echo));
            defer running.stop();
            var a: [256]u8 = undefined;
            var b: [256]u8 = undefined;
            var frames: [512]u8 = undefined;
            const ping = clientFrame(&a, 0x89, "are you there");
            const close = clientFrame(&b, 0x88, "\x0f\xa0bye");
            @memcpy(frames[0..ping.len], ping);
            @memcpy(frames[ping.len..][0..close.len], close);
            const got = try rawExchange(running, gpa, frames[0 .. ping.len + close.len]);
            defer gpa.free(got);
            const h, const size = (try wire.ws.parseHeader(got)).?;
            try expect.equal(wire.ws.Opcode.pong, h.opcode);
            try testing.expectEqualStrings("are you there", got[size..][0..@intCast(h.len)]);
            try expect.equal(@as(u16, 4000), closeCode(got).?);
        }
    }.inSim, .{});
}

/// One end of an HTTP/2 connection over a raw stream, frames read into
/// events as a test asks for them.
const RawH2 = struct {
    const h2 = wire.h2;
    const hpack = wire.hpack;
    streams: [8]h2.Connection.Stream = @splat(.{}),
    block: [4096]u8 = undefined,
    field_bytes: [4096]u8 = undefined,
    fields: [32]hpack.Field = undefined,
    db: [8192]u8 = undefined,
    de: [129]hpack.Table.Entry = undefined,
    eb: [8192]u8 = undefined,
    ee: [129]hpack.Table.Entry = undefined,
    conn: h2.Connection = undefined,
    stream: Io.net.Stream = undefined,
    rbuf: [32 << 10]u8 = undefined,
    wbuf: [32 << 10]u8 = undefined,
    r: Io.net.Stream.Reader = undefined,
    w: Io.net.Stream.Writer = undefined,

    fn open(c: *RawH2, port: u16) !void {
        const io = test_io.io();
        c.stream = try (try Io.net.IpAddress.parse("127.0.0.1", port)).connect(io, .{ .mode = .stream });
        c.r = c.stream.reader(io, &c.rbuf);
        c.w = c.stream.writer(io, &c.wbuf);
        c.conn = .init(.client, .{ .enable_push = false }, .{}, .{ .streams = &c.streams, .block = &c.block, .field_bytes = &c.field_bytes, .fields = &c.fields, .decoder_bytes = &c.db, .decoder_entries = &c.de, .encoder_bytes = &c.eb, .encoder_entries = &c.ee });
        try c.conn.start(&c.w.interface);
        try c.w.interface.flush();
    }

    fn close(c: *RawH2) void {
        c.stream.close(test_io.io());
    }

    /// The next frame's event, the protocol's own answers sent.
    fn next(c: *RawH2) !?h2.Connection.Event {
        const head_bytes = try c.r.interface.peek(h2.head_len);
        const head = h2.Head.parse(head_bytes[0..h2.head_len]);
        const whole = try c.r.interface.peek(h2.head_len + head.len);
        const payload = whole[h2.head_len..];
        const event = try c.conn.receive(&c.w.interface, head, payload);
        try c.w.interface.flush();
        // An event's bytes live in the reader's buffer until the next read.
        c.r.interface.toss(h2.head_len + head.len);
        return event;
    }
};

test "a WebSocket opens over HTTP/2 by an extended CONNECT, its frames the stream's data" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(echo));
            defer running.stop();
            const c = try gpa.create(RawH2);
            defer gpa.destroy(c);
            c.* = .{};
            try c.open(running.port);
            defer c.close();
            // The server's settings allow an extended CONNECT.
            while (!c.conn.remote.enable_connect_protocol) _ = try c.next();
            const id = try c.conn.open();
            var scratch: [1024]u8 = undefined;
            try c.conn.writeHeaders(&c.w.interface, id, &.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":protocol", .value = "websocket" },
                .{ .name = ":scheme", .value = "http" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "127.0.0.1" },
                .{ .name = "sec-websocket-version", .value = "13" },
                .{ .name = "sec-websocket-protocol", .value = "echo" },
            }, false, &scratch);
            try c.w.interface.flush();
            const status, const chosen = while (true) {
                const event = try c.next() orelse continue;
                if (event != .headers) continue;
                var status: []const u8 = "";
                var chosen: []const u8 = "";
                for (event.headers.fields) |f| {
                    if (std.mem.eql(u8, f.name, ":status")) status = f.value;
                    if (std.mem.eql(u8, f.name, "sec-websocket-protocol")) chosen = f.value;
                }
                break .{ try gpa.dupe(u8, status), try gpa.dupe(u8, chosen) };
            };
            defer gpa.free(status);
            defer gpa.free(chosen);
            try testing.expectEqualStrings("200", status);
            try testing.expectEqualStrings("echo", chosen);
            var frame_buf: [64]u8 = undefined;
            _ = try c.conn.writeData(&c.w.interface, id, clientFrame(&frame_buf, 0x81, "hello over h2"), false);
            try c.w.interface.flush();
            var got: std.ArrayList(u8) = .empty;
            defer got.deinit(gpa);
            while (got.items.len < 2 + 13) {
                const event = try c.next() orelse continue;
                if (event == .data) {
                    try got.appendSlice(gpa, event.data.bytes);
                    try c.conn.giveBack(&c.w.interface, id, event.data.bytes.len);
                }
            }
            const h, const size = (try wire.ws.parseHeader(got.items)).?;
            try expect.equal(wire.ws.Opcode.text, h.opcode);
            try testing.expectEqualStrings("hello over h2", got.items[size..][0..@intCast(h.len)]);
            // A close ends it: the server answers with its own and ends the stream.
            var close_payload: [2]u8 = undefined;
            std.mem.writeInt(u16, &close_payload, 1000, .big);
            _ = try c.conn.writeData(&c.w.interface, id, clientFrame(&frame_buf, 0x88, &close_payload), true);
            try c.w.interface.flush();
            got.clearRetainingCapacity();
            var ended = false;
            while (!ended) {
                const event = try c.next() orelse continue;
                switch (event) {
                    .data => |d| {
                        try got.appendSlice(gpa, d.bytes);
                        ended = d.end_stream;
                    },
                    .reset => ended = true,
                    else => {},
                }
            }
            try expect.equal(@as(?u16, 1000), closeCode(got.items));
        }
    }.inSim, .{});
}

/// A transport whose stream failed: canceled, or broken.
const Failed = struct {
    canceled: bool,
    in: [64]u8 = undefined,
    reader: Io.Reader = .failing,
    writer: Io.Writer = .failing,
    conn: ws.Conn = undefined,

    /// The connection over the failed stream, held here so its transport
    /// finds this.
    fn open(f: *Failed) *ws.Conn {
        f.reader.buffer = &f.in;
        f.conn = .init(testing.allocator, .server, .{ .reader = &f.reader, .writer = &f.writer, .flushFn = flush, .readableFn = readable, .readCanceledFn = wasCanceled, .writeCanceledFn = wasCanceled }, .{}, null);
        return &f.conn;
    }

    fn flush(_: *ws.Conn.Transport, _: Io) Io.Writer.Error!void {
        return error.WriteFailed;
    }

    fn readable(_: *ws.Conn.Transport, _: Io, _: Io.Timeout) Io.Cancelable!@import("net/Timed.zig").Readiness {
        return .ready;
    }

    fn wasCanceled(t: *ws.Conn.Transport) bool {
        const conn: *ws.Conn = @alignCast(@fieldParentPtr("transport", t));
        const f: *Failed = @alignCast(@fieldParentPtr("conn", conn));
        return f.canceled;
    }
};

test "the client opens a WebSocket over HTTP/2 when the server takes an extended CONNECT, and by Upgrade when it does not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(echo));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = running.url(&url_buf, "/");
            // Two at once, each a stream of the one connection.
            var first: ws.Opened = undefined;
            try ws.connect(&first, &client, gpa, io, url, .{ .protocols = &.{"echo"} });
            defer first.deinit(io);
            var second: ws.Opened = undefined;
            try ws.connect(&second, &client, gpa, io, url, .{ .compression = null });
            defer second.deinit(io);
            try testing.expect(first.stream.carrier == .stream);
            try testing.expect(second.stream.carrier == .stream);
            try expect.equal(first.stream.carrier.stream.shared, second.stream.carrier.stream.shared);
            try testing.expectEqualStrings("echo", first.protocol.?);
            const big = try gpa.alloc(u8, 300_000);
            defer gpa.free(big);
            for (big, 0..) |*b, i| b.* = @truncate(i % 251);
            for ([_]*ws.Opened{ &first, &second }) |o| {
                for ([_][]const u8{ "hello over h2", big }) |payload| {
                    try o.conn.send(io, .binary, payload);
                    const back = (try o.conn.readMessage(gpa, io, .limited(1 << 24))).?;
                    defer gpa.free(back.bytes);
                    try expect.equalSlices(u8, payload, back.bytes);
                }
            }
            try first.conn.close(io, wire.ws.Close.normal, "done");
            try expect.equal(wire.ws.Close.normal, first.conn.peer_close.?.code);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);

            // A client in HTTP/1.1 asks by Upgrade, over a connection of its own.
            var plain: Client = .init(gpa, .{});
            defer plain.deinit(io);
            var upgraded: ws.Opened = undefined;
            try ws.connect(&upgraded, &plain, gpa, io, url, .{});
            defer upgraded.deinit(io);
            try testing.expect(upgraded.stream.carrier == .conn);
            try upgraded.conn.send(io, .text, "hello over 1.1");
            const back = (try upgraded.conn.readMessage(gpa, io, .limited(1 << 10))).?;
            defer gpa.free(back.bytes);
            try testing.expectEqualStrings("hello over 1.1", back.bytes);
        }
    }.inSim, .{});
}

test "a stream that failed for a cancelation says so on reads and writes, and one that broke does not" {
    const io = test_io.io();
    for ([_]bool{ true, false }) |canceled| {
        var failed: Failed = .{ .canceled = canceled };
        const conn = failed.open();
        defer conn.deinit();
        const want: anyerror = if (canceled) error.Canceled else error.ConnectionFailed;
        var buffer: [64]u8 = undefined;
        try expect.failure(want, conn.next(io, &buffer));
        try expect.failure(want, conn.send(io, .text, "hello"));
        // The cancel was that send's: the next finds the connection gone.
        try expect.failure(error.ConnectionFailed, conn.send(io, .text, "hello"));
    }
    // A message written in pieces keeps why a frame it drained failed.
    for ([_]bool{ true, false }) |canceled| {
        var failed: Failed = .{ .canceled = canceled };
        const conn = failed.open();
        defer conn.deinit();
        const want: anyerror = if (canceled) error.Canceled else error.ConnectionFailed;
        var piece: [4]u8 = undefined;
        var mw = conn.writer(io, .binary, &piece);
        try expect.failure(error.WriteFailed, mw.interface.writeAll("more than four bytes"));
        try expect.failure(want, mw.end());
    }
}

/// A server that sends without end to a client that takes nothing, and reads
/// beside it: how each ended, and when.
const Pushed = struct {
    var sent: ?anyerror = null;
    var read: ?anyerror = null;
    var took: Io.Duration = .zero;

    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        var accepted: ws.Accepted = undefined;
        try ws.accept(&accepted, testing.allocator, io, request, response, .{ .compression = null, .conn = .{ .ping_interval = .fromSeconds(1) } });
        defer accepted.deinit();
        const began = Io.Clock.awake.now(io);
        var pushing = try io.concurrent(push, .{ &accepted.conn, io });
        defer pushing.cancel(io);
        const message = accepted.conn.readMessage(testing.allocator, io, .limited(64)) catch |err| {
            read = err;
            took = began.durationTo(Io.Clock.awake.now(io));
            pushing.await(io);
            return;
        };
        if (message) |m| testing.allocator.free(m.bytes);
    }

    fn push(conn: *ws.Conn, io: Io) void {
        const piece: [64 << 10]u8 = @splat('x');
        while (true) conn.send(io, .binary, &piece) catch |err| {
            sent = err;
            return;
        };
    }
};

test "a peer that takes nothing ends the connection after twice the ping interval, whoever writes" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } }) |options| {
                Pushed.sent = null;
                Pushed.read = null;
                const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(Pushed.handle));
                defer running.stop();
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var opened: ws.Opened = undefined;
                try open(running, &client, &opened, .{ .compression = null });
                defer opened.deinit(io);
                try io.sleep(.fromSeconds(5), .awake);
                try expect.equal(error.TimedOut, Pushed.sent.?);
                try expect.equal(error.TimedOut, Pushed.read.?);
                try testing.expect(Pushed.took.nanoseconds >= 2 * std.time.ns_per_s and Pushed.took.nanoseconds < 4 * std.time.ns_per_s);
            }
        }
    }.inSim, .{});
}

test "a close ends in its time though another task's message holds the stream up" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(deaf));
            defer running.stop();
            const payload = try gpa.alloc(u8, 12 << 20);
            defer gpa.free(payload);
            @memset(payload, 'x');
            for ([_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } }) |options| {
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var opened: ws.Opened = undefined;
                try open(running, &client, &opened, .{ .compression = null, .conn = .{ .close_timeout = .fromSeconds(1) } });
                defer opened.deinit(io);
                var sending = io.concurrent(sendBinary, .{ &opened.conn, io, payload }) catch return error.SkipZigTest;
                defer _ = sending.cancel(io) catch {};
                try io.sleep(.fromMilliseconds(200), .awake);
                const began = Io.Clock.awake.now(io);
                try opened.conn.close(io, wire.ws.Close.normal, "");
                const took = began.durationTo(Io.Clock.awake.now(io));
                try testing.expect(took.nanoseconds >= std.time.ns_per_s and took.nanoseconds < 2 * std.time.ns_per_s);
            }
        }
    }.inSim, .{});
}

/// Take the connection over and read nothing of it for a while.
fn deaf(io: Io, request: *Request, response: *Response) anyerror!void {
    var accepted: ws.Accepted = undefined;
    try ws.accept(&accepted, testing.allocator, io, request, response, .{});
    defer accepted.deinit();
    try io.sleep(.fromSeconds(3), .awake);
}

fn sendBinary(conn: *ws.Conn, io: Io, payload: []const u8) anyerror!void {
    return conn.send(io, .binary, payload);
}

test "a send canceled at its stream's window is canceled over HTTP/2" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(deaf));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var opened: ws.Opened = undefined;
            try open(running, &client, &opened, .{ .compression = null });
            defer opened.deinit(io);
            // More than any window the server gives.
            const payload = try gpa.alloc(u8, 4 << 20);
            defer gpa.free(payload);
            @memset(payload, 'x');
            var sending = io.concurrent(sendBinary, .{ &opened.conn, io, payload }) catch return error.SkipZigTest;
            try io.sleep(.fromMilliseconds(200), .awake);
            try expect.failure(error.Canceled, sending.cancel(io));
        }
    }.inSim, .{});
}

/// Send more than the peer's windows and buffers take, cancel it once they are shut, and
/// then a ping: what each came to.
fn cutSend(conn: *ws.Conn, io: Io) ![2]?anyerror {
    const payload = try testing.allocator.alloc(u8, 12 << 20);
    defer testing.allocator.free(payload);
    @memset(payload, 'x');
    var sending = io.concurrent(sendBinary, .{ conn, io, payload }) catch return error.SkipZigTest;
    try io.sleep(.fromMilliseconds(200), .awake);
    var got: [2]?anyerror = .{ null, null };
    sending.cancel(io) catch |err| {
        got[0] = err;
    };
    conn.ping(io, "after") catch |err| {
        got[1] = err;
    };
    return got;
}

/// What `cutting` came to, and what the server read of a message its client
/// cut.
const Cut = struct {
    var server: [2]?anyerror = .{ null, null };
    var read: ?anyerror = null;

    /// `/`: read a message, late. `/send`: send one that is cut.
    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        var accepted: ws.Accepted = undefined;
        try ws.accept(&accepted, testing.allocator, io, request, response, .{ .compression = null });
        defer accepted.deinit();
        if (std.mem.eql(u8, request.path, "/send")) {
            server = try cutSend(&accepted.conn, io);
            return;
        }
        try io.sleep(.fromMilliseconds(500), .awake);
        const message = accepted.conn.readMessage(testing.allocator, io, .unlimited) catch |err| {
            read = err;
            return;
        };
        if (message) |m| testing.allocator.free(m.bytes);
    }
};

test "after a send canceled partway nothing goes, where it would be read as the rest of the frame" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            Cut.server = .{ null, null };
            Cut.read = null;
            const running = try Running.startWith(gpa, .{ .h2c = .alongside_http1 }, .of(Cut.handle));
            var stopped = false;
            defer if (!stopped) running.stop();
            for ([_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } }) |options| {
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                {
                    var opened: ws.Opened = undefined;
                    try ws.connect(&opened, &client, gpa, io, running.url(&buf, "/"), .{ .compression = null });
                    defer opened.deinit(io);
                    const got = try cutSend(&opened.conn, io);
                    try expect.equal(error.Canceled, got[0].?);
                    try expect.equal(error.ConnectionFailed, got[1].?);
                    try opened.conn.close(io, wire.ws.Close.normal, "");
                }
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, &client, gpa, io, running.url(&buf, "/send"), .{ .compression = null });
                defer opened.deinit(io);
                // The server's windows and buffers fill, and then open.
                try io.sleep(.fromMilliseconds(500), .awake);
                try testing.expect(std.meta.isError(opened.conn.readMessage(gpa, io, .unlimited)));
                try expect.equal(error.Canceled, Cut.server[0].?);
                try expect.equal(error.ConnectionFailed, Cut.server[1].?);
            }
            running.stop();
            stopped = true;
            try testing.expect(Cut.read != null);
        }
    }.inSim, .{});
}

test "a compressed message that ends inside a block is refused with 1007" {
    const io = test_io.io();
    // A stored block of 100 bytes with two of them; a final block and one
    // that is not, both without their end; and no block at all.
    for ([_][]const u8{ "\x00\x64\x00\x9b\xff\x68\x69", "\xf3\x48\xcd\xc9\xc9", "\xf2\x48\xcd\xc9\xc9", "" }) |payload| {
        var buf: [16]u8 = undefined;
        buf[0] = 0xc2;
        buf[1] = @intCast(payload.len);
        @memcpy(buf[2..][0..payload.len], payload);
        for ([_]usize{ 1, 64 }) |room| {
            errdefer std.debug.print("{x}, {d} at a time\n", .{ payload, room });
            var frames: Frames = .{ .reader = undefined };
            const conn = frames.open(buf[0 .. 2 + payload.len]);
            defer conn.deinit();
            conn.deflate = .{};
            var message_buf: [64]u8 = undefined;
            const m = (try conn.next(io, message_buf[0..room])).?;
            try expect.failure(error.ReadFailed, m.reader().discardRemaining());
            try expect.equal(@as(?u16, wire.ws.Close.invalid_payload), conn.failure);
        }
    }
}

test "after a frame that is refused nothing more is read, and every read fails alike" {
    const io = test_io.io();
    const gpa = testing.allocator;
    // A lone continuation, text that is no UTF-8 and a frame past the limit,
    // each with a whole message after it.
    for ([_]struct { []const u8, u16 }{
        .{ "\x80\x02no", wire.ws.Close.protocol_error },
        .{ "\x81\x02\xc3\x28", wire.ws.Close.invalid_payload },
        .{ "\x82\x0512345", wire.ws.Close.too_big },
    }) |case| {
        errdefer std.debug.print("{d}\n", .{case[1]});
        const bytes = try std.mem.concat(gpa, u8, &.{ case[0], "\x81\x02ok" });
        defer gpa.free(bytes);
        var frames: Frames = .{ .reader = undefined };
        const conn = frames.open(bytes);
        defer conn.deinit();
        conn.options.max_frame = .fromRaw(4);
        for (0..3) |_| try expect.failure(error.ProtocolError, conn.readMessage(gpa, io, .limited(16)));
        try expect.equal(@as(?u16, case[1]), conn.failure);
    }
}

/// A client's transport over frames a server already wrote.
const Frames = struct {
    reader: Io.Reader,
    sink: [256]u8 = undefined,
    writer: Io.Writer = undefined,
    conn: ws.Conn = undefined,

    fn open(f: *Frames, bytes: []const u8) *ws.Conn {
        f.reader = .fixed(bytes);
        f.writer = .fixed(&f.sink);
        f.conn = .init(testing.allocator, .client, .{ .reader = &f.reader, .writer = &f.writer, .flushFn = flush, .readableFn = Failed.readable, .readCanceledFn = never, .writeCanceledFn = never }, .{}, null);
        return &f.conn;
    }

    fn flush(_: *ws.Conn.Transport, _: Io) Io.Writer.Error!void {}

    fn never(_: *ws.Conn.Transport) bool {
        return false;
    }
};

/// Fail every allocation from here on, or none.
fn starve(failing: *testing.FailingAllocator, starved: bool) void {
    failing.fail_index = if (starved) failing.alloc_index else std.math.maxInt(usize);
    failing.resize_fail_index = if (starved) failing.resize_index else std.math.maxInt(usize);
}

test "a message that runs out of memory sends nothing, and the next is read whole" {
    const io = test_io.io();
    const gpa = testing.allocator;
    // Enough that will not compress to outgrow every buffer a small one leaves.
    var content: [20_000]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(0x3c5);
    prng.random().bytes(&content);
    for ([_]?wire.ws.Deflate{ null, .{} }) |deflate| {
        var failing: testing.FailingAllocator = .init(gpa, .{});
        var sent: [4096]u8 = undefined;
        var sending: Frames = .{ .reader = undefined };
        const from = sending.open("");
        defer from.deinit();
        from.gpa = failing.allocator();
        from.deflate = deflate;
        sending.writer = .fixed(&sent);
        try from.send(io, .binary, "before");
        const before = sending.writer.end;
        starve(&failing, true);
        try expect.failure(error.OutOfMemory, from.send(io, .binary, &content));
        try expect.equal(before, sending.writer.end);
        // A ping takes no memory.
        try from.ping(io, "between");
        starve(&failing, false);
        // What the message that did not go held, which the peer never saw.
        try from.send(io, .binary, content[0..200]);

        var receiving: Frames = .{ .reader = undefined };
        const to = receiving.open(sending.writer.buffered());
        defer to.deinit();
        to.role = .server;
        to.deflate = deflate;
        for ([_][]const u8{ "before", content[0..200] }) |want| {
            const got = (try to.readMessage(gpa, io, .limited(1 << 10))).?;
            defer gpa.free(got.bytes);
            try expect.equalSlices(u8, want, got.bytes);
        }
    }
}

test "with no memory to decompress a message, the connection closes, or skips it and reads the next" {
    const io = test_io.io();
    const gpa = testing.allocator;
    // RFC 7692 §7.2.3.2's two messages, the second a reference into the
    // first alone, and one that is not compressed.
    const bytes = "\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00" ++ "\xc1\x05\xf2\x00\x11\x00\x00" ++ "\x81\x02hi";
    for ([_]bool{ true, false }) |closing| {
        var failing: testing.FailingAllocator = .init(gpa, .{});
        var frames: Frames = .{ .reader = undefined };
        const conn = frames.open(bytes);
        defer conn.deinit();
        conn.gpa = failing.allocator();
        conn.deflate = .{};
        starve(&failing, true);
        try expect.failure(error.OutOfMemory, conn.readMessage(gpa, io, .limited(64)));
        if (closing) {
            try conn.close(io, wire.ws.Close.normal, "");
            continue;
        }
        try expect.failure(error.OutOfMemory, conn.readMessage(gpa, io, .limited(64)));
        starve(&failing, false);
        for ([_][]const u8{ "Hello", "hi" }) |want| {
            const got = (try conn.readMessage(gpa, io, .limited(64))).?;
            defer gpa.free(got.bytes);
            try testing.expectEqualStrings(want, got.bytes);
        }
    }
}

test "after a message cut between its frames nothing goes but control frames" {
    const io = test_io.io();
    const content: [1000]u8 = @splat('x');
    for ([_]?wire.ws.Deflate{ null, .{} }) |deflate| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var frames: Frames = .{ .reader = undefined };
        const conn = frames.open("");
        defer conn.deinit();
        conn.gpa = failing.allocator();
        conn.deflate = deflate;
        var piece: [4]u8 = undefined;
        var mw = conn.writer(io, .binary, &piece);
        try mw.interface.writeAll("begun");
        // The rest needs room the first frame did not leave.
        conn.writing.compressed.clearAndFree(conn.gpa);
        starve(&failing, true);
        try expect.failure(error.WriteFailed, mw.interface.writeAll(&content));
        try expect.failure(error.OutOfMemory, mw.end());
        starve(&failing, false);
        try expect.failure(error.ConnectionFailed, conn.send(io, .binary, "another"));
        var next = conn.writer(io, .binary, &piece);
        try expect.failure(error.ConnectionFailed, next.end());
        try conn.ping(io, "still there");
    }
}

test "a message left part read is skipped without its buffer, which its caller may have freed" {
    const io = test_io.io();
    var bytes: [2 + 100 + 4]u8 = undefined;
    bytes[0] = 0x82;
    bytes[1] = 100;
    @memset(bytes[2..102], 'x');
    @memcpy(bytes[102..], "\x81\x02hi");
    var frames: Frames = .{ .reader = undefined };
    const conn = frames.open(&bytes);
    defer conn.deinit();
    const gpa = testing.allocator;
    // Past a page, so freeing it unmaps it: a read of it after faults.
    const first = try gpa.alloc(u8, 64 << 10);
    const m = (try conn.next(io, first)).?;
    try expect.equal(@as(u8, 'x'), try m.reader().takeByte());
    gpa.free(first);
    var second: [16]u8 = undefined;
    const n = (try conn.next(io, &second)).?;
    try expect.equal(ws.Conn.Kind.text, n.kind);
    try testing.expectEqualStrings("hi", try n.reader().take(2));
}

test "a message whose destination fails is counted and checked once, and the next is read" {
    const io = test_io.io();
    // A text of four bytes, a character of two in its middle, and another.
    var frames: Frames = .{ .reader = undefined };
    const conn = frames.open("\x81\x04a\u{e9}b\x81\x02ok");
    defer conn.deinit();
    conn.options.max_message = .fromRaw(4);
    var buf: [16]u8 = undefined;
    const first = (try conn.next(io, &buf)).?;
    var nowhere: Io.Writer = .failing;
    // The piece ends inside the character.
    try expect.failure(error.WriteFailed, first.reader().stream(&nowhere, .limited(2)));
    try expect.failure(error.WriteFailed, first.reader().stream(&nowhere, .limited(2)));
    const second = (try conn.next(io, &buf)).?;
    var out: [8]u8 = undefined;
    const n = try second.reader().readSliceShort(&out);
    try testing.expectEqualStrings("ok", out[0..n]);
}

test "a close's reason is cut at a whole character, and a code never sent goes as none" {
    const io = test_io.io();
    // The 123rd byte is the first half of a character.
    var reason: [124]u8 = undefined;
    for (0..reason.len / 2) |i| reason[2 * i ..][0..2].* = "\u{e9}".*;
    var whole: [2 + 122]u8 = undefined;
    whole[0..2].* = "\x03\xe8".*;
    @memcpy(whole[2..], reason[0..122]);
    const cases = [_]struct { u16, []const u8, []const u8 }{
        .{ 1000, &reason, &whole },
        .{ 1000, reason[0..122], &whole },
        .{ wire.ws.Close.no_status, "", "" },
        .{ wire.ws.Close.abnormal, "gone", "" },
    };
    for (cases) |case| {
        var frames: Frames = .{ .reader = undefined };
        const conn = frames.open("");
        defer conn.deinit();
        conn.role = .server;
        try conn.close(io, case[0], case[1]);
        const sent = frames.writer.buffered();
        try expect.equalSlices(u8, &.{ 0x88, @intCast(case[2].len) }, sent[0..2]);
        try expect.equalSlices(u8, case[2], sent[2..]);
    }
}

test "a whole message too long for its limit leaves the connection reading the next" {
    const io = test_io.io();
    var bytes: [2 + 100 + 4]u8 = undefined;
    bytes[0] = 0x82;
    bytes[1] = 100;
    @memset(bytes[2..102], 'x');
    @memcpy(bytes[102..], "\x81\x02hi");
    var frames: Frames = .{ .reader = undefined };
    const conn = frames.open(&bytes);
    defer conn.deinit();
    try expect.failure(error.StreamTooLong, conn.readMessage(testing.allocator, io, .limited(10)));
    const message = (try conn.readMessage(testing.allocator, io, .limited(10))).?;
    defer testing.allocator.free(message.bytes);
    try expect.equal(ws.Conn.Kind.text, message.kind);
    try testing.expectEqualStrings("hi", message.bytes);
}

test "a compressed message may hold final blocks, at its end or before it, and the next keeps their history" {
    const io = test_io.io();
    const gpa = testing.allocator;
    // RFC 7692 §7.2.3.4's "Hello" in a final block, with its zero byte and
    // without; §7.2.3.2's, which reaches into the message before it; a
    // final block in each of two fragments; and an empty one.
    const hello = "\xf3\x48\xcd\xc9\xc9\x07\x00";
    const again = "\xc1\x05\xf2\x00\x11\x00\x00";
    const bytes = "\xc1\x08" ++ hello ++ "\x00" ++ again ++ "\xc1\x07" ++ hello ++ again ++
        "\x41\x07" ++ hello ++ "\x80\x07" ++ hello ++ again ++ "\xc1\x02\x03\x00" ++ again;
    const want = [_][]const u8{ "Hello", "Hello", "Hello", "Hello", "HelloHello", "Hello", "", "Hello" };
    var whole: Frames = .{ .reader = undefined };
    const conn = whole.open(bytes);
    defer conn.deinit();
    conn.deflate = .{};
    for (want) |text| {
        const got = (try conn.readMessage(gpa, io, .limited(64))).?;
        defer gpa.free(got.bytes);
        try testing.expectEqualStrings(text, got.bytes);
    }
    // The same a byte at a time, the decoder's output full at every one.
    var single: Frames = .{ .reader = undefined };
    const slow = single.open(bytes);
    defer slow.deinit();
    slow.deflate = .{};
    for (want) |text| {
        var one: [1]u8 = undefined;
        const m = (try slow.next(io, &one)).?;
        for (text) |c| try expect.equal(c, try m.reader().takeByte());
        try expect.failure(error.EndOfStream, m.reader().takeByte());
    }
}
