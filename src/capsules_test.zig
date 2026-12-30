//! Datagrams and capsules between uplink's own client and server over HTTP/1.1
//! and HTTP/2, where both go on the stream, on shakedown's simulated network
//! (`test_io.simulated`). HTTP/3's are in `h3_datagram_test.zig`.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("testing/io.zig");
const capsules = @import("capsules.zig");
const wire = @import("uplink.wire");
const Client = @import("client/Client.zig");
const Server = @import("server/Server.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");

const own: wire.capsule.Type = @fromBackingInt(0x29);
const refusal: wire.capsule.Type = @fromBackingInt(0x2a);

/// A server that sends back what comes until its client ends the stream.
const Peer = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    server: Server = undefined,
    listener: Io.net.Server = undefined,
    task: Io.Future(Server.ServeError!void) = undefined,
    /// Of the last stream: how it ended, null for a clean end, and how many
    /// datagrams were passed over.
    ended: ?anyerror = error.NotEnded,
    dropped: u64 = 0,
    /// Whether the last request said that its stream carries capsules.
    is_declared: bool = false,
    /// Answer with this status, a 200 with a type beside it, in place of `accept`.
    wrongly: ?std.http.Status = null,

    fn start(at: *Peer, io: Io) !void {
        at.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        errdefer at.listener.deinit(io);
        at.server = .init(testing.allocator, &at.handler, .{ .h2c = .alongside_http1 });
        at.task = try io.concurrent(Server.serve, .{ &at.server, io, &at.listener });
    }

    /// Every handler has returned once this has.
    fn stop(at: *Peer, io: Io) void {
        at.server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        at.task.await(io) catch {};
        at.server.deinit(io);
        at.listener.deinit(io);
    }

    fn url(at: *const Peer, buffer: []u8) ![]const u8 {
        return std.mem.print(buffer, "http://127.0.0.1:{d}/", .{at.listener.socket.address.getPort()});
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const at: *Peer = @alignCast(@fieldParentPtr("handler", handler));
        at.is_declared = wire.capsule.isDeclared(&request.headers);
        if (at.wrongly) |status| {
            response.status = status;
            if (status == .ok) try response.header("Content-Type", "text/plain");
            _ = try response.hijack(io);
            return;
        }
        var conn = try capsules.accept(io, request, response, "test");
        at.ended = if (converse(io, &conn)) |_| null else |err| err;
        at.dropped = conn.dropped(io);
    }

    fn converse(io: Io, conn: *capsules.Conn) anyerror!void {
        while (true) {
            const next = conn.receive(io) catch |err| {
                if (err != error.CapsuleTooLarge) return err;
                try conn.sendCapsule(io, refusal, "too large");
                continue;
            };
            const message = next orelse return;
            if (message.kind == .datagram) try conn.send(io, message.value, .{}) else try conn.sendCapsule(io, message.kind, message.value);
        }
    }
};

/// The versions whose datagrams go on the stream, as the client asks for them.
const versions = [_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } };

fn expectMessage(conn: *capsules.Conn, io: Io, kind: wire.capsule.Type, value: []const u8) !void {
    const message = try conn.receive(io) orelse return error.Ended;
    try expect.equal(kind, message.kind);
    try expect.equalSlices(u8, value, message.value);
}

test "datagrams and capsules go both ways on the stream of every version, in their order" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for (versions) |options| {
                var peer: Peer = .{};
                try peer.start(io);
                {
                    defer peer.stop(io);
                    var client: Client = .init(testing.allocator, options);
                    defer client.deinit(io);
                    var buffer: [64]u8 = undefined;
                    var opened: capsules.Opened = undefined;
                    try capsules.connect(&opened, &client, testing.allocator, io, try peer.url(&buffer), "test", &.{});
                    defer opened.deinit(io);
                    try testing.expect((opened.stream.carrier == .stream) == (options.http2 == .prior_knowledge));
                    try testing.expect(peer.is_declared);
                    // None goes beside the stream, so there is no bound to say.
                    try testing.expect(opened.conn.maxDatagram(io) == null);
                    const long: [10_000]u8 = @splat('l');
                    try opened.conn.send(io, "first", .{});
                    try opened.conn.sendCapsule(io, own, "second");
                    try opened.conn.send(io, "", .{});
                    try opened.conn.send(io, &long, .{});
                    try expectMessage(&opened.conn, io, .datagram, "first");
                    try expectMessage(&opened.conn, io, own, "second");
                    try expectMessage(&opened.conn, io, .datagram, "");
                    try expectMessage(&opened.conn, io, .datagram, &long);
                }
                try testing.expect(peer.ended == null);
                try expect.equal(@as(u64, 0), peer.dropped);
            }
        }
    }.inSim, .{});
}

test "what is within 16 KiB is read whole, over every version alike" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for (versions) |options| {
                var peer: Peer = .{};
                try peer.start(io);
                {
                    defer peer.stop(io);
                    var client: Client = .init(testing.allocator, options);
                    defer client.deinit(io);
                    var buffer: [64]u8 = undefined;
                    var opened: capsules.Opened = undefined;
                    try capsules.connect(&opened, &client, testing.allocator, io, try peer.url(&buffer), "test", &.{});
                    defer opened.deinit(io);
                    const whole: [16 * 1024]u8 = @splat('w');
                    // About a connection's first buffer, and as much as is promised.
                    for ([_]usize{ 4070, 4080, 4096, 5000, whole.len }) |len| {
                        try opened.conn.send(io, whole[0..len], .{});
                        try expectMessage(&opened.conn, io, .datagram, whole[0..len]);
                        try opened.conn.sendCapsule(io, own, whole[0..len]);
                        try expectMessage(&opened.conn, io, own, whole[0..len]);
                    }
                }
                try testing.expect(peer.ended == null);
                try expect.equal(@as(u64, 0), peer.dropped);
            }
        }
    }.inSim, .{});
}

test "what is larger than an end reads whole is passed over: a datagram is counted, another capsule is an error" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for (versions) |options| {
                var peer: Peer = .{};
                try peer.start(io);
                {
                    defer peer.stop(io);
                    var client: Client = .init(testing.allocator, options);
                    defer client.deinit(io);
                    var buffer: [64]u8 = undefined;
                    var opened: capsules.Opened = undefined;
                    try capsules.connect(&opened, &client, testing.allocator, io, try peer.url(&buffer), "test", &.{});
                    defer opened.deinit(io);
                    const huge: [40_000]u8 = @splat('h');
                    try opened.conn.send(io, &huge, .{});
                    try opened.conn.sendCapsule(io, own, &huge);
                    try opened.conn.send(io, "after", .{});
                    try expectMessage(&opened.conn, io, refusal, "too large");
                    try expectMessage(&opened.conn, io, .datagram, "after");
                }
                try testing.expect(peer.ended == null);
                try expect.equal(@as(u64, 1), peer.dropped);
            }
        }
    }.inSim, .{});
}

test "a stream that ends within a capsule is told from one that ends between two" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for (versions) |options| {
                var peer: Peer = .{};
                try peer.start(io);
                {
                    defer peer.stop(io);
                    var client: Client = .init(testing.allocator, options);
                    defer client.deinit(io);
                    var buffer: [64]u8 = undefined;
                    var opened: capsules.Opened = undefined;
                    try capsules.connect(&opened, &client, testing.allocator, io, try peer.url(&buffer), "test", &.{});
                    defer opened.deinit(io);
                    // A datagram of five bytes, of which two come.
                    try opened.stream.writer(io).writeAll("\x00\x05ab");
                    try opened.stream.flush(io);
                }
                try expect.equal(@as(?anyerror, error.Truncated), peer.ended);
            }
        }
    }.inSim, .{});
}

test "an answer that describes content, or has a status of content, opens no stream of capsules" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var peer: Peer = .{};
            try peer.start(io);
            defer peer.stop(io);
            for ([_]std.http.Status{ .ok, .partial_content }) |status| {
                peer.wrongly = status;
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
                defer client.deinit(io);
                var buffer: [64]u8 = undefined;
                var opened: capsules.Opened = undefined;
                try expect.failure(error.InvalidHandshake, capsules.connect(&opened, &client, testing.allocator, io, try peer.url(&buffer), "test", &.{}));
            }
        }
    }.inSim, .{});
}

test "a request for another protocol, or for none, is refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var peer: Peer = .{};
            try peer.start(io);
            defer peer.stop(io);
            for (versions) |options| {
                var client: Client = .init(testing.allocator, options);
                defer client.deinit(io);
                var buffer: [64]u8 = undefined;
                const url = try peer.url(&buffer);
                var opened: capsules.Opened = undefined;
                try expect.failure(error.HandshakeRefused, capsules.connect(&opened, &client, testing.allocator, io, url, "another", &.{}));
                // A stream of capsules has no content to describe.
                try expect.failure(error.InvalidHeader, capsules.connect(&opened, &client, testing.allocator, io, url, "test", &.{.{ .name = "Content-Type", .value = "text/plain" }}));
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                try expect.equal(std.http.Status.bad_request, response.status);
                var described = try client.send(io, .{ .url = url, .method = if (options.http2 == .off) .get else .connect, .protocol = if (options.http2 == .off) null else "test", .headers = &.{
                    .{ .name = "Content-Type", .value = "text/plain" },
                } });
                defer described.deinit(io);
                try expect.equal(std.http.Status.bad_request, described.status);
            }
        }
    }.inSim, .{});
}
